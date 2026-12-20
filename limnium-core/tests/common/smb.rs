//! Local loopback mock SMB2 server for provider tests (std TCP only).
//!
//! Speaks enough SMB2 for the Limnium SMB provider transport: `NEGOTIATE`
//! (SMB 2.1, HMAC-SHA256 signing), `NTLMv2` `SESSION_SETUP` (verifies the
//! password and derives the session signing key from the client's
//! `AUTHENTICATE_MESSAGE`), `TREE_CONNECT`, `CREATE`, `READ`, `WRITE`,
//! `FLUSH`, `QUERY_DIRECTORY` (`FileBothDirectoryInformation`),
//! `QUERY_INFO` (`FileBasic`/`FileStandard`/`FileAttributeTag`), `SET_INFO`
//! (delete disposition, end-of-file), `CLOSE`, `TREE_DISCONNECT`, `LOGOFF`,
//! `ECHO`, and related compound chains (`NextCommand`). Every response
//! after authentication is signed exactly like a real server's, and every
//! signed request from the client is verified, so the client's signing
//! path is exercised end to end.
//!
//! The file system is in-memory (`BTreeMap`/`BTreeSet`); nothing touches the
//! host filesystem or any real network share. Failure injection supports
//! closing the connection (`CloseConnection`, exercising retries) or
//! answering the next request with an arbitrary NTSTATUS.

#![allow(dead_code)]
#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use md4::Md4;
use md5::{Digest, Md5};

use smb2::crypto::signing::{sign_message, SigningAlgorithm};
use smb2::msg::close::{CloseRequest, CloseResponse};
use smb2::msg::create::{CreateAction, CreateDisposition, CreateRequest, CreateResponse};
use smb2::msg::echo::EchoResponse;
use smb2::msg::flush::{FlushRequest, FlushResponse};
use smb2::msg::header::Header;
use smb2::msg::logoff::LogoffResponse;
use smb2::msg::negotiate::{NegotiateRequest, NegotiateResponse};
use smb2::msg::query_directory::{
    FileInformationClass, QueryDirectoryFlags, QueryDirectoryRequest, QueryDirectoryResponse,
};
use smb2::msg::query_info::{QueryInfoRequest, QueryInfoResponse};
use smb2::msg::read::{ReadRequest, ReadResponse};
use smb2::msg::session_setup::{SessionFlags, SessionSetupRequest, SessionSetupResponse};
use smb2::msg::set_info::{SetInfoRequest, SetInfoResponse};
use smb2::msg::tree_connect::{ShareType, TreeConnectRequest, TreeConnectResponse};
use smb2::msg::tree_disconnect::TreeDisconnectResponse;
use smb2::msg::write::{WriteRequest, WriteResponse};
use smb2::pack::{FileTime, Guid, Pack, ReadCursor, Unpack, WriteCursor};
use smb2::types::flags::{
    Capabilities, FileAttributes, HeaderFlags, SecurityMode, ShareCapabilities, ShareFlags,
};
use smb2::types::status::NtStatus;
use smb2::types::{Command, Dialect, FileId, SessionId, TreeId};

const NTLM_SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
const MOCK_TIME: FileTime = FileTime(133_000_000_000_000_000);
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const DISPOSITION_CLASS: u8 = 13;
const END_OF_FILE_CLASS: u8 = 20;
const BASIC_INFO_CLASS: u8 = 4;
const STANDARD_INFO_CLASS: u8 = 5;
const ATTRIBUTE_TAG_INFO_CLASS: u8 = 35;

/// Mock server configuration (credentials, share, negotiated sizes).
#[derive(Clone, Debug)]
pub struct MockSmbConfig {
    pub share: String,
    pub username: String,
    pub password: String,
    pub domain: String,
    /// Advertise `SMB2_NEGOTIATE_SIGNING_REQUIRED` in NEGOTIATE.
    pub signing_required: bool,
    pub max_read_size: u32,
    pub max_write_size: u32,
    pub max_transact_size: u32,
}

impl Default for MockSmbConfig {
    fn default() -> Self {
        Self {
            share: "backups".to_string(),
            username: "backup".to_string(),
            password: "smb-test-secret".to_string(),
            domain: String::new(),
            signing_required: false,
            max_read_size: 1024 * 1024,
            max_write_size: 1024 * 1024,
            max_transact_size: 1024 * 1024,
        }
    }
}

/// One-shot failure injected into the mock.
#[derive(Clone, Debug)]
pub enum MockSmbFailure {
    /// Drop the connection with no response (exercises retry/reconnect).
    CloseConnection,
    /// Answer the next request with this NTSTATUS.
    Status(NtStatus),
}

#[derive(Clone, Debug)]
struct HandleState {
    key: String,
    is_dir: bool,
    delete_pending: bool,
    query_done: bool,
}

struct ConnState {
    challenge: [u8; 8],
    session_id: u64,
    session_key: Option<[u8; 16]>,
    signed: bool,
    tree_id: u32,
    next_handle: u64,
    handles: HashMap<u64, HandleState>,
}

impl ConnState {
    fn new() -> Self {
        Self {
            challenge: [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF],
            session_id: 0,
            session_key: None,
            signed: false,
            tree_id: 0,
            next_handle: 1,
            handles: HashMap::new(),
        }
    }
}

struct MockSmbState {
    config: MockSmbConfig,
    dirs: BTreeSet<String>,
    files: BTreeMap<String, Vec<u8>>,
    failures: VecDeque<MockSmbFailure>,
    requests: Vec<String>,
    signed_requests: usize,
}

impl MockSmbState {
    fn new(config: MockSmbConfig) -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert(String::new());
        Self {
            config,
            dirs,
            files: BTreeMap::new(),
            failures: VecDeque::new(),
            requests: Vec::new(),
            signed_requests: 0,
        }
    }
}

/// Loopback mock SMB2 server. Drops its accept thread when dropped.
pub struct MockSmb {
    addr: SocketAddr,
    state: Arc<Mutex<MockSmbState>>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl Drop for MockSmb {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.accept.take() {
            let _ = handle.join();
        }
    }
}

impl MockSmb {
    /// Start with the default config (share `backups`, user `backup`,
    /// password `smb-test-secret`).
    ///
    /// # Panics
    ///
    /// Panics if the loopback listener cannot bind.
    #[must_use]
    pub fn start() -> Self {
        Self::start_with(MockSmbConfig::default())
    }

    /// Start with an explicit config.
    ///
    /// # Panics
    ///
    /// Panics if the loopback listener cannot bind.
    #[must_use]
    pub fn start_with(config: MockSmbConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock SMB listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("mock SMB local addr");
        let state = Arc::new(Mutex::new(MockSmbState::new(config)));
        let stop = Arc::new(AtomicBool::new(false));
        let accept_state = Arc::clone(&state);
        let accept_stop = Arc::clone(&stop);
        let accept = thread::spawn(move || loop {
            if accept_stop.load(Ordering::Relaxed) {
                break;
            }
            match listener.accept() {
                Ok((stream, _peer)) => {
                    let state = Arc::clone(&accept_state);
                    let stop = Arc::clone(&accept_stop);
                    thread::spawn(move || handle_connection(stream, state, stop));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        });
        Self {
            addr,
            state,
            stop,
            accept: Some(accept),
        }
    }

    #[must_use]
    #[allow(clippy::unused_self)]
    pub fn host(&self) -> &'static str {
        "127.0.0.1"
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    #[must_use]
    pub fn addr(&self) -> String {
        self.addr.to_string()
    }

    #[must_use]
    pub fn config(&self) -> MockSmbConfig {
        self.state.lock().expect("mock SMB state").config.clone()
    }

    /// Queue a one-shot failure for the next request.
    pub fn fail_next(&self, failure: MockSmbFailure) {
        self.state
            .lock()
            .expect("mock SMB state")
            .failures
            .push_back(failure);
    }

    /// Seed a directory (creating missing parents).
    pub fn seed_dir(&self, path: &str) {
        let mut state = self.state.lock().expect("mock SMB state");
        let key = clean_key(path);
        let mut current = String::new();
        state.dirs.insert(String::new());
        for segment in key.split('/').filter(|segment| !segment.is_empty()) {
            if !current.is_empty() {
                current.push('/');
            }
            current.push_str(segment);
            state.dirs.insert(current.clone());
        }
    }

    /// Seed a file (creating missing parent directories).
    pub fn seed_file(&self, path: &str, bytes: &[u8]) {
        let key = clean_key(path);
        if let Some((parent, _)) = key.rsplit_once('/') {
            self.seed_dir(parent);
        }
        let mut state = self.state.lock().expect("mock SMB state");
        state.files.insert(key, bytes.to_vec());
    }

    #[must_use]
    pub fn file(&self, path: &str) -> Option<Vec<u8>> {
        let key = clean_key(path);
        self.state
            .lock()
            .expect("mock SMB state")
            .files
            .get(&key)
            .cloned()
    }

    #[must_use]
    pub fn has_dir(&self, path: &str) -> bool {
        let key = clean_key(path);
        self.state
            .lock()
            .expect("mock SMB state")
            .dirs
            .contains(&key)
    }

    #[must_use]
    pub fn file_names(&self, dir: &str) -> Vec<String> {
        let dir_key = clean_key(dir);
        let state = self.state.lock().expect("mock SMB state");
        let mut names: Vec<String> = state
            .files
            .keys()
            .filter(|key| parent_of(key) == dir_key)
            .filter_map(|key| key.rsplit_once('/').map(|(_, name)| name.to_string()))
            .collect();
        names.sort();
        names
    }

    #[must_use]
    pub fn requests(&self) -> Vec<String> {
        self.state.lock().expect("mock SMB state").requests.clone()
    }

    #[must_use]
    pub fn signed_requests(&self) -> usize {
        self.state.lock().expect("mock SMB state").signed_requests
    }
}

fn clean_key(path: &str) -> String {
    path.trim_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn parent_of(key: &str) -> &str {
    key.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn md5_bytes(parts: &[&[u8]]) -> [u8; 16] {
    let mut hasher = Md5::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Minimal HMAC-MD5 (RFC 2104) using the md-5 crate directly; the SMB
/// signing itself uses the smb2 crate's HMAC-SHA256 implementation.
fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..16].copy_from_slice(&md5_bytes(&[key]));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for index in 0..64 {
        ipad[index] ^= block[index];
        opad[index] ^= block[index];
    }
    let mut inner = Md5::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();
    md5_bytes(&[&opad, &inner_hash])
}

fn nt_hash(password: &str) -> [u8; 16] {
    let mut hasher = Md4::new();
    hasher.update(utf16le(password));
    hasher.finalize().into()
}

fn ntlmv2_hash(password: &str, username: &str, domain: &str) -> [u8; 16] {
    let nt = nt_hash(password);
    let user = utf16le(&username.to_uppercase());
    let dom = utf16le(domain);
    hmac_md5(&nt, &[&user, &dom])
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn build_ntlm_challenge(server_challenge: &[u8; 8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    buf.extend_from_slice(NTLM_SIGNATURE);
    buf.extend_from_slice(&2u32.to_le_bytes());
    // TargetNameFields: empty, offset 48.
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&48u32.to_le_bytes());
    let flags: u32 = 0x0000_0001 // UNICODE
        | 0x0000_0004 // REQUEST_TARGET
        | 0x0000_0200 // NTLM
        | 0x0008_0000 // EXTENDED_SESSIONSECURITY
        | 0x0080_0000 // TARGET_INFO
        | 0x2000_0000 // 128-bit
        | 0x8000_0000; // 56-bit
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(server_challenge);
    buf.extend_from_slice(&[0u8; 8]); // Reserved
                                      // TargetInfoFields: empty, offset 48.
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&48u32.to_le_bytes());
    buf
}

fn ntlm_field(message: &[u8], offset_field: usize) -> Option<&[u8]> {
    let len = usize::from(u16::from_le_bytes(
        message
            .get(offset_field..offset_field + 2)?
            .try_into()
            .ok()?,
    ));
    let offset = u32::from_le_bytes(
        message
            .get(offset_field + 4..offset_field + 8)?
            .try_into()
            .ok()?,
    ) as usize;
    message.get(offset..offset.checked_add(len)?)
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn verify_ntlm_authenticate(
    message: &[u8],
    challenge: &[u8; 8],
    config: &MockSmbConfig,
) -> Result<[u8; 16], NtStatus> {
    if message.len() < 64 || &message[..8] != NTLM_SIGNATURE {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if u32::from_le_bytes(message[8..12].try_into().unwrap_or([0; 4])) != 3 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    // NtChallengeResponseFields is at offset 20 (MS-NLMP 2.2.1.3).
    let response = ntlm_field(message, 20).ok_or(NtStatus::INVALID_PARAMETER)?;
    if response.len() < 16 {
        return Err(NtStatus::LOGON_FAILURE);
    }
    let proof = &response[..16];
    let temp = &response[16..];
    let ntlmv2 = ntlmv2_hash(&config.password, &config.username, &config.domain);
    let expected = hmac_md5(&ntlmv2, &[challenge.as_slice(), temp]);
    if expected != proof {
        return Err(NtStatus::LOGON_FAILURE);
    }
    // KEY_EXCH is not set in the challenge flags, so the exported session
    // key is the session base key (MS-NLMP 3.1.5.1.2).
    Ok(hmac_md5(&ntlmv2, &[proof]))
}

fn pack_body(body: &dyn Pack) -> Vec<u8> {
    let mut cursor = WriteCursor::new();
    body.pack(&mut cursor);
    cursor.into_inner()
}

fn unpack_body<T: Unpack>(body: &[u8]) -> Result<T, NtStatus> {
    T::unpack(&mut ReadCursor::new(body)).map_err(|_| NtStatus::INVALID_PARAMETER)
}

fn reply(status: NtStatus, body: &dyn Pack) -> Reply {
    Reply {
        status,
        body: pack_body(body),
        enable_signing: false,
        new_sentinel: None,
    }
}

fn status_reply(status: NtStatus) -> Reply {
    Reply {
        status,
        body: Vec::new(),
        enable_signing: false,
        new_sentinel: None,
    }
}

struct Reply {
    status: NtStatus,
    body: Vec<u8>,
    enable_signing: bool,
    new_sentinel: Option<FileId>,
}

fn read_exact_or_eof(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<bool> {
    let mut read = 0usize;
    while read < buf.len() {
        match stream.read(&mut buf[read..]) {
            Ok(0) => return Ok(false),
            Ok(n) => read += n,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                if read == 0 {
                    return Ok(false);
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

fn read_frame(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut prefix = [0u8; 4];
    if !read_exact_or_eof(stream, &mut prefix)? {
        return Ok(None);
    }
    if prefix[0] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "SMB2 transport prefix must start with 0x00",
        ));
    }
    let len = ((prefix[1] as usize) << 16) | ((prefix[2] as usize) << 8) | usize::from(prefix[3]);
    if len == 0 || len > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "SMB2 transport frame length outside bounds",
        ));
    }
    let mut payload = vec![0u8; len];
    if !read_exact_or_eof(stream, &mut payload)? {
        return Ok(None);
    }
    Ok(Some(payload))
}

fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    let len = payload.len();
    if len > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "SMB2 response frame too large",
        ));
    }
    let prefix = [0u8, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    stream.write_all(&prefix)?;
    stream.write_all(payload)?;
    stream.flush()
}

#[allow(clippy::needless_pass_by_value)]
fn handle_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<MockSmbState>>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut conn = ConnState::new();
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Ok(Some(frame)) = read_frame(&mut stream) else {
            break;
        };
        match process_frame(&frame, &mut conn, &state) {
            Some(response) => {
                if write_frame(&mut stream, &response).is_err() {
                    break;
                }
            }
            None => break,
        }
    }
}

fn split_frame(frame: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        if offset + Header::SIZE > frame.len() {
            return None;
        }
        let next = u32::from_le_bytes(frame[offset + 20..offset + 24].try_into().ok()?) as usize;
        let end = if next > 0 {
            offset.checked_add(next)?
        } else {
            frame.len()
        };
        if end > frame.len() {
            return None;
        }
        out.push(&frame[offset..end]);
        if next == 0 {
            break;
        }
        offset = end;
    }
    Some(out)
}

fn verify_request_signature(sub: &[u8], key: &[u8; 16], message_id: u64) -> bool {
    if sub.len() < Header::SIZE {
        return false;
    }
    let received: [u8; 16] = match sub[48..64].try_into() {
        Ok(array) => array,
        Err(_) => return false,
    };
    if received == [0u8; 16] {
        return false;
    }
    let mut copy = sub.to_vec();
    if sign_message(
        &mut copy,
        key,
        SigningAlgorithm::HmacSha256,
        message_id,
        false,
    )
    .is_err()
    {
        return false;
    }
    copy[48..64] == received
}

fn process_frame(
    frame: &[u8],
    conn: &mut ConnState,
    state: &Arc<Mutex<MockSmbState>>,
) -> Option<Vec<u8>> {
    let subs = split_frame(frame)?;
    let compound = subs.len() > 1;
    let mut responses: Vec<(bool, Vec<u8>)> = Vec::with_capacity(subs.len());
    let mut sentinel: Option<FileId> = None;
    let mut cascade: Option<NtStatus> = None;

    for (index, sub) in subs.iter().enumerate() {
        let header = Header::unpack(&mut ReadCursor::new(sub)).ok()?;
        let body_slice = sub.get(Header::SIZE..).unwrap_or(&[]);
        let signed_before = conn.signed;
        if signed_before {
            let key = conn.session_key?;
            if !verify_request_signature(sub, &key, header.message_id.0) {
                return None;
            }
            if let Ok(mut guard) = state.lock() {
                guard.signed_requests += 1;
            }
        }
        let injected = state
            .lock()
            .ok()
            .and_then(|mut guard| guard.failures.pop_front());
        let reply = match injected {
            Some(MockSmbFailure::CloseConnection) => return None,
            Some(MockSmbFailure::Status(status)) => {
                cascade = Some(status);
                status_reply(status)
            }
            None => {
                if let Some(status) = cascade {
                    status_reply(status)
                } else {
                    if let Ok(mut guard) = state.lock() {
                        guard.requests.push(format!("{:?}", header.command));
                    }
                    dispatch(&header, body_slice, conn, state, sentinel)
                }
            }
        };
        let is_failure = !matches!(
            reply.status,
            NtStatus::SUCCESS
                | NtStatus::MORE_PROCESSING_REQUIRED
                | NtStatus::NO_MORE_FILES
                | NtStatus::END_OF_FILE
        );
        if is_failure && cascade.is_none() {
            cascade = Some(reply.status);
        }
        if let Some(file_id) = reply.new_sentinel {
            sentinel = Some(file_id);
        }
        let mut response_header = Header::new_request(header.command);
        response_header.flags = HeaderFlags(0);
        response_header.flags.set_response();
        if compound && index > 0 {
            response_header.flags.set_related();
        }
        response_header.status = reply.status;
        response_header.credits = if header.command == Command::Negotiate {
            512
        } else {
            128
        };
        response_header.credit_charge = header.credit_charge;
        response_header.message_id = header.message_id;
        response_header.session_id = match header.command {
            Command::Negotiate => SessionId::NONE,
            Command::SessionSetup => SessionId(conn.session_id),
            _ => header.session_id,
        };
        response_header.tree_id = match header.command {
            Command::TreeConnect => Some(TreeId(conn.tree_id)),
            _ => header.tree_id,
        };
        let sign_this = signed_before && conn.session_key.is_some();
        if sign_this {
            response_header.flags.set_signed();
        }
        let mut cursor = WriteCursor::new();
        response_header.pack(&mut cursor);
        let mut message = cursor.into_inner();
        message.extend_from_slice(&reply.body);
        if reply.enable_signing && !conn.signed {
            conn.signed = true;
        }
        responses.push((sign_this, message));
    }

    let last = responses.len().saturating_sub(1);
    let mut out = Vec::new();
    for (index, (sign, mut message)) in responses.into_iter().enumerate() {
        if index < last {
            let pad = (8 - (message.len() % 8)) % 8;
            message.resize(message.len() + pad, 0);
            let next = message.len() as u32;
            message[20..24].copy_from_slice(&next.to_le_bytes());
        }
        if sign {
            if let Some(key) = conn.session_key {
                let message_id = u64::from_le_bytes(message[24..32].try_into().unwrap_or([0u8; 8]));
                if sign_message(
                    &mut message,
                    &key,
                    SigningAlgorithm::HmacSha256,
                    message_id,
                    false,
                )
                .is_err()
                {
                    return None;
                }
            }
        }
        out.extend_from_slice(&message);
    }
    Some(out)
}

fn resolve_file_id(
    conn: &ConnState,
    request: FileId,
    sentinel: Option<FileId>,
) -> Result<FileId, NtStatus> {
    let resolved = if request == FileId::SENTINEL {
        sentinel.ok_or(NtStatus::FILE_CLOSED)?
    } else {
        request
    };
    if conn.handles.contains_key(&resolved.persistent) && resolved.persistent == resolved.volatile {
        Ok(resolved)
    } else {
        Err(NtStatus::FILE_CLOSED)
    }
}

fn wire_key(name: &str) -> Option<String> {
    let trimmed = name.trim_matches('\\');
    if trimmed.is_empty() {
        return Some(String::new());
    }
    let mut parts = Vec::new();
    for part in trimmed.split('\\') {
        if part.is_empty() {
            continue;
        }
        if part == "." || part == ".." {
            return None;
        }
        parts.push(part);
    }
    Some(parts.join("/"))
}

fn parent_exists(state: &MockSmbState, key: &str) -> bool {
    key.is_empty() || state.dirs.contains(parent_of(key))
}

fn has_children(state: &MockSmbState, dir_key: &str) -> bool {
    state
        .dirs
        .iter()
        .any(|key| !key.is_empty() && parent_of(key) == dir_key)
        || state.files.keys().any(|key| parent_of(key) == dir_key)
}

fn matches_pattern(pattern: &str, name: &str) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        name.starts_with(prefix)
    } else {
        name == pattern
    }
}

fn build_directory_entry(
    name: &str,
    size: u64,
    is_dir: bool,
    index: u32,
    next_offset: u32,
) -> Vec<u8> {
    let name_u16: Vec<u16> = name.encode_utf16().collect();
    let mut buf = Vec::new();
    buf.extend_from_slice(&next_offset.to_le_bytes());
    buf.extend_from_slice(&index.to_le_bytes());
    for _ in 0..4 {
        buf.extend_from_slice(&MOCK_TIME.0.to_le_bytes());
    }
    buf.extend_from_slice(&size.to_le_bytes());
    let allocation = (size + 4095) & !4095;
    buf.extend_from_slice(&allocation.to_le_bytes());
    let attrs = if is_dir {
        FileAttributes::DIRECTORY
    } else {
        FileAttributes::NORMAL
    };
    buf.extend_from_slice(&attrs.to_le_bytes());
    buf.extend_from_slice(&((name_u16.len() * 2) as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // EaSize
    buf.push(0); // ShortNameLength
    buf.push(0); // Reserved1
    buf.extend_from_slice(&[0u8; 24]); // ShortName
    for unit in name_u16 {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
    buf
}

fn build_directory_buffer(entries: &[(String, u64, bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, (name, size, is_dir)) in entries.iter().enumerate() {
        let start = out.len();
        let entry = build_directory_entry(name, *size, *is_dir, index as u32, 0);
        out.extend_from_slice(&entry);
        if index + 1 < entries.len() {
            let pad = (8 - (out.len() - start) % 8) % 8;
            out.resize(out.len() + pad, 0);
            let len = (out.len() - start) as u32;
            out[start..start + 4].copy_from_slice(&len.to_le_bytes());
        }
    }
    out
}

fn dispatch(
    header: &Header,
    body: &[u8],
    conn: &mut ConnState,
    state: &Arc<Mutex<MockSmbState>>,
    sentinel: Option<FileId>,
) -> Reply {
    match header.command {
        Command::Negotiate => dispatch_negotiate(body, state),
        Command::SessionSetup => dispatch_session_setup(body, conn, state),
        Command::TreeConnect => dispatch_tree_connect(body, conn, state),
        Command::TreeDisconnect => {
            if unpack_body::<smb2::msg::tree_disconnect::TreeDisconnectRequest>(body).is_err() {
                return status_reply(NtStatus::INVALID_PARAMETER);
            }
            reply(NtStatus::SUCCESS, &TreeDisconnectResponse)
        }
        Command::Logoff => {
            if unpack_body::<smb2::msg::logoff::LogoffRequest>(body).is_err() {
                return status_reply(NtStatus::INVALID_PARAMETER);
            }
            reply(NtStatus::SUCCESS, &LogoffResponse)
        }
        Command::Echo => {
            if unpack_body::<smb2::msg::echo::EchoRequest>(body).is_err() {
                return status_reply(NtStatus::INVALID_PARAMETER);
            }
            reply(NtStatus::SUCCESS, &EchoResponse)
        }
        Command::Create => dispatch_create(body, conn, state),
        Command::Read => dispatch_read(body, conn, state, sentinel),
        Command::Write => dispatch_write(body, conn, state, sentinel),
        Command::Flush => dispatch_flush(body, conn, state, sentinel),
        Command::Close => dispatch_close(body, conn, state, sentinel),
        Command::QueryDirectory => dispatch_query_directory(body, conn, state, sentinel),
        Command::QueryInfo => dispatch_query_info(body, conn, state, sentinel),
        Command::SetInfo => dispatch_set_info(body, conn, state, sentinel),
        _ => status_reply(NtStatus::NOT_SUPPORTED),
    }
}

fn dispatch_negotiate(body: &[u8], state: &Arc<Mutex<MockSmbState>>) -> Reply {
    if unpack_body::<NegotiateRequest>(body).is_err() {
        return status_reply(NtStatus::INVALID_PARAMETER);
    }
    let config = state.lock().map(|guard| guard.config.clone()).ok();
    let Some(config) = config else {
        return status_reply(NtStatus::UNSUCCESSFUL);
    };
    let security_mode = if config.signing_required {
        SecurityMode::new(SecurityMode::SIGNING_ENABLED | SecurityMode::SIGNING_REQUIRED)
    } else {
        SecurityMode::new(SecurityMode::SIGNING_ENABLED)
    };
    let response = NegotiateResponse {
        security_mode,
        dialect_revision: Dialect::Smb2_1,
        server_guid: Guid {
            data1: 0x1111_2222,
            data2: 0x3333,
            data3: 0x4444,
            data4: [0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC],
        },
        capabilities: Capabilities(0),
        max_transact_size: config.max_transact_size,
        max_read_size: config.max_read_size,
        max_write_size: config.max_write_size,
        system_time: MOCK_TIME.0,
        server_start_time: MOCK_TIME.0,
        security_buffer: Vec::new(),
        negotiate_contexts: Vec::new(),
    };
    reply(NtStatus::SUCCESS, &response)
}

fn dispatch_session_setup(
    body: &[u8],
    conn: &mut ConnState,
    state: &Arc<Mutex<MockSmbState>>,
) -> Reply {
    let request = match unpack_body::<SessionSetupRequest>(body) {
        Ok(request) => request,
        Err(status) => return status_reply(status),
    };
    let message_type = request
        .security_buffer
        .get(8..12)
        .and_then(|bytes| bytes.try_into().ok())
        .map_or(0u32, u32::from_le_bytes);
    if !request.security_buffer.starts_with(NTLM_SIGNATURE) {
        return status_reply(NtStatus::INVALID_PARAMETER);
    }
    match message_type {
        1 => {
            conn.session_id = 0x1001;
            let challenge = build_ntlm_challenge(&conn.challenge);
            let response = SessionSetupResponse {
                session_flags: SessionFlags(0),
                security_buffer: challenge,
            };
            reply(NtStatus::MORE_PROCESSING_REQUIRED, &response)
        }
        3 => {
            let config = match state.lock() {
                Ok(guard) => guard.config.clone(),
                Err(_) => return status_reply(NtStatus::UNSUCCESSFUL),
            };
            match verify_ntlm_authenticate(&request.security_buffer, &conn.challenge, &config) {
                Ok(session_key) => {
                    conn.session_key = Some(session_key);
                    let response = SessionSetupResponse {
                        session_flags: SessionFlags(0),
                        security_buffer: Vec::new(),
                    };
                    let mut outcome = reply(NtStatus::SUCCESS, &response);
                    outcome.enable_signing = true;
                    outcome
                }
                Err(status) => status_reply(status),
            }
        }
        _ => status_reply(NtStatus::INVALID_PARAMETER),
    }
}

fn dispatch_tree_connect(
    body: &[u8],
    conn: &mut ConnState,
    state: &Arc<Mutex<MockSmbState>>,
) -> Reply {
    let request = match unpack_body::<TreeConnectRequest>(body) {
        Ok(request) => request,
        Err(status) => return status_reply(status),
    };
    let share = match state.lock() {
        Ok(guard) => guard.config.share.clone(),
        Err(_) => return status_reply(NtStatus::UNSUCCESSFUL),
    };
    let requested = request.path.rsplit('\\').next().unwrap_or_default();
    if requested != share {
        return status_reply(NtStatus::BAD_NETWORK_NAME);
    }
    conn.tree_id = 1;
    let response = TreeConnectResponse {
        share_type: ShareType::Disk,
        share_flags: ShareFlags(0),
        capabilities: ShareCapabilities(0),
        maximal_access: 0x001F_01FF,
    };
    reply(NtStatus::SUCCESS, &response)
}

fn dispatch_create(body: &[u8], conn: &mut ConnState, state: &Arc<Mutex<MockSmbState>>) -> Reply {
    let request = match unpack_body::<CreateRequest>(body) {
        Ok(request) => request,
        Err(status) => return status_reply(status),
    };
    let Some(key) = wire_key(&request.name) else {
        return status_reply(NtStatus::OBJECT_NAME_INVALID);
    };
    let Ok(mut guard) = state.lock() else {
        return status_reply(NtStatus::UNSUCCESSFUL);
    };
    let want_dir = request.create_options & FILE_DIRECTORY_FILE != 0;
    let want_file = request.create_options & FILE_NON_DIRECTORY_FILE != 0;
    let existing_dir = guard.dirs.contains(&key);
    let existing_file = guard.files.contains_key(&key);
    let exists = existing_dir || existing_file;
    let mut action = CreateAction::FileOpened;
    let handle_is_dir;
    match request.create_disposition {
        CreateDisposition::FileCreate => {
            if exists {
                return status_reply(NtStatus::OBJECT_NAME_COLLISION);
            }
            if !parent_exists(&guard, &key) {
                return status_reply(NtStatus::OBJECT_PATH_NOT_FOUND);
            }
            if want_file || !want_dir {
                guard.files.insert(key.clone(), Vec::new());
                handle_is_dir = false;
            } else {
                guard.dirs.insert(key.clone());
                handle_is_dir = true;
            }
            action = CreateAction::FileCreated;
        }
        CreateDisposition::FileOpen => {
            if !exists {
                return status_reply(NtStatus::OBJECT_NAME_NOT_FOUND);
            }
            if existing_dir && want_file {
                return status_reply(NtStatus::FILE_IS_A_DIRECTORY);
            }
            if existing_file && want_dir {
                return status_reply(NtStatus::NOT_A_DIRECTORY);
            }
            handle_is_dir = existing_dir;
        }
        CreateDisposition::FileOpenIf => {
            if exists {
                if existing_dir && want_file {
                    return status_reply(NtStatus::FILE_IS_A_DIRECTORY);
                }
                if existing_file && want_dir {
                    return status_reply(NtStatus::NOT_A_DIRECTORY);
                }
                handle_is_dir = existing_dir;
            } else {
                if !parent_exists(&guard, &key) {
                    return status_reply(NtStatus::OBJECT_PATH_NOT_FOUND);
                }
                if want_file || !want_dir {
                    guard.files.insert(key.clone(), Vec::new());
                    handle_is_dir = false;
                } else {
                    guard.dirs.insert(key.clone());
                    handle_is_dir = true;
                }
                action = CreateAction::FileCreated;
            }
        }
        CreateDisposition::FileOverwrite => {
            if existing_dir {
                return status_reply(NtStatus::FILE_IS_A_DIRECTORY);
            }
            if !existing_file {
                return status_reply(NtStatus::OBJECT_NAME_NOT_FOUND);
            }
            guard.files.insert(key.clone(), Vec::new());
            handle_is_dir = false;
            action = CreateAction::FileOverwritten;
        }
        CreateDisposition::FileOverwriteIf | CreateDisposition::FileSupersede => {
            if existing_dir {
                return status_reply(NtStatus::FILE_IS_A_DIRECTORY);
            }
            if existing_file {
                guard.files.insert(key.clone(), Vec::new());
                action = if request.create_disposition == CreateDisposition::FileSupersede {
                    CreateAction::FileSuperseded
                } else {
                    CreateAction::FileOverwritten
                };
            } else {
                if !parent_exists(&guard, &key) {
                    return status_reply(NtStatus::OBJECT_PATH_NOT_FOUND);
                }
                guard.files.insert(key.clone(), Vec::new());
                action = CreateAction::FileCreated;
            }
            handle_is_dir = false;
        }
    }
    let id = conn.next_handle;
    conn.next_handle += 1;
    let file_id = FileId {
        persistent: id,
        volatile: id,
    };
    let delete_on_close = request.create_options & 0x1000 != 0; // FILE_DELETE_ON_CLOSE
    conn.handles.insert(
        id,
        HandleState {
            key: key.clone(),
            is_dir: handle_is_dir,
            delete_pending: delete_on_close,
            query_done: false,
        },
    );
    let size = if handle_is_dir {
        0
    } else {
        guard.files.get(&key).map_or(0, |data| data.len() as u64)
    };
    let attrs = if handle_is_dir {
        FileAttributes::DIRECTORY
    } else {
        FileAttributes::NORMAL
    };
    let response = CreateResponse {
        oplock_level: smb2::types::OplockLevel::None,
        flags: 0,
        create_action: action,
        creation_time: MOCK_TIME,
        last_access_time: MOCK_TIME,
        last_write_time: MOCK_TIME,
        change_time: MOCK_TIME,
        allocation_size: size,
        end_of_file: size,
        file_attributes: attrs,
        file_id,
        create_contexts: Vec::new(),
    };
    let mut outcome = reply(NtStatus::SUCCESS, &response);
    outcome.new_sentinel = Some(file_id);
    outcome
}

fn dispatch_read(
    body: &[u8],
    conn: &mut ConnState,
    state: &Arc<Mutex<MockSmbState>>,
    sentinel: Option<FileId>,
) -> Reply {
    let request = match unpack_body::<ReadRequest>(body) {
        Ok(request) => request,
        Err(status) => return status_reply(status),
    };
    let file_id = match resolve_file_id(conn, request.file_id, sentinel) {
        Ok(file_id) => file_id,
        Err(status) => return status_reply(status),
    };
    let Some(handle) = conn.handles.get(&file_id.persistent) else {
        return status_reply(NtStatus::FILE_CLOSED);
    };
    if handle.is_dir {
        return status_reply(NtStatus::FILE_IS_A_DIRECTORY);
    }
    let Ok(guard) = state.lock() else {
        return status_reply(NtStatus::UNSUCCESSFUL);
    };
    let empty = Vec::new();
    let data = guard.files.get(&handle.key).unwrap_or(&empty);
    let Ok(start) = usize::try_from(request.offset) else {
        return status_reply(NtStatus::INVALID_PARAMETER);
    };
    if start >= data.len() {
        return status_reply(NtStatus::END_OF_FILE);
    }
    let available = data.len() - start;
    let len = usize::try_from(request.length)
        .unwrap_or(usize::MAX)
        .min(available);
    let slice = data[start..start + len].to_vec();
    let response = ReadResponse {
        data_offset: 0x50,
        data_remaining: 0,
        flags: 0,
        data: slice,
    };
    reply(NtStatus::SUCCESS, &response)
}

fn dispatch_write(
    body: &[u8],
    conn: &mut ConnState,
    state: &Arc<Mutex<MockSmbState>>,
    sentinel: Option<FileId>,
) -> Reply {
    let request = match unpack_body::<WriteRequest>(body) {
        Ok(request) => request,
        Err(status) => return status_reply(status),
    };
    let file_id = match resolve_file_id(conn, request.file_id, sentinel) {
        Ok(file_id) => file_id,
        Err(status) => return status_reply(status),
    };
    let Some(handle) = conn.handles.get(&file_id.persistent) else {
        return status_reply(NtStatus::FILE_CLOSED);
    };
    if handle.is_dir {
        return status_reply(NtStatus::FILE_IS_A_DIRECTORY);
    }
    let Ok(mut guard) = state.lock() else {
        return status_reply(NtStatus::UNSUCCESSFUL);
    };
    let Ok(start) = usize::try_from(request.offset) else {
        return status_reply(NtStatus::INVALID_PARAMETER);
    };
    let Some(data) = guard.files.get_mut(&handle.key) else {
        return status_reply(NtStatus::OBJECT_NAME_NOT_FOUND);
    };
    let Some(end) = start.checked_add(request.data.len()) else {
        return status_reply(NtStatus::INVALID_PARAMETER);
    };
    if data.len() < start {
        data.resize(start, 0);
    }
    if data.len() < end {
        data.resize(end, 0);
    }
    data[start..end].copy_from_slice(&request.data);
    let response = WriteResponse {
        count: request.data.len() as u32,
        remaining: 0,
        write_channel_info_offset: 0,
        write_channel_info_length: 0,
    };
    reply(NtStatus::SUCCESS, &response)
}

fn dispatch_flush(
    body: &[u8],
    conn: &mut ConnState,
    _state: &Arc<Mutex<MockSmbState>>,
    sentinel: Option<FileId>,
) -> Reply {
    let request = match unpack_body::<FlushRequest>(body) {
        Ok(request) => request,
        Err(status) => return status_reply(status),
    };
    if let Err(status) = resolve_file_id(conn, request.file_id, sentinel) {
        return status_reply(status);
    }
    reply(NtStatus::SUCCESS, &FlushResponse)
}

fn dispatch_close(
    body: &[u8],
    conn: &mut ConnState,
    state: &Arc<Mutex<MockSmbState>>,
    sentinel: Option<FileId>,
) -> Reply {
    let request = match unpack_body::<CloseRequest>(body) {
        Ok(request) => request,
        Err(status) => return status_reply(status),
    };
    let file_id = match resolve_file_id(conn, request.file_id, sentinel) {
        Ok(file_id) => file_id,
        Err(status) => return status_reply(status),
    };
    let Some(handle) = conn.handles.remove(&file_id.persistent) else {
        return status_reply(NtStatus::FILE_CLOSED);
    };
    let Ok(mut guard) = state.lock() else {
        return status_reply(NtStatus::UNSUCCESSFUL);
    };
    let mut size = 0u64;
    if handle.is_dir {
        if handle.delete_pending {
            if has_children(&guard, &handle.key) {
                return status_reply(NtStatus::DIRECTORY_NOT_EMPTY);
            }
            guard.dirs.remove(&handle.key);
        }
    } else {
        if let Some(data) = guard.files.get(&handle.key) {
            size = data.len() as u64;
        }
        if handle.delete_pending {
            guard.files.remove(&handle.key);
        }
    }
    let attrs = if handle.is_dir {
        FileAttributes::DIRECTORY
    } else {
        FileAttributes::NORMAL
    };
    let response = CloseResponse {
        flags: 0,
        creation_time: MOCK_TIME,
        last_access_time: MOCK_TIME,
        last_write_time: MOCK_TIME,
        change_time: MOCK_TIME,
        allocation_size: size,
        end_of_file: size,
        file_attributes: attrs,
    };
    reply(NtStatus::SUCCESS, &response)
}

fn dispatch_query_directory(
    body: &[u8],
    conn: &mut ConnState,
    state: &Arc<Mutex<MockSmbState>>,
    sentinel: Option<FileId>,
) -> Reply {
    let request = match unpack_body::<QueryDirectoryRequest>(body) {
        Ok(request) => request,
        Err(status) => return status_reply(status),
    };
    let file_id = match resolve_file_id(conn, request.file_id, sentinel) {
        Ok(file_id) => file_id,
        Err(status) => return status_reply(status),
    };
    let Some(handle) = conn.handles.get_mut(&file_id.persistent) else {
        return status_reply(NtStatus::FILE_CLOSED);
    };
    if !handle.is_dir {
        return status_reply(NtStatus::NOT_A_DIRECTORY);
    }
    if request.flags.0 & QueryDirectoryFlags::RESTART_SCANS != 0 {
        handle.query_done = false;
    }
    if handle.query_done {
        return status_reply(NtStatus::NO_MORE_FILES);
    }
    handle.query_done = true;
    let dir_key = handle.key.clone();
    let Ok(guard) = state.lock() else {
        return status_reply(NtStatus::UNSUCCESSFUL);
    };
    let mut entries: Vec<(String, u64, bool)> = Vec::new();
    for dir in guard
        .dirs
        .iter()
        .filter(|key| !key.is_empty() && parent_of(key) == dir_key)
    {
        let name = dir.rsplit_once('/').map_or(dir.as_str(), |(_, name)| name);
        if matches_pattern(&request.file_name, name) {
            entries.push((name.to_string(), 0, true));
        }
    }
    for (key, data) in guard
        .files
        .iter()
        .filter(|(key, _)| parent_of(key) == dir_key)
    {
        let name = key.rsplit_once('/').map_or(key.as_str(), |(_, name)| name);
        if matches_pattern(&request.file_name, name) {
            entries.push((name.to_string(), data.len() as u64, false));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    if entries.is_empty() {
        return status_reply(NtStatus::NO_MORE_FILES);
    }
    if !matches!(
        request.file_information_class,
        FileInformationClass::FileBothDirectoryInformation
            | FileInformationClass::FileIdBothDirectoryInformation
    ) {
        return status_reply(NtStatus::NOT_SUPPORTED);
    }
    let buffer = build_directory_buffer(&entries);
    let response = QueryDirectoryResponse {
        output_buffer: buffer,
    };
    reply(NtStatus::SUCCESS, &response)
}

fn dispatch_query_info(
    body: &[u8],
    conn: &mut ConnState,
    state: &Arc<Mutex<MockSmbState>>,
    sentinel: Option<FileId>,
) -> Reply {
    let request = match unpack_body::<QueryInfoRequest>(body) {
        Ok(request) => request,
        Err(status) => return status_reply(status),
    };
    let file_id = match resolve_file_id(conn, request.file_id, sentinel) {
        Ok(file_id) => file_id,
        Err(status) => return status_reply(status),
    };
    let Some(handle) = conn.handles.get(&file_id.persistent) else {
        return status_reply(NtStatus::FILE_CLOSED);
    };
    let Ok(guard) = state.lock() else {
        return status_reply(NtStatus::UNSUCCESSFUL);
    };
    let is_dir = handle.is_dir;
    let size = if is_dir {
        0
    } else {
        guard
            .files
            .get(&handle.key)
            .map_or(0, |data| data.len() as u64)
    };
    let attrs = if is_dir {
        FileAttributes::DIRECTORY
    } else {
        FileAttributes::NORMAL
    };
    let buffer = match request.file_info_class {
        BASIC_INFO_CLASS => {
            let mut buf = Vec::with_capacity(40);
            for _ in 0..4 {
                buf.extend_from_slice(&MOCK_TIME.0.to_le_bytes());
            }
            buf.extend_from_slice(&attrs.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf
        }
        STANDARD_INFO_CLASS => {
            let mut buf = vec![0u8; 24];
            let allocation = (size + 4095) & !4095;
            buf[0..8].copy_from_slice(&allocation.to_le_bytes());
            buf[8..16].copy_from_slice(&size.to_le_bytes());
            buf[16..20].copy_from_slice(&1u32.to_le_bytes());
            buf[20] = 0;
            buf[21] = u8::from(is_dir);
            buf
        }
        ATTRIBUTE_TAG_INFO_CLASS => {
            let mut buf = Vec::with_capacity(8);
            buf.extend_from_slice(&attrs.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf
        }
        _ => return status_reply(NtStatus::NOT_SUPPORTED),
    };
    let response = QueryInfoResponse {
        output_buffer: buffer,
    };
    reply(NtStatus::SUCCESS, &response)
}

fn dispatch_set_info(
    body: &[u8],
    conn: &mut ConnState,
    state: &Arc<Mutex<MockSmbState>>,
    sentinel: Option<FileId>,
) -> Reply {
    let request = match unpack_body::<SetInfoRequest>(body) {
        Ok(request) => request,
        Err(status) => return status_reply(status),
    };
    let file_id = match resolve_file_id(conn, request.file_id, sentinel) {
        Ok(file_id) => file_id,
        Err(status) => return status_reply(status),
    };
    match request.file_info_class {
        DISPOSITION_CLASS => {
            let delete = request.buffer.first().copied().unwrap_or(0) != 0;
            let (key, is_dir) = match conn.handles.get(&file_id.persistent) {
                Some(handle) => (handle.key.clone(), handle.is_dir),
                None => return status_reply(NtStatus::FILE_CLOSED),
            };
            if delete && is_dir {
                let Ok(guard) = state.lock() else {
                    return status_reply(NtStatus::UNSUCCESSFUL);
                };
                if has_children(&guard, &key) {
                    return status_reply(NtStatus::DIRECTORY_NOT_EMPTY);
                }
            }
            if let Some(handle) = conn.handles.get_mut(&file_id.persistent) {
                handle.delete_pending = delete;
            }
            reply(NtStatus::SUCCESS, &SetInfoResponse)
        }
        END_OF_FILE_CLASS => {
            if request.buffer.len() < 8 {
                return status_reply(NtStatus::INVALID_PARAMETER);
            }
            let size = u64::from_le_bytes(request.buffer[..8].try_into().unwrap_or([0u8; 8]));
            let key = match conn.handles.get(&file_id.persistent) {
                Some(handle) => handle.key.clone(),
                None => return status_reply(NtStatus::FILE_CLOSED),
            };
            let Ok(mut guard) = state.lock() else {
                return status_reply(NtStatus::UNSUCCESSFUL);
            };
            let Ok(target) = usize::try_from(size) else {
                return status_reply(NtStatus::INVALID_PARAMETER);
            };
            if let Some(data) = guard.files.get_mut(&key) {
                data.resize(target, 0);
            }
            reply(NtStatus::SUCCESS, &SetInfoResponse)
        }
        _ => status_reply(NtStatus::NOT_SUPPORTED),
    }
}
