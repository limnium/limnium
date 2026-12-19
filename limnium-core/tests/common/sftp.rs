//! Local mock SSH-2 + SFTP v3 server for provider tests.
//!
//! Speaks the subset the Limnium client uses (`curve25519-sha256`,
//! `ssh-ed25519`, `aes128-ctr`, `hmac-sha2-256`, password and Ed25519
//! publickey auth, one `session` channel with the `sftp` subsystem, and
//! SFTP v3 operations over a temp directory jail). Bound to
//! `127.0.0.1:0` only; records auth/operation counters and can inject
//! write failures for retry/resume tests.

#![allow(dead_code)]
#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, UNIX_EPOCH};

use aes::Aes128;
use base64::Engine as _;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey};

type Aes128Ctr = Ctr128BE<Aes128>;
type HmacSha256 = Hmac<Sha256>;
type MockResult<T> = Result<T, String>;

const MSG_DISCONNECT: u8 = 1;
const MSG_IGNORE: u8 = 2;
const MSG_UNIMPLEMENTED: u8 = 3;
const MSG_DEBUG: u8 = 4;
const MSG_SERVICE_REQUEST: u8 = 5;
const MSG_SERVICE_ACCEPT: u8 = 6;
const MSG_EXT_INFO: u8 = 7;
const MSG_KEXINIT: u8 = 20;
const MSG_NEWKEYS: u8 = 21;
const MSG_KEX_ECDH_INIT: u8 = 30;
const MSG_KEX_ECDH_REPLY: u8 = 31;
const MSG_USERAUTH_REQUEST: u8 = 50;
const MSG_USERAUTH_FAILURE: u8 = 51;
const MSG_USERAUTH_SUCCESS: u8 = 52;
const MSG_USERAUTH_PK_OK: u8 = 60;
const MSG_CHANNEL_OPEN: u8 = 90;
const MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
const MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
const MSG_CHANNEL_DATA: u8 = 94;
const MSG_CHANNEL_EOF: u8 = 96;
const MSG_CHANNEL_CLOSE: u8 = 97;
const MSG_CHANNEL_REQUEST: u8 = 98;
const MSG_CHANNEL_SUCCESS: u8 = 99;
const MSG_CHANNEL_FAILURE: u8 = 100;

const SERVER_VERSION: &str = "SSH-2.0-LimniumMock_1.0";
const SERVER_WINDOW: u32 = 2 * 1024 * 1024;
const SERVER_MAX_PACKET: u32 = 32 * 1024;
const MAX_PACKET: usize = 256 * 1024;
const SFTP_MAX_PACKET: usize = 1024 * 1024;
const WINDOW_ADJUST_THRESHOLD: u32 = 256 * 1024;

const FXP_INIT: u8 = 1;
const FXP_VERSION: u8 = 2;
const FXP_OPEN: u8 = 3;
const FXP_CLOSE: u8 = 4;
const FXP_READ: u8 = 5;
const FXP_WRITE: u8 = 6;
const FXP_LSTAT: u8 = 7;
const FXP_OPENDIR: u8 = 11;
const FXP_READDIR: u8 = 12;
const FXP_REMOVE: u8 = 13;
const FXP_MKDIR: u8 = 14;
const FXP_RMDIR: u8 = 15;
const FXP_REALPATH: u8 = 16;
const FXP_STAT: u8 = 17;
const FXP_RENAME: u8 = 18;
const FXP_STATUS: u8 = 101;
const FXP_HANDLE: u8 = 102;
const FXP_DATA: u8 = 103;
const FXP_NAME: u8 = 104;
const FXP_ATTRS: u8 = 105;

const FXF_READ: u32 = 0x1;
const FXF_WRITE: u32 = 0x2;
const FXF_CREAT: u32 = 0x8;
const FXF_TRUNC: u32 = 0x10;
const FXF_EXCL: u32 = 0x20;

struct Writer(Vec<u8>);

impl Writer {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    fn bool(&mut self, value: bool) {
        self.0.push(u8::from(value));
    }

    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn bytes(&mut self, value: &[u8]) {
        self.0.extend_from_slice(value);
    }

    fn string(&mut self, value: &[u8]) {
        self.u32(u32::try_from(value.len()).unwrap_or(u32::MAX));
        self.bytes(value);
    }

    fn name(&mut self, value: &str) {
        self.string(value.as_bytes());
    }

    fn mpint(&mut self, raw: &[u8]) {
        let mut start = 0;
        while start < raw.len() && raw[start] == 0 {
            start += 1;
        }
        let significant = &raw[start..];
        if significant.is_empty() {
            self.u32(0);
            return;
        }
        if significant[0] & 0x80 != 0 {
            self.u32(u32::try_from(significant.len() + 1).unwrap_or(0));
            self.u8(0);
        } else {
            self.u32(u32::try_from(significant.len()).unwrap_or(0));
        }
        self.bytes(significant);
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> MockResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| "truncated mock field".to_string())?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> MockResult<u8> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> MockResult<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("invalid boolean {other}")),
        }
    }

    fn u32(&mut self) -> MockResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> MockResult<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn string(&mut self) -> MockResult<&'a [u8]> {
        let len = usize::try_from(self.u32()?).map_err(|_| "length overflow".to_string())?;
        self.take(len)
    }

    fn name(&mut self) -> MockResult<&'a str> {
        std::str::from_utf8(self.string()?).map_err(|_| "name is not UTF-8".to_string())
    }

    fn rest(&self) -> &'a [u8] {
        &self.data[self.pos.min(self.data.len())..]
    }
}

fn host_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x5a; 32])
}

fn host_key_blob() -> Vec<u8> {
    let mut writer = Writer::new();
    writer.name("ssh-ed25519");
    writer.string(&host_signing_key().verifying_key().to_bytes());
    writer.0
}

fn base64_standard(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

struct MockSftpState {
    root: PathBuf,
    password: Option<String>,
    authorized_key: Option<[u8; 32]>,
    connections: u64,
    auth_methods: BTreeMap<String, u64>,
    operations: BTreeMap<String, u64>,
    fail_next_writes: u32,
}

/// Handle to a running local mock SSH/SFTP server.
pub struct MockSftp {
    addr: SocketAddr,
    root: PathBuf,
    host_key_blob: Vec<u8>,
    fingerprint: String,
    state: Arc<Mutex<MockSftpState>>,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl MockSftp {
    /// Start a mock server rooted at `root`. `password` enables password
    /// auth; `authorized_key` enables Ed25519 publickey auth.
    pub fn start(root: PathBuf, password: Option<&str>, authorized_key: Option<[u8; 32]>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock SFTP");
        let addr = listener.local_addr().expect("mock addr");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let blob = host_key_blob();
        let fingerprint = limnium_core::ssh::key_fingerprint(&blob);
        let state = Arc::new(Mutex::new(MockSftpState {
            root: root.clone(),
            password: password.map(str::to_string),
            authorized_key,
            connections: 0,
            auth_methods: BTreeMap::new(),
            operations: BTreeMap::new(),
            fail_next_writes: 0,
        }));
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_state = Arc::clone(&state);
        let thread_shutdown = Arc::clone(&shutdown);
        let thread = thread::spawn(move || {
            while !thread_shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let state = Arc::clone(&thread_state);
                        thread::spawn(move || {
                            let _ = run_connection(stream, state);
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            root,
            host_key_blob: blob,
            fingerprint,
            state,
            shutdown,
            thread: Some(thread),
        }
    }

    pub fn start_with_password(root: PathBuf, password: &str) -> Self {
        Self::start(root, Some(password), None)
    }

    pub fn start_with_key(root: PathBuf, public_key: [u8; 32]) -> Self {
        Self::start(root, None, Some(public_key))
    }

    #[allow(clippy::unused_self)]
    pub fn host(&self) -> &'static str {
        "127.0.0.1"
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn address(&self) -> String {
        self.addr.to_string()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn host_key_fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn host_key_blob(&self) -> &[u8] {
        &self.host_key_blob
    }

    pub fn known_hosts_line(&self) -> String {
        format!(
            "[127.0.0.1]:{} ssh-ed25519 {}",
            self.addr.port(),
            base64_standard(&self.host_key_blob)
        )
    }

    pub fn fail_next_writes(&self, count: u32) {
        self.state_lock().fail_next_writes = count;
    }

    pub fn reset_requests(&self) {
        let mut state = self.state_lock();
        state.connections = 0;
        state.auth_methods.clear();
        state.operations.clear();
    }

    pub fn connections(&self) -> u64 {
        self.state_lock().connections
    }

    pub fn auth_method_count(&self, method: &str) -> u64 {
        self.state_lock()
            .auth_methods
            .get(method)
            .copied()
            .unwrap_or(0)
    }

    pub fn operation_count(&self, operation: &str) -> u64 {
        self.state_lock()
            .operations
            .get(operation)
            .copied()
            .unwrap_or(0)
    }

    fn state_lock(&self) -> MutexGuard<'_, MockSftpState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for MockSftp {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct ServerCodec {
    send_seq: u32,
    recv_seq: u32,
    out_cipher: Option<Aes128Ctr>,
    in_cipher: Option<Aes128Ctr>,
    out_mac: Option<[u8; 32]>,
    in_mac: Option<[u8; 32]>,
}

impl ServerCodec {
    fn new() -> Self {
        Self {
            send_seq: 0,
            recv_seq: 0,
            out_cipher: None,
            in_cipher: None,
            out_mac: None,
            in_mac: None,
        }
    }

    fn derive_mac(key: &[u8; 32], seq: u32, packet: &[u8]) -> MockResult<[u8; 32]> {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(key).map_err(|_| "bad HMAC key".to_string())?;
        mac.update(&seq.to_be_bytes());
        mac.update(packet);
        let digest = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    fn write_packet(&mut self, stream: &mut TcpStream, payload: &[u8]) -> MockResult<()> {
        let encrypted = self.out_cipher.is_some();
        let block = if encrypted { 16 } else { 8 };
        let mut padding = block - ((4 + 1 + payload.len()) % block);
        if padding < 4 {
            padding += block;
        }
        let packet_len = 1 + payload.len() + padding;
        let mut buf = Vec::with_capacity(4 + packet_len + if encrypted { 32 } else { 0 });
        buf.extend_from_slice(&(u32::try_from(packet_len).map_err(|_| "len")?).to_be_bytes());
        buf.push(u8::try_from(padding).map_err(|_| "pad")?);
        buf.extend_from_slice(payload);
        for index in 0..padding {
            buf.push(u8::try_from(index + 1).unwrap_or(0));
        }
        if encrypted {
            let key = self.out_mac.as_ref().ok_or("missing out mac")?;
            let mac = Self::derive_mac(key, self.send_seq, &buf)?;
            if let Some(cipher) = self.out_cipher.as_mut() {
                cipher.apply_keystream(&mut buf);
            }
            buf.extend_from_slice(&mac);
        }
        self.send_seq = self.send_seq.wrapping_add(1);
        stream.write_all(&buf).map_err(|error| error.to_string())?;
        stream.flush().map_err(|error| error.to_string())
    }

    fn read_packet(&mut self, stream: &mut TcpStream) -> MockResult<Vec<u8>> {
        let encrypted = self.in_cipher.is_some();
        let mut len_bytes = [0u8; 4];
        stream
            .read_exact(&mut len_bytes)
            .map_err(|error| error.to_string())?;
        if encrypted {
            if let Some(cipher) = self.in_cipher.as_mut() {
                cipher.apply_keystream(&mut len_bytes);
            }
        }
        let packet_len = u32::from_be_bytes(len_bytes) as usize;
        if !(5..=MAX_PACKET).contains(&packet_len) {
            return Err(format!("bad packet length {packet_len}"));
        }
        let mut body = vec![0u8; packet_len];
        stream
            .read_exact(&mut body)
            .map_err(|error| error.to_string())?;
        if encrypted {
            if let Some(cipher) = self.in_cipher.as_mut() {
                cipher.apply_keystream(&mut body);
            }
        }
        let mut plain = Vec::with_capacity(4 + packet_len);
        plain.extend_from_slice(&len_bytes);
        plain.extend_from_slice(&body);
        if encrypted {
            let mut mac_bytes = [0u8; 32];
            stream
                .read_exact(&mut mac_bytes)
                .map_err(|error| error.to_string())?;
            let key = self.in_mac.as_ref().ok_or("missing in mac")?;
            let expected = Self::derive_mac(key, self.recv_seq, &plain)?;
            if expected != mac_bytes {
                return Err("mock MAC mismatch".to_string());
            }
        }
        self.recv_seq = self.recv_seq.wrapping_add(1);
        let padding = body[0] as usize;
        if padding < 4 || padding + 1 > packet_len {
            return Err("bad padding".to_string());
        }
        Ok(plain[5..4 + packet_len - padding].to_vec())
    }
}

fn derive_key(
    k_mpint: &[u8],
    exchange_hash: &[u8; 32],
    letter: u8,
    session_id: &[u8; 32],
    needed: usize,
) -> Vec<u8> {
    let mut first = Sha256::new();
    first.update(k_mpint);
    first.update(exchange_hash);
    first.update([letter]);
    first.update(session_id);
    let mut material = first.finalize().to_vec();
    while material.len() < needed {
        let mut next = Sha256::new();
        next.update(k_mpint);
        next.update(exchange_hash);
        next.update(&material);
        material.extend_from_slice(&next.finalize());
    }
    material.truncate(needed);
    material
}

fn k_mpint(shared: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.mpint(shared);
    writer.0
}

#[allow(clippy::too_many_arguments)]
fn exchange_hash(
    version_client: &str,
    version_server: &str,
    kexinit_client: &[u8],
    kexinit_server: &[u8],
    host_key_blob: &[u8],
    q_client: &[u8],
    q_server: &[u8],
    shared: &[u8],
) -> [u8; 32] {
    let mut writer = Writer::new();
    writer.string(version_client.as_bytes());
    writer.string(version_server.as_bytes());
    writer.string(kexinit_client);
    writer.string(kexinit_server);
    writer.string(host_key_blob);
    writer.string(q_client);
    writer.string(q_server);
    writer.mpint(shared);
    Sha256::digest(&writer.0).into()
}

struct ServerKeys {
    iv_c2s: Vec<u8>,
    iv_s2c: Vec<u8>,
    key_c2s: Vec<u8>,
    key_s2c: Vec<u8>,
    mac_c2s: [u8; 32],
    mac_s2c: [u8; 32],
}

fn derive_server_keys(hash: &[u8; 32], sid: &[u8; 32], shared: &[u8]) -> ServerKeys {
    let k = k_mpint(shared);
    let derive = |letter: u8, len: usize| derive_key(&k, hash, letter, sid, len);
    let mut mac_c2s = [0u8; 32];
    mac_c2s.copy_from_slice(&derive(b'E', 32));
    let mut mac_s2c = [0u8; 32];
    mac_s2c.copy_from_slice(&derive(b'F', 32));
    ServerKeys {
        iv_c2s: derive(b'A', 16),
        iv_s2c: derive(b'B', 16),
        key_c2s: derive(b'C', 16),
        key_s2c: derive(b'D', 16),
        mac_c2s,
        mac_s2c,
    }
}

fn build_server_kexinit() -> Vec<u8> {
    let mut writer = Writer::new();
    writer.u8(MSG_KEXINIT);
    writer.bytes(&[0x11; 16]);
    writer.name("curve25519-sha256,curve25519-sha256@libssh.org");
    writer.name("ssh-ed25519");
    writer.name("aes128-ctr");
    writer.name("aes128-ctr");
    writer.name("hmac-sha2-256");
    writer.name("hmac-sha2-256");
    writer.name("none");
    writer.name("none");
    writer.name("");
    writer.name("");
    writer.bool(false);
    writer.u32(0);
    writer.0
}

fn read_version_line(stream: &mut TcpStream) -> MockResult<String> {
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        stream
            .read_exact(&mut byte)
            .map_err(|error| error.to_string())?;
        if byte[0] == b'\n' {
            break;
        }
        if bytes.len() >= 512 {
            return Err("version line too long".to_string());
        }
        if byte[0] != b'\r' {
            bytes.push(byte[0]);
        }
    }
    String::from_utf8(bytes).map_err(|_| "version line is not UTF-8".to_string())
}

#[derive(Clone)]
struct MockAttrs {
    size: u64,
    permissions: u32,
    atime: u32,
    mtime: u32,
}

impl MockAttrs {
    fn write(&self, writer: &mut Writer) {
        writer.u32(0x1 | 0x4 | 0x8);
        writer.u64(self.size);
        writer.u32(self.permissions);
        writer.u32(self.atime);
        writer.u32(self.mtime);
    }
}

fn attrs_from_metadata(meta: &std::fs::Metadata) -> MockAttrs {
    let atime = meta
        .accessed()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |duration| {
            u32::try_from(duration.as_secs()).unwrap_or(u32::MAX)
        });
    let mtime = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |duration| {
            u32::try_from(duration.as_secs()).unwrap_or(u32::MAX)
        });
    #[cfg(unix)]
    let permissions = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    };
    #[cfg(not(unix))]
    let permissions = if meta.is_dir() { 0o040_755 } else { 0o100_644 };
    MockAttrs {
        size: if meta.is_dir() { 0 } else { meta.len() },
        permissions,
        atime,
        mtime,
    }
}

fn resolve_remote(root: &Path, remote: &str) -> MockResult<PathBuf> {
    if remote.contains('\0') || remote.contains('\\') {
        return Err("invalid remote path".to_string());
    }
    let mut path = root.to_path_buf();
    for segment in remote.split('/') {
        match segment {
            "" | "." => {}
            ".." => return Err("traversal rejected".to_string()),
            other => {
                if other.chars().any(char::is_control) {
                    return Err("control character in path".to_string());
                }
                path.push(other);
            }
        }
    }
    Ok(path)
}

fn normalize_remote(remote: &str) -> MockResult<String> {
    let mut parts: Vec<&str> = Vec::new();
    for segment in remote.split('/') {
        match segment {
            "" | "." => {}
            ".." => return Err("traversal rejected".to_string()),
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

enum MockHandle {
    File(std::fs::File),
    Dir {
        entries: Vec<(String, MockAttrs)>,
        index: usize,
    },
}

#[allow(clippy::needless_pass_by_value)]
fn io_error(error: std::io::Error) -> String {
    error.to_string()
}

struct MockConn {
    stream: TcpStream,
    codec: ServerCodec,
    state: Arc<Mutex<MockSftpState>>,
    session_id: [u8; 32],
    client_channel: u32,
    peer_window: u32,
    peer_max_packet: u32,
    local_window: u32,
    pending_adjust: u32,
    in_buf: Vec<u8>,
    eof: bool,
    closed: bool,
    handles: BTreeMap<Vec<u8>, MockHandle>,
    next_handle: u32,
}

impl MockConn {
    fn state_lock(&self) -> MutexGuard<'_, MockSftpState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record_op(&self, operation: &str) {
        let mut state = self.state_lock();
        *state.operations.entry(operation.to_string()).or_insert(0) += 1;
    }

    fn send_packet(&mut self, payload: &[u8]) -> MockResult<()> {
        self.codec.write_packet(&mut self.stream, payload)
    }

    fn send_service_accept(&mut self, service: &str) -> MockResult<()> {
        let mut writer = Writer::new();
        writer.u8(MSG_SERVICE_ACCEPT);
        writer.name(service);
        self.send_packet(&writer.0)
    }

    fn send_auth_failure(&mut self) -> MockResult<()> {
        let mut writer = Writer::new();
        writer.u8(MSG_USERAUTH_FAILURE);
        writer.name("publickey,password");
        writer.bool(false);
        self.send_packet(&writer.0)
    }

    fn send_auth_success(&mut self) -> MockResult<()> {
        self.send_packet(&[MSG_USERAUTH_SUCCESS])
    }

    fn channel_write(&mut self, mut data: &[u8]) -> MockResult<()> {
        while !data.is_empty() {
            if self.closed {
                return Err("channel closed".to_string());
            }
            while self.peer_window == 0 {
                self.read_next_channel_packet()?;
            }
            let max_packet = usize::try_from(self.peer_max_packet)
                .unwrap_or(usize::MAX)
                .saturating_sub(64)
                .clamp(1024, 16 * 1024);
            let chunk = data
                .len()
                .min(max_packet)
                .min(usize::try_from(self.peer_window).unwrap_or(usize::MAX));
            if chunk == 0 {
                return Err("peer window too small".to_string());
            }
            let mut writer = Writer::new();
            writer.u8(MSG_CHANNEL_DATA);
            writer.u32(self.client_channel);
            writer.string(&data[..chunk]);
            self.send_packet(&writer.0)?;
            self.peer_window -= u32::try_from(chunk).unwrap_or(u32::MAX);
            data = &data[chunk..];
        }
        Ok(())
    }

    fn handle_packet_in_channel(&mut self, payload: &[u8]) -> MockResult<()> {
        if payload.is_empty() {
            return Err("empty SSH packet".to_string());
        }
        match payload[0] {
            MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED | MSG_EXT_INFO => Ok(()),
            MSG_DISCONNECT => Err("client disconnected".to_string()),
            MSG_CHANNEL_DATA => {
                let mut reader = Reader::new(&payload[1..]);
                let recipient = reader.u32()?;
                let data = reader.string()?;
                if recipient != 0 {
                    return Err("channel data for unknown channel".to_string());
                }
                let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                if len > self.local_window {
                    return Err("client exceeded server window".to_string());
                }
                self.local_window -= len;
                self.in_buf.extend_from_slice(data);
                Ok(())
            }
            MSG_CHANNEL_WINDOW_ADJUST => {
                let mut reader = Reader::new(&payload[1..]);
                let recipient = reader.u32()?;
                let bytes = reader.u32()?;
                if recipient != 0 {
                    return Err("window adjust for unknown channel".to_string());
                }
                self.peer_window = self.peer_window.saturating_add(bytes);
                Ok(())
            }
            MSG_CHANNEL_EOF => {
                self.eof = true;
                Ok(())
            }
            MSG_CHANNEL_CLOSE => {
                self.eof = true;
                self.closed = true;
                Ok(())
            }
            other => Err(format!("unexpected message {other} on channel")),
        }
    }

    fn read_next_channel_packet(&mut self) -> MockResult<()> {
        let payload = self.codec.read_packet(&mut self.stream)?;
        self.handle_packet_in_channel(&payload)
    }

    fn consume(&mut self, count: usize) -> MockResult<()> {
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        self.pending_adjust = self.pending_adjust.saturating_add(count);
        if self.pending_adjust >= WINDOW_ADJUST_THRESHOLD && !self.closed {
            let amount = self.pending_adjust;
            let mut writer = Writer::new();
            writer.u8(MSG_CHANNEL_WINDOW_ADJUST);
            writer.u32(self.client_channel);
            writer.u32(amount);
            self.send_packet(&writer.0)?;
            self.local_window = self.local_window.saturating_add(amount);
            self.pending_adjust = 0;
        }
        Ok(())
    }

    fn channel_read_exact(&mut self, out: &mut [u8]) -> MockResult<()> {
        let mut filled = 0usize;
        while filled < out.len() {
            if !self.in_buf.is_empty() {
                let count = (out.len() - filled).min(self.in_buf.len());
                out[filled..filled + count].copy_from_slice(&self.in_buf[..count]);
                self.in_buf.drain(..count);
                filled += count;
                self.consume(count)?;
                continue;
            }
            if self.eof || self.closed {
                return Err("channel eof".to_string());
            }
            self.read_next_channel_packet()?;
        }
        Ok(())
    }

    fn read_sftp_packet(&mut self) -> MockResult<(u8, Vec<u8>)> {
        let mut header = [0u8; 4];
        self.channel_read_exact(&mut header)?;
        let length = u32::from_be_bytes(header) as usize;
        if length == 0 || length > SFTP_MAX_PACKET {
            return Err(format!("bad SFTP length {length}"));
        }
        let mut payload = vec![0u8; length];
        self.channel_read_exact(&mut payload)?;
        Ok((payload[0], payload[1..].to_vec()))
    }

    fn write_sftp_packet(&mut self, packet_type: u8, body: &[u8]) -> MockResult<()> {
        let mut frame = Vec::with_capacity(5 + body.len());
        frame.extend_from_slice(
            &u32::try_from(1 + body.len())
                .map_err(|_| "sftp length overflow".to_string())?
                .to_be_bytes(),
        );
        frame.push(packet_type);
        frame.extend_from_slice(body);
        self.channel_write(&frame)
    }

    fn send_status(&mut self, id: u32, code: u32, message: &str) -> MockResult<()> {
        let mut writer = Writer::new();
        writer.u32(id);
        writer.u32(code);
        writer.string(message.as_bytes());
        writer.string(b"");
        self.write_sftp_packet(FXP_STATUS, &writer.0)
    }

    fn next_handle(&mut self) -> Vec<u8> {
        let handle = format!("h{}", self.next_handle).into_bytes();
        self.next_handle += 1;
        handle
    }

    fn open_file(&mut self, id: u32, body: &[u8], root: &Path) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let path = reader.name()?.to_string();
        let pflags = reader.u32()?;
        // Skip ATTRS flags + attributes (client sends flags = 0).
        let attr_flags = reader.u32().unwrap_or(0);
        skip_attrs(&mut reader, attr_flags)?;
        let local = resolve_remote(root, &path)?;
        let mut options = std::fs::OpenOptions::new();
        options.read(pflags & FXF_READ != 0);
        options.write(pflags & (FXF_WRITE | FXF_TRUNC) != 0);
        if pflags & FXF_CREAT != 0 {
            if pflags & FXF_EXCL != 0 {
                options.create_new(true);
            } else {
                options.create(true);
            }
        }
        if pflags & FXF_TRUNC != 0 {
            options.truncate(true);
        }
        if pflags & FXF_WRITE != 0 && pflags & FXF_READ == 0 {
            options.write(true);
        }
        match options.open(&local) {
            Ok(file) => {
                let handle = self.next_handle();
                self.handles.insert(handle.clone(), MockHandle::File(file));
                let mut writer = Writer::new();
                writer.u32(id);
                writer.string(&handle);
                self.write_sftp_packet(FXP_HANDLE, &writer.0)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.send_status(id, 2, "no such file")
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                self.send_status(id, 4, "already exists")
            }
            Err(error) => self.send_status(id, 4, &io_error(error)),
        }
    }

    fn write_body(&mut self, id: u32, body: &[u8]) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let handle = reader.string()?.to_vec();
        let offset = reader.u64()?;
        let data = reader.string()?;
        let inject = {
            let mut state = self.state_lock();
            if state.fail_next_writes > 0 {
                state.fail_next_writes -= 1;
                true
            } else {
                false
            }
        };
        if inject {
            return self.send_status(id, 4, "injected write failure");
        }
        let Some(MockHandle::File(file)) = self.handles.get_mut(&handle) else {
            return self.send_status(id, 2, "bad handle");
        };
        if let Err(error) = file
            .seek(SeekFrom::Start(offset))
            .and_then(|_| file.write_all(data))
        {
            return self.send_status(id, 4, &io_error(error));
        }
        self.send_status(id, 0, "ok")
    }

    fn read_body(&mut self, id: u32, body: &[u8]) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let handle = reader.string()?.to_vec();
        let offset = reader.u64()?;
        let length = reader.u32()? as usize;
        if length > 1024 * 1024 {
            return self.send_status(id, 4, "read too large");
        }
        let Some(MockHandle::File(file)) = self.handles.get_mut(&handle) else {
            return self.send_status(id, 2, "bad handle");
        };
        let mut data = vec![0u8; length];
        let read = match file.seek(SeekFrom::Start(offset)) {
            Ok(_) => match file.read(&mut data) {
                Ok(read) => read,
                Err(error) => return self.send_status(id, 4, &io_error(error)),
            },
            Err(error) => return self.send_status(id, 4, &io_error(error)),
        };
        if read == 0 {
            return self.send_status(id, 1, "eof");
        }
        data.truncate(read);
        let mut writer = Writer::new();
        writer.u32(id);
        writer.string(&data);
        self.write_sftp_packet(FXP_DATA, &writer.0)
    }

    fn stat_body(&mut self, id: u32, body: &[u8], follow: bool, root: &Path) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let path = reader.name()?.to_string();
        let local = resolve_remote(root, &path)?;
        let meta = if follow {
            std::fs::metadata(&local)
        } else {
            std::fs::symlink_metadata(&local)
        };
        match meta {
            Ok(meta) => {
                let attrs = attrs_from_metadata(&meta);
                let mut writer = Writer::new();
                writer.u32(id);
                attrs.write(&mut writer);
                self.write_sftp_packet(FXP_ATTRS, &writer.0)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.send_status(id, 2, "no such file")
            }
            Err(error) => self.send_status(id, 4, &io_error(error)),
        }
    }

    fn list_body(&mut self, id: u32, body: &[u8], root: &Path) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let path = reader.name()?.to_string();
        let local = resolve_remote(root, &path)?;
        let meta = match std::fs::metadata(&local) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return self.send_status(id, 2, "no such file");
            }
            Err(error) => return self.send_status(id, 4, &io_error(error)),
        };
        if !meta.is_dir() {
            return self.send_status(id, 4, "not a directory");
        }
        let mut entries: Vec<(String, MockAttrs)> = Vec::new();
        entries.push((
            ".".to_string(),
            attrs_from_metadata(&std::fs::metadata(&local).map_err(io_error)?),
        ));
        if let Some(parent) = local.parent() {
            if let Ok(parent_meta) = std::fs::metadata(parent) {
                entries.push(("..".to_string(), attrs_from_metadata(&parent_meta)));
            }
        }
        for entry in std::fs::read_dir(&local).map_err(io_error)?.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let meta = entry.metadata().map_err(io_error)?;
            entries.push((name, attrs_from_metadata(&meta)));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let handle = self.next_handle();
        self.handles
            .insert(handle.clone(), MockHandle::Dir { entries, index: 0 });
        let mut writer = Writer::new();
        writer.u32(id);
        writer.string(&handle);
        self.write_sftp_packet(FXP_HANDLE, &writer.0)
    }

    fn read_dir_body(&mut self, id: u32, body: &[u8]) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let handle = reader.string()?.to_vec();
        let Some(MockHandle::Dir { entries, index }) = self.handles.get_mut(&handle) else {
            return self.send_status(id, 2, "bad handle");
        };
        if *index >= entries.len() {
            return self.send_status(id, 1, "eof");
        }
        let end = (*index + 4).min(entries.len());
        let batch = entries[*index..end].to_vec();
        *index = end;
        let mut writer = Writer::new();
        writer.u32(id);
        writer.u32(u32::try_from(batch.len()).unwrap_or(0));
        for (name, attrs) in batch {
            writer.string(name.as_bytes());
            writer.string(name.as_bytes());
            attrs.write(&mut writer);
        }
        self.write_sftp_packet(FXP_NAME, &writer.0)
    }

    fn remove_body(&mut self, id: u32, body: &[u8], root: &Path) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let path = reader.name()?.to_string();
        let local = resolve_remote(root, &path)?;
        match std::fs::remove_file(&local) {
            Ok(()) => self.send_status(id, 0, "ok"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.send_status(id, 2, "no such file")
            }
            Err(error) => self.send_status(id, 4, &io_error(error)),
        }
    }

    fn mkdir_body(&mut self, id: u32, body: &[u8], root: &Path) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let path = reader.name()?.to_string();
        let attr_flags = reader.u32().unwrap_or(0);
        skip_attrs(&mut reader, attr_flags)?;
        let local = resolve_remote(root, &path)?;
        match std::fs::create_dir(&local) {
            Ok(()) => self.send_status(id, 0, "ok"),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                self.send_status(id, 4, "exists")
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.send_status(id, 2, "no such parent")
            }
            Err(error) => self.send_status(id, 4, &io_error(error)),
        }
    }

    fn rmdir_body(&mut self, id: u32, body: &[u8], root: &Path) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let path = reader.name()?.to_string();
        let local = resolve_remote(root, &path)?;
        match std::fs::remove_dir(&local) {
            Ok(()) => self.send_status(id, 0, "ok"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.send_status(id, 2, "no such file")
            }
            Err(error) => self.send_status(id, 4, &io_error(error)),
        }
    }

    fn rename_body(&mut self, id: u32, body: &[u8], root: &Path) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let old = reader.name()?.to_string();
        let new = reader.name()?.to_string();
        let old_local = resolve_remote(root, &old)?;
        let new_local = resolve_remote(root, &new)?;
        if new_local.exists() {
            return self.send_status(id, 4, "destination exists");
        }
        match std::fs::rename(&old_local, &new_local) {
            Ok(()) => self.send_status(id, 0, "ok"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.send_status(id, 2, "no such file")
            }
            Err(error) => self.send_status(id, 4, &io_error(error)),
        }
    }

    fn realpath_body(&mut self, id: u32, body: &[u8]) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let path = reader.name()?;
        let normalized = normalize_remote(path)?;
        let mut writer = Writer::new();
        writer.u32(id);
        writer.u32(1);
        writer.string(normalized.as_bytes());
        writer.string(normalized.as_bytes());
        let mut attrs = Writer::new();
        attrs.u32(0);
        writer.bytes(&attrs.0);
        self.write_sftp_packet(FXP_NAME, &writer.0)
    }

    fn close_body(&mut self, id: u32, body: &[u8]) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let handle = reader.string()?.to_vec();
        self.handles.remove(&handle);
        self.send_status(id, 0, "ok")
    }

    fn handle_sftp_request(&mut self, packet_type: u8, body: &[u8]) -> MockResult<()> {
        let root = self.state_lock().root.clone();
        let operation = match packet_type {
            FXP_OPEN => "OPEN",
            FXP_CLOSE => "CLOSE",
            FXP_READ => "READ",
            FXP_WRITE => "WRITE",
            FXP_LSTAT | FXP_STAT => "STAT",
            FXP_OPENDIR => "OPENDIR",
            FXP_READDIR => "READDIR",
            FXP_REMOVE => "REMOVE",
            FXP_MKDIR => "MKDIR",
            FXP_RMDIR => "RMDIR",
            FXP_REALPATH => "REALPATH",
            FXP_RENAME => "RENAME",
            _ => "OTHER",
        };
        self.record_op(operation);
        let mut reader = Reader::new(body);
        let id = reader.u32()?;
        let rest = reader.rest();
        match packet_type {
            FXP_CLOSE => self.close_body(id, rest),
            FXP_OPEN => self.open_file(id, rest, &root),
            FXP_READ => self.read_body(id, rest),
            FXP_WRITE => self.write_body(id, rest),
            FXP_STAT => self.stat_body(id, rest, true, &root),
            FXP_LSTAT => self.stat_body(id, rest, false, &root),
            FXP_OPENDIR => self.list_body(id, rest, &root),
            FXP_READDIR => self.read_dir_body(id, rest),
            FXP_REMOVE => self.remove_body(id, rest, &root),
            FXP_MKDIR => self.mkdir_body(id, rest, &root),
            FXP_RMDIR => self.rmdir_body(id, rest, &root),
            FXP_RENAME => self.rename_body(id, rest, &root),
            FXP_REALPATH => self.realpath_body(id, rest),
            other => {
                let _ = other;
                self.send_status(id, 8, "unsupported operation")
            }
        }
    }

    fn sftp_loop(&mut self) -> MockResult<()> {
        let mut initialized = false;
        loop {
            let (packet_type, body) = self.read_sftp_packet()?;
            if packet_type == FXP_INIT {
                let mut reader = Reader::new(&body);
                let version = reader.u32()?;
                if version != 3 {
                    return Err(format!("unsupported SFTP version {version}"));
                }
                let mut writer = Writer::new();
                writer.u32(3);
                self.write_sftp_packet(FXP_VERSION, &writer.0)?;
                initialized = true;
                continue;
            }
            if !initialized {
                return Err("SFTP request before INIT".to_string());
            }
            self.handle_sftp_request(packet_type, &body)?;
        }
    }
}

fn skip_attrs(reader: &mut Reader<'_>, flags: u32) -> MockResult<()> {
    if flags & 0x1 != 0 {
        reader.u64()?;
    }
    if flags & 0x2 != 0 {
        reader.u32()?;
        reader.u32()?;
    }
    if flags & 0x4 != 0 {
        reader.u32()?;
    }
    if flags & 0x8 != 0 {
        reader.u32()?;
        reader.u32()?;
    }
    if flags & 0x8000_0000 != 0 {
        let count = reader.u32()?;
        if count > 1024 {
            return Err("extended attr count too high".to_string());
        }
        for _ in 0..count {
            reader.string()?;
            reader.string()?;
        }
    }
    Ok(())
}

fn run_connection(stream: TcpStream, state: Arc<Mutex<MockSftpState>>) -> MockResult<()> {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(io_error)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(io_error)?;
    let mut stream = stream;
    {
        let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
        st.connections += 1;
    }
    let mut conn = MockConn {
        stream: try_clone_stream(&stream)?,
        codec: ServerCodec::new(),
        state,
        session_id: [0u8; 32],
        client_channel: 0,
        peer_window: 0,
        peer_max_packet: 0,
        local_window: SERVER_WINDOW,
        pending_adjust: 0,
        in_buf: Vec::new(),
        eof: false,
        closed: false,
        handles: BTreeMap::new(),
        next_handle: 1,
    };
    stream
        .write_all(format!("{SERVER_VERSION}\r\n").as_bytes())
        .map_err(io_error)?;
    stream.flush().map_err(io_error)?;
    let client_version = read_version_line(&mut stream)?;
    if !client_version.starts_with("SSH-2.0-") && !client_version.starts_with("SSH-1.99-") {
        return Err(format!("bad client version `{client_version}`"));
    }
    let server_version = SERVER_VERSION.to_string();

    // KEXINIT exchange.
    let client_kexinit = loop {
        let payload = conn.codec.read_packet(&mut stream)?;
        match payload.first().copied() {
            Some(MSG_KEXINIT) => break payload,
            Some(MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED) => {}
            Some(other) => return Err(format!("expected KEXINIT got {other}")),
            None => return Err("empty packet".to_string()),
        }
    };
    // Verify the client offers our required algorithms.
    {
        let mut reader = Reader::new(&client_kexinit[1..]);
        reader.take(16)?;
        let kex = reader.name()?;
        let host_key = reader.name()?;
        let cipher = reader.name()?;
        if !kex.contains("curve25519-sha256")
            || !host_key.contains("ssh-ed25519")
            || !cipher.contains("aes128-ctr")
        {
            return Err("client does not offer the mock's algorithm set".to_string());
        }
    }
    let server_kexinit = build_server_kexinit();
    conn.codec.write_packet(&mut stream, &server_kexinit)?;

    let init = conn.codec.read_packet(&mut stream)?;
    if init.first() != Some(&MSG_KEX_ECDH_INIT) {
        return Err("expected KEX_ECDH_INIT".to_string());
    }
    let mut reader = Reader::new(&init[1..]);
    let q_client = reader.string()?.to_vec();
    let q_client: [u8; 32] = q_client
        .try_into()
        .map_err(|_| "client key length".to_string())?;
    let secret = EphemeralSecret::random();
    let q_server = PublicKey::from(&secret).to_bytes();
    let shared = secret.diffie_hellman(&PublicKey::from(q_client)).to_bytes();
    let host_blob = host_key_blob();
    let hash = exchange_hash(
        &client_version,
        &server_version,
        &client_kexinit,
        &server_kexinit,
        &host_blob,
        &q_client,
        &q_server,
        &shared,
    );
    conn.session_id = hash;
    let signing = host_signing_key();
    let signature: Signature = signing.sign(&hash);
    let mut sig_writer = Writer::new();
    sig_writer.name("ssh-ed25519");
    sig_writer.string(&signature.to_bytes());
    let mut reply = Writer::new();
    reply.u8(MSG_KEX_ECDH_REPLY);
    reply.string(&host_blob);
    reply.string(&q_server);
    reply.string(&sig_writer.0);
    conn.codec.write_packet(&mut stream, &reply.0)?;
    conn.codec.write_packet(&mut stream, &[MSG_NEWKEYS])?;

    let client_newkeys = conn.codec.read_packet(&mut stream)?;
    if client_newkeys.first() != Some(&MSG_NEWKEYS) {
        return Err("expected NEWKEYS".to_string());
    }
    let keys = derive_server_keys(&hash, &hash, &shared);
    conn.codec.in_cipher = Some(
        Aes128Ctr::new_from_slices(&keys.key_c2s, &keys.iv_c2s)
            .map_err(|_| "bad inbound cipher".to_string())?,
    );
    conn.codec.in_mac = Some(keys.mac_c2s);
    conn.codec.out_cipher = Some(
        Aes128Ctr::new_from_slices(&keys.key_s2c, &keys.iv_s2c)
            .map_err(|_| "bad outbound cipher".to_string())?,
    );
    conn.codec.out_mac = Some(keys.mac_s2c);

    // Service request + authentication.
    let mut authenticated = false;
    while !authenticated {
        let payload = conn.codec.read_packet(&mut stream)?;
        match payload.first().copied() {
            Some(MSG_SERVICE_REQUEST) => {
                let mut reader = Reader::new(&payload[1..]);
                let service = reader.name()?.to_string();
                if service == "ssh-userauth" {
                    conn.send_service_accept("ssh-userauth")?;
                } else {
                    return Err(format!("unknown service {service}"));
                }
            }
            Some(MSG_USERAUTH_REQUEST) => {
                if handle_auth_request(&mut conn, &payload)? {
                    authenticated = true;
                }
            }
            Some(MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED | MSG_EXT_INFO) => {}
            Some(MSG_DISCONNECT) => return Ok(()),
            Some(other) => return Err(format!("unexpected msg {other} before auth")),
            None => return Err("empty packet".to_string()),
        }
    }

    // Channel open + subsystem request.
    let mut channel_open = false;
    loop {
        let payload = conn.codec.read_packet(&mut stream)?;
        match payload.first().copied() {
            Some(MSG_CHANNEL_OPEN) => {
                let mut reader = Reader::new(&payload[1..]);
                let channel_type = reader.name()?.to_string();
                let sender = reader.u32()?;
                let window = reader.u32()?;
                let max_packet = reader.u32()?;
                if channel_type != "session" {
                    let mut failure = Writer::new();
                    failure.u8(MSG_CHANNEL_OPEN_FAILURE);
                    failure.u32(sender);
                    failure.u32(3);
                    failure.name("unsupported");
                    failure.name("");
                    conn.send_packet(&failure.0)?;
                    continue;
                }
                conn.client_channel = sender;
                conn.peer_window = window;
                conn.peer_max_packet = max_packet;
                let mut confirm = Writer::new();
                confirm.u8(MSG_CHANNEL_OPEN_CONFIRMATION);
                confirm.u32(sender);
                confirm.u32(0);
                confirm.u32(SERVER_WINDOW);
                confirm.u32(SERVER_MAX_PACKET);
                conn.send_packet(&confirm.0)?;
                channel_open = true;
            }
            Some(MSG_CHANNEL_REQUEST) if channel_open => {
                let mut reader = Reader::new(&payload[1..]);
                let _recipient = reader.u32()?;
                let request = reader.name()?.to_string();
                let want_reply = reader.bool()?;
                let mut ok = false;
                if request == "subsystem" {
                    let subsystem = reader.name()?;
                    ok = subsystem == "sftp";
                }
                if want_reply {
                    let mut reply = Writer::new();
                    reply.u8(if ok {
                        MSG_CHANNEL_SUCCESS
                    } else {
                        MSG_CHANNEL_FAILURE
                    });
                    reply.u32(conn.client_channel);
                    conn.send_packet(&reply.0)?;
                }
                if ok {
                    break;
                }
            }
            Some(MSG_CHANNEL_WINDOW_ADJUST) => {
                let mut reader = Reader::new(&payload[1..]);
                let _recipient = reader.u32()?;
                let bytes = reader.u32()?;
                conn.peer_window = conn.peer_window.saturating_add(bytes);
            }
            Some(MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED | MSG_EXT_INFO) => {}
            Some(MSG_DISCONNECT) => return Ok(()),
            Some(other) => return Err(format!("unexpected msg {other} after auth")),
            None => return Err("empty packet".to_string()),
        }
    }

    conn.sftp_loop()
}

fn try_clone_stream(stream: &TcpStream) -> MockResult<TcpStream> {
    stream.try_clone().map_err(io_error)
}

fn handle_auth_request(conn: &mut MockConn, payload: &[u8]) -> MockResult<bool> {
    let mut reader = Reader::new(&payload[1..]);
    let username = reader.name()?.to_string();
    let service = reader.name()?.to_string();
    let method = reader.name()?.to_string();
    if service != "ssh-connection" || username.is_empty() {
        conn.send_auth_failure()?;
        return Ok(false);
    }
    {
        let mut state = conn.state_lock();
        *state.auth_methods.entry(method.clone()).or_insert(0) += 1;
    }
    match method.as_str() {
        "password" => {
            let _change = reader.bool()?;
            let password = reader.string()?;
            let expected = conn.state_lock().password.clone();
            let ok = expected
                .as_deref()
                .is_some_and(|value| value.as_bytes() == password);
            if ok {
                conn.send_auth_success()?;
                return Ok(true);
            }
            conn.send_auth_failure()?;
            Ok(false)
        }
        "publickey" => {
            let has_signature = reader.bool()?;
            let algorithm = reader.name()?.to_string();
            let key_blob = reader.string()?.to_vec();
            if algorithm != "ssh-ed25519" {
                conn.send_auth_failure()?;
                return Ok(false);
            }
            let mut key_reader = Reader::new(&key_blob);
            let key_type = key_reader.name()?.to_string();
            let key = key_reader.string()?.to_vec();
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| "public key length".to_string())?;
            let authorized = conn.state_lock().authorized_key;
            if key_type != "ssh-ed25519" || authorized != Some(key) {
                conn.send_auth_failure()?;
                return Ok(false);
            }
            if !has_signature {
                let mut ok = Writer::new();
                ok.u8(MSG_USERAUTH_PK_OK);
                ok.name(&algorithm);
                ok.string(&key_blob);
                conn.send_packet(&ok.0)?;
                return Ok(false);
            }
            let signature_blob = reader.string()?.to_vec();
            let mut sig_reader = Reader::new(&signature_blob);
            let sig_type = sig_reader.name()?.to_string();
            let sig_bytes = sig_reader.string()?.to_vec();
            if sig_type != "ssh-ed25519" || sig_bytes.len() != 64 {
                conn.send_auth_failure()?;
                return Ok(false);
            }
            let mut sig_array = [0u8; 64];
            sig_array.copy_from_slice(&sig_bytes);
            let mut signed = Writer::new();
            signed.string(&conn.session_id);
            signed.u8(MSG_USERAUTH_REQUEST);
            signed.string(username.as_bytes());
            signed.string(service.as_bytes());
            signed.string(method.as_bytes());
            signed.bool(true);
            signed.string(algorithm.as_bytes());
            signed.string(&key_blob);
            let Ok(verifying) = VerifyingKey::from_bytes(&key) else {
                conn.send_auth_failure()?;
                return Ok(false);
            };
            let signature = Signature::from_bytes(&sig_array);
            if verifying.verify_strict(&signed.0, &signature).is_ok() {
                conn.send_auth_success()?;
                return Ok(true);
            }
            conn.send_auth_failure()?;
            Ok(false)
        }
        _ => {
            conn.send_auth_failure()?;
            Ok(false)
        }
    }
}
