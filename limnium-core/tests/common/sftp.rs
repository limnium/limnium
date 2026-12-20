//! Local mock SSH-2 + SFTP v3 server for provider tests.
//!
//! Speaks the subset the Limnium client uses (`curve25519-sha256`,
//! `ssh-ed25519`/ECDSA/RSA host keys, AES-CTR/GCM ciphers, password,
//! publickey, and keyboard-interactive auth, one `session` channel with
//! the `sftp` subsystem, and SFTP v3 operations over a temp directory
//! jail). Bound to `127.0.0.1:0` only; records auth/operation counters and
//! can inject write failures for retry/resume tests.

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

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
use base64::Engine as _;
use chacha20::{ChaCha20Legacy, LegacyNonce};
use cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use ctr::Ctr128BE;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey};
use p256::elliptic_curve::point::AffineCoordinates as _;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p384::ecdsa::{SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey};
use poly1305::universal_hash::KeyInit as _;
use poly1305::Poly1305;
use rsa::pkcs1::DecodeRsaPrivateKey as _;
use rsa::sha2::{Sha256 as RsaSha256, Sha512 as RsaSha512};
use rsa::traits::PublicKeyParts as _;
use rsa::BoxedUint;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x25519_dalek::{EphemeralSecret, PublicKey};

type Aes128Ctr = Ctr128BE<Aes128>;
type Aes192Ctr = Ctr128BE<Aes192>;
type Aes256Ctr = Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;
type HmacSha1 = Hmac<Sha1>;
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
const MSG_USERAUTH_INFO_REQUEST: u8 = 60;
const MSG_USERAUTH_PK_OK: u8 = 60;
const MSG_USERAUTH_INFO_RESPONSE: u8 = 61;
const MSG_GLOBAL_REQUEST: u8 = 80;
const MSG_REQUEST_FAILURE: u8 = 82;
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
const TEST_RSA_PEM: &str = include_str!("../fixtures/ssh/id_rsa_test_pkcs1.pem");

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
const FXP_EXTENDED: u8 = 200;

const FXF_READ: u32 = 0x1;
const FXF_WRITE: u32 = 0x2;
const FXF_CREAT: u32 = 0x8;
const FXF_TRUNC: u32 = 0x10;
const FXF_EXCL: u32 = 0x20;

/// Host key kind offered by the mock server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockHostKey {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    Rsa,
}

/// Mock SSH/SFTP server configuration. Defaults reproduce the original
/// baseline: `ssh-ed25519` host key, `aes128-ctr` + `hmac-sha2-256`, and
/// SFTP `posix-rename@openssh.com`/`fsync@openssh.com` extensions.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct MockSftpConfig {
    pub password: Option<String>,
    pub password_auth_enabled: bool,
    pub keyboard_interactive: bool,
    pub authorized_blobs: Vec<Vec<u8>>,
    pub host_key: MockHostKey,
    /// Present the host key as an OpenSSH host certificate signed by
    /// the mock CA (`mock_host_certificate_ca_blob`).
    pub host_certificate: bool,
    pub host_key_algorithms: Vec<String>,
    pub kex: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    pub compression: Vec<String>,
    pub server_sig_algs: Option<Vec<String>>,
    pub sftp_extensions: bool,
    pub direct_tcpip_allowed: bool,
}

impl Default for MockSftpConfig {
    fn default() -> Self {
        Self {
            password: None,
            password_auth_enabled: true,
            keyboard_interactive: false,
            authorized_blobs: Vec::new(),
            host_key: MockHostKey::Ed25519,
            host_certificate: false,
            host_key_algorithms: Vec::new(),
            kex: vec![
                "curve25519-sha256".to_string(),
                "curve25519-sha256@libssh.org".to_string(),
            ],
            ciphers: vec!["aes128-ctr".to_string()],
            macs: vec!["hmac-sha2-256".to_string()],
            compression: vec!["none".to_string()],
            server_sig_algs: None,
            sftp_extensions: true,
            direct_tcpip_allowed: false,
        }
    }
}

impl MockSftpConfig {
    fn resolved_host_key_algorithms(&self) -> Vec<String> {
        if !self.host_key_algorithms.is_empty() {
            return self.host_key_algorithms.clone();
        }
        if self.host_certificate {
            return match self.host_key {
                MockHostKey::Ed25519 => vec!["ssh-ed25519-cert-v01@openssh.com".to_string()],
                MockHostKey::EcdsaP256 => {
                    vec!["ecdsa-sha2-nistp256-cert-v01@openssh.com".to_string()]
                }
                MockHostKey::EcdsaP384 => {
                    vec!["ecdsa-sha2-nistp384-cert-v01@openssh.com".to_string()]
                }
                MockHostKey::Rsa => vec![
                    "rsa-sha2-512-cert-v01@openssh.com".to_string(),
                    "rsa-sha2-256-cert-v01@openssh.com".to_string(),
                ],
            };
        }
        match self.host_key {
            MockHostKey::Ed25519 => vec!["ssh-ed25519".to_string()],
            MockHostKey::EcdsaP256 => vec!["ecdsa-sha2-nistp256".to_string()],
            MockHostKey::EcdsaP384 => vec!["ecdsa-sha2-nistp384".to_string()],
            MockHostKey::Rsa => vec!["rsa-sha2-512".to_string(), "rsa-sha2-256".to_string()],
        }
    }
}

/// CA public-key blob used by the mock server's host certificates; use
/// it in `@cert-authority` `known_hosts` lines.
#[must_use]
pub fn mock_host_certificate_ca_blob() -> Vec<u8> {
    let ca = SigningKey::from_bytes(&[MOCK_HOST_CERT_CA_SEED; 32]);
    ed25519_public_blob(&ca.verifying_key().to_bytes())
}

/// Build an OpenSSH user certificate (cert type 1) for an Ed25519 public
/// key, signed by the same mock CA used for host certificates. Tests use
/// it with `key_cert_ref`, `CertificateFile`, and ssh-agent certificate
/// identities.
#[must_use]
pub fn mock_user_certificate_blob(
    public_key: &[u8; 32],
    principal: &str,
    valid_after: u64,
    valid_before: u64,
) -> Vec<u8> {
    let ca = SigningKey::from_bytes(&[MOCK_HOST_CERT_CA_SEED; 32]);
    let ca_blob = ed25519_public_blob(&ca.verifying_key().to_bytes());
    let mut cert = Writer::new();
    cert.name("ssh-ed25519-cert-v01@openssh.com");
    cert.string(&[0x42u8; 32]);
    cert.string(public_key);
    cert.u64(7);
    cert.u32(1);
    cert.name("limnium-mock-user-cert");
    let mut principals = Writer::new();
    principals.name(principal);
    cert.string(&principals.0);
    cert.u64(valid_after);
    cert.u64(valid_before);
    cert.string(&[]);
    cert.string(&[]);
    cert.string(&[]);
    cert.string(&ca_blob);
    let signature: Signature = ca.sign(&cert.0);
    let mut sig_blob = Writer::new();
    sig_blob.name("ssh-ed25519");
    sig_blob.string(&signature.to_bytes());
    cert.string(&sig_blob.0);
    cert.0
}

const MOCK_HOST_CERT_CA_SEED: u8 = 0x77;

/// Wrap a plain host-key blob in an `always:forever` host certificate
/// signed by the mock CA, with `127.0.0.1` / `localhost` principals.
fn certificate_blob_for_mock(plain_blob: &[u8]) -> MockResult<Vec<u8>> {
    let mut reader = Reader::new(plain_blob);
    let key_type = reader.name()?.to_string();
    let key_fields = plain_blob
        .get(4 + key_type.len()..)
        .ok_or_else(|| "plain host key blob too short".to_string())?;
    let cert_type = match key_type.as_str() {
        "ssh-ed25519" => "ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256" => "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384" => "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ssh-rsa" => "ssh-rsa-cert-v01@openssh.com",
        other => {
            return Err(format!(
                "unsupported mock certificate host key type {other}"
            ))
        }
    };
    let ca = SigningKey::from_bytes(&[MOCK_HOST_CERT_CA_SEED; 32]);
    let ca_blob = ed25519_public_blob(&ca.verifying_key().to_bytes());
    let mut cert = Writer::new();
    cert.name(cert_type);
    cert.string(&[0x42u8; 32]);
    cert.bytes(key_fields);
    cert.u64(7);
    cert.u32(2);
    cert.name("limnium-mock-host-cert");
    let mut principals = Writer::new();
    principals.name("127.0.0.1");
    principals.name("localhost");
    cert.string(&principals.0);
    cert.u64(0);
    cert.u64(u64::MAX);
    cert.string(&[]);
    cert.string(&[]);
    cert.string(&[]);
    cert.string(&ca_blob);
    let signature: Signature = ca.sign(&cert.0);
    let mut sig_blob = Writer::new();
    sig_blob.name("ssh-ed25519");
    sig_blob.string(&signature.to_bytes());
    cert.string(&sig_blob.0);
    Ok(cert.0)
}

enum MockHostKeyMaterial {
    Ed25519(SigningKey),
    EcdsaP256(P256SigningKey),
    EcdsaP384(P384SigningKey),
    Rsa(rsa::PrivateKey),
}

struct MockHostKeyInfo {
    material: MockHostKeyMaterial,
    blob: Vec<u8>,
    key_type: &'static str,
}

impl MockHostKeyInfo {
    fn for_kind(kind: MockHostKey) -> MockResult<Self> {
        match kind {
            MockHostKey::Ed25519 => {
                let signing = SigningKey::from_bytes(&[0x5a; 32]);
                let blob = ed25519_public_blob(&signing.verifying_key().to_bytes());
                Ok(Self {
                    material: MockHostKeyMaterial::Ed25519(signing),
                    blob,
                    key_type: "ssh-ed25519",
                })
            }
            MockHostKey::EcdsaP256 => {
                let signing = P256SigningKey::from_slice(&[0x11; 32])
                    .map_err(|_| "invalid P-256 test key".to_string())?;
                let point = signing.verifying_key().to_sec1_point(false);
                let blob = ecdsa_public_blob("ecdsa-sha2-nistp256", "nistp256", point.as_bytes());
                Ok(Self {
                    material: MockHostKeyMaterial::EcdsaP256(signing),
                    blob,
                    key_type: "ecdsa-sha2-nistp256",
                })
            }
            MockHostKey::EcdsaP384 => {
                let signing = P384SigningKey::from_slice(&[0x22; 48])
                    .map_err(|_| "invalid P-384 test key".to_string())?;
                let point = signing.verifying_key().to_sec1_point(false);
                let blob = ecdsa_public_blob("ecdsa-sha2-nistp384", "nistp384", point.as_bytes());
                Ok(Self {
                    material: MockHostKeyMaterial::EcdsaP384(signing),
                    blob,
                    key_type: "ecdsa-sha2-nistp384",
                })
            }
            MockHostKey::Rsa => {
                let key = rsa::PrivateKey::from_pkcs1_pem(TEST_RSA_PEM)
                    .map_err(|_| "invalid RSA test key".to_string())?;
                let public = key.as_public_key();
                let modulus = public.n().to_be_bytes_trimmed_vartime();
                let exponent = public.e().to_be_bytes_trimmed_vartime();
                let blob = rsa_public_blob(&modulus, &exponent);
                Ok(Self {
                    material: MockHostKeyMaterial::Rsa(key),
                    blob,
                    key_type: "ssh-rsa",
                })
            }
        }
    }
}

fn ed25519_public_blob(public: &[u8; 32]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.name("ssh-ed25519");
    writer.string(public);
    writer.0
}

fn ecdsa_public_blob(algorithm: &str, curve: &str, point: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.name(algorithm);
    writer.name(curve);
    writer.string(point);
    writer.0
}

fn rsa_public_blob(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.name("ssh-rsa");
    writer.mpint(exponent);
    writer.mpint(modulus);
    writer.0
}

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

fn base64_standard(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

struct MockSftpState {
    root: PathBuf,
    config: MockSftpConfig,
    connections: u64,
    auth_methods: BTreeMap<String, u64>,
    auth_algorithms: BTreeMap<String, u64>,
    negotiated_ciphers: BTreeMap<String, u64>,
    negotiated_macs: BTreeMap<String, u64>,
    negotiated_kex: BTreeMap<String, u64>,
    negotiated_compressions: BTreeMap<String, u64>,
    operations: BTreeMap<String, u64>,
    fail_next_writes: u32,
}

/// Handle to a running local mock SSH/SFTP server.
pub struct MockSftp {
    addr: SocketAddr,
    root: PathBuf,
    host_key_blob: Vec<u8>,
    host_key_type: String,
    fingerprint: String,
    state: Arc<Mutex<MockSftpState>>,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl MockSftp {
    /// Start a mock server rooted at `root`. `password` enables password
    /// auth; `authorized_key` enables Ed25519 publickey auth.
    pub fn start(root: PathBuf, password: Option<&str>, authorized_key: Option<[u8; 32]>) -> Self {
        let mut config = MockSftpConfig {
            password: password.map(str::to_string),
            ..MockSftpConfig::default()
        };
        if let Some(key) = authorized_key {
            config.authorized_blobs.push(ed25519_public_blob(&key));
        }
        Self::start_with_config(root, config)
    }

    /// Start a mock server with an explicit algorithm/auth configuration.
    pub fn start_with_config(root: PathBuf, config: MockSftpConfig) -> Self {
        let mut info = MockHostKeyInfo::for_kind(config.host_key).expect("mock host key");
        if config.host_certificate {
            info.blob = certificate_blob_for_mock(&info.blob).expect("mock host certificate");
            info.key_type = match config.host_key {
                MockHostKey::Ed25519 => "ssh-ed25519-cert-v01@openssh.com",
                MockHostKey::EcdsaP256 => "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                MockHostKey::EcdsaP384 => "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                MockHostKey::Rsa => "ssh-rsa-cert-v01@openssh.com",
            };
        }
        let info = Arc::new(info);
        let blob = info.blob.clone();
        let key_type = info.key_type.to_string();
        let fingerprint = limnium_core::ssh::key_fingerprint(&blob);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock SFTP");
        let addr = listener.local_addr().expect("mock addr");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let state = Arc::new(Mutex::new(MockSftpState {
            root: root.clone(),
            config,
            connections: 0,
            auth_methods: BTreeMap::new(),
            auth_algorithms: BTreeMap::new(),
            negotiated_ciphers: BTreeMap::new(),
            negotiated_macs: BTreeMap::new(),
            negotiated_kex: BTreeMap::new(),
            negotiated_compressions: BTreeMap::new(),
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
                        let info = Arc::clone(&info);
                        thread::spawn(move || {
                            let _ = run_connection(stream, state, &info);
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
            host_key_type: key_type,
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
            "[127.0.0.1]:{} {} {}",
            self.addr.port(),
            self.host_key_type,
            base64_standard(&self.host_key_blob)
        )
    }

    /// Hashed `known_hosts` line (`|1|salt|hash`) for the mock's
    /// `[127.0.0.1]:port` hostname using HMAC-SHA1 (OpenSSH format).
    pub fn hashed_known_hosts_line(&self, salt: &[u8]) -> String {
        let hostname = format!("[127.0.0.1]:{}", self.addr.port());
        let mut mac = <HmacSha1 as Mac>::new_from_slice(salt).expect("HMAC-SHA1 key");
        mac.update(hostname.as_bytes());
        let digest = mac.finalize().into_bytes();
        format!(
            "|1|{}|{} {} {}",
            base64_standard(salt),
            base64_standard(&digest),
            self.host_key_type,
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
        state.auth_algorithms.clear();
        state.negotiated_ciphers.clear();
        state.negotiated_macs.clear();
        state.negotiated_kex.clear();
        state.negotiated_compressions.clear();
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

    pub fn auth_algorithm_count(&self, algorithm: &str) -> u64 {
        self.state_lock()
            .auth_algorithms
            .get(algorithm)
            .copied()
            .unwrap_or(0)
    }

    pub fn negotiated_cipher_count(&self, cipher: &str) -> u64 {
        self.state_lock()
            .negotiated_ciphers
            .get(cipher)
            .copied()
            .unwrap_or(0)
    }

    pub fn negotiated_mac_count(&self, mac: &str) -> u64 {
        self.state_lock()
            .negotiated_macs
            .get(mac)
            .copied()
            .unwrap_or(0)
    }

    pub fn negotiated_kex_count(&self, kex: &str) -> u64 {
        self.state_lock()
            .negotiated_kex
            .get(kex)
            .copied()
            .unwrap_or(0)
    }

    pub fn negotiated_compression_count(&self, compression: &str) -> u64 {
        self.state_lock()
            .negotiated_compressions
            .get(compression)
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

#[allow(clippy::large_enum_variant)]
enum MockGcmAead {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
}

struct MockGcm {
    cipher: MockGcmAead,
    fixed: [u8; 4],
    invocation: u64,
}

impl MockGcm {
    fn new(name: &str, key: &[u8], iv: &[u8]) -> MockResult<Self> {
        if iv.len() != 12 {
            return Err("bad GCM iv length".to_string());
        }
        let mut fixed = [0u8; 4];
        fixed.copy_from_slice(&iv[..4]);
        let mut counter = [0u8; 8];
        counter.copy_from_slice(&iv[4..]);
        let cipher = match name {
            "aes128-gcm@openssh.com" => MockGcmAead::Aes128(
                Aes128Gcm::new_from_slice(key).map_err(|_| "bad aes128-gcm key".to_string())?,
            ),
            "aes256-gcm@openssh.com" => MockGcmAead::Aes256(
                Aes256Gcm::new_from_slice(key).map_err(|_| "bad aes256-gcm key".to_string())?,
            ),
            other => return Err(format!("unsupported GCM cipher {other}")),
        };
        Ok(Self {
            cipher,
            fixed,
            invocation: u64::from_be_bytes(counter),
        })
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.fixed);
        nonce[4..].copy_from_slice(&self.invocation.to_be_bytes());
        nonce
    }

    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> MockResult<Vec<u8>> {
        let nonce_bytes = self.nonce();
        let nonce: aes_gcm::aead::Nonce<Aes128Gcm> = nonce_bytes.into();
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let result = match &self.cipher {
            MockGcmAead::Aes128(cipher) => cipher.encrypt(&nonce, payload),
            MockGcmAead::Aes256(cipher) => cipher.encrypt(&nonce, payload),
        };
        let out = result.map_err(|_| "mock GCM encrypt failed".to_string())?;
        self.invocation = self
            .invocation
            .checked_add(1)
            .ok_or_else(|| "mock GCM counter exhausted".to_string())?;
        Ok(out)
    }

    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> MockResult<Vec<u8>> {
        let nonce_bytes = self.nonce();
        let nonce: aes_gcm::aead::Nonce<Aes128Gcm> = nonce_bytes.into();
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        let result = match &self.cipher {
            MockGcmAead::Aes128(cipher) => cipher.decrypt(&nonce, payload),
            MockGcmAead::Aes256(cipher) => cipher.decrypt(&nonce, payload),
        };
        let plaintext = result.map_err(|_| "mock GCM auth failed".to_string())?;
        self.invocation = self
            .invocation
            .checked_add(1)
            .ok_or_else(|| "mock GCM counter exhausted".to_string())?;
        Ok(plaintext)
    }
}

struct MockChacha {
    key: [u8; 64],
}

impl MockChacha {
    fn new(key: &[u8]) -> MockResult<Self> {
        let key: [u8; 64] = key
            .try_into()
            .map_err(|_| "bad chacha key length".to_string())?;
        Ok(Self { key })
    }

    fn stream(key: &[u8], seq: u32, block: u32) -> MockResult<ChaCha20Legacy> {
        let mut nonce = LegacyNonce::default();
        nonce.copy_from_slice(&u64::from(seq).to_be_bytes());
        let mut cipher = ChaCha20Legacy::new_from_slices(key, &nonce)
            .map_err(|_| "bad chacha key".to_string())?;
        if block != 0 {
            cipher.seek(block * 64);
        }
        Ok(cipher)
    }

    fn poly_key(&self, seq: u32) -> MockResult<[u8; 32]> {
        let mut poly_key = [0u8; 32];
        let mut cipher = Self::stream(&self.key[..32], seq, 0)?;
        cipher.apply_keystream(&mut poly_key);
        Ok(poly_key)
    }

    fn seal(&self, seq: u32, plain_length: [u8; 4], body: &[u8]) -> MockResult<Vec<u8>> {
        let mut encrypted_length = plain_length;
        let mut length_cipher = Self::stream(&self.key[32..], seq, 0)?;
        length_cipher.apply_keystream(&mut encrypted_length);
        let mut encrypted_body = body.to_vec();
        let mut body_cipher = Self::stream(&self.key[..32], seq, 1)?;
        body_cipher.apply_keystream(&mut encrypted_body);
        let poly_key = self.poly_key(seq)?;
        let mut message = Vec::with_capacity(4 + encrypted_body.len());
        message.extend_from_slice(&encrypted_length);
        message.extend_from_slice(&encrypted_body);
        let tag = Poly1305::new(&poly_key.into()).compute_unpadded(&message);
        let mut frame = Vec::with_capacity(4 + encrypted_body.len() + 16);
        frame.extend_from_slice(&encrypted_length);
        frame.extend_from_slice(&encrypted_body);
        frame.extend_from_slice(tag.as_slice());
        Ok(frame)
    }

    fn decrypt_length(&self, seq: u32, encrypted_length: [u8; 4]) -> MockResult<[u8; 4]> {
        let mut plain = encrypted_length;
        let mut cipher = Self::stream(&self.key[32..], seq, 0)?;
        cipher.apply_keystream(&mut plain);
        Ok(plain)
    }

    fn open(
        &self,
        seq: u32,
        encrypted_length: [u8; 4],
        encrypted_body: &[u8],
        tag: &[u8],
    ) -> MockResult<Vec<u8>> {
        let poly_key = self.poly_key(seq)?;
        let mut message = Vec::with_capacity(4 + encrypted_body.len());
        message.extend_from_slice(&encrypted_length);
        message.extend_from_slice(encrypted_body);
        let expected = Poly1305::new(&poly_key.into()).compute_unpadded(&message);
        if expected.as_slice() != tag {
            return Err("mock chacha tag mismatch".to_string());
        }
        let mut body = encrypted_body.to_vec();
        let mut cipher = Self::stream(&self.key[..32], seq, 1)?;
        cipher.apply_keystream(&mut body);
        Ok(body)
    }
}

#[allow(clippy::large_enum_variant)]
enum MockCipher {
    Aes128Ctr(Aes128Ctr),
    Aes192Ctr(Aes192Ctr),
    Aes256Ctr(Aes256Ctr),
    Gcm(MockGcm),
    ChaCha(MockChacha),
}

impl MockCipher {
    fn key_iv_len(name: &str) -> MockResult<(usize, usize)> {
        match name {
            "aes128-ctr" => Ok((16, 16)),
            "aes192-ctr" => Ok((24, 16)),
            "aes256-ctr" => Ok((32, 16)),
            "aes128-gcm@openssh.com" => Ok((16, 12)),
            "aes256-gcm@openssh.com" => Ok((32, 12)),
            "chacha20-poly1305@openssh.com" => Ok((64, 0)),
            other => Err(format!("unsupported mock cipher {other}")),
        }
    }

    fn new(name: &str, key: &[u8], iv: &[u8]) -> MockResult<Self> {
        match name {
            "aes128-ctr" => Aes128Ctr::new_from_slices(key, iv)
                .map(Self::Aes128Ctr)
                .map_err(|_| "bad aes128-ctr key/iv".to_string()),
            "aes192-ctr" => Aes192Ctr::new_from_slices(key, iv)
                .map(Self::Aes192Ctr)
                .map_err(|_| "bad aes192-ctr key/iv".to_string()),
            "aes256-ctr" => Aes256Ctr::new_from_slices(key, iv)
                .map(Self::Aes256Ctr)
                .map_err(|_| "bad aes256-ctr key/iv".to_string()),
            "aes128-gcm@openssh.com" | "aes256-gcm@openssh.com" => {
                Ok(Self::Gcm(MockGcm::new(name, key, iv)?))
            }
            "chacha20-poly1305@openssh.com" => Ok(Self::ChaCha(MockChacha::new(key)?)),
            other => Err(format!("unsupported mock cipher {other}")),
        }
    }

    fn apply_stream(&mut self, buf: &mut [u8]) -> MockResult<()> {
        match self {
            Self::Aes128Ctr(cipher) => {
                cipher.apply_keystream(buf);
                Ok(())
            }
            Self::Aes192Ctr(cipher) => {
                cipher.apply_keystream(buf);
                Ok(())
            }
            Self::Aes256Ctr(cipher) => {
                cipher.apply_keystream(buf);
                Ok(())
            }
            Self::Gcm(_) | Self::ChaCha(_) => Err("stream op on AEAD cipher".to_string()),
        }
    }

    fn is_aead(&self) -> bool {
        matches!(self, Self::Gcm(_) | Self::ChaCha(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MockMacKind {
    Sha256,
    Sha512,
    Sha256Etm,
    Sha512Etm,
}

impl MockMacKind {
    fn from_name(name: &str) -> MockResult<Self> {
        match name {
            "hmac-sha2-256" => Ok(Self::Sha256),
            "hmac-sha2-512" => Ok(Self::Sha512),
            "hmac-sha2-256-etm@openssh.com" => Ok(Self::Sha256Etm),
            "hmac-sha2-512-etm@openssh.com" => Ok(Self::Sha512Etm),
            other => Err(format!("unsupported mock MAC {other}")),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha256Etm => 32,
            Self::Sha512 | Self::Sha512Etm => 64,
        }
    }

    fn mac_len(self) -> usize {
        self.key_len()
    }

    fn is_etm(self) -> bool {
        matches!(self, Self::Sha256Etm | Self::Sha512Etm)
    }
}

#[derive(Clone)]
struct MockMac {
    kind: MockMacKind,
    key: Vec<u8>,
}

fn mock_mac(key: &[u8], kind: MockMacKind, seq: u32, packet: &[u8]) -> MockResult<Vec<u8>> {
    match kind {
        MockMacKind::Sha256 | MockMacKind::Sha256Etm => {
            let mut mac =
                <HmacSha256 as Mac>::new_from_slice(key).map_err(|_| "bad HMAC key".to_string())?;
            mac.update(&seq.to_be_bytes());
            mac.update(packet);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        MockMacKind::Sha512 | MockMacKind::Sha512Etm => {
            let mut mac =
                <HmacSha512 as Mac>::new_from_slice(key).map_err(|_| "bad HMAC key".to_string())?;
            mac.update(&seq.to_be_bytes());
            mac.update(packet);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MockCompressionKind {
    Zlib,
    ZlibOpenSsh,
}

fn mock_compression_kind(name: &str) -> MockResult<Option<MockCompressionKind>> {
    match name {
        "none" => Ok(None),
        "zlib" => Ok(Some(MockCompressionKind::Zlib)),
        "zlib@openssh.com" => Ok(Some(MockCompressionKind::ZlibOpenSsh)),
        other => Err(format!("unsupported mock compression {other}")),
    }
}

struct MockCompress {
    inner: Compress,
}

impl MockCompress {
    fn new() -> Self {
        Self {
            inner: Compress::new(Compression::default(), true),
        }
    }

    fn compress(&mut self, input: &[u8]) -> MockResult<Vec<u8>> {
        let mut out = Vec::with_capacity(input.len() + 64);
        let mut consumed = 0usize;
        loop {
            if out.capacity() - out.len() < 1024 {
                out.reserve(out.capacity().max(16 * 1024));
            }
            let start = out.len();
            let spare = out.capacity() - start;
            out.resize(out.capacity(), 0);
            let before_in = self.inner.total_in();
            let before_out = self.inner.total_out();
            let status = self
                .inner
                .compress(&input[consumed..], &mut out, FlushCompress::Sync)
                .map_err(|error| format!("mock compress: {error}"))?;
            let used = (self.inner.total_in() - before_in) as usize;
            let produced = (self.inner.total_out() - before_out) as usize;
            out.truncate(start + produced);
            consumed += used;
            if status == Status::StreamEnd {
                return Ok(out);
            }
            if consumed == input.len() && produced < spare {
                return Ok(out);
            }
            if used == 0 && produced == 0 {
                return Err("mock compressor made no progress".to_string());
            }
        }
    }
}

struct MockDecompress {
    inner: Decompress,
}

impl MockDecompress {
    fn new() -> Self {
        Self {
            inner: Decompress::new(true),
        }
    }

    fn decompress(&mut self, input: &[u8]) -> MockResult<Vec<u8>> {
        let mut out = Vec::new();
        let mut consumed = 0usize;
        let mut scratch = vec![0u8; 16 * 1024];
        loop {
            let before_in = self.inner.total_in();
            let before_out = self.inner.total_out();
            let status = self
                .inner
                .decompress(&input[consumed..], &mut scratch, FlushDecompress::Sync)
                .map_err(|error| format!("mock decompress: {error}"))?;
            let used = (self.inner.total_in() - before_in) as usize;
            let produced = (self.inner.total_out() - before_out) as usize;
            consumed += used;
            if out.len().saturating_add(produced) > MAX_PACKET {
                return Err("decompressed mock packet too large".to_string());
            }
            out.extend_from_slice(&scratch[..produced]);
            if status == Status::StreamEnd {
                return Ok(out);
            }
            if consumed == input.len() && produced < scratch.len() {
                return Ok(out);
            }
            if used == 0 && produced == 0 {
                return Err("mock decompressor made no progress".to_string());
            }
        }
    }
}

struct ServerCodec {
    send_seq: u32,
    recv_seq: u32,
    out_cipher: Option<MockCipher>,
    in_cipher: Option<MockCipher>,
    out_mac: Option<MockMac>,
    in_mac: Option<MockMac>,
    out_compressor: Option<MockCompress>,
    in_decompressor: Option<MockDecompress>,
    pending_out_compression: Option<MockCompressionKind>,
    pending_in_compression: Option<MockCompressionKind>,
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
            out_compressor: None,
            in_decompressor: None,
            pending_out_compression: None,
            pending_in_compression: None,
        }
    }

    fn install_out_compression(&mut self, kind: Option<MockCompressionKind>) {
        match kind {
            None => {}
            Some(MockCompressionKind::Zlib) => {
                self.out_compressor = Some(MockCompress::new());
            }
            Some(MockCompressionKind::ZlibOpenSsh) => {
                self.pending_out_compression = Some(MockCompressionKind::ZlibOpenSsh);
            }
        }
    }

    fn install_in_compression(&mut self, kind: Option<MockCompressionKind>) {
        match kind {
            None => {}
            Some(MockCompressionKind::Zlib) => {
                self.in_decompressor = Some(MockDecompress::new());
            }
            Some(MockCompressionKind::ZlibOpenSsh) => {
                self.pending_in_compression = Some(MockCompressionKind::ZlibOpenSsh);
            }
        }
    }

    fn activate_delayed_compression(&mut self) {
        if self.pending_out_compression.take().is_some() {
            self.out_compressor = Some(MockCompress::new());
        }
        if self.pending_in_compression.take().is_some() {
            self.in_decompressor = Some(MockDecompress::new());
        }
    }

    fn write_packet(&mut self, stream: &mut TcpStream, payload: &[u8]) -> MockResult<()> {
        write_mock_packet(
            &mut self.send_seq,
            &mut self.out_cipher,
            self.out_mac.as_ref(),
            self.out_compressor.as_mut(),
            stream,
            payload,
        )
    }

    fn read_packet(&mut self, stream: &mut TcpStream) -> MockResult<Vec<u8>> {
        let seq = self.recv_seq;
        let etm = self.in_mac.as_ref().is_some_and(|mac| mac.kind.is_etm())
            && self.in_cipher.as_ref().is_some_and(|c| !c.is_aead());
        let mut len_bytes = [0u8; 4];
        stream
            .read_exact(&mut len_bytes)
            .map_err(|error| error.to_string())?;
        let mut length_plain = len_bytes;
        match self.in_cipher.as_mut() {
            Some(MockCipher::Gcm(_)) | None => {}
            Some(MockCipher::ChaCha(chacha)) => {
                length_plain = chacha.decrypt_length(seq, len_bytes)?;
            }
            Some(cipher) => {
                if !etm {
                    cipher.apply_stream(&mut length_plain)?;
                }
            }
        }
        let packet_len = u32::from_be_bytes(length_plain) as usize;
        if !(5..=MAX_PACKET).contains(&packet_len) {
            return Err(format!("bad packet length {packet_len}"));
        }
        let mac = self.in_mac.clone();
        let body = match self.in_cipher.as_mut() {
            None => {
                let mut body = vec![0u8; packet_len];
                stream
                    .read_exact(&mut body)
                    .map_err(|error| error.to_string())?;
                body
            }
            Some(MockCipher::Gcm(gcm)) => {
                let mut ciphertext = vec![0u8; packet_len + 16];
                stream
                    .read_exact(&mut ciphertext)
                    .map_err(|error| error.to_string())?;
                gcm.open(&len_bytes, &ciphertext)?
            }
            Some(MockCipher::ChaCha(chacha)) => {
                let mut packet = vec![0u8; packet_len + 16];
                stream
                    .read_exact(&mut packet)
                    .map_err(|error| error.to_string())?;
                let tag = packet.split_off(packet_len);
                chacha.open(seq, len_bytes, &packet, &tag)?
            }
            Some(cipher) => {
                let mac = mac.ok_or("missing in mac")?;
                if mac.kind.is_etm() {
                    let mut ciphertext = vec![0u8; packet_len];
                    stream
                        .read_exact(&mut ciphertext)
                        .map_err(|error| error.to_string())?;
                    let mut mac_bytes = vec![0u8; mac.kind.mac_len()];
                    stream
                        .read_exact(&mut mac_bytes)
                        .map_err(|error| error.to_string())?;
                    let mut input = Vec::with_capacity(4 + packet_len);
                    input.extend_from_slice(&len_bytes);
                    input.extend_from_slice(&ciphertext);
                    let expected = mock_mac(&mac.key, mac.kind, seq, &input)?;
                    if expected != mac_bytes {
                        return Err("mock MAC mismatch".to_string());
                    }
                    cipher.apply_stream(&mut ciphertext)?;
                    ciphertext
                } else {
                    let mut body = vec![0u8; packet_len];
                    stream
                        .read_exact(&mut body)
                        .map_err(|error| error.to_string())?;
                    cipher.apply_stream(&mut body)?;
                    let mut mac_bytes = vec![0u8; mac.kind.mac_len()];
                    stream
                        .read_exact(&mut mac_bytes)
                        .map_err(|error| error.to_string())?;
                    let mut plain = Vec::with_capacity(4 + packet_len);
                    plain.extend_from_slice(&length_plain);
                    plain.extend_from_slice(&body);
                    let expected = mock_mac(&mac.key, mac.kind, seq, &plain)?;
                    if expected != mac_bytes {
                        return Err("mock MAC mismatch".to_string());
                    }
                    body
                }
            }
        };
        self.recv_seq = self.recv_seq.wrapping_add(1);
        let padding = body[0] as usize;
        if padding < 4 || padding + 1 > packet_len {
            return Err("bad padding".to_string());
        }
        let payload = body[1..1 + packet_len - padding - 1].to_vec();
        match self.in_decompressor.as_mut() {
            Some(decompressor) => decompressor.decompress(&payload),
            None => Ok(payload),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn write_mock_packet(
    send_seq: &mut u32,
    out_cipher: &mut Option<MockCipher>,
    out_mac: Option<&MockMac>,
    out_compressor: Option<&mut MockCompress>,
    stream: &mut TcpStream,
    payload: &[u8],
) -> MockResult<()> {
    let compressed = match out_compressor {
        Some(compressor) => Some(compressor.compress(payload)?),
        None => None,
    };
    let payload = compressed.as_deref().unwrap_or(payload);
    let etm = out_mac.is_some_and(|mac| mac.kind.is_etm());
    let padding = match out_cipher {
        Some(MockCipher::Gcm(_)) => {
            let mut padding = 16 - ((1 + payload.len()) % 16);
            if padding < 4 {
                padding += 16;
            }
            padding
        }
        Some(MockCipher::ChaCha(_)) | None => {
            let mut padding = 8 - ((4 + 1 + payload.len()) % 8);
            if padding < 4 {
                padding += 8;
            }
            padding
        }
        Some(_) if etm => {
            let mut padding = 16 - ((1 + payload.len()) % 16);
            if padding < 4 {
                padding += 16;
            }
            padding
        }
        Some(_) => {
            let mut padding = 16 - ((4 + 1 + payload.len()) % 16);
            if padding < 4 {
                padding += 16;
            }
            padding
        }
    };
    let packet_len = 1 + payload.len() + padding;
    let length_bytes = u32::try_from(packet_len).map_err(|_| "len")?.to_be_bytes();
    let mut body = Vec::with_capacity(packet_len);
    body.push(u8::try_from(padding).map_err(|_| "pad")?);
    body.extend_from_slice(payload);
    for index in 0..padding {
        body.push(u8::try_from(index + 1).unwrap_or(0));
    }
    let seq = *send_seq;
    let buf = match out_cipher.as_mut() {
        None => {
            let mut frame = Vec::with_capacity(4 + packet_len);
            frame.extend_from_slice(&length_bytes);
            frame.extend_from_slice(&body);
            frame
        }
        Some(MockCipher::Gcm(gcm)) => {
            let ciphertext = gcm.seal(&length_bytes, &body)?;
            let mut frame = Vec::with_capacity(4 + ciphertext.len());
            frame.extend_from_slice(&length_bytes);
            frame.extend_from_slice(&ciphertext);
            frame
        }
        Some(MockCipher::ChaCha(chacha)) => chacha.seal(seq, length_bytes, &body)?,
        Some(cipher) => {
            let mac = out_mac.ok_or("missing out mac")?;
            if mac.kind.is_etm() {
                let mut ciphertext = body;
                cipher.apply_stream(&mut ciphertext)?;
                let mut input = Vec::with_capacity(4 + packet_len);
                input.extend_from_slice(&length_bytes);
                input.extend_from_slice(&ciphertext);
                let tag = mock_mac(&mac.key, mac.kind, seq, &input)?;
                let mut frame = Vec::with_capacity(4 + packet_len + tag.len());
                frame.extend_from_slice(&length_bytes);
                frame.extend_from_slice(&ciphertext);
                frame.extend_from_slice(&tag);
                frame
            } else {
                let mut plain = Vec::with_capacity(4 + packet_len);
                plain.extend_from_slice(&length_bytes);
                plain.extend_from_slice(&body);
                let tag = mock_mac(&mac.key, mac.kind, seq, &plain)?;
                cipher.apply_stream(&mut plain)?;
                plain.extend_from_slice(&tag);
                plain
            }
        }
    };
    *send_seq = send_seq.wrapping_add(1);
    stream.write_all(&buf).map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())
}

struct TunnelSender {
    send_seq: u32,
    out_cipher: Option<MockCipher>,
    out_mac: Option<MockMac>,
    out_compressor: Option<MockCompress>,
    stream: TcpStream,
    client_channel: u32,
    peer_window: u32,
    peer_max_packet: u32,
}

impl TunnelSender {
    fn send_packet(&mut self, payload: &[u8]) -> MockResult<()> {
        write_mock_packet(
            &mut self.send_seq,
            &mut self.out_cipher,
            self.out_mac.as_ref(),
            self.out_compressor.as_mut(),
            &mut self.stream,
            payload,
        )
    }
}

fn tunnel_channel_write(sender: &Arc<Mutex<TunnelSender>>, mut data: &[u8]) -> MockResult<()> {
    while !data.is_empty() {
        let chunk = {
            let mut guard = sender.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.peer_window == 0 {
                drop(guard);
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            let max_packet = usize::try_from(guard.peer_max_packet)
                .unwrap_or(usize::MAX)
                .saturating_sub(64)
                .clamp(1024, 16 * 1024);
            let chunk_len = data
                .len()
                .min(max_packet)
                .min(usize::try_from(guard.peer_window).unwrap_or(usize::MAX));
            if chunk_len == 0 {
                return Err("peer window too small".to_string());
            }
            let mut writer = Writer::new();
            writer.u8(MSG_CHANNEL_DATA);
            writer.u32(guard.client_channel);
            writer.string(&data[..chunk_len]);
            guard.send_packet(&writer.0)?;
            guard.peer_window -= u32::try_from(chunk_len).unwrap_or(u32::MAX);
            chunk_len
        };
        data = &data[chunk..];
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MockKexHash {
    Sha256,
    Sha384,
}

impl MockKexHash {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
        }
    }

    fn derive(self, k_mpint: &[u8], hash: &[u8], letter: u8, sid: &[u8], needed: usize) -> Vec<u8> {
        match self {
            Self::Sha256 => mock_derive::<Sha256>(k_mpint, hash, letter, sid, needed),
            Self::Sha384 => mock_derive::<Sha384>(k_mpint, hash, letter, sid, needed),
        }
    }
}

fn mock_p256_secret() -> MockResult<p256::SecretKey> {
    let mut bytes = [0u8; 32];
    for _ in 0..16 {
        getrandom::getrandom(&mut bytes).map_err(|error| error.to_string())?;
        if let Ok(secret) = p256::SecretKey::from_slice(&bytes) {
            return Ok(secret);
        }
    }
    Err("failed to generate mock P-256 secret".to_string())
}

fn mock_p384_secret() -> MockResult<p384::SecretKey> {
    let mut bytes = [0u8; 48];
    for _ in 0..16 {
        getrandom::getrandom(&mut bytes).map_err(|error| error.to_string())?;
        if let Ok(secret) = p384::SecretKey::from_slice(&bytes) {
            return Ok(secret);
        }
    }
    Err("failed to generate mock P-384 secret".to_string())
}

fn mock_derive<D: Digest>(
    k_mpint: &[u8],
    hash: &[u8],
    letter: u8,
    sid: &[u8],
    needed: usize,
) -> Vec<u8> {
    let mut first = D::new();
    first.update(k_mpint);
    first.update(hash);
    first.update([letter]);
    first.update(sid);
    let mut material = first.finalize().to_vec();
    while material.len() < needed {
        let mut next = D::new();
        next.update(k_mpint);
        next.update(hash);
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
    hash: MockKexHash,
    version_client: &str,
    version_server: &str,
    kexinit_client: &[u8],
    kexinit_server: &[u8],
    host_key_blob: &[u8],
    q_client: &[u8],
    q_server: &[u8],
    shared: &[u8],
) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.string(version_client.as_bytes());
    writer.string(version_server.as_bytes());
    writer.string(kexinit_client);
    writer.string(kexinit_server);
    writer.string(host_key_blob);
    writer.string(q_client);
    writer.string(q_server);
    writer.mpint(shared);
    hash.digest(&writer.0)
}

struct ServerKeys {
    iv_c2s: Vec<u8>,
    iv_s2c: Vec<u8>,
    key_c2s: Vec<u8>,
    key_s2c: Vec<u8>,
    mac_c2s: Vec<u8>,
    mac_s2c: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn derive_server_keys(
    hash_alg: MockKexHash,
    hash: &[u8],
    sid: &[u8],
    shared: &[u8],
    c2s_len: (usize, usize),
    s2c_len: (usize, usize),
    mac_c2s_kind: MockMacKind,
    mac_s2c_kind: MockMacKind,
) -> ServerKeys {
    let k = k_mpint(shared);
    let derive = |letter: u8, len: usize| hash_alg.derive(&k, hash, letter, sid, len);
    ServerKeys {
        iv_c2s: derive(b'A', c2s_len.1),
        iv_s2c: derive(b'B', s2c_len.1),
        key_c2s: derive(b'C', c2s_len.0),
        key_s2c: derive(b'D', s2c_len.0),
        mac_c2s: derive(b'E', mac_c2s_kind.key_len()),
        mac_s2c: derive(b'F', mac_s2c_kind.key_len()),
    }
}

fn build_server_kexinit(
    kex: &[String],
    host_key_algorithms: &[String],
    ciphers: &[String],
    macs: &[String],
    compression: &[String],
) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.u8(MSG_KEXINIT);
    writer.bytes(&[0x11; 16]);
    writer.name(&kex.join(","));
    writer.name(&host_key_algorithms.join(","));
    writer.name(&ciphers.join(","));
    writer.name(&ciphers.join(","));
    writer.name(&macs.join(","));
    writer.name(&macs.join(","));
    writer.name(&compression.join(","));
    writer.name(&compression.join(","));
    writer.name("");
    writer.name("");
    writer.bool(false);
    writer.u32(0);
    writer.0
}

fn mpint_positive(raw: &[u8]) -> MockResult<Vec<u8>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw[0] & 0x80 != 0 {
        return Err("negative mpint".to_string());
    }
    let start = raw.iter().position(|byte| *byte != 0).unwrap_or(raw.len());
    Ok(raw[start..].to_vec())
}

fn uint_from_mpint(raw: &[u8]) -> MockResult<BoxedUint> {
    let positive = mpint_positive(raw)?;
    if positive.is_empty() {
        return Err("zero mpint".to_string());
    }
    let bits = u32::try_from(positive.len().saturating_mul(8))
        .map_err(|_| "mpint too large".to_string())?;
    BoxedUint::from_be_slice(&positive, bits).map_err(|_| "bad mpint".to_string())
}

fn read_mpint_fixed(reader: &mut Reader<'_>, width: usize) -> MockResult<Vec<u8>> {
    let raw = reader.string()?;
    let positive = mpint_positive(raw)?;
    if positive.len() > width {
        return Err("mpint exceeds field width".to_string());
    }
    let mut out = vec![0u8; width];
    out[width - positive.len()..].copy_from_slice(&positive);
    Ok(out)
}

fn sign_host_key(
    material: &MockHostKeyMaterial,
    algorithm: &str,
    hash: &[u8],
) -> MockResult<Vec<u8>> {
    // Certificate host key algorithms sign with the certified key's
    // plain signature algorithm.
    let algorithm = algorithm
        .strip_suffix("-cert-v01@openssh.com")
        .unwrap_or(algorithm);
    let mut writer = Writer::new();
    match material {
        MockHostKeyMaterial::Ed25519(signing) => {
            if algorithm != "ssh-ed25519" {
                return Err(format!("ed25519 host key cannot sign {algorithm}"));
            }
            let signature: Signature = signing.sign(hash);
            writer.name("ssh-ed25519");
            writer.string(&signature.to_bytes());
        }
        MockHostKeyMaterial::EcdsaP256(signing) => {
            if algorithm != "ecdsa-sha2-nistp256" {
                return Err(format!("P-256 host key cannot sign {algorithm}"));
            }
            let signature: p256::ecdsa::Signature = signing.sign(hash);
            let raw = signature.to_bytes();
            let (r, s) = raw.split_at(32);
            let mut inner = Writer::new();
            inner.mpint(r);
            inner.mpint(s);
            writer.name(algorithm);
            writer.string(&inner.0);
        }
        MockHostKeyMaterial::EcdsaP384(signing) => {
            if algorithm != "ecdsa-sha2-nistp384" {
                return Err(format!("P-384 host key cannot sign {algorithm}"));
            }
            let signature: p384::ecdsa::Signature = signing.sign(hash);
            let raw = signature.to_bytes();
            let (r, s) = raw.split_at(48);
            let mut inner = Writer::new();
            inner.mpint(r);
            inner.mpint(s);
            writer.name(algorithm);
            writer.string(&inner.0);
        }
        MockHostKeyMaterial::Rsa(key) => {
            let signature = match algorithm {
                "rsa-sha2-256" => key.pkcs1v15_sign::<RsaSha256>(hash),
                "rsa-sha2-512" => key.pkcs1v15_sign::<RsaSha512>(hash),
                other => return Err(format!("RSA host key cannot sign {other}")),
            }
            .map_err(|_| "mock RSA signing failed".to_string())?;
            writer.name(algorithm);
            writer.string(&signature);
        }
    }
    Ok(writer.0)
}

enum MockPublicKey {
    Ed25519(VerifyingKey),
    EcdsaP256(P256VerifyingKey),
    EcdsaP384(P384VerifyingKey),
    Rsa(rsa::PublicKey),
}

fn parse_mock_public_key(blob: &[u8]) -> MockResult<MockPublicKey> {
    let mut reader = Reader::new(blob);
    let key_type = reader.name()?.to_string();
    let key = match key_type.as_str() {
        "ssh-ed25519" => {
            let key = reader.string()?;
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| "ed25519 key length".to_string())?;
            MockPublicKey::Ed25519(
                VerifyingKey::from_bytes(&key).map_err(|_| "invalid ed25519 key".to_string())?,
            )
        }
        "ecdsa-sha2-nistp256" => {
            let curve = reader.name()?;
            if curve != "nistp256" {
                return Err("wrong P-256 curve".to_string());
            }
            let point = reader.string()?;
            MockPublicKey::EcdsaP256(
                P256VerifyingKey::from_sec1_bytes(point)
                    .map_err(|_| "invalid P-256 key".to_string())?,
            )
        }
        "ecdsa-sha2-nistp384" => {
            let curve = reader.name()?;
            if curve != "nistp384" {
                return Err("wrong P-384 curve".to_string());
            }
            let point = reader.string()?;
            MockPublicKey::EcdsaP384(
                P384VerifyingKey::from_sec1_bytes(point)
                    .map_err(|_| "invalid P-384 key".to_string())?,
            )
        }
        "ssh-rsa" => {
            let e_raw = reader.string()?;
            let n_raw = reader.string()?;
            let e = uint_from_mpint(e_raw)?;
            let n = uint_from_mpint(n_raw)?;
            MockPublicKey::Rsa(
                rsa::PublicKey::new(n, e).map_err(|_| "invalid RSA key".to_string())?,
            )
        }
        other => return Err(format!("unsupported mock public key type {other}")),
    };
    if !reader.rest().is_empty() {
        return Err("trailing public key bytes".to_string());
    }
    Ok(key)
}

fn verify_mock_signature(
    key: &MockPublicKey,
    algorithm: &str,
    signed: &[u8],
    signature_blob: &[u8],
) -> MockResult<()> {
    let mut reader = Reader::new(signature_blob);
    let sig_type = reader.name()?.to_string();
    let signature = reader.string()?;
    if sig_type != algorithm {
        return Err(format!("signature type {sig_type} != {algorithm}"));
    }
    match key {
        MockPublicKey::Ed25519(verifying) => {
            if algorithm != "ssh-ed25519" {
                return Err("ed25519 algorithm mismatch".to_string());
            }
            let bytes: [u8; 64] = signature
                .try_into()
                .map_err(|_| "ed25519 signature length".to_string())?;
            let signature = Signature::from_bytes(&bytes);
            verifying
                .verify_strict(signed, &signature)
                .map_err(|_| "bad ed25519 signature".to_string())
        }
        MockPublicKey::EcdsaP256(verifying) => {
            if algorithm != "ecdsa-sha2-nistp256" {
                return Err("P-256 algorithm mismatch".to_string());
            }
            let mut sig_reader = Reader::new(signature);
            let r = read_mpint_fixed(&mut sig_reader, 32)?;
            let s = read_mpint_fixed(&mut sig_reader, 32)?;
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(&r);
            combined.extend_from_slice(&s);
            let signature = p256::ecdsa::Signature::from_slice(&combined)
                .map_err(|_| "bad P-256 signature encoding".to_string())?;
            verifying
                .verify(signed, &signature)
                .map_err(|_| "bad P-256 signature".to_string())
        }
        MockPublicKey::EcdsaP384(verifying) => {
            if algorithm != "ecdsa-sha2-nistp384" {
                return Err("P-384 algorithm mismatch".to_string());
            }
            let mut sig_reader = Reader::new(signature);
            let r = read_mpint_fixed(&mut sig_reader, 48)?;
            let s = read_mpint_fixed(&mut sig_reader, 48)?;
            let mut combined = Vec::with_capacity(96);
            combined.extend_from_slice(&r);
            combined.extend_from_slice(&s);
            let signature = p384::ecdsa::Signature::from_slice(&combined)
                .map_err(|_| "bad P-384 signature encoding".to_string())?;
            verifying
                .verify(signed, &signature)
                .map_err(|_| "bad P-384 signature".to_string())
        }
        MockPublicKey::Rsa(public) => {
            let result = match algorithm {
                "rsa-sha2-256" => public.pkcs1v15_verify::<RsaSha256>(signed, signature),
                "rsa-sha2-512" => public.pkcs1v15_verify::<RsaSha512>(signed, signature),
                other => return Err(format!("unsupported RSA signature algorithm {other}")),
            };
            result.map_err(|_| "bad RSA signature".to_string())
        }
    }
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
    config: MockSftpConfig,
    kbdint_challenge_sent: bool,
    session_id: Vec<u8>,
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
        let mut methods = vec!["publickey"];
        if self.config.password_auth_enabled && self.config.password.is_some() {
            methods.push("password");
        }
        if self.config.keyboard_interactive {
            methods.push("keyboard-interactive");
        }
        let mut writer = Writer::new();
        writer.u8(MSG_USERAUTH_FAILURE);
        writer.name(&methods.join(","));
        writer.bool(false);
        self.send_packet(&writer.0)
    }

    fn send_auth_success(&mut self) -> MockResult<()> {
        self.send_packet(&[MSG_USERAUTH_SUCCESS])?;
        self.codec.activate_delayed_compression();
        Ok(())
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

    fn extended_body(&mut self, id: u32, body: &[u8], root: &Path) -> MockResult<()> {
        let mut reader = Reader::new(body);
        let request = reader.name()?.to_string();
        if !self.config.sftp_extensions {
            return self.send_status(id, 8, "unsupported extension");
        }
        match request.as_str() {
            "posix-rename@openssh.com" => {
                let old = reader.name()?.to_string();
                let new = reader.name()?.to_string();
                let old_local = resolve_remote(root, &old)?;
                let new_local = resolve_remote(root, &new)?;
                match std::fs::rename(&old_local, &new_local) {
                    Ok(()) => self.send_status(id, 0, "ok"),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        self.send_status(id, 2, "no such file")
                    }
                    Err(error) => self.send_status(id, 4, &io_error(error)),
                }
            }
            "fsync@openssh.com" => {
                let handle = reader.string()?.to_vec();
                let outcome = match self.handles.get_mut(&handle) {
                    Some(MockHandle::File(file)) => {
                        file.sync_all().map_err(|error| (4, io_error(error)))
                    }
                    _ => Err((2, "bad handle".to_string())),
                };
                match outcome {
                    Ok(()) => self.send_status(id, 0, "ok"),
                    Err((code, message)) => self.send_status(id, code, &message),
                }
            }
            _ => self.send_status(id, 8, "unsupported extension"),
        }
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
            FXP_EXTENDED => "EXTENDED",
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
            FXP_EXTENDED => self.extended_body(id, rest, &root),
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
                if self.config.sftp_extensions {
                    writer.name("posix-rename@openssh.com");
                    writer.name("1");
                    writer.name("fsync@openssh.com");
                    writer.name("1");
                }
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

impl MockConn {
    #[allow(clippy::too_many_lines)]
    fn direct_tcpip_loop(&mut self, stream: &mut TcpStream, target: TcpStream) -> MockResult<()> {
        let write_stream = try_clone_stream(&self.stream)?;
        let sender = Arc::new(Mutex::new(TunnelSender {
            send_seq: self.codec.send_seq,
            out_cipher: self.codec.out_cipher.take(),
            out_mac: self.codec.out_mac.clone(),
            out_compressor: self.codec.out_compressor.take(),
            stream: write_stream,
            client_channel: self.client_channel,
            peer_window: self.peer_window,
            peer_max_packet: self.peer_max_packet,
        }));
        let mut target_write = target;
        let mut target_read = try_clone_stream(&target_write)?;
        let reader_sender = Arc::clone(&sender);
        let reader = thread::spawn(move || -> MockResult<()> {
            let mut buf = [0u8; 8192];
            loop {
                match target_read.read(&mut buf) {
                    Ok(0) => break,
                    Ok(count) => tunnel_channel_write(&reader_sender, &buf[..count])?,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let mut guard = reader_sender.lock().unwrap_or_else(PoisonError::into_inner);
            let mut eof = Writer::new();
            eof.u8(MSG_CHANNEL_EOF);
            eof.u32(guard.client_channel);
            let _ = guard.send_packet(&eof.0);
            let mut close = Writer::new();
            close.u8(MSG_CHANNEL_CLOSE);
            close.u32(guard.client_channel);
            let _ = guard.send_packet(&close.0);
            Ok(())
        });
        let mut local_window = self.local_window;
        let mut pending_adjust = 0u32;
        let result = loop {
            let payload = match self.codec.read_packet(stream) {
                Ok(payload) => payload,
                Err(error) => break Err(error),
            };
            let Some(kind) = payload.first().copied() else {
                break Err("empty SSH packet".to_string());
            };
            match kind {
                MSG_CHANNEL_DATA => {
                    let mut reader = Reader::new(&payload[1..]);
                    let recipient = reader.u32()?;
                    let data = reader.string()?;
                    if recipient != self.client_channel {
                        break Err("channel data for unknown channel".to_string());
                    }
                    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                    if len > local_window {
                        break Err("client exceeded server window".to_string());
                    }
                    local_window -= len;
                    if let Err(error) = target_write.write_all(data) {
                        break Err(io_error(error));
                    }
                    pending_adjust = pending_adjust.saturating_add(len);
                    if pending_adjust >= WINDOW_ADJUST_THRESHOLD {
                        let amount = pending_adjust;
                        pending_adjust = 0;
                        let mut guard = sender.lock().unwrap_or_else(PoisonError::into_inner);
                        let mut adjust = Writer::new();
                        adjust.u8(MSG_CHANNEL_WINDOW_ADJUST);
                        adjust.u32(guard.client_channel);
                        adjust.u32(amount);
                        if let Err(error) = guard.send_packet(&adjust.0) {
                            break Err(error);
                        }
                        local_window = local_window.saturating_add(amount);
                    }
                }
                MSG_CHANNEL_WINDOW_ADJUST => {
                    let mut reader = Reader::new(&payload[1..]);
                    let _recipient = reader.u32()?;
                    let bytes = reader.u32()?;
                    let mut guard = sender.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.peer_window = guard.peer_window.saturating_add(bytes);
                }
                MSG_CHANNEL_EOF => {
                    let _ = target_write.shutdown(std::net::Shutdown::Write);
                }
                MSG_CHANNEL_CLOSE | MSG_DISCONNECT => break Ok(()),
                MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED | MSG_EXT_INFO => {}
                MSG_CHANNEL_REQUEST => {
                    let mut reader = Reader::new(&payload[1..]);
                    let _recipient = reader.u32()?;
                    let _request = reader.name()?;
                    let want_reply = reader.bool()?;
                    if want_reply {
                        let mut guard = sender.lock().unwrap_or_else(PoisonError::into_inner);
                        let mut reply = Writer::new();
                        reply.u8(MSG_CHANNEL_FAILURE);
                        reply.u32(guard.client_channel);
                        let _ = guard.send_packet(&reply.0);
                    }
                }
                MSG_GLOBAL_REQUEST => {
                    let mut reader = Reader::new(&payload[1..]);
                    let _name = reader.name()?;
                    let want_reply = reader.bool()?;
                    if want_reply {
                        let mut guard = sender.lock().unwrap_or_else(PoisonError::into_inner);
                        let mut reply = Writer::new();
                        reply.u8(MSG_REQUEST_FAILURE);
                        let _ = guard.send_packet(&reply.0);
                    }
                }
                other => break Err(format!("unexpected message {other} during direct-tcpip")),
            }
        };
        let _ = target_write.shutdown(std::net::Shutdown::Both);
        let _ = reader.join();
        result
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

fn run_connection(
    stream: TcpStream,
    state: Arc<Mutex<MockSftpState>>,
    host_info: &MockHostKeyInfo,
) -> MockResult<()> {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(io_error)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(io_error)?;
    let mut stream = stream;
    let config = {
        let mut st = state.lock().unwrap_or_else(PoisonError::into_inner);
        st.connections += 1;
        st.config.clone()
    };
    let mut conn = MockConn {
        stream: try_clone_stream(&stream)?,
        codec: ServerCodec::new(),
        state,
        config,
        kbdint_challenge_sent: false,
        session_id: Vec::new(),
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
    // Client preference wins per RFC 4253: first client name also
    // offered by the server.
    let choose = |client_list: &str, server_list: &[String]| -> Option<String> {
        client_list
            .split(',')
            .find(|name| server_list.iter().any(|offered| offered == name))
            .map(str::to_string)
    };
    let server_host_key_algorithms = conn.config.resolved_host_key_algorithms();
    let server_kex = conn.config.kex.clone();
    let server_ciphers = conn.config.ciphers.clone();
    let server_macs = conn.config.macs.clone();
    let server_compression = conn.config.compression.clone();
    let (
        client_kex,
        client_host_key,
        client_cipher_c2s,
        client_cipher_s2c,
        client_mac_c2s,
        client_mac_s2c,
        client_compression_c2s,
        client_compression_s2c,
    ) = {
        let mut reader = Reader::new(&client_kexinit[1..]);
        reader.take(16)?;
        let kex = reader.name()?.to_string();
        let host_key = reader.name()?.to_string();
        let cipher_c2s = reader.name()?.to_string();
        let cipher_s2c = reader.name()?.to_string();
        let mac_c2s = reader.name()?.to_string();
        let mac_s2c = reader.name()?.to_string();
        let compression_c2s = reader.name()?.to_string();
        let compression_s2c = reader.name()?.to_string();
        (
            kex,
            host_key,
            cipher_c2s,
            cipher_s2c,
            mac_c2s,
            mac_s2c,
            compression_c2s,
            compression_s2c,
        )
    };
    let kex_choice =
        choose(&client_kex, &server_kex).ok_or("client does not offer the mock's KEX set")?;
    let hash_alg = match kex_choice.as_str() {
        "curve25519-sha256" | "curve25519-sha256@libssh.org" | "ecdh-sha2-nistp256" => {
            MockKexHash::Sha256
        }
        "ecdh-sha2-nistp384" => MockKexHash::Sha384,
        other => return Err(format!("unsupported mock KEX {other}")),
    };
    {
        let mut st = conn.state_lock();
        *st.negotiated_kex.entry(kex_choice.clone()).or_insert(0) += 1;
    }
    let host_key_algorithm = choose(&client_host_key, &server_host_key_algorithms)
        .ok_or("client does not offer the mock's host key algorithm")?;
    let cipher_c2s = choose(&client_cipher_c2s, &server_ciphers)
        .ok_or("client does not offer the mock's cipher set")?;
    let cipher_s2c = choose(&client_cipher_s2c, &server_ciphers)
        .ok_or("client does not offer the mock's cipher set")?;
    let compression_c2s_name = choose(&client_compression_c2s, &server_compression)
        .ok_or("client does not offer the mock's compression set")?;
    let compression_s2c_name = choose(&client_compression_s2c, &server_compression)
        .ok_or("client does not offer the mock's compression set")?;
    let compression_c2s = mock_compression_kind(&compression_c2s_name)?;
    let compression_s2c = mock_compression_kind(&compression_s2c_name)?;
    {
        let mut st = conn.state_lock();
        *st.negotiated_ciphers.entry(cipher_c2s.clone()).or_insert(0) += 1;
        *st.negotiated_compressions
            .entry(compression_c2s_name.clone())
            .or_insert(0) += 1;
    }
    let c2s_len = MockCipher::key_iv_len(&cipher_c2s)?;
    let s2c_len = MockCipher::key_iv_len(&cipher_s2c)?;
    let aead_c2s = matches!(
        cipher_c2s.as_str(),
        "aes128-gcm@openssh.com" | "aes256-gcm@openssh.com" | "chacha20-poly1305@openssh.com"
    );
    let aead_s2c = matches!(
        cipher_s2c.as_str(),
        "aes128-gcm@openssh.com" | "aes256-gcm@openssh.com" | "chacha20-poly1305@openssh.com"
    );
    let mac_c2s_name = choose(&client_mac_c2s, &server_macs);
    let mac_s2c_name = choose(&client_mac_s2c, &server_macs);
    let mac_c2s_kind = if aead_c2s {
        MockMacKind::Sha256
    } else {
        let name = mac_c2s_name
            .as_deref()
            .ok_or("client does not offer the mock's MAC set")?;
        let kind = MockMacKind::from_name(name)?;
        let mut st = conn.state_lock();
        *st.negotiated_macs.entry(name.to_string()).or_insert(0) += 1;
        kind
    };
    let mac_s2c_kind = if aead_s2c {
        MockMacKind::Sha256
    } else {
        let name = mac_s2c_name
            .as_deref()
            .ok_or("client does not offer the mock's MAC set")?;
        MockMacKind::from_name(name)?
    };
    let server_kexinit = build_server_kexinit(
        &server_kex,
        &server_host_key_algorithms,
        &server_ciphers,
        &server_macs,
        &server_compression,
    );
    conn.codec.write_packet(&mut stream, &server_kexinit)?;

    let init = conn.codec.read_packet(&mut stream)?;
    if init.first() != Some(&MSG_KEX_ECDH_INIT) {
        return Err("expected KEX_ECDH_INIT".to_string());
    }
    let mut reader = Reader::new(&init[1..]);
    let q_client = reader.string()?.to_vec();
    let (q_server, shared) = match kex_choice.as_str() {
        "curve25519-sha256" | "curve25519-sha256@libssh.org" => {
            let q_client: [u8; 32] = q_client
                .as_slice()
                .try_into()
                .map_err(|_| "client key length".to_string())?;
            let secret = EphemeralSecret::random();
            let q_server = PublicKey::from(&secret).to_bytes().to_vec();
            let shared = secret
                .diffie_hellman(&PublicKey::from(q_client))
                .to_bytes()
                .to_vec();
            (q_server, shared)
        }
        "ecdh-sha2-nistp256" => {
            let client_public = p256::PublicKey::from_sec1_bytes(&q_client)
                .map_err(|_| "invalid client P-256 public key".to_string())?;
            let secret = mock_p256_secret()?;
            let q_server = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
            let shared: Vec<u8> = (p256::ProjectivePoint::from(*client_public.as_affine())
                * secret.to_nonzero_scalar().as_ref())
            .to_affine()
            .x()
            .iter()
            .copied()
            .collect();
            (q_server, shared)
        }
        "ecdh-sha2-nistp384" => {
            let client_public = p384::PublicKey::from_sec1_bytes(&q_client)
                .map_err(|_| "invalid client P-384 public key".to_string())?;
            let secret = mock_p384_secret()?;
            let q_server = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
            let shared: Vec<u8> = (p384::ProjectivePoint::from(*client_public.as_affine())
                * secret.to_nonzero_scalar().as_ref())
            .to_affine()
            .x()
            .iter()
            .copied()
            .collect();
            (q_server, shared)
        }
        other => return Err(format!("unsupported mock KEX {other}")),
    };
    let host_blob = host_info.blob.clone();
    let hash = exchange_hash(
        hash_alg,
        &client_version,
        &server_version,
        &client_kexinit,
        &server_kexinit,
        &host_blob,
        &q_client,
        &q_server,
        &shared,
    );
    conn.session_id.clone_from(&hash);
    let sig_blob = sign_host_key(&host_info.material, &host_key_algorithm, &hash)?;
    let mut reply = Writer::new();
    reply.u8(MSG_KEX_ECDH_REPLY);
    reply.string(&host_blob);
    reply.string(&q_server);
    reply.string(&sig_blob);
    conn.codec.write_packet(&mut stream, &reply.0)?;
    conn.codec.write_packet(&mut stream, &[MSG_NEWKEYS])?;

    let client_newkeys = conn.codec.read_packet(&mut stream)?;
    if client_newkeys.first() != Some(&MSG_NEWKEYS) {
        return Err("expected NEWKEYS".to_string());
    }
    let keys = derive_server_keys(
        hash_alg,
        &hash,
        &hash,
        &shared,
        c2s_len,
        s2c_len,
        mac_c2s_kind,
        mac_s2c_kind,
    );
    conn.codec.in_cipher = Some(MockCipher::new(&cipher_c2s, &keys.key_c2s, &keys.iv_c2s)?);
    conn.codec.in_mac = Some(MockMac {
        kind: mac_c2s_kind,
        key: keys.mac_c2s,
    });
    conn.codec.out_cipher = Some(MockCipher::new(&cipher_s2c, &keys.key_s2c, &keys.iv_s2c)?);
    conn.codec.out_mac = Some(MockMac {
        kind: mac_s2c_kind,
        key: keys.mac_s2c,
    });
    conn.codec.install_in_compression(compression_c2s);
    conn.codec.install_out_compression(compression_s2c);

    if let Some(server_sig_algs) = &conn.config.server_sig_algs {
        let mut writer = Writer::new();
        writer.u8(MSG_EXT_INFO);
        writer.u32(1);
        writer.name("server-sig-algs");
        writer.string(server_sig_algs.join(",").as_bytes());
        conn.send_packet(&writer.0)?;
    }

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
            Some(MSG_USERAUTH_INFO_RESPONSE) => {
                if handle_kbdint_response(&mut conn, &payload)? {
                    authenticated = true;
                }
            }
            Some(MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED | MSG_EXT_INFO) => {}
            Some(MSG_DISCONNECT) => return Ok(()),
            Some(other) => return Err(format!("unexpected msg {other} before auth")),
            None => return Err("empty packet".to_string()),
        }
    }

    // Channel open + subsystem request (or direct-tcpip forwarding).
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
                if channel_type == "direct-tcpip" {
                    let dest_host = reader.name()?.to_string();
                    let dest_port = reader.u32()?;
                    let _origin_host = reader.name()?;
                    let _origin_port = reader.u32()?;
                    if !conn.config.direct_tcpip_allowed {
                        let mut failure = Writer::new();
                        failure.u8(MSG_CHANNEL_OPEN_FAILURE);
                        failure.u32(sender);
                        failure.u32(1);
                        failure.name("direct-tcpip disabled");
                        failure.name("");
                        conn.send_packet(&failure.0)?;
                        continue;
                    }
                    if !matches!(dest_host.as_str(), "127.0.0.1" | "localhost" | "::1") {
                        let mut failure = Writer::new();
                        failure.u8(MSG_CHANNEL_OPEN_FAILURE);
                        failure.u32(sender);
                        failure.u32(1);
                        failure.name("mock direct-tcpip only allows loopback destinations");
                        failure.name("");
                        conn.send_packet(&failure.0)?;
                        continue;
                    }
                    let Some(port) = u16::try_from(dest_port).ok().filter(|port| *port != 0) else {
                        let mut failure = Writer::new();
                        failure.u8(MSG_CHANNEL_OPEN_FAILURE);
                        failure.u32(sender);
                        failure.u32(2);
                        failure.name("invalid direct-tcpip port");
                        failure.name("");
                        conn.send_packet(&failure.0)?;
                        continue;
                    };
                    if let Ok(target) = TcpStream::connect((dest_host.as_str(), port)) {
                        let _ = target.set_nodelay(true);
                        let _ = target.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = target.set_write_timeout(Some(Duration::from_secs(10)));
                        conn.client_channel = sender;
                        conn.peer_window = window;
                        conn.peer_max_packet = max_packet;
                        conn.record_op("DIRECT_TCPIP");
                        let mut confirm = Writer::new();
                        confirm.u8(MSG_CHANNEL_OPEN_CONFIRMATION);
                        confirm.u32(sender);
                        confirm.u32(0);
                        confirm.u32(SERVER_WINDOW);
                        confirm.u32(SERVER_MAX_PACKET);
                        conn.send_packet(&confirm.0)?;
                        return conn.direct_tcpip_loop(&mut stream, target);
                    }
                    let mut failure = Writer::new();
                    failure.u8(MSG_CHANNEL_OPEN_FAILURE);
                    failure.u32(sender);
                    failure.u32(2);
                    failure.name("direct-tcpip connect failed");
                    failure.name("");
                    conn.send_packet(&failure.0)?;
                }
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

struct MockAuthKey {
    key: MockPublicKey,
    /// Plain subject public-key blob (same as the blob for plain keys).
    plain_blob: Vec<u8>,
    /// Certificate blob type when the key blob is an OpenSSH user cert.
    cert_alg: Option<String>,
}

fn parse_mock_auth_key(blob: &[u8]) -> MockResult<MockAuthKey> {
    let mut reader = Reader::new(blob);
    let key_type = reader.name()?.to_string();
    if !key_type.ends_with("-cert-v01@openssh.com") {
        let key = parse_mock_public_key(blob)?;
        return Ok(MockAuthKey {
            key,
            plain_blob: blob.to_vec(),
            cert_alg: None,
        });
    }
    let plain_type = match key_type.as_str() {
        "ssh-ed25519-cert-v01@openssh.com" => "ssh-ed25519",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com" => "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com" => "ecdsa-sha2-nistp384",
        "ssh-rsa-cert-v01@openssh.com" => "ssh-rsa",
        other => return Err(format!("unsupported mock certificate type {other}")),
    };
    let _nonce = reader.string()?;
    let mut plain = Writer::new();
    plain.name(plain_type);
    match plain_type {
        "ssh-ed25519" => {
            let public = reader.string()?;
            plain.string(public);
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" => {
            let curve = reader.name()?.to_string();
            let point = reader.string()?;
            plain.name(&curve);
            plain.string(point);
        }
        "ssh-rsa" => {
            let exponent = reader.string()?;
            let modulus = reader.string()?;
            plain.string(exponent);
            plain.string(modulus);
        }
        _ => return Err("unsupported mock certificate key type".to_string()),
    }
    let _serial = reader.u64()?;
    let cert_type = reader.u32()?;
    if cert_type != 1 {
        return Err("mock server only accepts user certificates".to_string());
    }
    let _key_id = reader.string()?;
    let _principals = reader.string()?;
    let _valid_after = reader.u64()?;
    let _valid_before = reader.u64()?;
    let _critical = reader.string()?;
    let _extensions = reader.string()?;
    let _reserved = reader.string()?;
    let _signature_key = reader.string()?;
    let _signature = reader.string()?;
    let key = parse_mock_public_key(&plain.0)?;
    Ok(MockAuthKey {
        key,
        plain_blob: plain.0,
        cert_alg: Some(key_type),
    })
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
            let ok = conn.config.password_auth_enabled
                && conn
                    .config
                    .password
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
            let Ok(parsed) = parse_mock_auth_key(&key_blob) else {
                conn.send_auth_failure()?;
                return Ok(false);
            };
            let authorized = conn
                .config
                .authorized_blobs
                .iter()
                .any(|blob| blob == &key_blob || blob == &parsed.plain_blob);
            let (compatible, signature_algorithm) = match (&parsed.key, parsed.cert_alg.as_deref())
            {
                (MockPublicKey::Ed25519(_), None) => {
                    (algorithm == "ssh-ed25519", algorithm.clone())
                }
                (MockPublicKey::EcdsaP256(_), None) => {
                    (algorithm == "ecdsa-sha2-nistp256", algorithm.clone())
                }
                (MockPublicKey::EcdsaP384(_), None) => {
                    (algorithm == "ecdsa-sha2-nistp384", algorithm.clone())
                }
                (MockPublicKey::Rsa(_), None) => (
                    matches!(algorithm.as_str(), "rsa-sha2-256" | "rsa-sha2-512"),
                    algorithm.clone(),
                ),
                (MockPublicKey::Ed25519(_), Some("ssh-ed25519-cert-v01@openssh.com")) => (
                    algorithm == "ssh-ed25519-cert-v01@openssh.com",
                    "ssh-ed25519".to_string(),
                ),
                (MockPublicKey::EcdsaP256(_), Some("ecdsa-sha2-nistp256-cert-v01@openssh.com")) => {
                    (
                        algorithm == "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                        "ecdsa-sha2-nistp256".to_string(),
                    )
                }
                (MockPublicKey::EcdsaP384(_), Some("ecdsa-sha2-nistp384-cert-v01@openssh.com")) => {
                    (
                        algorithm == "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                        "ecdsa-sha2-nistp384".to_string(),
                    )
                }
                (MockPublicKey::Rsa(_), Some("ssh-rsa-cert-v01@openssh.com")) => {
                    match algorithm.as_str() {
                        "rsa-sha2-512-cert-v01@openssh.com" => (true, "rsa-sha2-512".to_string()),
                        "rsa-sha2-256-cert-v01@openssh.com" => (true, "rsa-sha2-256".to_string()),
                        _ => (false, String::new()),
                    }
                }
                _ => (false, String::new()),
            };
            if !authorized || !compatible {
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
            {
                let mut state = conn.state_lock();
                *state.auth_algorithms.entry(algorithm.clone()).or_insert(0) += 1;
            }
            let mut signed = Writer::new();
            signed.string(&conn.session_id);
            signed.u8(MSG_USERAUTH_REQUEST);
            signed.string(username.as_bytes());
            signed.string(service.as_bytes());
            signed.string(method.as_bytes());
            signed.bool(true);
            signed.string(algorithm.as_bytes());
            signed.string(&key_blob);
            if verify_mock_signature(
                &parsed.key,
                &signature_algorithm,
                &signed.0,
                &signature_blob,
            )
            .is_ok()
            {
                conn.send_auth_success()?;
                return Ok(true);
            }
            conn.send_auth_failure()?;
            Ok(false)
        }
        "keyboard-interactive" => {
            let _language = reader.name()?;
            let _submethods = reader.name()?;
            if !conn.config.keyboard_interactive {
                conn.send_auth_failure()?;
                return Ok(false);
            }
            conn.kbdint_challenge_sent = true;
            let mut writer = Writer::new();
            writer.u8(MSG_USERAUTH_INFO_REQUEST);
            writer.name("Limnium mock");
            writer.name("Enter the account password");
            writer.name("");
            writer.u32(2);
            writer.name("Password: ");
            writer.bool(false);
            writer.name("Confirm: ");
            writer.bool(true);
            conn.send_packet(&writer.0)?;
            Ok(false)
        }
        _ => {
            conn.send_auth_failure()?;
            Ok(false)
        }
    }
}

fn handle_kbdint_response(conn: &mut MockConn, payload: &[u8]) -> MockResult<bool> {
    if !conn.kbdint_challenge_sent {
        conn.send_auth_failure()?;
        return Ok(false);
    }
    conn.kbdint_challenge_sent = false;
    let mut reader = Reader::new(&payload[1..]);
    let count = reader.u32()? as usize;
    if count > 32 {
        conn.send_auth_failure()?;
        return Ok(false);
    }
    let expected = conn.config.password.clone();
    let mut ok = count == 2 && expected.is_some();
    for _ in 0..count {
        let answer = reader.string()?;
        if expected.as_deref().map(str::as_bytes) != Some(answer) {
            ok = false;
        }
    }
    if ok {
        conn.send_auth_success()?;
        Ok(true)
    } else {
        conn.send_auth_failure()?;
        Ok(false)
    }
}
