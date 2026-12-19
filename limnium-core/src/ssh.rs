//! Minimal pure-Rust SSH-2 client transport for the SFTP provider (#105).
//!
//! A deliberately small, audited subset of SSH-2 (RFC 4251/4253/4254) so
//! the SFTP provider needs no C, assembly, or subprocess dependency:
//!
//! - KEX: `curve25519-sha256` (RFC 8731; also accepts the
//!   `curve25519-sha256@libssh.org` alias).
//! - Host key: `ssh-ed25519`, verified against a configured SHA-256
//!   fingerprint and/or `known_hosts` reference — fail closed, no TOFU.
//! - Cipher/MAC: `aes128-ctr` + `hmac-sha2-256` (RFC 4253 key
//!   derivation).
//! - Auth: `password` and `publickey` (Ed25519, OpenSSH private keys,
//!   optional bcrypt passphrase protection); credentials resolve from
//!   `env:VAR` / `file:PATH` references and are never logged.
//! - One `session` channel with the `sftp` subsystem.
//!
//! Everything else is refused during algorithm negotiation, and packet
//! sizes, windows, and timeouts are bounded.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use aes::{Aes128, Aes256};
use base64::Engine as _;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey};

use crate::wire::{WireReader, WireWriter};

type Aes128Ctr = Ctr128BE<Aes128>;
type Aes256Ctr = Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Client identification string sent in the version exchange.
pub const CLIENT_VERSION: &str = "SSH-2.0-Limnium_0.1";
/// Primary key-exchange algorithm name.
pub const KEX_ALGORITHM: &str = "curve25519-sha256";
/// Legacy alias for `curve25519-sha256`, accepted by common servers.
pub const KEX_ALGORITHM_LEGACY: &str = "curve25519-sha256@libssh.org";
/// Host-key algorithm name.
pub const HOST_KEY_ALGORITHM: &str = "ssh-ed25519";
/// Cipher algorithm name.
pub const CIPHER_ALGORITHM: &str = "aes128-ctr";
/// Message authentication algorithm name.
pub const MAC_ALGORITHM: &str = "hmac-sha2-256";
/// Default connect/read/write timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

const BLOCK_SIZE: usize = 16;
const MAC_LEN: usize = 32;
const MAX_PACKET_LEN: usize = 256 * 1024;
const MAX_VERSION_LINE: usize = 255;
const MAX_PREAMBLE_LINES: usize = 32;
const LOCAL_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
const LOCAL_MAX_PACKET: u32 = 64 * 1024;
const MAX_CHANNEL_DATA_SEND: usize = 16 * 1024;
const WINDOW_ADJUST_THRESHOLD: u32 = LOCAL_WINDOW_SIZE / 2;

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
const MSG_USERAUTH_BANNER: u8 = 53;
const MSG_USERAUTH_PK_OK: u8 = 60;
const MSG_GLOBAL_REQUEST: u8 = 80;
const MSG_REQUEST_SUCCESS: u8 = 81;
const MSG_REQUEST_FAILURE: u8 = 82;
const MSG_CHANNEL_OPEN: u8 = 90;
const MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
const MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
const MSG_CHANNEL_DATA: u8 = 94;
const MSG_CHANNEL_EXTENDED_DATA: u8 = 95;
const MSG_CHANNEL_EOF: u8 = 96;
const MSG_CHANNEL_CLOSE: u8 = 97;
const MSG_CHANNEL_REQUEST: u8 = 98;
const MSG_CHANNEL_SUCCESS: u8 = 99;
const MSG_CHANNEL_FAILURE: u8 = 100;

/// SSH transport errors. Messages never contain passwords, passphrases,
/// or private key material.
#[derive(Debug)]
pub enum SshError {
    /// Invalid client configuration.
    Config(String),
    /// Missing, unreadable, or malformed credentials (named by reference,
    /// never by secret value).
    Credentials(String),
    /// Host-key verification failed (fingerprint, `known_hosts`, or
    /// signature).
    HostKey(String),
    /// Authentication was rejected by the server.
    Auth(String),
    /// Protocol violation or unsupported peer algorithm.
    Protocol(String),
    /// Socket / IO failure.
    Transport(io::Error),
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "SSH config: {message}"),
            Self::Credentials(message) => write!(f, "SSH credentials: {message}"),
            Self::HostKey(message) => write!(f, "SSH host key verification failed: {message}"),
            Self::Auth(message) => write!(f, "SSH authentication: {message}"),
            Self::Protocol(message) => write!(f, "SSH protocol: {message}"),
            Self::Transport(error) => write!(f, "SSH transport: {error}"),
        }
    }
}

impl std::error::Error for SshError {}

impl From<io::Error> for SshError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

#[allow(clippy::needless_pass_by_value)]
fn wire(err: String) -> SshError {
    SshError::Protocol(format!("wire: {err}"))
}

/// Connection target + credential/host-key references (never raw
/// secrets; values resolve only at connect time).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshTarget {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password_ref: Option<String>,
    pub key_ref: Option<String>,
    pub key_passphrase_ref: Option<String>,
    pub host_key_fingerprint: Option<String>,
    pub known_hosts_ref: Option<String>,
    pub timeout_ms: u64,
}

impl SshTarget {
    /// Validate configuration syntax without resolving references or
    /// touching the network.
    pub fn validate(&self) -> Result<(), SshError> {
        validate_host(&self.host)?;
        if self.port == 0 {
            return Err(SshError::Config("SFTP port must be non-zero".to_string()));
        }
        validate_username(&self.username)?;
        if self.password_ref.is_none() && self.key_ref.is_none() {
            return Err(SshError::Config(
                "SFTP transport needs password_ref or key_ref".to_string(),
            ));
        }
        if let Some(reference) = &self.password_ref {
            validate_credential_ref(reference, "password_ref")?;
        }
        if let Some(reference) = &self.key_ref {
            validate_credential_ref(reference, "key_ref")?;
        }
        if let Some(reference) = &self.key_passphrase_ref {
            if self.key_ref.is_none() {
                return Err(SshError::Config(
                    "key_passphrase_ref requires key_ref".to_string(),
                ));
            }
            validate_credential_ref(reference, "key_passphrase_ref")?;
        }
        if self.host_key_fingerprint.is_none() && self.known_hosts_ref.is_none() {
            return Err(SshError::Config(
                "SFTP transport requires host_key_fingerprint or known_hosts_ref \
                 (host keys are never auto-trusted)"
                    .to_string(),
            ));
        }
        if let Some(fingerprint) = &self.host_key_fingerprint {
            parse_fingerprint(fingerprint)?;
        }
        if let Some(reference) = &self.known_hosts_ref {
            validate_credential_ref(reference, "known_hosts_ref")?;
        }
        if self.timeout_ms == 0 {
            return Err(SshError::Config(
                "SFTP timeout_ms must be at least 1".to_string(),
            ));
        }
        Ok(())
    }
}

fn validate_host(host: &str) -> Result<(), SshError> {
    if host.trim().is_empty() {
        return Err(SshError::Config("SFTP host is empty".to_string()));
    }
    if host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '\0'))
    {
        return Err(SshError::Config(format!("invalid SFTP host `{host}`")));
    }
    Ok(())
}

fn validate_username(username: &str) -> Result<(), SshError> {
    if username.trim().is_empty() {
        return Err(SshError::Config("SFTP username is empty".to_string()));
    }
    if username.chars().any(|c| c.is_control() || c == '\0') {
        return Err(SshError::Config(
            "invalid SFTP username (control characters)".to_string(),
        ));
    }
    Ok(())
}

/// Validate an `env:VAR` / `file:PATH` credential reference.
pub(crate) fn validate_credential_ref(reference: &str, field: &str) -> Result<(), SshError> {
    crate::target::validate_token_ref(reference).map_err(|error| {
        SshError::Config(format!(
            "{field}: {error} (use env:VAR or file:PATH references, never raw secrets)"
        ))
    })
}

fn resolve_credential_ref(reference: &str, field: &str) -> Result<String, SshError> {
    crate::target::resolve_token_ref(reference)
        .map_err(|error| SshError::Credentials(format!("{field}: {error}")))
}

/// Resolved SSH authentication method. `Debug` never prints secrets.
#[derive(Clone)]
pub enum SshAuth {
    /// Plain password.
    Password(String),
    /// Ed25519 private key (OpenSSH key file).
    Ed25519Key(SigningKey),
}

impl fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("SshAuth::Password(<redacted>)"),
            Self::Ed25519Key(_) => f.write_str("SshAuth::Ed25519Key(<redacted>)"),
        }
    }
}

/// Resolve the configured auth references in memory (key first, then
/// password fallback).
pub(crate) fn resolve_auth(target: &SshTarget) -> Result<Vec<SshAuth>, SshError> {
    let mut methods = Vec::new();
    if let Some(reference) = &target.key_ref {
        let key_text = resolve_credential_ref(reference, "key_ref")?;
        let passphrase = match &target.key_passphrase_ref {
            Some(reference) => Some(resolve_credential_ref(reference, "key_passphrase_ref")?),
            None => None,
        };
        let key = parse_openssh_ed25519_key(&key_text, passphrase.as_deref())?;
        methods.push(SshAuth::Ed25519Key(key));
    }
    if let Some(reference) = &target.password_ref {
        let password = resolve_credential_ref(reference, "password_ref")?;
        methods.push(SshAuth::Password(password));
    }
    Ok(methods)
}

fn decode_openssh_pem(text: &str) -> Result<Vec<u8>, SshError> {
    let mut inside = false;
    let mut body = String::new();
    let mut found_begin = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "-----BEGIN OPENSSH PRIVATE KEY-----" {
            inside = true;
            found_begin = true;
            continue;
        }
        if line == "-----END OPENSSH PRIVATE KEY-----" {
            break;
        }
        if inside {
            body.push_str(line);
        }
    }
    if !found_begin || body.is_empty() {
        return Err(SshError::Credentials(
            "expected an OpenSSH private key file (BEGIN OPENSSH PRIVATE KEY)".to_string(),
        ));
    }
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|_| SshError::Credentials("OpenSSH private key is not valid base64".to_string()))
}

/// Parse an OpenSSH Ed25519 private key (optionally bcrypt/aes-ctr
/// passphrase encrypted). Only single-key `ssh-ed25519` keys are
/// supported.
pub(crate) fn parse_openssh_ed25519_key(
    text: &str,
    passphrase: Option<&str>,
) -> Result<SigningKey, SshError> {
    let data = decode_openssh_pem(text)?;
    let mut reader = WireReader::new(&data);
    let magic = reader.take(15).map_err(wire)?;
    if magic != b"openssh-key-v1\0" {
        return Err(SshError::Credentials(
            "not an OpenSSH private key (bad magic)".to_string(),
        ));
    }
    let cipher = reader.name().map_err(wire)?.to_string();
    let kdf = reader.name().map_err(wire)?.to_string();
    let kdf_options = reader.string().map_err(wire)?.to_vec();
    let key_count = reader.u32().map_err(wire)?;
    if key_count != 1 {
        return Err(SshError::Credentials(
            "only single-key OpenSSH private key files are supported".to_string(),
        ));
    }
    let public_blob = reader.string().map_err(wire)?.to_vec();
    let encrypted = reader.string().map_err(wire)?.to_vec();
    reader.finish().map_err(wire)?;

    let mut private = if cipher == "none" {
        if kdf != "none" {
            return Err(SshError::Credentials(
                "OpenSSH private key has an inconsistent KDF".to_string(),
            ));
        }
        encrypted
    } else {
        decrypt_openssh_private(&cipher, &kdf, &kdf_options, &encrypted, passphrase)?
    };

    let result = parse_openssh_private_section(&public_blob, &private);
    private.fill(0);
    result
}

fn decrypt_openssh_private(
    cipher: &str,
    kdf: &str,
    kdf_options: &[u8],
    encrypted: &[u8],
    passphrase: Option<&str>,
) -> Result<Vec<u8>, SshError> {
    let (key_len, iv_len) = match cipher {
        "aes256-ctr" => (32usize, 16usize),
        "aes128-ctr" => (16usize, 16usize),
        other => {
            return Err(SshError::Credentials(format!(
                "unsupported OpenSSH private key cipher `{other}` (supported: none, aes128-ctr, aes256-ctr)"
            )))
        }
    };
    if kdf != "bcrypt" {
        return Err(SshError::Credentials(format!(
            "unsupported OpenSSH private key KDF `{kdf}`"
        )));
    }
    let passphrase = passphrase.ok_or_else(|| {
        SshError::Credentials(
            "OpenSSH private key is encrypted: configure key_passphrase_ref".to_string(),
        )
    })?;
    let mut options = WireReader::new(kdf_options);
    let salt = options.string().map_err(wire)?;
    let rounds = options.u32().map_err(wire)?;
    options.finish().map_err(wire)?;
    let mut key_iv = vec![0u8; key_len + iv_len];
    bcrypt_pbkdf::bcrypt_pbkdf(passphrase.as_bytes(), salt, rounds, &mut key_iv)
        .map_err(|error| SshError::Credentials(format!("OpenSSH key derivation: {error}")))?;
    let mut data = encrypted.to_vec();
    let (key, iv) = key_iv.split_at(key_len);
    if cipher == "aes256-ctr" {
        let mut stream = Aes256Ctr::new_from_slices(key, iv)
            .map_err(|_| SshError::Credentials("invalid OpenSSH key material".to_string()))?;
        stream.apply_keystream(&mut data);
    } else {
        let mut stream = Aes128Ctr::new_from_slices(key, iv)
            .map_err(|_| SshError::Credentials("invalid OpenSSH key material".to_string()))?;
        stream.apply_keystream(&mut data);
    }
    Ok(data)
}

fn parse_openssh_private_section(
    public_blob: &[u8],
    private: &[u8],
) -> Result<SigningKey, SshError> {
    let mut reader = WireReader::new(private);
    let check_a = reader.u32().map_err(wire)?;
    let check_b = reader.u32().map_err(wire)?;
    if check_a != check_b {
        return Err(SshError::Credentials(
            "OpenSSH private key checkint mismatch (wrong passphrase?)".to_string(),
        ));
    }
    let key_type = reader.name().map_err(wire)?;
    if key_type != HOST_KEY_ALGORITHM {
        return Err(SshError::Credentials(format!(
            "unsupported OpenSSH private key type `{key_type}` (only ssh-ed25519 is supported)"
        )));
    }
    let public_key = reader.string().map_err(wire)?;
    let private_key = reader.string().map_err(wire)?;
    let _comment = reader.string().map_err(wire)?;
    let padding = reader.rest();
    for (index, byte) in padding.iter().enumerate() {
        let expected = u8::try_from((index + 1) % 256).unwrap_or(0);
        if *byte != expected {
            return Err(SshError::Credentials(
                "OpenSSH private key padding is corrupt".to_string(),
            ));
        }
    }
    if public_key.len() != 32 || private_key.len() != 64 {
        return Err(SshError::Credentials(
            "OpenSSH ed25519 private key has an unexpected length".to_string(),
        ));
    }
    let mut pub_array = [0u8; 32];
    pub_array.copy_from_slice(public_key);
    let mut blob_reader = WireReader::new(public_blob);
    let blob_type = blob_reader.name().map_err(wire)?;
    let blob_key = blob_reader.string().map_err(wire)?;
    blob_reader.finish().map_err(wire)?;
    if blob_type != HOST_KEY_ALGORITHM || blob_key != &pub_array[..] {
        return Err(SshError::Credentials(
            "OpenSSH private key public blob does not match its private key".to_string(),
        ));
    }
    if private_key[32..] != pub_array[..] {
        return Err(SshError::Credentials(
            "OpenSSH private key embedded public key mismatch".to_string(),
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&private_key[..32]);
    let signing = SigningKey::from_bytes(&seed);
    if signing.verifying_key().to_bytes() != pub_array {
        return Err(SshError::Credentials(
            "OpenSSH private key does not match its public key".to_string(),
        ));
    }
    Ok(signing)
}

fn ed25519_public_blob(public_key: &[u8; 32]) -> Vec<u8> {
    let mut writer = WireWriter::new();
    writer.string(HOST_KEY_ALGORITHM.as_bytes());
    writer.string(public_key);
    writer.into_vec()
}

/// Parse a `SHA256:<base64>` host-key fingerprint.
pub(crate) fn parse_fingerprint(text: &str) -> Result<[u8; 32], SshError> {
    let trimmed = text.trim();
    let encoded = trimmed.strip_prefix("SHA256:").ok_or_else(|| {
        SshError::Config(
            "host_key_fingerprint must be `SHA256:<base64>` (MD5 fingerprints are refused)"
                .to_string(),
        )
    })?;
    let encoded = encoded.trim_end_matches('=');
    let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| SshError::Config("host_key_fingerprint is not valid base64".to_string()))?;
    let fingerprint: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        SshError::Config("host_key_fingerprint must decode to 32 SHA-256 bytes".to_string())
    })?;
    Ok(fingerprint)
}

/// SHA-256 fingerprint of a public key blob, in OpenSSH `SHA256:` form.
#[must_use]
pub fn key_fingerprint(blob: &[u8]) -> String {
    let digest = Sha256::digest(blob);
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

fn fingerprint_bytes(blob: &[u8]) -> [u8; 32] {
    Sha256::digest(blob).into()
}

struct HostKeyPolicy {
    host: String,
    port: u16,
    fingerprint: Option<[u8; 32]>,
    known_hosts: Vec<Vec<u8>>,
}

impl HostKeyPolicy {
    fn from_target(target: &SshTarget) -> Result<Self, SshError> {
        let fingerprint = target
            .host_key_fingerprint
            .as_deref()
            .map(parse_fingerprint)
            .transpose()?;
        let known_hosts = match &target.known_hosts_ref {
            Some(reference) => {
                let text = resolve_credential_ref(reference, "known_hosts_ref")?;
                parse_known_hosts(&text, &target.host, target.port)?
            }
            None => Vec::new(),
        };
        if fingerprint.is_none() && target.known_hosts_ref.is_none() {
            return Err(SshError::Config(
                "SFTP transport requires host_key_fingerprint or known_hosts_ref".to_string(),
            ));
        }
        Ok(Self {
            host: target.host.clone(),
            port: target.port,
            fingerprint,
            known_hosts,
        })
    }

    fn verify(&self, blob: &[u8]) -> Result<(), SshError> {
        if let Some(expected) = &self.fingerprint {
            let actual = fingerprint_bytes(blob);
            if actual != *expected {
                return Err(SshError::HostKey(format!(
                    "host key fingerprint mismatch for {}:{} (expected {}, got {})",
                    self.host,
                    self.port,
                    key_fingerprint_of(expected),
                    key_fingerprint(blob)
                )));
            }
        }
        if !self.known_hosts.is_empty() && !self.known_hosts.iter().any(|entry| entry == blob) {
            return Err(SshError::HostKey(format!(
                "host key for {}:{} does not match known_hosts",
                self.host, self.port
            )));
        }
        Ok(())
    }
}

fn key_fingerprint_of(digest: &[u8; 32]) -> String {
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

fn parse_known_hosts(text: &str, host: &str, port: u16) -> Result<Vec<Vec<u8>>, SshError> {
    let mut blobs = Vec::new();
    let bracketed = format!("[{host}]:{port}");
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(hosts) = fields.next() else {
            continue;
        };
        let Some(key_type) = fields.next() else {
            continue;
        };
        let Some(key_data) = fields.next() else {
            continue;
        };
        let mut matches = false;
        for pattern in hosts.split(',') {
            if pattern.starts_with("|1|") {
                continue;
            }
            if pattern == host || pattern == bracketed {
                matches = true;
            }
        }
        if !matches {
            continue;
        }
        if key_type != HOST_KEY_ALGORITHM {
            continue;
        }
        let blob = base64::engine::general_purpose::STANDARD
            .decode(key_data.as_bytes())
            .map_err(|_| {
                SshError::Credentials(format!(
                    "known_hosts entry for {host}:{port} is not valid base64"
                ))
            })?;
        let mut reader = WireReader::new(&blob);
        let blob_type = reader.name().map_err(wire)?;
        let key = reader.string().map_err(wire)?;
        reader.finish().map_err(wire)?;
        if blob_type != HOST_KEY_ALGORITHM || key.len() != 32 {
            return Err(SshError::Credentials(format!(
                "known_hosts entry for {host}:{port} is not a valid ssh-ed25519 key"
            )));
        }
        blobs.push(blob);
    }
    if blobs.is_empty() {
        return Err(SshError::HostKey(format!(
            "known_hosts has no ssh-ed25519 entry for {host}:{port}"
        )));
    }
    Ok(blobs)
}

fn compute_mac(key: &[u8; 32], seq: u32, packet: &[u8]) -> Result<[u8; 32], SshError> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|_| SshError::Protocol("invalid HMAC key length".to_string()))?;
    mac.update(&seq.to_be_bytes());
    mac.update(packet);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn padding_length(payload_len: usize, block_size: usize) -> usize {
    let base = 4 + 1 + payload_len;
    let mut padding = block_size - (base % block_size);
    if padding < 4 {
        padding += block_size;
    }
    padding
}

fn read_exact_vec(stream: &mut TcpStream, len: usize) -> Result<Vec<u8>, SshError> {
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).map_err(SshError::Transport)?;
    Ok(buf)
}

struct PacketCodec {
    send_seq: u32,
    recv_seq: u32,
    out_cipher: Option<Aes128Ctr>,
    in_cipher: Option<Aes128Ctr>,
    out_mac_key: Option<[u8; 32]>,
    in_mac_key: Option<[u8; 32]>,
}

impl PacketCodec {
    fn new() -> Self {
        Self {
            send_seq: 0,
            recv_seq: 0,
            out_cipher: None,
            in_cipher: None,
            out_mac_key: None,
            in_mac_key: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn install_out(&mut self, key: &[u8], iv: &[u8], mac_key: [u8; 32]) -> Result<(), SshError> {
        let cipher = Aes128Ctr::new_from_slices(key, iv)
            .map_err(|_| SshError::Protocol("invalid AES key/IV length".to_string()))?;
        self.out_cipher = Some(cipher);
        self.out_mac_key = Some(mac_key);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn install_in(&mut self, key: &[u8], iv: &[u8], mac_key: [u8; 32]) -> Result<(), SshError> {
        let cipher = Aes128Ctr::new_from_slices(key, iv)
            .map_err(|_| SshError::Protocol("invalid AES key/IV length".to_string()))?;
        self.in_cipher = Some(cipher);
        self.in_mac_key = Some(mac_key);
        Ok(())
    }

    fn encode_packet(&mut self, payload: &[u8]) -> Result<Vec<u8>, SshError> {
        let encrypted = self.out_cipher.is_some();
        let block = if encrypted { BLOCK_SIZE } else { 8 };
        let padding = padding_length(payload.len(), block);
        if padding > 255 {
            return Err(SshError::Protocol(
                "outgoing SSH payload too large for padding field".to_string(),
            ));
        }
        let packet_len = 1 + payload.len() + padding;
        if packet_len > MAX_PACKET_LEN {
            return Err(SshError::Protocol(
                "outgoing SSH packet exceeds the size limit".to_string(),
            ));
        }
        let mut buf = Vec::with_capacity(4 + packet_len + if encrypted { MAC_LEN } else { 0 });
        buf.extend_from_slice(
            &u32::try_from(packet_len)
                .map_err(|_| SshError::Protocol("SSH packet length overflow".to_string()))?
                .to_be_bytes(),
        );
        buf.push(
            u8::try_from(padding)
                .map_err(|_| SshError::Protocol("SSH padding length overflow".to_string()))?,
        );
        buf.extend_from_slice(payload);
        let pad_start = buf.len();
        buf.resize(pad_start + padding, 0);
        getrandom::getrandom(&mut buf[pad_start..])
            .map_err(|error| SshError::Transport(io::Error::other(error.to_string())))?;
        if encrypted {
            let key = self
                .out_mac_key
                .as_ref()
                .ok_or_else(|| SshError::Protocol("missing outbound MAC key".to_string()))?;
            let mac = compute_mac(key, self.send_seq, &buf)?;
            if let Some(cipher) = self.out_cipher.as_mut() {
                cipher.apply_keystream(&mut buf);
            }
            buf.extend_from_slice(&mac);
        }
        self.send_seq = self.send_seq.wrapping_add(1);
        Ok(buf)
    }

    fn read_packet(&mut self, stream: &mut TcpStream) -> Result<Vec<u8>, SshError> {
        let encrypted = self.in_cipher.is_some();
        let length_bytes = read_exact_vec(stream, 4)?;
        let mut length_plain = [0u8; 4];
        length_plain.copy_from_slice(&length_bytes);
        if encrypted {
            if let Some(cipher) = self.in_cipher.as_mut() {
                cipher.apply_keystream(&mut length_plain);
            }
        }
        let packet_len = u32::from_be_bytes(length_plain) as usize;
        if !(5..=MAX_PACKET_LEN).contains(&packet_len) {
            return Err(SshError::Protocol(format!(
                "SSH packet length {packet_len} outside bounds"
            )));
        }
        let mut body = read_exact_vec(stream, packet_len)?;
        if encrypted {
            if let Some(cipher) = self.in_cipher.as_mut() {
                cipher.apply_keystream(&mut body);
            }
        }
        let mut plain = Vec::with_capacity(4 + packet_len);
        plain.extend_from_slice(&length_plain);
        plain.extend_from_slice(&body);
        if encrypted {
            let mac_bytes = read_exact_vec(stream, MAC_LEN)?;
            let key = self
                .in_mac_key
                .as_ref()
                .ok_or_else(|| SshError::Protocol("missing inbound MAC key".to_string()))?;
            let expected = compute_mac(key, self.recv_seq, &plain)?;
            if !constant_time_eq(&expected, &mac_bytes) {
                return Err(SshError::Protocol(
                    "SSH packet MAC verification failed".into(),
                ));
            }
        }
        self.recv_seq = self.recv_seq.wrapping_add(1);
        let padding = body[0] as usize;
        if padding < 4 || padding + 1 > packet_len {
            return Err(SshError::Protocol(format!(
                "invalid SSH padding length {padding} for packet {packet_len}"
            )));
        }
        let payload_start = 5usize;
        let payload_end = 4 + packet_len - padding;
        if payload_end < payload_start {
            return Err(SshError::Protocol(
                "SSH payload range is malformed".to_string(),
            ));
        }
        Ok(plain[payload_start..payload_end].to_vec())
    }
}

fn read_version_line(stream: &mut TcpStream) -> Result<String, SshError> {
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).map_err(SshError::Transport)?;
        if byte[0] == b'\n' {
            break;
        }
        if bytes.len() >= MAX_VERSION_LINE {
            return Err(SshError::Protocol(
                "SSH version line exceeds 255 bytes".to_string(),
            ));
        }
        if byte[0] != b'\r' {
            bytes.push(byte[0]);
        }
    }
    String::from_utf8(bytes)
        .map_err(|_| SshError::Protocol("SSH version line is not valid UTF-8".to_string()))
}

fn exchange_versions(stream: &mut TcpStream) -> Result<(String, String), SshError> {
    let client = CLIENT_VERSION.to_string();
    stream
        .write_all(format!("{client}\r\n").as_bytes())
        .map_err(SshError::Transport)?;
    stream.flush().map_err(SshError::Transport)?;
    for _ in 0..MAX_PREAMBLE_LINES {
        let line = read_version_line(stream)?;
        if line.starts_with("SSH-") {
            if !line.starts_with("SSH-2.0-") && !line.starts_with("SSH-1.99-") {
                return Err(SshError::Protocol(format!(
                    "unsupported SSH protocol version line `{line}`"
                )));
            }
            if line.len() > MAX_VERSION_LINE {
                return Err(SshError::Protocol(
                    "SSH server version line is too long".to_string(),
                ));
            }
            return Ok((client, line));
        }
    }
    Err(SshError::Protocol(
        "SSH server sent no version line".to_string(),
    ))
}

struct KexInit {
    kex: Vec<String>,
    host_key: Vec<String>,
    cipher_client_to_server: Vec<String>,
    cipher_server_to_client: Vec<String>,
    mac_client_to_server: Vec<String>,
    mac_server_to_client: Vec<String>,
    compression_client_to_server: Vec<String>,
    compression_server_to_client: Vec<String>,
    first_kex_packet_follows: bool,
}

fn split_name_list(value: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    value.split(',').map(str::to_string).collect()
}

fn build_client_kexinit() -> Result<Vec<u8>, SshError> {
    let mut cookie = [0u8; 16];
    getrandom::getrandom(&mut cookie)
        .map_err(|error| SshError::Transport(io::Error::other(error.to_string())))?;
    let mut writer = WireWriter::with_capacity(256);
    writer.u8(MSG_KEXINIT);
    writer.bytes(&cookie);
    writer.name(&format!("{KEX_ALGORITHM},{KEX_ALGORITHM_LEGACY}"));
    writer.name(HOST_KEY_ALGORITHM);
    writer.name(CIPHER_ALGORITHM);
    writer.name(CIPHER_ALGORITHM);
    writer.name(MAC_ALGORITHM);
    writer.name(MAC_ALGORITHM);
    writer.name("none");
    writer.name("none");
    writer.name("");
    writer.name("");
    writer.bool(false);
    writer.u32(0);
    Ok(writer.into_vec())
}

fn parse_kexinit(payload: &[u8]) -> Result<KexInit, SshError> {
    if payload.first() != Some(&MSG_KEXINIT) {
        return Err(SshError::Protocol("expected SSH_MSG_KEXINIT".to_string()));
    }
    let mut reader = WireReader::new(&payload[1..]);
    let _cookie = reader.take(16).map_err(wire)?;
    let kex = split_name_list(reader.name().map_err(wire)?);
    let host_key = split_name_list(reader.name().map_err(wire)?);
    let cipher_client_to_server = split_name_list(reader.name().map_err(wire)?);
    let cipher_server_to_client = split_name_list(reader.name().map_err(wire)?);
    let mac_client_to_server = split_name_list(reader.name().map_err(wire)?);
    let mac_server_to_client = split_name_list(reader.name().map_err(wire)?);
    let compression_client_to_server = split_name_list(reader.name().map_err(wire)?);
    let compression_server_to_client = split_name_list(reader.name().map_err(wire)?);
    let _lang_client_to_server = reader.name().map_err(wire)?;
    let _lang_server_to_client = reader.name().map_err(wire)?;
    let first_kex_packet_follows = reader.bool().map_err(wire)?;
    let _reserved = reader.u32().map_err(wire)?;
    reader.finish().map_err(wire)?;
    Ok(KexInit {
        kex,
        host_key,
        cipher_client_to_server,
        cipher_server_to_client,
        mac_client_to_server,
        mac_server_to_client,
        compression_client_to_server,
        compression_server_to_client,
        first_kex_packet_follows,
    })
}

fn negotiate(client: &[&'static str], server: &[String]) -> Option<&'static str> {
    client
        .iter()
        .find(|candidate| server.iter().any(|name| name == **candidate))
        .copied()
}

fn wire_mpint(raw: &[u8]) -> Vec<u8> {
    let mut writer = WireWriter::new();
    writer.mpint(raw);
    writer.into_vec()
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

struct SessionKeys {
    iv_client_to_server: Vec<u8>,
    iv_server_to_client: Vec<u8>,
    key_client_to_server: Vec<u8>,
    key_server_to_client: Vec<u8>,
    mac_client_to_server: [u8; 32],
    mac_server_to_client: [u8; 32],
}

impl SessionKeys {
    fn derive(exchange_hash: &[u8; 32], session_id: &[u8; 32], shared: &[u8; 32]) -> Self {
        let k_mpint = wire_mpint(shared);
        let derive =
            |letter: u8, len: usize| derive_key(&k_mpint, exchange_hash, letter, session_id, len);
        let mut mac_client_to_server = [0u8; 32];
        mac_client_to_server.copy_from_slice(&derive(b'E', 32));
        let mut mac_server_to_client = [0u8; 32];
        mac_server_to_client.copy_from_slice(&derive(b'F', 32));
        Self {
            iv_client_to_server: derive(b'A', 16),
            iv_server_to_client: derive(b'B', 16),
            key_client_to_server: derive(b'C', 16),
            key_server_to_client: derive(b'D', 16),
            mac_client_to_server,
            mac_server_to_client,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_exchange_hash(
    version_client: &str,
    version_server: &str,
    kexinit_client: &[u8],
    kexinit_server: &[u8],
    host_key_blob: &[u8],
    q_client: &[u8; 32],
    q_server: &[u8; 32],
    shared: &[u8; 32],
) -> [u8; 32] {
    let mut writer = WireWriter::with_capacity(512);
    writer.string(version_client.as_bytes());
    writer.string(version_server.as_bytes());
    writer.string(kexinit_client);
    writer.string(kexinit_server);
    writer.string(host_key_blob);
    writer.string(q_client);
    writer.string(q_server);
    writer.mpint(shared);
    Sha256::digest(writer.as_slice()).into()
}

fn parse_ed25519_host_key(blob: &[u8]) -> Result<[u8; 32], SshError> {
    let mut reader = WireReader::new(blob);
    let key_type = reader.name().map_err(wire)?;
    if key_type != HOST_KEY_ALGORITHM {
        return Err(SshError::HostKey(format!(
            "unsupported host key type `{key_type}` (only ssh-ed25519 is supported)"
        )));
    }
    let key = reader.string().map_err(wire)?;
    reader.finish().map_err(wire)?;
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| SshError::HostKey("ssh-ed25519 host key must be 32 bytes".to_string()))?;
    Ok(key)
}

fn verify_host_signature(
    host_key: &[u8; 32],
    exchange_hash: &[u8; 32],
    signature_blob: &[u8],
) -> Result<(), SshError> {
    let mut reader = WireReader::new(signature_blob);
    let sig_type = reader.name().map_err(wire)?;
    if sig_type != HOST_KEY_ALGORITHM {
        return Err(SshError::HostKey(format!(
            "unexpected host key signature algorithm `{sig_type}`"
        )));
    }
    let sig_bytes = reader.string().map_err(wire)?;
    reader.finish().map_err(wire)?;
    let sig_bytes: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| SshError::HostKey("ssh-ed25519 signature must be 64 bytes".to_string()))?;
    let verifying = VerifyingKey::from_bytes(host_key)
        .map_err(|_| SshError::HostKey("invalid ssh-ed25519 host key".to_string()))?;
    let signature = Signature::from_bytes(&sig_bytes);
    verifying
        .verify_strict(exchange_hash, &signature)
        .map_err(|_| SshError::HostKey("server host key signature is invalid".to_string()))
}

fn connect_tcp(target: &SshTarget) -> Result<TcpStream, SshError> {
    let timeout = Duration::from_millis(target.timeout_ms);
    let host = target.host.trim_matches(|c| c == '[' || c == ']');
    let addresses: Vec<SocketAddr> = (host, target.port)
        .to_socket_addrs()
        .map_err(SshError::Transport)?
        .collect();
    if addresses.is_empty() {
        return Err(SshError::Transport(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no address found for {}:{}", target.host, target.port),
        )));
    }
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                stream
                    .set_read_timeout(Some(timeout))
                    .map_err(SshError::Transport)?;
                stream
                    .set_write_timeout(Some(timeout))
                    .map_err(SshError::Transport)?;
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(SshError::Transport(last_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "connection failed")
    })))
}

/// An authenticated SSH connection with an open `sftp` subsystem
/// channel. All channel data is framed over SSH-2 binary packets; bytes
/// arrive through [`Self::read_channel_exact`] and are sent with
/// [`Self::write_channel`].
pub struct SshConnection {
    stream: TcpStream,
    codec: PacketCodec,
    session_id: [u8; 32],
    local_channel: u32,
    remote_channel: u32,
    remote_window: u32,
    remote_max_packet: u32,
    local_window: u32,
    pending_adjust: u32,
    recv_buf: VecDeque<u8>,
    eof: bool,
    closed: bool,
}

impl fmt::Debug for SshConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshConnection")
            .field("local_channel", &self.local_channel)
            .field("remote_channel", &self.remote_channel)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl SshConnection {
    /// Connect, handshake, verify the host key, authenticate, and open
    /// the `sftp` subsystem channel.
    #[allow(clippy::too_many_lines)]
    pub fn connect(target: &SshTarget) -> Result<Self, SshError> {
        target.validate()?;
        let host_key_policy = HostKeyPolicy::from_target(target)?;
        let auth_methods = resolve_auth(target)?;
        if auth_methods.is_empty() {
            return Err(SshError::Config(
                "SFTP transport needs password_ref or key_ref".to_string(),
            ));
        }
        let mut stream = connect_tcp(target)?;
        let (version_client, version_server) = exchange_versions(&mut stream)?;
        let mut codec = PacketCodec::new();

        let client_kexinit = build_client_kexinit()?;
        let packet = codec.encode_packet(&client_kexinit)?;
        stream.write_all(&packet).map_err(SshError::Transport)?;
        stream.flush().map_err(SshError::Transport)?;

        let server_kexinit = loop {
            let payload = codec.read_packet(&mut stream)?;
            match payload.first().copied() {
                Some(MSG_KEXINIT) => break payload,
                Some(MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED) => {}
                Some(MSG_DISCONNECT) => return Err(parse_disconnect(&payload)),
                Some(other) => {
                    return Err(SshError::Protocol(format!(
                        "expected KEXINIT, got SSH message {other}"
                    )))
                }
                None => return Err(SshError::Protocol("empty SSH packet".to_string())),
            }
        };
        let server = parse_kexinit(&server_kexinit)?;
        let kex = negotiate(&[KEX_ALGORITHM, KEX_ALGORITHM_LEGACY], &server.kex)
            .ok_or_else(|| {
                SshError::Protocol(
                    "no common key exchange algorithm (only curve25519-sha256 is supported)"
                        .to_string(),
                )
            })?
            .to_string();
        let host_key_algorithm = negotiate(&[HOST_KEY_ALGORITHM], &server.host_key)
            .ok_or_else(|| {
                SshError::Protocol(
                    "no common host key algorithm (only ssh-ed25519 is supported)".to_string(),
                )
            })?
            .to_string();
        for (label, client, offered) in [
            (
                "cipher client-to-server",
                &[CIPHER_ALGORITHM][..],
                &server.cipher_client_to_server,
            ),
            (
                "cipher server-to-client",
                &[CIPHER_ALGORITHM][..],
                &server.cipher_server_to_client,
            ),
            (
                "MAC client-to-server",
                &[MAC_ALGORITHM][..],
                &server.mac_client_to_server,
            ),
            (
                "MAC server-to-client",
                &[MAC_ALGORITHM][..],
                &server.mac_server_to_client,
            ),
        ] {
            if negotiate(client, offered).is_none() {
                return Err(SshError::Protocol(format!("no common {label} algorithm")));
            }
        }
        if negotiate(&["none"], &server.compression_client_to_server).is_none()
            || negotiate(&["none"], &server.compression_server_to_client).is_none()
        {
            return Err(SshError::Protocol(
                "no common compression algorithm (none required)".to_string(),
            ));
        }
        if server.first_kex_packet_follows {
            let guess_kex = server.kex.first().map(String::as_str);
            let guess_host = server.host_key.first().map(String::as_str);
            if guess_kex != Some(kex.as_str()) || guess_host != Some(host_key_algorithm.as_str()) {
                let _ignored = codec.read_packet(&mut stream)?;
            }
        }

        let secret = EphemeralSecret::random();
        let q_client = PublicKey::from(&secret).to_bytes();
        let mut kex_init_payload = WireWriter::with_capacity(1 + 4 + 32);
        kex_init_payload.u8(MSG_KEX_ECDH_INIT);
        kex_init_payload.string(&q_client);
        let packet = codec.encode_packet(kex_init_payload.as_slice())?;
        stream.write_all(&packet).map_err(SshError::Transport)?;
        stream.flush().map_err(SshError::Transport)?;

        let reply = loop {
            let payload = codec.read_packet(&mut stream)?;
            match payload.first().copied() {
                Some(MSG_KEX_ECDH_REPLY) => break payload,
                Some(MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED) => {}
                Some(MSG_DISCONNECT) => return Err(parse_disconnect(&payload)),
                Some(other) => {
                    return Err(SshError::Protocol(format!(
                        "expected KEX_ECDH_REPLY, got SSH message {other}"
                    )))
                }
                None => return Err(SshError::Protocol("empty SSH packet".to_string())),
            }
        };
        let mut reader = WireReader::new(&reply[1..]);
        let host_key_blob = reader.string().map_err(wire)?;
        let q_server = reader.string().map_err(wire)?;
        let signature_blob = reader.string().map_err(wire)?;
        reader.finish().map_err(wire)?;
        let q_server: [u8; 32] = q_server.try_into().map_err(|_| {
            SshError::Protocol("server curve25519 public key must be 32 bytes".to_string())
        })?;
        let host_key = parse_ed25519_host_key(host_key_blob)?;
        host_key_policy.verify(host_key_blob)?;
        let shared = secret.diffie_hellman(&PublicKey::from(q_server));
        let shared_bytes = shared.as_bytes();
        if shared_bytes.iter().all(|byte| *byte == 0) {
            return Err(SshError::Protocol(
                "curve25519 shared secret is all-zero".to_string(),
            ));
        }
        let exchange_hash = compute_exchange_hash(
            &version_client,
            &version_server,
            &client_kexinit,
            &server_kexinit,
            host_key_blob,
            &q_client,
            &q_server,
            shared_bytes,
        );
        verify_host_signature(&host_key, &exchange_hash, signature_blob)?;
        let session_id = exchange_hash;

        let mut newkeys = WireWriter::new();
        newkeys.u8(MSG_NEWKEYS);
        let packet = codec.encode_packet(newkeys.as_slice())?;
        stream.write_all(&packet).map_err(SshError::Transport)?;
        stream.flush().map_err(SshError::Transport)?;
        let keys = SessionKeys::derive(&exchange_hash, &session_id, shared_bytes);
        codec.install_out(
            &keys.key_client_to_server,
            &keys.iv_client_to_server,
            keys.mac_client_to_server,
        )?;

        loop {
            let payload = codec.read_packet(&mut stream)?;
            match payload.first().copied() {
                Some(MSG_NEWKEYS) => break,
                Some(MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED) => {}
                Some(MSG_DISCONNECT) => return Err(parse_disconnect(&payload)),
                Some(other) => {
                    return Err(SshError::Protocol(format!(
                        "expected NEWKEYS, got SSH message {other}"
                    )))
                }
                None => return Err(SshError::Protocol("empty SSH packet".to_string())),
            }
        }
        codec.install_in(
            &keys.key_server_to_client,
            &keys.iv_server_to_client,
            keys.mac_server_to_client,
        )?;

        let mut connection = Self {
            stream,
            codec,
            session_id,
            local_channel: 0,
            remote_channel: 0,
            remote_window: 0,
            remote_max_packet: 0,
            local_window: LOCAL_WINDOW_SIZE,
            pending_adjust: 0,
            recv_buf: VecDeque::new(),
            eof: false,
            closed: false,
        };
        connection.request_service("ssh-userauth")?;
        connection.authenticate(&target.username, &auth_methods)?;
        connection.open_sftp_channel()?;
        Ok(connection)
    }

    fn request_service(&mut self, service: &str) -> Result<(), SshError> {
        let mut writer = WireWriter::new();
        writer.u8(MSG_SERVICE_REQUEST);
        writer.name(service);
        self.send_packet(writer.as_slice())?;
        loop {
            let payload = self.codec.read_packet(&mut self.stream)?;
            match payload.first().copied() {
                Some(MSG_SERVICE_ACCEPT) => {
                    let mut reader = WireReader::new(&payload[1..]);
                    let accepted = reader.name().map_err(wire)?;
                    reader.finish().map_err(wire)?;
                    if accepted != service {
                        return Err(SshError::Protocol(format!(
                            "server accepted unexpected service `{accepted}`"
                        )));
                    }
                    return Ok(());
                }
                Some(
                    MSG_EXT_INFO | MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED | MSG_USERAUTH_BANNER,
                ) => {}
                Some(MSG_DISCONNECT) => return Err(parse_disconnect(&payload)),
                Some(other) => {
                    return Err(SshError::Protocol(format!(
                        "unexpected SSH message {other} while requesting service"
                    )))
                }
                None => return Err(SshError::Protocol("empty SSH packet".to_string())),
            }
        }
    }

    fn authenticate(&mut self, username: &str, methods: &[SshAuth]) -> Result<(), SshError> {
        for method in methods {
            let payload = match method {
                SshAuth::Password(password) => {
                    let mut writer = WireWriter::new();
                    writer.u8(MSG_USERAUTH_REQUEST);
                    writer.string(username.as_bytes());
                    writer.string(b"ssh-connection");
                    writer.string(b"password");
                    writer.bool(false);
                    writer.string(password.as_bytes());
                    writer.into_vec()
                }
                SshAuth::Ed25519Key(key) => {
                    let public = key.verifying_key().to_bytes();
                    let key_blob = ed25519_public_blob(&public);
                    let mut signed = WireWriter::new();
                    signed.string(&self.session_id);
                    signed.u8(MSG_USERAUTH_REQUEST);
                    signed.string(username.as_bytes());
                    signed.string(b"ssh-connection");
                    signed.string(b"publickey");
                    signed.bool(true);
                    signed.string(HOST_KEY_ALGORITHM.as_bytes());
                    signed.string(&key_blob);
                    let signature: Signature = key.sign(signed.as_slice());
                    let mut sig_blob_writer = WireWriter::new();
                    sig_blob_writer.string(HOST_KEY_ALGORITHM.as_bytes());
                    sig_blob_writer.string(&signature.to_bytes());
                    let mut writer = WireWriter::new();
                    writer.u8(MSG_USERAUTH_REQUEST);
                    writer.string(username.as_bytes());
                    writer.string(b"ssh-connection");
                    writer.string(b"publickey");
                    writer.bool(true);
                    writer.string(HOST_KEY_ALGORITHM.as_bytes());
                    writer.string(&key_blob);
                    writer.string(sig_blob_writer.as_slice());
                    writer.into_vec()
                }
            };
            self.send_packet(&payload)?;
            loop {
                let response = self.codec.read_packet(&mut self.stream)?;
                match response.first().copied() {
                    Some(MSG_USERAUTH_SUCCESS) => return Ok(()),
                    Some(MSG_USERAUTH_FAILURE) => break,
                    Some(
                        MSG_USERAUTH_BANNER | MSG_EXT_INFO | MSG_IGNORE | MSG_DEBUG
                        | MSG_UNIMPLEMENTED,
                    ) => {}
                    Some(MSG_USERAUTH_PK_OK) => {
                        return Err(SshError::Protocol(
                            "unexpected SSH_MSG_USERAUTH_PK_OK".to_string(),
                        ))
                    }
                    Some(MSG_DISCONNECT) => return Err(parse_disconnect(&response)),
                    Some(other) => {
                        return Err(SshError::Protocol(format!(
                            "unexpected SSH message {other} during authentication"
                        )))
                    }
                    None => return Err(SshError::Protocol("empty SSH packet".to_string())),
                }
            }
        }
        Err(SshError::Auth(format!(
            "authentication failed for user `{username}`"
        )))
    }

    fn send_packet(&mut self, payload: &[u8]) -> Result<(), SshError> {
        let bytes = self.codec.encode_packet(payload)?;
        self.stream.write_all(&bytes).map_err(SshError::Transport)?;
        self.stream.flush().map_err(SshError::Transport)
    }

    #[allow(clippy::too_many_lines)]
    fn open_sftp_channel(&mut self) -> Result<(), SshError> {
        let mut open = WireWriter::new();
        open.u8(MSG_CHANNEL_OPEN);
        open.name("session");
        open.u32(self.local_channel);
        open.u32(LOCAL_WINDOW_SIZE);
        open.u32(LOCAL_MAX_PACKET);
        self.send_packet(open.as_slice())?;
        loop {
            let payload = self.codec.read_packet(&mut self.stream)?;
            match payload.first().copied() {
                Some(MSG_CHANNEL_OPEN_CONFIRMATION) => {
                    let mut reader = WireReader::new(&payload[1..]);
                    let recipient = reader.u32().map_err(wire)?;
                    let sender = reader.u32().map_err(wire)?;
                    let window = reader.u32().map_err(wire)?;
                    let max_packet = reader.u32().map_err(wire)?;
                    reader.finish().map_err(wire)?;
                    if recipient != self.local_channel {
                        return Err(SshError::Protocol(
                            "channel open confirmation for unknown channel".to_string(),
                        ));
                    }
                    if max_packet == 0 {
                        return Err(SshError::Protocol(
                            "server offered a zero channel packet size".to_string(),
                        ));
                    }
                    self.remote_channel = sender;
                    self.remote_window = window;
                    self.remote_max_packet = max_packet;
                    break;
                }
                Some(MSG_CHANNEL_OPEN_FAILURE) => {
                    let mut reader = WireReader::new(&payload[1..]);
                    let _recipient = reader.u32().map_err(wire)?;
                    let reason = reader.u32().map_err(wire)?;
                    let description = reader.name().map_err(wire).unwrap_or("channel open failed");
                    return Err(SshError::Protocol(format!(
                        "SSH channel open refused (reason {reason}): {description}"
                    )));
                }
                Some(
                    MSG_EXT_INFO
                    | MSG_IGNORE
                    | MSG_DEBUG
                    | MSG_UNIMPLEMENTED
                    | MSG_CHANNEL_WINDOW_ADJUST,
                ) => {}
                Some(MSG_GLOBAL_REQUEST) => {
                    self.reply_global_request(&payload[1..])?;
                }
                Some(MSG_DISCONNECT) => return Err(parse_disconnect(&payload)),
                Some(other) => {
                    return Err(SshError::Protocol(format!(
                        "unexpected SSH message {other} while opening channel"
                    )))
                }
                None => return Err(SshError::Protocol("empty SSH packet".to_string())),
            }
        }
        let mut request = WireWriter::new();
        request.u8(MSG_CHANNEL_REQUEST);
        request.u32(self.remote_channel);
        request.name("subsystem");
        request.bool(true);
        request.name("sftp");
        self.send_packet(request.as_slice())?;
        loop {
            let payload = self.codec.read_packet(&mut self.stream)?;
            match payload.first().copied() {
                Some(MSG_CHANNEL_SUCCESS) => {
                    let mut reader = WireReader::new(&payload[1..]);
                    let recipient = reader.u32().map_err(wire)?;
                    if recipient == self.local_channel {
                        return Ok(());
                    }
                    return Err(SshError::Protocol(
                        "channel success for unknown channel".to_string(),
                    ));
                }
                Some(MSG_CHANNEL_FAILURE) => {
                    return Err(SshError::Protocol(
                        "server refused the sftp subsystem".to_string(),
                    ))
                }
                Some(MSG_EXT_INFO | MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED) => {}
                Some(MSG_GLOBAL_REQUEST) => {
                    self.reply_global_request(&payload[1..])?;
                }
                Some(MSG_CHANNEL_WINDOW_ADJUST) => {
                    let mut reader = WireReader::new(&payload[1..]);
                    let recipient = reader.u32().map_err(wire)?;
                    let bytes = reader.u32().map_err(wire)?;
                    reader.finish().map_err(wire)?;
                    if recipient != self.local_channel {
                        return Err(SshError::Protocol(
                            "window adjust for unknown channel".to_string(),
                        ));
                    }
                    self.remote_window = self.remote_window.saturating_add(bytes);
                }
                Some(MSG_DISCONNECT) => return Err(parse_disconnect(&payload)),
                Some(other) => {
                    return Err(SshError::Protocol(format!(
                        "unexpected SSH message {other} while starting subsystem"
                    )))
                }
                None => return Err(SshError::Protocol("empty SSH packet".to_string())),
            }
        }
    }

    fn reply_global_request(&mut self, body: &[u8]) -> Result<(), SshError> {
        let mut reader = WireReader::new(body);
        let _name = reader.name().map_err(wire)?;
        let want_reply = reader.bool().map_err(wire)?;
        if want_reply {
            let mut reply = WireWriter::new();
            reply.u8(MSG_REQUEST_FAILURE);
            self.send_packet(reply.as_slice())?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn pump_one(&mut self) -> Result<(), SshError> {
        let payload = self.codec.read_packet(&mut self.stream)?;
        if payload.is_empty() {
            return Err(SshError::Protocol("empty SSH packet".to_string()));
        }
        let (msg, body) = (payload[0], &payload[1..]);
        match msg {
            MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED | MSG_EXT_INFO | MSG_CHANNEL_SUCCESS
            | MSG_CHANNEL_FAILURE | MSG_REQUEST_SUCCESS | MSG_REQUEST_FAILURE => Ok(()),
            MSG_DISCONNECT => Err(parse_disconnect(&payload)),
            MSG_CHANNEL_DATA => {
                let mut reader = WireReader::new(body);
                let recipient = reader.u32().map_err(wire)?;
                let data = reader.string().map_err(wire)?;
                reader.finish().map_err(wire)?;
                if recipient != self.local_channel {
                    return Err(SshError::Protocol(
                        "channel data for unknown channel".to_string(),
                    ));
                }
                let len = u32::try_from(data.len())
                    .map_err(|_| SshError::Protocol("channel data too large".to_string()))?;
                if len > self.local_window {
                    return Err(SshError::Protocol(
                        "server exceeded the SSH channel receive window".to_string(),
                    ));
                }
                if self.recv_buf.len() + data.len() > LOCAL_WINDOW_SIZE as usize {
                    return Err(SshError::Protocol(
                        "SSH channel receive buffer exceeded its bound".to_string(),
                    ));
                }
                self.local_window -= len;
                self.recv_buf.extend(data);
                Ok(())
            }
            MSG_CHANNEL_EXTENDED_DATA => {
                let mut reader = WireReader::new(body);
                let recipient = reader.u32().map_err(wire)?;
                let _data_type = reader.u32().map_err(wire)?;
                let data = reader.string().map_err(wire)?;
                reader.finish().map_err(wire)?;
                if recipient != self.local_channel {
                    return Err(SshError::Protocol(
                        "channel extended data for unknown channel".to_string(),
                    ));
                }
                let len = u32::try_from(data.len())
                    .map_err(|_| SshError::Protocol("channel data too large".to_string()))?;
                if len > self.local_window {
                    return Err(SshError::Protocol(
                        "server exceeded the SSH channel receive window".to_string(),
                    ));
                }
                self.local_window -= len;
                self.pending_adjust = self.pending_adjust.saturating_add(len);
                self.flush_window_adjust()?;
                Ok(())
            }
            MSG_CHANNEL_WINDOW_ADJUST => {
                let mut reader = WireReader::new(body);
                let recipient = reader.u32().map_err(wire)?;
                let bytes = reader.u32().map_err(wire)?;
                reader.finish().map_err(wire)?;
                if recipient != self.local_channel {
                    return Err(SshError::Protocol(
                        "window adjust for unknown channel".to_string(),
                    ));
                }
                self.remote_window = self.remote_window.saturating_add(bytes);
                Ok(())
            }
            MSG_CHANNEL_EOF => {
                let mut reader = WireReader::new(body);
                let recipient = reader.u32().map_err(wire)?;
                reader.finish().map_err(wire)?;
                if recipient == self.local_channel {
                    self.eof = true;
                }
                Ok(())
            }
            MSG_CHANNEL_CLOSE => {
                let mut reader = WireReader::new(body);
                let recipient = reader.u32().map_err(wire)?;
                reader.finish().map_err(wire)?;
                if recipient == self.local_channel {
                    self.eof = true;
                    self.closed = true;
                }
                Ok(())
            }
            MSG_CHANNEL_REQUEST => {
                let mut reader = WireReader::new(body);
                let recipient = reader.u32().map_err(wire)?;
                let _request_type = reader.name().map_err(wire)?;
                let want_reply = reader.bool().map_err(wire)?;
                if recipient == self.local_channel && want_reply {
                    let mut reply = WireWriter::new();
                    reply.u8(MSG_CHANNEL_FAILURE);
                    reply.u32(self.remote_channel);
                    self.send_packet(reply.as_slice())?;
                }
                Ok(())
            }
            MSG_GLOBAL_REQUEST => {
                let mut reader = WireReader::new(body);
                let _name = reader.name().map_err(wire)?;
                let want_reply = reader.bool().map_err(wire)?;
                if want_reply {
                    let mut reply = WireWriter::new();
                    reply.u8(MSG_REQUEST_FAILURE);
                    self.send_packet(reply.as_slice())?;
                }
                Ok(())
            }
            other => Err(SshError::Protocol(format!(
                "unexpected SSH message {other} on the sftp channel"
            ))),
        }
    }

    fn flush_window_adjust(&mut self) -> Result<(), SshError> {
        if self.pending_adjust >= WINDOW_ADJUST_THRESHOLD && !self.closed {
            let amount = self.pending_adjust;
            let mut writer = WireWriter::new();
            writer.u8(MSG_CHANNEL_WINDOW_ADJUST);
            writer.u32(self.remote_channel);
            writer.u32(amount);
            self.send_packet(writer.as_slice())?;
            self.local_window = self.local_window.saturating_add(amount);
            self.pending_adjust = 0;
        }
        Ok(())
    }

    fn consume(&mut self, amount: usize) -> Result<(), SshError> {
        let amount = u32::try_from(amount)
            .map_err(|_| SshError::Protocol("channel consume overflow".to_string()))?;
        self.pending_adjust = self.pending_adjust.saturating_add(amount);
        self.flush_window_adjust()
    }

    /// Send bytes to the SFTP subsystem, honoring the peer channel
    /// window and maximum packet size.
    pub(crate) fn write_channel(&mut self, mut data: &[u8]) -> Result<(), SshError> {
        while !data.is_empty() {
            if self.closed {
                return Err(SshError::Protocol(
                    "SSH channel closed while writing".to_string(),
                ));
            }
            while self.remote_window == 0 {
                if self.eof || self.closed {
                    return Err(SshError::Protocol(
                        "SSH channel closed while waiting for window".to_string(),
                    ));
                }
                self.pump_one()?;
            }
            let window = usize::try_from(self.remote_window).unwrap_or(usize::MAX);
            let max_packet = usize::try_from(self.remote_max_packet)
                .unwrap_or(usize::MAX)
                .saturating_sub(64)
                .clamp(1024, MAX_CHANNEL_DATA_SEND);
            let chunk_len = data.len().min(max_packet).min(window);
            if chunk_len == 0 {
                return Err(SshError::Protocol(
                    "SSH channel window too small to send data".to_string(),
                ));
            }
            let mut writer = WireWriter::with_capacity(1 + 8 + chunk_len);
            writer.u8(MSG_CHANNEL_DATA);
            writer.u32(self.remote_channel);
            writer.string(&data[..chunk_len]);
            self.send_packet(writer.as_slice())?;
            self.remote_window -= u32::try_from(chunk_len).unwrap_or(u32::MAX);
            data = &data[chunk_len..];
        }
        Ok(())
    }

    /// Fill `out` with channel bytes from the SFTP subsystem.
    pub(crate) fn read_channel_exact(&mut self, out: &mut [u8]) -> Result<(), SshError> {
        let mut filled = 0usize;
        while filled < out.len() {
            if !self.recv_buf.is_empty() {
                let count = (out.len() - filled).min(self.recv_buf.len());
                for slot in &mut out[filled..filled + count] {
                    if let Some(byte) = self.recv_buf.pop_front() {
                        *slot = byte;
                    }
                }
                filled += count;
                self.consume(count)?;
                continue;
            }
            if self.eof || self.closed {
                return Err(SshError::Protocol(
                    "SSH channel closed before the expected data arrived".to_string(),
                ));
            }
            self.pump_one()?;
        }
        Ok(())
    }

    /// Send channel EOF/CLOSE (best effort) and close the socket.
    pub fn close(&mut self) {
        if !self.closed {
            let mut eof = WireWriter::new();
            eof.u8(MSG_CHANNEL_EOF);
            eof.u32(self.remote_channel);
            let _ = self.send_packet(eof.as_slice());
            let mut close = WireWriter::new();
            close.u8(MSG_CHANNEL_CLOSE);
            close.u32(self.remote_channel);
            let _ = self.send_packet(close.as_slice());
            self.closed = true;
        }
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

fn parse_disconnect(payload: &[u8]) -> SshError {
    let mut reader = WireReader::new(&payload[1..]);
    let reason = reader.u32().unwrap_or(0);
    let description = reader.name().unwrap_or("disconnected");
    let truncated: String = description.chars().take(200).collect();
    SshError::Protocol(format!(
        "server disconnected (reason {reason}): {truncated}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    const TEST_KEY_PEM: &str = include_str!("../tests/fixtures/ssh/id_ed25519_test");
    const TEST_KEY_PUB: &str = include_str!("../tests/fixtures/ssh/id_ed25519_test.pub");
    const TEST_KEY_ENC_PEM: &str = include_str!("../tests/fixtures/ssh/id_ed25519_encrypted_test");
    const TEST_KEY_ENC_PASSPHRASE: &str = "limnium-test-passphrase";

    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepted = thread::spawn(move || listener.accept().expect("accept").0);
        let sender = TcpStream::connect(addr).expect("connect");
        let receiver = accepted.join().expect("join");
        sender
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        (sender, receiver)
    }

    #[test]
    fn packet_framing_roundtrip_sequence_and_encryption() {
        let (mut sender, mut receiver) = socket_pair();
        let mut outbound = PacketCodec::new();
        let mut inbound = PacketCodec::new();

        let payload = b"hello SSH packet framing";
        let frame = outbound.encode_packet(payload).expect("encode");
        let total = u32::from_be_bytes(frame[..4].try_into().expect("len")) as usize;
        assert_eq!(frame.len(), 4 + total, "unencrypted frame length");
        assert_eq!((4 + total) % 8, 0, "unencrypted packet is 8-byte aligned");
        let padding = frame[4] as usize;
        assert!(padding >= 4, "minimum padding is 4 bytes");
        assert_eq!(frame[5..5 + payload.len()], payload[..]);
        sender.write_all(&frame).expect("write");
        sender.flush().expect("flush");
        let decoded = inbound.read_packet(&mut receiver).expect("read");
        assert_eq!(decoded, payload);
        assert_eq!(outbound.send_seq, 1);
        assert_eq!(inbound.recv_seq, 1);

        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let mac_key = [0x33u8; 32];
        outbound
            .install_out(&key, &iv, mac_key)
            .expect("install out");
        inbound.install_in(&key, &iv, mac_key).expect("install in");
        for index in 0..3u8 {
            let message = vec![index; 100 + index as usize];
            let frame = outbound.encode_packet(&message).expect("encode encrypted");
            assert_eq!(
                (frame.len() - MAC_LEN) % BLOCK_SIZE,
                0,
                "encrypted packet length is block aligned"
            );
            sender.write_all(&frame).expect("write");
            sender.flush().expect("flush");
            let decoded = inbound.read_packet(&mut receiver).expect("read encrypted");
            assert_eq!(decoded, message);
        }
        assert_eq!(outbound.send_seq, 4);
        assert_eq!(inbound.recv_seq, 4);
    }

    #[test]
    fn packet_mac_tamper_is_rejected() {
        let (mut sender, mut receiver) = socket_pair();
        let mut outbound = PacketCodec::new();
        let mut inbound = PacketCodec::new();
        let key = [0x44u8; 16];
        let iv = [0x55u8; 16];
        let mac_key = [0x66u8; 32];
        outbound.install_out(&key, &iv, mac_key).expect("out");
        inbound.install_in(&key, &iv, mac_key).expect("in");
        let mut frame = outbound.encode_packet(b"tamper me").expect("encode");
        let last = frame.len() - 1;
        frame[last] ^= 0x01;
        sender.write_all(&frame).expect("write");
        sender.flush().expect("flush");
        let error = inbound.read_packet(&mut receiver).expect_err("MAC rejects");
        assert!(error.to_string().contains("MAC"), "{error}");

        // A tampered body also fails MAC verification.
        let (mut sender, mut receiver) = socket_pair();
        let mut outbound = PacketCodec::new();
        let mut inbound = PacketCodec::new();
        outbound.install_out(&key, &iv, mac_key).expect("out");
        inbound.install_in(&key, &iv, mac_key).expect("in");
        let mut frame = outbound.encode_packet(b"tamper body").expect("encode");
        frame[8] ^= 0x80;
        sender.write_all(&frame).expect("write");
        sender.flush().expect("flush");
        assert!(
            inbound.read_packet(&mut receiver).is_err(),
            "tampered ciphertext must fail"
        );
    }

    #[test]
    fn packet_padding_rules_and_bounds() {
        for payload_len in [0usize, 1, 7, 16, 27, 100] {
            for block in [8usize, 16] {
                let padding = padding_length(payload_len, block);
                assert!(padding >= 4, "padding too small");
                assert_eq!((4 + 1 + payload_len + padding) % block, 0);
                assert!(padding < block + 4);
            }
        }
        let mut codec = PacketCodec::new();
        let oversized = vec![0u8; MAX_PACKET_LEN + 1];
        assert!(
            codec.encode_packet(&oversized).is_err(),
            "oversized payloads refused"
        );
    }

    #[test]
    fn kdf_matches_independent_reference_vector() {
        let mut shared = [0u8; 32];
        shared[0] = 0x80;
        for (index, byte) in shared.iter_mut().enumerate().skip(1) {
            *byte = (index - 1) as u8;
        }
        let exchange_hash: [u8; 32] = Sha256::digest(b"limnium-example-hash").into();
        let session_id: [u8; 32] = Sha256::digest(b"limnium-example-session").into();
        let k_mpint = wire_mpint(&shared);
        assert_eq!(
            k_mpint,
            vec![
                0, 0, 0, 33, 0, 0x80, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30
            ],
            "mpint layout"
        );
        let keys = SessionKeys::derive(&exchange_hash, &session_id, &shared);
        assert_eq!(
            keys.iv_client_to_server,
            hex("e5ca3a69585cee407383a07470fd1572")
        );
        assert_eq!(
            keys.iv_server_to_client,
            hex("ea921a8339b8dfb7e542384a01e1b02e")
        );
        assert_eq!(
            keys.key_client_to_server,
            hex("21d3e4183a10471e00ceb5245f24b1b8")
        );
        assert_eq!(
            keys.key_server_to_client,
            hex("7842894857d51ed587451c20f5a5cdd1")
        );
        assert_eq!(
            keys.mac_client_to_server.to_vec(),
            hex("32b2277f60887c3546d65178bf0e41c24dd42aaedd42192768c04bdd6fc656cd")
        );
        assert_eq!(
            keys.mac_server_to_client.to_vec(),
            hex("1c6f90638d9287514249cacd3d5baaf0622200ebe287efe0fb9eb1803bfa72bf")
        );
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn openssh_private_key_parsing_unencrypted_and_encrypted() {
        let signing = parse_openssh_ed25519_key(TEST_KEY_PEM, None).expect("parse key");
        let pub_line = TEST_KEY_PUB.split_whitespace().nth(1).expect("pub blob");
        let pub_blob = base64::engine::general_purpose::STANDARD
            .decode(pub_line)
            .expect("pub base64");
        let public = signing.verifying_key().to_bytes();
        assert_eq!(ed25519_public_blob(&public), pub_blob);
        let fingerprint = key_fingerprint(&pub_blob);
        let parsed = parse_fingerprint(&fingerprint).expect("parse fingerprint");
        assert_eq!(parsed, fingerprint_bytes(&pub_blob));

        let encrypted_minus =
            parse_openssh_ed25519_key(TEST_KEY_ENC_PEM, None).expect_err("passphrase required");
        assert!(
            encrypted_minus.to_string().contains("key_passphrase_ref"),
            "{encrypted_minus}"
        );
        let wrong = parse_openssh_ed25519_key(TEST_KEY_ENC_PEM, Some("wrong-passphrase"))
            .expect_err("wrong passphrase rejected");
        assert!(
            !wrong.to_string().contains("wrong-passphrase"),
            "passphrase must not leak: {wrong}"
        );
        let encrypted = parse_openssh_ed25519_key(TEST_KEY_ENC_PEM, Some(TEST_KEY_ENC_PASSPHRASE))
            .expect("encrypted key parses");
        let encrypted_pub = TEST_KEY_ENC_PEM; // ensure fixture loaded
        assert!(!encrypted_pub.is_empty(), "fixture loaded");
        assert_eq!(
            ed25519_public_blob(&encrypted.verifying_key().to_bytes()).len(),
            51
        );

        assert!(
            parse_openssh_ed25519_key("not a key", None).is_err(),
            "garbage rejected"
        );
        assert!(
            parse_fingerprint("MD5:00:11").is_err(),
            "MD5 fingerprints refused"
        );
    }

    #[test]
    fn known_hosts_matching_fails_closed() {
        let signing = parse_openssh_ed25519_key(TEST_KEY_PEM, None).expect("key");
        let blob = ed25519_public_blob(&signing.verifying_key().to_bytes());
        let encoded = base64::engine::general_purpose::STANDARD.encode(&blob);
        let known_hosts = format!(
            "# comment\n127.0.0.1 ssh-ed25519 {encoded} comment\nother.example ssh-ed25519 {encoded}\n"
        );
        let entries = parse_known_hosts(&known_hosts, "127.0.0.1", 22).expect("match");
        assert_eq!(entries, vec![blob.clone()]);
        let bracketed = format!("[127.0.0.1]:2222 ssh-ed25519 {encoded}\n");
        assert!(
            parse_known_hosts(&bracketed, "127.0.0.1", 2222).is_ok(),
            "non-default port bracket form"
        );
        let missing = parse_known_hosts(&bracketed, "127.0.0.1", 22).expect_err("no host");
        assert!(missing.to_string().contains("known_hosts"), "{missing}");
        let different = ed25519_public_blob(&[9u8; 32]);
        let policy = HostKeyPolicy {
            host: "127.0.0.1".to_string(),
            port: 22,
            fingerprint: None,
            known_hosts: vec![blob],
        };
        policy
            .verify(&ed25519_public_blob(&signing.verifying_key().to_bytes()))
            .expect("verify");
        let mismatch = policy
            .verify(&different)
            .expect_err("different key refused");
        assert!(mismatch.to_string().contains("known_hosts"), "{mismatch}");
    }

    #[test]
    fn credential_refs_are_redacted_and_validated() {
        let env_name = "LIMNIUM_TEST_SSH_REDACT_PASSWORD";
        std::env::set_var(env_name, "super-secret-password-value");
        let target = SshTarget {
            host: "127.0.0.1".to_string(),
            port: 22,
            username: "backup".to_string(),
            password_ref: Some(format!("env:{env_name}")),
            key_ref: None,
            key_passphrase_ref: None,
            host_key_fingerprint: Some(
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            ),
            known_hosts_ref: None,
            timeout_ms: 1000,
        };
        target.validate().expect("valid target");
        let auth = resolve_auth(&target).expect("resolve auth");
        let debug = format!("{auth:?}");
        assert!(!debug.contains("super-secret-password-value"), "{debug}");
        assert!(debug.contains("redacted"), "{debug}");
        let missing = SshTarget {
            password_ref: Some("env:LIMNIUM_TEST_SSH_MISSING_VALUE".to_string()),
            ..target.clone()
        };
        let error = resolve_auth(&missing).expect_err("missing env").to_string();
        assert!(error.contains("LIMNIUM_TEST_SSH_MISSING_VALUE"), "{error}");
        assert!(
            !error.contains("super-secret-password-value"),
            "secret must not leak: {error}"
        );
        let raw = SshTarget {
            password_ref: Some("raw-password-secret".to_string()),
            ..target.clone()
        };
        let error = raw
            .validate()
            .expect_err("raw secret reference rejected")
            .to_string();
        assert!(!error.contains("raw-password-secret"), "{error}");
        let no_host_key = SshTarget {
            host_key_fingerprint: None,
            ..target
        };
        assert!(
            no_host_key.validate().is_err(),
            "host key policy is required"
        );
    }
}
