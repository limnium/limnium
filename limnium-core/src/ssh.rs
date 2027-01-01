//! Minimal pure-Rust SSH-2 client transport for the SFTP provider (#105).
//!
//! A deliberately small, audited subset of SSH-2 (RFC 4251/4253/4254) so
//! the SFTP provider needs no C, assembly, or subprocess dependency:
//!
//! - KEX: `curve25519-sha256` (RFC 8731; also accepts the
//!   `curve25519-sha256@libssh.org` alias) with RFC 8308 `EXT_INFO` /
//!   `server-sig-algs` tolerance.
//! - Host keys: `ssh-ed25519`, `ecdsa-sha2-nistp256`,
//!   `ecdsa-sha2-nistp384`, `rsa-sha2-512`, `rsa-sha2-256`, and OpenSSH
//!   host certificates (`*-cert-v01@openssh.com`: CA signature, host
//!   type, validity window, and wildcard principals are checked),
//!   verified against a configured SHA-256 fingerprint and/or
//!   `known_hosts` reference (plain, negated, `@revoked`, wildcard,
//!   hashed `|1|salt|hash`, and `@cert-authority` entries) — fail
//!   closed, no TOFU. Legacy `ssh-rsa` (SHA-1) signatures are refused.
//! - Ciphers/MAC: `chacha20-poly1305@openssh.com` (OpenSSH's
//!   two-key `ChaCha20` + `Poly1305` construction, no separate MAC),
//!   `aes256-gcm@openssh.com` and `aes128-gcm@openssh.com` (RFC 5647
//!   AEAD, no separate MAC), `aes256-ctr` and `aes128-ctr` with
//!   `hmac-sha2-256` (RFC 4253 key derivation), negotiated by KEXINIT
//!   preference.
//! - Auth: `password`, `publickey` (Ed25519, ECDSA P-256/P-384, and
//!   RSA with `rsa-sha2-256`/`rsa-sha2-512`; unencrypted or bcrypt
//!   passphrase-protected OpenSSH private keys), `publickey` through a
//!   local ssh-agent (`SSH_AUTH_SOCK` or an explicit socket on Unix;
//!   `\\.\pipe\openssh-ssh-agent`, `SSH_AUTH_SOCK`, or an explicit pipe
//!   path on Windows), and
//!   `keyboard-interactive` (answering each prompt with the configured
//!   password). Credentials resolve from `env:VAR`, `file:PATH`, or
//!   `keychain:SERVICE/ACCOUNT` references and are never logged.
//! - One `session` channel with the `sftp` subsystem, or a chain of
//!   `direct-tcpip` channels to reach a target through `ProxyJump`
//!   hops (nested sessions over the forwarded channel stream).
//!
//! Everything else is refused during algorithm negotiation, and packet
//! sizes, windows, and timeouts are bounded.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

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
use rsa::sha2::{Sha256 as RsaSha256, Sha512 as RsaSha512};
use rsa::traits::PublicKeyParts as _;
use rsa::BoxedUint;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x25519_dalek::{EphemeralSecret, PublicKey};

use crate::ssh_agent::SshAgent;
use crate::ssh_config::MAX_PROXY_JUMP_HOPS;
use crate::wire::{WireReader, WireWriter};

type Aes128Ctr = Ctr128BE<Aes128>;
type Aes192Ctr = Ctr128BE<Aes192>;
type Aes256Ctr = Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;
type HmacSha1 = Hmac<Sha1>;

/// Client identification string sent in the version exchange.
pub const CLIENT_VERSION: &str = "SSH-2.0-Limnium_0.1";
/// Primary key-exchange algorithm name.
pub const KEX_ALGORITHM: &str = "curve25519-sha256";
/// Legacy alias for `curve25519-sha256`, accepted by common servers.
pub const KEX_ALGORITHM_LEGACY: &str = "curve25519-sha256@libssh.org";
/// Key-exchange algorithms offered, in preference order. Curve25519
/// stays first; NIST P-256/P-384 ECDH (RFC 5656) follow.
pub const KEX_ALGORITHMS: &[&str] = &[
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
];
/// Compression algorithms offered, in preference order. Both use
/// zlib (RFC 4253 §6.2); `zlib@openssh.com` delays activation until
/// after successful authentication, while `zlib` activates right
/// after `NEWKEYS`.
pub const COMPRESSION_ALGORITHMS: &[&str] = &["zlib@openssh.com", "zlib", "none"];
/// Host-key algorithm name (Ed25519).
pub const HOST_KEY_ALGORITHM: &str = "ssh-ed25519";
/// Host-key algorithms offered (plain keys), in preference order.
pub const HOST_KEY_ALGORITHMS: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "rsa-sha2-512",
    "rsa-sha2-256",
];
/// OpenSSH host-certificate key algorithms offered (in preference
/// order); verified against a trusted `@cert-authority` key in
/// `known_hosts` (or a pinned certificate fingerprint).
pub const HOST_KEY_CERT_ALGORITHMS: &[&str] = &[
    "ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "rsa-sha2-256-cert-v01@openssh.com",
];
/// Cipher algorithm name (retained for API compatibility).
pub const CIPHER_ALGORITHM: &str = "aes128-ctr";
/// Cipher algorithms offered, in preference order.
pub const CIPHER_ALGORITHMS: &[&str] = &[
    "chacha20-poly1305@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-ctr",
    "aes192-ctr",
    "aes128-ctr",
];
/// Message authentication algorithm name (retained for API compatibility).
pub const MAC_ALGORITHM: &str = "hmac-sha2-256";
/// Message authentication algorithms offered, in preference order.
/// Encrypt-then-MAC variants are preferred, then the strongest HMAC;
/// legacy SHA-1 MACs are intentionally not offered.
pub const MAC_ALGORITHMS: &[&str] = &[
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512",
    "hmac-sha2-256",
];
/// Default connect/read/write timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

const BLOCK_SIZE: usize = 16;
#[cfg(test)]
const MAC_LEN: usize = 32;
const MAX_PACKET_LEN: usize = 256 * 1024;
/// Maximum decompressed SSH packet payload accepted from a peer; bounds
/// zlib expansion (compression bombs) to the same size as the framed
/// packet limit.
const MAX_DECOMPRESSED_PAYLOAD: usize = MAX_PACKET_LEN;
const MAX_VERSION_LINE: usize = 255;
const MAX_PREAMBLE_LINES: usize = 32;
const LOCAL_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
const LOCAL_MAX_PACKET: u32 = 64 * 1024;
const MAX_CHANNEL_DATA_SEND: usize = 16 * 1024;
const WINDOW_ADJUST_THRESHOLD: u32 = LOCAL_WINDOW_SIZE / 2;
const MAX_EXT_INFO_ENTRIES: usize = 256;
const MAX_KBDINT_PROMPTS: usize = 32;
const GCM_TAG_LEN: usize = 16;
const GCM_NONCE_LEN: usize = 12;
const CHACHA_KEY_LEN: usize = 64;
const CHACHA_TAG_LEN: usize = 16;
const CHACHA_BLOCK_SIZE: usize = 8;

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
const MSG_USERAUTH_INFO_REQUEST: u8 = 60;
const MSG_USERAUTH_INFO_RESPONSE: u8 = 61;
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
    /// Optional OpenSSH user-certificate public file reference
    /// (`env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT`) paired
    /// with `key_ref`; the certificate blob is sent in `publickey`
    /// authentication requests instead of the plain key blob.
    pub key_cert_ref: Option<String>,
    pub host_key_fingerprint: Option<String>,
    pub known_hosts_ref: Option<String>,
    pub timeout_ms: u64,
    /// Use a local ssh-agent (`SSH_AUTH_SOCK` on Unix;
    /// `\\.\pipe\openssh-ssh-agent` or `SSH_AUTH_SOCK` on Windows) for
    /// publickey auth.
    pub agent: bool,
    /// Optional explicit local ssh-agent socket/pipe path; defaults to
    /// `SSH_AUTH_SOCK` when `agent` is true (and, on Windows, to
    /// `\\.\pipe\openssh-ssh-agent` when `SSH_AUTH_SOCK` is unset).
    pub agent_socket: Option<String>,
    /// Ordered `ProxyJump` hop chain (closest to the client first). Each
    /// hop is a full `SshTarget` whose own `jumps` list must be empty.
    pub jumps: Vec<SshTarget>,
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
        if self.password_ref.is_none() && self.key_ref.is_none() && !self.agent {
            return Err(SshError::Config(
                "SFTP transport needs password_ref, key_ref, or agent".to_string(),
            ));
        }
        if let Some(socket) = &self.agent_socket {
            if socket.trim().is_empty() || socket.chars().any(char::is_control) {
                return Err(SshError::Config(
                    "invalid ssh-agent socket path".to_string(),
                ));
            }
        }
        if self.jumps.len() > MAX_PROXY_JUMP_HOPS {
            return Err(SshError::Config(format!(
                "SFTP proxy jump chain exceeds {MAX_PROXY_JUMP_HOPS} hops"
            )));
        }
        for (index, hop) in self.jumps.iter().enumerate() {
            if !hop.jumps.is_empty() {
                return Err(SshError::Config(format!(
                    "jump hop {} must not contain a nested jump chain",
                    index + 1
                )));
            }
            hop.validate().map_err(|error| match error {
                SshError::Config(message) => {
                    SshError::Config(format!("jump hop {}: {message}", index + 1))
                }
                other => other,
            })?;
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
        if let Some(reference) = &self.key_cert_ref {
            if self.key_ref.is_none() {
                return Err(SshError::Config(
                    "key_cert_ref requires key_ref".to_string(),
                ));
            }
            validate_credential_ref(reference, "key_cert_ref")?;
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

/// Validate an `env:VAR` / `file:PATH` / `keychain:SERVICE/ACCOUNT`
/// credential reference.
pub(crate) fn validate_credential_ref(reference: &str, field: &str) -> Result<(), SshError> {
    crate::target::validate_token_ref(reference).map_err(|error| {
        SshError::Config(format!(
            "{field}: {error} (use env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT references, \
             never raw secrets)"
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
    /// ECDSA NIST P-256 private key (OpenSSH key file).
    EcdsaP256Key(P256SigningKey),
    /// ECDSA NIST P-384 private key (OpenSSH key file).
    EcdsaP384Key(P384SigningKey),
    /// RSA private key (OpenSSH key file; SHA-2 signatures).
    RsaKey(rsa::PrivateKey),
    /// Use identities from a local ssh-agent (`SSH_AUTH_SOCK` or the
    /// configured socket path).
    Agent,
    /// A private key paired with an OpenSSH user certificate
    /// (`*-cert-v01@openssh.com`); the certificate blob is sent as the
    /// `publickey` key blob and the signature is made with the private
    /// key.
    UserCertificate {
        key: Box<SshAuth>,
        cert: Box<UserCertificate>,
    },
}

/// Parsed and validated OpenSSH user certificate ready to present for
/// `publickey` authentication.
#[derive(Clone, Debug)]
pub struct UserCertificate {
    /// Full certificate blob sent as the public-key blob.
    blob: Vec<u8>,
    /// Certificate blob type (e.g. `ssh-ed25519-cert-v01@openssh.com`).
    key_type: String,
    /// Canonical plain public-key blob of the certified key.
    plain_blob: Vec<u8>,
}

impl fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("SshAuth::Password(<redacted>)"),
            Self::Ed25519Key(_) => f.write_str("SshAuth::Ed25519Key(<redacted>)"),
            Self::EcdsaP256Key(_) => f.write_str("SshAuth::EcdsaP256Key(<redacted>)"),
            Self::EcdsaP384Key(_) => f.write_str("SshAuth::EcdsaP384Key(<redacted>)"),
            Self::RsaKey(_) => f.write_str("SshAuth::RsaKey(<redacted>)"),
            Self::Agent => f.write_str("SshAuth::Agent"),
            Self::UserCertificate { .. } => f.write_str("SshAuth::UserCertificate(<redacted>)"),
        }
    }
}

fn parse_certificate_text(text: &str) -> Result<Vec<u8>, SshError> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(algorithm) = fields.next() else {
            continue;
        };
        let Some(encoded) = fields.next() else {
            return Err(credentials_error(
                "certificate file line is missing the base64 blob",
            ));
        };
        let blob = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| credentials_error("certificate file blob is not valid base64"))?;
        let mut reader = WireReader::new(&blob);
        let blob_type = reader
            .name()
            .map_err(|error| credentials_error(format!("certificate blob: {error}")))?;
        let expected_type = match algorithm {
            "rsa-sha2-512-cert-v01@openssh.com" | "rsa-sha2-256-cert-v01@openssh.com" => {
                "ssh-rsa-cert-v01@openssh.com"
            }
            other => other,
        };
        if blob_type != expected_type {
            return Err(credentials_error(format!(
                "certificate file algorithm `{algorithm}` does not match blob type `{blob_type}`"
            )));
        }
        return Ok(blob);
    }
    Err(credentials_error(
        "certificate file contains no certificate",
    ))
}

fn load_user_certificate(
    blob: Vec<u8>,
    username: &str,
    now: u64,
) -> Result<UserCertificate, SshError> {
    let certificate = parse_certificate(None, &blob, "user", credentials_error)?;
    certificate.verify_user(&blob, username, now, credentials_error)?;
    Ok(UserCertificate {
        key_type: certificate.key_type,
        plain_blob: certificate.plain_blob,
        blob,
    })
}

fn current_unix_time(error: fn(String) -> SshError) -> Result<u64, SshError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| error("system clock is before the Unix epoch".to_string()))
}

fn private_auth_public_blob(auth: &SshAuth) -> Option<Vec<u8>> {
    match auth {
        SshAuth::Ed25519Key(key) => Some(ed25519_public_blob(&key.verifying_key().to_bytes())),
        SshAuth::EcdsaP256Key(key) => {
            let point = key.verifying_key().to_sec1_point(false);
            Some(ecdsa_public_blob(
                "ecdsa-sha2-nistp256",
                "nistp256",
                point.as_bytes(),
            ))
        }
        SshAuth::EcdsaP384Key(key) => {
            let point = key.verifying_key().to_sec1_point(false);
            Some(ecdsa_public_blob(
                "ecdsa-sha2-nistp384",
                "nistp384",
                point.as_bytes(),
            ))
        }
        SshAuth::RsaKey(key) => {
            let public = key.as_public_key();
            let modulus = public.n().to_be_bytes_trimmed_vartime();
            let exponent = public.e().to_be_bytes_trimmed_vartime();
            Some(rsa_public_blob(&modulus, &exponent))
        }
        SshAuth::Password(_) | SshAuth::Agent | SshAuth::UserCertificate { .. } => None,
    }
}

/// Resolve the configured auth references in memory (key first, then
/// agent, then password fallback).
pub(crate) fn resolve_auth(target: &SshTarget) -> Result<Vec<SshAuth>, SshError> {
    let mut methods = Vec::new();
    if let Some(reference) = &target.key_ref {
        let key_text = resolve_credential_ref(reference, "key_ref")?;
        let passphrase = match &target.key_passphrase_ref {
            Some(reference) => Some(resolve_credential_ref(reference, "key_passphrase_ref")?),
            None => None,
        };
        let mut key = parse_openssh_key(&key_text, passphrase.as_deref())?;
        if let Some(reference) = &target.key_cert_ref {
            let cert_text = resolve_credential_ref(reference, "key_cert_ref")?;
            let blob = parse_certificate_text(&cert_text).map_err(|error| {
                credentials_error(format!("key_cert_ref: {}", ssh_error_message(&error)))
            })?;
            let now =
                current_unix_time(|message| credentials_error(format!("key_cert_ref: {message}")))?;
            let cert = load_user_certificate(blob, &target.username, now).map_err(|error| {
                credentials_error(format!("key_cert_ref: {}", ssh_error_message(&error)))
            })?;
            let Some(public) = private_auth_public_blob(&key) else {
                return Err(credentials_error(
                    "key_cert_ref requires a publickey private key",
                ));
            };
            if public != cert.plain_blob {
                return Err(credentials_error(
                    "user certificate does not match the configured private key",
                ));
            }
            key = SshAuth::UserCertificate {
                key: Box::new(key),
                cert: Box::new(cert),
            };
        }
        methods.push(key);
    }
    if target.agent {
        methods.push(SshAuth::Agent);
    }
    if let Some(reference) = &target.password_ref {
        let password = resolve_credential_ref(reference, "password_ref")?;
        methods.push(SshAuth::Password(password));
    }
    Ok(methods)
}

fn credentials_error(message: impl Into<String>) -> SshError {
    SshError::Credentials(message.into())
}

fn ssh_error_message(error: &SshError) -> String {
    match error {
        SshError::Config(message)
        | SshError::Credentials(message)
        | SshError::HostKey(message)
        | SshError::Auth(message)
        | SshError::Protocol(message) => message.clone(),
        SshError::Transport(error) => error.to_string(),
    }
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

/// Parse an OpenSSH private key (`openssh-key-v1`, unencrypted or
/// bcrypt/aes-ctr passphrase encrypted). Supports `ssh-ed25519`,
/// `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, and `ssh-rsa`.
pub(crate) fn parse_openssh_key(text: &str, passphrase: Option<&str>) -> Result<SshAuth, SshError> {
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

/// Parse an OpenSSH Ed25519 private key (test compatibility wrapper).
#[cfg(test)]
pub(crate) fn parse_openssh_ed25519_key(
    text: &str,
    passphrase: Option<&str>,
) -> Result<SigningKey, SshError> {
    match parse_openssh_key(text, passphrase)? {
        SshAuth::Ed25519Key(key) => Ok(key),
        _ => Err(credentials_error(
            "expected an ssh-ed25519 OpenSSH private key",
        )),
    }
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

/// Strip an SSH `mpint`'s positive sign byte and leading zeroes,
/// returning big-endian magnitude bytes. Negative values are rejected.
fn mpint_positive_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw[0] & 0x80 != 0 {
        return Err("negative SSH mpint".to_string());
    }
    let start = raw.iter().position(|byte| *byte != 0).unwrap_or(raw.len());
    Ok(raw[start..].to_vec())
}

fn mpint_to_scalar(raw: &[u8], width: usize, label: &str) -> Result<Vec<u8>, SshError> {
    let positive = mpint_positive_bytes(raw)
        .map_err(|error| credentials_error(format!("{label}: {error}")))?;
    if positive.is_empty() || positive.len() > width {
        return Err(credentials_error(format!(
            "{label}: invalid private scalar length"
        )));
    }
    let mut scalar = vec![0u8; width];
    scalar[width - positive.len()..].copy_from_slice(&positive);
    Ok(scalar)
}

fn uint_from_mpint(raw: &[u8], label: &str) -> Result<BoxedUint, SshError> {
    let positive = mpint_positive_bytes(raw)
        .map_err(|error| credentials_error(format!("{label}: {error}")))?;
    if positive.is_empty() {
        return Err(credentials_error(format!(
            "{label}: RSA component must be non-zero"
        )));
    }
    let bits = u32::try_from(positive.len().saturating_mul(8))
        .map_err(|_| credentials_error(format!("{label}: RSA component too large")))?;
    BoxedUint::from_be_slice(&positive, bits)
        .map_err(|_| credentials_error(format!("{label}: invalid RSA component")))
}

fn check_openssh_padding(padding: &[u8]) -> Result<(), SshError> {
    for (index, byte) in padding.iter().enumerate() {
        let expected = u8::try_from((index + 1) % 256).unwrap_or(0);
        if *byte != expected {
            return Err(SshError::Credentials(
                "OpenSSH private key padding is corrupt".to_string(),
            ));
        }
    }
    Ok(())
}

fn parse_ed25519_private_section(
    public_blob: &[u8],
    public_key: &[u8],
    private_key: &[u8],
) -> Result<SshAuth, SshError> {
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
    Ok(SshAuth::Ed25519Key(signing))
}

fn parse_ecdsa_private_section(
    public_blob: &[u8],
    key_type: &str,
    curve: &str,
    public_point: &[u8],
    scalar_raw: &[u8],
) -> Result<SshAuth, SshError> {
    let expected_curve = match key_type {
        "ecdsa-sha2-nistp256" => "nistp256",
        "ecdsa-sha2-nistp384" => "nistp384",
        other => {
            return Err(SshError::Credentials(format!(
                "unsupported OpenSSH ECDSA key type `{other}`"
            )))
        }
    };
    if curve != expected_curve {
        return Err(SshError::Credentials(format!(
            "OpenSSH {key_type} key has curve `{curve}` (expected `{expected_curve}`)"
        )));
    }
    let mut blob = WireReader::new(public_blob);
    let blob_type = blob.name().map_err(wire)?;
    let blob_curve = blob.name().map_err(wire)?;
    let blob_point = blob.string().map_err(wire)?;
    blob.finish().map_err(wire)?;
    if blob_type != key_type || blob_curve != curve || blob_point != public_point {
        return Err(SshError::Credentials(
            "OpenSSH private key public blob does not match its private key".to_string(),
        ));
    }
    if key_type == "ecdsa-sha2-nistp256" {
        let scalar = mpint_to_scalar(scalar_raw, 32, "ecdsa-sha2-nistp256")?;
        let signing = P256SigningKey::from_slice(&scalar)
            .map_err(|_| credentials_error("invalid ECDSA P-256 private scalar"))?;
        let point = signing.verifying_key().to_sec1_point(false);
        if point.as_bytes() != public_point {
            return Err(SshError::Credentials(
                "OpenSSH private key does not match its public key".to_string(),
            ));
        }
        Ok(SshAuth::EcdsaP256Key(signing))
    } else {
        let scalar = mpint_to_scalar(scalar_raw, 48, "ecdsa-sha2-nistp384")?;
        let signing = P384SigningKey::from_slice(&scalar)
            .map_err(|_| credentials_error("invalid ECDSA P-384 private scalar"))?;
        let point = signing.verifying_key().to_sec1_point(false);
        if point.as_bytes() != public_point {
            return Err(SshError::Credentials(
                "OpenSSH private key does not match its public key".to_string(),
            ));
        }
        Ok(SshAuth::EcdsaP384Key(signing))
    }
}

fn parse_rsa_private_section(
    public_blob: &[u8],
    n_raw: &[u8],
    e_raw: &[u8],
    d_raw: &[u8],
    p_raw: &[u8],
    q_raw: &[u8],
) -> Result<SshAuth, SshError> {
    let modulus = uint_from_mpint(n_raw, "RSA n")?;
    let exponent = uint_from_mpint(e_raw, "RSA e")?;
    let private_exponent = uint_from_mpint(d_raw, "RSA d")?;
    let prime1 = uint_from_mpint(p_raw, "RSA p")?;
    let prime2 = uint_from_mpint(q_raw, "RSA q")?;
    let key =
        rsa::PrivateKey::from_components(modulus, exponent, private_exponent, vec![prime1, prime2])
            .map_err(|_| credentials_error("invalid RSA OpenSSH private key"))?;
    let mut blob = WireReader::new(public_blob);
    let blob_type = blob.name().map_err(wire)?;
    let blob_exponent = mpint_positive_bytes(blob.string().map_err(wire)?)
        .map_err(|error| credentials_error(format!("RSA public blob: {error}")))?;
    let blob_modulus = mpint_positive_bytes(blob.string().map_err(wire)?)
        .map_err(|error| credentials_error(format!("RSA public blob: {error}")))?;
    blob.finish().map_err(wire)?;
    let public = key.as_public_key();
    let key_exponent = public.e().to_be_bytes_trimmed_vartime();
    let key_modulus = public.n().to_be_bytes_trimmed_vartime();
    if blob_type != "ssh-rsa"
        || blob_exponent.as_slice() != key_exponent.as_ref()
        || blob_modulus.as_slice() != key_modulus.as_ref()
    {
        return Err(SshError::Credentials(
            "OpenSSH private key public blob does not match its private key".to_string(),
        ));
    }
    Ok(SshAuth::RsaKey(key))
}

fn parse_openssh_private_section(public_blob: &[u8], private: &[u8]) -> Result<SshAuth, SshError> {
    let mut reader = WireReader::new(private);
    let check_a = reader.u32().map_err(wire)?;
    let check_b = reader.u32().map_err(wire)?;
    if check_a != check_b {
        return Err(SshError::Credentials(
            "OpenSSH private key checkint mismatch (wrong passphrase?)".to_string(),
        ));
    }
    let key_type = reader.name().map_err(wire)?.to_string();
    let result = match key_type.as_str() {
        HOST_KEY_ALGORITHM => {
            let public_key = reader.string().map_err(wire)?;
            let private_key = reader.string().map_err(wire)?;
            let _comment = reader.string().map_err(wire)?;
            check_openssh_padding(reader.rest())?;
            parse_ed25519_private_section(public_blob, public_key, private_key)
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" => {
            let curve = reader.name().map_err(wire)?.to_string();
            let public_point = reader.string().map_err(wire)?.to_vec();
            let scalar_raw = reader.string().map_err(wire)?.to_vec();
            let _comment = reader.string().map_err(wire)?;
            check_openssh_padding(reader.rest())?;
            parse_ecdsa_private_section(public_blob, &key_type, &curve, &public_point, &scalar_raw)
        }
        "ssh-rsa" => {
            let n_raw = reader.string().map_err(wire)?.to_vec();
            let e_raw = reader.string().map_err(wire)?.to_vec();
            let d_raw = reader.string().map_err(wire)?.to_vec();
            let _iqmp = reader.string().map_err(wire)?;
            let p_raw = reader.string().map_err(wire)?.to_vec();
            let q_raw = reader.string().map_err(wire)?.to_vec();
            let _comment = reader.string().map_err(wire)?;
            check_openssh_padding(reader.rest())?;
            parse_rsa_private_section(public_blob, &n_raw, &e_raw, &d_raw, &p_raw, &q_raw)
        }
        other => Err(SshError::Credentials(format!(
            "unsupported OpenSSH private key type `{other}` \
             (supported: ssh-ed25519, ecdsa-sha2-nistp256, ecdsa-sha2-nistp384, ssh-rsa)"
        ))),
    };
    result
}

fn ed25519_public_blob(public_key: &[u8; 32]) -> Vec<u8> {
    let mut writer = WireWriter::new();
    writer.string(HOST_KEY_ALGORITHM.as_bytes());
    writer.string(public_key);
    writer.into_vec()
}

fn ecdsa_public_blob(algorithm: &str, curve: &str, point: &[u8]) -> Vec<u8> {
    let mut writer = WireWriter::new();
    writer.name(algorithm);
    writer.name(curve);
    writer.string(point);
    writer.into_vec()
}

fn rsa_public_blob(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let mut writer = WireWriter::new();
    writer.name("ssh-rsa");
    writer.mpint(exponent);
    writer.mpint(modulus);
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

#[derive(Debug)]
struct KnownHosts {
    keys: Vec<Vec<u8>>,
    revoked: Vec<Vec<u8>>,
    /// `@cert-authority` CA public-key blobs trusted for this host.
    cert_authorities: Vec<Vec<u8>>,
}

struct HostKeyPolicy {
    host: String,
    port: u16,
    fingerprint: Option<[u8; 32]>,
    known_hosts: Option<KnownHosts>,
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
                Some(parse_known_hosts(&text, &target.host, target.port)?)
            }
            None => None,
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
        if let Some(known_hosts) = &self.known_hosts {
            if known_hosts.revoked.iter().any(|entry| entry == blob) {
                return Err(SshError::HostKey(format!(
                    "host key for {}:{} is marked @revoked in known_hosts",
                    self.host, self.port
                )));
            }
            if !known_hosts.keys.iter().any(|entry| entry == blob) {
                return Err(SshError::HostKey(format!(
                    "host key for {}:{} does not match known_hosts",
                    self.host, self.port
                )));
            }
        }
        Ok(())
    }

    /// Verify a host certificate: optional pinned fingerprint, CA
    /// signature, host type, validity window, principal (wildcard)
    /// match, and a trusted `@cert-authority` in `known_hosts`.
    fn verify_certificate(
        &self,
        certificate: &OpenSshCertificate,
        blob: &[u8],
        now: u64,
    ) -> Result<(), SshError> {
        if let Some(expected) = &self.fingerprint {
            let actual = fingerprint_bytes(blob);
            if actual != *expected {
                return Err(SshError::HostKey(format!(
                    "host certificate fingerprint mismatch for {}:{} (expected {}, got {})",
                    self.host,
                    self.port,
                    key_fingerprint_of(expected),
                    key_fingerprint(blob)
                )));
            }
        }
        certificate.verify(blob, &self.host, now)?;
        if let Some(known_hosts) = &self.known_hosts {
            if known_hosts.revoked.iter().any(|entry| entry == blob) {
                return Err(SshError::HostKey(format!(
                    "host key for {}:{} is marked @revoked in known_hosts",
                    self.host, self.port
                )));
            }
            if !known_hosts
                .cert_authorities
                .iter()
                .any(|authority| authority == &certificate.signature_key_blob)
            {
                return Err(SshError::HostKey(format!(
                    "host certificate for {}:{} is not signed by a @cert-authority in known_hosts",
                    self.host, self.port
                )));
            }
        }
        Ok(())
    }

    /// Host-key algorithms offered in KEXINIT: certificate algorithms
    /// first when a `@cert-authority` entry is configured for this host
    /// (so a server offering both uses its certificate), otherwise
    /// plain host keys first with certificate algorithms appended so
    /// certificate-only servers are still reachable.
    fn host_key_algorithms(&self) -> Vec<&'static str> {
        let has_cert_authority = self
            .known_hosts
            .as_ref()
            .is_some_and(|known| !known.cert_authorities.is_empty());
        let mut algorithms =
            Vec::with_capacity(HOST_KEY_ALGORITHMS.len() + HOST_KEY_CERT_ALGORITHMS.len());
        if has_cert_authority {
            algorithms.extend_from_slice(HOST_KEY_CERT_ALGORITHMS);
            algorithms.extend_from_slice(HOST_KEY_ALGORITHMS);
        } else {
            algorithms.extend_from_slice(HOST_KEY_ALGORITHMS);
            algorithms.extend_from_slice(HOST_KEY_CERT_ALGORITHMS);
        }
        algorithms
    }
}

fn key_fingerprint_of(digest: &[u8; 32]) -> String {
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

fn known_host_candidates(host: &str, port: u16) -> Vec<String> {
    if port == 22 {
        vec![host.to_string()]
    } else if host.starts_with('[') {
        vec![format!("{host}:{port}")]
    } else {
        vec![format!("[{host}]:{port}")]
    }
}

pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let text: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star: Option<usize> = None;
    let mut star_match = 0usize;
    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star = Some(pi);
            pi += 1;
            star_match = ti;
        } else if let Some(star_index) = star {
            pi = star_index + 1;
            star_match += 1;
            ti = star_match;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn decode_known_hosts_base64(text: &str, host: &str, port: u16) -> Result<Vec<u8>, SshError> {
    let trimmed = text.trim_end_matches('=');
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(trimmed.as_bytes())
        .map_err(|_| {
            SshError::Credentials(format!(
                "known_hosts entry for {host}:{port} is not valid base64"
            ))
        })
}

fn match_hashed_host(
    body: &str,
    candidates: &[String],
    host: &str,
    port: u16,
) -> Result<bool, SshError> {
    let rest = body.strip_prefix("|1|").unwrap_or(body);
    let (salt_b64, hash_b64) = rest.split_once('|').ok_or_else(|| {
        SshError::Credentials(format!(
            "hashed known_hosts entry for {host}:{port} is malformed"
        ))
    })?;
    let salt = decode_known_hosts_base64(salt_b64, host, port)?;
    let expected = decode_known_hosts_base64(hash_b64, host, port)?;
    if salt.is_empty() || expected.len() != 20 {
        return Err(SshError::Credentials(format!(
            "hashed known_hosts entry for {host}:{port} is malformed"
        )));
    }
    for candidate in candidates {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(&salt)
            .map_err(|_| SshError::Credentials("invalid known_hosts salt".to_string()))?;
        mac.update(candidate.as_bytes());
        let digest = mac.finalize().into_bytes();
        if constant_time_eq(&digest, &expected) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn known_hosts_line_matches(
    hosts: &str,
    candidates: &[String],
    host: &str,
    port: u16,
) -> Result<bool, SshError> {
    let mut positive = false;
    for pattern in hosts.split(',') {
        if pattern.is_empty() {
            continue;
        }
        let (negated, body) = match pattern.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, pattern),
        };
        let matched = if body.starts_with("|1|") {
            match_hashed_host(body, candidates, host, port)?
        } else {
            candidates
                .iter()
                .any(|candidate| glob_match(body, candidate))
        };
        if matched && negated {
            return Ok(false);
        }
        if matched {
            positive = true;
        }
    }
    Ok(positive)
}

fn validate_known_hosts_blob(
    key_type: &str,
    blob: &[u8],
    host: &str,
    port: u16,
) -> Result<bool, SshError> {
    let invalid = || {
        SshError::Credentials(format!(
            "known_hosts entry for {host}:{port} is not a valid {key_type} key"
        ))
    };
    match key_type {
        "ssh-ed25519" => {
            let mut reader = WireReader::new(blob);
            let blob_type = reader.name().map_err(|_| invalid())?;
            let key = reader.string().map_err(|_| invalid())?;
            reader.finish().map_err(|_| invalid())?;
            if blob_type != "ssh-ed25519" || key.len() != 32 {
                return Err(invalid());
            }
            Ok(true)
        }
        "ecdsa-sha2-nistp256" => {
            let mut reader = WireReader::new(blob);
            let blob_type = reader.name().map_err(|_| invalid())?;
            let curve = reader.name().map_err(|_| invalid())?;
            let point = reader.string().map_err(|_| invalid())?;
            reader.finish().map_err(|_| invalid())?;
            if blob_type != key_type
                || curve != "nistp256"
                || P256VerifyingKey::from_sec1_bytes(point).is_err()
            {
                return Err(invalid());
            }
            Ok(true)
        }
        "ecdsa-sha2-nistp384" => {
            let mut reader = WireReader::new(blob);
            let blob_type = reader.name().map_err(|_| invalid())?;
            let curve = reader.name().map_err(|_| invalid())?;
            let point = reader.string().map_err(|_| invalid())?;
            reader.finish().map_err(|_| invalid())?;
            if blob_type != key_type
                || curve != "nistp384"
                || P384VerifyingKey::from_sec1_bytes(point).is_err()
            {
                return Err(invalid());
            }
            Ok(true)
        }
        "ssh-rsa" => {
            let mut reader = WireReader::new(blob);
            let blob_type = reader.name().map_err(|_| invalid())?;
            let e_raw = reader.string().map_err(|_| invalid())?.to_vec();
            let n_raw = reader.string().map_err(|_| invalid())?.to_vec();
            reader.finish().map_err(|_| invalid())?;
            if blob_type != "ssh-rsa" {
                return Err(invalid());
            }
            let e = uint_from_mpint(&e_raw, "known_hosts RSA e").map_err(|_| invalid())?;
            let n = uint_from_mpint(&n_raw, "known_hosts RSA n").map_err(|_| invalid())?;
            rsa::PublicKey::new(n, e).map_err(|_| invalid())?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn parse_known_hosts(text: &str, host: &str, port: u16) -> Result<KnownHosts, SshError> {
    let candidates = known_host_candidates(host, port);
    let mut keys = Vec::new();
    let mut revoked = Vec::new();
    let mut cert_authorities = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let (offset, marker) = if fields[0].starts_with('@') {
            match fields[0] {
                "@revoked" => (1usize, KnownHostsMarker::Revoked),
                "@cert-authority" => (1usize, KnownHostsMarker::CertAuthority),
                _ => continue,
            }
        } else {
            (0usize, KnownHostsMarker::Plain)
        };
        if fields.len() < offset + 3 {
            continue;
        }
        let hosts = fields[offset];
        let key_type = fields[offset + 1];
        let key_data = fields[offset + 2];
        if !known_hosts_line_matches(hosts, &candidates, host, port)? {
            continue;
        }
        if !matches!(
            key_type,
            "ssh-ed25519" | "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ssh-rsa"
        ) {
            continue;
        }
        let blob = decode_known_hosts_base64(key_data, host, port)?;
        validate_known_hosts_blob(key_type, &blob, host, port)?;
        match marker {
            KnownHostsMarker::Revoked => revoked.push(blob),
            KnownHostsMarker::CertAuthority => cert_authorities.push(blob),
            KnownHostsMarker::Plain => keys.push(blob),
        }
    }
    if keys.is_empty() && revoked.is_empty() && cert_authorities.is_empty() {
        return Err(SshError::HostKey(format!(
            "known_hosts has no supported host key or @cert-authority entry for {host}:{port}"
        )));
    }
    Ok(KnownHosts {
        keys,
        revoked,
        cert_authorities,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KnownHostsMarker {
    Plain,
    Revoked,
    CertAuthority,
}

fn compute_mac(kind: MacKind, key: &[u8], seq: u32, packet: &[u8]) -> Result<Vec<u8>, SshError> {
    if key.len() != kind.key_len() {
        return Err(SshError::Protocol("invalid HMAC key length".to_string()));
    }
    match kind {
        MacKind::HmacSha2_256 | MacKind::HmacSha2_256Etm => {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
                .map_err(|_| SshError::Protocol("invalid HMAC key length".to_string()))?;
            mac.update(&seq.to_be_bytes());
            mac.update(packet);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        MacKind::HmacSha2_512 | MacKind::HmacSha2_512Etm => {
            let mut mac = <HmacSha512 as Mac>::new_from_slice(key)
                .map_err(|_| SshError::Protocol("invalid HMAC key length".to_string()))?;
            mac.update(&seq.to_be_bytes());
            mac.update(packet);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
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

/// AES-GCM packets (RFC 5647) leave the 4-byte packet length in cleartext
/// as AAD, so the encrypted block (`padding_length || payload || padding`)
/// alone must be a multiple of the 16-byte block size.
fn gcm_padding_length(payload_len: usize) -> usize {
    let base = 1 + payload_len;
    let mut padding = BLOCK_SIZE - (base % BLOCK_SIZE);
    if padding < 4 {
        padding += BLOCK_SIZE;
    }
    padding
}

trait SshStream: Read + Write + Send {
    fn shutdown_stream(&mut self) -> io::Result<()>;
}

impl SshStream for TcpStream {
    fn shutdown_stream(&mut self) -> io::Result<()> {
        self.shutdown(std::net::Shutdown::Both)
    }
}

fn read_exact_vec<S: Read + ?Sized>(stream: &mut S, len: usize) -> Result<Vec<u8>, SshError> {
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).map_err(SshError::Transport)?;
    Ok(buf)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CipherKind {
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl CipherKind {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "aes128-ctr" => Some(Self::Aes128Ctr),
            "aes192-ctr" => Some(Self::Aes192Ctr),
            "aes256-ctr" => Some(Self::Aes256Ctr),
            "aes128-gcm@openssh.com" => Some(Self::Aes128Gcm),
            "aes256-gcm@openssh.com" => Some(Self::Aes256Gcm),
            "chacha20-poly1305@openssh.com" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Ctr | Self::Aes128Gcm => 16,
            Self::Aes192Ctr => 24,
            Self::Aes256Ctr | Self::Aes256Gcm => 32,
            Self::ChaCha20Poly1305 => CHACHA_KEY_LEN,
        }
    }

    fn iv_len(self) -> usize {
        match self {
            Self::Aes128Ctr | Self::Aes192Ctr | Self::Aes256Ctr => 16,
            Self::Aes128Gcm | Self::Aes256Gcm => GCM_NONCE_LEN,
            Self::ChaCha20Poly1305 => 0,
        }
    }

    fn is_aead(self) -> bool {
        matches!(
            self,
            Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305
        )
    }
}

/// Non-AEAD packet MAC algorithm (`hmac-sha2-*` and OpenSSH
/// encrypt-then-MAC variants).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MacKind {
    HmacSha2_256,
    HmacSha2_512,
    HmacSha2_256Etm,
    HmacSha2_512Etm,
}

impl MacKind {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "hmac-sha2-256" => Some(Self::HmacSha2_256),
            "hmac-sha2-512" => Some(Self::HmacSha2_512),
            "hmac-sha2-256-etm@openssh.com" => Some(Self::HmacSha2_256Etm),
            "hmac-sha2-512-etm@openssh.com" => Some(Self::HmacSha2_512Etm),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::HmacSha2_256 | Self::HmacSha2_256Etm => 32,
            Self::HmacSha2_512 | Self::HmacSha2_512Etm => 64,
        }
    }

    fn mac_len(self) -> usize {
        self.key_len()
    }

    fn is_etm(self) -> bool {
        matches!(self, Self::HmacSha2_256Etm | Self::HmacSha2_512Etm)
    }
}

#[allow(clippy::large_enum_variant)]
enum GcmAead {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
}

/// AES-GCM state (RFC 5647): a 12-byte nonce composed of a 4-byte fixed
/// field and an 8-byte big-endian invocation counter incremented after
/// every packet.
struct GcmState {
    cipher: GcmAead,
    fixed: [u8; 4],
    invocation: u64,
}

impl GcmState {
    fn new(kind: CipherKind, key: &[u8], iv: &[u8]) -> Result<Self, SshError> {
        if iv.len() != GCM_NONCE_LEN {
            return Err(SshError::Protocol(
                "invalid AES-GCM nonce length".to_string(),
            ));
        }
        let mut fixed = [0u8; 4];
        fixed.copy_from_slice(&iv[..4]);
        let mut counter = [0u8; 8];
        counter.copy_from_slice(&iv[4..]);
        let cipher = match kind {
            CipherKind::Aes128Gcm => GcmAead::Aes128(
                Aes128Gcm::new_from_slice(key)
                    .map_err(|_| SshError::Protocol("invalid AES-GCM key length".to_string()))?,
            ),
            CipherKind::Aes256Gcm => GcmAead::Aes256(
                Aes256Gcm::new_from_slice(key)
                    .map_err(|_| SshError::Protocol("invalid AES-GCM key length".to_string()))?,
            ),
            _ => return Err(SshError::Protocol("not an AES-GCM cipher".to_string())),
        };
        Ok(Self {
            cipher,
            fixed,
            invocation: u64::from_be_bytes(counter),
        })
    }

    fn nonce(&self) -> [u8; GCM_NONCE_LEN] {
        let mut nonce = [0u8; GCM_NONCE_LEN];
        nonce[..4].copy_from_slice(&self.fixed);
        nonce[4..].copy_from_slice(&self.invocation.to_be_bytes());
        nonce
    }

    fn advance(&mut self) -> Result<(), SshError> {
        self.invocation = self.invocation.checked_add(1).ok_or_else(|| {
            SshError::Protocol("AES-GCM invocation counter exhausted".to_string())
        })?;
        Ok(())
    }

    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SshError> {
        let nonce_bytes = self.nonce();
        let nonce: aes_gcm::aead::Nonce<Aes128Gcm> = nonce_bytes.into();
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let result = match &self.cipher {
            GcmAead::Aes128(cipher) => cipher.encrypt(&nonce, payload),
            GcmAead::Aes256(cipher) => cipher.encrypt(&nonce, payload),
        };
        let ciphertext =
            result.map_err(|_| SshError::Protocol("AES-GCM encryption failed".to_string()))?;
        self.advance()?;
        Ok(ciphertext)
    }

    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, SshError> {
        let nonce_bytes = self.nonce();
        let nonce: aes_gcm::aead::Nonce<Aes128Gcm> = nonce_bytes.into();
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        let result = match &self.cipher {
            GcmAead::Aes128(cipher) => cipher.decrypt(&nonce, payload),
            GcmAead::Aes256(cipher) => cipher.decrypt(&nonce, payload),
        };
        let plaintext = result
            .map_err(|_| SshError::Protocol("SSH packet AEAD authentication failed".to_string()))?;
        self.advance()?;
        Ok(plaintext)
    }
}

/// `chacha20-poly1305@openssh.com` packet cipher state.
///
/// OpenSSH's construction (PROTOCOL.chacha20poly1305) splits the 64-byte
/// session key into a 32-byte payload key (`key[..32]`) and a 32-byte
/// length-field key (`key[32..]`). Both use the original `ChaCha20` with a
/// 64-bit nonce holding the packet sequence number as a big-endian
/// integer (zero-extended to 64 bits; represented as the last 8 bytes of
/// the RFC 8439 nonce). Per packet:
///
/// - the 4-byte plaintext length is encrypted with the length key at
///   block counter 0;
/// - the Poly1305 one-time key is the first 32 bytes of the payload-key
///   keystream at block counter 0;
/// - the packet body (`padding_length || payload || padding`) is
///   encrypted with the payload key starting at block counter 1;
/// - Poly1305 authenticates `encrypted_length || encrypted_body`.
///
/// There is no separate MAC and no cleartext length field.
struct ChachaState {
    key: [u8; CHACHA_KEY_LEN],
}

impl ChachaState {
    fn new(key: &[u8]) -> Result<Self, SshError> {
        let key: [u8; CHACHA_KEY_LEN] = key
            .try_into()
            .map_err(|_| SshError::Protocol("invalid ChaCha20-Poly1305 key length".to_string()))?;
        Ok(Self { key })
    }

    fn nonce(seq: u32) -> LegacyNonce {
        let mut nonce = LegacyNonce::default();
        nonce.copy_from_slice(&u64::from(seq).to_be_bytes());
        nonce
    }

    fn stream(key: &[u8], seq: u32, block: u32) -> Result<ChaCha20Legacy, SshError> {
        let mut cipher = ChaCha20Legacy::new_from_slices(key, &Self::nonce(seq))
            .map_err(|_| SshError::Protocol("invalid ChaCha20 key".to_string()))?;
        if block != 0 {
            let offset = block
                .checked_mul(64)
                .ok_or_else(|| SshError::Protocol("ChaCha20 block counter overflow".to_string()))?;
            cipher.seek(offset);
        }
        Ok(cipher)
    }

    fn poly_key(&self, seq: u32) -> Result<[u8; 32], SshError> {
        let mut poly_key = [0u8; 32];
        let mut cipher = Self::stream(&self.key[..32], seq, 0)?;
        cipher.apply_keystream(&mut poly_key);
        Ok(poly_key)
    }

    fn compute_tag(
        &self,
        seq: u32,
        encrypted_length: [u8; 4],
        encrypted_body: &[u8],
    ) -> Result<[u8; 16], SshError> {
        let poly_key = self.poly_key(seq)?;
        let mut message = Vec::with_capacity(4 + encrypted_body.len());
        message.extend_from_slice(&encrypted_length);
        message.extend_from_slice(encrypted_body);
        let tag = Poly1305::new(&poly_key.into()).compute_unpadded(&message);
        let mut out = [0u8; CHACHA_TAG_LEN];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    /// Decrypt a 4-byte encrypted packet length (unauthenticated until
    /// [`Self::open`] verifies the tag).
    fn decrypt_length(&self, seq: u32, encrypted_length: [u8; 4]) -> Result<[u8; 4], SshError> {
        let mut plain = encrypted_length;
        let mut cipher = Self::stream(&self.key[32..], seq, 0)?;
        cipher.apply_keystream(&mut plain);
        Ok(plain)
    }

    /// Encrypt and authenticate one packet. `plain_length` is the
    /// packet-length field (body length, excluding the 4-byte length
    /// itself); `body` is `padding_length || payload || padding`.
    fn seal(&self, seq: u32, plain_length: [u8; 4], body: &[u8]) -> Result<Vec<u8>, SshError> {
        let mut encrypted_length = plain_length;
        let mut length_cipher = Self::stream(&self.key[32..], seq, 0)?;
        length_cipher.apply_keystream(&mut encrypted_length);
        let mut encrypted_body = body.to_vec();
        let mut body_cipher = Self::stream(&self.key[..32], seq, 1)?;
        body_cipher.apply_keystream(&mut encrypted_body);
        let tag = self.compute_tag(seq, encrypted_length, &encrypted_body)?;
        let mut frame = Vec::with_capacity(4 + encrypted_body.len() + CHACHA_TAG_LEN);
        frame.extend_from_slice(&encrypted_length);
        frame.extend_from_slice(&encrypted_body);
        frame.extend_from_slice(&tag);
        Ok(frame)
    }

    /// Verify the Poly1305 tag and decrypt the packet body.
    fn open(
        &self,
        seq: u32,
        encrypted_length: [u8; 4],
        encrypted_body: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>, SshError> {
        let expected = self.compute_tag(seq, encrypted_length, encrypted_body)?;
        if !constant_time_eq(&expected, tag) {
            return Err(SshError::Protocol(
                "SSH packet AEAD authentication failed".to_string(),
            ));
        }
        let mut body = encrypted_body.to_vec();
        let mut cipher = Self::stream(&self.key[..32], seq, 1)?;
        cipher.apply_keystream(&mut body);
        Ok(body)
    }
}

#[allow(clippy::large_enum_variant)]
enum PacketCipher {
    Aes128Ctr(Aes128Ctr),
    Aes192Ctr(Aes192Ctr),
    Aes256Ctr(Aes256Ctr),
    Gcm(GcmState),
    ChaCha(ChachaState),
}

impl PacketCipher {
    fn new(kind: CipherKind, key: &[u8], iv: &[u8]) -> Result<Self, SshError> {
        match kind {
            CipherKind::Aes128Ctr => Aes128Ctr::new_from_slices(key, iv)
                .map(Self::Aes128Ctr)
                .map_err(|_| SshError::Protocol("invalid AES key/IV length".to_string())),
            CipherKind::Aes192Ctr => Aes192Ctr::new_from_slices(key, iv)
                .map(Self::Aes192Ctr)
                .map_err(|_| SshError::Protocol("invalid AES key/IV length".to_string())),
            CipherKind::Aes256Ctr => Aes256Ctr::new_from_slices(key, iv)
                .map(Self::Aes256Ctr)
                .map_err(|_| SshError::Protocol("invalid AES key/IV length".to_string())),
            CipherKind::Aes128Gcm | CipherKind::Aes256Gcm => {
                Ok(Self::Gcm(GcmState::new(kind, key, iv)?))
            }
            CipherKind::ChaCha20Poly1305 => Ok(Self::ChaCha(ChachaState::new(key)?)),
        }
    }

    fn apply_stream(&mut self, buf: &mut [u8]) -> Result<(), SshError> {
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
            Self::Gcm(_) | Self::ChaCha(_) => Err(SshError::Protocol(
                "stream operation on an AEAD cipher".to_string(),
            )),
        }
    }
}

#[derive(Clone)]
struct MacState {
    kind: MacKind,
    key: Vec<u8>,
}

/// Stateful zlib (RFC 1950) compressor for one SSH direction. Each
/// packet payload is compressed with a `Z_SYNC_FLUSH` boundary so the
/// decompressor can recover exactly one payload per packet from the
/// compressed length-delimited chunk.
struct ZlibCompressor {
    inner: Compress,
}

impl ZlibCompressor {
    fn new() -> Self {
        Self {
            inner: Compress::new(Compression::default(), true),
        }
    }

    fn compress(&mut self, input: &[u8]) -> Result<Vec<u8>, SshError> {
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
                .map_err(|error| {
                    SshError::Protocol(format!("SSH zlib compression failed: {error}"))
                })?;
            let used = (self.inner.total_in() - before_in) as usize;
            let produced = (self.inner.total_out() - before_out) as usize;
            out.truncate(start + produced);
            consumed += used;
            if status == Status::StreamEnd {
                return Ok(out);
            }
            // The sync flush is complete once all input is consumed and
            // the output buffer was not filled to capacity.
            if consumed == input.len() && produced < spare {
                return Ok(out);
            }
            if used == 0 && produced == 0 {
                return Err(SshError::Protocol(
                    "SSH zlib compressor made no progress".to_string(),
                ));
            }
        }
    }
}

/// Stateful zlib (RFC 1950) decompressor for one SSH direction, bounded
/// against decompression bombs by [`MAX_DECOMPRESSED_PAYLOAD`].
struct ZlibDecompressor {
    inner: Decompress,
}

impl ZlibDecompressor {
    fn new() -> Self {
        Self {
            inner: Decompress::new(true),
        }
    }

    fn decompress(&mut self, input: &[u8]) -> Result<Vec<u8>, SshError> {
        let mut out = Vec::new();
        let mut consumed = 0usize;
        let mut scratch = vec![0u8; 16 * 1024];
        loop {
            let before_in = self.inner.total_in();
            let before_out = self.inner.total_out();
            let status = self
                .inner
                .decompress(&input[consumed..], &mut scratch, FlushDecompress::Sync)
                .map_err(|error| {
                    SshError::Protocol(format!("SSH zlib decompression failed: {error}"))
                })?;
            let used = (self.inner.total_in() - before_in) as usize;
            let produced = (self.inner.total_out() - before_out) as usize;
            consumed += used;
            if out.len().saturating_add(produced) > MAX_DECOMPRESSED_PAYLOAD {
                return Err(SshError::Protocol(format!(
                    "decompressed SSH packet exceeds {MAX_DECOMPRESSED_PAYLOAD} bytes"
                )));
            }
            out.extend_from_slice(&scratch[..produced]);
            if status == Status::StreamEnd {
                if consumed != input.len() {
                    return Err(SshError::Protocol(
                        "trailing bytes after SSH zlib stream end".to_string(),
                    ));
                }
                return Ok(out);
            }
            // All input consumed and the scratch buffer was not filled:
            // the sync flush boundary has been reached.
            if consumed == input.len() && produced < scratch.len() {
                return Ok(out);
            }
            if used == 0 && produced == 0 {
                return Err(SshError::Protocol(
                    "SSH zlib decompressor made no progress".to_string(),
                ));
            }
        }
    }
}

struct PacketCodec {
    send_seq: u32,
    recv_seq: u32,
    out_cipher: Option<PacketCipher>,
    in_cipher: Option<PacketCipher>,
    out_mac: Option<MacState>,
    in_mac: Option<MacState>,
    out_compressor: Option<ZlibCompressor>,
    in_decompressor: Option<ZlibDecompressor>,
    pending_out_compression: Option<CompressionKind>,
    pending_in_compression: Option<CompressionKind>,
}

impl PacketCodec {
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

    fn mac_state(kind: MacKind, key: &[u8]) -> Result<MacState, SshError> {
        if key.len() != kind.key_len() {
            return Err(SshError::Protocol(
                "invalid MAC key length for negotiated algorithm".to_string(),
            ));
        }
        Ok(MacState {
            kind,
            key: key.to_vec(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn install_out(
        &mut self,
        kind: CipherKind,
        key: &[u8],
        iv: &[u8],
        mac_kind: MacKind,
        mac_key: &[u8],
    ) -> Result<(), SshError> {
        let cipher = PacketCipher::new(kind, key, iv)?;
        let mac = Self::mac_state(mac_kind, mac_key)?;
        self.out_cipher = Some(cipher);
        self.out_mac = Some(mac);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn install_in(
        &mut self,
        kind: CipherKind,
        key: &[u8],
        iv: &[u8],
        mac_kind: MacKind,
        mac_key: &[u8],
    ) -> Result<(), SshError> {
        let cipher = PacketCipher::new(kind, key, iv)?;
        let mac = Self::mac_state(mac_kind, mac_key)?;
        self.in_cipher = Some(cipher);
        self.in_mac = Some(mac);
        Ok(())
    }

    /// Install outbound compression negotiated in KEXINIT. `zlib` starts
    /// immediately (after `NEWKEYS`); `zlib@openssh.com` is deferred until
    /// [`Self::activate_delayed_compression`] is called on auth success.
    fn install_out_compression(&mut self, kind: Option<CompressionKind>) {
        match kind {
            None => {}
            Some(CompressionKind::Zlib) => {
                self.out_compressor = Some(ZlibCompressor::new());
            }
            Some(CompressionKind::ZlibOpenSsh) => {
                self.pending_out_compression = Some(CompressionKind::ZlibOpenSsh);
            }
        }
    }

    /// Install inbound decompression negotiated in KEXINIT.
    fn install_in_compression(&mut self, kind: Option<CompressionKind>) {
        match kind {
            None => {}
            Some(CompressionKind::Zlib) => {
                self.in_decompressor = Some(ZlibDecompressor::new());
            }
            Some(CompressionKind::ZlibOpenSsh) => {
                self.pending_in_compression = Some(CompressionKind::ZlibOpenSsh);
            }
        }
    }

    /// Enable compression methods deferred until userauth success
    /// (`zlib@openssh.com`).
    fn activate_delayed_compression(&mut self) {
        if self.pending_out_compression.take().is_some() {
            self.out_compressor = Some(ZlibCompressor::new());
        }
        if self.pending_in_compression.take().is_some() {
            self.in_decompressor = Some(ZlibDecompressor::new());
        }
    }

    fn encode_packet(&mut self, payload: &[u8]) -> Result<Vec<u8>, SshError> {
        let compressed = match self.out_compressor.as_mut() {
            Some(compressor) => Some(compressor.compress(payload)?),
            None => None,
        };
        let payload = compressed.as_deref().unwrap_or(payload);
        let etm = self.out_mac.as_ref().is_some_and(|mac| mac.kind.is_etm());
        let padding = match &self.out_cipher {
            None => padding_length(payload.len(), 8),
            Some(PacketCipher::Gcm(_)) => gcm_padding_length(payload.len()),
            Some(PacketCipher::ChaCha(_)) => padding_length(payload.len(), CHACHA_BLOCK_SIZE),
            Some(_) if etm => gcm_padding_length(payload.len()),
            Some(_) => padding_length(payload.len(), BLOCK_SIZE),
        };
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
        let length_bytes = u32::try_from(packet_len)
            .map_err(|_| SshError::Protocol("SSH packet length overflow".to_string()))?
            .to_be_bytes();
        let mut body = Vec::with_capacity(packet_len);
        body.push(
            u8::try_from(padding)
                .map_err(|_| SshError::Protocol("SSH padding length overflow".to_string()))?,
        );
        body.extend_from_slice(payload);
        let pad_start = body.len();
        body.resize(pad_start + padding, 0);
        getrandom::getrandom(&mut body[pad_start..])
            .map_err(|error| SshError::Transport(io::Error::other(error.to_string())))?;
        let seq = self.send_seq;
        let mac = self.out_mac.clone();
        let frame = match self.out_cipher.as_mut() {
            None => {
                let mut frame = Vec::with_capacity(4 + packet_len);
                frame.extend_from_slice(&length_bytes);
                frame.extend_from_slice(&body);
                frame
            }
            Some(PacketCipher::Gcm(gcm)) => {
                let ciphertext = gcm.seal(&length_bytes, &body)?;
                let mut frame = Vec::with_capacity(4 + ciphertext.len());
                frame.extend_from_slice(&length_bytes);
                frame.extend_from_slice(&ciphertext);
                frame
            }
            Some(PacketCipher::ChaCha(chacha)) => chacha.seal(seq, length_bytes, &body)?,
            Some(cipher) => {
                let mac =
                    mac.ok_or_else(|| SshError::Protocol("missing outbound MAC key".to_string()))?;
                if mac.kind.is_etm() {
                    // Encrypt-then-MAC: the 4-byte length stays in cleartext,
                    // the body is encrypted, and the MAC covers
                    // seq || cleartext_length || ciphertext.
                    let mut ciphertext = body;
                    cipher.apply_stream(&mut ciphertext)?;
                    let mut mac_input = Vec::with_capacity(4 + packet_len);
                    mac_input.extend_from_slice(&length_bytes);
                    mac_input.extend_from_slice(&ciphertext);
                    let tag = compute_mac(mac.kind, &mac.key, seq, &mac_input)?;
                    let mut frame = Vec::with_capacity(4 + packet_len + tag.len());
                    frame.extend_from_slice(&length_bytes);
                    frame.extend_from_slice(&ciphertext);
                    frame.extend_from_slice(&tag);
                    frame
                } else {
                    let mut plain = Vec::with_capacity(4 + packet_len);
                    plain.extend_from_slice(&length_bytes);
                    plain.extend_from_slice(&body);
                    let tag = compute_mac(mac.kind, &mac.key, seq, &plain)?;
                    cipher.apply_stream(&mut plain)?;
                    plain.extend_from_slice(&tag);
                    plain
                }
            }
        };
        self.send_seq = self.send_seq.wrapping_add(1);
        Ok(frame)
    }

    fn read_packet<S: Read + ?Sized>(&mut self, stream: &mut S) -> Result<Vec<u8>, SshError> {
        let seq = self.recv_seq;
        let etm = self.in_mac.as_ref().is_some_and(|mac| mac.kind.is_etm());
        let first = read_exact_vec(stream, 4)?;
        let mut encrypted_length = [0u8; 4];
        encrypted_length.copy_from_slice(&first);
        let mut length_plain = encrypted_length;
        match self.in_cipher.as_mut() {
            None | Some(PacketCipher::Gcm(_)) => {}
            Some(PacketCipher::ChaCha(chacha)) => {
                length_plain = chacha.decrypt_length(seq, encrypted_length)?;
            }
            Some(cipher) => {
                // Encrypt-then-MAC leaves the length field in cleartext.
                if !etm {
                    cipher.apply_stream(&mut length_plain)?;
                }
            }
        }
        let packet_len = u32::from_be_bytes(length_plain) as usize;
        if !(5..=MAX_PACKET_LEN).contains(&packet_len) {
            return Err(SshError::Protocol(format!(
                "SSH packet length {packet_len} outside bounds"
            )));
        }
        let mac = self.in_mac.clone();
        let body = match self.in_cipher.as_mut() {
            None => read_exact_vec(stream, packet_len)?,
            Some(PacketCipher::Gcm(gcm)) => {
                let ciphertext = read_exact_vec(stream, packet_len + GCM_TAG_LEN)?;
                let plaintext = gcm.open(&length_plain, &ciphertext)?;
                if plaintext.len() != packet_len {
                    return Err(SshError::Protocol(
                        "SSH packet AEAD plaintext length mismatch".to_string(),
                    ));
                }
                plaintext
            }
            Some(PacketCipher::ChaCha(chacha)) => {
                let mut packet = read_exact_vec(stream, packet_len + CHACHA_TAG_LEN)?;
                let tag_start = packet_len;
                let tag = packet.split_off(tag_start);
                chacha.open(seq, encrypted_length, &packet, &tag)?
            }
            Some(cipher) => {
                let mac =
                    mac.ok_or_else(|| SshError::Protocol("missing inbound MAC key".to_string()))?;
                if mac.kind.is_etm() {
                    let mut ciphertext = read_exact_vec(stream, packet_len)?;
                    let mac_bytes = read_exact_vec(stream, mac.kind.mac_len())?;
                    let mut mac_input = Vec::with_capacity(4 + packet_len);
                    mac_input.extend_from_slice(&encrypted_length);
                    mac_input.extend_from_slice(&ciphertext);
                    let expected = compute_mac(mac.kind, &mac.key, seq, &mac_input)?;
                    if !constant_time_eq(&expected, &mac_bytes) {
                        return Err(SshError::Protocol(
                            "SSH packet MAC verification failed".into(),
                        ));
                    }
                    cipher.apply_stream(&mut ciphertext)?;
                    ciphertext
                } else {
                    let mut body = read_exact_vec(stream, packet_len)?;
                    cipher.apply_stream(&mut body)?;
                    let mac_bytes = read_exact_vec(stream, mac.kind.mac_len())?;
                    let mut plain = Vec::with_capacity(4 + packet_len);
                    plain.extend_from_slice(&length_plain);
                    plain.extend_from_slice(&body);
                    let expected = compute_mac(mac.kind, &mac.key, seq, &plain)?;
                    if !constant_time_eq(&expected, &mac_bytes) {
                        return Err(SshError::Protocol(
                            "SSH packet MAC verification failed".into(),
                        ));
                    }
                    body
                }
            }
        };
        self.recv_seq = self.recv_seq.wrapping_add(1);
        let padding = body[0] as usize;
        if padding < 4 || padding + 1 > packet_len {
            return Err(SshError::Protocol(format!(
                "invalid SSH padding length {padding} for packet {packet_len}"
            )));
        }
        let payload_len = packet_len - padding - 1;
        let payload = body[1..=payload_len].to_vec();
        match self.in_decompressor.as_mut() {
            Some(decompressor) => decompressor.decompress(&payload),
            None => Ok(payload),
        }
    }
}

pub(crate) fn read_version_line<S: Read + ?Sized>(stream: &mut S) -> Result<String, SshError> {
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

fn exchange_versions<S: Read + Write + ?Sized>(
    stream: &mut S,
) -> Result<(String, String), SshError> {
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

pub(crate) struct KexInit {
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

impl KexInit {
    /// Total number of algorithm names across all eight name-lists.
    pub(crate) fn algorithm_count(&self) -> usize {
        self.kex.len()
            + self.host_key.len()
            + self.cipher_client_to_server.len()
            + self.cipher_server_to_client.len()
            + self.mac_client_to_server.len()
            + self.mac_server_to_client.len()
            + self.compression_client_to_server.len()
            + self.compression_server_to_client.len()
    }
}

fn split_name_list(value: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    value.split(',').map(str::to_string).collect()
}

fn build_client_kexinit(host_key_algorithms: &[&str]) -> Result<Vec<u8>, SshError> {
    let mut cookie = [0u8; 16];
    getrandom::getrandom(&mut cookie)
        .map_err(|error| SshError::Transport(io::Error::other(error.to_string())))?;
    let kex = format!("{},ext-info-c", KEX_ALGORITHMS.join(","));
    let host_keys = host_key_algorithms.join(",");
    let ciphers = CIPHER_ALGORITHMS.join(",");
    let macs = MAC_ALGORITHMS.join(",");
    let compression = COMPRESSION_ALGORITHMS.join(",");
    let mut writer = WireWriter::with_capacity(256);
    writer.u8(MSG_KEXINIT);
    writer.bytes(&cookie);
    writer.name(&kex);
    writer.name(&host_keys);
    writer.name(&ciphers);
    writer.name(&ciphers);
    writer.name(&macs);
    writer.name(&macs);
    writer.name(&compression);
    writer.name(&compression);
    writer.name("");
    writer.name("");
    writer.bool(false);
    writer.u32(0);
    Ok(writer.into_vec())
}

pub(crate) fn parse_kexinit(payload: &[u8]) -> Result<KexInit, SshError> {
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

fn negotiate_cipher(server: &[String], label: &str) -> Result<CipherKind, SshError> {
    let chosen = negotiate(CIPHER_ALGORITHMS, server).ok_or_else(|| {
        SshError::Protocol(format!(
            "no common {label} cipher algorithm (supported: {})",
            CIPHER_ALGORITHMS.join(", ")
        ))
    })?;
    CipherKind::from_name(chosen)
        .ok_or_else(|| SshError::Protocol(format!("unsupported negotiated cipher `{chosen}`")))
}

fn negotiate_mac(server: &[String], label: &str) -> Result<MacKind, SshError> {
    let chosen = negotiate(MAC_ALGORITHMS, server).ok_or_else(|| {
        SshError::Protocol(format!(
            "no common {label} MAC algorithm (supported: {})",
            MAC_ALGORITHMS.join(", ")
        ))
    })?;
    MacKind::from_name(chosen)
        .ok_or_else(|| SshError::Protocol(format!("unsupported negotiated MAC `{chosen}`")))
}

/// Negotiated SSH packet compression algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompressionKind {
    /// `zlib`: enabled immediately after `NEWKEYS`.
    Zlib,
    /// `zlib@openssh.com`: enabled after successful authentication.
    ZlibOpenSsh,
}

fn negotiate_compression(
    server: &[String],
    label: &str,
) -> Result<Option<CompressionKind>, SshError> {
    let chosen = negotiate(COMPRESSION_ALGORITHMS, server).ok_or_else(|| {
        SshError::Protocol(format!(
            "no common {label} compression algorithm (supported: {})",
            COMPRESSION_ALGORITHMS.join(", ")
        ))
    })?;
    match chosen {
        "none" => Ok(None),
        "zlib" => Ok(Some(CompressionKind::Zlib)),
        "zlib@openssh.com" => Ok(Some(CompressionKind::ZlibOpenSsh)),
        other => Err(SshError::Protocol(format!(
            "unsupported negotiated compression `{other}`"
        ))),
    }
}

fn wire_mpint(raw: &[u8]) -> Vec<u8> {
    let mut writer = WireWriter::new();
    writer.mpint(raw);
    writer.into_vec()
}

/// Key-exchange hash algorithm (RFC 4253 §7.2 / RFC 5656): SHA-256 for
/// curve25519 and ECDH P-256, SHA-384 for ECDH P-384.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KexHash {
    Sha256,
    Sha384,
}

impl KexHash {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
        }
    }
}

/// Negotiated key-exchange algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KexKind {
    Curve25519,
    EcdhP256,
    EcdhP384,
}

impl KexKind {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "curve25519-sha256" | "curve25519-sha256@libssh.org" => Some(Self::Curve25519),
            "ecdh-sha2-nistp256" => Some(Self::EcdhP256),
            "ecdh-sha2-nistp384" => Some(Self::EcdhP384),
            _ => None,
        }
    }

    fn hash(self) -> KexHash {
        match self {
            Self::Curve25519 | Self::EcdhP256 => KexHash::Sha256,
            Self::EcdhP384 => KexHash::Sha384,
        }
    }
}

/// Client ephemeral key-exchange state for the negotiated algorithm.
enum ClientKexSecret {
    Curve25519(EphemeralSecret),
    EcdhP256(p256::SecretKey),
    EcdhP384(p384::SecretKey),
}

fn rng_error(error: getrandom::Error) -> SshError {
    SshError::Transport(io::Error::other(error.to_string()))
}

fn generate_p256_secret() -> Result<p256::SecretKey, SshError> {
    let mut bytes = [0u8; 32];
    for _ in 0..16 {
        getrandom::getrandom(&mut bytes).map_err(rng_error)?;
        if let Ok(secret) = p256::SecretKey::from_slice(&bytes) {
            return Ok(secret);
        }
    }
    Err(SshError::Protocol(
        "failed to generate ECDH P-256 ephemeral key".to_string(),
    ))
}

fn generate_p384_secret() -> Result<p384::SecretKey, SshError> {
    let mut bytes = [0u8; 48];
    for _ in 0..16 {
        getrandom::getrandom(&mut bytes).map_err(rng_error)?;
        if let Ok(secret) = p384::SecretKey::from_slice(&bytes) {
            return Ok(secret);
        }
    }
    Err(SshError::Protocol(
        "failed to generate ECDH P-384 ephemeral key".to_string(),
    ))
}

impl ClientKexSecret {
    fn generate(kind: KexKind) -> Result<(Self, Vec<u8>), SshError> {
        match kind {
            KexKind::Curve25519 => {
                let secret = EphemeralSecret::random();
                let public = PublicKey::from(&secret).to_bytes().to_vec();
                Ok((Self::Curve25519(secret), public))
            }
            KexKind::EcdhP256 => {
                let secret = generate_p256_secret()?;
                let public = secret.public_key().to_sec1_point(false);
                Ok((Self::EcdhP256(secret), public.as_bytes().to_vec()))
            }
            KexKind::EcdhP384 => {
                let secret = generate_p384_secret()?;
                let public = secret.public_key().to_sec1_point(false);
                Ok((Self::EcdhP384(secret), public.as_bytes().to_vec()))
            }
        }
    }

    fn shared_secret(self, q_server: &[u8]) -> Result<Vec<u8>, SshError> {
        match self {
            Self::Curve25519(secret) => {
                let q_server: [u8; 32] = q_server.try_into().map_err(|_| {
                    SshError::Protocol("server curve25519 public key must be 32 bytes".to_string())
                })?;
                let shared = secret.diffie_hellman(&PublicKey::from(q_server));
                let bytes = shared.as_bytes().to_vec();
                if bytes.iter().all(|byte| *byte == 0) {
                    return Err(SshError::Protocol(
                        "curve25519 shared secret is all-zero".to_string(),
                    ));
                }
                Ok(bytes)
            }
            Self::EcdhP256(secret) => {
                let public = p256::PublicKey::from_sec1_bytes(q_server).map_err(|_| {
                    SshError::Protocol("invalid ECDH P-256 server public key".to_string())
                })?;
                let point = p256::ProjectivePoint::from(*public.as_affine())
                    * secret.to_nonzero_scalar().as_ref();
                let bytes: Vec<u8> = point.to_affine().x().iter().copied().collect();
                if bytes.iter().all(|byte| *byte == 0) {
                    return Err(SshError::Protocol(
                        "ECDH P-256 shared secret is all-zero".to_string(),
                    ));
                }
                Ok(bytes)
            }
            Self::EcdhP384(secret) => {
                let public = p384::PublicKey::from_sec1_bytes(q_server).map_err(|_| {
                    SshError::Protocol("invalid ECDH P-384 server public key".to_string())
                })?;
                let point = p384::ProjectivePoint::from(*public.as_affine())
                    * secret.to_nonzero_scalar().as_ref();
                let bytes: Vec<u8> = point.to_affine().x().iter().copied().collect();
                if bytes.iter().all(|byte| *byte == 0) {
                    return Err(SshError::Protocol(
                        "ECDH P-384 shared secret is all-zero".to_string(),
                    ));
                }
                Ok(bytes)
            }
        }
    }
}

fn derive_key_with<D: Digest>(
    k_mpint: &[u8],
    exchange_hash: &[u8],
    letter: u8,
    session_id: &[u8],
    needed: usize,
) -> Vec<u8> {
    let mut first = D::new();
    first.update(k_mpint);
    first.update(exchange_hash);
    first.update([letter]);
    first.update(session_id);
    let mut material = first.finalize().to_vec();
    while material.len() < needed {
        let mut next = D::new();
        next.update(k_mpint);
        next.update(exchange_hash);
        next.update(&material);
        material.extend_from_slice(&next.finalize());
    }
    material.truncate(needed);
    material
}

fn derive_key(
    hash: KexHash,
    k_mpint: &[u8],
    exchange_hash: &[u8],
    letter: u8,
    session_id: &[u8],
    needed: usize,
) -> Vec<u8> {
    match hash {
        KexHash::Sha256 => {
            derive_key_with::<Sha256>(k_mpint, exchange_hash, letter, session_id, needed)
        }
        KexHash::Sha384 => {
            derive_key_with::<Sha384>(k_mpint, exchange_hash, letter, session_id, needed)
        }
    }
}

struct SessionKeys {
    iv_client_to_server: Vec<u8>,
    iv_server_to_client: Vec<u8>,
    key_client_to_server: Vec<u8>,
    key_server_to_client: Vec<u8>,
    mac_client_to_server: Vec<u8>,
    mac_server_to_client: Vec<u8>,
}

impl SessionKeys {
    #[allow(clippy::too_many_arguments)]
    fn derive(
        hash: KexHash,
        exchange_hash: &[u8],
        session_id: &[u8],
        shared: &[u8],
        client_to_server: CipherKind,
        server_to_client: CipherKind,
        mac_client_to_server: MacKind,
        mac_server_to_client: MacKind,
    ) -> Self {
        let k_mpint = wire_mpint(shared);
        let derive = |letter: u8, len: usize| {
            derive_key(hash, &k_mpint, exchange_hash, letter, session_id, len)
        };
        Self {
            iv_client_to_server: derive(b'A', client_to_server.iv_len()),
            iv_server_to_client: derive(b'B', server_to_client.iv_len()),
            key_client_to_server: derive(b'C', client_to_server.key_len()),
            key_server_to_client: derive(b'D', server_to_client.key_len()),
            mac_client_to_server: derive(b'E', mac_client_to_server.key_len()),
            mac_server_to_client: derive(b'F', mac_server_to_client.key_len()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_exchange_hash(
    hash: KexHash,
    version_client: &str,
    version_server: &str,
    kexinit_client: &[u8],
    kexinit_server: &[u8],
    host_key_blob: &[u8],
    q_client: &[u8],
    q_server: &[u8],
    shared: &[u8],
) -> Vec<u8> {
    let mut writer = WireWriter::with_capacity(512);
    writer.string(version_client.as_bytes());
    writer.string(version_server.as_bytes());
    writer.string(kexinit_client);
    writer.string(kexinit_server);
    writer.string(host_key_blob);
    writer.string(q_client);
    writer.string(q_server);
    writer.mpint(shared);
    hash.digest(writer.as_slice())
}

enum HostKey {
    Ed25519(VerifyingKey),
    EcdsaP256(P256VerifyingKey),
    EcdsaP384(P384VerifyingKey),
    Rsa(rsa::PublicKey),
    Certificate(Box<OpenSshCertificate>),
}

const OPENSSH_CERT_TYPE_USER: u32 = 1;
const OPENSSH_CERT_TYPE_HOST: u32 = 2;
const MAX_CERT_PRINCIPALS: usize = 1024;
const MAX_CERT_OPTIONS: usize = 256;

/// Parsed OpenSSH certificate (`*-cert-v01@openssh.com`), host or user.
/// The CA signature and validity are checked by [`Self::verify`] for
/// host certificates or [`Self::verify_user`] for client certificates.
struct OpenSshCertificate {
    /// The certified public key (plain key extracted from the blob).
    key: HostKey,
    /// Certificate blob key type (e.g. `ssh-ed25519-cert-v01@openssh.com`).
    key_type: String,
    /// Canonical plain public-key blob of the certified key.
    plain_blob: Vec<u8>,
    cert_type: u32,
    principals: Vec<String>,
    valid_after: u64,
    valid_before: u64,
    signature_key_blob: Vec<u8>,
    /// Length of the certificate blob prefix covered by the CA signature
    /// (everything through the `signature_key` field).
    signed_end: usize,
    signature_blob: Vec<u8>,
}

fn map_certificate_error<T>(
    result: Result<T, SshError>,
    error: fn(String) -> SshError,
) -> Result<T, SshError> {
    result.map_err(|source| match source {
        SshError::HostKey(message) => error(message),
        other => other,
    })
}

impl OpenSshCertificate {
    fn verify_ca_signature(
        &self,
        blob: &[u8],
        error: fn(String) -> SshError,
    ) -> Result<(), SshError> {
        let signed = blob
            .get(..self.signed_end)
            .ok_or_else(|| error("malformed certificate".to_string()))?;
        let authority = parse_certificate_authority_key(&self.signature_key_blob, error)?;
        let mut reader = WireReader::new(&self.signature_blob);
        let sig_type = reader.name().map_err(wire)?.to_string();
        let sig_bytes = reader.string().map_err(wire)?;
        reader.finish().map_err(wire)?;
        map_certificate_error(
            verify_signature_with_key(
                &authority,
                &sig_type,
                &sig_type,
                signed,
                sig_bytes,
                "certificate CA",
            ),
            error,
        )
    }

    /// Verify the CA signature over the certificate prefix, that this
    /// is a host certificate, that `now` is inside its validity window,
    /// and that a certificate principal matches `host` (wildcards
    /// allowed).
    fn verify(&self, blob: &[u8], host: &str, now: u64) -> Result<(), SshError> {
        self.verify_ca_signature(blob, host_key_error)?;
        if self.cert_type != OPENSSH_CERT_TYPE_HOST {
            return Err(host_key_error(format!(
                "host certificate type {} is not a host certificate",
                self.cert_type
            )));
        }
        if now < self.valid_after {
            return Err(host_key_error(format!(
                "host certificate for {host} is not yet valid"
            )));
        }
        if now > self.valid_before {
            return Err(host_key_error(format!(
                "host certificate for {host} has expired"
            )));
        }
        if !self
            .principals
            .iter()
            .any(|principal| glob_match(principal, host))
        {
            return Err(host_key_error(format!(
                "host certificate is not valid for `{host}`"
            )));
        }
        Ok(())
    }

    /// Verify a client (user) certificate presented for publickey
    /// authentication: CA signature integrity, user type, validity
    /// window, and an exact principal match for `username`.
    fn verify_user(
        &self,
        blob: &[u8],
        username: &str,
        now: u64,
        error: fn(String) -> SshError,
    ) -> Result<(), SshError> {
        self.verify_ca_signature(blob, error)?;
        if self.cert_type != OPENSSH_CERT_TYPE_USER {
            return Err(error(format!(
                "certificate type {} is not a user certificate",
                self.cert_type
            )));
        }
        if now < self.valid_after {
            return Err(error(format!(
                "user certificate for {username} is not yet valid"
            )));
        }
        if now > self.valid_before {
            return Err(error(format!(
                "user certificate for {username} has expired"
            )));
        }
        if !self
            .principals
            .iter()
            .any(|principal| principal == username)
        {
            return Err(error(format!(
                "user certificate is not valid for user `{username}`"
            )));
        }
        Ok(())
    }
}

fn unix_timestamp_now() -> Result<u64, SshError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| host_key_error("system clock is before the Unix epoch"))
}

fn certificate_signature_algorithm(algorithm: &str) -> Result<&'static str, SshError> {
    match algorithm {
        "ssh-ed25519-cert-v01@openssh.com" => Ok("ssh-ed25519"),
        "ecdsa-sha2-nistp256-cert-v01@openssh.com" => Ok("ecdsa-sha2-nistp256"),
        "ecdsa-sha2-nistp384-cert-v01@openssh.com" => Ok("ecdsa-sha2-nistp384"),
        "rsa-sha2-512-cert-v01@openssh.com" => Ok("rsa-sha2-512"),
        "rsa-sha2-256-cert-v01@openssh.com" => Ok("rsa-sha2-256"),
        other => Err(host_key_error(format!(
            "unsupported host certificate algorithm `{other}`"
        ))),
    }
}

fn parse_cert_options(raw: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut reader = WireReader::new(raw);
    let mut options = Vec::new();
    while !reader.is_empty() {
        if options.len() >= MAX_CERT_OPTIONS {
            return Err("certificate option list exceeds the bound".to_string());
        }
        let name = reader.name()?.to_string();
        if name.is_empty() {
            return Err("certificate option name is empty".to_string());
        }
        let data = reader.string()?.to_vec();
        options.push((name, data));
    }
    Ok(options)
}

fn parse_certificate_authority_key(
    blob: &[u8],
    error: fn(String) -> SshError,
) -> Result<HostKey, SshError> {
    let mut reader = WireReader::new(blob);
    let key_type = reader.name().map_err(wire)?.to_string();
    let algorithm = match key_type.as_str() {
        "ssh-ed25519" => "ssh-ed25519",
        "ecdsa-sha2-nistp256" => "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384" => "ecdsa-sha2-nistp384",
        "ssh-rsa" => "rsa-sha2-512",
        other => {
            return Err(error(format!(
                "unsupported certificate authority key type `{other}`"
            )))
        }
    };
    map_certificate_error(parse_host_key(algorithm, blob), error)
}

#[allow(clippy::too_many_lines)]
fn parse_certificate(
    expected_algorithm: Option<&str>,
    blob: &[u8],
    role: &str,
    error: fn(String) -> SshError,
) -> Result<OpenSshCertificate, SshError> {
    let mut reader = WireReader::new(blob);
    let key_type = reader.name().map_err(wire)?.to_string();
    if let Some(algorithm) = expected_algorithm {
        let expected_type = match algorithm {
            "rsa-sha2-512-cert-v01@openssh.com" | "rsa-sha2-256-cert-v01@openssh.com" => {
                "ssh-rsa-cert-v01@openssh.com"
            }
            other => other,
        };
        if key_type != expected_type {
            return Err(error(format!(
                "{role} certificate blob type `{key_type}` does not match negotiated `{algorithm}`"
            )));
        }
    }
    let _nonce = reader.string().map_err(wire)?;
    let (key, plain_blob) = match key_type.as_str() {
        "ssh-ed25519-cert-v01@openssh.com" => {
            let public = reader.string().map_err(wire)?;
            let public: [u8; 32] = public.try_into().map_err(|_| {
                error(format!(
                    "ssh-ed25519 certificate {role} key must be 32 bytes"
                ))
            })?;
            let verifying = VerifyingKey::from_bytes(&public)
                .map_err(|_| error("invalid ssh-ed25519 certificate key".to_string()))?;
            let plain_blob = ed25519_public_blob(&public);
            (HostKey::Ed25519(verifying), plain_blob)
        }
        "ecdsa-sha2-nistp256-cert-v01@openssh.com" | "ecdsa-sha2-nistp384-cert-v01@openssh.com" => {
            let curve = reader.name().map_err(wire)?.to_string();
            let point = reader.string().map_err(wire)?;
            let expected_curve = if key_type.contains("nistp256") {
                "nistp256"
            } else {
                "nistp384"
            };
            if curve != expected_curve {
                return Err(error(format!(
                    "certificate ECDSA {role} key curve `{curve}` does not match `{expected_curve}`"
                )));
            }
            let (key, algorithm) = if key_type.contains("nistp256") {
                let verifying = P256VerifyingKey::from_sec1_bytes(point)
                    .map_err(|_| error("invalid ECDSA P-256 certificate key".to_string()))?;
                (HostKey::EcdsaP256(verifying), "ecdsa-sha2-nistp256")
            } else {
                let verifying = P384VerifyingKey::from_sec1_bytes(point)
                    .map_err(|_| error("invalid ECDSA P-384 certificate key".to_string()))?;
                (HostKey::EcdsaP384(verifying), "ecdsa-sha2-nistp384")
            };
            let plain_blob = ecdsa_public_blob(algorithm, &curve, point);
            (key, plain_blob)
        }
        "ssh-rsa-cert-v01@openssh.com" => {
            let e_raw = reader.string().map_err(wire)?.to_vec();
            let n_raw = reader.string().map_err(wire)?.to_vec();
            let e = uint_from_mpint(&e_raw, "certificate RSA e")
                .map_err(|_| error("invalid certificate RSA exponent".to_string()))?;
            let n = uint_from_mpint(&n_raw, "certificate RSA n")
                .map_err(|_| error("invalid certificate RSA modulus".to_string()))?;
            let public = rsa::PublicKey::new(n, e)
                .map_err(|_| error("invalid RSA certificate key".to_string()))?;
            let modulus = public.n().to_be_bytes_trimmed_vartime();
            let exponent = public.e().to_be_bytes_trimmed_vartime();
            let plain_blob = rsa_public_blob(&modulus, &exponent);
            (HostKey::Rsa(public), plain_blob)
        }
        other => {
            return Err(error(format!(
                "unsupported {role} certificate key type `{other}`"
            )))
        }
    };
    let _serial = reader.u64().map_err(wire)?;
    let cert_type = reader.u32().map_err(wire)?;
    let _key_id = reader.string().map_err(wire)?;
    let principals_raw = reader.string().map_err(wire)?;
    let mut principals_reader = WireReader::new(principals_raw);
    let mut principals = Vec::new();
    while !principals_reader.is_empty() {
        if principals.len() >= MAX_CERT_PRINCIPALS {
            return Err(error(format!("{role} certificate has too many principals")));
        }
        let principal = principals_reader.string().map_err(wire)?;
        let principal = std::str::from_utf8(principal)
            .map_err(|_| error(format!("{role} certificate principal is not valid UTF-8")))?;
        if principal.is_empty() {
            return Err(error(format!("{role} certificate principal is empty")));
        }
        principals.push(principal.to_string());
    }
    let valid_after = reader.u64().map_err(wire)?;
    let valid_before = reader.u64().map_err(wire)?;
    let critical_raw = reader.string().map_err(wire)?;
    let critical = parse_cert_options(critical_raw).map_err(error)?;
    if let Some((name, _)) = critical.first() {
        return Err(error(format!(
            "{role} certificate has unsupported critical option `{name}`"
        )));
    }
    let extensions_raw = reader.string().map_err(wire)?;
    let _extensions = parse_cert_options(extensions_raw).map_err(error)?;
    let reserved = reader.string().map_err(wire)?;
    if !reserved.is_empty() {
        return Err(error(format!(
            "{role} certificate has a non-empty reserved field"
        )));
    }
    let signature_key_blob = reader.string().map_err(wire)?.to_vec();
    let _authority = parse_certificate_authority_key(&signature_key_blob, error)?;
    let signed_end = blob.len() - reader.rest().len();
    let signature_blob = reader.string().map_err(wire)?.to_vec();
    reader.finish().map_err(wire)?;
    Ok(OpenSshCertificate {
        key,
        key_type,
        plain_blob,
        cert_type,
        principals,
        valid_after,
        valid_before,
        signature_key_blob,
        signed_end,
        signature_blob,
    })
}

fn parse_host_certificate(algorithm: &str, blob: &[u8]) -> Result<OpenSshCertificate, SshError> {
    parse_certificate(Some(algorithm), blob, "host", host_key_error)
}

fn host_key_error(message: impl Into<String>) -> SshError {
    SshError::HostKey(message.into())
}

fn parse_host_key(algorithm: &str, blob: &[u8]) -> Result<HostKey, SshError> {
    if algorithm.ends_with("-cert-v01@openssh.com") {
        let certificate = parse_host_certificate(algorithm, blob)?;
        return Ok(HostKey::Certificate(Box::new(certificate)));
    }
    let mut reader = WireReader::new(blob);
    let key_type = reader.name().map_err(wire)?.to_string();
    match algorithm {
        "ssh-ed25519" => {
            if key_type != "ssh-ed25519" {
                return Err(host_key_error(format!(
                    "host key blob type `{key_type}` does not match negotiated `{algorithm}`"
                )));
            }
            let key = reader.string().map_err(wire)?;
            reader.finish().map_err(wire)?;
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| host_key_error("ssh-ed25519 host key must be 32 bytes"))?;
            let verifying = VerifyingKey::from_bytes(&key)
                .map_err(|_| host_key_error("invalid ssh-ed25519 host key"))?;
            Ok(HostKey::Ed25519(verifying))
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" => {
            if key_type != algorithm {
                return Err(host_key_error(format!(
                    "host key blob type `{key_type}` does not match negotiated `{algorithm}`"
                )));
            }
            let curve = reader.name().map_err(wire)?.to_string();
            let point = reader.string().map_err(wire)?;
            reader.finish().map_err(wire)?;
            let expected_curve = if algorithm.ends_with("nistp256") {
                "nistp256"
            } else {
                "nistp384"
            };
            if curve != expected_curve {
                return Err(host_key_error(format!(
                    "ECDSA host key curve `{curve}` does not match `{expected_curve}`"
                )));
            }
            if algorithm.ends_with("nistp256") {
                let verifying = P256VerifyingKey::from_sec1_bytes(point)
                    .map_err(|_| host_key_error("invalid ECDSA P-256 host key"))?;
                Ok(HostKey::EcdsaP256(verifying))
            } else {
                let verifying = P384VerifyingKey::from_sec1_bytes(point)
                    .map_err(|_| host_key_error("invalid ECDSA P-384 host key"))?;
                Ok(HostKey::EcdsaP384(verifying))
            }
        }
        "rsa-sha2-256" | "rsa-sha2-512" => {
            if key_type != "ssh-rsa" {
                return Err(host_key_error(format!(
                    "host key blob type `{key_type}` does not match negotiated `{algorithm}`"
                )));
            }
            let e_raw = reader.string().map_err(wire)?.to_vec();
            let n_raw = reader.string().map_err(wire)?.to_vec();
            reader.finish().map_err(wire)?;
            let e = uint_from_mpint(&e_raw, "host RSA e")
                .map_err(|error| host_key_error(error.to_string()))?;
            let n = uint_from_mpint(&n_raw, "host RSA n")
                .map_err(|error| host_key_error(error.to_string()))?;
            let public =
                rsa::PublicKey::new(n, e).map_err(|_| host_key_error("invalid RSA host key"))?;
            Ok(HostKey::Rsa(public))
        }
        other => Err(host_key_error(format!(
            "unsupported host key algorithm `{other}`"
        ))),
    }
}

fn mpint_unsigned_fixed(raw: &[u8], width: usize, label: &str) -> Result<Vec<u8>, SshError> {
    let positive =
        mpint_positive_bytes(raw).map_err(|error| host_key_error(format!("{label}: {error}")))?;
    if positive.len() > width {
        return Err(host_key_error(format!(
            "{label}: value exceeds field width"
        )));
    }
    let mut out = vec![0u8; width];
    out[width - positive.len()..].copy_from_slice(&positive);
    Ok(out)
}

fn parse_ecdsa_signature_components(signature: &[u8], width: usize) -> Result<Vec<u8>, SshError> {
    let mut reader = WireReader::new(signature);
    let r_raw = reader.string().map_err(wire)?;
    let s_raw = reader.string().map_err(wire)?;
    reader.finish().map_err(wire)?;
    let r = mpint_unsigned_fixed(r_raw, width, "ECDSA signature r")?;
    let s = mpint_unsigned_fixed(s_raw, width, "ECDSA signature s")?;
    let mut combined = Vec::with_capacity(width * 2);
    combined.extend_from_slice(&r);
    combined.extend_from_slice(&s);
    Ok(combined)
}

/// Verify an SSH signature blob (`string algorithm || string signature`)
/// over `data` with a plain public key. `expected_algorithm` is the
/// signature algorithm negotiation selected; `label` names the signer
/// in error messages.
fn verify_signature_with_key(
    key: &HostKey,
    expected_algorithm: &str,
    sig_type: &str,
    data: &[u8],
    sig_bytes: &[u8],
    label: &str,
) -> Result<(), SshError> {
    match key {
        HostKey::Ed25519(verifying) => {
            if sig_type != "ssh-ed25519" || expected_algorithm != "ssh-ed25519" {
                return Err(host_key_error(format!(
                    "unexpected {label} signature algorithm `{sig_type}`"
                )));
            }
            let sig_bytes: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| host_key_error("ssh-ed25519 signature must be 64 bytes"))?;
            let signature = Signature::from_bytes(&sig_bytes);
            verifying
                .verify_strict(data, &signature)
                .map_err(|_| host_key_error(format!("{label} signature is invalid")))
        }
        HostKey::EcdsaP256(verifying) => {
            if sig_type != "ecdsa-sha2-nistp256" || expected_algorithm != sig_type {
                return Err(host_key_error(format!(
                    "unexpected {label} signature algorithm `{sig_type}`"
                )));
            }
            let combined = parse_ecdsa_signature_components(sig_bytes, 32)?;
            let signature = p256::ecdsa::Signature::from_slice(&combined)
                .map_err(|_| host_key_error("invalid ECDSA P-256 signature"))?;
            verifying
                .verify(data, &signature)
                .map_err(|_| host_key_error(format!("{label} signature is invalid")))
        }
        HostKey::EcdsaP384(verifying) => {
            if sig_type != "ecdsa-sha2-nistp384" || expected_algorithm != sig_type {
                return Err(host_key_error(format!(
                    "unexpected {label} signature algorithm `{sig_type}`"
                )));
            }
            let combined = parse_ecdsa_signature_components(sig_bytes, 48)?;
            let signature = p384::ecdsa::Signature::from_slice(&combined)
                .map_err(|_| host_key_error("invalid ECDSA P-384 signature"))?;
            verifying
                .verify(data, &signature)
                .map_err(|_| host_key_error(format!("{label} signature is invalid")))
        }
        HostKey::Rsa(public) => {
            if sig_type == "ssh-rsa" {
                return Err(host_key_error(format!(
                    "legacy ssh-rsa (SHA-1) {label} signatures are refused; \
                     rsa-sha2-256 or rsa-sha2-512 is required"
                )));
            }
            if sig_type != expected_algorithm {
                return Err(host_key_error(format!(
                    "unexpected {label} signature algorithm `{sig_type}`"
                )));
            }
            let result = match sig_type {
                "rsa-sha2-256" => public.pkcs1v15_verify::<RsaSha256>(data, sig_bytes),
                "rsa-sha2-512" => public.pkcs1v15_verify::<RsaSha512>(data, sig_bytes),
                other => {
                    return Err(host_key_error(format!(
                        "unsupported RSA {label} signature algorithm `{other}`"
                    )))
                }
            };
            result.map_err(|_| host_key_error(format!("{label} signature is invalid")))
        }
        HostKey::Certificate(_) => Err(host_key_error(format!(
            "host certificate cannot be used as a {label} signing key"
        ))),
    }
}

fn verify_host_signature(
    host_key: &HostKey,
    negotiated_algorithm: &str,
    exchange_hash: &[u8],
    signature_blob: &[u8],
) -> Result<(), SshError> {
    let mut reader = WireReader::new(signature_blob);
    let sig_type = reader.name().map_err(wire)?.to_string();
    let sig_bytes = reader.string().map_err(wire)?;
    reader.finish().map_err(wire)?;
    match host_key {
        HostKey::Certificate(certificate) => {
            let expected = certificate_signature_algorithm(negotiated_algorithm)?;
            verify_signature_with_key(
                &certificate.key,
                expected,
                &sig_type,
                exchange_hash,
                sig_bytes,
                "host key",
            )
        }
        _ => verify_signature_with_key(
            host_key,
            negotiated_algorithm,
            &sig_type,
            exchange_hash,
            sig_bytes,
            "host key",
        ),
    }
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
    stream: Box<dyn SshStream>,
    codec: PacketCodec,
    session_id: Vec<u8>,
    server_sig_algs: Option<Vec<String>>,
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

struct AgentKeyChoice {
    /// Algorithm name sent in `SSH_MSG_USERAUTH_REQUEST` and covered by
    /// the signature (the certificate algorithm for certificate blobs).
    request_algorithm: String,
    /// Algorithm name expected inside the ssh-agent signature blob
    /// (the plain underlying key algorithm).
    signature_algorithm: &'static str,
    flags: u32,
}

impl SshConnection {
    /// Connect, handshake, verify the host key, authenticate, and open
    /// the `sftp` subsystem channel. When `target.jumps` is non-empty
    /// the connection chains through each jump host using SSH
    /// `direct-tcpip` channel forwarding before reaching the target.
    pub fn connect(target: &SshTarget) -> Result<Self, SshError> {
        target.validate()?;
        let mut chain: Vec<&SshTarget> = target.jumps.iter().collect();
        chain.push(target);
        let first = chain[0];
        let mut connection = Self::connect_hop(Box::new(connect_tcp(first)?), first)?;
        for hop in chain.iter().skip(1) {
            connection = connection.tunnel_to(hop)?;
        }
        connection.open_sftp_channel()?;
        Ok(connection)
    }

    /// Perform the SSH version exchange, key exchange, host-key
    /// verification, and authentication over an already-open byte
    /// stream (TCP for the first hop, a `direct-tcpip` channel for
    /// nested hops).
    #[allow(clippy::too_many_lines)]
    fn connect_hop(mut stream: Box<dyn SshStream>, target: &SshTarget) -> Result<Self, SshError> {
        let host_key_policy = HostKeyPolicy::from_target(target)?;
        let auth_methods = resolve_auth(target)?;
        if auth_methods.is_empty() {
            return Err(SshError::Config(
                "SFTP transport needs password_ref, key_ref, or agent".to_string(),
            ));
        }
        let (version_client, version_server) = exchange_versions(&mut stream)?;
        let mut codec = PacketCodec::new();

        let host_key_algorithms = host_key_policy.host_key_algorithms();
        let client_kexinit = build_client_kexinit(&host_key_algorithms)?;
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
        let kex = negotiate(KEX_ALGORITHMS, &server.kex)
            .ok_or_else(|| {
                SshError::Protocol(format!(
                    "no common key exchange algorithm (supported: {})",
                    KEX_ALGORITHMS.join(", ")
                ))
            })?
            .to_string();
        let kex_kind = KexKind::from_name(&kex).ok_or_else(|| {
            SshError::Protocol(format!("unsupported negotiated key exchange `{kex}`"))
        })?;
        let host_key_algorithm = negotiate(&host_key_algorithms, &server.host_key)
            .ok_or_else(|| {
                SshError::Protocol(format!(
                    "no common host key algorithm (supported: {})",
                    host_key_algorithms.join(", ")
                ))
            })?
            .to_string();
        let cipher_client_to_server =
            negotiate_cipher(&server.cipher_client_to_server, "client-to-server")?;
        let cipher_server_to_client =
            negotiate_cipher(&server.cipher_server_to_client, "server-to-client")?;
        let mac_client_to_server = if cipher_client_to_server.is_aead() {
            MacKind::HmacSha2_256
        } else {
            negotiate_mac(&server.mac_client_to_server, "client-to-server")?
        };
        let mac_server_to_client = if cipher_server_to_client.is_aead() {
            MacKind::HmacSha2_256
        } else {
            negotiate_mac(&server.mac_server_to_client, "server-to-client")?
        };
        let compression_client_to_server =
            negotiate_compression(&server.compression_client_to_server, "client-to-server")?;
        let compression_server_to_client =
            negotiate_compression(&server.compression_server_to_client, "server-to-client")?;
        if server.first_kex_packet_follows {
            let guess_kex = server.kex.first().map(String::as_str);
            let guess_host = server.host_key.first().map(String::as_str);
            if guess_kex != Some(kex.as_str()) || guess_host != Some(host_key_algorithm.as_str()) {
                let _ignored = codec.read_packet(&mut stream)?;
            }
        }

        let (secret, q_client) = ClientKexSecret::generate(kex_kind)?;
        let mut kex_init_payload = WireWriter::with_capacity(1 + 4 + q_client.len());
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
        let host_key = parse_host_key(&host_key_algorithm, host_key_blob)?;
        match &host_key {
            HostKey::Certificate(certificate) => {
                let now = unix_timestamp_now()?;
                host_key_policy.verify_certificate(certificate, host_key_blob, now)?;
            }
            _ => host_key_policy.verify(host_key_blob)?,
        }
        let shared_bytes = secret.shared_secret(q_server)?;
        let exchange_hash = compute_exchange_hash(
            kex_kind.hash(),
            &version_client,
            &version_server,
            &client_kexinit,
            &server_kexinit,
            host_key_blob,
            &q_client,
            q_server,
            &shared_bytes,
        );
        verify_host_signature(
            &host_key,
            &host_key_algorithm,
            &exchange_hash,
            signature_blob,
        )?;
        let session_id = exchange_hash.clone();

        let mut newkeys = WireWriter::new();
        newkeys.u8(MSG_NEWKEYS);
        let packet = codec.encode_packet(newkeys.as_slice())?;
        stream.write_all(&packet).map_err(SshError::Transport)?;
        stream.flush().map_err(SshError::Transport)?;
        let keys = SessionKeys::derive(
            kex_kind.hash(),
            &exchange_hash,
            &session_id,
            &shared_bytes,
            cipher_client_to_server,
            cipher_server_to_client,
            mac_client_to_server,
            mac_server_to_client,
        );
        codec.install_out(
            cipher_client_to_server,
            &keys.key_client_to_server,
            &keys.iv_client_to_server,
            mac_client_to_server,
            &keys.mac_client_to_server,
        )?;
        codec.install_out_compression(compression_client_to_server);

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
            cipher_server_to_client,
            &keys.key_server_to_client,
            &keys.iv_server_to_client,
            mac_server_to_client,
            &keys.mac_server_to_client,
        )?;
        codec.install_in_compression(compression_server_to_client);

        let mut connection = Self {
            stream,
            codec,
            session_id,
            server_sig_algs: None,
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
        connection.authenticate(target, &auth_methods)?;
        Ok(connection)
    }

    /// Open a `direct-tcpip` channel to `target` through this
    /// authenticated connection and run a nested SSH session over it.
    fn tunnel_to(mut self, target: &SshTarget) -> Result<Self, SshError> {
        target.validate()?;
        self.open_direct_tcpip_channel(&target.host, target.port)?;
        let parent = Arc::new(Mutex::new(self));
        let stream: Box<dyn SshStream> = Box::new(ChannelStream { parent });
        Self::connect_hop(stream, target)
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
                Some(MSG_EXT_INFO) => self.handle_ext_info(&payload)?,
                Some(MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED | MSG_USERAUTH_BANNER) => {}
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

    fn handle_ext_info(&mut self, payload: &[u8]) -> Result<(), SshError> {
        if payload.first() != Some(&MSG_EXT_INFO) {
            return Err(SshError::Protocol("expected SSH_MSG_EXT_INFO".to_string()));
        }
        let mut reader = WireReader::new(&payload[1..]);
        let count = reader.u32().map_err(wire)? as usize;
        if count > MAX_EXT_INFO_ENTRIES {
            return Err(SshError::Protocol(
                "SSH_EXT_INFO entry count exceeds the bound".to_string(),
            ));
        }
        for _ in 0..count {
            let name = reader.name().map_err(wire)?.to_string();
            let value = reader.string().map_err(wire)?;
            if name == "server-sig-algs" {
                let text = std::str::from_utf8(value).map_err(|_| {
                    SshError::Protocol("server-sig-algs value is not valid UTF-8".to_string())
                })?;
                self.server_sig_algs = Some(split_name_list(text));
            }
        }
        reader.finish().map_err(wire)?;
        Ok(())
    }

    fn rsa_auth_algorithm(&self) -> Result<&'static str, SshError> {
        match &self.server_sig_algs {
            Some(algs) => {
                if algs.iter().any(|alg| alg == "rsa-sha2-512") {
                    Ok("rsa-sha2-512")
                } else if algs.iter().any(|alg| alg == "rsa-sha2-256") {
                    Ok("rsa-sha2-256")
                } else {
                    Err(SshError::Auth(
                        "server does not advertise rsa-sha2-256 or rsa-sha2-512 signatures"
                            .to_string(),
                    ))
                }
            }
            None => Ok("rsa-sha2-256"),
        }
    }

    fn signed_publickey_data(&self, username: &str, algorithm: &str, key_blob: &[u8]) -> Vec<u8> {
        let mut signed = WireWriter::new();
        signed.string(&self.session_id);
        signed.u8(MSG_USERAUTH_REQUEST);
        signed.string(username.as_bytes());
        signed.string(b"ssh-connection");
        signed.string(b"publickey");
        signed.bool(true);
        signed.string(algorithm.as_bytes());
        signed.string(key_blob);
        signed.into_vec()
    }

    fn publickey_request(
        username: &str,
        algorithm: &str,
        key_blob: &[u8],
        sig_blob: &[u8],
    ) -> Vec<u8> {
        let mut writer = WireWriter::new();
        writer.u8(MSG_USERAUTH_REQUEST);
        writer.string(username.as_bytes());
        writer.string(b"ssh-connection");
        writer.string(b"publickey");
        writer.bool(true);
        writer.string(algorithm.as_bytes());
        writer.string(key_blob);
        writer.string(sig_blob);
        writer.into_vec()
    }

    fn agent_rsa_algorithm(&self) -> Option<(&'static str, u32)> {
        const RSA_SHA2_256: u32 = 0x02;
        const RSA_SHA2_512: u32 = 0x04;
        match &self.server_sig_algs {
            Some(algs) => {
                if algs.iter().any(|alg| alg == "rsa-sha2-512") {
                    Some(("rsa-sha2-512", RSA_SHA2_512))
                } else if algs.iter().any(|alg| alg == "rsa-sha2-256") {
                    Some(("rsa-sha2-256", RSA_SHA2_256))
                } else {
                    None
                }
            }
            None => Some(("rsa-sha2-256", RSA_SHA2_256)),
        }
    }

    /// Choose the SSH request/signature algorithms (and agent sign flags)
    /// for an agent identity blob, or `None` when the key type is
    /// unsupported or a user certificate is invalid for this user.
    fn agent_key_algorithm(&self, blob: &[u8], username: &str) -> Option<AgentKeyChoice> {
        let mut reader = WireReader::new(blob);
        let key_type = reader.name().ok()?.to_string();
        if key_type.ends_with("-cert-v01@openssh.com") {
            let now = current_unix_time(SshError::Auth).ok()?;
            let cert = load_user_certificate(blob.to_vec(), username, now).ok()?;
            return match cert.key_type.as_str() {
                "ssh-ed25519-cert-v01@openssh.com" => Some(AgentKeyChoice {
                    request_algorithm: "ssh-ed25519-cert-v01@openssh.com".to_string(),
                    signature_algorithm: "ssh-ed25519",
                    flags: 0,
                }),
                "ecdsa-sha2-nistp256-cert-v01@openssh.com" => Some(AgentKeyChoice {
                    request_algorithm: "ecdsa-sha2-nistp256-cert-v01@openssh.com".to_string(),
                    signature_algorithm: "ecdsa-sha2-nistp256",
                    flags: 0,
                }),
                "ecdsa-sha2-nistp384-cert-v01@openssh.com" => Some(AgentKeyChoice {
                    request_algorithm: "ecdsa-sha2-nistp384-cert-v01@openssh.com".to_string(),
                    signature_algorithm: "ecdsa-sha2-nistp384",
                    flags: 0,
                }),
                "ssh-rsa-cert-v01@openssh.com" => {
                    let (plain, flags) = self.agent_rsa_algorithm()?;
                    Some(AgentKeyChoice {
                        request_algorithm: format!("{plain}-cert-v01@openssh.com"),
                        signature_algorithm: plain,
                        flags,
                    })
                }
                _ => None,
            };
        }
        let (algorithm, flags) = match key_type.as_str() {
            "ssh-ed25519" => {
                let key = reader.string().ok()?;
                if key.len() != 32 {
                    return None;
                }
                reader.finish().ok()?;
                ("ssh-ed25519", 0)
            }
            "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" => {
                let expected_curve = if key_type.ends_with("256") {
                    "nistp256"
                } else {
                    "nistp384"
                };
                let curve = reader.name().ok()?;
                let point = reader.string().ok()?;
                reader.finish().ok()?;
                if curve != expected_curve || point.is_empty() || blob.is_empty() {
                    return None;
                }
                if expected_curve == "nistp256" {
                    ("ecdsa-sha2-nistp256", 0)
                } else {
                    ("ecdsa-sha2-nistp384", 0)
                }
            }
            "ssh-rsa" => {
                let _exponent = reader.string().ok()?;
                let _modulus = reader.string().ok()?;
                reader.finish().ok()?;
                self.agent_rsa_algorithm()?
            }
            _ => return None,
        };
        Some(AgentKeyChoice {
            request_algorithm: algorithm.to_string(),
            signature_algorithm: algorithm,
            flags,
        })
    }

    fn plain_key_algorithm(&self, key: &SshAuth) -> Result<&'static str, SshError> {
        match key {
            SshAuth::Ed25519Key(_) => Ok("ssh-ed25519"),
            SshAuth::EcdsaP256Key(_) => Ok("ecdsa-sha2-nistp256"),
            SshAuth::EcdsaP384Key(_) => Ok("ecdsa-sha2-nistp384"),
            SshAuth::RsaKey(_) => self.rsa_auth_algorithm(),
            SshAuth::Password(_) | SshAuth::Agent | SshAuth::UserCertificate { .. } => Err(
                SshError::Protocol("not a local publickey method".to_string()),
            ),
        }
    }

    /// Build a `publickey` request with `request_algorithm` and
    /// `key_blob`, signing the request with `key` (which must be a plain
    /// private-key method). The signature blob always names the plain
    /// key algorithm, including for certificate requests.
    fn sign_publickey_request(
        &self,
        username: &str,
        key: &SshAuth,
        request_algorithm: &str,
        key_blob: &[u8],
    ) -> Result<Vec<u8>, SshError> {
        let signed = self.signed_publickey_data(username, request_algorithm, key_blob);
        let signature_blob = match key {
            SshAuth::Ed25519Key(key) => {
                let signature: Signature = key.sign(&signed);
                let mut sig_blob = WireWriter::new();
                sig_blob.name("ssh-ed25519");
                sig_blob.string(&signature.to_bytes());
                sig_blob.into_vec()
            }
            SshAuth::EcdsaP256Key(key) => {
                let signature: p256::ecdsa::Signature = key.sign(&signed);
                let raw = signature.to_bytes();
                let (r, s) = raw.split_at(32);
                let mut inner = WireWriter::new();
                inner.mpint(r);
                inner.mpint(s);
                let mut sig_blob = WireWriter::new();
                sig_blob.name("ecdsa-sha2-nistp256");
                sig_blob.string(inner.as_slice());
                sig_blob.into_vec()
            }
            SshAuth::EcdsaP384Key(key) => {
                let signature: p384::ecdsa::Signature = key.sign(&signed);
                let raw = signature.to_bytes();
                let (r, s) = raw.split_at(48);
                let mut inner = WireWriter::new();
                inner.mpint(r);
                inner.mpint(s);
                let mut sig_blob = WireWriter::new();
                sig_blob.name("ecdsa-sha2-nistp384");
                sig_blob.string(inner.as_slice());
                sig_blob.into_vec()
            }
            SshAuth::RsaKey(key) => {
                let signature_algorithm = request_algorithm
                    .strip_suffix("-cert-v01@openssh.com")
                    .unwrap_or(request_algorithm);
                let signature = match signature_algorithm {
                    "rsa-sha2-512" => key.pkcs1v15_sign::<RsaSha512>(&signed),
                    _ => key.pkcs1v15_sign::<RsaSha256>(&signed),
                }
                .map_err(|_| SshError::Auth("RSA publickey signing failed".to_string()))?;
                let mut sig_blob = WireWriter::new();
                sig_blob.name(signature_algorithm);
                sig_blob.string(&signature);
                sig_blob.into_vec()
            }
            SshAuth::Password(_) | SshAuth::Agent | SshAuth::UserCertificate { .. } => {
                return Err(SshError::Protocol(
                    "not a local publickey method".to_string(),
                ))
            }
        };
        Ok(Self::publickey_request(
            username,
            request_algorithm,
            key_blob,
            &signature_blob,
        ))
    }

    fn publickey_auth_payload(&self, username: &str, auth: &SshAuth) -> Result<Vec<u8>, SshError> {
        if let SshAuth::UserCertificate { key, cert } = auth {
            let plain = self.plain_key_algorithm(key)?;
            let request_algorithm = format!("{plain}-cert-v01@openssh.com");
            let compatible = if plain.starts_with("rsa-sha2-") {
                cert.key_type == "ssh-rsa-cert-v01@openssh.com"
            } else {
                cert.key_type == request_algorithm
            };
            if !compatible {
                return Err(SshError::Auth(
                    "user certificate key type does not match the private key".to_string(),
                ));
            }
            return self.sign_publickey_request(username, key, &request_algorithm, &cert.blob);
        }
        let algorithm = self.plain_key_algorithm(auth)?;
        let key_blob = private_auth_public_blob(auth)
            .ok_or_else(|| SshError::Protocol("not a local publickey method".to_string()))?;
        self.sign_publickey_request(username, auth, algorithm, &key_blob)
    }

    fn handle_kbdint_info_request(
        &mut self,
        payload: &[u8],
        password: &str,
    ) -> Result<(), SshError> {
        let mut reader = WireReader::new(&payload[1..]);
        let _name = reader.string().map_err(wire)?;
        let _instruction = reader.string().map_err(wire)?;
        let _language = reader.string().map_err(wire)?;
        let prompts = reader.u32().map_err(wire)? as usize;
        if prompts > MAX_KBDINT_PROMPTS {
            return Err(SshError::Protocol(
                "keyboard-interactive prompt count exceeds the bound".to_string(),
            ));
        }
        for _ in 0..prompts {
            let _prompt = reader.string().map_err(wire)?;
            let _echo = reader.bool().map_err(wire)?;
        }
        reader.finish().map_err(wire)?;
        let mut writer = WireWriter::with_capacity(1 + 4 + prompts * (4 + password.len()));
        writer.u8(MSG_USERAUTH_INFO_RESPONSE);
        writer.u32(
            u32::try_from(prompts)
                .map_err(|_| SshError::Protocol("prompt count overflow".to_string()))?,
        );
        for _ in 0..prompts {
            writer.string(password.as_bytes());
        }
        self.send_packet(writer.as_slice())
    }

    fn wait_auth_reply(
        &mut self,
        interactive_password: Option<&str>,
    ) -> Result<AuthReply, SshError> {
        loop {
            let response = self.codec.read_packet(&mut self.stream)?;
            match response.first().copied() {
                Some(MSG_USERAUTH_SUCCESS) => {
                    self.codec.activate_delayed_compression();
                    return Ok(AuthReply::Success);
                }
                Some(MSG_USERAUTH_FAILURE) => {
                    let offered_methods = parse_auth_failure(&response[1..])?;
                    return Ok(AuthReply::Failure(offered_methods));
                }
                Some(MSG_USERAUTH_INFO_REQUEST) if interactive_password.is_some() => {
                    let password = interactive_password.unwrap_or_default();
                    self.handle_kbdint_info_request(&response, password)?;
                }
                Some(MSG_EXT_INFO) => self.handle_ext_info(&response)?,
                Some(MSG_USERAUTH_BANNER | MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED) => {}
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

    fn authenticate_agent(&mut self, target: &SshTarget) -> Result<Option<AuthReply>, SshError> {
        let timeout = Duration::from_millis(target.timeout_ms);
        let mut agent = SshAgent::connect(target.agent_socket.as_deref(), timeout)?;
        let identities = agent.list_identities()?;
        let mut failures: Option<AuthReply> = None;
        for identity in identities {
            let Some(choice) = self.agent_key_algorithm(&identity.blob, &target.username) else {
                continue;
            };
            let signed = self.signed_publickey_data(
                &target.username,
                &choice.request_algorithm,
                &identity.blob,
            );
            let signature = match agent.sign(&identity.blob, &signed, choice.flags) {
                Ok(signature) => signature,
                Err(SshError::Auth(_)) => continue,
                Err(other) => return Err(other),
            };
            let mut reader = WireReader::new(&signature);
            let sig_algorithm = reader.name().map_err(wire)?;
            let _sig = reader.string().map_err(wire)?;
            reader.finish().map_err(wire)?;
            if sig_algorithm != choice.signature_algorithm {
                return Err(SshError::Auth(format!(
                    "ssh-agent signature algorithm `{sig_algorithm}` does not match requested `{}`",
                    choice.signature_algorithm
                )));
            }
            let payload = Self::publickey_request(
                &target.username,
                &choice.request_algorithm,
                &identity.blob,
                &signature,
            );
            self.send_packet(&payload)?;
            match self.wait_auth_reply(None)? {
                AuthReply::Success => return Ok(Some(AuthReply::Success)),
                AuthReply::Failure(offered_methods) => {
                    failures = Some(AuthReply::Failure(offered_methods));
                }
            }
        }
        Ok(failures)
    }

    #[allow(clippy::too_many_lines)]
    fn authenticate(&mut self, target: &SshTarget, methods: &[SshAuth]) -> Result<(), SshError> {
        enum Plan {
            PublicKey(usize),
            Agent,
            Password(usize),
            KeyboardInteractive(usize),
        }
        impl Plan {
            fn method(&self) -> &'static str {
                match self {
                    Self::PublicKey(_) | Self::Agent => "publickey",
                    Self::Password(_) => "password",
                    Self::KeyboardInteractive(_) => "keyboard-interactive",
                }
            }
        }
        let mut plans = Vec::new();
        let mut password_index = None;
        for (index, method) in methods.iter().enumerate() {
            match method {
                SshAuth::Password(_) => {
                    plans.push(Plan::Password(index));
                    password_index = Some(index);
                }
                SshAuth::Agent => plans.push(Plan::Agent),
                _ => plans.push(Plan::PublicKey(index)),
            }
        }
        if let Some(index) = password_index {
            plans.push(Plan::KeyboardInteractive(index));
        }
        let mut offered: Option<Vec<String>> = None;
        for plan in plans {
            if let Some(offered_methods) = &offered {
                if !offered_methods.iter().any(|name| name == plan.method()) {
                    continue;
                }
            }
            match &plan {
                Plan::Agent => {
                    if let Some(reply) = self.authenticate_agent(target)? {
                        match reply {
                            AuthReply::Success => return Ok(()),
                            AuthReply::Failure(offered_methods) => {
                                offered = Some(offered_methods);
                            }
                        }
                    }
                }
                Plan::PublicKey(index) => {
                    let payload =
                        self.publickey_auth_payload(&target.username, &methods[*index])?;
                    self.send_packet(&payload)?;
                    match self.wait_auth_reply(None)? {
                        AuthReply::Success => return Ok(()),
                        AuthReply::Failure(offered_methods) => offered = Some(offered_methods),
                    }
                }
                Plan::Password(index) => {
                    let SshAuth::Password(password) = &methods[*index] else {
                        continue;
                    };
                    let mut writer = WireWriter::new();
                    writer.u8(MSG_USERAUTH_REQUEST);
                    writer.string(target.username.as_bytes());
                    writer.string(b"ssh-connection");
                    writer.string(b"password");
                    writer.bool(false);
                    writer.string(password.as_bytes());
                    self.send_packet(writer.as_slice())?;
                    match self.wait_auth_reply(None)? {
                        AuthReply::Success => return Ok(()),
                        AuthReply::Failure(offered_methods) => offered = Some(offered_methods),
                    }
                }
                Plan::KeyboardInteractive(index) => {
                    let Some(password) = (match &methods[*index] {
                        SshAuth::Password(password) => Some(password.as_str()),
                        _ => None,
                    }) else {
                        continue;
                    };
                    let mut writer = WireWriter::new();
                    writer.u8(MSG_USERAUTH_REQUEST);
                    writer.string(target.username.as_bytes());
                    writer.string(b"ssh-connection");
                    writer.string(b"keyboard-interactive");
                    writer.string(b"");
                    writer.string(b"");
                    self.send_packet(writer.as_slice())?;
                    match self.wait_auth_reply(Some(password))? {
                        AuthReply::Success => return Ok(()),
                        AuthReply::Failure(offered_methods) => offered = Some(offered_methods),
                    }
                }
            }
        }
        Err(SshError::Auth(format!(
            "authentication failed for user `{}`",
            target.username
        )))
    }

    fn send_packet(&mut self, payload: &[u8]) -> Result<(), SshError> {
        let bytes = self.codec.encode_packet(payload)?;
        self.stream.write_all(&bytes).map_err(SshError::Transport)?;
        self.stream.flush().map_err(SshError::Transport)
    }

    fn open_channel(&mut self, channel_type: &str, extra: &[u8]) -> Result<(), SshError> {
        let mut open = WireWriter::new();
        open.u8(MSG_CHANNEL_OPEN);
        open.name(channel_type);
        open.u32(self.local_channel);
        open.u32(LOCAL_WINDOW_SIZE);
        open.u32(LOCAL_MAX_PACKET);
        open.bytes(extra);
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
                    return Ok(());
                }
                Some(MSG_CHANNEL_OPEN_FAILURE) => {
                    let mut reader = WireReader::new(&payload[1..]);
                    let _recipient = reader.u32().map_err(wire)?;
                    let reason = reader.u32().map_err(wire)?;
                    let description = reader.name().map_err(wire).unwrap_or("channel open failed");
                    return Err(SshError::Protocol(format!(
                        "SSH {channel_type} channel open refused (reason {reason}): {description}"
                    )));
                }
                Some(MSG_EXT_INFO) => self.handle_ext_info(&payload)?,
                Some(MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED) => {}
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
    }

    fn open_direct_tcpip_channel(&mut self, host: &str, port: u16) -> Result<(), SshError> {
        let mut extra = WireWriter::new();
        extra.string(host.as_bytes());
        extra.u32(u32::from(port));
        extra.name("127.0.0.1");
        extra.u32(0);
        self.open_channel("direct-tcpip", extra.as_slice())
    }

    #[allow(clippy::too_many_lines)]
    fn open_sftp_channel(&mut self) -> Result<(), SshError> {
        self.open_channel("session", &[])?;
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
                Some(MSG_EXT_INFO) => self.handle_ext_info(&payload)?,
                Some(MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED) => {}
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
            MSG_EXT_INFO => self.handle_ext_info(&payload),
            MSG_IGNORE | MSG_DEBUG | MSG_UNIMPLEMENTED | MSG_CHANNEL_SUCCESS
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

    /// Fill up to `buf.len()` bytes with available channel data. Returns
    /// `Ok(0)` at channel EOF/close.
    fn read_channel_some(&mut self, buf: &mut [u8]) -> Result<usize, SshError> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.recv_buf.is_empty() {
                let count = buf.len().min(self.recv_buf.len());
                for slot in &mut buf[..count] {
                    if let Some(byte) = self.recv_buf.pop_front() {
                        *slot = byte;
                    }
                }
                self.consume(count)?;
                return Ok(count);
            }
            if self.eof || self.closed {
                return Ok(0);
            }
            self.pump_one()?;
        }
    }

    /// Send channel EOF/CLOSE for this channel (best effort), leaving
    /// the enclosing connection (used by a jump tunnel) open.
    fn close_channel(&mut self) {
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
    }

    /// Send channel EOF/CLOSE (best effort) and close the underlying
    /// stream/socket.
    pub fn close(&mut self) {
        self.close_channel();
        let _ = self.stream.shutdown_stream();
    }
}

/// Byte stream carried by a `direct-tcpip` channel on a jump connection.
/// Reads fill from the channel's receive buffer; writes are channel data
/// packets framed on the parent SSH connection.
struct ChannelStream {
    parent: Arc<Mutex<SshConnection>>,
}

impl ChannelStream {
    fn lock_parent(&self) -> MutexGuard<'_, SshConnection> {
        self.parent.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Read for ChannelStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.lock_parent()
            .read_channel_some(buf)
            .map_err(io::Error::other)
    }
}

impl Write for ChannelStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.lock_parent()
            .write_channel(buf)
            .map_err(io::Error::other)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SshStream for ChannelStream {
    fn shutdown_stream(&mut self) -> io::Result<()> {
        self.lock_parent().close_channel();
        Ok(())
    }
}

enum AuthReply {
    Success,
    Failure(Vec<String>),
}

fn parse_auth_failure(body: &[u8]) -> Result<Vec<String>, SshError> {
    let mut reader = WireReader::new(body);
    let methods = reader.name().map_err(wire)?;
    let _partial_success = reader.bool().unwrap_or(false);
    Ok(split_name_list(methods))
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
    const TEST_ECDSA_P256_PEM: &str = include_str!("../tests/fixtures/ssh/id_ecdsa_p256_test");
    const TEST_ECDSA_P256_PUB: &str = include_str!("../tests/fixtures/ssh/id_ecdsa_p256_test.pub");
    const TEST_ECDSA_P256_ENC_PEM: &str =
        include_str!("../tests/fixtures/ssh/id_ecdsa_p256_encrypted_test");
    const TEST_ECDSA_P384_PEM: &str = include_str!("../tests/fixtures/ssh/id_ecdsa_p384_test");
    const TEST_ECDSA_P384_PUB: &str = include_str!("../tests/fixtures/ssh/id_ecdsa_p384_test.pub");
    const TEST_RSA_PEM: &str = include_str!("../tests/fixtures/ssh/id_rsa_test");
    const TEST_RSA_PUB: &str = include_str!("../tests/fixtures/ssh/id_rsa_test.pub");
    const TEST_RSA_ENC_PEM: &str = include_str!("../tests/fixtures/ssh/id_rsa_encrypted_test");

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
            .install_out(
                CipherKind::Aes128Ctr,
                &key,
                &iv,
                MacKind::HmacSha2_256,
                &mac_key,
            )
            .expect("install out");
        inbound
            .install_in(
                CipherKind::Aes128Ctr,
                &key,
                &iv,
                MacKind::HmacSha2_256,
                &mac_key,
            )
            .expect("install in");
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
        outbound
            .install_out(
                CipherKind::Aes128Ctr,
                &key,
                &iv,
                MacKind::HmacSha2_256,
                &mac_key,
            )
            .expect("out");
        inbound
            .install_in(
                CipherKind::Aes128Ctr,
                &key,
                &iv,
                MacKind::HmacSha2_256,
                &mac_key,
            )
            .expect("in");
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
        outbound
            .install_out(
                CipherKind::Aes128Ctr,
                &key,
                &iv,
                MacKind::HmacSha2_256,
                &mac_key,
            )
            .expect("out");
        inbound
            .install_in(
                CipherKind::Aes128Ctr,
                &key,
                &iv,
                MacKind::HmacSha2_256,
                &mac_key,
            )
            .expect("in");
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
        let keys = SessionKeys::derive(
            KexHash::Sha256,
            &exchange_hash,
            &session_id,
            &shared,
            CipherKind::Aes128Ctr,
            CipherKind::Aes128Ctr,
            MacKind::HmacSha2_256,
            MacKind::HmacSha2_256,
        );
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
            keys.mac_client_to_server.clone(),
            hex("32b2277f60887c3546d65178bf0e41c24dd42aaedd42192768c04bdd6fc656cd")
        );
        assert_eq!(
            keys.mac_server_to_client.clone(),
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
        assert_eq!(entries.keys, vec![blob.clone()]);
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
            known_hosts: Some(KnownHosts {
                keys: vec![blob],
                revoked: Vec::new(),
                cert_authorities: Vec::new(),
            }),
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
            key_cert_ref: None,
            host_key_fingerprint: Some(
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            ),
            known_hosts_ref: None,
            timeout_ms: 1000,
            agent: false,
            agent_socket: None,
            jumps: Vec::new(),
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

    fn pub_blob_fixture(text: &str) -> Vec<u8> {
        let encoded = text.split_whitespace().nth(1).expect("pub blob token");
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("pub blob base64")
    }

    fn ecdsa_signature_blob(algorithm: &str, raw: &[u8], width: usize) -> Vec<u8> {
        let (r, s) = raw.split_at(width);
        let mut inner = WireWriter::new();
        inner.mpint(r);
        inner.mpint(s);
        let mut outer = WireWriter::new();
        outer.name(algorithm);
        outer.string(inner.as_slice());
        outer.into_vec()
    }

    fn rsa_signature_blob(algorithm: &str, signature: &[u8]) -> Vec<u8> {
        let mut outer = WireWriter::new();
        outer.name(algorithm);
        outer.string(signature);
        outer.into_vec()
    }

    fn hashed_known_host_pattern(salt: &[u8], hostname: &str) -> String {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(salt).expect("HMAC-SHA1 key");
        mac.update(hostname.as_bytes());
        let digest = mac.finalize().into_bytes();
        format!(
            "|1|{}|{}",
            base64::engine::general_purpose::STANDARD.encode(salt),
            base64::engine::general_purpose::STANDARD.encode(digest)
        )
    }

    const TEST_CA_PUB: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMOnPHA5Yq5BLX8jY4VQeq8ebj3EevPHjJ5F6/rJnPyq";
    const TEST_HOST_CERT_PUB: &str = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIMQdsd9KElsd98pXKv6lV2euuIFpAfeaLPOilixLF2g8AAAAIAGwIsbp0b0FkW3RkLbfwVXxHOUPFbRgWPAa9By3fcx/AAAAAAAAAAAAAAACAAAAD2xpbW5pdW0tZml4dHVyZQAAAC0AAAARKi5maXh0dXJlLmV4YW1wbGUAAAAUaG9zdC5maXh0dXJlLmV4YW1wbGUAAAAAAAAAAP//////////AAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACDDpzxwOWKuQS1/I2OFUHqvHm49xHrzx4yeRev6yZz8qgAAAFMAAAALc3NoLWVkMjU1MTkAAABAcPgydw6U6h72KQTOq+2xn2hUeVnPoVz7NvZO8I6cLEANf2dRL3uCFG1Sk9nbFjsOG4i1b3TdTHkEFBc9/97yBA==";

    fn test_ca_blob_ed25519(ca: &SigningKey) -> Vec<u8> {
        let mut writer = WireWriter::new();
        writer.name("ssh-ed25519");
        writer.string(&ca.verifying_key().to_bytes());
        writer.into_vec()
    }

    fn ed25519_signature_blob(signing: &SigningKey, data: &[u8]) -> Vec<u8> {
        let signature: Signature = signing.sign(data);
        let mut writer = WireWriter::new();
        writer.name("ssh-ed25519");
        writer.string(&signature.to_bytes());
        writer.into_vec()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_cert_blob(
        cert_key_type: &str,
        write_key_fields: impl FnOnce(&mut WireWriter),
        principals: &[&str],
        cert_type: u32,
        valid_after: u64,
        valid_before: u64,
        ca_blob: &[u8],
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let mut cert = WireWriter::new();
        cert.name(cert_key_type);
        cert.string(&[0x42u8; 32]);
        write_key_fields(&mut cert);
        cert.u64(7);
        cert.u32(cert_type);
        cert.name("limnium-test-cert");
        let mut principals_bytes = WireWriter::new();
        for principal in principals {
            principals_bytes.name(principal);
        }
        cert.string(principals_bytes.as_slice());
        cert.u64(valid_after);
        cert.u64(valid_before);
        cert.string(&[]);
        cert.string(&[]);
        cert.string(&[]);
        cert.string(ca_blob);
        let signature = sign(cert.as_slice());
        cert.string(&signature);
        cert.into_vec()
    }

    fn ed25519_host_cert(
        host: &SigningKey,
        ca: &SigningKey,
        cert_type: u32,
        principals: &[&str],
        valid_after: u64,
        valid_before: u64,
    ) -> Vec<u8> {
        let host_public = host.verifying_key().to_bytes();
        let ca_blob = test_ca_blob_ed25519(ca);
        build_cert_blob(
            "ssh-ed25519-cert-v01@openssh.com",
            |cert| cert.string(&host_public),
            principals,
            cert_type,
            valid_after,
            valid_before,
            &ca_blob,
            |data| ed25519_signature_blob(ca, data),
        )
    }

    #[test]
    fn packet_ciphers_roundtrip_and_aead_tamper_rejection() {
        for kind in [
            CipherKind::Aes192Ctr,
            CipherKind::Aes256Ctr,
            CipherKind::Aes128Gcm,
            CipherKind::Aes256Gcm,
        ] {
            let (mut sender, mut receiver) = socket_pair();
            let mut outbound = PacketCodec::new();
            let mut inbound = PacketCodec::new();
            let key = vec![0x5au8; kind.key_len()];
            let iv = vec![0x3cu8; kind.iv_len()];
            let mac_key = [0x77u8; 32];
            outbound
                .install_out(kind, &key, &iv, MacKind::HmacSha2_256, &mac_key)
                .expect("install out");
            inbound
                .install_in(kind, &key, &iv, MacKind::HmacSha2_256, &mac_key)
                .expect("install in");
            for index in 0..4u8 {
                let message = vec![index; 17 + usize::from(index) * 31];
                let frame = outbound.encode_packet(&message).expect("encode");
                if kind.is_aead() {
                    let packet_len =
                        u32::from_be_bytes(frame[..4].try_into().expect("len")) as usize;
                    assert_eq!(
                        frame.len(),
                        4 + packet_len + GCM_TAG_LEN,
                        "GCM frame is length || ciphertext || tag"
                    );
                    assert_eq!(
                        packet_len % BLOCK_SIZE,
                        0,
                        "GCM ciphertext is block aligned"
                    );
                } else {
                    assert_eq!(
                        (frame.len() - MAC_LEN) % BLOCK_SIZE,
                        0,
                        "CTR packet length is block aligned"
                    );
                }
                sender.write_all(&frame).expect("write");
                sender.flush().expect("flush");
                let decoded = inbound.read_packet(&mut receiver).expect("read");
                assert_eq!(decoded, message);
            }
            assert_eq!(outbound.send_seq, 4);
            assert_eq!(inbound.recv_seq, 4);
        }

        // GCM tamper rejection: tag, ciphertext body, and AAD length.
        for kind in [CipherKind::Aes128Gcm, CipherKind::Aes256Gcm] {
            let key = vec![0x44u8; kind.key_len()];
            let iv = vec![0x55u8; kind.iv_len()];
            let mac_key = [0x66u8; 32];
            for tamper in 0..2 {
                let (mut sender, mut receiver) = socket_pair();
                let mut outbound = PacketCodec::new();
                let mut inbound = PacketCodec::new();
                outbound
                    .install_out(kind, &key, &iv, MacKind::HmacSha2_256, &mac_key)
                    .expect("out");
                inbound
                    .install_in(kind, &key, &iv, MacKind::HmacSha2_256, &mac_key)
                    .expect("in");
                let mut frame = outbound
                    .encode_packet(b"tamper aead packet")
                    .expect("encode");
                if tamper == 0 {
                    let last = frame.len() - 1;
                    frame[last] ^= 0x01;
                } else {
                    frame[5] ^= 0x80;
                }
                sender.write_all(&frame).expect("write");
                sender.flush().expect("flush");
                let error = inbound
                    .read_packet(&mut receiver)
                    .expect_err("AEAD rejects");
                assert!(error.to_string().contains("AEAD"), "{error}");
            }
        }

        // AAD (packet length) is authenticated and failed opens do not
        // advance the GCM invocation counter.
        let mut enc =
            GcmState::new(CipherKind::Aes128Gcm, &[0x12u8; 16], &[0x34u8; 12]).expect("enc");
        let mut dec =
            GcmState::new(CipherKind::Aes128Gcm, &[0x12u8; 16], &[0x34u8; 12]).expect("dec");
        let ciphertext = enc.seal(&[0, 0, 0, 10], b"gcm payload").expect("seal");
        assert!(
            dec.open(&[0, 0, 0, 11], &ciphertext).is_err(),
            "length AAD mismatch rejected"
        );
        let plaintext = dec.open(&[0, 0, 0, 10], &ciphertext).expect("open");
        assert_eq!(plaintext, b"gcm payload");
        let next = enc.seal(&[0, 0, 0, 5], b"next").expect("seal next");
        assert_eq!(
            dec.open(&[0, 0, 0, 5], &next).expect("open next"),
            b"next",
            "counter stayed in sync after tamper and success"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn chacha20_poly1305_openssh_reference_vector_and_tamper_rejection() {
        // Reference vector computed from OpenSSH's own
        // cipher-chachapoly.c/chacha.c/poly1305.c: payload key bytes
        // 0..32, length key bytes 32..64, sequence number 7.
        let key = hex(
            "8bbff6855fc102338c373e73aac0c914f076a905b2444a32eecaffea2b2becc5\
             e9b7a7a5825a8249346ec1c28301cf394543fc7569887d76e168f37562ac0740",
        );
        assert_eq!(key.len(), CHACHA_KEY_LEN, "test key is 64 bytes");
        let state = ChachaState::new(&key).expect("chacha state");
        let length_plain = [0x00u8, 0x00, 0x00, 0x48];
        let plaintext = hex(
            "065e0000000000000000384c6f72656d20697073756d20646f6c6f722073697420616d65742c\
             20636f6e73656374657475722061646970697363696e6720656c69744e43e804dc6c",
        );
        assert_eq!(plaintext.len(), 72, "reference body length");
        let frame = state.seal(7, length_plain, &plaintext).expect("seal");
        let encrypted_length = hex("2c3ecce4");
        let expected_ciphertext = hex(
            "e4bd6a73475f6fd54d05f8ffab8cae1e66e0e79275ccb1c6aa14fd6372d21e3f\
             41b19f114725c412875df59495a5c8f1936e08649d8a197af1e163e0abc8a965\
             7c92e935634a7cc3",
        );
        let expected_tag = hex("e0f6eadb01f98c24c0069bc467c34496");
        assert_eq!(&frame[..4], &encrypted_length[..], "encrypted length");
        assert_eq!(
            &frame[4..4 + plaintext.len()],
            &expected_ciphertext[..],
            "encrypted body"
        );
        assert_eq!(
            &frame[4 + plaintext.len()..],
            &expected_tag[..],
            "Poly1305 tag"
        );
        assert_eq!(frame.len(), 4 + plaintext.len() + CHACHA_TAG_LEN);

        let enc_len: [u8; 4] = frame[..4].try_into().expect("length");
        assert_eq!(
            state.decrypt_length(7, enc_len).expect("length"),
            length_plain,
            "length decrypts"
        );
        let opened = state
            .open(7, enc_len, &expected_ciphertext, &expected_tag)
            .expect("open");
        assert_eq!(opened, plaintext, "reference plaintext round-trips");

        // Tampered tag, ciphertext body, and encrypted length are all
        // rejected.
        let mut bad_tag = expected_tag.clone();
        bad_tag[15] ^= 0x01;
        let error = state
            .open(7, enc_len, &expected_ciphertext, &bad_tag)
            .expect_err("tampered tag rejected");
        assert!(error.to_string().contains("AEAD"), "{error}");
        let mut bad_body = expected_ciphertext.clone();
        bad_body[0] ^= 0x80;
        assert!(
            state.open(7, enc_len, &bad_body, &expected_tag).is_err(),
            "tampered ciphertext rejected"
        );
        assert!(
            state
                .open(8, enc_len, &expected_ciphertext, &expected_tag)
                .is_err(),
            "wrong sequence number rejected"
        );

        // Packet framing round-trip through the codec plus tamper
        // rejection on the receive path.
        let kind = CipherKind::ChaCha20Poly1305;
        assert!(kind.is_aead(), "chacha is an AEAD construction");
        assert_eq!(kind.key_len(), 64);
        assert_eq!(kind.iv_len(), 0);
        let key = vec![0x5au8; kind.key_len()];
        let iv: Vec<u8> = Vec::new();
        let (mut sender, mut receiver) = socket_pair();
        let mut outbound = PacketCodec::new();
        let mut inbound = PacketCodec::new();
        outbound
            .install_out(kind, &key, &iv, MacKind::HmacSha2_256, &[0u8; 32])
            .expect("install out");
        inbound
            .install_in(kind, &key, &iv, MacKind::HmacSha2_256, &[0u8; 32])
            .expect("install in");
        for message_index in 0..4u8 {
            let message = vec![0x33 ^ message_index; 19 + usize::from(message_index) * 27];
            let frame = outbound.encode_packet(&message).expect("encode");
            assert!(
                frame.len() >= 4 + 1 + CHACHA_TAG_LEN,
                "chacha frame carries ciphertext and tag"
            );
            sender.write_all(&frame).expect("write");
            sender.flush().expect("flush");
            let decoded = inbound.read_packet(&mut receiver).expect("read");
            assert_eq!(decoded, message, "chacha packet round-trips");
        }
        assert_eq!(outbound.send_seq, 4);
        assert_eq!(inbound.recv_seq, 4);

        // A tampered tag on the wire is rejected and does not advance
        // the receive sequence number.
        let mut outbound = PacketCodec::new();
        outbound
            .install_out(kind, &key, &iv, MacKind::HmacSha2_256, &[0u8; 32])
            .expect("install out");
        let mut inbound = PacketCodec::new();
        inbound
            .install_in(kind, &key, &iv, MacKind::HmacSha2_256, &[0u8; 32])
            .expect("install in");
        let (mut sender, mut receiver) = socket_pair();
        let mut frame = outbound.encode_packet(b"tampered chacha").expect("encode");
        let last = frame.len() - 1;
        frame[last] ^= 0x01;
        sender.write_all(&frame).expect("write");
        sender.flush().expect("flush");
        let error = inbound
            .read_packet(&mut receiver)
            .expect_err("AEAD rejects");
        assert!(error.to_string().contains("AEAD"), "{error}");
        assert_eq!(inbound.recv_seq, 0, "failed packet does not advance seq");
    }

    #[test]
    fn gcm_padding_rules() {
        for payload_len in [0usize, 1, 7, 15, 16, 17, 31, 100, 1023] {
            let padding = gcm_padding_length(payload_len);
            assert!(padding >= 4, "minimum padding is 4 bytes");
            assert!(
                (1 + payload_len + padding).is_multiple_of(BLOCK_SIZE),
                "encrypted GCM block is aligned"
            );
            assert!(padding < 64, "padding is small");
        }
    }

    #[test]
    fn openssh_ecdsa_and_rsa_private_key_parsing() {
        let p256 = parse_openssh_key(TEST_ECDSA_P256_PEM, None).expect("p256 parse");
        let blob = match &p256 {
            SshAuth::EcdsaP256Key(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                ecdsa_public_blob("ecdsa-sha2-nistp256", "nistp256", point.as_bytes())
            }
            other => panic!("expected P-256 key, got {other:?}"),
        };
        assert_eq!(blob, pub_blob_fixture(TEST_ECDSA_P256_PUB));

        let p384 = parse_openssh_key(TEST_ECDSA_P384_PEM, None).expect("p384 parse");
        let blob = match &p384 {
            SshAuth::EcdsaP384Key(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                ecdsa_public_blob("ecdsa-sha2-nistp384", "nistp384", point.as_bytes())
            }
            other => panic!("expected P-384 key, got {other:?}"),
        };
        assert_eq!(blob, pub_blob_fixture(TEST_ECDSA_P384_PUB));

        let rsa = parse_openssh_key(TEST_RSA_PEM, None).expect("rsa parse");
        let blob = match &rsa {
            SshAuth::RsaKey(key) => {
                let public = key.as_public_key();
                rsa_public_blob(
                    &public.n().to_be_bytes_trimmed_vartime(),
                    &public.e().to_be_bytes_trimmed_vartime(),
                )
            }
            other => panic!("expected RSA key, got {other:?}"),
        };
        assert_eq!(blob, pub_blob_fixture(TEST_RSA_PUB));

        // Encrypted RSA/ECDSA OpenSSH keys use the same bcrypt/aes-ctr
        // wrapper as Ed25519 and therefore parse too.
        for (pem, pub_text) in [
            (TEST_ECDSA_P256_ENC_PEM, TEST_ECDSA_P256_PUB),
            (TEST_RSA_ENC_PEM, TEST_RSA_PUB),
        ] {
            let missing = parse_openssh_key(pem, None).expect_err("passphrase required");
            assert!(
                missing.to_string().contains("key_passphrase_ref"),
                "{missing}"
            );
            let wrong = parse_openssh_key(pem, Some("wrong-passphrase"))
                .expect_err("wrong passphrase rejected");
            assert!(!wrong.to_string().contains("wrong-passphrase"), "{wrong}");
            let parsed =
                parse_openssh_key(pem, Some(TEST_KEY_ENC_PASSPHRASE)).expect("encrypted parses");
            let blob = match parsed {
                SshAuth::EcdsaP256Key(key) => {
                    let point = key.verifying_key().to_sec1_point(false);
                    ecdsa_public_blob("ecdsa-sha2-nistp256", "nistp256", point.as_bytes())
                }
                SshAuth::RsaKey(key) => {
                    let public = key.as_public_key();
                    rsa_public_blob(
                        &public.n().to_be_bytes_trimmed_vartime(),
                        &public.e().to_be_bytes_trimmed_vartime(),
                    )
                }
                other => panic!("unexpected encrypted key variant {other:?}"),
            };
            assert_eq!(blob, pub_blob_fixture(pub_text));
        }
        let debug = format!("{rsa:?}");
        assert!(debug.contains("redacted"), "{debug}");
    }

    #[test]
    fn host_key_signatures_for_ecdsa_and_rsa_with_legacy_refusal() {
        let exchange_hash: [u8; 32] = Sha256::digest(b"host-key-verify").into();
        let other_hash: [u8; 32] = Sha256::digest(b"other").into();

        // ECDSA P-256 host key.
        let SshAuth::EcdsaP256Key(p256) =
            parse_openssh_key(TEST_ECDSA_P256_PEM, None).expect("p256")
        else {
            panic!("expected P-256 key");
        };
        let point = p256.verifying_key().to_sec1_point(false);
        let blob = ecdsa_public_blob("ecdsa-sha2-nistp256", "nistp256", point.as_bytes());
        let host_key = parse_host_key("ecdsa-sha2-nistp256", &blob).expect("parse P-256 host key");
        let signature: p256::ecdsa::Signature = p256.sign(&exchange_hash);
        let sig_blob = ecdsa_signature_blob("ecdsa-sha2-nistp256", &signature.to_bytes(), 32);
        verify_host_signature(&host_key, "ecdsa-sha2-nistp256", &exchange_hash, &sig_blob)
            .expect("verify P-256 signature");
        assert!(
            verify_host_signature(&host_key, "ecdsa-sha2-nistp256", &other_hash, &sig_blob)
                .is_err(),
            "signature binds the exchange hash"
        );
        assert!(
            verify_host_signature(&host_key, "ecdsa-sha2-nistp384", &exchange_hash, &sig_blob)
                .is_err(),
            "negotiated algorithm mismatch rejected"
        );

        // ECDSA P-384 host key.
        let SshAuth::EcdsaP384Key(p384) =
            parse_openssh_key(TEST_ECDSA_P384_PEM, None).expect("p384")
        else {
            panic!("expected P-384 key");
        };
        let point = p384.verifying_key().to_sec1_point(false);
        let blob = ecdsa_public_blob("ecdsa-sha2-nistp384", "nistp384", point.as_bytes());
        let host_key = parse_host_key("ecdsa-sha2-nistp384", &blob).expect("parse P-384 host key");
        let signature: p384::ecdsa::Signature = p384.sign(&exchange_hash);
        let sig_blob = ecdsa_signature_blob("ecdsa-sha2-nistp384", &signature.to_bytes(), 48);
        verify_host_signature(&host_key, "ecdsa-sha2-nistp384", &exchange_hash, &sig_blob)
            .expect("verify P-384 signature");

        // RSA host key with rsa-sha2-256 and rsa-sha2-512.
        let SshAuth::RsaKey(rsa_key) = parse_openssh_key(TEST_RSA_PEM, None).expect("rsa") else {
            panic!("expected RSA key");
        };
        let public = rsa_key.as_public_key();
        let blob = rsa_public_blob(
            &public.n().to_be_bytes_trimmed_vartime(),
            &public.e().to_be_bytes_trimmed_vartime(),
        );
        let host_key_256 = parse_host_key("rsa-sha2-256", &blob).expect("parse RSA host");
        let sig256 = rsa_key
            .pkcs1v15_sign::<RsaSha256>(&exchange_hash)
            .expect("sign rsa-sha2-256");
        let sig_blob_256 = rsa_signature_blob("rsa-sha2-256", &sig256);
        verify_host_signature(&host_key_256, "rsa-sha2-256", &exchange_hash, &sig_blob_256)
            .expect("verify rsa-sha2-256");
        assert!(
            verify_host_signature(&host_key_256, "rsa-sha2-256", &other_hash, &sig_blob_256)
                .is_err(),
            "RSA signature binds the exchange hash"
        );

        let host_key_512 = parse_host_key("rsa-sha2-512", &blob).expect("parse RSA host");
        let sig512 = rsa_key
            .pkcs1v15_sign::<RsaSha512>(&exchange_hash)
            .expect("sign rsa-sha2-512");
        let sig_blob_512 = rsa_signature_blob("rsa-sha2-512", &sig512);
        verify_host_signature(&host_key_512, "rsa-sha2-512", &exchange_hash, &sig_blob_512)
            .expect("verify rsa-sha2-512");
        assert!(
            verify_host_signature(&host_key_256, "rsa-sha2-256", &exchange_hash, &sig_blob_512)
                .is_err(),
            "signature algorithm must match negotiation"
        );

        // Legacy ssh-rsa (SHA-1) signatures are rejected explicitly.
        let legacy = rsa_key
            .pkcs1v15_sign::<RsaSha256>(&exchange_hash)
            .expect("legacy sign");
        let legacy_blob = rsa_signature_blob("ssh-rsa", &legacy);
        let error =
            verify_host_signature(&host_key_256, "rsa-sha2-256", &exchange_hash, &legacy_blob)
                .expect_err("legacy ssh-rsa signature refused");
        assert!(error.to_string().contains("legacy ssh-rsa"), "{error}");

        // Blob type must match the negotiated host key algorithm.
        assert!(parse_host_key("ecdsa-sha2-nistp256", &blob).is_err());
    }

    #[test]
    fn host_certificate_validation_checks_signature_type_window_and_principals() {
        let ca = SigningKey::from_bytes(&[0xa1; 32]);
        let host = SigningKey::from_bytes(&[0xb2; 32]);
        let cert_blob =
            ed25519_host_cert(&host, &ca, 2, &["*.example.com", "exact.host"], 100, 200);
        let host_key = parse_host_key("ssh-ed25519-cert-v01@openssh.com", &cert_blob)
            .expect("parse host certificate");
        let HostKey::Certificate(certificate) = &host_key else {
            panic!("expected a parsed host certificate");
        };
        certificate
            .verify(&cert_blob, "app.example.com", 150)
            .expect("wildcard principal inside the validity window");
        certificate
            .verify(&cert_blob, "exact.host", 100)
            .expect("valid_after boundary is inclusive");
        certificate
            .verify(&cert_blob, "exact.host", 200)
            .expect("valid_before boundary is inclusive");
        let wrong_principal = certificate
            .verify(&cert_blob, "other.org", 150)
            .expect_err("principal mismatch rejected");
        assert!(
            wrong_principal.to_string().contains("not valid for"),
            "{wrong_principal}"
        );
        let early = certificate
            .verify(&cert_blob, "exact.host", 99)
            .expect_err("not yet valid rejected");
        assert!(early.to_string().contains("not yet valid"), "{early}");
        let late = certificate
            .verify(&cert_blob, "exact.host", 201)
            .expect_err("expired certificate rejected");
        assert!(late.to_string().contains("expired"), "{late}");

        let user_cert = ed25519_host_cert(&host, &ca, 1, &["exact.host"], 0, u64::MAX);
        let HostKey::Certificate(user) =
            parse_host_key("ssh-ed25519-cert-v01@openssh.com", &user_cert)
                .expect("parse user cert")
        else {
            panic!("expected a parsed certificate");
        };
        let wrong_type = user
            .verify(&user_cert, "exact.host", 150)
            .expect_err("user certificate rejected as a host certificate");
        assert!(
            wrong_type.to_string().contains("not a host certificate"),
            "{wrong_type}"
        );

        let mut tampered = cert_blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let HostKey::Certificate(tampered_cert) =
            parse_host_key("ssh-ed25519-cert-v01@openssh.com", &tampered)
                .expect("tampered signature still parses")
        else {
            panic!("expected a parsed certificate");
        };
        let bad_signature = tampered_cert
            .verify(&tampered, "exact.host", 150)
            .expect_err("tampered CA signature rejected");
        assert!(
            bad_signature
                .to_string()
                .contains("certificate CA signature"),
            "{bad_signature}"
        );

        // The server signs the exchange hash with the certified key.
        let exchange_hash: [u8; 32] = Sha256::digest(b"cert-host-exchange").into();
        let signature = ed25519_signature_blob(&host, &exchange_hash);
        verify_host_signature(
            &host_key,
            "ssh-ed25519-cert-v01@openssh.com",
            &exchange_hash,
            &signature,
        )
        .expect("certified host key signature verifies");
        let other_hash: [u8; 32] = Sha256::digest(b"other").into();
        assert!(
            verify_host_signature(
                &host_key,
                "ssh-ed25519-cert-v01@openssh.com",
                &other_hash,
                &signature,
            )
            .is_err(),
            "host certificate signature binds the exchange hash"
        );
        assert!(
            verify_host_signature(&host_key, "ssh-ed25519", &exchange_hash, &signature).is_err(),
            "plain algorithm negotiation cannot satisfy a certificate key"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn host_certificate_algorithms_cover_ecdsa_rsa_and_ca_key_types() {
        let ca = SigningKey::from_bytes(&[0xc3; 32]);
        let ca_blob = test_ca_blob_ed25519(&ca);

        // ECDSA P-256 host certificate signed by an Ed25519 CA.
        let p256_signing = P256SigningKey::from_slice(&[0x11; 32]).expect("P-256 key");
        let p256_point = p256_signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let cert_blob = build_cert_blob(
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            |cert| {
                cert.name("nistp256");
                cert.string(&p256_point);
            },
            &["p256.example"],
            2,
            0,
            u64::MAX,
            &ca_blob,
            |data| ed25519_signature_blob(&ca, data),
        );
        let host_key = parse_host_key("ecdsa-sha2-nistp256-cert-v01@openssh.com", &cert_blob)
            .expect("parse P-256 host certificate");
        let HostKey::Certificate(certificate) = &host_key else {
            panic!("expected a parsed certificate");
        };
        certificate
            .verify(&cert_blob, "p256.example", 1_000)
            .expect("P-256 certificate verifies");
        let exchange_hash: [u8; 32] = Sha256::digest(b"p256-cert").into();
        let signature: p256::ecdsa::Signature = p256_signing.sign(&exchange_hash);
        let sig_blob = ecdsa_signature_blob("ecdsa-sha2-nistp256", &signature.to_bytes(), 32);
        verify_host_signature(
            &host_key,
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            &exchange_hash,
            &sig_blob,
        )
        .expect("P-256 certificate host signature verifies");

        // RSA host certificate signed by an Ed25519 CA.
        let SshAuth::RsaKey(rsa_key) = parse_openssh_key(TEST_RSA_PEM, None).expect("RSA key")
        else {
            panic!("expected an RSA key");
        };
        let rsa_public = rsa_key.as_public_key();
        let exponent = rsa_public.e().to_be_bytes_trimmed_vartime();
        let modulus = rsa_public.n().to_be_bytes_trimmed_vartime();
        let cert_blob = build_cert_blob(
            "ssh-rsa-cert-v01@openssh.com",
            |cert| {
                cert.mpint(&exponent);
                cert.mpint(&modulus);
            },
            &["rsa.example"],
            2,
            0,
            u64::MAX,
            &ca_blob,
            |data| ed25519_signature_blob(&ca, data),
        );
        let host_key = parse_host_key("rsa-sha2-512-cert-v01@openssh.com", &cert_blob)
            .expect("parse RSA host certificate");
        let HostKey::Certificate(certificate) = &host_key else {
            panic!("expected a parsed certificate");
        };
        certificate
            .verify(&cert_blob, "rsa.example", 1_000)
            .expect("RSA certificate verifies");
        assert!(
            parse_host_key("rsa-sha2-256-cert-v01@openssh.com", &cert_blob).is_ok(),
            "RSA certificates accept both SHA-2 host algorithm names"
        );
        let exchange_hash: [u8; 32] = Sha256::digest(b"rsa-cert").into();
        let rsa_signature = rsa_key
            .pkcs1v15_sign::<RsaSha512>(&exchange_hash)
            .expect("sign rsa-sha2-512");
        let sig_blob = rsa_signature_blob("rsa-sha2-512", &rsa_signature);
        verify_host_signature(
            &host_key,
            "rsa-sha2-512-cert-v01@openssh.com",
            &exchange_hash,
            &sig_blob,
        )
        .expect("RSA certificate host signature verifies");

        // ECDSA P-256 CA signing an Ed25519 host certificate.
        let ecdsa_ca = P256SigningKey::from_slice(&[0x33; 32]).expect("P-256 CA");
        let ecdsa_ca_point = ecdsa_ca.verifying_key().to_sec1_point(false);
        let ecdsa_ca_blob =
            ecdsa_public_blob("ecdsa-sha2-nistp256", "nistp256", ecdsa_ca_point.as_bytes());
        let host = SigningKey::from_bytes(&[0xd4; 32]);
        let host_public = host.verifying_key().to_bytes();
        let cert_blob = build_cert_blob(
            "ssh-ed25519-cert-v01@openssh.com",
            |cert| cert.string(&host_public),
            &["ecdsa-ca.example"],
            2,
            0,
            u64::MAX,
            &ecdsa_ca_blob,
            |data| {
                let signature: p256::ecdsa::Signature = ecdsa_ca.sign(data);
                ecdsa_signature_blob("ecdsa-sha2-nistp256", &signature.to_bytes(), 32)
            },
        );
        let HostKey::Certificate(certificate) =
            parse_host_key("ssh-ed25519-cert-v01@openssh.com", &cert_blob).expect("parse cert")
        else {
            panic!("expected a parsed certificate");
        };
        certificate
            .verify(&cert_blob, "ecdsa-ca.example", 1_000)
            .expect("ECDSA CA signature verifies");

        // RSA CA signing an Ed25519 host certificate with rsa-sha2-256.
        let rsa_ca_public = rsa_key.as_public_key();
        let rsa_ca_blob = rsa_public_blob(
            &rsa_ca_public.n().to_be_bytes_trimmed_vartime(),
            &rsa_ca_public.e().to_be_bytes_trimmed_vartime(),
        );
        let cert_blob = build_cert_blob(
            "ssh-ed25519-cert-v01@openssh.com",
            |cert| cert.string(&host_public),
            &["rsa-ca.example"],
            2,
            0,
            u64::MAX,
            &rsa_ca_blob,
            |data| {
                let signature = rsa_key
                    .pkcs1v15_sign::<RsaSha256>(data)
                    .expect("RSA CA sign");
                rsa_signature_blob("rsa-sha2-256", &signature)
            },
        );
        let HostKey::Certificate(certificate) =
            parse_host_key("ssh-ed25519-cert-v01@openssh.com", &cert_blob).expect("parse cert")
        else {
            panic!("expected a parsed certificate");
        };
        certificate
            .verify(&cert_blob, "rsa-ca.example", 1_000)
            .expect("RSA CA signature verifies");

        // Legacy ssh-rsa (SHA-1) CA signatures are refused.
        let cert_blob = build_cert_blob(
            "ssh-ed25519-cert-v01@openssh.com",
            |cert| cert.string(&host_public),
            &["rsa-ca.example"],
            2,
            0,
            u64::MAX,
            &rsa_ca_blob,
            |data| {
                let signature = rsa_key
                    .pkcs1v15_sign::<RsaSha256>(data)
                    .expect("RSA CA sign");
                rsa_signature_blob("ssh-rsa", &signature)
            },
        );
        let HostKey::Certificate(certificate) =
            parse_host_key("ssh-ed25519-cert-v01@openssh.com", &cert_blob).expect("parse cert")
        else {
            panic!("expected a parsed certificate");
        };
        let legacy = certificate
            .verify(&cert_blob, "rsa-ca.example", 1_000)
            .expect_err("legacy ssh-rsa CA signature refused");
        assert!(legacy.to_string().contains("legacy ssh-rsa"), "{legacy}");
    }

    #[test]
    fn known_hosts_cert_authority_policy_and_algorithm_preference() {
        let ca = SigningKey::from_bytes(&[0xa5; 32]);
        let other_ca = SigningKey::from_bytes(&[0xa6; 32]);
        let host = SigningKey::from_bytes(&[0xb6; 32]);
        let ca_blob = test_ca_blob_ed25519(&ca);
        let ca_encoded = base64::engine::general_purpose::STANDARD.encode(&ca_blob);
        let host_public = test_ca_blob_ed25519(&host);
        let host_encoded = base64::engine::general_purpose::STANDARD.encode(&host_public);
        let known = format!(
            "# CA\n@cert-authority *.example.com ssh-ed25519 {ca_encoded}\n\
             plain.example.org ssh-ed25519 {host_encoded}\n"
        );
        let entries = parse_known_hosts(&known, "app.example.com", 22).expect("CA entry for host");
        assert!(entries.keys.is_empty(), "CA line is not a plain host key");
        assert_eq!(entries.cert_authorities, vec![ca_blob.clone()]);
        let policy = HostKeyPolicy {
            host: "app.example.com".to_string(),
            port: 22,
            fingerprint: None,
            known_hosts: Some(entries),
        };
        let algorithms = policy.host_key_algorithms();
        assert_eq!(
            algorithms[0], "ssh-ed25519-cert-v01@openssh.com",
            "CA entries prefer certificate algorithms"
        );
        assert!(
            algorithms.contains(&"ssh-ed25519"),
            "plain host key algorithms remain offered"
        );

        let cert_blob = ed25519_host_cert(&host, &ca, 2, &["app.example.com"], 0, u64::MAX);
        let HostKey::Certificate(certificate) =
            parse_host_key("ssh-ed25519-cert-v01@openssh.com", &cert_blob).expect("parse cert")
        else {
            panic!("expected a parsed certificate");
        };
        policy
            .verify_certificate(certificate.as_ref(), &cert_blob, 1_000)
            .expect("trusted CA accepts certificate");

        let wrong_ca_cert =
            ed25519_host_cert(&host, &other_ca, 2, &["app.example.com"], 0, u64::MAX);
        let HostKey::Certificate(other_certificate) =
            parse_host_key("ssh-ed25519-cert-v01@openssh.com", &wrong_ca_cert).expect("parse cert")
        else {
            panic!("expected a parsed certificate");
        };
        let untrusted = policy
            .verify_certificate(other_certificate.as_ref(), &wrong_ca_cert, 1_000)
            .expect_err("certificate signed by an untrusted CA is refused");
        assert!(
            untrusted.to_string().contains("@cert-authority"),
            "{untrusted}"
        );

        let plain_error = policy
            .verify(&host_public)
            .expect_err("CA-only known_hosts does not trust a plain host key");
        assert!(
            plain_error.to_string().contains("known_hosts"),
            "{plain_error}"
        );

        let fingerprint = parse_fingerprint(&key_fingerprint(&cert_blob)).expect("fingerprint");
        let pinned = HostKeyPolicy {
            host: "app.example.com".to_string(),
            port: 22,
            fingerprint: Some(fingerprint),
            known_hosts: None,
        };
        pinned
            .verify_certificate(certificate.as_ref(), &cert_blob, 1_000)
            .expect("pinned certificate fingerprint verifies");
        let wrong_pin = HostKeyPolicy {
            host: "app.example.com".to_string(),
            port: 22,
            fingerprint: Some([0u8; 32]),
            known_hosts: None,
        };
        let pin_error = wrong_pin
            .verify_certificate(certificate.as_ref(), &cert_blob, 1_000)
            .expect_err("wrong pinned fingerprint refused");
        assert!(
            pin_error.to_string().contains("fingerprint mismatch"),
            "{pin_error}"
        );

        let plain_entries =
            parse_known_hosts(&known, "plain.example.org", 22).expect("plain entry for host");
        assert_eq!(plain_entries.keys, vec![host_public]);
        let plain_policy = HostKeyPolicy {
            host: "plain.example.org".to_string(),
            port: 22,
            fingerprint: None,
            known_hosts: Some(plain_entries),
        };
        assert_eq!(
            plain_policy.host_key_algorithms()[0],
            "ssh-ed25519",
            "without a CA entry plain host keys are preferred"
        );
    }

    #[test]
    fn openssh_generated_host_certificate_fixture_verifies() {
        let cert_blob = pub_blob_fixture(TEST_HOST_CERT_PUB);
        let ca_blob = pub_blob_fixture(TEST_CA_PUB);
        let host_key = parse_host_key("ssh-ed25519-cert-v01@openssh.com", &cert_blob)
            .expect("parse OpenSSH fixture certificate");
        let HostKey::Certificate(certificate) = &host_key else {
            panic!("expected a parsed certificate");
        };
        certificate
            .verify(&cert_blob, "app.fixture.example", 1_700_000_000)
            .expect("wildcard principal matches the OpenSSH fixture");
        certificate
            .verify(&cert_blob, "host.fixture.example", 1_700_000_000)
            .expect("exact principal matches the OpenSSH fixture");
        assert!(
            certificate
                .verify(&cert_blob, "elsewhere.example", 1_700_000_000)
                .is_err(),
            "unlisted principal is refused"
        );
        let known_hosts = format!("@cert-authority *.fixture.example {TEST_CA_PUB}\n");
        let entries = parse_known_hosts(&known_hosts, "app.fixture.example", 22)
            .expect("authority entry parses");
        assert_eq!(entries.cert_authorities, vec![ca_blob]);
        let policy = HostKeyPolicy {
            host: "app.fixture.example".to_string(),
            port: 22,
            fingerprint: None,
            known_hosts: Some(entries),
        };
        policy
            .verify_certificate(certificate.as_ref(), &cert_blob, 1_700_000_000)
            .expect("trusted @cert-authority verifies the OpenSSH fixture");
    }

    #[test]
    fn known_hosts_supports_ecdsa_rsa_hashed_negation_and_markers() {
        let ed_blob = pub_blob_fixture(TEST_KEY_PUB);
        let ed_encoded = base64::engine::general_purpose::STANDARD.encode(&ed_blob);
        let ecdsa_blob = pub_blob_fixture(TEST_ECDSA_P256_PUB);
        let ecdsa_encoded = base64::engine::general_purpose::STANDARD.encode(&ecdsa_blob);
        let rsa_blob = pub_blob_fixture(TEST_RSA_PUB);
        let rsa_encoded = base64::engine::general_purpose::STANDARD.encode(&rsa_blob);

        let known = format!(
            "# comment\n\
             example.com ecdsa-sha2-nistp256 {ecdsa_encoded} trailing comment\n\
             other.example ssh-rsa {rsa_encoded}\n"
        );
        let entries = parse_known_hosts(&known, "example.com", 22).expect("ECDSA entry");
        assert_eq!(entries.keys, vec![ecdsa_blob.clone()]);
        let entries = parse_known_hosts(&known, "other.example", 22).expect("RSA entry");
        assert_eq!(entries.keys, vec![rsa_blob.clone()]);

        // Hashed known_hosts: HMAC-SHA1 over the lookup hostname.
        let salt = vec![0x42u8; 20];
        let hashed = hashed_known_host_pattern(&salt, "example.com");
        let line = format!("{hashed} ssh-ed25519 {ed_encoded}\n");
        let entries = parse_known_hosts(&line, "example.com", 22).expect("hashed entry");
        assert_eq!(entries.keys, vec![ed_blob.clone()]);
        assert!(
            parse_known_hosts(&line, "other.example", 22).is_err(),
            "hashed entry is bound to the hostname"
        );
        let hashed_port = hashed_known_host_pattern(&salt, "[example.com]:2222");
        let port_line = format!("{hashed_port} ssh-ed25519 {ed_encoded}\n");
        assert!(
            parse_known_hosts(&port_line, "example.com", 2222).is_ok(),
            "hashed bracketed host:port form"
        );
        assert!(
            parse_known_hosts(&port_line, "example.com", 22).is_err(),
            "port mismatch does not match"
        );
        let malformed = format!("|1|not-base64|also-not ssh-ed25519 {ed_encoded}\n");
        assert!(
            parse_known_hosts(&malformed, "example.com", 22).is_err(),
            "malformed hashed pattern fails closed"
        );

        // Negation beats wildcard matches.
        let negated = format!("!bad.example,*.example ssh-ed25519 {ed_encoded}\n");
        assert!(
            parse_known_hosts(&negated, "bad.example", 22).is_err(),
            "negated host does not match"
        );
        assert!(
            parse_known_hosts(&negated, "good.example", 22).is_ok(),
            "wildcard still matches other hosts"
        );

        // @revoked entries are tracked and fail verification.
        let revoked = format!("@revoked * ssh-ed25519 {ed_encoded}\n");
        let entries = parse_known_hosts(&revoked, "example.com", 22).expect("revoked parse");
        assert!(
            entries.keys.is_empty(),
            "revoked lines are not trusted keys"
        );
        assert_eq!(entries.revoked, vec![ed_blob.clone()]);
        let policy = HostKeyPolicy {
            host: "example.com".to_string(),
            port: 22,
            fingerprint: None,
            known_hosts: Some(entries),
        };
        let error = policy.verify(&ed_blob).expect_err("revoked key refused");
        assert!(error.to_string().contains("revoked"), "{error}");

        // @cert-authority lines become CA keys trusted for matching hosts.
        let authority = format!("@cert-authority *.example ssh-ed25519 {ed_encoded}\n");
        let entries = parse_known_hosts(&authority, "good.example", 22).expect("authority parse");
        assert!(entries.keys.is_empty(), "CA lines are not plain host keys");
        assert_eq!(entries.cert_authorities, vec![ed_blob.clone()]);
        assert!(
            parse_known_hosts(&authority, "other.org", 22).is_err(),
            "authority pattern is host-scoped"
        );
        let malformed_authority = "@cert-authority *.example ssh-ed25519 !!!notbase64\n";
        assert!(
            parse_known_hosts(malformed_authority, "good.example", 22).is_err(),
            "malformed @cert-authority key fails closed"
        );

        // Unknown key types are ignored rather than trusted.
        let unknown = format!("example.com ssh-dss {ed_encoded}\n");
        assert!(parse_known_hosts(&unknown, "example.com", 22).is_err());
    }

    #[test]
    fn kdf_lengths_follow_negotiated_cipher() {
        let exchange_hash = [1u8; 32];
        let session_id = [2u8; 32];
        let shared = [3u8; 32];
        let keys = SessionKeys::derive(
            KexHash::Sha256,
            &exchange_hash,
            &session_id,
            &shared,
            CipherKind::Aes256Ctr,
            CipherKind::Aes256Gcm,
            MacKind::HmacSha2_256,
            MacKind::HmacSha2_256,
        );
        assert_eq!(keys.key_client_to_server.len(), 32);
        assert_eq!(keys.key_server_to_client.len(), 32);
        assert_eq!(keys.iv_client_to_server.len(), 16);
        assert_eq!(keys.iv_server_to_client.len(), 12);
        let keys = SessionKeys::derive(
            KexHash::Sha256,
            &exchange_hash,
            &session_id,
            &shared,
            CipherKind::Aes128Ctr,
            CipherKind::Aes128Gcm,
            MacKind::HmacSha2_256,
            MacKind::HmacSha2_256,
        );
        assert_eq!(keys.key_client_to_server.len(), 16);
        assert_eq!(keys.key_server_to_client.len(), 16);
        assert_eq!(keys.iv_client_to_server.len(), 16);
        assert_eq!(keys.iv_server_to_client.len(), 12);

        // AES-192-CTR needs a 24-byte key and HMAC-SHA2-512 a 64-byte
        // MAC key; the ETM variants derive the same key length.
        let keys = SessionKeys::derive(
            KexHash::Sha256,
            &exchange_hash,
            &session_id,
            &shared,
            CipherKind::Aes192Ctr,
            CipherKind::Aes192Ctr,
            MacKind::HmacSha2_512,
            MacKind::HmacSha2_512Etm,
        );
        assert_eq!(keys.key_client_to_server.len(), 24);
        assert_eq!(keys.key_server_to_client.len(), 24);
        assert_eq!(keys.iv_client_to_server.len(), 16);
        assert_eq!(keys.mac_client_to_server.len(), 64);
        assert_eq!(keys.mac_server_to_client.len(), 64);
    }

    #[test]
    fn mac_and_cipher_preferences_and_parsing() {
        assert_eq!(
            CipherKind::from_name("aes192-ctr"),
            Some(CipherKind::Aes192Ctr)
        );
        assert_eq!(CipherKind::Aes192Ctr.key_len(), 24);
        assert_eq!(CipherKind::Aes192Ctr.iv_len(), 16);
        assert_eq!(
            MacKind::from_name("hmac-sha2-512"),
            Some(MacKind::HmacSha2_512)
        );
        assert_eq!(
            MacKind::from_name("hmac-sha2-256-etm@openssh.com"),
            Some(MacKind::HmacSha2_256Etm)
        );
        assert_eq!(
            MacKind::from_name("hmac-sha2-512-etm@openssh.com"),
            Some(MacKind::HmacSha2_512Etm)
        );
        assert_eq!(MacKind::HmacSha2_512.mac_len(), 64);
        assert!(MacKind::HmacSha2_256Etm.is_etm(), "ETM flag");
        assert!(!MacKind::HmacSha2_512.is_etm(), "non-ETM flag");
        assert!(
            MAC_ALGORITHMS.iter().all(|name| !name.contains("sha1")),
            "legacy SHA-1 MACs are never offered: {MAC_ALGORITHMS:?}"
        );
        // Encrypt-then-MAC variants are preferred over plain HMACs.
        let server: Vec<String> = [
            "hmac-sha2-256",
            "hmac-sha2-512",
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-512-etm@openssh.com",
        ]
        .iter()
        .map(|name| (*name).to_string())
        .collect();
        assert_eq!(
            negotiate(MAC_ALGORITHMS, &server),
            Some("hmac-sha2-512-etm@openssh.com")
        );
        let server = vec!["hmac-sha2-512".to_string(), "hmac-sha2-256".to_string()];
        assert_eq!(negotiate(MAC_ALGORITHMS, &server), Some("hmac-sha2-512"));
        let server = vec!["hmac-sha1".to_string()];
        assert_eq!(
            negotiate(MAC_ALGORITHMS, &server),
            None,
            "SHA-1-only server is refused"
        );
        assert!(CIPHER_ALGORITHMS.contains(&"aes192-ctr"));
        assert!(
            !CIPHER_ALGORITHMS.iter().any(|name| name.contains("cbc")),
            "AES-CBC is intentionally refused"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn hmac_sha2_512_and_etm_packets_roundtrip_and_reject_tampering() {
        let cases = [
            (CipherKind::Aes192Ctr, MacKind::HmacSha2_512),
            (CipherKind::Aes128Ctr, MacKind::HmacSha2_256Etm),
            (CipherKind::Aes192Ctr, MacKind::HmacSha2_512Etm),
            (CipherKind::Aes256Ctr, MacKind::HmacSha2_512Etm),
        ];
        for (kind, mac_kind) in cases {
            let (mut sender, mut receiver) = socket_pair();
            let mut outbound = PacketCodec::new();
            let mut inbound = PacketCodec::new();
            let key = vec![0x5au8; kind.key_len()];
            let iv = vec![0x3cu8; kind.iv_len()];
            let mac_key = vec![0x77u8; mac_kind.key_len()];
            outbound
                .install_out(kind, &key, &iv, mac_kind, &mac_key)
                .expect("install out");
            inbound
                .install_in(kind, &key, &iv, mac_kind, &mac_key)
                .expect("install in");
            for index in 0..4u8 {
                let message = vec![index; 23 + usize::from(index) * 29];
                let frame = outbound.encode_packet(&message).expect("encode");
                if mac_kind.is_etm() {
                    let packet_len =
                        u32::from_be_bytes(frame[..4].try_into().expect("len")) as usize;
                    assert_eq!(
                        frame.len(),
                        4 + packet_len + mac_kind.mac_len(),
                        "ETM frame is cleartext length || ciphertext || MAC"
                    );
                    assert_eq!(
                        packet_len % BLOCK_SIZE,
                        0,
                        "ETM ciphertext body is block aligned"
                    );
                } else {
                    assert_eq!(
                        (frame.len() - mac_kind.mac_len()) % BLOCK_SIZE,
                        0,
                        "non-ETM packet is block aligned"
                    );
                }
                sender.write_all(&frame).expect("write");
                sender.flush().expect("flush");
                let decoded = inbound.read_packet(&mut receiver).expect("read");
                assert_eq!(decoded, message, "{kind:?}/{mac_kind:?}");
            }
            assert_eq!(outbound.send_seq, 4);
            assert_eq!(inbound.recv_seq, 4);

            // Tampered MAC bytes are rejected for both ETM and non-ETM.
            let (mut sender, mut receiver) = socket_pair();
            let mut outbound = PacketCodec::new();
            let mut inbound = PacketCodec::new();
            outbound
                .install_out(kind, &key, &iv, mac_kind, &mac_key)
                .expect("out");
            inbound
                .install_in(kind, &key, &iv, mac_kind, &mac_key)
                .expect("in");
            let mut frame = outbound.encode_packet(b"tamper mac").expect("encode");
            let last = frame.len() - 1;
            frame[last] ^= 0x01;
            sender.write_all(&frame).expect("write");
            sender.flush().expect("flush");
            let error = inbound.read_packet(&mut receiver).expect_err("MAC rejects");
            assert!(error.to_string().contains("MAC"), "{error}");
            assert_eq!(inbound.recv_seq, 0, "failed packet does not advance seq");

            if mac_kind.is_etm() {
                // Tampering with the ciphertext body (not the length)
                // fails the encrypt-then-MAC check.
                let (mut sender, mut receiver) = socket_pair();
                let mut outbound = PacketCodec::new();
                let mut inbound = PacketCodec::new();
                outbound
                    .install_out(kind, &key, &iv, mac_kind, &mac_key)
                    .expect("out");
                inbound
                    .install_in(kind, &key, &iv, mac_kind, &mac_key)
                    .expect("in");
                let mut frame = outbound.encode_packet(b"tamper body").expect("encode");
                frame[6] ^= 0x80;
                sender.write_all(&frame).expect("write");
                sender.flush().expect("flush");
                let error = inbound
                    .read_packet(&mut receiver)
                    .expect_err("ETM MAC rejects ciphertext tamper");
                assert!(error.to_string().contains("MAC"), "{error}");

                // A cleartext length that is out of bounds is refused
                // before any body read.
                let (mut sender, mut receiver) = socket_pair();
                let mut outbound = PacketCodec::new();
                let mut inbound = PacketCodec::new();
                outbound
                    .install_out(kind, &key, &iv, mac_kind, &mac_key)
                    .expect("out");
                inbound
                    .install_in(kind, &key, &iv, mac_kind, &mac_key)
                    .expect("in");
                let mut frame = outbound.encode_packet(b"bad length").expect("encode");
                frame[..4].copy_from_slice(&u32::MAX.to_be_bytes());
                sender.write_all(&frame[..4]).expect("write length");
                sender.flush().expect("flush");
                let error = inbound
                    .read_packet(&mut receiver)
                    .expect_err("bad cleartext length rejected");
                assert!(error.to_string().contains("outside bounds"), "{error}");
            }
        }
    }

    #[test]
    fn kex_ecdh_algorithms_share_secrets_and_hash_algorithm() {
        assert_eq!(
            KEX_ALGORITHMS.first().copied(),
            Some("curve25519-sha256"),
            "curve25519 remains the preferred KEX"
        );
        assert!(
            KEX_ALGORITHMS.contains(&"ecdh-sha2-nistp256"),
            "P-256 ECDH is offered"
        );
        assert!(
            KEX_ALGORITHMS.contains(&"ecdh-sha2-nistp384"),
            "P-384 ECDH is offered"
        );
        let server: Vec<String> = [
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp256",
            "curve25519-sha256",
        ]
        .iter()
        .map(|name| (*name).to_string())
        .collect();
        assert_eq!(
            negotiate(KEX_ALGORITHMS, &server),
            Some("curve25519-sha256"),
            "client preference order wins"
        );
        let server = vec!["ecdh-sha2-nistp384".to_string()];
        let chosen = negotiate(KEX_ALGORITHMS, &server).expect("p384 negotiated");
        assert_eq!(
            KexKind::from_name(chosen).map(KexKind::hash),
            Some(KexHash::Sha384)
        );
        let server = vec!["ecdh-sha2-nistp256".to_string()];
        let chosen = negotiate(KEX_ALGORITHMS, &server).expect("p256 negotiated");
        assert_eq!(KexKind::from_name(chosen), Some(KexKind::EcdhP256));
        assert_eq!(KexKind::EcdhP384.hash(), KexHash::Sha384);
        assert_eq!(KexKind::EcdhP256.hash(), KexHash::Sha256);

        for (kind, width, point_len) in [
            (KexKind::EcdhP256, 32usize, 65usize),
            (KexKind::EcdhP384, 48usize, 97usize),
        ] {
            let (secret_a, public_a) = ClientKexSecret::generate(kind).expect("client secret A");
            let (secret_b, public_b) = ClientKexSecret::generate(kind).expect("client secret B");
            assert_eq!(
                public_a.len(),
                point_len,
                "{kind:?} SEC1 uncompressed point width"
            );
            assert_eq!(public_a[0], 0x04, "{kind:?} uncompressed point tag");
            let shared_a = secret_a.shared_secret(&public_b).expect("shared A");
            let shared_b = secret_b.shared_secret(&public_a).expect("shared B");
            assert_eq!(shared_a.len(), width, "{kind:?} x-coordinate width");
            assert_eq!(shared_a, shared_b, "{kind:?} shared secrets agree");
            assert!(
                shared_a.iter().any(|byte| *byte != 0),
                "{kind:?} shared secret is non-zero"
            );
        }
        let hash256 = compute_exchange_hash(
            KexHash::Sha256,
            "vc",
            "vs",
            b"ic",
            b"is",
            b"ks",
            &[1, 2],
            &[3, 4],
            &[5, 6],
        );
        let hash384 = compute_exchange_hash(
            KexHash::Sha384,
            "vc",
            "vs",
            b"ic",
            b"is",
            b"ks",
            &[1, 2],
            &[3, 4],
            &[5, 6],
        );
        assert_eq!(hash256.len(), 32, "SHA-256 exchange hash width");
        assert_eq!(hash384.len(), 48, "SHA-384 exchange hash width");
        assert_ne!(&hash256[..], &hash384[..32], "hash algorithms differ");
    }

    #[test]
    fn zlib_compression_roundtrip_and_decompression_bomb_limit() {
        for kind in [CompressionKind::Zlib, CompressionKind::ZlibOpenSsh] {
            let mut outbound = PacketCodec::new();
            let mut inbound = PacketCodec::new();
            if kind == CompressionKind::ZlibOpenSsh {
                outbound.install_out_compression(Some(kind));
                inbound.install_in_compression(Some(kind));
                assert!(
                    outbound.out_compressor.is_none(),
                    "zlib@openssh.com waits for auth success"
                );
                let pre = b"before activation";
                let frame = outbound.encode_packet(pre).expect("encode pre-auth");
                let decoded = inbound
                    .read_packet(&mut std::io::Cursor::new(frame))
                    .expect("decode pre-auth");
                assert_eq!(decoded, pre, "pre-auth packet is uncompressed");
                outbound.activate_delayed_compression();
                inbound.activate_delayed_compression();
            } else {
                outbound.install_out_compression(Some(kind));
                inbound.install_in_compression(Some(kind));
            }
            assert!(outbound.out_compressor.is_some(), "compression active");
            assert!(inbound.in_decompressor.is_some(), "decompression active");
            let mut patterned = vec![b'x'; 700];
            for (index, byte) in patterned.iter_mut().enumerate() {
                *byte = u8::try_from(index % 251).expect("pattern byte");
            }
            for message in [
                b"hello ssh".to_vec(),
                vec![b'A'; 4096],
                patterned,
                (0..2000).map(|index| index as u8).collect::<Vec<u8>>(),
            ] {
                let frame = outbound.encode_packet(&message).expect("encode compressed");
                if message.len() >= 4096 && message.iter().all(|byte| *byte == b'A') {
                    assert!(frame.len() < message.len(), "repetitive payload compresses");
                }
                let mut cursor = std::io::Cursor::new(frame);
                let decoded = inbound.read_packet(&mut cursor).expect("decode compressed");
                assert_eq!(decoded, message, "{kind:?}");
                assert_eq!(
                    usize::try_from(cursor.position()).expect("position"),
                    cursor.get_ref().len(),
                    "frame consumed exactly"
                );
            }
        }

        // A compressed packet that expands past the payload bound is
        // rejected before the decompressed output is retained.
        let bomb = vec![0u8; 4 * 1024 * 1024];
        let compressed = ZlibCompressor::new()
            .compress(&bomb)
            .expect("compress bomb");
        assert!(
            compressed.len() < MAX_PACKET_LEN,
            "compressed bomb fits in one SSH frame"
        );
        let padding = 8usize;
        let packet_len = 1 + compressed.len() + padding;
        let mut frame = Vec::with_capacity(4 + packet_len);
        frame.extend_from_slice(
            &u32::try_from(packet_len)
                .expect("packet length")
                .to_be_bytes(),
        );
        frame.push(u8::try_from(padding).expect("padding byte"));
        frame.extend_from_slice(&compressed);
        frame.extend(std::iter::repeat_n(0u8, padding));
        let mut inbound = PacketCodec::new();
        inbound.install_in_compression(Some(CompressionKind::Zlib));
        let error = inbound
            .read_packet(&mut std::io::Cursor::new(frame))
            .expect_err("decompression bomb rejected");
        assert!(
            error.to_string().contains("exceeds"),
            "bomb error names the bound: {error}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn user_certificate_validation_and_auth_resolution() {
        let ca = SigningKey::from_bytes(&[0x91; 32]);
        let signing = parse_openssh_ed25519_key(TEST_KEY_PEM, None).expect("test key");
        let user_public = signing.verifying_key().to_bytes();
        let ca_blob = test_ca_blob_ed25519(&ca);
        let cert_blob = build_cert_blob(
            "ssh-ed25519-cert-v01@openssh.com",
            |cert| cert.string(&user_public),
            &["backup"],
            1,
            100,
            500,
            &ca_blob,
            |data| ed25519_signature_blob(&ca, data),
        );
        let cert = load_user_certificate(cert_blob.clone(), "backup", 200).expect("valid cert");
        assert_eq!(cert.plain_blob, ed25519_public_blob(&user_public));
        assert_eq!(cert.key_type, "ssh-ed25519-cert-v01@openssh.com");
        let wrong_user = load_user_certificate(cert_blob.clone(), "other", 200)
            .expect_err("principal mismatch rejected");
        assert!(
            wrong_user.to_string().contains("not valid for user"),
            "{wrong_user}"
        );
        let early = load_user_certificate(cert_blob.clone(), "backup", 99)
            .expect_err("not yet valid rejected");
        assert!(early.to_string().contains("not yet valid"), "{early}");
        let late = load_user_certificate(cert_blob.clone(), "backup", 501)
            .expect_err("expired certificate rejected");
        assert!(late.to_string().contains("expired"), "{late}");
        let mut tampered = cert_blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let bad_signature = load_user_certificate(tampered, "backup", 200)
            .expect_err("tampered CA signature rejected");
        assert!(
            bad_signature
                .to_string()
                .contains("certificate CA signature"),
            "{bad_signature}"
        );
        let host_blob = build_cert_blob(
            "ssh-ed25519-cert-v01@openssh.com",
            |cert| cert.string(&user_public),
            &["backup"],
            2,
            0,
            u64::MAX,
            &ca_blob,
            |data| ed25519_signature_blob(&ca, data),
        );
        let wrong_type = load_user_certificate(host_blob, "backup", 200)
            .expect_err("host certificate rejected as user cert");
        assert!(
            wrong_type.to_string().contains("not a user certificate"),
            "{wrong_type}"
        );

        // `resolve_auth` validates against the wall clock, so use a
        // non-expiring certificate for the end-to-end resolution check.
        let live_blob = build_cert_blob(
            "ssh-ed25519-cert-v01@openssh.com",
            |cert| cert.string(&user_public),
            &["backup"],
            1,
            0,
            u64::MAX,
            &ca_blob,
            |data| ed25519_signature_blob(&ca, data),
        );
        let cert_line = format!(
            "ssh-ed25519-cert-v01@openssh.com {}\n",
            base64::engine::general_purpose::STANDARD.encode(&live_blob)
        );
        let key_env = format!("LIMNIUM_TEST_SSH_USER_CERT_KEY_{}", std::process::id());
        let cert_env = format!("LIMNIUM_TEST_SSH_USER_CERT_BLOB_{}", std::process::id());
        std::env::set_var(&key_env, TEST_KEY_PEM);
        std::env::set_var(&cert_env, &cert_line);
        let target = SshTarget {
            host: "127.0.0.1".to_string(),
            port: 22,
            username: "backup".to_string(),
            password_ref: None,
            key_ref: Some(format!("env:{key_env}")),
            key_passphrase_ref: None,
            key_cert_ref: Some(format!("env:{cert_env}")),
            host_key_fingerprint: Some(
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            ),
            known_hosts_ref: None,
            timeout_ms: 1000,
            agent: false,
            agent_socket: None,
            jumps: Vec::new(),
        };
        target.validate().expect("cert target validates");
        let methods = resolve_auth(&target).expect("cert auth resolves");
        assert!(
            matches!(methods.as_slice(), [SshAuth::UserCertificate { .. }]),
            "certificate auth method selected: {methods:?}"
        );
        let debug = format!("{:?}", methods[0]);
        assert!(
            debug.contains("UserCertificate") && debug.contains("redacted"),
            "{debug}"
        );

        // A certificate for another key is rejected before connecting.
        let other = SigningKey::from_bytes(&[0x93; 32]);
        let other_blob = build_cert_blob(
            "ssh-ed25519-cert-v01@openssh.com",
            |cert| cert.string(&other.verifying_key().to_bytes()),
            &["backup"],
            1,
            0,
            u64::MAX,
            &ca_blob,
            |data| ed25519_signature_blob(&ca, data),
        );
        let other_line = format!(
            "ssh-ed25519-cert-v01@openssh.com {}\n",
            base64::engine::general_purpose::STANDARD.encode(&other_blob)
        );
        std::env::set_var(&cert_env, other_line);
        let mismatch = resolve_auth(&target).expect_err("mismatched key rejected");
        assert!(
            mismatch
                .to_string()
                .contains("does not match the configured private key"),
            "{mismatch}"
        );
        std::env::remove_var(&cert_env);
        std::env::remove_var(&key_env);
    }

    #[test]
    fn user_certificate_parser_accepts_ecdsa_subject_key() {
        let ca = SigningKey::from_bytes(&[0xa5; 32]);
        let ca_blob = test_ca_blob_ed25519(&ca);
        let p256 = P256SigningKey::from_slice(&[0x11; 32]).expect("P-256 key");
        let point = p256
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let blob = build_cert_blob(
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            |cert| {
                cert.name("nistp256");
                cert.string(&point);
            },
            &["alice"],
            1,
            0,
            u64::MAX,
            &ca_blob,
            |data| ed25519_signature_blob(&ca, data),
        );
        let cert = load_user_certificate(blob, "alice", 100).expect("P-256 user cert");
        assert_eq!(cert.key_type, "ecdsa-sha2-nistp256-cert-v01@openssh.com");
        assert_eq!(
            cert.plain_blob,
            ecdsa_public_blob("ecdsa-sha2-nistp256", "nistp256", &point)
        );
    }
}
