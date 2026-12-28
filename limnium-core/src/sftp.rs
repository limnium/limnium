//! Opt-in SFTP v3 provider client (#105) over the pure-Rust SSH-2
//! transport in [`crate::ssh`].
//!
//! Credentials are `env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT`
//! references stored in `providers.json` (never raw secrets) and resolve
//! only when a connection is opened. Host keys (`ssh-ed25519`, ECDSA P-256/P-384, or
//! RSA SHA-2) are verified against a configured SHA-256 fingerprint
//! and/or `known_hosts` reference (plain, hashed, wildcard, negated, or
//! `@revoked`); verification fails closed (there is no
//! trust-on-first-use mode).
//!
//! Supported SFTP v3 operations: `INIT`/`VERSION` (with extension
//! parsing), `REALPATH`, `OPEN`, `READ`, `WRITE`, `CLOSE`, `STAT`/
//! `LSTAT`, `OPENDIR`/`READDIR`/`CLOSE`, `REMOVE`, `MKDIR`, `RMDIR`,
//! and `RENAME`. PUTs are written to a hidden `.limnium-tmp-*` sibling
//! and committed with `posix-rename@openssh.com` (atomic overwrite) when
//! advertised, falling back to v3 `RENAME`; `fsync@openssh.com` is used
//! when advertised. Paths are POSIX paths rooted at the configured remote
//! `prefix`; object names stay flat and traversal (`..`) is rejected.
//!
//! Optional transport features: an OpenSSH `ssh_config` file reference
//! (`config_ref` + `host_alias`) parsed by [`crate::ssh_config`],
//! `ProxyJump` hop chains tunnelled through SSH `direct-tcpip` channels
//! (hops resolve config aliases and reuse credential/host-key references),
//! and local ssh-agent publickey authentication (`agent` / `agent_socket`,
//! Unix socket or Windows named pipe). `ProxyCommand` is deliberately
//! unsupported.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::ssh::{SshConnection, SshError, SshTarget, DEFAULT_TIMEOUT_MS};
use crate::ssh_config::{
    load_config_ref, parse_proxy_jump_for, ProxyJumpHop, SshConfigError, SshResolveContext,
};
use crate::wire::{WireReader, WireWriter};

/// Default SFTP/SSH port.
pub const DEFAULT_PORT: u16 = 22;
/// Default attempts per operation for retryable failures.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// Default base retry delay in milliseconds.
pub const DEFAULT_RETRY_DELAY_MS: u64 = 200;
/// SFTP protocol version implemented by this client.
pub const SFTP_VERSION: u32 = 3;
/// Maximum SFTP packet size accepted from a server.
pub const MAX_SFTP_PACKET: usize = 1024 * 1024;
/// Maximum bytes per SFTP READ/WRITE request.
pub const IO_CHUNK: usize = 32 * 1024;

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
const FXP_EXTENDED_REPLY: u8 = 201;

/// Prefix for temporary upload objects (hidden from listings).
pub const TEMP_OBJECT_PREFIX: &str = ".limnium-tmp-";
const POSIX_RENAME_EXTENSION: &str = "posix-rename@openssh.com";
const FSYNC_EXTENSION: &str = "fsync@openssh.com";

const FXF_READ: u32 = 0x0000_0001;
const FXF_WRITE: u32 = 0x0000_0002;
const FXF_CREAT: u32 = 0x0000_0008;
const FXF_TRUNC: u32 = 0x0000_0010;

const ATTR_SIZE: u32 = 0x0000_0001;
const ATTR_UIDGID: u32 = 0x0000_0002;
const ATTR_PERMISSIONS: u32 = 0x0000_0004;
const ATTR_ACMODTIME: u32 = 0x0000_0008;
const ATTR_EXTENDED: u32 = 0x8000_0000;
const PERMISSION_TYPE_MASK: u32 = 0o170_000;
const PERMISSION_TYPE_DIR: u32 = 0o040_000;

/// SFTP endpoint configuration stored in `providers.json`. Unknown
/// fields are rejected so raw passwords or key material cannot be
/// smuggled into the configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SftpTransport {
    /// Remote host name or IP address.
    pub host: String,
    /// SSH port (default 22).
    #[serde(default = "default_port")]
    pub port: u16,
    /// SSH user name.
    pub username: String,
    /// Password reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) — never a raw secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_ref: Option<String>,
    /// OpenSSH private key reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`): `ssh-ed25519`, `ecdsa-sha2-nistp256`/
    /// `nistp384`, or `ssh-rsa` (SHA-2 signatures), optionally
    /// bcrypt-passphrase encrypted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_ref: Option<String>,
    /// Passphrase reference for an encrypted private key (`env:VAR`,
    /// `file:PATH`, or `keychain:SERVICE/ACCOUNT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_passphrase_ref: Option<String>,
    /// OpenSSH user-certificate public file reference (`env:VAR`,
    /// `file:PATH`, or `keychain:SERVICE/ACCOUNT`) paired with
    /// `key_ref`; the certificate blob is presented for `publickey`
    /// authentication (validated locally: user type, CA signature,
    /// validity window, principal matching the username, and key match).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_cert_ref: Option<String>,
    /// Remote POSIX directory root (absolute or relative; empty means
    /// the SSH user's home directory).
    #[serde(default)]
    pub prefix: String,
    /// Expected host key fingerprint (`SHA256:<base64>` of the host key
    /// blob, for any supported key type). Required unless
    /// `known_hosts_ref` is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key_fingerprint: Option<String>,
    /// `known_hosts` entry reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`; plain, hashed `|1|...`, wildcard,
    /// negated, and `@revoked` entries are supported).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_hosts_ref: Option<String>,
    /// Connect/read/write timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Attempts per operation for retryable failures (minimum 1).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    /// Base retry delay in milliseconds (exponential).
    #[serde(default = "default_retry_delay_ms")]
    pub retry_delay_ms: u64,
    /// Optional OpenSSH client-config reference (`env:VAR` or
    /// `file:PATH`) used to resolve `host_alias` and `ProxyJump` hop
    /// aliases (`Host`/`Match`/`HostName`/`Port`/`User`/`IdentityFile`/
    /// `ProxyJump`/`Include`; `ProxyCommand` is unsupported).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_ref: Option<String>,
    /// Optional SSH config host alias (requires `config_ref`) used to
    /// resolve `ProxyJump` and defaults at configuration time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_alias: Option<String>,
    /// Comma-separated `ProxyJump` hop list (`[user@]host[:port]`,
    /// nearest-first; `none` disables jumping). Hops may name aliases
    /// resolved through `config_ref`. `ProxyCommand` is unsupported (no
    /// subprocesses in product paths).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_jump: Option<String>,
    /// Authenticate using keys from a local ssh-agent (`SSH_AUTH_SOCK`
    /// on Unix; `SSH_AUTH_SOCK` or `\\.\pipe\openssh-ssh-agent` on
    /// Windows; an explicit socket/pipe may be set with `agent_socket`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub agent: bool,
    /// Optional explicit ssh-agent socket/pipe path; setting it also
    /// enables agent authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_socket: Option<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

fn default_max_attempts() -> u32 {
    DEFAULT_MAX_ATTEMPTS
}

fn default_retry_delay_ms() -> u64 {
    DEFAULT_RETRY_DELAY_MS
}

impl SftpTransport {
    /// New transport with default port, timeouts, and retries.
    #[must_use]
    pub fn new(host: impl Into<String>, username: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: DEFAULT_PORT,
            username: username.into(),
            password_ref: None,
            key_ref: None,
            key_passphrase_ref: None,
            key_cert_ref: None,
            prefix: String::new(),
            host_key_fingerprint: None,
            known_hosts_ref: None,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
            config_ref: None,
            host_alias: None,
            proxy_jump: None,
            agent: false,
            agent_socket: None,
        }
    }

    fn agent_enabled(&self) -> bool {
        self.agent || self.agent_socket.is_some()
    }

    fn base_target(&self) -> SshTarget {
        SshTarget {
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            password_ref: self.password_ref.clone(),
            key_ref: self.key_ref.clone(),
            key_passphrase_ref: self.key_passphrase_ref.clone(),
            key_cert_ref: self.key_cert_ref.clone(),
            host_key_fingerprint: self.host_key_fingerprint.clone(),
            known_hosts_ref: self.known_hosts_ref.clone(),
            timeout_ms: self.timeout_ms,
            agent: self.agent_enabled(),
            agent_socket: self.agent_socket.clone(),
            jumps: Vec::new(),
        }
    }

    /// Resolve `ProxyJump` hops (explicit or from the SSH config alias
    /// in `config_ref`) into fully configured `SshTarget`s. Jump hops
    /// reuse this transport's credential/host-key references unless the
    /// hop's SSH config block provides `IdentityFile`/`User`/`Port`/
    /// `HostName`.
    fn jump_targets(&self) -> Result<Vec<SshTarget>, SftpError> {
        let config = match &self.config_ref {
            Some(reference) => {
                Some(load_config_ref(reference).map_err(|error| config_error(&error))?)
            }
            None => None,
        };
        let hops: Vec<ProxyJumpHop> = if let Some(value) = &self.proxy_jump {
            parse_proxy_jump_for(value, &self.host, self.port, Some(&self.username))
                .map_err(|error| config_error(&error))?
        } else if let (Some(config), Some(alias)) = (&config, &self.host_alias) {
            let context = SshResolveContext {
                user: Some(self.username.clone()),
            };
            let resolved = config
                .resolve_with_context(alias, &context)
                .map_err(|error| config_error(&error))?;
            resolved
                .effective_proxy_jump()
                .map_err(|error| config_error(&error))?
        } else {
            Vec::new()
        };
        let mut targets = Vec::with_capacity(hops.len());
        for (index, hop) in hops.iter().enumerate() {
            let mut host = hop.host.clone();
            let mut port = hop.port.unwrap_or(DEFAULT_PORT);
            let mut username = hop.user.clone().unwrap_or_else(|| self.username.clone());
            let mut key_ref = self.key_ref.clone();
            let mut key_cert_ref = self.key_cert_ref.clone();
            if let Some(config) = &config {
                let context = SshResolveContext {
                    user: hop.user.clone(),
                };
                let resolved = config
                    .resolve_with_context(&hop.host, &context)
                    .map_err(|error| hop_error(index, &hop.host, &error.to_string()))?;
                let has_jump = resolved.proxy_jump.as_deref().is_some_and(|value| {
                    !value.trim().is_empty() && !value.trim().eq_ignore_ascii_case("none")
                });
                if !has_jump && resolved.proxy_command.is_some() {
                    return Err(hop_error(
                        index,
                        &hop.host,
                        "ProxyCommand is not supported (no subprocesses in product paths); use ProxyJump",
                    ));
                }
                if has_jump {
                    return Err(hop_error(
                        index,
                        &hop.host,
                        "nested ProxyJump from ssh config is not supported; list the full hop chain",
                    ));
                }
                host = resolved.hostname;
                port = hop.port.unwrap_or(resolved.port);
                if hop.user.is_none() {
                    if let Some(user) = resolved.user {
                        username = user;
                    }
                }
                if key_ref.is_none() {
                    if let Some(path) = resolved.identity_files.first() {
                        key_ref = Some(format!("file:{path}"));
                        if key_cert_ref.is_none() {
                            if let Some(cert) = &resolved.certificate_file {
                                key_cert_ref = Some(format!("file:{cert}"));
                            }
                        }
                    }
                }
            }
            let target = SshTarget {
                host,
                port,
                username,
                password_ref: self.password_ref.clone(),
                key_ref,
                key_passphrase_ref: self.key_passphrase_ref.clone(),
                key_cert_ref,
                host_key_fingerprint: self.host_key_fingerprint.clone(),
                known_hosts_ref: self.known_hosts_ref.clone(),
                timeout_ms: self.timeout_ms,
                agent: self.agent_enabled(),
                agent_socket: self.agent_socket.clone(),
                jumps: Vec::new(),
            };
            target.validate().map_err(|error| {
                hop_error(
                    index,
                    &hop.host,
                    &match error {
                        SshError::Config(message) => message,
                        other => other.to_string(),
                    },
                )
            })?;
            targets.push(target);
        }
        Ok(targets)
    }

    /// Apply `IdentityFile`/`CertificateFile` from a resolved
    /// `config_ref` + `host_alias` block when the transport does not
    /// already configure `key_ref`/`key_cert_ref` explicitly.
    fn config_resolved_base(&self) -> Result<SshTarget, SftpError> {
        let mut target = self.base_target();
        if let (Some(reference), Some(alias)) = (&self.config_ref, &self.host_alias) {
            let config = load_config_ref(reference).map_err(|error| config_error(&error))?;
            let context = SshResolveContext {
                user: Some(self.username.clone()),
            };
            let resolved = config
                .resolve_with_context(alias, &context)
                .map_err(|error| config_error(&error))?;
            if target.key_ref.is_none() {
                if let Some(path) = resolved.identity_files.first() {
                    target.key_ref = Some(format!("file:{path}"));
                    if target.key_cert_ref.is_none() {
                        if let Some(cert) = &resolved.certificate_file {
                            target.key_cert_ref = Some(format!("file:{cert}"));
                        }
                    }
                }
            }
        }
        Ok(target)
    }

    fn target(&self) -> Result<SshTarget, SftpError> {
        let mut target = self.config_resolved_base()?;
        target.jumps = self.jump_targets()?;
        Ok(target)
    }

    /// Validate configuration syntax without touching the network. When
    /// `config_ref` + `host_alias` are configured, the referenced SSH
    /// config is read to resolve `IdentityFile`/`CertificateFile`
    /// credentials for validation.
    pub fn validate(&self) -> Result<(), SftpError> {
        if let Some(reference) = &self.config_ref {
            crate::ssh::validate_credential_ref(reference, "config_ref")
                .map_err(SftpError::from)?;
        }
        if let Some(alias) = &self.host_alias {
            if self.config_ref.is_none() {
                return Err(SftpError::Config(
                    "host_alias requires config_ref".to_string(),
                ));
            }
            if alias.is_empty()
                || alias
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\'))
            {
                return Err(SftpError::Config("invalid SSH host alias".to_string()));
            }
        }
        let target = self.config_resolved_base()?;
        target.validate().map_err(SftpError::from)?;
        if let Some(value) = &self.proxy_jump {
            parse_proxy_jump_for(value, &self.host, self.port, Some(&self.username))
                .map_err(|error| config_error(&error))?;
        }
        if let Some(socket) = &self.agent_socket {
            if socket.trim().is_empty() || socket.chars().any(char::is_control) {
                return Err(SftpError::Config(
                    "invalid ssh-agent socket path".to_string(),
                ));
            }
        }
        if !valid_remote_prefix(&self.prefix) {
            return Err(SftpError::Config(format!(
                "invalid SFTP prefix `{}` (no '..' segments, backslashes, or control characters)",
                self.prefix
            )));
        }
        if self.max_attempts == 0 {
            return Err(SftpError::Config(
                "max_attempts must be at least 1".to_string(),
            ));
        }
        Ok(())
    }

    /// Remote directory root (`"."` when the prefix is empty).
    #[must_use]
    pub fn root_path(&self) -> String {
        let trimmed = self.prefix.trim_end_matches('/');
        if trimmed.is_empty() {
            if self.prefix.starts_with('/') {
                "/".to_string()
            } else {
                ".".to_string()
            }
        } else {
            trimmed.to_string()
        }
    }

    /// Remote path of object `name` under the configured prefix.
    #[must_use]
    pub fn full_path(&self, name: &str) -> String {
        let trimmed = self.prefix.trim_end_matches('/');
        if trimmed.is_empty() {
            if self.prefix.starts_with('/') {
                format!("/{name}")
            } else {
                name.to_string()
            }
        } else {
            format!("{trimmed}/{name}")
        }
    }
}

fn valid_remote_prefix(prefix: &str) -> bool {
    if prefix.contains('\\') || prefix.contains('\0') {
        return false;
    }
    if prefix.chars().any(char::is_control) {
        return false;
    }
    prefix.split('/').all(|segment| segment != "..")
}

fn valid_remote_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains('\\')
        && !path.contains('\0')
        && !path.chars().any(char::is_control)
        && path.split('/').all(|segment| segment != "..")
}

fn valid_object_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', ':', '\0'])
}

fn temp_object_name(name: &str) -> String {
    format!("{TEMP_OBJECT_PREFIX}{name}")
}

fn config_error(error: &SshConfigError) -> SftpError {
    SftpError::Config(error.to_string())
}

fn hop_error(index: usize, host: &str, message: &str) -> SftpError {
    SftpError::Config(format!("jump hop {} (`{host}`): {message}", index + 1))
}

fn extension_fallback(error: &SftpError) -> bool {
    matches!(
        error,
        SftpError::Status { code: 8, .. } | SftpError::Protocol(_)
    )
}

/// SFTP client errors (never carry credentials or raw secrets).
#[derive(Debug)]
pub enum SftpError {
    /// Invalid transport configuration.
    Config(String),
    /// Missing, unreadable, or malformed credentials (named by
    /// reference, never by value).
    Credentials(String),
    /// Object or directory not found.
    NotFound,
    /// Permission denied by the server.
    PermissionDenied,
    /// Non-success SFTP status.
    Status { code: u32, message: String },
    /// Socket / IO failure.
    Transport(io::Error),
    /// Malformed packet or protocol violation.
    Protocol(String),
    /// SSH transport layer failure.
    Ssh(SshError),
}

impl fmt::Display for SftpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "SFTP config: {message}"),
            Self::Credentials(message) => write!(f, "SFTP credentials: {message}"),
            Self::NotFound => write!(f, "SFTP resource not found"),
            Self::PermissionDenied => write!(f, "SFTP permission denied"),
            Self::Status { code, message } => write!(f, "SFTP status {code}: {message}"),
            Self::Transport(error) => write!(f, "SFTP transport: {error}"),
            Self::Protocol(message) => write!(f, "SFTP protocol: {message}"),
            Self::Ssh(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SftpError {}

impl From<io::Error> for SftpError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<SshError> for SftpError {
    fn from(error: SshError) -> Self {
        match error {
            SshError::Config(message) => Self::Config(message),
            SshError::Credentials(message) => Self::Credentials(message),
            SshError::HostKey(message) => Self::Ssh(SshError::HostKey(message)),
            other => Self::Ssh(other),
        }
    }
}

impl From<SftpError> for crate::error::VaultError {
    fn from(error: SftpError) -> Self {
        Self::Corrupt(format!("sftp: {error}"))
    }
}

impl From<SftpError> for limnifs_core::fetch::LocatorError {
    fn from(error: SftpError) -> Self {
        match error {
            SftpError::NotFound => Self::NotFound,
            SftpError::PermissionDenied => Self::Status {
                code: 403,
                body: "SFTP permission denied".to_string(),
            },
            SftpError::Transport(error) => Self::Io(error),
            other => Self::Io(io::Error::other(other.to_string())),
        }
    }
}

impl SftpError {
    /// True when this error is a not-found response.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound)
    }

    fn retryable(&self) -> bool {
        match self {
            Self::Transport(error) => !matches!(
                error.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
            ),
            Self::Ssh(SshError::Transport(error)) => !matches!(
                error.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
            ),
            Self::Status { code, .. } => matches!(code, 4 | 6 | 7),
            _ => false,
        }
    }
}

/// SFTP v3 status codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SftpStatus {
    Ok,
    Eof,
    NoSuchFile,
    PermissionDenied,
    Failure,
    BadMessage,
    NoConnection,
    ConnectionLost,
    OpUnsupported,
    Unknown(u32),
}

impl SftpStatus {
    /// Map a wire status code to a status value.
    #[must_use]
    pub fn from_code(code: u32) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Eof,
            2 => Self::NoSuchFile,
            3 => Self::PermissionDenied,
            4 => Self::Failure,
            5 => Self::BadMessage,
            6 => Self::NoConnection,
            7 => Self::ConnectionLost,
            8 => Self::OpUnsupported,
            other => Self::Unknown(other),
        }
    }

    /// Wire code for this status.
    #[must_use]
    pub fn code(self) -> u32 {
        match self {
            Self::Ok => 0,
            Self::Eof => 1,
            Self::NoSuchFile => 2,
            Self::PermissionDenied => 3,
            Self::Failure => 4,
            Self::BadMessage => 5,
            Self::NoConnection => 6,
            Self::ConnectionLost => 7,
            Self::OpUnsupported => 8,
            Self::Unknown(code) => code,
        }
    }
}

/// Decoded SFTP v3 file attributes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SftpAttrs {
    pub size: Option<u64>,
    pub uid_gid: Option<(u32, u32)>,
    pub permissions: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
}

/// One listed SFTP object (name relative to the transport prefix).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpObjectInfo {
    pub name: String,
    pub size: u64,
}

fn encode_packet(packet_type: u8, body: &[u8]) -> Result<Vec<u8>, SftpError> {
    let length = 1usize
        .checked_add(body.len())
        .and_then(|len| u32::try_from(len).ok())
        .ok_or_else(|| SftpError::Protocol("SFTP packet too large".to_string()))?;
    if length as usize > MAX_SFTP_PACKET {
        return Err(SftpError::Protocol(format!(
            "SFTP packet length {length} exceeds the limit"
        )));
    }
    let mut out = Vec::with_capacity(4 + length as usize);
    out.extend_from_slice(&length.to_be_bytes());
    out.push(packet_type);
    out.extend_from_slice(body);
    Ok(out)
}

pub(crate) fn decode_packet(frame: &[u8]) -> Result<(u8, &[u8]), SftpError> {
    if frame.len() < 5 {
        return Err(SftpError::Protocol("SFTP packet too short".to_string()));
    }
    let length = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if length == 0 || length > MAX_SFTP_PACKET || frame.len() != 4 + length {
        return Err(SftpError::Protocol(
            "SFTP packet frame mismatch".to_string(),
        ));
    }
    Ok((frame[4], &frame[5..]))
}

#[allow(clippy::needless_pass_by_value)]
fn wire(err: String) -> SftpError {
    SftpError::Protocol(format!("SFTP wire: {err}"))
}

pub(crate) fn parse_status_body(body: &[u8]) -> Result<(SftpStatus, String), SftpError> {
    let mut reader = WireReader::new(body);
    let code = reader.u32().map_err(wire)?;
    let message = match reader.string() {
        Ok(bytes) => String::from_utf8_lossy(bytes)
            .trim()
            .chars()
            .take(200)
            .collect(),
        Err(_) => String::new(),
    };
    Ok((SftpStatus::from_code(code), message))
}

fn status_error(status: SftpStatus, message: &str) -> SftpError {
    match status {
        SftpStatus::Ok => SftpError::Protocol("success status treated as error".to_string()),
        SftpStatus::NoSuchFile => SftpError::NotFound,
        SftpStatus::PermissionDenied => SftpError::PermissionDenied,
        SftpStatus::Eof => SftpError::Protocol("unexpected SFTP EOF status".to_string()),
        other => SftpError::Status {
            code: other.code(),
            message: message.to_string(),
        },
    }
}

fn require_ok(body: &[u8]) -> Result<(), SftpError> {
    let (status, message) = parse_status_body(body)?;
    if status == SftpStatus::Ok {
        Ok(())
    } else {
        Err(status_error(status, &message))
    }
}

fn parse_attrs(reader: &mut WireReader<'_>) -> Result<SftpAttrs, SftpError> {
    let flags = reader.u32().map_err(wire)?;
    let mut attrs = SftpAttrs::default();
    if flags & ATTR_SIZE != 0 {
        attrs.size = Some(reader.u64().map_err(wire)?);
    }
    if flags & ATTR_UIDGID != 0 {
        let uid = reader.u32().map_err(wire)?;
        let gid = reader.u32().map_err(wire)?;
        attrs.uid_gid = Some((uid, gid));
    }
    if flags & ATTR_PERMISSIONS != 0 {
        attrs.permissions = Some(reader.u32().map_err(wire)?);
    }
    if flags & ATTR_ACMODTIME != 0 {
        attrs.atime = Some(reader.u32().map_err(wire)?);
        attrs.mtime = Some(reader.u32().map_err(wire)?);
    }
    if flags & ATTR_EXTENDED != 0 {
        let count = reader.u32().map_err(wire)?;
        if count > 1024 {
            return Err(SftpError::Protocol(
                "SFTP attrs extended count exceeds the bound".to_string(),
            ));
        }
        for _ in 0..count {
            let _kind = reader.string().map_err(wire)?;
            let _data = reader.string().map_err(wire)?;
        }
    }
    Ok(attrs)
}

pub(crate) fn parse_name_entries(body: &[u8]) -> Result<Vec<(String, SftpAttrs)>, SftpError> {
    let mut reader = WireReader::new(body);
    let count = reader.u32().map_err(wire)?;
    if count > 10_000 {
        return Err(SftpError::Protocol(
            "SFTP READDIR entry count exceeds the bound".to_string(),
        ));
    }
    let mut entries = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    for _ in 0..count {
        let filename = reader.string().map_err(wire)?;
        let _longname = reader.string().map_err(wire)?;
        let attrs = parse_attrs(&mut reader)?;
        let name = std::str::from_utf8(filename)
            .map_err(|_| SftpError::Protocol("SFTP filename is not UTF-8".to_string()))?
            .to_string();
        entries.push((name, attrs));
    }
    reader.finish().map_err(wire)?;
    Ok(entries)
}

struct SftpSession {
    connection: SshConnection,
    next_request_id: u32,
    extensions: BTreeMap<String, String>,
}

impl SftpSession {
    fn open(transport: &SftpTransport) -> Result<Self, SftpError> {
        let target = transport.target()?;
        let connection = SshConnection::connect(&target)?;
        let mut session = Self {
            connection,
            next_request_id: 1,
            extensions: BTreeMap::new(),
        };
        let mut body = WireWriter::new();
        body.u32(SFTP_VERSION);
        let frame = encode_packet(FXP_INIT, body.as_slice())?;
        session.connection.write_channel(&frame)?;
        let (kind, payload) = session.read_packet()?;
        if kind != FXP_VERSION {
            return Err(SftpError::Protocol(format!(
                "expected SFTP VERSION packet, got type {kind}"
            )));
        }
        let mut reader = WireReader::new(&payload);
        let version = reader.u32().map_err(wire)?;
        if version != SFTP_VERSION {
            return Err(SftpError::Protocol(format!(
                "server speaks SFTP version {version}; version {SFTP_VERSION} is required"
            )));
        }
        while !reader.is_empty() {
            let name = reader.name().map_err(wire)?.to_string();
            let data = reader.string().map_err(wire)?;
            let data = String::from_utf8_lossy(data).into_owned();
            if session.extensions.len() < 64 {
                session.extensions.insert(name, data);
            }
        }
        Ok(session)
    }

    fn has_extension(&self, name: &str) -> bool {
        self.extensions.contains_key(name)
    }

    fn read_packet(&mut self) -> Result<(u8, Vec<u8>), SftpError> {
        let mut length_bytes = [0u8; 4];
        self.connection.read_channel_exact(&mut length_bytes)?;
        let length = u32::from_be_bytes(length_bytes) as usize;
        if length == 0 || length > MAX_SFTP_PACKET {
            return Err(SftpError::Protocol(format!(
                "SFTP packet length {length} outside bounds"
            )));
        }
        let mut payload = vec![0u8; length];
        self.connection.read_channel_exact(&mut payload)?;
        Ok((payload[0], payload[1..].to_vec()))
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        if self.next_request_id == 0 {
            self.next_request_id = 1;
        }
        id
    }

    fn request(
        &mut self,
        packet_type: u8,
        build: impl FnOnce(&mut WireWriter),
    ) -> Result<u32, SftpError> {
        let id = self.alloc_id();
        let body = {
            let mut writer = WireWriter::new();
            writer.u32(id);
            build(&mut writer);
            writer.into_vec()
        };
        let frame = encode_packet(packet_type, &body)?;
        self.connection.write_channel(&frame)?;
        Ok(id)
    }

    fn wait_response(&mut self, expected_id: u32) -> Result<(u8, Vec<u8>), SftpError> {
        let (kind, payload) = self.read_packet()?;
        if !matches!(
            kind,
            FXP_STATUS | FXP_HANDLE | FXP_DATA | FXP_NAME | FXP_ATTRS | FXP_EXTENDED_REPLY
        ) {
            return Err(SftpError::Protocol(format!(
                "unexpected SFTP response packet type {kind}"
            )));
        }
        let mut reader = WireReader::new(&payload);
        let id = reader.u32().map_err(wire)?;
        if id != expected_id {
            return Err(SftpError::Protocol(format!(
                "SFTP response id {id} does not match request id {expected_id}"
            )));
        }
        Ok((kind, reader.rest().to_vec()))
    }

    fn expect_status(&mut self, expected_id: u32) -> Result<(), SftpError> {
        let (kind, body) = self.wait_response(expected_id)?;
        if kind != FXP_STATUS {
            return Err(SftpError::Protocol(format!(
                "expected SFTP STATUS response, got type {kind}"
            )));
        }
        require_ok(&body)
    }

    fn realpath(&mut self, path: &str) -> Result<String, SftpError> {
        if !valid_remote_path(path) {
            return Err(SftpError::Config(format!("invalid SFTP path `{path}`")));
        }
        let id = self.request(FXP_REALPATH, |writer| writer.string(path.as_bytes()))?;
        let (kind, body) = self.wait_response(id)?;
        match kind {
            FXP_NAME => {
                let entries = parse_name_entries(&body)?;
                entries
                    .into_iter()
                    .next()
                    .map(|(name, _)| name)
                    .ok_or_else(|| SftpError::Protocol("empty REALPATH response".to_string()))
            }
            FXP_STATUS => {
                let (status, message) = parse_status_body(&body)?;
                Err(status_error(status, &message))
            }
            _ => Err(SftpError::Protocol(format!(
                "unexpected REALPATH response type {kind}"
            ))),
        }
    }

    fn stat_path(&mut self, path: &str, follow_links: bool) -> Result<SftpAttrs, SftpError> {
        if !valid_remote_path(path) {
            return Err(SftpError::Config(format!("invalid SFTP path `{path}`")));
        }
        let packet_type = if follow_links { FXP_STAT } else { FXP_LSTAT };
        let id = self.request(packet_type, |writer| writer.string(path.as_bytes()))?;
        let (kind, body) = self.wait_response(id)?;
        match kind {
            FXP_ATTRS => {
                let mut reader = WireReader::new(&body);
                let attrs = parse_attrs(&mut reader)?;
                reader.finish().map_err(wire)?;
                Ok(attrs)
            }
            FXP_STATUS => {
                let (status, message) = parse_status_body(&body)?;
                Err(status_error(status, &message))
            }
            _ => Err(SftpError::Protocol(format!(
                "unexpected STAT response type {kind}"
            ))),
        }
    }

    fn open_file(&mut self, path: &str, flags: u32) -> Result<Vec<u8>, SftpError> {
        if !valid_remote_path(path) {
            return Err(SftpError::Config(format!("invalid SFTP path `{path}`")));
        }
        let id = self.request(FXP_OPEN, |writer| {
            writer.string(path.as_bytes());
            writer.u32(flags);
            writer.u32(0); // ATTRS: flags = 0 (no attributes)
        })?;
        let (kind, body) = self.wait_response(id)?;
        match kind {
            FXP_HANDLE => {
                let mut reader = WireReader::new(&body);
                let handle = reader.string().map_err(wire)?.to_vec();
                reader.finish().map_err(wire)?;
                if handle.is_empty() {
                    return Err(SftpError::Protocol("empty SFTP handle".to_string()));
                }
                Ok(handle)
            }
            FXP_STATUS => {
                let (status, message) = parse_status_body(&body)?;
                Err(status_error(status, &message))
            }
            _ => Err(SftpError::Protocol(format!(
                "unexpected OPEN response type {kind}"
            ))),
        }
    }

    fn close_handle(&mut self, handle: &[u8]) -> Result<(), SftpError> {
        let id = self.request(FXP_CLOSE, |writer| writer.string(handle))?;
        self.expect_status(id)
    }

    fn read(
        &mut self,
        handle: &[u8],
        offset: u64,
        length: u32,
    ) -> Result<Option<Vec<u8>>, SftpError> {
        let id = self.request(FXP_READ, |writer| {
            writer.string(handle);
            writer.u64(offset);
            writer.u32(length);
        })?;
        let (kind, body) = self.wait_response(id)?;
        match kind {
            FXP_DATA => {
                let mut reader = WireReader::new(&body);
                let data = reader.string().map_err(wire)?.to_vec();
                reader.finish().map_err(wire)?;
                if data.len() > IO_CHUNK {
                    return Err(SftpError::Protocol(format!(
                        "SFTP READ returned {} bytes for a {IO_CHUNK}-byte request",
                        data.len()
                    )));
                }
                Ok(Some(data))
            }
            FXP_STATUS => {
                let (status, message) = parse_status_body(&body)?;
                if status == SftpStatus::Eof {
                    Ok(None)
                } else {
                    Err(status_error(status, &message))
                }
            }
            _ => Err(SftpError::Protocol(format!(
                "unexpected READ response type {kind}"
            ))),
        }
    }

    fn write(&mut self, handle: &[u8], offset: u64, data: &[u8]) -> Result<(), SftpError> {
        let id = self.request(FXP_WRITE, |writer| {
            writer.string(handle);
            writer.u64(offset);
            writer.string(data);
        })?;
        self.expect_status(id)
    }

    fn open_dir(&mut self, path: &str) -> Result<Vec<u8>, SftpError> {
        if !valid_remote_path(path) {
            return Err(SftpError::Config(format!("invalid SFTP path `{path}`")));
        }
        let id = self.request(FXP_OPENDIR, |writer| writer.string(path.as_bytes()))?;
        let (kind, body) = self.wait_response(id)?;
        match kind {
            FXP_HANDLE => {
                let mut reader = WireReader::new(&body);
                let handle = reader.string().map_err(wire)?.to_vec();
                reader.finish().map_err(wire)?;
                if handle.is_empty() {
                    return Err(SftpError::Protocol(
                        "empty SFTP directory handle".to_string(),
                    ));
                }
                Ok(handle)
            }
            FXP_STATUS => {
                let (status, message) = parse_status_body(&body)?;
                Err(status_error(status, &message))
            }
            _ => Err(SftpError::Protocol(format!(
                "unexpected OPENDIR response type {kind}"
            ))),
        }
    }

    fn read_dir(&mut self, handle: &[u8]) -> Result<Option<Vec<(String, SftpAttrs)>>, SftpError> {
        let id = self.request(FXP_READDIR, |writer| writer.string(handle))?;
        let (kind, body) = self.wait_response(id)?;
        match kind {
            FXP_NAME => Ok(Some(parse_name_entries(&body)?)),
            FXP_STATUS => {
                let (status, message) = parse_status_body(&body)?;
                if status == SftpStatus::Eof {
                    Ok(None)
                } else {
                    Err(status_error(status, &message))
                }
            }
            _ => Err(SftpError::Protocol(format!(
                "unexpected READDIR response type {kind}"
            ))),
        }
    }

    fn remove(&mut self, path: &str) -> Result<(), SftpError> {
        if !valid_remote_path(path) {
            return Err(SftpError::Config(format!("invalid SFTP path `{path}`")));
        }
        let id = self.request(FXP_REMOVE, |writer| writer.string(path.as_bytes()))?;
        self.expect_status(id)
    }

    fn mkdir(&mut self, path: &str) -> Result<(), SftpError> {
        if !valid_remote_path(path) {
            return Err(SftpError::Config(format!("invalid SFTP path `{path}`")));
        }
        let id = self.request(FXP_MKDIR, |writer| {
            writer.string(path.as_bytes());
            writer.u32(0);
        })?;
        self.expect_status(id)
    }

    fn rmdir(&mut self, path: &str) -> Result<(), SftpError> {
        if !valid_remote_path(path) {
            return Err(SftpError::Config(format!("invalid SFTP path `{path}`")));
        }
        let id = self.request(FXP_RMDIR, |writer| writer.string(path.as_bytes()))?;
        self.expect_status(id)
    }

    fn rename(&mut self, old: &str, new: &str) -> Result<(), SftpError> {
        if !valid_remote_path(old) || !valid_remote_path(new) {
            return Err(SftpError::Config(format!(
                "invalid SFTP rename paths `{old}` -> `{new}`"
            )));
        }
        let id = self.request(FXP_RENAME, |writer| {
            writer.string(old.as_bytes());
            writer.string(new.as_bytes());
        })?;
        self.expect_status(id)
    }

    fn extended_request(
        &mut self,
        request: &str,
        build: impl FnOnce(&mut WireWriter),
    ) -> Result<(), SftpError> {
        let id = self.request(FXP_EXTENDED, |writer| {
            writer.name(request);
            build(writer);
        })?;
        let (kind, payload) = self.wait_response(id)?;
        match kind {
            FXP_STATUS => require_ok(&payload),
            FXP_EXTENDED_REPLY => Ok(()),
            other => Err(SftpError::Protocol(format!(
                "unexpected EXTENDED response type {other} for {request}"
            ))),
        }
    }

    fn extended_posix_rename(&mut self, old: &str, new: &str) -> Result<(), SftpError> {
        if !valid_remote_path(old) || !valid_remote_path(new) {
            return Err(SftpError::Config(format!(
                "invalid SFTP rename paths `{old}` -> `{new}`"
            )));
        }
        self.extended_request(POSIX_RENAME_EXTENSION, |writer| {
            writer.string(old.as_bytes());
            writer.string(new.as_bytes());
        })
    }

    fn extended_fsync(&mut self, handle: &[u8]) -> Result<(), SftpError> {
        self.extended_request(FSYNC_EXTENSION, |writer| writer.string(handle))
    }

    fn write_temp_object(&mut self, path: &str, bytes: &[u8]) -> Result<(), SftpError> {
        let handle = self.open_file(path, FXF_WRITE | FXF_CREAT | FXF_TRUNC)?;
        let mut outcome = Ok(());
        for (index, chunk) in bytes.chunks(IO_CHUNK).enumerate() {
            let offset = u64::try_from(index)
                .unwrap_or(0)
                .saturating_mul(IO_CHUNK as u64);
            if let Err(error) = self.write(&handle, offset, chunk) {
                outcome = Err(error);
                break;
            }
        }
        if outcome.is_ok() && self.has_extension(FSYNC_EXTENSION) {
            if let Err(error) = self.extended_fsync(&handle) {
                outcome = Err(error);
            }
        }
        let close_result = self.close_handle(&handle);
        if outcome.is_ok() {
            outcome = close_result;
        }
        outcome
    }

    fn commit_temp_object(&mut self, temp_path: &str, path: &str) -> Result<(), SftpError> {
        if self.has_extension(POSIX_RENAME_EXTENSION) {
            match self.extended_posix_rename(temp_path, path) {
                Ok(()) => return Ok(()),
                Err(error) if extension_fallback(&error) => {}
                Err(error) => return Err(error),
            }
        }
        match self.rename(temp_path, path) {
            Ok(()) => Ok(()),
            Err(first_error) => {
                // SFTP v3 RENAME refuses to overwrite an existing
                // destination; only remove it when it is actually present.
                match self.stat_path(path, false) {
                    Ok(_) => {
                        match self.remove(path) {
                            Ok(()) | Err(SftpError::NotFound) => {}
                            Err(_) => return Err(first_error),
                        }
                        self.rename(temp_path, path)
                    }
                    Err(_) => Err(first_error),
                }
            }
        }
    }

    fn put_object(
        &mut self,
        transport: &SftpTransport,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), SftpError> {
        let path = transport.full_path(name);
        let temp_path = transport.full_path(&temp_object_name(name));
        if let Err(error) = self.write_temp_object(&temp_path, bytes) {
            let _ = self.remove(&temp_path);
            return Err(error);
        }
        let result = self.commit_temp_object(&temp_path, &path);
        if result.is_err() {
            // Never leave a temporary upload behind.
            let _ = self.remove(&temp_path);
        }
        result
    }

    fn get_object(&mut self, transport: &SftpTransport, name: &str) -> Result<Vec<u8>, SftpError> {
        let path = transport.full_path(name);
        let handle = self.open_file(&path, FXF_READ)?;
        let mut out = Vec::new();
        let mut offset = 0u64;
        let mut outcome = Ok(());
        loop {
            match self.read(&handle, offset, IO_CHUNK as u32) {
                Ok(Some(data)) if data.is_empty() => break,
                Ok(Some(data)) => {
                    offset = offset.saturating_add(data.len() as u64);
                    out.extend_from_slice(&data);
                }
                Ok(None) => break,
                Err(error) => {
                    outcome = Err(error);
                    break;
                }
            }
        }
        let close_result = self.close_handle(&handle);
        if outcome.is_ok() {
            outcome = close_result;
        }
        outcome.map(|()| out)
    }

    fn get_object_range(
        &mut self,
        transport: &SftpTransport,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, SftpError> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let path = transport.full_path(name);
        let handle = self.open_file(&path, FXF_READ)?;
        let mut out = Vec::new();
        let mut current = offset;
        let mut remaining = length;
        let mut outcome = Ok(());
        while remaining > 0 {
            let want = remaining.min(IO_CHUNK as u64);
            match self.read(&handle, current, want as u32) {
                Ok(Some(data)) if data.is_empty() => break,
                Ok(Some(data)) => {
                    let take = data
                        .len()
                        .min(usize::try_from(remaining).unwrap_or(usize::MAX));
                    out.extend_from_slice(&data[..take]);
                    let advanced = take as u64;
                    current = current.saturating_add(advanced);
                    remaining -= advanced;
                    if advanced == 0 {
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    outcome = Err(error);
                    break;
                }
            }
        }
        let close_result = self.close_handle(&handle);
        if outcome.is_ok() {
            outcome = close_result;
        }
        outcome.map(|()| out)
    }

    fn list_objects(
        &mut self,
        transport: &SftpTransport,
        extra_prefix: &str,
    ) -> Result<Vec<SftpObjectInfo>, SftpError> {
        let root = transport.root_path();
        let handle = self.open_dir(&root)?;
        let mut entries: BTreeMap<String, u64> = BTreeMap::new();
        let mut outcome = Ok(());
        loop {
            match self.read_dir(&handle) {
                Ok(Some(batch)) => {
                    for (name, attrs) in batch {
                        if !valid_object_name(&name) || name.starts_with(TEMP_OBJECT_PREFIX) {
                            continue;
                        }
                        if !extra_prefix.is_empty() && !name.starts_with(extra_prefix) {
                            continue;
                        }
                        if attrs.permissions.is_some_and(|permissions| {
                            permissions & PERMISSION_TYPE_MASK != 0
                                && permissions & PERMISSION_TYPE_MASK != 0o100_000
                        }) {
                            continue;
                        }
                        entries.insert(name, attrs.size.unwrap_or(0));
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    outcome = Err(error);
                    break;
                }
            }
        }
        let close_result = self.close_handle(&handle);
        if outcome.is_ok() {
            outcome = close_result;
        }
        outcome?;
        Ok(entries
            .into_iter()
            .map(|(name, size)| SftpObjectInfo { name, size })
            .collect())
    }

    fn ensure_directory_path(&mut self, path: &str) -> Result<bool, SftpError> {
        if path.is_empty() || path == "." {
            return Ok(false);
        }
        let absolute = path.starts_with('/');
        let mut current = String::new();
        let mut created = false;
        for segment in path.split('/').filter(|segment| !segment.is_empty()) {
            if current.is_empty() {
                if absolute {
                    current.push('/');
                }
                current.push_str(segment);
            } else {
                if !current.ends_with('/') {
                    current.push('/');
                }
                current.push_str(segment);
            }
            match self.stat_path(&current, true) {
                Ok(attrs) => {
                    if let Some(permissions) = attrs.permissions {
                        let kind = permissions & PERMISSION_TYPE_MASK;
                        if kind != 0 && kind != PERMISSION_TYPE_DIR {
                            return Err(SftpError::Protocol(format!(
                                "SFTP root path component `{current}` is not a directory"
                            )));
                        }
                    }
                }
                Err(SftpError::NotFound) => match self.mkdir(&current) {
                    Ok(()) => created = true,
                    Err(error) => {
                        if self.stat_path(&current, true).is_err() {
                            return Err(error);
                        }
                    }
                },
                Err(error) => return Err(error),
            }
        }
        Ok(created)
    }
}

/// Blocking SFTP v3 client bound to one transport. The SSH/SFTP session
/// is opened lazily on first use and reused under a mutex; retryable
/// failures reconnect and retry within `max_attempts`.
pub struct SftpClient {
    transport: SftpTransport,
    session: Mutex<Option<SftpSession>>,
}

impl fmt::Debug for SftpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpClient")
            .field("host", &self.transport.host)
            .field("port", &self.transport.port)
            .field("username", &self.transport.username)
            .field("prefix", &self.transport.prefix)
            .finish_non_exhaustive()
    }
}

impl SftpClient {
    /// Build a client, validating configuration syntax (credentials
    /// resolve when the connection is opened).
    pub fn from_transport(transport: &SftpTransport) -> Result<Self, SftpError> {
        transport.validate()?;
        Ok(Self {
            transport: transport.clone(),
            session: Mutex::new(None),
        })
    }

    #[must_use]
    pub fn transport(&self) -> &SftpTransport {
        &self.transport
    }

    fn with_session<T>(
        &self,
        mut operation: impl FnMut(&mut SftpSession) -> Result<T, SftpError>,
    ) -> Result<T, SftpError> {
        let attempts = self.transport.max_attempts.max(1);
        let mut attempt = 0u32;
        loop {
            let mut guard = self.session.lock().map_err(|_| {
                SftpError::Protocol("SFTP client session lock poisoned".to_string())
            })?;
            if guard.is_none() {
                match SftpSession::open(&self.transport) {
                    Ok(session) => *guard = Some(session),
                    Err(error) => {
                        drop(guard);
                        if error.retryable() && attempt + 1 < attempts {
                            self.backoff(attempt);
                            attempt += 1;
                            continue;
                        }
                        return Err(error);
                    }
                }
            }
            let outcome = {
                let Some(session) = guard.as_mut() else {
                    return Err(SftpError::Protocol(
                        "SFTP client session missing".to_string(),
                    ));
                };
                operation(session)
            };
            match outcome {
                Ok(value) => return Ok(value),
                Err(error) if error.retryable() && attempt + 1 < attempts => {
                    if let Some(mut session) = guard.take() {
                        session.connection.close();
                    }
                    drop(guard);
                    self.backoff(attempt);
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn backoff(&self, attempt: u32) {
        let shift = attempt.min(10);
        let delay = self.transport.retry_delay_ms.saturating_mul(1u64 << shift);
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
    }

    fn object_path(&self, name: &str) -> Result<String, SftpError> {
        if !valid_object_name(name) {
            return Err(SftpError::Config(format!(
                "invalid SFTP object name `{name}`"
            )));
        }
        Ok(self.transport.full_path(name))
    }

    /// List objects under the configured prefix. `extra_prefix` filters
    /// returned names by prefix. Deterministic: sorted by name.
    pub fn list_objects(&self, extra_prefix: &str) -> Result<Vec<SftpObjectInfo>, SftpError> {
        self.with_session(|session| session.list_objects(&self.transport, extra_prefix))
    }

    /// Create the configured remote root directory (and parents) if
    /// missing. Returns true when at least one directory was created.
    pub fn ensure_root(&self) -> Result<bool, SftpError> {
        self.with_session(|session| session.ensure_directory_path(&self.transport.root_path()))
    }

    /// Put a whole object (atomically overwrites an existing file when
    /// the server advertises `posix-rename@openssh.com`; otherwise writes
    /// a temp file and replaces via v3 `RENAME`).
    pub fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), SftpError> {
        let _ = self.object_path(name)?;
        self.with_session(|session| session.put_object(&self.transport, name, bytes))
    }

    /// Fetch a whole object.
    pub fn get_object(&self, name: &str) -> Result<Vec<u8>, SftpError> {
        let _ = self.object_path(name)?;
        self.with_session(|session| session.get_object(&self.transport, name))
    }

    /// Fetch `[offset, offset + length)`.
    pub fn get_object_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, SftpError> {
        let _ = self.object_path(name)?;
        if length == 0 {
            return Ok(Vec::new());
        }
        offset.checked_add(length).ok_or_else(|| {
            SftpError::Config(format!("range overflow: offset {offset} + length {length}"))
        })?;
        self.with_session(|session| session.get_object_range(&self.transport, name, offset, length))
    }

    /// Object length via `STAT`, or `None` when absent.
    pub fn head_object(&self, name: &str) -> Result<Option<u64>, SftpError> {
        let path = self.object_path(name)?;
        self.with_session(|session| match session.stat_path(&path, true) {
            Ok(attrs) => Ok(Some(attrs.size.unwrap_or(0))),
            Err(SftpError::NotFound) => Ok(None),
            Err(error) => Err(error),
        })
    }

    /// Delete an object (idempotent: missing is success).
    pub fn delete_object(&self, name: &str) -> Result<(), SftpError> {
        let path = self.object_path(name)?;
        self.with_session(|session| match session.remove(&path) {
            Ok(()) | Err(SftpError::NotFound) => Ok(()),
            Err(error) => Err(error),
        })
    }

    /// Probe candidate object names with `STAT` (resume fallback).
    pub fn probe_objects(&self, names: &[String]) -> Result<Vec<SftpObjectInfo>, SftpError> {
        let mut out = Vec::new();
        for name in names {
            if !valid_object_name(name) {
                continue;
            }
            if let Some(size) = self.head_object(name)? {
                out.push(SftpObjectInfo {
                    name: name.clone(),
                    size,
                });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Resolve a remote path with `REALPATH` (server canonical form).
    pub fn realpath(&self, path: &str) -> Result<String, SftpError> {
        if !valid_remote_path(path) {
            return Err(SftpError::Config(format!("invalid SFTP path `{path}`")));
        }
        self.with_session(|session| session.realpath(path))
    }

    /// `LSTAT` a remote path, returning its attributes.
    pub fn lstat(&self, path: &str) -> Result<SftpAttrs, SftpError> {
        self.with_session(|session| session.stat_path(path, false))
    }

    /// `STAT` a remote path, returning its attributes.
    pub fn stat(&self, path: &str) -> Result<SftpAttrs, SftpError> {
        self.with_session(|session| session.stat_path(path, true))
    }

    /// Create one remote directory (`MKDIR`).
    pub fn mkdir(&self, path: &str) -> Result<(), SftpError> {
        self.with_session(|session| session.mkdir(path))
    }

    /// Remove one empty remote directory (`RMDIR`).
    pub fn rmdir(&self, path: &str) -> Result<(), SftpError> {
        self.with_session(|session| session.rmdir(path))
    }

    /// Remove one remote file (`REMOVE`), returning `NotFound` when
    /// missing.
    pub fn remove_file(&self, path: &str) -> Result<(), SftpError> {
        self.with_session(|session| session.remove(path))
    }

    /// Rename one remote path (`RENAME`).
    pub fn rename(&self, old: &str, new: &str) -> Result<(), SftpError> {
        self.with_session(|session| session.rename(old, new))
    }
}

impl Clone for SftpClient {
    fn clone(&self) -> Self {
        Self {
            transport: self.transport.clone(),
            session: Mutex::new(None),
        }
    }
}

impl Drop for SftpClient {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.session.lock() {
            if let Some(mut session) = guard.take() {
                session.connection.close();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sftp_packet_encode_decode_roundtrip_and_bounds() {
        let mut body = WireWriter::new();
        body.u32(42);
        body.string(b"slab-0.bin");
        let frame = encode_packet(FXP_OPEN, body.as_slice()).expect("encode");
        let (kind, decoded) = decode_packet(&frame).expect("decode");
        assert_eq!(kind, FXP_OPEN);
        assert_eq!(decoded, body.as_slice());
        let mut reader = WireReader::new(decoded);
        assert_eq!(reader.u32().expect("id"), 42);
        assert_eq!(reader.string().expect("path"), b"slab-0.bin");
        reader.finish().expect("no trailing bytes");

        assert!(decode_packet(&[]).is_err(), "empty frame rejected");
        assert!(
            decode_packet(&[0, 0, 0, 0, 1]).is_err(),
            "zero-length packet rejected"
        );
        let mut oversized = vec![0u8; 5];
        oversized[..4].copy_from_slice(&((MAX_SFTP_PACKET as u32) + 1).to_be_bytes());
        assert!(decode_packet(&oversized).is_err(), "oversized rejected");
        let mut mismatched = frame.clone();
        mismatched[3] = mismatched[3].wrapping_add(1);
        assert!(
            decode_packet(&mismatched).is_err(),
            "length mismatch rejected"
        );
    }

    #[test]
    fn sftp_status_mapping_and_error_kinds() {
        assert_eq!(SftpStatus::from_code(0), SftpStatus::Ok);
        assert_eq!(SftpStatus::from_code(1), SftpStatus::Eof);
        assert_eq!(SftpStatus::from_code(2), SftpStatus::NoSuchFile);
        assert_eq!(SftpStatus::from_code(3), SftpStatus::PermissionDenied);
        assert_eq!(SftpStatus::from_code(4), SftpStatus::Failure);
        assert_eq!(SftpStatus::from_code(5), SftpStatus::BadMessage);
        assert_eq!(SftpStatus::from_code(6), SftpStatus::NoConnection);
        assert_eq!(SftpStatus::from_code(7), SftpStatus::ConnectionLost);
        assert_eq!(SftpStatus::from_code(8), SftpStatus::OpUnsupported);
        assert_eq!(SftpStatus::from_code(99), SftpStatus::Unknown(99));
        assert_eq!(SftpStatus::ConnectionLost.code(), 7);

        let status_body = |code: u32, message: &str| {
            let mut writer = WireWriter::new();
            writer.u32(code);
            writer.string(message.as_bytes());
            writer.into_vec()
        };
        assert!(require_ok(&status_body(0, "ok")).is_ok());
        let missing = require_ok(&status_body(2, "no such file")).unwrap_err();
        assert!(missing.is_not_found(), "{missing}");
        let denied = require_ok(&status_body(3, "denied")).unwrap_err();
        assert!(matches!(denied, SftpError::PermissionDenied), "{denied}");
        let failure = require_ok(&status_body(4, "failure")).unwrap_err();
        assert!(
            matches!(failure, SftpError::Status { code: 4, .. }),
            "{failure}"
        );
        // Status messages missing trailing fields still parse.
        let mut short = WireWriter::new();
        short.u32(2);
        assert!(require_ok(short.as_slice()).is_err(), "short status maps");
    }

    #[test]
    fn sftp_attrs_and_name_parsing_bounds() {
        let mut writer = WireWriter::new();
        writer.u32(ATTR_SIZE | ATTR_PERMISSIONS | ATTR_ACMODTIME | ATTR_UIDGID);
        writer.u64(1234);
        writer.u32(501);
        writer.u32(20);
        writer.u32(0o100_644);
        writer.u32(100);
        writer.u32(200);
        let mut reader = WireReader::new(writer.as_slice());
        let attrs = parse_attrs(&mut reader).expect("attrs");
        assert_eq!(attrs.size, Some(1234));
        assert_eq!(attrs.uid_gid, Some((501, 20)));
        assert_eq!(attrs.permissions, Some(0o100_644));
        assert_eq!((attrs.atime, attrs.mtime), (Some(100), Some(200)));
        reader.finish().expect("complete attrs");

        let mut extended = WireWriter::new();
        extended.u32(ATTR_EXTENDED);
        extended.u32(2);
        extended.string(b"a");
        extended.string(b"b");
        extended.string(b"c");
        extended.string(b"d");
        let mut reader = WireReader::new(extended.as_slice());
        parse_attrs(&mut reader).expect("extended attrs");
        reader.finish().expect("extended attrs consumed");

        let mut names = WireWriter::new();
        names.u32(2);
        names.string(b"slab-0.bin");
        names.string(b"-rw-r--r-- 1 0 0 4 Jan 1 slab-0.bin");
        names.u32(ATTR_SIZE);
        names.u64(4);
        names.string(b".");
        names.string(b"drwxr-xr-x");
        names.u32(ATTR_PERMISSIONS);
        names.u32(0o040_755);
        let parsed = parse_name_entries(names.as_slice()).expect("names");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "slab-0.bin");
        assert_eq!(parsed[0].1.size, Some(4));
        assert_eq!(parsed[1].0, ".");
        assert_eq!(parsed[1].1.permissions, Some(0o040_755));

        let mut truncated = names.as_slice().to_vec();
        truncated.pop();
        assert!(
            parse_name_entries(&truncated).is_err(),
            "truncated rejected"
        );
    }

    #[test]
    fn sftp_path_safety_and_prefix_validation() {
        assert!(valid_remote_prefix(""));
        assert!(valid_remote_prefix("/srv/limnium/slabs"));
        assert!(valid_remote_prefix("slabs/"));
        assert!(
            !valid_remote_prefix("../escape"),
            "traversal prefix refused"
        );
        assert!(!valid_remote_prefix("a/../b"), "embedded traversal refused");
        assert!(!valid_remote_prefix("a\\b"), "backslash refused");
        assert!(!valid_remote_prefix("a\0b"), "NUL refused");
        assert!(!valid_remote_prefix("a\nb"), "control char refused");

        let mut transport = SftpTransport::new("127.0.0.1", "backup");
        transport.prefix = "slabs/".to_string();
        assert_eq!(transport.root_path(), "slabs");
        assert_eq!(transport.full_path("slab-0.bin"), "slabs/slab-0.bin");
        transport.prefix = "/".to_string();
        assert_eq!(transport.root_path(), "/");
        assert_eq!(transport.full_path("slab-0.bin"), "/slab-0.bin");
        transport.prefix = String::new();
        assert_eq!(transport.root_path(), ".");
        assert_eq!(transport.full_path("slab-0.bin"), "slab-0.bin");

        assert!(valid_object_name("slab-0.bin"));
        assert!(!valid_object_name("../slab-0.bin"));
        assert!(!valid_object_name("dir/slab-0.bin"));
        assert!(!valid_object_name("."));
        assert!(!valid_object_name(""));
        assert!(!valid_remote_path("../etc/passwd"));
        assert!(!valid_remote_path("a\\b"));
        assert!(!valid_remote_path(""));
    }

    #[test]
    fn sftp_transport_rejects_raw_secrets_and_requires_fingerprint() {
        let mut transport = SftpTransport::new("127.0.0.1", "backup");
        transport.password_ref = Some("hunter2-raw-secret".to_string());
        transport.host_key_fingerprint =
            Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string());
        let error = transport.validate().unwrap_err().to_string();
        assert!(error.contains("password_ref"), "{error}");
        assert!(error.contains("env:VAR"), "{error}");
        assert!(!error.contains("hunter2-raw-secret"), "{error}");

        let mut transport = SftpTransport::new("127.0.0.1", "backup");
        transport.password_ref = Some("env:LIMNIUM_TEST_SFTP_PASSWORD".to_string());
        let error = transport.validate().unwrap_err().to_string();
        assert!(
            error.contains("host_key_fingerprint") || error.contains("known_hosts_ref"),
            "missing host key policy refused: {error}"
        );

        transport.host_key_fingerprint = Some("MD5:aa:bb".to_string());
        let error = transport.validate().unwrap_err().to_string();
        assert!(
            error.contains("SHA256:"),
            "MD5 fingerprint refused: {error}"
        );

        transport.host_key_fingerprint = Some("SHA256:not-base64!!".to_string());
        assert!(
            transport.validate().is_err(),
            "invalid fingerprint rejected"
        );

        // A valid configuration still refuses unknown fields at the
        // serde boundary (raw passwords cannot be stored).
        let json = serde_json::json!({
            "host": "127.0.0.1",
            "username": "backup",
            "password": "raw-secret",
            "password_ref": "env:LIMNIUM_TEST_SFTP_PASSWORD",
            "host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        });
        let error = serde_json::from_value::<SftpTransport>(json).unwrap_err();
        assert!(error.to_string().contains("password"), "{error}");

        // Keychain references validate without touching the OS keychain.
        let mut keychain = SftpTransport::new("127.0.0.1", "backup");
        keychain.password_ref = Some("keychain:limnium/sftp-password".to_string());
        keychain.key_ref = Some("keychain:limnium/sftp-key".to_string());
        keychain.key_passphrase_ref = Some("keychain:limnium/sftp-passphrase".to_string());
        keychain.known_hosts_ref = Some("keychain:limnium/known-hosts".to_string());
        keychain.validate().expect("keychain refs validate");
    }
}
