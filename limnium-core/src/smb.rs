//! Opt-in SMB2/3 provider client (wave 19) over the pure-Rust `smb2`
//! crate.
//!
//! SMB2/3 is the native file-sharing protocol of Windows, Samba, and
//! most NAS appliances. The transport is a pure-Rust client built on the
//! `smb2` crate (`#![forbid(unsafe_code)]`, MIT OR Apache-2.0, MSRV 1.85,
//! no C/FFI): no `libsmbclient`, no subprocesses, and no OS mount. It is
//! opt-in: nothing is contacted until an SMB endpoint is configured and an
//! operation is requested.
//!
//! Credentials are `env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT`
//! references stored in `providers.json` (never raw secrets), resolved in
//! memory only when a connection is opened. `Debug` output and error
//! messages name references, hosts, and shares — never secret values.
//!
//! Supported operations: directory listing (deterministic, sorted by
//! name), whole-object put (`CREATE` overwrite + chunked `WRITE` +
//! `FLUSH`), whole/ranged get (`CREATE` + offset `READ`s), `HEAD`
//! (`CREATE` + `QUERY_INFO` compound for the file size), delete
//! (`CREATE` + `SET_INFO` disposition + `CLOSE`), directory creation
//! (segment-by-segment, idempotent), and object probes for sync resume.
//! Object names are flat (no `/`, `\`, `:`, NUL); the configured prefix is
//! a share-relative path with no `..`, backslash, or control-character
//! traversal. Paths are sent with `/` separators and the crate's SMB2 name
//! encoding; the server sees the wire form.
//!
//! Signing and encryption: the `smb2` client signs every request on a
//! named-account session (HMAC-SHA256 on SMB 2.x, AES-CMAC/GMAC on SMB
//! 3.x) and verifies every response signature. `require_signing` (default
//! true) refuses a guest/anonymous session that would be unsigned;
//! `require_encryption` (default false) refuses a share/session that did
//! not enable SMB 3 encryption. Encryption itself is negotiated with the
//! server (AES-128/256-CCM/GCM); there is no client-side "force plaintext"
//! switch.

use std::fmt;
use std::io;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use smb2::error::Error as Smb2Error;
use smb2::msg::read::{ReadRequest, ReadResponse, SMB2_CHANNEL_NONE};
use smb2::pack::{ReadCursor, Unpack};
use smb2::types::status::NtStatus;
use smb2::types::{Command, CreditCharge};
use smb2::{ClientConfig, SmbClient as Smb2Client, Tree as Smb2Tree};

/// Default SMB2/3 port.
pub const DEFAULT_PORT: u16 = 445;
/// Default attempts per operation for retryable failures.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// Default base retry delay in milliseconds.
pub const DEFAULT_RETRY_DELAY_MS: u64 = 200;
/// Default connect/response timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// Maximum bytes per SMB2 READ request (the server's `MaxReadSize` can
/// only lower this).
pub const IO_CHUNK: u64 = 512 * 1024;

/// SMB2/3 endpoint configuration stored in `providers.json`. Unknown
/// fields are rejected so a raw password cannot be smuggled into the
/// configuration (credentials are references only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmbTransport {
    /// Server host name or IP address.
    pub host: String,
    /// SMB port (default 445).
    #[serde(default = "default_port")]
    pub port: u16,
    /// Share name (e.g. `backups`).
    pub share: String,
    /// Account user name (a named account signs the session).
    pub username: String,
    /// Password reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) — never a raw secret.
    pub password_ref: String,
    /// Optional NetBIOS/NT domain for NTLM authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Share-relative directory prefix (empty means the share root).
    #[serde(default)]
    pub prefix: String,
    /// Refuse a guest/anonymous (unsigned) session (default true).
    #[serde(default = "default_require_signing")]
    pub require_signing: bool,
    /// Refuse a share/session that did not negotiate SMB encryption
    /// (default false: encryption follows what the server offers).
    #[serde(default)]
    pub require_encryption: bool,
    /// Connect/response timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Attempts per operation for retryable failures (minimum 1).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    /// Base retry delay in milliseconds (exponential).
    #[serde(default = "default_retry_delay_ms")]
    pub retry_delay_ms: u64,
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

fn default_require_signing() -> bool {
    true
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

/// One listed SMB object (name relative to the configured prefix).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbObjectInfo {
    pub name: String,
    pub size: u64,
}

impl SmbTransport {
    /// New transport with default port, timeouts, signing requirement, and
    /// retries. `password_ref` must be a credential reference.
    #[must_use]
    pub fn new(
        host: impl Into<String>,
        share: impl Into<String>,
        username: impl Into<String>,
        password_ref: impl Into<String>,
    ) -> Self {
        Self {
            host: host.into(),
            port: DEFAULT_PORT,
            share: share.into(),
            username: username.into(),
            password_ref: password_ref.into(),
            domain: None,
            prefix: String::new(),
            require_signing: true,
            require_encryption: false,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
        }
    }

    /// `host:port` address handed to the SMB client.
    #[must_use]
    pub fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Share-relative directory root (`""` for the share root).
    #[must_use]
    pub fn root_path(&self) -> String {
        self.prefix
            .trim_matches('/')
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect::<Vec<_>>()
            .join("/")
    }

    /// Share-relative path of object `name` under the configured prefix.
    #[must_use]
    pub fn full_path(&self, name: &str) -> String {
        let root = self.root_path();
        if root.is_empty() {
            name.to_string()
        } else {
            format!("{root}/{name}")
        }
    }

    /// Validate configuration syntax without resolving credentials or
    /// touching the network.
    pub fn validate(&self) -> Result<(), SmbError> {
        validate_host(&self.host)?;
        if self.port == 0 {
            return Err(SmbError::Config("SMB port must be at least 1".to_string()));
        }
        validate_share(&self.share)?;
        validate_username(&self.username)?;
        if let Some(domain) = &self.domain {
            if domain.chars().any(|c| c.is_control() || c == '\0') {
                return Err(SmbError::Config(
                    "invalid SMB domain (control characters)".to_string(),
                ));
            }
        }
        validate_credential_ref(&self.password_ref, "password_ref")?;
        if !valid_smb_prefix(&self.prefix) {
            return Err(SmbError::Config(format!(
                "invalid SMB prefix `{}` (share-relative; no '..'/'.' segments, backslashes, \
                 ':' or control characters)",
                self.prefix
            )));
        }
        if self.timeout_ms == 0 {
            return Err(SmbError::Config(
                "SMB timeout_ms must be at least 1".to_string(),
            ));
        }
        if self.max_attempts == 0 {
            return Err(SmbError::Config(
                "max_attempts must be at least 1".to_string(),
            ));
        }
        Ok(())
    }
}

fn validate_host(host: &str) -> Result<(), SmbError> {
    if host.trim().is_empty() {
        return Err(SmbError::Config("SMB host is empty".to_string()));
    }
    if host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '\0'))
    {
        return Err(SmbError::Config(format!("invalid SMB host `{host}`")));
    }
    Ok(())
}

fn validate_share(share: &str) -> Result<(), SmbError> {
    if share.trim().is_empty() {
        return Err(SmbError::Config("SMB share is empty".to_string()));
    }
    if share == "." || share == ".." {
        return Err(SmbError::Config(format!("invalid SMB share `{share}`")));
    }
    if share.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0'
            )
    }) {
        return Err(SmbError::Config(format!("invalid SMB share `{share}`")));
    }
    Ok(())
}

fn validate_username(username: &str) -> Result<(), SmbError> {
    if username.trim().is_empty() {
        return Err(SmbError::Config("SMB username is empty".to_string()));
    }
    if username.chars().any(|c| c.is_control() || c == '\0') {
        return Err(SmbError::Config(
            "invalid SMB username (control characters)".to_string(),
        ));
    }
    Ok(())
}

fn validate_credential_ref(reference: &str, field: &str) -> Result<(), SmbError> {
    crate::target::validate_token_ref(reference).map_err(|error| {
        SmbError::Config(format!(
            "{field}: {error} (use env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT references, \
             never raw secrets)"
        ))
    })
}

fn resolve_credential_ref(reference: &str, field: &str) -> Result<String, SmbError> {
    crate::target::resolve_token_ref(reference)
        .map_err(|error| SmbError::Credentials(format!("{field}: {error}")))
}

fn valid_smb_prefix(prefix: &str) -> bool {
    if prefix.contains('\\') || prefix.contains('\0') || prefix.contains(':') {
        return false;
    }
    if prefix.chars().any(char::is_control) {
        return false;
    }
    prefix
        .split('/')
        .all(|segment| segment.is_empty() || !(segment == "." || segment == ".."))
}

fn valid_object_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', ':', '\0'])
        && !name.chars().any(char::is_control)
}

/// SMB transport errors (never carry credentials or raw secrets).
#[derive(Debug)]
pub enum SmbError {
    /// Invalid transport configuration.
    Config(String),
    /// Missing, unreadable, or malformed credentials (named by
    /// reference, never by value).
    Credentials(String),
    /// Authentication failed (wrong credentials, rejected login).
    Auth(String),
    /// A signing/encryption requirement was not met by the negotiated
    /// session or share.
    Security(String),
    /// Object or directory not found.
    NotFound,
    /// Permission denied by the server.
    PermissionDenied,
    /// Object already exists (directory creation / exclusive create).
    AlreadyExists,
    /// Non-success NTSTATUS.
    Status {
        status: NtStatus,
        command: Option<Command>,
    },
    /// Socket / IO failure.
    Transport(io::Error),
    /// Malformed response or protocol violation.
    Protocol(String),
}

impl fmt::Display for SmbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "SMB config: {message}"),
            Self::Credentials(message) => write!(f, "SMB credentials: {message}"),
            Self::Auth(message) => write!(f, "SMB authentication: {message}"),
            Self::Security(message) => write!(f, "SMB security: {message}"),
            Self::NotFound => write!(f, "SMB resource not found"),
            Self::PermissionDenied => write!(f, "SMB permission denied"),
            Self::AlreadyExists => write!(f, "SMB resource already exists"),
            Self::Status { status, command } => match command {
                Some(command) => write!(f, "SMB status {status} during {command:?}"),
                None => write!(f, "SMB status {status}"),
            },
            Self::Transport(error) => write!(f, "SMB transport: {error}"),
            Self::Protocol(message) => write!(f, "SMB protocol: {message}"),
        }
    }
}

impl std::error::Error for SmbError {}

impl From<io::Error> for SmbError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<Smb2Error> for SmbError {
    fn from(error: Smb2Error) -> Self {
        use smb2::ErrorKind;
        let status = error.status();
        if status == Some(NtStatus::LOGON_FAILURE) {
            return Self::Auth("the server rejected the login (STATUS_LOGON_FAILURE)".to_string());
        }
        let command = match &error {
            Smb2Error::Protocol { command, .. } => Some(*command),
            _ => None,
        };
        match error.kind() {
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::AccessDenied => Self::PermissionDenied,
            ErrorKind::AlreadyExists => Self::AlreadyExists,
            ErrorKind::AuthRequired => Self::Auth(error.to_string()),
            ErrorKind::SigningRequired => {
                Self::Security(format!("the server requires signing: {error}"))
            }
            ErrorKind::Io => match error {
                Smb2Error::Io(io) => Self::Transport(io),
                other => Self::Transport(io::Error::other(other.to_string())),
            },
            ErrorKind::ConnectionLost
            | ErrorKind::TimedOut
            | ErrorKind::SessionExpired
            | ErrorKind::Cancelled => {
                let kind = if error.kind() == ErrorKind::TimedOut {
                    io::ErrorKind::TimedOut
                } else {
                    io::ErrorKind::ConnectionReset
                };
                Self::Transport(io::Error::new(kind, error.to_string()))
            }
            ErrorKind::InvalidData | ErrorKind::InvalidName => Self::Protocol(error.to_string()),
            _ => match status {
                Some(status) => Self::Status { status, command },
                None => Self::Protocol(error.to_string()),
            },
        }
    }
}

impl From<SmbError> for crate::error::VaultError {
    fn from(error: SmbError) -> Self {
        Self::Corrupt(format!("smb: {error}"))
    }
}

impl From<SmbError> for limnifs_core::fetch::LocatorError {
    fn from(error: SmbError) -> Self {
        match error {
            SmbError::NotFound => Self::NotFound,
            SmbError::PermissionDenied => Self::Status {
                code: 403,
                body: "SMB permission denied".to_string(),
            },
            SmbError::Auth(_) | SmbError::Security(_) => Self::Status {
                code: 403,
                body: error.to_string(),
            },
            SmbError::Transport(error) => Self::Io(error),
            other => Self::Io(io::Error::other(other.to_string())),
        }
    }
}

impl SmbError {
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
            Self::Status { status, .. } => matches!(
                *status,
                NtStatus::SHARING_VIOLATION | NtStatus::INSUFFICIENT_RESOURCES
            ),
            _ => false,
        }
    }
}

/// One open SMB2 client + share tree, owned alongside the current-thread
/// runtime that drives it. `Drop` order matters: the client and tree are
/// declared before the runtime so their background tasks stop before the
/// runtime goes away.
struct SmbConnection {
    client: Smb2Client,
    tree: Smb2Tree,
    runtime: tokio::runtime::Runtime,
}

impl SmbConnection {
    fn open(transport: &SmbTransport) -> Result<Self, SmbError> {
        let password = resolve_credential_ref(&transport.password_ref, "password_ref")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| {
                SmbError::Transport(io::Error::other(format!("SMB runtime: {error}")))
            })?;
        let config = ClientConfig {
            addr: transport.addr(),
            timeout: Duration::from_millis(transport.timeout_ms),
            username: transport.username.clone(),
            password,
            domain: transport.domain.clone().unwrap_or_default(),
            auto_reconnect: false,
            compression: false,
            dfs_enabled: false,
            ..ClientConfig::default()
        };
        let share = transport.share.clone();
        let (client, tree) = runtime
            .block_on(async move {
                let mut client = Smb2Client::connect(config).await?;
                let tree = client.connect_share(&share).await?;
                Ok::<_, Smb2Error>((client, tree))
            })
            .map_err(SmbError::from)?;
        let session = client.session();
        if transport.require_signing && !session.should_sign {
            return Err(SmbError::Security(format!(
                "share `{}` (user `{}`) negotiated an unsigned guest/anonymous session; \
                 require_signing is set (use a named account or leave require_signing off)",
                transport.share, transport.username
            )));
        }
        let encrypted = session.should_encrypt || tree.encrypt_data;
        if transport.require_encryption && !encrypted {
            return Err(SmbError::Security(format!(
                "share `{}` did not negotiate SMB encryption; require_encryption is set",
                transport.share
            )));
        }
        Ok(Self {
            client,
            tree,
            runtime,
        })
    }

    fn list(
        &mut self,
        transport: &SmbTransport,
        extra_prefix: &str,
    ) -> Result<Vec<SmbObjectInfo>, SmbError> {
        let root = transport.root_path();
        let entries = {
            let Self {
                client,
                tree,
                runtime,
                ..
            } = self;
            runtime
                .block_on(client.list_directory(tree, &root))
                .map_err(SmbError::from)?
        };
        let mut out = Vec::new();
        for entry in entries {
            if entry.is_directory || !valid_object_name(&entry.name) {
                continue;
            }
            if !extra_prefix.is_empty() && !entry.name.starts_with(extra_prefix) {
                continue;
            }
            out.push(SmbObjectInfo {
                name: entry.name,
                size: entry.size,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn put(&mut self, transport: &SmbTransport, name: &str, bytes: &[u8]) -> Result<(), SmbError> {
        let path = transport.full_path(name);
        let Self {
            client,
            tree,
            runtime,
            ..
        } = self;
        runtime
            .block_on(client.write_file(tree, &path, bytes))
            .map(|_| ())
            .map_err(SmbError::from)
    }

    fn read(
        &mut self,
        transport: &SmbTransport,
        name: &str,
        offset: u64,
        length: Option<u64>,
    ) -> Result<Vec<u8>, SmbError> {
        let path = transport.full_path(name);
        let Self {
            client,
            tree,
            runtime,
            ..
        } = self;
        runtime
            .block_on(async {
                let (file_id, file_size) = tree.open_file(client.connection_mut(), &path).await?;
                let max_read = u64::from(
                    client
                        .params()
                        .map_or(65_536, |params| params.max_read_size),
                );
                let outcome =
                    read_handle(client, tree, file_id, file_size, offset, length, max_read).await;
                let closed = tree.close_handle(client.connection_mut(), file_id).await;
                match outcome {
                    Ok(data) => {
                        closed?;
                        Ok(data)
                    }
                    Err(error) => {
                        let _ = closed;
                        Err(error)
                    }
                }
            })
            .map_err(SmbError::from)
    }

    fn head(&mut self, transport: &SmbTransport, name: &str) -> Result<Option<u64>, SmbError> {
        let path = transport.full_path(name);
        let Self {
            client,
            tree,
            runtime,
            ..
        } = self;
        let outcome = runtime.block_on(client.stat(tree, &path));
        match outcome {
            Ok(info) => {
                if info.is_directory {
                    Ok(None)
                } else {
                    Ok(Some(info.size))
                }
            }
            Err(error) if SmbError::from_ref(&error).is_not_found() => Ok(None),
            Err(error) => Err(SmbError::from(error)),
        }
    }

    fn delete(&mut self, transport: &SmbTransport, name: &str) -> Result<(), SmbError> {
        let path = transport.full_path(name);
        let Self {
            client,
            tree,
            runtime,
            ..
        } = self;
        match runtime.block_on(client.delete_file(tree, &path)) {
            Ok(()) => Ok(()),
            Err(error) if SmbError::from_ref(&error).is_not_found() => Ok(()),
            Err(error) => Err(SmbError::from(error)),
        }
    }

    fn ensure_directory_path(&mut self, path: &str) -> Result<bool, SmbError> {
        if path.is_empty() {
            return Ok(false);
        }
        let mut created = false;
        let mut current = String::new();
        for segment in path.split('/').filter(|segment| !segment.is_empty()) {
            if !current.is_empty() {
                current.push('/');
            }
            current.push_str(segment);
            let Self {
                client,
                tree,
                runtime,
                ..
            } = self;
            match runtime.block_on(client.create_directory(tree, &current)) {
                Ok(()) => created = true,
                Err(error) if matches!(SmbError::from_ref(&error), SmbError::AlreadyExists) => {
                    let info = runtime
                        .block_on(client.stat(tree, &current))
                        .map_err(SmbError::from)?;
                    if !info.is_directory {
                        return Err(SmbError::Protocol(format!(
                            "SMB path component `{current}` exists and is not a directory"
                        )));
                    }
                }
                Err(error) => return Err(SmbError::from(error)),
            }
        }
        Ok(created)
    }

    fn create_directory(&mut self, path: &str) -> Result<(), SmbError> {
        let Self {
            client,
            tree,
            runtime,
            ..
        } = self;
        runtime
            .block_on(client.create_directory(tree, path))
            .map_err(SmbError::from)
    }
}

async fn read_handle(
    client: &mut Smb2Client,
    tree: &Smb2Tree,
    file_id: smb2::types::FileId,
    file_size: u64,
    offset: u64,
    length: Option<u64>,
    max_read: u64,
) -> Result<Vec<u8>, Smb2Error> {
    if offset >= file_size {
        return Ok(Vec::new());
    }
    let mut remaining = match length {
        Some(length) => length.min(file_size - offset),
        None => file_size - offset,
    };
    if remaining == 0 {
        return Ok(Vec::new());
    }
    let chunk_cap = max_read.clamp(1, IO_CHUNK);
    let mut out = Vec::new();
    let mut current = offset;
    while remaining > 0 {
        let want = remaining.min(chunk_cap);
        let want_u32 = u32::try_from(want).unwrap_or(u32::MAX);
        let charge = CreditCharge(
            u16::try_from(want.div_ceil(65_536))
                .unwrap_or(u16::MAX)
                .max(1),
        );
        let request = ReadRequest {
            padding: 0x50,
            flags: 0,
            length: want_u32,
            offset: current,
            file_id,
            minimum_count: 0,
            channel: SMB2_CHANNEL_NONE,
            remaining_bytes: 0,
            read_channel_info: vec![],
        };
        let frame = client
            .connection()
            .execute_with_credits(Command::Read, &request, Some(tree.tree_id), charge)
            .await?;
        if frame.header.status == NtStatus::END_OF_FILE {
            break;
        }
        if frame.header.status != NtStatus::SUCCESS {
            return Err(Smb2Error::Protocol {
                status: frame.header.status,
                command: Command::Read,
            });
        }
        let mut cursor = ReadCursor::new(&frame.body);
        let response = ReadResponse::unpack(&mut cursor)?;
        if response.data.is_empty() {
            break;
        }
        let take = response
            .data
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        out.extend_from_slice(&response.data[..take]);
        let advanced = take as u64;
        if advanced == 0 {
            break;
        }
        current = current.saturating_add(advanced);
        remaining -= advanced;
    }
    Ok(out)
}

impl SmbError {
    fn from_ref(error: &Smb2Error) -> Self {
        // `smb2::Error` is not Clone; classify by value-free kind/status
        // fields for the not-found / already-exists checks.
        let status = error.status();
        if status == Some(NtStatus::LOGON_FAILURE) {
            return Self::Auth("the server rejected the login (STATUS_LOGON_FAILURE)".to_string());
        }
        match error.kind() {
            smb2::ErrorKind::NotFound => Self::NotFound,
            smb2::ErrorKind::AlreadyExists => Self::AlreadyExists,
            smb2::ErrorKind::AccessDenied => Self::PermissionDenied,
            _ => Self::Protocol(error.to_string()),
        }
    }
}

/// Blocking SMB2/3 client bound to one transport. Each operation opens a
/// fresh SMB2 connection/session/share tree, resolves the password
/// reference in memory, executes inside a small current-thread runtime,
/// and closes the connection; retryable transport failures reconnect and
/// retry within `max_attempts`.
pub struct SmbClient {
    transport: SmbTransport,
}

impl fmt::Debug for SmbClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmbClient")
            .field("host", &self.transport.host)
            .field("port", &self.transport.port)
            .field("share", &self.transport.share)
            .field("username", &self.transport.username)
            .field("prefix", &self.transport.prefix)
            .finish_non_exhaustive()
    }
}

impl SmbClient {
    /// Build a client, validating configuration syntax (credentials
    /// resolve when a connection is opened).
    pub fn from_transport(transport: &SmbTransport) -> Result<Self, SmbError> {
        transport.validate()?;
        Ok(Self {
            transport: transport.clone(),
        })
    }

    #[must_use]
    pub fn transport(&self) -> &SmbTransport {
        &self.transport
    }

    fn with_retry<T>(
        &self,
        mut operation: impl FnMut(&mut SmbConnection) -> Result<T, SmbError>,
    ) -> Result<T, SmbError> {
        let attempts = self.transport.max_attempts.max(1);
        let mut attempt = 0u32;
        loop {
            let outcome = match SmbConnection::open(&self.transport) {
                Ok(mut connection) => operation(&mut connection),
                Err(error) => Err(error),
            };
            match outcome {
                Ok(value) => return Ok(value),
                Err(error) if error.retryable() && attempt + 1 < attempts => {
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

    fn object_path(&self, name: &str) -> Result<String, SmbError> {
        if !valid_object_name(name) {
            return Err(SmbError::Config(format!(
                "invalid SMB object name `{name}`"
            )));
        }
        Ok(self.transport.full_path(name))
    }

    /// List objects under the configured prefix. `extra_prefix` filters
    /// returned names by prefix. Deterministic: sorted by name.
    pub fn list_objects(&self, extra_prefix: &str) -> Result<Vec<SmbObjectInfo>, SmbError> {
        self.with_retry(|connection| connection.list(&self.transport, extra_prefix))
    }

    /// Create the configured share directory (and parents) if missing.
    /// Returns true when at least one directory was created.
    pub fn ensure_root(&self) -> Result<bool, SmbError> {
        let root = self.transport.root_path();
        self.with_retry(|connection| connection.ensure_directory_path(&root))
    }

    /// Put a whole object (creates or overwrites the file).
    pub fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), SmbError> {
        let _ = self.object_path(name)?;
        self.with_retry(|connection| connection.put(&self.transport, name, bytes))
    }

    /// Fetch a whole object.
    pub fn get_object(&self, name: &str) -> Result<Vec<u8>, SmbError> {
        let _ = self.object_path(name)?;
        self.with_retry(|connection| connection.read(&self.transport, name, 0, None))
    }

    /// Fetch `[offset, offset + length)`.
    pub fn get_object_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, SmbError> {
        let _ = self.object_path(name)?;
        if length == 0 {
            return Ok(Vec::new());
        }
        offset.checked_add(length).ok_or_else(|| {
            SmbError::Config(format!("range overflow: offset {offset} + length {length}"))
        })?;
        self.with_retry(|connection| connection.read(&self.transport, name, offset, Some(length)))
    }

    /// Object length via the `stat` compound, or `None` when absent.
    pub fn head_object(&self, name: &str) -> Result<Option<u64>, SmbError> {
        let _ = self.object_path(name)?;
        self.with_retry(|connection| connection.head(&self.transport, name))
    }

    /// Delete an object (idempotent: missing is success).
    pub fn delete_object(&self, name: &str) -> Result<(), SmbError> {
        let _ = self.object_path(name)?;
        self.with_retry(|connection| connection.delete(&self.transport, name))
    }

    /// Probe candidate object names with `head_object` (resume fallback).
    pub fn probe_objects(&self, names: &[String]) -> Result<Vec<SmbObjectInfo>, SmbError> {
        let mut out = Vec::new();
        for name in names {
            if !valid_object_name(name) {
                continue;
            }
            if let Some(size) = self.head_object(name)? {
                out.push(SmbObjectInfo {
                    name: name.clone(),
                    size,
                });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Create one share-relative directory (`CREATE` directory). Returns
    /// `SmbError::AlreadyExists` when it already exists.
    pub fn create_directory(&self, path: &str) -> Result<(), SmbError> {
        if path.is_empty() || !valid_smb_prefix(path) {
            return Err(SmbError::Config(format!(
                "invalid SMB directory path `{path}`"
            )));
        }
        self.with_retry(|connection| connection.create_directory(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smb_path_safety_and_prefix_validation() {
        assert!(valid_smb_prefix(""));
        assert!(valid_smb_prefix("limnium/slabs/"));
        assert!(valid_smb_prefix("/limnium/slabs"));
        assert!(valid_smb_prefix("slabs"));
        assert!(!valid_smb_prefix("../escape"), "traversal prefix refused");
        assert!(!valid_smb_prefix("a/../b"), "embedded traversal refused");
        assert!(!valid_smb_prefix("a/./b"), "dot segment refused");
        assert!(!valid_smb_prefix("a\\b"), "backslash refused");
        assert!(!valid_smb_prefix("a:b"), "colon refused");
        assert!(!valid_smb_prefix("a\0b"), "NUL refused");
        assert!(!valid_smb_prefix("a\nb"), "control char refused");

        let mut transport = SmbTransport::new(
            "127.0.0.1",
            "backups",
            "backup",
            "env:LIMNIUM_TEST_SMB_PASSWORD",
        );
        transport.prefix = "limnium/slabs/".to_string();
        assert_eq!(transport.root_path(), "limnium/slabs");
        assert_eq!(
            transport.full_path("slab-0.bin"),
            "limnium/slabs/slab-0.bin"
        );
        transport.prefix = "/".to_string();
        assert_eq!(transport.root_path(), "");
        assert_eq!(transport.full_path("slab-0.bin"), "slab-0.bin");
        transport.prefix = String::new();
        assert_eq!(transport.root_path(), "");
        assert_eq!(transport.full_path("slab-0.bin"), "slab-0.bin");

        assert!(valid_object_name("slab-0.bin"));
        assert!(!valid_object_name("../slab-0.bin"));
        assert!(!valid_object_name("dir/slab-0.bin"));
        assert!(!valid_object_name("dir\\slab-0.bin"));
        assert!(!valid_object_name("a:b"));
        assert!(!valid_object_name("."));
        assert!(!valid_object_name(""));
        assert!(!valid_object_name("a\nb"));
    }

    #[test]
    fn smb_transport_rejects_raw_secrets_and_validates_fields() {
        let mut transport = SmbTransport::new("127.0.0.1", "backups", "backup", "");
        transport.password_ref = "hunter2-raw-secret".to_string();
        let error = transport.validate().unwrap_err().to_string();
        assert!(error.contains("password_ref"), "{error}");
        assert!(error.contains("env:VAR"), "{error}");
        assert!(!error.contains("hunter2-raw-secret"), "{error}");

        let transport = SmbTransport::new(
            "127.0.0.1",
            "backups",
            "backup",
            "env:LIMNIUM_TEST_SMB_PASSWORD",
        );
        transport.validate().expect("valid transport");
        assert_eq!(transport.addr(), "127.0.0.1:445");

        let mut bad = transport.clone();
        bad.port = 0;
        assert!(bad.validate().is_err(), "zero port refused");
        let mut bad = transport.clone();
        bad.host = "nas lan".to_string();
        assert!(bad.validate().is_err(), "whitespace host refused");
        let mut bad = transport.clone();
        bad.share = "..".to_string();
        assert!(bad.validate().is_err(), "dot-dot share refused");
        let mut bad = transport.clone();
        bad.share = "a\\b".to_string();
        assert!(bad.validate().is_err(), "backslash share refused");
        let mut bad = transport.clone();
        bad.username = String::new();
        assert!(bad.validate().is_err(), "empty username refused");
        let mut bad = transport.clone();
        bad.timeout_ms = 0;
        assert!(bad.validate().is_err(), "zero timeout refused");
        let mut bad = transport.clone();
        bad.max_attempts = 0;
        assert!(bad.validate().is_err(), "zero attempts refused");

        // Unknown fields (e.g. a raw password) are rejected at the serde
        // boundary.
        let json = serde_json::json!({
            "host": "127.0.0.1",
            "share": "backups",
            "username": "backup",
            "password": "raw-secret",
            "password_ref": "env:LIMNIUM_TEST_SMB_PASSWORD"
        });
        let error = serde_json::from_value::<SmbTransport>(json).unwrap_err();
        assert!(error.to_string().contains("password"), "{error}");

        // Keychain references validate without touching the OS keychain.
        let mut keychain = transport.clone();
        keychain.password_ref = "keychain:limnium/smb-password".to_string();
        keychain.validate().expect("keychain refs validate");
    }

    #[test]
    fn smb_transport_roundtrip_and_debug_redaction() {
        let mut transport =
            SmbTransport::new("nas.lan", "backups", "backup", "env:LIMNIUM_SMB_PASSWORD");
        transport.port = 4450;
        transport.domain = Some("WORKGROUP".to_string());
        transport.prefix = "limnium/slabs".to_string();
        transport.require_encryption = true;
        transport.max_attempts = 5;
        let text = serde_json::to_string(&transport).expect("serialize");
        let back: SmbTransport = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(back, transport);
        let debug = format!("{transport:?}");
        assert!(debug.contains("nas.lan"), "{debug}");
        assert!(debug.contains("LIMNIUM_SMB_PASSWORD"), "{debug}");

        let json = serde_json::json!({
            "host": "nas.lan",
            "share": "backups",
            "username": "backup",
            "password_ref": "env:LIMNIUM_SMB_PASSWORD"
        });
        let defaults: SmbTransport = serde_json::from_value(json).expect("defaults");
        assert_eq!(defaults.port, DEFAULT_PORT);
        assert_eq!(defaults.timeout_ms, DEFAULT_TIMEOUT_MS);
        assert_eq!(defaults.max_attempts, DEFAULT_MAX_ATTEMPTS);
        assert_eq!(defaults.retry_delay_ms, DEFAULT_RETRY_DELAY_MS);
        assert!(defaults.require_signing, "signing required by default");
        assert!(
            !defaults.require_encryption,
            "encryption optional by default"
        );
    }

    #[test]
    fn smb_error_mapping_and_status_classification() {
        use smb2::types::status::NtStatus;
        let from = |error: Smb2Error| SmbError::from(error);
        let missing = from(Smb2Error::Protocol {
            status: NtStatus::OBJECT_NAME_NOT_FOUND,
            command: Command::Create,
        });
        assert!(missing.is_not_found(), "{missing}");
        let path_missing = from(Smb2Error::Protocol {
            status: NtStatus::OBJECT_PATH_NOT_FOUND,
            command: Command::Create,
        });
        assert!(path_missing.is_not_found(), "{path_missing}");
        let denied = from(Smb2Error::Protocol {
            status: NtStatus::ACCESS_DENIED,
            command: Command::Create,
        });
        assert!(matches!(denied, SmbError::PermissionDenied), "{denied}");
        let collision = from(Smb2Error::Protocol {
            status: NtStatus::OBJECT_NAME_COLLISION,
            command: Command::Create,
        });
        assert!(matches!(collision, SmbError::AlreadyExists), "{collision}");
        let logon = from(Smb2Error::Protocol {
            status: NtStatus::LOGON_FAILURE,
            command: Command::SessionSetup,
        });
        assert!(matches!(logon, SmbError::Auth(_)), "{logon}");
        let io = from(Smb2Error::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset",
        )));
        assert!(io.retryable(), "{io}");
        let timeout = from(Smb2Error::Timeout);
        assert!(timeout.retryable(), "{timeout}");
        assert!(!missing.retryable(), "{missing}");
        let noisy = from(Smb2Error::Protocol {
            status: NtStatus::UNSUCCESSFUL,
            command: Command::Write,
        });
        assert!(matches!(noisy, SmbError::Status { .. }), "{noisy}");
    }
}
