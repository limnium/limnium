//! OAuth 2.0 token handling and authorization flows for the consumer
//! storage providers (#105): Dropbox, Google Drive, and `OneDrive`.
//!
//! Secrets never enter `providers.json` or logs. A transport stores a
//! token *reference* (`file:PATH`, a JSON file with `access_token` /
//! `refresh_token` / `expires_at_ms`) plus a client id and optional
//! client-secret reference (`env:VAR`, `file:PATH`, or
//! `keychain:SERVICE/ACCOUNT`). OAuth token files stay `file:PATH`
//! (they are JSON documents, not single secrets). Tokens resolve at
//! call time over the pure-Rust HTTPS client in [`crate::http`], are
//! refreshed with bounded timeouts and retries when expired (or after a
//! `401`), and the rotated token is written back atomically with `0600`
//! permissions. Error messages name variables/paths/status codes only.
//!
//! Two authorization flows are provided for `limnium provider oauth`:
//! device-code (RFC 8628) with bounded polling, and authorization-code +
//! PKCE (RFC 7636) over a loopback redirect. The default build stays
//! air-gapped: nothing here runs unless the CLI helper is invoked or a
//! configured provider is used.

use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::http::{Endpoint, HttpClient, HttpResponse};
use crate::vault::now_ms;

/// Default attempt count for retryable OAuth HTTP failures.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// Default base retry delay in milliseconds (exponential backoff).
pub const DEFAULT_RETRY_DELAY_MS: u64 = 200;
/// Default per-request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Refresh an access token early when this close to expiry.
pub const TOKEN_EXPIRY_SKEW_MS: u64 = 60_000;
/// OAuth 2.0 device authorization grant type (RFC 8628).
pub const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// Prefix for a stored token credential reference (`file:PATH`).
pub const TOKEN_REF_FILE_PREFIX: &str = "file:";
/// Default device/loopback wait bound in seconds.
pub const DEFAULT_MAX_WAIT_SECS: u64 = 600;

/// OAuth errors. Never carry tokens, client secrets, or auth headers.
#[derive(Debug)]
pub enum OAuthError {
    /// Invalid configuration (bad URL, empty client id, ...).
    Config(String),
    /// Missing or unreadable credentials.
    Credentials(String),
    /// Token file missing, malformed, or unreadable.
    TokenFile(String),
    /// The access token expired and could not be refreshed.
    Expired(String),
    /// Authorization flow failure (device/loopback prompt, callback, ...).
    Flow(String),
    /// Transport / connection failure.
    Transport(io::Error),
    /// HTTP-layer failure that is not a plain transport error.
    Http(String),
    /// Non-success HTTP status with a redacted message.
    Status { code: u16, message: String },
    /// Malformed response payload.
    Protocol(String),
}

impl fmt::Display for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "OAuth config: {message}"),
            Self::Credentials(message) => write!(f, "OAuth credentials: {message}"),
            Self::TokenFile(message) => write!(f, "OAuth token file: {message}"),
            Self::Expired(message) => write!(f, "OAuth token expired: {message}"),
            Self::Flow(message) => write!(f, "OAuth flow: {message}"),
            Self::Transport(error) => write!(f, "OAuth transport: {error}"),
            Self::Http(message) => write!(f, "OAuth HTTP: {message}"),
            Self::Status { code, message } => write!(f, "OAuth HTTP {code}: {message}"),
            Self::Protocol(message) => write!(f, "OAuth protocol: {message}"),
        }
    }
}

impl std::error::Error for OAuthError {}

impl From<io::Error> for OAuthError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<OAuthError> for crate::error::VaultError {
    fn from(error: OAuthError) -> Self {
        Self::Corrupt(format!("oauth: {error}"))
    }
}

impl OAuthError {
    /// Whether this error is safe to retry (connection errors and
    /// retryable HTTP statuses).
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Transport(error) => !matches!(
                error.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
            ),
            Self::Status { code, .. } => is_retryable_status(*code),
            _ => false,
        }
    }
}

/// A loaded OAuth token. `Debug` redacts both token strings.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthToken {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Absolute expiry in milliseconds since the Unix epoch; `0` means
    /// no expiry was recorded (refresh on `401` instead).
    #[serde(
        default,
        alias = "expiry",
        alias = "expiry_ms",
        alias = "expires_at",
        alias = "expires_in_ms"
    )]
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
}

impl fmt::Debug for OAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthToken")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at_ms", &self.expires_at_ms)
            .field("token_type", &self.token_type)
            .finish()
    }
}

impl OAuthToken {
    /// True when the token has a recorded expiry at or within the
    /// refresh skew window.
    #[must_use]
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms != 0 && now_ms.saturating_add(TOKEN_EXPIRY_SKEW_MS) >= self.expires_at_ms
    }
}

/// Validate a token reference stored in `providers.json`: only
/// `file:PATH` is accepted so raw access/refresh tokens can never be
/// persisted there.
pub fn validate_token_ref(reference: &str) -> Result<(), OAuthError> {
    let _ = token_ref_path(reference)?;
    Ok(())
}

/// Resolve a `file:PATH` token reference to a filesystem path.
///
/// # Errors
///
/// Returns [`OAuthError::Config`] for anything that is not a non-empty
/// `file:PATH` reference.
pub fn token_ref_path(reference: &str) -> Result<PathBuf, OAuthError> {
    let trimmed = reference.trim();
    let Some(path) = trimmed.strip_prefix(TOKEN_REF_FILE_PREFIX) else {
        return Err(OAuthError::Config(
            "OAuth token reference must be `file:PATH` (JSON token file) — raw tokens are \
             never stored in providers.json"
                .to_string(),
        ));
    };
    if path.trim().is_empty() {
        return Err(OAuthError::Config(
            "OAuth token reference file:PATH has an empty path".to_string(),
        ));
    }
    Ok(PathBuf::from(path))
}

/// Resolved storage for an OAuth token document: a `file:PATH` JSON
/// token file (destination providers) or a `keychain:SERVICE/ACCOUNT`
/// generic-password entry holding the same JSON document (backup
/// sources, #219).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenStore {
    /// `file:PATH` JSON token file (`0600`, atomic rewrite).
    File(PathBuf),
    /// `keychain:SERVICE/ACCOUNT` generic-password entry holding token JSON.
    Keychain { service: String, account: String },
}

impl TokenStore {
    /// Render the reference form (`file:PATH` or `keychain:SERVICE/ACCOUNT`).
    #[must_use]
    pub fn reference(&self) -> String {
        match self {
            Self::File(path) => format!("{TOKEN_REF_FILE_PREFIX}{}", path.display()),
            Self::Keychain { service, account } => {
                format!(
                    "{}{service}/{account}",
                    crate::credentials::CREDENTIAL_REF_KEYCHAIN_PREFIX
                )
            }
        }
    }
}

/// Parse a token reference accepted by backup sources (#219): either a
/// `file:PATH` JSON token file or a `keychain:SERVICE/ACCOUNT` entry
/// whose secret is the JSON token document. Raw tokens and other
/// reference schemes are refused with an error that never echoes the
/// value.
pub fn token_store_ref(reference: &str) -> Result<TokenStore, OAuthError> {
    let trimmed = reference.trim();
    if trimmed.starts_with(TOKEN_REF_FILE_PREFIX) {
        return Ok(TokenStore::File(token_ref_path(trimmed)?));
    }
    if trimmed.starts_with(crate::credentials::CREDENTIAL_REF_KEYCHAIN_PREFIX) {
        let parsed = crate::credentials::CredentialRef::parse(trimmed)
            .map_err(|error| OAuthError::Config(format!("OAuth token reference: {error}")))?;
        if let Some((service, account)) = parsed.keychain_parts() {
            return Ok(TokenStore::Keychain {
                service: service.to_string(),
                account: account.to_string(),
            });
        }
    }
    Err(OAuthError::Config(
        "OAuth token reference must be `file:PATH` (JSON token file) or \
         `keychain:SERVICE/ACCOUNT` — raw tokens are never stored in configuration"
            .to_string(),
    ))
}

/// Validate a token reference for backup sources: `file:PATH` or
/// `keychain:SERVICE/ACCOUNT` only; raw tokens are refused.
pub fn validate_source_token_ref(reference: &str) -> Result<(), OAuthError> {
    let _ = token_store_ref(reference)?;
    Ok(())
}

/// Build a `file:PATH` token reference from a path.
///
/// # Errors
///
/// Returns [`OAuthError::Config`] when the path is empty.
pub fn token_file_ref(path: &Path) -> Result<String, OAuthError> {
    if path.as_os_str().is_empty() {
        return Err(OAuthError::Config(
            "OAuth token file path is empty".to_string(),
        ));
    }
    Ok(format!("{TOKEN_REF_FILE_PREFIX}{}", path.display()))
}

/// Read a JSON OAuth token file. Error messages contain the path only.
pub fn load_token_file(path: &Path) -> Result<OAuthToken, OAuthError> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        OAuthError::TokenFile(format!("cannot read {}: {error}", path.display()))
    })?;
    let token: OAuthToken = serde_json::from_str(&text).map_err(|error| {
        OAuthError::TokenFile(format!("invalid token JSON in {}: {error}", path.display()))
    })?;
    if token.access_token.trim().is_empty() {
        return Err(OAuthError::TokenFile(format!(
            "token file {} has an empty access_token",
            path.display()
        )));
    }
    Ok(token)
}

/// Write an OAuth token file atomically with `0600` permissions (Unix):
/// temp file in the same directory, fsync, rename. Existing files are
/// replaced with the restricted mode.
pub fn save_token_file(path: &Path, token: &OAuthToken) -> Result<(), OAuthError> {
    if token.access_token.trim().is_empty() {
        return Err(OAuthError::TokenFile(
            "refusing to save an empty access_token".to_string(),
        ));
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(|error| {
            OAuthError::TokenFile(format!(
                "cannot create token directory {}: {error}",
                parent.display()
            ))
        })?;
    }
    let mut bytes = serde_json::to_vec_pretty(token)
        .map_err(|error| OAuthError::TokenFile(format!("serialize token: {error}")))?;
    bytes.push(b'\n');
    let tmp = temp_token_path(path);
    write_secret_file(&tmp, &bytes)
        .map_err(|error| OAuthError::TokenFile(format!("write {}: {error}", tmp.display())))?;
    std::fs::rename(&tmp, path).map_err(|error| {
        let _ = std::fs::remove_file(&tmp);
        OAuthError::TokenFile(format!(
            "cannot replace token file {}: {error}",
            path.display()
        ))
    })?;
    restrict_permissions(path).map_err(|error| {
        OAuthError::TokenFile(format!(
            "cannot restrict token file {}: {error}",
            path.display()
        ))
    })?;
    Ok(())
}

fn temp_token_path(path: &Path) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = path.file_name().map_or_else(
        || "token.json".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    path.with_file_name(format!(".{name}.tmp-{}-{n}", std::process::id()))
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::fs::OpenOptions;
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
fn restrict_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Resolve an `env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT`
/// client-secret reference in memory (never persisted or logged). Reuses
/// the target credential-reference validator so raw secrets are refused.
fn resolve_secret_ref(reference: &str) -> Result<String, OAuthError> {
    resolve_secret_ref_with(reference, &crate::credentials::SystemKeychain)
}

fn resolve_secret_ref_with(
    reference: &str,
    backend: &dyn crate::credentials::KeychainBackend,
) -> Result<String, OAuthError> {
    crate::target::validate_token_ref(reference).map_err(|error| {
        OAuthError::Config(format!("invalid OAuth client secret reference: {error}"))
    })?;
    crate::credentials::resolve_reference_with(
        reference,
        backend,
        |name| std::env::var(name).ok(),
        |path| std::fs::read_to_string(path),
    )
    .map(|secret| secret.expose().to_string())
    .map_err(|error| OAuthError::Credentials(error.to_string()))
}

fn validate_secret_ref(reference: &str) -> Result<(), OAuthError> {
    crate::target::validate_token_ref(reference).map_err(|error| {
        OAuthError::Config(format!("invalid OAuth client secret reference: {error}"))
    })
}

/// Validate an HTTP(S) URL for an OAuth endpoint (scheme + parse).
pub fn validate_endpoint_url(label: &str, url: &str) -> Result<(), OAuthError> {
    let trimmed = url.trim();
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(OAuthError::Config(format!(
            "{label} must start with http:// or https://: {trimmed}"
        )));
    }
    Endpoint::parse(trimmed).map_err(|error| OAuthError::Config(format!("{label}: {error}")))?;
    Ok(())
}

/// Validate an object-key prefix (no leading slash, no `..`, no
/// backslashes or control characters).
#[must_use]
pub fn valid_key_prefix(prefix: &str) -> bool {
    if prefix.starts_with('/') || prefix.contains('\\') || prefix.contains('\0') {
        return false;
    }
    prefix
        .split('/')
        .all(|segment| segment != ".." && !segment.chars().any(char::is_control))
}

/// Validate a flat slab object name.
#[must_use]
pub fn valid_object_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', ':', '\0'])
}

/// True when an HTTP status is a retryable failure.
#[must_use]
pub fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

fn backoff_ms(base_ms: u64, attempt: u32) -> u64 {
    base_ms.saturating_mul(1u64 << attempt.min(10))
}

/// Percent-encode a query/form component (RFC 3986 unreserved set).
#[must_use]
pub fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(
                char::from_digit(u32::from(byte >> 4), 16)
                    .unwrap_or('0')
                    .to_ascii_uppercase(),
            );
            out.push(
                char::from_digit(u32::from(byte & 0x0F), 16)
                    .unwrap_or('0')
                    .to_ascii_uppercase(),
            );
        }
    }
    out
}

/// Encode form parameters as `application/x-www-form-urlencoded`.
#[must_use]
pub fn form_encode(params: &[(&str, &str)]) -> String {
    params
        .iter()
        .map(|(key, value)| format!("{}={}", url_encode(key), url_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// URL-safe base64 without padding.
#[must_use]
pub fn base64url_nopad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(b2 & 0x3F) as usize] as char);
        }
    }
    out
}

fn random_urlsafe(bytes: usize) -> Result<String, OAuthError> {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf)
        .map_err(|error| OAuthError::Flow(format!("CSPRNG unavailable: {error}")))?;
    Ok(base64url_nopad(&buf))
}

/// Map a `VaultError` from [`HttpClient`] into an [`OAuthError`].
fn map_http_error(error: crate::error::VaultError) -> OAuthError {
    match error {
        crate::error::VaultError::Io(io) => OAuthError::Transport(io),
        other => OAuthError::Http(other.to_string()),
    }
}

fn send_once(
    url: &str,
    token: Option<&str>,
    method: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout_secs: u64,
) -> Result<HttpResponse, OAuthError> {
    let client = HttpClient::new(url, token.map(str::to_string)).map_err(map_http_error)?;
    let client = client.with_timeout(Duration::from_secs(timeout_secs.max(1)));
    client
        .send(method, "", headers, body)
        .map_err(map_http_error)
}

/// POST a form body to an OAuth endpoint with bounded retries on
/// transport errors and retryable statuses. Tokens are never included
/// in error messages.
pub fn post_form_retrying(
    url: &str,
    params: &[(&str, &str)],
    timeout_secs: u64,
    max_attempts: u32,
    retry_delay_ms: u64,
) -> Result<HttpResponse, OAuthError> {
    let body = form_encode(params);
    let headers = vec![
        (
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    let attempts = max_attempts.max(1);
    let mut attempt = 0u32;
    loop {
        let outcome = send_once(
            url,
            None,
            "POST",
            &headers,
            Some(body.as_bytes()),
            timeout_secs,
        );
        let retry = match outcome {
            Ok(response) if is_retryable_status(response.status) && attempt + 1 < attempts => true,
            Ok(response) => return Ok(response),
            Err(error) if error.is_retryable() && attempt + 1 < attempts => true,
            Err(error) => return Err(error),
        };
        if retry {
            let delay = backoff_ms(retry_delay_ms, attempt);
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            attempt += 1;
        }
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    let mut out: String = text.trim().chars().take(max).collect();
    if text.trim().chars().count() > max {
        out.push('…');
    }
    out
}

fn json_error_fields(body: &[u8]) -> (String, Option<String>) {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
        let code = value
            .get("error")
            .and_then(|error| match error {
                serde_json::Value::String(text) => Some(text.clone()),
                serde_json::Value::Object(object) => object
                    .get("message")
                    .or_else(|| object.get("code"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string),
                _ => None,
            })
            .unwrap_or_else(|| "oauth_error".to_string());
        let description = value
            .get("error_description")
            .or_else(|| value.get("error_summary"))
            .and_then(serde_json::Value::as_str)
            .map(|text| truncate_chars(text, 160));
        return (truncate_chars(&code, 80), description);
    }
    (
        "oauth_error".to_string(),
        Some(truncate_chars(&String::from_utf8_lossy(body), 160)),
    )
}

fn token_status_error(response: &HttpResponse) -> OAuthError {
    let (code, description) = json_error_fields(&response.body);
    let message = match description.filter(|text| !text.is_empty()) {
        Some(description) => format!("{code} ({description})"),
        None => code,
    };
    OAuthError::Status {
        code: response.status,
        message,
    }
}

fn parse_token_response(body: &[u8], now_ms: u64) -> Result<OAuthToken, OAuthError> {
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|error| OAuthError::Protocol(format!("token response JSON: {error}")))?;
    if value.get("error").is_some_and(|error| !error.is_null()) {
        let (code, description) = json_error_fields(body);
        return Err(OAuthError::Status {
            code: 400,
            message: match description.filter(|text| !text.is_empty()) {
                Some(description) => format!("{code} ({description})"),
                None => code,
            },
        });
    }
    let access_token = value
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| OAuthError::Protocol("token response missing access_token".to_string()))?
        .to_string();
    let refresh_token = value
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|token| !token.is_empty())
        .map(str::to_string);
    let expires_at_ms = value
        .get("expires_in")
        .and_then(serde_json::Value::as_u64)
        .map_or(0, |seconds| {
            now_ms.saturating_add(seconds.saturating_mul(1000))
        });
    let token_type = value
        .get("token_type")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    Ok(OAuthToken {
        access_token,
        refresh_token,
        expires_at_ms,
        token_type,
    })
}

/// Refresh-token exchange configuration for one provider transport.
/// Carries references only (token file path and client-secret reference).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthRefreshConfig {
    pub token_ref: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret_ref: Option<String>,
    pub max_attempts: u32,
    pub retry_delay_ms: u64,
    pub timeout_secs: u64,
}

impl OAuthRefreshConfig {
    /// Validate the configuration without touching the network or
    /// resolving secrets. Token references must be `file:PATH` JSON
    /// token files (destination providers).
    pub fn validate(&self) -> Result<(), OAuthError> {
        validate_token_ref(&self.token_ref)?;
        self.validate_common()
    }

    /// Validate the configuration for a backup source (#219), where the
    /// token reference may be `file:PATH` or `keychain:SERVICE/ACCOUNT`.
    pub fn validate_source(&self) -> Result<(), OAuthError> {
        validate_source_token_ref(&self.token_ref)?;
        self.validate_common()
    }

    fn validate_common(&self) -> Result<(), OAuthError> {
        validate_endpoint_url("OAuth token URL", &self.token_url)?;
        if self.client_id.trim().is_empty() {
            return Err(OAuthError::Config(
                "OAuth client_id must not be empty".to_string(),
            ));
        }
        if let Some(reference) = &self.client_secret_ref {
            validate_secret_ref(reference)?;
        }
        if self.max_attempts == 0 {
            return Err(OAuthError::Config(
                "OAuth max_attempts must be at least 1".to_string(),
            ));
        }
        if self.timeout_secs == 0 {
            return Err(OAuthError::Config(
                "OAuth timeout_secs must be at least 1".to_string(),
            ));
        }
        Ok(())
    }
}

/// Lazy OAuth token manager bound to one token file. Loading from disk
/// on every call keeps external refreshes (the CLI helper) visible to a
/// running daemon; a mutex serializes concurrent refreshes.
#[derive(Clone)]
pub struct TokenManager {
    config: OAuthRefreshConfig,
    store: TokenStore,
    backend: Arc<dyn crate::credentials::KeychainBackend>,
    lock: Arc<Mutex<()>>,
}

impl fmt::Debug for TokenManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenManager")
            .field("token_ref", &self.config.token_ref)
            .field("token_url", &self.config.token_url)
            .field("client_id", &self.config.client_id)
            .field(
                "client_secret_ref",
                &self
                    .config
                    .client_secret_ref
                    .as_deref()
                    .map(|_| "<reference>"),
            )
            .finish_non_exhaustive()
    }
}

impl TokenManager {
    /// Build a manager after validating `config`. Token references must
    /// be `file:PATH` JSON token files.
    pub fn new(config: OAuthRefreshConfig) -> Result<Self, OAuthError> {
        config.validate()?;
        let store = TokenStore::File(token_ref_path(&config.token_ref)?);
        Ok(Self {
            config,
            store,
            backend: Arc::new(crate::credentials::SystemKeychain),
            lock: Arc::new(Mutex::new(())),
        })
    }

    /// Build a manager for a backup source (#219): the token reference
    /// may be `file:PATH` or `keychain:SERVICE/ACCOUNT`, and keychain
    /// reads/writes go through `backend` (tests inject an in-memory
    /// backend so they never touch a real OS keychain).
    pub fn new_with_backend(
        config: OAuthRefreshConfig,
        backend: Arc<dyn crate::credentials::KeychainBackend>,
    ) -> Result<Self, OAuthError> {
        config.validate_source()?;
        let store = token_store_ref(&config.token_ref)?;
        Ok(Self {
            config,
            store,
            backend,
            lock: Arc::new(Mutex::new(())),
        })
    }

    #[must_use]
    pub fn config(&self) -> &OAuthRefreshConfig {
        &self.config
    }

    /// Storage backing this manager (`file:PATH` or keychain entry).
    #[must_use]
    pub fn store(&self) -> &TokenStore {
        &self.store
    }

    /// Path of the token file referenced by `token_ref`.
    pub fn token_path(&self) -> Result<PathBuf, OAuthError> {
        match &self.store {
            TokenStore::File(path) => Ok(path.clone()),
            TokenStore::Keychain { .. } => Err(OAuthError::Config(
                "OAuth token reference is a keychain entry, not a file".to_string(),
            )),
        }
    }

    fn load_token(&self) -> Result<OAuthToken, OAuthError> {
        match &self.store {
            TokenStore::File(path) => load_token_file(path),
            TokenStore::Keychain { service, account } => {
                let reference = self.store.reference();
                let secret = self
                    .backend
                    .get(service, account)
                    .map_err(|error| {
                        OAuthError::TokenFile(format!("token reference {reference}: {error}"))
                    })?
                    .ok_or_else(|| {
                        OAuthError::TokenFile(format!(
                            "token reference {reference} is not set in the OS keychain"
                        ))
                    })?;
                let token: OAuthToken = serde_json::from_str(secret.expose()).map_err(|error| {
                    OAuthError::TokenFile(format!("invalid token JSON in {reference}: {error}"))
                })?;
                if token.access_token.trim().is_empty() {
                    return Err(OAuthError::TokenFile(format!(
                        "token reference {reference} has an empty access_token"
                    )));
                }
                Ok(token)
            }
        }
    }

    fn store_token(&self, token: &OAuthToken) -> Result<(), OAuthError> {
        match &self.store {
            TokenStore::File(path) => save_token_file(path, token),
            TokenStore::Keychain { service, account } => {
                if token.access_token.trim().is_empty() {
                    return Err(OAuthError::TokenFile(
                        "refusing to save an empty access_token".to_string(),
                    ));
                }
                let reference = self.store.reference();
                let text = serde_json::to_string_pretty(token)
                    .map_err(|error| OAuthError::TokenFile(format!("serialize token: {error}")))?;
                self.backend.set(service, account, &text).map_err(|error| {
                    OAuthError::TokenFile(format!(
                        "cannot store token reference {reference}: {error}"
                    ))
                })
            }
        }
    }

    /// Current access token: reloads the token (file or keychain
    /// entry), refreshes it when expired (and a refresh token is
    /// present), and writes the rotated token back.
    pub fn access_token(&self) -> Result<String, OAuthError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| OAuthError::TokenFile("OAuth token lock poisoned".to_string()))?;
        let token = self.load_token()?;
        if token.is_expired(now_ms()) {
            let refreshed = self.refresh_locked(&token)?;
            return Ok(refreshed.access_token);
        }
        Ok(token.access_token)
    }

    /// Refresh after an API call returned `401`. If another request (or
    /// the CLI helper) already replaced the failing token on disk, use
    /// the newer token instead of refreshing again.
    pub fn refresh_after_unauthorized(
        &self,
        failed_access_token: &str,
    ) -> Result<String, OAuthError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| OAuthError::TokenFile("OAuth token lock poisoned".to_string()))?;
        let token = self.load_token()?;
        if token.access_token != failed_access_token {
            return Ok(token.access_token);
        }
        let refreshed = self.refresh_locked(&token)?;
        Ok(refreshed.access_token)
    }

    fn refresh_locked(&self, token: &OAuthToken) -> Result<OAuthToken, OAuthError> {
        let refresh_token = token
            .refresh_token
            .clone()
            .filter(|token| !token.is_empty())
            .ok_or_else(|| {
                OAuthError::Expired(
                    "token expired or was rejected and has no refresh_token; re-run \
                     `limnium provider oauth`"
                        .to_string(),
                )
            })?;
        let secret = match &self.config.client_secret_ref {
            Some(reference) => Some(resolve_secret_ref_with(reference, self.backend.as_ref())?),
            None => None,
        };
        let mut params: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", self.config.client_id.as_str()),
        ];
        if let Some(secret) = secret.as_deref() {
            params.push(("client_secret", secret));
        }
        let response = post_form_retrying(
            &self.config.token_url,
            &params,
            self.config.timeout_secs,
            self.config.max_attempts,
            self.config.retry_delay_ms,
        )?;
        if !(200..300).contains(&response.status) {
            return Err(token_status_error(&response));
        }
        let mut next = parse_token_response(&response.body, now_ms())?;
        if next.refresh_token.is_none() {
            next.refresh_token.clone_from(&token.refresh_token);
        }
        self.store_token(&next)?;
        Ok(next)
    }
}

/// HTTP client wrapper that injects the current bearer token, retries
/// retryable failures with exponential backoff, and refreshes the token
/// once on `401`.
#[derive(Clone, Debug)]
pub struct AuthorizedHttp {
    tokens: TokenManager,
    max_attempts: u32,
    retry_delay_ms: u64,
    timeout_secs: u64,
}

impl AuthorizedHttp {
    /// Build an authorized HTTP helper for `tokens`.
    pub fn new(
        tokens: TokenManager,
        max_attempts: u32,
        retry_delay_ms: u64,
        timeout_secs: u64,
    ) -> Result<Self, OAuthError> {
        tokens.config().validate_source()?;
        if max_attempts == 0 {
            return Err(OAuthError::Config(
                "max_attempts must be at least 1".to_string(),
            ));
        }
        if timeout_secs == 0 {
            return Err(OAuthError::Config(
                "timeout_secs must be at least 1".to_string(),
            ));
        }
        Ok(Self {
            tokens,
            max_attempts,
            retry_delay_ms,
            timeout_secs,
        })
    }

    #[must_use]
    pub fn tokens(&self) -> &TokenManager {
        &self.tokens
    }

    fn send(
        &self,
        url: &str,
        token: &str,
        method: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, OAuthError> {
        send_once(url, Some(token), method, headers, body, self.timeout_secs)
    }

    /// Issue an authenticated request to an absolute URL. Retries
    /// retryable transport/status failures and refreshes the token once
    /// on `401`.
    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, OAuthError> {
        let attempts = self.max_attempts.max(1);
        let mut attempt = 0u32;
        let mut refreshed = false;
        let mut token = self.tokens.access_token()?;
        loop {
            let outcome = self.send(url, &token, method, headers, body);
            match outcome {
                Ok(response) if response.status == 401 && !refreshed => {
                    refreshed = true;
                    token = self.tokens.refresh_after_unauthorized(&token)?;
                }
                Ok(response) if is_retryable_status(response.status) && attempt + 1 < attempts => {
                    let delay = backoff_ms(self.retry_delay_ms, attempt);
                    if delay > 0 {
                        std::thread::sleep(Duration::from_millis(delay));
                    }
                    attempt += 1;
                    token = self.tokens.access_token()?;
                }
                Ok(response) => return Ok(response),
                Err(error) if error.is_retryable() && attempt + 1 < attempts => {
                    let delay = backoff_ms(self.retry_delay_ms, attempt);
                    if delay > 0 {
                        std::thread::sleep(Duration::from_millis(delay));
                    }
                    attempt += 1;
                    token = self.tokens.access_token()?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Plain (unauthenticated) GET used for pre-authenticated download
    /// redirects and pagination links; same timeout/retry policy.
    pub fn get_plain(
        &self,
        url: &str,
        headers: &[(String, String)],
    ) -> Result<HttpResponse, OAuthError> {
        let attempts = self.max_attempts.max(1);
        let mut attempt = 0u32;
        loop {
            let outcome = send_once(url, None, "GET", headers, None, self.timeout_secs);
            match outcome {
                Ok(response) if is_retryable_status(response.status) && attempt + 1 < attempts => {
                    let delay = backoff_ms(self.retry_delay_ms, attempt);
                    if delay > 0 {
                        std::thread::sleep(Duration::from_millis(delay));
                    }
                    attempt += 1;
                }
                Ok(response) => return Ok(response),
                Err(error) if error.is_retryable() && attempt + 1 < attempts => {
                    let delay = backoff_ms(self.retry_delay_ms, attempt);
                    if delay > 0 {
                        std::thread::sleep(Duration::from_millis(delay));
                    }
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Default OAuth endpoints for one consumer provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthEndpoints {
    pub token_url: String,
    pub device_url: Option<String>,
    pub auth_url: Option<String>,
}

/// Supported consumer provider kinds for the OAuth helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthProviderKind {
    Dropbox,
    GoogleDrive,
    OneDrive,
}

impl OAuthProviderKind {
    /// Parse a provider name (`dropbox`, `google-drive`/`gdrive`,
    /// `onedrive`/`graph`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "dropbox" => Some(Self::Dropbox),
            "google-drive" | "google_drive" | "gdrive" | "google" => Some(Self::GoogleDrive),
            "onedrive" | "one-drive" | "one_drive" | "graph" | "microsoft" => Some(Self::OneDrive),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dropbox => "dropbox",
            Self::GoogleDrive => "google-drive",
            Self::OneDrive => "onedrive",
        }
    }

    /// Production OAuth endpoints.
    #[must_use]
    pub fn default_endpoints(self) -> OAuthEndpoints {
        match self {
            Self::Dropbox => OAuthEndpoints {
                token_url: "https://api.dropboxapi.com/oauth2/token".to_string(),
                device_url: None,
                auth_url: Some("https://www.dropbox.com/oauth2/authorize".to_string()),
            },
            Self::GoogleDrive => OAuthEndpoints {
                token_url: "https://oauth2.googleapis.com/token".to_string(),
                device_url: Some("https://oauth2.googleapis.com/device/code".to_string()),
                auth_url: Some("https://accounts.google.com/o/oauth2/v2/auth".to_string()),
            },
            Self::OneDrive => OAuthEndpoints {
                token_url: "https://login.microsoftonline.com/common/oauth2/v2.0/token".to_string(),
                device_url: Some(
                    "https://login.microsoftonline.com/common/oauth2/v2.0/devicecode".to_string(),
                ),
                auth_url: Some(
                    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize".to_string(),
                ),
            },
        }
    }

    /// Default OAuth scope string.
    #[must_use]
    pub fn default_scope(self) -> &'static str {
        match self {
            Self::Dropbox => "",
            Self::GoogleDrive => "https://www.googleapis.com/auth/drive",
            Self::OneDrive => "Files.ReadWrite offline_access",
        }
    }

    /// Whether RFC 8628 device-code authorization is supported.
    #[must_use]
    pub fn supports_device_flow(self) -> bool {
        !matches!(self, Self::Dropbox)
    }

    /// Extra authorization-URL query parameters for the loopback flow.
    #[must_use]
    pub fn loopback_extra_params(self) -> Vec<(String, String)> {
        match self {
            Self::Dropbox => vec![("token_access_type".to_string(), "offline".to_string())],
            Self::GoogleDrive => vec![
                ("access_type".to_string(), "offline".to_string()),
                ("prompt".to_string(), "consent".to_string()),
            ],
            Self::OneDrive => Vec::new(),
        }
    }
}

/// Device authorization response (RFC 8628 section 3.2). `Debug`
/// redacts `device_code`.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_in_secs: u64,
    pub interval_secs: u64,
    pub message: Option<String>,
}

impl fmt::Debug for DeviceAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthorization")
            .field("device_code", &"<redacted>")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &self.verification_uri_complete)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("interval_secs", &self.interval_secs)
            .field("message", &self.message)
            .finish()
    }
}

/// Request a device code pair from `device_url`.
pub fn request_device_authorization(
    device_url: &str,
    client_id: &str,
    scope: &str,
    timeout_secs: u64,
) -> Result<DeviceAuthorization, OAuthError> {
    validate_endpoint_url("OAuth device URL", device_url)?;
    if client_id.trim().is_empty() {
        return Err(OAuthError::Config(
            "OAuth client_id must not be empty".to_string(),
        ));
    }
    let mut params: Vec<(&str, &str)> = vec![("client_id", client_id)];
    if !scope.trim().is_empty() {
        params.push(("scope", scope));
    }
    let response = post_form_retrying(
        device_url,
        &params,
        timeout_secs,
        DEFAULT_MAX_ATTEMPTS,
        DEFAULT_RETRY_DELAY_MS,
    )?;
    if !(200..300).contains(&response.status) {
        return Err(token_status_error(&response));
    }
    let value: serde_json::Value = serde_json::from_slice(&response.body)
        .map_err(|error| OAuthError::Protocol(format!("device authorization JSON: {error}")))?;
    let field = |name: &str| -> Option<String> {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    let device_code = field("device_code")
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            OAuthError::Protocol("device authorization missing device_code".to_string())
        })?;
    let user_code = field("user_code")
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            OAuthError::Protocol("device authorization missing user_code".to_string())
        })?;
    let verification_uri = field("verification_uri")
        .or_else(|| field("verification_url"))
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            OAuthError::Protocol("device authorization missing verification_uri".to_string())
        })?;
    Ok(DeviceAuthorization {
        device_code,
        user_code,
        verification_uri,
        verification_uri_complete: field("verification_uri_complete"),
        expires_in_secs: value
            .get("expires_in")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(DEFAULT_MAX_WAIT_SECS),
        interval_secs: value
            .get("interval")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(5),
        message: field("message"),
    })
}

/// Poll the token endpoint until the user approves, the code expires,
/// or `max_wait_secs` elapses. Handles `authorization_pending` and
/// `slow_down` per RFC 8628.
#[allow(clippy::too_many_arguments)]
pub fn poll_device_token(
    token_url: &str,
    client_id: &str,
    client_secret: Option<&str>,
    device_code: &str,
    interval_secs: u64,
    expires_in_secs: u64,
    max_wait_secs: Option<u64>,
    timeout_secs: u64,
) -> Result<OAuthToken, OAuthError> {
    validate_endpoint_url("OAuth token URL", token_url)?;
    let mut interval = interval_secs;
    let mut total = if expires_in_secs == 0 {
        DEFAULT_MAX_WAIT_SECS
    } else {
        expires_in_secs
    };
    if let Some(limit) = max_wait_secs.filter(|limit| *limit > 0) {
        total = total.min(limit);
    }
    let deadline = Instant::now() + Duration::from_secs(total);
    loop {
        if Instant::now() >= deadline {
            return Err(OAuthError::Expired(
                "device authorization timed out before approval".to_string(),
            ));
        }
        if interval > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let sleep = Duration::from_secs(interval).min(remaining);
            if !sleep.is_zero() {
                std::thread::sleep(sleep);
            }
        }
        let mut params: Vec<(&str, &str)> = vec![
            ("grant_type", DEVICE_CODE_GRANT_TYPE),
            ("device_code", device_code),
            ("client_id", client_id),
        ];
        if let Some(secret) = client_secret {
            params.push(("client_secret", secret));
        }
        let response = post_form_retrying(
            token_url,
            &params,
            timeout_secs,
            DEFAULT_MAX_ATTEMPTS,
            DEFAULT_RETRY_DELAY_MS,
        )?;
        if (200..300).contains(&response.status) {
            return parse_token_response(&response.body, now_ms());
        }
        let (code, description) = json_error_fields(&response.body);
        match code.as_str() {
            "authorization_pending" => {}
            "slow_down" => {
                interval = interval.saturating_add(5);
            }
            "access_denied" => {
                return Err(OAuthError::Credentials(
                    "device authorization was denied".to_string(),
                ))
            }
            "expired_token" => {
                return Err(OAuthError::Expired(
                    "device code expired before approval".to_string(),
                ))
            }
            _ => {
                let message = match description.filter(|text| !text.is_empty()) {
                    Some(description) => format!("{code} ({description})"),
                    None => code,
                };
                return Err(OAuthError::Status {
                    code: response.status,
                    message,
                });
            }
        }
    }
}

/// Run the device-code flow end to end and return the token. `on_prompt`
/// receives the user-facing instructions (never the device code).
#[allow(clippy::too_many_arguments)]
pub fn run_device_code_flow(
    client_id: &str,
    client_secret_ref: Option<&str>,
    scope: &str,
    device_url: &str,
    token_url: &str,
    max_wait_secs: Option<u64>,
    timeout_secs: u64,
    on_prompt: &mut dyn FnMut(&DeviceAuthorization),
) -> Result<OAuthToken, OAuthError> {
    let secret = match client_secret_ref {
        Some(reference) => Some(resolve_secret_ref(reference)?),
        None => None,
    };
    let authorization = request_device_authorization(device_url, client_id, scope, timeout_secs)?;
    on_prompt(&authorization);
    poll_device_token(
        token_url,
        client_id,
        secret.as_deref(),
        &authorization.device_code,
        authorization.interval_secs,
        authorization.expires_in_secs,
        max_wait_secs,
        timeout_secs,
    )
}

/// Options for the authorization-code + PKCE loopback flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopbackOptions {
    pub client_id: String,
    pub client_secret_ref: Option<String>,
    pub scope: String,
    pub auth_url: String,
    pub token_url: String,
    pub extra_auth_params: Vec<(String, String)>,
    pub timeout_secs: u64,
    pub max_attempts: u32,
    pub retry_delay_ms: u64,
}

/// Generate a PKCE verifier/challenge pair (RFC 7636 S256).
pub fn pkce_pair() -> Result<(String, String), OAuthError> {
    let verifier = random_urlsafe(32)?;
    let digest = Sha256::digest(verifier.as_bytes());
    Ok((verifier, base64url_nopad(&digest)))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(value) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(key), percent_decode(value))
        })
        .collect()
}

fn query_value(pairs: &[(String, String)], key: &str) -> Option<String> {
    pairs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.clone())
}

fn join_query(base: &str, pairs: &[(String, String)]) -> String {
    let query = pairs
        .iter()
        .map(|(key, value)| format!("{}={}", url_encode(key), url_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    if base.contains('?') {
        format!("{base}&{query}")
    } else {
        format!("{base}?{query}")
    }
}

fn respond_callback(stream: &mut std::net::TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn read_callback_request(stream: &mut std::net::TcpStream) -> io::Result<String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = [0u8; 16 * 1024];
    let read = stream.read(&mut buf)?;
    let text = String::from_utf8_lossy(&buf[..read]).into_owned();
    Ok(text.lines().next().unwrap_or("").to_string())
}

/// Run authorization-code + PKCE over a loopback redirect. `on_auth_url`
/// receives the authorization URL to open in a browser; the callback
/// listener binds `127.0.0.1:0`.
#[allow(clippy::too_many_lines)]
pub fn run_loopback_flow(
    options: &LoopbackOptions,
    on_auth_url: &mut dyn FnMut(&str),
) -> Result<OAuthToken, OAuthError> {
    validate_endpoint_url("OAuth authorization URL", &options.auth_url)?;
    validate_endpoint_url("OAuth token URL", &options.token_url)?;
    if options.client_id.trim().is_empty() {
        return Err(OAuthError::Config(
            "OAuth client_id must not be empty".to_string(),
        ));
    }
    if options.timeout_secs == 0 {
        return Err(OAuthError::Config(
            "loopback timeout_secs must be at least 1".to_string(),
        ));
    }
    let secret = match &options.client_secret_ref {
        Some(reference) => Some(resolve_secret_ref(reference)?),
        None => None,
    };
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|error| OAuthError::Flow(format!("cannot bind loopback callback: {error}")))?;
    let port = listener
        .local_addr()
        .map_err(|error| OAuthError::Flow(format!("loopback address: {error}")))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let (verifier, challenge) = pkce_pair()?;
    let state = random_urlsafe(16)?;
    let mut auth_params: Vec<(String, String)> = vec![
        ("response_type".to_string(), "code".to_string()),
        ("client_id".to_string(), options.client_id.clone()),
        ("redirect_uri".to_string(), redirect_uri.clone()),
        ("state".to_string(), state.clone()),
        ("code_challenge".to_string(), challenge),
        ("code_challenge_method".to_string(), "S256".to_string()),
    ];
    if !options.scope.trim().is_empty() {
        auth_params.push(("scope".to_string(), options.scope.clone()));
    }
    auth_params.extend(options.extra_auth_params.iter().cloned());
    let auth_url = join_query(&options.auth_url, &auth_params);
    on_auth_url(&auth_url);

    listener
        .set_nonblocking(true)
        .map_err(|error| OAuthError::Flow(format!("loopback listener: {error}")))?;
    let deadline = Instant::now() + Duration::from_secs(options.timeout_secs);
    let code = loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                // Accepted sockets inherit O_NONBLOCK from the listener on
                // macOS; make the callback stream blocking before reading.
                stream
                    .set_nonblocking(false)
                    .map_err(|error| OAuthError::Flow(format!("loopback stream: {error}")))?;
                let request_line = read_callback_request(&mut stream).unwrap_or_default();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let path = target.split('?').next().unwrap_or("");
                if method != "GET" || path != "/callback" {
                    respond_callback(&mut stream, "404 Not Found", "not found");
                    continue;
                }
                let query = target.split_once('?').map_or("", |(_, query)| query);
                let pairs = parse_query(query);
                if query_value(&pairs, "state").as_deref() != Some(state.as_str()) {
                    respond_callback(&mut stream, "400 Bad Request", "state mismatch");
                    return Err(OAuthError::Flow(
                        "OAuth callback state mismatch (possible CSRF)".to_string(),
                    ));
                }
                if let Some(error) = query_value(&pairs, "error") {
                    respond_callback(&mut stream, "400 Bad Request", "authorization failed");
                    let description = query_value(&pairs, "error_description").unwrap_or_default();
                    return Err(OAuthError::Credentials(format!(
                        "authorization failed: {}",
                        truncate_chars(&format!("{error} {description}"), 160)
                    )));
                }
                let Some(value) = query_value(&pairs, "code").filter(|code| !code.is_empty())
                else {
                    respond_callback(&mut stream, "400 Bad Request", "missing code");
                    return Err(OAuthError::Flow(
                        "OAuth callback did not include an authorization code".to_string(),
                    ));
                };
                respond_callback(
                    &mut stream,
                    "200 OK",
                    "Limnium OAuth complete. You may close this window.",
                );
                break value;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(OAuthError::Flow(
                        "timed out waiting for the OAuth loopback callback".to_string(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                return Err(OAuthError::Flow(format!(
                    "loopback callback accept: {error}"
                )))
            }
        }
    };
    let mut params: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", redirect_uri.as_str()),
        ("client_id", options.client_id.as_str()),
        ("code_verifier", verifier.as_str()),
    ];
    if let Some(secret) = secret.as_deref() {
        params.push(("client_secret", secret));
    }
    let response = post_form_retrying(
        &options.token_url,
        &params,
        if options.timeout_secs == 0 {
            DEFAULT_TIMEOUT_SECS
        } else {
            options.timeout_secs
        },
        options.max_attempts,
        options.retry_delay_ms,
    )?;
    if !(200..300).contains(&response.status) {
        return Err(token_status_error(&response));
    }
    parse_token_response(&response.body, now_ms())
}

/// Build a loopback authorization URL for one provider kind with the
/// default extra parameters, overriding endpoints when given.
#[must_use]
pub fn loopback_endpoints(kind: OAuthProviderKind) -> OAuthEndpoints {
    kind.default_endpoints()
}

/// Fetch the user-facing label for `verification_uri_complete` when
/// present; otherwise the plain URI.
#[must_use]
pub fn device_prompt_text(authorization: &DeviceAuthorization) -> String {
    let uri = authorization
        .verification_uri_complete
        .as_deref()
        .unwrap_or(&authorization.verification_uri);
    format!("Open {} and enter code {}", uri, authorization.user_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_ref_only_accepts_file_references() {
        validate_token_ref("file:/tmp/oauth-token.json").expect("file ref");
        let err = validate_token_ref("sl.very-long-raw-access-token").unwrap_err();
        assert!(
            err.to_string().contains("raw tokens"),
            "raw token rejected: {err}"
        );
        let err = validate_token_ref("env:LIMNIUM_OAUTH_TOKEN").unwrap_err();
        assert!(
            err.to_string().contains("file:PATH"),
            "only file refs accepted: {err}"
        );
        let err = validate_token_ref("keychain:limnium/oauth-token").unwrap_err();
        assert!(
            err.to_string().contains("file:PATH"),
            "keychain token refs are rejected: {err}"
        );
        assert!(validate_token_ref("file:").is_err(), "empty path rejected");
    }

    #[test]
    fn source_token_refs_accept_file_and_keychain_only() {
        assert_eq!(
            token_store_ref("file:/tmp/oauth-token.json").expect("file ref"),
            TokenStore::File(PathBuf::from("/tmp/oauth-token.json"))
        );
        assert_eq!(
            token_store_ref("keychain:limnium/oauth-token").expect("keychain ref"),
            TokenStore::Keychain {
                service: "limnium".to_string(),
                account: "oauth-token".to_string(),
            }
        );
        for bad in [
            "ya29.raw-access-token",
            "env:LIMNIUM_TOKEN",
            "keychain:missing-account",
            "file:",
        ] {
            let error = validate_source_token_ref(bad).unwrap_err().to_string();
            assert!(
                error.contains("file:PATH") || error.contains("keychain:"),
                "bad ref {bad} rejected with actionable message: {error}"
            );
            assert!(!error.contains("raw-access-token"), "{error}");
        }
    }

    #[test]
    fn keychain_token_manager_loads_and_refreshes_through_backend() {
        use crate::credentials::MemoryKeychain;

        let backend = Arc::new(MemoryKeychain::with_entry(
            "limnium-source",
            "token",
            r#"{"access_token":"kc-access","refresh_token":"kc-refresh","expires_at_ms":0}"#,
        ));
        let config = OAuthRefreshConfig {
            token_ref: "keychain:limnium-source/token".to_string(),
            token_url: "http://127.0.0.1:9/token".to_string(),
            client_id: "client".to_string(),
            client_secret_ref: None,
            max_attempts: 1,
            retry_delay_ms: 0,
            timeout_secs: 1,
        };
        let manager = TokenManager::new_with_backend(config, backend.clone()).expect("manager");
        assert_eq!(manager.access_token().expect("load"), "kc-access");
        assert!(manager.token_path().is_err(), "not a file reference");
        let debug = format!("{manager:?}");
        assert!(!debug.contains("kc-access"), "{debug}");
        assert!(!debug.contains("kc-refresh"), "{debug}");

        // A missing keychain entry names the reference, never a value.
        let config = OAuthRefreshConfig {
            token_ref: "keychain:limnium-source/missing".to_string(),
            ..manager.config().clone()
        };
        let missing = TokenManager::new_with_backend(config, backend).expect("manager");
        let error = missing.access_token().unwrap_err().to_string();
        assert!(error.contains("keychain:limnium-source/missing"), "{error}");
    }

    #[test]
    fn client_secret_ref_accepts_keychain_with_mock_backend() {
        use crate::credentials::{KeychainBackend as _, MemoryKeychain};

        validate_secret_ref("keychain:limnium/oauth-client").expect("keychain client secret ref");
        let backend = MemoryKeychain::new();
        backend
            .set("limnium", "oauth-client", "KEYCHAIN-CLIENT-SECRET")
            .expect("seed");
        let resolved = resolve_secret_ref_with("keychain:limnium/oauth-client", &backend)
            .expect("resolve keychain client secret");
        assert_eq!(resolved, "KEYCHAIN-CLIENT-SECRET");
        let error = resolve_secret_ref_with("keychain:limnium/missing", &backend)
            .expect_err("missing keychain client secret")
            .to_string();
        assert!(error.contains("keychain:limnium/missing"), "{error}");
        assert!(!error.contains("KEYCHAIN-CLIENT-SECRET"), "{error}");
    }

    #[test]
    fn token_redacts_debug_and_tracks_expiry() {
        let token = OAuthToken {
            access_token: "ACCESS-SECRET".to_string(),
            refresh_token: Some("REFRESH-SECRET".to_string()),
            expires_at_ms: 1_000_000,
            token_type: Some("Bearer".to_string()),
        };
        let debug = format!("{token:?}");
        assert!(!debug.contains("ACCESS-SECRET"), "{debug}");
        assert!(!debug.contains("REFRESH-SECRET"), "{debug}");
        assert!(token.is_expired(940_000), "within skew window");
        assert!(!token.is_expired(0), "not expired");
        let no_expiry = OAuthToken {
            expires_at_ms: 0,
            ..token
        };
        assert!(!no_expiry.is_expired(u64::MAX), "0 means unknown expiry");
    }

    #[test]
    fn token_file_roundtrip_uses_0600_and_aliases_expiry() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-oauth-tokenfile-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("token.json");
        let token = OAuthToken {
            access_token: "a-1".to_string(),
            refresh_token: Some("r-1".to_string()),
            expires_at_ms: 12345,
            token_type: Some("Bearer".to_string()),
        };
        save_token_file(&path, &token).expect("save token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "token file is user-only");
        }
        let back = load_token_file(&path).expect("load token");
        assert_eq!(back, token);
        let alias: OAuthToken =
            serde_json::from_str(r#"{"access_token":"a","refresh_token":"r","expiry":999}"#)
                .expect("expiry alias");
        assert_eq!(alias.expires_at_ms, 999);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pkce_verifier_challenge_matches_s256_vector() {
        // RFC 7636 appendix B verifier / challenge.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = base64url_nopad(&Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn provider_kind_parsing_and_endpoints() {
        assert_eq!(
            OAuthProviderKind::parse("gdrive"),
            Some(OAuthProviderKind::GoogleDrive)
        );
        assert_eq!(
            OAuthProviderKind::parse("Dropbox"),
            Some(OAuthProviderKind::Dropbox)
        );
        assert_eq!(
            OAuthProviderKind::parse("graph"),
            Some(OAuthProviderKind::OneDrive)
        );
        assert_eq!(OAuthProviderKind::parse("sftp"), None);
        assert!(!OAuthProviderKind::Dropbox.supports_device_flow());
        assert!(OAuthProviderKind::GoogleDrive.supports_device_flow());
        let endpoints = OAuthProviderKind::OneDrive.default_endpoints();
        assert!(endpoints.token_url.starts_with("https://"));
        assert!(endpoints.device_url.is_some());
    }

    #[test]
    fn form_and_url_encoding_match_rfc3986() {
        assert_eq!(url_encode("a b/c"), "a%20b%2Fc");
        assert_eq!(
            form_encode(&[("grant_type", "authorization_code"), ("code", "x y")]),
            "grant_type=authorization_code&code=x%20y"
        );
    }
}
