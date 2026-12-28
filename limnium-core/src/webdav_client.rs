//! Opt-in `WebDAV` provider client (#105): NAS / self-hosted targets.
//!
//! Pure Rust over the std TCP HTTP/1.1 client in [`crate::http`]: Basic
//! auth from credential references (environment variable names and/or
//! an INI credentials file), `PUT`, whole and ranged `GET`, `HEAD`,
//! `DELETE`, `PROPFIND` listing (with a `HEAD` fallback story when a
//! server refuses `PROPFIND`), and idempotent `MKCOL` collection
//! bootstrap. Retryable transport/status failures are retried with
//! bounded exponential backoff.
//!
//! Network activity only happens when a transport is explicitly
//! configured and an operation is requested — the default build makes
//! zero network calls.
//!
//! Credentials are never embedded in `providers.json` or logs: the
//! transport stores a [`WebDavCredentialRef`] (credential references —
//! `env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT` — and/or a
//! credentials-file path; bare names in the `*_env` fields remain
//! environment variable names), resolved at call time, and
//! [`WebDavCredentials`] has a redacted `Debug` implementation.
//!
//! TLS: `http://` and `https://` endpoints are both accepted. HTTPS
//! runs in-process over rustls with the pure-Rust `RustCrypto` provider
//! and the OS native trust store (see [`crate::http`]); `http://` remains
//! available for a local proxy/gateway or a private-network endpoint.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::http::{Endpoint, HttpClient, HttpResponse};
use crate::sigv4::uri_encode_path;

/// Default attempt count for retryable failures.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// Default base retry delay in milliseconds.
pub const DEFAULT_RETRY_DELAY_MS: u64 = 200;
/// Default environment variable holding the `WebDAV` user name.
pub const DEFAULT_USERNAME_ENV: &str = "WEBDAV_USERNAME";
/// Default environment variable holding the `WebDAV` password.
pub const DEFAULT_PASSWORD_ENV: &str = "WEBDAV_PASSWORD";

/// Resolved `WebDAV` Basic-auth credentials. `Debug` redacts every
/// secret field.
#[derive(Clone, PartialEq, Eq)]
pub struct WebDavCredentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for WebDavCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavCredentials")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Portable credential reference stored in `providers.json`: variable
/// names/credential references and/or a shared credentials file path —
/// never secret values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebDavCredentialRef {
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) or bare environment variable name
    /// holding the user name (default `WEBDAV_USERNAME`).
    #[serde(default = "default_username_env")]
    pub username_env: String,
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) or bare environment variable name
    /// holding the password (default `WEBDAV_PASSWORD`).
    #[serde(default = "default_password_env")]
    pub password_env: String,
    /// Optional INI credentials file (`[profile]` sections with
    /// `username` / `password` keys).
    #[serde(default)]
    pub credentials_file: Option<PathBuf>,
    /// Profile inside `credentials_file` (default `default`, or
    /// `$WEBDAV_PROFILE`).
    #[serde(default)]
    pub profile: Option<String>,
}

impl Default for WebDavCredentialRef {
    fn default() -> Self {
        Self {
            username_env: default_username_env(),
            password_env: default_password_env(),
            credentials_file: None,
            profile: None,
        }
    }
}

fn default_username_env() -> String {
    DEFAULT_USERNAME_ENV.to_string()
}

fn default_password_env() -> String {
    DEFAULT_PASSWORD_ENV.to_string()
}

impl WebDavCredentialRef {
    /// Resolve credentials from the referenced environment variables, files,
    /// or OS keychain entries, then an optional credentials file. Error
    /// messages name references/variables/paths, never values.
    pub fn resolve(&self) -> Result<WebDavCredentials, WebDavError> {
        self.resolve_with(&crate::credentials::SystemKeychain)
    }

    /// Resolve with an injected keychain backend (tests inject an in-memory
    /// backend so they never touch a real OS keychain).
    pub fn resolve_with(
        &self,
        backend: &dyn crate::credentials::KeychainBackend,
    ) -> Result<WebDavCredentials, WebDavError> {
        if self.username_env.trim().is_empty() || self.password_env.trim().is_empty() {
            return Err(WebDavError::Credentials(
                "credential environment variable names must not be empty".to_string(),
            ));
        }
        let env_user = slot_value(&self.username_env, "username_env", backend)?;
        let env_password = slot_value(&self.password_env, "password_env", backend)?;
        match (env_user, env_password) {
            (Some(username), Some(password)) => {
                return Ok(WebDavCredentials {
                    username: username.expose().to_string(),
                    password: password.expose().to_string(),
                });
            }
            (Some(_), None) => {
                return Err(WebDavError::Credentials(format!(
                    "incomplete WebDAV credentials: {} is set but {} is empty or missing",
                    self.username_env, self.password_env
                )));
            }
            (None, Some(_)) => {
                return Err(WebDavError::Credentials(format!(
                    "incomplete WebDAV credentials: {} is set but {} is empty or missing",
                    self.password_env, self.username_env
                )));
            }
            (None, None) => {}
        }
        if let Some(path) = &self.credentials_file {
            return read_credentials_file(path, self.profile.as_deref());
        }
        Err(WebDavError::Credentials(format!(
            "missing WebDAV credentials: set {} and {} (or configure credentials_file)",
            self.username_env, self.password_env
        )))
    }

    /// True when the reference can resolve in the current environment.
    #[must_use]
    pub fn is_resolvable(&self) -> bool {
        self.resolve().is_ok()
    }
}

fn slot_value(
    value: &str,
    field: &str,
    backend: &dyn crate::credentials::KeychainBackend,
) -> Result<Option<crate::credentials::SecretString>, WebDavError> {
    crate::credentials::resolve_slot_with(
        value,
        backend,
        |name| std::env::var(name).ok(),
        |path| std::fs::read_to_string(path),
    )
    .map_err(|error| WebDavError::Credentials(format!("{field}: {error}")))
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn read_credentials_file(
    path: &Path,
    profile: Option<&str>,
) -> Result<WebDavCredentials, WebDavError> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        WebDavError::Credentials(format!(
            "cannot read WebDAV credentials file {}: {error}",
            path.display()
        ))
    })?;
    let selected = profile
        .map(str::to_string)
        .or_else(|| non_empty_env("WEBDAV_PROFILE"))
        .unwrap_or_else(|| "default".to_string());
    let mut current_section = String::new();
    let mut username: Option<String> = None;
    let mut password: Option<String> = None;
    let mut found_section = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(section) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            current_section = section.trim().to_string();
            if current_section == selected || current_section == format!("profile {selected}") {
                found_section = true;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let in_profile =
            current_section == selected || current_section == format!("profile {selected}");
        if !in_profile {
            continue;
        }
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().trim_matches('"').to_string();
        match key.as_str() {
            "username" | "user" | "webdav_username" => username = Some(value),
            "password" | "webdav_password" => password = Some(value),
            _ => {}
        }
    }
    if !found_section {
        return Err(WebDavError::Credentials(format!(
            "profile `{selected}` not found in WebDAV credentials file {}",
            path.display()
        )));
    }
    match (username, password) {
        (Some(username), Some(password)) if !username.is_empty() && !password.is_empty() => {
            Ok(WebDavCredentials { username, password })
        }
        _ => Err(WebDavError::Credentials(format!(
            "profile `{selected}` in {} lacks username / password",
            path.display()
        ))),
    }
}

/// `WebDAV` endpoint configuration stored in `providers.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebDavTransport {
    /// Endpoint base URL (`http://host[:port][/base]`; TLS terminates in
    /// a proxy/gateway).
    pub endpoint: String,
    /// Key prefix for Limnium objects inside the `WebDAV` collection
    /// (slab names are appended).
    #[serde(default)]
    pub prefix: String,
    /// Credential reference (references / credentials file path).
    #[serde(default)]
    pub credentials: WebDavCredentialRef,
    /// Attempts per request for retryable failures (minimum 1).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    /// Base retry delay in milliseconds (exponential).
    #[serde(default = "default_retry_delay_ms")]
    pub retry_delay_ms: u64,
}

fn default_max_attempts() -> u32 {
    DEFAULT_MAX_ATTEMPTS
}

fn default_retry_delay_ms() -> u64 {
    DEFAULT_RETRY_DELAY_MS
}

impl WebDavTransport {
    /// Build a transport for an explicit endpoint URL with defaults for
    /// prefix, credential references, and retries.
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            prefix: String::new(),
            credentials: WebDavCredentialRef::default(),
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
        }
    }

    /// Full object key (`prefix` + `name`), inserting `/` when needed.
    #[must_use]
    pub fn full_key(&self, name: &str) -> String {
        if self.prefix.is_empty() {
            return name.to_string();
        }
        if self.prefix.ends_with('/') {
            format!("{}{name}", self.prefix)
        } else {
            format!("{}/{name}", self.prefix)
        }
    }

    /// Validate configuration without touching credentials or network.
    pub fn validate(&self) -> Result<(), WebDavError> {
        let endpoint = self.endpoint.trim();
        if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
            return Err(WebDavError::Config(format!(
                "WebDAV endpoint must start with http:// or https://: {endpoint}"
            )));
        }
        Endpoint::parse(endpoint).map_err(|error| WebDavError::Config(error.to_string()))?;
        if !valid_prefix(&self.prefix) {
            return Err(WebDavError::Config(format!(
                "invalid WebDAV key prefix `{}` (no '..' segments, backslashes, or control characters)",
                self.prefix
            )));
        }
        if self.max_attempts == 0 {
            return Err(WebDavError::Config(
                "max_attempts must be at least 1".to_string(),
            ));
        }
        if self.credentials.username_env.trim().is_empty()
            || self.credentials.password_env.trim().is_empty()
        {
            return Err(WebDavError::Config(
                "credential environment variable names must not be empty".to_string(),
            ));
        }
        for (field, value) in [
            ("username_env", &self.credentials.username_env),
            ("password_env", &self.credentials.password_env),
        ] {
            crate::credentials::validate_slot(value)
                .map_err(|error| WebDavError::Config(format!("{field}: {error}")))?;
        }
        Ok(())
    }
}

fn valid_prefix(prefix: &str) -> bool {
    if prefix.starts_with('/') || prefix.contains('\\') || prefix.contains('\0') {
        return false;
    }
    prefix
        .split('/')
        .all(|segment| segment != ".." && !segment.chars().any(char::is_control))
}

fn valid_object_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', ':', '\0'])
}

/// `WebDAV` client errors (never carry credentials or auth headers).
#[derive(Debug)]
pub enum WebDavError {
    /// Configuration invalid (scheme, prefix, ...).
    Config(String),
    /// Credentials missing or unreadable.
    Credentials(String),
    /// Object or collection not found.
    NotFound,
    /// The server refused `PROPFIND` (405/501): use `HEAD` probes.
    ListingUnsupported,
    /// Non-success HTTP status.
    Status { code: u16, message: String },
    /// Transport / connection failure.
    Transport(io::Error),
    /// Malformed response.
    Protocol(String),
}

impl fmt::Display for WebDavError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "WebDAV config: {message}"),
            Self::Credentials(message) => write!(f, "WebDAV credentials: {message}"),
            Self::NotFound => write!(f, "WebDAV resource not found"),
            Self::ListingUnsupported => {
                write!(f, "WebDAV server does not support PROPFIND listing")
            }
            Self::Status { code, message } => write!(f, "WebDAV HTTP {code}: {message}"),
            Self::Transport(error) => write!(f, "WebDAV transport: {error}"),
            Self::Protocol(message) => write!(f, "WebDAV protocol: {message}"),
        }
    }
}

impl std::error::Error for WebDavError {}

impl From<io::Error> for WebDavError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<WebDavError> for crate::error::VaultError {
    fn from(error: WebDavError) -> Self {
        Self::Corrupt(format!("webdav: {error}"))
    }
}

impl From<WebDavError> for limnifs_core::fetch::LocatorError {
    fn from(error: WebDavError) -> Self {
        match error {
            WebDavError::NotFound => Self::NotFound,
            WebDavError::ListingUnsupported => Self::Status {
                code: 405,
                body: "WebDAV server does not support PROPFIND listing".to_string(),
            },
            WebDavError::Status { code, message } => Self::Status {
                code,
                body: message,
            },
            WebDavError::Transport(error) => Self::Io(error),
            other => Self::Io(io::Error::other(other.to_string())),
        }
    }
}

impl WebDavError {
    /// True when this error is a not-found response.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound | Self::Status { code: 404, .. })
    }

    /// True when the server refused `PROPFIND` listing.
    #[must_use]
    pub fn is_listing_unsupported(&self) -> bool {
        matches!(self, Self::ListingUnsupported)
    }

    fn retryable(&self) -> bool {
        match self {
            Self::Transport(error) => !matches!(
                error.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
            ),
            Self::Status { code, .. } => matches!(code, 408 | 429 | 500 | 502 | 503 | 504),
            _ => false,
        }
    }
}

/// One listed `WebDAV` object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebDavObjectInfo {
    /// Object name relative to the transport prefix.
    pub name: String,
    /// Object size in bytes.
    pub size: u64,
}

/// Blocking `WebDAV` client bound to one transport + resolved credentials.
#[derive(Clone)]
pub struct WebDavClient {
    transport: WebDavTransport,
    credentials: WebDavCredentials,
    http: HttpClient,
    /// Endpoint base path with any trailing slash stripped (empty when
    /// the endpoint URL carries no path prefix).
    base_path: String,
}

impl fmt::Debug for WebDavClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavClient")
            .field("endpoint", &self.transport.endpoint)
            .field("prefix", &self.transport.prefix)
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

impl WebDavClient {
    /// Build a client, validating the transport and resolving
    /// credentials (env/config reference only).
    pub fn from_transport(transport: &WebDavTransport) -> Result<Self, WebDavError> {
        transport.validate()?;
        let credentials = transport.credentials.resolve()?;
        let http = HttpClient::new(&transport.endpoint, None)
            .map_err(|error| WebDavError::Config(error.to_string()))?;
        let endpoint = Endpoint::parse(&transport.endpoint)
            .map_err(|error| WebDavError::Config(error.to_string()))?;
        let base_path = endpoint.base_path().trim_end_matches('/').to_string();
        Ok(Self {
            transport: transport.clone(),
            credentials,
            http,
            base_path,
        })
    }

    #[must_use]
    pub fn transport(&self) -> &WebDavTransport {
        &self.transport
    }

    /// Requests issued by this client instance.
    #[must_use]
    pub fn requests(&self) -> u64 {
        self.http.requests()
    }

    /// Response body bytes received by this client instance.
    #[must_use]
    pub fn bytes_in(&self) -> u64 {
        self.http.bytes_in()
    }

    fn auth_header(&self) -> String {
        let raw = format!(
            "{}:{}",
            self.credentials.username, self.credentials.password
        );
        format!("Basic {}", base64_encode(raw.as_bytes()))
    }

    fn object_path(&self, name: &str) -> String {
        let full = self.transport.full_key(name);
        format!("/{}", uri_encode_path(full.trim_start_matches('/')))
    }

    fn full_prefix(&self, extra_prefix: &str) -> String {
        let base = self.transport.full_key("");
        if extra_prefix.is_empty() {
            base
        } else {
            format!("{base}{extra_prefix}")
        }
    }

    fn collection_path(full_prefix: &str) -> String {
        let trimmed = full_prefix.trim_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            format!("/{}/", uri_encode_path(trimmed))
        }
    }

    fn execute_once(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, WebDavError> {
        let mut wire = Vec::with_capacity(headers.len() + 1);
        wire.push(("Authorization".to_string(), self.auth_header()));
        wire.extend_from_slice(headers);
        self.http
            .send(method, path, &wire, body)
            .map_err(|error| match error {
                crate::error::VaultError::Io(io) => WebDavError::Transport(io),
                other => WebDavError::Transport(io::Error::other(other.to_string())),
            })
    }

    fn send_retrying(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, WebDavError> {
        let attempts = self.transport.max_attempts.max(1);
        let mut attempt_index = 0u32;
        loop {
            let outcome = self.execute_once(method, path, headers, body);
            let retry_error = match outcome {
                Ok(response) => {
                    if is_retryable_status(response.status) && attempt_index + 1 < attempts {
                        Some(response_error(&response))
                    } else {
                        return Ok(response);
                    }
                }
                Err(error) if error.retryable() && attempt_index + 1 < attempts => Some(error),
                Err(error) => return Err(error),
            };
            let _ = retry_error;
            let shift = attempt_index.min(10);
            let delay = self.transport.retry_delay_ms.saturating_mul(1u64 << shift);
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            attempt_index += 1;
        }
    }

    /// List objects under the transport prefix plus `extra_prefix` with
    /// a `PROPFIND` (`Depth: 1`) request. A server that refuses
    /// `PROPFIND` returns [`WebDavError::ListingUnsupported`] so callers
    /// can fall back to `HEAD` probes.
    pub fn list_objects(&self, extra_prefix: &str) -> Result<Vec<WebDavObjectInfo>, WebDavError> {
        let full_prefix = self.full_prefix(extra_prefix);
        let collection = Self::collection_path(&full_prefix);
        let headers = vec![
            ("Depth".to_string(), "1".to_string()),
            (
                "Content-Type".to_string(),
                "application/xml; charset=utf-8".to_string(),
            ),
        ];
        let body = b"<?xml version=\"1.0\" encoding=\"utf-8\"?>\
            <D:propfind xmlns:D=\"DAV:\"><D:prop>\
            <D:resourcetype/><D:getcontentlength/>\
            </D:prop></D:propfind>";
        let response = self.send_retrying("PROPFIND", &collection, &headers, Some(body))?;
        match response.status {
            200 | 207 => Ok(parse_multistatus(
                &response.body_text(),
                &self.base_path,
                &full_prefix,
            )),
            404 => Err(WebDavError::NotFound),
            405 | 501 => Err(WebDavError::ListingUnsupported),
            _ => Err(response_error(&response)),
        }
    }

    /// Create the collection for `extra_prefix` (and its parents) with
    /// `MKCOL`. Returns true when at least one collection was newly
    /// created; existing collections (405) count as success and servers
    /// that do not support `MKCOL` (501) return false.
    pub fn ensure_collection(&self, extra_prefix: &str) -> Result<bool, WebDavError> {
        let full_prefix = self.full_prefix(extra_prefix);
        let trimmed = full_prefix.trim_matches('/');
        if trimmed.is_empty() {
            return Ok(false);
        }
        let mut created = false;
        let mut partial = String::new();
        for segment in trimmed.split('/').filter(|segment| !segment.is_empty()) {
            if !partial.is_empty() {
                partial.push('/');
            }
            partial.push_str(segment);
            let path = format!("/{}/", uri_encode_path(&partial));
            let response = self.send_retrying("MKCOL", &path, &[], None)?;
            match response.status {
                201 => created = true,
                200 | 204 | 405 => {}
                501 => return Ok(created),
                _ => return Err(response_error(&response)),
            }
        }
        Ok(created)
    }

    /// `OPTIONS` probe on the endpoint root (used when `PROPFIND` is not
    /// supported).
    pub fn options(&self) -> Result<u16, WebDavError> {
        let response = self.send_retrying("OPTIONS", "/", &[], None)?;
        check_auth_status(&response)?;
        Ok(response.status)
    }

    /// Put an object (whole body).
    pub fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), WebDavError> {
        let headers = vec![(
            "Content-Type".to_string(),
            "application/octet-stream".to_string(),
        )];
        let response = self.send_retrying("PUT", &self.object_path(name), &headers, Some(bytes))?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Fetch a whole object.
    pub fn get_object(&self, name: &str) -> Result<Vec<u8>, WebDavError> {
        let response = self.send_retrying("GET", &self.object_path(name), &[], None)?;
        match response.status {
            200..=299 => Ok(response.body),
            404 => Err(WebDavError::NotFound),
            _ => Err(response_error(&response)),
        }
    }

    /// Fetch `[offset, offset + length)` using a `Range` header.
    pub fn get_object_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, WebDavError> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let Some(end) = offset.checked_add(length - 1) else {
            return Err(WebDavError::Config(format!(
                "range overflow: offset {offset} + length {length}"
            )));
        };
        let headers = vec![("Range".to_string(), format!("bytes={offset}-{end}"))];
        let response = self.send_retrying("GET", &self.object_path(name), &headers, None)?;
        match response.status {
            206 => Ok(response.body),
            200 => {
                let total = response.body.len();
                let start = usize::try_from(offset.min(total as u64)).unwrap_or(total);
                let want = usize::try_from(length).unwrap_or(usize::MAX);
                let stop = start.saturating_add(want).min(total);
                Ok(response.body[start..stop].to_vec())
            }
            416 => Ok(Vec::new()),
            404 => Err(WebDavError::NotFound),
            _ => Err(response_error(&response)),
        }
    }

    /// Object length via `HEAD`, or `None` when absent.
    pub fn head_object(&self, name: &str) -> Result<Option<u64>, WebDavError> {
        let response = self.send_retrying("HEAD", &self.object_path(name), &[], None)?;
        match response.status {
            200..=299 => Ok(Some(
                response
                    .header("content-length")
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(0),
            )),
            404 => Ok(None),
            _ => Err(response_error(&response)),
        }
    }

    /// Delete an object (idempotent: missing is success).
    pub fn delete_object(&self, name: &str) -> Result<(), WebDavError> {
        let response = self.send_retrying("DELETE", &self.object_path(name), &[], None)?;
        if is_success(response.status) || response.status == 404 {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Probe a set of candidate object names with `HEAD` (listing
    /// fallback for servers without `PROPFIND`).
    pub fn probe_objects(&self, names: &[String]) -> Result<Vec<WebDavObjectInfo>, WebDavError> {
        let mut out = Vec::new();
        for name in names {
            if !valid_object_name(name) {
                continue;
            }
            if let Some(size) = self.head_object(name)? {
                out.push(WebDavObjectInfo {
                    name: name.clone(),
                    size,
                });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }
}

fn check_auth_status(response: &HttpResponse) -> Result<(), WebDavError> {
    if matches!(response.status, 401 | 403) {
        return Err(WebDavError::Status {
            code: response.status,
            message: "authentication failed (check the credential reference)".to_string(),
        });
    }
    Ok(())
}

fn is_success(status: u16) -> bool {
    (200..300).contains(&status)
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

fn response_error(response: &HttpResponse) -> WebDavError {
    if matches!(response.status, 401 | 403) {
        return WebDavError::Status {
            code: response.status,
            message: "authentication failed (check the credential reference)".to_string(),
        };
    }
    let body = response.body_text();
    let snippet: String = body.trim().chars().take(200).collect();
    let message = if snippet.is_empty() {
        format!("request failed (HTTP {})", response.status)
    } else {
        snippet
    };
    WebDavError::Status {
        code: response.status,
        message,
    }
}

/// Parse a `PROPFIND` multistatus body into objects under the
/// configured prefix. Collection entries and entries outside the prefix
/// are skipped.
fn parse_multistatus(body: &str, base_path: &str, full_prefix: &str) -> Vec<WebDavObjectInfo> {
    let entries = parse_response_entries(body);
    let mut objects: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for entry in entries {
        if entry.is_collection {
            continue;
        }
        let Some(href) = entry.href else {
            continue;
        };
        let href = href.trim();
        if href.is_empty() {
            continue;
        }
        let Some(name) = href_to_object_name(href, base_path, full_prefix) else {
            continue;
        };
        if !valid_object_name(&name) {
            continue;
        }
        objects.insert(name, entry.size);
    }
    objects
        .into_iter()
        .map(|(name, size)| WebDavObjectInfo { name, size })
        .collect()
}

pub(crate) struct ResponseEntry {
    href: Option<String>,
    size: u64,
    is_collection: bool,
}

/// Minimal namespace-agnostic scanner for `PROPFIND` multistatus XML:
/// one entry per `<response>` element.
#[allow(clippy::too_many_lines)]
pub(crate) fn parse_response_entries(body: &str) -> Vec<ResponseEntry> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Capture {
        None,
        Href,
        Size,
    }
    let mut entries = Vec::new();
    let mut current: Option<ResponseEntry> = None;
    let mut capture = Capture::None;
    let mut buffer = String::new();
    let mut index = 0usize;
    while index < body.len() {
        let Some(open_rel) = body[index..].find('<') else {
            break;
        };
        let open = index + open_rel;
        let text = &body[index..open];
        if capture != Capture::None {
            buffer.push_str(text);
        }
        let Some(close_rel) = body[open..].find('>') else {
            break;
        };
        let close = open + close_rel;
        let tag = body[open + 1..close].trim();
        index = close + 1;
        if tag.is_empty() || tag.starts_with('!') || tag.starts_with('?') {
            continue;
        }
        let closing = tag.starts_with('/');
        let body_tag = tag.trim_start_matches('/');
        let self_closing = body_tag.trim_end().ends_with('/');
        let name_end = body_tag
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(body_tag.len());
        let qname = &body_tag[..name_end];
        let local = qname.rsplit(':').next().unwrap_or(qname);
        if local == "response" {
            if closing {
                if let Some(entry) = current.take() {
                    entries.push(entry);
                }
                capture = Capture::None;
            } else {
                current = Some(ResponseEntry {
                    href: None,
                    size: 0,
                    is_collection: false,
                });
                capture = Capture::None;
            }
            continue;
        }
        let Some(entry) = current.as_mut() else {
            continue;
        };
        match local {
            "collection" => {
                entry.is_collection = true;
                capture = Capture::None;
            }
            "href" => {
                if closing {
                    if capture == Capture::Href {
                        entry.href = Some(xml_unescape(buffer.trim()));
                        buffer.clear();
                        capture = Capture::None;
                    }
                } else if !self_closing {
                    capture = Capture::Href;
                    buffer.clear();
                }
            }
            "getcontentlength" => {
                if closing {
                    if capture == Capture::Size {
                        entry.size = xml_unescape(buffer.trim()).parse::<u64>().unwrap_or(0);
                        buffer.clear();
                        capture = Capture::None;
                    }
                } else if !self_closing {
                    capture = Capture::Size;
                    buffer.clear();
                }
            }
            _ => {}
        }
    }
    // A truncated final response (no closing tag) is ignored rather
    // than fabricating an entry.
    entries
}

fn href_to_object_name(href: &str, base_path: &str, full_prefix: &str) -> Option<String> {
    let without_scheme = if let Some(rest) = href.split_once("://").map(|(_, rest)| rest) {
        match rest.find('/') {
            Some(pos) => &rest[pos..],
            None => "/",
        }
    } else {
        href
    };
    let path_only = without_scheme
        .split(['?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let segments: Vec<String> = path_only
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(percent_decode)
        .collect();
    let mut start = 0usize;
    if path_only.starts_with('/') && !base_path.is_empty() {
        let base_segments: Vec<String> = base_path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(percent_decode)
            .collect();
        if segments.len() >= base_segments.len()
            && segments[..base_segments.len()] == base_segments[..]
        {
            start = base_segments.len();
        }
    }
    let relative = &segments[start..];
    let prefix_segments: Vec<String> = full_prefix
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(str::to_string)
        .collect();
    if relative.len() >= prefix_segments.len()
        && !prefix_segments.is_empty()
        && relative[..prefix_segments.len()] == prefix_segments[..]
    {
        let tail = &relative[prefix_segments.len()..];
        return (tail.len() == 1).then(|| tail[0].clone());
    }
    if prefix_segments.is_empty() {
        return (relative.len() == 1).then(|| relative[0].clone());
    }
    // Relative hrefs from a collection sometimes carry only the child
    // name; accept a single trailing segment when the prefix was
    // already implied by the request URL.
    if !path_only.starts_with('/') && relative.len() == 1 {
        return Some(relative[0].clone());
    }
    None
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

fn xml_unescape(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(b2 & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_endpoints_prefixes_and_schemes() {
        let transport = WebDavTransport::new("http://127.0.0.1:8080/dav");
        transport.validate().expect("valid transport");
        let mut https = transport.clone();
        https.endpoint = "https://dav.example.com".to_string();
        https.validate().expect("https endpoint accepted");
        let mut bad_scheme = transport.clone();
        bad_scheme.endpoint = "ftp://dav.example.com".to_string();
        let err = bad_scheme.validate().unwrap_err().to_string();
        assert!(err.contains("http:// or https://"), "{err}");
        let mut bad = transport.clone();
        bad.prefix = "../escape/".to_string();
        assert!(bad.validate().is_err());
        let mut bad_attempts = transport;
        bad_attempts.max_attempts = 0;
        assert!(bad_attempts.validate().is_err());
    }

    #[test]
    fn credential_ref_resolves_env_and_file_without_exposing_secrets() {
        let reference = WebDavCredentialRef {
            username_env: "LIMNIUM_TEST_DAV_MISSING_USER".to_string(),
            password_env: "LIMNIUM_TEST_DAV_MISSING_PASSWORD".to_string(),
            credentials_file: None,
            profile: None,
        };
        let err = reference.resolve().unwrap_err().to_string();
        assert!(err.contains("LIMNIUM_TEST_DAV_MISSING_USER"), "{err}");

        let dir = std::env::temp_dir().join(format!("limnium-dav-creds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("credentials");
        std::fs::write(
            &file,
            "[default]\nusername = defaultuser\npassword = defaultpass\n\n\
             [backup]\nusername = TESTUSER\npassword = TOPSECRET\n",
        )
        .expect("write credentials");
        let reference = WebDavCredentialRef {
            username_env: "LIMNIUM_TEST_DAV_MISSING_USER".to_string(),
            password_env: "LIMNIUM_TEST_DAV_MISSING_PASSWORD".to_string(),
            credentials_file: Some(file.clone()),
            profile: Some("backup".to_string()),
        };
        let resolved = reference.resolve().expect("resolve file");
        assert_eq!(resolved.username, "TESTUSER");
        assert_eq!(resolved.password, "TOPSECRET");
        let debug = format!("{resolved:?}");
        assert!(!debug.contains("TOPSECRET"), "{debug}");
        assert!(!debug.contains("TESTUSER"), "{debug}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn credential_ref_accepts_keychain_references_with_mock_backend() {
        use crate::credentials::{KeychainBackend as _, MemoryKeychain};

        let backend = MemoryKeychain::new();
        backend
            .set("limnium-dav-test", "user", "KEYCHAINUSER")
            .expect("seed user");
        backend
            .set("limnium-dav-test", "password", "KEYCHAINSECRET")
            .expect("seed password");
        let reference = WebDavCredentialRef {
            username_env: "keychain:limnium-dav-test/user".to_string(),
            password_env: "keychain:limnium-dav-test/password".to_string(),
            credentials_file: None,
            profile: None,
        };
        let resolved = reference.resolve_with(&backend).expect("resolve keychain");
        assert_eq!(resolved.username, "KEYCHAINUSER");
        assert_eq!(resolved.password, "KEYCHAINSECRET");
        let debug = format!("{resolved:?}");
        assert!(!debug.contains("KEYCHAINSECRET"), "{debug}");

        let missing = WebDavCredentialRef {
            username_env: "keychain:limnium-dav-test/user".to_string(),
            password_env: "keychain:limnium-dav-test/missing".to_string(),
            credentials_file: None,
            profile: None,
        };
        let error = missing
            .resolve_with(&backend)
            .expect_err("missing keychain entry")
            .to_string();
        assert!(
            error.contains("keychain:limnium-dav-test/missing"),
            "{error}"
        );

        let mut transport = WebDavTransport::new("http://127.0.0.1:8080/dav");
        transport.credentials = reference;
        transport.validate().expect("keychain refs validate");
        transport.credentials.password_env = "raw secret with space".to_string();
        let error = transport
            .validate()
            .expect_err("raw secret refused")
            .to_string();
        assert!(error.contains("password_env"), "{error}");
        assert!(!error.contains("raw secret"), "{error}");
    }

    #[test]
    fn multistatus_parsing_filters_collections_and_strips_prefix() {
        let body = "<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\">\
            <D:response><D:href>/dav/slabs/</D:href><D:propstat><D:prop>\
            <D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat></D:response>\
            <D:response><D:href>/dav/slabs/slab-0.bin</D:href><D:propstat><D:prop>\
            <D:resourcetype/><D:getcontentlength>12</D:getcontentlength></D:prop></D:propstat></D:response>\
            <D:response><D:href>/dav/slabs/slab%201.bin</D:href><D:propstat><D:prop>\
            <D:getcontentlength>34</D:getcontentlength></D:prop></D:propstat></D:response>\
            </D:multistatus>";
        let parsed = parse_multistatus(body, "/dav", "slabs/");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "slab 1.bin");
        assert_eq!(parsed[0].size, 34);
        assert_eq!(parsed[1].name, "slab-0.bin");
        assert_eq!(parsed[1].size, 12);
    }

    #[test]
    fn base64_basic_auth_matches_rfc_vector() {
        assert_eq!(
            base64_encode(b"Aladdin:open sesame"),
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
    }
}
