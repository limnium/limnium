//! Dropbox provider backend (#105).
//!
//! Pure Rust over [`crate::http`] + [`crate::oauth`]: list (`list_folder`
//! pagination), whole/ranged download (`files/download` with `Range`),
//! metadata (`get_metadata`), delete (`delete_v2`), and upload
//! (`files/upload`, or an upload session above the configured
//! threshold). Credentials are a `file:PATH` token reference plus an
//! OAuth client id / optional client-secret reference (`env:VAR`,
//! `file:PATH`, or `keychain:SERVICE/ACCOUNT`); raw tokens never enter
//! `providers.json`.

use std::collections::BTreeMap;
use std::fmt;
use std::io;

use serde::{Deserialize, Serialize};

use crate::http::HttpResponse;
use crate::oauth::{self, AuthorizedHttp, OAuthError, OAuthRefreshConfig, TokenManager};

/// Default Dropbox API base URL.
pub const DEFAULT_API_BASE: &str = "https://api.dropboxapi.com";
/// Default Dropbox content upload/download base URL.
pub const DEFAULT_CONTENT_BASE: &str = "https://content.dropboxapi.com";
/// Default Dropbox token endpoint.
pub const DEFAULT_TOKEN_URL: &str = "https://api.dropboxapi.com/oauth2/token";
/// Default attempt count for retryable failures.
pub const DEFAULT_MAX_ATTEMPTS: u32 = oauth::DEFAULT_MAX_ATTEMPTS;
/// Default retry delay in milliseconds.
pub const DEFAULT_RETRY_DELAY_MS: u64 = oauth::DEFAULT_RETRY_DELAY_MS;
/// Default request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = oauth::DEFAULT_TIMEOUT_SECS;
/// Dropbox simple upload limit (150 MiB); objects above this always use
/// an upload session.
pub const SIMPLE_UPLOAD_LIMIT: u64 = 150 * 1024 * 1024;
/// Default threshold at which `put_object` switches to an upload
/// session (the Dropbox simple upload limit).
pub const DEFAULT_UPLOAD_SESSION_THRESHOLD: u64 = SIMPLE_UPLOAD_LIMIT;
/// Chunk size for upload sessions (Dropbox requires multiples of 4 MiB
/// except for the final chunk).
pub const UPLOAD_SESSION_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// Dropbox endpoint configuration stored in `providers.json`. Unknown
/// fields are rejected so raw tokens cannot be smuggled into the config.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DropboxTransport {
    /// Token reference (`file:PATH` JSON token file) — never a raw token.
    #[serde(default)]
    pub token_ref: String,
    /// OAuth client id used for refresh-token exchange.
    #[serde(default)]
    pub client_id: String,
    /// Client-secret reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`), optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_ref: Option<String>,
    /// Folder prefix inside Dropbox (e.g. `limnium/slabs/`).
    #[serde(default)]
    pub prefix: String,
    /// API base URL override (production default is HTTPS).
    #[serde(default = "default_api_base")]
    pub api_base: String,
    /// Content base URL override (production default is HTTPS).
    #[serde(default = "default_content_base")]
    pub content_base: String,
    /// OAuth token endpoint override.
    #[serde(default = "default_token_url")]
    pub token_url: String,
    /// Attempts per request for retryable failures (minimum 1).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    /// Base retry delay in milliseconds (exponential).
    #[serde(default = "default_retry_delay_ms")]
    pub retry_delay_ms: u64,
    /// Per-request timeout in seconds.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Upload-session threshold in bytes (default 150 MiB).
    #[serde(default = "default_upload_session_threshold")]
    pub upload_session_threshold: u64,
}

fn default_api_base() -> String {
    DEFAULT_API_BASE.to_string()
}

fn default_content_base() -> String {
    DEFAULT_CONTENT_BASE.to_string()
}

fn default_token_url() -> String {
    DEFAULT_TOKEN_URL.to_string()
}

fn default_max_attempts() -> u32 {
    DEFAULT_MAX_ATTEMPTS
}

fn default_retry_delay_ms() -> u64 {
    DEFAULT_RETRY_DELAY_MS
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_upload_session_threshold() -> u64 {
    DEFAULT_UPLOAD_SESSION_THRESHOLD
}

impl DropboxTransport {
    /// Build a transport for `token_ref` + `client_id` with production
    /// defaults for the rest.
    #[must_use]
    pub fn new(token_ref: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            token_ref: token_ref.into(),
            client_id: client_id.into(),
            client_secret_ref: None,
            prefix: String::new(),
            api_base: DEFAULT_API_BASE.to_string(),
            content_base: DEFAULT_CONTENT_BASE.to_string(),
            token_url: DEFAULT_TOKEN_URL.to_string(),
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            upload_session_threshold: DEFAULT_UPLOAD_SESSION_THRESHOLD,
        }
    }

    /// Validate configuration without touching credentials or network.
    pub fn validate(&self) -> Result<(), DropboxError> {
        self.refresh_config()
            .validate()
            .map_err(DropboxError::from)?;
        oauth::validate_endpoint_url("Dropbox API base", &self.api_base)
            .map_err(DropboxError::from)?;
        oauth::validate_endpoint_url("Dropbox content base", &self.content_base)
            .map_err(DropboxError::from)?;
        if !oauth::valid_key_prefix(&self.prefix) {
            return Err(DropboxError::Config(format!(
                "invalid Dropbox key prefix `{}` (no leading '/', no '..' segments, \
                 backslashes, or control characters)",
                self.prefix
            )));
        }
        if self.upload_session_threshold == 0 {
            return Err(DropboxError::Config(
                "upload_session_threshold must be at least 1".to_string(),
            ));
        }
        Ok(())
    }

    fn refresh_config(&self) -> OAuthRefreshConfig {
        OAuthRefreshConfig {
            token_ref: self.token_ref.clone(),
            token_url: self.token_url.clone(),
            client_id: self.client_id.clone(),
            client_secret_ref: self.client_secret_ref.clone(),
            max_attempts: self.max_attempts,
            retry_delay_ms: self.retry_delay_ms,
            timeout_secs: self.timeout_secs,
        }
    }

    /// Object path relative to the Dropbox root: `/prefix/name`.
    #[must_use]
    pub fn full_path(&self, name: &str) -> String {
        let prefix = self.prefix.trim_matches('/');
        if prefix.is_empty() {
            format!("/{name}")
        } else {
            format!("/{prefix}/{name}")
        }
    }

    fn folder_path(&self) -> String {
        let prefix = self.prefix.trim_matches('/');
        if prefix.is_empty() {
            String::new()
        } else {
            format!("/{prefix}")
        }
    }
}

/// Dropbox client errors (never carry tokens or auth headers).
#[derive(Debug)]
pub enum DropboxError {
    /// Invalid transport configuration.
    Config(String),
    /// Missing or unreadable credentials / token file.
    Credentials(String),
    /// Object or folder not found.
    NotFound,
    /// Non-success HTTP status.
    Status { code: u16, message: String },
    /// Transport / connection failure.
    Transport(io::Error),
    /// Malformed response.
    Protocol(String),
    /// Other OAuth flow/refresh failure.
    OAuth(OAuthError),
}

impl fmt::Display for DropboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "Dropbox config: {message}"),
            Self::Credentials(message) => write!(f, "Dropbox credentials: {message}"),
            Self::NotFound => write!(f, "Dropbox object not found"),
            Self::Status { code, message } => write!(f, "Dropbox HTTP {code}: {message}"),
            Self::Transport(error) => write!(f, "Dropbox transport: {error}"),
            Self::Protocol(message) => write!(f, "Dropbox protocol: {message}"),
            Self::OAuth(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for DropboxError {}

impl From<OAuthError> for DropboxError {
    fn from(error: OAuthError) -> Self {
        match error {
            OAuthError::Config(message) => Self::Config(message),
            OAuthError::Credentials(message)
            | OAuthError::TokenFile(message)
            | OAuthError::Expired(message) => Self::Credentials(message),
            OAuthError::Transport(io) => Self::Transport(io),
            OAuthError::Status { code, message } => Self::Status { code, message },
            OAuthError::Protocol(message) => Self::Protocol(message),
            other => Self::OAuth(other),
        }
    }
}

impl From<std::io::Error> for DropboxError {
    fn from(error: std::io::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<DropboxError> for crate::error::VaultError {
    fn from(error: DropboxError) -> Self {
        Self::Corrupt(format!("dropbox: {error}"))
    }
}

impl From<DropboxError> for limnifs_core::fetch::LocatorError {
    fn from(error: DropboxError) -> Self {
        match error {
            DropboxError::NotFound => Self::NotFound,
            DropboxError::Status { code, message } => Self::Status {
                code,
                body: message,
            },
            DropboxError::Transport(error) => Self::Io(error),
            other => Self::Io(io::Error::other(other.to_string())),
        }
    }
}

impl DropboxError {
    /// True when this error is a not-found response.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound)
    }
}

/// One listed Dropbox object (name relative to the configured prefix).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropboxObjectInfo {
    /// Object name relative to the transport prefix.
    pub name: String,
    /// Object size in bytes.
    pub size: u64,
}

fn truncate(text: &str, max: usize) -> String {
    let mut out: String = text.trim().chars().take(max).collect();
    if text.trim().chars().count() > max {
        out.push('…');
    }
    out
}

fn response_error(response: &HttpResponse) -> DropboxError {
    if response.status == 404 {
        return DropboxError::NotFound;
    }
    let body = String::from_utf8_lossy(&response.body);
    let message = serde_json::from_slice::<serde_json::Value>(&response.body)
        .ok()
        .and_then(|value| {
            value
                .get("error_summary")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    value
                        .get("error")
                        .and_then(|error| error.get(".tag"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                })
        })
        .unwrap_or_else(|| truncate(&body, 200));
    DropboxError::Status {
        code: response.status,
        message: truncate(&message, 200),
    }
}

fn is_not_found(response: &HttpResponse) -> bool {
    if response.status == 404 {
        return true;
    }
    response.status == 409 && String::from_utf8_lossy(&response.body).contains("not_found")
}

fn json_header(value: &serde_json::Value) -> Result<String, DropboxError> {
    serde_json::to_string(value)
        .map_err(|error| DropboxError::Protocol(format!("Dropbox API arg JSON: {error}")))
}

/// Blocking Dropbox client bound to one transport + token manager.
#[derive(Clone)]
pub struct DropboxClient {
    transport: DropboxTransport,
    http: AuthorizedHttp,
}

impl fmt::Debug for DropboxClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DropboxClient")
            .field("api_base", &self.transport.api_base)
            .field("content_base", &self.transport.content_base)
            .field("prefix", &self.transport.prefix)
            .finish_non_exhaustive()
    }
}

impl DropboxClient {
    /// Build a client, validating configuration (token/secret references
    /// are resolved lazily at call time).
    pub fn from_transport(transport: &DropboxTransport) -> Result<Self, DropboxError> {
        transport.validate()?;
        let tokens = TokenManager::new(transport.refresh_config()).map_err(DropboxError::from)?;
        let http = AuthorizedHttp::new(
            tokens,
            transport.max_attempts,
            transport.retry_delay_ms,
            transport.timeout_secs,
        )
        .map_err(DropboxError::from)?;
        Ok(Self {
            transport: transport.clone(),
            http,
        })
    }

    #[must_use]
    pub fn transport(&self) -> &DropboxTransport {
        &self.transport
    }

    fn api_url(&self, path: &str) -> String {
        format!("{}{path}", self.transport.api_base.trim_end_matches('/'))
    }

    fn content_url(&self, path: &str) -> String {
        format!(
            "{}{path}",
            self.transport.content_base.trim_end_matches('/')
        )
    }

    /// List objects under the configured prefix (direct children of the
    /// prefix folder). `extra_prefix` filters returned names by prefix.
    pub fn list_objects(&self, extra_prefix: &str) -> Result<Vec<DropboxObjectInfo>, DropboxError> {
        let folder = self.transport.folder_path();
        let body = serde_json::json!({
            "path": folder,
            "recursive": false,
            "include_deleted": false,
            "limit": 2000,
        });
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let mut response = self.http.request(
            "POST",
            &self.api_url("/2/files/list_folder"),
            &headers,
            Some(body.to_string().as_bytes()),
        )?;
        let mut objects: BTreeMap<String, u64> = BTreeMap::new();
        let mut pages = 0usize;
        loop {
            if pages > 10_000 {
                return Err(DropboxError::Protocol(
                    "Dropbox list_folder pagination did not terminate".to_string(),
                ));
            }
            pages += 1;
            if !(200..300).contains(&response.status) {
                if is_not_found(&response) {
                    return Err(DropboxError::NotFound);
                }
                return Err(response_error(&response));
            }
            let value: serde_json::Value = serde_json::from_slice(&response.body)
                .map_err(|error| DropboxError::Protocol(format!("list_folder JSON: {error}")))?;
            if let Some(entries) = value.get("entries").and_then(serde_json::Value::as_array) {
                for entry in entries {
                    if entry.get(".tag").and_then(serde_json::Value::as_str) == Some("folder") {
                        continue;
                    }
                    let Some(name) = entry.get("name").and_then(serde_json::Value::as_str) else {
                        continue;
                    };
                    if !oauth::valid_object_name(name)
                        || (!extra_prefix.is_empty() && !name.starts_with(extra_prefix))
                    {
                        continue;
                    }
                    let size = entry
                        .get("size")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    objects.insert(name.to_string(), size);
                }
            }
            let has_more = value
                .get("has_more")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if !has_more {
                break;
            }
            let cursor = value
                .get("cursor")
                .and_then(serde_json::Value::as_str)
                .filter(|cursor| !cursor.is_empty())
                .ok_or_else(|| {
                    DropboxError::Protocol("list_folder has_more without cursor".to_string())
                })?;
            let continue_body = serde_json::json!({"cursor": cursor});
            response = self.http.request(
                "POST",
                &self.api_url("/2/files/list_folder/continue"),
                &headers,
                Some(continue_body.to_string().as_bytes()),
            )?;
        }
        Ok(objects
            .into_iter()
            .map(|(name, size)| DropboxObjectInfo { name, size })
            .collect())
    }

    fn download(&self, name: &str, range: Option<(u64, u64)>) -> Result<Vec<u8>, DropboxError> {
        if !oauth::valid_object_name(name) {
            return Err(DropboxError::Config(format!(
                "invalid Dropbox object name `{name}`"
            )));
        }
        let arg = json_header(&serde_json::json!({
            "path": self.transport.full_path(name),
        }))?;
        let mut headers = vec![("Dropbox-API-Arg".to_string(), arg)];
        if let Some((offset, length)) = range {
            if length == 0 {
                return Ok(Vec::new());
            }
            let Some(end) = offset.checked_add(length - 1) else {
                return Err(DropboxError::Config(format!(
                    "range overflow: offset {offset} + length {length}"
                )));
            };
            headers.push(("Range".to_string(), format!("bytes={offset}-{end}")));
        }
        let response = self.http.request(
            "POST",
            &self.content_url("/2/files/download"),
            &headers,
            Some(&[]),
        )?;
        if is_not_found(&response) {
            return Err(DropboxError::NotFound);
        }
        match (response.status, range) {
            (200, None) | (206, Some(_)) => Ok(response.body),
            (200, Some((offset, length))) => {
                let total = response.body.len();
                let start = usize::try_from(offset.min(total as u64)).unwrap_or(total);
                let want = usize::try_from(length).unwrap_or(usize::MAX);
                let stop = start.saturating_add(want).min(total);
                Ok(response.body[start..stop].to_vec())
            }
            (416, Some(_)) => Ok(Vec::new()),
            _ => Err(response_error(&response)),
        }
    }

    /// Fetch a whole object.
    pub fn get_object(&self, name: &str) -> Result<Vec<u8>, DropboxError> {
        self.download(name, None)
    }

    /// Fetch `[offset, offset + length)` with a `Range` header.
    pub fn get_object_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, DropboxError> {
        self.download(name, Some((offset, length)))
    }

    /// Object length via `get_metadata`, or `None` when absent.
    pub fn head_object(&self, name: &str) -> Result<Option<u64>, DropboxError> {
        if !oauth::valid_object_name(name) {
            return Err(DropboxError::Config(format!(
                "invalid Dropbox object name `{name}`"
            )));
        }
        let body = serde_json::json!({"path": self.transport.full_path(name)});
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let response = self.http.request(
            "POST",
            &self.api_url("/2/files/get_metadata"),
            &headers,
            Some(body.to_string().as_bytes()),
        )?;
        if is_not_found(&response) {
            return Ok(None);
        }
        if !(200..300).contains(&response.status) {
            return Err(response_error(&response));
        }
        let value: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|error| DropboxError::Protocol(format!("get_metadata JSON: {error}")))?;
        Ok(Some(
            value
                .get("size")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
        ))
    }

    /// Delete an object (idempotent: missing is success).
    pub fn delete_object(&self, name: &str) -> Result<(), DropboxError> {
        if !oauth::valid_object_name(name) {
            return Err(DropboxError::Config(format!(
                "invalid Dropbox object name `{name}`"
            )));
        }
        let body = serde_json::json!({"path": self.transport.full_path(name)});
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let response = self.http.request(
            "POST",
            &self.api_url("/2/files/delete_v2"),
            &headers,
            Some(body.to_string().as_bytes()),
        )?;
        if (200..300).contains(&response.status) || is_not_found(&response) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Create the configured prefix folder (and parents) when missing.
    /// Returns true when at least one folder was created.
    pub fn ensure_folder(&self) -> Result<bool, DropboxError> {
        let folder = self.transport.folder_path();
        let trimmed = folder.trim_matches('/');
        if trimmed.is_empty() {
            return Ok(false);
        }
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let mut created = false;
        let mut partial = String::new();
        for segment in trimmed.split('/').filter(|segment| !segment.is_empty()) {
            if !partial.is_empty() {
                partial.push('/');
            }
            partial.push_str(segment);
            let body = serde_json::json!({"path": format!("/{partial}"), "autorename": false});
            let response = self.http.request(
                "POST",
                &self.api_url("/2/files/create_folder_v2"),
                &headers,
                Some(body.to_string().as_bytes()),
            )?;
            match response.status {
                200..=299 => created = true,
                409 => {}
                _ => return Err(response_error(&response)),
            }
        }
        Ok(created)
    }

    /// Put an object. Uses `files/upload` below the upload-session
    /// threshold and an upload session (`start` / `append_v2` /
    /// `finish`) above it.
    pub fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), DropboxError> {
        if !oauth::valid_object_name(name) {
            return Err(DropboxError::Config(format!(
                "invalid Dropbox object name `{name}`"
            )));
        }
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size <= SIMPLE_UPLOAD_LIMIT && size < self.transport.upload_session_threshold {
            return self.simple_upload(name, bytes);
        }
        self.session_upload(name, bytes)
    }

    fn simple_upload(&self, name: &str, bytes: &[u8]) -> Result<(), DropboxError> {
        let arg = json_header(&serde_json::json!({
            "path": self.transport.full_path(name),
            "mode": "overwrite",
            "autorename": false,
            "mute": true,
        }))?;
        let headers = vec![
            ("Dropbox-API-Arg".to_string(), arg),
            (
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
        ];
        let response = self.http.request(
            "POST",
            &self.content_url("/2/files/upload"),
            &headers,
            Some(bytes),
        )?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else if is_not_found(&response) {
            Err(DropboxError::NotFound)
        } else {
            Err(response_error(&response))
        }
    }

    fn session_upload(&self, name: &str, bytes: &[u8]) -> Result<(), DropboxError> {
        let content_type = (
            "Content-Type".to_string(),
            "application/octet-stream".to_string(),
        );
        let start_arg = json_header(&serde_json::json!({"close": false}))?;
        let chunks: Vec<&[u8]> = if bytes.is_empty() {
            Vec::new()
        } else {
            bytes.chunks(UPLOAD_SESSION_CHUNK_BYTES).collect()
        };
        let (first_body, rest): (&[u8], &[&[u8]]) = match chunks.split_first() {
            Some((first, rest)) if !rest.is_empty() => (first, rest),
            _ => (&[], chunks.as_slice()),
        };
        let headers = vec![
            ("Dropbox-API-Arg".to_string(), start_arg),
            content_type.clone(),
        ];
        let response = self.http.request(
            "POST",
            &self.content_url("/2/files/upload_session/start"),
            &headers,
            Some(first_body),
        )?;
        if !(200..300).contains(&response.status) {
            return Err(response_error(&response));
        }
        let value: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|error| DropboxError::Protocol(format!("upload_session start: {error}")))?;
        let session_id = value
            .get("session_id")
            .and_then(serde_json::Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                DropboxError::Protocol("upload_session start missing session_id".to_string())
            })?
            .to_string();
        let mut offset = u64::try_from(first_body.len()).unwrap_or(u64::MAX);

        // Intermediate chunks via append_v2; the final chunk is sent by
        // finish together with the commit metadata.
        if rest.len() > 1 {
            for chunk in &rest[..rest.len() - 1] {
                let arg = json_header(&serde_json::json!({
                    "cursor": {"session_id": session_id, "offset": offset},
                    "close": false,
                }))?;
                let headers = vec![("Dropbox-API-Arg".to_string(), arg), content_type.clone()];
                let response = self.http.request(
                    "POST",
                    &self.content_url("/2/files/upload_session/append_v2"),
                    &headers,
                    Some(chunk),
                )?;
                if !(200..300).contains(&response.status) {
                    return Err(response_error(&response));
                }
                offset = offset.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            }
        }
        let last_body = rest.last().copied().unwrap_or(&[]);
        let finish_arg = json_header(&serde_json::json!({
            "cursor": {"session_id": session_id, "offset": offset},
            "commit": {
                "path": self.transport.full_path(name),
                "mode": "overwrite",
                "autorename": false,
                "mute": true,
            },
        }))?;
        let headers = vec![("Dropbox-API-Arg".to_string(), finish_arg), content_type];
        let response = self.http.request(
            "POST",
            &self.content_url("/2/files/upload_session/finish"),
            &headers,
            Some(last_body),
        )?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_dropbox_configuration_and_rejects_raw_tokens() {
        let transport = DropboxTransport::new("file:/tmp/dropbox-token.json", "client-1");
        transport.validate().expect("valid transport");
        let mut raw = transport.clone();
        raw.token_ref = "sl.raw-secret-token".to_string();
        let err = raw.validate().unwrap_err().to_string();
        assert!(err.contains("file:PATH"), "{err}");
        let mut bad_prefix = transport.clone();
        bad_prefix.prefix = "../escape/".to_string();
        assert!(bad_prefix.validate().is_err(), "bad prefix refused");
        let mut bad_secret = transport;
        bad_secret.client_secret_ref = Some("not-a-reference".to_string());
        assert!(bad_secret.validate().is_err(), "raw secret refused");
    }

    #[test]
    fn full_path_joins_prefix() {
        let mut transport = DropboxTransport::new("file:/tmp/t", "c");
        assert_eq!(transport.full_path("slab-0.bin"), "/slab-0.bin");
        transport.prefix = "limnium/slabs/".to_string();
        assert_eq!(
            transport.full_path("slab-0.bin"),
            "/limnium/slabs/slab-0.bin"
        );
    }

    #[test]
    fn raw_access_token_field_is_rejected_by_serde() {
        let result: Result<DropboxTransport, _> = serde_json::from_str(
            r#"{"token_ref":"file:/tmp/t","access_token":"secret","client_id":"c"}"#,
        );
        assert!(result.is_err(), "raw access_token field refused");
    }
}
