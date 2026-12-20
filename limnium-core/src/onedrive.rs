//! `OneDrive` / Microsoft Graph provider backend (#105).
//!
//! Pure Rust over [`crate::http`] + [`crate::oauth`]: path-addressed
//! item operations under `/me/drive/root:/{prefix}/…`, paginated
//! `children` listing, item metadata (`HEAD`-style `size`), whole/ranged
//! `:/content` downloads (following one pre-authenticated `302`), delete,
//! folder bootstrap (`ensure_folder`), and simple content uploads (up to
//! Graph's 250 MiB simple upload limit). Credentials are a `file:PATH`
//! token reference plus an OAuth client id / optional client-secret
//! reference (`env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT`).

use std::collections::BTreeMap;
use std::fmt;
use std::io;

use serde::{Deserialize, Serialize};

use crate::http::HttpResponse;
use crate::oauth::{self, AuthorizedHttp, OAuthError, OAuthRefreshConfig, TokenManager};

/// Default Microsoft Graph base URL.
pub const DEFAULT_GRAPH_BASE: &str = "https://graph.microsoft.com/v1.0";
/// Default Microsoft identity token endpoint (consumer/common tenant).
pub const DEFAULT_TOKEN_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
/// Default attempt count for retryable failures.
pub const DEFAULT_MAX_ATTEMPTS: u32 = oauth::DEFAULT_MAX_ATTEMPTS;
/// Default retry delay in milliseconds.
pub const DEFAULT_RETRY_DELAY_MS: u64 = oauth::DEFAULT_RETRY_DELAY_MS;
/// Default request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = oauth::DEFAULT_TIMEOUT_SECS;
/// Graph simple upload limit (250 MiB).
pub const SIMPLE_UPLOAD_LIMIT: u64 = 250 * 1024 * 1024;

/// `OneDrive` endpoint configuration stored in `providers.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneDriveTransport {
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
    /// Folder path prefix inside the drive (e.g. `limnium/slabs/`).
    #[serde(default)]
    pub prefix: String,
    /// Graph API base URL override (production default is HTTPS).
    #[serde(default = "default_graph_base")]
    pub graph_base: String,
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
}

fn default_graph_base() -> String {
    DEFAULT_GRAPH_BASE.to_string()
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

impl OneDriveTransport {
    /// Build a transport for `token_ref` + `client_id` with production
    /// defaults for the rest.
    #[must_use]
    pub fn new(token_ref: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            token_ref: token_ref.into(),
            client_id: client_id.into(),
            client_secret_ref: None,
            prefix: String::new(),
            graph_base: DEFAULT_GRAPH_BASE.to_string(),
            token_url: DEFAULT_TOKEN_URL.to_string(),
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }

    /// Validate configuration without touching credentials or network.
    pub fn validate(&self) -> Result<(), OneDriveError> {
        self.refresh_config()
            .validate()
            .map_err(OneDriveError::from)?;
        oauth::validate_endpoint_url("OneDrive Graph base", &self.graph_base)
            .map_err(OneDriveError::from)?;
        if !oauth::valid_key_prefix(&self.prefix) {
            return Err(OneDriveError::Config(format!(
                "invalid OneDrive key prefix `{}` (no leading '/', no '..' segments, \
                 backslashes, or control characters)",
                self.prefix
            )));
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

    fn folder_path(&self) -> String {
        self.prefix.trim_matches('/').to_string()
    }

    /// Path relative to the drive root: `prefix/name`.
    #[must_use]
    pub fn full_path(&self, name: &str) -> String {
        let folder = self.folder_path();
        if folder.is_empty() {
            name.to_string()
        } else {
            format!("{folder}/{name}")
        }
    }
}

/// `OneDrive` client errors (never carry tokens or auth headers).
#[derive(Debug)]
pub enum OneDriveError {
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

impl fmt::Display for OneDriveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "OneDrive config: {message}"),
            Self::Credentials(message) => write!(f, "OneDrive credentials: {message}"),
            Self::NotFound => write!(f, "OneDrive object not found"),
            Self::Status { code, message } => write!(f, "OneDrive HTTP {code}: {message}"),
            Self::Transport(error) => write!(f, "OneDrive transport: {error}"),
            Self::Protocol(message) => write!(f, "OneDrive protocol: {message}"),
            Self::OAuth(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for OneDriveError {}

impl From<OAuthError> for OneDriveError {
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

impl From<OneDriveError> for crate::error::VaultError {
    fn from(error: OneDriveError) -> Self {
        Self::Corrupt(format!("onedrive: {error}"))
    }
}

impl From<OneDriveError> for limnifs_core::fetch::LocatorError {
    fn from(error: OneDriveError) -> Self {
        match error {
            OneDriveError::NotFound => Self::NotFound,
            OneDriveError::Status { code, message } => Self::Status {
                code,
                body: message,
            },
            OneDriveError::Transport(error) => Self::Io(error),
            other => Self::Io(io::Error::other(other.to_string())),
        }
    }
}

impl OneDriveError {
    /// True when this error is a not-found response.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound)
    }
}

/// One listed `OneDrive` object (name relative to the configured folder).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneDriveObjectInfo {
    /// Object name relative to the transport prefix folder.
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

fn response_error(response: &HttpResponse) -> OneDriveError {
    if response.status == 404 {
        return OneDriveError::NotFound;
    }
    let body = String::from_utf8_lossy(&response.body);
    let message = serde_json::from_slice::<serde_json::Value>(&response.body)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(|error| error.get("message"))
                .and_then(serde_json::Value::as_str)
                .or_else(|| {
                    value
                        .get("error_description")
                        .and_then(serde_json::Value::as_str)
                })
                .map(str::to_string)
        })
        .unwrap_or_else(|| truncate(&body, 200));
    OneDriveError::Status {
        code: response.status,
        message: truncate(&message, 200),
    }
}

fn json_u64(value: Option<&serde_json::Value>) -> u64 {
    value
        .and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
        })
        .unwrap_or(0)
}

fn encode_path(path: &str) -> String {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .map(oauth::url_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn origin_of(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}://{authority}")
}

fn resolve_url(base: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        location.to_string()
    } else if location.starts_with('/') {
        format!("{}{location}", origin_of(base))
    } else {
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            location.trim_start_matches('/')
        )
    }
}

/// Blocking `OneDrive` client bound to one transport + token manager.
#[derive(Clone)]
pub struct OneDriveClient {
    transport: OneDriveTransport,
    http: AuthorizedHttp,
}

impl fmt::Debug for OneDriveClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneDriveClient")
            .field("graph_base", &self.transport.graph_base)
            .field("prefix", &self.transport.prefix)
            .finish_non_exhaustive()
    }
}

impl OneDriveClient {
    /// Build a client, validating configuration.
    pub fn from_transport(transport: &OneDriveTransport) -> Result<Self, OneDriveError> {
        transport.validate()?;
        let tokens = TokenManager::new(transport.refresh_config()).map_err(OneDriveError::from)?;
        let http = AuthorizedHttp::new(
            tokens,
            transport.max_attempts,
            transport.retry_delay_ms,
            transport.timeout_secs,
        )
        .map_err(OneDriveError::from)?;
        Ok(Self {
            transport: transport.clone(),
            http,
        })
    }

    #[must_use]
    pub fn transport(&self) -> &OneDriveTransport {
        &self.transport
    }

    fn graph_url(&self, path: &str) -> String {
        format!("{}{path}", self.transport.graph_base.trim_end_matches('/'))
    }

    fn item_url(&self, name: &str) -> String {
        format!(
            "{}/me/drive/root:/{}",
            self.transport.graph_base.trim_end_matches('/'),
            encode_path(&self.transport.full_path(name))
        )
    }

    fn content_url(&self, name: &str) -> String {
        format!(
            "{}/me/drive/root:/{}:/content",
            self.transport.graph_base.trim_end_matches('/'),
            encode_path(&self.transport.full_path(name))
        )
    }

    fn folder_children_url(&self, folder: &str) -> String {
        if folder.is_empty() {
            self.graph_url("/me/drive/root/children")
        } else {
            format!(
                "{}/me/drive/root:/{}:/children",
                self.transport.graph_base.trim_end_matches('/'),
                encode_path(folder)
            )
        }
    }

    /// List files in the configured prefix folder. `extra_prefix`
    /// filters returned names by prefix.
    pub fn list_objects(
        &self,
        extra_prefix: &str,
    ) -> Result<Vec<OneDriveObjectInfo>, OneDriveError> {
        let folder = self.transport.folder_path();
        let mut url = self.folder_children_url(&folder);
        let mut objects: BTreeMap<String, u64> = BTreeMap::new();
        let mut pages = 0usize;
        loop {
            if pages > 10_000 {
                return Err(OneDriveError::Protocol(
                    "OneDrive children pagination did not terminate".to_string(),
                ));
            }
            pages += 1;
            let response = self.http.request("GET", &url, &[], None)?;
            if !(200..300).contains(&response.status) {
                if response.status == 404 {
                    return Err(OneDriveError::NotFound);
                }
                return Err(response_error(&response));
            }
            let value: serde_json::Value = serde_json::from_slice(&response.body)
                .map_err(|error| OneDriveError::Protocol(format!("children JSON: {error}")))?;
            if let Some(items) = value.get("value").and_then(serde_json::Value::as_array) {
                for item in items {
                    if item.get("folder").is_some() {
                        continue;
                    }
                    let Some(name) = item.get("name").and_then(serde_json::Value::as_str) else {
                        continue;
                    };
                    if !oauth::valid_object_name(name)
                        || (!extra_prefix.is_empty() && !name.starts_with(extra_prefix))
                    {
                        continue;
                    }
                    objects.insert(name.to_string(), json_u64(item.get("size")));
                }
            }
            let Some(next) = value
                .get("@odata.nextLink")
                .and_then(serde_json::Value::as_str)
                .filter(|link| !link.is_empty())
            else {
                break;
            };
            url = resolve_url(&self.transport.graph_base, next);
        }
        Ok(objects
            .into_iter()
            .map(|(name, size)| OneDriveObjectInfo { name, size })
            .collect())
    }

    fn download(&self, name: &str, range: Option<(u64, u64)>) -> Result<Vec<u8>, OneDriveError> {
        if !oauth::valid_object_name(name) {
            return Err(OneDriveError::Config(format!(
                "invalid OneDrive object name `{name}`"
            )));
        }
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some((offset, length)) = range {
            if length == 0 {
                return Ok(Vec::new());
            }
            let Some(end) = offset.checked_add(length - 1) else {
                return Err(OneDriveError::Config(format!(
                    "range overflow: offset {offset} + length {length}"
                )));
            };
            headers.push(("Range".to_string(), format!("bytes={offset}-{end}")));
        }
        let mut response = self
            .http
            .request("GET", &self.content_url(name), &headers, None)?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let location = response
                .header("location")
                .ok_or_else(|| {
                    OneDriveError::Protocol("download redirect without Location".to_string())
                })?
                .to_string();
            let target = resolve_url(&self.transport.graph_base, &location);
            response = self.http.get_plain(&target, &headers)?;
        }
        if response.status == 404 {
            return Err(OneDriveError::NotFound);
        }
        match (response.status, range) {
            (200..=299, None) | (206, Some(_)) => Ok(response.body),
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
    pub fn get_object(&self, name: &str) -> Result<Vec<u8>, OneDriveError> {
        self.download(name, None)
    }

    /// Fetch `[offset, offset + length)` with a `Range` header.
    pub fn get_object_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, OneDriveError> {
        self.download(name, Some((offset, length)))
    }

    /// Object length via item metadata, or `None` when absent.
    pub fn head_object(&self, name: &str) -> Result<Option<u64>, OneDriveError> {
        if !oauth::valid_object_name(name) {
            return Err(OneDriveError::Config(format!(
                "invalid OneDrive object name `{name}`"
            )));
        }
        let response = self.http.request("GET", &self.item_url(name), &[], None)?;
        if response.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&response.status) {
            return Err(response_error(&response));
        }
        let value: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|error| OneDriveError::Protocol(format!("item metadata JSON: {error}")))?;
        Ok(Some(json_u64(value.get("size"))))
    }

    /// Delete an object (idempotent: missing is success).
    pub fn delete_object(&self, name: &str) -> Result<(), OneDriveError> {
        if !oauth::valid_object_name(name) {
            return Err(OneDriveError::Config(format!(
                "invalid OneDrive object name `{name}`"
            )));
        }
        let response = self
            .http
            .request("DELETE", &self.item_url(name), &[], None)?;
        if (200..300).contains(&response.status) || response.status == 404 {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Put an object with Graph's simple content upload (250 MiB cap).
    pub fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), OneDriveError> {
        if !oauth::valid_object_name(name) {
            return Err(OneDriveError::Config(format!(
                "invalid OneDrive object name `{name}`"
            )));
        }
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size > SIMPLE_UPLOAD_LIMIT {
            return Err(OneDriveError::Config(format!(
                "object is {size} bytes, above the OneDrive simple upload limit of \
                 {SIMPLE_UPLOAD_LIMIT} bytes; Limnium slabs stay below 64 MiB"
            )));
        }
        let headers = vec![(
            "Content-Type".to_string(),
            "application/octet-stream".to_string(),
        )];
        let response = self
            .http
            .request("PUT", &self.content_url(name), &headers, Some(bytes))?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Create the configured prefix folder (and parents) when missing.
    /// Returns true when at least one folder was created.
    pub fn ensure_folder(&self) -> Result<bool, OneDriveError> {
        let folder = self.transport.folder_path();
        if folder.is_empty() {
            return Ok(false);
        }
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let mut created = false;
        let mut parent = String::new();
        for segment in folder.split('/').filter(|segment| !segment.is_empty()) {
            let url = self.folder_children_url(&parent);
            let body = serde_json::json!({
                "name": segment,
                "folder": {},
                "@microsoft.graph.conflictBehavior": "fail",
            })
            .to_string();
            let response = self
                .http
                .request("POST", &url, &headers, Some(body.as_bytes()))?;
            match response.status {
                200..=299 => created = true,
                409 => {}
                404 => {
                    return Err(OneDriveError::NotFound);
                }
                _ => return Err(response_error(&response)),
            }
            if !parent.is_empty() {
                parent.push('/');
            }
            parent.push_str(segment);
        }
        Ok(created)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_onedrive_configuration() {
        let transport = OneDriveTransport::new("file:/tmp/onedrive.json", "client-1");
        transport.validate().expect("valid transport");
        let mut raw = transport.clone();
        raw.token_ref = "EwB-super-secret".to_string();
        let err = raw.validate().unwrap_err().to_string();
        assert!(err.contains("file:PATH"), "{err}");
        let mut prefixed = transport;
        prefixed.prefix = "limnium/slabs/".to_string();
        assert_eq!(prefixed.full_path("slab-0.bin"), "limnium/slabs/slab-0.bin");
        assert_eq!(prefixed.folder_path(), "limnium/slabs");
    }

    #[test]
    fn raw_access_token_field_is_rejected_by_serde() {
        let result: Result<OneDriveTransport, _> = serde_json::from_str(
            r#"{"token_ref":"file:/tmp/t","client_id":"c","refresh_token":"secret"}"#,
        );
        assert!(result.is_err(), "raw refresh_token field refused");
    }

    #[test]
    fn redirect_url_resolution() {
        let base = "https://graph.microsoft.com/v1.0";
        assert_eq!(
            resolve_url(base, "https://download.example.com/x"),
            "https://download.example.com/x"
        );
        assert_eq!(
            resolve_url(base, "/download/x"),
            "https://graph.microsoft.com/download/x"
        );
    }
}
