//! Google Drive provider backend (#105).
//!
//! Pure Rust over [`crate::http`] + [`crate::oauth`]: `files.list`
//! (paginated, name/prefix filter), metadata (`files.get`),
//! whole/ranged media download (`alt=media` + `Range`), delete, and
//! uploads — multipart `uploadType=multipart` below the resumable
//! threshold, resumable upload sessions (`uploadType=resumable` +
//! session `PUT`) at/above it. Credentials are a `file:PATH` token
//! reference plus an OAuth client id / optional client-secret reference
//! (`env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT`).

use std::fmt;
use std::io;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::http::HttpResponse;
use crate::oauth::{self, AuthorizedHttp, OAuthError, OAuthRefreshConfig, TokenManager};

/// Default Google Drive API base URL.
pub const DEFAULT_DRIVE_BASE: &str = "https://www.googleapis.com/drive/v3";
/// Default Google Drive upload base URL.
pub const DEFAULT_UPLOAD_BASE: &str = "https://www.googleapis.com/upload/drive/v3";
/// Default Google token endpoint.
pub const DEFAULT_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Default attempt count for retryable failures.
pub const DEFAULT_MAX_ATTEMPTS: u32 = oauth::DEFAULT_MAX_ATTEMPTS;
/// Default retry delay in milliseconds.
pub const DEFAULT_RETRY_DELAY_MS: u64 = oauth::DEFAULT_RETRY_DELAY_MS;
/// Default request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = oauth::DEFAULT_TIMEOUT_SECS;
/// Google's recommended resumable-upload threshold (5 MiB).
pub const DEFAULT_RESUMABLE_THRESHOLD: u64 = 5 * 1024 * 1024;
const FILES_FIELDS: &str = "nextPageToken, files(id, name, size)";

/// Google Drive endpoint configuration stored in `providers.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoogleDriveTransport {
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
    /// Object-name prefix (e.g. `limnium/slabs/`).
    #[serde(default)]
    pub prefix: String,
    /// Optional Drive folder id restricting objects to one folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    /// Drive API base URL override (production default is HTTPS).
    #[serde(default = "default_drive_base")]
    pub drive_base: String,
    /// Drive upload base URL override (production default is HTTPS).
    #[serde(default = "default_upload_base")]
    pub upload_base: String,
    /// OAuth token endpoint override.
    #[serde(default = "default_token_url")]
    pub token_url: String,
    /// Objects at or above this size use resumable uploads.
    #[serde(default = "default_resumable_threshold")]
    pub resumable_threshold: u64,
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

fn default_drive_base() -> String {
    DEFAULT_DRIVE_BASE.to_string()
}

fn default_upload_base() -> String {
    DEFAULT_UPLOAD_BASE.to_string()
}

fn default_token_url() -> String {
    DEFAULT_TOKEN_URL.to_string()
}

fn default_resumable_threshold() -> u64 {
    DEFAULT_RESUMABLE_THRESHOLD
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

impl GoogleDriveTransport {
    /// Build a transport for `token_ref` + `client_id` with production
    /// defaults for the rest.
    #[must_use]
    pub fn new(token_ref: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            token_ref: token_ref.into(),
            client_id: client_id.into(),
            client_secret_ref: None,
            prefix: String::new(),
            folder_id: None,
            drive_base: DEFAULT_DRIVE_BASE.to_string(),
            upload_base: DEFAULT_UPLOAD_BASE.to_string(),
            token_url: DEFAULT_TOKEN_URL.to_string(),
            resumable_threshold: DEFAULT_RESUMABLE_THRESHOLD,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }

    /// Validate configuration without touching credentials or network.
    pub fn validate(&self) -> Result<(), GoogleDriveError> {
        self.refresh_config()
            .validate()
            .map_err(GoogleDriveError::from)?;
        oauth::validate_endpoint_url("Google Drive API base", &self.drive_base)
            .map_err(GoogleDriveError::from)?;
        oauth::validate_endpoint_url("Google Drive upload base", &self.upload_base)
            .map_err(GoogleDriveError::from)?;
        if !oauth::valid_key_prefix(&self.prefix) {
            return Err(GoogleDriveError::Config(format!(
                "invalid Google Drive key prefix `{}` (no leading '/', no '..' segments, \
                 backslashes, or control characters)",
                self.prefix
            )));
        }
        if let Some(folder_id) = &self.folder_id {
            if folder_id.trim().is_empty() || folder_id.chars().any(char::is_control) {
                return Err(GoogleDriveError::Config(
                    "Google Drive folder_id must be non-empty and control-character free"
                        .to_string(),
                ));
            }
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

    /// Drive object name (`prefix` + `name`, mirroring S3/WebDAV keys).
    #[must_use]
    pub fn full_name(&self, name: &str) -> String {
        if self.prefix.is_empty() {
            return name.to_string();
        }
        if self.prefix.ends_with('/') {
            format!("{}{name}", self.prefix)
        } else {
            format!("{}/{}", self.prefix, name)
        }
    }
}

/// Google Drive client errors (never carry tokens or auth headers).
#[derive(Debug)]
pub enum GoogleDriveError {
    /// Invalid transport configuration.
    Config(String),
    /// Missing or unreadable credentials / token file.
    Credentials(String),
    /// Object not found.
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

impl fmt::Display for GoogleDriveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "Google Drive config: {message}"),
            Self::Credentials(message) => write!(f, "Google Drive credentials: {message}"),
            Self::NotFound => write!(f, "Google Drive object not found"),
            Self::Status { code, message } => write!(f, "Google Drive HTTP {code}: {message}"),
            Self::Transport(error) => write!(f, "Google Drive transport: {error}"),
            Self::Protocol(message) => write!(f, "Google Drive protocol: {message}"),
            Self::OAuth(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for GoogleDriveError {}

impl From<OAuthError> for GoogleDriveError {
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

impl From<GoogleDriveError> for crate::error::VaultError {
    fn from(error: GoogleDriveError) -> Self {
        Self::Corrupt(format!("google-drive: {error}"))
    }
}

impl From<GoogleDriveError> for limnifs_core::fetch::LocatorError {
    fn from(error: GoogleDriveError) -> Self {
        match error {
            GoogleDriveError::NotFound => Self::NotFound,
            GoogleDriveError::Status { code, message } => Self::Status {
                code,
                body: message,
            },
            GoogleDriveError::Transport(error) => Self::Io(error),
            other => Self::Io(io::Error::other(other.to_string())),
        }
    }
}

impl GoogleDriveError {
    /// True when this error is a not-found response.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound)
    }
}

/// One listed Google Drive object (name relative to the configured prefix).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleDriveObjectInfo {
    /// Object name relative to the transport prefix.
    pub name: String,
    /// Object size in bytes.
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DriveFile {
    id: String,
    name: String,
    size: u64,
}

fn truncate(text: &str, max: usize) -> String {
    let mut out: String = text.trim().chars().take(max).collect();
    if text.trim().chars().count() > max {
        out.push('…');
    }
    out
}

fn response_error(response: &HttpResponse) -> GoogleDriveError {
    if response.status == 404 {
        return GoogleDriveError::NotFound;
    }
    let body = String::from_utf8_lossy(&response.body);
    let message = serde_json::from_slice::<serde_json::Value>(&response.body)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(|error| {
                    error
                        .get("message")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                        .or_else(|| {
                            error
                                .get("errors")
                                .and_then(serde_json::Value::as_array)
                                .and_then(|errors| errors.first())
                                .and_then(|first| first.get("reason"))
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_string)
                        })
                })
                .or_else(|| {
                    value
                        .get("error_description")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                })
        })
        .unwrap_or_else(|| truncate(&body, 200));
    GoogleDriveError::Status {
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

fn escape_query_literal(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\'', "\\'")
}

fn build_query(params: &[(&str, String)]) -> String {
    params
        .iter()
        .map(|(key, value)| format!("{}={}", oauth::url_encode(key), oauth::url_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn origin_of(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}://{authority}")
}

fn resolve_location(base: &str, location: &str) -> String {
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

/// Blocking Google Drive client bound to one transport + token manager.
#[derive(Clone)]
pub struct GoogleDriveClient {
    transport: GoogleDriveTransport,
    http: AuthorizedHttp,
}

impl fmt::Debug for GoogleDriveClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleDriveClient")
            .field("drive_base", &self.transport.drive_base)
            .field("upload_base", &self.transport.upload_base)
            .field("prefix", &self.transport.prefix)
            .finish_non_exhaustive()
    }
}

impl GoogleDriveClient {
    /// Build a client, validating configuration.
    pub fn from_transport(transport: &GoogleDriveTransport) -> Result<Self, GoogleDriveError> {
        transport.validate()?;
        let tokens =
            TokenManager::new(transport.refresh_config()).map_err(GoogleDriveError::from)?;
        let http = AuthorizedHttp::new(
            tokens,
            transport.max_attempts,
            transport.retry_delay_ms,
            transport.timeout_secs,
        )
        .map_err(GoogleDriveError::from)?;
        Ok(Self {
            transport: transport.clone(),
            http,
        })
    }

    #[must_use]
    pub fn transport(&self) -> &GoogleDriveTransport {
        &self.transport
    }

    fn drive_url(&self, path: &str) -> String {
        format!("{}{path}", self.transport.drive_base.trim_end_matches('/'))
    }

    fn upload_url(&self, path: &str) -> String {
        format!("{}{path}", self.transport.upload_base.trim_end_matches('/'))
    }

    fn base_query(&self) -> String {
        match &self.transport.folder_id {
            Some(folder_id) => format!(
                "'{}' in parents and trashed = false",
                escape_query_literal(folder_id)
            ),
            None => "trashed = false".to_string(),
        }
    }

    fn query_files(&self, query: &str) -> Result<Vec<DriveFile>, GoogleDriveError> {
        let mut files = Vec::new();
        let mut page_token: Option<String> = None;
        let mut pages = 0usize;
        loop {
            if pages > 10_000 {
                return Err(GoogleDriveError::Protocol(
                    "Drive files.list pagination did not terminate".to_string(),
                ));
            }
            pages += 1;
            let mut params: Vec<(&str, String)> = vec![
                ("q", query.to_string()),
                ("fields", FILES_FIELDS.to_string()),
                ("pageSize", "1000".to_string()),
            ];
            if let Some(token) = &page_token {
                params.push(("pageToken", token.clone()));
            }
            let url = format!(
                "{}/files?{}",
                self.drive_url("").trim_end_matches('/'),
                build_query(&params)
            );
            let response = self.http.request("GET", &url, &[], None)?;
            if !(200..300).contains(&response.status) {
                return Err(response_error(&response));
            }
            let value: serde_json::Value = serde_json::from_slice(&response.body)
                .map_err(|error| GoogleDriveError::Protocol(format!("files.list JSON: {error}")))?;
            if let Some(items) = value.get("files").and_then(serde_json::Value::as_array) {
                for item in items {
                    let Some(id) = item.get("id").and_then(serde_json::Value::as_str) else {
                        continue;
                    };
                    let Some(name) = item.get("name").and_then(serde_json::Value::as_str) else {
                        continue;
                    };
                    files.push(DriveFile {
                        id: id.to_string(),
                        name: name.to_string(),
                        size: json_u64(item.get("size")),
                    });
                }
            }
            page_token = value
                .get("nextPageToken")
                .and_then(serde_json::Value::as_str)
                .filter(|token| !token.is_empty())
                .map(str::to_string);
            if page_token.is_none() {
                break;
            }
        }
        files.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(files)
    }

    /// List objects under the configured prefix. `extra_prefix` filters
    /// returned names by prefix.
    pub fn list_objects(
        &self,
        extra_prefix: &str,
    ) -> Result<Vec<GoogleDriveObjectInfo>, GoogleDriveError> {
        let query = self.base_query();
        let files = self.query_files(&query)?;
        let mut objects: std::collections::BTreeMap<String, u64> =
            std::collections::BTreeMap::new();
        for file in files {
            let Some(name) = file.name.strip_prefix(&self.transport.prefix) else {
                continue;
            };
            if !oauth::valid_object_name(name)
                || (!extra_prefix.is_empty() && !name.starts_with(extra_prefix))
            {
                continue;
            }
            objects.entry(name.to_string()).or_insert(file.size);
        }
        Ok(objects
            .into_iter()
            .map(|(name, size)| GoogleDriveObjectInfo { name, size })
            .collect())
    }

    fn find_file(&self, name: &str) -> Result<Option<DriveFile>, GoogleDriveError> {
        let full = self.transport.full_name(name);
        let escaped = escape_query_literal(&full);
        let mut query = format!("name = '{escaped}' and trashed = false");
        if let Some(folder_id) = &self.transport.folder_id {
            query = format!(
                "'{}' in parents and {query}",
                escape_query_literal(folder_id)
            );
        }
        let files = self.query_files(&query)?;
        Ok(files.into_iter().find(|file| file.name == full))
    }

    /// Fetch a whole object.
    pub fn get_object(&self, name: &str) -> Result<Vec<u8>, GoogleDriveError> {
        let file = self.find_file(name)?.ok_or(GoogleDriveError::NotFound)?;
        let url = format!(
            "{}/files/{}?alt=media",
            self.drive_url(""),
            oauth::url_encode(&file.id)
        );
        let response = self.http.request("GET", &url, &[], None)?;
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(response_error(&response))
        }
    }

    /// Fetch `[offset, offset + length)` with a `Range` header.
    pub fn get_object_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, GoogleDriveError> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let Some(end) = offset.checked_add(length - 1) else {
            return Err(GoogleDriveError::Config(format!(
                "range overflow: offset {offset} + length {length}"
            )));
        };
        let file = self.find_file(name)?.ok_or(GoogleDriveError::NotFound)?;
        let url = format!(
            "{}/files/{}?alt=media",
            self.drive_url(""),
            oauth::url_encode(&file.id)
        );
        let headers = vec![("Range".to_string(), format!("bytes={offset}-{end}"))];
        let response = self.http.request("GET", &url, &headers, None)?;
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
            _ => Err(response_error(&response)),
        }
    }

    /// Whole-object fetch alias kept for symmetry with the other
    /// consumer backends.
    pub fn download(&self, name: &str) -> Result<Vec<u8>, GoogleDriveError> {
        self.get_object(name)
    }

    /// Object length via metadata lookup, or `None` when absent.
    pub fn head_object(&self, name: &str) -> Result<Option<u64>, GoogleDriveError> {
        let Some(file) = self.find_file(name)? else {
            return Ok(None);
        };
        let url = format!(
            "{}/files/{}?fields=size",
            self.drive_url(""),
            oauth::url_encode(&file.id)
        );
        let response = self.http.request("GET", &url, &[], None)?;
        if (200..300).contains(&response.status) {
            let value: serde_json::Value = serde_json::from_slice(&response.body)
                .map_err(|error| GoogleDriveError::Protocol(format!("files.get JSON: {error}")))?;
            return Ok(Some(json_u64(value.get("size"))));
        }
        if response.status == 404 {
            return Ok(None);
        }
        Err(response_error(&response))
    }

    /// Delete an object (idempotent: missing is success).
    pub fn delete_object(&self, name: &str) -> Result<(), GoogleDriveError> {
        let Some(file) = self.find_file(name)? else {
            return Ok(());
        };
        let url = format!(
            "{}/files/{}",
            self.drive_url(""),
            oauth::url_encode(&file.id)
        );
        let response = self.http.request("DELETE", &url, &[], None)?;
        if (200..300).contains(&response.status) || response.status == 404 {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Put an object: creates a new Drive file or replaces the media of
    /// the existing file with the same name.
    pub fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), GoogleDriveError> {
        if !oauth::valid_object_name(name) {
            return Err(GoogleDriveError::Config(format!(
                "invalid Google Drive object name `{name}`"
            )));
        }
        let existing = self.find_file(name)?;
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let resumable = size >= self.transport.resumable_threshold;
        match (existing, resumable) {
            (Some(file), true) => self.update_resumable(&file.id, bytes),
            (Some(file), false) => self.update_media(&file.id, bytes),
            (None, true) => self.create_resumable(name, bytes),
            (None, false) => self.create_multipart(name, bytes),
        }
    }

    fn create_metadata(&self, name: &str) -> serde_json::Value {
        let mut metadata = serde_json::json!({"name": self.transport.full_name(name)});
        if let Some(folder_id) = &self.transport.folder_id {
            metadata["parents"] = serde_json::json!([folder_id]);
        }
        metadata
    }

    fn update_media(&self, file_id: &str, bytes: &[u8]) -> Result<(), GoogleDriveError> {
        let url = format!(
            "{}/files/{}?uploadType=media",
            self.upload_url(""),
            oauth::url_encode(file_id)
        );
        let headers = vec![(
            "Content-Type".to_string(),
            "application/octet-stream".to_string(),
        )];
        let response = self.http.request("PATCH", &url, &headers, Some(bytes))?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    fn create_multipart(&self, name: &str, bytes: &[u8]) -> Result<(), GoogleDriveError> {
        let metadata = self.create_metadata(name).to_string();
        let boundary = format!(
            "limnium_{}",
            sha256_hex(&[metadata.as_bytes(), bytes].concat())
        );
        let mut body = Vec::with_capacity(bytes.len() + metadata.len() + 256);
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Type: application/json; charset=UTF-8\r\n\r\n");
        body.extend_from_slice(metadata.as_bytes());
        body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let url = format!("{}?uploadType=multipart", self.upload_url("/files"));
        let headers = vec![(
            "Content-Type".to_string(),
            format!("multipart/related; boundary={boundary}"),
        )];
        let response = self.http.request("POST", &url, &headers, Some(&body))?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    fn create_resumable(&self, name: &str, bytes: &[u8]) -> Result<(), GoogleDriveError> {
        let metadata = self.create_metadata(name).to_string();
        let url = format!("{}?uploadType=resumable", self.upload_url("/files"));
        self.resumable_upload("POST", &url, &metadata, bytes)
    }

    fn update_resumable(&self, file_id: &str, bytes: &[u8]) -> Result<(), GoogleDriveError> {
        let url = format!(
            "{}/files/{}?uploadType=resumable",
            self.upload_url(""),
            oauth::url_encode(file_id)
        );
        self.resumable_upload("PATCH", &url, "{}", bytes)
    }

    fn resumable_upload(
        &self,
        initiator: &str,
        initiator_url: &str,
        metadata: &str,
        bytes: &[u8],
    ) -> Result<(), GoogleDriveError> {
        let headers = vec![
            (
                "Content-Type".to_string(),
                "application/json; charset=UTF-8".to_string(),
            ),
            (
                "X-Upload-Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
            (
                "X-Upload-Content-Length".to_string(),
                bytes.len().to_string(),
            ),
        ];
        let response = self.http.request(
            initiator,
            initiator_url,
            &headers,
            Some(metadata.as_bytes()),
        )?;
        if !(200..300).contains(&response.status) {
            return Err(response_error(&response));
        }
        let location = response.header("location").ok_or_else(|| {
            GoogleDriveError::Protocol("resumable upload response missing Location".to_string())
        })?;
        let session_url = resolve_location(&self.transport.upload_base, location);
        let headers = vec![(
            "Content-Type".to_string(),
            "application/octet-stream".to_string(),
        )];
        let response = self
            .http
            .request("PUT", &session_url, &headers, Some(bytes))?;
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
    fn validates_drive_configuration() {
        let transport = GoogleDriveTransport::new("file:/tmp/gdrive.json", "client-1");
        transport.validate().expect("valid transport");
        let mut raw = transport.clone();
        raw.token_ref = "ya29.raw-token".to_string();
        let err = raw.validate().unwrap_err().to_string();
        assert!(err.contains("file:PATH"), "{err}");
        let mut bad = transport.clone();
        bad.folder_id = Some(String::new());
        assert!(bad.validate().is_err(), "empty folder id refused");
        let mut prefix = transport;
        prefix.prefix = "limnium/slabs/".to_string();
        assert_eq!(prefix.full_name("slab-0.bin"), "limnium/slabs/slab-0.bin");
    }

    #[test]
    fn location_resolution_handles_absolute_and_relative() {
        let base = "http://127.0.0.1:9000/upload/drive/v3";
        assert_eq!(
            resolve_location(base, "https://upload.example.com/session/1"),
            "https://upload.example.com/session/1"
        );
        assert_eq!(
            resolve_location(base, "/upload_session/1"),
            "http://127.0.0.1:9000/upload_session/1"
        );
    }

    #[test]
    fn raw_access_token_field_is_rejected_by_serde() {
        let result: Result<GoogleDriveTransport, _> = serde_json::from_str(
            r#"{"token_ref":"file:/tmp/t","client_id":"c","access_token":"secret"}"#,
        );
        assert!(result.is_err(), "raw access_token field refused");
    }
}
