//! Native Google Cloud Storage JSON API provider transport (#206).
//!
//! Pure Rust over the std TCP HTTP/1.1 client in [`crate::http`]:
//! service-account JWT (RS256, signed with the pure-Rust `rsa` crate)
//! and external-account / workload-identity token exchange, resumable
//! uploads (`uploadType=resumable`), object holds (`temporaryHold` /
//! `eventBasedHold`), bucket retention policies, soft-delete awareness
//! (`softDeleted` listing and `/restore`), whole and ranged reads,
//! list/stat/delete, and bounded retries with exponential backoff.
//!
//! Network activity only happens when a transport is explicitly
//! configured and an operation is requested — the default build makes
//! zero network calls.
//!
//! Credentials are never embedded in `providers.json` or logs: the
//! transport stores a [`GcsCredentialRef`] (credential references —
//! `env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT` — resolved at
//! call time) whose value is either service-account JSON or an
//! external-account (workload identity) configuration document.
//! Token exchange happens lazily on the first API request and is
//! cached in memory until shortly before expiry.

use std::fmt::{self, Write as _};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use rsa::sha2::{Digest as _, Sha256};
use serde::{Deserialize, Serialize};

use crate::http::{Endpoint, HttpClient, HttpResponse};
use crate::oauth;

/// Default Google Cloud Storage JSON API endpoint.
pub const DEFAULT_ENDPOINT: &str = "https://storage.googleapis.com";
/// Default Google `OAuth2` token endpoint (service-account JWT grant).
pub const DEFAULT_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Default Google Security Token Service endpoint (workload identity).
pub const DEFAULT_STS_URL: &str = "https://sts.googleapis.com/v1/token";
/// Default OAuth scope requested for Limnium object operations.
pub const DEFAULT_SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_write";
/// Default attempt count for retryable failures.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// Default base retry delay in milliseconds.
pub const DEFAULT_RETRY_DELAY_MS: u64 = 200;
/// Default resumable-upload threshold: 5 MiB.
pub const DEFAULT_RESUMABLE_THRESHOLD: u64 = 5 * 1024 * 1024;
/// Default resumable chunk size: 8 MiB (a multiple of 256 KiB).
pub const DEFAULT_CHUNK_SIZE: u64 = 8 * 1024 * 1024;
/// Default per-request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// Refresh an access token early when this close to expiry.
pub const TOKEN_EXPIRY_SKEW_MS: u64 = 60_000;
/// Default credential reference (ADC file path in the environment).
pub const DEFAULT_CREDENTIALS_REF: &str = "env:GOOGLE_APPLICATION_CREDENTIALS";
/// JWT grant type for service-account access tokens (RFC 7523).
pub const JWT_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// Token-exchange grant type used by Google STS (RFC 8693).
pub const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// Requested token type for an OAuth access token.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

fn default_endpoint() -> String {
    DEFAULT_ENDPOINT.to_string()
}

fn default_credentials_ref() -> String {
    DEFAULT_CREDENTIALS_REF.to_string()
}

fn default_max_attempts() -> u32 {
    DEFAULT_MAX_ATTEMPTS
}

fn default_retry_delay_ms() -> u64 {
    DEFAULT_RETRY_DELAY_MS
}

fn default_resumable_threshold() -> u64 {
    DEFAULT_RESUMABLE_THRESHOLD
}

fn default_chunk_size() -> u64 {
    DEFAULT_CHUNK_SIZE
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

/// Portable credential reference stored in `providers.json` — never
/// secret values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcsCredentialRef {
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) holding service-account or
    /// external-account JSON, or a path to that JSON file (default
    /// `env:GOOGLE_APPLICATION_CREDENTIALS`).
    #[serde(default = "default_credentials_ref")]
    pub credentials_ref: String,
    /// Optional subject-token credential reference for external-account
    /// (workload identity) flows; overrides `credential_source.file`
    /// from the external-account configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_token_ref: Option<String>,
    /// Optional service-account token endpoint override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Optional Security Token Service endpoint override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sts_url: Option<String>,
    /// Optional service-account impersonation token endpoint override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impersonation_url: Option<String>,
}

impl Default for GcsCredentialRef {
    fn default() -> Self {
        Self {
            credentials_ref: default_credentials_ref(),
            subject_token_ref: None,
            token_url: None,
            sts_url: None,
            impersonation_url: None,
        }
    }
}

/// Parsed service-account credential document. `Debug` redacts the key.
#[derive(Clone, PartialEq, Eq)]
pub struct GcsServiceAccount {
    pub client_email: String,
    pub private_key_pem: String,
    pub token_uri: Option<String>,
    pub project_id: Option<String>,
}

impl fmt::Debug for GcsServiceAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcsServiceAccount")
            .field("client_email", &self.client_email)
            .field("private_key_pem", &"<redacted>")
            .field("token_uri", &self.token_uri)
            .field("project_id", &self.project_id)
            .finish()
    }
}

/// Parsed external-account (workload identity) configuration document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcsExternalAccount {
    pub audience: String,
    pub subject_token_type: String,
    pub token_url: String,
    pub subject_token_file: Option<PathBuf>,
    pub service_account_impersonation_url: Option<String>,
}

/// Resolved credential material (service account or external account).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GcsCredentialKind {
    ServiceAccount(GcsServiceAccount),
    ExternalAccount(GcsExternalAccount),
}

/// Resolved GCS credential plus an optional subject-token reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcsResolvedCredential {
    pub kind: GcsCredentialKind,
    pub subject_token_ref: Option<String>,
}

impl GcsCredentialRef {
    /// Resolve the credential document from the referenced environment
    /// variable, file, or OS keychain entry.
    pub fn resolve(&self) -> Result<GcsResolvedCredential, GcsError> {
        self.resolve_with(&crate::credentials::SystemKeychain)
    }

    /// Resolve with an injected keychain backend (tests never touch the
    /// real OS keychain). Error messages name references only, never
    /// the credential contents.
    pub fn resolve_with(
        &self,
        backend: &dyn crate::credentials::KeychainBackend,
    ) -> Result<GcsResolvedCredential, GcsError> {
        if self.credentials_ref.trim().is_empty() {
            return Err(GcsError::Credentials(
                "credentials_ref must not be empty".to_string(),
            ));
        }
        let secret = crate::credentials::resolve_slot_with(
            &self.credentials_ref,
            backend,
            |name| std::env::var(name).ok(),
            |path| std::fs::read_to_string(path),
        )
        .map_err(|error| GcsError::Credentials(format!("credentials_ref: {error}")))?
        .ok_or_else(|| {
            GcsError::Credentials(format!(
                "credentials_ref `{}` is not set in the environment",
                self.credentials_ref
            ))
        })?;
        let value = secret.expose().trim();
        let json_text = if value.starts_with('{') {
            value.to_string()
        } else {
            // ADC convention: the environment variable holds a file path.
            std::fs::read_to_string(value).map_err(|error| {
                GcsError::Credentials(format!(
                    "cannot read credentials file `{value}` from {}: {error}",
                    self.credentials_ref
                ))
            })?
        };
        parse_credential_json(&json_text).map(|kind| GcsResolvedCredential {
            kind,
            subject_token_ref: self.subject_token_ref.clone(),
        })
    }

    /// True when the reference resolves in the current environment.
    #[must_use]
    pub fn is_resolvable(&self) -> bool {
        self.resolve().is_ok()
    }

    fn validate(&self) -> Result<(), GcsError> {
        if self.credentials_ref.trim().is_empty() {
            return Err(GcsError::Config(
                "credentials_ref must not be empty".to_string(),
            ));
        }
        crate::credentials::validate_slot(&self.credentials_ref)
            .map_err(|error| GcsError::Config(format!("credentials_ref: {error}")))?;
        if let Some(reference) = &self.subject_token_ref {
            crate::credentials::validate_slot(reference)
                .map_err(|error| GcsError::Config(format!("subject_token_ref: {error}")))?;
        }
        for (field, value) in [
            ("token_url", self.token_url.as_deref()),
            ("sts_url", self.sts_url.as_deref()),
            ("impersonation_url", self.impersonation_url.as_deref()),
        ] {
            if let Some(url) = value {
                validate_url(field, url)?;
            }
        }
        Ok(())
    }
}

fn validate_url(field: &str, url: &str) -> Result<(), GcsError> {
    let trimmed = url.trim();
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(GcsError::Config(format!(
            "{field} must start with http:// or https://: {trimmed}"
        )));
    }
    Endpoint::parse(trimmed).map_err(|error| GcsError::Config(format!("{field}: {error}")))?;
    Ok(())
}

fn parse_credential_json(text: &str) -> Result<GcsCredentialKind, GcsError> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| GcsError::Credentials(format!("invalid credentials JSON: {error}")))?;
    let kind = value
        .get("type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    match kind {
        "service_account" => {
            let client_email = required_str(&value, "client_email")?;
            let private_key_pem = required_str(&value, "private_key")?;
            Ok(GcsCredentialKind::ServiceAccount(GcsServiceAccount {
                client_email,
                private_key_pem,
                token_uri: optional_str(&value, "token_uri"),
                project_id: optional_str(&value, "project_id"),
            }))
        }
        "external_account" => {
            let audience = required_str(&value, "audience")?;
            let subject_token_type = required_str(&value, "subject_token_type")?;
            let token_url = optional_str(&value, "token_url").unwrap_or_default();
            let subject_token_file = value
                .get("credential_source")
                .and_then(|source| source.get("file"))
                .and_then(serde_json::Value::as_str)
                .filter(|path| !path.trim().is_empty())
                .map(PathBuf::from);
            Ok(GcsCredentialKind::ExternalAccount(GcsExternalAccount {
                audience,
                subject_token_type,
                token_url,
                subject_token_file,
                service_account_impersonation_url: optional_str(
                    &value,
                    "service_account_impersonation_url",
                ),
            }))
        }
        "authorized_user" => Err(GcsError::Credentials(
            "authorized_user credentials are not supported for GCS transports; use a \
             service-account or external-account (workload identity) credential"
                .to_string(),
        )),
        other => Err(GcsError::Credentials(format!(
            "unsupported GCS credential type `{other}` (expected service_account or \
             external_account)"
        ))),
    }
}

fn required_str(value: &serde_json::Value, field: &str) -> Result<String, GcsError> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.trim().is_empty())
        .map(str::to_string)
        .ok_or_else(|| GcsError::Credentials(format!("credentials JSON missing `{field}`")))
}

fn optional_str(value: &serde_json::Value, field: &str) -> Option<String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.trim().is_empty())
        .map(str::to_string)
}

/// Google Cloud Storage endpoint configuration stored in `providers.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcsTransport {
    /// JSON API base URL (`https://storage.googleapis.com`, or a
    /// fake-gcs-server/emulator endpoint).
    #[serde(default = "default_endpoint")]
    pub endpoint: String,
    /// Bucket name.
    pub bucket: String,
    /// Object-name prefix inside the bucket (e.g. `slabs/`).
    #[serde(default)]
    pub prefix: String,
    /// Optional GCP project id used for bucket creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Optional GCS storage class applied on upload (`STANDARD`,
    /// `NEARLINE`, `COLDLINE`, `ARCHIVE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    /// Credential reference (service-account or external-account JSON).
    #[serde(default)]
    pub credentials: GcsCredentialRef,
    /// Attempts per request for retryable failures (minimum 1).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    /// Base retry delay in milliseconds (exponential).
    #[serde(default = "default_retry_delay_ms")]
    pub retry_delay_ms: u64,
    /// Objects at or above this size use resumable uploads.
    #[serde(default = "default_resumable_threshold")]
    pub resumable_threshold: u64,
    /// Resumable upload chunk size in bytes.
    #[serde(default = "default_chunk_size")]
    pub chunk_size: u64,
    /// Per-request timeout in seconds.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

impl GcsTransport {
    /// Build a transport for `bucket` with production endpoint defaults.
    #[must_use]
    pub fn new(bucket: impl Into<String>) -> Self {
        Self {
            endpoint: DEFAULT_ENDPOINT.to_string(),
            bucket: bucket.into(),
            prefix: String::new(),
            project: None,
            storage_class: None,
            credentials: GcsCredentialRef::default(),
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
            resumable_threshold: DEFAULT_RESUMABLE_THRESHOLD,
            chunk_size: DEFAULT_CHUNK_SIZE,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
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
    pub fn validate(&self) -> Result<(), GcsError> {
        let endpoint = self.endpoint.trim();
        if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
            return Err(GcsError::Config(format!(
                "GCS endpoint must start with http:// or https://: {endpoint}"
            )));
        }
        Endpoint::parse(endpoint).map_err(|error| GcsError::Config(error.to_string()))?;
        if !valid_bucket(&self.bucket) {
            return Err(GcsError::Config(format!(
                "invalid GCS bucket name `{}` (letters, digits, '-', '_', '.' only)",
                self.bucket
            )));
        }
        if !valid_prefix(&self.prefix) {
            return Err(GcsError::Config(format!(
                "invalid GCS key prefix `{}` (no '..' segments, backslashes, or control characters)",
                self.prefix
            )));
        }
        if let Some(project) = &self.project {
            if project.trim().is_empty() || !valid_bucket(project.trim()) {
                return Err(GcsError::Config(format!(
                    "invalid GCS project id `{project}` (letters, digits, '-', '_', '.' only)"
                )));
            }
        }
        if let Some(class) = &self.storage_class {
            validate_storage_class(class)?;
        }
        if self.max_attempts == 0 {
            return Err(GcsError::Config(
                "max_attempts must be at least 1".to_string(),
            ));
        }
        if self.resumable_threshold == 0 {
            return Err(GcsError::Config(
                "resumable_threshold must be at least 1".to_string(),
            ));
        }
        if self.chunk_size == 0 {
            return Err(GcsError::Config(
                "chunk_size must be at least 1".to_string(),
            ));
        }
        if self.timeout_secs == 0 {
            return Err(GcsError::Config(
                "timeout_secs must be at least 1".to_string(),
            ));
        }
        self.credentials.validate()?;
        Ok(())
    }
}

/// Accepted GCS storage classes for native uploads.
pub const GCS_STORAGE_CLASSES: [&str; 4] = ["STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE"];

/// Validate and normalize a GCS storage class name (uppercase).
///
/// # Errors
///
/// Returns [`GcsError::Config`] for an unknown class.
pub fn validate_storage_class(class: &str) -> Result<(), GcsError> {
    let upper = class.trim().to_ascii_uppercase();
    if GCS_STORAGE_CLASSES.contains(&upper.as_str()) {
        Ok(())
    } else {
        Err(GcsError::Config(format!(
            "invalid GCS storage class `{class}` (expected STANDARD, NEARLINE, COLDLINE, or ARCHIVE)"
        )))
    }
}

fn valid_bucket(bucket: &str) -> bool {
    !bucket.is_empty()
        && bucket.len() <= 255
        && bucket
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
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

/// One object listed from a GCS bucket (name relative to the prefix).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcsObjectInfo {
    pub name: String,
    pub size: u64,
}

/// Object metadata returned by `stat`, `list_soft_deleted`, and holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcsObjectMetadata {
    pub name: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    #[serde(default)]
    pub temporary_hold: bool,
    #[serde(default)]
    pub event_based_hold: bool,
    #[serde(default)]
    pub soft_deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_delete_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_delete_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_expiration_time: Option<String>,
}

/// Bucket retention + soft-delete policy view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcsBucketInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    /// Bucket retention period in seconds (`None` = no retention policy).
    #[serde(default)]
    pub retention_period_secs: Option<u64>,
    /// True when the bucket retention policy is locked.
    #[serde(default)]
    pub retention_locked: bool,
    /// Soft-delete retention window in seconds (`None` = soft delete not
    /// configured / disabled).
    #[serde(default)]
    pub soft_delete_retention_secs: Option<u64>,
}

/// Per-upload options for GCS object writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GcsPutOptions {
    /// Storage class override (`STANDARD`, `NEARLINE`, `COLDLINE`, `ARCHIVE`).
    pub storage_class: Option<String>,
    /// Apply a temporary hold on upload.
    pub temporary_hold: bool,
    /// Apply an event-based hold on upload.
    pub event_based_hold: bool,
}

/// GCS client errors (never carry credentials, tokens, or auth headers).
#[derive(Debug)]
pub enum GcsError {
    /// Configuration invalid (endpoint, bucket, prefix, ...).
    Config(String),
    /// Credentials missing, unreadable, or malformed.
    Credentials(String),
    /// Object or bucket not found.
    NotFound,
    /// Token exchange or authentication failed.
    Unauthorized(String),
    /// The caller is not permitted to perform the operation.
    Forbidden(String),
    /// A retention policy or object hold prevents the operation.
    Held(String),
    /// Non-success HTTP status not covered by a typed class.
    Status {
        code: u16,
        code_name: String,
        message: String,
    },
    /// Transport / connection failure.
    Transport(io::Error),
    /// Malformed response payload.
    Protocol(String),
}

impl fmt::Display for GcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "GCS config: {message}"),
            Self::Credentials(message) => write!(f, "GCS credentials: {message}"),
            Self::NotFound => write!(f, "GCS object not found"),
            Self::Unauthorized(message) => write!(f, "GCS authentication failed: {message}"),
            Self::Forbidden(message) => write!(f, "GCS permission denied: {message}"),
            Self::Held(message) => write!(f, "GCS object held by retention: {message}"),
            Self::Status {
                code,
                code_name,
                message,
            } => {
                if code_name.is_empty() {
                    write!(f, "GCS HTTP {code}: {message}")
                } else {
                    write!(f, "GCS HTTP {code} ({code_name}): {message}")
                }
            }
            Self::Transport(error) => write!(f, "GCS transport: {error}"),
            Self::Protocol(message) => write!(f, "GCS protocol: {message}"),
        }
    }
}

impl std::error::Error for GcsError {}

impl From<io::Error> for GcsError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<GcsError> for crate::error::VaultError {
    fn from(error: GcsError) -> Self {
        Self::Corrupt(format!("gcs: {error}"))
    }
}

impl From<GcsError> for limnifs_core::fetch::LocatorError {
    fn from(error: GcsError) -> Self {
        match error {
            GcsError::NotFound => Self::NotFound,
            GcsError::Unauthorized(message) => Self::Status {
                code: 401,
                body: message,
            },
            GcsError::Forbidden(message) => Self::Status {
                code: 403,
                body: message,
            },
            GcsError::Held(message) => Self::Status {
                code: 412,
                body: message,
            },
            GcsError::Status {
                code,
                code_name,
                message,
            } => Self::Status {
                code,
                body: if code_name.is_empty() {
                    message
                } else {
                    format!("{code_name}: {message}")
                },
            },
            GcsError::Transport(error) => Self::Io(error),
            other => Self::Io(io::Error::other(other.to_string())),
        }
    }
}

impl GcsError {
    /// True when the error represents a missing object or bucket.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound)
    }

    /// True when authentication or authorization was refused.
    #[must_use]
    pub fn is_access_denied(&self) -> bool {
        matches!(
            self,
            Self::Unauthorized(_)
                | Self::Forbidden(_)
                | Self::Status {
                    code: 401 | 403,
                    ..
                }
        )
    }

    /// True when a retention policy or object hold blocked the
    /// operation.
    #[must_use]
    pub fn is_held(&self) -> bool {
        match self {
            Self::Held(_) => true,
            Self::Status {
                code, code_name, ..
            } => {
                *code == 403
                    && matches!(
                        code_name.as_str(),
                        "retentionPolicyNotMet" | "objectHoldNotReleased"
                    )
            }
            _ => false,
        }
    }

    fn retryable(&self) -> bool {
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

fn is_success(status: u16) -> bool {
    (200..300).contains(&status)
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

fn truncate(text: &str, max: usize) -> String {
    let mut out: String = text.trim().chars().take(max).collect();
    if text.trim().chars().count() > max {
        out.push('…');
    }
    out
}

fn response_error(response: &HttpResponse) -> GcsError {
    let body = String::from_utf8_lossy(&response.body);
    let (code_name, message) = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| value.get("error").cloned())
        .map_or_else(
            || (String::new(), truncate(&body, 200)),
            |error| {
                let message = error
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .map_or_else(|| truncate(&body, 200), |text| truncate(text, 200));
                let reason = error
                    .get("errors")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|errors| errors.first())
                    .and_then(|first| first.get("reason"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string();
                (reason, message)
            },
        );
    match response.status {
        404 => GcsError::NotFound,
        401 => GcsError::Unauthorized(message),
        403 if matches!(
            code_name.as_str(),
            "retentionPolicyNotMet" | "objectHoldNotReleased"
        ) =>
        {
            GcsError::Held(message)
        }
        403 => GcsError::Forbidden(message),
        code => GcsError::Status {
            code,
            code_name,
            message,
        },
    }
}

#[derive(Clone)]
struct CachedToken {
    token: String,
    expires_at_ms: u64,
}

/// Blocking GCS JSON API client bound to one transport + credential.
pub struct GcsClient {
    transport: GcsTransport,
    credential: GcsResolvedCredential,
    token: Mutex<Option<CachedToken>>,
    requests: AtomicU64,
    bytes_in: AtomicU64,
}

impl fmt::Debug for GcsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcsClient")
            .field("endpoint", &self.transport.endpoint)
            .field("bucket", &self.transport.bucket)
            .field("prefix", &self.transport.prefix)
            .field("credential", &self.credential.kind)
            .finish_non_exhaustive()
    }
}

impl GcsClient {
    /// Build a client, validating the transport and resolving
    /// credentials locally (no network; tokens are fetched lazily).
    pub fn from_transport(transport: &GcsTransport) -> Result<Self, GcsError> {
        Self::from_transport_with_backend(transport, &crate::credentials::SystemKeychain)
    }

    /// Build a client with an injected keychain backend.
    pub fn from_transport_with_backend(
        transport: &GcsTransport,
        backend: &dyn crate::credentials::KeychainBackend,
    ) -> Result<Self, GcsError> {
        transport.validate()?;
        let credential = transport.credentials.resolve_with(backend)?;
        Ok(Self {
            transport: transport.clone(),
            credential,
            token: Mutex::new(None),
            requests: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn transport(&self) -> &GcsTransport {
        &self.transport
    }

    /// Requests issued by this client instance (including token exchange).
    #[must_use]
    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    /// Response body bytes received by this client instance.
    #[must_use]
    pub fn bytes_in(&self) -> u64 {
        self.bytes_in.load(Ordering::Relaxed)
    }

    fn api_base(&self) -> String {
        self.transport.endpoint.trim_end_matches('/').to_string()
    }

    fn object_name_path(&self, name: &str) -> String {
        oauth::url_encode(&self.transport.full_key(name))
    }

    fn bucket_url(&self, query: &str) -> String {
        let base = format!(
            "{}/storage/v1/b/{}",
            self.api_base(),
            oauth::url_encode(&self.transport.bucket)
        );
        if query.is_empty() {
            base
        } else {
            format!("{base}?{query}")
        }
    }

    fn object_list_url(&self, query: &str) -> String {
        let base = format!(
            "{}/storage/v1/b/{}/o",
            self.api_base(),
            oauth::url_encode(&self.transport.bucket)
        );
        if query.is_empty() {
            base
        } else {
            format!("{base}?{query}")
        }
    }

    fn object_url(&self, name: &str, query: &str) -> String {
        let base = format!(
            "{}/storage/v1/b/{}/o/{}",
            self.api_base(),
            oauth::url_encode(&self.transport.bucket),
            self.object_name_path(name)
        );
        if query.is_empty() {
            base
        } else {
            format!("{base}?{query}")
        }
    }

    fn upload_init_url(&self) -> String {
        format!(
            "{}/upload/storage/v1/b/{}/o?uploadType=resumable",
            self.api_base(),
            oauth::url_encode(&self.transport.bucket)
        )
    }

    fn send_raw(
        &self,
        url: &str,
        token: Option<&str>,
        method: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, GcsError> {
        let client = HttpClient::new(url, token.map(str::to_string))
            .map_err(|error| GcsError::Config(error.to_string()))?;
        let client = client.with_timeout(Duration::from_secs(self.transport.timeout_secs.max(1)));
        let response = client
            .send(method, "", headers, body)
            .map_err(|error| match error {
                crate::error::VaultError::Io(io) => GcsError::Transport(io),
                other => GcsError::Transport(io::Error::other(other.to_string())),
            })?;
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.bytes_in
            .fetch_add(response.body.len() as u64, Ordering::Relaxed);
        Ok(response)
    }

    fn send_unauth_retrying(
        &self,
        url: &str,
        method: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, GcsError> {
        let attempts = self.transport.max_attempts.max(1);
        let mut attempt = 0u32;
        loop {
            let outcome = self.send_raw(url, None, method, headers, body);
            let retry = match outcome {
                Ok(response) if is_retryable_status(response.status) && attempt + 1 < attempts => {
                    true
                }
                Ok(response) => return Ok(response),
                Err(error) if error.retryable() && attempt + 1 < attempts => true,
                Err(error) => return Err(error),
            };
            if retry {
                let delay = self
                    .transport
                    .retry_delay_ms
                    .saturating_mul(1u64 << attempt.min(10));
                if delay > 0 {
                    std::thread::sleep(Duration::from_millis(delay));
                }
                attempt += 1;
            }
        }
    }

    fn access_token(&self) -> Result<String, GcsError> {
        let mut guard = self
            .token
            .lock()
            .map_err(|_| GcsError::Protocol("GCS token lock poisoned".to_string()))?;
        let now = crate::vault::now_ms();
        if let Some(cached) = guard.as_ref() {
            if cached.expires_at_ms > now.saturating_add(TOKEN_EXPIRY_SKEW_MS) {
                return Ok(cached.token.clone());
            }
        }
        let fresh = self.fetch_token(now)?;
        let token = fresh.token.clone();
        *guard = Some(fresh);
        Ok(token)
    }

    fn invalidate_token(&self) {
        if let Ok(mut guard) = self.token.lock() {
            *guard = None;
        }
    }

    #[allow(clippy::too_many_lines)]
    fn fetch_token(&self, now_ms: u64) -> Result<CachedToken, GcsError> {
        match &self.credential.kind {
            GcsCredentialKind::ServiceAccount(account) => {
                let token_url = self
                    .transport
                    .credentials
                    .token_url
                    .clone()
                    .or_else(|| account.token_uri.clone())
                    .unwrap_or_else(|| DEFAULT_TOKEN_URL.to_string());
                validate_url("token_url", &token_url)?;
                let assertion = sign_service_account_jwt(account, &token_url, now_ms)?;
                let params = [
                    ("grant_type", JWT_GRANT_TYPE),
                    ("assertion", assertion.as_str()),
                ];
                let response = oauth::post_form_retrying(
                    &token_url,
                    &params,
                    self.transport.timeout_secs.max(1),
                    self.transport.max_attempts.max(1),
                    self.transport.retry_delay_ms,
                )
                .map_err(|error| match error {
                    oauth::OAuthError::Transport(io) => GcsError::Transport(io),
                    other => GcsError::Unauthorized(other.to_string()),
                })?;
                self.requests.fetch_add(1, Ordering::Relaxed);
                self.bytes_in
                    .fetch_add(response.body.len() as u64, Ordering::Relaxed);
                parse_token_response(&response, now_ms)
            }
            GcsCredentialKind::ExternalAccount(account) => {
                let subject_token = self.external_subject_token(account)?;
                let sts_url = self
                    .transport
                    .credentials
                    .sts_url
                    .clone()
                    .filter(|url| !url.trim().is_empty())
                    .unwrap_or_else(|| {
                        if account.token_url.trim().is_empty() {
                            DEFAULT_STS_URL.to_string()
                        } else {
                            account.token_url.clone()
                        }
                    });
                validate_url("sts_url", &sts_url)?;
                let exchange = serde_json::json!({
                    "grantType": TOKEN_EXCHANGE_GRANT_TYPE,
                    "audience": account.audience,
                    "scope": DEFAULT_SCOPE,
                    "requestedTokenType": ACCESS_TOKEN_TYPE,
                    "subjectTokenType": account.subject_token_type,
                    "subjectToken": subject_token,
                });
                let headers = vec![
                    ("Content-Type".to_string(), "application/json".to_string()),
                    ("Accept".to_string(), "application/json".to_string()),
                ];
                let response = self.send_unauth_retrying(
                    &sts_url,
                    "POST",
                    &headers,
                    Some(exchange.to_string().as_bytes()),
                )?;
                let cached = parse_token_response(&response, now_ms)?;
                let impersonation_url = self
                    .transport
                    .credentials
                    .impersonation_url
                    .clone()
                    .or_else(|| account.service_account_impersonation_url.clone());
                match impersonation_url.filter(|url| !url.trim().is_empty()) {
                    Some(url) => self.impersonate(&url, &cached.token, now_ms),
                    None => Ok(cached),
                }
            }
        }
    }

    fn external_subject_token(&self, account: &GcsExternalAccount) -> Result<String, GcsError> {
        if let Some(reference) = &self.credential.subject_token_ref {
            let secret = crate::credentials::resolve_slot_with(
                reference,
                &crate::credentials::SystemKeychain,
                |name| std::env::var(name).ok(),
                |path| std::fs::read_to_string(path),
            )
            .map_err(|error| GcsError::Credentials(format!("subject_token_ref: {error}")))?
            .ok_or_else(|| {
                GcsError::Credentials(format!(
                    "subject_token_ref `{reference}` is not set in the environment"
                ))
            })?;
            return Ok(secret.expose().trim().to_string());
        }
        if let Some(path) = &account.subject_token_file {
            let token = std::fs::read_to_string(path).map_err(|error| {
                GcsError::Credentials(format!(
                    "cannot read external-account subject token file {}: {error}",
                    path.display()
                ))
            })?;
            return Ok(token.trim().to_string());
        }
        Err(GcsError::Credentials(
            "external-account credentials need credential_source.file or subject_token_ref"
                .to_string(),
        ))
    }

    fn impersonate(
        &self,
        url: &str,
        sts_token: &str,
        now_ms: u64,
    ) -> Result<CachedToken, GcsError> {
        validate_url("impersonation_url", url)?;
        let body = serde_json::json!({"scope": [DEFAULT_SCOPE]});
        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        let response = self.send_raw(
            url,
            Some(sts_token),
            "POST",
            &headers,
            Some(body.to_string().as_bytes()),
        )?;
        if !is_success(response.status) {
            return Err(token_status_error(&response));
        }
        let value: serde_json::Value = serde_json::from_slice(&response.body).map_err(|error| {
            GcsError::Protocol(format!("service-account impersonation JSON: {error}"))
        })?;
        let token = value
            .get("accessToken")
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| {
                GcsError::Protocol("impersonation response missing accessToken".to_string())
            })?;
        Ok(CachedToken {
            token: token.to_string(),
            expires_at_ms: now_ms.saturating_add(3_600_000),
        })
    }

    fn send_authed_retrying(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, GcsError> {
        let attempts = self.transport.max_attempts.max(1);
        let mut attempt = 0u32;
        let mut refreshed = false;
        loop {
            let token = self.access_token()?;
            let outcome = self.send_raw(url, Some(&token), method, headers, body);
            match outcome {
                Ok(response) if response.status == 401 && !refreshed => {
                    refreshed = true;
                    self.invalidate_token();
                }
                Ok(response) if is_retryable_status(response.status) && attempt + 1 < attempts => {
                    self.sleep_backoff(attempt);
                    attempt += 1;
                }
                Ok(response) => return Ok(response),
                Err(error) if error.retryable() && attempt + 1 < attempts => {
                    self.sleep_backoff(attempt);
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn sleep_backoff(&self, attempt: u32) {
        let delay = self
            .transport
            .retry_delay_ms
            .saturating_mul(1u64 << attempt.min(10));
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
    }

    /// List objects under the transport prefix plus `extra_prefix`.
    pub fn list_objects(&self, extra_prefix: &str) -> Result<Vec<GcsObjectInfo>, GcsError> {
        let full_prefix = self.full_prefix(extra_prefix);
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..10_000 {
            let mut query = format!(
                "prefix={}&maxResults=1000&projection=noAcl",
                oauth::url_encode(&full_prefix)
            );
            if let Some(token) = &page_token {
                let _ = write!(query, "&pageToken={}", oauth::url_encode(token));
            }
            let response =
                self.send_authed_retrying("GET", &self.object_list_url(&query), &[], None)?;
            if !is_success(response.status) {
                let error = response_error(&response);
                if matches!(error, GcsError::Status { code: 404, .. }) {
                    return Err(GcsError::NotFound);
                }
                return Err(error);
            }
            let value: serde_json::Value = serde_json::from_slice(&response.body)
                .map_err(|error| GcsError::Protocol(format!("objects.list JSON: {error}")))?;
            if let Some(items) = value.get("items").and_then(serde_json::Value::as_array) {
                for item in items {
                    let Some(name) = item.get("name").and_then(serde_json::Value::as_str) else {
                        continue;
                    };
                    let Some(relative) = name.strip_prefix(&full_prefix) else {
                        continue;
                    };
                    if !valid_object_name(relative) {
                        continue;
                    }
                    out.push(GcsObjectInfo {
                        name: relative.to_string(),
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
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// List soft-deleted objects under the transport prefix plus
    /// `extra_prefix` (`softDeleted=true`).
    pub fn list_soft_deleted(
        &self,
        extra_prefix: &str,
    ) -> Result<Vec<GcsObjectMetadata>, GcsError> {
        let full_prefix = self.full_prefix(extra_prefix);
        let mut out = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..10_000 {
            let mut query = format!(
                "prefix={}&maxResults=1000&projection=full&softDeleted=true",
                oauth::url_encode(&full_prefix)
            );
            if let Some(token) = &page_token {
                let _ = write!(query, "&pageToken={}", oauth::url_encode(token));
            }
            let response =
                self.send_authed_retrying("GET", &self.object_list_url(&query), &[], None)?;
            if !is_success(response.status) {
                return Err(response_error(&response));
            }
            let value: serde_json::Value =
                serde_json::from_slice(&response.body).map_err(|error| {
                    GcsError::Protocol(format!("objects.list soft-deleted JSON: {error}"))
                })?;
            if let Some(items) = value.get("items").and_then(serde_json::Value::as_array) {
                for item in items {
                    if let Some(metadata) = parse_object_metadata(item, &full_prefix) {
                        out.push(metadata);
                    }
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
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn full_prefix(&self, extra_prefix: &str) -> String {
        let base = self.transport.full_key("");
        if extra_prefix.is_empty() {
            base
        } else {
            format!("{base}{extra_prefix}")
        }
    }

    /// Object metadata (`objects.get`), or `None` when absent.
    pub fn stat_object(&self, name: &str) -> Result<Option<GcsObjectMetadata>, GcsError> {
        if !valid_object_name(name) {
            return Err(GcsError::Config(format!(
                "invalid GCS object name `{name}`"
            )));
        }
        let response =
            self.send_authed_retrying("GET", &self.object_url(name, "projection=full"), &[], None)?;
        if response.status == 404 {
            return Ok(None);
        }
        if !is_success(response.status) {
            return Err(response_error(&response));
        }
        let value: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|error| GcsError::Protocol(format!("objects.get JSON: {error}")))?;
        Ok(parse_object_metadata(&value, &self.full_prefix("")))
    }

    /// Object length via metadata, or `None` when absent.
    pub fn head_object(&self, name: &str) -> Result<Option<u64>, GcsError> {
        Ok(self.stat_object(name)?.map(|metadata| metadata.size))
    }

    /// Fetch a whole object (`alt=media`).
    pub fn get_object(&self, name: &str) -> Result<Vec<u8>, GcsError> {
        if !valid_object_name(name) {
            return Err(GcsError::Config(format!(
                "invalid GCS object name `{name}`"
            )));
        }
        let response =
            self.send_authed_retrying("GET", &self.object_url(name, "alt=media"), &[], None)?;
        match response.status {
            200..=299 => Ok(response.body),
            404 => Err(GcsError::NotFound),
            _ => Err(response_error(&response)),
        }
    }

    /// Fetch `[offset, offset + length)` with a `Range` header.
    pub fn get_object_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, GcsError> {
        if !valid_object_name(name) {
            return Err(GcsError::Config(format!(
                "invalid GCS object name `{name}`"
            )));
        }
        if length == 0 {
            return Ok(Vec::new());
        }
        let Some(end) = offset.checked_add(length - 1) else {
            return Err(GcsError::Config(format!(
                "range overflow: offset {offset} + length {length}"
            )));
        };
        let headers = vec![("Range".to_string(), format!("bytes={offset}-{end}"))];
        let response =
            self.send_authed_retrying("GET", &self.object_url(name, "alt=media"), &headers, None)?;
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
            404 => Err(GcsError::NotFound),
            _ => Err(response_error(&response)),
        }
    }

    /// Upload an object using a resumable upload session (always
    /// metadata-capable; small objects finish in one chunk).
    pub fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), GcsError> {
        let options = GcsPutOptions {
            storage_class: self.transport.storage_class.clone(),
            temporary_hold: false,
            event_based_hold: false,
        };
        self.put_object_with_options(name, bytes, &options)
    }

    /// Upload an object with explicit storage class / hold options.
    pub fn put_object_with_options(
        &self,
        name: &str,
        bytes: &[u8],
        options: &GcsPutOptions,
    ) -> Result<(), GcsError> {
        if !valid_object_name(name) {
            return Err(GcsError::Config(format!(
                "invalid GCS object name `{name}`"
            )));
        }
        if let Some(class) = &options.storage_class {
            validate_storage_class(class)?;
        }
        let mut metadata = serde_json::json!({"name": self.transport.full_key(name)});
        if let Some(class) = &options.storage_class {
            metadata["storageClass"] = serde_json::json!(class.trim().to_ascii_uppercase());
        }
        if options.temporary_hold {
            metadata["temporaryHold"] = serde_json::json!(true);
        }
        if options.event_based_hold {
            metadata["eventBasedHold"] = serde_json::json!(true);
        }
        let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let headers = vec![
            (
                "Content-Type".to_string(),
                "application/json; charset=UTF-8".to_string(),
            ),
            (
                "X-Upload-Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
            ("X-Upload-Content-Length".to_string(), total.to_string()),
        ];
        let initiate = self.send_authed_retrying(
            "POST",
            &self.upload_init_url(),
            &headers,
            Some(metadata.to_string().as_bytes()),
        )?;
        if !is_success(initiate.status) {
            return Err(response_error(&initiate));
        }
        let location = initiate
            .header("location")
            .ok_or_else(|| GcsError::Protocol("resumable upload missing Location".to_string()))?;
        let upload_url = resolve_location(&self.api_base(), location);
        if total == 0 {
            let chunk_headers = vec![
                (
                    "Content-Type".to_string(),
                    "application/octet-stream".to_string(),
                ),
                ("Content-Range".to_string(), "bytes */0".to_string()),
            ];
            let response =
                self.send_authed_retrying("PUT", &upload_url, &chunk_headers, Some(&[]))?;
            return if is_success(response.status) {
                Ok(())
            } else {
                Err(response_error(&response))
            };
        }
        let chunk_size = usize::try_from(self.transport.chunk_size.max(1)).unwrap_or(usize::MAX);
        let mut offset = 0usize;
        while offset < bytes.len() {
            let end = (offset + chunk_size).min(bytes.len());
            let chunk = &bytes[offset..end];
            let content_range = format!("bytes {offset}-{}/{total}", end - 1);
            let chunk_headers = vec![
                (
                    "Content-Type".to_string(),
                    "application/octet-stream".to_string(),
                ),
                ("Content-Range".to_string(), content_range),
            ];
            let response =
                self.send_authed_retrying("PUT", &upload_url, &chunk_headers, Some(chunk))?;
            if is_success(response.status) {
                return Ok(());
            }
            if response.status == 308 {
                // Resume Incomplete: the server acknowledged up to the
                // byte named in the Range header.
                if let Some(range) = response.header("range") {
                    if let Some(last) = parse_resume_range(range) {
                        offset = last.saturating_add(1);
                        continue;
                    }
                }
                return Err(GcsError::Protocol(
                    "resumable 308 response missing Range header".to_string(),
                ));
            }
            return Err(response_error(&response));
        }
        Ok(())
    }

    /// Delete an object (idempotent: missing is success). Objects
    /// under a retention policy or hold return [`GcsError::Held`]; on
    /// buckets with soft-delete enabled the object moves to the
    /// soft-deleted state.
    pub fn delete_object(&self, name: &str) -> Result<(), GcsError> {
        if !valid_object_name(name) {
            return Err(GcsError::Config(format!(
                "invalid GCS object name `{name}`"
            )));
        }
        let response =
            self.send_authed_retrying("DELETE", &self.object_url(name, ""), &[], None)?;
        if is_success(response.status) || response.status == 404 {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Restore a soft-deleted object (`objects.restore`).
    pub fn restore_object(&self, name: &str) -> Result<(), GcsError> {
        if !valid_object_name(name) {
            return Err(GcsError::Config(format!(
                "invalid GCS object name `{name}`"
            )));
        }
        let url = format!("{}/restore", self.object_url(name, ""));
        let response = self.send_authed_retrying("POST", &url, &[], Some(&[]))?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Set or clear object holds (`objects.patch`). Passing `None`
    /// leaves that hold unchanged.
    pub fn set_holds(
        &self,
        name: &str,
        temporary_hold: Option<bool>,
        event_based_hold: Option<bool>,
    ) -> Result<(), GcsError> {
        if !valid_object_name(name) {
            return Err(GcsError::Config(format!(
                "invalid GCS object name `{name}`"
            )));
        }
        if temporary_hold.is_none() && event_based_hold.is_none() {
            return Err(GcsError::Config(
                "set_holds requires temporary_hold and/or event_based_hold".to_string(),
            ));
        }
        let mut body = serde_json::Map::new();
        if let Some(hold) = temporary_hold {
            body.insert("temporaryHold".to_string(), serde_json::json!(hold));
        }
        if let Some(hold) = event_based_hold {
            body.insert("eventBasedHold".to_string(), serde_json::json!(hold));
        }
        let headers = vec![(
            "Content-Type".to_string(),
            "application/json; charset=UTF-8".to_string(),
        )];
        let response = self.send_authed_retrying(
            "PATCH",
            &self.object_url(name, "projection=full"),
            &headers,
            Some(serde_json::Value::Object(body).to_string().as_bytes()),
        )?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Read object holds (`(temporary_hold, event_based_hold)`), or
    /// `None` when the object is absent.
    pub fn get_holds(&self, name: &str) -> Result<Option<(bool, bool)>, GcsError> {
        Ok(self
            .stat_object(name)?
            .map(|metadata| (metadata.temporary_hold, metadata.event_based_hold)))
    }

    /// Read the bucket's retention and soft-delete policy.
    pub fn get_bucket(&self) -> Result<GcsBucketInfo, GcsError> {
        let response =
            self.send_authed_retrying("GET", &self.bucket_url("projection=full"), &[], None)?;
        if response.status == 404 {
            return Err(GcsError::NotFound);
        }
        if !is_success(response.status) {
            return Err(response_error(&response));
        }
        let value: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|error| GcsError::Protocol(format!("buckets.get JSON: {error}")))?;
        Ok(parse_bucket_info(&value))
    }

    /// Set the bucket's retention period (`buckets.patch`, seconds).
    pub fn put_bucket_retention(&self, period_secs: u64) -> Result<(), GcsError> {
        if period_secs == 0 {
            return Err(GcsError::Config(
                "retention period must be at least 1 second".to_string(),
            ));
        }
        let body = serde_json::json!({
            "retentionPolicy": {"retentionPeriod": period_secs.to_string()},
        });
        let headers = vec![(
            "Content-Type".to_string(),
            "application/json; charset=UTF-8".to_string(),
        )];
        let response = self.send_authed_retrying(
            "PATCH",
            &self.bucket_url("projection=full"),
            &headers,
            Some(body.to_string().as_bytes()),
        )?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Create the bucket (idempotent: an existing bucket is OK).
    pub fn create_bucket(&self) -> Result<(), GcsError> {
        let query = self
            .transport
            .project
            .as_deref()
            .filter(|project| !project.trim().is_empty())
            .map(|project| format!("project={}", oauth::url_encode(project.trim())))
            .unwrap_or_default();
        let url = if query.is_empty() {
            format!("{}/storage/v1/b", self.api_base())
        } else {
            format!("{}/storage/v1/b?{query}", self.api_base())
        };
        let body = serde_json::json!({"name": self.transport.bucket});
        let headers = vec![(
            "Content-Type".to_string(),
            "application/json; charset=UTF-8".to_string(),
        )];
        let response =
            self.send_authed_retrying("POST", &url, &headers, Some(body.to_string().as_bytes()))?;
        match response.status {
            200..=299 | 409 => Ok(()),
            _ => Err(response_error(&response)),
        }
    }
}

fn sign_service_account_jwt(
    account: &GcsServiceAccount,
    audience: &str,
    now_ms: u64,
) -> Result<String, GcsError> {
    let now_secs = now_ms / 1000;
    let header = serde_json::json!({"alg": "RS256", "typ": "JWT"});
    let claims = serde_json::json!({
        "iss": account.client_email,
        "scope": DEFAULT_SCOPE,
        "aud": audience,
        "iat": now_secs,
        "exp": now_secs + 3_600,
    });
    let header_bytes = serde_json::to_vec(&header)
        .map_err(|error| GcsError::Protocol(format!("JWT header: {error}")))?;
    let claims_bytes = serde_json::to_vec(&claims)
        .map_err(|error| GcsError::Protocol(format!("JWT claims: {error}")))?;
    let signing_input = format!(
        "{}.{}",
        oauth::base64url_nopad(&header_bytes),
        oauth::base64url_nopad(&claims_bytes)
    );
    let signature = rs256_sign(&account.private_key_pem, signing_input.as_bytes())?;
    Ok(format!(
        "{signing_input}.{}",
        oauth::base64url_nopad(&signature)
    ))
}

fn rs256_sign(private_key_pem: &str, message: &[u8]) -> Result<Vec<u8>, GcsError> {
    use rsa::pkcs1::DecodeRsaPrivateKey as _;
    use rsa::pkcs8::DecodePrivateKey as _;
    let key = rsa::PrivateKey::from_pkcs8_pem(private_key_pem)
        .or_else(|_| rsa::PrivateKey::from_pkcs1_pem(private_key_pem))
        .map_err(|error| {
            GcsError::Credentials(format!("invalid service-account private key: {error}"))
        })?;
    let digest = Sha256::digest(message);
    key.sign(rsa::Pkcs1v15Sign::new::<Sha256>(), digest.as_slice())
        .map_err(|error| {
            GcsError::Credentials(format!("service-account JWT signing failed: {error}"))
        })
}

fn parse_token_response(response: &HttpResponse, now_ms: u64) -> Result<CachedToken, GcsError> {
    if !is_success(response.status) {
        return Err(token_status_error(response));
    }
    let value: serde_json::Value = serde_json::from_slice(&response.body)
        .map_err(|error| GcsError::Protocol(format!("token response JSON: {error}")))?;
    let token = value
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| GcsError::Protocol("token response missing access_token".to_string()))?;
    let expires_in = value
        .get("expires_in")
        .and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
        })
        .unwrap_or(3_600);
    Ok(CachedToken {
        token: token.to_string(),
        expires_at_ms: now_ms.saturating_add(expires_in.saturating_mul(1_000)),
    })
}

fn token_status_error(response: &HttpResponse) -> GcsError {
    let body = String::from_utf8_lossy(&response.body);
    let message = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| {
            value
                .get("error_description")
                .and_then(serde_json::Value::as_str)
                .or_else(|| value.get("error").and_then(serde_json::Value::as_str))
                .map(str::to_string)
        })
        .unwrap_or_else(|| truncate(&body, 200));
    if matches!(response.status, 400 | 401 | 403) {
        GcsError::Unauthorized(truncate(&message, 200))
    } else {
        GcsError::Status {
            code: response.status,
            code_name: String::new(),
            message: truncate(&message, 200),
        }
    }
}

fn resolve_location(base: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        location.to_string()
    } else if location.starts_with('/') {
        if let Some((scheme, rest)) = base.split_once("://") {
            let authority = rest.split('/').next().unwrap_or(rest);
            format!("{scheme}://{authority}{location}")
        } else {
            format!("{}{location}", base.trim_end_matches('/'))
        }
    } else {
        format!(
            "{}/{}",
            base.trim_end_matches('/'),
            location.trim_start_matches('/')
        )
    }
}

fn parse_resume_range(value: &str) -> Option<usize> {
    let trimmed = value.trim();
    let rest = trimmed.strip_prefix("bytes=")?;
    let (_, last) = rest.split_once('-')?;
    last.trim().parse::<usize>().ok()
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

fn json_bool(value: Option<&serde_json::Value>) -> bool {
    value.and_then(serde_json::Value::as_bool).unwrap_or(false)
}

fn parse_object_metadata(
    value: &serde_json::Value,
    strip_prefix: &str,
) -> Option<GcsObjectMetadata> {
    let full_name = value.get("name").and_then(serde_json::Value::as_str)?;
    let name = full_name
        .strip_prefix(strip_prefix)
        .unwrap_or(full_name)
        .to_string();
    Some(GcsObjectMetadata {
        name,
        size: json_u64(value.get("size")),
        generation: optional_str(value, "generation"),
        storage_class: optional_str(value, "storageClass"),
        temporary_hold: json_bool(value.get("temporaryHold")),
        event_based_hold: json_bool(value.get("eventBasedHold")),
        soft_deleted: value.get("softDeleteTime").is_some(),
        soft_delete_time: optional_str(value, "softDeleteTime"),
        hard_delete_time: optional_str(value, "hardDeleteTime"),
        retention_expiration_time: optional_str(value, "retentionExpirationTime"),
    })
}

fn parse_bucket_info(value: &serde_json::Value) -> GcsBucketInfo {
    let retention = value.get("retentionPolicy");
    let retention_period_secs = retention
        .and_then(|policy| policy.get("retentionPeriod"))
        .and_then(|value| {
            value
                .as_str()
                .and_then(|text| text.parse::<u64>().ok())
                .or_else(|| value.as_u64())
        });
    let retention_locked = retention.is_some_and(|policy| json_bool(policy.get("isLocked")));
    let soft_delete_retention_secs = value
        .get("softDeletePolicy")
        .and_then(|policy| policy.get("retentionDurationSeconds"))
        .and_then(|value| {
            value
                .as_str()
                .and_then(|text| text.parse::<u64>().ok())
                .or_else(|| value.as_u64())
        });
    GcsBucketInfo {
        name: value
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string(),
        location: optional_str(value, "location"),
        storage_class: optional_str(value, "storageClass"),
        retention_period_secs,
        retention_locked,
        soft_delete_retention_secs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: &str = include_str!("../tests/fixtures/gcs/test-service-account.pem");

    #[test]
    fn rs256_signature_verifies_with_public_key() {
        use rsa::pkcs8::DecodePublicKey as _;
        let signature = rs256_sign(TEST_KEY, b"header.payload").expect("sign");
        let public_pem = include_str!("../tests/fixtures/gcs/test-service-account.pub.pem");
        let public = rsa::PublicKey::from_public_key_pem(public_pem).expect("public key");
        let digest = Sha256::digest(b"header.payload");
        public
            .verify(
                rsa::Pkcs1v15Sign::new::<Sha256>(),
                digest.as_slice(),
                &signature,
            )
            .expect("signature verifies");
    }

    #[test]
    fn service_account_jwt_has_expected_claims() {
        let account = GcsServiceAccount {
            client_email: "limnium@example.iam.gserviceaccount.com".to_string(),
            private_key_pem: TEST_KEY.to_string(),
            token_uri: Some("http://127.0.0.1:1/token".to_string()),
            project_id: Some("limnium-test".to_string()),
        };
        let jwt = sign_service_account_jwt(&account, "http://127.0.0.1:1/token", 1_700_000_000_000)
            .expect("jwt");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_ne!(parts[2], "");
        assert_eq!(
            base64url_decode(parts[0]),
            br#"{"alg":"RS256","typ":"JWT"}"#
        );
        let claims = String::from_utf8(base64url_decode(parts[1])).expect("claims utf8");
        assert!(claims.contains("limnium@example.iam.gserviceaccount.com"));
        assert!(claims.contains("1700000000"));
        assert!(claims.contains("1700003600"));
    }

    fn base64url_decode(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = Vec::new();
        let mut buffer = 0u32;
        let mut bits = 0u32;
        for byte in text.bytes() {
            let index = ALPHABET
                .iter()
                .position(|candidate| *candidate == byte)
                .expect("base64url alphabet") as u32;
            buffer = (buffer << 6) | index;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buffer >> bits) & 0xFF) as u8);
            }
        }
        out
    }

    #[test]
    fn credential_json_parses_service_and_external_accounts() {
        let service = format!(
            r#"{{"type":"service_account","client_email":"a@b.iam.gserviceaccount.com","private_key":"{}","token_uri":"http://127.0.0.1:9/token"}}"#,
            TEST_KEY.replace("\r\n", "\n").replace('\n', "\\n")
        );
        match parse_credential_json(&service).expect("service") {
            GcsCredentialKind::ServiceAccount(account) => {
                assert_eq!(account.client_email, "a@b.iam.gserviceaccount.com");
                assert_eq!(
                    account.token_uri.as_deref(),
                    Some("http://127.0.0.1:9/token")
                );
            }
            GcsCredentialKind::ExternalAccount(_) => panic!("wrong kind"),
        }
        let external = r#"{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":"http://127.0.0.1:9/sts","credential_source":{"file":"/tmp/subject.token"}}"#;
        match parse_credential_json(external).expect("external") {
            GcsCredentialKind::ExternalAccount(account) => {
                assert_eq!(account.audience, "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x");
                assert_eq!(
                    account.subject_token_file,
                    Some(PathBuf::from("/tmp/subject.token"))
                );
            }
            GcsCredentialKind::ServiceAccount(_) => panic!("wrong kind"),
        }
        assert!(parse_credential_json(r#"{"type":"authorized_user"}"#).is_err());
    }

    #[test]
    fn location_resolution_handles_absolute_and_relative() {
        assert_eq!(
            resolve_location("http://127.0.0.1:4443", "/upload/x?y=1"),
            "http://127.0.0.1:4443/upload/x?y=1"
        );
        assert_eq!(
            resolve_location("http://127.0.0.1:4443", "upload/x"),
            "http://127.0.0.1:4443/upload/x"
        );
        assert_eq!(
            resolve_location("http://127.0.0.1:4443", "http://other/up"),
            "http://other/up"
        );
    }

    #[test]
    fn transport_validation_rejects_bad_storage_class_and_prefix() {
        let mut transport = GcsTransport::new("limnium-test");
        transport.validate().expect("default valid");
        transport.storage_class = Some("GLACIER".to_string());
        assert!(transport.validate().is_err());
        transport.storage_class = Some("nearline".to_string());
        transport.validate().expect("case-insensitive class");
        transport.prefix = "../escape".to_string();
        assert!(transport.validate().is_err());
    }

    #[test]
    fn resume_range_parsing() {
        assert_eq!(parse_resume_range("bytes=0-1023"), Some(1023));
        assert_eq!(parse_resume_range("bytes=0-0"), Some(0));
        assert_eq!(parse_resume_range("garbage"), None);
    }
}
