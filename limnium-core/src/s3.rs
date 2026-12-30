//! Opt-in S3-compatible object storage client (#89): AWS S3, Backblaze
//! B2's S3 gateway, Cloudflare R2, `MinIO`, Ceph RGW, Garage.
//!
//! Pure Rust over the std TCP HTTP/1.1 client in [`crate::http`]: AWS
//! Signature Version 4 request signing ([`crate::sigv4`]), list/put/
//! ranged-get/head/delete, multipart uploads for large slabs, bounded
//! retries with exponential backoff, and the S3 archive-class restore
//! request/status hooks (`RestoreObject` + `HeadObject`).
//!
//! Network activity only happens when a transport is explicitly
//! configured and an operation is requested — the default build makes
//! zero network calls.
//!
//! Credentials are never embedded in `providers.json` or logs: the
//! transport stores a [`S3CredentialRef`] (credential references —
//! `env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT` — and/or a
//! credentials-file path; bare names in the `*_env` fields remain
//! environment variable names), resolved at call time, and
//! [`S3Credentials`] has a redacted `Debug` implementation.
//!
//! TLS: `http://` and `https://` endpoints are both accepted. HTTPS
//! runs in-process over rustls with the pure-Rust `RustCrypto` provider
//! and the OS native trust store (see [`crate::http`]); `http://` remains
//! available for a local proxy/gateway or a private-network endpoint.

use std::fmt::{self, Write as _};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::http::{Endpoint, HttpClient, HttpResponse};
use crate::redundancy::ObjectLockMode;
use crate::sigv4::{self, SigV4Signer, EMPTY_SHA256};

/// Default region when a transport does not name one.
pub const DEFAULT_REGION: &str = "us-east-1";
/// Default multipart threshold: 16 MiB.
pub const DEFAULT_MULTIPART_THRESHOLD: u64 = 16 * 1024 * 1024;
/// Default multipart part size: 8 MiB (AWS requires ≥ 5 MiB for parts
/// beyond the last).
pub const DEFAULT_PART_SIZE: u64 = 8 * 1024 * 1024;
/// Default attempt count for retryable failures.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// Default base retry delay in milliseconds.
pub const DEFAULT_RETRY_DELAY_MS: u64 = 200;

/// Resolved S3 credentials. `Debug` redacts every secret field.
#[derive(Clone, PartialEq, Eq)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Portable credential reference stored in `providers.json`: variable
/// names/credential references and/or a shared-credentials file path —
/// never secret values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3CredentialRef {
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) or bare environment variable name
    /// holding the access key id (default `AWS_ACCESS_KEY_ID`).
    #[serde(default = "default_access_env")]
    pub access_key_env: String,
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) or bare environment variable name
    /// holding the secret access key (default `AWS_SECRET_ACCESS_KEY`).
    #[serde(default = "default_secret_env")]
    pub secret_key_env: String,
    /// Optional credential reference or environment variable holding a
    /// session token.
    #[serde(default)]
    pub session_token_env: Option<String>,
    /// Optional AWS-style INI credentials file (`[profile]` sections).
    #[serde(default)]
    pub credentials_file: Option<PathBuf>,
    /// Profile inside `credentials_file` (default `default`, or
    /// `$AWS_PROFILE`).
    #[serde(default)]
    pub profile: Option<String>,
}

impl Default for S3CredentialRef {
    fn default() -> Self {
        Self {
            access_key_env: default_access_env(),
            secret_key_env: default_secret_env(),
            session_token_env: None,
            credentials_file: None,
            profile: None,
        }
    }
}

fn default_access_env() -> String {
    "AWS_ACCESS_KEY_ID".to_string()
}

fn default_secret_env() -> String {
    "AWS_SECRET_ACCESS_KEY".to_string()
}

impl S3CredentialRef {
    /// Resolve credentials from the referenced environment variables, files,
    /// or OS keychain entries, then an optional credentials file. Error
    /// messages name references/variables/paths, never values.
    pub fn resolve(&self) -> Result<S3Credentials, S3Error> {
        self.resolve_with(&crate::credentials::SystemKeychain)
    }

    /// Resolve with an injected keychain backend (tests inject an in-memory
    /// backend so they never touch a real OS keychain).
    pub fn resolve_with(
        &self,
        backend: &dyn crate::credentials::KeychainBackend,
    ) -> Result<S3Credentials, S3Error> {
        if self.access_key_env.trim().is_empty() || self.secret_key_env.trim().is_empty() {
            return Err(S3Error::Credentials(
                "credential environment variable names must not be empty".to_string(),
            ));
        }
        let env_access = slot_value(&self.access_key_env, "access_key_env", backend)?;
        let env_secret = slot_value(&self.secret_key_env, "secret_key_env", backend)?;
        match (env_access, env_secret) {
            (Some(access_key_id), Some(secret_access_key)) => {
                let session_token = match self
                    .session_token_env
                    .as_deref()
                    .filter(|slot| !slot.trim().is_empty())
                {
                    Some(slot) => slot_value(slot, "session_token_env", backend)?
                        .map(|secret| secret.expose().to_string()),
                    None => None,
                };
                return Ok(S3Credentials {
                    access_key_id: access_key_id.expose().to_string(),
                    secret_access_key: secret_access_key.expose().to_string(),
                    session_token,
                });
            }
            (Some(_), None) => {
                return Err(S3Error::Credentials(format!(
                    "incomplete S3 credentials: {} is set but {} is empty or missing",
                    self.access_key_env, self.secret_key_env
                )));
            }
            (None, Some(_)) => {
                return Err(S3Error::Credentials(format!(
                    "incomplete S3 credentials: {} is set but {} is empty or missing",
                    self.secret_key_env, self.access_key_env
                )));
            }
            (None, None) => {}
        }
        if let Some(path) = &self.credentials_file {
            return read_credentials_file(path, self.profile.as_deref());
        }
        Err(S3Error::Credentials(format!(
            "missing S3 credentials: set {} and {} (or configure credentials_file)",
            self.access_key_env, self.secret_key_env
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
) -> Result<Option<crate::credentials::SecretString>, S3Error> {
    crate::credentials::resolve_slot_with(
        value,
        backend,
        |name| std::env::var(name).ok(),
        |path| std::fs::read_to_string(path),
    )
    .map_err(|error| S3Error::Credentials(format!("{field}: {error}")))
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn read_credentials_file(path: &Path, profile: Option<&str>) -> Result<S3Credentials, S3Error> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        S3Error::Credentials(format!(
            "cannot read S3 credentials file {}: {error}",
            path.display()
        ))
    })?;
    let selected = profile
        .map(str::to_string)
        .or_else(|| non_empty_env("AWS_PROFILE"))
        .unwrap_or_else(|| "default".to_string());
    let mut current_section = String::new();
    let mut access_key: Option<String> = None;
    let mut secret_key: Option<String> = None;
    let mut session_token: Option<String> = None;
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
            "aws_access_key_id" => access_key = Some(value),
            "aws_secret_access_key" => secret_key = Some(value),
            "aws_session_token" => session_token = Some(value),
            _ => {}
        }
    }
    if !found_section {
        return Err(S3Error::Credentials(format!(
            "profile `{selected}` not found in S3 credentials file {}",
            path.display()
        )));
    }
    match (access_key, secret_key) {
        (Some(access_key_id), Some(secret_access_key))
            if !access_key_id.is_empty() && !secret_access_key.is_empty() =>
        {
            Ok(S3Credentials {
                access_key_id,
                secret_access_key,
                session_token: session_token.filter(|value| !value.is_empty()),
            })
        }
        _ => Err(S3Error::Credentials(format!(
            "profile `{selected}` in {} lacks aws_access_key_id / aws_secret_access_key",
            path.display()
        ))),
    }
}

/// Archive-class restore request settings (`RestoreObject` + poll).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3RestoreConfig {
    /// Days the restored copy stays available (`Days` element).
    #[serde(default = "default_restore_days")]
    pub days: u32,
    /// `Standard`, `Expedited`, or `Bulk`.
    #[serde(default = "default_restore_tier")]
    pub tier: String,
    /// `HeadObject` polls per read call before reporting pending.
    #[serde(default = "default_restore_poll_attempts")]
    pub poll_attempts: u32,
    /// Delay between polls (milliseconds).
    #[serde(default = "default_restore_poll_interval_ms")]
    pub poll_interval_ms: u64,
}

impl Default for S3RestoreConfig {
    fn default() -> Self {
        Self {
            days: default_restore_days(),
            tier: default_restore_tier(),
            poll_attempts: default_restore_poll_attempts(),
            poll_interval_ms: default_restore_poll_interval_ms(),
        }
    }
}

fn default_restore_days() -> u32 {
    7
}

fn default_restore_tier() -> String {
    "Standard".to_string()
}

fn default_restore_poll_attempts() -> u32 {
    1
}

fn default_restore_poll_interval_ms() -> u64 {
    1_000
}

/// S3-compatible endpoint configuration stored in `providers.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3Transport {
    /// Endpoint URL (`http://host[:port]`; TLS terminates in a proxy).
    pub endpoint: String,
    /// Bucket name.
    pub bucket: String,
    /// Signing region.
    #[serde(default = "default_region")]
    pub region: String,
    /// Key prefix for Limnium objects (slab names are appended).
    #[serde(default)]
    pub prefix: String,
    /// Path-style addressing (`/bucket/key`); virtual-host style is not
    /// supported in this build.
    #[serde(default = "default_path_style")]
    pub path_style: bool,
    /// Optional S3 storage class sent on PUT (`STANDARD`,
    /// `STANDARD_IA`, `GLACIER_IR`, `GLACIER`, `DEEP_ARCHIVE`).
    #[serde(default)]
    pub object_class: Option<String>,
    /// Credential reference (env var names / credentials file path).
    #[serde(default)]
    pub credentials: S3CredentialRef,
    /// Attempts per request for retryable failures (minimum 1).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    /// Base retry delay in milliseconds (exponential).
    #[serde(default = "default_retry_delay_ms")]
    pub retry_delay_ms: u64,
    /// Objects at or above this size use multipart upload.
    #[serde(default = "default_multipart_threshold")]
    pub multipart_threshold: u64,
    /// Multipart part size in bytes.
    #[serde(default = "default_part_size")]
    pub part_size: u64,
    /// Archive-class restore-request/poll settings; required for reads
    /// from `GLACIER`/`DEEP_ARCHIVE` objects.
    #[serde(default)]
    pub restore: Option<S3RestoreConfig>,
}

fn default_region() -> String {
    DEFAULT_REGION.to_string()
}

fn default_path_style() -> bool {
    true
}

fn default_max_attempts() -> u32 {
    DEFAULT_MAX_ATTEMPTS
}

fn default_retry_delay_ms() -> u64 {
    DEFAULT_RETRY_DELAY_MS
}

fn default_multipart_threshold() -> u64 {
    DEFAULT_MULTIPART_THRESHOLD
}

fn default_part_size() -> u64 {
    DEFAULT_PART_SIZE
}

impl S3Transport {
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

    /// Whether objects written/read by this transport need a restore
    /// request before GET (`GLACIER` / `DEEP_ARCHIVE`).
    #[must_use]
    pub fn needs_restore(&self) -> bool {
        self.object_class.as_deref().is_some_and(|class| {
            matches!(
                class.to_ascii_uppercase().as_str(),
                "GLACIER" | "DEEP_ARCHIVE"
            )
        })
    }

    /// Validate configuration without touching credentials or network.
    pub fn validate(&self) -> Result<(), S3Error> {
        let endpoint = self.endpoint.trim();
        if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
            return Err(S3Error::Config(format!(
                "S3 endpoint must start with http:// or https://: {endpoint}"
            )));
        }
        let parsed =
            Endpoint::parse(endpoint).map_err(|error| S3Error::Config(error.to_string()))?;
        if parsed.has_base_path() {
            return Err(S3Error::Config(
                "S3 endpoint must be scheme://host[:port] without a path; use `prefix`".to_string(),
            ));
        }
        if !valid_bucket(&self.bucket) {
            return Err(S3Error::Config(format!(
                "invalid S3 bucket name `{}` (letters, digits, '-', '_', '.' only)",
                self.bucket
            )));
        }
        if self.region.trim().is_empty()
            || !self
                .region
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(S3Error::Config(format!(
                "invalid S3 region `{}`",
                self.region
            )));
        }
        if !valid_prefix(&self.prefix) {
            return Err(S3Error::Config(format!(
                "invalid S3 key prefix `{}` (no '..' segments, backslashes, or control characters)",
                self.prefix
            )));
        }
        if !self.path_style {
            return Err(S3Error::Config(
                "virtual-host style is not supported in this build; use path-style endpoints"
                    .to_string(),
            ));
        }
        if let Some(class) = &self.object_class {
            if class.is_empty()
                || !class
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(S3Error::Config(format!(
                    "invalid S3 object storage class `{class}`"
                )));
            }
        }
        if self.max_attempts == 0 {
            return Err(S3Error::Config(
                "max_attempts must be at least 1".to_string(),
            ));
        }
        if self.part_size == 0 {
            return Err(S3Error::Config("part_size must be > 0".to_string()));
        }
        if self.multipart_threshold == 0 {
            return Err(S3Error::Config(
                "multipart_threshold must be > 0".to_string(),
            ));
        }
        if let Some(restore) = &self.restore {
            if restore.days == 0 {
                return Err(S3Error::Config(
                    "restore.days must be at least 1".to_string(),
                ));
            }
            let tier = restore.tier.to_ascii_lowercase();
            if !matches!(tier.as_str(), "standard" | "expedited" | "bulk") {
                return Err(S3Error::Config(format!(
                    "invalid restore tier `{}` (Standard | Expedited | Bulk)",
                    restore.tier
                )));
            }
        }
        validate_credentials(&self.credentials)
    }
}

fn validate_credentials(credentials: &S3CredentialRef) -> Result<(), S3Error> {
    if credentials.access_key_env.trim().is_empty() || credentials.secret_key_env.trim().is_empty()
    {
        return Err(S3Error::Config(
            "credential environment variable names must not be empty".to_string(),
        ));
    }
    for (field, value) in [
        ("access_key_env", &credentials.access_key_env),
        ("secret_key_env", &credentials.secret_key_env),
    ] {
        crate::credentials::validate_slot(value)
            .map_err(|error| S3Error::Config(format!("{field}: {error}")))?;
    }
    if let Some(slot) = &credentials.session_token_env {
        if !slot.trim().is_empty() {
            crate::credentials::validate_slot(slot)
                .map_err(|error| S3Error::Config(format!("session_token_env: {error}")))?;
        }
    }
    Ok(())
}

fn valid_bucket(bucket: &str) -> bool {
    !bucket.is_empty()
        && bucket.len() <= 255
        && bucket != "."
        && bucket != ".."
        && !bucket.contains("..")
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

/// S3 client errors (never carry credentials or signatures).
#[derive(Debug)]
pub enum S3Error {
    /// Configuration invalid (scheme, bucket, prefix, ...).
    Config(String),
    /// Credentials missing or unreadable.
    Credentials(String),
    /// Object not found.
    NotFound,
    /// Non-success HTTP status with parsed S3 error code/message.
    Status {
        code: u16,
        code_name: String,
        message: String,
    },
    /// Transport / connection failure.
    Transport(io::Error),
    /// Malformed response.
    Protocol(String),
}

impl fmt::Display for S3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "S3 config: {message}"),
            Self::Credentials(message) => write!(f, "S3 credentials: {message}"),
            Self::NotFound => write!(f, "S3 object not found"),
            Self::Status {
                code,
                code_name,
                message,
            } => {
                if code_name.is_empty() {
                    write!(f, "S3 HTTP {code}: {message}")
                } else {
                    write!(f, "S3 HTTP {code} {code_name}: {message}")
                }
            }
            Self::Transport(error) => write!(f, "S3 transport: {error}"),
            Self::Protocol(message) => write!(f, "S3 protocol: {message}"),
        }
    }
}

impl std::error::Error for S3Error {}

impl From<io::Error> for S3Error {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<S3Error> for crate::error::VaultError {
    fn from(error: S3Error) -> Self {
        Self::Corrupt(format!("s3: {error}"))
    }
}

impl From<S3Error> for limnifs_core::fetch::LocatorError {
    fn from(error: S3Error) -> Self {
        match error {
            S3Error::NotFound => Self::NotFound,
            S3Error::Status {
                code,
                code_name,
                message,
            } => {
                let body = if code_name.is_empty() {
                    message
                } else {
                    format!("{code_name}: {message}")
                };
                Self::Status { code, body }
            }
            S3Error::Transport(error) => Self::Io(error),
            other => Self::Io(io::Error::other(other.to_string())),
        }
    }
}

impl S3Error {
    /// True when this error is a not-found response.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound | Self::Status { code: 404, .. })
    }

    /// True when this error is a `NoSuchBucket` 404.
    #[must_use]
    pub fn is_no_such_bucket(&self) -> bool {
        matches!(self, Self::Status { code: 404, code_name, .. } if code_name == "NoSuchBucket")
    }

    /// True when the provider refused the operation with
    /// `AccessDenied` / HTTP 403 (locked-object deletes, retention
    /// changes without permission).
    #[must_use]
    pub fn is_access_denied(&self) -> bool {
        matches!(
            self,
            Self::Status {
                code,
                code_name,
                ..
            } if *code == 403 || code_name == "AccessDenied"
        )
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

/// One listed object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3ObjectInfo {
    /// Full bucket key.
    pub key: String,
    /// Key relative to the transport prefix.
    pub name: String,
    /// Object size in bytes.
    pub size: u64,
}

/// One completed part of an in-progress S3 multipart upload
/// (`ListParts`, #249).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3PartInfo {
    /// 1-based part number.
    pub part_number: u32,
    /// Part `ETag` as returned by the provider (quotes included).
    pub etag: String,
    /// Part size in bytes.
    pub size: u64,
}

/// One in-progress multipart upload (`ListMultipartUploads`, #249).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3MultipartUpload {
    /// Full bucket key of the upload.
    pub key: String,
    /// Provider upload id.
    pub upload_id: String,
}

struct MultipartHandle {
    upload_id: String,
    parts: Vec<(u32, String)>,
}

impl MultipartHandle {
    fn into_parts(self) -> (String, Vec<(u32, String)>) {
        (self.upload_id, self.parts)
    }
}

/// State reported by `HeadObject`'s `x-amz-restore` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreProgress {
    /// Restore request accepted, copy not ready yet.
    Ongoing,
    /// Restore copy is available for GET.
    Available,
}

/// Bucket Object Lock configuration returned by
/// `GetObjectLockConfiguration` / sent to `PutObjectLockConfiguration`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3ObjectLockConfiguration {
    /// `ObjectLockEnabled == Enabled`.
    pub enabled: bool,
    /// Default retention mode for new objects, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_mode: Option<ObjectLockMode>,
    /// Default retention window in days for new objects, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_retention_days: Option<u32>,
}

/// Per-object retention returned by `GetObjectRetention`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3ObjectRetention {
    pub mode: ObjectLockMode,
    /// RFC 3339 timestamp as stored by S3 (`YYYY-MM-DDTHH:MM:SSZ`).
    pub retain_until: String,
    /// `retain_until` parsed to unix milliseconds.
    pub retain_until_ms: u64,
}

fn s3_lock_mode_name(mode: ObjectLockMode) -> &'static str {
    match mode {
        ObjectLockMode::Governance => "GOVERNANCE",
        ObjectLockMode::Compliance => "COMPLIANCE",
        ObjectLockMode::None => "NONE",
    }
}

fn parse_s3_lock_mode(text: &str) -> Result<ObjectLockMode, S3Error> {
    match text.trim().to_ascii_uppercase().as_str() {
        "GOVERNANCE" => Ok(ObjectLockMode::Governance),
        "COMPLIANCE" => Ok(ObjectLockMode::Compliance),
        "NONE" | "" => Ok(ObjectLockMode::None),
        other => Err(S3Error::Protocol(format!(
            "unknown S3 object-lock mode `{other}`"
        ))),
    }
}

/// Convert days since the unix epoch to `(year, month, day)` (Howard
/// Hinnant's civil-from-days algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// Convert `(year, month, day)` to days since the unix epoch.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Format unix milliseconds as the RFC 3339 UTC timestamp S3 Object Lock
/// APIs expect (`YYYY-MM-DDTHH:MM:SS[.mmm]Z`). Milliseconds are kept so
/// provider retention matches the ledger window exactly.
#[must_use]
pub fn format_retain_until(ms: u64) -> String {
    let total_secs = ms / 1_000;
    let millis = ms % 1_000;
    let days = i64::try_from(total_secs / 86_400).unwrap_or(i64::MAX);
    let secs_of_day = total_secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    if millis == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
    }
}

/// Parse an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac]Z`) to
/// unix milliseconds.
#[must_use]
pub fn parse_retain_until_ms(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    let trimmed = trimmed.strip_suffix('Z')?;
    let (datetime, fraction) = match trimmed.split_once('.') {
        Some((datetime, fraction)) => (datetime, Some(fraction)),
        None => (trimmed, None),
    };
    let (date, time) = datetime.split_once('T')?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: u32 = date_parts.next()?.parse().ok()?;
    let day: u32 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut time_parts = time.split(':');
    let hour: u64 = time_parts.next()?.parse().ok()?;
    let minute: u64 = time_parts.next()?.parse().ok()?;
    let second: u64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let millis = match fraction {
        Some(fraction) => {
            if fraction.is_empty() || !fraction.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let padded: String = fraction.chars().chain("000".chars()).take(3).collect();
            padded.parse::<u64>().ok()?
        }
        None => 0,
    };
    let days = u64::try_from(days_from_civil(year, month, day)).ok()?;
    Some(((days * 86_400) + hour * 3_600 + minute * 60 + second) * 1_000 + millis)
}

/// Blocking S3-compatible client bound to one transport + credentials.
#[derive(Clone)]
pub struct S3Client {
    transport: S3Transport,
    credentials: S3Credentials,
    http: HttpClient,
}

impl fmt::Debug for S3Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Client")
            .field("endpoint", &self.transport.endpoint)
            .field("bucket", &self.transport.bucket)
            .field("region", &self.transport.region)
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

impl S3Client {
    /// Build a client, validating the transport and resolving
    /// credentials (env/config reference only).
    pub fn from_transport(transport: &S3Transport) -> Result<Self, S3Error> {
        transport.validate()?;
        let credentials = transport.credentials.resolve()?;
        let http = HttpClient::new(&transport.endpoint, None)
            .map_err(|e| S3Error::Config(e.to_string()))?;
        Ok(Self {
            transport: transport.clone(),
            credentials,
            http,
        })
    }

    #[must_use]
    pub fn transport(&self) -> &S3Transport {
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

    fn object_uri(&self, name: &str) -> String {
        let full = self.transport.full_key(name);
        sigv4::uri_encode_path(&format!("/{}/{}", self.transport.bucket, full))
    }

    fn bucket_uri(&self) -> String {
        sigv4::uri_encode_path(&format!("/{}", self.transport.bucket))
    }

    fn base_headers(&self) -> Vec<(String, String)> {
        let mut headers = Vec::new();
        if let Some(class) = &self.transport.object_class {
            headers.push(("x-amz-storage-class".to_string(), class.clone()));
        }
        headers
    }

    fn execute_once(
        &self,
        method: &str,
        canonical_uri: &str,
        query: &[(String, String)],
        headers: Vec<(String, String)>,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, S3Error> {
        let payload_hash = match body {
            Some(bytes) => sigv4::sha256_hex(bytes),
            None => EMPTY_SHA256.to_string(),
        };
        let (date_stamp, amz_date) = sigv4::now_amz_date();
        let signer = SigV4Signer {
            access_key_id: &self.credentials.access_key_id,
            secret_access_key: &self.credentials.secret_access_key,
            session_token: self.credentials.session_token.as_deref(),
            region: &self.transport.region,
            service: "s3",
            date_stamp: &date_stamp,
            amz_date: &amz_date,
        };
        let mut signed_input = headers;
        signed_input.push(("host".to_string(), self.http.host_header().to_string()));
        let signed_request_headers = signer
            .signed_headers(method, canonical_uri, query, &signed_input, &payload_hash)
            .map_err(S3Error::Protocol)?;
        let mut target = String::from(canonical_uri);
        let query_string = sigv4::canonical_query(query);
        if !query_string.is_empty() {
            target.push('?');
            target.push_str(&query_string);
        }
        // HttpClient writes the Host header itself; skip the duplicate.
        let wire_headers: Vec<(String, String)> = signed_request_headers
            .into_iter()
            .filter(|(name, _)| !name.eq_ignore_ascii_case("host"))
            .collect();
        self.http
            .send(method, &target, &wire_headers, body)
            .map_err(|error| match error {
                crate::error::VaultError::Io(io) => S3Error::Transport(io),
                other => S3Error::Transport(io::Error::other(other.to_string())),
            })
    }

    #[allow(clippy::needless_pass_by_value)]
    fn send_retrying(
        &self,
        method: &str,
        canonical_uri: &str,
        query: &[(String, String)],
        headers: Vec<(String, String)>,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, S3Error> {
        let attempts = self.transport.max_attempts.max(1);
        let mut attempt_index = 0u32;
        loop {
            let outcome = self.execute_once(method, canonical_uri, query, headers.clone(), body);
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

    /// List objects under the transport prefix plus `extra_prefix`.
    pub fn list_objects(&self, extra_prefix: &str) -> Result<Vec<S3ObjectInfo>, S3Error> {
        let full_prefix = {
            let base = self.transport.full_key("");
            if extra_prefix.is_empty() {
                base
            } else {
                format!("{base}{extra_prefix}")
            }
        };
        let mut out = Vec::new();
        let mut continuation: Option<String> = None;
        for _ in 0..100 {
            let mut query = vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), full_prefix.clone()),
            ];
            if let Some(token) = &continuation {
                query.push(("continuation-token".to_string(), token.clone()));
            }
            let response =
                self.send_retrying("GET", &self.bucket_uri(), &query, Vec::new(), None)?;
            if response.status != 200 {
                return Err(response_error(&response));
            }
            let body = response.body_text();
            out.extend(parse_list_contents(&body, &self.transport, &full_prefix)?);
            let truncated = xml_tag(&body, "IsTruncated")
                .is_some_and(|value| value.eq_ignore_ascii_case("true"));
            let next = xml_tag(&body, "NextContinuationToken");
            if !truncated || next.is_none() {
                break;
            }
            continuation = next;
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// List the completed parts of an in-progress multipart upload
    /// (`ListParts`, `GET /bucket/key?uploadId=<id>`), following
    /// `NextPartNumberMarker` pagination.
    pub fn list_parts(&self, name: &str, upload_id: &str) -> Result<Vec<S3PartInfo>, S3Error> {
        let uri = self.object_uri(name);
        let mut parts = Vec::new();
        let mut marker: Option<u32> = None;
        for _ in 0..1_000 {
            let mut query = vec![("uploadId".to_string(), upload_id.to_string())];
            if let Some(marker) = marker {
                query.push(("part-number-marker".to_string(), marker.to_string()));
            }
            let response = self.send_retrying("GET", &uri, &query, Vec::new(), None)?;
            if response.status == 404 {
                return Err(S3Error::NotFound);
            }
            if !is_success(response.status) {
                return Err(response_error(&response));
            }
            let body = response.body_text();
            let page = parse_list_parts(&body)?;
            let last = page.iter().map(|part| part.part_number).max();
            parts.extend(page);
            let truncated = xml_tag(&body, "IsTruncated")
                .is_some_and(|value| value.eq_ignore_ascii_case("true"));
            if !truncated {
                break;
            }
            marker = xml_tag(&body, "NextPartNumberMarker")
                .and_then(|value| value.parse::<u32>().ok())
                .or(last);
            if marker.is_none() {
                break;
            }
        }
        parts.sort_by_key(|part| part.part_number);
        Ok(parts)
    }

    /// List in-progress multipart uploads under the transport prefix plus
    /// `extra_prefix` (`ListMultipartUploads`, `GET /bucket?uploads`).
    pub fn list_multipart_uploads(
        &self,
        extra_prefix: &str,
    ) -> Result<Vec<S3MultipartUpload>, S3Error> {
        let full_prefix = {
            let base = self.transport.full_key("");
            if extra_prefix.is_empty() {
                base
            } else {
                format!("{base}{extra_prefix}")
            }
        };
        let mut out = Vec::new();
        let mut key_marker: Option<String> = None;
        let mut upload_marker: Option<String> = None;
        for _ in 0..100 {
            let mut query = vec![
                ("uploads".to_string(), String::new()),
                ("prefix".to_string(), full_prefix.clone()),
            ];
            if let Some(marker) = &key_marker {
                query.push(("key-marker".to_string(), marker.clone()));
            }
            if let Some(marker) = &upload_marker {
                query.push(("upload-id-marker".to_string(), marker.clone()));
            }
            let response =
                self.send_retrying("GET", &self.bucket_uri(), &query, Vec::new(), None)?;
            if !is_success(response.status) {
                return Err(response_error(&response));
            }
            let body = response.body_text();
            out.extend(parse_list_uploads(&body)?);
            let truncated = xml_tag(&body, "IsTruncated")
                .is_some_and(|value| value.eq_ignore_ascii_case("true"));
            if !truncated {
                break;
            }
            key_marker = xml_tag(&body, "NextKeyMarker");
            upload_marker = xml_tag(&body, "NextUploadIdMarker");
            if key_marker.is_none() && upload_marker.is_none() {
                break;
            }
        }
        Ok(out)
    }

    /// Best-effort lookup of an in-progress multipart upload for `key`.
    /// Providers that do not implement `ListMultipartUploads` fall back
    /// to a fresh upload.
    fn existing_multipart_upload(&self, key: &str) -> Result<Option<String>, S3Error> {
        match self.list_multipart_uploads("") {
            Ok(uploads) => Ok(uploads
                .into_iter()
                .filter(|upload| upload.key == key)
                .map(|upload| upload.upload_id)
                .next_back()),
            Err(S3Error::Status {
                code, code_name, ..
            }) if matches!(code, 404 | 405 | 501)
                || matches!(code_name.as_str(), "NotImplemented" | "MethodNotAllowed") =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Create the bucket (idempotent: an owned/existing bucket is OK).
    pub fn create_bucket(&self) -> Result<(), S3Error> {
        let region = self.transport.region.as_str();
        let (body, content_type) = if region == "us-east-1" {
            (String::new(), "application/octet-stream")
        } else {
            (
                format!(
                    "<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                     <LocationConstraint>{region}</LocationConstraint>\
                     </CreateBucketConfiguration>"
                ),
                "application/xml",
            )
        };
        let headers = vec![("content-type".to_string(), content_type.to_string())];
        let response = self.send_retrying(
            "PUT",
            &self.bucket_uri(),
            &[],
            headers,
            Some(body.as_bytes()),
        )?;
        match response.status {
            200 | 204 | 409 => Ok(()),
            _ => Err(response_error(&response)),
        }
    }

    fn object_lock_headers(
        &self,
        mode: ObjectLockMode,
        retain_until_ms: u64,
    ) -> Vec<(String, String)> {
        let mut headers = self.base_headers();
        headers.push((
            "x-amz-object-lock-mode".to_string(),
            s3_lock_mode_name(mode).to_string(),
        ));
        headers.push((
            "x-amz-object-lock-retain-until-date".to_string(),
            format_retain_until(retain_until_ms),
        ));
        headers
    }

    /// Put an object; objects at/above the multipart threshold are
    /// uploaded in parts and completed atomically (aborted on failure).
    pub fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), S3Error> {
        self.put_object_with_headers(name, bytes, self.base_headers())
    }

    /// Put an object with S3 Object Lock retention applied atomically on
    /// the upload (`x-amz-object-lock-mode` +
    /// `x-amz-object-lock-retain-until-date` headers, on both single
    /// PUT and multipart initiation).
    pub fn put_object_locked(
        &self,
        name: &str,
        bytes: &[u8],
        mode: ObjectLockMode,
        retain_until_ms: u64,
    ) -> Result<(), S3Error> {
        if mode == ObjectLockMode::None {
            return Err(S3Error::Config(
                "put_object_locked requires a governance or compliance mode".to_string(),
            ));
        }
        self.put_object_with_headers(name, bytes, self.object_lock_headers(mode, retain_until_ms))
    }

    fn put_object_with_headers(
        &self,
        name: &str,
        bytes: &[u8],
        headers: Vec<(String, String)>,
    ) -> Result<(), S3Error> {
        let threshold = self.transport.multipart_threshold;
        let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if total >= threshold && total > self.transport.part_size {
            return self.put_object_multipart(name, bytes, headers);
        }
        let response =
            self.send_retrying("PUT", &self.object_uri(name), &[], headers, Some(bytes))?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    fn put_object_multipart(
        &self,
        name: &str,
        bytes: &[u8],
        headers: Vec<(String, String)>,
    ) -> Result<(), S3Error> {
        let uri = self.object_uri(name);
        let key = self.transport.full_key(name);
        let part_size = usize::try_from(self.transport.part_size.max(1)).unwrap_or(usize::MAX);
        let total_parts = bytes.chunks(part_size).count();
        if total_parts > 10_000 {
            return Err(S3Error::Protocol(
                "multipart upload exceeds 10,000 parts; raise part_size".to_string(),
            ));
        }
        let (upload_id, parts) = self
            .resume_or_initiate_multi(&uri, name, &key, bytes.len(), part_size, headers)?
            .into_parts();
        let mut part_map: std::collections::BTreeMap<u32, String> = parts.into_iter().collect();
        for (index, chunk) in bytes.chunks(part_size).enumerate() {
            let part_number = u32::try_from(index + 1).unwrap_or(u32::MAX);
            if part_map.contains_key(&part_number) {
                continue;
            }
            let etag = self
                .upload_part(&uri, &upload_id, part_number, chunk)
                .map_err(|(error, abort)| {
                    if abort {
                        let _ = self.abort_multipart(&uri, &upload_id);
                    }
                    error
                })?;
            part_map.insert(part_number, etag);
        }
        if part_map.len() != total_parts {
            let _ = self.abort_multipart(&uri, &upload_id);
            return Err(S3Error::Protocol(format!(
                "multipart upload has {} of {total_parts} parts",
                part_map.len()
            )));
        }
        self.complete_multipart(&uri, &upload_id, &part_map)
    }

    fn resume_or_initiate_multi(
        &self,
        uri: &str,
        name: &str,
        key: &str,
        total_len: usize,
        part_size: usize,
        headers: Vec<(String, String)>,
    ) -> Result<MultipartHandle, S3Error> {
        if let Some(upload_id) = self.existing_multipart_upload(key)? {
            match self.list_parts(name, &upload_id) {
                Ok(existing) if existing_parts_fit(&existing, total_len, part_size) => {
                    let parts = existing
                        .into_iter()
                        .map(|part| (part.part_number, part.etag))
                        .collect();
                    return Ok(MultipartHandle { upload_id, parts });
                }
                Ok(_) => {
                    let _ = self.abort_multipart(uri, &upload_id);
                }
                Err(error) if error.is_not_found() => {}
                Err(error) => return Err(error),
            }
        }
        self.initiate_multipart(uri, headers)
    }

    fn initiate_multipart(
        &self,
        uri: &str,
        headers: Vec<(String, String)>,
    ) -> Result<MultipartHandle, S3Error> {
        let initiate = self.send_retrying(
            "POST",
            uri,
            &[("uploads".to_string(), String::new())],
            headers,
            Some(&[]),
        )?;
        if !is_success(initiate.status) {
            return Err(response_error(&initiate));
        }
        let upload_id = xml_tag(&initiate.body_text(), "UploadId")
            .ok_or_else(|| S3Error::Protocol("CreateMultipartUpload missing UploadId".into()))?;
        Ok(MultipartHandle {
            upload_id,
            parts: Vec::new(),
        })
    }

    /// Upload one part. Returns `(error, abort)` where `abort` is true
    /// only for a genuine (non-retryable) failure; transient failures
    /// leave the multipart upload in place so a later attempt can resume
    /// without re-sending completed parts.
    fn upload_part(
        &self,
        uri: &str,
        upload_id: &str,
        part_number: u32,
        chunk: &[u8],
    ) -> std::result::Result<String, (S3Error, bool)> {
        let query = vec![
            ("partNumber".to_string(), part_number.to_string()),
            ("uploadId".to_string(), upload_id.to_string()),
        ];
        let response = self.send_retrying("PUT", uri, &query, Vec::new(), Some(chunk));
        match response {
            Ok(response) if is_success(response.status) => Ok(response.header("etag").map_or_else(
                || format!("\"{}\"", sigv4::sha256_hex(chunk)),
                str::to_string,
            )),
            Ok(response) if is_retryable_status(response.status) => {
                Err((response_error(&response), false))
            }
            Ok(response) => Err((response_error(&response), true)),
            Err(error) if error.retryable() => Err((error, false)),
            Err(error) => Err((error, true)),
        }
    }

    fn complete_multipart(
        &self,
        uri: &str,
        upload_id: &str,
        parts: &std::collections::BTreeMap<u32, String>,
    ) -> Result<(), S3Error> {
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (part_number, etag) in parts {
            let trimmed = etag.trim().trim_matches('"');
            let _ = write!(
                xml,
                "<Part><PartNumber>{part_number}</PartNumber><ETag>\"{}\"</ETag></Part>",
                xml_escape(trimmed)
            );
        }
        xml.push_str("</CompleteMultipartUpload>");
        let complete = self.send_retrying(
            "POST",
            uri,
            &[("uploadId".to_string(), upload_id.to_string())],
            vec![("content-type".to_string(), "application/xml".to_string())],
            Some(xml.as_bytes()),
        );
        match complete {
            Ok(response) if is_success(response.status) => Ok(()),
            Ok(response) if is_retryable_status(response.status) => Err(response_error(&response)),
            Ok(response) => {
                let error = response_error(&response);
                let _ = self.abort_multipart(uri, upload_id);
                Err(error)
            }
            Err(error) if error.retryable() => Err(error),
            Err(error) => {
                let _ = self.abort_multipart(uri, upload_id);
                Err(error)
            }
        }
    }

    fn abort_multipart(&self, uri: &str, upload_id: &str) -> Result<(), S3Error> {
        let response = self.send_retrying(
            "DELETE",
            uri,
            &[("uploadId".to_string(), upload_id.to_string())],
            Vec::new(),
            None,
        )?;
        if is_success(response.status) || response.status == 404 {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Fetch a whole object.
    pub fn get_object(&self, name: &str) -> Result<Vec<u8>, S3Error> {
        let response = self.send_retrying("GET", &self.object_uri(name), &[], Vec::new(), None)?;
        match response.status {
            200..=299 => Ok(response.body),
            404 => Err(S3Error::NotFound),
            _ => Err(response_error(&response)),
        }
    }

    /// Fetch `[offset, offset + length)` using an S3 `Range` header.
    pub fn get_object_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, S3Error> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let Some(end) = offset.checked_add(length - 1) else {
            return Err(S3Error::Config(format!(
                "range overflow: offset {offset} + length {length}"
            )));
        };
        let headers = vec![("range".to_string(), format!("bytes={offset}-{end}"))];
        let response = self.send_retrying("GET", &self.object_uri(name), &[], headers, None)?;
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
            404 => Err(S3Error::NotFound),
            _ => Err(response_error(&response)),
        }
    }

    /// Object length via `HeadObject`, or `None` when absent.
    pub fn head_object(&self, name: &str) -> Result<Option<u64>, S3Error> {
        let response = self.send_retrying("HEAD", &self.object_uri(name), &[], Vec::new(), None)?;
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
    pub fn delete_object(&self, name: &str) -> Result<(), S3Error> {
        let response =
            self.send_retrying("DELETE", &self.object_uri(name), &[], Vec::new(), None)?;
        if is_success(response.status) || response.status == 404 {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Read the bucket's Object Lock configuration
    /// (`GetObjectLockConfiguration`, `GET /bucket?object-lock`). A
    /// bucket without Object Lock enabled reports `enabled: false`
    /// (S3 answers `ObjectLockConfigurationNotFoundError`).
    pub fn get_object_lock_configuration(&self) -> Result<S3ObjectLockConfiguration, S3Error> {
        let response = self.send_retrying(
            "GET",
            &self.bucket_uri(),
            &[("object-lock".to_string(), String::new())],
            Vec::new(),
            None,
        )?;
        if response.status == 404 {
            let error = response_error(&response);
            if let S3Error::Status { code_name, .. } = &error {
                if code_name == "ObjectLockConfigurationNotFoundError"
                    || code_name == "NoSuchObjectLockConfiguration"
                    || code_name == "NoSuchBucket"
                {
                    return Ok(S3ObjectLockConfiguration {
                        enabled: false,
                        default_mode: None,
                        default_retention_days: None,
                    });
                }
            }
            return Err(error);
        }
        if !is_success(response.status) {
            return Err(response_error(&response));
        }
        let body = response.body_text();
        let enabled = xml_tag(&body, "ObjectLockEnabled")
            .is_some_and(|value| value.eq_ignore_ascii_case("Enabled"));
        let default_mode = xml_tag(&body, "Mode")
            .filter(|value| !value.eq_ignore_ascii_case("NONE"))
            .map(|value| parse_s3_lock_mode(&value))
            .transpose()?;
        let days = xml_tag(&body, "Days").and_then(|value| value.parse::<u32>().ok());
        let years = xml_tag(&body, "Years").and_then(|value| value.parse::<u32>().ok());
        let default_retention_days = days.or_else(|| years.map(|value| value.saturating_mul(365)));
        Ok(S3ObjectLockConfiguration {
            enabled,
            default_mode,
            default_retention_days,
        })
    }

    /// Set the bucket's Object Lock configuration
    /// (`PutObjectLockConfiguration`, `PUT /bucket?object-lock`).
    pub fn put_object_lock_configuration(
        &self,
        config: &S3ObjectLockConfiguration,
    ) -> Result<(), S3Error> {
        if !config.enabled {
            return Err(S3Error::Config(
                "put_object_lock_configuration requires enabled: true (S3 Object Lock cannot \
                 be disabled once enabled)"
                    .to_string(),
            ));
        }
        let mut body = String::from(
            "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <ObjectLockEnabled>Enabled</ObjectLockEnabled>",
        );
        if let Some(mode) = config.default_mode {
            if mode == ObjectLockMode::None {
                return Err(S3Error::Config(
                    "object-lock default_mode must be governance or compliance".to_string(),
                ));
            }
            let days = config.default_retention_days.ok_or_else(|| {
                S3Error::Config(
                    "object-lock default_retention_days is required with default_mode".to_string(),
                )
            })?;
            if days == 0 {
                return Err(S3Error::Config(
                    "object-lock default_retention_days must be > 0".to_string(),
                ));
            }
            let _ = write!(
                body,
                "<Rule><DefaultRetention><Mode>{}</Mode><Days>{days}</Days></DefaultRetention></Rule>",
                s3_lock_mode_name(mode)
            );
        }
        body.push_str("</ObjectLockConfiguration>");
        let headers = vec![("content-type".to_string(), "application/xml".to_string())];
        let response = self.send_retrying(
            "PUT",
            &self.bucket_uri(),
            &[("object-lock".to_string(), String::new())],
            headers,
            Some(body.as_bytes()),
        )?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Apply (or extend) per-object retention
    /// (`PutObjectRetention`, `PUT /bucket/key?retention`).
    pub fn put_object_retention(
        &self,
        name: &str,
        mode: ObjectLockMode,
        retain_until_ms: u64,
    ) -> Result<(), S3Error> {
        if mode == ObjectLockMode::None {
            return Err(S3Error::Config(
                "put_object_retention requires governance or compliance mode".to_string(),
            ));
        }
        let until = format_retain_until(retain_until_ms);
        let body = format!(
            "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Mode>{}</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>",
            s3_lock_mode_name(mode)
        );
        let headers = vec![
            ("content-type".to_string(), "application/xml".to_string()),
            (
                "x-amz-object-lock-mode".to_string(),
                s3_lock_mode_name(mode).to_string(),
            ),
            ("x-amz-object-lock-retain-until-date".to_string(), until),
        ];
        let response = self.send_retrying(
            "PUT",
            &self.object_uri(name),
            &[("retention".to_string(), String::new())],
            headers,
            Some(body.as_bytes()),
        )?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Read per-object retention (`GetObjectRetention`,
    /// `GET /bucket/key?retention`). `Ok(None)` when the object exists
    /// without a retention configured.
    pub fn get_object_retention(&self, name: &str) -> Result<Option<S3ObjectRetention>, S3Error> {
        let response = self.send_retrying(
            "GET",
            &self.object_uri(name),
            &[("retention".to_string(), String::new())],
            Vec::new(),
            None,
        )?;
        if response.status == 404 {
            let error = response_error(&response);
            if matches!(&error, S3Error::Status { code_name, .. } if code_name == "NoSuchKey") {
                return Err(S3Error::NotFound);
            }
            return Ok(None);
        }
        if !is_success(response.status) {
            return Err(response_error(&response));
        }
        let body = response.body_text();
        let mode = xml_tag(&body, "Mode")
            .ok_or_else(|| S3Error::Protocol("GetObjectRetention missing Mode".into()))?;
        let mode = parse_s3_lock_mode(&mode)?;
        let retain_until = xml_tag(&body, "RetainUntilDate").ok_or_else(|| {
            S3Error::Protocol("GetObjectRetention missing RetainUntilDate".into())
        })?;
        let retain_until_ms = parse_retain_until_ms(&retain_until).ok_or_else(|| {
            S3Error::Protocol(format!(
                "GetObjectRetention has unparseable RetainUntilDate `{retain_until}`"
            ))
        })?;
        Ok(Some(S3ObjectRetention {
            mode,
            retain_until,
            retain_until_ms,
        }))
    }

    /// Apply or clear a per-object legal hold
    /// (`PutObjectLegalHold`, `PUT /bucket/key?legal-hold`).
    pub fn put_object_legal_hold(&self, name: &str, hold: bool) -> Result<(), S3Error> {
        let status = if hold { "ON" } else { "OFF" };
        let body = format!(
            "<LegalHold xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Status>{status}</Status></LegalHold>"
        );
        let headers = vec![
            ("content-type".to_string(), "application/xml".to_string()),
            (
                "x-amz-object-lock-legal-hold".to_string(),
                status.to_string(),
            ),
        ];
        let response = self.send_retrying(
            "PUT",
            &self.object_uri(name),
            &[("legal-hold".to_string(), String::new())],
            headers,
            Some(body.as_bytes()),
        )?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Read a per-object legal hold (`GetObjectLegalHold`,
    /// `GET /bucket/key?legal-hold`). `Ok(None)` when the object exists
    /// without a legal-hold status reported.
    pub fn get_object_legal_hold(&self, name: &str) -> Result<Option<bool>, S3Error> {
        let response = self.send_retrying(
            "GET",
            &self.object_uri(name),
            &[("legal-hold".to_string(), String::new())],
            Vec::new(),
            None,
        )?;
        if response.status == 404 {
            let error = response_error(&response);
            if matches!(&error, S3Error::Status { code_name, .. } if code_name == "NoSuchKey") {
                return Err(S3Error::NotFound);
            }
            return Ok(None);
        }
        if !is_success(response.status) {
            return Err(response_error(&response));
        }
        let body = response.body_text();
        match xml_tag(&body, "Status").as_deref() {
            Some("ON") => Ok(Some(true)),
            Some("OFF") => Ok(Some(false)),
            Some(other) => Err(S3Error::Protocol(format!(
                "GetObjectLegalHold unknown Status `{other}`"
            ))),
            None => Err(S3Error::Protocol(
                "GetObjectLegalHold missing Status".to_string(),
            )),
        }
    }

    /// Issue an archive restore request (`POST ?restore`). A 409
    /// (`RestoreAlreadyInProgress`) is treated as success.
    pub fn request_restore(&self, name: &str) -> Result<(), S3Error> {
        let config = self.transport.restore.clone().unwrap_or_default();
        let tier = normalize_restore_tier(&config.tier);
        let body = format!(
            "<RestoreRequest xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Days>{}</Days><GlacierJobParameters><Tier>{tier}</Tier></GlacierJobParameters>\
             </RestoreRequest>",
            config.days
        );
        let response = self.send_retrying(
            "POST",
            &self.object_uri(name),
            &[("restore".to_string(), String::new())],
            vec![("content-type".to_string(), "application/xml".to_string())],
            Some(body.as_bytes()),
        )?;
        match response.status {
            200 | 202 | 409 => Ok(()),
            _ => Err(response_error(&response)),
        }
    }

    /// Poll `HeadObject`'s `x-amz-restore` header. `Ok(None)` means the
    /// header is absent (no restore job in flight and no restored copy).
    pub fn restore_progress(&self, name: &str) -> Result<Option<RestoreProgress>, S3Error> {
        let response = self.send_retrying("HEAD", &self.object_uri(name), &[], Vec::new(), None)?;
        match response.status {
            200..=299 => Ok(response.header("x-amz-restore").map(parse_restore_header)),
            404 => Err(S3Error::NotFound),
            _ => Err(response_error(&response)),
        }
    }
}

fn normalize_restore_tier(tier: &str) -> String {
    match tier.to_ascii_lowercase().as_str() {
        "expedited" => "Expedited".to_string(),
        "bulk" => "Bulk".to_string(),
        _ => "Standard".to_string(),
    }
}

fn parse_restore_header(value: &str) -> RestoreProgress {
    let lowered = value.to_ascii_lowercase();
    if lowered
        .replace(' ', "")
        .contains("ongoing-request=\"true\"")
    {
        RestoreProgress::Ongoing
    } else {
        RestoreProgress::Available
    }
}

fn is_success(status: u16) -> bool {
    (200..300).contains(&status)
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

fn response_error(response: &HttpResponse) -> S3Error {
    let body = response.body_text();
    let code_name = xml_tag(&body, "Code").unwrap_or_default();
    let message = xml_tag(&body, "Message").unwrap_or_else(|| {
        if body.trim().is_empty() {
            response
                .header("x-amz-error-message")
                .unwrap_or("request failed")
                .to_string()
        } else {
            body.chars().take(200).collect()
        }
    });
    S3Error::Status {
        code: response.status,
        code_name,
        message,
    }
}

/// Extract the text of the first `<tag>...</tag>` element.
fn xml_tag(body: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let mut search_from = 0usize;
    while let Some(rel) = body[search_from..].find(&open_prefix) {
        let start = search_from + rel;
        let after_name = start + open_prefix.len();
        let gt_rel = body[after_name..].find('>')?;
        let content_start = after_name + gt_rel + 1;
        if body[..after_name + gt_rel].ends_with('/') {
            search_from = content_start;
            continue;
        }
        let close_tag = format!("</{tag}>");
        let close_rel = body[content_start..].find(&close_tag)?;
        let raw = &body[content_start..content_start + close_rel];
        return Some(xml_unescape(raw));
    }
    None
}

fn parse_list_contents(
    body: &str,
    transport: &S3Transport,
    full_prefix: &str,
) -> Result<Vec<S3ObjectInfo>, S3Error> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = body[cursor..].find("<Contents>") {
        let start = cursor + rel + "<Contents>".len();
        let Some(close_rel) = body[start..].find("</Contents>") else {
            return Err(S3Error::Protocol(
                "ListObjectsV2 response has an unterminated <Contents>".to_string(),
            ));
        };
        let block = &body[start..start + close_rel];
        let key = xml_tag(block, "Key")
            .ok_or_else(|| S3Error::Protocol("ListObjectsV2 Contents missing Key".into()))?;
        let size = xml_tag(block, "Size")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let name = key
            .strip_prefix(full_prefix)
            .map_or_else(|| key.clone(), str::to_string);
        let name = name.trim_start_matches('/').to_string();
        if !name.is_empty() {
            out.push(S3ObjectInfo { key, name, size });
        }
        cursor = start + close_rel + "</Contents>".len();
    }
    let _ = transport;
    Ok(out)
}

/// Whether the parts already uploaded for an in-progress multipart
/// upload match the expected part layout of `total_len` bytes split at
/// `part_size`. A mismatch means the upload was for different bytes or
/// part sizing and must be restarted.
fn existing_parts_fit(existing: &[S3PartInfo], total_len: usize, part_size: usize) -> bool {
    let total_parts = if total_len == 0 {
        0
    } else {
        total_len.div_ceil(part_size)
    };
    let Ok(total_parts_u32) = u32::try_from(total_parts) else {
        return false;
    };
    existing.iter().all(|part| {
        if part.part_number == 0 || part.part_number > total_parts_u32 {
            return false;
        }
        let start = (part.part_number as usize - 1).saturating_mul(part_size);
        let expected = total_len.saturating_sub(start).min(part_size);
        part.size == expected as u64
    })
}

fn parse_list_parts(body: &str) -> Result<Vec<S3PartInfo>, S3Error> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = body[cursor..].find("<Part>") {
        let start = cursor + rel + "<Part>".len();
        let Some(close_rel) = body[start..].find("</Part>") else {
            return Err(S3Error::Protocol(
                "ListParts response has an unterminated <Part>".to_string(),
            ));
        };
        let block = &body[start..start + close_rel];
        let part_number = xml_tag(block, "PartNumber")
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| S3Error::Protocol("ListParts Part missing PartNumber".into()))?;
        let etag = xml_tag(block, "ETag")
            .ok_or_else(|| S3Error::Protocol("ListParts Part missing ETag".into()))?;
        let size = xml_tag(block, "Size")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        out.push(S3PartInfo {
            part_number,
            etag,
            size,
        });
        cursor = start + close_rel + "</Part>".len();
    }
    Ok(out)
}

fn parse_list_uploads(body: &str) -> Result<Vec<S3MultipartUpload>, S3Error> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = body[cursor..].find("<Upload>") {
        let start = cursor + rel + "<Upload>".len();
        let Some(close_rel) = body[start..].find("</Upload>") else {
            return Err(S3Error::Protocol(
                "ListMultipartUploads response has an unterminated <Upload>".to_string(),
            ));
        };
        let block = &body[start..start + close_rel];
        let key = xml_tag(block, "Key")
            .ok_or_else(|| S3Error::Protocol("ListMultipartUploads Upload missing Key".into()))?;
        let upload_id = xml_tag(block, "UploadId").ok_or_else(|| {
            S3Error::Protocol("ListMultipartUploads Upload missing UploadId".into())
        })?;
        out.push(S3MultipartUpload { key, upload_id });
        cursor = start + close_rel + "</Upload>".len();
    }
    Ok(out)
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn xml_unescape(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transport() -> S3Transport {
        S3Transport {
            endpoint: "http://127.0.0.1:9000".to_string(),
            bucket: "limnium-test".to_string(),
            region: "us-east-1".to_string(),
            prefix: "slabs/".to_string(),
            path_style: true,
            object_class: None,
            credentials: S3CredentialRef::default(),
            max_attempts: 3,
            retry_delay_ms: 0,
            multipart_threshold: DEFAULT_MULTIPART_THRESHOLD,
            part_size: DEFAULT_PART_SIZE,
            restore: None,
        }
    }

    #[test]
    fn validates_endpoints_buckets_prefixes_and_schemes() {
        let good = transport();
        good.validate().expect("valid transport");
        let mut https = good.clone();
        https.endpoint = "https://s3.example.com".to_string();
        https.validate().expect("https endpoint accepted");
        let mut bad_scheme = good.clone();
        bad_scheme.endpoint = "ftp://s3.example.com".to_string();
        let err = bad_scheme.validate().unwrap_err().to_string();
        assert!(err.contains("http:// or https://"), "{err}");
        let mut bad_bucket = good.clone();
        bad_bucket.bucket = "bad/bucket".to_string();
        assert!(bad_bucket.validate().is_err());
        let mut bad_prefix = good.clone();
        bad_prefix.prefix = "../escape/".to_string();
        assert!(bad_prefix.validate().is_err());
        let mut base_path = good.clone();
        base_path.endpoint = "http://127.0.0.1:9000/base".to_string();
        assert!(base_path.validate().is_err());
        let mut virtual_host = good;
        virtual_host.path_style = false;
        assert!(virtual_host.validate().is_err());
    }

    #[test]
    fn credential_ref_resolves_env_and_file_without_exposing_secrets() {
        // Missing env: the error names the variable, never a value.
        let reference = S3CredentialRef {
            access_key_env: "LIMNIUM_TEST_MISSING_ACCESS".to_string(),
            secret_key_env: "LIMNIUM_TEST_MISSING_SECRET".to_string(),
            session_token_env: None,
            credentials_file: None,
            profile: None,
        };
        let err = reference.resolve().unwrap_err().to_string();
        assert!(err.contains("LIMNIUM_TEST_MISSING_ACCESS"), "{err}");

        // Credentials file with a named profile.
        let dir = std::env::temp_dir().join(format!("limnium-s3-creds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("credentials");
        std::fs::write(
            &file,
            "[default]\naws_access_key_id = DEFAULTKEY\naws_secret_access_key = DEFAULTSECRET\n\n\
             [backup]\naws_access_key_id = TESTKEY\naws_secret_access_key = TOPSECRET\n\
             aws_session_token = SESSION123\n",
        )
        .expect("write credentials");
        let reference = S3CredentialRef {
            access_key_env: "LIMNIUM_TEST_MISSING_ACCESS".to_string(),
            secret_key_env: "LIMNIUM_TEST_MISSING_SECRET".to_string(),
            session_token_env: None,
            credentials_file: Some(file.clone()),
            profile: Some("backup".to_string()),
        };
        let resolved = reference.resolve().expect("resolve file");
        assert_eq!(resolved.access_key_id, "TESTKEY");
        assert_eq!(resolved.secret_access_key, "TOPSECRET");
        assert_eq!(resolved.session_token.as_deref(), Some("SESSION123"));
        let debug = format!("{resolved:?}");
        assert!(!debug.contains("TOPSECRET"), "{debug}");
        assert!(!debug.contains("SESSION123"), "{debug}");
        assert!(!debug.contains("TESTKEY"), "{debug}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn credential_ref_accepts_keychain_references_with_mock_backend() {
        use crate::credentials::{KeychainBackend as _, MemoryKeychain};

        let backend = MemoryKeychain::new();
        backend
            .set("limnium-s3-test", "access", "KEYCHAINACCESS")
            .expect("seed access");
        backend
            .set("limnium-s3-test", "secret", "KEYCHAINSECRET")
            .expect("seed secret");
        backend
            .set("limnium-s3-test", "session", "KEYCHAINSESSION")
            .expect("seed session");
        let reference = S3CredentialRef {
            access_key_env: "keychain:limnium-s3-test/access".to_string(),
            secret_key_env: "keychain:limnium-s3-test/secret".to_string(),
            session_token_env: Some("keychain:limnium-s3-test/session".to_string()),
            credentials_file: None,
            profile: None,
        };
        let resolved = reference.resolve_with(&backend).expect("resolve keychain");
        assert_eq!(resolved.access_key_id, "KEYCHAINACCESS");
        assert_eq!(resolved.secret_access_key, "KEYCHAINSECRET");
        assert_eq!(resolved.session_token.as_deref(), Some("KEYCHAINSESSION"));
        let debug = format!("{resolved:?}");
        assert!(!debug.contains("KEYCHAINSECRET"), "{debug}");
        assert!(!debug.contains("KEYCHAINSESSION"), "{debug}");

        // Missing keychain entries name the reference, never a secret.
        let missing = S3CredentialRef {
            access_key_env: "keychain:limnium-s3-test/access".to_string(),
            secret_key_env: "keychain:limnium-s3-test/missing".to_string(),
            session_token_env: None,
            credentials_file: None,
            profile: None,
        };
        let error = missing
            .resolve_with(&backend)
            .expect_err("missing keychain entry")
            .to_string();
        assert!(
            error.contains("keychain:limnium-s3-test/missing"),
            "{error}"
        );

        // Validation accepts keychain references and rejects raw secrets.
        let mut transport = transport();
        transport.credentials = reference;
        transport.validate().expect("keychain refs validate");
        transport.credentials.secret_key_env = "sk-raw-secret".to_string();
        let error = transport
            .validate()
            .expect_err("raw secret refused")
            .to_string();
        assert!(error.contains("secret_key_env"), "{error}");
        assert!(!error.contains("sk-raw-secret"), "{error}");
    }

    #[test]
    fn restore_header_parsing() {
        assert_eq!(
            parse_restore_header("ongoing-request=\"true\""),
            RestoreProgress::Ongoing
        );
        assert_eq!(
            parse_restore_header(
                "ongoing-request=\"false\", expiry-date=\"Fri, 21 Dec 2012 00:00:00 GMT\""
            ),
            RestoreProgress::Available
        );
    }

    #[test]
    fn list_xml_parsing_strips_prefix_and_unescapes() {
        let transport = transport();
        let body = "<ListBucketResult><IsTruncated>false</IsTruncated>\
            <Contents><Key>slabs/slab-0&lt;1&gt;.bin</Key><Size>12</Size></Contents>\
            <Contents><Key>slabs/slab-2.bin</Key><Size>34</Size></Contents>\
            </ListBucketResult>";
        let parsed = parse_list_contents(body, &transport, "slabs/").expect("parse");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "slab-0<1>.bin");
        assert_eq!(parsed[0].size, 12);
        assert_eq!(parsed[1].name, "slab-2.bin");
    }
}
