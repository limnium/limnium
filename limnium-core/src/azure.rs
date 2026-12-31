//! Native Azure Blob Storage provider transport (#206).
//!
//! Pure Rust over the std TCP HTTP/1.1 client in [`crate::http`]:
//! `OAuth2` client-credentials (Microsoft Entra ID) or SAS authentication,
//! block blob staging (`Put Block` + `Put Block List`), immutability
//! policies and legal holds, archive-tier awareness, whole and ranged
//! reads, list/stat/delete, and bounded retries with exponential backoff.
//!
//! Network activity only happens when a transport is explicitly
//! configured and an operation is requested — the default build makes
//! zero network calls.
//!
//! Credentials are never embedded in `providers.json` or logs: the
//! transport stores an [`AzureCredentialRef`] whose client secret / SAS
//! token slots are credential references (`env:VAR`, `file:PATH`, or
//! `keychain:SERVICE/ACCOUNT`) resolved at call time.

use std::fmt::{self, Write as _};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::http::{Endpoint, HttpClient, HttpResponse};
use crate::oauth;

/// Default Azure Storage REST API version sent as `x-ms-version`.
pub const DEFAULT_SERVICE_VERSION: &str = "2023-11-03";
/// Default attempt count for retryable failures.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
/// Default base retry delay in milliseconds.
pub const DEFAULT_RETRY_DELAY_MS: u64 = 200;
/// Default block-staging threshold: 16 MiB.
pub const DEFAULT_BLOCK_THRESHOLD: u64 = 16 * 1024 * 1024;
/// Default block size: 8 MiB.
pub const DEFAULT_BLOCK_SIZE: u64 = 8 * 1024 * 1024;
/// Default per-request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// Default OAuth scope for Azure Storage.
pub const DEFAULT_SCOPE: &str = "https://storage.azure.com/.default";
/// Default `OAuth2` grant type for client credentials.
pub const CLIENT_CREDENTIALS_GRANT_TYPE: &str = "client_credentials";
/// Refresh an access token early when this close to expiry.
pub const TOKEN_EXPIRY_SKEW_MS: u64 = 60_000;
/// Azure access tiers accepted as native storage classes.
pub const AZURE_ACCESS_TIERS: [&str; 4] = ["Hot", "Cool", "Cold", "Archive"];

fn default_service_version() -> String {
    DEFAULT_SERVICE_VERSION.to_string()
}

fn default_max_attempts() -> u32 {
    DEFAULT_MAX_ATTEMPTS
}

fn default_retry_delay_ms() -> u64 {
    DEFAULT_RETRY_DELAY_MS
}

fn default_block_threshold() -> u64 {
    DEFAULT_BLOCK_THRESHOLD
}

fn default_block_size() -> u64 {
    DEFAULT_BLOCK_SIZE
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_auth_mode() -> String {
    "oauth2".to_string()
}

/// Portable credential reference stored in `providers.json` — never
/// secret values. `mode` is `oauth2` (client credentials) or `sas`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AzureCredentialRef {
    /// Authentication mode: `oauth2` (default) or `sas`.
    #[serde(default = "default_auth_mode")]
    pub mode: String,
    /// Entra ID tenant id (`OAuth2` mode; optional when `token_url` is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Entra ID application (client) id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Credential reference holding the client secret
    /// (`env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_ref: Option<String>,
    /// Credential reference holding the shared access signature query
    /// string (SAS mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_ref: Option<String>,
    /// Optional `OAuth2` token endpoint override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Optional `OAuth2` scope override (default
    /// `https://storage.azure.com/.default`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl Default for AzureCredentialRef {
    fn default() -> Self {
        Self {
            mode: default_auth_mode(),
            tenant_id: None,
            client_id: None,
            client_secret_ref: None,
            sas_ref: None,
            token_url: None,
            scope: None,
        }
    }
}

/// Resolved authentication material. `Debug` redacts secrets.
#[derive(Clone, PartialEq, Eq)]
pub enum AzureAuth {
    /// Shared access signature query string (no leading `?`).
    Sas(String),
    /// `OAuth2` client-credentials configuration.
    OAuth2 {
        token_url: String,
        client_id: String,
        client_secret: String,
        scope: String,
    },
}

impl fmt::Debug for AzureAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sas(_) => f.debug_tuple("Sas").field(&"<redacted>").finish(),
            Self::OAuth2 {
                token_url,
                client_id,
                scope,
                ..
            } => f
                .debug_struct("OAuth2")
                .field("token_url", token_url)
                .field("client_id", client_id)
                .field("client_secret", &"<redacted>")
                .field("scope", scope)
                .finish(),
        }
    }
}

impl AzureCredentialRef {
    /// Normalized authentication mode (`oauth2` or `sas`).
    #[must_use]
    pub fn normalized_mode(&self) -> &str {
        let mode = self.mode.trim().to_ascii_lowercase();
        match mode.as_str() {
            "sas" => "sas",
            _ => "oauth2",
        }
    }

    /// Resolve credentials locally (no network). Error messages name
    /// references only — never secret values.
    pub fn resolve(&self) -> Result<AzureAuth, AzureError> {
        self.resolve_with(&crate::credentials::SystemKeychain)
    }

    /// Resolve with an injected keychain backend (tests never touch the
    /// real OS keychain).
    pub fn resolve_with(
        &self,
        backend: &dyn crate::credentials::KeychainBackend,
    ) -> Result<AzureAuth, AzureError> {
        if self.normalized_mode() == "sas" {
            let reference = self.sas_ref.as_deref().ok_or_else(|| {
                AzureError::Credentials(
                    "SAS mode requires sas_ref (env:VAR, file:PATH, or \
                     keychain:SERVICE/ACCOUNT)"
                        .to_string(),
                )
            })?;
            let secret = resolve_slot(reference, "sas_ref", backend)?;
            let sas = secret.trim().trim_start_matches('?').to_string();
            validate_sas(&sas)?;
            return Ok(AzureAuth::Sas(sas));
        }
        if !self.mode.trim().eq_ignore_ascii_case("oauth2") {
            return Err(AzureError::Config(format!(
                "unknown Azure auth mode `{}` (expected oauth2 or sas)",
                self.mode
            )));
        }
        let client_id = self
            .client_id
            .clone()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                AzureError::Credentials("`OAuth2` mode requires client_id".to_string())
            })?;
        let secret_ref = self.client_secret_ref.as_deref().ok_or_else(|| {
            AzureError::Credentials(
                "`OAuth2` mode requires client_secret_ref (env:VAR, file:PATH, or \
                 keychain:SERVICE/ACCOUNT)"
                    .to_string(),
            )
        })?;
        let client_secret = resolve_slot(secret_ref, "client_secret_ref", backend)?
            .trim()
            .to_string();
        let token_url = match &self.token_url {
            Some(url) if !url.trim().is_empty() => url.trim().to_string(),
            _ => {
                let tenant = self
                    .tenant_id
                    .as_deref()
                    .filter(|value| !value.trim().is_empty())
                    .ok_or_else(|| {
                        AzureError::Config(
                            "`OAuth2` mode requires tenant_id or token_url".to_string(),
                        )
                    })?;
                format!(
                    "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
                    tenant.trim()
                )
            }
        };
        validate_url("token_url", &token_url)?;
        let scope = self
            .scope
            .clone()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_SCOPE.to_string());
        Ok(AzureAuth::OAuth2 {
            token_url,
            client_id: client_id.trim().to_string(),
            client_secret,
            scope,
        })
    }

    /// True when the reference resolves in the current environment.
    #[must_use]
    pub fn is_resolvable(&self) -> bool {
        self.resolve().is_ok()
    }

    fn validate(&self) -> Result<(), AzureError> {
        let mode = self.mode.trim().to_ascii_lowercase();
        match mode.as_str() {
            "sas" => {
                let reference = self
                    .sas_ref
                    .as_deref()
                    .ok_or_else(|| AzureError::Config("SAS mode requires sas_ref".to_string()))?;
                validate_credential_slot("sas_ref", reference)?;
            }
            "oauth2" => {
                if self
                    .client_id
                    .as_deref()
                    .is_none_or(|value| value.trim().is_empty())
                {
                    return Err(AzureError::Config(
                        "OAuth2 mode requires a non-empty client_id".to_string(),
                    ));
                }
                let reference = self.client_secret_ref.as_deref().ok_or_else(|| {
                    AzureError::Config("OAuth2 mode requires client_secret_ref".to_string())
                })?;
                validate_credential_slot("client_secret_ref", reference)?;
                if self
                    .token_url
                    .as_deref()
                    .is_none_or(|url| url.trim().is_empty())
                    && self
                        .tenant_id
                        .as_deref()
                        .is_none_or(|tenant| tenant.trim().is_empty())
                {
                    return Err(AzureError::Config(
                        "OAuth2 mode requires tenant_id or token_url".to_string(),
                    ));
                }
                if let Some(url) = &self.token_url {
                    validate_url("token_url", url)?;
                }
            }
            other => {
                return Err(AzureError::Config(format!(
                    "unknown Azure auth mode `{other}` (expected oauth2 or sas)"
                )));
            }
        }
        Ok(())
    }
}

fn validate_credential_slot(field: &str, reference: &str) -> Result<(), AzureError> {
    crate::credentials::validate_slot(reference)
        .map_err(|error| AzureError::Config(format!("{field}: {error}")))
}

fn resolve_slot(
    reference: &str,
    field: &str,
    backend: &dyn crate::credentials::KeychainBackend,
) -> Result<String, AzureError> {
    let secret = crate::credentials::resolve_slot_with(
        reference,
        backend,
        |name| std::env::var(name).ok(),
        |path| std::fs::read_to_string(path),
    )
    .map_err(|error| AzureError::Credentials(format!("{field}: {error}")))?
    .ok_or_else(|| {
        AzureError::Credentials(format!(
            "{field} reference `{reference}` is not set in the environment"
        ))
    })?;
    Ok(secret.expose().to_string())
}

fn validate_sas(sas: &str) -> Result<(), AzureError> {
    if sas.is_empty() {
        return Err(AzureError::Credentials("SAS token is empty".to_string()));
    }
    if sas.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AzureError::Credentials(
            "SAS token must not contain whitespace or control characters".to_string(),
        ));
    }
    if !sas.split('&').any(|part| part.starts_with("sig=")) {
        return Err(AzureError::Credentials(
            "SAS token is missing a `sig=` query parameter".to_string(),
        ));
    }
    Ok(())
}

fn validate_url(field: &str, url: &str) -> Result<(), AzureError> {
    let trimmed = url.trim();
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(AzureError::Config(format!(
            "{field} must start with http:// or https://: {trimmed}"
        )));
    }
    Endpoint::parse(trimmed).map_err(|error| AzureError::Config(format!("{field}: {error}")))?;
    Ok(())
}

/// Azure Blob Storage endpoint configuration stored in `providers.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AzureTransport {
    /// Blob service endpoint (`https://{account}.blob.core.windows.net`,
    /// or an Azurite/emulator endpoint such as
    /// `http://127.0.0.1:10000/devstoreaccount1`).
    #[serde(default)]
    pub endpoint: String,
    /// Storage account name.
    pub account: String,
    /// Container name.
    pub container: String,
    /// Blob-name prefix inside the container (e.g. `slabs/`).
    #[serde(default)]
    pub prefix: String,
    /// Optional Azure access tier applied on upload (`Hot`, `Cool`,
    /// `Cold`, `Archive`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    /// Authentication reference (`OAuth2` client credentials or SAS).
    #[serde(default)]
    pub credentials: AzureCredentialRef,
    /// Azure Storage REST API version (`x-ms-version`).
    #[serde(default = "default_service_version")]
    pub service_version: String,
    /// Attempts per request for retryable failures (minimum 1).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    /// Base retry delay in milliseconds (exponential).
    #[serde(default = "default_retry_delay_ms")]
    pub retry_delay_ms: u64,
    /// Objects at or above this size use block staging (`Put Block` +
    /// `Put Block List`).
    #[serde(default = "default_block_threshold")]
    pub block_threshold: u64,
    /// Block size in bytes for staged uploads.
    #[serde(default = "default_block_size")]
    pub block_size: u64,
    /// Per-request timeout in seconds.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

impl AzureTransport {
    /// Build a transport for `account` + `container` with the standard
    /// Azure endpoint and production defaults.
    #[must_use]
    pub fn new(account: impl Into<String>, container: impl Into<String>) -> Self {
        let account = account.into();
        let endpoint = format!("https://{account}.blob.core.windows.net");
        Self {
            endpoint,
            account,
            container: container.into(),
            prefix: String::new(),
            storage_class: None,
            credentials: AzureCredentialRef::default(),
            service_version: DEFAULT_SERVICE_VERSION.to_string(),
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
            block_threshold: DEFAULT_BLOCK_THRESHOLD,
            block_size: DEFAULT_BLOCK_SIZE,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }

    /// Full blob key (`prefix` + `name`), inserting `/` when needed.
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

    /// Normalized access tier (`Hot`, `Cool`, `Cold`, `Archive`), or
    /// `None` when no storage class is configured.
    #[must_use]
    pub fn normalized_storage_class(&self) -> Option<String> {
        self.storage_class.as_deref().map(normalize_tier)
    }

    /// True when uploaded blobs land on the Archive tier and reads
    /// require rehydration (`Set Blob Tier`) first.
    #[must_use]
    pub fn needs_restore(&self) -> bool {
        self.normalized_storage_class().as_deref() == Some("Archive")
    }

    /// Validate configuration without touching credentials or network.
    pub fn validate(&self) -> Result<(), AzureError> {
        let endpoint = self.endpoint.trim();
        if endpoint.is_empty() {
            return Err(AzureError::Config(
                "Azure endpoint must not be empty".to_string(),
            ));
        }
        validate_url("endpoint", endpoint)?;
        if !valid_account(&self.account) {
            return Err(AzureError::Config(format!(
                "invalid Azure account name `{}` (letters, digits, '-', '_', '.' only)",
                self.account
            )));
        }
        if !valid_container(&self.container) {
            return Err(AzureError::Config(format!(
                "invalid Azure container name `{}` (3-63 chars: lowercase letters, digits, '-')",
                self.container
            )));
        }
        if !valid_prefix(&self.prefix) {
            return Err(AzureError::Config(format!(
                "invalid Azure blob prefix `{}` (no '..' segments, backslashes, or control characters)",
                self.prefix
            )));
        }
        if let Some(class) = &self.storage_class {
            validate_tier(class)?;
        }
        if self.service_version.trim().is_empty() {
            return Err(AzureError::Config(
                "service_version must not be empty".to_string(),
            ));
        }
        if self.max_attempts == 0 {
            return Err(AzureError::Config(
                "max_attempts must be at least 1".to_string(),
            ));
        }
        if self.block_threshold == 0 {
            return Err(AzureError::Config(
                "block_threshold must be at least 1".to_string(),
            ));
        }
        if self.block_size == 0 {
            return Err(AzureError::Config(
                "block_size must be at least 1".to_string(),
            ));
        }
        if self.timeout_secs == 0 {
            return Err(AzureError::Config(
                "timeout_secs must be at least 1".to_string(),
            ));
        }
        self.credentials.validate()?;
        Ok(())
    }
}

fn normalize_tier(class: &str) -> String {
    match class.trim().to_ascii_lowercase().as_str() {
        "hot" => "Hot".to_string(),
        "cool" => "Cool".to_string(),
        "cold" => "Cold".to_string(),
        "archive" => "Archive".to_string(),
        other => other.to_string(),
    }
}

/// Validate an Azure access tier name (`Hot`, `Cool`, `Cold`,
/// `Archive`, case-insensitive).
///
/// # Errors
///
/// Returns [`AzureError::Config`] for an unknown tier.
pub fn validate_tier(tier: &str) -> Result<(), AzureError> {
    let normalized = normalize_tier(tier);
    if AZURE_ACCESS_TIERS.contains(&normalized.as_str()) {
        Ok(())
    } else {
        Err(AzureError::Config(format!(
            "invalid Azure access tier `{tier}` (expected Hot, Cool, Cold, or Archive)"
        )))
    }
}

fn valid_account(account: &str) -> bool {
    !account.is_empty()
        && account.len() <= 64
        && account
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn valid_container(container: &str) -> bool {
    !container.is_empty()
        && container.len() <= 63
        && container
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !container.starts_with('-')
        && !container.ends_with('-')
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

/// One blob listed from an Azure container (name relative to prefix).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AzureBlobInfo {
    pub name: String,
    pub size: u64,
}

/// Blob properties returned by `stat_blob` (`Get Blob Properties`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AzureBlobProperties {
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_hold: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immutability_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immutability_mode: Option<String>,
}

/// Container immutability policy view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AzureImmutabilityPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// Per-upload options for Azure block blob writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AzurePutOptions {
    /// Access tier override (`Hot`, `Cool`, `Cold`, `Archive`).
    pub storage_class: Option<String>,
    /// Apply a legal hold after upload.
    pub legal_hold: bool,
    /// Apply a per-blob immutability policy after upload.
    pub immutability_until: Option<String>,
    /// Immutability policy mode (`unlocked` or `locked`).
    pub immutability_mode: Option<String>,
}

/// Azure Blob errors (never carry credentials, tokens, or auth headers).
#[derive(Debug)]
pub enum AzureError {
    /// Configuration invalid (endpoint, container, tier, ...).
    Config(String),
    /// Credentials missing, unreadable, or malformed.
    Credentials(String),
    /// Blob or container not found.
    NotFound,
    /// Token exchange or authentication failed.
    Unauthorized(String),
    /// The caller is not permitted to perform the operation.
    Forbidden(String),
    /// An immutability policy or legal hold prevents the operation.
    Held(String),
    /// The blob is archived and must be rehydrated before reading.
    Archived(String),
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

impl fmt::Display for AzureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "Azure config: {message}"),
            Self::Credentials(message) => write!(f, "Azure credentials: {message}"),
            Self::NotFound => write!(f, "Azure blob not found"),
            Self::Unauthorized(message) => write!(f, "Azure authentication failed: {message}"),
            Self::Forbidden(message) => write!(f, "Azure permission denied: {message}"),
            Self::Held(message) => write!(f, "Azure blob held by immutability: {message}"),
            Self::Archived(message) => write!(f, "Azure blob archived: {message}"),
            Self::Status {
                code,
                code_name,
                message,
            } => {
                if code_name.is_empty() {
                    write!(f, "Azure HTTP {code}: {message}")
                } else {
                    write!(f, "Azure HTTP {code} ({code_name}): {message}")
                }
            }
            Self::Transport(error) => write!(f, "Azure transport: {error}"),
            Self::Protocol(message) => write!(f, "Azure protocol: {message}"),
        }
    }
}

impl std::error::Error for AzureError {}

impl From<io::Error> for AzureError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<AzureError> for crate::error::VaultError {
    fn from(error: AzureError) -> Self {
        Self::Corrupt(format!("azure: {error}"))
    }
}

impl From<AzureError> for limnifs_core::fetch::LocatorError {
    fn from(error: AzureError) -> Self {
        match error {
            AzureError::NotFound => Self::NotFound,
            AzureError::Unauthorized(message) => Self::Status {
                code: 401,
                body: message,
            },
            AzureError::Forbidden(message) => Self::Status {
                code: 403,
                body: message,
            },
            AzureError::Held(message) | AzureError::Archived(message) => Self::Status {
                code: 409,
                body: message,
            },
            AzureError::Status {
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
            AzureError::Transport(error) => Self::Io(error),
            other => Self::Io(io::Error::other(other.to_string())),
        }
    }
}

impl AzureError {
    /// True when the error represents a missing blob or container.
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

    /// True when an immutability policy or legal hold blocked the
    /// operation.
    #[must_use]
    pub fn is_held(&self) -> bool {
        matches!(self, Self::Held(_))
    }

    /// True when the blob is on the Archive tier and needs rehydration.
    #[must_use]
    pub fn is_archived(&self) -> bool {
        matches!(self, Self::Archived(_))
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

fn xml_unescape(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_tag(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    if let Some(start) = body.find(&open) {
        let start = start + open.len();
        let end = body[start..].find(&close)?;
        return Some(xml_unescape(&body[start..start + end]));
    }
    let prefix = format!("<{tag}");
    if let Some(start) = body.find(&prefix) {
        let rest = &body[start + prefix.len()..];
        let next = rest.chars().next()?;
        if next.is_whitespace() || next == '/' {
            let tag_end = rest.find('>')?;
            if rest[..tag_end].trim_end().ends_with('/') {
                return Some(String::new());
            }
        }
    }
    None
}

fn xml_blocks<'a>(body: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(&close) else {
            break;
        };
        out.push(&after[..end]);
        rest = &after[end + close.len()..];
    }
    out
}

fn response_error(response: &HttpResponse) -> AzureError {
    let body = String::from_utf8_lossy(&response.body);
    let code_name = xml_tag(&body, "Code").unwrap_or_default();
    let message = xml_tag(&body, "Message")
        .or_else(|| response.header("x-ms-error-message").map(str::to_string))
        .unwrap_or_else(|| truncate(&body, 200));
    let message = truncate(&message, 200);
    let held_code = matches!(
        code_name.as_str(),
        "BlobImmutableDueToPolicy"
            | "BlobLegalHold"
            | "LegalHoldEnabled"
            | "ImmutabilityPolicyLocked"
            | "SnapshotsPresent"
    );
    if held_code {
        return AzureError::Held(message);
    }
    if code_name == "BlobArchived" {
        return AzureError::Archived(message);
    }
    match response.status {
        404 => AzureError::NotFound,
        401 => AzureError::Unauthorized(message),
        403 => AzureError::Forbidden(message),
        code => AzureError::Status {
            code,
            code_name,
            message,
        },
    }
}

fn http_date(ms: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let t = crate::civil_time::civil_from_ms(ms);
    let days = ms / 1_000 / 86_400;
    let weekday = ((days + 4) % 7) as usize;
    let month = MONTHS
        .get(usize::from(t.month.saturating_sub(1)))
        .copied()
        .unwrap_or("Jan");
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[weekday % 7],
        t.day,
        month,
        t.year,
        t.hour,
        t.minute,
        t.second
    )
}

#[derive(Clone)]
struct CachedToken {
    token: String,
    expires_at_ms: u64,
}

/// Blocking Azure Blob client bound to one transport + credentials.
pub struct AzureClient {
    transport: AzureTransport,
    auth: AzureAuth,
    token: Mutex<Option<CachedToken>>,
    requests: AtomicU64,
    bytes_in: AtomicU64,
}

impl fmt::Debug for AzureClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AzureClient")
            .field("endpoint", &self.transport.endpoint)
            .field("account", &self.transport.account)
            .field("container", &self.transport.container)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl AzureClient {
    /// Build a client, validating configuration and resolving
    /// credentials locally (no network; OAuth tokens are fetched
    /// lazily on the first API request).
    pub fn from_transport(transport: &AzureTransport) -> Result<Self, AzureError> {
        Self::from_transport_with_backend(transport, &crate::credentials::SystemKeychain)
    }

    /// Build a client with an injected keychain backend.
    pub fn from_transport_with_backend(
        transport: &AzureTransport,
        backend: &dyn crate::credentials::KeychainBackend,
    ) -> Result<Self, AzureError> {
        transport.validate()?;
        let auth = transport.credentials.resolve_with(backend)?;
        Ok(Self {
            transport: transport.clone(),
            auth,
            token: Mutex::new(None),
            requests: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn transport(&self) -> &AzureTransport {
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

    fn base(&self) -> String {
        self.transport.endpoint.trim_end_matches('/').to_string()
    }

    fn container_url(&self, query: &str) -> String {
        let base = format!(
            "{}/{}",
            self.base(),
            oauth::url_encode(&self.transport.container)
        );
        self.with_query(base, query)
    }

    fn blob_url(&self, name: &str, query: &str) -> String {
        let base = format!(
            "{}/{}/{}",
            self.base(),
            oauth::url_encode(&self.transport.container),
            oauth::url_encode(&self.transport.full_key(name))
        );
        self.with_query(base, query)
    }

    fn with_query(&self, base: String, query: &str) -> String {
        let mut url = if query.is_empty() {
            base
        } else {
            format!("{base}?{query}")
        };
        if let AzureAuth::Sas(sas) = &self.auth {
            url.push(if url.contains('?') { '&' } else { '?' });
            url.push_str(sas);
        }
        url
    }

    fn base_headers(&self) -> Vec<(String, String)> {
        vec![
            (
                "x-ms-version".to_string(),
                self.transport.service_version.clone(),
            ),
            ("x-ms-date".to_string(), http_date(crate::vault::now_ms())),
        ]
    }

    fn send_raw(
        &self,
        url: &str,
        token: Option<&str>,
        method: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, AzureError> {
        let client = HttpClient::new(url, token.map(str::to_string))
            .map_err(|error| AzureError::Config(error.to_string()))?;
        let client = client.with_timeout(Duration::from_secs(self.transport.timeout_secs.max(1)));
        let mut all_headers = self.base_headers();
        all_headers.extend(headers.iter().cloned());
        let response =
            client
                .send(method, "", &all_headers, body)
                .map_err(|error| match error {
                    crate::error::VaultError::Io(io) => AzureError::Transport(io),
                    other => AzureError::Transport(io::Error::other(other.to_string())),
                })?;
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.bytes_in
            .fetch_add(response.body.len() as u64, Ordering::Relaxed);
        Ok(response)
    }

    fn access_token(&self) -> Result<Option<String>, AzureError> {
        let AzureAuth::OAuth2 {
            token_url,
            client_id,
            client_secret,
            scope,
        } = &self.auth
        else {
            return Ok(None);
        };
        let mut guard = self
            .token
            .lock()
            .map_err(|_| AzureError::Protocol("Azure token lock poisoned".to_string()))?;
        let now = crate::vault::now_ms();
        if let Some(cached) = guard.as_ref() {
            if cached.expires_at_ms > now.saturating_add(TOKEN_EXPIRY_SKEW_MS) {
                return Ok(Some(cached.token.clone()));
            }
        }
        let params = [
            ("grant_type", CLIENT_CREDENTIALS_GRANT_TYPE),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("scope", scope.as_str()),
        ];
        let response = oauth::post_form_retrying(
            token_url,
            &params,
            self.transport.timeout_secs.max(1),
            self.transport.max_attempts.max(1),
            self.transport.retry_delay_ms,
        )
        .map_err(|error| match error {
            oauth::OAuthError::Transport(io) => AzureError::Transport(io),
            other => AzureError::Unauthorized(other.to_string()),
        })?;
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.bytes_in
            .fetch_add(response.body.len() as u64, Ordering::Relaxed);
        if !is_success(response.status) {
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
            return Err(AzureError::Unauthorized(truncate(&message, 200)));
        }
        let value: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|error| AzureError::Protocol(format!("token response JSON: {error}")))?;
        let token = value
            .get("access_token")
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty())
            .ok_or_else(|| {
                AzureError::Protocol("token response missing access_token".to_string())
            })?;
        let expires_in = value
            .get("expires_in")
            .and_then(|value| {
                value
                    .as_u64()
                    .or_else(|| value.as_str().and_then(|text| text.parse::<u64>().ok()))
            })
            .unwrap_or(3_600);
        let fresh = CachedToken {
            token: token.to_string(),
            expires_at_ms: now.saturating_add(expires_in.saturating_mul(1_000)),
        };
        let token = fresh.token.clone();
        *guard = Some(fresh);
        Ok(Some(token))
    }

    fn invalidate_token(&self) {
        if let Ok(mut guard) = self.token.lock() {
            *guard = None;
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

    fn send_authed_retrying(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, AzureError> {
        let attempts = self.transport.max_attempts.max(1);
        let mut attempt = 0u32;
        let mut refreshed = false;
        loop {
            let token = self.access_token()?;
            let outcome = self.send_raw(url, token.as_deref(), method, headers, body);
            match outcome {
                Ok(response) if response.status == 401 && !refreshed && token.is_some() => {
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

    /// Create the container (idempotent: an existing container is OK).
    pub fn create_container(&self) -> Result<(), AzureError> {
        let response = self.send_authed_retrying(
            "PUT",
            &self.container_url("restype=container"),
            &[],
            Some(&[]),
        )?;
        match response.status {
            200..=299 => Ok(()),
            409 => {
                let body = String::from_utf8_lossy(&response.body);
                if xml_tag(&body, "Code").as_deref() == Some("ContainerAlreadyExists") {
                    Ok(())
                } else {
                    Err(response_error(&response))
                }
            }
            _ => Err(response_error(&response)),
        }
    }

    /// List blobs under the transport prefix plus `extra_prefix`.
    pub fn list_blobs(&self, extra_prefix: &str) -> Result<Vec<AzureBlobInfo>, AzureError> {
        let full_prefix = self.full_prefix(extra_prefix);
        let mut out = Vec::new();
        let mut marker: Option<String> = None;
        for _ in 0..10_000 {
            let mut query = format!(
                "restype=container&comp=list&maxresults=5000&prefix={}",
                oauth::url_encode(&full_prefix)
            );
            if let Some(marker) = &marker {
                let _ = write!(query, "&marker={}", oauth::url_encode(marker));
            }
            let response =
                self.send_authed_retrying("GET", &self.container_url(&query), &[], None)?;
            if !is_success(response.status) {
                let error = response_error(&response);
                if matches!(&error, AzureError::Status { code: 404, .. }) {
                    return Err(AzureError::NotFound);
                }
                return Err(error);
            }
            let body = String::from_utf8_lossy(&response.body);
            for block in xml_blocks(&body, "Blob") {
                let Some(full_name) = xml_tag(block, "Name") else {
                    continue;
                };
                let Some(relative) = full_name.strip_prefix(&full_prefix) else {
                    continue;
                };
                if !valid_object_name(relative) {
                    continue;
                }
                let size = xml_tag(block, "Content-Length")
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(0);
                out.push(AzureBlobInfo {
                    name: relative.to_string(),
                    size,
                });
            }
            marker = xml_tag(&body, "NextMarker").filter(|value| !value.is_empty());
            if marker.is_none() {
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

    /// Blob properties (`Get Blob Properties`), or `None` when absent.
    pub fn stat_blob(&self, name: &str) -> Result<Option<AzureBlobProperties>, AzureError> {
        if !valid_object_name(name) {
            return Err(AzureError::Config(format!(
                "invalid Azure blob name `{name}`"
            )));
        }
        let response = self.send_authed_retrying("HEAD", &self.blob_url(name, ""), &[], None)?;
        if response.status == 404 {
            return Ok(None);
        }
        if !is_success(response.status) {
            return Err(response_error(&response));
        }
        let header = |name: &str| response.header(name).map(str::to_string);
        Ok(Some(AzureBlobProperties {
            size: response
                .header("content-length")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0),
            etag: header("etag"),
            last_modified: header("last-modified"),
            access_tier: header("x-ms-access-tier"),
            blob_type: header("x-ms-blob-type"),
            legal_hold: response
                .header("x-ms-legal-hold")
                .and_then(|value| value.parse::<bool>().ok()),
            immutability_until: header("x-ms-immutability-policy-until-date"),
            immutability_mode: header("x-ms-immutability-policy-mode"),
        }))
    }

    /// Blob length via properties, or `None` when absent.
    pub fn head_object(&self, name: &str) -> Result<Option<u64>, AzureError> {
        Ok(self.stat_blob(name)?.map(|properties| properties.size))
    }

    /// Fetch a whole blob.
    pub fn get_object(&self, name: &str) -> Result<Vec<u8>, AzureError> {
        if !valid_object_name(name) {
            return Err(AzureError::Config(format!(
                "invalid Azure blob name `{name}`"
            )));
        }
        let response = self.send_authed_retrying("GET", &self.blob_url(name, ""), &[], None)?;
        match response.status {
            200..=299 => Ok(response.body),
            404 => Err(AzureError::NotFound),
            _ => Err(response_error(&response)),
        }
    }

    /// Fetch `[offset, offset + length)` with an `x-ms-range` header.
    pub fn get_object_range(
        &self,
        name: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, AzureError> {
        if !valid_object_name(name) {
            return Err(AzureError::Config(format!(
                "invalid Azure blob name `{name}`"
            )));
        }
        if length == 0 {
            return Ok(Vec::new());
        }
        let Some(end) = offset.checked_add(length - 1) else {
            return Err(AzureError::Config(format!(
                "range overflow: offset {offset} + length {length}"
            )));
        };
        let headers = vec![("x-ms-range".to_string(), format!("bytes={offset}-{end}"))];
        let response =
            self.send_authed_retrying("GET", &self.blob_url(name, ""), &headers, None)?;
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
            404 => Err(AzureError::NotFound),
            _ => Err(response_error(&response)),
        }
    }

    /// Upload a block blob: objects at or above `block_threshold` (and
    /// larger than one block) are staged with `Put Block` + `Put Block
    /// List`; smaller objects use a single `Put Blob`.
    pub fn put_object(&self, name: &str, bytes: &[u8]) -> Result<(), AzureError> {
        let options = AzurePutOptions {
            storage_class: self.transport.normalized_storage_class(),
            ..AzurePutOptions::default()
        };
        self.put_object_with_options(name, bytes, &options)
    }

    /// Upload a block blob with explicit tier / legal-hold /
    /// immutability options.
    pub fn put_object_with_options(
        &self,
        name: &str,
        bytes: &[u8],
        options: &AzurePutOptions,
    ) -> Result<(), AzureError> {
        if !valid_object_name(name) {
            return Err(AzureError::Config(format!(
                "invalid Azure blob name `{name}`"
            )));
        }
        let tier = match &options.storage_class {
            Some(class) => {
                validate_tier(class)?;
                Some(normalize_tier(class))
            }
            None => None,
        };
        let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if total >= self.transport.block_threshold && total > self.transport.block_size {
            self.put_object_blocks(name, bytes, tier.as_deref())?;
        } else {
            let mut headers = vec![
                ("x-ms-blob-type".to_string(), "BlockBlob".to_string()),
                (
                    "Content-Type".to_string(),
                    "application/octet-stream".to_string(),
                ),
            ];
            if let Some(tier) = &tier {
                headers.push(("x-ms-access-tier".to_string(), tier.clone()));
            }
            let response =
                self.send_authed_retrying("PUT", &self.blob_url(name, ""), &headers, Some(bytes))?;
            if !is_success(response.status) {
                return Err(response_error(&response));
            }
        }
        if options.legal_hold {
            self.set_blob_legal_hold(name, true)?;
        }
        if let (Some(until), Some(mode)) = (
            options.immutability_until.as_deref(),
            options.immutability_mode.as_deref(),
        ) {
            self.set_blob_immutability_policy(name, until, mode)?;
        }
        Ok(())
    }

    fn put_object_blocks(
        &self,
        name: &str,
        bytes: &[u8],
        tier: Option<&str>,
    ) -> Result<(), AzureError> {
        let block_size = usize::try_from(self.transport.block_size.max(1)).unwrap_or(usize::MAX);
        let blocks: Vec<&[u8]> = bytes.chunks(block_size).collect();
        if blocks.len() > 50_000 {
            return Err(AzureError::Config(
                "block blob upload exceeds 50,000 blocks; raise block_size".to_string(),
            ));
        }
        let mut block_ids = Vec::with_capacity(blocks.len());
        for (index, block) in blocks.iter().enumerate() {
            let raw_id = format!("{:08}", index + 1);
            let block_id = base64::engine::general_purpose::STANDARD.encode(raw_id.as_bytes());
            let query = format!("comp=block&blockid={}", oauth::url_encode(&block_id));
            let headers = vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )];
            let response = self.send_authed_retrying(
                "PUT",
                &self.blob_url(name, &query),
                &headers,
                Some(block),
            )?;
            if !is_success(response.status) {
                return Err(response_error(&response));
            }
            block_ids.push(block_id);
        }
        let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList>");
        for block_id in &block_ids {
            use std::fmt::Write as _;
            let _ = write!(xml, "<Latest>{}</Latest>", xml_escape(block_id));
        }
        xml.push_str("</BlockList>");
        let mut headers = vec![("Content-Type".to_string(), "application/xml".to_string())];
        if let Some(tier) = tier {
            headers.push(("x-ms-access-tier".to_string(), tier.to_string()));
        }
        let response = self.send_authed_retrying(
            "PUT",
            &self.blob_url(name, "comp=blocklist"),
            &headers,
            Some(xml.as_bytes()),
        )?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Delete a blob (idempotent: missing is success). Immutable blobs
    /// under a policy or legal hold return [`AzureError::Held`].
    pub fn delete_object(&self, name: &str) -> Result<(), AzureError> {
        if !valid_object_name(name) {
            return Err(AzureError::Config(format!(
                "invalid Azure blob name `{name}`"
            )));
        }
        let response = self.send_authed_retrying("DELETE", &self.blob_url(name, ""), &[], None)?;
        if is_success(response.status) || response.status == 404 {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Apply or clear a legal hold on a blob (`comp=legalhold`).
    pub fn set_blob_legal_hold(&self, name: &str, hold: bool) -> Result<(), AzureError> {
        if !valid_object_name(name) {
            return Err(AzureError::Config(format!(
                "invalid Azure blob name `{name}`"
            )));
        }
        let headers = vec![(
            "x-ms-legal-hold".to_string(),
            if hold { "true" } else { "false" }.to_string(),
        )];
        let response = self.send_authed_retrying(
            "PUT",
            &self.blob_url(name, "comp=legalhold"),
            &headers,
            Some(&[]),
        )?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Apply a per-blob immutability policy (`comp=immutabilitypolicy`).
    /// `mode` is `unlocked` or `locked`.
    pub fn set_blob_immutability_policy(
        &self,
        name: &str,
        until_date: &str,
        mode: &str,
    ) -> Result<(), AzureError> {
        if !valid_object_name(name) {
            return Err(AzureError::Config(format!(
                "invalid Azure blob name `{name}`"
            )));
        }
        let mode = normalize_immutability_mode(mode)?;
        if until_date.trim().is_empty() {
            return Err(AzureError::Config(
                "immutability policy until_date must not be empty".to_string(),
            ));
        }
        let headers = vec![
            (
                "x-ms-immutability-policy-until-date".to_string(),
                until_date.trim().to_string(),
            ),
            (
                "x-ms-immutability-policy-mode".to_string(),
                mode.to_string(),
            ),
        ];
        let response = self.send_authed_retrying(
            "PUT",
            &self.blob_url(name, "comp=immutabilitypolicy"),
            &headers,
            Some(&[]),
        )?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Set the container-level immutability policy
    /// (`restype=container&comp=immutabilitypolicy`).
    pub fn set_container_immutability_policy(
        &self,
        until_date: &str,
        mode: &str,
    ) -> Result<(), AzureError> {
        let mode = normalize_immutability_mode(mode)?;
        if until_date.trim().is_empty() {
            return Err(AzureError::Config(
                "immutability policy until_date must not be empty".to_string(),
            ));
        }
        let headers = vec![
            (
                "x-ms-immutability-policy-until-date".to_string(),
                until_date.trim().to_string(),
            ),
            (
                "x-ms-immutability-policy-mode".to_string(),
                mode.to_string(),
            ),
        ];
        let response = self.send_authed_retrying(
            "PUT",
            &self.container_url("restype=container&comp=immutabilitypolicy"),
            &headers,
            Some(&[]),
        )?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }

    /// Read the container-level immutability policy headers.
    pub fn get_container_immutability_policy(
        &self,
    ) -> Result<Option<AzureImmutabilityPolicy>, AzureError> {
        let response = self.send_authed_retrying(
            "GET",
            &self.container_url("restype=container&comp=immutabilitypolicy"),
            &[],
            None,
        )?;
        if response.status == 404 {
            return Ok(None);
        }
        if !is_success(response.status) {
            return Err(response_error(&response));
        }
        let until_date = response
            .header("x-ms-immutability-policy-until-date")
            .map(str::to_string);
        let mode = response
            .header("x-ms-immutability-policy-mode")
            .map(str::to_string);
        if until_date.is_none() && mode.is_none() {
            return Ok(None);
        }
        Ok(Some(AzureImmutabilityPolicy { until_date, mode }))
    }

    /// Set a blob's access tier (`comp=tier`, e.g. rehydrate an Archive
    /// blob to `Hot`).
    pub fn set_blob_tier(&self, name: &str, tier: &str) -> Result<(), AzureError> {
        if !valid_object_name(name) {
            return Err(AzureError::Config(format!(
                "invalid Azure blob name `{name}`"
            )));
        }
        validate_tier(tier)?;
        let headers = vec![("x-ms-access-tier".to_string(), normalize_tier(tier))];
        let response = self.send_authed_retrying(
            "PUT",
            &self.blob_url(name, "comp=tier"),
            &headers,
            Some(&[]),
        )?;
        if is_success(response.status) {
            Ok(())
        } else {
            Err(response_error(&response))
        }
    }
}

fn normalize_immutability_mode(mode: &str) -> Result<&'static str, AzureError> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "unlocked" => Ok("unlocked"),
        "locked" => Ok("locked"),
        other => Err(AzureError::Config(format!(
            "invalid immutability policy mode `{other}` (expected unlocked or locked)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_validation_checks_container_and_tier() {
        let mut transport = AzureTransport::new("devstoreaccount1", "limnium-test");
        transport.credentials = AzureCredentialRef {
            mode: "sas".to_string(),
            sas_ref: Some("env:LIMNIUM_AZURE_SAS".to_string()),
            ..AzureCredentialRef::default()
        };
        transport.validate().expect("default valid");
        transport.container = "Bad_Container".to_string();
        assert!(transport.validate().is_err());
        transport.container = "limnium-test".to_string();
        transport.storage_class = Some("Glacier".to_string());
        assert!(transport.validate().is_err());
        transport.storage_class = Some("archive".to_string());
        transport.validate().expect("case-insensitive tier");
        assert!(transport.needs_restore());
        assert_eq!(
            transport.normalized_storage_class().as_deref(),
            Some("Archive")
        );
    }

    #[test]
    fn xml_helpers_parse_list_and_error_bodies() {
        let body = "<EnumerationResults><Blobs><Blob><Name>slabs/a&amp;b.bin</Name>\
            <Properties><Content-Length>42</Content-Length></Properties></Blob></Blobs>\
            <NextMarker /></EnumerationResults>";
        let blocks = xml_blocks(body, "Blob");
        assert_eq!(blocks.len(), 1);
        assert_eq!(xml_tag(blocks[0], "Name").as_deref(), Some("slabs/a&b.bin"));
        assert_eq!(xml_tag(blocks[0], "Content-Length").as_deref(), Some("42"));
        assert_eq!(xml_tag(body, "NextMarker").as_deref(), Some(""));
        let error = "<Error><Code>BlobImmutableDueToPolicy</Code><Message>held</Message></Error>";
        assert_eq!(
            xml_tag(error, "Code").as_deref(),
            Some("BlobImmutableDueToPolicy")
        );
        assert_eq!(xml_tag(error, "Message").as_deref(), Some("held"));
    }

    #[test]
    fn authentication_modes_validate_references() {
        let mut creds = AzureCredentialRef {
            mode: "sas".to_string(),
            sas_ref: Some("env:LIMNIUM_AZURE_SAS".to_string()),
            ..AzureCredentialRef::default()
        };
        creds.validate().expect("sas ref validates");
        creds.sas_ref = Some("raw-sas-secret".to_string());
        assert!(creds.validate().is_err());
        creds.mode = "broken".to_string();
        assert!(creds.validate().is_err());
        let oauth = AzureCredentialRef {
            mode: "oauth2".to_string(),
            tenant_id: Some("tenant".to_string()),
            client_id: Some("client".to_string()),
            client_secret_ref: Some("keychain:limnium/azure".to_string()),
            ..AzureCredentialRef::default()
        };
        oauth.validate().expect("oauth ref validates");
    }

    #[test]
    fn sas_validation_requires_signature() {
        assert!(validate_sas("sv=2022-11-02&sig=abc").is_ok());
        assert!(validate_sas("sv=2022-11-02").is_err());
        assert!(validate_sas("sv=2022-11-02&sig=a b").is_err());
    }

    #[test]
    fn date_header_is_rfc1123() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            http_date(1_700_000_000_000),
            "Tue, 14 Nov 2023 22:13:20 GMT"
        );
    }
}
