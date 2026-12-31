//! Enterprise administration, RBAC, SSO/SCIM, SIEM/ITSM integrations,
//! and the MSP multi-tenant control plane (#303).
//!
//! State lives under `<vault>/admin/` so the control plane never touches
//! vault bytes: `config.json` (identity providers, roles, bindings,
//! settings), `api_keys.json`, `sessions.json`, `scim.json`,
//! `audit.jsonl` (hash-chained), `approvals.json`, `siem.json`,
//! `integrations.json`, `tenants.json`, `metering.jsonl`, and the
//! delivery queue files. Secrets are stored only as credential
//! references (`env:`, `file:`, `keychain:`) or SHA-256 hashes.

pub mod api;
pub mod approval;
pub mod audit;
pub mod config;
pub mod delivery;
pub mod identity;
pub mod itsm;
pub mod openapi;
pub mod rbac;
pub mod scim;
pub mod siem;
pub mod sso;
pub mod tenant;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::error::{Result, VaultError};

pub use approval::{
    ApprovalDecision, ApprovalRecord, ApprovalStatus, BreakGlassGrant, RequestApproval,
};
pub use audit::{AuditQuery, AuditRecord, AuditVerification};
pub use config::{
    Action, AdminConfig, AdminSettings, DualControlPolicy, IdpConfig, MfaPolicy, OidcConfig,
    PermissionRule, RoleBinding, RoleDefinition, SamlConfig,
};
pub use identity::{
    ApiKeyRecord, ApiKeySummary, CreatedApiKey, CredentialIdentity, LoginSession, NewSession,
    SessionRecord, SessionSummary,
};
pub use rbac::{AuthzDecision, AuthzRequest, Principal};
pub use scim::{
    ScimEmail, ScimError, ScimFilter, ScimGroup, ScimGroupRef, ScimListResponse, ScimMember,
    ScimMeta, ScimName, ScimPatchOperation, ScimUser,
};
pub use siem::{AdminEvent, DeliveryOutcome, SiemConfig, SiemKind, SiemTarget};
pub use sso::{OidcEndpoints, OidcLoginStart, SamlLoginStart, SsoLoginResult};
pub use tenant::{
    BillingConfig, BillingLineItem, BillingReport, Branding, MeterMetric, MeterRecord, QuotaCheck,
    QuotaStatus, Tenant, TenantExportReport, TenantQuota, TenantStatus, TenantStore, UsageReport,
};

/// Directory name under the vault directory holding all admin state.
pub const ADMIN_DIR: &str = "admin";
/// Admin configuration file (`IdPs`, roles, bindings, settings).
pub const ADMIN_CONFIG_FILE: &str = "config.json";
/// API key records (SHA-256 hashes only).
pub const API_KEYS_FILE: &str = "api_keys.json";
/// SSO sessions (SHA-256 token hashes only).
pub const SESSIONS_FILE: &str = "sessions.json";
/// Pending OIDC/SAML login state.
pub const PENDING_AUTH_FILE: &str = "pending_auth.json";
/// SCIM 2.0 users and groups.
pub const SCIM_FILE: &str = "scim.json";
/// Append-only hash-chained audit log.
pub const AUDIT_FILE: &str = "audit.jsonl";
/// Dual-control approval requests and break-glass grants.
pub const APPROVALS_FILE: &str = "approvals.json";
/// SIEM/log-forwarding targets.
pub const SIEM_CONFIG_FILE: &str = "siem.json";
/// ITSM/chat integration targets.
pub const INTEGRATIONS_FILE: &str = "integrations.json";
/// Tenant records, quotas, billing, branding.
pub const TENANTS_FILE: &str = "tenants.json";
/// Metering events (JSON Lines).
pub const METERING_FILE: &str = "metering.jsonl";
/// Pending delivery queue (SIEM, ITSM, notifications).
pub const DELIVERY_QUEUE_FILE: &str = "delivery_queue.json";
/// Dead-lettered deliveries after the retry budget is exhausted.
pub const DELIVERY_DEAD_FILE: &str = "delivery_dead.json";
/// Default single-tenant scope used when no tenant is named.
pub const DEFAULT_TENANT: &str = "default";
/// Admin state schema version.
pub const ADMIN_VERSION: u32 = 1;

/// Path of the admin state directory under `vault_dir`.
#[must_use]
pub fn admin_dir(vault_dir: &Path) -> PathBuf {
    vault_dir.join(ADMIN_DIR)
}

/// Create and return the admin state directory.
///
/// # Errors
///
/// Propagates I/O errors.
pub fn ensure_admin_dir(vault_dir: &Path) -> Result<PathBuf> {
    let dir = admin_dir(vault_dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Hex-encoded SHA-256 of `bytes`.
#[must_use]
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    hex(&Sha256::digest(bytes))
}

/// Lowercase hex encoding.
#[must_use]
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Length-checked constant-time byte comparison.
#[must_use]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generate a random bearer token with the given prefix (`lmk_`, `lms_`,
/// `lmo_`, `lmc_`, ...). The raw token is returned once; only its hash
/// is persisted.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when the OS CSPRNG fails.
pub fn random_token(prefix: &str, bytes: usize) -> Result<String> {
    let mut raw = vec![0u8; bytes];
    getrandom::getrandom(&mut raw)
        .map_err(|error| VaultError::Corrupt(format!("csprng: {error}")))?;
    Ok(format!("{prefix}{}", crate::oauth::base64url_nopad(&raw)))
}

/// Deterministic short identifier with the given prefix (`key-`, `ses-`,
/// `apr-`, ...), derived from a counter-free CSPRNG draw.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when the OS CSPRNG fails.
pub fn random_id(prefix: &str) -> Result<String> {
    let mut raw = [0u8; 8];
    getrandom::getrandom(&mut raw)
        .map_err(|error| VaultError::Corrupt(format!("csprng: {error}")))?;
    Ok(format!("{prefix}{}", hex(&raw)))
}

/// SHA-256 hash string for bearer secrets (`sha256:<hex>`).
#[must_use]
pub fn hash_secret(secret: &str) -> String {
    format!("sha256:{}", sha256_hex(secret.as_bytes()))
}

/// Read a JSON file, returning `default` when the file does not exist.
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub(crate) fn load_json_or<T: DeserializeOwned>(path: &Path, default: T) -> Result<T> {
    if !path.exists() {
        return Ok(default);
    }
    let bytes = fs::read(path)?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(default);
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| VaultError::Corrupt(format!("admin state {}: {error}", path.display())))
}

/// Atomically write pretty JSON, creating parent directories. Files are
/// owner-only (`0600`) on Unix because they carry admin state.
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub(crate) fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    crate::vault::atomic_write(path, &bytes)?;
    restrict_private(path);
    Ok(())
}

/// Best-effort owner-only permission on Unix.
pub(crate) fn restrict_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Append a line to a JSONL file, creating the file (owner-only).
///
/// # Errors
///
/// Propagates I/O errors.
pub(crate) fn append_line(path: &Path, line: &str) -> Result<()> {
    use std::io::Write as _;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    restrict_private(path);
    Ok(())
}

/// Whether a detail field name looks like a secret and must be redacted
/// before audit/SIEM/ITSM output.
#[must_use]
pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "secret",
        "token",
        "password",
        "passwd",
        "authorization",
        "cookie",
        "api_key",
        "apikey",
        "credential",
        "private_key",
        "client_key",
        "session_key",
        "signature_key",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Redact one detail value: sensitive keys become `[REDACTED]` and text
/// passes through the workspace diagnostics redactor (bearer tokens,
/// PEM blocks, `password=...` assignments).
#[must_use]
pub fn redact_detail_value(key: &str, value: &str) -> String {
    if is_sensitive_key(key) {
        return "[REDACTED]".to_string();
    }
    crate::diagnostics::redact_text(value)
}

/// Redact every value in a detail map, dropping nothing but masking
/// sensitive entries. Keys are preserved in sorted order.
#[must_use]
pub fn redact_details(details: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    details
        .iter()
        .map(|(key, value)| (key.clone(), redact_detail_value(key, value)))
        .collect()
}

/// Validate a path prefix used in a permission rule or scope: no `..`,
/// no backslashes (normalized), trimmed of leading/trailing slashes.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an unsafe prefix.
pub(crate) fn normalize_path_prefix(prefix: &str) -> Result<String> {
    let normalized = prefix.replace('\\', "/");
    let trimmed = normalized.trim_matches('/');
    if trimmed.split('/').any(|part| part == "..") {
        return Err(VaultError::InvalidInput(format!(
            "path prefix must not contain `..`: {prefix}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Whether `path` is inside (or equal to) `prefix` on a path-component
/// boundary. An empty prefix matches every path.
#[must_use]
pub(crate) fn path_within_prefix(path: &str, prefix: &str) -> bool {
    let prefix = prefix.replace('\\', "/");
    let prefix = prefix.trim_matches('/');
    if prefix.is_empty() {
        return true;
    }
    let path = path.replace('\\', "/");
    let path = path.trim_matches('/');
    if path.split('/').any(|part| part == "..") {
        return false;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Validate an identifier (tenant id, role name, label): 1–64 chars of
/// `[A-Za-z0-9._-]`, no leading `.` and not `..`.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an invalid identifier.
pub fn validate_id(kind: &str, value: &str) -> Result<()> {
    let ok = !value.is_empty()
        && value.len() <= 64
        && !value.starts_with('.')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !ok {
        return Err(VaultError::InvalidInput(format!(
            "{kind} must be 1-64 characters of [A-Za-z0-9._-]: {value:?}"
        )));
    }
    Ok(())
}
