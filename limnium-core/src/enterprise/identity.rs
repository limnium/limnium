//! API keys, SSO sessions, and TOTP MFA verification for the enterprise
//! control plane (#303).
//!
//! Bearer secrets (`lmk_` API keys, `lms_` session tokens) are generated
//! from the OS CSPRNG and persisted only as SHA-256 hashes.

use std::collections::BTreeMap;
use std::path::Path;

use hmac::{Hmac, Mac as _};
use serde::{Deserialize, Serialize};
use sha1::Sha1;

use crate::error::{Result, VaultError};

use super::config::AdminConfig;
use super::rbac::Principal;
use super::{
    admin_dir, constant_time_eq, hash_secret, load_json_or, random_id, random_token, save_json,
    validate_id, API_KEYS_FILE, SESSIONS_FILE,
};

type HmacSha1 = Hmac<Sha1>;

/// API key token prefix.
pub const API_KEY_PREFIX: &str = "lmk_";
/// Session token prefix.
pub const SESSION_PREFIX: &str = "lms_";
/// TOTP time step (seconds).
pub const TOTP_STEP_SECS: u64 = 30;
/// TOTP digits.
pub const TOTP_DIGITS: u32 = 6;

/// Persisted API key record (hash only, never the secret).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub label: String,
    pub token_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    pub created_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_ms: Option<u64>,
}

/// Public API key metadata (never includes the secret or hash).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeySummary {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub roles: Vec<String>,
    pub created_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_ms: Option<u64>,
    pub expired: bool,
}

impl ApiKeyRecord {
    /// Public summary at `now_ms`.
    #[must_use]
    pub fn summary(&self, now_ms: u64) -> ApiKeySummary {
        ApiKeySummary {
            id: self.id.clone(),
            label: self.label.clone(),
            tenant: self.tenant.clone(),
            roles: self.roles.clone(),
            created_ms: self.created_ms,
            expires_ms: self.expires_ms,
            revoked: self.revoked,
            last_used_ms: self.last_used_ms,
            expired: self.expires_ms.is_some_and(|expires| expires <= now_ms),
        }
    }
}

/// Result of creating an API key: the secret is shown exactly once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedApiKey {
    pub id: String,
    pub label: String,
    /// The bearer secret (`lmk_...`); never persisted.
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub roles: Vec<String>,
    pub created_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    pub notice: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ApiKeyFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    keys: Vec<ApiKeyRecord>,
}

fn api_keys_path(vault_dir: &Path) -> std::path::PathBuf {
    admin_dir(vault_dir).join(API_KEYS_FILE)
}

/// Load persisted API key records.
///
/// # Errors
///
/// Propagates I/O and JSON errors.
pub fn load_api_keys(vault_dir: &Path) -> Result<Vec<ApiKeyRecord>> {
    let file: ApiKeyFile = load_json_or(&api_keys_path(vault_dir), ApiKeyFile::default())?;
    Ok(file.keys)
}

fn save_api_keys(vault_dir: &Path, keys: &[ApiKeyRecord]) -> Result<()> {
    save_json(
        &api_keys_path(vault_dir),
        &ApiKeyFile {
            version: 1,
            keys: keys.to_vec(),
        },
    )
}

/// Create a new API key scoped to `tenant` (or MSP root when `None`)
/// with the given RBAC roles.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for invalid labels, unknown
/// roles, or an expiry in the past; propagates storage errors.
pub fn create_api_key(
    vault_dir: &Path,
    label: &str,
    tenant: Option<&str>,
    roles: &[String],
    expires_in_ms: Option<u64>,
    now_ms: u64,
) -> Result<CreatedApiKey> {
    validate_id("API key label", label)?;
    let config = AdminConfig::load(vault_dir)?;
    if roles.is_empty() {
        return Err(VaultError::InvalidInput(
            "API key needs at least one role".to_string(),
        ));
    }
    for role in roles {
        if !config.has_role(role) {
            return Err(VaultError::InvalidInput(format!("unknown role `{role}`")));
        }
    }
    if let Some(tenant) = tenant {
        validate_id("tenant", tenant)?;
        if tenant != super::DEFAULT_TENANT {
            let _ = super::tenant::get_tenant(vault_dir, tenant)?;
        }
    }
    if let Some(ttl) = expires_in_ms {
        if ttl == 0 {
            return Err(VaultError::InvalidInput(
                "API key expiry must be in the future".to_string(),
            ));
        }
    }
    let mut keys = load_api_keys(vault_dir)?;
    let id = random_id("key-")?;
    let token = random_token(API_KEY_PREFIX, 32)?;
    let expires_ms = expires_in_ms.map(|ttl| now_ms.saturating_add(ttl));
    let record = ApiKeyRecord {
        id: id.clone(),
        label: label.to_string(),
        token_hash: hash_secret(&token),
        tenant: tenant.map(str::to_string),
        roles: roles.to_vec(),
        created_ms: now_ms,
        expires_ms,
        revoked: false,
        last_used_ms: None,
    };
    keys.push(record);
    save_api_keys(vault_dir, &keys)?;
    Ok(CreatedApiKey {
        id,
        label: label.to_string(),
        token,
        tenant: tenant.map(str::to_string),
        roles: roles.to_vec(),
        created_ms: now_ms,
        expires_ms,
        notice: "the API key secret is shown once; store it now".to_string(),
    })
}

/// List API key metadata (never secrets or hashes).
///
/// # Errors
///
/// Propagates storage errors.
pub fn list_api_keys(vault_dir: &Path, now_ms: u64) -> Result<Vec<ApiKeySummary>> {
    Ok(load_api_keys(vault_dir)?
        .into_iter()
        .map(|record| record.summary(now_ms))
        .collect())
}

/// Revoke an API key by id.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown id.
pub fn revoke_api_key(vault_dir: &Path, id: &str, now_ms: u64) -> Result<ApiKeySummary> {
    let mut keys = load_api_keys(vault_dir)?;
    let Some(record) = keys.iter_mut().find(|record| record.id == id) else {
        return Err(VaultError::PathNotFound(format!(
            "API key `{id}` not found"
        )));
    };
    record.revoked = true;
    let summary = record.summary(now_ms);
    save_api_keys(vault_dir, &keys)?;
    Ok(summary)
}

/// Persisted SSO session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub token_hash: String,
    /// SCIM user id or `IdP` subject.
    pub principal: String,
    pub email: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idp: Option<String>,
    pub created_ms: u64,
    pub expires_ms: u64,
    #[serde(default)]
    pub mfa_verified: bool,
    #[serde(default)]
    pub break_glass: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub break_glass_expires_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub break_glass_approval: Option<String>,
    #[serde(default)]
    pub revoked: bool,
}

/// Public session metadata (no token hash).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct SessionSummary {
    pub id: String,
    pub principal: String,
    pub email: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub roles: Vec<String>,
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idp: Option<String>,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub mfa_verified: bool,
    pub break_glass: bool,
    pub revoked: bool,
    pub expired: bool,
}

impl SessionRecord {
    /// Public summary at `now_ms`.
    #[must_use]
    pub fn summary(&self, now_ms: u64) -> SessionSummary {
        SessionSummary {
            id: self.id.clone(),
            principal: self.principal.clone(),
            email: self.email.clone(),
            name: self.name.clone(),
            tenant: self.tenant.clone(),
            roles: self.roles.clone(),
            groups: self.groups.clone(),
            idp: self.idp.clone(),
            created_ms: self.created_ms,
            expires_ms: self.expires_ms,
            mfa_verified: self.mfa_verified,
            break_glass: self.break_glass,
            revoked: self.revoked,
            expired: self.expires_ms <= now_ms
                || (self.break_glass
                    && self
                        .break_glass_expires_ms
                        .is_some_and(|expires| expires <= now_ms)),
        }
    }

    /// Build the RBAC principal for this session.
    #[must_use]
    pub fn principal(&self, now_ms: u64) -> Principal {
        let break_glass_active = self.break_glass
            && self
                .break_glass_expires_ms
                .is_none_or(|expires| expires > now_ms);
        Principal {
            id: self.principal.clone(),
            email: self.email.clone(),
            name: self.name.clone(),
            tenant: self.tenant.clone(),
            roles: self.roles.clone(),
            groups: self.groups.clone(),
            mfa_verified: self.mfa_verified || break_glass_active,
            break_glass: break_glass_active,
            source: format!("session:{}", self.id),
        }
    }
}

/// Result of creating an SSO session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginSession {
    pub session_token: String,
    pub session_id: String,
    pub expires_ms: u64,
}

/// Input for [`create_session`].
#[derive(Clone, Debug, Default)]
pub struct NewSession {
    pub principal: String,
    pub email: String,
    pub name: String,
    pub tenant: Option<String>,
    pub roles: Vec<String>,
    pub groups: Vec<String>,
    pub idp: Option<String>,
    pub mfa_verified: bool,
    pub ttl_ms: Option<u64>,
    pub break_glass_expires_ms: Option<u64>,
    pub break_glass_approval: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SessionFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    sessions: Vec<SessionRecord>,
}

fn sessions_path(vault_dir: &Path) -> std::path::PathBuf {
    admin_dir(vault_dir).join(SESSIONS_FILE)
}

fn load_session_file(vault_dir: &Path) -> Result<SessionFile> {
    load_json_or(&sessions_path(vault_dir), SessionFile::default())
}

fn save_sessions(vault_dir: &Path, sessions: &[SessionRecord]) -> Result<()> {
    save_json(
        &sessions_path(vault_dir),
        &SessionFile {
            version: 1,
            sessions: sessions.to_vec(),
        },
    )
}

/// Create a new SSO session and return its one-time bearer token.
///
/// # Errors
///
/// Propagates storage and CSPRNG errors.
pub fn create_session(vault_dir: &Path, new: &NewSession, now_ms: u64) -> Result<LoginSession> {
    let config = AdminConfig::load(vault_dir)?;
    let ttl_ms = new.ttl_ms.unwrap_or(config.settings.session_ttl_ms);
    let mut file = load_session_file(vault_dir)?;
    let id = random_id("ses-")?;
    let token = random_token(SESSION_PREFIX, 32)?;
    let expires_ms = now_ms.saturating_add(ttl_ms);
    let record = SessionRecord {
        id: id.clone(),
        token_hash: hash_secret(&token),
        principal: new.principal.clone(),
        email: new.email.clone(),
        name: new.name.clone(),
        tenant: new.tenant.clone(),
        roles: new.roles.clone(),
        groups: new.groups.clone(),
        idp: new.idp.clone(),
        created_ms: now_ms,
        expires_ms,
        mfa_verified: new.mfa_verified,
        break_glass: new.break_glass_approval.is_some(),
        break_glass_expires_ms: new.break_glass_expires_ms,
        break_glass_approval: new.break_glass_approval.clone(),
        revoked: false,
    };
    file.sessions.push(record);
    save_sessions(vault_dir, &file.sessions)?;
    Ok(LoginSession {
        session_token: token,
        session_id: id,
        expires_ms,
    })
}

/// List session metadata (expiring stale sessions in the listing view).
///
/// # Errors
///
/// Propagates storage errors.
pub fn list_sessions(vault_dir: &Path, now_ms: u64) -> Result<Vec<SessionSummary>> {
    Ok(load_session_file(vault_dir)?
        .sessions
        .iter()
        .map(|session| session.summary(now_ms))
        .collect())
}

/// Revoke a session by id.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown session.
pub fn revoke_session(vault_dir: &Path, id: &str, now_ms: u64) -> Result<SessionSummary> {
    let mut file = load_session_file(vault_dir)?;
    let Some(record) = file.sessions.iter_mut().find(|session| session.id == id) else {
        return Err(VaultError::PathNotFound(format!(
            "session `{id}` not found"
        )));
    };
    record.revoked = true;
    let summary = record.summary(now_ms);
    save_sessions(vault_dir, &file.sessions)?;
    Ok(summary)
}

/// Mark a session's MFA state (after a successful TOTP verification).
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown session.
pub fn set_session_mfa(
    vault_dir: &Path,
    id: &str,
    verified: bool,
    now_ms: u64,
) -> Result<SessionSummary> {
    let mut file = load_session_file(vault_dir)?;
    let Some(record) = file.sessions.iter_mut().find(|session| session.id == id) else {
        return Err(VaultError::PathNotFound(format!(
            "session `{id}` not found"
        )));
    };
    if record.revoked || record.expires_ms <= now_ms {
        return Err(VaultError::PolicyRefused(format!(
            "session `{id}` is expired or revoked"
        )));
    }
    record.mfa_verified = verified;
    let summary = record.summary(now_ms);
    save_sessions(vault_dir, &file.sessions)?;
    Ok(summary)
}

/// Resolve a session bearer token to its record, refusing expired,
/// revoked, or expired-break-glass sessions.
///
/// # Errors
///
/// Propagates storage errors.
pub fn authenticate_session(
    vault_dir: &Path,
    token: &str,
    now_ms: u64,
) -> Result<Option<SessionRecord>> {
    if token.is_empty() {
        return Ok(None);
    }
    let hash = hash_secret(token);
    let file = load_session_file(vault_dir)?;
    for session in &file.sessions {
        if constant_time_eq(session.token_hash.as_bytes(), hash.as_bytes()) {
            if session.revoked || session.expires_ms <= now_ms {
                return Ok(None);
            }
            if session.break_glass
                && session
                    .break_glass_expires_ms
                    .is_some_and(|expires| expires <= now_ms)
            {
                return Ok(None);
            }
            return Ok(Some(session.clone()));
        }
    }
    Ok(None)
}

/// Unified result of authenticating a bearer credential.
#[derive(Clone, Debug)]
pub struct CredentialIdentity {
    /// `api-key` or `session`.
    pub kind: String,
    /// API key id or session id.
    pub id: String,
    pub principal: Principal,
    /// When the credential expires (unix ms), if any.
    pub expires_ms: Option<u64>,
}

/// Authenticate an API key bearer token, updating `last_used_ms`.
///
/// # Errors
///
/// Propagates storage errors.
pub fn authenticate_api_key(
    vault_dir: &Path,
    token: &str,
    now_ms: u64,
) -> Result<Option<CredentialIdentity>> {
    if token.is_empty() {
        return Ok(None);
    }
    let hash = hash_secret(token);
    let mut keys = load_api_keys(vault_dir)?;
    let mut matched: Option<usize> = None;
    for (index, key) in keys.iter().enumerate() {
        if constant_time_eq(key.token_hash.as_bytes(), hash.as_bytes()) {
            matched = Some(index);
            break;
        }
    }
    let Some(index) = matched else {
        return Ok(None);
    };
    let key = &keys[index];
    if key.revoked || key.expires_ms.is_some_and(|expires| expires <= now_ms) {
        return Ok(None);
    }
    keys[index].last_used_ms = Some(now_ms);
    let key = keys[index].clone();
    // Best-effort metadata update; authentication itself already succeeded.
    let _ = save_api_keys(vault_dir, &keys);
    Ok(Some(CredentialIdentity {
        kind: "api-key".to_string(),
        id: key.id.clone(),
        principal: Principal {
            id: key.id.clone(),
            email: String::new(),
            name: key.label.clone(),
            tenant: key.tenant.clone(),
            roles: key.roles.clone(),
            groups: Vec::new(),
            mfa_verified: false,
            break_glass: false,
            source: format!("api-key:{}", key.id),
        },
        expires_ms: key.expires_ms,
    }))
}

/// Authenticate a bearer token against API keys first, then sessions.
///
/// # Errors
///
/// Propagates storage errors.
pub fn authenticate_bearer(
    vault_dir: &Path,
    token: &str,
    now_ms: u64,
) -> Result<Option<CredentialIdentity>> {
    if let Some(identity) = authenticate_api_key(vault_dir, token, now_ms)? {
        return Ok(Some(identity));
    }
    if let Some(session) = authenticate_session(vault_dir, token, now_ms)? {
        return Ok(Some(CredentialIdentity {
            kind: "session".to_string(),
            id: session.id.clone(),
            principal: session.principal(now_ms),
            expires_ms: Some(session.expires_ms),
        }));
    }
    Ok(None)
}

/// Decode RFC 4648 base32 (case-insensitive, spaces and hyphens ignored).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for invalid characters.
pub fn base32_decode(secret: &str) -> Result<Vec<u8>> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let cleaned: Vec<u8> = secret
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace() && *byte != b'-')
        .map(|byte| byte.to_ascii_uppercase())
        .collect();
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut out = Vec::new();
    for byte in cleaned {
        if byte == b'=' {
            break;
        }
        let Some(value) = ALPHABET.iter().position(|c| *c == byte) else {
            return Err(VaultError::InvalidInput(format!(
                "invalid base32 character `{}` in TOTP secret",
                char::from(byte)
            )));
        };
        bits = (bits << 5) | value as u32;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push((bits >> bit_count) as u8);
            bits &= (1 << bit_count) - 1;
        }
    }
    if out.is_empty() {
        return Err(VaultError::InvalidInput(
            "TOTP secret decoded to no bytes".to_string(),
        ));
    }
    Ok(out)
}

/// RFC 6238 TOTP code (HMAC-SHA1, 6 digits) for a time step.
#[must_use]
pub fn totp_code_for_step(secret: &[u8], step: u64) -> String {
    let counter = step.to_be_bytes();
    let mut mac = HmacSha1::new_from_slice(secret)
        .unwrap_or_else(|_| HmacSha1::new_from_slice(b"").expect("HMAC key"));
    mac.update(&counter);
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulo = 10u32.pow(TOTP_DIGITS);
    format!("{:0width$}", binary % modulo, width = TOTP_DIGITS as usize)
}

/// Current TOTP code for `now_ms` (test and enrollment helper).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an invalid base32 secret.
pub fn totp_now(base32_secret: &str, now_ms: u64) -> Result<String> {
    let secret = base32_decode(base32_secret)?;
    let step = now_ms / 1000 / TOTP_STEP_SECS;
    Ok(totp_code_for_step(&secret, step))
}

/// Verify a TOTP code for the principal's configured secret reference.
///
/// The secret is read from `settings.mfa.totp_secret_refs` (matched by
/// principal email or id) through the credential-reference resolver
/// (`env:`, `file:`, or `keychain:`); raw secrets are never stored in
/// configuration.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when the principal has no configured
/// TOTP secret or the reference cannot be resolved.
pub fn verify_totp_for_principal(
    vault_dir: &Path,
    principal: &Principal,
    code: &str,
    now_ms: u64,
) -> Result<bool> {
    let config = AdminConfig::load(vault_dir)?;
    let reference = config
        .settings
        .mfa
        .totp_secret_refs
        .get(&principal.email)
        .or_else(|| config.settings.mfa.totp_secret_refs.get(&principal.id))
        .ok_or_else(|| {
            VaultError::Corrupt(format!(
                "no TOTP secret configured for `{}`",
                if principal.email.is_empty() {
                    &principal.id
                } else {
                    &principal.email
                }
            ))
        })?;
    let secret_text = crate::credentials::resolve_reference(reference)
        .map_err(|error| VaultError::Corrupt(format!("TOTP secret reference: {error}")))?;
    verify_totp_secret(
        secret_text.expose(),
        code,
        now_ms,
        config.settings.mfa.totp_window,
    )
}

/// Verify a TOTP `code` against a raw base32 secret with a step window.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an invalid secret.
pub fn verify_totp_secret(
    base32_secret: &str,
    code: &str,
    now_ms: u64,
    window: u8,
) -> Result<bool> {
    let secret = base32_decode(base32_secret)?;
    let trimmed = code.trim();
    if trimmed.len() != TOTP_DIGITS as usize || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Ok(false);
    }
    let step = now_ms / 1000 / TOTP_STEP_SECS;
    let window = u64::from(window);
    for offset in 0..=window.saturating_mul(2) {
        let delta = offset as i64 - window as i64;
        let candidate_step = step.saturating_add_signed(delta);
        let candidate = totp_code_for_step(&secret, candidate_step);
        if constant_time_eq(candidate.as_bytes(), trimmed.as_bytes()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// All roles in the config, keyed by name (for validation helpers).
#[must_use]
pub fn configured_roles(config: &AdminConfig) -> BTreeMap<String, super::config::RoleDefinition> {
    config.roles.clone()
}
