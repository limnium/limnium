//! Identity infrastructure recovery (#298): read-only, redacted backup
//! and guarded restore for Active Directory / LDAP, Entra ID / Microsoft
//! Graph, Okta, and Google Workspace Directory.
//!
//! Sources are configured in `<vault>/identity.json` with credential
//! *references* only (`env:VAR`, `file:PATH`, `keychain:SERVICE/ACCOUNT`) —
//! never raw secrets. A backup (`limnium identity backup`) fetches the
//! directory read-only through the pure-Rust provider clients
//! ([`ldap`], [`graph`], [`okta`], [`google`]), redacts every
//! credential-bearing field ([`redact`]), stores canonical JSON objects,
//! importable aggregates (`users.json`, …, `directory.ldif` for LDAP)
//! and per-run change deltas/tombstones under
//! `<vault>/identity/<id>/mirror/`, snapshots that mirror into the vault
//! (`identity:<id>`), and scans the mirror for leaked secret values.
//!
//! Restore is plan-first: [`plan_identity_restore`] computes a
//! deterministic plan (`plan_id` = BLAKE3 of the plan), preflight checks,
//! and a dry-run impact (creates / updates / deletes / overwrites) in
//! dependency order (roles → policies → groups → users → applications).
//! [`apply_identity_restore`] requires `--confirm <plan_id>` and either
//! exports the tree byte-identically to a directory or (Entra ID only,
//! behind `apply_enabled` + confirmation) issues guarded Graph restore
//! actions. Every backup and restore appends to the hash-chained audit
//! log `<vault>/identity/<id>/audit.json`.

pub mod google;
pub mod graph;
pub mod ldap;
pub mod okta;
pub mod redact;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::credentials::{self, CredentialRef};
use crate::error::{Result, VaultError};
use crate::http::HttpClient;
use crate::oauth;
use crate::vault::{SnapshotEntry, SnapshotOptions, Vault};
use crate::vaultkeys::blake3_hex;
use redact::REDACTED;

/// Identity source configuration file under the vault directory.
pub const IDENTITY_CONFIG_FILE: &str = "identity.json";
/// Directory holding per-source mirrors, state, and audit logs.
pub const IDENTITY_DIR: &str = "identity";
/// Mirror directory name (the snapshot source tree).
pub const IDENTITY_MIRROR_DIR: &str = "mirror";
/// State file name (cursor, object digests, delta sequence).
pub const IDENTITY_STATE_FILE: &str = "state.json";
/// Audit log file name (hash-chained).
pub const IDENTITY_AUDIT_FILE: &str = "audit.json";
/// Manifest file inside the mirror.
pub const IDENTITY_MANIFEST_FILE: &str = "manifest.json";
/// Delta directory inside the mirror.
pub const IDENTITY_DELTAS_DIR: &str = "deltas";
/// Snapshot tag prefix (`identity:<id>`).
pub const IDENTITY_SNAPSHOT_TAG_PREFIX: &str = "identity:";
/// State layout version.
pub const IDENTITY_STATE_VERSION: u32 = 1;
/// Export/manifest layout version.
pub const IDENTITY_MANIFEST_VERSION: u32 = 1;
/// Delta layout version.
pub const IDENTITY_DELTA_VERSION: u32 = 1;
/// Restore plan version.
pub const IDENTITY_PLAN_VERSION: u32 = 1;
/// Audit log version.
pub const IDENTITY_AUDIT_VERSION: u32 = 1;
/// Default request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Default Google Directory read-only scope.
pub const GOOGLE_DIRECTORY_SCOPE: &str =
    "https://www.googleapis.com/auth/admin.directory.user.readonly \
https://www.googleapis.com/auth/admin.directory.group.readonly \
https://www.googleapis.com/auth/admin.directory.group.member.readonly \
https://www.googleapis.com/auth/admin.directory.orgunit.readonly \
https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly \
https://www.googleapis.com/auth/admin.directory.domain.readonly";
/// Genesis hash for the audit chain (64 hex zeros).
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

fn version() -> u32 {
    IDENTITY_MANIFEST_VERSION
}

fn default_state_version() -> u32 {
    IDENTITY_STATE_VERSION
}

fn default_delta_version() -> u32 {
    IDENTITY_DELTA_VERSION
}

fn default_plan_version() -> u32 {
    IDENTITY_PLAN_VERSION
}

fn default_audit_version() -> u32 {
    IDENTITY_AUDIT_VERSION
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

/// Supported identity providers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IdentityKind {
    ActiveDirectory,
    EntraId,
    Okta,
    GoogleDirectory,
}

impl IdentityKind {
    /// Parse a provider kind name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "ad" | "active-directory" | "ldap" | "ldaps" => Some(Self::ActiveDirectory),
            "entra" | "entra-id" | "azure-ad" | "graph" | "microsoft-graph" => Some(Self::EntraId),
            "okta" => Some(Self::Okta),
            "google" | "google-directory" | "google-workspace" | "workspace-directory" => {
                Some(Self::GoogleDirectory)
            }
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveDirectory => "active-directory",
            Self::EntraId => "entra-id",
            Self::Okta => "okta",
            Self::GoogleDirectory => "google-directory",
        }
    }
}

/// One configured identity source (credential references only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySource {
    pub id: String,
    pub kind: IdentityKind,
    /// API root (`scheme://host[:port]`), or `ldap://host[:port]` for AD.
    #[serde(default)]
    pub base_url: String,
    /// AD bind DN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_dn: Option<String>,
    /// AD bind password reference (`env:`/`file:`/`keychain:`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_ref: Option<String>,
    /// AD search base DN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_dn: Option<String>,
    /// Bearer/API token reference (`env:`/`file:`/`keychain:`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_ref: Option<String>,
    /// OAuth client id (client-credentials grant).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// OAuth client secret reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_ref: Option<String>,
    /// OAuth token endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Tenant: Google customer id, Entra tenant, or operator label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// OAuth scopes (empty = provider default).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope: Vec<String>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Allow guarded live Graph apply (`limnium identity restore --apply`).
    #[serde(default)]
    pub apply_enabled: bool,
}

impl IdentitySource {
    /// New source with defaults for `kind`.
    #[must_use]
    pub fn new(id: impl Into<String>, kind: IdentityKind) -> Self {
        let base_url = match kind {
            IdentityKind::ActiveDirectory | IdentityKind::Okta => String::new(),
            IdentityKind::EntraId => "https://graph.microsoft.com".to_string(),
            IdentityKind::GoogleDirectory => "https://admin.googleapis.com".to_string(),
        };
        Self {
            id: id.into(),
            kind,
            base_url,
            bind_dn: None,
            password_ref: None,
            base_dn: None,
            token_ref: None,
            client_id: None,
            client_secret_ref: None,
            token_url: None,
            tenant: None,
            scope: Vec::new(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            apply_enabled: false,
        }
    }

    fn validate(&self) -> Result<()> {
        if !valid_source_id(&self.id) {
            return Err(VaultError::InvalidInput(format!(
                "identity: invalid source id `{}` (letters, digits, '-', '_', '.' only)",
                self.id
            )));
        }
        if self.timeout_secs == 0 {
            return Err(VaultError::InvalidInput(
                "identity: timeout_secs must be >= 1".to_string(),
            ));
        }
        let base = self.base_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "identity: source `{}` requires base_url",
                self.id
            )));
        }
        match self.kind {
            IdentityKind::ActiveDirectory => {
                if !base.starts_with("ldap://") && !base.starts_with("ldaps://") {
                    return Err(VaultError::InvalidInput(format!(
                        "identity: AD source `{}` base_url must be ldap://host[:port]",
                        self.id
                    )));
                }
                if self
                    .base_dn
                    .as_deref()
                    .is_none_or(|dn| dn.trim().is_empty())
                {
                    return Err(VaultError::InvalidInput(format!(
                        "identity: AD source `{}` requires base_dn",
                        self.id
                    )));
                }
                if self.bind_dn.is_some() != self.password_ref.is_some() {
                    return Err(VaultError::InvalidInput(format!(
                        "identity: AD source `{}` must set bind_dn and password_ref together",
                        self.id
                    )));
                }
                if let Some(reference) = &self.password_ref {
                    CredentialRef::parse(reference).map_err(|error| {
                        VaultError::InvalidInput(format!(
                            "identity: source `{}` password_ref: {error}",
                            self.id
                        ))
                    })?;
                }
            }
            IdentityKind::EntraId | IdentityKind::Okta | IdentityKind::GoogleDirectory => {
                validate_http_root(base, &self.id)?;
            }
        }
        if let Some(reference) = &self.token_ref {
            CredentialRef::parse(reference).map_err(|error| {
                VaultError::InvalidInput(format!(
                    "identity: source `{}` token_ref: {error}",
                    self.id
                ))
            })?;
        }
        if let Some(reference) = &self.client_secret_ref {
            CredentialRef::parse(reference).map_err(|error| {
                VaultError::InvalidInput(format!(
                    "identity: source `{}` client_secret_ref: {error}",
                    self.id
                ))
            })?;
        }
        if self.client_id.is_some() != self.client_secret_ref.is_some() {
            return Err(VaultError::InvalidInput(format!(
                "identity: source `{}` must set client_id and client_secret_ref together",
                self.id
            )));
        }
        if let Some(url) = &self.token_url {
            validate_http_root(url.trim().trim_end_matches('/'), &self.id)?;
        }
        if self.kind != IdentityKind::ActiveDirectory
            && self.token_ref.is_none()
            && self.client_id.is_none()
        {
            return Err(VaultError::InvalidInput(format!(
                "identity: source `{}` needs token_ref or client_id + client_secret_ref + token_url",
                self.id
            )));
        }
        if self.client_id.is_some() && self.token_url.is_none() {
            return Err(VaultError::InvalidInput(format!(
                "identity: source `{}` with client credentials requires token_url",
                self.id
            )));
        }
        Ok(())
    }

    fn credential_references(&self) -> Vec<&str> {
        let mut refs = Vec::new();
        for value in [
            self.password_ref.as_deref(),
            self.token_ref.as_deref(),
            self.client_secret_ref.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            refs.push(value);
        }
        refs
    }

    /// Default OAuth scope for this provider when none is configured.
    #[must_use]
    pub fn effective_scopes(&self) -> String {
        if !self.scope.is_empty() {
            return self.scope.join(" ");
        }
        match self.kind {
            IdentityKind::GoogleDirectory => GOOGLE_DIRECTORY_SCOPE.to_string(),
            IdentityKind::EntraId => "https://graph.microsoft.com/.default".to_string(),
            _ => String::new(),
        }
    }
}

fn valid_source_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && id != "."
        && id != ".."
}

fn validate_http_root(base: &str, id: &str) -> Result<()> {
    let Some(rest) = base
        .strip_prefix("http://")
        .or_else(|| base.strip_prefix("https://"))
    else {
        return Err(VaultError::InvalidInput(format!(
            "identity: source `{id}` base_url must be http:// or https://"
        )));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "identity: source `{id}` base_url has no host"
        )));
    }
    if rest.contains('/') {
        return Err(VaultError::InvalidInput(format!(
            "identity: source `{id}` base_url must be an API root (scheme://host[:port]) without a path"
        )));
    }
    Ok(())
}

/// `<vault>/identity.json` document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityConfig {
    #[serde(default = "default_state_version")]
    pub version: u32,
    #[serde(default)]
    pub sources: Vec<IdentitySource>,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            version: IDENTITY_STATE_VERSION,
            sources: Vec::new(),
        }
    }
}

/// Load `<vault>/identity.json`; a missing file is an empty config.
///
/// # Errors
///
/// Returns an error when the file exists but is malformed.
pub fn load_identity_config(vault_dir: &Path) -> Result<IdentityConfig> {
    let path = vault_dir.join(IDENTITY_CONFIG_FILE);
    if !path.exists() {
        return Ok(IdentityConfig::default());
    }
    let text = fs::read_to_string(&path)?;
    let config: IdentityConfig = serde_json::from_str(&text)?;
    for source in &config.sources {
        source.validate()?;
    }
    Ok(config)
}

/// Persist `identity.json` atomically.
///
/// # Errors
///
/// Returns an error when validation or writing fails.
pub fn save_identity_config(vault_dir: &Path, config: &IdentityConfig) -> Result<()> {
    let mut seen = BTreeSet::new();
    for source in &config.sources {
        source.validate()?;
        if !seen.insert(source.id.as_str()) {
            return Err(VaultError::InvalidInput(format!(
                "identity: duplicate source id `{}`",
                source.id
            )));
        }
    }
    let text = serde_json::to_string_pretty(config)?;
    crate::vault::atomic_write(&vault_dir.join(IDENTITY_CONFIG_FILE), text.as_bytes())
}

/// Add or replace one identity source.
///
/// # Errors
///
/// Returns an error when the source is invalid or the config cannot be
/// written.
pub fn add_identity_source(vault_dir: &Path, source: IdentitySource) -> Result<IdentityConfig> {
    source.validate()?;
    let mut config = load_identity_config(vault_dir)?;
    if let Some(existing) = config.sources.iter_mut().find(|item| item.id == source.id) {
        *existing = source;
    } else {
        config.sources.push(source);
    }
    config.sources.sort_by(|a, b| a.id.cmp(&b.id));
    save_identity_config(vault_dir, &config)?;
    Ok(config)
}

/// Remove one identity source by id.
///
/// # Errors
///
/// Returns an error when the id does not exist.
pub fn remove_identity_source(vault_dir: &Path, id: &str) -> Result<IdentityConfig> {
    let mut config = load_identity_config(vault_dir)?;
    let before = config.sources.len();
    config.sources.retain(|source| source.id != id);
    if config.sources.len() == before {
        return Err(VaultError::InvalidInput(format!(
            "identity: no source named `{id}`"
        )));
    }
    save_identity_config(vault_dir, &config)?;
    Ok(config)
}

/// Find a configured source by id.
///
/// # Errors
///
/// Returns an error when the id does not exist.
pub fn require_source(vault_dir: &Path, id: &str) -> Result<IdentitySource> {
    load_identity_config(vault_dir)?
        .sources
        .into_iter()
        .find(|source| source.id == id)
        .ok_or_else(|| VaultError::InvalidInput(format!("identity: no source named `{id}`")))
}

// ---------------------------------------------------------------------------
// Provider models and HTTP auth
// ---------------------------------------------------------------------------

/// Reference to one directory object (`kind` + provider id).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ObjectRef {
    pub kind: String,
    pub id: String,
}

/// One exported directory object (redacted, canonical).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityObject {
    pub kind: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<Value>,
}

impl IdentityObject {
    /// Object map key (`kind/id`).
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}/{}", self.kind, self.id)
    }

    /// The importable value for aggregate export files.
    #[must_use]
    pub fn export_value(&self) -> Value {
        if let Some(resource) = &self.resource {
            return resource.clone();
        }
        serde_json::json!({
            "dn": self.dn.clone().unwrap_or_default(),
            "attributes": self.attributes.clone().unwrap_or_default(),
        })
    }
}

/// Result of one read-only provider fetch.
pub struct FetchResult {
    pub objects: Vec<IdentityObject>,
    pub tombstones: Vec<ObjectRef>,
    pub cursor: Value,
    pub redacted_fields: usize,
    /// Object kinds whose fetched set is a full listing (absence means
    /// removal). Kinds not listed are incremental deltas whose unchanged
    /// objects are carried forward from the previous mirror.
    pub full_kinds: Vec<String>,
}

/// Strip top-level volatile keys from a JSON object.
pub(crate) fn strip_volatile(item: &Value, keys: &[&str]) -> Value {
    match item {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, value) in map {
                if keys.contains(&key.as_str()) {
                    continue;
                }
                out.insert(key.clone(), value.clone());
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Authenticated HTTP client for provider APIs. The bearer/API token is
/// held only in memory and never rendered by `Debug`.
#[derive(Clone)]
pub struct AuthClient {
    pub base_url: String,
    auth_header: String,
    pub timeout_secs: u64,
}

impl std::fmt::Debug for AuthClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthClient")
            .field("base_url", &self.base_url)
            .field("auth_header", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl AuthClient {
    fn new(base_url: &str, scheme: &str, token: &str, timeout_secs: u64) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            auth_header: format!("{scheme} {token}"),
            timeout_secs: timeout_secs.max(1),
        }
    }

    fn http(&self) -> Result<HttpClient> {
        Ok(HttpClient::new(&self.base_url, None)?
            .with_timeout(Duration::from_secs(self.timeout_secs)))
    }

    fn headers(&self) -> Vec<(String, String)> {
        vec![
            ("Authorization".to_string(), self.auth_header.clone()),
            ("Accept".to_string(), "application/json".to_string()),
        ]
    }

    /// GET a JSON document.
    ///
    /// # Errors
    ///
    /// Returns an error for transport failures, non-2xx statuses, or
    /// non-JSON bodies. Error messages never include tokens.
    pub(crate) fn get_json(&self, path: &str) -> Result<Value> {
        let client = self.http()?;
        let response = client.send("GET", path, &self.headers(), None)?;
        check_response(&response, "GET", path)?;
        serde_json::from_slice(&response.body).map_err(|error| {
            VaultError::Corrupt(format!("identity HTTP GET {path}: invalid JSON: {error}"))
        })
    }

    /// Send a JSON request (POST/PATCH/DELETE) and return the status.
    ///
    /// # Errors
    ///
    /// Returns an error for transport failures or non-2xx statuses.
    pub(crate) fn send_json(&self, method: &str, path: &str, body: Option<&Value>) -> Result<u16> {
        let client = self.http()?;
        let mut headers = self.headers();
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
        let payload = match body {
            Some(value) => Some(serde_json::to_vec(value)?),
            None => None,
        };
        let response = client.send(method, path, &headers, payload.as_deref())?;
        check_response(&response, method, path)?;
        Ok(response.status)
    }
}

fn check_response(response: &crate::http::HttpResponse, method: &str, path: &str) -> Result<()> {
    if (200..300).contains(&response.status) {
        return Ok(());
    }
    let snippet: String = crate::diagnostics::redact_text(&response.body_text())
        .chars()
        .take(200)
        .collect();
    Err(VaultError::Corrupt(format!(
        "identity HTTP {method} {path}: status {} {snippet}",
        response.status
    )))
}

fn resolve_secret(reference: &str, label: &str) -> Result<(String, Vec<String>)> {
    let secret = credentials::resolve_reference(reference)
        .map_err(|error| VaultError::InvalidInput(format!("identity: {label}: {error}")))?;
    let value = secret.expose().to_string();
    let secrets = vec![value.clone()];
    Ok((value, secrets))
}

/// Resolve the access token (and any secrets used) for a source.
fn resolve_auth(source: &IdentitySource) -> Result<(String, String, Vec<String>)> {
    if let Some(reference) = &source.token_ref {
        let (token, secrets) = resolve_secret(reference, "token_ref")?;
        let scheme = if source.kind == IdentityKind::Okta {
            "SSWS"
        } else {
            "Bearer"
        };
        return Ok((scheme.to_string(), token, secrets));
    }
    let client_id = source.client_id.as_deref().ok_or_else(|| {
        VaultError::InvalidInput("identity: no credentials configured".to_string())
    })?;
    let secret_ref = source.client_secret_ref.as_deref().ok_or_else(|| {
        VaultError::InvalidInput("identity: client_secret_ref missing".to_string())
    })?;
    let (client_secret, secrets) = resolve_secret(secret_ref, "client_secret_ref")?;
    let token_url = source
        .token_url
        .as_deref()
        .ok_or_else(|| VaultError::InvalidInput("identity: token_url missing".to_string()))?;
    let scope = source.effective_scopes();
    let mut params: Vec<(&str, &str)> = vec![
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("client_secret", &client_secret),
    ];
    if !scope.is_empty() {
        params.push(("scope", &scope));
    }
    let response = oauth::post_form_retrying(token_url, &params, source.timeout_secs, 2, 0)
        .map_err(|error| VaultError::Corrupt(format!("identity: token request failed: {error}")))?;
    let value: Value = serde_json::from_slice(&response.body).map_err(|error| {
        VaultError::Corrupt(format!(
            "identity: token endpoint returned invalid JSON: {error}"
        ))
    })?;
    let token = value
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            VaultError::Corrupt("identity: token response has no access_token".to_string())
        })?
        .to_string();
    let mut all_secrets = secrets;
    all_secrets.push(token.clone());
    Ok(("Bearer".to_string(), token, all_secrets))
}

fn fetch_from_source(
    source: &IdentitySource,
    cursor: &Value,
) -> Result<(FetchResult, Vec<String>)> {
    match source.kind {
        IdentityKind::ActiveDirectory => {
            let mut secrets = Vec::new();
            let password = match &source.password_ref {
                Some(reference) => {
                    let (value, found) = resolve_secret(reference, "password_ref")?;
                    secrets.extend(found);
                    Some(value)
                }
                None => None,
            };
            let client = ldap::LdapClient::new(&source.base_url, source.timeout_secs)?;
            let base_dn = source.base_dn.as_deref().unwrap_or("");
            let fetched = ldap::fetch_directory(
                &client,
                source.bind_dn.as_deref(),
                password.as_deref().map(str::as_bytes),
                base_dn,
                cursor,
            )?;
            Ok((fetched, secrets))
        }
        IdentityKind::EntraId | IdentityKind::Okta | IdentityKind::GoogleDirectory => {
            let (scheme, token, secrets) = resolve_auth(source)?;
            let client = AuthClient::new(&source.base_url, &scheme, &token, source.timeout_secs);
            let fetched = match source.kind {
                IdentityKind::EntraId => graph::fetch_directory(&client, cursor)?,
                IdentityKind::Okta => okta::fetch_directory(&client, cursor)?,
                IdentityKind::GoogleDirectory => {
                    google::fetch_directory(&client, cursor, source.tenant.as_deref())?
                }
                IdentityKind::ActiveDirectory => unreachable!("handled above"),
            };
            Ok((fetched, secrets))
        }
    }
}

// ---------------------------------------------------------------------------
// Mirror, state, deltas, backup
// ---------------------------------------------------------------------------

/// Persisted per-source state (`<vault>/identity/<id>/state.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityState {
    #[serde(default = "default_state_version")]
    pub version: u32,
    #[serde(default)]
    pub source_id: String,
    #[serde(default)]
    pub cursor: Value,
    #[serde(default)]
    pub delta_seq: u64,
    #[serde(default)]
    pub last_export_ms: u64,
    #[serde(default)]
    pub objects: BTreeMap<String, String>,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub counts: BTreeMap<String, usize>,
    #[serde(default)]
    pub mirror_digest: String,
    #[serde(default)]
    pub redacted_fields: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_snapshot: Option<u64>,
}

impl Default for IdentityState {
    fn default() -> Self {
        Self {
            version: IDENTITY_STATE_VERSION,
            source_id: String::new(),
            cursor: Value::Null,
            delta_seq: 0,
            last_export_ms: 0,
            objects: BTreeMap::new(),
            files: BTreeMap::new(),
            counts: BTreeMap::new(),
            mirror_digest: String::new(),
            redacted_fields: 0,
            last_snapshot: None,
        }
    }
}

/// Mirror manifest (`mirror/manifest.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityManifest {
    #[serde(default = "version")]
    pub version: u32,
    pub source_id: String,
    pub provider: String,
    pub exported_ms: u64,
    #[serde(default)]
    pub cursor: Value,
    pub delta_seq: u64,
    pub objects_total: usize,
    #[serde(default)]
    pub counts: BTreeMap<String, usize>,
    pub digest: String,
    #[serde(default)]
    pub redacted_fields: usize,
}

/// One change delta between two backups.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaRecord {
    #[serde(default = "default_delta_version")]
    pub version: u32,
    pub seq: u64,
    pub exported_ms: u64,
    pub added: Vec<ObjectRef>,
    pub updated: Vec<ObjectRef>,
    pub removed: Vec<ObjectRef>,
    pub unchanged: usize,
    #[serde(default)]
    pub cursor: Value,
    pub digest_before: String,
    pub digest_after: String,
}

/// Per-source directory paths under `<vault>/identity/<id>/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourcePaths {
    pub root: PathBuf,
    pub mirror: PathBuf,
    pub state: PathBuf,
    pub audit: PathBuf,
}

impl SourcePaths {
    #[must_use]
    pub fn new(vault_dir: &Path, id: &str) -> Self {
        let root = vault_dir.join(IDENTITY_DIR).join(id);
        Self {
            mirror: root.join(IDENTITY_MIRROR_DIR),
            state: root.join(IDENTITY_STATE_FILE),
            audit: root.join(IDENTITY_AUDIT_FILE),
            root,
        }
    }
}

/// Load per-source state; a missing file is default state.
///
/// # Errors
///
/// Returns an error when the state file is malformed.
pub fn load_identity_state(vault_dir: &Path, id: &str) -> Result<IdentityState> {
    let path = SourcePaths::new(vault_dir, id).state;
    if !path.exists() {
        return Ok(IdentityState {
            source_id: id.to_string(),
            ..IdentityState::default()
        });
    }
    let text = fs::read_to_string(&path)?;
    let state: IdentityState = serde_json::from_str(&text)?;
    if state.version != IDENTITY_STATE_VERSION {
        return Err(VaultError::Corrupt(format!(
            "identity state: unsupported version {} (supported: {IDENTITY_STATE_VERSION})",
            state.version
        )));
    }
    Ok(state)
}

fn save_state(vault_dir: &Path, id: &str, state: &IdentityState) -> Result<()> {
    let path = SourcePaths::new(vault_dir, id).state;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(state)?;
    crate::vault::atomic_write(&path, text.as_bytes())
}

/// Plural directory/aggregate name for an object kind.
#[must_use]
pub fn kind_plural(kind: &str) -> String {
    match kind {
        "user" => "users".to_string(),
        "group" => "groups".to_string(),
        "role" => "roles".to_string(),
        "application" => "applications".to_string(),
        "policy" => "policies".to_string(),
        "service_principal" => "service_principals".to_string(),
        "role_assignment" => "role_assignments".to_string(),
        "app_assignment" => "app_assignments".to_string(),
        "group_member" => "group_members".to_string(),
        "organizational_unit" => "organizational_units".to_string(),
        "domain" => "domains".to_string(),
        "computer" => "computers".to_string(),
        other => format!("{other}s"),
    }
}

/// Stable relative mirror path of one object (`objects/<plural>/<file>`).
#[must_use]
pub fn object_relative_path(kind: &str, id: &str) -> String {
    let safe = !id.is_empty()
        && id.len() <= 120
        && id != "."
        && id != ".."
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    let file = if safe {
        format!("{id}.json")
    } else {
        let sanitized: String = id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .take(80)
            .collect();
        let base = if sanitized.is_empty() {
            "object".to_string()
        } else {
            sanitized
        };
        let hash = &blake3_hex(id.as_bytes())[..8];
        format!("{base}__{hash}.json")
    };
    format!("objects/{}/{file}", kind_plural(kind))
}

/// Digest of one canonical [`IdentityObject`].
fn object_digest(object: &IdentityObject) -> Result<String> {
    let bytes = serde_json::to_vec(object)?;
    Ok(blake3_hex(&bytes))
}

fn overall_digest(objects: &BTreeMap<String, String>) -> String {
    let mut manifest = Vec::new();
    for (key, digest) in objects {
        manifest.extend_from_slice(key.as_bytes());
        manifest.push(b'\0');
        manifest.extend_from_slice(digest.as_bytes());
        manifest.push(b'\n');
    }
    blake3_hex(&manifest)
}

fn write_json_file(path: &Path, value: &impl Serialize) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    crate::vault::atomic_write(path, text.as_bytes())
}

fn write_aggregates(mirror: &Path, objects: &[IdentityObject], ad: bool) -> Result<()> {
    let mut by_kind: BTreeMap<String, Vec<&IdentityObject>> = BTreeMap::new();
    for object in objects {
        by_kind.entry(object.kind.clone()).or_default().push(object);
    }
    for (kind, mut items) in by_kind {
        items.sort_by(|a, b| a.id.cmp(&b.id));
        let values: Vec<Value> = items.iter().map(|object| object.export_value()).collect();
        write_json_file(
            &mirror.join(format!("{}.json", kind_plural(&kind))),
            &values,
        )?;
    }
    if ad {
        let ldif = ldap::render_ldif(objects);
        fs::create_dir_all(mirror)?;
        crate::vault::atomic_write(&mirror.join("directory.ldif"), ldif.as_bytes())?;
    }
    Ok(())
}

fn safe_remove_mirror_file(mirror: &Path, relative: &str) -> Result<()> {
    let rel = Path::new(relative);
    if rel.is_absolute()
        || rel
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(VaultError::Corrupt(format!(
            "identity: refusing to remove unsafe mirror path `{relative}`"
        )));
    }
    let path = mirror.join(rel);
    if path.is_file() {
        fs::remove_file(&path)?;
    }
    Ok(())
}

/// Options for [`backup_identity`].
#[derive(Clone, Debug)]
pub struct IdentityBackupOptions {
    pub snapshot: bool,
    pub now_ms: u64,
    pub tag: Option<String>,
}

impl Default for IdentityBackupOptions {
    fn default() -> Self {
        Self {
            snapshot: true,
            now_ms: 0,
            tag: None,
        }
    }
}

/// Result of one identity backup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityBackupReport {
    pub source_id: String,
    pub provider: String,
    pub exported_ms: u64,
    pub objects_total: usize,
    pub counts: BTreeMap<String, usize>,
    pub delta_seq: u64,
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub unchanged: usize,
    #[serde(default)]
    pub tombstones: Vec<ObjectRef>,
    pub delta_file: String,
    pub mirror_digest: String,
    pub redacted_fields: usize,
    pub redaction_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<u64>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Export one identity source read-only into the vault mirror, compute
/// its delta/tombstones, verify redaction, snapshot the mirror into the
/// vault, and append an audit entry.
///
/// # Errors
///
/// Returns an error on provider failure, redaction leaks, or vault
/// snapshot failure.
#[allow(clippy::too_many_lines)]
pub fn backup_identity(
    vault: &mut Vault,
    source: &IdentitySource,
    opts: &IdentityBackupOptions,
) -> Result<IdentityBackupReport> {
    source.validate()?;
    let now_ms = if opts.now_ms == 0 {
        crate::now_ms()
    } else {
        opts.now_ms
    };
    let paths = SourcePaths::new(vault.dir(), &source.id);
    let previous = load_identity_state(vault.dir(), &source.id)?;
    let cursor = if previous.cursor.is_null() {
        Value::Null
    } else {
        previous.cursor.clone()
    };
    let (fetched, secrets) = fetch_from_source(source, &cursor)?;
    let previous_objects: BTreeMap<String, IdentityObject> = if paths.mirror.is_dir() {
        load_mirror_objects(&paths.mirror)?
    } else {
        BTreeMap::new()
    };
    let full_kinds: BTreeSet<String> = fetched.full_kinds.iter().cloned().collect();
    let mut objects: BTreeMap<String, IdentityObject> = BTreeMap::new();
    for (key, object) in &previous_objects {
        if !full_kinds.contains(&object.kind) {
            objects.insert(key.clone(), object.clone());
        }
    }
    for object in fetched.objects {
        let key = object.key();
        objects.insert(key, object);
    }
    for tombstone in &fetched.tombstones {
        objects.remove(&format!("{}/{}", tombstone.kind, tombstone.id));
    }
    let mut digests: BTreeMap<String, String> = BTreeMap::new();
    for (key, object) in &objects {
        digests.insert(key.clone(), object_digest(object)?);
    }
    // Diff against the previous mirror.
    let max_delta = previous.delta_seq + 1;
    let mut added = Vec::new();
    let mut updated = Vec::new();
    let mut removed = Vec::new();
    let mut unchanged = 0usize;
    for (key, digest) in &digests {
        let (kind, id) = split_key(key);
        match previous.objects.get(key) {
            None => added.push(ObjectRef {
                kind: kind.to_string(),
                id: id.to_string(),
            }),
            Some(old) if old != digest => updated.push(ObjectRef {
                kind: kind.to_string(),
                id: id.to_string(),
            }),
            Some(_) => unchanged += 1,
        }
    }
    let mut removed_keys: BTreeSet<String> = previous
        .objects
        .keys()
        .filter(|key| !digests.contains_key(*key))
        .cloned()
        .collect();
    for tombstone in &fetched.tombstones {
        let key = format!("{}/{}", tombstone.kind, tombstone.id);
        if !digests.contains_key(&key) {
            removed_keys.insert(key);
        }
    }
    let mut tombstones: Vec<ObjectRef> = removed_keys
        .iter()
        .map(|key| {
            let (kind, id) = split_key(key);
            ObjectRef {
                kind: kind.to_string(),
                id: id.to_string(),
            }
        })
        .collect();
    for tombstone in &fetched.tombstones {
        tombstones.push(tombstone.clone());
    }
    tombstones.sort();
    tombstones.dedup();
    removed.extend(tombstones.iter().cloned());
    removed.sort();
    removed.dedup();
    added.sort();
    updated.sort();
    let mirror = paths.mirror.clone();
    fs::create_dir_all(&mirror)?;
    // Remove object files for deleted keys.
    for key in &removed_keys {
        if let Some(relative) = previous.files.get(key) {
            safe_remove_mirror_file(&mirror, relative)?;
        } else {
            let (kind, id) = split_key(key);
            safe_remove_mirror_file(&mirror, &object_relative_path(kind, id))?;
        }
    }
    // Rewrite every current object deterministically.
    let mut files = BTreeMap::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let all_objects: Vec<IdentityObject> = objects.values().cloned().collect();
    for (key, object) in &objects {
        let relative = object_relative_path(&object.kind, &object.id);
        write_json_file(&mirror.join(&relative), object)?;
        files.insert(key.clone(), relative);
        *counts.entry(object.kind.clone()).or_insert(0) += 1;
    }
    write_aggregates(
        &mirror,
        &all_objects,
        source.kind == IdentityKind::ActiveDirectory,
    )?;
    let digest_before = if previous.objects.is_empty() {
        String::new()
    } else {
        overall_digest(&previous.objects)
    };
    let digest_after = overall_digest(&digests);
    let delta = DeltaRecord {
        version: IDENTITY_DELTA_VERSION,
        seq: max_delta,
        exported_ms: now_ms,
        added: added.clone(),
        updated: updated.clone(),
        removed: removed.clone(),
        unchanged,
        cursor: fetched.cursor.clone(),
        digest_before,
        digest_after: digest_after.clone(),
    };
    let delta_relative = format!("{IDENTITY_DELTAS_DIR}/{max_delta:06}.json");
    write_json_file(&mirror.join(&delta_relative), &delta)?;
    let manifest = IdentityManifest {
        version: IDENTITY_MANIFEST_VERSION,
        source_id: source.id.clone(),
        provider: source.kind.as_str().to_string(),
        exported_ms: now_ms,
        cursor: fetched.cursor.clone(),
        delta_seq: max_delta,
        objects_total: objects.len(),
        counts: counts.clone(),
        digest: digest_after.clone(),
        redacted_fields: fetched.redacted_fields,
    };
    write_json_file(&mirror.join(IDENTITY_MANIFEST_FILE), &manifest)?;
    // Verify no resolved secret value leaked into the mirror.
    let leaks = redact::scan_for_secret_leaks(&mirror, &secrets)?;
    if !leaks.is_empty() {
        return Err(VaultError::Corrupt(format!(
            "identity: redaction verification failed — secret value found in {}",
            leaks.join(", ")
        )));
    }
    let tree_digest = crate::resilience::immutable::tree_digest(&mirror)?;
    let mut state = IdentityState {
        version: IDENTITY_STATE_VERSION,
        source_id: source.id.clone(),
        cursor: fetched.cursor,
        delta_seq: max_delta,
        last_export_ms: now_ms,
        objects: digests,
        files,
        counts: counts.clone(),
        mirror_digest: tree_digest.blake3.clone(),
        redacted_fields: fetched.redacted_fields,
        last_snapshot: previous.last_snapshot,
    };
    save_state(vault.dir(), &source.id, &state)?;
    let snapshot = if opts.snapshot {
        let tag = opts
            .tag
            .clone()
            .unwrap_or_else(|| format!("{IDENTITY_SNAPSHOT_TAG_PREFIX}{}", source.id));
        let entry = vault.snapshot(&mirror, &tag, &SnapshotOptions::default())?;
        state.last_snapshot = Some(entry.seq);
        save_state(vault.dir(), &source.id, &state)?;
        Some(entry.seq)
    } else {
        None
    };
    append_identity_audit(
        vault.dir(),
        &source.id,
        &AuditInput {
            ts_ms: now_ms,
            action: "backup".to_string(),
            plan_id: None,
            snapshot,
            target: None,
            creates: added.len(),
            updates: updated.len(),
            deletes: removed.len(),
            ok: true,
            detail: format!(
                "delta #{max_delta}: {} object(s) ({} added, {} updated, {} removed)",
                objects.len(),
                added.len(),
                updated.len(),
                removed.len()
            ),
        },
    )?;
    Ok(IdentityBackupReport {
        source_id: source.id.clone(),
        provider: source.kind.as_str().to_string(),
        exported_ms: now_ms,
        objects_total: objects.len(),
        counts,
        delta_seq: max_delta,
        added: added.len(),
        updated: updated.len(),
        removed: removed.len(),
        unchanged,
        tombstones,
        delta_file: delta_relative,
        mirror_digest: tree_digest.blake3,
        redacted_fields: fetched.redacted_fields,
        redaction_verified: true,
        snapshot,
        warnings: Vec::new(),
    })
}

fn split_key(key: &str) -> (&str, &str) {
    key.split_once('/').unwrap_or((key, ""))
}

// ---------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------

/// One delta summary in the identity inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaSummary {
    pub seq: u64,
    pub exported_ms: u64,
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub unchanged: usize,
}

/// Inventory for one identity source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentitySourceInventory {
    pub id: String,
    pub kind: String,
    pub base_url: String,
    pub credential_refs_configured: bool,
    pub apply_enabled: bool,
    pub last_export_ms: u64,
    pub delta_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_snapshot: Option<u64>,
    pub objects_total: usize,
    #[serde(default)]
    pub counts: BTreeMap<String, usize>,
    #[serde(default)]
    pub deltas: Vec<DeltaSummary>,
    pub tombstones_total: usize,
    pub mirror_digest: String,
    pub redacted_fields: usize,
    /// Objects carrying AD object-level recovery metadata
    /// (`objectGUID`, `objectSID`, `uSNChanged`, `whenChanged`).
    pub recovery_metadata_objects: usize,
}

/// Vault-wide identity inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityInventory {
    #[serde(default = "default_state_version")]
    pub version: u32,
    pub sources: Vec<IdentitySourceInventory>,
}

/// Gather the identity inventory (`limnium identity inventory`).
///
/// # Errors
///
/// Returns an error when the config or mirror cannot be read.
pub fn identity_inventory(vault_dir: &Path, id: Option<&str>) -> Result<IdentityInventory> {
    let config = load_identity_config(vault_dir)?;
    let mut sources = Vec::new();
    for source in &config.sources {
        if id.is_some_and(|wanted| wanted != source.id) {
            continue;
        }
        let paths = SourcePaths::new(vault_dir, &source.id);
        let state = load_identity_state(vault_dir, &source.id)?;
        let mut deltas = Vec::new();
        let mut tombstones_total = 0usize;
        let deltas_dir = paths.mirror.join(IDENTITY_DELTAS_DIR);
        if deltas_dir.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(&deltas_dir)?
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
                .collect();
            entries.sort();
            for path in entries {
                let text = fs::read_to_string(&path)?;
                let delta: DeltaRecord = serde_json::from_str(&text)?;
                tombstones_total += delta.removed.len();
                deltas.push(DeltaSummary {
                    seq: delta.seq,
                    exported_ms: delta.exported_ms,
                    added: delta.added.len(),
                    updated: delta.updated.len(),
                    removed: delta.removed.len(),
                    unchanged: delta.unchanged,
                });
            }
        }
        let mut recovery_metadata_objects = 0usize;
        if paths.mirror.is_dir() {
            for object in load_mirror_objects(&paths.mirror)?.values() {
                if let Some(attributes) = &object.attributes {
                    let carries_metadata = ["objectguid", "objectsid", "usnchanged", "whenchanged"]
                        .iter()
                        .any(|key| attributes.contains_key(*key));
                    if object.dn.is_some() && carries_metadata {
                        recovery_metadata_objects += 1;
                    }
                }
            }
        }
        let objects_total: usize = state.counts.values().sum();
        sources.push(IdentitySourceInventory {
            id: source.id.clone(),
            kind: source.kind.as_str().to_string(),
            base_url: source.base_url.clone(),
            credential_refs_configured: !source.credential_references().is_empty(),
            apply_enabled: source.apply_enabled,
            last_export_ms: state.last_export_ms,
            delta_seq: state.delta_seq,
            last_snapshot: state.last_snapshot,
            objects_total,
            counts: state.counts,
            deltas,
            tombstones_total,
            mirror_digest: state.mirror_digest,
            redacted_fields: state.redacted_fields,
            recovery_metadata_objects,
        });
    }
    if let Some(wanted) = id {
        if sources.is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "identity: no source named `{wanted}`"
            )));
        }
    }
    Ok(IdentityInventory {
        version: IDENTITY_STATE_VERSION,
        sources,
    })
}

// ---------------------------------------------------------------------------
// Tree reading (mirror / snapshot / export dir)
// ---------------------------------------------------------------------------

fn load_mirror_objects(mirror: &Path) -> Result<BTreeMap<String, IdentityObject>> {
    let mut objects = BTreeMap::new();
    let objects_dir = mirror.join("objects");
    if !objects_dir.is_dir() {
        return Ok(objects);
    }
    let mut class_dirs: Vec<PathBuf> = fs::read_dir(&objects_dir)?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_dir())
        .collect();
    class_dirs.sort();
    for dir in class_dirs {
        let mut files: Vec<PathBuf> = fs::read_dir(&dir)?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .collect();
        files.sort();
        for path in files {
            let text = fs::read_to_string(&path)?;
            let object: IdentityObject = serde_json::from_str(&text).map_err(|error| {
                VaultError::Corrupt(format!("identity object {}: {error}", path.display()))
            })?;
            objects.insert(object.key(), object);
        }
    }
    Ok(objects)
}

/// An identity export tree loaded from a mirror, snapshot, or export
/// directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityTree {
    pub manifest: IdentityManifest,
    pub objects: BTreeMap<String, IdentityObject>,
    pub tree_digest: crate::resilience::immutable::TreeDigest,
}

fn read_tree_from_dir(dir: &Path) -> Result<IdentityTree> {
    let manifest_path = dir.join(IDENTITY_MANIFEST_FILE);
    if !manifest_path.is_file() {
        return Err(VaultError::InvalidInput(format!(
            "{} is not an identity export (missing {IDENTITY_MANIFEST_FILE})",
            dir.display()
        )));
    }
    let text = fs::read_to_string(&manifest_path)?;
    let manifest: IdentityManifest = serde_json::from_str(&text)?;
    if manifest.version != IDENTITY_MANIFEST_VERSION {
        return Err(VaultError::Corrupt(format!(
            "identity manifest: unsupported version {} (supported: {IDENTITY_MANIFEST_VERSION})",
            manifest.version
        )));
    }
    let objects = load_mirror_objects(dir)?;
    let tree_digest = crate::resilience::immutable::tree_digest(dir)?;
    Ok(IdentityTree {
        manifest,
        objects,
        tree_digest,
    })
}

fn read_tree_from_snapshot(vault: &mut Vault, snapshot: u64, now_ms: u64) -> Result<IdentityTree> {
    if !vault.snapshots().iter().any(|entry| entry.seq == snapshot) {
        return Err(VaultError::SnapshotNotFound(snapshot));
    }
    let scratch = crate::drill::create_scratch(vault.dir(), None, now_ms)?;
    let guard = crate::drill::ScratchGuard::new(scratch.clone());
    let dest = scratch.join("identity");
    let result = (|| -> Result<IdentityTree> {
        vault.restore(snapshot, None, &dest, true)?;
        read_tree_from_dir(&dest)
    })();
    guard.cleanup().map_err(|error| {
        VaultError::Corrupt(format!("identity scratch cleanup failed: {error}"))
    })?;
    result
}

fn load_source_tree(
    vault: &mut Vault,
    source: &IdentitySource,
    snapshot: Option<u64>,
    now_ms: u64,
) -> Result<IdentityTree> {
    match snapshot {
        Some(seq) => read_tree_from_snapshot(vault, seq, now_ms),
        None => read_tree_from_dir(&SourcePaths::new(vault.dir(), &source.id).mirror),
    }
}

// ---------------------------------------------------------------------------
// Restore plan and guarded apply
// ---------------------------------------------------------------------------

/// Preflight check shared by identity and config restore plans.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightCheck {
    pub id: String,
    pub ok: bool,
    pub detail: String,
}

/// One planned restore action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreAction {
    pub kind: String,
    pub id: String,
    /// `create`, `update`, or `delete`.
    pub action: String,
    pub target_file: String,
}

/// One dependency-ordered stage of an identity restore plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRestoreStage {
    pub stage: String,
    pub kind: String,
    pub creates: usize,
    pub updates: usize,
    pub deletes: usize,
    pub unchanged: usize,
    pub actions: Vec<RestoreAction>,
}

/// Dry-run impact summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityImpact {
    pub target: String,
    pub objects_total: usize,
    pub creates: usize,
    pub updates: usize,
    pub deletes: usize,
    pub unchanged: usize,
    pub overwrite_files: usize,
    pub existing_target: bool,
}

/// Deterministic identity restore plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRestorePlan {
    #[serde(default = "default_plan_version")]
    pub version: u32,
    pub plan_id: String,
    pub created_ms: u64,
    pub source_id: String,
    pub provider: String,
    pub snapshot: Option<u64>,
    pub source_digest: String,
    pub source_tree_digest: String,
    pub target: String,
    pub stages: Vec<IdentityRestoreStage>,
    pub preflight: Vec<PreflightCheck>,
    pub impact: IdentityImpact,
    pub requires_confirmation: bool,
    pub redacted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Dependency order of directory object kinds: prerequisites first.
pub const IDENTITY_KIND_ORDER: &[&str] = &[
    "role",
    "policy",
    "group",
    "user",
    "computer",
    "organizational_unit",
    "domain",
    "application",
    "service_principal",
    "role_assignment",
    "app_assignment",
    "group_member",
    "other",
];

fn kind_rank(kind: &str) -> usize {
    IDENTITY_KIND_ORDER
        .iter()
        .position(|item| *item == kind)
        .unwrap_or(IDENTITY_KIND_ORDER.len())
}

fn plan_id_of(plan: &IdentityRestorePlan) -> Result<String> {
    let mut unsigned = plan.clone();
    unsigned.plan_id = String::new();
    let bytes = serde_json::to_vec(&unsigned)?;
    Ok(blake3_hex(&bytes))
}

/// Verify that a plan's `plan_id` matches its content.
#[must_use]
pub fn verify_identity_plan_id(plan: &IdentityRestorePlan) -> bool {
    plan_id_of(plan).is_ok_and(|id| id == plan.plan_id)
}

/// Count sensitive keys that are not redacted in an object (should be 0).
fn unredacted_sensitive_count(object: &IdentityObject) -> usize {
    fn walk(value: &Value, count: &mut usize) {
        match value {
            Value::Object(map) => {
                for (key, item) in map {
                    if redact::is_sensitive_key(key) && item.as_str() != Some(REDACTED) {
                        *count += 1;
                    } else {
                        walk(item, count);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, count);
                }
            }
            _ => {}
        }
    }
    let mut count = 0usize;
    if let Some(resource) = &object.resource {
        walk(resource, &mut count);
    }
    if let Some(attributes) = &object.attributes {
        for (name, values) in attributes {
            if redact::is_sensitive_attribute(name) && !(values.len() == 1 && values[0] == REDACTED)
            {
                count += 1;
            }
        }
    }
    count
}

/// Options for [`plan_identity_restore`].
#[derive(Clone, Debug)]
pub struct IdentityPlanOptions {
    /// Restore from this vault snapshot (default: the current mirror).
    pub snapshot: Option<u64>,
    pub target: PathBuf,
    pub now_ms: u64,
}

/// Build a deterministic identity restore plan with preflight checks and
/// a dry-run impact report.
///
/// # Errors
///
/// Returns an error when the source tree cannot be read.
#[allow(clippy::too_many_lines)]
pub fn plan_identity_restore(
    vault: &mut Vault,
    source: &IdentitySource,
    opts: &IdentityPlanOptions,
) -> Result<IdentityRestorePlan> {
    let now_ms = if opts.now_ms == 0 {
        crate::now_ms()
    } else {
        opts.now_ms
    };
    let tree = load_source_tree(vault, source, opts.snapshot, now_ms)?;
    let target_dir = &opts.target;
    let existing_target = target_dir.join(IDENTITY_MANIFEST_FILE).is_file();
    let target_objects: BTreeMap<String, IdentityObject> = if existing_target {
        load_mirror_objects(target_dir)?
    } else {
        BTreeMap::new()
    };
    let mut target_digests: BTreeMap<String, String> = BTreeMap::new();
    for (key, object) in &target_objects {
        target_digests.insert(key.clone(), object_digest(object)?);
    }
    let mut source_digests: BTreeMap<String, String> = BTreeMap::new();
    for (key, object) in &tree.objects {
        source_digests.insert(key.clone(), object_digest(object)?);
    }
    let mut creates = 0usize;
    let mut updates = 0usize;
    let mut deletes = 0usize;
    let mut unchanged = 0usize;
    let mut by_kind: BTreeMap<String, Vec<RestoreAction>> = BTreeMap::new();
    let mut unchanged_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut kinds: BTreeSet<String> = BTreeSet::new();
    for (key, digest) in &source_digests {
        let object = &tree.objects[key];
        kinds.insert(object.kind.clone());
        let target_file = object_relative_path(&object.kind, &object.id);
        let action = match target_digests.get(key) {
            None => {
                creates += 1;
                Some("create")
            }
            Some(old) if old != digest => {
                updates += 1;
                Some("update")
            }
            Some(_) => {
                unchanged += 1;
                *unchanged_by_kind.entry(object.kind.clone()).or_insert(0) += 1;
                None
            }
        };
        if let Some(action) = action {
            by_kind
                .entry(object.kind.clone())
                .or_default()
                .push(RestoreAction {
                    kind: object.kind.clone(),
                    id: object.id.clone(),
                    action: action.to_string(),
                    target_file,
                });
        }
    }
    for (key, object) in &target_objects {
        if !source_digests.contains_key(key) {
            deletes += 1;
            kinds.insert(object.kind.clone());
            by_kind
                .entry(object.kind.clone())
                .or_default()
                .push(RestoreAction {
                    kind: object.kind.clone(),
                    id: object.id.clone(),
                    action: "delete".to_string(),
                    target_file: object_relative_path(&object.kind, &object.id),
                });
        }
    }
    let mut ordered_kinds: Vec<String> = kinds.into_iter().collect();
    ordered_kinds.sort_by(|a, b| (kind_rank(a), a).cmp(&(kind_rank(b), b)));
    let mut stages = Vec::new();
    for kind in ordered_kinds {
        let mut actions = by_kind.remove(&kind).unwrap_or_default();
        actions.sort_by(|a, b| a.id.cmp(&b.id));
        let stage_creates = actions.iter().filter(|a| a.action == "create").count();
        let stage_updates = actions.iter().filter(|a| a.action == "update").count();
        let stage_deletes = actions.iter().filter(|a| a.action == "delete").count();
        stages.push(IdentityRestoreStage {
            stage: format!("identity:{kind}"),
            creates: stage_creates,
            updates: stage_updates,
            deletes: stage_deletes,
            unchanged: unchanged_by_kind.get(&kind).copied().unwrap_or(0),
            actions,
            kind,
        });
    }
    let sensitive: usize = tree.objects.values().map(unredacted_sensitive_count).sum();
    let mut preflight = Vec::new();
    preflight.push(PreflightCheck {
        id: "source".to_string(),
        ok: true,
        detail: format!(
            "loaded {} object(s) from {} ({} {})",
            tree.objects.len(),
            if opts.snapshot.is_some() {
                "snapshot"
            } else {
                "mirror"
            },
            source.id,
            source.kind.as_str()
        ),
    });
    preflight.push(PreflightCheck {
        id: "redaction".to_string(),
        ok: sensitive == 0,
        detail: if sensitive == 0 {
            "no unredacted credential-bearing fields found".to_string()
        } else {
            format!("{sensitive} sensitive field(s) are not redacted; refusing to plan")
        },
    });
    let target_parent_ok = match target_dir.parent() {
        Some(parent) if parent.exists() => parent.is_dir(),
        Some(parent) => !parent.exists() || parent.is_absolute(),
        None => true,
    };
    let target_ok = target_parent_ok && (!target_dir.exists() || target_dir.is_dir());
    preflight.push(PreflightCheck {
        id: "target".to_string(),
        ok: target_ok,
        detail: if target_ok {
            format!(
                "{} is writable ({})",
                target_dir.display(),
                if existing_target {
                    "existing identity export will be updated"
                } else if target_dir.exists() {
                    "new export will be written into the existing directory"
                } else {
                    "new export directory will be created"
                }
            )
        } else {
            format!("{} is not a writable directory path", target_dir.display())
        },
    });
    preflight.push(PreflightCheck {
        id: "format".to_string(),
        ok: true,
        detail: if source.kind == IdentityKind::ActiveDirectory {
            "export includes importable directory.ldif plus JSON aggregates".to_string()
        } else {
            "export includes importable JSON aggregates and canonical objects".to_string()
        },
    });
    let overwrite_files = if existing_target {
        let mut count = 0usize;
        for kind in ["users", "groups", "roles", "applications", "policies"] {
            if target_dir.join(format!("{kind}.json")).is_file() {
                count += 1;
            }
        }
        count
    } else {
        0
    };
    let impact = IdentityImpact {
        target: target_dir.to_string_lossy().to_string(),
        objects_total: tree.objects.len(),
        creates,
        updates,
        deletes,
        unchanged,
        overwrite_files,
        existing_target,
    };
    let mut warnings = Vec::new();
    if creates > 0 && source.kind == IdentityKind::EntraId {
        warnings.push(
            "redacted credential fields (password profiles, secrets) are never exported; live Graph restore marks such objects as requiring operator input"
                .to_string(),
        );
    }
    if sensitive > 0 {
        warnings.push(format!(
            "{sensitive} unredacted sensitive field(s) detected in the source tree"
        ));
    }
    let mut plan = IdentityRestorePlan {
        version: IDENTITY_PLAN_VERSION,
        plan_id: String::new(),
        created_ms: now_ms,
        source_id: source.id.clone(),
        provider: source.kind.as_str().to_string(),
        snapshot: opts.snapshot,
        source_digest: tree.manifest.digest.clone(),
        source_tree_digest: tree.tree_digest.blake3.clone(),
        target: target_dir.to_string_lossy().to_string(),
        stages,
        preflight,
        impact,
        requires_confirmation: true,
        redacted: sensitive == 0,
        warnings,
    };
    plan.plan_id = plan_id_of(&plan)?;
    Ok(plan)
}

/// One guarded live Graph restore action outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphActionOutcome {
    pub kind: String,
    pub id: String,
    pub action: String,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Result of applying an identity restore plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityApplyReport {
    pub version: u32,
    pub plan_id: String,
    /// `export`, `graph-apply`, or `dry-run`.
    pub mode: String,
    pub applied: bool,
    pub source_id: String,
    pub snapshot: Option<u64>,
    pub target: String,
    pub files_restored: usize,
    pub bytes_restored: u64,
    pub source_tree_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_tree_digest: Option<String>,
    pub tree_digest_matches: bool,
    pub creates: usize,
    pub updates: usize,
    pub deletes: usize,
    pub unchanged: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graph_actions: Option<Vec<GraphActionOutcome>>,
    pub graph_actions_failed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_entry_hash: Option<String>,
    pub audit_seq: u64,
    pub ok: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub errors: Vec<String>,
}

fn copy_tree(source: &Path, dest: &Path) -> Result<()> {
    fs::create_dir_all(dest)?;
    let files = redact::list_files(source)?;
    for file in files {
        let rel = file.strip_prefix(source).unwrap_or(&file);
        let target = dest.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&file, &target)?;
    }
    Ok(())
}

fn strip_redacted_fields(value: &Value) -> (Value, bool) {
    let mut removed = false;
    let stripped = match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, item) in map {
                if item.as_str() == Some(REDACTED) {
                    removed = true;
                    continue;
                }
                let (cleaned, child_removed) = strip_redacted_fields(item);
                removed |= child_removed;
                out.insert(key.clone(), cleaned);
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            let children: Vec<Value> = items
                .iter()
                .map(|item| {
                    let (cleaned, child_removed) = strip_redacted_fields(item);
                    removed |= child_removed;
                    cleaned
                })
                .collect();
            Value::Array(children)
        }
        other => other.clone(),
    };
    (stripped, removed)
}

fn graph_collection(kind: &str) -> Option<&'static str> {
    match kind {
        "user" => Some("/v1.0/users"),
        "group" => Some("/v1.0/groups"),
        "application" => Some("/v1.0/applications"),
        "service_principal" => Some("/v1.0/servicePrincipals"),
        "policy" => Some("/v1.0/policies"),
        "role" => Some("/v1.0/directoryRoles"),
        _ => None,
    }
}

fn graph_apply(
    source: &IdentitySource,
    tree: &IdentityTree,
    plan: &IdentityRestorePlan,
) -> Result<(Vec<GraphActionOutcome>, usize, Vec<String>)> {
    let (scheme, token, _secrets) = resolve_auth(source)?;
    let client = AuthClient::new(&source.base_url, &scheme, &token, source.timeout_secs);
    let mut outcomes = Vec::new();
    let mut warnings = Vec::new();
    let mut failed = 0usize;
    for stage in &plan.stages {
        let Some(collection) = graph_collection(&stage.kind) else {
            if !stage.actions.is_empty() {
                warnings.push(format!(
                    "{} `{}` object(s) are not applied live to Graph; export them to a file instead",
                    stage.actions.len(),
                    stage.kind
                ));
            }
            continue;
        };
        for action in &stage.actions {
            let key = format!("{}/{}", action.kind, action.id);
            let method;
            let path;
            let mut body = None;
            match action.action.as_str() {
                "create" => {
                    method = "POST";
                    path = collection.to_string();
                    let object = tree.objects.get(&key).ok_or_else(|| {
                        VaultError::Corrupt(format!("identity: object `{key}` missing from tree"))
                    })?;
                    let resource = object.resource.clone().unwrap_or_else(|| {
                        serde_json::json!({
                            "displayName": object.id,
                            "dn": object.dn.clone().unwrap_or_default(),
                        })
                    });
                    let (cleaned, had_redacted) = strip_redacted_fields(&resource);
                    if had_redacted {
                        warnings.push(format!(
                            "`{key}` contains redacted credential fields; operator input is required to set them after restore"
                        ));
                    }
                    body = Some(cleaned);
                }
                "update" => {
                    method = "PATCH";
                    path = format!("{collection}/{}", oauth::url_encode(&action.id));
                    let object = tree.objects.get(&key).ok_or_else(|| {
                        VaultError::Corrupt(format!("identity: object `{key}` missing from tree"))
                    })?;
                    if let Some(resource) = &object.resource {
                        let (cleaned, had_redacted) = strip_redacted_fields(resource);
                        if had_redacted {
                            warnings.push(format!(
                                "`{key}` contains redacted credential fields; operator input is required to update them"
                            ));
                        }
                        body = Some(cleaned);
                    }
                }
                "delete" => {
                    method = "DELETE";
                    path = format!("{collection}/{}", oauth::url_encode(&action.id));
                }
                _ => continue,
            }
            match client.send_json(method, &path, body.as_ref()) {
                Ok(status) => outcomes.push(GraphActionOutcome {
                    kind: action.kind.clone(),
                    id: action.id.clone(),
                    action: action.action.clone(),
                    method: method.to_string(),
                    path,
                    status: Some(status),
                    ok: true,
                    error: None,
                }),
                Err(error) => {
                    failed += 1;
                    outcomes.push(GraphActionOutcome {
                        kind: action.kind.clone(),
                        id: action.id.clone(),
                        action: action.action.clone(),
                        method: method.to_string(),
                        path,
                        status: None,
                        ok: false,
                        error: Some(error.to_string()),
                    });
                }
            }
        }
    }
    Ok((outcomes, failed, warnings))
}

/// Apply an identity restore plan. Requires `confirm == plan.plan_id`.
///
/// `apply_live` issues guarded live Graph actions (Entra ID only, and
/// only when `source.apply_enabled` is true); otherwise the plan's tree
/// is exported byte-identically to `plan.target`.
///
/// # Errors
///
/// Returns an error when the plan is tampered with, confirmation is
/// missing or mismatched, the source changed since planning, or live
/// apply is not permitted.
#[allow(clippy::too_many_lines)]
pub fn apply_identity_restore(
    vault: &mut Vault,
    source: &IdentitySource,
    plan: &IdentityRestorePlan,
    confirm: Option<&str>,
    apply_live: bool,
    now_ms: u64,
) -> Result<IdentityApplyReport> {
    let now_ms = if now_ms == 0 { crate::now_ms() } else { now_ms };
    if !verify_identity_plan_id(plan) {
        return Err(VaultError::Corrupt(
            "identity restore plan was modified after planning (plan_id mismatch)".to_string(),
        ));
    }
    let confirmed = confirm == Some(plan.plan_id.as_str());
    if !confirmed {
        return Err(VaultError::PolicyRefused(format!(
            "identity restore requires confirmation: pass --confirm {}",
            plan.plan_id
        )));
    }
    let failed_preflight: Vec<&PreflightCheck> =
        plan.preflight.iter().filter(|check| !check.ok).collect();
    if !failed_preflight.is_empty() {
        let details: Vec<String> = failed_preflight
            .iter()
            .map(|check| format!("{}: {}", check.id, check.detail))
            .collect();
        return Err(VaultError::PolicyRefused(format!(
            "identity restore preflight failed: {}",
            details.join("; ")
        )));
    }
    let tree = load_source_tree(vault, source, plan.snapshot, now_ms)?;
    if tree.manifest.digest != plan.source_digest {
        return Err(VaultError::Corrupt(
            "identity source changed since the plan was created; re-run `limnium identity plan`"
                .to_string(),
        ));
    }
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    let mut graph_actions = None;
    let mut graph_actions_failed = 0usize;
    let mode;
    let mut target_tree_digest = None;
    let mut tree_digest_matches = true;
    let files_restored;
    let bytes_restored;
    let ok;
    if apply_live {
        if source.kind != IdentityKind::EntraId {
            return Err(VaultError::PolicyRefused(format!(
                "live apply is only supported for Entra ID / Graph sources; `{}` is {} — use the export restore (`--to`) instead",
                source.id,
                source.kind.as_str()
            )));
        }
        if !source.apply_enabled {
            return Err(VaultError::PolicyRefused(format!(
                "live apply is disabled for source `{}`; re-add it with --apply-enabled",
                source.id
            )));
        }
        mode = "graph-apply";
        let (outcomes, failed, graph_warnings) = graph_apply(source, &tree, plan)?;
        warnings.extend(graph_warnings);
        graph_actions_failed = failed;
        ok = failed == 0;
        files_restored = 0;
        bytes_restored = 0;
        graph_actions = Some(outcomes);
    } else {
        mode = "export";
        let target_dir = PathBuf::from(&plan.target);
        if target_dir.exists() && !target_dir.is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "identity restore target {} is not a directory",
                target_dir.display()
            )));
        }
        if let Some(snapshot) = plan.snapshot {
            vault.restore(snapshot, None, &target_dir, true)?;
        } else {
            let mirror = SourcePaths::new(vault.dir(), &source.id).mirror;
            copy_tree(&mirror, &target_dir)?;
        }
        let digest = crate::resilience::immutable::tree_digest(&target_dir)?;
        tree_digest_matches = digest.blake3 == plan.source_tree_digest;
        files_restored = digest.files;
        bytes_restored = digest.bytes;
        target_tree_digest = Some(digest.blake3);
        if !tree_digest_matches {
            errors.push(
                "restored export tree digest does not match the planned source tree".to_string(),
            );
        }
        ok = tree_digest_matches;
    }
    let audit = append_identity_audit(
        vault.dir(),
        &source.id,
        &AuditInput {
            ts_ms: now_ms,
            action: if apply_live { "apply" } else { "export" }.to_string(),
            plan_id: Some(plan.plan_id.clone()),
            snapshot: plan.snapshot,
            target: Some(plan.target.clone()),
            creates: plan.impact.creates,
            updates: plan.impact.updates,
            deletes: plan.impact.deletes,
            ok,
            detail: format!(
                "{} transfer: {} create(s), {} update(s), {} delete(s) to {}",
                mode, plan.impact.creates, plan.impact.updates, plan.impact.deletes, plan.target
            ),
        },
    )?;
    Ok(IdentityApplyReport {
        version: IDENTITY_PLAN_VERSION,
        plan_id: plan.plan_id.clone(),
        mode: mode.to_string(),
        applied: true,
        source_id: source.id.clone(),
        snapshot: plan.snapshot,
        target: plan.target.clone(),
        files_restored,
        bytes_restored,
        source_tree_digest: plan.source_tree_digest.clone(),
        target_tree_digest,
        tree_digest_matches,
        creates: plan.impact.creates,
        updates: plan.impact.updates,
        deletes: plan.impact.deletes,
        unchanged: plan.impact.unchanged,
        graph_actions,
        graph_actions_failed,
        audit_entry_hash: Some(audit.hash),
        audit_seq: audit.seq,
        ok,
        warnings,
        errors,
    })
}

// ---------------------------------------------------------------------------
// Audit chain
// ---------------------------------------------------------------------------

/// One audit-chain entry for identity backup/restore operations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAuditEntry {
    pub seq: u64,
    pub ts_ms: u64,
    pub action: String,
    pub source_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub creates: usize,
    pub updates: usize,
    pub deletes: usize,
    pub ok: bool,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Persisted audit log (`<vault>/identity/<id>/audit.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAuditLog {
    #[serde(default = "default_audit_version")]
    pub version: u32,
    #[serde(default)]
    pub entries: Vec<IdentityAuditEntry>,
}

impl Default for IdentityAuditLog {
    fn default() -> Self {
        Self {
            version: IDENTITY_AUDIT_VERSION,
            entries: Vec::new(),
        }
    }
}

struct AuditInput {
    ts_ms: u64,
    action: String,
    plan_id: Option<String>,
    snapshot: Option<u64>,
    target: Option<String>,
    creates: usize,
    updates: usize,
    deletes: usize,
    ok: bool,
    detail: String,
}

fn audit_entry_hash(entry: &IdentityAuditEntry) -> Result<String> {
    let mut copy = entry.clone();
    copy.hash = String::new();
    Ok(blake3_hex(&serde_json::to_vec(&copy)?))
}

fn load_identity_audit(vault_dir: &Path, id: &str) -> Result<IdentityAuditLog> {
    let path = SourcePaths::new(vault_dir, id).audit;
    if !path.exists() {
        return Ok(IdentityAuditLog::default());
    }
    let text = fs::read_to_string(&path)?;
    let log: IdentityAuditLog = serde_json::from_str(&text)?;
    if log.version != IDENTITY_AUDIT_VERSION {
        return Err(VaultError::Corrupt(format!(
            "identity audit log: unsupported version {} (supported: {IDENTITY_AUDIT_VERSION})",
            log.version
        )));
    }
    Ok(log)
}

fn append_identity_audit(
    vault_dir: &Path,
    id: &str,
    input: &AuditInput,
) -> Result<IdentityAuditEntry> {
    let mut log = load_identity_audit(vault_dir, id)?;
    let prev_hash = log.entries.last().map_or_else(
        || AUDIT_GENESIS_HASH.to_string(),
        |entry| entry.hash.clone(),
    );
    let seq = log.entries.last().map_or(1, |entry| entry.seq + 1);
    let mut entry = IdentityAuditEntry {
        seq,
        ts_ms: input.ts_ms,
        action: input.action.clone(),
        source_id: id.to_string(),
        plan_id: input.plan_id.clone(),
        snapshot: input.snapshot,
        target: input.target.clone(),
        creates: input.creates,
        updates: input.updates,
        deletes: input.deletes,
        ok: input.ok,
        detail: input.detail.clone(),
        prev_hash,
        hash: String::new(),
    };
    entry.hash = audit_entry_hash(&entry)?;
    log.entries.push(entry.clone());
    let path = SourcePaths::new(vault_dir, id).audit;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(&log)?;
    crate::vault::atomic_write(&path, text.as_bytes())?;
    Ok(entry)
}

/// Verification outcome of an identity audit log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAuditVerification {
    pub ok: bool,
    pub entries: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_hash: Option<String>,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// Verify the hash chain of `<vault>/identity/<id>/audit.json`.
///
/// # Errors
///
/// Returns an error when the audit log cannot be read.
pub fn verify_identity_audit(vault_dir: &Path, id: &str) -> Result<IdentityAuditVerification> {
    let log = load_identity_audit(vault_dir, id)?;
    let mut errors = Vec::new();
    let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
    for (index, entry) in log.entries.iter().enumerate() {
        let expected_seq = index as u64 + 1;
        if entry.seq != expected_seq {
            errors.push(format!(
                "entry {}: sequence {} (expected {expected_seq})",
                index, entry.seq
            ));
        }
        if entry.prev_hash != expected_prev {
            errors.push(format!(
                "entry {}: prev_hash mismatch (expected {expected_prev}, got {})",
                entry.seq, entry.prev_hash
            ));
        }
        match audit_entry_hash(entry) {
            Ok(hash) if hash == entry.hash => {}
            Ok(hash) => errors.push(format!(
                "entry {}: hash mismatch (expected {hash}, got {})",
                entry.seq, entry.hash
            )),
            Err(error) => errors.push(format!("entry {}: {error}", entry.seq)),
        }
        expected_prev.clone_from(&entry.hash);
    }
    Ok(IdentityAuditVerification {
        ok: errors.is_empty(),
        entries: log.entries.len(),
        head_hash: log.entries.last().map(|entry| entry.hash.clone()),
        errors,
    })
}

/// Render a restore plan as human-readable Markdown (audit evidence).
#[must_use]
pub fn render_identity_plan_markdown(plan: &IdentityRestorePlan) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "# Limnium identity restore plan\n");
    let _ = writeln!(
        out,
        "- **Plan id**: `{}`\n- **Source**: `{}` ({})\n- **Snapshot**: {}\n- **Target**: `{}`\n- **Created**: {}\n- **Impact**: {} create(s), {} update(s), {} delete(s), {} unchanged\n- **Redacted**: {}\n",
        plan.plan_id,
        plan.source_id,
        plan.provider,
        plan.snapshot.map_or_else(|| "mirror".to_string(), |seq| format!("#{seq}")),
        plan.target,
        crate::civil_time::iso8601_utc(plan.created_ms),
        plan.impact.creates,
        plan.impact.updates,
        plan.impact.deletes,
        plan.impact.unchanged,
        plan.redacted,
    );
    out.push_str("## Preflight\n\n");
    for check in &plan.preflight {
        let _ = writeln!(
            out,
            "- {} `{}`: {}",
            if check.ok { "PASS" } else { "FAIL" },
            check.id,
            check.detail
        );
    }
    out.push_str("\n## Stages\n\n");
    for stage in &plan.stages {
        let _ = writeln!(
            out,
            "### {} ({} create, {} update, {} delete, {} unchanged)\n",
            stage.stage, stage.creates, stage.updates, stage.deletes, stage.unchanged
        );
        for action in &stage.actions {
            let _ = writeln!(
                out,
                "- {} `{}` → `{}`",
                action.action, action.id, action.target_file
            );
        }
        out.push('\n');
    }
    out
}

/// List the identity snapshot sequence numbers stored with the
/// `identity:<id>` tag.
///
/// # Errors
///
/// Returns an error when the vault catalog cannot be read.
pub fn identity_snapshots(vault: &Vault, id: &str) -> Vec<SnapshotEntry> {
    let tag = format!("{IDENTITY_SNAPSHOT_TAG_PREFIX}{id}");
    vault
        .snapshots()
        .iter()
        .filter(|entry| entry.tag == tag)
        .cloned()
        .collect()
}
