//! Guided network / Time-Capsule-class target pairing (#93).
//!
//! A *target* is a backup destination the user pairs once:
//!
//! * **local volume** — a local disk, external drive, or mounted
//!   Time-Capsule/SMB share directory. It becomes a `providers.json`
//!   `local-dir` provider endpoint (with a zero-cost price row added
//!   when the id is custom) so routed reads and scheduled cloud sync
//!   work unchanged.
//! * **serve endpoint** — a `limnium serve` URL paired with a bearer
//!   token *reference* (`env:VAR`, `file:PATH`, or
//!   `keychain:SERVICE/ACCOUNT`); the secret value is never persisted or
//!   printed, only resolved in memory to probe `/health` + `/catalog`.
//!
//! Pairing validates writability with a tiny probe file, stores the
//! target in `<vault>/targets.json`, and reports deterministic JSON.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::cost::{CostConfig, ProviderPricing, StorageClass};
use crate::error::{Result, VaultError};
use crate::http::HttpClient;
use crate::provider_route::{ProviderConfig, ProviderEndpoint, ProviderTransport};
use crate::serve::CatalogReply;
use crate::vault::atomic_write;

/// Targets file inside the vault directory.
pub const TARGETS_FILE: &str = "targets.json";
/// Targets file schema version.
pub const TARGETS_SCHEMA: u32 = 1;
/// Prefix for an environment-variable credential reference.
pub use crate::credentials::CREDENTIAL_REF_ENV_PREFIX;
/// Prefix for a file credential reference.
pub use crate::credentials::CREDENTIAL_REF_FILE_PREFIX;
/// Prefix for an OS-keychain credential reference.
pub use crate::credentials::CREDENTIAL_REF_KEYCHAIN_PREFIX;

const PROBE_CONTENT: &[u8] = b"limnium target write probe";

/// Target transport kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TargetKind {
    /// Local disk or mounted network volume (registered as a
    /// `local-dir` provider endpoint under the same id).
    LocalVolume { root: PathBuf },
    /// `limnium serve` endpoint paired with a token reference.
    Serve {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_ref: Option<String>,
    },
}

impl TargetKind {
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::LocalVolume { .. } => "local-volume",
            Self::Serve { .. } => "serve",
        }
    }
}

/// One paired target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetEntry {
    pub id: String,
    #[serde(flatten)]
    pub kind: TargetKind,
    /// Scheduled push enabled for this target (#93): local targets are
    /// also registered in `daemon.json` `cloud_sync.providers`; serve
    /// targets are pushed by the daemon after each snapshot.
    #[serde(default)]
    pub scheduled: bool,
}

impl TargetEntry {
    #[must_use]
    pub fn local(id: impl Into<String>, root: PathBuf) -> Self {
        Self {
            id: id.into(),
            kind: TargetKind::LocalVolume { root },
            scheduled: false,
        }
    }

    #[must_use]
    pub fn serve(id: impl Into<String>, url: impl Into<String>, token_ref: Option<String>) -> Self {
        Self {
            id: id.into(),
            kind: TargetKind::Serve {
                url: url.into(),
                token_ref,
            },
            scheduled: false,
        }
    }

    #[must_use]
    pub fn with_scheduled(mut self, scheduled: bool) -> Self {
        self.scheduled = scheduled;
        self
    }

    /// Redacted endpoint label safe for logs/reports (never carries a
    /// secret; URLs are reduced to `scheme://host[:port]`).
    #[must_use]
    pub fn endpoint_redacted(&self) -> String {
        match &self.kind {
            TargetKind::LocalVolume { root } => root.display().to_string(),
            TargetKind::Serve { url, .. } => redact_url(url),
        }
    }
}

/// Persisted target list (`<vault>/targets.json`), sorted by id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetConfig {
    #[serde(default = "default_schema")]
    pub schema: u32,
    #[serde(default)]
    pub targets: Vec<TargetEntry>,
}

fn default_schema() -> u32 {
    TARGETS_SCHEMA
}

impl Default for TargetConfig {
    fn default() -> Self {
        Self {
            schema: TARGETS_SCHEMA,
            targets: Vec::new(),
        }
    }
}

impl TargetConfig {
    /// Load `<vault>/targets.json`, or defaults when absent.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = vault_dir.join(TARGETS_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path)?;
        let mut config: Self = serde_json::from_str(&text)?;
        config.schema = TARGETS_SCHEMA;
        config.targets.sort_by(|a, b| a.id.cmp(&b.id));
        config.validate()?;
        Ok(config)
    }

    /// Persist atomically (sorted by id).
    pub fn save(&mut self, vault_dir: &Path) -> Result<()> {
        self.schema = TARGETS_SCHEMA;
        self.targets.sort_by(|a, b| a.id.cmp(&b.id));
        self.validate()?;
        let text = serde_json::to_string_pretty(self)?;
        let mut bytes = text.into_bytes();
        bytes.push(b'\n');
        atomic_write(&vault_dir.join(TARGETS_FILE), &bytes)
    }

    /// Validate ids and kinds.
    pub fn validate(&self) -> Result<()> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for target in &self.targets {
            if !valid_target_id(&target.id) {
                return Err(VaultError::Corrupt(format!(
                    "invalid target id `{}` (letters, digits, '-', '_', '.' only)",
                    target.id
                )));
            }
            if !seen.insert(target.id.as_str()) {
                return Err(VaultError::Corrupt(format!(
                    "duplicate target id `{}` in {TARGETS_FILE}",
                    target.id
                )));
            }
            match &target.kind {
                TargetKind::LocalVolume { root } => {
                    if root.as_os_str().is_empty() {
                        return Err(VaultError::Corrupt(format!(
                            "target `{}` has an empty local root",
                            target.id
                        )));
                    }
                }
                TargetKind::Serve { url, token_ref } => {
                    if !url.starts_with("http://") && !url.starts_with("https://") {
                        return Err(VaultError::Corrupt(format!(
                            "target `{}` serve URL must start with http:// or https://: {url}",
                            target.id
                        )));
                    }
                    if let Some(reference) = token_ref {
                        validate_token_ref(reference)?;
                    }
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn target(&self, id: &str) -> Option<&TargetEntry> {
        self.targets.iter().find(|target| target.id == id)
    }

    /// Insert or replace `entry`, keeping ids sorted.
    pub fn upsert(&mut self, entry: TargetEntry) {
        self.targets.retain(|existing| existing.id != entry.id);
        self.targets.push(entry);
        self.targets.sort_by(|a, b| a.id.cmp(&b.id));
    }

    /// Remove `id`; returns the removed entry.
    pub fn remove(&mut self, id: &str) -> Option<TargetEntry> {
        let index = self.targets.iter().position(|target| target.id == id)?;
        Some(self.targets.remove(index))
    }
}

#[must_use]
pub fn valid_target_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Build an `env:VAR` credential reference from a variable name.
pub fn env_token_ref(variable: &str) -> Result<String> {
    let name = variable.trim();
    if !valid_env_name(name) {
        return Err(VaultError::InvalidInput(format!(
            "invalid environment variable name: `{variable}`"
        )));
    }
    Ok(format!("{CREDENTIAL_REF_ENV_PREFIX}{name}"))
}

/// Build a `file:PATH` credential reference from a path.
pub fn file_token_ref(path: &Path) -> Result<String> {
    if path.as_os_str().is_empty() {
        return Err(VaultError::InvalidInput(
            "credential reference file path is empty".to_string(),
        ));
    }
    Ok(format!(
        "{CREDENTIAL_REF_FILE_PREFIX}{}",
        path.to_string_lossy()
    ))
}

fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
}

/// Build a `keychain:SERVICE/ACCOUNT` credential reference.
pub fn keychain_token_ref(service: &str, account: &str) -> Result<String> {
    crate::credentials::keychain_ref(service, account)
        .map_err(|error| VaultError::InvalidInput(error.to_string()))
}

/// Validate a stored credential reference. Raw tokens are refused:
/// only `env:VAR`, `file:PATH`, and `keychain:SERVICE/ACCOUNT` references
/// are accepted so secret values never enter `targets.json`.
pub fn validate_token_ref(reference: &str) -> Result<()> {
    crate::credentials::validate_reference(reference)
        .map_err(|error| VaultError::InvalidInput(error.to_string()))
}

/// Resolve a credential reference in memory (never persisted).
pub fn resolve_token_ref(reference: &str) -> Result<String> {
    crate::credentials::resolve_reference(reference)
        .map(|secret| secret.expose().to_string())
        .map_err(|error| VaultError::InvalidInput(error.to_string()))
}

#[cfg(test)]
fn resolve_token_ref_with(
    reference: &str,
    env_lookup: impl Fn(&str) -> Option<String>,
    read_file: impl Fn(&Path) -> std::io::Result<String>,
) -> Result<String> {
    crate::credentials::resolve_reference_with(
        reference,
        &crate::credentials::MemoryKeychain::new(),
        env_lookup,
        read_file,
    )
    .map(|secret| secret.expose().to_string())
    .map_err(|error| VaultError::InvalidInput(error.to_string()))
}

fn next_probe_name() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!(".limnium-target-probe-{}-{n}", std::process::id())
}

/// Result of the writability probe for a local/mounted-volume target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProbeReport {
    pub path: String,
    pub writable: bool,
    pub created_dir: bool,
    pub probe_bytes: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Validate that `root` is a writable directory with a tiny probe file
/// (write, read-back verify, remove). Creates `root` when missing.
pub fn probe_local_volume(root: &Path) -> Result<LocalProbeReport> {
    if root.as_os_str().is_empty() {
        return Err(VaultError::InvalidInput(
            "local target path is empty".to_string(),
        ));
    }
    if root.exists() && !root.is_dir() {
        return Err(VaultError::NotADirectory(root.display().to_string()));
    }
    let created_dir = !root.is_dir();
    if created_dir {
        fs::create_dir_all(root)?;
    }
    let probe = root.join(next_probe_name());
    let write_result = fs::write(&probe, PROBE_CONTENT)
        .and_then(|()| fs::read(&probe))
        .map_err(|error| {
            let _ = fs::remove_file(&probe);
            VaultError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "target directory is not writable: {}: {error}",
                    root.display()
                ),
            ))
        })?;
    let _ = fs::remove_file(&probe);
    if write_result != PROBE_CONTENT {
        return Err(VaultError::Corrupt(format!(
            "target write probe read-back mismatch at {}",
            root.display()
        )));
    }
    let mut warnings = Vec::new();
    if created_dir {
        warnings.push(format!("created target directory {}", root.display()));
    }
    Ok(LocalProbeReport {
        path: root.display().to_string(),
        writable: true,
        created_dir,
        probe_bytes: PROBE_CONTENT.len() as u64,
        warnings,
    })
}

/// Result of probing a `limnium serve` endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServeProbeReport {
    pub endpoint: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub authenticated: bool,
    pub manifests: usize,
    pub message: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Probe a `limnium serve` endpoint: `GET /health` identifies the
/// service and `GET /catalog` (with the resolved bearer token, when
/// supplied) validates pairing. No write probe: serve is append-only.
pub fn probe_serve_endpoint(url: &str, token: Option<&str>) -> Result<ServeProbeReport> {
    let endpoint = url.trim().trim_end_matches('/').to_string();
    let health_client = HttpClient::new(&endpoint, None)?;
    let health = health_client.get("/health")?;
    if health.status != 200 {
        return Ok(ServeProbeReport {
            endpoint,
            ok: false,
            service: None,
            authenticated: false,
            manifests: 0,
            message: format!("GET /health returned HTTP {}", health.status),
            warnings: Vec::new(),
        });
    }
    let body: serde_json::Value = serde_json::from_slice(&health.body).unwrap_or_default();
    let service = body
        .get("service")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    if service.as_deref() != Some("limnium-serve") {
        return Ok(ServeProbeReport {
            endpoint,
            ok: false,
            service,
            authenticated: false,
            manifests: 0,
            message: "endpoint is not a limnium serve instance".to_string(),
            warnings: Vec::new(),
        });
    }
    let catalog_client = HttpClient::new(&endpoint, token.map(str::to_string))?;
    let catalog = catalog_client.get("/catalog")?;
    match catalog.status {
        200 => {
            let reply: CatalogReply = serde_json::from_slice(&catalog.body)
                .map_err(|error| VaultError::Corrupt(format!("serve catalog reply: {error}")))?;
            Ok(ServeProbeReport {
                endpoint,
                ok: true,
                service,
                authenticated: token.is_some(),
                manifests: reply.manifests.len(),
                message: format!(
                    "paired with limnium serve ({} manifest(s))",
                    reply.manifests.len()
                ),
                warnings: Vec::new(),
            })
        }
        401 => Ok(ServeProbeReport {
            endpoint,
            ok: false,
            service,
            authenticated: false,
            manifests: 0,
            message: "authentication failed: GET /catalog returned 401 (check the token reference)"
                .to_string(),
            warnings: Vec::new(),
        }),
        status => Ok(ServeProbeReport {
            endpoint,
            ok: false,
            service,
            authenticated: false,
            manifests: 0,
            message: format!("GET /catalog returned HTTP {status}"),
            warnings: Vec::new(),
        }),
    }
}

/// Result of `target add` for a local/mounted-volume target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTargetReport {
    pub target: TargetEntry,
    pub probe: LocalProbeReport,
    pub provider: ProviderEndpoint,
    /// True when a zero-cost price row was added for a custom id.
    pub pricing_added: bool,
}

/// Pair a local/mounted volume: probe writability, register the
/// `local-dir` provider endpoint (adding a zero-cost price row when
/// the id is custom), and persist the target.
pub fn add_local_target(vault_dir: &Path, id: &str, root: &Path) -> Result<LocalTargetReport> {
    if !valid_target_id(id) {
        return Err(VaultError::InvalidInput(format!(
            "invalid target id `{id}` (letters, digits, '-', '_', '.' only)"
        )));
    }
    let probe = probe_local_volume(root)?;
    let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let pricing_added = ensure_local_target_pricing(vault_dir, id)?;
    let config = upsert_local_provider_endpoint(vault_dir, id, &canonical)?;
    let provider = config
        .endpoint(id)
        .cloned()
        .ok_or_else(|| VaultError::Corrupt(format!("provider `{id}` missing after add")))?;
    let mut targets = TargetConfig::load(vault_dir)?;
    let target = TargetEntry::local(id, canonical);
    targets.upsert(target.clone());
    targets.save(vault_dir)?;
    Ok(LocalTargetReport {
        target,
        probe,
        provider,
        pricing_added,
    })
}

/// Result of `target add` for a `limnium serve` endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServeTargetReport {
    pub target: TargetEntry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<ServeProbeReport>,
}

/// Pair a `limnium serve` endpoint. Credential values are resolved in
/// memory only; `token_ref` is stored verbatim.
pub fn add_serve_target(
    vault_dir: &Path,
    id: &str,
    url: &str,
    token_ref: Option<&str>,
    probe: bool,
    scheduled: bool,
) -> Result<ServeTargetReport> {
    if !valid_target_id(id) {
        return Err(VaultError::InvalidInput(format!(
            "invalid target id `{id}` (letters, digits, '-', '_', '.' only)"
        )));
    }
    let url = url.trim().trim_end_matches('/').to_string();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(VaultError::InvalidInput(format!(
            "serve URL must start with http:// or https://: {url}"
        )));
    }
    if let Some(reference) = token_ref {
        validate_token_ref(reference)?;
    }
    let probe_report = if probe {
        let token = match token_ref {
            Some(reference) => Some(resolve_token_ref(reference)?),
            None => None,
        };
        let report = probe_serve_endpoint(&url, token.as_deref())?;
        if !report.ok {
            return Err(VaultError::Corrupt(format!(
                "serve target probe failed: {}",
                report.message
            )));
        }
        Some(report)
    } else {
        None
    };
    let mut targets = TargetConfig::load(vault_dir)?;
    let target =
        TargetEntry::serve(id, url, token_ref.map(str::to_string)).with_scheduled(scheduled);
    targets.upsert(target.clone());
    targets.save(vault_dir)?;
    Ok(ServeTargetReport {
        target,
        probe: probe_report,
    })
}

/// Deterministic test report for one target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetTestReport {
    pub id: String,
    pub kind: String,
    pub ok: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<LocalProbeReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serve: Option<ServeProbeReport>,
}

/// Test one paired target (local writability probe or serve probe).
pub fn test_target_entry(target: &TargetEntry) -> TargetTestReport {
    match &target.kind {
        TargetKind::LocalVolume { root } => match probe_local_volume(root) {
            Ok(probe) => TargetTestReport {
                id: target.id.clone(),
                kind: target.kind.kind_name().to_string(),
                ok: probe.writable,
                message: format!("local volume {} is writable", probe.path),
                local: Some(probe),
                serve: None,
            },
            Err(error) => TargetTestReport {
                id: target.id.clone(),
                kind: target.kind.kind_name().to_string(),
                ok: false,
                message: error.to_string(),
                local: None,
                serve: None,
            },
        },
        TargetKind::Serve { url, token_ref } => {
            let resolved = match token_ref {
                Some(reference) => resolve_token_ref(reference).map(Some),
                None => Ok(None),
            };
            match resolved {
                Ok(token) => match probe_serve_endpoint(url, token.as_deref()) {
                    Ok(report) => TargetTestReport {
                        id: target.id.clone(),
                        kind: target.kind.kind_name().to_string(),
                        ok: report.ok,
                        message: report.message.clone(),
                        local: None,
                        serve: Some(report),
                    },
                    Err(error) => TargetTestReport {
                        id: target.id.clone(),
                        kind: target.kind.kind_name().to_string(),
                        ok: false,
                        message: error.to_string(),
                        local: None,
                        serve: None,
                    },
                },
                Err(error) => TargetTestReport {
                    id: target.id.clone(),
                    kind: target.kind.kind_name().to_string(),
                    ok: false,
                    message: error.to_string(),
                    local: None,
                    serve: None,
                },
            }
        }
    }
}

/// Test a paired target by id.
pub fn test_target(vault_dir: &Path, id: &str) -> Result<TargetTestReport> {
    let config = TargetConfig::load(vault_dir)?;
    let target = config
        .target(id)
        .ok_or_else(|| VaultError::InvalidInput(format!("target `{id}` is not configured")))?;
    Ok(test_target_entry(target))
}

/// Result of `target remove`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRemoveReport {
    pub removed: TargetEntry,
    pub provider_removed: bool,
}

/// Remove a target; a local target's matching `local-dir` provider
/// endpoint is removed too.
pub fn remove_target(vault_dir: &Path, id: &str) -> Result<TargetRemoveReport> {
    let mut config = TargetConfig::load(vault_dir)?;
    let removed = config
        .remove(id)
        .ok_or_else(|| VaultError::InvalidInput(format!("target `{id}` is not configured")))?;
    config.save(vault_dir)?;
    let mut provider_removed = false;
    if let TargetKind::LocalVolume { root } = &removed.kind {
        provider_removed = remove_matching_local_provider(vault_dir, id, root)?;
    }
    Ok(TargetRemoveReport {
        removed,
        provider_removed,
    })
}

fn remove_matching_local_provider(vault_dir: &Path, id: &str, root: &Path) -> Result<bool> {
    let mut config = ProviderConfig::load(vault_dir)?;
    let matches = config.endpoint(id).is_some_and(|endpoint| {
        matches!(&endpoint.transport, ProviderTransport::LocalDir { root: existing }
            if existing == root
                || fs::canonicalize(existing).ok().as_deref() == fs::canonicalize(root).ok().as_deref())
    });
    if !matches {
        return Ok(false);
    }
    config.providers.retain(|endpoint| endpoint.id != id);
    config.validate()?;
    config.save(vault_dir)?;
    Ok(true)
}

/// Ensure a zero-cost local price row exists for a custom local target
/// id so `cloud::set_provider_endpoint` / routing accept it. Returns
/// whether a row was added.
pub fn ensure_local_target_pricing(vault_dir: &Path, provider_id: &str) -> Result<bool> {
    if provider_id == crate::cost::LOCAL_PROVIDER {
        return Ok(false);
    }
    let mut config = CostConfig::load(vault_dir)?;
    if config.price_book().provider(provider_id).is_some() {
        return Ok(false);
    }
    config.providers.push(ProviderPricing {
        id: provider_id.to_string(),
        name: format!("Local target {provider_id}"),
        tier: StorageClass::Hot,
        storage_per_tb_month: 0.0,
        egress_per_tb: 0.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 0,
        retrieval_per_tb: 0.0,
        put_per_1k_usd: 0.0,
        free_put_per_month: 0,
        restore_time: "local".to_string(),
        note: "Local or mounted-volume backup target — no provider bill.".to_string(),
    });
    config.save(vault_dir)?;
    Ok(true)
}

/// Write/update a `local-dir` provider endpoint without taking the
/// vault's exclusive lock (so pairing works while `limniumd` runs; the
/// daemon reads `providers.json` from disk on demand).
pub fn upsert_local_provider_endpoint(
    vault_dir: &Path,
    provider_id: &str,
    root: &Path,
) -> Result<ProviderConfig> {
    let mut config = ProviderConfig::load(vault_dir)?;
    config
        .providers
        .retain(|endpoint| endpoint.id != provider_id);
    config.providers.push(ProviderEndpoint {
        id: provider_id.to_string(),
        transport: ProviderTransport::LocalDir {
            root: root.to_path_buf(),
        },
        latency_ms: 0,
        storage_class: None,
    });
    config.providers.sort_by(|a, b| a.id.cmp(&b.id));
    config.validate()?;
    config.save(vault_dir)?;
    Ok(config)
}

/// Provider ids the daemon is configured to sync after snapshots
/// (`daemon.json` `cloud_sync.providers`), sorted and deduplicated.
#[must_use]
pub fn scheduled_provider_ids(vault_dir: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(vault_dir.join("daemon.json")) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    let mut ids: BTreeSet<String> = BTreeSet::new();
    if let Some(providers) = value
        .get("cloud_sync")
        .and_then(|sync| sync.get("providers"))
        .and_then(serde_json::Value::as_array)
    {
        for provider in providers {
            if let Some(id) = provider.as_str() {
                ids.insert(id.to_string());
            }
        }
    }
    ids.into_iter().collect()
}

/// Reduce an endpoint URL to `scheme://host[:port]` (userinfo, path,
/// query, and fragment are stripped). Never returns a secret.
#[must_use]
pub fn redact_url(url: &str) -> String {
    let trimmed = url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "<redacted-endpoint>".to_string();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host.is_empty() {
        return "<redacted-endpoint>".to_string();
    }
    format!("{scheme}://{host}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-target-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn config_roundtrips_sorted_and_redacts_only_references() {
        let root = temp_dir("config");
        let vault = root.join("vault");
        fs::create_dir_all(&vault).expect("vault");
        let mut config = TargetConfig::load(&vault).expect("default");
        assert!(config.targets.is_empty(), "default config has no targets");
        config.upsert(TargetEntry::serve(
            "z-nas",
            "http://nas.local:7878/",
            Some("env:LIMNIUM_NAS_TOKEN".to_string()),
        ));
        config.upsert(TargetEntry::local("a-usb", root.join("usb")));
        config.save(&vault).expect("save");
        let text = fs::read_to_string(vault.join(TARGETS_FILE)).expect("read");
        assert!(text.contains("env:LIMNIUM_NAS_TOKEN"), "{text}");
        let loaded = TargetConfig::load(&vault).expect("load");
        let ids: Vec<&str> = loaded.targets.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, vec!["a-usb", "z-nas"]);
        assert_eq!(
            loaded.target("z-nas").expect("serve").endpoint_redacted(),
            "http://nas.local:7878"
        );
        assert_eq!(
            loaded.target("a-usb").expect("local").kind.kind_name(),
            "local-volume"
        );
        let err = TargetConfig {
            schema: 1,
            targets: vec![TargetEntry {
                id: "bad id".to_string(),
                kind: TargetKind::LocalVolume {
                    root: PathBuf::from("/x"),
                },
                scheduled: false,
            }],
        }
        .validate()
        .expect_err("bad id");
        assert!(err.to_string().contains("invalid target id"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn token_references_validate_and_resolve_in_memory() {
        assert_eq!(
            env_token_ref("LIMNIUM_TOKEN").expect("ref"),
            "env:LIMNIUM_TOKEN"
        );
        assert!(env_token_ref("1BAD").is_err());
        assert_eq!(
            file_token_ref(Path::new("/tmp/token")).expect("ref"),
            "file:/tmp/token"
        );
        assert!(file_token_ref(Path::new("")).is_err());
        validate_token_ref("env:MY_TOKEN").expect("valid env");
        validate_token_ref("file:/tmp/token").expect("valid file");
        validate_token_ref("keychain:limnium/serve-token").expect("valid keychain");
        assert_eq!(
            keychain_token_ref("limnium", "serve-token").expect("keychain ref"),
            "keychain:limnium/serve-token"
        );
        assert!(keychain_token_ref("", "serve-token").is_err());
        let err = validate_token_ref("keychain:limnium").expect_err("malformed keychain");
        assert!(err.to_string().contains("invalid keychain"), "{err}");
        let err = validate_token_ref("raw-secret-value").expect_err("raw token refused");
        assert!(err.to_string().contains("never a secret value"), "{err}");
        let err = validate_token_ref("env:").expect_err("empty env");
        assert!(err.to_string().contains("invalid env"), "{err}");
        let err =
            resolve_token_ref_with("keychain:limnium/serve-token", |_| None, |_| unreachable!())
                .expect_err("missing keychain entry");
        assert!(
            err.to_string().contains("is not set in the OS keychain"),
            "{err}"
        );

        let resolved = resolve_token_ref_with(
            "env:MY_TOKEN",
            |name| (name == "MY_TOKEN").then(|| "secret-value".to_string()),
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "missing")),
        )
        .expect("resolve env");
        assert_eq!(resolved, "secret-value");
        let err = resolve_token_ref_with("env:UNSET", |_| None, |_| unreachable!())
            .expect_err("unset env");
        assert!(err.to_string().contains("is not set"), "{err}");
        let resolved = resolve_token_ref_with(
            "file:/tmp/token",
            |_| None,
            |path| {
                assert_eq!(path, Path::new("/tmp/token"));
                Ok("file-token\n".to_string())
            },
        )
        .expect("resolve file");
        assert_eq!(resolved, "file-token");
    }

    #[test]
    fn local_probe_writes_reads_and_cleans_up() {
        let root = temp_dir("probe");
        let target = root.join("mounted-volume");
        let report = probe_local_volume(&target).expect("probe");
        assert!(report.writable);
        assert!(report.created_dir);
        assert_eq!(report.probe_bytes, PROBE_CONTENT.len() as u64);
        assert!(target.is_dir());
        let leftovers: Vec<_> = fs::read_dir(&target)
            .expect("read dir")
            .filter_map(std::result::Result::ok)
            .collect();
        assert!(
            leftovers.is_empty(),
            "probe must clean up its own file: {leftovers:?}"
        );
        let file_as_root = root.join("not-a-dir");
        fs::write(&file_as_root, b"x").expect("file");
        let err = probe_local_volume(&file_as_root).expect_err("not a dir");
        assert!(err.to_string().contains("must be a directory"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn add_local_target_registers_provider_pricing_and_target() {
        let root = temp_dir("add-local");
        let vault = root.join("vault");
        fs::create_dir_all(&vault).expect("vault");
        let volume = root.join("timecapsule");
        let report = add_local_target(&vault, "timecapsule", &volume).expect("add");
        assert_eq!(report.target.id, "timecapsule");
        assert!(report.pricing_added);
        assert!(report.probe.writable);
        let providers = ProviderConfig::load(&vault).expect("providers");
        assert_eq!(providers.providers.len(), 1);
        assert_eq!(providers.providers[0].id, "timecapsule");
        assert!(matches!(
            providers.providers[0].transport,
            ProviderTransport::LocalDir { .. }
        ));
        let cost = CostConfig::load(&vault).expect("cost");
        assert!(cost.price_book().provider("timecapsule").is_some());
        assert_eq!(
            TargetConfig::load(&vault).expect("targets").targets.len(),
            1
        );

        let tested = test_target(&vault, "timecapsule").expect("test");
        assert!(tested.ok, "{tested:?}");
        assert_eq!(tested.kind, "local-volume");

        let removed = remove_target(&vault, "timecapsule").expect("remove");
        assert!(removed.provider_removed);
        assert!(
            ProviderConfig::load(&vault)
                .expect("providers")
                .providers
                .is_empty(),
            "provider removed"
        );
        let err = test_target(&vault, "timecapsule").expect_err("gone");
        assert!(err.to_string().contains("not configured"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn serve_target_probe_against_live_server_and_wrong_token() {
        use crate::serve::{HostConfig, ServeConfig, Server};
        use std::collections::BTreeMap;

        let root = temp_dir("serve");
        let serve_vault = root.join("serve-vault");
        fs::create_dir_all(&serve_vault).expect("serve vault");
        let mut hosts = BTreeMap::new();
        hosts.insert(
            "laptop".to_string(),
            HostConfig {
                token: "pair-token".to_string(),
                quota_bytes: None,
            },
        );
        let config = ServeConfig {
            bind: None,
            hosts,
            webdav: false,
            limits: crate::ratelimit::RateLimitConfig::default(),
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            require_client_cert: false,
        };
        let mut server = Server::start(&serve_vault, "127.0.0.1:0", config).expect("start server");
        let url = server.url();
        let good = probe_serve_endpoint(&url, Some("pair-token")).expect("probe");
        assert!(good.ok, "{good:?}");
        assert_eq!(good.service.as_deref(), Some("limnium-serve"));
        assert!(good.authenticated);
        assert_eq!(good.manifests, 0);
        let denied = probe_serve_endpoint(&url, Some("wrong")).expect("probe wrong");
        assert!(!denied.ok, "{denied:?}");
        assert!(denied.message.contains("401"), "{denied:?}");
        let missing = probe_serve_endpoint(&url, None).expect("probe no token");
        assert!(!missing.ok, "{missing:?}");
        server.stop();

        let vault = root.join("client-vault");
        fs::create_dir_all(&vault).expect("vault");
        let token_file = root.join("token");
        fs::write(&token_file, "pair-token\n").expect("token file");
        // Server is stopped: pairing with --no-test persists the
        // reference without resolving it.
        let reference = file_token_ref(&token_file).expect("ref");
        let report =
            add_serve_target(&vault, "nas", &url, Some(&reference), false, false).expect("add");
        assert!(report.probe.is_none());
        let stored = fs::read_to_string(vault.join(TARGETS_FILE)).expect("targets");
        assert!(stored.contains("file:"), "{stored}");
        assert!(!stored.contains("pair-token"), "{stored}");
        // Remove cleans up.
        let removed = remove_target(&vault, "nas").expect("remove");
        assert!(!removed.provider_removed);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scheduled_provider_ids_read_daemon_config() {
        let root = temp_dir("sched");
        let vault = root.join("vault");
        fs::create_dir_all(&vault).expect("vault");
        assert!(
            scheduled_provider_ids(&vault).is_empty(),
            "no scheduled providers"
        );
        fs::write(
            vault.join("daemon.json"),
            br#"{"cloud_sync":{"enabled":true,"providers":["b2","timecapsule","b2"]}}"#,
        )
        .expect("daemon json");
        assert_eq!(
            scheduled_provider_ids(&vault),
            vec!["b2".to_string(), "timecapsule".to_string()]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn redact_url_strips_userinfo_path_and_query() {
        assert_eq!(
            redact_url("http://user:pass@nas.local:7878/dav?token=x"),
            "http://nas.local:7878"
        );
        assert_eq!(redact_url("not-a-url"), "<redacted-endpoint>");
    }
}
