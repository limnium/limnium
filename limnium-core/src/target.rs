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
use crate::http::{ClientTlsOptions, HttpClient};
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
        /// Optional PEM CA certificate file for a private/enterprise CA.
        #[serde(
            default,
            alias = "tls_ca_file",
            alias = "ca_cert_path",
            skip_serializing_if = "Option::is_none"
        )]
        ca_file: Option<PathBuf>,
        /// Optional PEM client certificate chain for mTLS.
        #[serde(
            default,
            alias = "tls_client_cert",
            skip_serializing_if = "Option::is_none"
        )]
        client_cert: Option<PathBuf>,
        /// Optional PEM client private key matching `client_cert`.
        #[serde(
            default,
            alias = "tls_client_key",
            skip_serializing_if = "Option::is_none"
        )]
        client_key: Option<PathBuf>,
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
        Self::serve_with_tls(id, url, token_ref, &ClientTlsOptions::default())
    }

    #[must_use]
    pub fn serve_with_tls(
        id: impl Into<String>,
        url: impl Into<String>,
        token_ref: Option<String>,
        tls: &ClientTlsOptions,
    ) -> Self {
        Self {
            id: id.into(),
            kind: TargetKind::Serve {
                url: url.into(),
                token_ref,
                ca_file: tls.ca_file.clone(),
                client_cert: tls.client_cert.clone(),
                client_key: tls.client_key.clone(),
            },
            scheduled: false,
        }
    }

    /// Client TLS options stored for a serve target (empty for local
    /// targets).
    #[must_use]
    pub fn tls_options(&self) -> ClientTlsOptions {
        match &self.kind {
            TargetKind::LocalVolume { .. } => ClientTlsOptions::default(),
            TargetKind::Serve {
                ca_file,
                client_cert,
                client_key,
                ..
            } => ClientTlsOptions {
                ca_file: ca_file.clone(),
                client_cert: client_cert.clone(),
                client_key: client_key.clone(),
                kx_policy: None,
            },
        }
    }

    /// Attach TLS client options to a serve target (no-op for local
    /// targets).
    #[must_use]
    pub fn with_tls_options(mut self, tls: &ClientTlsOptions) -> Self {
        if let TargetKind::Serve {
            ca_file,
            client_cert,
            client_key,
            ..
        } = &mut self.kind
        {
            ca_file.clone_from(&tls.ca_file);
            client_cert.clone_from(&tls.client_cert);
            client_key.clone_from(&tls.client_key);
        }
        self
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
                TargetKind::Serve {
                    url,
                    token_ref,
                    ca_file,
                    client_cert,
                    client_key,
                } => {
                    if !url.starts_with("http://") && !url.starts_with("https://") {
                        return Err(VaultError::Corrupt(format!(
                            "target `{}` serve URL must start with http:// or https://: {url}",
                            target.id
                        )));
                    }
                    if let Some(reference) = token_ref {
                        validate_token_ref(reference)?;
                    }
                    let tls = ClientTlsOptions {
                        ca_file: ca_file.clone(),
                        client_cert: client_cert.clone(),
                        client_key: client_key.clone(),
                        kx_policy: None,
                    };
                    if !tls.is_empty() {
                        if !url.starts_with("https://") {
                            return Err(VaultError::Corrupt(format!(
                                "target `{}` serve TLS options require an https:// URL (got {})",
                                target.id,
                                redact_url(url)
                            )));
                        }
                        tls.validate_pairing().map_err(|error| {
                            VaultError::Corrupt(format!(
                                "target `{}` serve TLS options: {error}",
                                target.id
                            ))
                        })?;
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
    probe_serve_endpoint_with_tls(url, token, &ClientTlsOptions::default())
}

/// Like [`probe_serve_endpoint`], with client TLS options (custom CA
/// trust anchors and/or an mTLS client certificate/key) used for both
/// the `/health` and `/catalog` requests.
pub fn probe_serve_endpoint_with_tls(
    url: &str,
    token: Option<&str>,
    tls: &ClientTlsOptions,
) -> Result<ServeProbeReport> {
    let endpoint = url.trim().trim_end_matches('/').to_string();
    let health_client = HttpClient::new_with_tls(&endpoint, None, tls)?;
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
    let catalog_client = HttpClient::new_with_tls(&endpoint, token.map(str::to_string), tls)?;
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
    add_serve_target_with_tls(
        vault_dir,
        id,
        url,
        token_ref,
        &ClientTlsOptions::default(),
        probe,
        scheduled,
    )
}

/// Like [`add_serve_target`], with client TLS options stored on the
/// target (CA file, client certificate/key paths — validated before
/// use; never key contents) and used for the connectivity probe and
/// later target tests/scheduled pushes.
#[allow(clippy::too_many_arguments)]
pub fn add_serve_target_with_tls(
    vault_dir: &Path,
    id: &str,
    url: &str,
    token_ref: Option<&str>,
    tls: &ClientTlsOptions,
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
    if !tls.is_empty() {
        if !url.starts_with("https://") {
            return Err(VaultError::InvalidInput(format!(
                "serve target TLS options require an https:// URL (got {})",
                redact_url(&url)
            )));
        }
        tls.validate()?;
    }
    let probe_report = if probe {
        let token = match token_ref {
            Some(reference) => Some(resolve_token_ref(reference)?),
            None => None,
        };
        let report = probe_serve_endpoint_with_tls(&url, token.as_deref(), tls)?;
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
    let target = TargetEntry::serve_with_tls(id, url, token_ref.map(str::to_string), tls)
        .with_scheduled(scheduled);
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
        TargetKind::Serve { url, token_ref, .. } => {
            let tls = target.tls_options();
            let resolved = match token_ref {
                Some(reference) => resolve_token_ref(reference).map(Some),
                None => Ok(None),
            };
            match resolved {
                Ok(token) => match probe_serve_endpoint_with_tls(url, token.as_deref(), &tls) {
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

    fn pem_block(label: &str, der: &[u8]) -> String {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
            out.push('\n');
        }
        out.push_str("-----END ");
        out.push_str(label);
        out.push_str("-----\n");
        out
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn serve_target_tls_options_validate_persist_and_probe_over_mtls() {
        use crate::serve::{HostConfig, ServeConfig, Server};
        use std::collections::BTreeMap;

        let root = temp_dir("serve-tls");
        let serve_vault = root.join("serve-vault");
        fs::create_dir_all(&serve_vault).expect("serve vault");
        let server_cert = root.join("server.pem");
        let server_key = root.join("server-key.pem");
        fs::write(
            &server_cert,
            format!(
                "{}{}",
                pem_block(
                    "CERTIFICATE",
                    include_bytes!("../tests/fixtures/tls/leaf.der")
                ),
                pem_block(
                    "CERTIFICATE",
                    include_bytes!("../tests/fixtures/tls/ca.der")
                )
            ),
        )
        .expect("server cert");
        fs::write(
            &server_key,
            pem_block(
                "PRIVATE KEY",
                include_bytes!("../tests/fixtures/tls/leaf-key.der"),
            ),
        )
        .expect("server key");
        let client_ca = root.join("client-ca.pem");
        fs::write(
            &client_ca,
            include_str!("../tests/fixtures/tls/client-ca.pem"),
        )
        .expect("client ca");
        let client_cert = root.join("client.pem");
        let client_key = root.join("client-key.pem");
        let other_key = root.join("client-2-key.pem");
        fs::write(
            &client_cert,
            include_str!("../tests/fixtures/tls/client.pem"),
        )
        .expect("client cert");
        fs::write(
            &client_key,
            include_str!("../tests/fixtures/tls/client-key.pem"),
        )
        .expect("client key");
        fs::write(
            &other_key,
            include_str!("../tests/fixtures/tls/client-2-key.pem"),
        )
        .expect("other key");
        let ca_pem = root.join("ca.pem");
        fs::write(
            &ca_pem,
            pem_block(
                "CERTIFICATE",
                include_bytes!("../tests/fixtures/tls/ca.der"),
            ),
        )
        .expect("ca pem");

        let tls = ClientTlsOptions {
            ca_file: Some(ca_pem.clone()),
            client_cert: Some(client_cert.clone()),
            client_key: Some(client_key.clone()),
            kx_policy: None,
        };

        let mut hosts = BTreeMap::new();
        hosts.insert(
            "laptop".to_string(),
            HostConfig {
                token: "pair-token".to_string(),
                quota_bytes: None,
            },
        );
        let mut server = Server::start(
            &serve_vault,
            "127.0.0.1:0",
            ServeConfig {
                bind: None,
                hosts,
                webdav: false,
                ui: false,
                companion: false,
                limits: crate::ratelimit::RateLimitConfig::default(),
                tls_cert: Some(server_cert),
                tls_key: Some(server_key),
                tls_client_ca: Some(client_ca),
                require_client_cert: true,
                tls_kx: None,
                tokens: BTreeMap::new(),
                identity: None,
            },
        )
        .expect("start mTLS server");
        let url = server.url();
        assert!(url.starts_with("https://"), "{url}");

        let probe =
            probe_serve_endpoint_with_tls(&url, Some("pair-token"), &tls).expect("mTLS probe");
        assert!(probe.ok, "{probe:?}");
        assert_eq!(probe.service.as_deref(), Some("limnium-serve"));
        assert!(probe.authenticated, "{probe:?}");

        let ca_only = ClientTlsOptions {
            ca_file: Some(ca_pem.clone()),
            ..ClientTlsOptions::default()
        };
        let missing_identity = probe_serve_endpoint_with_tls(&url, Some("pair-token"), &ca_only);
        assert!(
            missing_identity.is_err(),
            "mTLS probe without a client certificate must fail: {missing_identity:?}"
        );

        let token_file = root.join("token");
        fs::write(&token_file, "pair-token\n").expect("token file");
        let reference = file_token_ref(&token_file).expect("token ref");
        let vault = root.join("client-vault");
        fs::create_dir_all(&vault).expect("client vault");
        let report =
            add_serve_target_with_tls(&vault, "nas", &url, Some(&reference), &tls, true, false)
                .expect("add mTLS target");
        assert!(
            report.probe.as_ref().is_some_and(|probe| probe.ok),
            "{report:?}"
        );
        assert_eq!(report.target.tls_options(), tls);
        let stored = fs::read_to_string(vault.join(TARGETS_FILE)).expect("targets.json");
        assert!(
            stored.contains("ca_file")
                && stored.contains("client_cert")
                && stored.contains("client_key"),
            "stored TLS option fields: {stored}"
        );
        assert!(
            !stored.contains("BEGIN PRIVATE KEY"),
            "key contents must never be persisted: {stored}"
        );
        let stored_json: serde_json::Value =
            serde_json::from_str(&stored).expect("stored targets JSON");
        let stored_target = &stored_json["targets"][0];
        assert_eq!(
            stored_target["ca_file"],
            serde_json::to_value(&ca_pem).expect("ca path JSON"),
            "stored ca_file path: {stored}"
        );
        assert_eq!(
            stored_target["client_cert"],
            serde_json::to_value(&client_cert).expect("client cert path JSON"),
            "stored client_cert path: {stored}"
        );
        assert_eq!(
            stored_target["client_key"],
            serde_json::to_value(&client_key).expect("client key path JSON"),
            "stored client_key path: {stored}"
        );

        let tested = test_target(&vault, "nas").expect("test stored mTLS target");
        assert!(tested.ok, "{tested:?}");
        assert_eq!(tested.kind, "serve");

        let cert_only = ClientTlsOptions {
            client_cert: Some(client_cert.clone()),
            ..ClientTlsOptions::default()
        };
        let error = add_serve_target_with_tls(
            &vault,
            "bad-pair",
            &url,
            Some(&reference),
            &cert_only,
            false,
            false,
        )
        .expect_err("unpaired TLS options rejected")
        .to_string();
        assert!(
            error.contains("must be set together"),
            "pairing error: {error}"
        );
        let missing_ca = ClientTlsOptions {
            ca_file: Some(root.join("missing-ca.pem")),
            client_cert: Some(client_cert.clone()),
            client_key: Some(client_key.clone()),
            kx_policy: None,
        };
        let error = add_serve_target_with_tls(
            &vault,
            "bad-ca",
            &url,
            Some(&reference),
            &missing_ca,
            false,
            false,
        )
        .expect_err("missing CA rejected")
        .to_string();
        assert!(
            error.contains("cannot read TLS CA file"),
            "missing CA error: {error}"
        );
        let mismatch = ClientTlsOptions {
            ca_file: Some(ca_pem.clone()),
            client_cert: Some(client_cert),
            client_key: Some(other_key),
            kx_policy: None,
        };
        let error = add_serve_target_with_tls(
            &vault,
            "bad-key",
            &url,
            Some(&reference),
            &mismatch,
            false,
            false,
        )
        .expect_err("mismatched key rejected")
        .to_string();
        assert!(
            error.contains("does not match the certificate"),
            "mismatched key error: {error}"
        );
        let error = add_serve_target_with_tls(
            &vault,
            "http-tls",
            "http://127.0.0.1:1",
            None,
            &tls,
            false,
            false,
        )
        .expect_err("http URL with TLS options rejected")
        .to_string();
        assert!(
            error.contains("require an https:// URL"),
            "http TLS error: {error}"
        );

        let mut config = TargetConfig::load(&vault).expect("targets");
        config.upsert(TargetEntry::serve("bad-pair", &url, None).with_tls_options(&cert_only));
        let error = config
            .validate()
            .expect_err("stored unpaired TLS options rejected")
            .to_string();
        assert!(
            error.contains("must be set together"),
            "stored pairing error: {error}"
        );

        server.stop();
        let _ = fs::remove_dir_all(&root);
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
            ui: false,
            companion: false,
            limits: crate::ratelimit::RateLimitConfig::default(),
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            require_client_cert: false,
            tls_kx: None,
            tokens: BTreeMap::new(),
            identity: None,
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
    fn legacy_serve_target_json_defaults_tls_option_fields() {
        let legacy = r#"{
            "schema": 1,
            "targets": [{
                "id": "nas",
                "kind": "serve",
                "url": "https://nas.example:7878",
                "token_ref": "env:NAS_TOKEN"
            }]
        }"#;
        let config: TargetConfig = serde_json::from_str(legacy).expect("legacy targets json");
        config.validate().expect("legacy serve target validates");
        let target = config.target("nas").expect("nas target");
        assert!(
            target.tls_options().is_empty(),
            "legacy targets have no TLS options"
        );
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
