//! Redacted diagnostics bundle (#107).
//!
//! Collects the evidence a support request needs — versions, daemon /
//! service status, schedule + change-journal summary, vault health and
//! verify summary, config / cost summary, and recent logs / errors —
//! into one serializable [`DiagnosticsBundle`].
//!
//! Redaction is structural first: the bundle only carries whitelisted
//! numeric/boolean/name fields, never identity or signing key paths,
//! source paths, manifest contents, or file contents. Free-form text
//! (log lines and errors) passes through [`redact_text`], which strips
//! PEM private-key blocks, bearer tokens, `key=value` secrets, long
//! hex keys, and path-like tokens.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cost::CostsReport;
use crate::error::{Result, VaultError};
use crate::tier::TierConfig;
use crate::vault::VaultStatusReport;
use crate::vault_config::VaultConfig;

/// Replacement marker for redacted secret values.
pub const REDACTED: &str = "[REDACTED]";
/// Replacement marker for redacted path tokens.
pub const REDACTED_PATH: &str = "<redacted-path>";
/// Diagnostics bundle schema version.
pub const DIAGNOSTICS_SCHEMA: u32 = 1;
/// Default maximum number of recent daemon log lines captured.
pub const DEFAULT_LOG_LINES: usize = 50;
/// Maximum characters kept from one log line after redaction.
const MAX_LOG_LINE_CHARS: usize = 800;
/// Maximum bytes of daemon log read from disk.
const MAX_LOG_BYTES: u64 = 4 * 1024 * 1024;
const LOG_FILE: &str = "limniumd.log";
const HEALTH_FILE: &str = "health.json";
const COVERAGE_FILE: &str = "coverage.json";
const DAEMON_CONFIG_FILE: &str = "daemon.json";
const JOURNAL_FILE: &str = "journal.log";
const VERIFIED_FILE: &str = "verified.json";

/// One automatic redaction applied by [`redact_text`].
const SENSITIVE_KEYWORDS: &[&str] = &[
    "secret_key",
    "private_key",
    "private-key",
    "signing_key",
    "identity_key",
    "api_key",
    "api-key",
    "apikey",
    "authorization",
    "credential",
    "passphrase",
    "password",
    "passwd",
    "cookie",
    "secret",
    "token",
];

/// Version information (app, daemon, engine, OS).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionInfo {
    pub app: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon: Option<String>,
    pub engine: String,
    pub os: String,
    pub arch: String,
}

/// Daemon / service status probe.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_installed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_state: Option<String>,
}

/// Schedule configuration summary (paths are never included).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleInfo {
    pub config_present: bool,
    pub sources: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpo_secs: Option<u64>,
    pub retention_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_policy: Option<String>,
    pub signing_key_configured: bool,
    pub identity_key_configured: bool,
}

/// Change-journal summary (entry count only; paths omitted).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalInfo {
    pub present: bool,
    pub pending_entries: u64,
}

/// Last verify health record (numbers only).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VerifyHealthInfo {
    pub last_verify_ms: u64,
    pub verified: usize,
    pub failed: usize,
    pub sampled: bool,
    pub plaintext_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scrub_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_verify: Option<FrameVerifyInfo>,
}

/// Last frame-level audit summary (numbers only).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FrameVerifyInfo {
    pub last_verify_ms: u64,
    pub drops_audited: usize,
    pub frames_verified: usize,
    pub failed_frames: usize,
    pub plaintext_bytes: u64,
}

/// Accumulated verify coverage summary.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CoverageInfo {
    pub updated_ms: u64,
    pub verified_drops: u64,
    pub universe: u64,
    pub coverage: f64,
}

/// Per-drop/per-slab verified-at journal summary (counts only).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VerifiedJournalInfo {
    pub updated_ms: u64,
    pub verified_drops: usize,
    pub verified_slabs: usize,
}

/// Whitelisted vault status facts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultFacts {
    pub snapshots: usize,
    pub slabs: usize,
    pub slab_bytes: u64,
    pub hot_bytes: u64,
    pub warm_bytes: u64,
    pub cold_bytes: u64,
    pub tombstones: usize,
    pub pending_reclaim_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_created_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_logical_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_regular_files: Option<u64>,
}

impl VaultFacts {
    /// Extract the whitelisted facts from a `Vault::status()` report.
    #[must_use]
    pub fn from_status(status: &VaultStatusReport) -> Self {
        let latest = status.latest.as_ref();
        Self {
            snapshots: status.snapshots,
            slabs: status.slabs,
            slab_bytes: status.slab_bytes,
            hot_bytes: status.hot_bytes,
            warm_bytes: status.warm_bytes,
            cold_bytes: status.cold_bytes,
            tombstones: status.tombstones,
            pending_reclaim_bytes: status.pending_reclaim_bytes,
            latest_seq: latest.map(|entry| entry.seq),
            latest_created_ms: latest.map(|entry| entry.created_ms),
            latest_logical_bytes: latest.map(|entry| entry.logical_bytes),
            latest_regular_files: latest.map(|entry| entry.regular_files),
        }
    }

    /// Extract the whitelisted facts from a daemon `Status` JSON reply
    /// (same field names as the serialized `VaultStatusReport`).
    #[must_use]
    pub fn from_value(value: &serde_json::Value) -> Self {
        let latest = value.get("latest").filter(|entry| entry.is_object());
        Self {
            snapshots: usize_of(value.get("snapshots")),
            slabs: usize_of(value.get("slabs")),
            slab_bytes: value
                .get("slab_bytes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            hot_bytes: value
                .get("hot_bytes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            warm_bytes: value
                .get("warm_bytes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            cold_bytes: value
                .get("cold_bytes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            tombstones: usize_of(value.get("tombstones")),
            pending_reclaim_bytes: value
                .get("pending_reclaim_bytes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            latest_seq: latest.and_then(|entry| entry.get("seq")?.as_u64()),
            latest_created_ms: latest.and_then(|entry| entry.get("created_ms")?.as_u64()),
            latest_logical_bytes: latest.and_then(|entry| entry.get("logical_bytes")?.as_u64()),
            latest_regular_files: latest.and_then(|entry| entry.get("regular_files")?.as_u64()),
        }
    }
}

fn usize_of(value: Option<&serde_json::Value>) -> usize {
    value
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0)
}

/// Per-tier cost row (no provider endpoints or keys).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CostTierInfo {
    pub tier: String,
    pub provider: String,
    pub bytes: u64,
    pub slabs: u64,
    pub month_usd: f64,
}

/// Monthly cost summary.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CostInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<u64>,
    pub stored_bytes: u64,
    pub monthly_usd: f64,
    pub month_to_date_usd: f64,
    pub projected_month_usd: f64,
    pub tiers: Vec<CostTierInfo>,
}

impl CostInfo {
    /// Build from a [`CostsReport`].
    #[must_use]
    pub fn from_report(report: &CostsReport) -> Self {
        Self {
            snapshot: report.snapshot,
            stored_bytes: report.stored_bytes,
            monthly_usd: report.monthly_usd,
            month_to_date_usd: report.month_to_date_usd,
            projected_month_usd: report.projected_month_usd,
            tiers: report
                .tiers
                .iter()
                .map(|tier| CostTierInfo {
                    tier: tier.tier.as_str().to_string(),
                    provider: tier.provider.clone(),
                    bytes: tier.bytes,
                    slabs: tier.slabs,
                    month_usd: tier.month_usd,
                })
                .collect(),
        }
    }
}

/// Configuration summary (key paths and provider endpoints omitted).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigInfo {
    pub vault_toml_present: bool,
    pub band_target_bytes: u64,
    pub locator_class: String,
    pub encryption_profile: String,
    pub tier_hot_days: u32,
    pub tier_warm_days: u32,
    pub tier_hot_slabs: Option<usize>,
    pub tier_cold_class: u8,
    pub max_retrieval_tier: Option<String>,
    pub providers_configured: usize,
    pub allow_archive: bool,
    pub cost_config_present: bool,
    pub daemon_config_present: bool,
    pub signing_key_configured: bool,
    pub identity_key_configured: bool,
    /// Number of configured alert webhooks (URLs are never included).
    #[serde(default)]
    pub webhooks_configured: usize,
}

/// Vault health / verify summary.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VaultInfo {
    #[serde(default)]
    pub path_redacted: String,
    #[serde(flatten)]
    pub facts: VaultFacts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<VerifyHealthInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoverageInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_journal: Option<VerifiedJournalInfo>,
}

/// The complete redacted diagnostics bundle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsBundle {
    pub schema: u32,
    pub generated_ms: u64,
    pub versions: VersionInfo,
    pub daemon: DaemonInfo,
    pub schedule: ScheduleInfo,
    pub journal: JournalInfo,
    pub vault: VaultInfo,
    pub config: ConfigInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<CostInfo>,
    #[serde(default)]
    pub recent_logs: Vec<String>,
    #[serde(default)]
    pub recent_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// CLI-supplied runtime context for [`build_diagnostics`].
#[derive(Clone, Debug)]
pub struct DiagnosticsContext {
    /// Application version label (defaults to this crate's version).
    pub app_version: String,
    pub daemon_reachable: bool,
    pub daemon_version: Option<String>,
    pub service_installed: Option<bool>,
    pub service_state: Option<String>,
    /// Already-collected error lines (redacted before inclusion).
    pub extra_errors: Vec<String>,
    /// Maximum log lines included (default 50).
    pub max_log_lines: usize,
    /// Cost summary when the caller could compute one.
    pub cost: Option<CostInfo>,
}

impl Default for DiagnosticsContext {
    fn default() -> Self {
        Self {
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            daemon_reachable: false,
            daemon_version: None,
            service_installed: None,
            service_state: None,
            extra_errors: Vec::new(),
            max_log_lines: DEFAULT_LOG_LINES,
            cost: None,
        }
    }
}

/// Engine crate version captured at build time by `build.rs`.
const ENGINE_VERSION: &str = match option_env!("LIMNIFS_CORE_VERSION") {
    Some(version) => version,
    None => "unknown",
};

/// Build a redacted diagnostics bundle for `vault_dir`.
///
/// `facts` carries the whitelisted vault status numbers (from a direct
/// `Vault::status()` or the daemon's `Status` IPC reply). Every file
/// read is best-effort: a missing or malformed sidecar degrades to a
/// default/`None` field plus a warning, never a secret leak or a hard
/// failure.
pub fn build_diagnostics(
    vault_dir: &Path,
    facts: &VaultFacts,
    context: &DiagnosticsContext,
) -> Result<DiagnosticsBundle> {
    let mut warnings = Vec::new();
    let daemon_config = read_json(&vault_dir.join(DAEMON_CONFIG_FILE), &mut warnings);
    let schedule = schedule_info(
        daemon_config.as_ref(),
        vault_dir.join(DAEMON_CONFIG_FILE).is_file(),
    );
    let journal = journal_info(vault_dir);
    let health = read_health(vault_dir, &mut warnings);
    let coverage = read_coverage(vault_dir, &mut warnings);
    let verified_journal = read_verified_journal(vault_dir, &mut warnings);
    let config = config_info(vault_dir, daemon_config.as_ref(), &mut warnings);
    let log_lines = read_log_lines(vault_dir, context.max_log_lines, &mut warnings);
    let redacted_log_text = redact_text(&log_lines.join("\n"));
    let recent_logs = redacted_log_text
        .lines()
        .map(|line| truncate_chars(line, MAX_LOG_LINE_CHARS))
        .collect();
    let mut recent_errors: Vec<String> = context
        .extra_errors
        .iter()
        .map(|line| truncate_chars(&redact_text(line), MAX_LOG_LINE_CHARS))
        .collect();
    for line in &log_lines {
        if is_error_line(line) {
            let redacted = truncate_chars(&redact_text(line), MAX_LOG_LINE_CHARS);
            if !recent_errors.contains(&redacted) {
                recent_errors.push(redacted);
            }
        }
    }
    if let Some(health) = &health {
        if health.failed > 0 {
            recent_errors.push(format!(
                "last verify run recorded {} failed drop(s)",
                health.failed
            ));
        }
    }
    if recent_errors.len() > context.max_log_lines {
        recent_errors.truncate(context.max_log_lines);
    }

    Ok(DiagnosticsBundle {
        schema: DIAGNOSTICS_SCHEMA,
        generated_ms: crate::vault::now_ms(),
        versions: VersionInfo {
            app: context.app_version.clone(),
            daemon: context
                .daemon_version
                .as_deref()
                .map(|version| truncate_chars(&redact_text(version), 64)),
            engine: ENGINE_VERSION.to_string(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
        },
        daemon: DaemonInfo {
            reachable: context.daemon_reachable,
            version: context
                .daemon_version
                .as_deref()
                .map(|version| truncate_chars(&redact_text(version), 64)),
            service_installed: context.service_installed,
            service_state: context
                .service_state
                .as_deref()
                .map(|state| truncate_chars(&redact_text(state), 120)),
        },
        schedule,
        journal,
        vault: VaultInfo {
            path_redacted: redact_path(vault_dir),
            facts: facts.clone(),
            health,
            coverage,
            verified_journal,
        },
        config,
        cost: context.cost.clone(),
        recent_logs,
        recent_errors,
        warnings,
    })
}

/// Write `bundle` as pretty JSON to `out`. If `out` is an existing
/// directory or ends with a path separator, writes `diagnostics.json`
/// inside it. Returns the file actually written.
pub fn write_bundle(out: &Path, bundle: &DiagnosticsBundle) -> Result<PathBuf> {
    let looks_dir = out.is_dir()
        || out.to_string_lossy().ends_with('/')
        || out.to_string_lossy().ends_with('\\');
    let target = if looks_dir {
        fs::create_dir_all(out)?;
        out.join("diagnostics.json")
    } else {
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        out.to_path_buf()
    };
    let text = serde_json::to_string_pretty(bundle)?;
    fs::write(&target, text)?;
    Ok(target)
}

fn read_json(path: &Path, warnings: &mut Vec<String>) -> Option<serde_json::Value> {
    if !path.is_file() {
        return None;
    }
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str(&text) {
            Ok(value) => Some(value),
            Err(error) => {
                warnings.push(format!(
                    "{} is not valid JSON: {error}",
                    path.file_name()
                        .map_or_else(String::new, |name| name.to_string_lossy().to_string())
                ));
                None
            }
        },
        Err(error) => {
            warnings.push(format!(
                "{} unreadable: {error}",
                path.file_name()
                    .map_or_else(String::new, |name| name.to_string_lossy().to_string())
            ));
            None
        }
    }
}

fn schedule_info(daemon_config: Option<&serde_json::Value>, present: bool) -> ScheduleInfo {
    let field = |name: &str| daemon_config.and_then(|doc| doc.get(name));
    ScheduleInfo {
        config_present: present,
        sources: field("sources")
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len),
        rpo_secs: field("rpo_secs").and_then(serde_json::Value::as_u64),
        retention_configured: field("retention").is_some_and(|retention| !retention.is_null()),
        power_policy: field("power_policy")
            .and_then(serde_json::Value::as_str)
            .map(|policy| truncate_chars(&redact_text(policy), 64)),
        signing_key_configured: field("signing_key").is_some_and(|key| !key.is_null()),
        identity_key_configured: field("identity_key").is_some_and(|key| !key.is_null()),
    }
}

fn journal_info(vault_dir: &Path) -> JournalInfo {
    let path = vault_dir.join(JOURNAL_FILE);
    let present = path.is_file();
    let pending_entries = if present {
        fs::read_to_string(&path).map_or(0, |text| {
            text.lines().filter(|line| !line.trim().is_empty()).count() as u64
        })
    } else {
        0
    };
    JournalInfo {
        present,
        pending_entries,
    }
}

fn read_health(vault_dir: &Path, warnings: &mut Vec<String>) -> Option<VerifyHealthInfo> {
    let value = read_json(&vault_dir.join(HEALTH_FILE), warnings)?;
    serde_json::from_value(value).ok()
}

fn read_coverage(vault_dir: &Path, warnings: &mut Vec<String>) -> Option<CoverageInfo> {
    let value = read_json(&vault_dir.join(COVERAGE_FILE), warnings)?;
    Some(CoverageInfo {
        updated_ms: value
            .get("updated_ms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        verified_drops: value
            .get("verified")
            .and_then(serde_json::Value::as_array)
            .map_or(0, |list| list.len() as u64),
        universe: value
            .get("universe")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        coverage: value
            .get("coverage")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0),
    })
}

fn read_verified_journal(
    vault_dir: &Path,
    warnings: &mut Vec<String>,
) -> Option<VerifiedJournalInfo> {
    let value = read_json(&vault_dir.join(VERIFIED_FILE), warnings)?;
    Some(VerifiedJournalInfo {
        updated_ms: value
            .get("updated_ms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        verified_drops: value
            .get("drops")
            .and_then(serde_json::Value::as_object)
            .map_or(0, serde_json::Map::len),
        verified_slabs: value
            .get("slabs")
            .and_then(serde_json::Value::as_object)
            .map_or(0, serde_json::Map::len),
    })
}

fn config_info(
    vault_dir: &Path,
    daemon_config: Option<&serde_json::Value>,
    warnings: &mut Vec<String>,
) -> ConfigInfo {
    let vault_config_present = VaultConfig::path(vault_dir).is_file();
    let vault_config = match VaultConfig::load(vault_dir) {
        Ok(config) => config.unwrap_or_default(),
        Err(error) => {
            warnings.push(format!("vault.toml unreadable: {error}"));
            VaultConfig::default()
        }
    };
    let tier_config = match TierConfig::load(vault_dir) {
        Ok(config) => config,
        Err(error) => {
            warnings.push(format!("tier.json unreadable: {error}"));
            TierConfig::default()
        }
    };
    let providers = match crate::provider_route::ProviderConfig::load(vault_dir) {
        Ok(config) => config,
        Err(error) => {
            warnings.push(format!("providers.json unreadable: {error}"));
            crate::provider_route::ProviderConfig::default()
        }
    };
    let field = |name: &str| daemon_config.and_then(|doc| doc.get(name));
    ConfigInfo {
        vault_toml_present: vault_config_present,
        band_target_bytes: vault_config.band_target_bytes,
        locator_class: vault_config.locator_class.as_str().to_string(),
        encryption_profile: vault_config.encryption_profile.as_str().to_string(),
        tier_hot_days: vault_config.tiers.hot_days,
        tier_warm_days: vault_config.tiers.warm_days,
        tier_hot_slabs: tier_config.hot_slabs,
        tier_cold_class: tier_config.cold_class,
        max_retrieval_tier: tier_config
            .max_retrieval_tier
            .map(|tier| tier.as_str().to_string()),
        providers_configured: providers.providers.len(),
        allow_archive: providers.allow_archive,
        cost_config_present: vault_dir.join(crate::cost::CONFIG_FILE).is_file(),
        daemon_config_present: vault_dir.join(DAEMON_CONFIG_FILE).is_file(),
        signing_key_configured: field("signing_key").is_some_and(|key| !key.is_null()),
        identity_key_configured: field("identity_key").is_some_and(|key| !key.is_null()),
        webhooks_configured: field("notifications")
            .and_then(|notifications| notifications.get("webhooks"))
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len),
    }
}

fn read_log_lines(vault_dir: &Path, max_lines: usize, warnings: &mut Vec<String>) -> Vec<String> {
    let path = vault_dir.join(LOG_FILE);
    if !path.is_file() {
        return Vec::new();
    }
    let metadata = match fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) => {
            warnings.push(format!("{LOG_FILE} metadata unreadable: {error}"));
            return Vec::new();
        }
    };
    if metadata.len() > MAX_LOG_BYTES {
        warnings.push(format!(
            "{LOG_FILE} exceeds {MAX_LOG_BYTES} bytes; reading the most recent lines only"
        ));
    }
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            warnings.push(format!("{LOG_FILE} unreadable: {error}"));
            return Vec::new();
        }
    };
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(max_lines);
    all[start..]
        .iter()
        .map(|line| (*line).to_string())
        .collect()
}

fn is_error_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("\"event\":\"error\"")
        || lower.contains("\"event\": \"error\"")
        || lower.contains("error:")
        || lower.contains(" error ")
        || lower.contains("failed to")
}

/// Redact secrets and path tokens from free-form text (log lines,
/// error messages). Multi-line PEM private-key blocks are collapsed to
/// a single marker.
#[must_use]
pub fn redact_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_pem = false;
    for segment in text.split_inclusive('\n') {
        let (line, has_newline) = match segment.strip_suffix('\n') {
            Some(line) => (line, true),
            None => (segment, false),
        };
        let trimmed = line.trim();
        if in_pem {
            if trimmed.contains("-----END") {
                in_pem = false;
            }
            if !has_newline {
                break;
            }
            continue;
        }
        if is_pem_marker(trimmed) {
            in_pem = trimmed.contains("-----BEGIN") && !trimmed.contains("-----END");
            out.push_str("[REDACTED-PRIVATE-KEY]");
            if has_newline {
                out.push('\n');
            }
            continue;
        }
        out.push_str(&redact_line(line));
        if has_newline {
            out.push('\n');
        }
    }
    out
}

fn is_pem_marker(trimmed: &str) -> bool {
    (trimmed.contains("-----BEGIN") || trimmed.contains("-----END")) && trimmed.contains("-----")
}

fn redact_line(line: &str) -> String {
    let step1 = redact_bearer_tokens(line);
    let step2 = redact_sensitive_assignments(&step1);
    redact_tokens(&step2)
}

fn apply_edits(text: &str, mut edits: Vec<(usize, usize, &'static str)>) -> String {
    if edits.is_empty() {
        return text.to_string();
    }
    edits.sort_by_key(|(start, end, _)| (*start, *end));
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end, replacement) in edits {
        if start < cursor || end > text.len() || start >= end {
            continue;
        }
        out.push_str(&text[cursor..start]);
        out.push_str(replacement);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn redact_bearer_tokens(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    let mut edits = Vec::new();
    let mut search = 0usize;
    while let Some(relative) = lower[search..].find("bearer") {
        let keyword_start = search + relative;
        let mut cursor = keyword_start + "bearer".len();
        let before_word = keyword_start == 0
            || !bytes
                .get(keyword_start - 1)
                .is_some_and(u8::is_ascii_alphanumeric);
        let after_char = bytes.get(cursor).copied();
        if !before_word || after_char.is_some_and(|b| b.is_ascii_alphanumeric()) {
            search = cursor;
            continue;
        }
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        let start = cursor;
        while cursor < bytes.len()
            && !bytes[cursor].is_ascii_whitespace()
            && !matches!(bytes[cursor], b'"' | b'\'' | b',' | b'}' | b']' | b';')
        {
            cursor += 1;
        }
        if cursor > start {
            edits.push((start, cursor, REDACTED));
        }
        search = cursor.max(keyword_start + 1);
    }
    apply_edits(line, edits)
}

fn redact_sensitive_assignments(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    let mut edits = Vec::new();
    for keyword in SENSITIVE_KEYWORDS {
        for (start, _) in lower.match_indices(keyword) {
            let mut cursor = start + keyword.len();
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_whitespace() || matches!(bytes[cursor], b'"' | b'\''))
            {
                cursor += 1;
            }
            if !matches!(bytes.get(cursor), Some(b':' | b'=')) {
                continue;
            }
            cursor += 1;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            let quote = match bytes.get(cursor) {
                Some(b'"') => Some(b'"'),
                Some(b'\'') => Some(b'\''),
                _ => None,
            };
            if quote.is_some() {
                cursor += 1;
            }
            let value_start = cursor;
            let value_end = if let Some(quote) = quote {
                bytes[value_start..]
                    .iter()
                    .position(|&b| b == quote)
                    .map(|offset| value_start + offset)
            } else {
                let mut end = value_start;
                while end < bytes.len()
                    && !bytes[end].is_ascii_whitespace()
                    && !matches!(bytes[end], b',' | b'}' | b']' | b';')
                {
                    end += 1;
                }
                Some(end)
            };
            if let Some(value_end) = value_end {
                if value_end > value_start {
                    edits.push((value_start, value_end, REDACTED));
                }
            }
        }
    }
    apply_edits(line, edits)
}

fn redact_tokens(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        if token.is_empty() {
            return;
        }
        if token.contains('/') || token.contains('\\') {
            out.push_str(REDACTED_PATH);
        } else if is_long_secret_token(token) {
            out.push_str(REDACTED);
        } else {
            out.push_str(token);
        }
        token.clear();
    };
    for ch in line.chars() {
        if is_token_delimiter(ch) {
            flush(&mut token, &mut out);
            out.push(ch);
        } else {
            token.push(ch);
        }
    }
    flush(&mut token, &mut out);
    out
}

fn is_token_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '{' | '}' | ',' | ':' | ';' | '=' | '(' | ')'
        )
}

fn is_long_secret_token(token: &str) -> bool {
    token.len() >= 32 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Redact a filesystem path for the bundle: paths under the user's
/// home are shown relative to `~`; every other path becomes
/// `<redacted-path>`.
#[must_use]
pub fn redact_path(path: &Path) -> String {
    for variable in ["HOME", "USERPROFILE"] {
        let Some(home) = std::env::var_os(variable) else {
            continue;
        };
        if let Ok(relative) = path.strip_prefix(PathBuf::from(home)) {
            let suffix = relative.to_string_lossy().replace('\\', "/");
            if suffix.is_empty() {
                return "~".to_string();
            }
            return format!("~/{suffix}");
        }
    }
    REDACTED_PATH.to_string()
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push('…');
    out
}

/// Convenience helper: serialize `bundle` as pretty JSON.
pub fn bundle_json(bundle: &DiagnosticsBundle) -> Result<String> {
    serde_json::to_string_pretty(bundle)
        .map_err(|error| VaultError::Corrupt(format!("serialize diagnostics: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_and_paths_in_free_form_text() {
        let text = "token=supersecret123 Authorization: Bearer abcDEFghi private_key=/Users/alice/.ssh/id \
secret_key=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef password: hunter2 \
path=/Users/alice/Documents/secret-photo.jpg url=https://example.invalid/private";
        let redacted = redact_text(text);
        for secret in [
            "supersecret123",
            "abcDEFghi",
            "/Users/alice/.ssh/id",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "hunter2",
            "/Users/alice/Documents/secret-photo.jpg",
            "example.invalid",
        ] {
            assert!(
                !redacted.contains(secret),
                "secret {secret:?} leaked into {redacted:?}"
            );
        }
        assert!(redacted.contains(REDACTED), "{redacted}");
        assert!(redacted.contains(REDACTED_PATH), "{redacted}");
    }

    #[test]
    fn redacts_pem_private_key_blocks() {
        let text = "before\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nabc/def+ghi==\n-----END PRIVATE KEY-----\nafter";
        let redacted = redact_text(text);
        assert!(redacted.contains("[REDACTED-PRIVATE-KEY]"), "{redacted}");
        assert!(redacted.contains("before"), "{redacted}");
        assert!(redacted.contains("after"), "{redacted}");
        assert!(!redacted.contains("MIIEvQIBADAN"), "{redacted}");
        assert!(!redacted.contains("abc/def+ghi"), "{redacted}");
    }

    #[test]
    fn preserves_structured_json_without_sensitive_fields() {
        let line = r#"{"event":"verify","verified":12,"failed":0,"mode":"sample"}"#;
        assert_eq!(redact_text(line), line);
    }

    #[test]
    fn redacts_secret_fields_in_json_lines() {
        let line = r#"{"event":"error","token":"tok_abc","secret_key":"deadbeef","path":"/Users/alice/x.txt"}"#;
        let redacted = redact_text(line);
        assert!(!redacted.contains("tok_abc"), "{redacted}");
        assert!(!redacted.contains("deadbeef"), "{redacted}");
        assert!(!redacted.contains("/Users/alice/x.txt"), "{redacted}");
        assert!(redacted.contains("\"event\":\"error\""), "{redacted}");
    }

    #[test]
    fn redact_path_hides_absolute_temp_paths() {
        let path = Path::new("/tmp/limnium-secret-location/vault");
        let redacted = redact_path(path);
        assert!(!redacted.contains("secret-location"), "{redacted}");
        assert!(!redacted.contains("/tmp/"), "{redacted}");
    }

    #[test]
    fn write_bundle_accepts_directory_or_file() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-diagnostics-write-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let bundle = DiagnosticsBundle {
            schema: DIAGNOSTICS_SCHEMA,
            generated_ms: 1,
            versions: VersionInfo {
                app: "0.1.0".to_string(),
                daemon: None,
                engine: "0.3.70".to_string(),
                os: "test".to_string(),
                arch: "test".to_string(),
            },
            daemon: DaemonInfo::default(),
            schedule: ScheduleInfo::default(),
            journal: JournalInfo::default(),
            vault: VaultInfo::default(),
            config: ConfigInfo {
                vault_toml_present: false,
                band_target_bytes: 0,
                locator_class: "local".to_string(),
                encryption_profile: "none".to_string(),
                tier_hot_days: 0,
                tier_warm_days: 0,
                tier_hot_slabs: None,
                tier_cold_class: 2,
                max_retrieval_tier: None,
                providers_configured: 0,
                allow_archive: false,
                cost_config_present: false,
                daemon_config_present: false,
                signing_key_configured: false,
                identity_key_configured: false,
                webhooks_configured: 0,
            },
            cost: None,
            recent_logs: Vec::new(),
            recent_errors: Vec::new(),
            warnings: Vec::new(),
        };
        let target = write_bundle(&dir, &bundle).expect("write dir");
        assert_eq!(target, dir.join("diagnostics.json"));
        let parsed: DiagnosticsBundle =
            serde_json::from_str(&fs::read_to_string(&target).expect("read"))
                .expect("valid diagnostics json");
        assert_eq!(parsed, bundle);
        let file_target = dir.join("nested/bundle.json");
        write_bundle(&file_target, &bundle).expect("write file");
        assert!(file_target.is_file());
        let _ = fs::remove_dir_all(&dir);
    }
}
