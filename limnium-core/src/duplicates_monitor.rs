//! Recurring duplicates monitor (#96, #111).
//!
//! An opt-in, off-by-default daemon schedule that periodically scans
//! configured live directories with [`scan_live_duplicates`] and raises a
//! [`AlertKind::DuplicatesFound`] alert only when a cluster appears that
//! was not part of the previous scan. Everything is deterministic: the
//! clock is injected (`now_ms`), cluster keys are sorted digests of the
//! member set, known keys are persisted sorted, paths are scanned in
//! sorted order, and the report carries sorted errors and new keys.
//!
//! Behaviour choices (documented and tested):
//!
//! * **Baseline first.** Until a scan has completed successfully
//!   (`last_summary` recorded in the state file), every cluster in the
//!   first successful scan is recorded as known and reported as
//!   `first_run = true` with `new_clusters = 0`; no alert is raised.
//! * **No deletion, ever.** The monitor only reads files and writes the
//!   state file (`<vault>/duplicates-monitor.json`) atomically
//!   (temp + fsync + rename). Cleanup stays an explicit confirmed
//!   command (`limnium reclaim execute` / `limnium duplicates cleanup`).
//! * **Missing/unreadable paths are issues, not aborts.** Configured
//!   paths that are missing, symlinks, or not a file/directory are
//!   reported in `errors` and skipped; the remaining paths are scanned.
//!   A tick that could not scan at all still advances `last_run_ms` so
//!   the daemon does not retry every poll, and it preserves the known
//!   cluster baseline so restored paths do not flood alerts.
//! * **First run retries baseline.** Because the baseline marker is the
//!   presence of `last_summary`, a failed initial scan (for example a
//!   not-yet-mounted volume) leaves the next successful scan as the
//!   silent baseline.
//! * **Trust law.** Detection covers exact, near, and perceptual
//!   clusters, but `bytes_reclaimable` counts only exact-duplicate bytes
//!   (`exact_reclaimable_bytes`); similar content is reported as
//!   `similar_potential_bytes` and stays review-only.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::merkle::hash_section;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::duplicates::{
    scan_live_duplicates, DuplicateCluster, DuplicateMember, DuplicateOptions, DuplicateReport,
    MemberOrigin,
};
use crate::error::{Result, VaultError};
use crate::notify::{AlertEvent, AlertKind};
use crate::space::ScanIssue;
use crate::vault::atomic_write;

/// State file inside the vault directory.
pub const DUPLICATES_MONITOR_FILE: &str = "duplicates-monitor.json";
/// State schema version.
pub const DUPLICATES_MONITOR_STATE_VERSION: u32 = 1;
/// Default monitor interval in seconds (one hour).
pub const DEFAULT_MONITOR_INTERVAL_SECS: u64 = 3_600;
/// Smallest accepted monitor interval in seconds.
pub const MIN_MONITOR_INTERVAL_SECS: u64 = 60;
/// Default cap on files scanned per monitor run (bounded work).
pub const DEFAULT_MONITOR_MAX_FILES: usize = 20_000;
/// Maximum number of new cluster keys reported per tick.
const MAX_REPORTED_NEW_KEYS: usize = 50;

fn default_interval_secs() -> u64 {
    DEFAULT_MONITOR_INTERVAL_SECS
}

fn default_include_perceptual() -> bool {
    true
}

#[allow(clippy::unnecessary_wraps)] // serde field default must match Option<usize>
fn default_max_files() -> Option<usize> {
    Some(DEFAULT_MONITOR_MAX_FILES)
}

/// Recurring duplicates monitor settings stored in `daemon.json` under
/// `duplicates_monitor` (serde-defaulted; older configs load disabled).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicatesMonitorConfig {
    /// Off by default (opt-in).
    #[serde(default)]
    pub enabled: bool,
    /// Seconds between scans (at least [`MIN_MONITOR_INTERVAL_SECS`]).
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    /// Live directories (or files) to scan.
    #[serde(default)]
    pub paths: Vec<PathBuf>,
    /// Ignore files below this size.
    #[serde(default)]
    pub min_file_size: u64,
    /// Include perceptual image similarity (PNG/JPEG/BMP/PNM/WebP/GIF).
    #[serde(default = "default_include_perceptual")]
    pub include_perceptual: bool,
    /// Cap on files scanned per run (`None` = unbounded, explicitly
    /// configured only; the default is bounded).
    #[serde(default = "default_max_files")]
    pub max_files: Option<usize>,
}

impl Default for DuplicatesMonitorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: DEFAULT_MONITOR_INTERVAL_SECS,
            paths: Vec::new(),
            min_file_size: 0,
            include_perceptual: true,
            max_files: default_max_files(),
        }
    }
}

impl DuplicatesMonitorConfig {
    /// Disabled config (same as the default).
    #[must_use]
    pub fn disabled() -> Self {
        Self::default()
    }

    /// True when the daemon should evaluate monitor ticks.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.enabled
    }

    /// Validate user-supplied values; `Err` carries a user-facing
    /// message.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.interval_secs < MIN_MONITOR_INTERVAL_SECS {
            return Err(format!(
                "duplicates monitor interval_secs must be at least {MIN_MONITOR_INTERVAL_SECS}"
            ));
        }
        if self.max_files == Some(0) {
            return Err("duplicates monitor max_files must be greater than zero".to_string());
        }
        if self.enabled {
            if self.paths.is_empty() {
                return Err("duplicates monitor requires at least one path".to_string());
            }
            if self.paths.iter().any(|path| path.as_os_str().is_empty()) {
                return Err("duplicates monitor paths must not be empty".to_string());
            }
        }
        Ok(())
    }

    /// Scan options derived from the monitor config (chunking,
    /// Jaccard, and perceptual distance use the scanner defaults).
    #[must_use]
    pub fn to_options(&self) -> DuplicateOptions {
        DuplicateOptions {
            min_file_size: self.min_file_size,
            perceptual: self.include_perceptual,
            max_files: self.max_files,
            ..DuplicateOptions::default()
        }
    }

    /// Apply a partial update (all fields optional, serde-defaulted).
    pub fn apply_patch(&mut self, patch: &DuplicatesMonitorPatch) {
        if let Some(enabled) = patch.enabled {
            self.enabled = enabled;
        }
        if let Some(interval_secs) = patch.interval_secs {
            self.interval_secs = interval_secs;
        }
        if let Some(paths) = &patch.paths {
            let mut normalized = paths.clone();
            normalized.sort();
            normalized.dedup();
            self.paths = normalized;
        }
        if let Some(min_file_size) = patch.min_file_size {
            self.min_file_size = min_file_size;
        }
        if let Some(include_perceptual) = patch.include_perceptual {
            self.include_perceptual = include_perceptual;
        }
        if let Some(max_files) = patch.max_files {
            self.max_files = Some(max_files);
        }
    }
}

/// Partial duplicates-monitor update carried by `limnium schedule` and
/// the daemon `ScheduleSet` IPC request. Every field is optional so an
/// omitted field leaves the persisted setting untouched.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicatesMonitorPatch {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub interval_secs: Option<u64>,
    #[serde(default)]
    pub paths: Option<Vec<PathBuf>>,
    #[serde(default)]
    pub min_file_size: Option<u64>,
    #[serde(default)]
    pub include_perceptual: Option<bool>,
    #[serde(default)]
    pub max_files: Option<usize>,
}

impl DuplicatesMonitorPatch {
    /// True when the patch changes nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.enabled.is_none()
            && self.interval_secs.is_none()
            && self.paths.is_none()
            && self.min_file_size.is_none()
            && self.include_perceptual.is_none()
            && self.max_files.is_none()
    }
}

/// Last monitor scan summary (persisted in the state file and echoed in
/// reports).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicatesMonitorSummary {
    pub scanned_files: usize,
    pub bytes_scanned: u64,
    pub clusters: usize,
    pub exact_clusters: usize,
    pub near_clusters: usize,
    pub perceptual_clusters: usize,
    pub new_clusters: usize,
    /// Exact-duplicate bytes that could be reclaimed (Trust law: only
    /// exact duplicates are auto-selectable).
    pub bytes_reclaimable: u64,
    /// Upper-bound bytes in similar (near + perceptual) clusters;
    /// review required before any cleanup.
    pub similar_potential_bytes: u64,
}

/// Persisted monitor state (`<vault>/duplicates-monitor.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DuplicatesMonitorState {
    #[serde(default = "default_state_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_ms: Option<u64>,
    /// Sorted, deduplicated cluster keys from the last successful scan.
    #[serde(default)]
    pub known_clusters: Vec<String>,
    /// Last successful scan summary; its presence marks the baseline
    /// as established (a failed first scan is retried as the baseline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_summary: Option<DuplicatesMonitorSummary>,
}

fn default_state_version() -> u32 {
    DUPLICATES_MONITOR_STATE_VERSION
}

impl Default for DuplicatesMonitorState {
    fn default() -> Self {
        Self {
            version: DUPLICATES_MONITOR_STATE_VERSION,
            last_run_ms: None,
            known_clusters: Vec::new(),
            last_summary: None,
        }
    }
}

impl DuplicatesMonitorState {
    /// Load `<vault>/duplicates-monitor.json`, or defaults when absent
    /// or unreadable (a corrupt state file must never block the daemon;
    /// the next successful scan becomes the baseline again).
    #[must_use]
    pub fn load(vault_dir: &Path) -> Self {
        let path = vault_dir.join(DUPLICATES_MONITOR_FILE);
        let Ok(text) = fs::read_to_string(path) else {
            return Self::default();
        };
        let mut state: Self = serde_json::from_str(&text).unwrap_or_default();
        if state.version == 0 {
            state.version = DUPLICATES_MONITOR_STATE_VERSION;
        }
        state.known_clusters.sort();
        state.known_clusters.dedup();
        state
    }

    /// Persist atomically (temp + fsync + rename).
    ///
    /// # Errors
    ///
    /// Propagates serialization and I/O errors.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        atomic_write(&vault_dir.join(DUPLICATES_MONITOR_FILE), text.as_bytes())
    }
}

/// Deterministic report for one monitor tick.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct DuplicatesMonitorReport {
    pub now_ms: u64,
    pub enabled: bool,
    /// True when the interval elapsed (or a forced run was requested).
    pub due: bool,
    /// True when this tick attempted a scan.
    pub ran: bool,
    /// True while no successful baseline scan has been recorded; that
    /// scan records every cluster as known and never alerts.
    pub first_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run_ms: Option<u64>,
    pub scanned_files: usize,
    pub bytes_scanned: u64,
    pub clusters: usize,
    pub exact_clusters: usize,
    pub near_clusters: usize,
    pub perceptual_clusters: usize,
    pub new_clusters: usize,
    /// Sorted new cluster keys (capped at [`MAX_REPORTED_NEW_KEYS`]).
    #[serde(default)]
    pub new_cluster_keys: Vec<String>,
    pub bytes_reclaimable: u64,
    pub similar_potential_bytes: u64,
    #[serde(default)]
    pub errors: Vec<ScanIssue>,
}

/// Result of one monitor tick: the deterministic report plus the alert
/// event the daemon should raise (only when new clusters appear).
#[derive(Clone, Debug)]
pub struct DuplicatesMonitorOutcome {
    pub report: DuplicatesMonitorReport,
    pub alert: Option<AlertEvent>,
}

/// Deterministic cluster key: a digest over the cluster kind and the
/// sorted member identities (origin, source/root, path, size, content
/// fingerprint). Repeated scans of the same member set produce the same
/// key; adding or removing a member produces a new key.
#[must_use]
pub fn cluster_key(cluster: &DuplicateCluster) -> String {
    let mut members: Vec<String> = cluster.members.iter().map(member_key).collect();
    members.sort();
    members.dedup();
    let mut input = String::new();
    input.push_str(cluster.kind.as_str());
    input.push('\n');
    for member in &members {
        input.push_str(member);
        input.push('\n');
    }
    let digest = hash_section(input.as_bytes());
    format!("{}-{}", cluster.kind.as_str(), hex(&digest[..8]))
}

fn member_key(member: &DuplicateMember) -> String {
    match &member.origin {
        MemberOrigin::Live { root } => format!(
            "live|{root}|{}|{}|{}",
            member.path, member.size, member.fingerprint
        ),
        MemberOrigin::Snapshot { seq, tag } => format!(
            "snap|{seq}|{tag}|{}|{}|{}|{}",
            member.source, member.path, member.size, member.fingerprint
        ),
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Run one monitor tick when due (`last_run_ms` is absent or the
/// configured interval has elapsed). The clock is injected via `now_ms`
/// so timing is fully deterministic.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an invalid config and
/// propagates state-write errors. Missing/unreadable scan paths are
/// reported in the report's `errors`, never as a tick failure.
pub fn run_duplicates_monitor(
    vault_dir: &Path,
    config: &DuplicatesMonitorConfig,
    now_ms: u64,
) -> Result<DuplicatesMonitorOutcome> {
    run_duplicates_monitor_with(vault_dir, config, now_ms, false)
}

/// Like [`run_duplicates_monitor`] but ignores the configured interval
/// and always scans (explicit one-shot runs).
///
/// # Errors
///
/// Same as [`run_duplicates_monitor`].
pub fn run_duplicates_monitor_forced(
    vault_dir: &Path,
    config: &DuplicatesMonitorConfig,
    now_ms: u64,
) -> Result<DuplicatesMonitorOutcome> {
    run_duplicates_monitor_with(vault_dir, config, now_ms, true)
}

#[allow(clippy::too_many_lines)]
fn run_duplicates_monitor_with(
    vault_dir: &Path,
    config: &DuplicatesMonitorConfig,
    now_ms: u64,
    force: bool,
) -> Result<DuplicatesMonitorOutcome> {
    config.validate().map_err(VaultError::InvalidInput)?;
    if !config.enabled {
        return Ok(DuplicatesMonitorOutcome {
            report: DuplicatesMonitorReport {
                now_ms,
                enabled: false,
                ..DuplicatesMonitorReport::default()
            },
            alert: None,
        });
    }
    let mut state = DuplicatesMonitorState::load(vault_dir);
    let interval_ms = config.interval_secs.saturating_mul(1_000);
    let due = force
        || state
            .last_run_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= interval_ms);
    let first_run = state.last_summary.is_none();
    if !due {
        return Ok(DuplicatesMonitorOutcome {
            report: DuplicatesMonitorReport {
                now_ms,
                enabled: true,
                due: false,
                ran: false,
                first_run: false,
                next_run_ms: state
                    .last_run_ms
                    .map(|last| last.saturating_add(interval_ms)),
                ..DuplicatesMonitorReport::default()
            },
            alert: None,
        });
    }

    let mut errors: Vec<ScanIssue> = Vec::new();
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut configured = config.paths.clone();
    configured.sort();
    configured.dedup();
    for path in configured {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => errors.push(ScanIssue {
                path: path.display().to_string(),
                error: "refusing to follow symlink duplicates monitor path".to_string(),
            }),
            Ok(meta) if meta.is_file() || meta.is_dir() => roots.push(path),
            Ok(_) => errors.push(ScanIssue {
                path: path.display().to_string(),
                error: "duplicates monitor path is not a file or directory".to_string(),
            }),
            Err(error) => errors.push(ScanIssue {
                path: path.display().to_string(),
                error: format!("cannot read duplicates monitor path: {error}"),
            }),
        }
    }

    let opts = config.to_options();
    let scan_result = if roots.is_empty() {
        None
    } else {
        Some(scan_live_duplicates(&roots, &opts))
    };
    let mut scan_report: Option<DuplicateReport> = None;
    match scan_result {
        Some(Ok(report)) => scan_report = Some(report),
        Some(Err(error)) => errors.push(ScanIssue {
            path: "duplicates-monitor".to_string(),
            error: error.to_string(),
        }),
        None => {}
    }

    let mut new_keys: Vec<String> = Vec::new();
    let mut new_exact = 0usize;
    let mut new_near = 0usize;
    let mut new_perceptual = 0usize;
    let mut summary = DuplicatesMonitorSummary::default();
    if let Some(report) = &scan_report {
        errors.extend(report.errors.iter().cloned());
        errors.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.error.cmp(&b.error)));
        errors.dedup();
        let clusters: Vec<&DuplicateCluster> = report
            .exact_clusters
            .iter()
            .chain(report.near_clusters.iter())
            .chain(report.perceptual_clusters.iter())
            .collect();
        let mut current_keys: Vec<String> = clusters.iter().map(|c| cluster_key(c)).collect();
        current_keys.sort();
        current_keys.dedup();
        if !first_run {
            let known: BTreeSet<&String> = state.known_clusters.iter().collect();
            new_keys = current_keys
                .iter()
                .filter(|key| !known.contains(key))
                .cloned()
                .collect();
            for cluster in &clusters {
                let key = cluster_key(cluster);
                if new_keys.binary_search(&key).is_ok() {
                    match cluster.kind {
                        crate::duplicates::DuplicateKind::Exact => new_exact += 1,
                        crate::duplicates::DuplicateKind::Near => new_near += 1,
                        crate::duplicates::DuplicateKind::Perceptual => new_perceptual += 1,
                    }
                }
            }
        }
        summary = DuplicatesMonitorSummary {
            scanned_files: report.files_scanned,
            bytes_scanned: report.bytes_scanned,
            clusters: clusters.len(),
            exact_clusters: report.exact_clusters.len(),
            near_clusters: report.near_clusters.len(),
            perceptual_clusters: report.perceptual_clusters.len(),
            new_clusters: new_keys.len(),
            bytes_reclaimable: report.exact_reclaimable_bytes,
            similar_potential_bytes: report.similar_potential_bytes,
        };
        state.known_clusters = current_keys;
        state.last_summary = Some(summary.clone());
    }
    state.version = DUPLICATES_MONITOR_STATE_VERSION;
    state.last_run_ms = Some(now_ms);
    state.save(vault_dir)?;

    let alert = if !first_run && !new_keys.is_empty() {
        let message = format!(
            "Duplicates monitor found {} new duplicate cluster(s) \
             ({new_exact} exact, {new_near} near, {new_perceptual} perceptual) \
             across {} file(s) scanned; {} bytes exactly reclaimable",
            new_keys.len(),
            summary.scanned_files,
            summary.bytes_reclaimable
        );
        let reported_keys: Vec<String> = new_keys
            .iter()
            .take(MAX_REPORTED_NEW_KEYS)
            .cloned()
            .collect();
        let event = AlertEvent::new(AlertKind::DuplicatesFound, message)
            .with_detail("new_clusters", new_keys.len() as u64)
            .with_detail("new_exact_clusters", new_exact as u64)
            .with_detail("new_near_clusters", new_near as u64)
            .with_detail("new_perceptual_clusters", new_perceptual as u64)
            .with_detail("clusters", summary.clusters as u64)
            .with_detail("scanned_files", summary.scanned_files as u64)
            .with_detail("bytes_reclaimable", summary.bytes_reclaimable)
            .with_detail("similar_potential_bytes", summary.similar_potential_bytes)
            .with_detail("exact_clusters", summary.exact_clusters as u64)
            .with_detail("near_clusters", summary.near_clusters as u64)
            .with_detail("perceptual_clusters", summary.perceptual_clusters as u64)
            .with_detail("new_cluster_keys", json!(reported_keys));
        Some(event)
    } else {
        None
    };

    let report = DuplicatesMonitorReport {
        now_ms,
        enabled: true,
        due: true,
        ran: true,
        first_run,
        next_run_ms: Some(now_ms.saturating_add(interval_ms)),
        scanned_files: summary.scanned_files,
        bytes_scanned: summary.bytes_scanned,
        clusters: summary.clusters,
        exact_clusters: summary.exact_clusters,
        near_clusters: summary.near_clusters,
        perceptual_clusters: summary.perceptual_clusters,
        new_clusters: new_keys.len(),
        new_cluster_keys: new_keys
            .iter()
            .take(MAX_REPORTED_NEW_KEYS)
            .cloned()
            .collect(),
        bytes_reclaimable: summary.bytes_reclaimable,
        similar_potential_bytes: summary.similar_potential_bytes,
        errors,
    };
    Ok(DuplicatesMonitorOutcome { report, alert })
}

/// Machine-readable status view for daemon `Status` and diagnostics.
#[must_use]
pub fn status_view(
    config: &DuplicatesMonitorConfig,
    state: &DuplicatesMonitorState,
) -> serde_json::Value {
    json!({
        "enabled": config.enabled,
        "interval_secs": config.interval_secs,
        "paths": config
            .paths
            .iter()
            .map(|path| path.to_string_lossy().to_string())
            .collect::<Vec<_>>(),
        "min_file_size": config.min_file_size,
        "include_perceptual": config.include_perceptual,
        "max_files": config.max_files,
        "last_run_ms": state.last_run_ms,
        "known_clusters": state.known_clusters.len(),
        "last_summary": state.last_summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_are_disabled_and_backward_compatible() {
        let default = DuplicatesMonitorConfig::default();
        assert!(!default.enabled, "monitor must default off");
        assert_eq!(default.interval_secs, DEFAULT_MONITOR_INTERVAL_SECS);
        assert_eq!(default.max_files, Some(DEFAULT_MONITOR_MAX_FILES));
        assert!(default.paths.is_empty(), "expected empty default paths");
        assert!(default.validate().is_ok(), "default config is valid");

        let legacy: DuplicatesMonitorConfig = serde_json::from_str("{}").expect("legacy config");
        assert_eq!(legacy, default);
        let partial: DuplicatesMonitorConfig =
            serde_json::from_str(r#"{"enabled":true,"paths":["/tmp/x"]}"#).expect("partial config");
        assert!(partial.enabled);
        assert_eq!(partial.interval_secs, DEFAULT_MONITOR_INTERVAL_SECS);
        assert_eq!(partial.max_files, Some(DEFAULT_MONITOR_MAX_FILES));
        assert!(partial.include_perceptual);
        let json = serde_json::to_string(&partial).expect("serialize");
        let back: DuplicatesMonitorConfig = serde_json::from_str(&json).expect("roundtrip");
        assert_eq!(back, partial);
    }

    #[test]
    fn config_validation_rejects_malformed_values() {
        let mut config = DuplicatesMonitorConfig {
            enabled: true,
            ..DuplicatesMonitorConfig::default()
        };
        let err = config.validate().expect_err("empty paths refused");
        assert!(err.contains("at least one path"), "{err}");
        config.paths.push(PathBuf::from("/tmp/example"));
        assert!(config.validate().is_ok());
        config.interval_secs = MIN_MONITOR_INTERVAL_SECS - 1;
        let err = config.validate().expect_err("interval minimum");
        assert!(err.contains("at least"), "{err}");
        config.interval_secs = MIN_MONITOR_INTERVAL_SECS;
        config.max_files = Some(0);
        let err = config.validate().expect_err("zero max_files");
        assert!(err.contains("greater than zero"), "{err}");
        // Disabled configs still validate their numeric fields.
        let disabled = DuplicatesMonitorConfig {
            enabled: false,
            interval_secs: 1,
            ..DuplicatesMonitorConfig::default()
        };
        assert!(disabled.validate().is_err(), "interval minimum applies");
    }

    #[test]
    fn patch_applies_partial_updates_and_normalizes_paths() {
        let mut config = DuplicatesMonitorConfig::default();
        let patch = DuplicatesMonitorPatch {
            enabled: Some(true),
            interval_secs: Some(300),
            paths: Some(vec![
                PathBuf::from("/b"),
                PathBuf::from("/a"),
                PathBuf::from("/a"),
            ]),
            min_file_size: Some(4096),
            include_perceptual: Some(false),
            max_files: Some(500),
        };
        config.apply_patch(&patch);
        assert!(config.enabled);
        assert_eq!(config.interval_secs, 300);
        assert_eq!(config.paths, vec![PathBuf::from("/a"), PathBuf::from("/b")]);
        assert_eq!(config.min_file_size, 4096);
        assert!(!config.include_perceptual);
        assert_eq!(config.max_files, Some(500));

        // Empty patch leaves everything untouched.
        let before = config.clone();
        config.apply_patch(&DuplicatesMonitorPatch::default());
        assert_eq!(config, before);
        assert!(
            DuplicatesMonitorPatch::default().is_empty(),
            "default patch is empty"
        );
        assert!(!patch.is_empty(), "patch is non-empty");
    }
}
