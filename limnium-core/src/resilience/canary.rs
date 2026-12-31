//! Ransomware canaries, compromised-snapshot detection, alerts, and the
//! quarantine workflow (#297).
//!
//! A canary (honeytoken) is a small marker file planted in a protected
//! source tree (`limnium canary plant`). Its manifest (`<vault>/canaries.json`)
//! records the path, size, and BLAKE3 digest of each tripwire. Detection
//! compares the manifest against a snapshot or a restored directory:
//! a modified, deleted, renamed, or encrypted canary is a high-confidence
//! ransomware indicator. The detector also folds in the snapshot-delta
//! anomaly evidence from [`crate::anomaly`] (suspicious extensions,
//! entropy spikes, mass deletion) and produces a deterministic
//! [`DetectionReport`] with a verdict (`clean`, `anomaly`,
//! `ransomware_suspected`), an alert kind, and the newest clean recovery
//! snapshot to restore instead of the compromised one.
//!
//! Quarantine (`<vault>/quarantine.json`) records compromised snapshots,
//! pins them (and the recommended clean recovery point) through the
//! existing legal-hold mechanism so prune cannot drop them, and appends
//! the hold/release events to the WORM audit chain. Releasing a quarantine
//! clears the hold and marks the record released, keeping the history.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::query;
use serde::{Deserialize, Serialize};

use crate::anomaly::{
    self, AnomalyKind, AnomalyReport, AnomalyThresholds, Evidence, RestoreTargetScan, Severity,
};
use crate::error::{Result, VaultError};
use crate::notify::{AlertEvent, AlertKind};
use crate::vault::{parse_manifest, SnapshotEntry, Vault};
use crate::vaultkeys::blake3_hex;

/// Canary manifest file inside the vault directory.
pub const CANARY_MANIFEST_FILE: &str = "canaries.json";
/// Canary manifest schema version.
pub const CANARY_MANIFEST_VERSION: u32 = 1;
/// Quarantine state file inside the vault directory.
pub const QUARANTINE_FILE: &str = "quarantine.json";
/// Quarantine state schema version.
pub const QUARANTINE_STATE_VERSION: u32 = 1;
/// Detection report schema version.
pub const DETECTION_REPORT_VERSION: u32 = 1;
/// Prefix of every canary token.
pub const CANARY_PREFIX: &str = "LIMNIUM-CANARY";
/// Maximum canaries planted in one call.
pub const MAX_CANARIES: usize = 64;

/// Enticing lure paths used for canary files (relative to the source root).
const CANARY_LURES: [&str; 8] = [
    "Documents/quarterly-plan.docx",
    "Finance/payroll-2026.xlsx",
    "Contracts/signed-agreement.pdf",
    "HR/employee-records.csv",
    "Projects/roadmap.docx",
    "Legal/board-minutes.pdf",
    "IT/credential-export.csv",
    "Finance/invoices-2026.xlsx",
];

fn default_version() -> u32 {
    CANARY_MANIFEST_VERSION
}

fn default_quarantine_version() -> u32 {
    QUARANTINE_STATE_VERSION
}

/// One planted canary tripwire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryFile {
    /// Stable canary id (`canary-<seed-hex>-<n>`).
    pub id: String,
    /// Path relative to [`CanaryManifest::source_root`], POSIX separators.
    pub path: String,
    /// Tripwire token embedded in the file (not a secret).
    pub token: String,
    /// BLAKE3 hex digest of the planted file content.
    pub blake3: String,
    /// Planted file size in bytes.
    pub size: u64,
}

/// The vault's canary manifest (`<vault>/canaries.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryManifest {
    #[serde(default = "default_version")]
    pub version: u32,
    pub planted_ms: u64,
    pub seed: u64,
    /// Canonical source root the canaries were planted in (empty = any).
    #[serde(default)]
    pub source_root: String,
    pub canaries: Vec<CanaryFile>,
}

/// Kind of alert-level finding (serialized as a stable string).
pub const INDICATOR_CANARY_MODIFIED: &str = "canary_modified";
pub const INDICATOR_CANARY_DELETED: &str = "canary_deleted";
pub const INDICATOR_CANARY_RENAMED: &str = "canary_renamed";
pub const INDICATOR_CANARY_ENCRYPTED: &str = "canary_encrypted";

/// One explainable detection indicator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionIndicator {
    /// Stable kind (`canary_modified`, `suspicious-extension`, …).
    pub kind: String,
    pub severity: Severity,
    /// Canary id, path, or delta range.
    pub subject: String,
    pub detail: String,
}

/// Detection verdict for a snapshot or restored tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Clean,
    Anomaly,
    RansomwareSuspected,
}

impl Verdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Anomaly => "anomaly",
            Self::RansomwareSuspected => "ransomware_suspected",
        }
    }
}

/// Result of checking the canaries at one snapshot (or restored tree).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryScan {
    /// Snapshot checked (0 for a restored directory scan).
    pub snapshot: u64,
    pub canaries_total: usize,
    pub intact: usize,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub renamed: Vec<String>,
    pub encrypted: Vec<String>,
    pub indicators: Vec<DetectionIndicator>,
    pub violated: bool,
}

/// Options for [`detect_snapshot`].
#[derive(Clone, Debug)]
pub struct DetectOptions {
    /// Snapshot to inspect (`None` = latest).
    pub seq: Option<u64>,
    pub thresholds: AnomalyThresholds,
    pub now_ms: u64,
    /// Fold the snapshot-delta anomaly analysis into the verdict.
    pub include_anomaly: bool,
    /// Quarantine the compromised snapshot and pin the clean recovery
    /// point when the verdict is not `clean`.
    pub quarantine: bool,
    pub dry_run: bool,
    pub reason: Option<String>,
    pub canary_manifest: Option<CanaryManifest>,
}

impl Default for DetectOptions {
    fn default() -> Self {
        Self {
            seq: None,
            thresholds: AnomalyThresholds::default(),
            now_ms: 0,
            include_anomaly: true,
            quarantine: false,
            dry_run: false,
            reason: None,
            canary_manifest: None,
        }
    }
}

/// Deterministic detection report (`limnium canary scan`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DetectionReport {
    pub version: u32,
    pub generated_ms: u64,
    /// Snapshot inspected (0 for a restored-directory scan).
    pub snapshot: u64,
    /// Snapshot source path, or the restored directory.
    pub source: String,
    pub verdict: Verdict,
    /// Policy-driven alert kind (`ransomware_suspected`, `anomaly`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_kind: Option<AlertKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_scan: Option<CanaryScan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anomaly: Option<AnomalyReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_scan: Option<RestoreTargetScan>,
    pub indicators: Vec<DetectionIndicator>,
    pub compromised: bool,
    /// Newest snapshot known to be clean for the same source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_recovery_seq: Option<u64>,
    /// Snapshot sequence numbers recommended for quarantine.
    #[serde(default)]
    pub quarantine_recommended: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined: Option<QuarantineReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// One quarantine record for a compromised snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub seq: u64,
    pub quarantined_ms: u64,
    pub reason: String,
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_recovery_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_reason: Option<String>,
}

/// Persisted quarantine state (`<vault>/quarantine.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineState {
    #[serde(default = "default_quarantine_version")]
    pub version: u32,
    #[serde(default)]
    pub records: Vec<QuarantineRecord>,
}

impl Default for QuarantineState {
    fn default() -> Self {
        Self {
            version: QUARANTINE_STATE_VERSION,
            records: Vec::new(),
        }
    }
}

/// Outcome of applying or releasing a quarantine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineReport {
    pub dry_run: bool,
    pub requested: Vec<u64>,
    pub applied: Vec<u64>,
    pub already_quarantined: Vec<u64>,
    pub released: Vec<u64>,
    pub not_quarantined: Vec<u64>,
    #[serde(default)]
    pub clean_recovery_seq: Option<u64>,
    /// Every sequence currently under legal hold (sorted).
    pub holds: Vec<u64>,
    pub state_file: String,
    pub written: bool,
}

fn canonical_source(path: &Path) -> String {
    fs::canonicalize(path).map_or_else(
        |_| path.to_string_lossy().to_string(),
        |p| p.to_string_lossy().to_string(),
    )
}

fn normalize_path(path: &str) -> String {
    path.replace('\\', "/").trim_start_matches('/').to_string()
}

fn canary_token(id: &str, seed: u64, index: usize) -> String {
    let digest = blake3_hex(format!("limnium-canary:{seed}:{index}:{id}").as_bytes());
    format!(
        "{CANARY_PREFIX}:{id}:{digest}\nTHIS FILE IS A LIMNIUM RANSOMWARE CANARY. DO NOT MODIFY OR DELETE IT.\n"
    )
}

/// Plant `count` canary files under `dir` and return their manifest.
/// Existing files are never overwritten: a colliding lure gets a numeric
/// suffix. The planted bytes are deterministic for a given `(seed, dir)`.
pub fn plant_canaries(dir: &Path, count: usize, seed: u64, now_ms: u64) -> Result<CanaryManifest> {
    if count == 0 || count > MAX_CANARIES {
        return Err(VaultError::InvalidInput(format!(
            "canary count must be between 1 and {MAX_CANARIES}"
        )));
    }
    fs::create_dir_all(dir)?;
    let mut canaries = Vec::with_capacity(count);
    for index in 0..count {
        let lure = CANARY_LURES[index % CANARY_LURES.len()];
        let lure_path = Path::new(lure);
        let mut candidate = lure_path.to_path_buf();
        let mut attempt = 0usize;
        while dir.join(&candidate).exists() {
            attempt += 1;
            let stem = lure_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("canary");
            let ext = lure_path
                .extension()
                .and_then(|s| s.to_str())
                .map_or_else(String::new, |ext| format!(".{ext}"));
            let parent = lure_path.parent().unwrap_or_else(|| Path::new(""));
            let name = format!("{stem}-{attempt}{ext}");
            candidate = if parent.as_os_str().is_empty() {
                PathBuf::from(name)
            } else {
                parent.join(name)
            };
            if attempt > 10_000 {
                return Err(VaultError::Corrupt(
                    "could not find a free canary path".to_string(),
                ));
            }
        }
        let id = format!("canary-{seed:x}-{index}");
        let token = canary_token(&id, seed, index);
        let bytes = token.as_bytes();
        let blake3 = blake3_hex(bytes);
        let size = bytes.len() as u64;
        let full = dir.join(&candidate);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, bytes)?;
        canaries.push(CanaryFile {
            id,
            path: normalize_path(&candidate.to_string_lossy()),
            token,
            blake3,
            size,
        });
    }
    Ok(CanaryManifest {
        version: CANARY_MANIFEST_VERSION,
        planted_ms: now_ms,
        seed,
        source_root: canonical_source(dir),
        canaries,
    })
}

/// Persist the canary manifest in `<vault>/canaries.json`.
pub fn save_canary_manifest(vault_dir: &Path, manifest: &CanaryManifest) -> Result<()> {
    let path = vault_dir.join(CANARY_MANIFEST_FILE);
    let text = serde_json::to_string_pretty(manifest)?;
    crate::vault::atomic_write(&path, text.as_bytes())
}

/// Load `<vault>/canaries.json`; a missing file returns `None`.
pub fn load_canary_manifest(vault_dir: &Path) -> Result<Option<CanaryManifest>> {
    let path = vault_dir.join(CANARY_MANIFEST_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path)?;
    let manifest: CanaryManifest = serde_json::from_str(&text)?;
    if manifest.version != CANARY_MANIFEST_VERSION {
        return Err(VaultError::Corrupt(format!(
            "{CANARY_MANIFEST_FILE}: unsupported version {} (supported: {CANARY_MANIFEST_VERSION})",
            manifest.version
        )));
    }
    Ok(Some(manifest))
}

fn manifest_matches_source(manifest: &CanaryManifest, source: &str) -> bool {
    if manifest.source_root.is_empty() {
        return true;
    }
    if manifest.source_root == source {
        return true;
    }
    canonical_source(Path::new(&manifest.source_root)) == canonical_source(Path::new(source))
}

fn find_renamed(paths: &BTreeMap<PathBuf, query::PathEntry>, canary_path: &str) -> Vec<String> {
    let target = Path::new(canary_path);
    let parent = target.parent().unwrap_or_else(|| Path::new(""));
    let stem = target
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(canary_path);
    let mut matches: Vec<String> = paths
        .keys()
        .filter(|path| {
            let p = path.as_path();
            if p == target {
                return false;
            }
            let same_parent = p.parent().unwrap_or_else(|| Path::new("")) == parent;
            let same_stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s == stem || s.starts_with(&format!("{stem}.")));
            same_parent && same_stem
        })
        .map(|path| normalize_path(&path.to_string_lossy()))
        .collect();
    matches.sort();
    matches
}

fn check_canaries_in_snapshot(
    vault: &mut Vault,
    manifest: &CanaryManifest,
    seq: u64,
    thresholds: &AnomalyThresholds,
) -> Result<CanaryScan> {
    let bytes = vault.manifest_bytes(seq)?;
    let (blob, root) = parse_manifest(&bytes)?;
    let paths = query::path_map(&blob, root)?;
    let mut scan = CanaryScan {
        snapshot: seq,
        canaries_total: manifest.canaries.len(),
        intact: 0,
        modified: Vec::new(),
        deleted: Vec::new(),
        renamed: Vec::new(),
        encrypted: Vec::new(),
        indicators: Vec::new(),
        violated: false,
    };
    for canary in &manifest.canaries {
        let rel = normalize_path(&canary.path);
        let key = PathBuf::from(&rel);
        let Some(entry) = paths.get(&key) else {
            let renamed = find_renamed(&paths, &rel);
            if renamed.is_empty() {
                scan.deleted.push(rel.clone());
                scan.indicators.push(DetectionIndicator {
                    kind: INDICATOR_CANARY_DELETED.to_string(),
                    severity: Severity::Critical,
                    subject: canary.id.clone(),
                    detail: format!("canary `{rel}` is missing from snapshot #{seq}"),
                });
            } else {
                scan.renamed.push(rel.clone());
                scan.indicators.push(DetectionIndicator {
                    kind: INDICATOR_CANARY_RENAMED.to_string(),
                    severity: Severity::Critical,
                    subject: canary.id.clone(),
                    detail: format!(
                        "canary `{rel}` was renamed to {} in snapshot #{seq}",
                        renamed.join(", ")
                    ),
                });
            }
            continue;
        };
        let mut content = Vec::new();
        if let Err(error) = vault.cat(seq, &rel, &mut content) {
            scan.indicators.push(DetectionIndicator {
                kind: INDICATOR_CANARY_MODIFIED.to_string(),
                severity: Severity::High,
                subject: canary.id.clone(),
                detail: format!("canary `{rel}` is unreadable in snapshot #{seq}: {error}"),
            });
            scan.violated = true;
            continue;
        }
        let digest = blake3_hex(&content);
        if digest == canary.blake3 && entry.size == canary.size {
            scan.intact += 1;
            continue;
        }
        let entropy = anomaly::shannon_entropy(&content);
        if entropy >= thresholds.entropy_bits_threshold {
            scan.encrypted.push(rel.clone());
            scan.indicators.push(DetectionIndicator {
                kind: INDICATOR_CANARY_ENCRYPTED.to_string(),
                severity: Severity::Critical,
                subject: canary.id.clone(),
                detail: format!(
                    "canary `{rel}` changed in snapshot #{seq} and now has {entropy:.2} bits/byte entropy (encrypted)"
                ),
            });
        } else {
            scan.modified.push(rel.clone());
            scan.indicators.push(DetectionIndicator {
                kind: INDICATOR_CANARY_MODIFIED.to_string(),
                severity: Severity::Critical,
                subject: canary.id.clone(),
                detail: format!(
                    "canary `{rel}` changed in snapshot #{seq} (blake3 {digest}, expected {})",
                    canary.blake3
                ),
            });
        }
    }
    scan.violated = !scan.modified.is_empty()
        || !scan.deleted.is_empty()
        || !scan.renamed.is_empty()
        || !scan.encrypted.is_empty()
        || scan.intact != scan.canaries_total;
    Ok(scan)
}

fn check_canaries_in_directory(
    root: &Path,
    manifest: &CanaryManifest,
    thresholds: &AnomalyThresholds,
    scan: &mut CanaryScan,
) -> Result<()> {
    for canary in &manifest.canaries {
        let rel = normalize_path(&canary.path);
        let full = root.join(&rel);
        let meta = fs::symlink_metadata(&full);
        let Ok(meta) = meta else {
            scan.deleted.push(rel.clone());
            scan.indicators.push(DetectionIndicator {
                kind: INDICATOR_CANARY_DELETED.to_string(),
                severity: Severity::Critical,
                subject: canary.id.clone(),
                detail: format!("canary `{rel}` is missing from the restored tree"),
            });
            continue;
        };
        if !meta.is_file() {
            scan.modified.push(rel.clone());
            scan.indicators.push(DetectionIndicator {
                kind: INDICATOR_CANARY_MODIFIED.to_string(),
                severity: Severity::Critical,
                subject: canary.id.clone(),
                detail: format!("canary `{rel}` is not a regular file"),
            });
            continue;
        }
        let content = fs::read(&full)?;
        let digest = blake3_hex(&content);
        if digest == canary.blake3 && content.len() as u64 == canary.size {
            scan.intact += 1;
            continue;
        }
        let entropy = anomaly::shannon_entropy(&content);
        if entropy >= thresholds.entropy_bits_threshold {
            scan.encrypted.push(rel.clone());
            scan.indicators.push(DetectionIndicator {
                kind: INDICATOR_CANARY_ENCRYPTED.to_string(),
                severity: Severity::Critical,
                subject: canary.id.clone(),
                detail: format!(
                    "canary `{rel}` changed and now has {entropy:.2} bits/byte entropy (encrypted)"
                ),
            });
        } else {
            scan.modified.push(rel.clone());
            scan.indicators.push(DetectionIndicator {
                kind: INDICATOR_CANARY_MODIFIED.to_string(),
                severity: Severity::Critical,
                subject: canary.id.clone(),
                detail: format!(
                    "canary `{rel}` changed (blake3 {digest}, expected {})",
                    canary.blake3
                ),
            });
        }
    }
    scan.violated = !scan.modified.is_empty()
        || !scan.deleted.is_empty()
        || !scan.renamed.is_empty()
        || !scan.encrypted.is_empty()
        || scan.intact != scan.canaries_total;
    Ok(())
}

fn canary_scan_for_snapshot(
    vault: &mut Vault,
    manifest: &CanaryManifest,
    seq: u64,
    thresholds: &AnomalyThresholds,
) -> Result<CanaryScan> {
    check_canaries_in_snapshot(vault, manifest, seq, thresholds)
}

/// Find the newest snapshot before `before_seq` for the same source whose
/// canaries are all intact.
fn clean_canary_snapshot(
    vault: &mut Vault,
    manifest: &CanaryManifest,
    source: &str,
    before_seq: u64,
    thresholds: &AnomalyThresholds,
) -> Result<Option<u64>> {
    let candidates: Vec<u64> = vault
        .snapshots()
        .iter()
        .filter(|entry| entry.seq < before_seq)
        .filter(|entry| manifest_matches_source(manifest, &entry.source))
        .filter(|entry| source.is_empty() || entry.source == source)
        .map(|entry| entry.seq)
        .collect();
    for seq in candidates.into_iter().rev() {
        let scan = canary_scan_for_snapshot(vault, manifest, seq, thresholds)?;
        if !scan.violated && scan.intact == scan.canaries_total && scan.canaries_total > 0 {
            return Ok(Some(seq));
        }
    }
    Ok(None)
}

fn is_ransomware_signal(kind: AnomalyKind) -> bool {
    matches!(
        kind,
        AnomalyKind::SuspiciousExtension | AnomalyKind::EntropySpike
    )
}

fn evidence_indicators(evidence: &[Evidence]) -> Vec<DetectionIndicator> {
    evidence
        .iter()
        .map(|item| DetectionIndicator {
            kind: item.kind.as_str().to_string(),
            severity: item.severity,
            subject: format!("{}->{}", item.from_seq, item.to_seq),
            detail: item.detail.clone(),
        })
        .collect()
}

/// Resolve a snapshot entry by optional sequence (`None` = latest).
fn resolve_entry(vault: &Vault, seq: Option<u64>) -> Result<SnapshotEntry> {
    let seq = seq
        .or_else(|| vault.latest().map(|entry| entry.seq))
        .ok_or(VaultError::SnapshotNotFound(0))?;
    vault
        .snapshots()
        .iter()
        .find(|entry| entry.seq == seq)
        .cloned()
        .ok_or(VaultError::SnapshotNotFound(seq))
}

/// Detect ransomware / anomalies in a snapshot (`limnium canary scan`).
///
/// Deterministic for the same vault, options, and `now_ms`.
#[allow(clippy::too_many_lines)]
pub fn detect_snapshot(vault: &mut Vault, opts: &DetectOptions) -> Result<DetectionReport> {
    opts.thresholds.validate()?;
    let entry = resolve_entry(vault, opts.seq)?;
    let seq = entry.seq;
    let mut errors = Vec::new();
    let canary_scan = match &opts.canary_manifest {
        Some(manifest) if manifest_matches_source(manifest, &entry.source) => Some(
            check_canaries_in_snapshot(vault, manifest, seq, &opts.thresholds)?,
        ),
        Some(_) | None => None,
    };
    let anomaly = if opts.include_anomaly {
        Some(anomaly::analyze_vault(
            vault,
            &opts.thresholds,
            opts.now_ms,
        )?)
    } else {
        None
    };
    let mut indicators: Vec<DetectionIndicator> = canary_scan
        .as_ref()
        .map(|scan| scan.indicators.clone())
        .unwrap_or_default();
    let mut ransomware_signals = canary_scan.as_ref().is_some_and(|scan| scan.violated);
    let mut anomalous = false;
    let mut recommended_recovery_seq: Option<u64> = None;
    if let Some(report) = &anomaly {
        if let Some(delta) = report.deltas.iter().find(|delta| delta.to_seq == seq) {
            indicators.extend(evidence_indicators(&delta.signals));
            if delta.anomalous {
                anomalous = true;
            }
            if delta
                .signals
                .iter()
                .any(|item| is_ransomware_signal(item.kind))
            {
                ransomware_signals = true;
            }
            if delta.anomalous {
                recommended_recovery_seq = Some(delta.from_seq);
            }
        } else if report.anomalous {
            anomalous = true;
        }
        if let Some(incident) = report.incidents.iter().find(|incident| {
            incident.last_seq >= seq && incident.source == entry.source
                || incident.pre_incident_seq == seq
        }) {
            if seq <= incident.last_seq && seq >= incident.first_seq {
                recommended_recovery_seq = Some(incident.pre_incident_seq);
            }
        }
        if recommended_recovery_seq.is_none() && report.anomalous {
            recommended_recovery_seq = report.recovery.recommended_seq;
        }
    }
    if canary_scan.as_ref().is_some_and(|scan| scan.violated) {
        if let Some(manifest) = &opts.canary_manifest {
            match clean_canary_snapshot(vault, manifest, &entry.source, seq, &opts.thresholds) {
                Ok(found) => recommended_recovery_seq = found,
                Err(error) => errors.push(format!("clean recovery search: {error}")),
            }
        }
    }
    let verdict = if ransomware_signals {
        Verdict::RansomwareSuspected
    } else if anomalous || canary_scan.as_ref().is_some_and(|scan| scan.violated) {
        Verdict::Anomaly
    } else {
        Verdict::Clean
    };
    let alert_kind = match verdict {
        Verdict::Clean => None,
        Verdict::Anomaly => Some(AlertKind::Anomaly),
        Verdict::RansomwareSuspected => Some(AlertKind::RansomwareSuspected),
    };
    let compromised = verdict != Verdict::Clean;
    let quarantine_recommended = if compromised { vec![seq] } else { Vec::new() };
    let quarantined = if opts.quarantine && compromised && !opts.dry_run {
        let reason = opts.reason.clone().unwrap_or_else(|| {
            format!(
                "{} detected in snapshot #{seq}",
                verdict.as_str().replace('_', " ")
            )
        });
        Some(apply_quarantine(
            vault.dir(),
            &[seq],
            &reason,
            recommended_recovery_seq,
            false,
            opts.now_ms,
        )?)
    } else {
        None
    };
    Ok(DetectionReport {
        version: DETECTION_REPORT_VERSION,
        generated_ms: opts.now_ms,
        snapshot: seq,
        source: entry.source,
        verdict,
        alert_kind,
        canary_scan,
        anomaly,
        restore_scan: None,
        indicators,
        compromised,
        recommended_recovery_seq,
        quarantine_recommended,
        quarantined,
        errors,
    })
}

/// Detect ransomware / anomalies in a restored directory (`--dir`).
pub fn detect_restored(
    root: &Path,
    manifest: Option<&CanaryManifest>,
    thresholds: &AnomalyThresholds,
    now_ms: u64,
) -> Result<DetectionReport> {
    thresholds.validate()?;
    if !root.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let mut indicators = Vec::new();
    let canary_scan = match manifest {
        Some(manifest) => {
            let mut scan = CanaryScan {
                snapshot: 0,
                canaries_total: manifest.canaries.len(),
                intact: 0,
                modified: Vec::new(),
                deleted: Vec::new(),
                renamed: Vec::new(),
                encrypted: Vec::new(),
                indicators: Vec::new(),
                violated: false,
            };
            check_canaries_in_directory(root, manifest, thresholds, &mut scan)?;
            indicators.extend(scan.indicators.clone());
            Some(scan)
        }
        None => None,
    };
    let restore_scan = anomaly::scan_restore_target(root, thresholds)?;
    indicators.extend(evidence_indicators(&restore_scan.evidence));
    let canary_violated = canary_scan.as_ref().is_some_and(|scan| scan.violated);
    let ransomware_signal = canary_violated
        || restore_scan.evidence.iter().any(|item| {
            is_ransomware_signal(item.kind) && item.value >= item.threshold && item.value > 0.0
        });
    let verdict = if ransomware_signal {
        Verdict::RansomwareSuspected
    } else if !restore_scan.safe {
        Verdict::Anomaly
    } else {
        Verdict::Clean
    };
    let alert_kind = match verdict {
        Verdict::Clean => None,
        Verdict::Anomaly => Some(AlertKind::Anomaly),
        Verdict::RansomwareSuspected => Some(AlertKind::RansomwareSuspected),
    };
    Ok(DetectionReport {
        version: DETECTION_REPORT_VERSION,
        generated_ms: now_ms,
        snapshot: 0,
        source: root.to_string_lossy().to_string(),
        verdict,
        alert_kind,
        canary_scan,
        anomaly: None,
        restore_scan: Some(restore_scan),
        indicators,
        compromised: verdict != Verdict::Clean,
        recommended_recovery_seq: None,
        quarantine_recommended: Vec::new(),
        quarantined: None,
        errors: Vec::new(),
    })
}

/// Scan a restored directory for canaries and suspicious artifacts.
pub fn scan_restored_directory(
    root: &Path,
    manifest: Option<&CanaryManifest>,
    thresholds: &AnomalyThresholds,
) -> Result<DetectionReport> {
    detect_restored(root, manifest, thresholds, crate::now_ms())
}

/// Build the policy-driven alert event for a non-clean detection report.
/// Carries the clean recovery snapshot in `details.recommended_recovery_seq`.
#[must_use]
pub fn alert_event(report: &DetectionReport) -> Option<AlertEvent> {
    let kind = report.alert_kind?;
    let recovery = report
        .recommended_recovery_seq
        .map_or_else(|| "none".to_string(), |seq| format!("#{seq}"));
    let message = match kind {
        AlertKind::RansomwareSuspected => format!(
            "ransomware indicators detected in snapshot #{}; restore clean recovery snapshot {recovery}",
            report.snapshot
        ),
        _ => format!(
            "anomaly detected in snapshot #{} ({} indicator(s)); recommended recovery snapshot {recovery}",
            report.snapshot,
            report.indicators.len()
        ),
    };
    let mut event = AlertEvent::new(kind, message)
        .with_detail("verdict", report.verdict.as_str())
        .with_detail("snapshot", report.snapshot)
        .with_detail("indicator_count", report.indicators.len());
    if let Some(seq) = report.recommended_recovery_seq {
        event = event.with_detail("recommended_recovery_seq", seq);
    }
    Some(event)
}

fn quarantine_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(QUARANTINE_FILE)
}

/// Load `<vault>/quarantine.json`; a missing file is an empty state.
pub fn load_quarantine(vault_dir: &Path) -> Result<QuarantineState> {
    let path = quarantine_path(vault_dir);
    if !path.exists() {
        return Ok(QuarantineState::default());
    }
    let text = fs::read_to_string(&path)?;
    let mut state: QuarantineState = serde_json::from_str(&text)?;
    if state.version != QUARANTINE_STATE_VERSION {
        return Err(VaultError::Corrupt(format!(
            "{QUARANTINE_FILE}: unsupported version {} (supported: {QUARANTINE_STATE_VERSION})",
            state.version
        )));
    }
    state.version = QUARANTINE_STATE_VERSION;
    Ok(state)
}

/// List the quarantine state (`limnium quarantine list`).
pub fn list_quarantine(vault_dir: &Path) -> Result<QuarantineState> {
    load_quarantine(vault_dir)
}

fn save_quarantine(vault_dir: &Path, state: &QuarantineState) -> Result<()> {
    let path = quarantine_path(vault_dir);
    let text = serde_json::to_string_pretty(state)?;
    crate::vault::atomic_write(&path, text.as_bytes())
}

/// Quarantine compromised snapshot sequence numbers: pin them and the
/// recommended clean recovery point through legal holds (so prune cannot
/// drop them), record the reason in `<vault>/quarantine.json`, and append
/// the hold events to the WORM audit chain (via `pin_snapshots`).
///
/// # Errors
///
/// Returns an error when `seqs` is empty or the state file cannot be
/// written.
pub fn apply_quarantine(
    vault_dir: &Path,
    seqs: &[u64],
    reason: &str,
    clean_recovery_seq: Option<u64>,
    dry_run: bool,
    now_ms: u64,
) -> Result<QuarantineReport> {
    if seqs.is_empty() {
        return Err(VaultError::InvalidInput(
            "quarantine apply requires at least one snapshot sequence number".to_string(),
        ));
    }
    let mut requested: Vec<u64> = seqs.to_vec();
    requested.sort_unstable();
    requested.dedup();
    let mut state = load_quarantine(vault_dir)?;
    let mut applied = Vec::new();
    let mut already_quarantined = Vec::new();
    for seq in &requested {
        if let Some(record) = state
            .records
            .iter_mut()
            .find(|record| record.seq == *seq && record.released_ms.is_none())
        {
            already_quarantined.push(*seq);
            if record.clean_recovery_seq.is_none() && clean_recovery_seq.is_some() {
                record.clean_recovery_seq = clean_recovery_seq;
            }
            continue;
        }
        state.records.push(QuarantineRecord {
            seq: *seq,
            quarantined_ms: now_ms,
            reason: reason.to_string(),
            source: String::new(),
            clean_recovery_seq,
            released_ms: None,
            release_reason: None,
        });
        applied.push(*seq);
    }
    state
        .records
        .sort_by_key(|record| (record.seq, record.quarantined_ms));
    let mut pin = requested.clone();
    if let Some(clean) = clean_recovery_seq {
        if !pin.contains(&clean) {
            pin.push(clean);
        }
    }
    let hold_report = anomaly::pin_snapshots(vault_dir, &pin, dry_run)?;
    if !dry_run {
        save_quarantine(vault_dir, &state)?;
    }
    let written = !dry_run;
    Ok(QuarantineReport {
        dry_run,
        requested,
        applied,
        already_quarantined,
        released: Vec::new(),
        not_quarantined: Vec::new(),
        clean_recovery_seq,
        holds: hold_report.holds,
        state_file: quarantine_path(vault_dir).to_string_lossy().to_string(),
        written,
    })
}

/// Release a quarantine: mark active records released (with `reason`),
/// clear their legal holds, and leave the audit history in place.
pub fn release_quarantine(
    vault_dir: &Path,
    seqs: &[u64],
    reason: &str,
    dry_run: bool,
    now_ms: u64,
) -> Result<QuarantineReport> {
    if seqs.is_empty() {
        return Err(VaultError::InvalidInput(
            "quarantine release requires at least one snapshot sequence number".to_string(),
        ));
    }
    let mut requested: Vec<u64> = seqs.to_vec();
    requested.sort_unstable();
    requested.dedup();
    let mut state = load_quarantine(vault_dir)?;
    let mut released = Vec::new();
    let mut not_quarantined = Vec::new();
    for seq in &requested {
        let active = state
            .records
            .iter_mut()
            .filter(|record| record.seq == *seq && record.released_ms.is_none())
            .collect::<Vec<_>>();
        if active.is_empty() {
            not_quarantined.push(*seq);
            continue;
        }
        for record in active {
            record.released_ms = Some(now_ms);
            record.release_reason = Some(reason.to_string());
        }
        released.push(*seq);
    }
    let unpin = anomaly::unpin_snapshots(vault_dir, &released, dry_run)?;
    if !dry_run {
        save_quarantine(vault_dir, &state)?;
    }
    Ok(QuarantineReport {
        dry_run,
        requested,
        applied: Vec::new(),
        already_quarantined: Vec::new(),
        released,
        not_quarantined,
        clean_recovery_seq: None,
        holds: unpin.holds,
        state_file: quarantine_path(vault_dir).to_string_lossy().to_string(),
        written: !dry_run,
    })
}

/// Human-readable summary of a detection report (used by tests/docs).
#[must_use]
pub fn render_detection_markdown(report: &DetectionReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Limnium ransomware detection report\n\n\
         - verdict: **{}**\n- snapshot: #{}\n- source: `{}`\n- generated: {}\n",
        report.verdict.as_str(),
        report.snapshot,
        report.source,
        crate::civil_time::iso8601_utc(report.generated_ms),
    );
    if let Some(seq) = report.recommended_recovery_seq {
        let _ = writeln!(out, "- recommended clean recovery snapshot: **#{seq}**\n");
    }
    if !report.indicators.is_empty() {
        out.push_str("\n## Indicators\n\n");
        for item in &report.indicators {
            let _ = writeln!(
                out,
                "- `{}` ({}) {}: {}",
                item.kind,
                item.severity.as_str(),
                item.subject,
                item.detail
            );
        }
    }
    out
}
