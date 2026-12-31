//! Ransomware / anomaly detection and recovery isolation (#115).
//!
//! Deterministic, manifest-driven analysis of consecutive snapshot
//! deltas for the same source: mass modification, mass deletion, mass
//! rename (matched by content identity), suspicious extension changes,
//! content-entropy spikes (bounded byte sampling), and rapid snapshot
//! churn. Every finding is an [`Evidence`] record with the metric, the
//! configured threshold, and a bounded sorted sample of paths — the
//! same vault, thresholds, and `now_ms` always produce a byte-identical
//! report.
//!
//! Pre-incident snapshots (the last snapshot before an anomalous delta)
//! are reported as recovery points and can be pinned through the
//! existing legal-hold mechanism in `<vault>/daemon.json`
//! (`retention.hold`) with [`pin_snapshots`] / [`apply_recommended_holds`].
//! A safe-restore helper restores the recommended clean recovery point
//! and scans the restored tree for suspicious artifacts before use.
//!
//! WORM / Object Lock policy and delete refusal live in
//! [`crate::worm`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::inode::ContentHandle;
use limnifs_core::metadata::MetadataBlob;
use limnifs_core::query;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::retention::path_matches;
use crate::vault::{parse_manifest_at, SnapshotEntry, Vault};

/// Anomaly report layout version.
pub const ANOMALY_REPORT_VERSION: u32 = 1;
/// Maximum number of sample paths carried per evidence item.
pub const SAMPLE_LIMIT: usize = 12;
/// Legacy daemon configuration file holding retention legal holds.
pub const DAEMON_CONFIG_FILE: &str = "daemon.json";

/// Severity ordering for anomaly findings (`none < low < medium < high < critical`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Kind of anomalous signal observed in a delta.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnomalyKind {
    /// Many files were rewritten in place (content changed).
    MassModification,
    /// Many files disappeared from the tree.
    MassDeletion,
    /// Many paths were renamed (removed + added with the same content).
    MassRename,
    /// Many files changed extension.
    ExtensionChange,
    /// Many new/changed files carry a known ransomware extension.
    SuspiciousExtension,
    /// Many sampled files jumped to near-random byte entropy.
    EntropySpike,
    /// More snapshots than the configured ceiling within the churn window.
    RapidChurn,
}

impl AnomalyKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MassModification => "mass-modification",
            Self::MassDeletion => "mass-deletion",
            Self::MassRename => "mass-rename",
            Self::ExtensionChange => "extension-change",
            Self::SuspiciousExtension => "suspicious-extension",
            Self::EntropySpike => "entropy-spike",
            Self::RapidChurn => "rapid-churn",
        }
    }
}

/// Configurable detector thresholds (false-positive controls live here).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnomalyThresholds {
    /// Minimum modified files before a mass-modification signal fires.
    pub min_modified_files: usize,
    /// Modified files / files before, at or above which the delta is a mass modification.
    pub mass_change_ratio: f64,
    /// Minimum removed files before a mass-deletion signal fires.
    pub min_deleted_files: usize,
    /// Removed files / files before, at or above which the delta is a mass deletion.
    pub mass_delete_ratio: f64,
    /// Minimum content-identical rename pairs before a mass-rename signal fires.
    pub min_renames: usize,
    /// Renamed files / files before, at or above which the delta is a mass rename.
    pub mass_rename_ratio: f64,
    /// Minimum extension-changed files before an extension-change signal fires.
    pub min_extension_changes: usize,
    /// Extension-changed files / max(files before, files after) threshold.
    pub extension_change_ratio: f64,
    /// Minimum files carrying a suspicious extension before a signal fires.
    pub min_suspicious_extension_files: usize,
    /// Suspicious-extension files / files after threshold.
    pub suspicious_extension_ratio: f64,
    /// Lower-case suspicious extensions (ransomware markers).
    pub suspicious_extensions: Vec<String>,
    /// Minimum high-entropy sampled files before an entropy-spike signal fires.
    pub min_entropy_spike_files: usize,
    /// Shannon entropy (bits/byte) at or above which a file counts as high entropy.
    pub entropy_bits_threshold: f64,
    /// Minimum entropy increase (after - before) for a modified file to count.
    pub entropy_delta_threshold: f64,
    /// Maximum files sampled for entropy per delta.
    pub entropy_sample_files: usize,
    /// Bytes read from the start of each file for entropy.
    pub entropy_sample_bytes: usize,
    /// Files larger than this are skipped for entropy sampling (bounded work).
    pub entropy_sample_max_file_bytes: u64,
    /// Rapid-churn window in milliseconds.
    pub churn_window_ms: u64,
    /// Maximum snapshots of one source allowed inside the churn window.
    pub max_snapshots_per_window: usize,
    /// Path patterns excluded from evaluation (prefix or glob, same syntax as retention).
    pub ignore_paths: Vec<String>,
}

impl Default for AnomalyThresholds {
    fn default() -> Self {
        Self {
            min_modified_files: 5,
            mass_change_ratio: 0.5,
            min_deleted_files: 5,
            mass_delete_ratio: 0.25,
            min_renames: 5,
            mass_rename_ratio: 0.25,
            min_extension_changes: 5,
            extension_change_ratio: 0.5,
            min_suspicious_extension_files: 3,
            suspicious_extension_ratio: 0.5,
            suspicious_extensions: vec![
                "encrypted".to_string(),
                "locked".to_string(),
                "lock".to_string(),
                "crypt".to_string(),
                "crypto".to_string(),
                "ransom".to_string(),
                "ransomware".to_string(),
                "lockbit".to_string(),
                "conti".to_string(),
                "ryuk".to_string(),
                "wncry".to_string(),
                "onion".to_string(),
                "enc".to_string(),
                "ezz".to_string(),
            ],
            min_entropy_spike_files: 3,
            entropy_bits_threshold: 7.5,
            entropy_delta_threshold: 1.0,
            entropy_sample_files: 16,
            entropy_sample_bytes: 4096,
            entropy_sample_max_file_bytes: 8 * 1024 * 1024,
            churn_window_ms: 3_600_000,
            max_snapshots_per_window: 60,
            ignore_paths: Vec::new(),
        }
    }
}

fn check_ratio(name: &str, value: f64) -> Result<()> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(VaultError::Corrupt(format!(
            "anomaly: {name} must be a finite ratio in [0, 1], got {value}"
        )));
    }
    Ok(())
}

impl AnomalyThresholds {
    /// Validate ranges and shapes. Rejects non-finite ratios and
    /// zero-sized sampling windows.
    pub fn validate(&self) -> Result<()> {
        check_ratio("mass_change_ratio", self.mass_change_ratio)?;
        check_ratio("mass_delete_ratio", self.mass_delete_ratio)?;
        check_ratio("mass_rename_ratio", self.mass_rename_ratio)?;
        check_ratio("extension_change_ratio", self.extension_change_ratio)?;
        check_ratio(
            "suspicious_extension_ratio",
            self.suspicious_extension_ratio,
        )?;
        let counts = [
            ("min_modified_files", self.min_modified_files),
            ("min_deleted_files", self.min_deleted_files),
            ("min_renames", self.min_renames),
            ("min_extension_changes", self.min_extension_changes),
            (
                "min_suspicious_extension_files",
                self.min_suspicious_extension_files,
            ),
            ("min_entropy_spike_files", self.min_entropy_spike_files),
            ("entropy_sample_files", self.entropy_sample_files),
            ("entropy_sample_bytes", self.entropy_sample_bytes),
        ];
        for (name, value) in counts {
            if value == 0 {
                return Err(VaultError::Corrupt(format!("anomaly: {name} must be >= 1")));
            }
        }
        if !self.entropy_bits_threshold.is_finite()
            || !(0.0..=8.0).contains(&self.entropy_bits_threshold)
        {
            return Err(VaultError::Corrupt(format!(
                "anomaly: entropy_bits_threshold must be in [0, 8], got {}",
                self.entropy_bits_threshold
            )));
        }
        if !self.entropy_delta_threshold.is_finite() || self.entropy_delta_threshold < 0.0 {
            return Err(VaultError::Corrupt(format!(
                "anomaly: entropy_delta_threshold must be >= 0, got {}",
                self.entropy_delta_threshold
            )));
        }
        if self.entropy_sample_max_file_bytes < self.entropy_sample_bytes as u64 {
            return Err(VaultError::Corrupt(
                "anomaly: entropy_sample_max_file_bytes must be >= entropy_sample_bytes"
                    .to_string(),
            ));
        }
        if self.churn_window_ms == 0 {
            return Err(VaultError::Corrupt(
                "anomaly: churn_window_ms must be > 0".to_string(),
            ));
        }
        if self.max_snapshots_per_window == 0 {
            return Err(VaultError::Corrupt(
                "anomaly: max_snapshots_per_window must be >= 1".to_string(),
            ));
        }
        for (index, pattern) in self.ignore_paths.iter().enumerate() {
            if pattern.trim().is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "anomaly: ignore_paths[{index}] is empty"
                )));
            }
        }
        for (index, ext) in self.suspicious_extensions.iter().enumerate() {
            if ext.trim().trim_start_matches('.').is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "anomaly: suspicious_extensions[{index}] is empty"
                )));
            }
        }
        Ok(())
    }
}

/// One explainable finding tied to a snapshot delta.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub kind: AnomalyKind,
    pub severity: Severity,
    pub from_seq: u64,
    pub to_seq: u64,
    /// Metric name (`modified_ratio`, `high_entropy_files`, ...).
    pub metric: String,
    pub value: f64,
    pub threshold: f64,
    /// Human-readable explanation with the counts that produced it.
    pub detail: String,
    /// Bounded, sorted sample of paths proving the finding.
    pub sample_paths: Vec<String>,
}

/// Bounded content-entropy sample summary for one delta.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EntropySummary {
    pub sampled_files: usize,
    pub high_entropy_files: usize,
    pub average_before: f64,
    pub average_after: f64,
    pub max_after: f64,
}

/// Assessment of one consecutive-snapshot delta for the same source.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeltaAssessment {
    pub from_seq: u64,
    pub to_seq: u64,
    pub source: String,
    pub tag: String,
    pub created_ms: u64,
    pub files_before: usize,
    pub files_after: usize,
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub unchanged: usize,
    pub renamed: usize,
    pub extension_changes: usize,
    pub suspicious_extension_files: usize,
    pub touched: usize,
    pub logical_bytes_before: u64,
    pub logical_bytes_after: u64,
    pub delta_bytes: i64,
    pub entropy: EntropySummary,
    pub severity: Severity,
    pub anomalous: bool,
    pub signals: Vec<Evidence>,
}

/// A contiguous run of anomalous deltas for one source.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    /// Deterministic id (`incident-<first anomalous seq>`).
    pub id: String,
    pub source: String,
    /// First anomalous delta's `from_seq` (same as `pre_incident_seq`).
    pub first_seq: u64,
    /// Last anomalous delta's `to_seq`.
    pub last_seq: u64,
    /// Last known-clean snapshot immediately before the incident.
    pub pre_incident_seq: u64,
    pub severity: Severity,
    pub signals: Vec<Evidence>,
}

/// Recovery isolation view of the snapshot catalog.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryAssessment {
    /// Snapshots that are not the `to_seq` of an anomalous delta.
    pub clean_snapshots: Vec<u64>,
    /// Snapshots produced by anomalous deltas (do not restore by default).
    pub quarantined_snapshots: Vec<u64>,
    /// Latest clean snapshot; equals the last incident's pre-incident
    /// snapshot when incidents exist, otherwise the newest snapshot.
    pub recommended_seq: Option<u64>,
    /// Pre-incident snapshot sequence numbers recommended for legal hold.
    pub hold_candidates: Vec<u64>,
}

/// Deterministic anomaly scan report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AnomalyReport {
    pub version: u32,
    pub generated_ms: u64,
    pub snapshots_analyzed: usize,
    pub deltas_analyzed: usize,
    pub thresholds: AnomalyThresholds,
    pub deltas: Vec<DeltaAssessment>,
    pub incidents: Vec<Incident>,
    pub recovery: RecoveryAssessment,
    pub max_severity: Severity,
    pub anomalous: bool,
}

/// Legal-hold pinning outcome (`daemon.json` `retention.hold`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldReport {
    pub dry_run: bool,
    pub requested: Vec<u64>,
    pub added: Vec<u64>,
    pub already_held: Vec<u64>,
    /// Holds removed by an unpin operation.
    #[serde(default)]
    pub removed: Vec<u64>,
    /// Requested sequence numbers that were not held (unpin).
    #[serde(default)]
    pub not_held: Vec<u64>,
    pub holds: Vec<u64>,
    pub config_file: String,
    pub written: bool,
}

/// Result of scanning a restored tree for suspicious artifacts.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RestoreTargetScan {
    pub root: String,
    pub files: usize,
    pub total_bytes: u64,
    pub suspicious_extensions: usize,
    pub suspicious_sample_paths: Vec<String>,
    pub high_entropy_files: usize,
    pub high_entropy_sample_paths: Vec<String>,
    pub evidence: Vec<Evidence>,
    pub safe: bool,
}

/// Result of the one-command safe restore to a clean volume.
#[derive(Clone, Debug, Serialize)]
pub struct SafeRestoreReport {
    pub seq: u64,
    pub dest: String,
    pub files: u64,
    pub bytes: u64,
    pub safe: bool,
    pub target_scan: RestoreTargetScan,
    pub quarantined_snapshots: Vec<u64>,
    pub recovery_evidence: Vec<Evidence>,
}

/// Shannon entropy of `bytes` in bits per byte (`0.0` for empty input).
#[must_use]
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for byte in bytes {
        counts[*byte as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn round6(value: f64) -> f64 {
    (value * 1_000_000.0).round() / 1_000_000.0
}

/// Lower-case extension of the final path component (without the dot),
/// or `None` for dotfiles / names with no extension.
#[must_use]
pub fn file_extension(path: &str) -> Option<String> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

fn is_suspicious_extension(ext: Option<&str>, thresholds: &AnomalyThresholds) -> bool {
    let Some(ext) = ext else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    thresholds.suspicious_extensions.iter().any(|candidate| {
        let candidate = candidate
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        !candidate.is_empty() && candidate == lower
    })
}

fn is_ignored(thresholds: &AnomalyThresholds, path: &str) -> bool {
    thresholds
        .ignore_paths
        .iter()
        .any(|pattern| path_matches(pattern, path))
}

struct SnapshotFile {
    size: u64,
    ext: Option<String>,
    content: String,
}

struct SnapshotState {
    seq: u64,
    files: BTreeMap<String, SnapshotFile>,
    total_bytes: u64,
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn content_key(blob: &MetadataBlob, inode_number: u64) -> String {
    let Some(inode) = blob.inode_by_number(inode_number) else {
        return format!("missing:{inode_number}");
    };
    match &inode.content_handle {
        ContentHandle::InlineData(bytes) => {
            format!("inline:{}:{:016x}", bytes.len(), fnv1a64(bytes))
        }
        ContentHandle::SharedInline(index) => format!("shared-inline:{index}"),
        ContentHandle::SliceMap(slices) => {
            let mut key = format!("slices:{}", slices.len());
            for slice in slices {
                let _ = write!(
                    key,
                    ":{}:{}-{}:{}-{}",
                    crate::vault::hex(slice.drop_id.as_bytes()),
                    slice.file_byte_start,
                    slice.file_byte_end,
                    slice.drop_byte_start,
                    slice.drop_byte_len
                );
            }
            key
        }
        ContentHandle::Directory(hash) => format!("dir:{}", crate::vault::hex(hash)),
        ContentHandle::Symlink(target) => format!("symlink:{target}"),
        ContentHandle::Device(device) => format!("device:{device}"),
        ContentHandle::Pipe(pipe) => format!("pipe:{pipe}"),
    }
}

fn load_snapshot_state(vault: &Vault, entry: &SnapshotEntry) -> Result<SnapshotState> {
    let manifest = vault.manifest_bytes(entry.seq)?;
    let (blob, root) = parse_manifest_at(&manifest, vault.dir())?;
    let paths = query::path_map(&blob, root)?;
    let mut files = BTreeMap::new();
    let mut total_bytes = 0u64;
    for (path, item) in &paths {
        // Regular files only: directories, symlinks, devices, and pipes
        // are not ransomware payload candidates.
        if item.mode & 0o170_000 != 0o100_000 {
            continue;
        }
        let path_text = path.to_string_lossy().replace('\\', "/");
        if path_text.is_empty() {
            continue;
        }
        total_bytes = total_bytes.saturating_add(item.size);
        files.insert(
            path_text.clone(),
            SnapshotFile {
                size: item.size,
                ext: file_extension(&path_text),
                content: content_key(&blob, item.inode_number),
            },
        );
    }
    Ok(SnapshotState {
        seq: entry.seq,
        files,
        total_bytes,
    })
}

fn compute_churn_exceeded(
    entries: &[SnapshotEntry],
    thresholds: &AnomalyThresholds,
) -> BTreeMap<u64, usize> {
    let mut by_source: BTreeMap<&str, Vec<&SnapshotEntry>> = BTreeMap::new();
    for entry in entries {
        by_source
            .entry(entry.source.as_str())
            .or_default()
            .push(entry);
    }
    let mut exceeded = BTreeMap::new();
    for group in by_source.values_mut() {
        group.sort_by_key(|entry| (entry.created_ms, entry.seq));
        let mut left = 0usize;
        for right in 0..group.len() {
            while left < right
                && group[right]
                    .created_ms
                    .saturating_sub(group[left].created_ms)
                    > thresholds.churn_window_ms
            {
                left += 1;
            }
            let count = right - left + 1;
            if count > thresholds.max_snapshots_per_window {
                exceeded.insert(group[right].seq, count);
            }
        }
    }
    exceeded
}

struct PrefixWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl std::io::Write for PrefixWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.buf.len());
        if remaining > 0 {
            let take = remaining.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn read_prefix(vault: &mut Vault, seq: u64, path: &str, limit: usize) -> Result<Vec<u8>> {
    let mut writer = PrefixWriter {
        buf: Vec::new(),
        limit,
    };
    vault.cat(seq, path, &mut writer)?;
    Ok(writer.buf)
}

fn sample_paths(paths: &[String]) -> Vec<String> {
    let mut sorted: Vec<String> = paths.to_vec();
    sorted.sort();
    sorted.dedup();
    sorted.truncate(SAMPLE_LIMIT);
    sorted
}

#[allow(clippy::too_many_lines)] // one assessment pass; splitting hides the signal math
fn assess_delta(
    vault: &mut Vault,
    prev: &SnapshotState,
    curr: &SnapshotState,
    entry: &SnapshotEntry,
    thresholds: &AnomalyThresholds,
    churn_count: Option<usize>,
) -> Result<DeltaAssessment> {
    let mut added_paths: Vec<String> = Vec::new();
    let mut removed_paths: Vec<String> = Vec::new();
    let mut modified_paths: Vec<String> = Vec::new();
    let mut unchanged = 0usize;
    let mut extension_change_paths: BTreeSet<String> = BTreeSet::new();
    let mut suspicious_paths: BTreeSet<String> = BTreeSet::new();

    let files_before = prev
        .files
        .keys()
        .filter(|path| !is_ignored(thresholds, path))
        .count();
    let files_after = curr
        .files
        .keys()
        .filter(|path| !is_ignored(thresholds, path))
        .count();

    for (path, new_file) in &curr.files {
        if is_ignored(thresholds, path) {
            continue;
        }
        match prev.files.get(path) {
            None => {
                added_paths.push(path.clone());
                if is_suspicious_extension(new_file.ext.as_deref(), thresholds) {
                    suspicious_paths.insert(path.clone());
                }
            }
            Some(old_file) => {
                if old_file.content == new_file.content {
                    unchanged += 1;
                } else {
                    modified_paths.push(path.clone());
                    if old_file.ext != new_file.ext {
                        extension_change_paths.insert(path.clone());
                    }
                    if is_suspicious_extension(new_file.ext.as_deref(), thresholds) {
                        suspicious_paths.insert(path.clone());
                    }
                }
            }
        }
    }
    for path in prev.files.keys() {
        if !is_ignored(thresholds, path) && !curr.files.contains_key(path) {
            removed_paths.push(path.clone());
        }
    }

    // Content-identical rename pairs: removed path -> added path with
    // the same content key. Deterministic pairing: sorted paths.
    added_paths.sort();
    removed_paths.sort();
    let mut removed_by_content: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in &removed_paths {
        if let Some(file) = prev.files.get(path) {
            removed_by_content
                .entry(file.content.clone())
                .or_default()
                .push(path.clone());
        }
    }
    let mut renamed_pairs: Vec<(String, String)> = Vec::new();
    for new_path in &added_paths {
        let Some(new_file) = curr.files.get(new_path) else {
            continue;
        };
        let Some(candidates) = removed_by_content.get_mut(&new_file.content) else {
            continue;
        };
        if candidates.is_empty() {
            continue;
        }
        let old_path = candidates.remove(0);
        let old_ext = prev.files.get(&old_path).and_then(|f| f.ext.clone());
        if old_ext != new_file.ext {
            extension_change_paths.insert(new_path.clone());
        }
        if is_suspicious_extension(new_file.ext.as_deref(), thresholds) {
            suspicious_paths.insert(new_path.clone());
        }
        renamed_pairs.push((old_path, new_path.clone()));
    }

    let added = added_paths.len();
    let removed = removed_paths.len();
    let modified = modified_paths.len();
    let renamed = renamed_pairs.len();
    let touched = added + removed + modified;
    let suspicious_extension_files = suspicious_paths.len();
    let extension_changes = extension_change_paths.len();
    let before_denom = files_before.max(1) as f64;

    let mut signals: Vec<Evidence> = Vec::new();
    let seqs = (prev.seq, curr.seq);

    if modified >= thresholds.min_modified_files {
        let ratio = modified as f64 / before_denom;
        if ratio >= thresholds.mass_change_ratio {
            signals.push(Evidence {
                kind: AnomalyKind::MassModification,
                severity: Severity::High,
                from_seq: seqs.0,
                to_seq: seqs.1,
                metric: "modified_ratio".to_string(),
                value: round6(ratio),
                threshold: thresholds.mass_change_ratio,
                detail: format!(
                    "{modified} of {files_before} files were rewritten in place \
                     ({:.1}% >= {:.1}% threshold)",
                    ratio * 100.0,
                    thresholds.mass_change_ratio * 100.0
                ),
                sample_paths: sample_paths(&modified_paths),
            });
        }
    }

    if removed >= thresholds.min_deleted_files {
        let ratio = removed as f64 / before_denom;
        if ratio >= thresholds.mass_delete_ratio {
            signals.push(Evidence {
                kind: AnomalyKind::MassDeletion,
                severity: Severity::High,
                from_seq: seqs.0,
                to_seq: seqs.1,
                metric: "deleted_ratio".to_string(),
                value: round6(ratio),
                threshold: thresholds.mass_delete_ratio,
                detail: format!(
                    "{removed} of {files_before} files disappeared \
                     ({:.1}% >= {:.1}% threshold)",
                    ratio * 100.0,
                    thresholds.mass_delete_ratio * 100.0
                ),
                sample_paths: sample_paths(&removed_paths),
            });
        }
    }

    if renamed >= thresholds.min_renames {
        let ratio = renamed as f64 / before_denom;
        if ratio >= thresholds.mass_rename_ratio {
            let mut pairs: Vec<String> = renamed_pairs
                .iter()
                .map(|(old, new)| format!("{old} -> {new}"))
                .collect();
            pairs.sort();
            signals.push(Evidence {
                kind: AnomalyKind::MassRename,
                severity: Severity::Medium,
                from_seq: seqs.0,
                to_seq: seqs.1,
                metric: "renamed_ratio".to_string(),
                value: round6(ratio),
                threshold: thresholds.mass_rename_ratio,
                detail: format!(
                    "{renamed} content-identical rename pair(s) among {files_before} files \
                     ({:.1}% >= {:.1}% threshold)",
                    ratio * 100.0,
                    thresholds.mass_rename_ratio * 100.0
                ),
                sample_paths: pairs.into_iter().take(SAMPLE_LIMIT).collect(),
            });
        }
    }

    if extension_changes >= thresholds.min_extension_changes {
        let denom = files_before.max(files_after).max(1) as f64;
        let ratio = extension_changes as f64 / denom;
        if ratio >= thresholds.extension_change_ratio {
            let paths: Vec<String> = extension_change_paths.iter().cloned().collect();
            signals.push(Evidence {
                kind: AnomalyKind::ExtensionChange,
                severity: Severity::Medium,
                from_seq: seqs.0,
                to_seq: seqs.1,
                metric: "extension_change_ratio".to_string(),
                value: round6(ratio),
                threshold: thresholds.extension_change_ratio,
                detail: format!(
                    "{extension_changes} of {} files changed extension \
                     ({:.1}% >= {:.1}% threshold)",
                    files_before.max(files_after),
                    ratio * 100.0,
                    thresholds.extension_change_ratio * 100.0
                ),
                sample_paths: sample_paths(&paths),
            });
        }
    }

    if suspicious_extension_files >= thresholds.min_suspicious_extension_files {
        let ratio = suspicious_extension_files as f64 / files_after.max(1) as f64;
        if ratio >= thresholds.suspicious_extension_ratio {
            let paths: Vec<String> = suspicious_paths.iter().cloned().collect();
            signals.push(Evidence {
                kind: AnomalyKind::SuspiciousExtension,
                severity: Severity::High,
                from_seq: seqs.0,
                to_seq: seqs.1,
                metric: "suspicious_extension_ratio".to_string(),
                value: round6(ratio),
                threshold: thresholds.suspicious_extension_ratio,
                detail: format!(
                    "{suspicious_extension_files} of {files_after} files carry a \
                     ransomware-style extension ({:.1}% >= {:.1}% threshold)",
                    ratio * 100.0,
                    thresholds.suspicious_extension_ratio * 100.0
                ),
                sample_paths: sample_paths(&paths),
            });
        }
    }

    // Bounded content-entropy sampling over touched regular files.
    let mut entropy_candidates: Vec<String> = modified_paths
        .iter()
        .chain(added_paths.iter())
        .filter(|path| {
            curr.files.get(*path).is_some_and(|file| {
                file.size > 0 && file.size <= thresholds.entropy_sample_max_file_bytes
            })
        })
        .cloned()
        .collect();
    entropy_candidates.sort();
    entropy_candidates.dedup();
    entropy_candidates.truncate(thresholds.entropy_sample_files);
    let mut entropy = EntropySummary::default();
    let mut high_entropy_paths: Vec<String> = Vec::new();
    let mut sum_before = 0.0;
    let mut sum_after = 0.0;
    for path in &entropy_candidates {
        let new_bytes = read_prefix(vault, curr.seq, path, thresholds.entropy_sample_bytes)?;
        let after = shannon_entropy(&new_bytes);
        let before = if prev.files.contains_key(path) {
            let old_bytes = read_prefix(vault, prev.seq, path, thresholds.entropy_sample_bytes)?;
            Some(shannon_entropy(&old_bytes))
        } else {
            None
        };
        entropy.sampled_files += 1;
        sum_after += after;
        if after > entropy.max_after {
            entropy.max_after = after;
        }
        let (counts_as_high, before_value) = match before {
            Some(before) => (
                after >= thresholds.entropy_bits_threshold
                    && after - before >= thresholds.entropy_delta_threshold,
                before,
            ),
            None => (after >= thresholds.entropy_bits_threshold, 0.0),
        };
        sum_before += before_value;
        if counts_as_high {
            entropy.high_entropy_files += 1;
            high_entropy_paths.push(path.clone());
        }
    }
    if entropy.sampled_files > 0 {
        let sampled = entropy.sampled_files as f64;
        entropy.average_before = round6(sum_before / sampled);
        entropy.average_after = round6(sum_after / sampled);
        entropy.max_after = round6(entropy.max_after);
    }
    if entropy.high_entropy_files >= thresholds.min_entropy_spike_files {
        signals.push(Evidence {
            kind: AnomalyKind::EntropySpike,
            severity: Severity::High,
            from_seq: seqs.0,
            to_seq: seqs.1,
            metric: "high_entropy_files".to_string(),
            value: entropy.high_entropy_files as f64,
            threshold: thresholds.min_entropy_spike_files as f64,
            detail: format!(
                "{} of {} sampled file(s) jumped to >= {:.2} bits/byte \
                 (avg {:.2} -> {:.2} bits/byte; max {:.2})",
                entropy.high_entropy_files,
                entropy.sampled_files,
                thresholds.entropy_bits_threshold,
                entropy.average_before,
                entropy.average_after,
                entropy.max_after
            ),
            sample_paths: sample_paths(&high_entropy_paths),
        });
    }

    if let Some(count) = churn_count {
        signals.push(Evidence {
            kind: AnomalyKind::RapidChurn,
            severity: Severity::Medium,
            from_seq: seqs.0,
            to_seq: seqs.1,
            metric: "snapshots_in_window".to_string(),
            value: count as f64,
            threshold: thresholds.max_snapshots_per_window as f64,
            detail: format!(
                "{count} snapshots of source `{}` were taken within {} ms \
                 (limit {} per window)",
                entry.source, thresholds.churn_window_ms, thresholds.max_snapshots_per_window
            ),
            sample_paths: Vec::new(),
        });
    }

    let max_severity = signals
        .iter()
        .map(|signal| signal.severity)
        .max()
        .unwrap_or(Severity::None);
    let strong = signals
        .iter()
        .filter(|signal| signal.severity >= Severity::High)
        .count();
    let severity = if max_severity == Severity::None {
        Severity::None
    } else if strong >= 2 {
        Severity::Critical
    } else {
        max_severity
    };

    Ok(DeltaAssessment {
        from_seq: prev.seq,
        to_seq: curr.seq,
        source: entry.source.clone(),
        tag: entry.tag.clone(),
        created_ms: entry.created_ms,
        files_before,
        files_after,
        added,
        removed,
        modified,
        unchanged,
        renamed,
        extension_changes,
        suspicious_extension_files,
        touched,
        logical_bytes_before: prev.total_bytes,
        logical_bytes_after: curr.total_bytes,
        delta_bytes: curr.total_bytes as i64 - prev.total_bytes as i64,
        entropy,
        severity,
        anomalous: !signals.is_empty(),
        signals,
    })
}

fn build_incidents(deltas: &[DeltaAssessment]) -> Vec<Incident> {
    let mut incidents: Vec<Incident> = Vec::new();
    let mut current: Option<Incident> = None;
    for delta in deltas {
        if delta.anomalous {
            match current.as_mut() {
                Some(incident)
                    if incident.source == delta.source && incident.last_seq == delta.from_seq =>
                {
                    incident.last_seq = delta.to_seq;
                    incident.severity = incident.severity.max(delta.severity);
                    incident.signals.extend(delta.signals.iter().cloned());
                }
                _ => {
                    if let Some(incident) = current.take() {
                        incidents.push(incident);
                    }
                    current = Some(Incident {
                        id: format!("incident-{:06}", delta.to_seq),
                        source: delta.source.clone(),
                        first_seq: delta.from_seq,
                        last_seq: delta.to_seq,
                        pre_incident_seq: delta.from_seq,
                        severity: delta.severity,
                        signals: delta.signals.clone(),
                    });
                }
            }
        } else if let Some(incident) = current.take() {
            incidents.push(incident);
        }
    }
    if let Some(incident) = current.take() {
        incidents.push(incident);
    }
    for incident in &mut incidents {
        if incident.severity < Severity::High {
            let strong = incident
                .signals
                .iter()
                .filter(|signal| signal.severity >= Severity::High)
                .count();
            if strong >= 2 {
                incident.severity = Severity::Critical;
            }
        }
    }
    incidents
}

fn build_recovery(
    entries: &[SnapshotEntry],
    deltas: &[DeltaAssessment],
    incidents: &[Incident],
) -> RecoveryAssessment {
    let quarantined: BTreeSet<u64> = deltas
        .iter()
        .filter(|delta| delta.anomalous)
        .map(|delta| delta.to_seq)
        .collect();
    let clean: Vec<u64> = entries
        .iter()
        .map(|entry| entry.seq)
        .filter(|seq| !quarantined.contains(seq))
        .collect();
    let mut hold_candidates: Vec<u64> = incidents
        .iter()
        .map(|incident| incident.pre_incident_seq)
        .collect();
    hold_candidates.sort_unstable();
    hold_candidates.dedup();
    let recommended_seq = incidents
        .last()
        .map(|incident| incident.pre_incident_seq)
        .or_else(|| entries.last().map(|entry| entry.seq));
    RecoveryAssessment {
        clean_snapshots: clean,
        quarantined_snapshots: quarantined.into_iter().collect(),
        recommended_seq,
        hold_candidates,
    }
}

/// Analyze a vault's snapshot catalog and return the deterministic
/// anomaly report. Reads manifests and a bounded byte sample of touched
/// files (no state is changed).
pub fn analyze_vault(
    vault: &mut Vault,
    thresholds: &AnomalyThresholds,
    now_ms: u64,
) -> Result<AnomalyReport> {
    thresholds.validate()?;
    let entries: Vec<SnapshotEntry> = vault.snapshots().to_vec();
    let churn = compute_churn_exceeded(&entries, thresholds);
    let mut prev_by_source: BTreeMap<String, SnapshotState> = BTreeMap::new();
    let mut deltas: Vec<DeltaAssessment> = Vec::new();
    for entry in &entries {
        let state = load_snapshot_state(vault, entry)?;
        if let Some(prev) = prev_by_source.get(&entry.source) {
            let delta = assess_delta(
                vault,
                prev,
                &state,
                entry,
                thresholds,
                churn.get(&entry.seq).copied(),
            )?;
            deltas.push(delta);
        }
        prev_by_source.insert(entry.source.clone(), state);
    }
    let incidents = build_incidents(&deltas);
    let recovery = build_recovery(&entries, &deltas, &incidents);
    let max_severity = deltas
        .iter()
        .map(|delta| delta.severity)
        .max()
        .unwrap_or(Severity::None);
    let anomalous = deltas.iter().any(|delta| delta.anomalous);
    Ok(AnomalyReport {
        version: ANOMALY_REPORT_VERSION,
        generated_ms: now_ms,
        snapshots_analyzed: entries.len(),
        deltas_analyzed: deltas.len(),
        thresholds: thresholds.clone(),
        deltas,
        incidents,
        recovery,
        max_severity,
        anomalous,
    })
}

/// Recommended legal holds from a report (sorted, unique pre-incident snapshots).
#[must_use]
pub fn recommended_holds(report: &AnomalyReport) -> Vec<u64> {
    report.recovery.hold_candidates.clone()
}

/// Pin snapshot sequence numbers as legal holds in `<vault>/daemon.json`
/// (`retention.hold`), preserving every other field. Idempotent:
/// existing holds are kept, returned sorted. With `dry_run` nothing is
/// written and `written` is false.
pub fn pin_snapshots(vault_dir: &Path, seqs: &[u64], dry_run: bool) -> Result<HoldReport> {
    let path = vault_dir.join(DAEMON_CONFIG_FILE);
    let mut doc: serde_json::Value = if path.exists() {
        serde_json::from_str(&fs::read_to_string(&path)?)?
    } else {
        serde_json::json!({})
    };
    let Some(root) = doc.as_object_mut() else {
        return Err(VaultError::Corrupt(format!(
            "{DAEMON_CONFIG_FILE}: expected a JSON object"
        )));
    };
    let retention_entry = root
        .entry("retention".to_string())
        .or_insert_with(|| serde_json::json!({}));
    if retention_entry.is_null() {
        *retention_entry = serde_json::json!({});
    }
    let Some(retention) = retention_entry.as_object_mut() else {
        return Err(VaultError::Corrupt(format!(
            "{DAEMON_CONFIG_FILE}: retention must be a JSON object"
        )));
    };
    let mut existing: BTreeSet<u64> = BTreeSet::new();
    if let Some(hold_value) = retention.get("hold") {
        let Some(items) = hold_value.as_array() else {
            return Err(VaultError::Corrupt(format!(
                "{DAEMON_CONFIG_FILE}: retention.hold must be an array of snapshot sequence numbers"
            )));
        };
        for item in items {
            let Some(seq) = item.as_u64() else {
                return Err(VaultError::Corrupt(format!(
                    "{DAEMON_CONFIG_FILE}: retention.hold must contain snapshot sequence numbers"
                )));
            };
            existing.insert(seq);
        }
    }
    let mut requested: Vec<u64> = seqs.to_vec();
    requested.sort_unstable();
    requested.dedup();
    let mut added = Vec::new();
    let mut already_held = Vec::new();
    for seq in &requested {
        if existing.contains(seq) {
            already_held.push(*seq);
        } else {
            added.push(*seq);
        }
    }
    let mut hold_set = existing.clone();
    hold_set.extend(added.iter().copied());
    let holds: Vec<u64> = hold_set.into_iter().collect();
    let written = if !dry_run && !added.is_empty() {
        retention.insert("hold".to_string(), serde_json::json!(holds));
        let text = serde_json::to_string_pretty(&doc)?;
        crate::vault::atomic_write(&path, text.as_bytes())?;
        true
    } else {
        false
    };
    if written {
        append_hold_audit(vault_dir, &added, false)?;
    }
    Ok(HoldReport {
        dry_run,
        requested,
        added,
        already_held,
        removed: Vec::new(),
        not_held: Vec::new(),
        holds,
        config_file: path.to_string_lossy().to_string(),
        written,
    })
}

/// Append snapshot hold/release events to the WORM ledger audit chain
/// (signed when the vault configures a signing identity).
fn append_hold_audit(vault_dir: &Path, changed: &[u64], released: bool) -> Result<()> {
    if changed.is_empty() {
        return Ok(());
    }
    let mut ledger = crate::worm::WormLedger::load(vault_dir)?;
    let signer = crate::worm::vault_audit_signer(vault_dir);
    let now = crate::now_ms();
    for seq in changed {
        ledger.record_hold(*seq, released, now, signer.as_ref())?;
    }
    ledger.save(vault_dir)
}

/// Read the legal holds recorded in `<vault>/daemon.json`
/// (`retention.hold`), sorted and unique. A missing file is empty.
pub fn list_holds(vault_dir: &Path) -> Result<Vec<u64>> {
    let path = vault_dir.join(DAEMON_CONFIG_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path)?)?;
    let Some(root) = doc.as_object() else {
        return Err(VaultError::Corrupt(format!(
            "{DAEMON_CONFIG_FILE}: expected a JSON object"
        )));
    };
    let Some(retention) = root.get("retention") else {
        return Ok(Vec::new());
    };
    if retention.is_null() {
        return Ok(Vec::new());
    }
    let Some(retention) = retention.as_object() else {
        return Err(VaultError::Corrupt(format!(
            "{DAEMON_CONFIG_FILE}: retention must be a JSON object"
        )));
    };
    let Some(hold_value) = retention.get("hold") else {
        return Ok(Vec::new());
    };
    let Some(items) = hold_value.as_array() else {
        return Err(VaultError::Corrupt(format!(
            "{DAEMON_CONFIG_FILE}: retention.hold must be an array of snapshot sequence numbers"
        )));
    };
    let mut holds = BTreeSet::new();
    for item in items {
        let Some(seq) = item.as_u64() else {
            return Err(VaultError::Corrupt(format!(
                "{DAEMON_CONFIG_FILE}: retention.hold must contain snapshot sequence numbers"
            )));
        };
        holds.insert(seq);
    }
    Ok(holds.into_iter().collect())
}

/// Release legal holds on snapshot sequence numbers: removes them from
/// `<vault>/daemon.json` `retention.hold`, preserving every other field.
/// Idempotent; with `dry_run` nothing is written and `written` is false.
pub fn unpin_snapshots(vault_dir: &Path, seqs: &[u64], dry_run: bool) -> Result<HoldReport> {
    let path = vault_dir.join(DAEMON_CONFIG_FILE);
    let mut doc: serde_json::Value = if path.exists() {
        serde_json::from_str(&fs::read_to_string(&path)?)?
    } else {
        serde_json::json!({})
    };
    let Some(root) = doc.as_object_mut() else {
        return Err(VaultError::Corrupt(format!(
            "{DAEMON_CONFIG_FILE}: expected a JSON object"
        )));
    };
    let retention_entry = root
        .entry("retention".to_string())
        .or_insert_with(|| serde_json::json!({}));
    if retention_entry.is_null() {
        *retention_entry = serde_json::json!({});
    }
    let Some(retention) = retention_entry.as_object_mut() else {
        return Err(VaultError::Corrupt(format!(
            "{DAEMON_CONFIG_FILE}: retention must be a JSON object"
        )));
    };
    let mut existing: BTreeSet<u64> = BTreeSet::new();
    if let Some(hold_value) = retention.get("hold") {
        let Some(items) = hold_value.as_array() else {
            return Err(VaultError::Corrupt(format!(
                "{DAEMON_CONFIG_FILE}: retention.hold must be an array of snapshot sequence numbers"
            )));
        };
        for item in items {
            let Some(seq) = item.as_u64() else {
                return Err(VaultError::Corrupt(format!(
                    "{DAEMON_CONFIG_FILE}: retention.hold must contain snapshot sequence numbers"
                )));
            };
            existing.insert(seq);
        }
    }
    let mut requested: Vec<u64> = seqs.to_vec();
    requested.sort_unstable();
    requested.dedup();
    let mut removed = Vec::new();
    let mut not_held = Vec::new();
    for seq in &requested {
        if existing.remove(seq) {
            removed.push(*seq);
        } else {
            not_held.push(*seq);
        }
    }
    let holds: Vec<u64> = existing.into_iter().collect();
    let written = if !dry_run && !removed.is_empty() {
        retention.insert("hold".to_string(), serde_json::json!(holds));
        let text = serde_json::to_string_pretty(&doc)?;
        crate::vault::atomic_write(&path, text.as_bytes())?;
        true
    } else {
        false
    };
    if written {
        append_hold_audit(vault_dir, &removed, true)?;
    }
    Ok(HoldReport {
        dry_run,
        requested,
        added: Vec::new(),
        already_held: Vec::new(),
        removed,
        not_held,
        holds,
        config_file: path.to_string_lossy().to_string(),
        written,
    })
}

/// Pin every pre-incident recovery point from `report` via the legal
/// hold mechanism.
pub fn apply_recommended_holds(
    vault_dir: &Path,
    report: &AnomalyReport,
    dry_run: bool,
) -> Result<HoldReport> {
    pin_snapshots(vault_dir, &recommended_holds(report), dry_run)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<_>>()?;
    entries.sort();
    for path in entries {
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            collect_files(&path, out)?;
        } else if meta.is_file() {
            out.push(path);
        }
        // Symlinks are never followed out of the scan root.
    }
    Ok(())
}

fn read_file_prefix(path: &Path, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let mut file = fs::File::open(path)?;
    let mut buf = vec![0u8; limit];
    let mut filled = 0usize;
    while filled < limit {
        let read = file.read(&mut buf[filled..])?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Scan a restored tree for suspicious artifacts: ransomware-style
/// extensions and near-random entropy in a bounded deterministic sample.
pub fn scan_restore_target(
    root: &Path,
    thresholds: &AnomalyThresholds,
) -> Result<RestoreTargetScan> {
    thresholds.validate()?;
    let mut paths: Vec<PathBuf> = Vec::new();
    collect_files(root, &mut paths)?;
    paths.sort();
    let mut total_bytes = 0u64;
    let mut suspicious: Vec<String> = Vec::new();
    let mut high_entropy: Vec<String> = Vec::new();
    let mut sampled = 0usize;
    let mut file_count = 0usize;
    for path in &paths {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if is_ignored(thresholds, &rel) {
            continue;
        }
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            continue;
        }
        file_count += 1;
        total_bytes = total_bytes.saturating_add(meta.len());
        let ext = file_extension(&rel);
        if is_suspicious_extension(ext.as_deref(), thresholds) {
            suspicious.push(rel.clone());
        }
        if sampled < thresholds.entropy_sample_files
            && meta.len() > 0
            && meta.len() <= thresholds.entropy_sample_max_file_bytes
        {
            let bytes = read_file_prefix(path, thresholds.entropy_sample_bytes)?;
            sampled += 1;
            if shannon_entropy(&bytes) >= thresholds.entropy_bits_threshold {
                high_entropy.push(rel.clone());
            }
        }
    }
    suspicious.sort();
    suspicious.dedup();
    high_entropy.sort();
    high_entropy.dedup();
    let mut evidence = Vec::new();
    if !suspicious.is_empty() {
        evidence.push(Evidence {
            kind: AnomalyKind::SuspiciousExtension,
            severity: Severity::High,
            from_seq: 0,
            to_seq: 0,
            metric: "suspicious_extension_files".to_string(),
            value: suspicious.len() as f64,
            threshold: thresholds.min_suspicious_extension_files as f64,
            detail: format!(
                "{} restored file(s) carry a ransomware-style extension",
                suspicious.len()
            ),
            sample_paths: sample_paths(&suspicious),
        });
    }
    if !high_entropy.is_empty() {
        let high_entropy_count = high_entropy.len();
        evidence.push(Evidence {
            kind: AnomalyKind::EntropySpike,
            severity: Severity::High,
            from_seq: 0,
            to_seq: 0,
            metric: "high_entropy_files".to_string(),
            value: high_entropy_count as f64,
            threshold: thresholds.min_entropy_spike_files as f64,
            detail: format!(
                "{high_entropy_count} of {sampled} sampled restored file(s) have \
                 >= {:.2} bits/byte entropy",
                thresholds.entropy_bits_threshold
            ),
            sample_paths: sample_paths(&high_entropy),
        });
    }
    let safe = suspicious.is_empty() && high_entropy.len() < thresholds.min_entropy_spike_files;
    Ok(RestoreTargetScan {
        root: root.to_string_lossy().to_string(),
        files: file_count,
        total_bytes,
        suspicious_extensions: suspicious.len(),
        suspicious_sample_paths: sample_paths(&suspicious),
        high_entropy_files: high_entropy.len(),
        high_entropy_sample_paths: sample_paths(&high_entropy),
        evidence,
        safe,
    })
}

/// One-command safe restore: restore the report's recommended clean
/// recovery point to `dest`, then scan the restored tree for
/// suspicious artifacts before use.
pub fn safe_restore(
    vault: &mut Vault,
    report: &AnomalyReport,
    dest: &Path,
    overwrite: bool,
    thresholds: &AnomalyThresholds,
) -> Result<SafeRestoreReport> {
    let seq = report.recovery.recommended_seq.ok_or_else(|| {
        VaultError::Corrupt("no clean recovery point available in the vault".to_string())
    })?;
    let restored = vault.restore(seq, None, dest, overwrite)?;
    let target_scan = scan_restore_target(dest, thresholds)?;
    let recovery_evidence: Vec<Evidence> = report
        .incidents
        .iter()
        .flat_map(|incident| incident.signals.iter().cloned())
        .collect();
    let safe = target_scan.safe;
    Ok(SafeRestoreReport {
        seq,
        dest: dest.to_string_lossy().to_string(),
        files: restored.files,
        bytes: restored.bytes,
        safe,
        target_scan,
        quarantined_snapshots: report.recovery.quarantined_snapshots.clone(),
        recovery_evidence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_distinguishes_constant_and_random_bytes() {
        assert!(shannon_entropy(&[]).abs() < 1e-12);
        assert!(shannon_entropy(&vec![0u8; 4096]).abs() < 1e-12);
        let pattern: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((shannon_entropy(&pattern) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn extensions_are_lowercased_and_dotfiles_ignored() {
        assert_eq!(file_extension("a/b/Photo.JPG"), Some("jpg".to_string()));
        assert_eq!(file_extension(".bashrc"), None);
        assert_eq!(file_extension("README"), None);
        assert_eq!(file_extension("archive.tar.gz"), Some("gz".to_string()));
    }

    #[test]
    fn thresholds_reject_bad_values() {
        let bad = AnomalyThresholds {
            mass_change_ratio: 1.5,
            ..AnomalyThresholds::default()
        };
        assert!(bad.validate().is_err());
        let bad = AnomalyThresholds {
            entropy_sample_files: 0,
            ..AnomalyThresholds::default()
        };
        assert!(bad.validate().is_err());
        let bad = AnomalyThresholds {
            churn_window_ms: 0,
            ..AnomalyThresholds::default()
        };
        assert!(bad.validate().is_err());
        assert!(AnomalyThresholds::default().validate().is_ok());
    }
}
