//! Source verification, snapshot export, and storage-cost estimates
//! (#300).
//!
//! `export_source` restores a source snapshot (`source:<id>` tag by
//! default) into a staging tree and exports the requested open format
//! (`native`, `eml`, `ics`, `json`, `csv`) into a destination directory
//! with byte-identical copies, a dry-run mode, and a conflict report.
//! `verify_source` cross-checks the mirror, the tracked item map, the
//! tombstone log, and the latest source snapshot. `estimate_source_cost`
//! projects monthly storage cost from the mirror's logical bytes using
//! the documented hot/warm/cold price table.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cost::PriceTable;
use crate::error::{Result, VaultError};
use crate::restore::RestoreOptions;
use crate::sigv4::sha256_hex;
use crate::tierpolicy::TierClass;
use crate::vault::{NodeKind, Vault};

use super::{
    source_dir, source_mirror_dir, SourceConfig, SourceItemState, SourceState, SourceTombstone,
    SOURCE_STATE_FILE, SOURCE_TAG_PREFIX,
};

/// Export format selector for [`export_source`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceExportFormat {
    /// Every mirrored file, byte-identical to the snapshot.
    #[default]
    Native,
    /// Only RFC 822 `.eml` messages.
    Eml,
    /// Only RFC 5545 `.ics` calendar events.
    Ics,
    /// Only JSON metadata sidecars.
    Json,
    /// A deterministic `manifest.csv` index of the snapshot plus any
    /// mirrored `.csv` files.
    Csv,
}

impl SourceExportFormat {
    /// Parse `native`, `eml`, `ics`, `json`, or `csv`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "native" | "all" => Some(Self::Native),
            "eml" => Some(Self::Eml),
            "ics" => Some(Self::Ics),
            "json" => Some(Self::Json),
            "csv" => Some(Self::Csv),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Eml => "eml",
            Self::Ics => "ics",
            Self::Json => "json",
            Self::Csv => "csv",
        }
    }

    fn matches(self, rel: &str) -> bool {
        let extension = rel.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        match self {
            Self::Native => true,
            Self::Eml => extension == "eml",
            Self::Ics => extension == "ics",
            Self::Json => extension == "json",
            Self::Csv => extension == "csv",
        }
    }
}

/// Options for [`export_source`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceExportOptions {
    /// Destination directory.
    pub to: PathBuf,
    /// Export format selector (default `native`).
    #[serde(default)]
    pub format: SourceExportFormat,
    /// Report planned writes and conflicts without touching the
    /// destination.
    #[serde(default)]
    pub dry_run: bool,
    /// Replace conflicting destination files (default: report and skip).
    #[serde(default)]
    pub overwrite: bool,
    /// Explicit snapshot sequence (default: latest `source:<id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<u64>,
}

impl Default for SourceExportOptions {
    fn default() -> Self {
        Self {
            to: PathBuf::new(),
            format: SourceExportFormat::Native,
            dry_run: false,
            overwrite: false,
            snapshot: None,
        }
    }
}

/// One exported (or would-be exported) file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceExportedFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    /// `exported`, `would_export`, or `manifest`.
    pub status: String,
}

/// One destination conflict (existing file differs from the snapshot).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceConflict {
    pub path: String,
    /// `exists-different-content` or `exists-not-a-file`.
    pub reason: String,
    pub source_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_size: Option<u64>,
}

/// Result of [`export_source`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceExportReport {
    pub source: String,
    pub snapshot: u64,
    pub format: SourceExportFormat,
    pub dry_run: bool,
    pub overwrite: bool,
    pub destination: String,
    pub files_exported: u64,
    pub files_unchanged: u64,
    pub bytes_written: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<SourceExportedFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<SourceConflict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
}

/// One mirror/state size mismatch found by [`verify_source`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSizeMismatch {
    pub path: String,
    pub expected: u64,
    pub actual: u64,
}

/// Result of [`verify_source`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceVerifyReport {
    pub source: String,
    pub snapshot: u64,
    pub mirror_files: u64,
    pub tracked_items: u64,
    pub checked_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub size_mismatches: Vec<SourceSizeMismatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tombstoned_present: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snapshot_missing_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snapshot_size_mismatches: Vec<SourceSizeMismatch>,
    pub ok: bool,
}

/// Projected monthly storage cost for one source's mirror.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SourceCostEstimate {
    pub source: String,
    pub files: u64,
    pub bytes: u64,
    pub hot_monthly_usd: f64,
    pub warm_monthly_usd: f64,
    pub cold_monthly_usd: f64,
}

struct StagingGuard(PathBuf);

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_staging_dir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "limnium-source-{name}-{}-{n}-{}",
        std::process::id(),
        crate::vault::now_ms()
    ))
}

fn configured_source(vault_dir: &Path, id: &str) -> Result<super::SourceEndpoint> {
    let config = SourceConfig::load(vault_dir)?;
    config.source(id).cloned().ok_or_else(|| {
        VaultError::Corrupt(format!("source `{id}` is not configured in sources.json"))
    })
}

fn latest_source_snapshot(vault: &Vault, id: &str) -> Option<u64> {
    let tag = format!("{SOURCE_TAG_PREFIX}{id}");
    vault
        .snapshots()
        .iter()
        .rev()
        .find(|entry| entry.tag == tag)
        .map(|entry| entry.seq)
}

fn collect_files(root: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let mut out = BTreeMap::new();
    if !root.exists() {
        return Ok(out);
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)?
            .filter_map(std::result::Result::ok)
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let metadata = std::fs::symlink_metadata(&path)?;
            if metadata.is_dir() {
                stack.push(path);
            } else if metadata.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|error| VaultError::Corrupt(error.to_string()))?
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, path);
            }
        }
    }
    Ok(out)
}

fn snapshot_file_sizes(vault: &Vault, seq: u64) -> Result<BTreeMap<String, u64>> {
    let tree = vault.snapshot_tree(seq)?;
    let mut out = BTreeMap::new();
    let mut stack: Vec<(String, &crate::vault::FileNode)> = tree
        .children
        .iter()
        .map(|child| (child.label.clone(), child))
        .collect();
    while let Some((prefix, node)) = stack.pop() {
        if node.kind == NodeKind::Dir {
            for child in &node.children {
                stack.push((format!("{prefix}/{}", child.label), child));
            }
        } else {
            out.insert(prefix, node.size);
        }
    }
    Ok(out)
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn csv_manifest(files: &BTreeMap<String, PathBuf>) -> Result<String> {
    let mut text = String::from("path,size,sha256\n");
    for (rel, path) in files {
        let bytes = std::fs::read(path)?;
        text.push_str(&csv_escape(rel));
        text.push(',');
        text.push_str(&bytes.len().to_string());
        text.push(',');
        text.push_str(&sha256_hex(&bytes));
        text.push('\n');
    }
    Ok(text)
}

/// Export a source snapshot into `options.to` in the requested open
/// format. Restores the snapshot into a private staging tree first, so
/// exports come from the vault's verified content (byte-identical).
#[allow(clippy::too_many_lines)]
pub fn export_source(
    vault: &mut Vault,
    id: &str,
    options: &SourceExportOptions,
) -> Result<SourceExportReport> {
    let _ = configured_source(vault.dir(), id)?;
    if options.to.as_os_str().is_empty() {
        return Err(VaultError::InvalidInput(
            "source export requires a destination directory".to_string(),
        ));
    }
    let seq = match options.snapshot {
        Some(seq) => {
            if !vault.snapshots().iter().any(|entry| entry.seq == seq) {
                return Err(VaultError::SnapshotNotFound(seq));
            }
            seq
        }
        None => latest_source_snapshot(vault, id).ok_or_else(|| {
            VaultError::Corrupt(format!(
                "source `{id}` has no snapshot yet (run `limnium source sync`)"
            ))
        })?,
    };
    let staging = temp_staging_dir("export");
    let _guard = StagingGuard(staging.clone());
    std::fs::create_dir_all(&staging)?;
    vault.restore_with(
        seq,
        None,
        &staging,
        &RestoreOptions {
            overwrite: true,
            ..RestoreOptions::default()
        },
    )?;
    let restored = collect_files(&staging)?;

    let mut report = SourceExportReport {
        source: id.to_string(),
        snapshot: seq,
        format: options.format,
        dry_run: options.dry_run,
        overwrite: options.overwrite,
        destination: options.to.to_string_lossy().to_string(),
        files_exported: 0,
        files_unchanged: 0,
        bytes_written: 0,
        files: Vec::new(),
        conflicts: Vec::new(),
        manifest_path: None,
    };
    if !options.dry_run {
        std::fs::create_dir_all(&options.to)?;
    }

    if options.format == SourceExportFormat::Csv {
        let manifest = csv_manifest(&restored)?;
        let rel = "manifest.csv";
        let target = options.to.join(rel);
        let status = write_export_file(&target, manifest.as_bytes(), options, &mut report, rel)?;
        if let Some(status) = status {
            report.manifest_path = Some(target.to_string_lossy().to_string());
            report.files_exported += 1;
            report.bytes_written = report
                .bytes_written
                .saturating_add(u64::try_from(manifest.len()).unwrap_or(u64::MAX));
            report.files.push(SourceExportedFile {
                path: rel.to_string(),
                size: u64::try_from(manifest.len()).unwrap_or(u64::MAX),
                sha256: sha256_hex(manifest.as_bytes()),
                status,
            });
        }
    }

    for (rel, path) in &restored {
        if !options.format.matches(rel) {
            continue;
        }
        let bytes = std::fs::read(path)?;
        let target = options.to.join(rel);
        let status = write_export_file(&target, &bytes, options, &mut report, rel)?;
        if let Some(status) = status {
            report.files_exported += 1;
            report.bytes_written = report
                .bytes_written
                .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            report.files.push(SourceExportedFile {
                path: rel.clone(),
                size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                sha256: sha256_hex(&bytes),
                status,
            });
        }
    }
    Ok(report)
}

fn write_export_file(
    target: &Path,
    bytes: &[u8],
    options: &SourceExportOptions,
    report: &mut SourceExportReport,
    rel: &str,
) -> Result<Option<String>> {
    if let Ok(existing) = std::fs::symlink_metadata(target) {
        if !existing.is_file() {
            report.conflicts.push(SourceConflict {
                path: rel.to_string(),
                reason: "exists-not-a-file".to_string(),
                source_size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                destination_size: None,
            });
            return Ok(None);
        }
        let current = std::fs::read(target)?;
        if current == bytes {
            report.files_unchanged += 1;
            return Ok(None);
        }
        if !options.overwrite {
            report.conflicts.push(SourceConflict {
                path: rel.to_string(),
                reason: "exists-different-content".to_string(),
                source_size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                destination_size: Some(u64::try_from(current.len()).unwrap_or(u64::MAX)),
            });
            return Ok(None);
        }
    }
    if options.dry_run {
        return Ok(Some("would_export".to_string()));
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    crate::vault::atomic_write(target, bytes)?;
    Ok(Some("exported".to_string()))
}

/// Verify that a source's mirror, tracked item state, tombstones, and
/// latest snapshot agree.
#[allow(clippy::too_many_lines)]
pub fn verify_source(vault: &mut Vault, id: &str) -> Result<SourceVerifyReport> {
    let endpoint = configured_source(vault.dir(), id)?;
    let state_path = source_dir(vault.dir(), id).join(SOURCE_STATE_FILE);
    if !state_path.exists() {
        return Err(VaultError::Corrupt(format!(
            "source `{id}` has not been synced yet (no state.json)"
        )));
    }
    let state = SourceState::load(&state_path, id, endpoint.kind)
        .map_err(|error| VaultError::Corrupt(format!("source `{id}`: {error}")))?;
    let mirror_root = source_mirror_dir(vault.dir(), id);
    let mirror = collect_files(&mirror_root)?;
    let snapshot = latest_source_snapshot(vault, id)
        .ok_or_else(|| VaultError::Corrupt(format!("source `{id}` has no snapshot yet")))?;
    let snapshot_sizes = snapshot_file_sizes(vault, snapshot)?;

    let mut report = SourceVerifyReport {
        source: id.to_string(),
        snapshot,
        mirror_files: u64::try_from(mirror.len()).unwrap_or(u64::MAX),
        tracked_items: u64::try_from(state.items.len()).unwrap_or(u64::MAX),
        checked_bytes: 0,
        missing_paths: Vec::new(),
        size_mismatches: Vec::new(),
        tombstoned_present: Vec::new(),
        snapshot_missing_paths: Vec::new(),
        snapshot_size_mismatches: Vec::new(),
        ok: false,
    };
    let mut rel_display: Vec<(&String, &SourceItemState)> = state.items.iter().collect();
    rel_display.sort_by_key(|(key, _)| key.as_str());
    for (_, item) in rel_display {
        report.checked_bytes = report.checked_bytes.saturating_add(item.size);
        match mirror.get(&item.path) {
            Some(path) => {
                let actual = std::fs::metadata(path).map_or(0, |metadata| metadata.len());
                if actual != item.size {
                    report.size_mismatches.push(SourceSizeMismatch {
                        path: item.path.clone(),
                        expected: item.size,
                        actual,
                    });
                }
            }
            None => report.missing_paths.push(item.path.clone()),
        }
        match snapshot_sizes.get(&item.path) {
            Some(&size) => {
                if size != item.size {
                    report.snapshot_size_mismatches.push(SourceSizeMismatch {
                        path: item.path.clone(),
                        expected: item.size,
                        actual: size,
                    });
                }
            }
            None => report.snapshot_missing_paths.push(item.path.clone()),
        }
    }
    let mut tombstones: Vec<&SourceTombstone> = state.tombstones.iter().collect();
    tombstones.sort();
    let mut seen_tombstones = std::collections::BTreeSet::new();
    for tombstone in tombstones {
        if mirror.contains_key(&tombstone.path) && seen_tombstones.insert(tombstone.path.clone()) {
            report.tombstoned_present.push(tombstone.path.clone());
        }
    }
    report.missing_paths.sort();
    report.missing_paths.dedup();
    report.size_mismatches.sort_by(|a, b| a.path.cmp(&b.path));
    report.tombstoned_present.sort();
    report.snapshot_missing_paths.sort();
    report.snapshot_missing_paths.dedup();
    report
        .snapshot_size_mismatches
        .sort_by(|a, b| a.path.cmp(&b.path));
    report.ok = report.missing_paths.is_empty()
        && report.size_mismatches.is_empty()
        && report.tombstoned_present.is_empty()
        && report.snapshot_missing_paths.is_empty()
        && report.snapshot_size_mismatches.is_empty();
    Ok(report)
}

/// Projected monthly storage cost for a source's mirror using the
/// documented hot/warm/cold price table (logical bytes, decimal GB).
pub fn estimate_source_cost(vault_dir: &Path, id: &str) -> Result<SourceCostEstimate> {
    let _ = configured_source(vault_dir, id)?;
    let mirror = collect_files(&source_mirror_dir(vault_dir, id))?;
    let mut bytes = 0u64;
    for path in mirror.values() {
        bytes = bytes.saturating_add(std::fs::metadata(path).map_or(0, |m| m.len()));
    }
    let table = PriceTable::indicative();
    Ok(SourceCostEstimate {
        source: id.to_string(),
        files: u64::try_from(mirror.len()).unwrap_or(u64::MAX),
        bytes,
        hot_monthly_usd: table.monthly_storage_usd(TierClass::Hot, bytes),
        warm_monthly_usd: table.monthly_storage_usd(TierClass::Warm, bytes),
        cold_monthly_usd: table.monthly_storage_usd(TierClass::Cold, bytes),
    })
}

/// Alias for [`estimate_source_cost`].
pub fn source_cost_estimate(vault_dir: &Path, id: &str) -> Result<SourceCostEstimate> {
    estimate_source_cost(vault_dir, id)
}

/// Source ids whose configured daemon cadence (`sync_every_secs`) is due
/// at `now_ms`, in deterministic id order. Sources without a cadence are
/// never scheduled; a source that has never synced is due immediately.
pub fn scheduled_source_ids(vault_dir: &Path, now_ms: u64) -> Result<Vec<String>> {
    let config = SourceConfig::load(vault_dir)?;
    let mut due = Vec::new();
    for endpoint in &config.sources {
        let Some(every) = endpoint.sync_every_secs else {
            continue;
        };
        let state_path = source_dir(vault_dir, &endpoint.id).join(SOURCE_STATE_FILE);
        let last = if state_path.exists() {
            SourceState::load(&state_path, &endpoint.id, endpoint.kind)
                .ok()
                .and_then(|state| state.last_sync_ms)
        } else {
            None
        };
        let interval = every.saturating_mul(1_000);
        if last.is_none_or(|last| now_ms.saturating_sub(last) >= interval) {
            due.push(endpoint.id.clone());
        }
    }
    due.sort();
    Ok(due)
}
