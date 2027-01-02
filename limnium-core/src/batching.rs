//! Bounded-memory batch backup orchestration (#344).
//!
//! The engine writer retains a snapshot's new chunk plaintexts,
//! compressed drops and packed slab bytes in memory until that
//! snapshot is assembled. A single snapshot of a source much larger
//! than the safe working set would therefore accumulate the whole
//! source in RAM (the pre-fix 27 GiB Movies backup exceeded 30 GiB
//! RSS). This module bounds a backup of ANY source size:
//!
//! 1. It partitions the source into deterministic size- and
//!    memory-bounded batches (logical bytes, per-file metadata and the
//!    calibrated 2x engine working-set model all fit the budget).
//! 2. It maintains a persistent staging mirror on the source volume
//!    (APFS `clonefile` on macOS, zero-space hard links elsewhere,
//!    copy fallback only if neither is available).
//! 3. It grows that mirror one batch at a time and snapshots it with
//!    the engine's stat-tuple carry-forward: previously staged batches
//!    are referenced without reading or recompressing their bytes, so
//!    only the current batch's new data is held in memory.
//! 4. The last snapshot contains every file at its exact source path
//!    and is tagged with the user's tag; intermediate snapshots are
//!    clearly tagged `<tag>-partN` checkpoints. A crash-safe manifest
//!    under `<vault>/batches/` records each committed batch, its
//!    staging root and the final sequence number so an interrupted run
//!    resumes (or starts a fresh run when the staging tree is gone).
//!
//! Every committed batch is guarded against the same memory budget as
//! a single snapshot. Failed batches sweep unregistered slab/temp
//! files, and a resumed run sweeps leftovers from a killed process
//! before continuing. The product binaries install
//! [`crate::MmapLargeAllocator`] so freed large snapshot buffers are
//! returned to the OS between batches instead of accumulating in RSS.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, FileTimes};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::exclusions::ExclusionRules;
use crate::policy::{
    default_snapshot_memory_budget_bytes, snapshot_safe_logical_bytes,
    snapshot_worst_case_memory_bytes,
};
use crate::preflight::DEFAULT_PREFLIGHT_TARGET_BATCH_BYTES;
use crate::vault::{now_ms, SnapshotEntry, SnapshotOptions, SnapshotProgress, Vault};

/// Current batch manifest layout version.
pub const BATCH_MANIFEST_VERSION: u32 = 2;
/// Directory under the vault holding batch manifests.
pub const BATCH_MANIFEST_DIR: &str = "batches";
/// Prefix of staging mirror directories created beside the source.
pub const STAGING_DIR_PREFIX: &str = ".limnium-batch-stage-";

/// Per-batch processing state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BatchStatus {
    Pending,
    Committed,
    Failed,
}

/// Whole-run processing state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BatchRunStatus {
    InProgress,
    Complete,
    Failed,
}

/// One planned batch: which source-relative roots it adds to the
/// cumulative staging mirror, its size estimate, and (once committed)
/// its snapshot sequence number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchManifestEntry {
    /// 1-based batch ordinal in deterministic source-walk order.
    pub index: usize,
    /// Snapshot tag for this batch: `<tag>-partN` for intermediate
    /// checkpoints; the user's `<tag>` for the final complete snapshot.
    pub tag: String,
    /// Source-relative roots added by this batch (regular files,
    /// symlinks, or directories). Empty only for a whole-source unit.
    #[serde(default)]
    pub roots: Vec<String>,
    pub files: u64,
    pub logical_bytes: u64,
    pub worst_case_memory_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub status: BatchStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Crash-safe manifest of one bounded-memory backup run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchBackupManifest {
    pub version: u32,
    pub batch_id: String,
    pub source: String,
    pub tag: String,
    /// User exclusion rules applied by both planning and staging.
    #[serde(default)]
    pub exclusions: ExclusionRules,
    pub memory_budget_bytes: u64,
    pub target_batch_bytes: u64,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub status: BatchRunStatus,
    /// Persistent staging mirror path (beside the source or in the OS
    /// temp directory), kept across failures for resume and removed
    /// after the final snapshot commits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_root: Option<String>,
    pub batches: Vec<BatchManifestEntry>,
    pub total_files: u64,
    pub total_logical_bytes: u64,
    /// Sequence number of the final complete snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_seq: Option<u64>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Options for planning a bounded-memory batch backup.
#[derive(Clone, Debug)]
pub struct BatchBackupOptions {
    /// Override the single-snapshot memory budget in bytes.
    pub memory_budget_bytes: Option<u64>,
    /// Override the per-batch logical target in bytes.
    pub target_batch_bytes: Option<u64>,
    /// User exclusion rules applied before partitioning.
    pub exclusions: ExclusionRules,
    /// Hard stop for entries walked.
    pub max_entries: u64,
}

impl Default for BatchBackupOptions {
    fn default() -> Self {
        Self {
            memory_budget_bytes: None,
            target_batch_bytes: None,
            exclusions: ExclusionRules::default(),
            max_entries: 5_000_000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NodeKind {
    Dir,
    File,
    Symlink,
    Other,
}

#[derive(Clone, Debug)]
struct SourceNode {
    rel: String,
    size: u64,
    files: u64,
    kind: NodeKind,
    children: Vec<SourceNode>,
}

#[derive(Clone, Debug)]
struct Unit {
    rel: String,
    files: u64,
    size: u64,
}

struct TreeScan<'a> {
    options: &'a BatchBackupOptions,
    entries: u64,
    truncated: bool,
}

impl TreeScan<'_> {
    fn scan(&mut self, path: &Path, rel: &str) -> Option<SourceNode> {
        if self.truncated {
            return None;
        }
        self.entries = self.entries.saturating_add(1);
        if self.entries > self.options.max_entries {
            self.truncated = true;
            return None;
        }
        let metadata = fs::symlink_metadata(path).ok()?;
        let file_type = metadata.file_type();
        if !rel.is_empty() && self.options.exclusions.matches_path(rel) {
            return None;
        }
        if file_type.is_symlink() {
            return Some(SourceNode {
                rel: rel.to_string(),
                size: 0,
                files: 0,
                kind: NodeKind::Symlink,
                children: Vec::new(),
            });
        }
        if file_type.is_dir() {
            let mut children = Vec::new();
            let mut size = 0u64;
            let mut files = 0u64;
            if let Ok(read_dir) = fs::read_dir(path) {
                let mut names: Vec<PathBuf> = read_dir.flatten().map(|e| e.path()).collect();
                names.sort();
                for child_path in names {
                    let Some(name) = child_path.file_name() else {
                        continue;
                    };
                    let child_rel = if rel.is_empty() {
                        name.to_string_lossy().to_string()
                    } else {
                        format!("{rel}/{}", name.to_string_lossy())
                    };
                    if let Some(child) = self.scan(&child_path, &child_rel) {
                        size = size.saturating_add(child.size);
                        files = files.saturating_add(child.files);
                        children.push(child);
                    }
                }
            }
            return Some(SourceNode {
                rel: rel.to_string(),
                size,
                files,
                kind: NodeKind::Dir,
                children,
            });
        }
        if file_type.is_file() {
            let len = metadata.len();
            if self.options.exclusions.size_excludes(len) {
                return None;
            }
            return Some(SourceNode {
                rel: rel.to_string(),
                size: len,
                files: 1,
                kind: NodeKind::File,
                children: Vec::new(),
            });
        }
        Some(SourceNode {
            rel: rel.to_string(),
            size: 0,
            files: 0,
            kind: NodeKind::Other,
            children: Vec::new(),
        })
    }
}

fn normalized_source(source: &Path) -> String {
    fs::canonicalize(source).map_or_else(
        |_| source.to_string_lossy().to_string(),
        |path| path.to_string_lossy().to_string(),
    )
}

fn batch_id(now_ms: u64, source: &str, tag: &str) -> String {
    let mut state = now_ms ^ u64::from(std::process::id());
    for byte in source.bytes().chain(std::iter::once(0)).chain(tag.bytes()) {
        state ^= u64::from(byte);
        state = state.wrapping_mul(0x0000_0100_0000_01B3);
    }
    format!("{now_ms:013}-{state:016x}")
}

fn collect_units(node: &SourceNode, target: u64, budget: u64, units: &mut Vec<Unit>) -> Result<()> {
    let worst = snapshot_worst_case_memory_bytes(node.size, node.files);
    if node.kind == NodeKind::Dir && node.size <= target && worst <= budget {
        units.push(Unit {
            rel: node.rel.clone(),
            files: node.files,
            size: node.size,
        });
        return Ok(());
    }
    match node.kind {
        NodeKind::Dir => {
            if node.size == 0 {
                units.push(Unit {
                    rel: node.rel.clone(),
                    files: 0,
                    size: 0,
                });
                return Ok(());
            }
            for child in &node.children {
                collect_units(child, target, budget, units)?;
            }
        }
        NodeKind::File | NodeKind::Symlink => {
            if worst > budget {
                let safe_logical = snapshot_safe_logical_bytes(budget);
                return Err(VaultError::InvalidInput(format!(
                    "file `{}` ({} bytes) needs a worst-case snapshot working set of {} bytes, above the {} memory budget; raise --memory-budget or exclude this file (safe logical limit is about {} bytes)",
                    node.rel,
                    node.size,
                    worst,
                    budget,
                    safe_logical
                )));
            }
            units.push(Unit {
                rel: node.rel.clone(),
                files: node.files,
                size: node.size,
            });
        }
        NodeKind::Other => {
            return Err(VaultError::InvalidInput(format!(
                "special file `{}` (socket/FIFO/device) cannot be included in an automatic batch backup; exclude or remove it first",
                node.rel
            )));
        }
    }
    Ok(())
}

fn pack_units(units: &[Unit], target: u64, budget: u64) -> Vec<Vec<Unit>> {
    let mut batches: Vec<Vec<Unit>> = Vec::new();
    let mut current: Vec<Unit> = Vec::new();
    let mut current_bytes = 0u64;
    let mut current_files = 0u64;
    for unit in units {
        if !current.is_empty() {
            let next_bytes = current_bytes.saturating_add(unit.size);
            let next_files = current_files.saturating_add(unit.files);
            if next_bytes > target
                || snapshot_worst_case_memory_bytes(next_bytes, next_files) > budget
            {
                batches.push(std::mem::take(&mut current));
                current_bytes = 0;
                current_files = 0;
            }
        }
        current_bytes = current_bytes.saturating_add(unit.size);
        current_files = current_files.saturating_add(unit.files);
        current.push(unit.clone());
        // A single oversized unit (a file larger than the logical
        // target but within the memory budget) occupies its own batch.
        if unit.size > target {
            batches.push(std::mem::take(&mut current));
            current_bytes = 0;
            current_files = 0;
        }
    }
    if !current.is_empty() {
        batches.push(current);
    }
    if batches.is_empty() {
        batches.push(Vec::new());
    }
    batches
}

fn build_manifest_entries(
    packed: Vec<Vec<Unit>>,
    tag: &str,
    budget: u64,
) -> Result<Vec<BatchManifestEntry>> {
    let multi = packed.len() > 1;
    let total_batches = packed.len();
    let mut entries = Vec::with_capacity(total_batches);
    for (position, units) in packed.into_iter().enumerate() {
        let index = position + 1;
        let files = units.iter().map(|unit| unit.files).sum::<u64>();
        let logical_bytes = units.iter().map(|unit| unit.size).sum::<u64>();
        let worst_case_memory_bytes = snapshot_worst_case_memory_bytes(logical_bytes, files);
        if worst_case_memory_bytes > budget {
            return Err(VaultError::InvalidInput(format!(
                "batch {index} worst-case memory {worst_case_memory_bytes} exceeds budget {budget}; raise --memory-budget or lower the batch target"
            )));
        }
        let roots = units
            .iter()
            .map(|unit| unit.rel.clone())
            .filter(|rel| !rel.is_empty())
            .collect();
        entries.push(BatchManifestEntry {
            index,
            tag: if multi && index != total_batches {
                format!("{tag}-part{index}")
            } else {
                tag.to_string()
            },
            roots,
            files,
            logical_bytes,
            worst_case_memory_bytes,
            seq: None,
            status: BatchStatus::Pending,
            error: None,
        });
    }
    Ok(entries)
}

fn resolve_target(options: &BatchBackupOptions, budget: u64) -> u64 {
    let safe_logical = snapshot_safe_logical_bytes(budget);
    options
        .target_batch_bytes
        .map_or_else(
            || DEFAULT_PREFLIGHT_TARGET_BATCH_BYTES.min(safe_logical),
            |value| value.min(safe_logical),
        )
        .max(1)
}

/// Plan deterministic bounded batches for `source` without writing
/// anything. A source that fits the safe batch target yields a single
/// whole-source entry; callers should take the ordinary single-snapshot
/// path in that case.
pub fn plan_batch_backup(
    source: &Path,
    tag: &str,
    options: &BatchBackupOptions,
) -> Result<BatchBackupManifest> {
    let metadata = fs::metadata(source)?;
    if !metadata.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "backup source is not a directory: {}",
            source.display()
        )));
    }
    options.exclusions.validate()?;
    let budget = options
        .memory_budget_bytes
        .unwrap_or_else(default_snapshot_memory_budget_bytes);
    let safe_logical = snapshot_safe_logical_bytes(budget);
    if safe_logical == 0 {
        return Err(VaultError::InvalidInput(format!(
            "memory budget {budget} bytes is too small for the fixed working-set overhead"
        )));
    }
    let target = resolve_target(options, budget);
    let mut scan = TreeScan {
        options,
        entries: 0,
        truncated: false,
    };
    let root = scan.scan(source, "").ok_or_else(|| {
        VaultError::InvalidInput(format!("cannot scan source {}", source.display()))
    })?;
    if scan.truncated {
        return Err(VaultError::InvalidInput(format!(
            "source walk truncated at {} entries; raise the batch planner entry limit or split the source",
            options.max_entries
        )));
    }
    let mut units = Vec::new();
    collect_units(&root, target, budget, &mut units)?;
    let packed = pack_units(&units, target, budget);
    let entries = build_manifest_entries(packed, tag, budget)?;
    let total_files = entries.iter().map(|entry| entry.files).sum();
    let total_logical_bytes = entries.iter().map(|entry| entry.logical_bytes).sum();
    let created = now_ms();
    let source_key = normalized_source(source);
    let mut warnings = Vec::new();
    if entries.len() > 1 {
        warnings.push(format!(
            "source exceeds the safe single-snapshot working set; planned {} memory-bounded batches of at most {} logical bytes each (batch target {} bytes, memory budget {} bytes). Intermediate snapshots are tagged `<tag>-partN`; the final snapshot (tag `{tag}`) is complete. Snapshot data is staged with clones/hard links and previous batches are carried forward",
            entries.len(),
            safe_logical,
            target,
            budget
        ));
        warnings.push(
            "auto-batched backups disable platform extended-metadata capture (birthtime/BSD flags) for staged snapshots; file contents, paths, mtimes, permissions and user xattrs are preserved"
                .to_string(),
        );
        warnings.push(
            "large sources are captured batch by batch; avoid modifying the source while the backup runs for a consistent point-in-time tree"
                .to_string(),
        );
    }
    Ok(BatchBackupManifest {
        version: BATCH_MANIFEST_VERSION,
        batch_id: batch_id(created, &source_key, tag),
        source: source_key,
        tag: tag.to_string(),
        exclusions: options.exclusions.clone(),
        memory_budget_bytes: budget,
        target_batch_bytes: target,
        created_ms: created,
        updated_ms: created,
        status: BatchRunStatus::InProgress,
        staging_root: None,
        batches: entries,
        total_files,
        total_logical_bytes,
        final_seq: None,
        warnings,
    })
}

fn manifest_dir(vault_dir: &Path) -> PathBuf {
    vault_dir.join(BATCH_MANIFEST_DIR)
}

/// Path where a batch manifest is persisted.
#[must_use]
pub fn batch_manifest_path(vault_dir: &Path, batch_id: &str) -> PathBuf {
    manifest_dir(vault_dir).join(format!("{batch_id}.json"))
}

/// Persist `manifest` atomically under `<vault>/batches/`.
pub fn save_batch_manifest(vault_dir: &Path, manifest: &BatchBackupManifest) -> Result<PathBuf> {
    let dir = manifest_dir(vault_dir);
    fs::create_dir_all(&dir)?;
    let path = batch_manifest_path(vault_dir, &manifest.batch_id);
    let text = serde_json::to_string_pretty(manifest)?;
    crate::vault::atomic_write(&path, text.as_bytes())?;
    Ok(path)
}

fn temp_root() -> PathBuf {
    let temp = std::env::temp_dir();
    fs::canonicalize(&temp).unwrap_or(temp)
}

fn staging_root_allowed(source_abs: &Path, root: &Path) -> bool {
    let Some(name) = root.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !name.starts_with(STAGING_DIR_PREFIX) {
        return false;
    }
    if root == source_abs || root.starts_with(source_abs) {
        return false;
    }
    let Some(parent) = root.parent() else {
        return false;
    };
    let source_parent = source_abs.parent();
    if Some(parent) == source_parent {
        return true;
    }
    parent == temp_root().as_path()
}

/// Remove staging mirrors left behind by a completed manifest (for
/// example a process killed between marking the run complete and
/// deleting the mirror). Only paths matching this module's staging
/// naming and location rules are ever removed.
fn sweep_completed_staging(vault_dir: &Path, source_abs: &Path) {
    let dir = manifest_dir(vault_dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(mut manifest) = serde_json::from_str::<BatchBackupManifest>(&text) else {
            continue;
        };
        if manifest.status != BatchRunStatus::Complete {
            continue;
        }
        let Some(root) = manifest.staging_root.as_deref().map(PathBuf::from) else {
            continue;
        };
        if !staging_root_allowed(source_abs, &root) {
            continue;
        }
        let removed = if root.exists() {
            fs::remove_dir_all(&root).is_ok()
        } else {
            true
        };
        if removed {
            manifest.staging_root = None;
            manifest.updated_ms = now_ms();
            let _ = save_batch_manifest(vault_dir, &manifest);
        }
    }
}

/// Find the newest resumable (in-progress or failed) batch manifest for
/// the same canonical source, tag, exclusions, budget and target whose
/// staging mirror still exists.
pub fn find_resumable_batch_manifest(
    vault_dir: &Path,
    source: &Path,
    tag: &str,
    options: &BatchBackupOptions,
) -> Result<Option<BatchBackupManifest>> {
    let dir = manifest_dir(vault_dir);
    if !dir.is_dir() {
        return Ok(None);
    }
    let source_key = normalized_source(source);
    let source_abs = PathBuf::from(&source_key);
    let budget = options
        .memory_budget_bytes
        .unwrap_or_else(default_snapshot_memory_budget_bytes);
    let target = resolve_target(options, budget);
    let mut best: Option<BatchBackupManifest> = None;
    for entry in fs::read_dir(&dir)?.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<BatchBackupManifest>(&text) else {
            continue;
        };
        if manifest.version != BATCH_MANIFEST_VERSION
            || manifest.source != source_key
            || manifest.tag != tag
            || manifest.exclusions != options.exclusions
            || manifest.memory_budget_bytes != budget
            || manifest.target_batch_bytes != target
            || manifest.status == BatchRunStatus::Complete
        {
            continue;
        }
        let staging_present = manifest
            .staging_root
            .as_deref()
            .map(PathBuf::from)
            .is_some_and(|root| staging_root_allowed(&source_abs, &root) && root.is_dir());
        if !staging_present {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|current| manifest.updated_ms > current.updated_ms)
        {
            best = Some(manifest);
        }
    }
    Ok(best)
}

/// Progress event emitted around each batch snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchProgressEvent {
    pub batch_index: usize,
    pub batch_total: usize,
    pub tag: String,
    pub files: u64,
    pub logical_bytes: u64,
    pub seq: Option<u64>,
    pub skipped_resume: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct StagedStats {
    files: u64,
    logical_bytes: u64,
}

fn create_staging_root(source_abs: &Path, batch_id: &str) -> Result<PathBuf> {
    let name = format!("{STAGING_DIR_PREFIX}{batch_id}");
    let mut candidates = Vec::new();
    if let Some(parent) = source_abs.parent() {
        if !parent.as_os_str().is_empty() {
            candidates.push(parent.to_path_buf());
        }
    }
    let temp = temp_root();
    if !candidates.contains(&temp) {
        candidates.push(temp);
    }
    let mut last_error = None;
    for parent in candidates {
        let root = parent.join(&name);
        if !staging_root_allowed(source_abs, &root) {
            continue;
        }
        match fs::create_dir(&root) {
            Ok(()) => return Ok(root),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && root.is_dir() => {
                return Ok(root);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.map_or_else(
        || {
            VaultError::InvalidInput(format!(
                "cannot create a batch staging directory for {}",
                source_abs.display()
            ))
        },
        VaultError::Io,
    ))
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn clone_file(src: &Path, dst: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let (Ok(src_c), Ok(dst_c)) = (
        CString::new(src.as_os_str().as_bytes()),
        CString::new(dst.as_os_str().as_bytes()),
    ) else {
        return false;
    };
    // SAFETY: both paths are valid NUL-terminated C strings; `clonefile`
    // creates a copy-on-write clone at `dst` and never reads or writes
    // beyond them. Failure (cross-device, unsupported fs) returns -1.
    unsafe { libc::clonefile(src_c.as_ptr(), dst_c.as_ptr(), 0) == 0 }
}

fn materialize_file(src: &Path, dst: &Path, len: u64) -> Result<bool> {
    #[cfg(target_os = "macos")]
    if clone_file(src, dst) {
        return Ok(false);
    }
    if fs::hard_link(src, dst).is_ok() {
        return Ok(false);
    }
    // Copy fallback: only when neither clone nor hard link is available.
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    if let Ok(free) = crate::policy::available_space_bytes(parent) {
        if free < len {
            return Err(VaultError::InvalidInput(format!(
                "staging fallback copy of {} needs {len} bytes but the staging volume has {free} free bytes; free space or place the source on a filesystem that supports clones/links",
                src.display()
            )));
        }
    }
    fs::copy(src, dst)?;
    let meta = fs::metadata(src)?;
    let mut times = FileTimes::new();
    if let Ok(modified) = meta.modified() {
        times = times.set_modified(modified);
    }
    if let Ok(accessed) = meta.accessed() {
        times = times.set_accessed(accessed);
    }
    if let Ok(file) = fs::OpenOptions::new().write(true).open(dst) {
        let _ = file.set_times(times);
    }
    Ok(true)
}

#[allow(clippy::permissions_set_readonly_false)] // Windows-only branch clearing the readonly attribute
fn ensure_dir_writable(dir: &Path) -> Result<()> {
    let meta = fs::metadata(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode();
        if mode & 0o700 != 0o700 {
            let mut perms = meta.permissions();
            perms.set_mode(mode | 0o700);
            fs::set_permissions(dir, perms)?;
        }
    }
    #[cfg(windows)]
    {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            fs::set_permissions(dir, perms)?;
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = meta;
    Ok(())
}

fn dir_times(meta: &fs::Metadata) -> FileTimes {
    let mut times = FileTimes::new();
    if let Ok(modified) = meta.modified() {
        times = times.set_modified(modified);
    }
    if let Ok(accessed) = meta.accessed() {
        times = times.set_accessed(accessed);
    }
    times
}

#[cfg(unix)]
fn restore_staged_dir_times(dst_dir: &Path, meta: &fs::Metadata) {
    // Directory mtimes are part of snapshot metadata; File::open can
    // open a directory read-only on unix.
    if let Ok(dir) = fs::File::open(dst_dir) {
        let _ = dir.set_times(dir_times(meta));
    }
}

#[cfg(windows)]
fn restore_staged_dir_times(dst_dir: &Path, meta: &fs::Metadata) {
    use std::os::windows::fs::{FileTimesExt as _, OpenOptionsExt as _};
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES,
    };
    let access = FILE_READ_ATTRIBUTES.0 | FILE_WRITE_ATTRIBUTES.0;
    let Ok(dir) = fs::OpenOptions::new()
        .access_mode(access)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(dst_dir)
    else {
        return;
    };
    let mut times = dir_times(meta);
    if let Ok(created) = meta.created() {
        times = times.set_created(created);
    }
    let _ = dir.set_times(times);
}

#[cfg(not(any(unix, windows)))]
fn restore_staged_dir_times(_dst_dir: &Path, _meta: &fs::Metadata) {}

fn sync_dir_metadata(src_dir: &Path, dst_dir: &Path) -> Result<()> {
    let meta = fs::metadata(src_dir)?;
    fs::set_permissions(dst_dir, meta.permissions())?;
    restore_staged_dir_times(dst_dir, &meta);
    Ok(())
}

fn ensure_ancestor_dirs(
    source_abs: &Path,
    staging: &Path,
    rel: &str,
    dirs: &mut BTreeMap<PathBuf, PathBuf>,
) -> Result<()> {
    let components: Vec<&str> = rel.split('/').filter(|part| !part.is_empty()).collect();
    if components.len() <= 1 {
        return Ok(());
    }
    let mut current = String::new();
    for component in &components[..components.len() - 1] {
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(component);
        let src_dir = source_abs.join(&current);
        let dst_dir = staging.join(&current);
        if !dst_dir.exists() {
            fs::create_dir(&dst_dir)?;
        }
        ensure_dir_writable(&dst_dir)?;
        dirs.insert(dst_dir, src_dir);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn stage_node(
    source_abs: &Path,
    staging: &Path,
    rel: &str,
    rules: &ExclusionRules,
    dirs: &mut BTreeMap<PathBuf, PathBuf>,
    copy_fallback: &mut bool,
    stats: &mut StagedStats,
) -> Result<()> {
    if !rel.is_empty() && rules.matches_path(rel) {
        return Ok(());
    }
    let src = if rel.is_empty() {
        source_abs.to_path_buf()
    } else {
        source_abs.join(rel)
    };
    let dst = if rel.is_empty() {
        staging.to_path_buf()
    } else {
        staging.join(rel)
    };
    let meta = fs::symlink_metadata(&src)?;
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        if rel.is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "backup source {} is a symlink to a directory",
                source_abs.display()
            )));
        }
        if fs::symlink_metadata(&dst).is_ok() {
            return Ok(());
        }
        let target = fs::read_link(&src)?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &dst)?;
        #[cfg(windows)]
        {
            if fs::metadata(&src).is_ok_and(|meta| meta.is_dir()) {
                std::os::windows::fs::symlink_dir(&target, &dst)?;
            } else {
                std::os::windows::fs::symlink_file(&target, &dst)?;
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = target;
            return Err(VaultError::Unavailable(
                "symlinks are not supported on this platform".to_string(),
            ));
        }
        return Ok(());
    }
    if file_type.is_dir() {
        if !dst.exists() {
            fs::create_dir(&dst)?;
        }
        ensure_dir_writable(&dst)?;
        dirs.entry(dst.clone()).or_insert_with(|| src.clone());
        let mut children: Vec<(OsString, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&src)? {
            let entry = entry?;
            children.push((entry.file_name(), entry.path()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, child_path) in children {
            let child_rel = if rel.is_empty() {
                name.to_string_lossy().to_string()
            } else {
                format!("{rel}/{}", name.to_string_lossy())
            };
            let _child_meta = fs::symlink_metadata(&child_path)?;
            // Recurse; `stage_node` applies the exclusion check and
            // records directory metadata for later sync.
            stage_node(
                source_abs,
                staging,
                &child_rel,
                rules,
                dirs,
                copy_fallback,
                stats,
            )?;
        }
        return Ok(());
    }
    if file_type.is_file() {
        if rules.size_excludes(meta.len()) {
            return Ok(());
        }
        stats.files = stats.files.saturating_add(1);
        stats.logical_bytes = stats.logical_bytes.saturating_add(meta.len());
        if let Ok(existing) = fs::metadata(&dst) {
            let same_len = existing.len() == meta.len();
            let same_modified = match (existing.modified(), meta.modified()) {
                (Ok(a), Ok(b)) => a == b,
                _ => true,
            };
            if same_len && same_modified {
                return Ok(());
            }
            let _ = fs::remove_file(&dst);
        }
        if let Some(parent) = dst.parent() {
            if !parent.exists() {
                fs::create_dir_all(parent)?;
            }
            ensure_dir_writable(parent)?;
        }
        if materialize_file(&src, &dst, meta.len())? {
            *copy_fallback = true;
        }
        return Ok(());
    }
    Err(VaultError::InvalidInput(format!(
        "special file `{rel}` (socket/FIFO/device) cannot be included in an automatic batch backup; exclude or remove it first"
    )))
}

fn stage_roots(
    source_abs: &Path,
    staging: &Path,
    rules: &ExclusionRules,
    roots: &[String],
) -> Result<(StagedStats, bool)> {
    ensure_dir_writable(staging)?;
    let mut dirs: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    dirs.insert(staging.to_path_buf(), source_abs.to_path_buf());
    let mut copy_fallback = false;
    let mut stats = StagedStats::default();
    if roots.is_empty() {
        stage_node(
            source_abs,
            staging,
            "",
            rules,
            &mut dirs,
            &mut copy_fallback,
            &mut stats,
        )?;
    } else {
        for rel in roots {
            let normalized = rel.trim_matches('/');
            if normalized.is_empty()
                || normalized
                    .split('/')
                    .any(|part| part == ".." || part == ".")
            {
                return Err(VaultError::InvalidInput(format!(
                    "batch manifest contains an unsafe source-relative root `{rel}`"
                )));
            }
            ensure_ancestor_dirs(source_abs, staging, normalized, &mut dirs)?;
            stage_node(
                source_abs,
                staging,
                normalized,
                rules,
                &mut dirs,
                &mut copy_fallback,
                &mut stats,
            )?;
        }
    }
    let mut ordered: Vec<(PathBuf, PathBuf)> = dirs.into_iter().collect();
    ordered.sort_by_key(|(dst, _)| std::cmp::Reverse(dst.components().count()));
    for (dst, src) in ordered {
        sync_dir_metadata(&src, &dst)?;
    }
    Ok((stats, copy_fallback))
}

fn cleanup_staging(source_abs: &Path, staging: &Path) -> Result<()> {
    if !staging_root_allowed(source_abs, staging) {
        return Err(VaultError::InvalidInput(format!(
            "refusing to remove unexpected staging path {}",
            staging.display()
        )));
    }
    if staging.exists() {
        fs::remove_dir_all(staging)?;
    }
    Ok(())
}

fn mark_failed(
    vault: &mut Vault,
    manifest: &mut BatchBackupManifest,
    position: usize,
    error: &VaultError,
) {
    if let Ok(sweep) = vault.orphan_sweep() {
        if sweep.reclaimed_files > 0 {
            manifest.warnings.push(format!(
                "cleaned {} orphan file(s) ({} bytes) left by the failed batch",
                sweep.reclaimed_files, sweep.reclaimed_bytes
            ));
        }
    }
    if let Some(batch) = manifest.batches.get_mut(position) {
        batch.status = BatchStatus::Failed;
        batch.error = Some(error.to_string());
    }
    manifest.status = BatchRunStatus::Failed;
    manifest.updated_ms = now_ms();
    let _ = save_batch_manifest(vault.dir(), manifest);
}

/// Result of [`run_backup_with_bounds`].
#[derive(Clone, Debug)]
pub struct BoundedBackupOutcome {
    /// Whether the source was split into bounded batches.
    pub batched: bool,
    /// Whether this run resumed an interrupted batch manifest.
    pub resumed: bool,
    /// The final snapshot entry: for a batched run this is the complete
    /// snapshot tagged with the user's tag; for a single run the only
    /// snapshot.
    pub entry: SnapshotEntry,
    /// Every snapshot committed or carried by this run (one for a single
    /// run; all batches for a batched run).
    pub snapshots: Vec<SnapshotEntry>,
    /// Batch manifest for a batched run.
    pub manifest: Option<BatchBackupManifest>,
    /// Persisted manifest path for a batched run.
    pub manifest_path: Option<PathBuf>,
}

/// Run a backup using the ordinary single-snapshot path when the source
/// fits the safe batch target, or automatically split it into staged,
/// carry-forward bounded batches otherwise. Resumes an interrupted batch
/// run when its manifest and staging mirror exist, and sweeps orphan
/// slab/temp files after a handled single-snapshot failure.
#[allow(clippy::too_many_lines)]
pub fn run_backup_with_bounds(
    vault: &mut Vault,
    source: &Path,
    tag: &str,
    snapshot_options: &SnapshotOptions,
    batch_options: &BatchBackupOptions,
    on_progress: &mut dyn FnMut(SnapshotProgress) -> bool,
    on_event: &mut dyn FnMut(&BatchProgressEvent),
) -> Result<BoundedBackupOutcome> {
    if let Ok(source_abs) = fs::canonicalize(source) {
        sweep_completed_staging(vault.dir(), &source_abs);
    }
    let resumable = find_resumable_batch_manifest(vault.dir(), source, tag, batch_options)?;
    let resumed = resumable.is_some();
    let mut manifest = match resumable {
        Some(manifest) => manifest,
        None => plan_batch_backup(source, tag, batch_options)?,
    };
    let single = !resumed && manifest.batches.len() == 1;
    if single {
        let mut options = snapshot_options.clone();
        options.memory_budget_bytes = Some(manifest.memory_budget_bytes);
        match vault.snapshot_with_progress(source, tag, &options, on_progress) {
            Ok(entry) => {
                return Ok(BoundedBackupOutcome {
                    batched: false,
                    resumed: false,
                    entry: entry.clone(),
                    snapshots: vec![entry],
                    manifest: None,
                    manifest_path: None,
                });
            }
            Err(error) => {
                if let Ok(sweep) = vault.orphan_sweep() {
                    if sweep.reclaimed_files > 0 {
                        manifest.warnings.push(format!(
                            "cleaned {} orphan file(s) ({} bytes) left by the failed snapshot",
                            sweep.reclaimed_files, sweep.reclaimed_bytes
                        ));
                    }
                }
                return Err(error);
            }
        }
    }
    let manifest_path = batch_manifest_path(vault.dir(), &manifest.batch_id);
    let snapshots = execute_batch_backup(
        vault,
        source,
        &mut manifest,
        snapshot_options,
        on_progress,
        on_event,
    )?;
    let entry = snapshots.last().cloned().ok_or_else(|| {
        VaultError::Corrupt("batch backup completed without a final snapshot".to_string())
    })?;
    Ok(BoundedBackupOutcome {
        batched: true,
        resumed,
        entry,
        snapshots,
        manifest: Some(manifest),
        manifest_path: Some(manifest_path),
    })
}

/// Execute every pending batch in `manifest`, persisting progress after
/// each committed snapshot so an interrupted run resumes. The caller
/// owns the vault lock and passes `base_options` (signing, profile,
/// chunking, snapshot policy); user exclusions come from the manifest
/// and are applied while staging, so each engine snapshot walks only
/// the bounded staging mirror with carry-forward.
#[allow(clippy::too_many_lines)]
pub fn execute_batch_backup(
    vault: &mut Vault,
    source: &Path,
    manifest: &mut BatchBackupManifest,
    base_options: &SnapshotOptions,
    on_progress: &mut dyn FnMut(SnapshotProgress) -> bool,
    on_event: &mut dyn FnMut(&BatchProgressEvent),
) -> Result<Vec<SnapshotEntry>> {
    let source_abs = fs::canonicalize(source).map_err(VaultError::Io)?;
    let total = manifest.batches.len();
    let mut snapshots: Vec<SnapshotEntry> = Vec::with_capacity(total);
    manifest.status = BatchRunStatus::InProgress;
    manifest.updated_ms = now_ms();
    let existing_staging = manifest
        .staging_root
        .as_deref()
        .map(PathBuf::from)
        .filter(|root| staging_root_allowed(&source_abs, root) && root.is_dir());
    let staging = if let Some(root) = existing_staging {
        root
    } else {
        let root = create_staging_root(&source_abs, &manifest.batch_id)?;
        manifest.staging_root = Some(root.to_string_lossy().into_owned());
        root
    };
    save_batch_manifest(vault.dir(), manifest)?;
    // Remove unregistered slabs/temp files left by a previously killed
    // process before the resumed run writes new slabs.
    if let Ok(sweep) = vault.orphan_sweep() {
        if sweep.reclaimed_files > 0 {
            manifest.warnings.push(format!(
                "cleaned {} orphan file(s) ({} bytes) from an interrupted earlier run",
                sweep.reclaimed_files, sweep.reclaimed_bytes
            ));
            manifest.updated_ms = now_ms();
            save_batch_manifest(vault.dir(), manifest)?;
        }
    }
    for position in 0..total {
        let existing_seq = manifest.batches[position].seq;
        let existing_entry = existing_seq.and_then(|seq| {
            vault
                .snapshots()
                .iter()
                .find(|entry| entry.seq == seq)
                .cloned()
        });
        let roots = manifest.batches[position].roots.clone();
        let rules = manifest.exclusions.clone();
        // Stage this batch's roots (idempotent: files already present
        // from an earlier attempt are kept). On resume this also
        // reconstructs a missing prefix in a fresh staging tree.
        let (stats, copy_fallback) = match stage_roots(&source_abs, &staging, &rules, &roots) {
            Ok(value) => value,
            Err(error) => {
                mark_failed(vault, manifest, position, &error);
                return Err(error);
            }
        };
        if copy_fallback
            && !manifest
                .warnings
                .iter()
                .any(|w| w.contains("copy fallback"))
        {
            manifest.warnings.push(
                "staging fell back to file copies for some entries (clone/hard-link unavailable); those files preserve contents and mtimes but not source xattrs"
                    .to_string(),
            );
        }
        if manifest.batches[position].status == BatchStatus::Committed {
            if let Some(entry) = existing_entry {
                manifest.batches[position].error = None;
                if snapshots.last().is_none_or(|last| last.seq != entry.seq) {
                    snapshots.push(entry);
                }
                on_event(&BatchProgressEvent {
                    batch_index: manifest.batches[position].index,
                    batch_total: total,
                    tag: manifest.batches[position].tag.clone(),
                    files: manifest.batches[position].files,
                    logical_bytes: manifest.batches[position].logical_bytes,
                    seq: existing_seq,
                    skipped_resume: true,
                });
                continue;
            }
        }
        // Pending batch: record actual staged totals (source could have
        // changed since planning) and enforce the same calibrated
        // worst-case memory budget the plan promised.
        let worst_case = snapshot_worst_case_memory_bytes(stats.logical_bytes, stats.files);
        if worst_case > manifest.memory_budget_bytes {
            let error = VaultError::MemoryBudgetExceeded {
                source_path: manifest.source.clone(),
                worst_case_bytes: worst_case,
                budget_bytes: manifest.memory_budget_bytes,
            };
            mark_failed(vault, manifest, position, &error);
            return Err(error);
        }
        manifest.batches[position].files = stats.files;
        manifest.batches[position].logical_bytes = stats.logical_bytes;
        manifest.batches[position].worst_case_memory_bytes = worst_case;
        manifest.batches[position].status = BatchStatus::Pending;
        manifest.batches[position].seq = None;
        manifest.batches[position].error = None;
        manifest.total_files = manifest.batches.iter().map(|batch| batch.files).sum();
        manifest.total_logical_bytes = manifest
            .batches
            .iter()
            .map(|batch| batch.logical_bytes)
            .sum();
        manifest.updated_ms = now_ms();
        save_batch_manifest(vault.dir(), manifest)?;
        let mut options = base_options.clone();
        options.exclusions = ExclusionRules::default();
        options.source_override = Some(source_abs.clone());
        options.memory_guard_new_content = Some((stats.files, stats.logical_bytes));
        options.memory_budget_bytes = Some(manifest.memory_budget_bytes);
        // Staged directories have fresh inodes; birthtime/BSD flags
        // cannot be reproduced, so skip platform extended metadata
        // capture (same rule as exclusion-staged snapshots).
        options.capture_extended_metadata = false;
        let tag = manifest.batches[position].tag.clone();
        match vault.snapshot_with_progress(&staging, &tag, &options, on_progress) {
            Ok(entry) => {
                manifest.batches[position].seq = Some(entry.seq);
                manifest.batches[position].status = BatchStatus::Committed;
                manifest.batches[position].error = None;
                manifest.updated_ms = now_ms();
                save_batch_manifest(vault.dir(), manifest)?;
                snapshots.push(entry);
                on_event(&BatchProgressEvent {
                    batch_index: manifest.batches[position].index,
                    batch_total: total,
                    tag,
                    files: stats.files,
                    logical_bytes: stats.logical_bytes,
                    seq: manifest.batches[position].seq,
                    skipped_resume: false,
                });
            }
            Err(error) => {
                mark_failed(vault, manifest, position, &error);
                return Err(error);
            }
        }
    }
    manifest.status = BatchRunStatus::Complete;
    manifest.final_seq = snapshots.last().map(|entry| entry.seq);
    manifest.updated_ms = now_ms();
    save_batch_manifest(vault.dir(), manifest)?;
    match cleanup_staging(&source_abs, &staging) {
        Ok(()) => {
            manifest.staging_root = None;
            manifest.updated_ms = now_ms();
            save_batch_manifest(vault.dir(), manifest)?;
        }
        Err(error) => {
            manifest.warnings.push(format!(
                "final snapshot committed but staging mirror {} could not be removed: {error}; remove it manually once no backup is running",
                staging.display()
            ));
            manifest.updated_ms = now_ms();
            save_batch_manifest(vault.dir(), manifest)?;
        }
    }
    Ok(snapshots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_id_is_deterministic() {
        let first = batch_id(1234, "/src", "tag");
        let second = batch_id(1234, "/src", "tag");
        assert_eq!(first, second);
        assert_ne!(first, batch_id(1235, "/src", "tag"));
    }

    #[test]
    fn staging_root_validation_rejects_arbitrary_paths() {
        let source = Path::new("/Users/example/Movies");
        assert!(staging_root_allowed(
            source,
            &PathBuf::from(format!("/Users/example/{STAGING_DIR_PREFIX}abc"))
        ));
        assert!(!staging_root_allowed(
            source,
            Path::new("/Users/example/Documents")
        ));
        assert!(!staging_root_allowed(
            source,
            &PathBuf::from(format!("/Users/example/Movies/{STAGING_DIR_PREFIX}x"))
        ));
    }
}
