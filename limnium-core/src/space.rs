//! Space explorer and reclaim foundation (#95, #110).
//!
//! Four read-mostly capabilities shared by the CLI, the daemon IPC and
//! the GUI storage-explorer / reclaim screens:
//!
//! * [`scan_directory`] walks a live directory or volume without ever
//!   following symlinks, with bounded traversal (`max_depth`,
//!   `max_entries`) and hardlink-aware size accounting (`logical_bytes`
//!   counts every path; `unique_bytes` / `allocated_bytes` attribute an
//!   inode once). The result is a deterministically sorted usage tree
//!   plus largest-file / top-directory rollups.
//! * [`snapshot_history`] and [`time_travel_diff`] provide the
//!   snapshot-aware view from vault manifests only (zero slab reads):
//!   per-snapshot growth, per-source totals, growth / removal per path,
//!   folder deltas, and the largest files in the target snapshot.
//! * [`simulate_reclaim`] projects what a retention policy, cleanup
//!   candidate list, tier schedule and cost model would reclaim — bytes
//!   freed now vs deferred, restore epochs affected, monthly cost delta
//!   and a "disk fills in N days" forecast. It never mutates the vault.
//! * [`build_cleanup_plan`] / [`execute_cleanup_plan`] implement the
//!   safe-cleanup safety net: a plan lists exact files to move to Trash,
//!   can be backed by a vault snapshot first, never deletes or moves
//!   anything until the explicit `execute` command with the plan's
//!   `plan_id` as confirmation, and reverifies every file's size, mtime
//!   and content fingerprint immediately before the move.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use limnifs_core::inode::{S_IFDIR, S_IFLNK, S_IFREG};
use limnifs_core::query;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::pit::{DiffChange, DiffEntry};
use crate::retention::RetentionPolicy;
use crate::tierpolicy::TierPolicy;
use crate::vault::{parse_manifest_at, NodeKind, SnapshotEntry, Vault};

/// Default number of entries in rollups (`largest_files`, `top_folders`).
pub const DEFAULT_TOP: usize = 20;
/// Default tree nesting depth returned by scans (0 = root aggregates only).
pub const DEFAULT_SUMMARY_DEPTH: usize = 2;

// ---------------------------------------------------------------------------
// Shared scanning primitives
// ---------------------------------------------------------------------------

/// Kind of a scanned filesystem entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpaceKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// One unreadable or partially readable path encountered during a scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanIssue {
    /// Path relative to the scanned root (or snapshot-relative path).
    pub path: String,
    pub error: String,
}

fn looks_like_permission_denied(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    [
        "permission denied",
        "operation not permitted",
        "access is denied",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
        || lower.contains("(os error 13)")
        || lower.contains("(os error 1)")
        || lower.contains("(os error 5)")
}

/// Deterministic privilege-awareness hint for scan error messages.
/// Returns `None` unless at least one message is permission-related;
/// Limnium never attempts privilege escalation itself.
#[must_use]
pub fn privilege_hint_for_errors<'a>(errors: impl IntoIterator<Item = &'a str>) -> Option<String> {
    if !errors.into_iter().any(looks_like_permission_denied) {
        return None;
    }
    Some(
        "Some paths could not be read (permission denied). Re-run with elevated permissions \
         (for example `sudo limnium ...` on macOS/Linux, or Run as Administrator on Windows) \
         to include protected locations; Limnium never escalates privileges automatically."
            .to_string(),
    )
}

/// One file entry in the largest-files rollup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileUsage {
    /// Path relative to the scanned root.
    pub path: String,
    pub size: u64,
    /// Allocated bytes attributed to this path (`0` for a repeated
    /// hardlink or when allocation is unavailable, e.g. a snapshot).
    pub allocated_bytes: u64,
    #[serde(default)]
    pub hardlink_duplicate: bool,
}

/// Aggregated usage for one tree node. Directory nodes include their
/// whole subtree in the byte and count fields; `dirs` counts
/// subdirectories beneath the node (not the node itself).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageNode {
    /// Path relative to the scanned root (`""` for the root).
    pub path: String,
    pub name: String,
    pub kind: SpaceKind,
    /// Logical bytes: every regular-file path counted once.
    pub logical_bytes: u64,
    /// Logical bytes attributed once per unique inode (hardlink-aware).
    pub unique_bytes: u64,
    /// Filesystem-allocated bytes attributed once per unique inode
    /// (`0` for snapshot scans; manifests carry logical sizes only).
    pub allocated_bytes: u64,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub other: u64,
    /// Regular-file occurrences that reused an already-accounted inode.
    pub hardlink_duplicates: u64,
    /// Logical bytes not double-counted because of hardlink attribution.
    pub hardlink_saved_bytes: u64,
    pub children: Vec<UsageNode>,
}

/// Options for live-directory and snapshot scans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOptions {
    /// Maximum directory depth to descend (root = 0). Deeper
    /// directories are skipped and `depth_limited` is set.
    pub max_depth: Option<usize>,
    /// Maximum filesystem entries to visit before stopping (bounded
    /// scan; `truncated` is set when hit).
    pub max_entries: Option<usize>,
    /// Nesting depth of the returned tree (root = 0; children included
    /// while parent depth is below this value).
    pub summary_depth: usize,
    /// Size of rollups (`largest_files`, `top_directories`).
    pub top: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_depth: None,
            max_entries: None,
            summary_depth: DEFAULT_SUMMARY_DEPTH,
            top: DEFAULT_TOP,
        }
    }
}

/// Result of scanning a live directory or a snapshot tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceScanReport {
    /// Live root display path, or the snapshot's recorded source path.
    pub root: String,
    /// Set when this report describes a vault snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_seq: Option<u64>,
    pub logical_bytes: u64,
    pub unique_bytes: u64,
    pub allocated_bytes: u64,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub other: u64,
    pub hardlink_duplicates: u64,
    pub hardlink_saved_bytes: u64,
    /// True when `max_depth` skipped at least one subdirectory.
    pub depth_limited: bool,
    /// True when `max_entries` stopped the walk early.
    pub truncated: bool,
    pub errors: Vec<ScanIssue>,
    /// Deterministic hint when `errors` include permission-denied paths;
    /// never triggers privilege escalation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privilege_hint: Option<String>,
    pub tree: UsageNode,
    pub largest_files: Vec<FileUsage>,
    /// Direct subdirectories of the root, largest first (empty when
    /// `summary_depth == 0`).
    pub top_directories: Vec<UsageNode>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Stats {
    logical_bytes: u64,
    unique_bytes: u64,
    allocated_bytes: u64,
    files: u64,
    dirs: u64,
    symlinks: u64,
    other: u64,
    hardlink_duplicates: u64,
    hardlink_saved_bytes: u64,
}

impl Stats {
    fn add(&mut self, other: &Self) {
        self.logical_bytes = self.logical_bytes.saturating_add(other.logical_bytes);
        self.unique_bytes = self.unique_bytes.saturating_add(other.unique_bytes);
        self.allocated_bytes = self.allocated_bytes.saturating_add(other.allocated_bytes);
        self.files = self.files.saturating_add(other.files);
        self.dirs = self.dirs.saturating_add(other.dirs);
        self.symlinks = self.symlinks.saturating_add(other.symlinks);
        self.other = self.other.saturating_add(other.other);
        self.hardlink_duplicates = self
            .hardlink_duplicates
            .saturating_add(other.hardlink_duplicates);
        self.hardlink_saved_bytes = self
            .hardlink_saved_bytes
            .saturating_add(other.hardlink_saved_bytes);
    }

    fn from_node(node: &UsageNode) -> Self {
        Self {
            logical_bytes: node.logical_bytes,
            unique_bytes: node.unique_bytes,
            allocated_bytes: node.allocated_bytes,
            files: node.files,
            dirs: node.dirs,
            symlinks: node.symlinks,
            other: node.other,
            hardlink_duplicates: node.hardlink_duplicates,
            hardlink_saved_bytes: node.hardlink_saved_bytes,
        }
    }
}

impl UsageNode {
    fn from_stats(
        path: String,
        name: String,
        kind: SpaceKind,
        stats: Stats,
        children: Vec<UsageNode>,
    ) -> Self {
        Self {
            path,
            name,
            kind,
            logical_bytes: stats.logical_bytes,
            unique_bytes: stats.unique_bytes,
            allocated_bytes: stats.allocated_bytes,
            files: stats.files,
            dirs: stats.dirs,
            symlinks: stats.symlinks,
            other: stats.other,
            hardlink_duplicates: stats.hardlink_duplicates,
            hardlink_saved_bytes: stats.hardlink_saved_bytes,
            children,
        }
    }
}

/// Keep the `limit` largest files ordered `(size desc, path asc)` with
/// O(limit) memory regardless of how many files are scanned.
struct TopFiles {
    limit: usize,
    items: Vec<FileUsage>,
}

impl TopFiles {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            items: Vec::new(),
        }
    }

    fn push(&mut self, item: FileUsage) {
        if self.limit == 0 {
            return;
        }
        let pos = self.items.partition_point(|existing| {
            existing.size > item.size
                || (existing.size == item.size && existing.path.as_str() < item.path.as_str())
        });
        if pos < self.limit {
            self.items.insert(pos, item);
            if self.items.len() > self.limit {
                self.items.truncate(self.limit);
            }
        }
    }

    fn into_vec(self) -> Vec<FileUsage> {
        self.items
    }
}

fn sort_children(children: &mut [UsageNode]) {
    children.sort_by(|a, b| {
        b.logical_bytes
            .cmp(&a.logical_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
}

/// Hardlink identity for a regular file (`(device, inode)` on Unix).
/// Returns `None` for files with a single link or on platforms without
/// a portable inode identity. Shared with the duplicate scanner.
#[cfg(unix)]
pub(crate) fn hardlink_key(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    if meta.nlink() > 1 {
        Some((meta.dev(), meta.ino()))
    } else {
        None
    }
}

#[cfg(not(unix))]
pub(crate) fn hardlink_key(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

#[cfg(unix)]
fn allocated_bytes(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn allocated_bytes(meta: &fs::Metadata) -> u64 {
    meta.len()
}

/// File mtime as milliseconds since the Unix epoch (0 when unavailable).
pub(crate) fn mtime_ms(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_millis() as u64)
}

fn list_dir(dir: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

struct DirFrame {
    rel: String,
    name: String,
    depth: usize,
    stats: Stats,
    children: Vec<UsageNode>,
    entries: Vec<(String, PathBuf)>,
    cursor: usize,
}

impl DirFrame {
    fn absorb(&mut self, node: &UsageNode) {
        self.stats.add(&Stats::from_node(node));
        if node.kind == SpaceKind::Dir {
            self.stats.dirs = self.stats.dirs.saturating_add(1);
        }
    }
}

fn finish_frame(mut frame: DirFrame, opts: &ScanOptions) -> UsageNode {
    if frame.depth < opts.summary_depth {
        sort_children(&mut frame.children);
    } else {
        frame.children.clear();
    }
    UsageNode::from_stats(
        frame.rel,
        frame.name,
        SpaceKind::Dir,
        frame.stats,
        frame.children,
    )
}

fn require_directory_root(root: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(root)?;
    if meta.file_type().is_symlink() {
        return Err(VaultError::InvalidInput(format!(
            "refusing to follow symlink root {} — pass the target path",
            root.display()
        )));
    }
    if !meta.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "scan root is not a directory: {}",
            root.display()
        )));
    }
    Ok(())
}

/// Scan a live directory/volume with deterministic ordering, symlink-safe
/// traversal (symlinks are recorded but never followed), hardlink-aware
/// accounting, and a usage tree bounded by `summary_depth`.
#[allow(clippy::too_many_lines)]
pub fn scan_directory(root: &Path, opts: &ScanOptions) -> Result<SpaceScanReport> {
    require_directory_root(root)?;
    let root_name = root.file_name().map_or_else(
        || root.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    let root_entries = list_dir(root)?;

    let mut stack = vec![DirFrame {
        rel: String::new(),
        name: root_name,
        depth: 0,
        stats: Stats::default(),
        children: Vec::new(),
        entries: root_entries,
        cursor: 0,
    }];
    let mut issues: Vec<ScanIssue> = Vec::new();
    let mut seen_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut top_files = TopFiles::new(opts.top);
    let mut entries_seen: usize = 0;
    let mut truncated = false;
    let mut depth_limited = false;
    let mut root_node: Option<UsageNode> = None;
    let mut stopped = false;

    while !stack.is_empty() {
        if let Some(limit) = opts.max_entries {
            if entries_seen >= limit {
                truncated = true;
                stopped = true;
            }
        }
        if stopped {
            // Finalize partial frames without reading further entries.
            while let Some(frame) = stack.pop() {
                let node = finish_frame(frame, opts);
                if let Some(parent) = stack.last_mut() {
                    parent.absorb(&node);
                    if parent.depth < opts.summary_depth {
                        parent.children.push(node);
                    }
                } else {
                    root_node = Some(node);
                }
            }
            break;
        }

        let next_entry = {
            let frame = stack.last_mut().expect("non-empty stack");
            if frame.cursor >= frame.entries.len() {
                None
            } else {
                let entry = frame.entries[frame.cursor].clone();
                frame.cursor += 1;
                Some(entry)
            }
        };

        let Some((name, path)) = next_entry else {
            let frame = stack.pop().expect("non-empty stack");
            let node = finish_frame(frame, opts);
            if let Some(parent) = stack.last_mut() {
                parent.absorb(&node);
                if parent.depth < opts.summary_depth {
                    parent.children.push(node);
                }
            } else {
                root_node = Some(node);
            }
            continue;
        };

        entries_seen += 1;
        let (parent_depth, parent_rel) = {
            let frame = stack.last().expect("non-empty stack");
            (frame.depth, frame.rel.clone())
        };
        let child_rel = if parent_rel.is_empty() {
            name.clone()
        } else {
            format!("{parent_rel}/{name}")
        };
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) => {
                issues.push(ScanIssue {
                    path: child_rel,
                    error: error.to_string(),
                });
                continue;
            }
        };
        let file_type = meta.file_type();
        let (stats, kind, node_children) = if file_type.is_symlink() {
            (
                Stats {
                    symlinks: 1,
                    ..Stats::default()
                },
                SpaceKind::Symlink,
                Vec::new(),
            )
        } else if file_type.is_dir() {
            let child_depth = parent_depth + 1;
            if opts.max_depth.is_some_and(|max| child_depth > max) {
                depth_limited = true;
                continue;
            }
            let entries = match list_dir(&path) {
                Ok(entries) => entries,
                Err(error) => {
                    issues.push(ScanIssue {
                        path: child_rel,
                        error: error.to_string(),
                    });
                    continue;
                }
            };
            stack.push(DirFrame {
                rel: child_rel,
                name,
                depth: child_depth,
                stats: Stats::default(),
                children: Vec::new(),
                entries,
                cursor: 0,
            });
            continue;
        } else if file_type.is_file() {
            let len = meta.len();
            let allocated = allocated_bytes(&meta);
            let hardlink_duplicate =
                hardlink_key(&meta).is_some_and(|key| !seen_inodes.insert(key));
            let stats = if hardlink_duplicate {
                Stats {
                    logical_bytes: len,
                    unique_bytes: 0,
                    allocated_bytes: 0,
                    files: 1,
                    hardlink_duplicates: 1,
                    hardlink_saved_bytes: len,
                    ..Stats::default()
                }
            } else {
                Stats {
                    logical_bytes: len,
                    unique_bytes: len,
                    allocated_bytes: allocated,
                    files: 1,
                    ..Stats::default()
                }
            };
            top_files.push(FileUsage {
                path: child_rel.clone(),
                size: len,
                allocated_bytes: if hardlink_duplicate { 0 } else { allocated },
                hardlink_duplicate,
            });
            (stats, SpaceKind::File, Vec::new())
        } else {
            (
                Stats {
                    other: 1,
                    ..Stats::default()
                },
                SpaceKind::Other,
                Vec::new(),
            )
        };

        let node = UsageNode::from_stats(child_rel, name, kind, stats, node_children);
        let frame = stack.last_mut().expect("non-empty stack");
        frame.absorb(&node);
        if parent_depth < opts.summary_depth {
            frame.children.push(node);
        }
    }

    let root_node = root_node.ok_or_else(|| {
        VaultError::Corrupt("internal: live scan produced no root node".to_string())
    })?;
    let root_stats = Stats::from_node(&root_node);
    let top_directories = if opts.summary_depth >= 1 {
        root_node
            .children
            .iter()
            .filter(|child| child.kind == SpaceKind::Dir)
            .take(opts.top)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    issues.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.error.cmp(&b.error)));
    let privilege_hint = privilege_hint_for_errors(issues.iter().map(|issue| issue.error.as_str()));

    Ok(SpaceScanReport {
        root: root.display().to_string(),
        snapshot_seq: None,
        logical_bytes: root_stats.logical_bytes,
        unique_bytes: root_stats.unique_bytes,
        allocated_bytes: root_stats.allocated_bytes,
        files: root_stats.files,
        dirs: root_stats.dirs,
        symlinks: root_stats.symlinks,
        other: root_stats.other,
        hardlink_duplicates: root_stats.hardlink_duplicates,
        hardlink_saved_bytes: root_stats.hardlink_saved_bytes,
        depth_limited,
        truncated,
        errors: issues,
        privilege_hint,
        tree: root_node,
        largest_files: top_files.into_vec(),
        top_directories,
    })
}

// ---------------------------------------------------------------------------
// Snapshot tree scan
// ---------------------------------------------------------------------------

struct SnapNode {
    parent: usize,
    path: String,
    name: String,
    kind: SpaceKind,
    stats: Stats,
    children: Vec<usize>,
}

fn snapshot_root_name(entry: &SnapshotEntry) -> String {
    Path::new(&entry.source).file_name().map_or_else(
        || {
            if entry.tag.is_empty() {
                format!("snapshot-{}", entry.seq)
            } else {
                entry.tag.clone()
            }
        },
        |name| name.to_string_lossy().into_owned(),
    )
}

/// Scan a snapshot's manifest tree into the same [`SpaceScanReport`]
/// shape as a live scan (manifest-only; zero slab reads). Snapshot
/// manifests carry logical sizes only, so `allocated_bytes` is 0 and
/// hardlink identity is the recorded inode number.
#[allow(clippy::too_many_lines)]
pub fn scan_snapshot(vault: &Vault, seq: u64, opts: &ScanOptions) -> Result<SpaceScanReport> {
    let entry = vault
        .snapshots()
        .iter()
        .find(|entry| entry.seq == seq)
        .ok_or(VaultError::SnapshotNotFound(seq))?;
    let manifest = vault.manifest_bytes(seq)?;
    let (blob, root_inode) = parse_manifest_at(&manifest, vault.dir())?;
    let paths = query::path_map(&blob, root_inode)?;

    let mut arena: Vec<SnapNode> = vec![SnapNode {
        parent: 0,
        path: String::new(),
        name: snapshot_root_name(entry),
        kind: SpaceKind::Dir,
        stats: Stats::default(),
        children: Vec::new(),
    }];
    let mut dir_index: BTreeMap<String, usize> = BTreeMap::new();
    dir_index.insert(String::new(), 0);
    let mut seen_inodes: BTreeSet<u64> = BTreeSet::new();
    let mut top_files = TopFiles::new(opts.top);

    for (path, info) in &paths {
        if path.as_os_str().is_empty() {
            continue;
        }
        let rel = path.to_string_lossy().replace('\\', "/");
        let name = path
            .file_name()
            .map_or_else(|| rel.clone(), |name| name.to_string_lossy().into_owned());
        let kind = if info.mode & 0o170_000 == S_IFDIR {
            SpaceKind::Dir
        } else if info.mode & 0o170_000 == S_IFLNK {
            SpaceKind::Symlink
        } else if info.mode & 0o170_000 == S_IFREG {
            SpaceKind::File
        } else {
            SpaceKind::Other
        };
        let stats = match kind {
            SpaceKind::File => {
                let duplicate = !seen_inodes.insert(info.inode_number);
                top_files.push(FileUsage {
                    path: rel.clone(),
                    size: info.size,
                    allocated_bytes: 0,
                    hardlink_duplicate: duplicate,
                });
                if duplicate {
                    Stats {
                        logical_bytes: info.size,
                        files: 1,
                        hardlink_duplicates: 1,
                        hardlink_saved_bytes: info.size,
                        ..Stats::default()
                    }
                } else {
                    Stats {
                        logical_bytes: info.size,
                        unique_bytes: info.size,
                        files: 1,
                        ..Stats::default()
                    }
                }
            }
            SpaceKind::Symlink => Stats {
                symlinks: 1,
                ..Stats::default()
            },
            SpaceKind::Other => Stats {
                other: 1,
                ..Stats::default()
            },
            SpaceKind::Dir => Stats::default(),
        };
        let parent_path = rel.rsplit_once('/').map_or("", |(parent, _)| parent);
        let parent = dir_index.get(parent_path).copied().unwrap_or(0);
        let idx = arena.len();
        arena.push(SnapNode {
            parent,
            path: rel.clone(),
            name,
            kind,
            stats,
            children: Vec::new(),
        });
        arena[parent].children.push(idx);
        if kind == SpaceKind::Dir {
            dir_index.insert(rel, idx);
        }
    }

    // Parents always precede children in path-map order, so a reverse
    // pass folds every subtree into its ancestors exactly once.
    for idx in (1..arena.len()).rev() {
        let parent = arena[idx].parent;
        let is_dir = arena[idx].kind == SpaceKind::Dir;
        let stats = arena[idx].stats;
        let parent_node = &mut arena[parent];
        parent_node.stats.add(&stats);
        if is_dir {
            parent_node.stats.dirs = parent_node.stats.dirs.saturating_add(1);
        }
    }

    let tree = build_usage_tree(&arena, 0, 0, opts.summary_depth);
    let top_directories = if opts.summary_depth >= 1 {
        tree.children
            .iter()
            .filter(|child| child.kind == SpaceKind::Dir)
            .take(opts.top)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let root_stats = Stats::from_node(&tree);
    Ok(SpaceScanReport {
        root: entry.source.clone(),
        snapshot_seq: Some(seq),
        logical_bytes: root_stats.logical_bytes,
        unique_bytes: root_stats.unique_bytes,
        allocated_bytes: 0,
        files: root_stats.files,
        dirs: root_stats.dirs,
        symlinks: root_stats.symlinks,
        other: root_stats.other,
        hardlink_duplicates: root_stats.hardlink_duplicates,
        hardlink_saved_bytes: root_stats.hardlink_saved_bytes,
        depth_limited: false,
        truncated: false,
        errors: Vec::new(),
        privilege_hint: None,
        tree,
        largest_files: top_files.into_vec(),
        top_directories,
    })
}

fn build_usage_tree(
    arena: &[SnapNode],
    idx: usize,
    depth: usize,
    summary_depth: usize,
) -> UsageNode {
    let node = &arena[idx];
    let mut children = Vec::new();
    if depth < summary_depth {
        let mut child_ids = node.children.clone();
        child_ids.sort_by(|&a, &b| {
            arena[b]
                .stats
                .logical_bytes
                .cmp(&arena[a].stats.logical_bytes)
                .then_with(|| arena[a].path.cmp(&arena[b].path))
        });
        for child in child_ids {
            children.push(build_usage_tree(arena, child, depth + 1, summary_depth));
        }
    }
    UsageNode::from_stats(
        node.path.clone(),
        node.name.clone(),
        node.kind,
        node.stats,
        children,
    )
}

// ---------------------------------------------------------------------------
// Time travel: snapshot history and diffs
// ---------------------------------------------------------------------------

/// One row of the snapshot history view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHistoryRow {
    pub seq: u64,
    pub tag: String,
    pub source: String,
    pub created_ms: u64,
    pub logical_bytes: u64,
    pub regular_files: u64,
    pub new_slabs: u64,
    pub new_drops: u64,
    /// Change against the previous snapshot of the same source.
    pub delta_logical_bytes: i64,
    pub delta_files: i64,
}

/// Per-source rollup across the snapshot catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceHistorySummary {
    pub source: String,
    pub snapshots: usize,
    pub first_seq: u64,
    pub latest_seq: u64,
    pub first_created_ms: u64,
    pub latest_created_ms: u64,
    pub first_logical_bytes: u64,
    pub latest_logical_bytes: u64,
    pub growth_bytes: i64,
}

/// Snapshot history view from the vault catalog (manifest-free: uses
/// the catalog's recorded logical sizes and file counts).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryReport {
    pub snapshots: Vec<SnapshotHistoryRow>,
    pub sources: Vec<SourceHistorySummary>,
}

/// Build the snapshot history view. `source_filter` matches snapshots
/// whose source contains the substring; `limit` keeps only the newest
/// N matching rows (deltas still compare against each source's
/// predecessor).
pub fn snapshot_history(
    vault: &Vault,
    source_filter: Option<&str>,
    limit: Option<usize>,
) -> Result<HistoryReport> {
    let mut previous: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut rows = Vec::new();
    let mut sources: BTreeMap<String, SourceHistorySummary> = BTreeMap::new();

    for entry in vault.snapshots() {
        let (prev_logical, prev_files) = previous.get(&entry.source).copied().unwrap_or((0, 0));
        let delta_logical_bytes = entry.logical_bytes as i64 - prev_logical as i64;
        let delta_files = entry.regular_files as i64 - prev_files as i64;
        previous.insert(
            entry.source.clone(),
            (entry.logical_bytes, entry.regular_files),
        );
        let matches = source_filter.is_none_or(|filter| entry.source.contains(filter));
        if matches {
            rows.push(SnapshotHistoryRow {
                seq: entry.seq,
                tag: entry.tag.clone(),
                source: entry.source.clone(),
                created_ms: entry.created_ms,
                logical_bytes: entry.logical_bytes,
                regular_files: entry.regular_files,
                new_slabs: entry.new_slabs,
                new_drops: entry.new_drops,
                delta_logical_bytes,
                delta_files,
            });
            sources
                .entry(entry.source.clone())
                .and_modify(|summary| {
                    summary.snapshots += 1;
                    summary.latest_seq = entry.seq;
                    summary.latest_created_ms = entry.created_ms;
                    summary.latest_logical_bytes = entry.logical_bytes;
                    summary.growth_bytes =
                        summary.latest_logical_bytes as i64 - summary.first_logical_bytes as i64;
                })
                .or_insert_with(|| SourceHistorySummary {
                    source: entry.source.clone(),
                    snapshots: 1,
                    first_seq: entry.seq,
                    latest_seq: entry.seq,
                    first_created_ms: entry.created_ms,
                    latest_created_ms: entry.created_ms,
                    first_logical_bytes: entry.logical_bytes,
                    latest_logical_bytes: entry.logical_bytes,
                    growth_bytes: 0,
                });
        }
    }
    if let Some(limit) = limit {
        if rows.len() > limit {
            rows = rows.split_off(rows.len() - limit);
        }
    }
    Ok(HistoryReport {
        snapshots: rows,
        sources: sources.into_values().collect(),
    })
}

/// Aggregated growth / removal for one folder between two snapshots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDelta {
    pub path: String,
    pub delta_bytes: i64,
    pub added_bytes: u64,
    pub removed_bytes: u64,
    pub changed_entries: u64,
}

/// One large-file row from a snapshot listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSizeRow {
    pub path: String,
    pub size: u64,
}

/// Time-travel diff between two snapshots: what grew, what disappeared,
/// per-folder deltas, and the largest files in the newer snapshot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimeTravelReport {
    pub from: u64,
    pub to: u64,
    pub path: Option<String>,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub delta_bytes: i64,
    pub added_bytes: u64,
    pub removed_bytes: u64,
    /// Positive size growth across changed entries.
    pub grown_bytes: u64,
    /// Absolute size shrink across changed entries.
    pub shrunk_bytes: u64,
    /// Largest positive per-path deltas (`(delta desc, path asc)`).
    pub top_growth: Vec<DiffEntry>,
    /// Largest removed paths (`(old size desc, path asc)`).
    pub top_removed: Vec<DiffEntry>,
    /// Folders aggregated from file-level deltas (`(delta desc, path asc)`).
    pub top_folders: Vec<FolderDelta>,
    /// Largest regular files in the `to` snapshot.
    pub largest_files: Vec<FileSizeRow>,
    /// Full manifest-only diff, sorted by path.
    pub entries: Vec<DiffEntry>,
}

/// Largest regular files in one snapshot (manifest-only).
pub fn snapshot_largest_files(vault: &Vault, seq: u64, top: usize) -> Result<Vec<FileSizeRow>> {
    let manifest = vault.manifest_bytes(seq)?;
    let (blob, root_inode) = parse_manifest_at(&manifest, vault.dir())?;
    let paths = query::path_map(&blob, root_inode)?;
    let mut rows: Vec<FileSizeRow> = paths
        .into_iter()
        .filter(|(path, info)| !path.as_os_str().is_empty() && query::is_regular_file(info.mode))
        .map(|(path, info)| FileSizeRow {
            path: path.to_string_lossy().replace('\\', "/"),
            size: info.size,
        })
        .collect();
    rows.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path.cmp(&b.path)));
    rows.truncate(top);
    Ok(rows)
}

/// Compare two snapshots using the existing manifest-only diff and
/// derive growth/removal rollups. Zero slab reads.
#[allow(clippy::too_many_lines)]
pub fn time_travel_diff(
    vault: &Vault,
    from: u64,
    to: u64,
    path: Option<&str>,
    top: usize,
) -> Result<TimeTravelReport> {
    let diff = vault.diff(from, to, path)?;
    let mut added_bytes: u64 = 0;
    let mut removed_bytes: u64 = 0;
    let mut grown_bytes: u64 = 0;
    let mut shrunk_bytes: u64 = 0;
    let mut folders: BTreeMap<String, FolderDelta> = BTreeMap::new();

    for entry in &diff.entries {
        match entry.change {
            DiffChange::Added => {
                added_bytes = added_bytes.saturating_add(entry.new_size.unwrap_or(0));
            }
            DiffChange::Removed => {
                removed_bytes = removed_bytes.saturating_add(entry.old_size.unwrap_or(0));
            }
            DiffChange::Changed => {
                if entry.delta_bytes > 0 {
                    grown_bytes = grown_bytes.saturating_add(entry.delta_bytes as u64);
                } else if entry.delta_bytes < 0 {
                    shrunk_bytes = shrunk_bytes.saturating_add(entry.delta_bytes.unsigned_abs());
                }
            }
        }
        if entry.kind == NodeKind::File && entry.delta_bytes != 0 {
            let mut current = entry.path.as_str();
            while let Some((parent, _)) = current.rsplit_once('/') {
                let delta = folders
                    .entry(parent.to_string())
                    .or_insert_with(|| FolderDelta {
                        path: parent.to_string(),
                        delta_bytes: 0,
                        added_bytes: 0,
                        removed_bytes: 0,
                        changed_entries: 0,
                    });
                delta.delta_bytes = delta.delta_bytes.saturating_add(entry.delta_bytes);
                delta.changed_entries = delta.changed_entries.saturating_add(1);
                match entry.change {
                    DiffChange::Added => {
                        delta.added_bytes = delta
                            .added_bytes
                            .saturating_add(entry.new_size.unwrap_or(0));
                    }
                    DiffChange::Removed => {
                        delta.removed_bytes = delta
                            .removed_bytes
                            .saturating_add(entry.old_size.unwrap_or(0));
                    }
                    DiffChange::Changed => {
                        if entry.delta_bytes > 0 {
                            delta.added_bytes =
                                delta.added_bytes.saturating_add(entry.delta_bytes as u64);
                        } else {
                            delta.removed_bytes = delta
                                .removed_bytes
                                .saturating_add(entry.delta_bytes.unsigned_abs());
                        }
                    }
                }
                current = parent;
            }
        }
    }

    let mut top_growth: Vec<DiffEntry> = diff
        .entries
        .iter()
        .filter(|entry| entry.delta_bytes > 0)
        .cloned()
        .collect();
    top_growth.sort_by(|a, b| {
        b.delta_bytes
            .cmp(&a.delta_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    top_growth.truncate(top);

    let mut top_removed: Vec<DiffEntry> = diff
        .entries
        .iter()
        .filter(|entry| entry.change == DiffChange::Removed)
        .cloned()
        .collect();
    top_removed.sort_by(|a, b| {
        b.old_size
            .unwrap_or(0)
            .cmp(&a.old_size.unwrap_or(0))
            .then_with(|| a.path.cmp(&b.path))
    });
    top_removed.truncate(top);

    let mut top_folders: Vec<FolderDelta> = folders.into_values().collect();
    top_folders.sort_by(|a, b| {
        b.delta_bytes
            .cmp(&a.delta_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    top_folders.truncate(top);

    let largest_files = snapshot_largest_files(vault, to, top)?;

    Ok(TimeTravelReport {
        from,
        to,
        path: diff.path.clone(),
        added: diff.added,
        removed: diff.removed,
        changed: diff.changed,
        delta_bytes: diff.delta_bytes,
        added_bytes,
        removed_bytes,
        grown_bytes,
        shrunk_bytes,
        top_growth,
        top_removed,
        top_folders,
        largest_files,
        entries: diff.entries,
    })
}

// ---------------------------------------------------------------------------
// Reclaim simulator
// ---------------------------------------------------------------------------

/// A cleanup candidate: a path (absolute or relative to a source root)
/// with an optional human reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupCandidate {
    pub path: String,
    #[serde(default)]
    pub reason: String,
}

impl CleanupCandidate {
    #[must_use]
    pub fn new(path: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            reason: reason.into(),
        }
    }
}

/// Inputs to [`simulate_reclaim`]. The simulation is always read-only.
#[derive(Clone, Debug, Default)]
pub struct ReclaimOptions {
    /// GFS retention policy to preview (empty policy = no snapshot prune).
    pub retention: RetentionPolicy,
    /// Optional root that cleanup candidates are resolved against and
    /// must stay inside.
    pub cleanup_source: Option<PathBuf>,
    pub cleanup_candidates: Vec<CleanupCandidate>,
    /// Explicit tier policy to project; `None` skips the tier projection.
    pub tier_policy: Option<TierPolicy>,
    /// Clock used for tier ages, retention buckets and cost pricing.
    pub now_ms: u64,
    /// Free bytes on the volume for the disk-fill forecast.
    pub free_bytes: Option<u64>,
    /// Volume capacity (reported alongside the forecast).
    pub capacity_bytes: Option<u64>,
    /// Most recent snapshots per source used for the growth rate
    /// (default 2; minimum 2).
    pub growth_window: Option<usize>,
}

/// One cleanup candidate after existence / safety checks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupCandidateProjection {
    pub path: String,
    /// `eligible`, `missing`, `symlink`, `not_regular_file`,
    /// `outside_source`, or `error`.
    pub status: String,
    pub size: u64,
    /// Bytes that would actually be freed by removing this path
    /// (hardlink duplicates count once).
    pub reclaimable_bytes: u64,
    #[serde(default)]
    pub hardlink_duplicate: bool,
    #[serde(default)]
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Projected effect of the cleanup candidate list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupProjection {
    pub source: Option<String>,
    pub total_candidates: usize,
    pub eligible_count: usize,
    pub eligible_bytes: u64,
    pub rejected_count: usize,
    pub missing_count: usize,
    pub candidates: Vec<CleanupCandidateProjection>,
}

/// Projected effect of the retention policy (`prune_preview`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionProjection {
    pub policy_applied: bool,
    pub snapshots_total: usize,
    pub snapshots_kept: usize,
    pub snapshots_deleted: usize,
    pub kept_seqs: Vec<u64>,
    pub deleted_seqs: Vec<u64>,
    pub dead_drops: u64,
    pub dead_slabs: u64,
    /// Bytes reclaimable immediately (hot slabs).
    pub reclaimed_bytes_now: u64,
    pub tombstoned_slabs: u64,
    /// Bytes left in place behind cold-tier tombstones.
    pub pending_reclaim_bytes: u64,
}

/// Projected tier schedule costs (from [`Vault::tier_plan_policy_at`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TierProjection {
    pub policy: TierPolicy,
    pub transitions: usize,
    pub moved_bytes: u64,
    pub before_monthly_usd: f64,
    pub after_monthly_usd: f64,
    pub monthly_delta_usd: f64,
}

/// Monthly cost delta projected from reclaimed slab bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CostProjection {
    pub snapshot: Option<u64>,
    pub stored_bytes: u64,
    pub current_monthly_usd: f64,
    pub projected_monthly_usd: f64,
    pub monthly_savings_usd: f64,
    /// Vault slab bytes this projection assumes disappear.
    pub vault_bytes_reclaimed: u64,
    pub basis: String,
}

/// Per-source logical growth observed across snapshots.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GrowthProjection {
    pub source: String,
    pub first_seq: u64,
    pub last_seq: u64,
    pub snapshots: usize,
    pub bytes_grown: i64,
    pub elapsed_ms: u64,
    pub bytes_per_day: f64,
}

/// Disk-fill forecast derived from the snapshot growth rates.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FillProjection {
    pub free_bytes: Option<u64>,
    pub capacity_bytes: Option<u64>,
    pub observed_bytes_per_day: f64,
    /// `None` when free bytes were not supplied or growth is not positive.
    pub days_to_full: Option<f64>,
}

/// Full reclaim simulation result. No vault state is changed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReclaimReport {
    pub now_ms: u64,
    pub retention: RetentionProjection,
    pub cleanup: CleanupProjection,
    pub tier: Option<TierProjection>,
    pub costs: CostProjection,
    /// Cleanup candidate bytes that can be freed on the live volume.
    pub live_bytes_reclaimable_now: u64,
    /// Vault slab bytes that can be freed immediately.
    pub vault_bytes_reclaimable_now: u64,
    /// Vault slab bytes waiting behind cold-tier tombstones.
    pub vault_bytes_reclaimable_deferred: u64,
    /// Live + immediate vault reclaimable bytes.
    pub total_bytes_reclaimable_now: u64,
    /// Snapshots whose restore points would be removed by the retention policy.
    pub restore_epochs_affected: usize,
    pub restore_epochs_remaining: usize,
    pub growth: Vec<GrowthProjection>,
    pub fill: FillProjection,
    pub notes: Vec<String>,
}

#[allow(clippy::too_many_lines)]
fn project_cleanup(
    source: Option<&Path>,
    candidates: &[CleanupCandidate],
) -> Result<CleanupProjection> {
    let source_canon = match source {
        Some(source) => {
            let meta = fs::symlink_metadata(source)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(VaultError::InvalidInput(format!(
                    "cleanup source must be a real directory: {}",
                    source.display()
                )));
            }
            Some(fs::canonicalize(source)?)
        }
        None => None,
    };
    let mut seen_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut projected = Vec::with_capacity(candidates.len());
    let mut eligible_count = 0usize;
    let mut eligible_bytes = 0u64;
    let mut rejected_count = 0usize;
    let mut missing_count = 0usize;

    for candidate in candidates {
        let raw = PathBuf::from(&candidate.path);
        let resolved = if raw.is_absolute() {
            raw
        } else if let Some(source) = &source_canon {
            source.join(raw)
        } else {
            raw
        };
        let mut entry = CleanupCandidateProjection {
            path: candidate.path.clone(),
            status: "eligible".to_string(),
            size: 0,
            reclaimable_bytes: 0,
            hardlink_duplicate: false,
            reason: candidate.reason.clone(),
            detail: None,
        };
        let meta = match fs::symlink_metadata(&resolved) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                entry.status = "missing".to_string();
                entry.detail = Some(error.to_string());
                missing_count += 1;
                projected.push(entry);
                continue;
            }
            Err(error) => {
                entry.status = "error".to_string();
                entry.detail = Some(error.to_string());
                rejected_count += 1;
                projected.push(entry);
                continue;
            }
        };
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            entry.status = "symlink".to_string();
            entry.detail = Some("symlinks are never cleanup candidates".to_string());
            rejected_count += 1;
            projected.push(entry);
            continue;
        }
        if !file_type.is_file() {
            entry.status = "not_regular_file".to_string();
            entry.detail = Some("only regular files are cleanup candidates".to_string());
            rejected_count += 1;
            projected.push(entry);
            continue;
        }
        if let Some(source) = &source_canon {
            let canonical = match fs::canonicalize(&resolved) {
                Ok(canonical) => canonical,
                Err(error) => {
                    entry.status = "error".to_string();
                    entry.detail = Some(error.to_string());
                    rejected_count += 1;
                    projected.push(entry);
                    continue;
                }
            };
            if !canonical.starts_with(source) {
                entry.status = "outside_source".to_string();
                entry.detail = Some(format!("resolves outside source {}", source.display()));
                rejected_count += 1;
                projected.push(entry);
                continue;
            }
        }
        let size = meta.len();
        let duplicate = hardlink_key(&meta).is_some_and(|key| !seen_inodes.insert(key));
        entry.size = size;
        entry.hardlink_duplicate = duplicate;
        entry.reclaimable_bytes = if duplicate { 0 } else { size };
        eligible_count += 1;
        eligible_bytes = eligible_bytes.saturating_add(entry.reclaimable_bytes);
        projected.push(entry);
    }
    projected.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(CleanupProjection {
        source: source_canon.map(|path| path.display().to_string()),
        total_candidates: projected.len(),
        eligible_count,
        eligible_bytes,
        rejected_count,
        missing_count,
        candidates: projected,
    })
}

fn project_retention(vault: &Vault, policy: &RetentionPolicy) -> Result<RetentionProjection> {
    policy.validate()?;
    let snapshots = vault.snapshots();
    if policy.is_empty() {
        return Ok(RetentionProjection {
            policy_applied: false,
            snapshots_total: snapshots.len(),
            snapshots_kept: snapshots.len(),
            snapshots_deleted: 0,
            kept_seqs: snapshots.iter().map(|entry| entry.seq).collect(),
            deleted_seqs: Vec::new(),
            dead_drops: 0,
            dead_slabs: 0,
            reclaimed_bytes_now: 0,
            tombstoned_slabs: 0,
            pending_reclaim_bytes: 0,
        });
    }
    let preview = vault.prune_preview(policy)?;
    let mut kept_seqs: Vec<u64> = preview.keep.iter().map(|entry| entry.seq).collect();
    let mut deleted_seqs: Vec<u64> = preview.delete.iter().map(|entry| entry.seq).collect();
    kept_seqs.sort_unstable();
    deleted_seqs.sort_unstable();
    Ok(RetentionProjection {
        policy_applied: true,
        snapshots_total: snapshots.len(),
        snapshots_kept: kept_seqs.len(),
        snapshots_deleted: deleted_seqs.len(),
        kept_seqs,
        deleted_seqs,
        dead_drops: preview.dead_drops,
        dead_slabs: preview.dead_slabs,
        reclaimed_bytes_now: preview.reclaimed_bytes,
        tombstoned_slabs: preview.tombstoned_slabs,
        pending_reclaim_bytes: preview.pending_reclaim_bytes,
    })
}

fn project_growth(
    vault: &Vault,
    window: usize,
    free_bytes: Option<u64>,
    capacity_bytes: Option<u64>,
) -> (Vec<GrowthProjection>, FillProjection) {
    let mut by_source: BTreeMap<String, Vec<&SnapshotEntry>> = BTreeMap::new();
    for entry in vault.snapshots() {
        by_source
            .entry(entry.source.clone())
            .or_default()
            .push(entry);
    }
    let mut growth = Vec::new();
    for (source, entries) in &by_source {
        let start = entries.len().saturating_sub(window);
        let slice = &entries[start..];
        let first = slice.first().copied();
        let last = slice.last().copied();
        let (first_seq, last_seq, elapsed_ms, bytes_grown) = match (first, last) {
            (Some(first), Some(last)) => (
                first.seq,
                last.seq,
                last.created_ms.saturating_sub(first.created_ms),
                last.logical_bytes as i64 - first.logical_bytes as i64,
            ),
            _ => (0, 0, 0, 0),
        };
        let bytes_per_day = if elapsed_ms == 0 {
            0.0
        } else {
            bytes_grown as f64 / (elapsed_ms as f64 / 86_400_000.0)
        };
        growth.push(GrowthProjection {
            source: source.clone(),
            first_seq,
            last_seq,
            snapshots: slice.len(),
            bytes_grown,
            elapsed_ms,
            bytes_per_day,
        });
    }
    let observed_bytes_per_day: f64 = growth.iter().map(|row| row.bytes_per_day.max(0.0)).sum();
    let days_to_full = match free_bytes {
        Some(0) => Some(0.0),
        Some(free) if observed_bytes_per_day > 0.0 => Some(free as f64 / observed_bytes_per_day),
        _ => None,
    };
    (
        growth,
        FillProjection {
            free_bytes,
            capacity_bytes,
            observed_bytes_per_day,
            days_to_full,
        },
    )
}

/// Simulate a reclaim: preview the retention policy, cleanup candidate
/// list, tier schedule, monthly cost delta, and disk-fill forecast.
/// Read-only — nothing is pruned, moved, tiered, or rewritten.
pub fn simulate_reclaim(vault: &Vault, opts: &ReclaimOptions) -> Result<ReclaimReport> {
    let retention = project_retention(vault, &opts.retention)?;
    let cleanup = project_cleanup(opts.cleanup_source.as_deref(), &opts.cleanup_candidates)?;
    let tier = match &opts.tier_policy {
        Some(policy) => {
            let plan = vault.tier_plan_policy_at(policy, opts.now_ms)?;
            let moved_bytes = plan
                .transitions
                .iter()
                .map(|transition| transition.bytes)
                .sum();
            Some(TierProjection {
                policy: *policy,
                transitions: plan.transitions.len(),
                moved_bytes,
                before_monthly_usd: plan.projected.before_monthly_usd,
                after_monthly_usd: plan.projected.after_monthly_usd,
                monthly_delta_usd: plan.projected.after_monthly_usd
                    - plan.projected.before_monthly_usd,
            })
        }
        None => None,
    };

    let costs_report = vault.costs_at(opts.now_ms)?;
    let vault_bytes_reclaimable_now = retention.reclaimed_bytes_now;
    let base = costs_report.stored_bytes.max(vault_bytes_reclaimable_now);
    let fraction = if base == 0 {
        0.0
    } else {
        (vault_bytes_reclaimable_now as f64 / base as f64).min(1.0)
    };
    let projected_monthly_usd = costs_report.monthly_usd * (1.0 - fraction);
    let monthly_savings_usd = costs_report.monthly_usd - projected_monthly_usd;
    let costs = CostProjection {
        snapshot: costs_report.snapshot,
        stored_bytes: costs_report.stored_bytes,
        current_monthly_usd: costs_report.monthly_usd,
        projected_monthly_usd,
        monthly_savings_usd,
        vault_bytes_reclaimed: vault_bytes_reclaimable_now,
        basis: "linear projection: reclaimed slab bytes against priced stored bytes".to_string(),
    };

    let (growth, fill) = project_growth(
        vault,
        opts.growth_window.unwrap_or(2).max(2),
        opts.free_bytes,
        opts.capacity_bytes,
    );

    let live_bytes_reclaimable_now = cleanup.eligible_bytes;
    let total_bytes_reclaimable_now =
        live_bytes_reclaimable_now.saturating_add(vault_bytes_reclaimable_now);
    let restore_epochs_affected = retention.snapshots_deleted;
    let restore_epochs_remaining = retention.snapshots_kept;

    let mut notes = vec![
        "simulation only: no snapshots are pruned, no files are moved or deleted, and no tier overrides are written".to_string(),
        "cost delta is a linear estimate from reclaimed slab bytes; run `limnium costs` for the current bill and `limnium reclaim undo --help` for safe cleanup".to_string(),
    ];
    if vault.snapshots().len() < 2 {
        notes.push(
            "growth forecast needs at least two snapshots of a source; none projected".to_string(),
        );
    }
    if opts.tier_policy.is_none() {
        notes.push("no tier policy supplied; tier projection omitted".to_string());
    }

    Ok(ReclaimReport {
        now_ms: opts.now_ms,
        retention: retention.clone(),
        cleanup,
        tier,
        costs,
        live_bytes_reclaimable_now,
        vault_bytes_reclaimable_now,
        vault_bytes_reclaimable_deferred: retention.pending_reclaim_bytes,
        total_bytes_reclaimable_now,
        restore_epochs_affected,
        restore_epochs_remaining,
        growth,
        fill,
        notes,
    })
}

// ---------------------------------------------------------------------------
// Safe cleanup plan: build, confirm, execute, undo
// ---------------------------------------------------------------------------

/// One file listed in a cleanup plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupPlanFile {
    /// Path relative to the plan's `source` root.
    pub path: String,
    pub size: u64,
    pub mtime_ms: u64,
    /// Content fingerprint (BLAKE3 over the file's content-defined
    /// chunk hashes) verified again immediately before any move.
    pub fingerprint: String,
    pub reason: String,
}

/// A reviewed safe-cleanup plan. Building it never touches files; the
/// `plan_id` is the confirmation token required by
/// [`execute_cleanup_plan`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupPlan {
    pub plan_id: String,
    pub source: String,
    pub selector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_tag: Option<String>,
    pub files: Vec<CleanupPlanFile>,
    pub total_bytes: u64,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// One completed or planned Trash move.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupMove {
    /// Path relative to the plan's source root.
    pub path: String,
    pub from: String,
    pub to: String,
    pub size: u64,
}

/// Result of [`execute_cleanup_plan`] (or its dry run).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupExecuteReport {
    pub plan_id: String,
    pub source: String,
    pub executed: bool,
    pub dry_run: bool,
    pub moved: Vec<CleanupMove>,
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_seq: Option<u64>,
    #[serde(default)]
    pub notes: Vec<String>,
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[derive(Serialize)]
struct PlanDigestInput<'a> {
    source: &'a str,
    selector: &'a str,
    backup_seq: Option<u64>,
    backup_tag: Option<&'a str>,
    files: &'a [CleanupPlanFile],
    total_bytes: u64,
}

fn cleanup_plan_digest(plan: &CleanupPlan) -> Result<String> {
    let input = PlanDigestInput {
        source: &plan.source,
        selector: &plan.selector,
        backup_seq: plan.backup_seq,
        backup_tag: plan.backup_tag.as_deref(),
        files: &plan.files,
        total_bytes: plan.total_bytes,
    };
    let bytes = serde_json::to_vec(&input)
        .map_err(|error| VaultError::Corrupt(format!("cleanup plan digest: {error}")))?;
    Ok(hex_lower(&limnifs_core::merkle::hash_section(&bytes)))
}

fn validate_cleanup_source(source: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() {
        return Err(VaultError::InvalidInput(format!(
            "refusing symlink cleanup source {}",
            source.display()
        )));
    }
    if !meta.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "cleanup source must be a directory: {}",
            source.display()
        )));
    }
    Ok(fs::canonicalize(source)?)
}

fn relative_cleanup_path(path: &Path) -> Result<String> {
    if path.as_os_str().is_empty() {
        return Err(VaultError::InvalidInput(
            "cleanup candidate has an empty relative path".to_string(),
        ));
    }
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            _ => {
                return Err(VaultError::InvalidInput(format!(
                    "unsafe relative cleanup path: {}",
                    path.display()
                )));
            }
        }
    }
    Ok(path.to_string_lossy().replace('\\', "/"))
}

/// Build a safe cleanup plan from explicit candidates. Every candidate
/// must resolve to a regular non-symlink file inside `source`; the plan
/// is sorted by relative path and carries a deterministic `plan_id`.
pub fn build_cleanup_plan(
    source: &Path,
    candidates: &[CleanupCandidate],
    selector: &str,
    backup_seq: Option<u64>,
    backup_tag: Option<&str>,
) -> Result<CleanupPlan> {
    let source_canon = validate_cleanup_source(source)?;
    let mut ordered: Vec<&CleanupCandidate> = candidates.iter().collect();
    ordered.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.reason.cmp(&b.reason)));
    let mut files: BTreeMap<String, CleanupPlanFile> = BTreeMap::new();
    for candidate in ordered {
        let raw = PathBuf::from(&candidate.path);
        let joined = if raw.is_absolute() {
            raw
        } else {
            source_canon.join(&raw)
        };
        let meta = fs::symlink_metadata(&joined).map_err(|error| {
            VaultError::InvalidInput(format!("cleanup candidate {}: {error}", candidate.path))
        })?;
        if meta.file_type().is_symlink() {
            return Err(VaultError::InvalidInput(format!(
                "refusing symlink cleanup candidate {}",
                candidate.path
            )));
        }
        if !meta.file_type().is_file() {
            return Err(VaultError::InvalidInput(format!(
                "cleanup candidate is not a regular file: {}",
                candidate.path
            )));
        }
        let canonical = fs::canonicalize(&joined)?;
        let relative = canonical.strip_prefix(&source_canon).map_err(|_| {
            VaultError::InvalidInput(format!(
                "cleanup candidate {} resolves outside source {}",
                candidate.path,
                source_canon.display()
            ))
        })?;
        let rel = relative_cleanup_path(relative)?;
        if files.contains_key(&rel) {
            continue;
        }
        let fingerprint = crate::duplicates::file_fingerprint(&canonical)?;
        let reason = if candidate.reason.trim().is_empty() {
            "selected cleanup candidate".to_string()
        } else {
            candidate.reason.clone()
        };
        files.insert(
            rel.clone(),
            CleanupPlanFile {
                path: rel,
                size: meta.len(),
                mtime_ms: mtime_ms(&meta),
                fingerprint,
                reason,
            },
        );
    }
    let file_list: Vec<CleanupPlanFile> = files.into_values().collect();
    let total_bytes = file_list
        .iter()
        .fold(0u64, |sum, file| sum.saturating_add(file.size));
    let mut plan = CleanupPlan {
        plan_id: String::new(),
        source: source_canon.display().to_string(),
        selector: selector.to_string(),
        backup_seq,
        backup_tag: backup_tag.map(str::to_string),
        files: file_list,
        total_bytes,
        notes: vec![
            "no files are deleted or moved by this plan; review it, then run `limnium reclaim execute --plan <file> --confirm <plan_id>` to move the listed files to Trash".to_string(),
        ],
    };
    if backup_seq.is_some() {
        plan.notes.push(format!(
            "vault backup snapshot #{} recorded before listing files; `limnium reclaim undo --plan <file> --to <dir>` restores it",
            backup_seq.unwrap_or(0)
        ));
    } else {
        plan.notes.push(
            "no vault backup snapshot is attached to this plan (pass --backup to create one before listing files)"
                .to_string(),
        );
    }
    plan.plan_id = cleanup_plan_digest(&plan)?;
    Ok(plan)
}

/// Optionally create a vault snapshot of `source`, then build the
/// cleanup plan. Snapshot creation happens before the file list is
/// produced; the plan records the backup sequence number.
pub fn plan_cleanup_with_backup(
    vault: Option<&mut Vault>,
    source: &Path,
    candidates: &[CleanupCandidate],
    selector: &str,
    backup_tag: Option<&str>,
) -> Result<CleanupPlan> {
    plan_cleanup_with_backup_options(
        vault,
        source,
        candidates,
        selector,
        backup_tag,
        &crate::vault::SnapshotOptions::default(),
    )
}

/// Like [`plan_cleanup_with_backup`] with explicit snapshot options
/// (the duplicate scanner passes the scan's chunk size so the backup's
/// drop IDs stay comparable with previously scanned snapshots).
pub fn plan_cleanup_with_backup_options(
    vault: Option<&mut Vault>,
    source: &Path,
    candidates: &[CleanupCandidate],
    selector: &str,
    backup_tag: Option<&str>,
    snapshot_options: &crate::vault::SnapshotOptions,
) -> Result<CleanupPlan> {
    let source_canon = validate_cleanup_source(source)?;
    let (backup_seq, backup_tag) = match (backup_tag, vault) {
        (Some(tag), Some(vault)) => {
            let entry = vault.snapshot(&source_canon, tag, snapshot_options)?;
            (Some(entry.seq), Some(tag.to_string()))
        }
        (Some(_), None) => {
            return Err(VaultError::InvalidInput(
                "backup requested but no vault is open".to_string(),
            ));
        }
        (None, _) => (None, None),
    };
    build_cleanup_plan(
        source,
        candidates,
        selector,
        backup_seq,
        backup_tag.as_deref(),
    )
}

#[cfg(target_os = "macos")]
fn default_trash_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| {
        VaultError::InvalidInput("cannot locate Trash ($HOME unset); pass --trash-dir".to_string())
    })?;
    Ok(PathBuf::from(home).join(".Trash"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn default_trash_dir() -> Result<PathBuf> {
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME") {
        return Ok(PathBuf::from(data_home).join("Trash").join("files"));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| {
        VaultError::InvalidInput("cannot locate Trash ($HOME unset); pass --trash-dir".to_string())
    })?;
    Ok(PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("Trash")
        .join("files"))
}

#[cfg(not(unix))]
fn default_trash_dir() -> Result<PathBuf> {
    Err(VaultError::InvalidInput(
        "no default Trash directory on this platform; pass --trash-dir".to_string(),
    ))
}

struct ValidatedMove {
    plan_file: CleanupPlanFile,
    from: PathBuf,
}

fn validate_plan_integrity(plan: &CleanupPlan) -> Result<PathBuf> {
    let expected = cleanup_plan_digest(plan)?;
    if expected != plan.plan_id {
        return Err(VaultError::InvalidInput(format!(
            "cleanup plan integrity check failed: plan_id {} does not match contents (expected {expected})",
            plan.plan_id
        )));
    }
    let source = validate_cleanup_source(Path::new(&plan.source))?;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for file in &plan.files {
        if !seen.insert(file.path.clone()) {
            return Err(VaultError::InvalidInput(format!(
                "cleanup plan lists {} more than once",
                file.path
            )));
        }
        relative_cleanup_path(Path::new(&file.path))?;
    }
    Ok(source)
}

fn validate_plan_files(plan: &CleanupPlan, source: &Path) -> Result<Vec<ValidatedMove>> {
    let mut validated = Vec::with_capacity(plan.files.len());
    for file in &plan.files {
        let from = source.join(&file.path);
        let meta = fs::symlink_metadata(&from).map_err(|error| {
            VaultError::InvalidInput(format!(
                "cleanup plan file {} is no longer present: {error}",
                file.path
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(VaultError::InvalidInput(format!(
                "refusing cleanup of non-regular or symlink path {}",
                file.path
            )));
        }
        if meta.len() != file.size {
            return Err(VaultError::InvalidInput(format!(
                "cleanup plan file {} changed size since the plan was built ({} -> {})",
                file.path,
                file.size,
                meta.len()
            )));
        }
        if mtime_ms(&meta) != file.mtime_ms {
            return Err(VaultError::InvalidInput(format!(
                "cleanup plan file {} changed mtime since the plan was built — rebuild the plan",
                file.path
            )));
        }
        let fingerprint = crate::duplicates::file_fingerprint(&from)?;
        if fingerprint != file.fingerprint {
            return Err(VaultError::InvalidInput(format!(
                "cleanup plan file {} content changed since the plan was built — rebuild the plan",
                file.path
            )));
        }
        validated.push(ValidatedMove {
            plan_file: file.clone(),
            from,
        });
    }
    Ok(validated)
}

/// A cleanup source that looks like a Limnium vault must not be routed
/// through the OS-wide Trash; explicit `--trash-dir` and the legacy rename
/// path stay available.
fn is_likely_vault_source(source: &Path) -> bool {
    source.join("catalog.json").is_file()
        || source.join("vault.idx").exists()
        || source.join("limnium.lock").exists()
        || source.join("vault.toml").exists()
}

enum TrashApproach {
    Rename(PathBuf),
    Freedesktop(crate::trash::freedesktop::TrashEnv),
    #[cfg(target_os = "macos")]
    MacNative,
    #[cfg(windows)]
    WindowsNative,
}

fn resolve_trash_approach(
    source: &Path,
    trash_dir: Option<&Path>,
    injected_freedesktop: Option<&crate::trash::freedesktop::TrashEnv>,
) -> Result<TrashApproach> {
    if let Some(dir) = trash_dir {
        return Ok(TrashApproach::Rename(dir.to_path_buf()));
    }
    let vault_source = is_likely_vault_source(source);
    if let Some(env) = injected_freedesktop {
        if !vault_source {
            return Ok(TrashApproach::Freedesktop(env.clone()));
        }
    } else if !vault_source {
        #[cfg(target_os = "macos")]
        {
            if crate::trash::native_available() {
                return Ok(TrashApproach::MacNative);
            }
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            if let Ok(env) = crate::trash::freedesktop::TrashEnv::from_env() {
                return Ok(TrashApproach::Freedesktop(env));
            }
        }
        #[cfg(windows)]
        {
            if crate::trash::native_available() {
                return Ok(TrashApproach::WindowsNative);
            }
        }
    }
    Ok(TrashApproach::Rename(default_trash_dir()?))
}

fn cleanup_move_from_plan_file(plan_file: &CleanupPlanFile, from: &Path, to: &str) -> CleanupMove {
    CleanupMove {
        path: plan_file.path.clone(),
        from: from.display().to_string(),
        to: to.to_string(),
        size: plan_file.size,
    }
}

fn cleanup_moves_total_bytes(moves: &[CleanupMove]) -> u64 {
    moves
        .iter()
        .fold(0u64, |sum, item| sum.saturating_add(item.size))
}

fn dry_run_cleanup_report(plan: &CleanupPlan, moves: Vec<CleanupMove>) -> CleanupExecuteReport {
    let total_bytes = cleanup_moves_total_bytes(&moves);
    CleanupExecuteReport {
        plan_id: plan.plan_id.clone(),
        source: plan.source.clone(),
        executed: false,
        dry_run: true,
        moved: moves,
        total_bytes,
        backup_seq: plan.backup_seq,
        notes: vec!["dry run: validated the plan and files; nothing was moved".to_string()],
    }
}

fn executed_cleanup_report(plan: &CleanupPlan, moves: Vec<CleanupMove>) -> CleanupExecuteReport {
    let total_bytes = cleanup_moves_total_bytes(&moves);
    CleanupExecuteReport {
        plan_id: plan.plan_id.clone(),
        source: plan.source.clone(),
        executed: true,
        dry_run: false,
        moved: moves,
        total_bytes,
        backup_seq: plan.backup_seq,
        notes: if plan.backup_seq.is_some() {
            vec![
                "files were moved (not deleted) to Trash; undo with `limnium reclaim undo --plan <file> --to <dir>` from the vault backup".to_string(),
            ]
        } else {
            vec![
                "files were moved (not deleted) to Trash; this plan had no vault backup snapshot"
                    .to_string(),
            ]
        },
    }
}

fn plan_rename_moves(validated: &[ValidatedMove], trash_dir: &Path) -> Vec<CleanupMove> {
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut moves = Vec::with_capacity(validated.len());
    for item in validated {
        let file_name = item.from.file_name().map_or_else(
            || "unnamed".to_string(),
            |name| name.to_string_lossy().into_owned(),
        );
        let to = crate::trash::unique_path_in(trash_dir, &file_name, &mut used);
        moves.push(cleanup_move_from_plan_file(
            &item.plan_file,
            &item.from,
            &to.display().to_string(),
        ));
    }
    moves
}

fn move_cleanup_rename(
    plan: &CleanupPlan,
    validated: &[ValidatedMove],
    trash_dir: &Path,
    dry_run: bool,
) -> Result<CleanupExecuteReport> {
    if !dry_run {
        if let Ok(meta) = fs::symlink_metadata(trash_dir) {
            if !meta.is_dir() {
                return Err(VaultError::InvalidInput(format!(
                    "trash directory is not a directory: {}",
                    trash_dir.display()
                )));
            }
        } else {
            fs::create_dir_all(trash_dir)?;
        }
    }
    let moves = plan_rename_moves(validated, trash_dir);
    if dry_run {
        return Ok(dry_run_cleanup_report(plan, moves));
    }
    let mut completed: Vec<CleanupMove> = Vec::with_capacity(moves.len());
    for item in moves {
        if let Err(error) = fs::rename(&item.from, &item.to) {
            // Roll back any moves already completed so a failed batch
            // fails cleanly (nothing deleted, originals restored).
            for done in completed.iter().rev() {
                let _ = fs::rename(&done.to, &done.from);
            }
            return Err(VaultError::InvalidInput(format!(
                "moving {} to Trash failed ({error}); previous moves rolled back",
                item.from
            )));
        }
        completed.push(item);
    }
    Ok(executed_cleanup_report(plan, completed))
}

fn move_cleanup_freedesktop(
    plan: &CleanupPlan,
    validated: &[ValidatedMove],
    env: &crate::trash::freedesktop::TrashEnv,
    dry_run: bool,
) -> Result<CleanupExecuteReport> {
    if dry_run {
        let mut reserved = BTreeSet::new();
        let mut moves = Vec::with_capacity(validated.len());
        for item in validated {
            let planned = crate::trash::freedesktop::plan_move(&item.from, env, &mut reserved)
                .map_err(|error| {
                    VaultError::InvalidInput(format!(
                        "planning Trash move for {} failed: {error}",
                        item.from.display()
                    ))
                })?;
            moves.push(cleanup_move_from_plan_file(
                &item.plan_file,
                &item.from,
                &planned.destination.display().to_string(),
            ));
        }
        return Ok(dry_run_cleanup_report(plan, moves));
    }
    let now_ms = crate::trash::unix_now_ms();
    let mut completed: Vec<(PathBuf, crate::trash::TrashMove)> = Vec::new();
    let mut moves = Vec::with_capacity(validated.len());
    for item in validated {
        match crate::trash::freedesktop::move_to_trash(&item.from, env, now_ms) {
            Ok(done) => {
                moves.push(cleanup_move_from_plan_file(
                    &item.plan_file,
                    &item.from,
                    &done.destination.display().to_string(),
                ));
                completed.push((item.from.clone(), done));
            }
            Err(error) => {
                for (original, done) in completed.iter().rev() {
                    crate::trash::freedesktop::rollback(done, original);
                }
                return Err(VaultError::InvalidInput(format!(
                    "moving {} to Trash failed ({error}); previous moves rolled back",
                    item.from.display()
                )));
            }
        }
    }
    Ok(executed_cleanup_report(plan, moves))
}

#[cfg(target_os = "macos")]
fn move_cleanup_macos_native(
    plan: &CleanupPlan,
    validated: &[ValidatedMove],
    dry_run: bool,
) -> Result<CleanupExecuteReport> {
    if dry_run {
        let trash_dir = default_trash_dir()?;
        let moves = plan_rename_moves(validated, &trash_dir);
        return Ok(dry_run_cleanup_report(plan, moves));
    }
    let mut completed: Vec<(PathBuf, crate::trash::TrashMove)> = Vec::new();
    let mut moves = Vec::with_capacity(validated.len());
    for item in validated {
        match crate::trash::move_native(&item.from) {
            Ok(done) => {
                moves.push(cleanup_move_from_plan_file(
                    &item.plan_file,
                    &item.from,
                    &done.destination.display().to_string(),
                ));
                completed.push((item.from.clone(), done));
            }
            Err(error) => {
                for (original, done) in completed.iter().rev() {
                    crate::trash::rollback_native(done, original);
                }
                return Err(VaultError::InvalidInput(format!(
                    "moving {} to Trash failed ({error}); previous moves rolled back",
                    item.from.display()
                )));
            }
        }
    }
    Ok(executed_cleanup_report(plan, moves))
}

/// Shared Windows Recycle Bin batch flow. `move_one` performs the actual
/// platform move (the shell call on Windows, a fake in tests). The Windows
/// Recycle Bin has no programmatic undo: if a later file fails, items moved
/// earlier stay in the Recycle Bin (recoverable from Explorer or the vault
/// backup) and the error says so instead of claiming a rollback.
#[cfg(any(windows, test))]
fn move_cleanup_recycle_bin<F>(
    plan: &CleanupPlan,
    validated: &[ValidatedMove],
    dry_run: bool,
    mut move_one: F,
) -> Result<CleanupExecuteReport>
where
    F: FnMut(&Path) -> std::result::Result<crate::trash::TrashMove, String>,
{
    if dry_run {
        let paths: Vec<PathBuf> = validated.iter().map(|item| item.from.clone()).collect();
        let planned = crate::trash::plan_windows_recycle_bin_batch(&paths).map_err(|error| {
            VaultError::InvalidInput(format!("planning Windows Recycle Bin move failed: {error}"))
        })?;
        let moves = validated
            .iter()
            .zip(planned)
            .map(|(item, planned)| {
                cleanup_move_from_plan_file(
                    &item.plan_file,
                    &item.from,
                    &planned.destination.display().to_string(),
                )
            })
            .collect();
        return Ok(dry_run_cleanup_report(plan, moves));
    }
    let mut moves = Vec::with_capacity(validated.len());
    for item in validated {
        match move_one(&item.from) {
            Ok(done) => {
                moves.push(cleanup_move_from_plan_file(
                    &item.plan_file,
                    &item.from,
                    &done.destination.display().to_string(),
                ));
            }
            Err(error) => {
                let moved_count = moves.len();
                return Err(VaultError::InvalidInput(format!(
                    "moving {} to Trash failed ({error}); {} previous file(s) remain in the Windows Recycle Bin — restore them from Explorer or the plan's vault backup",
                    item.from.display(),
                    moved_count
                )));
            }
        }
    }
    Ok(executed_cleanup_report(plan, moves))
}

#[cfg(windows)]
fn move_cleanup_windows_native(
    plan: &CleanupPlan,
    validated: &[ValidatedMove],
    dry_run: bool,
) -> Result<CleanupExecuteReport> {
    move_cleanup_recycle_bin(plan, validated, dry_run, crate::trash::move_native)
}

/// Execute a reviewed cleanup plan by moving its listed files into Trash
/// (nothing is deleted). The platform-native Trash API is used when
/// available (macOS `NSFileManager` shim, Linux freedesktop.org Trash,
/// Windows Recycle Bin via `SHFileOperationW`); an explicit `trash_dir` or
/// an unavailable native API uses a same-volume rename instead.
///
/// * `confirm` must equal `plan.plan_id` unless `dry_run` is set (and
///   any supplied confirm is still checked).
/// * Every file is reverified (regular, not symlink, size, mtime,
///   content fingerprint) before anything moves.
/// * With `dry_run`, the moves are validated and reported but no
///   directory is created and no file is touched.
pub fn execute_cleanup_plan(
    plan: &CleanupPlan,
    confirm: Option<&str>,
    trash_dir: Option<&Path>,
    dry_run: bool,
) -> Result<CleanupExecuteReport> {
    execute_cleanup_plan_with_env(plan, confirm, trash_dir, dry_run, None)
}

fn execute_cleanup_plan_with_env(
    plan: &CleanupPlan,
    confirm: Option<&str>,
    trash_dir: Option<&Path>,
    dry_run: bool,
    injected_freedesktop_env: Option<&crate::trash::freedesktop::TrashEnv>,
) -> Result<CleanupExecuteReport> {
    let source = validate_plan_integrity(plan)?;
    if let Some(confirm) = confirm {
        if confirm != plan.plan_id {
            return Err(VaultError::InvalidInput(format!(
                "confirmation does not match plan_id {}",
                plan.plan_id
            )));
        }
    }
    if !dry_run && confirm.is_none() {
        return Err(VaultError::InvalidInput(format!(
            "refusing to move files without confirmation: pass --confirm {}",
            plan.plan_id
        )));
    }
    let validated = validate_plan_files(plan, &source)?;
    match resolve_trash_approach(&source, trash_dir, injected_freedesktop_env)? {
        TrashApproach::Rename(dir) => move_cleanup_rename(plan, &validated, &dir, dry_run),
        TrashApproach::Freedesktop(env) => {
            move_cleanup_freedesktop(plan, &validated, &env, dry_run)
        }
        #[cfg(target_os = "macos")]
        TrashApproach::MacNative => move_cleanup_macos_native(plan, &validated, dry_run),
        #[cfg(windows)]
        TrashApproach::WindowsNative => move_cleanup_windows_native(plan, &validated, dry_run),
    }
}

/// Restore a cleanup plan's vault backup snapshot into `to` (the
/// vault-backed undo). Fails when the plan carries no backup.
pub fn restore_cleanup_backup(
    vault: &mut Vault,
    plan: &CleanupPlan,
    to: &Path,
    path: Option<&str>,
    overwrite: bool,
) -> Result<crate::restore::RestoreReport> {
    validate_plan_integrity(plan)?;
    let seq = plan.backup_seq.ok_or_else(|| {
        VaultError::InvalidInput("cleanup plan has no vault backup snapshot to restore".to_string())
    })?;
    vault.restore(seq, path, to, overwrite)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_files_keeps_largest_and_breaks_ties_by_path() {
        let mut top = TopFiles::new(2);
        for (path, size) in [("b", 5), ("a", 5), ("c", 1)] {
            top.push(FileUsage {
                path: path.to_string(),
                size,
                allocated_bytes: size,
                hardlink_duplicate: false,
            });
        }
        let items = top.into_vec();
        assert_eq!(
            items.iter().map(|i| i.path.as_str()).collect::<Vec<_>>(),
            vec!["a", "b"]
        );
    }

    #[test]
    fn relative_cleanup_path_rejects_parent_components() {
        assert!(relative_cleanup_path(Path::new("../escape")).is_err());
        assert!(relative_cleanup_path(Path::new("a/b")).is_ok());
        assert!(relative_cleanup_path(Path::new("")).is_err());
    }

    #[test]
    fn privilege_hint_is_deterministic_and_permission_only() {
        assert_eq!(
            privilege_hint_for_errors(["no such file or directory"]),
            None,
            "non-permission errors must not produce a privilege hint"
        );
        let hint = privilege_hint_for_errors(["Permission denied (os error 13)"])
            .expect("permission denied produces a hint");
        assert!(
            hint.contains("Administrator"),
            "hint mentions Administrator"
        );
        assert!(hint.contains("permissions"), "hint explains permissions");
        assert!(
            hint.contains("never escalates"),
            "hint states no automatic escalation"
        );
        assert_eq!(
            privilege_hint_for_errors(["Access is denied. (os error 5)"]),
            Some(hint.clone()),
            "Windows access-denied text maps to the same deterministic hint"
        );
        assert_eq!(
            privilege_hint_for_errors(["Operation not permitted (os error 1)"]),
            Some(hint.clone()),
            "EPERM maps to the same deterministic hint"
        );
        assert_eq!(
            privilege_hint_for_errors(["ok", "Permission denied", "other"]),
            Some(hint)
        );
    }

    #[test]
    fn is_likely_vault_source_detects_vault_markers() {
        let work = crate::trash::tests_support::workdir("vault-marker");
        let plain = work.join("plain");
        fs::create_dir_all(&plain).expect("plain");
        assert!(!is_likely_vault_source(&plain));
        let vault = work.join("vault");
        fs::create_dir_all(&vault).expect("vault");
        fs::write(vault.join("catalog.json"), b"{}").expect("catalog");
        assert!(is_likely_vault_source(&vault));
    }

    #[test]
    fn freedesktop_cleanup_moves_into_xdg_trash_and_records_trashinfo() {
        let work = crate::trash::tests_support::workdir("freedesktop-cleanup");
        let source = work.join("source");
        fs::create_dir_all(&source).expect("source");
        fs::write(source.join("victim.txt"), b"victim bytes").expect("victim");
        fs::write(source.join("keep.txt"), b"keep").expect("keep");
        let plan = build_cleanup_plan(
            &source,
            &[CleanupCandidate::new("victim.txt", "victim")],
            "manual",
            None,
            None,
        )
        .expect("plan");
        let env = crate::trash::freedesktop::TrashEnv {
            xdg_data_home: Some(work.join("xdg")),
            home: Some(work.join("home")),
            uid: 1000,
        };
        let dry = execute_cleanup_plan_with_env(&plan, Some(&plan.plan_id), None, true, Some(&env))
            .expect("dry run");
        assert!(dry.dry_run, "dry run must set dry_run");
        assert!(!dry.executed, "dry run must not execute");
        assert_eq!(dry.moved.len(), 1);
        let expected = work
            .join("xdg")
            .join("Trash")
            .join("files")
            .join("victim.txt");
        assert_eq!(
            dry.moved[0].to,
            expected.display().to_string(),
            "dry run reports the freedesktop destination"
        );
        assert!(
            !work.join("xdg").exists(),
            "dry run must not create Trash dirs"
        );
        assert!(source.join("victim.txt").is_file());

        let done =
            execute_cleanup_plan_with_env(&plan, Some(&plan.plan_id), None, false, Some(&env))
                .expect("execute");
        assert!(done.executed, "execute must set executed");
        assert_eq!(done.moved.len(), 1);
        assert_eq!(done.moved[0].to, expected.display().to_string());
        assert!(
            !source.join("victim.txt").exists(),
            "victim moved out of source"
        );
        assert_eq!(fs::read(&expected).expect("trashed bytes"), b"victim bytes");
        let info = work
            .join("xdg")
            .join("Trash")
            .join("info")
            .join("victim.txt.trashinfo");
        let text = fs::read_to_string(&info).expect("trashinfo text");
        assert!(
            text.starts_with("[Trash Info]\nPath="),
            "unexpected trashinfo: {text}"
        );
        assert!(
            text.contains("DeletionDate="),
            "trashinfo carries a deletion date: {text}"
        );
        assert!(
            source.join("keep.txt").is_file(),
            "unlisted files stay untouched"
        );
    }

    fn recycle_bin_plan(work: &Path) -> (CleanupPlan, Vec<ValidatedMove>) {
        let source = work.join("source");
        fs::create_dir_all(&source).expect("source");
        fs::write(source.join("a.txt"), b"alpha").expect("a");
        fs::write(source.join("b.txt"), b"beta").expect("b");
        let plan = build_cleanup_plan(
            &source,
            &[
                CleanupCandidate::new("a.txt", "dup"),
                CleanupCandidate::new("b.txt", "dup"),
            ],
            "manual",
            None,
            None,
        )
        .expect("plan");
        let source_canon = validate_plan_integrity(&plan).expect("integrity");
        let validated = validate_plan_files(&plan, &source_canon).expect("files");
        (plan, validated)
    }

    #[test]
    fn recycle_bin_dry_run_validates_and_reports_deterministic_destination() {
        let work = crate::trash::tests_support::workdir("recycle-dry");
        let (plan, validated) = recycle_bin_plan(&work);
        let mut called = false;
        let dry = move_cleanup_recycle_bin(&plan, &validated, true, |_path| {
            called = true;
            Err("dry run must not call the mover".to_string())
        })
        .expect("dry run");
        assert!(!called, "dry run must not move files");
        assert!(dry.dry_run, "dry run flag must be set");
        assert!(!dry.executed, "dry run must not report execution");
        assert_eq!(dry.moved.len(), 2, "both planned files are reported");
        for item in &dry.moved {
            assert_eq!(
                item.to,
                crate::trash::WINDOWS_RECYCLE_BIN_DESTINATION,
                "Windows destination marker is deterministic"
            );
        }
        assert_eq!(dry.total_bytes, 9, "alpha + beta bytes accounted");
        let source = Path::new(&plan.source);
        assert!(
            source.join("a.txt").is_file(),
            "dry run leaves a.txt in place"
        );
        assert!(
            source.join("b.txt").is_file(),
            "dry run leaves b.txt in place"
        );
    }

    #[test]
    fn recycle_bin_execute_moves_files_and_reports_honest_failure() {
        let work = crate::trash::tests_support::workdir("recycle-exec");
        let (plan, validated) = recycle_bin_plan(&work);
        let recycled = work.join("recycled");
        fs::create_dir_all(&recycled).expect("recycled dir");
        let mut moved = Vec::new();
        let report = move_cleanup_recycle_bin(&plan, &validated, false, |path| {
            let name = path.file_name().expect("name").to_os_string();
            let destination = recycled.join(&name);
            fs::rename(path, &destination).map_err(|error| error.to_string())?;
            moved.push(path.to_path_buf());
            Ok(crate::trash::TrashMove {
                destination: PathBuf::from(crate::trash::WINDOWS_RECYCLE_BIN_DESTINATION),
                info_file: None,
            })
        })
        .expect("execute");
        assert!(report.executed, "executed flag must be set");
        assert_eq!(moved.len(), 2, "both files were passed to the mover");
        assert_eq!(report.moved.len(), 2, "both moves are reported");
        assert_eq!(report.total_bytes, 9, "total bytes");
        for item in &report.moved {
            assert_eq!(
                item.to,
                crate::trash::WINDOWS_RECYCLE_BIN_DESTINATION,
                "Windows destination marker is deterministic"
            );
            assert!(
                !Path::new(&item.from).exists(),
                "source file was moved away"
            );
        }
        assert_eq!(fs::read(recycled.join("a.txt")).expect("a"), b"alpha");
        assert_eq!(fs::read(recycled.join("b.txt")).expect("b"), b"beta");

        let fail_work = crate::trash::tests_support::workdir("recycle-fail");
        let (fail_plan, fail_validated) = recycle_bin_plan(&fail_work);
        let mut calls = 0usize;
        let mut first_destination = None;
        let error = move_cleanup_recycle_bin(&fail_plan, &fail_validated, false, |path| {
            calls += 1;
            if calls == 1 {
                let destination = recycled.join("first-moved.txt");
                fs::rename(path, &destination).map_err(|error| error.to_string())?;
                first_destination = Some(destination);
                Ok(crate::trash::TrashMove {
                    destination: PathBuf::from(crate::trash::WINDOWS_RECYCLE_BIN_DESTINATION),
                    info_file: None,
                })
            } else {
                Err("simulated shell failure".to_string())
            }
        })
        .expect_err("second move fails");
        let message = error.to_string();
        assert!(
            message.contains("Windows Recycle Bin")
                && message.contains("1 previous file(s) remain")
                && message.contains("simulated shell failure"),
            "failure message is honest about Recycle Bin state: {message}"
        );
        assert!(
            !message.contains("rolled back"),
            "Windows flow must not claim a rollback: {message}"
        );
        assert_eq!(calls, 2, "the batch stops at the failing file");
        let first = first_destination.expect("first file was moved");
        assert!(
            first.is_file(),
            "the already-recycled first file is not silently undone"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_native_trash_is_selected_and_explicit_trash_dir_still_wins() {
        let work = crate::trash::tests_support::workdir("win-approach");
        let source = work.join("source");
        fs::create_dir_all(&source).expect("source");
        match resolve_trash_approach(&source, None, None).expect("approach") {
            TrashApproach::WindowsNative => {}
            _ => panic!("expected the native Windows Recycle Bin approach"),
        }
        let explicit = work.join("explicit-trash");
        match resolve_trash_approach(&source, Some(&explicit), None).expect("explicit") {
            TrashApproach::Rename(dir) => {
                assert_eq!(dir, explicit, "explicit --trash-dir selects rename");
            }
            _ => panic!("explicit --trash-dir must select the rename path"),
        }
    }
}
