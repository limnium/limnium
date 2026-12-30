//! Point-in-time access and delta restore (#19): `ls`, `cat`, `diff`,
//! and `sync` over the flat snapshot model — manifest-only analysis
//! plus ranged slab reads, no full materialization.
//!
//! `sync` semantics (documented contract):
//! - Destination represents snapshot `--from` (normally a prior
//!   `restore`); `sync` overlays `--to` onto it.
//! - Unchanged files are never rewritten or re-read: they are kept when
//!   present with the recorded size and only materialized if missing or
//!   size-mismatched (so an empty destination still converges to a full
//!   `--to` tree without rewriting anything when it already matches).
//! - Added/changed files write only their new bytes; metadata-only
//!   changes reapply metadata without rewriting content; hardlinks are
//!   recreated and counted as zero payload bytes.
//! - Paths present in `--from` but absent from `--to` are **left in
//!   place** by default and reported (`removed_left`). With
//!   `delete = true` they are removed bottom-up, limited strictly to
//!   paths tracked by `--from` (untracked destination files are never
//!   touched; non-empty directories whose remaining content is
//!   untracked are reported in `delete_skipped`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::inode::{ContentHandle, Inode};
use limnifs_core::metadata::MetadataBlob;
use limnifs_core::query::PathEntry;
use limnifs_core::slab_source::SlabSource;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::fidelity::FidelityAccum;
use crate::restore::{apply_directory_metadata, write_regular_file};
use crate::vault::{ListingRow, NodeKind, RestoreListingReport};

/// Normalize a user-supplied snapshot path (`/sub/`, `./sub`, `sub/`)
/// to the manifest form (`sub`). Empty means the snapshot root.
#[must_use]
pub fn normalize_snapshot_path(input: &str) -> String {
    let mut path = input.trim();
    while let Some(rest) = path.strip_prefix('/') {
        path = rest;
    }
    while let Some(rest) = path.strip_suffix('/') {
        path = rest;
    }
    if path == "." || path == "./" {
        String::new()
    } else {
        path.trim_start_matches("./").to_string()
    }
}

/// Result of `limnium ls`: one directory level (or a single file) of a
/// snapshot, reusing the restore-listing rows.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LsReport {
    pub seq: u64,
    /// Normalized snapshot-relative path (`""` for the root).
    pub path: String,
    pub entries: Vec<ListingRow>,
}

/// Filter a snapshot's flat listing to one `ls` view.
pub(crate) fn filter_listing(
    listing: &RestoreListingReport,
    path: Option<&str>,
) -> Result<LsReport> {
    let sub = normalize_snapshot_path(path.unwrap_or(""));
    if sub.is_empty() {
        let entries = listing
            .rows
            .iter()
            .filter(|row| !row.path.contains('/'))
            .cloned()
            .collect();
        return Ok(LsReport {
            seq: listing.seq,
            path: String::new(),
            entries,
        });
    }
    let prefix = format!("{sub}/");
    let self_row = listing.rows.iter().find(|row| row.path == sub);
    let has_children = listing.rows.iter().any(|row| row.path.starts_with(&prefix));
    if self_row.is_none() && !has_children {
        return Err(VaultError::PathNotFound(path.unwrap_or(&sub).to_string()));
    }
    if let Some(row) = self_row {
        if row.kind != NodeKind::Dir {
            return Ok(LsReport {
                seq: listing.seq,
                path: sub,
                entries: vec![row.clone()],
            });
        }
    }
    let entries = listing
        .rows
        .iter()
        .filter(|row| {
            row.path
                .strip_prefix(&prefix)
                .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
        })
        .cloned()
        .collect();
    Ok(LsReport {
        seq: listing.seq,
        path: sub,
        entries,
    })
}

/// Kind of change between two snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiffChange {
    Added,
    Removed,
    Changed,
}

/// One tree entry that differs between two snapshots.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiffEntry {
    pub path: String,
    pub change: DiffChange,
    pub kind: NodeKind,
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
    pub delta_bytes: i64,
    pub content_changed: bool,
    pub metadata_changed: bool,
}

/// Tree diff between two snapshots (manifest-only, zero slab reads).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiffReport {
    pub from: u64,
    pub to: u64,
    pub path: Option<String>,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub delta_bytes: i64,
    pub entries: Vec<DiffEntry>,
}

fn node_kind(mode: u32) -> NodeKind {
    if mode & 0o170_000 == 0o040_000 {
        NodeKind::Dir
    } else {
        NodeKind::File
    }
}

fn content_changed(a: &Inode, b: &Inode) -> bool {
    let a_dir = matches!(a.content_handle, ContentHandle::Directory(_));
    let b_dir = matches!(b.content_handle, ContentHandle::Directory(_));
    if a_dir && b_dir {
        // Directory content hash changes whenever children change; the
        // children themselves are separate diff entries.
        return false;
    }
    a.content_handle != b.content_handle
}

fn metadata_changed(a: &Inode, b: &Inode, is_dir: bool) -> bool {
    // Directory mtimes move whenever a child is added/removed; the
    // child diff entries already describe that, so parent directories
    // stay out of the diff unless their own metadata changed.
    let mtime = !is_dir && a.mtime_ns != b.mtime_ns;
    a.mode != b.mode
        || a.uid != b.uid
        || a.gid != b.gid
        || mtime
        || a.atime_ns != b.atime_ns
        || a.xattrs != b.xattrs
}

/// Did `path` fall under `sub` (a normalized snapshot path)?
fn in_subtree(path: &Path, sub: &Path) -> bool {
    sub.as_os_str().is_empty() || path == sub || path.starts_with(sub)
}

/// Diff two snapshots' path maps, optionally restricted to a subtree.
pub(crate) fn diff_maps(
    from_blob: &MetadataBlob,
    from_paths: &BTreeMap<PathBuf, PathEntry>,
    to_blob: &MetadataBlob,
    to_paths: &BTreeMap<PathBuf, PathEntry>,
    subpath: Option<&str>,
    from_seq: u64,
    to_seq: u64,
) -> Result<DiffReport> {
    let sub = normalize_snapshot_path(subpath.unwrap_or(""));
    let sub_path = Path::new(&sub);
    let mut report = DiffReport {
        from: from_seq,
        to: to_seq,
        path: if sub.is_empty() {
            None
        } else {
            Some(sub.clone())
        },
        ..DiffReport::default()
    };
    let mut union: BTreeSet<&PathBuf> = BTreeSet::new();
    union.extend(from_paths.keys());
    union.extend(to_paths.keys());
    let mut matched_sub = sub.is_empty();
    for path in union {
        if path.as_os_str().is_empty() || !in_subtree(path, sub_path) {
            continue;
        }
        matched_sub = true;
        let old = from_paths.get(path);
        let new = to_paths.get(path);
        if let Some(entry) = diff_one(from_blob, to_blob, path, old, new)? {
            match entry.change {
                DiffChange::Added => report.added += 1,
                DiffChange::Removed => report.removed += 1,
                DiffChange::Changed => report.changed += 1,
            }
            report.delta_bytes += entry.delta_bytes;
            report.entries.push(entry);
        }
    }
    if !matched_sub {
        return Err(VaultError::PathNotFound(subpath.unwrap_or("").to_string()));
    }
    Ok(report)
}

fn diff_one(
    from_blob: &MetadataBlob,
    to_blob: &MetadataBlob,
    path: &Path,
    old: Option<&PathEntry>,
    new: Option<&PathEntry>,
) -> Result<Option<DiffEntry>> {
    let display = path.to_string_lossy().replace('\\', "/");
    match (old, new) {
        (None, Some(entry)) => {
            let size = entry.size;
            Ok(Some(DiffEntry {
                path: display,
                change: DiffChange::Added,
                kind: node_kind(entry.mode),
                old_size: None,
                new_size: Some(size),
                delta_bytes: size as i64,
                content_changed: false,
                metadata_changed: false,
            }))
        }
        (Some(entry), None) => {
            let size = entry.size;
            Ok(Some(DiffEntry {
                path: display,
                change: DiffChange::Removed,
                kind: node_kind(entry.mode),
                old_size: Some(size),
                new_size: None,
                delta_bytes: -(size as i64),
                content_changed: false,
                metadata_changed: false,
            }))
        }
        (Some(old_entry), Some(new_entry)) => {
            let old_inode = inode_of(from_blob, old_entry)?;
            let new_inode = inode_of(to_blob, new_entry)?;
            let kind = node_kind(new_entry.mode);
            let kind_changed = kind != node_kind(old_entry.mode);
            let content = kind_changed || content_changed(old_inode, new_inode);
            let metadata = metadata_changed(old_inode, new_inode, kind == NodeKind::Dir);
            if !content && !metadata {
                return Ok(None);
            }
            let delta = new_entry.size as i64 - old_entry.size as i64;
            Ok(Some(DiffEntry {
                path: display,
                change: DiffChange::Changed,
                kind,
                old_size: Some(old_entry.size),
                new_size: Some(new_entry.size),
                delta_bytes: delta,
                content_changed: content,
                metadata_changed: metadata,
            }))
        }
        (None, None) => Ok(None),
    }
}

fn inode_of<'a>(blob: &'a MetadataBlob, entry: &PathEntry) -> Result<&'a Inode> {
    blob.inode_by_number(entry.inode_number).ok_or_else(|| {
        VaultError::Corrupt(format!(
            "inode {} missing from metadata",
            entry.inode_number
        ))
    })
}

/// Outcome of `limnium sync` (delta restore onto an existing tree).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SyncReport {
    pub from: u64,
    pub to: u64,
    pub dest: String,
    /// Regular files whose payload was written to the destination.
    pub files_written: u64,
    /// Unchanged regular files left untouched (destination already had
    /// the recorded size).
    pub files_skipped: u64,
    /// Payload bytes written to the destination.
    pub bytes_written: u64,
    /// Payload bytes of unchanged files left untouched.
    pub bytes_skipped: u64,
    /// Logical bytes across the target snapshot's regular files.
    pub total_bytes: u64,
    /// `bytes_written / total_bytes` (0 when the snapshot is empty).
    pub write_ratio: f64,
    pub added: u64,
    pub changed: u64,
    /// Changed entries whose metadata was reapplied without rewriting
    /// content.
    pub metadata_updated: u64,
    pub unchanged: u64,
    pub directories_created: u64,
    pub symlinks_created: u64,
    pub hardlinks_created: u64,
    pub deleted: u64,
    pub deleted_paths: Vec<String>,
    /// Removed paths that could not be deleted (untracked content
    /// remains inside a directory, or a path was missing).
    pub delete_skipped: Vec<String>,
    /// Entries a userspace sync could not materialize on this platform.
    pub skipped: Vec<String>,
    /// Paths present in `from` but absent from `to`, left in place
    /// because `delete` was not requested.
    pub removed_left: u64,
    pub removed_left_paths: Vec<String>,
    /// Network-first read transport report (#271): effective controls,
    /// locator attempts and [`crate::remote_read::RemoteErrorClass`]
    /// counts. Empty for local-only syncs.
    #[serde(default)]
    pub remote: crate::remote_read::RemoteReadReport,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_tree(
    from_blob: &MetadataBlob,
    from_paths: &BTreeMap<PathBuf, PathEntry>,
    to_blob: &MetadataBlob,
    to_paths: &BTreeMap<PathBuf, PathEntry>,
    from_seq: u64,
    to_seq: u64,
    dest: &Path,
    delete: bool,
    source: &dyn SlabSource,
) -> Result<SyncReport> {
    if dest.exists() && !dest.is_dir() {
        return Err(VaultError::NotADirectory(dest.display().to_string()));
    }
    fs::create_dir_all(dest)?;
    let diff = diff_maps(
        from_blob, from_paths, to_blob, to_paths, None, from_seq, to_seq,
    )?;
    let mut report = SyncReport {
        from: from_seq,
        to: to_seq,
        dest: dest.to_string_lossy().to_string(),
        ..SyncReport::default()
    };
    let by_path: BTreeMap<&str, &DiffEntry> =
        diff.entries.iter().map(|e| (e.path.as_str(), e)).collect();
    let removed: Vec<&DiffEntry> = diff
        .entries
        .iter()
        .filter(|e| e.change == DiffChange::Removed)
        .collect();
    if delete {
        delete_removed(&removed, dest, &mut report);
    } else {
        for entry in &removed {
            report.removed_left += 1;
            report.removed_left_paths.push(entry.path.clone());
        }
    }
    let mut state = SyncState {
        report,
        fidelity: FidelityAccum::new(),
        hardlinks: seed_hardlinks(to_blob, to_paths, &by_path, dest)?,
        dir_meta: Vec::new(),
    };
    let mut targets: Vec<(&PathBuf, &PathEntry)> = to_paths
        .iter()
        .filter(|(path, _)| !path.as_os_str().is_empty())
        .collect();
    targets.sort_by(|a, b| a.0.cmp(b.0));
    for (path, entry) in targets {
        let display = path.to_string_lossy().replace('\\', "/");
        let change = by_path.get(display.as_str()).copied();
        sync_entry(
            to_blob, path, entry, &display, change, dest, source, &mut state,
        )?;
    }
    apply_directory_metadata(to_blob, &state.dir_meta, &mut state.fidelity);
    state.report.total_bytes = total_regular_bytes(to_paths);
    state.report.write_ratio = if state.report.total_bytes == 0 {
        0.0
    } else {
        state.report.bytes_written as f64 / state.report.total_bytes as f64
    };
    Ok(state.report)
}

struct SyncState {
    report: SyncReport,
    fidelity: FidelityAccum,
    hardlinks: BTreeMap<u64, PathBuf>,
    dir_meta: Vec<(PathBuf, u64, String)>,
}

fn total_regular_bytes(paths: &BTreeMap<PathBuf, PathEntry>) -> u64 {
    paths
        .values()
        .filter(|entry| node_kind(entry.mode) == NodeKind::File)
        .map(|entry| entry.size)
        .sum()
}

/// Seed hardlink targets from unchanged target paths already present in
/// the destination, so an added link can point at an existing file.
fn seed_hardlinks(
    blob: &MetadataBlob,
    paths: &BTreeMap<PathBuf, PathEntry>,
    by_path: &BTreeMap<&str, &DiffEntry>,
    dest: &Path,
) -> Result<BTreeMap<u64, PathBuf>> {
    let mut links = BTreeMap::new();
    for (path, entry) in paths {
        if path.as_os_str().is_empty() {
            continue;
        }
        let display = path.to_string_lossy().replace('\\', "/");
        if by_path.contains_key(display.as_str()) {
            continue;
        }
        let inode = inode_of(blob, entry)?;
        if inode.is_regular() && dest_file_ok(&dest.join(path), entry.size) {
            links
                .entry(entry.inode_number)
                .or_insert_with(|| dest.join(path));
        }
    }
    Ok(links)
}

fn delete_removed(removed: &[&DiffEntry], dest: &Path, report: &mut SyncReport) {
    let mut ordered: Vec<&DiffEntry> = removed.to_vec();
    // Deepest first so directories become empty before removal.
    ordered.sort_by_key(|entry| std::cmp::Reverse(Path::new(&entry.path).components().count()));
    for entry in ordered {
        let out_path = dest.join(&entry.path);
        let ok = match fs::symlink_metadata(&out_path) {
            Err(_) => true, // already gone
            Ok(meta) if meta.is_dir() => fs::remove_dir(&out_path).is_ok(),
            Ok(_) => fs::remove_file(&out_path).is_ok(),
        };
        if ok {
            report.deleted += 1;
            report.deleted_paths.push(entry.path.clone());
        } else {
            report.delete_skipped.push(entry.path.clone());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn sync_entry(
    blob: &MetadataBlob,
    path: &Path,
    entry: &PathEntry,
    display: &str,
    change: Option<&DiffEntry>,
    dest: &Path,
    source: &dyn SlabSource,
    state: &mut SyncState,
) -> Result<()> {
    let inode = inode_of(blob, entry)?;
    let out_path = dest.join(path);
    if node_kind(entry.mode) == NodeKind::Dir {
        sync_directory(inode, &out_path, display, change, state)?;
        return Ok(());
    }
    match &inode.content_handle {
        ContentHandle::Symlink(target) => {
            sync_symlink(target, &out_path, display, change, inode, state)
        }
        ContentHandle::InlineData(_) | ContentHandle::SliceMap(_) => {
            sync_regular(entry, inode, &out_path, display, change, source, state)
        }
        _ => {
            if let Some(c) = change {
                count_change(c, &mut state.report);
            }
            Ok(())
        }
    }
}

fn count_change(entry: &DiffEntry, report: &mut SyncReport) {
    match entry.change {
        DiffChange::Added => report.added += 1,
        DiffChange::Removed => {}
        DiffChange::Changed => report.changed += 1,
    }
}

fn sync_directory(
    inode: &Inode,
    out_path: &Path,
    display: &str,
    change: Option<&DiffEntry>,
    state: &mut SyncState,
) -> Result<()> {
    if let Some(c) = change {
        count_change(c, &mut state.report);
    }
    let existed = out_path.is_dir();
    fs::create_dir_all(out_path)?;
    if change.is_some() || !existed {
        if !existed {
            state.report.directories_created += 1;
        }
        state
            .dir_meta
            .push((out_path.to_path_buf(), inode.number, display.to_string()));
    }
    Ok(())
}

#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
fn sync_symlink(
    target: &str,
    out_path: &Path,
    display: &str,
    change: Option<&DiffEntry>,
    inode: &Inode,
    state: &mut SyncState,
) -> Result<()> {
    if let Some(c) = change {
        count_change(c, &mut state.report);
    } else if fs::read_link(out_path).is_ok_and(|existing| existing == Path::new(target)) {
        state.report.unchanged += 1;
        return Ok(());
    }
    #[cfg(unix)]
    {
        clear_path(out_path)?;
        std::os::unix::fs::symlink(target, out_path)?;
        state.report.symlinks_created += 1;
        state.fidelity.apply(out_path, display, inode, true);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (target, out_path, inode);
        state.report.skipped.push(display.to_string());
        Ok(())
    }
}

fn sync_regular(
    entry: &PathEntry,
    inode: &Inode,
    out_path: &Path,
    display: &str,
    change: Option<&DiffEntry>,
    source: &dyn SlabSource,
    state: &mut SyncState,
) -> Result<()> {
    if let Some(c) = change {
        count_change(c, &mut state.report);
    }
    let needs_content = match change {
        Some(c) => {
            c.change == DiffChange::Added
                || c.content_changed
                || !dest_file_ok(out_path, entry.size)
        }
        None => !dest_file_ok(out_path, entry.size),
    };
    if !needs_content {
        if let Some(c) = change {
            if c.metadata_changed {
                restore_metadata_only(out_path, display, inode, state);
                state.report.metadata_updated += 1;
            }
        } else {
            state.report.unchanged += 1;
        }
        state.report.files_skipped += 1;
        state.report.bytes_skipped += entry.size;
        return Ok(());
    }
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(link_target) = state.hardlinks.get(&entry.inode_number) {
        if link_target != out_path {
            clear_path(out_path)?;
            fs::hard_link(link_target, out_path)?;
            state.report.hardlinks_created += 1;
            state.report.files_written += 1;
            restore_metadata_only(out_path, display, inode, state);
            return Ok(());
        }
    }
    clear_path(out_path)?;
    let bytes = write_regular_file(out_path, inode, source)?;
    state.report.files_written += 1;
    state.report.bytes_written += bytes;
    state
        .hardlinks
        .insert(entry.inode_number, out_path.to_path_buf());
    restore_metadata_only(out_path, display, inode, state);
    Ok(())
}

fn restore_metadata_only(out_path: &Path, display: &str, inode: &Inode, state: &mut SyncState) {
    state.fidelity.apply(out_path, display, inode, false);
}

/// Remove whatever currently sits at `path` so a file/symlink can be
/// written. Empty directories are removed; a non-empty directory is an
/// error (sync never deletes untracked content implicitly).
fn clear_path(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(_) => Ok(()),
        Ok(meta) if meta.is_dir() => fs::remove_dir(path).map_err(|e| {
            VaultError::Io(std::io::Error::new(
                e.kind(),
                format!("cannot replace non-empty directory {}: {e}", path.display()),
            ))
        }),
        Ok(_) => {
            fs::remove_file(path)?;
            Ok(())
        }
    }
}

fn dest_file_ok(path: &Path, size: u64) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file() && meta.len() == size)
}
