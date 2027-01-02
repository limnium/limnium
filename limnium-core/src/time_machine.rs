//! Read-only Time Machine backup reader (#205 phase 3).
//!
//! Pure-Rust reader for Time Machine backup stores:
//!
//! - **Backup directories**: a volume root containing
//!   `Backups.backupdb` (or `Backup.backupdb`), a machine directory
//!   (`<host>/<YYYY-MM-DD-HHMMSS>[.backup][.inProgress]`), a single
//!   `*.backup` directory, or a `Data/` tree with
//!   `BackupHostInfo.plist` / `Info.plist` / `Directory.xml` metadata.
//!   Snapshot trees are read straight from the filesystem; files
//!   hard-linked across snapshots (the classic Time Machine hard-link
//!   farm) and APFS clones are read transparently, and hard-linked files
//!   within one snapshot are re-linked on restore.
//! - **HFS+ sparsebundle images**: `*.sparsebundle` (and
//!   `*.backupbundle`) directories are read band-by-band (`Info.plist`
//!   band geometry, `token`, `bands/<hex>`) reconstructing the raw
//!   volume image, and the HFS+ catalog/extents B-trees are parsed in
//!   pure Rust, including file hard links (`iNode*` in the HFS+ private
//!   data directory) and Time Machine directory hard links (`dir_*` in
//!   `.HFS+ Private Directory Data\r`).
//!
//! APFS-formatted sparsebundle images are detected and rejected with an
//! explicit message: mount the image (Finder / `hdiutil attach`) and
//! attach the mounted `Backups.backupdb` directory, or use the opt-in
//! macOS APFS local-snapshot hook (`limnium recovery apfs`). No
//! subprocesses are invoked and nothing in the time machine store is
//! written.
//!
//! Open a repository with [`TimeMachineRepo::open`], list snapshots with
//! [`TimeMachineRepo::snapshots`], and browse/restore content through
//! [`TimeMachineRepo::ls`], [`TimeMachineRepo::read_file`],
//! [`TimeMachineRepo::walk_snapshot`], [`TimeMachineRepo::find`], and
//! [`TimeMachineRepo::restore`].

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Seek as _, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{Result, VaultError};
use crate::plist;

/// Attachment kind in `attachments.json` (#205).
pub const ATTACHMENT_KIND_TIME_MACHINE: &str = "time-machine";

const MAX_SNAPSHOT_DEPTH: usize = 256;
const MAX_WALK_NODES: usize = 2_000_000;
const MAX_FILE_BYTES: u64 = 512 << 20;
const MAX_METADATA_BYTES: u64 = 1 << 20;
const MAX_SYMLINK_BYTES: u64 = 16 << 10;
const MAX_HARDLINK_DEPTH: usize = 16;

const MAX_BAND_SIZE: u64 = 64 << 20;
const DEFAULT_BAND_SIZE: u64 = 8 << 20;
const MAX_SPARSEBUNDLE_BYTES: u64 = 64 << 40;
const MAX_BANDS: u64 = 1 << 20;

const MAX_BTREE_NODES: u32 = 1_000_000;
const MAX_CATALOG_RECORDS: usize = 4_000_000;
const MAX_EXTENTS_RECORDS: usize = 1_000_000;
const MAX_FORK_EXTENTS: usize = 100_000;
const MAX_BTREE_NODE_SIZE: u32 = 32_768;
const MIN_BTREE_NODE_SIZE: u32 = 512;

const HFS_ROOT_FOLDER_ID: u32 = 2;
const HFS_CATALOG_FILE_ID: u32 = 4;
const HFS_EXTENTS_FILE_ID: u32 = 3;
const HFS_EPOCH_UNIX_DELTA: i64 = 2_082_844_800;

const HFS_FILE_HARDLINK_TYPE: [u8; 4] = *b"hlnk";
const HFS_FILE_HARDLINK_CREATOR: [u8; 4] = *b"hfs+";
const HFS_DIR_HARDLINK_TYPE: [u8; 4] = *b"fdrp";
const HFS_DIR_HARDLINK_CREATOR: [u8; 4] = *b"MACS";
const HFS_LINK_CHAIN_MASK: u16 = 0x0020;

/// Reserved hard-link bookkeeping directories at the volume root.
const HFS_PRIVATE_DATA_DIR: &str = ".HFS+ Private Data";
const HFS_PRIVATE_DATA_DIR_OLD: &str = "\u{2400}\u{2400}\u{2400}\u{2400}HFS+ Private Data";
const HFS_PRIVATE_DATA_DIR_NUL: &str = "\0\0\0\0HFS+ Private Data";
const HFS_PRIVATE_DIR_DATA_DIR: &str = ".HFS+ Private Directory Data\r";
const HFS_PRIVATE_DIR_DATA_DIR_NUL: &str = "\0\0\0\0HFS+ Private Directory Data\r";

/// GPT partition type GUID for an APFS container (mixed-endian on disk).
const APFS_PARTITION_TYPE_GUID: [u8; 16] = [
    0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

const MODE_TYPE_MASK: u16 = 0o170_000;
const MODE_SYMLINK: u16 = 0o120_000;
const MODE_REGULAR: u16 = 0o100_000;

fn corrupt(message: impl Into<String>) -> VaultError {
    VaultError::Corrupt(format!("time-machine: {}", message.into()))
}

fn invalid(message: impl Into<String>) -> VaultError {
    VaultError::InvalidInput(format!("time-machine: {}", message.into()))
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0F)]));
    }
    out
}

fn sha256_hex(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    hex_encode(&hasher.finalize())
}

// ---------------------------------------------------------------------
// Public API types
// ---------------------------------------------------------------------

/// Time Machine snapshot metadata as listed in `limnium snapshots` /
/// attached listings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineSnapshot {
    /// Deterministic 64-hex snapshot ID (SHA-256 over layout, host, and
    /// snapshot path).
    pub id: String,
    /// Snapshot directory name (e.g. `2026-12-29-120000`,
    /// `2026-12-29-120000.backup`, or `...inProgress`).
    pub name: String,
    /// Backup host name (directory name or `BackupHostName` metadata).
    pub hostname: String,
    /// RFC 3339 timestamp derived from the snapshot name or metadata.
    pub time: String,
    /// Snapshot path relative to the repository root.
    pub path: String,
    /// Repository layout: `backupdb`, `backupdb-host`,
    /// `backup-directory`, `sparsebundle-hfs`, or `backupbundle-hfs`.
    pub layout: String,
    /// True when the snapshot directory carries the `.inProgress`
    /// suffix (an incomplete backup interrupted or still running).
    #[serde(default, skip_serializing_if = "is_false")]
    pub in_progress: bool,
    /// `BackupHostUUID` / `HostUUID` metadata when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_uuid: Option<String>,
    /// `BackupHostOSVersion` / `OSVersion` metadata when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    /// `Directory.xml` metadata file was present for this snapshot.
    #[serde(default, skip_serializing_if = "is_false")]
    pub directory_xml: bool,
    /// Scalar metadata from `BackupHostInfo.plist` / `Info.plist` /
    /// `Directory.xml` (stringified).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// One entry returned by [`TimeMachineRepo::ls`] and
/// [`TimeMachineRepo::walk_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineEntry {
    /// Snapshot-relative path with forward slashes (no leading slash).
    pub path: String,
    pub name: String,
    /// `File`, `Dir`, `Symlink`, or `Other`.
    pub kind: String,
    pub size: u64,
    pub mode: u32,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

/// Outcome of restoring a Time Machine snapshot (or subtree) to a
/// directory.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineRestoreReport {
    /// Full snapshot ID restored.
    pub snapshot: String,
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    #[serde(default)]
    pub hardlinks: u64,
    pub bytes: u64,
    #[serde(default)]
    pub skipped: Vec<String>,
}

/// Search filters for [`TimeMachineRepo::find`]; mirrors the vault
/// `find` semantics.
#[derive(Clone, Debug, Default)]
pub struct TimeMachineFindQuery {
    pub query: String,
    pub tag: Option<String>,
    pub source: Option<String>,
    pub path: Option<String>,
    pub extension: Option<String>,
    pub kind: Option<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub exclude: Vec<String>,
    pub metadata: bool,
    pub content: bool,
    pub include_secrets: bool,
    pub limit: Option<usize>,
    pub content_max_file_bytes: Option<u64>,
    pub content_budget_bytes: Option<u64>,
}

/// One search hit returned by [`TimeMachineRepo::find`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineFindHit {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub source: String,
    pub first_seq: u64,
    pub first_seen_ms: u64,
    pub last_seq: u64,
    pub last_seen_ms: u64,
    pub snapshots: Vec<u64>,
    pub snapshot_count: u64,
    pub change: String,
    pub previous_size: Option<u64>,
    pub delta_bytes: i64,
    pub score: u32,
    pub matched: Vec<String>,
    pub snippet: Option<String>,
    pub content_truncated: bool,
    pub time_machine_snapshot: String,
}

/// Search report returned by [`TimeMachineRepo::find`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineFindReport {
    pub query: String,
    pub snapshots_total: usize,
    pub snapshots_scanned: usize,
    pub total_hits: usize,
    pub returned: usize,
    pub limit: usize,
    pub truncated: bool,
    pub hits: Vec<TimeMachineFindHit>,
    pub content_enabled: bool,
    pub content_max_file_bytes: u64,
    pub content_budget_bytes: u64,
    pub content_scanned_files: usize,
    pub content_scanned_bytes: u64,
    pub content_redacted_files: usize,
    pub content_skipped_binary: usize,
    pub content_truncated: bool,
}

// ---------------------------------------------------------------------
// Repository handle
// ---------------------------------------------------------------------

struct SnapshotRecord {
    snapshot: TimeMachineSnapshot,
    source: SnapshotSource,
}

enum SnapshotSource {
    Directory {
        tree_root: PathBuf,
        hide_root_metadata: bool,
    },
    Hfs {
        root_cnid: u32,
        hide_root_metadata: bool,
    },
}

/// Open, read-only Time Machine backup repository.
pub struct TimeMachineRepo {
    root: PathBuf,
    layout: String,
    repo_id: String,
    entries: Vec<SnapshotRecord>,
    image: Option<Arc<HfsVolume>>,
}

impl std::fmt::Debug for TimeMachineRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TimeMachineRepo")
            .field("root", &self.root)
            .field("layout", &self.layout)
            .field("repo_id", &self.repo_id)
            .field("snapshots", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl TimeMachineRepo {
    /// Open a Time Machine backup directory, a volume containing
    /// `Backups.backupdb`, a `*.backup` directory, or an HFS+
    /// `*.sparsebundle` / `*.backupbundle` image.
    ///
    /// # Errors
    ///
    /// Returns an error when the path is not a recognised Time Machine
    /// store, when an image is APFS-formatted (mount it first), or when
    /// an image's HFS+ structures are corrupt or exceed the parser
    /// limits.
    pub fn open(root: &Path) -> Result<Self> {
        let metadata = std::fs::symlink_metadata(root).map_err(|error| {
            invalid(format!(
                "time machine repository `{}`: {error}",
                root.display()
            ))
        })?;
        if !metadata.is_dir() {
            return Err(invalid(format!(
                "time machine repository `{}` is not a directory",
                root.display()
            )));
        }
        let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());

        for db_name in ["Backups.backupdb", "Backup.backupdb"] {
            let db_dir = canonical.join(db_name);
            if db_dir.is_dir() {
                return Self::open_backupdb(&canonical, &db_dir, db_name);
            }
        }
        let root_name = file_name_lossy(&canonical);
        if root_name == "Backups.backupdb" || root_name == "Backup.backupdb" {
            return Self::open_backupdb(&canonical, &canonical, &root_name);
        }

        if has_snapshot_children(&canonical)? {
            let host_name = file_name_lossy(&canonical);
            let host_meta = read_dir_metadata(&canonical.join("BackupHostInfo.plist"));
            return Self::open_host_dir(&canonical, &host_name, "", "backupdb-host", &host_meta);
        }

        if canonical.join("Data").is_dir() || canonical.join("BackupHostInfo.plist").is_file() {
            return Ok(Self::open_single_directory(&canonical));
        }

        if looks_like_image_bundle(&canonical) {
            return Self::open_image(&canonical);
        }

        // A volume or folder holding a single Time Machine bundle.
        let mut candidates = Vec::new();
        for (name, path) in sorted_dir_entries(&canonical)? {
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                continue;
            }
            if name.ends_with(".sparsebundle")
                || name.ends_with(".backupbundle")
                || name.ends_with(".backup")
                || looks_like_image_bundle(&path)
            {
                candidates.push(path);
            }
        }
        if candidates.len() == 1 {
            return Self::open(&candidates[0]);
        }

        Err(invalid(format!(
            "`{}` is not a Time Machine backup (expected Backups.backupdb, a *.backup directory, or a *.sparsebundle image)",
            canonical.display()
        )))
    }

    /// Repository path (canonicalized when possible).
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Detected repository layout.
    #[must_use]
    pub fn layout(&self) -> &str {
        &self.layout
    }

    /// Deterministic repository ID derived from the layout and hosts.
    #[must_use]
    pub fn repository_id(&self) -> &str {
        &self.repo_id
    }

    /// All snapshots, sorted deterministically by `(time, id)`.
    ///
    /// # Errors
    ///
    /// This reader validates snapsets at open time, so the listing is
    /// infallible apart from clone bookkeeping.
    #[allow(clippy::unnecessary_wraps)]
    pub fn snapshots(&self) -> Result<Vec<TimeMachineSnapshot>> {
        Ok(self
            .entries
            .iter()
            .map(|record| record.snapshot.clone())
            .collect())
    }

    /// Latest complete (non-`.inProgress`) snapshot, if any.
    #[must_use]
    pub fn latest_complete_snapshot(&self) -> Option<TimeMachineSnapshot> {
        self.entries
            .iter()
            .rev()
            .find(|record| !record.snapshot.in_progress)
            .map(|record| record.snapshot.clone())
    }

    /// Resolve a snapshot by full ID or unique hex prefix (at least 4
    /// characters), exact directory name, `host/name`, or a date prefix
    /// (`YYYY-MM-DD…`); an optional `time-machine:`, `timemachine:`, or
    /// `tm:` prefix is accepted.
    ///
    /// # Errors
    ///
    /// Returns an error when no snapshot matches or the selector is
    /// ambiguous.
    pub fn find_snapshot(&self, selector: &str) -> Result<TimeMachineSnapshot> {
        let raw = strip_selector_prefix(selector);
        let mut matches: Vec<&SnapshotRecord> = Vec::new();
        for record in &self.entries {
            let snapshot = &record.snapshot;
            let host_slash_name = format!("{}/{}", snapshot.hostname, snapshot.name);
            if snapshot.id.eq_ignore_ascii_case(raw)
                || snapshot.name == raw
                || snapshot.path == raw
                || host_slash_name == raw
            {
                matches.push(record);
            }
        }
        if matches.is_empty() && is_hex_prefix(raw) {
            let lower = raw.to_ascii_lowercase();
            matches = self
                .entries
                .iter()
                .filter(|record| record.snapshot.id.starts_with(&lower))
                .collect();
        }
        if matches.is_empty() && is_date_prefix(raw) {
            matches = self
                .entries
                .iter()
                .filter(|record| {
                    record.snapshot.name.starts_with(raw) || record.snapshot.time.starts_with(raw)
                })
                .collect();
        }
        match matches.len() {
            0 => Err(VaultError::InvalidInput(format!(
                "time-machine snapshot `{selector}` not found"
            ))),
            1 => Ok(matches[0].snapshot.clone()),
            count => Err(VaultError::InvalidInput(format!(
                "time-machine snapshot `{selector}` is ambiguous ({count} matches)"
            ))),
        }
    }

    /// List one directory level (or a single file) of a snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when the snapshot or path does not exist or the
    /// tree data is unreadable.
    pub fn ls(&self, selector: &str, path: Option<&str>) -> Result<Vec<TimeMachineEntry>> {
        let record = self.record(selector)?;
        self.tree_for(record)?.ls(path)
    }

    /// Every entry in a snapshot (directories, files, symlinks), sorted
    /// by path.
    ///
    /// # Errors
    ///
    /// Returns an error when the snapshot is missing or its tree is
    /// unreadable.
    pub fn walk_snapshot(&self, selector: &str) -> Result<Vec<TimeMachineEntry>> {
        let record = self.record(selector)?;
        Ok(self
            .tree_for(record)?
            .walk_internal()?
            .into_iter()
            .map(|node| node.entry)
            .collect())
    }

    /// Read a regular file from a snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when the path is not a regular file, is larger
    /// than the attached-read cap (512 MiB), or cannot be read.
    pub fn read_file(&self, selector: &str, path: &str) -> Result<Vec<u8>> {
        let record = self.record(selector)?;
        self.tree_for(record)?.read_file(path)
    }

    /// Stream a regular file from a snapshot to `writer` without the
    /// 512 MiB whole-file read cap (used by restore/import for large
    /// media). Returns the number of bytes written.
    pub fn write_file(&self, selector: &str, path: &str, writer: &mut dyn Write) -> Result<u64> {
        let record = self.record(selector)?;
        self.tree_for(record)?.write_file(path, writer)
    }

    /// Restore a snapshot (or one subtree / file) into `dest`.
    ///
    /// With `subpath` unset the snapshot's root entries are materialized
    /// under `dest`. With `subpath` set, a directory's children are
    /// restored directly under `dest`, and a file is written as
    /// `dest/<name>`. Hard-linked files within the snapshot are
    /// re-linked when the platform permits.
    ///
    /// # Errors
    ///
    /// Returns an error on missing paths, unreadable entries, or I/O
    /// failures.
    pub fn restore(
        &self,
        selector: &str,
        subpath: Option<&str>,
        dest: &Path,
        overwrite: bool,
    ) -> Result<TimeMachineRestoreReport> {
        let record = self.record(selector)?;
        self.tree_for(record)?
            .restore(&record.snapshot.id, subpath, dest, overwrite)
    }

    /// Search one snapshot for names/paths/metadata (and optionally
    /// content prefixes). `--tag` matches the snapshot directory name
    /// exactly; `--source` matches the host name or snapshot name
    /// prefix/glob. All path/extension/size/metadata/content filters
    /// behave like the vault `find`.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty query or when the snapshot cannot
    /// be read.
    #[allow(clippy::too_many_lines)]
    pub fn find(
        &self,
        selector: &str,
        query: &TimeMachineFindQuery,
    ) -> Result<TimeMachineFindReport> {
        let text = query.query.trim();
        if text.is_empty() {
            return Err(VaultError::InvalidSearch(
                "query must not be empty".to_string(),
            ));
        }
        let record = self.record(selector)?;
        let snapshot = &record.snapshot;
        let limit = query
            .limit
            .unwrap_or(crate::search::DEFAULT_SEARCH_LIMIT)
            .max(1);
        let content_max = query
            .content_max_file_bytes
            .unwrap_or(crate::search::DEFAULT_CONTENT_MAX_FILE_BYTES);
        let content_budget = query
            .content_budget_bytes
            .unwrap_or(crate::search::DEFAULT_CONTENT_BUDGET_BYTES);
        let source_label = format!("time-machine:{}", snapshot.id);
        let mut report = TimeMachineFindReport {
            query: query.query.clone(),
            snapshots_total: 1,
            snapshots_scanned: 0,
            total_hits: 0,
            returned: 0,
            limit,
            truncated: false,
            hits: Vec::new(),
            content_enabled: query.content,
            content_max_file_bytes: content_max,
            content_budget_bytes: content_budget,
            content_scanned_files: 0,
            content_scanned_bytes: 0,
            content_redacted_files: 0,
            content_skipped_binary: 0,
            content_truncated: false,
        };
        if let Some(tag) = &query.tag {
            if snapshot.name != *tag {
                return Ok(report);
            }
        }
        if let Some(source) = &query.source {
            let matches_source = snapshot
                .hostname
                .to_lowercase()
                .starts_with(&source.to_lowercase())
                || snapshot
                    .name
                    .to_lowercase()
                    .starts_with(&source.to_lowercase())
                || (has_glob(source)
                    && (glob_match_ci(source, &snapshot.hostname)
                        || glob_match_ci(source, &snapshot.name)));
            if !matches_source {
                return Ok(report);
            }
        }
        report.snapshots_scanned = 1;
        let tree = self.tree_for(record)?;
        let entries = tree.walk_internal()?;
        let mut budget_left = content_budget;
        let mut hits = Vec::new();
        for node in entries {
            let entry = &node.entry;
            if !entry_matches_filters(entry, query) {
                continue;
            }
            let mut matched = Vec::new();
            let mut score = 0u32;
            let name_match = if has_glob(text) {
                glob_match_ci(text, &entry.name)
            } else {
                entry.name.to_lowercase().contains(&text.to_lowercase())
            };
            if name_match {
                matched.push("filename".to_string());
                score = score.saturating_add(crate::search::SCORE_NAME_EXACT);
            }
            let path_match = if has_glob(text) {
                glob_match_ci(text, &entry.path)
            } else {
                entry.path.to_lowercase().contains(&text.to_lowercase())
            };
            if path_match {
                matched.push("path".to_string());
                score = score.saturating_add(crate::search::SCORE_PATH_MATCH);
            }
            if query.metadata {
                let metadata = metadata_text(entry, snapshot, &source_label);
                if metadata.to_lowercase().contains(&text.to_lowercase()) {
                    matched.push("metadata".to_string());
                    score = score.saturating_add(crate::search::SCORE_METADATA_MATCH);
                }
            }
            let mut snippet = None;
            let mut content_truncated = false;
            if query.content
                && matched.is_empty()
                && entry.kind == "File"
                && !is_excluded(&entry.path, &query.exclude)
            {
                let secret = crate::search::DEFAULT_CONTENT_EXCLUDES
                    .iter()
                    .any(|pattern| path_matches(pattern, &entry.path));
                if secret && !query.include_secrets {
                    report.content_redacted_files += 1;
                } else if budget_left > 0 {
                    let max = content_max.min(budget_left).min(entry.size);
                    let (prefix, truncated) = tree.read_prefix(&entry.path, max)?;
                    budget_left = budget_left.saturating_sub(prefix_len_budget(&prefix, max));
                    report.content_scanned_files += 1;
                    report.content_scanned_bytes += u64::try_from(prefix.len()).unwrap_or(u64::MAX);
                    if truncated {
                        report.content_truncated = true;
                    }
                    if prefix.contains(&0) {
                        report.content_skipped_binary += 1;
                    } else {
                        let haystack = String::from_utf8_lossy(&prefix);
                        if let Some(index) = haystack.to_lowercase().find(&text.to_lowercase()) {
                            matched.push("content".to_string());
                            score = score.saturating_add(crate::search::SCORE_CONTENT_MATCH);
                            snippet = Some(excerpt(&haystack, index, text.len()));
                            content_truncated = truncated;
                        }
                    }
                } else {
                    report.content_truncated = true;
                }
            }
            if matched.is_empty() {
                continue;
            }
            hits.push(TimeMachineFindHit {
                path: entry.path.clone(),
                name: entry.name.clone(),
                kind: entry.kind.clone(),
                size: entry.size,
                source: source_label.clone(),
                first_seq: 0,
                first_seen_ms: 0,
                last_seq: 0,
                last_seen_ms: 0,
                snapshots: Vec::new(),
                snapshot_count: 1,
                change: "Added".to_string(),
                previous_size: None,
                delta_bytes: 0,
                score,
                matched,
                snippet,
                content_truncated,
                time_machine_snapshot: snapshot.id.clone(),
            });
        }
        hits.sort_by(|left, right| {
            right
                .score
                .cmp(&left.score)
                .then_with(|| left.path.cmp(&right.path))
        });
        report.total_hits = hits.len();
        hits.truncate(limit);
        report.returned = hits.len();
        report.truncated = report.total_hits > report.returned;
        report.hits = hits;
        Ok(report)
    }

    // -----------------------------------------------------------------
    // Open helpers
    // -----------------------------------------------------------------

    fn finish(
        root: &Path,
        layout: &str,
        mut entries: Vec<SnapshotRecord>,
        image: Option<Arc<HfsVolume>>,
    ) -> Self {
        entries.sort_by(|left, right| {
            left.snapshot
                .time
                .cmp(&right.snapshot.time)
                .then_with(|| left.snapshot.id.cmp(&right.snapshot.id))
        });
        let mut hosts: BTreeSet<String> = BTreeSet::new();
        for record in &entries {
            hosts.insert(record.snapshot.hostname.clone());
            if let Some(uuid) = &record.snapshot.host_uuid {
                hosts.insert(format!("uuid:{uuid}"));
            }
        }
        let host_list: Vec<String> = hosts.into_iter().collect();
        let mut parts: Vec<&str> = vec!["limnium-time-machine-repo-v1", layout];
        parts.extend(host_list.iter().map(String::as_str));
        let repo_id = sha256_hex(&parts);
        Self {
            root: root.to_path_buf(),
            layout: layout.to_string(),
            repo_id,
            entries,
            image,
        }
    }

    fn open_backupdb(root: &Path, db_dir: &Path, db_name: &str) -> Result<Self> {
        let mut entries = Vec::new();
        for (host_name, host_dir) in sorted_dir_entries(db_dir)? {
            if host_name.starts_with('.') || host_name == "Latest" {
                continue;
            }
            let is_dir = std::fs::symlink_metadata(&host_dir)
                .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink());
            if !is_dir {
                continue;
            }
            let host_meta = read_dir_metadata(&host_dir.join("BackupHostInfo.plist"));
            let prefix = format!("{db_name}/{host_name}");
            let mut host_entries =
                collect_host_snapshots(&host_dir, &host_name, &prefix, "backupdb", &host_meta)?;
            entries.append(&mut host_entries);
        }
        Ok(Self::finish(root, "backupdb", entries, None))
    }

    fn open_host_dir(
        root: &Path,
        host_name: &str,
        prefix: &str,
        layout: &str,
        host_meta: &BTreeMap<String, String>,
    ) -> Result<Self> {
        let entries = collect_host_snapshots(root, host_name, prefix, layout, host_meta)?;
        Ok(Self::finish(root, layout, entries, None))
    }

    fn open_single_directory(root: &Path) -> Self {
        let name = file_name_lossy(root);
        let host_meta = read_dir_metadata(&root.join("BackupHostInfo.plist"));
        let parsed = parse_snapshot_name(&name);
        let hostname_hint = if parsed.is_some() {
            root.parent().map(file_name_lossy).filter(|parent| {
                !parent.is_empty() && !parent.ends_with(".backupdb") && parent != "/"
            })
        } else if let Some(host) = name.strip_suffix(".backup") {
            Some(host.to_string())
        } else {
            Some(name.clone())
        };
        let hostname = metadata_field(&host_meta, &["BackupHostName", "HostName", "Hostname"])
            .or(hostname_hint)
            .unwrap_or_else(|| "Local".to_string());
        let record = build_directory_snapshot(
            root,
            &hostname,
            &name,
            &name,
            "backup-directory",
            &host_meta,
            parsed.as_ref(),
        );
        Self::finish(root, "backup-directory", vec![record], None)
    }

    fn open_image(bundle: &Path) -> Result<Self> {
        let layout = if file_name_lossy(bundle).ends_with(".backupbundle") {
            "backupbundle-hfs"
        } else {
            "sparsebundle-hfs"
        };
        let image = Arc::new(HfsVolume::open(bundle)?);
        let entries = image.discover_snapshots(layout)?;
        Ok(Self::finish(bundle, layout, entries, Some(image)))
    }

    // -----------------------------------------------------------------
    // Lookup helpers
    // -----------------------------------------------------------------

    fn record(&self, selector: &str) -> Result<&SnapshotRecord> {
        let snapshot = self.find_snapshot(selector)?;
        self.entries
            .iter()
            .find(|record| record.snapshot.id == snapshot.id)
            .ok_or_else(|| corrupt("snapshot disappeared during lookup"))
    }

    fn tree_for(&self, record: &SnapshotRecord) -> Result<TreeSource> {
        match &record.source {
            SnapshotSource::Directory {
                tree_root,
                hide_root_metadata,
            } => Ok(TreeSource::Directory {
                root: tree_root.clone(),
                hide_root_metadata: *hide_root_metadata,
            }),
            SnapshotSource::Hfs {
                root_cnid,
                hide_root_metadata,
            } => {
                let image = self
                    .image
                    .as_ref()
                    .ok_or_else(|| corrupt("image snapshot without an open HFS+ volume"))?;
                Ok(TreeSource::Hfs {
                    volume: Arc::clone(image),
                    root_cnid: *root_cnid,
                    hide_root_metadata: *hide_root_metadata,
                })
            }
        }
    }
}

fn collect_host_snapshots(
    host_dir: &Path,
    host_dir_name: &str,
    prefix: &str,
    layout: &str,
    host_meta: &BTreeMap<String, String>,
) -> Result<Vec<SnapshotRecord>> {
    let mut entries = Vec::new();
    for (name, path) in sorted_dir_entries(host_dir)? {
        if name.starts_with('.') || name == "Latest" {
            continue;
        }
        let is_dir = std::fs::symlink_metadata(&path)
            .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink());
        if !is_dir {
            continue;
        }
        let Some(parsed) = parse_snapshot_name(&name) else {
            continue;
        };
        let rel_path = if prefix.is_empty() {
            format!("{host_dir_name}/{name}")
        } else {
            format!("{prefix}/{name}")
        };
        let record = build_directory_snapshot(
            &path,
            host_dir_name,
            &name,
            &rel_path,
            layout,
            host_meta,
            Some(&parsed),
        );
        entries.push(record);
    }
    Ok(entries)
}

#[allow(clippy::too_many_arguments)]
fn build_directory_snapshot(
    snapshot_dir: &Path,
    host_dir_name: &str,
    snap_name: &str,
    rel_path: &str,
    layout: &str,
    host_meta: &BTreeMap<String, String>,
    parsed: Option<&SnapshotName>,
) -> SnapshotRecord {
    let mut metadata = host_meta.clone();
    merge_metadata(
        &mut metadata,
        read_dir_metadata(&snapshot_dir.join("BackupHostInfo.plist")),
    );
    merge_metadata(
        &mut metadata,
        read_dir_metadata(&snapshot_dir.join("Info.plist")),
    );
    let directory_xml = snapshot_dir.join("Directory.xml").is_file();
    if directory_xml {
        merge_directory_xml(&mut metadata, &snapshot_dir.join("Directory.xml"));
    }
    let hostname = metadata_field(&metadata, &["BackupHostName", "HostName", "Hostname"])
        .unwrap_or_else(|| host_dir_name.to_string());
    let host_uuid = metadata_field(&metadata, &["BackupHostUUID", "HostUUID"]);
    let os_version = metadata_field(
        &metadata,
        &["BackupHostOSVersion", "OSVersion", "SystemVersion"],
    );
    let time = parsed
        .map(|parsed| timestamp_to_rfc3339(&parsed.base))
        .or_else(|| metadata_field(&metadata, &["BackupSnapshotDate", "BackupDate", "Date"]))
        .or_else(|| {
            std::fs::symlink_metadata(snapshot_dir)
                .ok()
                .and_then(|metadata| metadata.modified().ok())
                .and_then(|modified| {
                    modified
                        .duration_since(std::time::UNIX_EPOCH)
                        .ok()
                        .map(|duration| crate::civil_time::iso8601_utc(duration.as_millis() as u64))
                })
        })
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());
    let data_dir = snapshot_dir.join("Data");
    let has_data_dir = std::fs::symlink_metadata(&data_dir)
        .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink());
    let (tree_root, hide_root_metadata) = if has_data_dir {
        (data_dir, false)
    } else {
        (snapshot_dir.to_path_buf(), true)
    };
    let id = snapshot_id(layout, &hostname, rel_path);
    SnapshotRecord {
        snapshot: TimeMachineSnapshot {
            id,
            name: snap_name.to_string(),
            hostname,
            time,
            path: rel_path.to_string(),
            layout: layout.to_string(),
            in_progress: parsed.is_some_and(|parsed| parsed.in_progress),
            host_uuid,
            os_version,
            directory_xml,
            metadata,
        },
        source: SnapshotSource::Directory {
            tree_root,
            hide_root_metadata,
        },
    }
}

fn merge_metadata(target: &mut BTreeMap<String, String>, extra: BTreeMap<String, String>) {
    for (key, value) in extra {
        target.insert(key, value);
    }
}

fn merge_directory_xml(metadata: &mut BTreeMap<String, String>, path: &Path) {
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let cap = usize::try_from(MAX_METADATA_BYTES).unwrap_or(usize::MAX);
    if bytes.len() > cap {
        return;
    }
    if let Ok(value) = plist::parse_bytes(&bytes) {
        if let Some(dict) = value.as_dict() {
            for (key, value) in dict {
                if let Some(text) = scalar_string(value) {
                    metadata.insert(format!("directory_xml.{key}"), text);
                }
            }
        }
    }
}

fn scalar_string(value: &plist::Value) -> Option<String> {
    match value {
        plist::Value::String(text) => Some(text.clone()),
        plist::Value::Integer(number) => Some(number.to_string()),
        plist::Value::Bool(flag) => Some(flag.to_string()),
        plist::Value::Real(number) => Some(number.to_string()),
        plist::Value::Date(date) => Some(date.clone()),
        plist::Value::Data(len) => Some(format!("<data {len} bytes>")),
        plist::Value::Array(_) | plist::Value::Dict(_) => None,
    }
}

fn read_dir_metadata(path: &Path) -> BTreeMap<String, String> {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return BTreeMap::new();
    };
    if !metadata.is_file() || metadata.len() > MAX_METADATA_BYTES {
        return BTreeMap::new();
    }
    let Ok(bytes) = std::fs::read(path) else {
        return BTreeMap::new();
    };
    plist_metadata(&bytes).unwrap_or_default()
}

fn plist_metadata(bytes: &[u8]) -> Result<BTreeMap<String, String>> {
    let value =
        plist::parse_bytes(bytes).map_err(|error| corrupt(format!("invalid plist: {error}")))?;
    let dict = value
        .as_dict()
        .ok_or_else(|| corrupt("plist root is not a dictionary"))?;
    let mut out = BTreeMap::new();
    for (key, value) in dict {
        if let Some(text) = scalar_string(value) {
            out.insert(key.clone(), text);
        }
    }
    Ok(out)
}

fn metadata_field(metadata: &BTreeMap<String, String>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        metadata
            .get(*key)
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    })
}

fn snapshot_id(layout: &str, hostname: &str, rel_path: &str) -> String {
    sha256_hex(&[
        "limnium-time-machine-snapshot-v1",
        layout,
        hostname,
        rel_path,
    ])
}

fn file_name_lossy(path: &Path) -> String {
    path.file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
}

fn sorted_dir_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut entries = Vec::new();
    let read = std::fs::read_dir(dir)
        .map_err(|error| corrupt(format!("cannot read {}: {error}", dir.display())))?;
    for entry in read {
        let entry =
            entry.map_err(|error| corrupt(format!("cannot read {}: {error}", dir.display())))?;
        entries.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

fn has_snapshot_children(dir: &Path) -> Result<bool> {
    Ok(sorted_dir_entries(dir)?.into_iter().any(|(name, path)| {
        !name.starts_with('.')
            && parse_snapshot_name(&name).is_some()
            && std::fs::symlink_metadata(&path)
                .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
    }))
}

fn looks_like_image_bundle(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let name = file_name_lossy(dir);
    if name.ends_with(".sparsebundle") || name.ends_with(".backupbundle") {
        return true;
    }
    dir.join("bands").is_dir() && (dir.join("token").is_file() || dir.join("Info.plist").is_file())
}

#[derive(Clone, Debug)]
struct SnapshotName {
    base: String,
    in_progress: bool,
}

fn parse_snapshot_name(name: &str) -> Option<SnapshotName> {
    let mut rest = name;
    let mut in_progress = false;
    loop {
        if let Some(stripped) = strip_in_progress_suffix(rest) {
            in_progress = true;
            rest = stripped;
            continue;
        }
        if let Some(stripped) = rest.strip_suffix(".backup") {
            rest = stripped;
            continue;
        }
        break;
    }
    if !is_snapshot_timestamp(rest) {
        return None;
    }
    Some(SnapshotName {
        base: rest.to_string(),
        in_progress,
    })
}

fn strip_in_progress_suffix(text: &str) -> Option<&str> {
    const SUFFIX: &str = ".inprogress";
    if text.len() <= SUFFIX.len() || !text.is_char_boundary(text.len() - SUFFIX.len()) {
        return None;
    }
    let split = text.len() - SUFFIX.len();
    if text[split..].eq_ignore_ascii_case(SUFFIX) {
        Some(&text[..split])
    } else {
        None
    }
}

fn is_snapshot_timestamp(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        let expected_dash = matches!(index, 4 | 7 | 10);
        if expected_dash {
            if *byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_digit() {
            return false;
        }
    }
    let month = text[5..7].parse::<u32>().unwrap_or(0);
    let day = text[8..10].parse::<u32>().unwrap_or(0);
    let hour = text[11..13].parse::<u32>().unwrap_or(99);
    let minute = text[13..15].parse::<u32>().unwrap_or(99);
    let second = text[15..17].parse::<u32>().unwrap_or(99);
    (1..=12).contains(&month) && (1..=31).contains(&day) && hour < 24 && minute < 60 && second < 60
}

fn timestamp_to_rfc3339(base: &str) -> String {
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &base[0..4],
        &base[5..7],
        &base[8..10],
        &base[11..13],
        &base[13..15],
        &base[15..17]
    )
}

fn strip_selector_prefix(text: &str) -> &str {
    text.strip_prefix("time-machine:")
        .or_else(|| text.strip_prefix("timemachine:"))
        .or_else(|| text.strip_prefix("tm:"))
        .unwrap_or(text)
}

fn is_hex_prefix(text: &str) -> bool {
    (4..=64).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_date_prefix(text: &str) -> bool {
    text.len() >= 8
        && text.len() <= 17
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-')
        && text.as_bytes()[0].is_ascii_digit()
}

// ---------------------------------------------------------------------
// Tree access (directory-layout and HFS+ image backends)
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
struct InternalNode {
    entry: TimeMachineEntry,
    mtime_secs: Option<i64>,
    hardlink_key: Option<u64>,
}

impl InternalNode {
    fn into_entry(self) -> TimeMachineEntry {
        self.entry
    }
}

enum TreeSource {
    Directory {
        root: PathBuf,
        hide_root_metadata: bool,
    },
    Hfs {
        volume: Arc<HfsVolume>,
        root_cnid: u32,
        hide_root_metadata: bool,
    },
}

impl TreeSource {
    fn ls(&self, path: Option<&str>) -> Result<Vec<TimeMachineEntry>> {
        let parts = split_path(path.unwrap_or(""))?;
        let mut entries = match self {
            Self::Directory {
                root,
                hide_root_metadata,
            } => dir_ls(root, *hide_root_metadata, &parts)?,
            Self::Hfs {
                volume,
                root_cnid,
                hide_root_metadata,
            } => volume.ls(*root_cnid, *hide_root_metadata, &parts)?,
        };
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(entries)
    }

    fn walk_internal(&self) -> Result<Vec<InternalNode>> {
        match self {
            Self::Directory {
                root,
                hide_root_metadata,
            } => dir_walk(root, *hide_root_metadata),
            Self::Hfs {
                volume,
                root_cnid,
                hide_root_metadata,
            } => volume.walk(*root_cnid, *hide_root_metadata),
        }
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let parts = split_path(path)?;
        if parts.is_empty() {
            return Err(invalid("file path must not be empty"));
        }
        match self {
            Self::Directory { root, .. } => dir_read_file(root, &parts, path),
            Self::Hfs {
                volume, root_cnid, ..
            } => volume.read_file(*root_cnid, &parts, path),
        }
    }

    fn read_prefix(&self, path: &str, max: u64) -> Result<(Vec<u8>, bool)> {
        let parts = split_path(path)?;
        if parts.is_empty() {
            return Err(invalid("file path must not be empty"));
        }
        match self {
            Self::Directory { root, .. } => dir_read_prefix(root, &parts, path, max),
            Self::Hfs {
                volume, root_cnid, ..
            } => volume.read_prefix(*root_cnid, &parts, path, max),
        }
    }

    fn write_file(&self, path: &str, writer: &mut dyn Write) -> Result<u64> {
        let parts = split_path(path)?;
        if parts.is_empty() {
            return Err(invalid("file path must not be empty"));
        }
        match self {
            Self::Directory { root, .. } => dir_write_file(root, &parts, path, writer),
            Self::Hfs {
                volume, root_cnid, ..
            } => volume.write_file(*root_cnid, &parts, path, writer),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn restore(
        &self,
        snapshot_id: &str,
        subpath: Option<&str>,
        dest: &Path,
        overwrite: bool,
    ) -> Result<TimeMachineRestoreReport> {
        let entries = self.walk_internal()?;
        std::fs::create_dir_all(dest)?;
        let mut report = TimeMachineRestoreReport {
            snapshot: snapshot_id.to_string(),
            ..TimeMachineRestoreReport::default()
        };
        let parts = split_path(subpath.unwrap_or(""))?;
        let selection: Vec<(String, &InternalNode)> = if parts.is_empty() {
            entries
                .iter()
                .map(|node| (node.entry.path.clone(), node))
                .collect()
        } else {
            let key = parts.join("/");
            if let Some(exact) = entries.iter().find(|node| node.entry.path == key) {
                if exact.entry.kind == "Dir" {
                    let prefix = format!("{key}/");
                    entries
                        .iter()
                        .filter_map(|node| {
                            node.entry
                                .path
                                .strip_prefix(&prefix)
                                .filter(|rest| !rest.is_empty())
                                .map(|rest| (rest.to_string(), node))
                        })
                        .collect()
                } else {
                    let name = key.rsplit('/').next().unwrap_or(&key).to_string();
                    vec![(name, exact)]
                }
            } else {
                let prefix = format!("{key}/");
                let selected: Vec<(String, &InternalNode)> = entries
                    .iter()
                    .filter_map(|node| {
                        node.entry
                            .path
                            .strip_prefix(&prefix)
                            .filter(|rest| !rest.is_empty())
                            .map(|rest| (rest.to_string(), node))
                    })
                    .collect();
                if selected.is_empty() {
                    return Err(VaultError::PathNotFound(key));
                }
                selected
            }
        };
        let mut directories: Vec<(PathBuf, &InternalNode)> = Vec::new();
        let mut materialized: BTreeMap<u64, PathBuf> = BTreeMap::new();
        for (rel, node) in &selection {
            let out_path = rel
                .split('/')
                .fold(dest.to_path_buf(), |path, part| path.join(part));
            match node.entry.kind.as_str() {
                "Dir" => {
                    std::fs::create_dir_all(&out_path)?;
                    directories.push((out_path, node));
                    report.directories += 1;
                }
                "Symlink" => {
                    let target = node
                        .entry
                        .link_target
                        .as_deref()
                        .ok_or_else(|| corrupt(format!("symlink `{rel}` has no target")))?;
                    if prepare_output(&out_path, overwrite)? {
                        match create_symlink(target, &out_path) {
                            Ok(()) => {
                                apply_times(&out_path, node.mtime_secs, true);
                                report.symlinks += 1;
                            }
                            // ERROR_PRIVILEGE_NOT_HELD: Windows without
                            // Developer Mode cannot create symlinks.
                            Err(error) if cfg!(windows) && error.raw_os_error() == Some(1314) => {
                                report
                                    .skipped
                                    .push(format!("{rel} (symlink privilege not held)"));
                            }
                            Err(error) => {
                                return Err(corrupt(format!(
                                    "symlink restore `{rel}` failed: {error}"
                                )));
                            }
                        }
                    } else {
                        report.skipped.push(rel.clone());
                    }
                }
                "File" => {
                    let mut linked = false;
                    if let Some(key) = node.hardlink_key {
                        if let Some(master) = materialized.get(&key) {
                            if prepare_output(&out_path, overwrite)? {
                                if std::fs::hard_link(master, &out_path).is_ok() {
                                    report.files += 1;
                                    report.hardlinks += 1;
                                    linked = true;
                                }
                            } else {
                                report.skipped.push(rel.clone());
                                linked = true;
                            }
                        }
                    }
                    if linked {
                        continue;
                    }
                    if prepare_output(&out_path, overwrite)? {
                        let mut file = std::fs::File::create(&out_path)?;
                        let written = self.write_file(&node.entry.path, &mut file)?;
                        file.flush()?;
                        drop(file);
                        set_file_mode(&out_path, node.entry.mode);
                        apply_times(&out_path, node.mtime_secs, false);
                        report.files += 1;
                        report.bytes = report.bytes.saturating_add(written);
                        if let Some(key) = node.hardlink_key {
                            materialized.entry(key).or_insert(out_path);
                        }
                    } else {
                        report.skipped.push(rel.clone());
                    }
                }
                _ => report.skipped.push(rel.clone()),
            }
        }
        for (path, node) in directories.into_iter().rev() {
            set_file_mode(&path, node.entry.mode);
            apply_times(&path, node.mtime_secs, false);
        }
        Ok(report)
    }
}

/// Metadata files stored next to the snapshot tree when there is no
/// `Data/` subdirectory (classic `Backups.backupdb` snapshots).
fn is_snapshot_root_metadata(name: &str) -> bool {
    name.starts_with('.')
        || matches!(
            name,
            "BackupHostInfo.plist"
                | "Directory.xml"
                | "Info.plist"
                | "backup_manifest.plist"
                | "Backup.log"
                | "Results.plist"
                | "SnapshotHistory.plist"
        )
}

fn is_private_hfs_name(name: &str) -> bool {
    name == HFS_PRIVATE_DATA_DIR
        || name == HFS_PRIVATE_DATA_DIR_OLD
        || name == HFS_PRIVATE_DATA_DIR_NUL
        || name == HFS_PRIVATE_DIR_DATA_DIR
        || name == HFS_PRIVATE_DIR_DATA_DIR_NUL
}

fn split_path(path: &str) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    for raw in path.split('/') {
        if raw.is_empty() {
            continue;
        }
        if raw == "." || raw == ".." || raw.contains('\\') || raw.contains('\0') {
            return Err(invalid(format!(
                "invalid path `{path}`: `.`, `..`, backslashes, and NUL are not allowed"
            )));
        }
        parts.push(raw.to_string());
    }
    Ok(parts)
}

// ---------------------------------------------------------------------
// Directory-layout backend
// ---------------------------------------------------------------------

fn dir_ls(
    root: &Path,
    hide_root_metadata: bool,
    parts: &[String],
) -> Result<Vec<TimeMachineEntry>> {
    if parts.is_empty() {
        return dir_children(root, "", hide_root_metadata);
    }
    let (parent, name) = resolve_dir_path(root, parts)?;
    let target = parent.join(&name);
    let rel = parts.join("/");
    let metadata =
        std::fs::symlink_metadata(&target).map_err(|_| VaultError::PathNotFound(rel.clone()))?;
    if metadata.file_type().is_dir() {
        dir_children(&target, &rel, false)
    } else {
        Ok(vec![dir_entry_inner(&name, rel, &target, &metadata)])
    }
}

fn resolve_dir_path(root: &Path, parts: &[String]) -> Result<(PathBuf, String)> {
    let mut current = root.to_path_buf();
    for component in &parts[..parts.len() - 1] {
        current.push(component);
        let metadata = std::fs::symlink_metadata(&current)
            .map_err(|_| VaultError::PathNotFound(parts.join("/")))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(VaultError::PathNotFound(parts.join("/")));
        }
    }
    let name = parts.last().cloned().unwrap_or_default();
    Ok((current, name))
}

fn dir_children(
    dir: &Path,
    prefix: &str,
    hide_root_metadata: bool,
) -> Result<Vec<TimeMachineEntry>> {
    let mut entries = Vec::new();
    for (name, path) in sorted_dir_entries(dir)? {
        if hide_root_metadata && is_snapshot_root_metadata(&name) {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| corrupt(format!("cannot stat {}: {error}", path.display())))?;
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        entries.push(dir_entry_inner(&name, rel, &path, &metadata));
    }
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(entries)
}

fn dir_entry_inner(
    name: &str,
    rel: String,
    path: &Path,
    metadata: &std::fs::Metadata,
) -> TimeMachineEntry {
    let file_type = metadata.file_type();
    let kind = if file_type.is_file() {
        "File"
    } else if file_type.is_dir() {
        "Dir"
    } else if file_type.is_symlink() {
        "Symlink"
    } else {
        "Other"
    };
    let size = if kind == "File" { metadata.len() } else { 0 };
    let mode = fs_mode(metadata, file_type.is_dir());
    let (uid, gid) = fs_owner(metadata);
    let mtime = metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| crate::civil_time::iso8601_utc(duration.as_millis() as u64));
    let link_target = if file_type.is_symlink() {
        std::fs::read_link(path)
            .ok()
            .map(|target| target.to_string_lossy().into_owned())
    } else {
        None
    };
    TimeMachineEntry {
        path: rel,
        name: name.to_string(),
        kind: kind.to_string(),
        size,
        mode,
        uid,
        gid,
        mtime,
        link_target,
    }
}

fn fs_mode(metadata: &std::fs::Metadata, is_dir: bool) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = is_dir;
        metadata.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        if is_dir {
            0o755
        } else {
            0o644
        }
    }
}

fn fs_owner(metadata: &std::fs::Metadata) -> (u32, u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        (metadata.uid(), metadata.gid())
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        (0, 0)
    }
}

fn dir_node(name: &str, rel: String, path: &Path, metadata: &std::fs::Metadata) -> InternalNode {
    let entry = dir_entry_inner(name, rel, path, metadata);
    let mtime_secs = metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|duration| i64::try_from(duration.as_secs()).ok());
    let hardlink_key = if entry.kind == "File" {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.nlink() > 1 {
                Some(metadata.ino())
            } else {
                None
            }
        }
        #[cfg(not(unix))]
        {
            None
        }
    } else {
        None
    };
    InternalNode {
        entry,
        mtime_secs,
        hardlink_key,
    }
}

fn dir_walk(root: &Path, hide_root_metadata: bool) -> Result<Vec<InternalNode>> {
    let mut entries = Vec::new();
    let mut visited = 0usize;
    dir_walk_dir(root, "", 0, hide_root_metadata, &mut visited, &mut entries)?;
    entries.sort_by(|left, right| left.entry.path.cmp(&right.entry.path));
    Ok(entries)
}

fn dir_walk_dir(
    dir: &Path,
    prefix: &str,
    depth: usize,
    hide_root_metadata: bool,
    visited: &mut usize,
    entries: &mut Vec<InternalNode>,
) -> Result<()> {
    if depth > MAX_SNAPSHOT_DEPTH {
        return Err(corrupt(format!(
            "directory nesting exceeds {MAX_SNAPSHOT_DEPTH} levels at `{}`",
            dir.display()
        )));
    }
    for (name, path) in sorted_dir_entries(dir)? {
        if depth == 0 && hide_root_metadata && is_snapshot_root_metadata(&name) {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| corrupt(format!("cannot stat {}: {error}", path.display())))?;
        *visited += 1;
        if *visited > MAX_WALK_NODES {
            return Err(corrupt(format!(
                "snapshot tree exceeds {MAX_WALK_NODES} entries"
            )));
        }
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let node = dir_node(&name, rel.clone(), &path, &metadata);
        let is_dir = metadata.file_type().is_dir();
        entries.push(node);
        if is_dir {
            dir_walk_dir(&path, &rel, depth + 1, false, visited, entries)?;
        }
    }
    Ok(())
}

fn dir_read_file(root: &Path, parts: &[String], path: &str) -> Result<Vec<u8>> {
    let (parent, name) = resolve_dir_path(root, parts)?;
    let target = parent.join(&name);
    let metadata = std::fs::symlink_metadata(&target)
        .map_err(|_| VaultError::PathNotFound(path.to_string()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(VaultError::NotARegularFile(path.to_string()));
    }
    if metadata.len() > MAX_FILE_BYTES {
        return Err(invalid(format!(
            "file `{path}` is {} bytes, above the attached-read limit of {MAX_FILE_BYTES} bytes",
            metadata.len()
        )));
    }
    std::fs::read(&target).map_err(|error| corrupt(format!("cannot read `{path}`: {error}")))
}

fn dir_write_file(
    root: &Path,
    parts: &[String],
    path: &str,
    writer: &mut dyn Write,
) -> Result<u64> {
    let (parent, name) = resolve_dir_path(root, parts)?;
    let target = parent.join(&name);
    let metadata = std::fs::symlink_metadata(&target)
        .map_err(|_| VaultError::PathNotFound(path.to_string()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(VaultError::NotARegularFile(path.to_string()));
    }
    let mut file = std::fs::File::open(&target)
        .map_err(|error| corrupt(format!("cannot open `{path}`: {error}")))?;
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| corrupt(format!("cannot read `{path}`: {error}")))?;
        if read == 0 {
            break;
        }
        writer
            .write_all(&buffer[..read])
            .map_err(|error| corrupt(format!("cannot write restored `{path}`: {error}")))?;
        total = total.saturating_add(read as u64);
    }
    Ok(total)
}

fn dir_read_prefix(root: &Path, parts: &[String], path: &str, max: u64) -> Result<(Vec<u8>, bool)> {
    let (parent, name) = resolve_dir_path(root, parts)?;
    let target = parent.join(&name);
    let metadata = std::fs::symlink_metadata(&target)
        .map_err(|_| VaultError::PathNotFound(path.to_string()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(VaultError::NotARegularFile(path.to_string()));
    }
    let total = metadata.len();
    let cap = usize::try_from(max.min(total)).unwrap_or(usize::MAX);
    let file = std::fs::File::open(&target)
        .map_err(|error| corrupt(format!("cannot open `{path}`: {error}")))?;
    let mut out = Vec::new();
    file.take(u64::try_from(cap).unwrap_or(u64::MAX))
        .read_to_end(&mut out)
        .map_err(|error| corrupt(format!("cannot read `{path}`: {error}")))?;
    Ok((out, total > max))
}

// ---------------------------------------------------------------------
// Sparsebundle band image
// ---------------------------------------------------------------------

struct SparseBundle {
    bundle: PathBuf,
    band_size: u64,
    virtual_size: u64,
    band_count: u64,
}

impl SparseBundle {
    fn open(bundle: &Path) -> Result<Self> {
        let info_path = bundle.join("Info.plist");
        let info = match std::fs::read(&info_path) {
            Ok(bytes)
                if bytes.len() <= usize::try_from(MAX_METADATA_BYTES).unwrap_or(usize::MAX) =>
            {
                plist::parse_bytes(&bytes)
                    .ok()
                    .and_then(|value| value.as_dict().cloned())
            }
            _ => None,
        };
        let band_size = info
            .as_ref()
            .and_then(|dict| dict.get("band-size"))
            .and_then(plist_value_u64)
            .unwrap_or(DEFAULT_BAND_SIZE);
        if band_size == 0 || band_size > MAX_BAND_SIZE {
            return Err(corrupt(format!(
                "sparsebundle `{}` has invalid band-size {band_size} (expected 1..={MAX_BAND_SIZE})",
                bundle.display()
            )));
        }
        let token = read_token(&bundle.join("token"))?;
        if let Some(token) = token {
            if token >= MAX_BANDS {
                return Err(corrupt(format!(
                    "sparsebundle token {token} exceeds the {MAX_BANDS}-band limit"
                )));
            }
        }
        let info_size = info
            .as_ref()
            .and_then(|dict| dict.get("size"))
            .and_then(plist_value_u64);
        let virtual_size = match info_size {
            Some(size) => size,
            None => match token {
                Some(token) => token
                    .checked_add(1)
                    .and_then(|count| count.checked_mul(band_size))
                    .ok_or_else(|| corrupt("sparsebundle virtual size overflow"))?,
                None => {
                    return Err(corrupt(format!(
                        "sparsebundle `{}` has neither Info.plist size nor token",
                        bundle.display()
                    )))
                }
            },
        };
        if virtual_size == 0 || virtual_size > MAX_SPARSEBUNDLE_BYTES {
            return Err(corrupt(format!(
                "sparsebundle `{}` has invalid virtual size {virtual_size}",
                bundle.display()
            )));
        }
        let bands_dir = bundle.join("bands");
        if !bands_dir.is_dir() {
            return Err(corrupt(format!(
                "sparsebundle `{}` has no bands/ directory",
                bundle.display()
            )));
        }
        let band_count = virtual_size.div_ceil(band_size);
        if band_count > MAX_BANDS {
            return Err(corrupt(format!(
                "sparsebundle requires {band_count} bands (limit {MAX_BANDS})"
            )));
        }
        Ok(Self {
            bundle: bundle.to_path_buf(),
            band_size,
            virtual_size,
            band_count,
        })
    }

    fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let end = offset
            .checked_add(u64::try_from(len).unwrap_or(u64::MAX))
            .ok_or_else(|| corrupt("sparsebundle read offset overflow"))?;
        if end > self.virtual_size {
            return Err(corrupt(format!(
                "read of {len} bytes at offset {offset} exceeds sparsebundle size {}",
                self.virtual_size
            )));
        }
        let mut out = vec![0u8; len];
        let bands_dir = self.bundle.join("bands");
        let mut cursor = offset;
        let mut filled = 0usize;
        while filled < len {
            let band = cursor / self.band_size;
            if band >= self.band_count {
                return Err(corrupt(format!("sparsebundle band {band} is out of range")));
            }
            let band_offset = cursor % self.band_size;
            let remaining = u64::try_from(len - filled).unwrap_or(u64::MAX);
            let chunk = remaining.min(self.band_size - band_offset);
            let chunk_usize = usize::try_from(chunk).unwrap_or(usize::MAX);
            let band_path = bands_dir.join(format!("{band:x}"));
            match std::fs::File::open(&band_path) {
                Ok(mut file) => {
                    file.seek(SeekFrom::Start(band_offset))
                        .map_err(|error| corrupt(format!("band {band:x}: {error}")))?;
                    let mut read_total = 0usize;
                    while read_total < chunk_usize {
                        match file.read(&mut out[filled + read_total..filled + chunk_usize]) {
                            Ok(0) => break,
                            Ok(count) => read_total += count,
                            Err(error) => {
                                return Err(corrupt(format!("band {band:x}: {error}")));
                            }
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(corrupt(format!("band {band:x}: {error}"))),
            }
            filled += chunk_usize;
            cursor += chunk;
        }
        Ok(out)
    }
}

fn plist_value_u64(value: &plist::Value) -> Option<u64> {
    match value {
        plist::Value::Integer(number) => u64::try_from(*number).ok(),
        plist::Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn read_token(path: &Path) -> Result<Option<u64>> {
    let bytes = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(corrupt(format!("cannot read {}: {error}", path.display()))),
    };
    let trimmed = bytes.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u64::from_str_radix(hex, 16)
        .map(Some)
        .map_err(|_| corrupt(format!("invalid sparsebundle token `{trimmed}`")))
}

// ---------------------------------------------------------------------
// HFS+ volume reader
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Extent {
    start: u32,
    count: u32,
}

#[derive(Clone, Debug)]
struct ForkData {
    logical_size: u64,
    total_blocks: u32,
    extents: Vec<Extent>,
}

impl ForkData {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 80 {
            return Err(corrupt("truncated fork data"));
        }
        let logical_size = be_u64(&bytes[0..8]);
        let total_blocks = be_u32(&bytes[12..16]);
        let mut extents = Vec::new();
        for index in 0..8 {
            let base = 16 + index * 8;
            let extent = Extent {
                start: be_u32(&bytes[base..base + 4]),
                count: be_u32(&bytes[base + 4..base + 8]),
            };
            if extent.count != 0 {
                extents.push(extent);
            }
        }
        Ok(Self {
            logical_size,
            total_blocks,
            extents,
        })
    }

    fn initial_blocks(&self) -> u64 {
        self.extents.iter().fold(0u64, |sum, extent| {
            sum.saturating_add(u64::from(extent.count))
        })
    }
}

#[derive(Clone, Debug, Default)]
struct BTreeInfo {
    node_size: u32,
    first_leaf: u32,
    leaf_records: u32,
    total_nodes: u32,
}

#[derive(Clone, Debug)]
struct CatRecord {
    is_folder: bool,
    name: String,
    parent: u32,
    cnid: u32,
    flags: u16,
    mode: u16,
    uid: u32,
    gid: u32,
    mod_time: u32,
    special: u32,
    data_fork: ForkData,
    file_type: [u8; 4],
    file_creator: [u8; 4],
}

#[derive(Default)]
struct Catalog {
    by_cnid: BTreeMap<u32, CatRecord>,
    children: BTreeMap<u32, BTreeMap<String, u32>>,
    private_file_dirs: Vec<u32>,
    private_dir_dir: Option<u32>,
}

impl Catalog {
    fn record(&self, cnid: u32) -> Result<&CatRecord> {
        self.by_cnid
            .get(&cnid)
            .ok_or_else(|| corrupt(format!("catalog record {cnid} not found")))
    }

    fn children_of(&self, dir_cnid: u32) -> Vec<(String, u32)> {
        self.children
            .get(&dir_cnid)
            .map(|map| {
                map.iter()
                    .map(|(name, cnid)| (name.clone(), *cnid))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn child(&self, parent: u32, name: &str, case_sensitive: bool) -> Option<u32> {
        if is_private_hfs_name(name) {
            return None;
        }
        let map = self.children.get(&parent)?;
        if let Some(cnid) = map.get(name) {
            return Some(*cnid);
        }
        if case_sensitive {
            return None;
        }
        let lower = name.to_lowercase();
        map.iter()
            .find_map(|(candidate, cnid)| (candidate.to_lowercase() == lower).then_some(*cnid))
    }
}

struct HfsVolume {
    image: SparseBundle,
    base_offset: u64,
    block_size: u32,
    total_blocks: u32,
    case_sensitive: bool,
    catalog_file: ForkData,
    extents_file: ForkData,
    catalog_tree: BTreeInfo,
    extents_map: BTreeMap<(u8, u32, u32), Vec<Extent>>,
    catalog: Catalog,
}

impl HfsVolume {
    #[allow(clippy::too_many_lines)]
    fn open(bundle: &Path) -> Result<Self> {
        let image = SparseBundle::open(bundle)?;
        let (base_offset, header) = locate_hfs_volume(&image, bundle)?;
        let signature = be_u16(&header[0..2]);
        let block_size = be_u32(&header[40..44]);
        let total_blocks = be_u32(&header[44..48]);
        if block_size < 512 || !block_size.is_power_of_two() || block_size > (4 << 20) {
            return Err(corrupt(format!("invalid HFS+ block size {block_size}")));
        }
        if total_blocks == 0 {
            return Err(corrupt("HFS+ volume has zero blocks"));
        }
        let volume_bytes = u64::from(block_size) * u64::from(total_blocks);
        if base_offset.saturating_add(volume_bytes) > image.virtual_size {
            return Err(corrupt(format!(
                "HFS+ volume is {volume_bytes} bytes at offset {base_offset} but the sparsebundle image is only {} bytes",
                image.virtual_size
            )));
        }
        let extents_file = ForkData::parse(&header[192..272])?;
        let catalog_file = ForkData::parse(&header[272..352])?;
        if catalog_file.logical_size == 0 || catalog_file.total_blocks == 0 {
            return Err(corrupt("HFS+ volume has an empty catalog file"));
        }
        let mut volume = Self {
            image,
            base_offset,
            block_size,
            total_blocks,
            case_sensitive: signature == 0x4858,
            catalog_file,
            extents_file,
            catalog_tree: BTreeInfo::default(),
            extents_map: BTreeMap::new(),
            catalog: Catalog::default(),
        };
        let extents_map = volume.load_extents_map()?;
        volume.extents_map = extents_map;
        let catalog_file = volume.catalog_file.clone();
        let catalog_tree =
            volume.load_btree_header(&catalog_file, HFS_CATALOG_FILE_ID, "catalog")?;
        volume.catalog_tree = catalog_tree;
        let catalog = volume.load_catalog()?;
        volume.catalog = catalog;
        if volume.catalog.record(HFS_ROOT_FOLDER_ID).is_err() {
            return Err(corrupt("HFS+ catalog has no root folder record"));
        }
        volume.catalog.private_file_dirs = volume.find_private_dirs(&[
            HFS_PRIVATE_DATA_DIR,
            HFS_PRIVATE_DATA_DIR_OLD,
            HFS_PRIVATE_DATA_DIR_NUL,
        ]);
        volume.catalog.private_dir_dir = volume
            .find_private_dirs(&[HFS_PRIVATE_DIR_DATA_DIR, HFS_PRIVATE_DIR_DATA_DIR_NUL])
            .first()
            .copied();
        Ok(volume)
    }

    fn find_private_dirs(&self, names: &[&str]) -> Vec<u32> {
        let mut found = Vec::new();
        for name in names {
            if let Some(cnid) = self
                .catalog
                .children
                .get(&HFS_ROOT_FOLDER_ID)
                .and_then(|children| children.get(*name))
            {
                found.push(*cnid);
            }
        }
        found
    }

    #[allow(clippy::too_many_lines)]
    fn read_fork_with_map(
        &self,
        fork: &ForkData,
        cnid: u32,
        fork_type: u8,
        offset: u64,
        len: usize,
        extents_map: &BTreeMap<(u8, u32, u32), Vec<Extent>>,
    ) -> Result<Vec<u8>> {
        let end = offset
            .checked_add(u64::try_from(len).unwrap_or(u64::MAX))
            .ok_or_else(|| corrupt("fork read offset overflow"))?;
        if end > fork.logical_size {
            return Err(corrupt(format!(
                "fork read of {len} bytes at offset {offset} exceeds logical size {}",
                fork.logical_size
            )));
        }
        let mut extents = fork.extents.clone();
        let mut blocks = fork.initial_blocks();
        let total_blocks = u64::from(fork.total_blocks);
        let mut guard = 0usize;
        while blocks < total_blocks {
            guard += 1;
            if guard > MAX_FORK_EXTENTS {
                return Err(corrupt("fork extents overflow lookup did not converge"));
            }
            let next_start =
                u32::try_from(blocks).map_err(|_| corrupt("fork extent block count overflow"))?;
            let key = (fork_type, cnid, next_start);
            let overflow = extents_map.get(&key).ok_or_else(|| {
                corrupt(format!(
                    "missing HFS+ extents overflow record for file {cnid} fork {fork_type:#04x} block {next_start}"
                ))
            })?;
            let before = blocks;
            for extent in overflow {
                if extent.count != 0 {
                    extents.push(extent.clone());
                    blocks = blocks.saturating_add(u64::from(extent.count));
                }
            }
            if blocks == before {
                return Err(corrupt("HFS+ extents overflow record made no progress"));
            }
            if extents.len() > MAX_FORK_EXTENTS {
                return Err(corrupt(format!("fork exceeds {MAX_FORK_EXTENTS} extents")));
            }
        }
        if blocks < total_blocks {
            return Err(corrupt("HFS+ fork extents do not cover total_blocks"));
        }
        let block_size = u64::from(self.block_size);
        let mut out = vec![0u8; len];
        let mut logical_block = 0u64;
        let mut copied = 0usize;
        let request_end = end;
        for extent in &extents {
            if copied >= len {
                break;
            }
            let extent_end_block = logical_block.saturating_add(u64::from(extent.count));
            let extent_start_byte = logical_block * block_size;
            let extent_end_byte = extent_end_block * block_size;
            if extent_end_byte <= offset {
                logical_block = extent_end_block;
                continue;
            }
            if extent_start_byte >= request_end {
                break;
            }
            let physical_start = u64::from(extent.start)
                .checked_mul(block_size)
                .ok_or_else(|| corrupt("extent physical offset overflow"))?;
            let extent_blocks_end = u64::from(extent.start) + u64::from(extent.count);
            if extent_blocks_end > u64::from(self.total_blocks) {
                return Err(corrupt(format!(
                    "extent block range {}..{} exceeds volume block count {}",
                    extent.start, extent_blocks_end, self.total_blocks
                )));
            }
            let read_start = offset.max(extent_start_byte);
            let read_end = request_end.min(extent_end_byte);
            let chunk_len = usize::try_from(read_end - read_start)
                .map_err(|_| corrupt("extent read length overflow"))?;
            let local = usize::try_from(read_start - offset)
                .map_err(|_| corrupt("extent read offset overflow"))?;
            let physical = physical_start
                .checked_add(read_start - extent_start_byte)
                .ok_or_else(|| corrupt("extent physical address overflow"))?;
            let image_offset = self
                .base_offset
                .checked_add(physical)
                .ok_or_else(|| corrupt("extent image offset overflow"))?;
            let bytes = self.image.read_at(image_offset, chunk_len)?;
            out[local..local + chunk_len].copy_from_slice(&bytes);
            copied += chunk_len;
            logical_block = extent_end_block;
        }
        if copied != len {
            return Err(corrupt(format!(
                "HFS+ fork extents cover only {copied} of {len} requested bytes"
            )));
        }
        Ok(out)
    }

    fn read_fork(
        &self,
        fork: &ForkData,
        cnid: u32,
        fork_type: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        self.read_fork_with_map(fork, cnid, fork_type, offset, len, &self.extents_map)
    }

    fn load_btree_header(&self, fork: &ForkData, cnid: u32, label: &str) -> Result<BTreeInfo> {
        let probe_len = usize::try_from(fork.logical_size.min(u64::from(MIN_BTREE_NODE_SIZE)))
            .unwrap_or(MIN_BTREE_NODE_SIZE as usize);
        if probe_len < MIN_BTREE_NODE_SIZE as usize {
            return Err(corrupt(format!(
                "{label} B-tree is too small ({} bytes)",
                fork.logical_size
            )));
        }
        let probe = self.read_fork(fork, cnid, 0, 0, probe_len)?;
        if probe.get(8).copied() != Some(1) {
            return Err(corrupt(format!(
                "{label} B-tree header node has an unexpected descriptor"
            )));
        }
        let node_size = u32::from(be_u16(&probe[32..34]));
        if !(MIN_BTREE_NODE_SIZE..=MAX_BTREE_NODE_SIZE).contains(&node_size)
            || !node_size.is_power_of_two()
        {
            return Err(corrupt(format!(
                "{label} B-tree has invalid node size {node_size}"
            )));
        }
        let total_nodes = be_u32(&probe[36..40]);
        if total_nodes == 0 || total_nodes > MAX_BTREE_NODES {
            return Err(corrupt(format!(
                "{label} B-tree node count {total_nodes} out of range"
            )));
        }
        let node0 = self.read_fork(
            fork,
            cnid,
            0,
            0,
            usize::try_from(node_size).unwrap_or(MAX_BTREE_NODE_SIZE as usize),
        )?;
        let info = BTreeInfo {
            node_size,
            first_leaf: be_u32(&node0[24..28]),
            leaf_records: be_u32(&node0[20..24]),
            total_nodes,
        };
        if info.first_leaf >= total_nodes && info.leaf_records > 0 {
            return Err(corrupt(format!(
                "{label} B-tree first leaf {} is beyond {} nodes",
                info.first_leaf, total_nodes
            )));
        }
        if info.leaf_records > 0 && info.first_leaf == 0 {
            return Err(corrupt(format!(
                "{label} B-tree has records but no first leaf node"
            )));
        }
        Ok(info)
    }

    fn read_btree_leaf_records(
        &self,
        fork: &ForkData,
        cnid: u32,
        info: &BTreeInfo,
        max_records: usize,
        mut visit: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if info.leaf_records == 0 {
            return Ok(());
        }
        let node_size = usize::try_from(info.node_size).unwrap_or(0);
        let mut node_num = info.first_leaf;
        let mut visited: BTreeSet<u32> = BTreeSet::new();
        let mut records_seen = 0usize;
        loop {
            if node_num >= info.total_nodes || node_num == 0 {
                return Err(corrupt(format!(
                    "B-tree leaf node {node_num} is out of range ({} nodes)",
                    info.total_nodes
                )));
            }
            if !visited.insert(node_num) {
                return Err(corrupt("B-tree leaf chain contains a cycle"));
            }
            if visited.len() > MAX_BTREE_NODES as usize {
                return Err(corrupt("B-tree exceeds node limit"));
            }
            let offset = u64::from(node_num)
                .checked_mul(u64::from(info.node_size))
                .ok_or_else(|| corrupt("B-tree node offset overflow"))?;
            let node = self.read_fork(fork, cnid, 0, offset, node_size)?;
            let kind = node.get(8).copied().unwrap_or(u8::MAX);
            if kind != 0xFF {
                return Err(corrupt(format!(
                    "B-tree leaf chain reached node {node_num} of kind {kind}"
                )));
            }
            for record in btree_node_records(&node, node_size)? {
                records_seen += 1;
                if records_seen > max_records {
                    return Err(corrupt(format!("B-tree exceeds {max_records} records")));
                }
                visit(record)?;
            }
            let next = be_u32(&node[0..4]);
            if next == 0 {
                break;
            }
            node_num = next;
        }
        Ok(())
    }

    fn load_extents_map(&self) -> Result<BTreeMap<(u8, u32, u32), Vec<Extent>>> {
        let mut map = BTreeMap::new();
        let fork = &self.extents_file;
        if fork.logical_size == 0 || fork.total_blocks == 0 {
            return Ok(map);
        }
        let empty = BTreeMap::new();
        if fork.initial_blocks() < u64::from(fork.total_blocks) {
            return Err(corrupt(
                "HFS+ extents overflow file itself requires overflow extents",
            ));
        }
        // The extents overflow B-tree cannot use the overflow map while it
        // is being built; read its nodes directly with an empty map.
        let probe_len = usize::try_from(fork.logical_size.min(u64::from(MIN_BTREE_NODE_SIZE)))
            .unwrap_or(MIN_BTREE_NODE_SIZE as usize);
        let probe = self.read_fork_with_map(fork, HFS_EXTENTS_FILE_ID, 0, 0, probe_len, &empty)?;
        if probe.get(8).copied() != Some(1) {
            return Err(corrupt("extents overflow B-tree header node is invalid"));
        }
        let node_size = u32::from(be_u16(&probe[32..34]));
        if !(MIN_BTREE_NODE_SIZE..=MAX_BTREE_NODE_SIZE).contains(&node_size)
            || !node_size.is_power_of_two()
        {
            return Err(corrupt(format!(
                "extents overflow B-tree has invalid node size {node_size}"
            )));
        }
        let total_nodes = be_u32(&probe[36..40]);
        if total_nodes == 0 || total_nodes > MAX_BTREE_NODES {
            return Err(corrupt(format!(
                "extents overflow B-tree node count {total_nodes} out of range"
            )));
        }
        let node0 = self.read_fork_with_map(
            fork,
            HFS_EXTENTS_FILE_ID,
            0,
            0,
            usize::try_from(node_size).unwrap_or(MAX_BTREE_NODE_SIZE as usize),
            &empty,
        )?;
        let info = BTreeInfo {
            node_size,
            first_leaf: be_u32(&node0[24..28]),
            leaf_records: be_u32(&node0[20..24]),
            total_nodes,
        };
        self.read_btree_leaf_records(
            fork,
            HFS_EXTENTS_FILE_ID,
            &info,
            MAX_EXTENTS_RECORDS,
            |record| parse_extent_record(record, &mut map),
        )?;
        Ok(map)
    }

    fn load_catalog(&self) -> Result<Catalog> {
        let mut catalog = Catalog::default();
        let fork = &self.catalog_file;
        self.read_btree_leaf_records(
            fork,
            HFS_CATALOG_FILE_ID,
            &self.catalog_tree,
            MAX_CATALOG_RECORDS,
            |record| {
                if let Some(record) = parse_catalog_record(record)? {
                    let parent = record.parent;
                    let cnid = record.cnid;
                    let name = record.name.clone();
                    if let Some(existing) = catalog.by_cnid.get(&cnid) {
                        if existing.is_folder != record.is_folder {
                            return Err(corrupt(format!(
                                "conflicting catalog records for CNID {cnid}"
                            )));
                        }
                    }
                    catalog.by_cnid.insert(cnid, record);
                    catalog
                        .children
                        .entry(parent)
                        .or_default()
                        .insert(name, cnid);
                }
                Ok(())
            },
        )?;
        Ok(catalog)
    }

    fn ls(
        &self,
        root_cnid: u32,
        hide_root_metadata: bool,
        parts: &[String],
    ) -> Result<Vec<TimeMachineEntry>> {
        if parts.is_empty() {
            return self.list_children(root_cnid, "", hide_root_metadata);
        }
        let (parent, name) = self.resolve_path(root_cnid, parts)?;
        let child = self
            .catalog
            .child(parent, &name, self.case_sensitive)
            .ok_or_else(|| VaultError::PathNotFound(parts.join("/")))?;
        let rel = parts.join("/");
        let (node, dir_target) = self.node_for(&name, &rel, child)?;
        if node.entry.kind == "Dir" {
            let target = dir_target.unwrap_or(child);
            self.list_children(target, &rel, false)
        } else {
            Ok(vec![node.into_entry()])
        }
    }

    fn list_children(
        &self,
        dir_cnid: u32,
        prefix: &str,
        hide_root_metadata: bool,
    ) -> Result<Vec<TimeMachineEntry>> {
        let mut entries = Vec::new();
        for (name, cnid) in self.catalog.children_of(dir_cnid) {
            if is_private_hfs_name(&name) {
                continue;
            }
            if hide_root_metadata && is_snapshot_root_metadata(&name) {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let (node, _) = self.node_for(&name, &rel, cnid)?;
            entries.push(node.into_entry());
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(entries)
    }

    fn walk(&self, root_cnid: u32, hide_root_metadata: bool) -> Result<Vec<InternalNode>> {
        let mut entries = Vec::new();
        let mut stack = Vec::new();
        let mut visited = 0usize;
        self.walk_dir(
            root_cnid,
            "",
            0,
            hide_root_metadata,
            &mut stack,
            &mut visited,
            &mut entries,
        )?;
        entries.sort_by(|left, right| left.entry.path.cmp(&right.entry.path));
        Ok(entries)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_dir(
        &self,
        dir_cnid: u32,
        prefix: &str,
        depth: usize,
        hide_root_metadata: bool,
        stack: &mut Vec<u32>,
        visited: &mut usize,
        entries: &mut Vec<InternalNode>,
    ) -> Result<()> {
        if depth > MAX_SNAPSHOT_DEPTH {
            return Err(corrupt(format!(
                "HFS+ directory nesting exceeds {MAX_SNAPSHOT_DEPTH} levels at `{prefix}`"
            )));
        }
        if stack.contains(&dir_cnid) {
            return Err(corrupt(format!(
                "HFS+ directory hard link cycle detected at `{prefix}`"
            )));
        }
        stack.push(dir_cnid);
        for (name, cnid) in self.catalog.children_of(dir_cnid) {
            if is_private_hfs_name(&name) {
                continue;
            }
            if depth == 0 && hide_root_metadata && is_snapshot_root_metadata(&name) {
                continue;
            }
            *visited += 1;
            if *visited > MAX_WALK_NODES {
                return Err(corrupt(format!(
                    "snapshot tree exceeds {MAX_WALK_NODES} entries"
                )));
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let (node, dir_target) = self.node_for(&name, &rel, cnid)?;
            let is_dir = node.entry.kind == "Dir";
            entries.push(node);
            if is_dir {
                let target = dir_target.unwrap_or(cnid);
                self.walk_dir(target, &rel, depth + 1, false, stack, visited, entries)?;
            }
        }
        stack.pop();
        Ok(())
    }

    fn node_for(&self, name: &str, rel: &str, cnid: u32) -> Result<(InternalNode, Option<u32>)> {
        let record = self.catalog.record(cnid)?;
        if record.is_folder || is_dir_hardlink(record) {
            let target = self.resolve_dir_cnid(cnid)?;
            let effective = self.catalog.record(target)?;
            if !effective.is_folder {
                return Err(corrupt(format!(
                    "directory hard link `{rel}` does not resolve to a folder"
                )));
            }
            let mode = hfs_mode(effective, true);
            let mtime_secs = hfs_time_to_unix(effective.mod_time);
            let entry = TimeMachineEntry {
                path: rel.to_string(),
                name: name.to_string(),
                kind: "Dir".to_string(),
                size: 0,
                mode,
                uid: effective.uid,
                gid: effective.gid,
                mtime: mtime_secs.map(|secs| {
                    crate::civil_time::iso8601_utc(
                        u64::try_from(secs).unwrap_or(0).saturating_mul(1000),
                    )
                }),
                link_target: None,
            };
            return Ok((
                InternalNode {
                    entry,
                    mtime_secs,
                    hardlink_key: None,
                },
                Some(target),
            ));
        }
        let (effective, hardlink) = self.resolve_file_record(cnid)?;
        let type_bits = effective.mode & MODE_TYPE_MASK;
        let kind = if type_bits == MODE_SYMLINK {
            "Symlink"
        } else if type_bits == 0 || type_bits == MODE_REGULAR {
            "File"
        } else {
            "Other"
        };
        let link_target = if kind == "Symlink" {
            Some(self.read_symlink_target(&effective)?)
        } else {
            None
        };
        let size = if kind == "File" {
            effective.data_fork.logical_size
        } else {
            0
        };
        let mtime_secs = hfs_time_to_unix(effective.mod_time);
        let entry = TimeMachineEntry {
            path: rel.to_string(),
            name: name.to_string(),
            kind: kind.to_string(),
            size,
            mode: hfs_mode(&effective, false),
            uid: effective.uid,
            gid: effective.gid,
            mtime: mtime_secs.map(|secs| {
                crate::civil_time::iso8601_utc(
                    u64::try_from(secs).unwrap_or(0).saturating_mul(1000),
                )
            }),
            link_target,
        };
        Ok((
            InternalNode {
                entry,
                mtime_secs,
                hardlink_key: if hardlink {
                    Some(u64::from(effective.cnid))
                } else {
                    None
                },
            },
            None,
        ))
    }

    fn read_symlink_target(&self, record: &CatRecord) -> Result<String> {
        let size = record.data_fork.logical_size;
        if size > MAX_SYMLINK_BYTES {
            return Err(corrupt(format!(
                "symlink `{}` target is {size} bytes (limit {MAX_SYMLINK_BYTES})",
                record.name
            )));
        }
        let bytes = self.read_fork(
            &record.data_fork,
            record.cnid,
            0,
            0,
            usize::try_from(size).unwrap_or(0),
        )?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn resolve_path(&self, root_cnid: u32, parts: &[String]) -> Result<(u32, String)> {
        let mut current = root_cnid;
        for component in &parts[..parts.len() - 1] {
            let child = self
                .catalog
                .child(current, component, self.case_sensitive)
                .ok_or_else(|| VaultError::PathNotFound(parts.join("/")))?;
            let record = self.catalog.record(child)?;
            if !record.is_folder && !is_dir_hardlink(record) {
                return Err(VaultError::PathNotFound(parts.join("/")));
            }
            current = self.resolve_dir_cnid(child)?;
        }
        let name = parts.last().cloned().unwrap_or_default();
        Ok((current, name))
    }

    fn read_file(&self, root_cnid: u32, parts: &[String], path: &str) -> Result<Vec<u8>> {
        let record = self.resolve_regular_file(root_cnid, parts, path)?;
        let size = record.data_fork.logical_size;
        if size > MAX_FILE_BYTES {
            return Err(invalid(format!(
                "file `{path}` is {size} bytes, above the attached-read limit of {MAX_FILE_BYTES} bytes"
            )));
        }
        self.read_fork(
            &record.data_fork,
            record.cnid,
            0,
            0,
            usize::try_from(size).unwrap_or(0),
        )
    }

    fn write_file(
        &self,
        root_cnid: u32,
        parts: &[String],
        path: &str,
        writer: &mut dyn Write,
    ) -> Result<u64> {
        let record = self.resolve_regular_file(root_cnid, parts, path)?;
        let size = record.data_fork.logical_size;
        let chunk = 8usize * 1024 * 1024;
        let mut offset = 0u64;
        while offset < size {
            let remaining = size - offset;
            let len = usize::try_from(remaining.min(chunk as u64)).unwrap_or(chunk);
            let bytes = self.read_fork(&record.data_fork, record.cnid, 0, offset, len)?;
            writer
                .write_all(&bytes)
                .map_err(|error| corrupt(format!("cannot write restored `{path}`: {error}")))?;
            offset = offset.saturating_add(len as u64);
        }
        Ok(size)
    }

    fn read_prefix(
        &self,
        root_cnid: u32,
        parts: &[String],
        path: &str,
        max: u64,
    ) -> Result<(Vec<u8>, bool)> {
        let record = self.resolve_regular_file(root_cnid, parts, path)?;
        let size = record.data_fork.logical_size;
        let want = size.min(max);
        let bytes = self.read_fork(
            &record.data_fork,
            record.cnid,
            0,
            0,
            usize::try_from(want).unwrap_or(0),
        )?;
        Ok((bytes, size > max))
    }

    fn resolve_regular_file(
        &self,
        root_cnid: u32,
        parts: &[String],
        path: &str,
    ) -> Result<CatRecord> {
        let (parent, name) = self.resolve_path(root_cnid, parts)?;
        let child = self
            .catalog
            .child(parent, &name, self.case_sensitive)
            .ok_or_else(|| VaultError::PathNotFound(path.to_string()))?;
        let record = self.catalog.record(child)?;
        if record.is_folder || is_dir_hardlink(record) {
            return Err(VaultError::NotARegularFile(path.to_string()));
        }
        let (effective, _) = self.resolve_file_record(child)?;
        let type_bits = effective.mode & MODE_TYPE_MASK;
        if type_bits == MODE_SYMLINK || (type_bits != 0 && type_bits != MODE_REGULAR) {
            return Err(VaultError::NotARegularFile(path.to_string()));
        }
        Ok(effective)
    }

    fn resolve_dir_cnid(&self, cnid: u32) -> Result<u32> {
        let mut current = cnid;
        let mut seen = BTreeSet::new();
        for _ in 0..=MAX_HARDLINK_DEPTH {
            if !seen.insert(current) {
                return Err(corrupt(format!(
                    "HFS+ directory hard link cycle at CNID {current}"
                )));
            }
            let record = self.catalog.record(current)?;
            if !record.is_folder && !is_dir_hardlink(record) {
                return Err(corrupt(format!(
                    "directory hard link points at a non-folder CNID {current}"
                )));
            }
            if !is_dir_hardlink(record) {
                return Ok(current);
            }
            let target = self.lookup_dir_hardlink_target(record);
            match target {
                Some(target) => {
                    let target_record = self.catalog.record(target)?;
                    if !target_record.is_folder {
                        return Err(corrupt(format!(
                            "directory hard link `{}` resolves to non-folder CNID {target}",
                            record.name
                        )));
                    }
                    current = target;
                }
                None if is_strict_dir_hardlink(record) => {
                    return Err(corrupt(format!(
                        "directory hard link `{}` (inode {}) has no target",
                        record.name, record.special
                    )));
                }
                None => return Ok(current),
            }
        }
        Err(corrupt("HFS+ directory hard link chain is too deep"))
    }

    fn lookup_dir_hardlink_target(&self, record: &CatRecord) -> Option<u32> {
        let private = self.catalog.private_dir_dir?;
        let mut names = Vec::new();
        if record.special != 0 {
            names.push(format!("dir_{}", record.special));
        }
        names.push(format!("dir_{}", record.cnid));
        names
            .into_iter()
            .find_map(|name| self.catalog.child(private, &name, false))
    }

    fn resolve_file_record(&self, cnid: u32) -> Result<(CatRecord, bool)> {
        let mut current = cnid;
        let mut seen = BTreeSet::new();
        let mut hardlink = false;
        for _ in 0..=MAX_HARDLINK_DEPTH {
            if !seen.insert(current) {
                return Err(corrupt(format!(
                    "HFS+ file hard link cycle at CNID {current}"
                )));
            }
            let record = self.catalog.record(current)?;
            if record.is_folder || !is_file_hardlink(record) {
                return Ok((record.clone(), hardlink));
            }
            match self.lookup_file_hardlink_target(record) {
                Some(target) => {
                    current = target;
                    hardlink = true;
                }
                None if is_strict_file_hardlink(record) => {
                    return Err(corrupt(format!(
                        "file hard link `{}` (inode {}) has no target",
                        record.name, record.special
                    )));
                }
                None => return Ok((record.clone(), false)),
            }
        }
        Err(corrupt("HFS+ file hard link chain is too deep"))
    }

    fn lookup_file_hardlink_target(&self, record: &CatRecord) -> Option<u32> {
        let mut names = Vec::new();
        if record.special != 0 {
            names.push(format!("iNode{}", record.special));
        }
        names.push(format!("iNode{}", record.cnid));
        self.catalog.private_file_dirs.iter().find_map(|dir| {
            names
                .iter()
                .find_map(|name| self.catalog.child(*dir, name, false))
        })
    }

    fn discover_snapshots(&self, layout: &str) -> Result<Vec<SnapshotRecord>> {
        let mut records = Vec::new();
        let root_children = self.catalog.children_of(HFS_ROOT_FOLDER_ID);
        let Some((db_name, db_cnid)) = root_children.into_iter().find(|(name, _)| {
            name.eq_ignore_ascii_case("Backups.backupdb")
                || name.eq_ignore_ascii_case("Backup.backupdb")
        }) else {
            return Err(corrupt(
                "HFS+ Time Machine image has no Backups.backupdb folder",
            ));
        };
        let db_cnid = self.resolve_dir_cnid(db_cnid)?;
        for (host_name, host_cnid) in self.catalog.children_of(db_cnid) {
            if host_name.starts_with('.') || host_name == "Latest" {
                continue;
            }
            let host_record = self.catalog.record(host_cnid)?;
            if !host_record.is_folder {
                continue;
            }
            let host_cnid = self.resolve_dir_cnid(host_cnid)?;
            let host_meta = self.read_snapshot_metadata_file(host_cnid, "BackupHostInfo.plist");
            if let Some(parsed_host) = parse_snapshot_name(&host_name) {
                // A snapshot placed directly under the backup database.
                records.push(self.build_image_snapshot(
                    &db_name,
                    &host_name,
                    &host_name,
                    host_cnid,
                    layout,
                    Some(&parsed_host),
                    &BTreeMap::new(),
                )?);
                continue;
            }
            for (snap_name, snap_cnid) in self.catalog.children_of(host_cnid) {
                if snap_name.starts_with('.') || snap_name == "Latest" {
                    continue;
                }
                let snap_record = self.catalog.record(snap_cnid)?;
                if !snap_record.is_folder {
                    continue;
                }
                let Some(parsed) = parse_snapshot_name(&snap_name) else {
                    continue;
                };
                let snap_cnid = self.resolve_dir_cnid(snap_cnid)?;
                let rel_path = format!("{db_name}/{host_name}/{snap_name}");
                records.push(self.build_image_snapshot(
                    &host_name,
                    &rel_path,
                    &snap_name,
                    snap_cnid,
                    layout,
                    Some(&parsed),
                    &host_meta,
                )?);
            }
        }
        Ok(records)
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    fn build_image_snapshot(
        &self,
        host_dir_name: &str,
        rel_path: &str,
        snap_name: &str,
        snap_cnid: u32,
        layout: &str,
        parsed: Option<&SnapshotName>,
        host_meta: &BTreeMap<String, String>,
    ) -> Result<SnapshotRecord> {
        let mut metadata = host_meta.clone();
        merge_metadata(
            &mut metadata,
            self.read_snapshot_metadata_file(snap_cnid, "BackupHostInfo.plist"),
        );
        merge_metadata(
            &mut metadata,
            self.read_snapshot_metadata_file(snap_cnid, "Info.plist"),
        );
        let directory_xml = self
            .catalog
            .child(snap_cnid, "Directory.xml", self.case_sensitive)
            .is_some();
        if directory_xml {
            if let Ok(bytes) = self.read_snapshot_file(snap_cnid, "Directory.xml") {
                if let Ok(value) = plist::parse_bytes(&bytes) {
                    if let Some(dict) = value.as_dict() {
                        for (key, value) in dict {
                            if let Some(text) = scalar_string(value) {
                                metadata.insert(format!("directory_xml.{key}"), text);
                            }
                        }
                    }
                }
            }
        }
        let hostname = metadata_field(&metadata, &["BackupHostName", "HostName", "Hostname"])
            .unwrap_or_else(|| host_dir_name.to_string());
        let host_uuid = metadata_field(&metadata, &["BackupHostUUID", "HostUUID"]);
        let os_version = metadata_field(
            &metadata,
            &["BackupHostOSVersion", "OSVersion", "SystemVersion"],
        );
        let time = parsed
            .map(|parsed| timestamp_to_rfc3339(&parsed.base))
            .or_else(|| metadata_field(&metadata, &["BackupSnapshotDate", "BackupDate", "Date"]))
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());
        let data_cnid = self
            .catalog
            .child(snap_cnid, "Data", self.case_sensitive)
            .filter(|cnid| {
                self.catalog
                    .record(*cnid)
                    .is_ok_and(|record| record.is_folder)
            });
        let (root_cnid, hide_root_metadata) = match data_cnid {
            Some(data_cnid) => (self.resolve_dir_cnid(data_cnid)?, false),
            None => (snap_cnid, true),
        };
        let id = snapshot_id(layout, &hostname, rel_path);
        Ok(SnapshotRecord {
            snapshot: TimeMachineSnapshot {
                id,
                name: snap_name.to_string(),
                hostname,
                time,
                path: rel_path.to_string(),
                layout: layout.to_string(),
                in_progress: parsed.is_some_and(|parsed| parsed.in_progress),
                host_uuid,
                os_version,
                directory_xml,
                metadata,
            },
            source: SnapshotSource::Hfs {
                root_cnid,
                hide_root_metadata,
            },
        })
    }

    fn read_snapshot_metadata_file(&self, dir_cnid: u32, name: &str) -> BTreeMap<String, String> {
        let Some(cnid) = self.catalog.child(dir_cnid, name, self.case_sensitive) else {
            return BTreeMap::new();
        };
        let Ok(bytes) = self.read_catalog_file(cnid, MAX_METADATA_BYTES) else {
            return BTreeMap::new();
        };
        plist_metadata(&bytes).unwrap_or_default()
    }

    fn read_snapshot_file(&self, dir_cnid: u32, name: &str) -> Result<Vec<u8>> {
        let cnid = self
            .catalog
            .child(dir_cnid, name, self.case_sensitive)
            .ok_or_else(|| VaultError::PathNotFound(name.to_string()))?;
        self.read_catalog_file(cnid, MAX_FILE_BYTES)
    }

    fn read_catalog_file(&self, cnid: u32, cap: u64) -> Result<Vec<u8>> {
        let record = self.catalog.record(cnid)?;
        if record.is_folder || is_dir_hardlink(record) {
            return Err(VaultError::NotARegularFile(record.name.clone()));
        }
        let (effective, _) = self.resolve_file_record(cnid)?;
        let size = effective.data_fork.logical_size;
        if size > cap {
            return Err(invalid(format!(
                "file `{}` is {size} bytes, above the {cap}-byte limit",
                effective.name
            )));
        }
        self.read_fork(
            &effective.data_fork,
            effective.cnid,
            0,
            0,
            usize::try_from(size).unwrap_or(0),
        )
    }
}

fn is_strict_dir_hardlink(record: &CatRecord) -> bool {
    // Time Machine directory hard links are stored as *file* records
    // with Finder type/creator `fdrp`/`MACS` and the directory inode in
    // `permissions.special` (guarded >= 127 to exclude Finder aliases).
    !record.is_folder
        && record.file_type == HFS_DIR_HARDLINK_TYPE
        && record.file_creator == HFS_DIR_HARDLINK_CREATOR
        && record.special >= 127
}

fn is_dir_hardlink(record: &CatRecord) -> bool {
    is_strict_dir_hardlink(record)
        || (record.is_folder && (record.flags & HFS_LINK_CHAIN_MASK) != 0 && record.special != 0)
}

fn is_strict_file_hardlink(record: &CatRecord) -> bool {
    !record.is_folder
        && !is_strict_dir_hardlink(record)
        && record.file_type == HFS_FILE_HARDLINK_TYPE
        && record.file_creator == HFS_FILE_HARDLINK_CREATOR
}

fn is_file_hardlink(record: &CatRecord) -> bool {
    if record.is_folder || is_strict_dir_hardlink(record) {
        return false;
    }
    is_strict_file_hardlink(record)
        || ((record.flags & HFS_LINK_CHAIN_MASK) != 0
            && record.special != 0
            && record.data_fork.logical_size == 0)
}

fn hfs_mode(record: &CatRecord, is_dir: bool) -> u32 {
    let permission = u32::from(record.mode & 0o7777);
    if record.mode == 0 {
        if is_dir {
            0o755
        } else {
            0o644
        }
    } else {
        permission
    }
}

fn hfs_time_to_unix(hfs_time: u32) -> Option<i64> {
    if hfs_time == 0 {
        return None;
    }
    let unix = i64::from(hfs_time) - HFS_EPOCH_UNIX_DELTA;
    if unix < 0 {
        None
    } else {
        Some(unix)
    }
}

fn btree_node_records(node: &[u8], node_size: usize) -> Result<Vec<&[u8]>> {
    if node.len() < 14 {
        return Err(corrupt("B-tree node is shorter than its descriptor"));
    }
    let num_records = usize::from(be_u16(&node[10..12]));
    let table_bytes = (num_records + 1)
        .checked_mul(2)
        .ok_or_else(|| corrupt("B-tree record offset table overflow"))?;
    if 14 + table_bytes > node_size {
        return Err(corrupt(format!(
            "B-tree node declares {num_records} records, larger than node size {node_size}"
        )));
    }
    let mut offsets = Vec::with_capacity(num_records + 1);
    for index in 0..=num_records {
        let position = node_size - 2 * (index + 1);
        if position + 2 > node.len() {
            return Err(corrupt("B-tree record offset table is truncated"));
        }
        offsets.push(usize::from(be_u16(&node[position..position + 2])));
    }
    let free_start = node_size - table_bytes;
    let mut records = Vec::with_capacity(num_records);
    for index in 0..num_records {
        let start = offsets[index];
        let end = offsets[index + 1];
        if start < 14 || end > free_start || start > end {
            return Err(corrupt(format!(
                "B-tree record {index} has invalid bounds {start}..{end} (node size {node_size})"
            )));
        }
        records.push(&node[start..end]);
    }
    Ok(records)
}

#[allow(clippy::too_many_lines)]
fn parse_catalog_record(record: &[u8]) -> Result<Option<CatRecord>> {
    if record.len() < 2 {
        return Err(corrupt("truncated catalog record"));
    }
    let key_len = usize::from(be_u16(&record[0..2]));
    if key_len < 6 || 2 + key_len > record.len() {
        return Err(corrupt("catalog record key length out of range"));
    }
    let key = &record[2..2 + key_len];
    let data = &record[2 + key_len..];
    let parent = be_u32(&key[0..4]);
    let name_len = usize::from(be_u16(&key[4..6]));
    if name_len > 255 || 6 + name_len * 2 > key.len() {
        return Err(corrupt("catalog record key name length out of range"));
    }
    if data.len() < 2 {
        return Err(corrupt("truncated catalog record data"));
    }
    let record_type = be_u16(&data[0..2]);
    if matches!(record_type, 0x0003 | 0x0004) {
        // Thread records carry an empty node name; nothing to index.
        return Ok(None);
    }
    if name_len == 0 {
        return Err(corrupt("catalog record has an empty name"));
    }
    let mut units = Vec::with_capacity(name_len);
    for pair in key[6..6 + name_len * 2].as_chunks::<2>().0 {
        units.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    let name = String::from_utf16_lossy(&units);
    if !is_private_hfs_name(&name) {
        validate_catalog_name(&name)?;
    }
    match record_type {
        0x0001 => {
            if data.len() < 88 {
                return Err(corrupt("truncated HFS+ folder record"));
            }
            Ok(Some(CatRecord {
                is_folder: true,
                name,
                parent,
                cnid: be_u32(&data[8..12]),
                flags: be_u16(&data[2..4]),
                mode: be_u16(&data[42..44]),
                uid: be_u32(&data[32..36]),
                gid: be_u32(&data[36..40]),
                mod_time: be_u32(&data[16..20]),
                special: be_u32(&data[44..48]),
                data_fork: ForkData {
                    logical_size: 0,
                    total_blocks: 0,
                    extents: Vec::new(),
                },
                file_type: [data[64], data[65], data[66], data[67]],
                file_creator: [data[68], data[69], data[70], data[71]],
            }))
        }
        0x0002 => {
            if data.len() < 248 {
                return Err(corrupt("truncated HFS+ file record"));
            }
            let data_fork = ForkData::parse(&data[88..168])?;
            // Files store Finder type/creator in `userInfo` (48..56);
            // `finderInfo` (64..72) may carry a copy. Prefer whichever
            // holds a known hard-link or directory-alias signature.
            let user_info = [data[48], data[49], data[50], data[51]];
            let user_creator = [data[52], data[53], data[54], data[55]];
            let finder_info = [data[64], data[65], data[66], data[67]];
            let finder_creator = [data[68], data[69], data[70], data[71]];
            let known = |kind: [u8; 4], creator: [u8; 4]| {
                (kind == HFS_FILE_HARDLINK_TYPE && creator == HFS_FILE_HARDLINK_CREATOR)
                    || (kind == HFS_DIR_HARDLINK_TYPE && creator == HFS_DIR_HARDLINK_CREATOR)
            };
            let (file_type, file_creator) = if known(user_info, user_creator) {
                (user_info, user_creator)
            } else if known(finder_info, finder_creator) {
                (finder_info, finder_creator)
            } else if user_info != [0; 4] || user_creator != [0; 4] {
                (user_info, user_creator)
            } else {
                (finder_info, finder_creator)
            };
            Ok(Some(CatRecord {
                is_folder: false,
                name,
                parent,
                cnid: be_u32(&data[8..12]),
                flags: be_u16(&data[2..4]),
                mode: be_u16(&data[42..44]),
                uid: be_u32(&data[32..36]),
                gid: be_u32(&data[36..40]),
                mod_time: be_u32(&data[16..20]),
                special: be_u32(&data[44..48]),
                data_fork,
                file_type,
                file_creator,
            }))
        }
        other => Err(corrupt(format!(
            "unknown HFS+ catalog record type 0x{other:04x}"
        ))),
    }
}

fn validate_catalog_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(corrupt(format!("unsafe HFS+ catalog name `{name}`")));
    }
    Ok(())
}

fn parse_extent_record(
    record: &[u8],
    map: &mut BTreeMap<(u8, u32, u32), Vec<Extent>>,
) -> Result<()> {
    if record.len() < 2 {
        return Err(corrupt("truncated extents overflow record"));
    }
    let key_len = usize::from(be_u16(&record[0..2]));
    if key_len != 10 || 2 + key_len + 64 > record.len() {
        return Err(corrupt(format!(
            "extents overflow record key length {key_len} out of range"
        )));
    }
    let key = &record[2..2 + key_len];
    let fork_type = key[0];
    let file_id = be_u32(&key[2..6]);
    let start_block = be_u32(&key[6..10]);
    let data = &record[2 + key_len..];
    let mut extents = Vec::new();
    for index in 0..8 {
        let base = index * 8;
        let extent = Extent {
            start: be_u32(&data[base..base + 4]),
            count: be_u32(&data[base + 4..base + 8]),
        };
        if extent.count != 0 {
            extents.push(extent);
        }
    }
    if !extents.is_empty() {
        map.insert((fork_type, file_id, start_block), extents);
    }
    Ok(())
}

fn is_hfs_volume_header(bytes: &[u8]) -> bool {
    if bytes.len() < 512 {
        return false;
    }
    let signature = be_u16(&bytes[0..2]);
    let version = be_u16(&bytes[2..4]);
    (signature == 0x482B && version == 4) || (signature == 0x4858 && version == 5)
}

fn hfs_header_at(image: &SparseBundle, base: u64) -> Result<Option<Vec<u8>>> {
    let Some(header_offset) = base.checked_add(1024) else {
        return Ok(None);
    };
    let Some(end) = header_offset.checked_add(512) else {
        return Ok(None);
    };
    if end > image.virtual_size {
        return Ok(None);
    }
    let header = image.read_at(header_offset, 512)?;
    if is_hfs_volume_header(&header) {
        Ok(Some(header))
    } else {
        Ok(None)
    }
}

fn image_has_apfs_magic(image: &SparseBundle, offset: u64) -> Result<bool> {
    let Some(end) = offset.checked_add(4) else {
        return Ok(false);
    };
    if end > image.virtual_size {
        return Ok(false);
    }
    Ok(image.read_at(offset, 4)?.starts_with(b"NXSB"))
}

/// Locate the HFS+ volume header: either at offset 0 (unpartitioned
/// sparsebundle) or inside a GPT partition. Returns the volume base
/// offset and its 512-byte volume header.
#[allow(clippy::too_many_lines)]
fn locate_hfs_volume(image: &SparseBundle, bundle: &Path) -> Result<(u64, Vec<u8>)> {
    if let Some(header) = hfs_header_at(image, 0)? {
        return Ok((0, header));
    }
    let mut apfs = image_has_apfs_magic(image, 0)?;
    if image.virtual_size >= 512 + 92 {
        let gpt = image.read_at(512, 92)?;
        if gpt.starts_with(b"EFI PART") {
            let entry_lba =
                u64::from_le_bytes(gpt[72..80].try_into().map_err(|_| corrupt("GPT header"))?);
            let entry_count =
                u32::from_le_bytes(gpt[80..84].try_into().map_err(|_| corrupt("GPT header"))?);
            let entry_size =
                u32::from_le_bytes(gpt[84..88].try_into().map_err(|_| corrupt("GPT header"))?);
            if (128..=1024).contains(&entry_size) && (1..=128).contains(&entry_count) {
                let Some(table_offset) = entry_lba.checked_mul(512) else {
                    return Err(corrupt("GPT partition table offset overflow"));
                };
                for index in 0..u64::from(entry_count) {
                    let Some(entry_offset) =
                        table_offset.checked_add(index.saturating_mul(u64::from(entry_size)))
                    else {
                        break;
                    };
                    if entry_offset.saturating_add(128) > image.virtual_size {
                        break;
                    }
                    let entry = image.read_at(entry_offset, 128)?;
                    if entry[..16].iter().all(|byte| *byte == 0) {
                        continue;
                    }
                    let start_lba = u64::from_le_bytes(
                        entry[32..40]
                            .try_into()
                            .map_err(|_| corrupt("GPT partition entry"))?,
                    );
                    let Some(part_start) = start_lba.checked_mul(512) else {
                        continue;
                    };
                    if entry.starts_with(&APFS_PARTITION_TYPE_GUID)
                        || image_has_apfs_magic(image, part_start)?
                    {
                        apfs = true;
                        continue;
                    }
                    if let Some(header) = hfs_header_at(image, part_start)? {
                        return Ok((part_start, header));
                    }
                }
            }
        }
    }
    if apfs {
        return Err(invalid(format!(
            "`{}` is an APFS (NXSB) container; only HFS+-formatted Time Machine images are read directly. Mount the image (Finder or `hdiutil attach`) and attach the mounted Backups.backupdb directory instead",
            bundle.display()
        )));
    }
    Err(invalid(format!(
        "`{}` is not an HFS+ Time Machine image (no HFS+ volume found)",
        bundle.display()
    )))
}

fn be_u16(bytes: &[u8]) -> u16 {
    let mut value = 0u16;
    for byte in bytes.iter().take(2) {
        value = (value << 8) | u16::from(*byte);
    }
    value
}

fn be_u32(bytes: &[u8]) -> u32 {
    let mut value = 0u32;
    for byte in bytes.iter().take(4) {
        value = (value << 8) | u32::from(*byte);
    }
    value
}

fn be_u64(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for byte in bytes.iter().take(8) {
        value = (value << 8) | u64::from(*byte);
    }
    value
}

// ---------------------------------------------------------------------
// Shared filesystem/restore helpers
// ---------------------------------------------------------------------

fn prepare_output(out_path: &Path, overwrite: bool) -> Result<bool> {
    if out_path.symlink_metadata().is_ok() {
        if !overwrite {
            return Ok(false);
        }
        let metadata = std::fs::symlink_metadata(out_path)?;
        if metadata.is_dir() {
            return Err(corrupt(format!(
                "cannot replace directory {} with a file",
                out_path.display()
            )));
        }
        std::fs::remove_file(out_path)?;
    }
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    Ok(true)
}

fn set_file_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let unix_mode = mode & 0o7777;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(unix_mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

// `filetime`'s path-based helpers are deprecated in favour of
// `std::fs::set_times_nofollow`, which is unavailable on the MSRV toolchain.
#[allow(deprecated)]
fn apply_times(path: &Path, mtime_secs: Option<i64>, symlink: bool) {
    let Some(mtime_secs) = mtime_secs else {
        return;
    };
    let mtime = filetime::FileTime::from_unix_time(mtime_secs, 0);
    if symlink {
        #[cfg(unix)]
        {
            let _ = filetime::set_symlink_file_times(path, mtime, mtime);
        }
        #[cfg(not(unix))]
        {
            let _ = (path, mtime);
        }
        return;
    }
    let _ = filetime::set_file_times(path, mtime, mtime);
}

fn create_symlink(target: &str, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link)
            .or_else(|_| std::os::windows::fs::symlink_dir(target, link))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, link);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlinks are not supported on this platform",
        ))
    }
}

fn metadata_text(entry: &TimeMachineEntry, snapshot: &TimeMachineSnapshot, source: &str) -> String {
    let extension = Path::new(&entry.name)
        .extension()
        .map(|ext| ext.to_string_lossy().into_owned())
        .unwrap_or_default();
    let metadata = snapshot
        .metadata
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "{} {} {} {} {} {} {} {} {} {} {} {} {}",
        entry.name,
        entry.kind,
        extension,
        entry.mode,
        entry.uid,
        entry.gid,
        entry.size,
        entry.mtime.as_deref().unwrap_or(""),
        source,
        snapshot.name,
        snapshot.hostname,
        snapshot.time,
        metadata
    )
}

fn entry_matches_filters(entry: &TimeMachineEntry, query: &TimeMachineFindQuery) -> bool {
    if let Some(kind) = &query.kind {
        let wanted = match kind.as_str() {
            "file" => "File",
            "dir" => "Dir",
            other => other,
        };
        if entry.kind != wanted {
            return false;
        }
    }
    if let Some(path) = &query.path {
        if !path_matches(path, &entry.path) {
            return false;
        }
    }
    if let Some(extension) = &query.extension {
        let wanted = extension.trim_start_matches('.').to_lowercase();
        let actual = Path::new(&entry.name)
            .extension()
            .map(|ext| ext.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if actual != wanted {
            return false;
        }
    }
    if query.min_size.is_some_and(|min| entry.size < min) {
        return false;
    }
    if query.max_size.is_some_and(|max| entry.size > max) {
        return false;
    }
    if is_excluded(&entry.path, &query.exclude) {
        return false;
    }
    true
}

fn excerpt(haystack: &str, match_index: usize, match_len: usize) -> String {
    const WINDOW: usize = 48;
    let chars: Vec<char> = haystack.chars().collect();
    let char_index = haystack[..match_index.min(haystack.len())].chars().count();
    let match_chars = haystack
        .get(match_index..match_index.saturating_add(match_len))
        .map_or(match_len, |slice| slice.chars().count());
    let start = char_index.saturating_sub(WINDOW);
    let end = (char_index + match_chars + WINDOW).min(chars.len());
    chars[start..end].iter().collect()
}

fn prefix_len_budget(prefix: &[u8], max: u64) -> u64 {
    u64::try_from(prefix.len()).unwrap_or(u64::MAX).min(max)
}

fn has_glob(text: &str) -> bool {
    text.contains('*') || text.contains('?')
}

fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let text: Vec<char> = text.to_lowercase().chars().collect();
    let mut prev = vec![false; text.len() + 1];
    prev[0] = true;
    for token in &pattern {
        let mut cur = vec![false; text.len() + 1];
        if *token == '*' {
            cur[0] = prev[0];
        }
        for (index, candidate) in text.iter().enumerate() {
            cur[index + 1] = match token {
                '*' => prev[index + 1] || cur[index],
                '?' => prev[index],
                literal => prev[index] && literal == candidate,
            };
        }
        prev = cur;
    }
    prev[text.len()]
}

fn path_matches(pattern: &str, path: &str) -> bool {
    let trimmed = pattern.trim_matches('/');
    if has_glob(pattern) {
        return glob_match_ci(trimmed, path) || glob_match_ci(pattern, path);
    }
    if trimmed.is_empty() {
        return true;
    }
    let path_lower = path.to_lowercase();
    let pattern_lower = trimmed.to_lowercase();
    path_lower == pattern_lower
        || path_lower.starts_with(&format!("{pattern_lower}/"))
        || path_lower.starts_with(&format!("{pattern_lower}."))
}

fn is_excluded(path: &str, excludes: &[String]) -> bool {
    excludes
        .iter()
        .any(|pattern| path_matches(pattern, path) || glob_match_ci(pattern, path))
}

// ---------------------------------------------------------------------
// Fuzz/security wrappers
// ---------------------------------------------------------------------

/// Fuzz wrapper: parse arbitrary plist bytes (XML or binary) with the
/// production limits; returns the top-level dictionary key count.
///
/// # Errors
///
/// Returns the parse error an untrusted plist would produce.
pub fn parse_plist_for_fuzz(bytes: &[u8]) -> Result<usize> {
    let value = plist::parse_bytes(bytes).map_err(corrupt)?;
    Ok(value.as_dict().map_or(0, BTreeMap::len))
}

/// Fuzz wrapper: parse a Time Machine snapshot directory name.
///
/// # Errors
///
/// Returns an error when the bytes are not a valid UTF-8 timestamp name.
pub fn parse_snapshot_name_for_fuzz(bytes: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(bytes).map_err(|_| corrupt("snapshot name is not UTF-8"))?;
    if parse_snapshot_name(text).is_some() {
        Ok(())
    } else {
        Err(corrupt("not a Time Machine snapshot directory name"))
    }
}

/// Fuzz wrapper: parse an HFS+ volume header (512 bytes) with the
/// production validation.
///
/// # Errors
///
/// Returns the parse/validation error an untrusted header would
/// produce.
pub fn parse_hfs_volume_header_for_fuzz(bytes: &[u8]) -> Result<()> {
    if bytes.len() < 512 {
        return Err(corrupt("truncated HFS+ volume header"));
    }
    let signature = be_u16(&bytes[0..2]);
    let version = be_u16(&bytes[2..4]);
    if !((signature == 0x482B && version == 4) || (signature == 0x4858 && version == 5)) {
        return Err(corrupt("not an HFS+ volume header"));
    }
    let block_size = be_u32(&bytes[40..44]);
    let total_blocks = be_u32(&bytes[44..48]);
    if block_size < 512 || !block_size.is_power_of_two() || block_size > (4 << 20) {
        return Err(corrupt("invalid HFS+ block size"));
    }
    if total_blocks == 0 {
        return Err(corrupt("HFS+ volume has zero blocks"));
    }
    let catalog = ForkData::parse(&bytes[272..352])?;
    if catalog.logical_size == 0 || catalog.total_blocks == 0 {
        return Err(corrupt("HFS+ volume has an empty catalog file"));
    }
    let extents = ForkData::parse(&bytes[192..272])?;
    let _ = extents;
    Ok(())
}

/// Fuzz wrapper: parse one HFS+ B-tree node and return its record count.
///
/// # Errors
///
/// Returns the parse/validation error an untrusted node would produce.
pub fn parse_hfs_btree_node_for_fuzz(bytes: &[u8]) -> Result<usize> {
    if bytes.len() < MIN_BTREE_NODE_SIZE as usize || !bytes.len().is_power_of_two() {
        return Err(corrupt("B-tree node must be a power-of-two size >= 512"));
    }
    if bytes.len() > MAX_BTREE_NODE_SIZE as usize {
        return Err(corrupt("B-tree node exceeds the node-size limit"));
    }
    Ok(btree_node_records(bytes, bytes.len())?.len())
}

/// Fuzz wrapper: parse an HFS+ catalog record and return the decoded
/// name length (0 for thread records).
///
/// # Errors
///
/// Returns the parse/validation error an untrusted record would
/// produce.
pub fn parse_hfs_catalog_record_for_fuzz(bytes: &[u8]) -> Result<usize> {
    Ok(parse_catalog_record(bytes)?.map_or(0, |record| record.name.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_names_parse_timestamps_and_suffixes() {
        let parsed = parse_snapshot_name("2026-12-29-120000").expect("plain");
        assert_eq!(parsed.base, "2026-12-29-120000");
        assert!(!parsed.in_progress);
        assert_eq!(timestamp_to_rfc3339(&parsed.base), "2026-12-29T12:00:00Z");
        let parsed = parse_snapshot_name("2026-12-29-120000.inProgress").expect("in progress");
        assert!(parsed.in_progress);
        assert_eq!(parsed.base, "2026-12-29-120000");
        let parsed = parse_snapshot_name("2026-12-29-120000.backup").expect("backup");
        assert!(!parsed.in_progress);
        let parsed = parse_snapshot_name("2026-12-29-120000.backup.inprogress").expect("mixed");
        assert!(parsed.in_progress);
        assert!(parse_snapshot_name("Latest").is_none());
        assert!(parse_snapshot_name("2026-13-29-120000").is_none());
        assert!(parse_snapshot_name("2026-12-29-250000").is_none());
        assert!(parse_snapshot_name("not-a-snapshot").is_none());
    }

    #[test]
    fn selectors_strip_time_machine_prefixes() {
        assert_eq!(strip_selector_prefix("time-machine:abc"), "abc");
        assert_eq!(strip_selector_prefix("tm:abc"), "abc");
        assert_eq!(
            strip_selector_prefix("2026-12-29-120000"),
            "2026-12-29-120000"
        );
        assert!(is_hex_prefix("abcd"));
        assert!(!is_hex_prefix("abc"));
        assert!(!is_hex_prefix("zzzz"));
        assert!(is_date_prefix("2026-12-29"));
        assert!(!is_date_prefix("abc"));
    }

    #[test]
    fn catalog_names_reject_unsafe_components() {
        assert!(validate_catalog_name("notes.md").is_ok());
        for bad in ["", ".", "..", "a/b", "a\\b", "nul\0"] {
            assert!(validate_catalog_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn btree_node_record_offsets_are_validated() {
        // A minimal leaf node with one 4-byte record at offset 14.
        let mut node = vec![0u8; 512];
        node[8] = 0xFF; // kBTLeafNode
        node[10..12].copy_from_slice(&1u16.to_be_bytes());
        node[14..18].copy_from_slice(b"data");
        // recordOffset[0] = 14 at the last two bytes, recordOffset[1] = 18 before it.
        node[510..512].copy_from_slice(&14u16.to_be_bytes());
        node[508..510].copy_from_slice(&18u16.to_be_bytes());
        let records = btree_node_records(&node, 512).expect("valid");
        assert_eq!(records, vec![&b"data"[..]]);
        // Corrupt offset past free space.
        node[508..510].copy_from_slice(&9000u16.to_be_bytes());
        assert!(btree_node_records(&node, 512).is_err());
    }

    #[test]
    fn plist_metadata_reads_xml_and_binary() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>BackupHostName</key><string>Fixture Host</string>
<key>BackupHostUUID</key><string>11111111-2222-3333-4444-555555555555</string>
<key>BackupHostOSVersion</key><string>14.1</string>
</dict></plist>"#;
        let metadata = plist_metadata(xml).expect("xml plist");
        assert_eq!(
            metadata.get("BackupHostName").map(String::as_str),
            Some("Fixture Host")
        );
        assert_eq!(
            metadata.get("BackupHostOSVersion").map(String::as_str),
            Some("14.1")
        );
        let parsed = plist::parse("<plist><dict><key>A</key><string>b</string></dict></plist>")
            .expect("xml");
        assert_eq!(parsed.as_dict().map(BTreeMap::len), Some(1));
    }
}
