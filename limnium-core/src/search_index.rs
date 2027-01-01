//! Optional persistent incremental search index (#255).
//!
//! [`crate::search::search_vault`] and
//! [`crate::search::path_history`] stream every selected thin snapshot
//! manifest per query. This module adds an opt-in local index under
//! `<vault>/search-index/index.json` so repeated `limnium find` and
//! `limnium versions --history` queries can skip manifest parsing when
//! the index is fresh.
//!
//! ## What is stored
//!
//! The index is keyed by snapshot manifest root: each unique root owns
//! one path table (path string, kind, size, mode, mtime, uid/gid, and
//! the derived content identity used for version runs) and the index
//! keeps the catalog's `(seq, root, manifest)` references in ascending
//! sequence order. It stores **paths and metadata only** — no file
//! payloads, no content-search terms, no snippets, and no search query
//! results. Those fields are already present (unencrypted) in the thin
//! snapshot manifests, so the index never exposes more than the vault
//! already stores unencrypted. Encrypted vaults keep their manifests
//! unencrypted too, so the index is consistent with that layout and is
//! discarded (ignored) whenever it cannot be read or parsed.
//!
//! Content search (`SearchQuery::content`) always streams manifests and
//! payloads: the secret-exclusion and byte-budget rules are unchanged.
//!
//! ## Lifecycle
//!
//! * Created/rewritten by [`build_index`] (`limnium index build`).
//! * Updated incrementally on snapshot creation and prune whenever the
//!   index file already exists: new roots parse only their own manifest,
//!   existing roots are reused, and pruned snapshots (plus roots no
//!   longer referenced) are dropped.
//! * A missing, stale, unreadable, or incompatible index never breaks a
//!   query: the query streams manifests instead and reports a notice.
//! * [`clear_index`] (`limnium index clear`) or removing the directory
//!   by hand leaves the vault fully functional.
//!
//! Serialization is deterministic: fields are written in declaration
//! order, snapshot references in ascending sequence order, roots in a
//! [`BTreeMap`], and path tables in manifest path order.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::PathBuf;

use limnifs_core::inode::{ContentHandle, Inode, SliceRef};
use limnifs_core::query;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VaultError};
use crate::vault::{parse_manifest_at, NodeKind, Vault};

/// Directory under the vault that holds the persistent search index.
pub const SEARCH_INDEX_DIR: &str = "search-index";
/// File name of the persistent search index inside [`SEARCH_INDEX_DIR`].
pub const SEARCH_INDEX_FILE: &str = "index.json";
/// Index format kind marker (rejects unrelated JSON files).
pub const SEARCH_INDEX_KIND: &str = "limnium-search-index";
/// Current on-disk index format version.
pub const SEARCH_INDEX_VERSION: u32 = 1;

/// Canonical content identity of one inode, shared by streaming search
/// and the persistent index so version runs group identically.
///
/// Every variant is derived from the manifest metadata (and is also
/// present unencrypted in the manifest itself): never file payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContentIdentity {
    /// Small inline file: length plus the two content-fingerprint words.
    Inline { len: u64, hash_a: u64, hash_b: u64 },
    /// Slice-mapped file: SHA-256 over the canonical slice references.
    Slices { digest: String },
    /// Directory: BLAKE3 hash of the root Merkle B-tree node, hex.
    Directory { hash: String },
    /// Symlink target.
    Symlink { target: String },
    /// Device, pipe, socket, or unresolved shared inline handle.
    Opaque,
}

impl ContentIdentity {
    /// Stable content key string used to key the opt-in extracted-text
    /// (#212 OCR/PDF) and semantic-vector stores. `None` for identities
    /// that do not name file payload bytes (directories, symlinks,
    /// opaque handles).
    #[must_use]
    pub fn key(&self) -> Option<String> {
        match self {
            Self::Inline {
                len,
                hash_a,
                hash_b,
            } => Some(format!("inline:{len}:{hash_a:016x}:{hash_b:016x}")),
            Self::Slices { digest } => Some(format!("slices:{digest}")),
            Self::Directory { .. } | Self::Symlink { .. } | Self::Opaque => None,
        }
    }
}

/// State of the persistent index relative to the live vault catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchIndexState {
    /// Index is present, readable, compatible, and matches the catalog.
    Fresh,
    /// Index is readable but its snapshot references differ from the catalog.
    Stale,
    /// No index file exists.
    Missing,
    /// Index file cannot be read or parsed (or lacks a referenced path table).
    Unreadable,
    /// Index file carries an unsupported `kind` or format version.
    Incompatible,
}

/// How one search or history query was served (#255).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchIndexQueryState {
    /// The fresh persistent index served the query.
    Used,
    /// No index file exists; manifests were streamed.
    Missing,
    /// The index no longer matches the catalog; manifests were streamed.
    Stale,
    /// The index could not be read or parsed; manifests were streamed.
    Unreadable,
    /// The index format version is unsupported; manifests were streamed.
    Incompatible,
    /// Content search always streams payloads (the index stores paths/metadata only).
    ContentStreaming,
}

/// Result of deciding whether a query used the persistent index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchIndexUsage {
    pub state: SearchIndexQueryState,
    /// True when the query was served from the fresh index.
    pub used: bool,
    /// Human-readable fallback notice (stderr notice in the CLI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

impl SearchIndexUsage {
    pub(crate) fn used() -> Self {
        Self {
            state: SearchIndexQueryState::Used,
            used: true,
            notice: None,
        }
    }

    pub(crate) fn content_streaming() -> Self {
        Self {
            state: SearchIndexQueryState::ContentStreaming,
            used: false,
            notice: None,
        }
    }

    pub(crate) fn fallback(state: SearchIndexState, notice: String) -> Self {
        let state = match state {
            SearchIndexState::Fresh => SearchIndexQueryState::Used,
            SearchIndexState::Stale => SearchIndexQueryState::Stale,
            SearchIndexState::Missing => SearchIndexQueryState::Missing,
            SearchIndexState::Unreadable => SearchIndexQueryState::Unreadable,
            SearchIndexState::Incompatible => SearchIndexQueryState::Incompatible,
        };
        Self {
            state,
            used: false,
            notice: Some(notice),
        }
    }
}

/// Report returned by `limnium index status` and `limnium index build`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchIndexStatus {
    pub state: SearchIndexState,
    /// Absolute (or vault-relative as opened) index directory.
    pub index_dir: String,
    /// Format version read from the index file (`None` when absent/unreadable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// Format version this build understands.
    pub expected_version: u32,
    /// Snapshots in the live vault catalog.
    pub snapshots: usize,
    /// Snapshot references stored in the index.
    pub indexed_snapshots: usize,
    /// Unique manifest-root path tables stored in the index.
    pub roots: usize,
    /// Total path entries across all stored root tables.
    pub paths: usize,
    /// Size of the index file on disk in bytes.
    pub bytes: u64,
    /// Records in the opt-in extracted-text store (#212), if inspected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extracted_records: Option<usize>,
    /// Records in the opt-in semantic vector index (#212), if inspected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_records: Option<usize>,
    /// Model name of the semantic index, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_model: Option<String>,
    /// Notice for non-fresh states (why streaming fallback applies).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

/// Report returned by `limnium index clear`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchIndexClearReport {
    /// True when an existing index directory/file was removed.
    pub cleared: bool,
    pub index_dir: String,
    pub state: SearchIndexState,
}

/// One catalog snapshot reference recorded in the index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexSnapshotRef {
    pub seq: u64,
    /// Manifest root hex — keys the [`SearchIndexFile::roots`] table.
    pub root: String,
    /// Manifest file name under `snapshots/`.
    pub manifest: String,
}

/// One path table, shared by every snapshot with the same manifest root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexRoot {
    #[serde(default)]
    pub entries: Vec<IndexEntry>,
}

/// One indexed path with path/name/metadata fields only (#255).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    /// Snapshot-relative path with `/` separators (search display form).
    pub path: String,
    pub kind: NodeKind,
    pub size: u64,
    pub mode: u32,
    pub mtime_ns: u64,
    pub uid: u32,
    pub gid: u32,
    pub content: ContentIdentity,
}

/// Persistent search index document (`<vault>/search-index/index.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchIndexFile {
    pub kind: String,
    pub version: u32,
    /// Catalog snapshot references, ascending sequence order.
    #[serde(default)]
    pub snapshots: Vec<IndexSnapshotRef>,
    /// Path tables keyed by manifest root hex.
    #[serde(default)]
    pub roots: BTreeMap<String, IndexRoot>,
}

impl SearchIndexFile {
    /// Path table for a snapshot root, when present.
    #[must_use]
    pub fn root_entries(&self, root: &str) -> Option<&[IndexEntry]> {
        self.roots.get(root).map(|table| table.entries.as_slice())
    }
}

/// The persistent index directory for `vault`.
#[must_use]
pub fn index_dir(vault: &Vault) -> PathBuf {
    vault.dir().join(SEARCH_INDEX_DIR)
}

/// The persistent index file path for `vault`.
#[must_use]
pub fn index_file_path(vault: &Vault) -> PathBuf {
    index_dir(vault).join(SEARCH_INDEX_FILE)
}

/// Derived content identity for an inode (see [`ContentIdentity`]).
#[must_use]
pub(crate) fn content_identity_for(inode: &Inode) -> ContentIdentity {
    match &inode.content_handle {
        ContentHandle::InlineData(bytes) => {
            let (hash_a, hash_b) = fingerprint(bytes);
            ContentIdentity::Inline {
                len: bytes.len() as u64,
                hash_a,
                hash_b,
            }
        }
        ContentHandle::SliceMap(slices) => ContentIdentity::Slices {
            digest: slice_digest(slices),
        },
        ContentHandle::Directory(hash) => ContentIdentity::Directory {
            hash: crate::vault::hex(hash),
        },
        ContentHandle::Symlink(target) => ContentIdentity::Symlink {
            target: target.clone(),
        },
        ContentHandle::SharedInline(_) | ContentHandle::Device(_) | ContentHandle::Pipe(_) => {
            ContentIdentity::Opaque
        }
    }
}

fn fingerprint(bytes: &[u8]) -> (u64, u64) {
    let mut a: u64 = 0xcbf2_9ce4_8422_2325;
    let mut b: u64 = 0xcbf2_9ce4_8422_2325 ^ 0x9e37_79b9_7f4a_7c15;
    for (index, byte) in bytes.iter().enumerate() {
        let value = u64::from(*byte);
        a = (a ^ value).wrapping_mul(0x0000_0100_0000_01b3);
        b = (b ^ value ^ (index as u64).wrapping_mul(0x9e37_79b9))
            .wrapping_mul(0x0000_0100_0000_01b3);
    }
    (a, b)
}

fn slice_digest(slices: &[SliceRef]) -> String {
    let mut hasher = Sha256::new();
    hasher.update((slices.len() as u64).to_le_bytes());
    for slice in slices {
        hasher.update(slice.file_byte_start.to_le_bytes());
        hasher.update(slice.file_byte_end.to_le_bytes());
        hasher.update(slice.drop_id.as_bytes());
        hasher.update(slice.drop_byte_start.to_le_bytes());
        hasher.update(slice.drop_byte_len.to_le_bytes());
    }
    crate::vault::hex(&hasher.finalize())
}

fn entries_for_manifest(bytes: &[u8], vault_dir: &std::path::Path) -> Result<Vec<IndexEntry>> {
    let (blob, root_inode) = parse_manifest_at(bytes, vault_dir)?;
    let paths = query::path_map(&blob, root_inode)?;
    let mut entries = Vec::with_capacity(paths.len());
    for (path, item) in &paths {
        if path.as_os_str().is_empty() {
            continue;
        }
        let inode = blob.inode_by_number(item.inode_number).ok_or_else(|| {
            VaultError::Corrupt(format!(
                "inode {} missing from metadata (search index build)",
                item.inode_number
            ))
        })?;
        entries.push(IndexEntry {
            path: path.to_string_lossy().replace('\\', "/"),
            kind: if query::is_directory(item.mode) {
                NodeKind::Dir
            } else {
                NodeKind::File
            },
            size: item.size,
            mode: item.mode,
            mtime_ns: item.mtime_ns,
            uid: inode.uid,
            gid: inode.gid,
            content: content_identity_for(inode),
        });
    }
    Ok(entries)
}

fn catalog_refs(vault: &Vault) -> Vec<IndexSnapshotRef> {
    let mut refs: Vec<IndexSnapshotRef> = vault
        .snapshots()
        .iter()
        .map(|entry| IndexSnapshotRef {
            seq: entry.seq,
            root: entry.root.clone(),
            manifest: entry.manifest.clone(),
        })
        .collect();
    refs.sort_by(|a, b| (a.seq, a.manifest.as_str()).cmp(&(b.seq, b.manifest.as_str())));
    refs
}

fn notice_for(state: SearchIndexState, detail: &str) -> String {
    let label = match state {
        SearchIndexState::Fresh => "fresh",
        SearchIndexState::Stale => "stale",
        SearchIndexState::Missing => "missing",
        SearchIndexState::Unreadable => "unreadable",
        SearchIndexState::Incompatible => "incompatible format",
    };
    let action = if state == SearchIndexState::Missing {
        "create it"
    } else {
        "rebuild"
    };
    format!(
        "search index {label} ({detail}); streamed snapshot manifests \
         (run `limnium index build` to {action})"
    )
}

fn stale_detail(catalog: &[IndexSnapshotRef], indexed: &[IndexSnapshotRef]) -> String {
    let catalog_by_seq: BTreeMap<u64, &IndexSnapshotRef> =
        catalog.iter().map(|entry| (entry.seq, entry)).collect();
    let indexed_by_seq: BTreeMap<u64, &IndexSnapshotRef> =
        indexed.iter().map(|entry| (entry.seq, entry)).collect();
    let mut added: Vec<String> = Vec::new();
    for (seq, entry) in &catalog_by_seq {
        if indexed_by_seq.get(seq) != Some(entry) {
            added.push(format!("#{seq}"));
        }
    }
    let mut removed: Vec<String> = Vec::new();
    for seq in indexed_by_seq.keys() {
        if !catalog_by_seq.contains_key(seq) {
            removed.push(format!("#{seq}"));
        }
    }
    let mut parts = Vec::new();
    if !added.is_empty() {
        parts.push(format!("snapshot(s) {} not indexed", added.join(", ")));
    }
    if !removed.is_empty() {
        parts.push(format!(
            "snapshot(s) {} no longer in the catalog",
            removed.join(", ")
        ));
    }
    if parts.is_empty() {
        parts.push(format!(
            "catalog has {} snapshot(s), index has {}",
            catalog.len(),
            indexed.len()
        ));
    }
    parts.join("; ")
}

struct InspectOutcome {
    status: SearchIndexStatus,
    file: Option<SearchIndexFile>,
}

fn unreadable(mut status: SearchIndexStatus, detail: &str) -> InspectOutcome {
    status.state = SearchIndexState::Unreadable;
    status.notice = Some(notice_for(SearchIndexState::Unreadable, detail));
    InspectOutcome { status, file: None }
}

fn inspect(vault: &Vault) -> InspectOutcome {
    let dir = index_dir(vault);
    let path = dir.join(SEARCH_INDEX_FILE);
    let catalog = catalog_refs(vault);
    let mut status = SearchIndexStatus {
        state: SearchIndexState::Missing,
        index_dir: dir.to_string_lossy().to_string(),
        version: None,
        expected_version: SEARCH_INDEX_VERSION,
        snapshots: catalog.len(),
        indexed_snapshots: 0,
        roots: 0,
        paths: 0,
        bytes: 0,
        extracted_records: None,
        semantic_records: None,
        semantic_model: None,
        notice: None,
    };
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            status.notice = Some(notice_for(SearchIndexState::Missing, "no index file"));
            return InspectOutcome { status, file: None };
        }
        Err(error) => {
            return unreadable(status, &format!("cannot read index file: {error}"));
        }
    };
    status.bytes = bytes.len() as u64;
    let value: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(error) => return unreadable(status, &format!("invalid JSON: {error}")),
    };
    if value.get("kind").and_then(serde_json::Value::as_str) != Some(SEARCH_INDEX_KIND) {
        return unreadable(status, "not a limnium search index file");
    }
    let found_version = value.get("version").and_then(serde_json::Value::as_u64);
    status.version = found_version.and_then(|version| u32::try_from(version).ok());
    if found_version != Some(u64::from(SEARCH_INDEX_VERSION)) {
        status.state = SearchIndexState::Incompatible;
        status.notice = Some(notice_for(
            SearchIndexState::Incompatible,
            &format!(
                "format version {} (expected {SEARCH_INDEX_VERSION})",
                found_version.map_or_else(|| "unknown".to_string(), |v| v.to_string())
            ),
        ));
        return InspectOutcome { status, file: None };
    }
    let file: SearchIndexFile = match serde_json::from_value(value) {
        Ok(file) => file,
        Err(error) => return unreadable(status, &format!("malformed index: {error}")),
    };
    status.indexed_snapshots = file.snapshots.len();
    status.roots = file.roots.len();
    status.paths = file.roots.values().map(|root| root.entries.len()).sum();
    if file.snapshots != catalog {
        status.state = SearchIndexState::Stale;
        status.notice = Some(notice_for(
            SearchIndexState::Stale,
            &stale_detail(&catalog, &file.snapshots),
        ));
        return InspectOutcome {
            status,
            file: Some(file),
        };
    }
    if let Some(missing) = catalog
        .iter()
        .find(|entry| !file.roots.contains_key(&entry.root))
    {
        status.state = SearchIndexState::Unreadable;
        status.notice = Some(notice_for(
            SearchIndexState::Unreadable,
            &format!("missing path table for snapshot #{}", missing.seq),
        ));
        return InspectOutcome {
            status,
            file: Some(file),
        };
    }
    status.state = SearchIndexState::Fresh;
    status.notice = None;
    InspectOutcome {
        status,
        file: Some(file),
    }
}

/// Outcome of loading the index for a query.
pub(crate) enum SearchIndexLoad {
    Fresh(Box<SearchIndexFile>),
    Fallback {
        state: SearchIndexState,
        notice: String,
    },
}

/// Load the persistent index and check it is fresh against the catalog.
pub(crate) fn load_fresh_index(vault: &Vault) -> SearchIndexLoad {
    let outcome = inspect(vault);
    match outcome.status.state {
        SearchIndexState::Fresh => match outcome.file {
            Some(file) => SearchIndexLoad::Fresh(Box::new(file)),
            None => SearchIndexLoad::Fallback {
                state: SearchIndexState::Unreadable,
                notice: notice_for(
                    SearchIndexState::Unreadable,
                    "index file vanished while loading",
                ),
            },
        },
        state => SearchIndexLoad::Fallback {
            state,
            notice: outcome
                .status
                .notice
                .unwrap_or_else(|| notice_for(state, "index unavailable")),
        },
    }
}

fn write_index_file(vault: &Vault, file: &SearchIndexFile) -> Result<()> {
    let dir = index_dir(vault);
    fs::create_dir_all(&dir)?;
    let bytes = serde_json::to_vec(file)
        .map_err(|error| VaultError::Corrupt(format!("search index encode: {error}")))?;
    crate::vault::atomic_write(&dir.join(SEARCH_INDEX_FILE), &bytes)
}

/// Report the persistent index state without modifying anything.
///
/// The report also carries record counts for the opt-in extracted-text
/// and semantic indexes (#212) so `limnium index status` shows every
/// layer of the search index in one place.
#[must_use]
pub fn index_status(vault: &Vault) -> SearchIndexStatus {
    let mut status = inspect(vault).status;
    let extracted = crate::text_extract::extracted_status(vault);
    let semantic = crate::semantic::semantic_status(vault);
    status.extracted_records = Some(extracted.records);
    status.semantic_records = Some(semantic.records);
    status.semantic_model = semantic.model.map(|model| model.name);
    status
}

/// Build (or rebuild) the persistent search index from every catalog
/// snapshot manifest.
///
/// Path tables are keyed by manifest root, so snapshots sharing a root
/// (an unchanged tree) parse one manifest. The result is deterministic:
/// identical vault state produces byte-identical index files.
///
/// # Errors
///
/// Encrypted vaults without an unlocked identity, unreadable/corrupt
/// manifests, and index file write errors.
pub fn build_index(vault: &Vault) -> Result<SearchIndexStatus> {
    vault.require_key_for_encrypted("build the search index")?;
    let mut roots: BTreeMap<String, IndexRoot> = BTreeMap::new();
    let mut snapshots = Vec::with_capacity(vault.snapshots().len());
    for entry in vault.snapshots() {
        if !roots.contains_key(&entry.root) {
            let manifest = vault.manifest_bytes(entry.seq)?;
            let entries = entries_for_manifest(&manifest, vault.dir())?;
            roots.insert(entry.root.clone(), IndexRoot { entries });
        }
        snapshots.push(IndexSnapshotRef {
            seq: entry.seq,
            root: entry.root.clone(),
            manifest: entry.manifest.clone(),
        });
    }
    let file = SearchIndexFile {
        kind: SEARCH_INDEX_KIND.to_string(),
        version: SEARCH_INDEX_VERSION,
        snapshots,
        roots,
    };
    write_index_file(vault, &file)?;
    Ok(index_status(vault))
}

/// Remove the persistent search index directory.
///
/// The vault remains fully functional: searches fall back to streaming
/// manifests. Returns `cleared: false` when no index directory exists.
///
/// # Errors
///
/// Filesystem errors removing the index directory.
pub fn clear_index(vault: &Vault) -> Result<SearchIndexClearReport> {
    let dir = index_dir(vault);
    let cleared = if dir.exists() {
        fs::remove_dir_all(&dir)?;
        true
    } else {
        false
    };
    Ok(SearchIndexClearReport {
        cleared,
        index_dir: dir.to_string_lossy().to_string(),
        state: SearchIndexState::Missing,
    })
}

/// Update an existing persistent index after a catalog change (snapshot
/// creation or prune).
///
/// No-op when no index file exists (the index is opt-in). Unreadable or
/// incompatible index files are left untouched so the next query/status
/// reports the fallback notice. New manifest roots are parsed once;
/// roots already present in the index are reused; unreferenced roots
/// are dropped.
///
/// # Errors
///
/// Corrupt manifests for newly referenced snapshots and index write
/// errors (callers on the snapshot/prune path treat this as best-effort:
/// a failed update leaves a stale index, which the next query detects).
pub fn update_index_after_change(vault: &Vault) -> Result<()> {
    let path = index_file_path(vault);
    if !path.exists() {
        return Ok(());
    }
    let Ok(bytes) = fs::read(&path) else {
        return Ok(());
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Ok(());
    };
    if value.get("kind").and_then(serde_json::Value::as_str) != Some(SEARCH_INDEX_KIND)
        || value.get("version").and_then(serde_json::Value::as_u64)
            != Some(u64::from(SEARCH_INDEX_VERSION))
    {
        return Ok(());
    }
    let Ok(mut file) = serde_json::from_value::<SearchIndexFile>(value) else {
        return Ok(());
    };
    let catalog = catalog_refs(vault);
    let needed_roots: BTreeSet<String> = catalog.iter().map(|entry| entry.root.clone()).collect();
    for entry in &catalog {
        if !file.roots.contains_key(&entry.root) {
            let manifest = vault.manifest_bytes(entry.seq)?;
            let entries = entries_for_manifest(&manifest, vault.dir())?;
            file.roots.insert(entry.root.clone(), IndexRoot { entries });
        }
    }
    file.roots.retain(|root, _| needed_roots.contains(root));
    file.snapshots = catalog;
    write_index_file(vault, &file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_identity_distinguishes_inline_bytes_by_fingerprint() {
        let a = ContentIdentity::Inline {
            len: 3,
            hash_a: fingerprint(b"abc").0,
            hash_b: fingerprint(b"abc").1,
        };
        let b = ContentIdentity::Inline {
            len: 3,
            hash_a: fingerprint(b"abd").0,
            hash_b: fingerprint(b"abd").1,
        };
        let same = ContentIdentity::Inline {
            len: 3,
            hash_a: fingerprint(b"abc").0,
            hash_b: fingerprint(b"abc").1,
        };
        assert_ne!(a, b);
        assert_eq!(a, same);
    }

    #[test]
    fn slice_digest_is_deterministic_and_order_sensitive() {
        let drop = limnifs_format::DropId::from_bytes([7u8; 32]);
        let slice_a = SliceRef {
            file_byte_start: 0,
            file_byte_end: 4,
            drop_id: drop,
            drop_byte_start: 0,
            drop_byte_len: 4,
        };
        let slice_b = SliceRef {
            file_byte_start: 4,
            file_byte_end: 8,
            drop_id: drop,
            drop_byte_start: 4,
            drop_byte_len: 4,
        };
        assert_eq!(
            slice_digest(&[slice_a, slice_b]),
            slice_digest(&[slice_a, slice_b])
        );
        assert_ne!(
            slice_digest(&[slice_a, slice_b]),
            slice_digest(&[slice_b, slice_a])
        );
    }
}
