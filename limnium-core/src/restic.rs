//! Read-only restic repository reader (#205 phase 1).
//!
//! Pure-Rust reader for the restic repository format (version 1 and 2):
//! key files (`scrypt` KDF + AES-256-CTR + Poly1305-AES), encrypted
//! `config`, index files (JSON or v2 zstd-compressed JSON), snapshot files,
//! pack files with independently encrypted blobs, and tree JSON. Open a
//! repository with [`ResticRepo::open`], list snapshots with
//! [`ResticRepo::snapshots`], and browse/restore content through
//! [`ResticRepo::ls`], [`ResticRepo::read_file`], [`ResticRepo::walk_snapshot`],
//! and [`ResticRepo::restore`].
//!
//! Every blob is authenticated (Poly1305-AES) and checked against its
//! SHA-256 plaintext ID; unpacked files are checked against the SHA-256 of
//! their ciphertext file name. Untrusted repository data is bounded:
//! blob/file sizes, tree depth, node counts, and node names (no path
//! separators, `.` or `..`) are validated before use.

use std::collections::BTreeMap;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use aes::cipher::{BlockEncrypt as _, KeyInit as _, KeyIvInit as _, StreamCipher as _};
use base64::Engine as _;
use poly1305::Poly1305;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{Result, VaultError};

const MAX_KEY_FILE_BYTES: u64 = 1 << 20;
const MAX_UNPACKED_FILE_BYTES: u64 = 128 << 20;
const MAX_SNAPSHOT_FILE_BYTES: u64 = 64 << 20;
const MAX_TREE_BLOB_BYTES: u64 = 64 << 20;
const MAX_DATA_BLOB_BYTES: u64 = 512 << 20;
const MAX_TREE_DEPTH: usize = 256;
const MAX_WALK_NODES: usize = 2_000_000;

fn corrupt(message: impl Into<String>) -> VaultError {
    VaultError::Corrupt(format!("restic: {}", message.into()))
}

/// Blob type stored in a restic pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResticBlobKind {
    Data,
    Tree,
}

impl ResticBlobKind {
    fn parse(text: &str) -> Result<Self> {
        match text {
            "data" => Ok(Self::Data),
            "tree" => Ok(Self::Tree),
            other => Err(corrupt(format!("unknown blob type `{other}`"))),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct KeyFile {
    kdf: String,
    #[serde(rename = "N")]
    n: u32,
    r: u32,
    p: u32,
    salt: String,
    data: String,
}

#[derive(Clone, Debug, Deserialize)]
struct MasterKeyJson {
    mac: MacKeyJson,
    encrypt: String,
}

#[derive(Clone, Debug, Deserialize)]
struct MacKeyJson {
    k: String,
    r: String,
}

/// Restic master encryption + Poly1305-AES keys.
#[derive(Clone)]
struct MasterKey {
    encrypt: [u8; 32],
    mac_k: [u8; 16],
    mac_r: [u8; 16],
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

#[derive(Clone, Debug, Deserialize)]
struct ConfigJson {
    version: u32,
    #[serde(default)]
    id: String,
}

#[derive(Clone, Debug, Deserialize)]
struct IndexFile {
    #[serde(default)]
    packs: Vec<IndexPack>,
}

#[derive(Clone, Debug, Deserialize)]
struct IndexPack {
    id: String,
    #[serde(default)]
    blobs: Vec<IndexBlob>,
}

#[derive(Clone, Debug, Deserialize)]
struct IndexBlob {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    offset: u64,
    length: u64,
    #[serde(default)]
    uncompressed_length: u64,
}

#[derive(Clone, Debug)]
struct BlobLocation {
    pack: String,
    offset: u64,
    length: u64,
    uncompressed_length: u64,
}

/// Snapshot metadata as listed in `limnium snapshots` / attached listings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResticSnapshot {
    /// Full 64-hex snapshot ID (file name).
    pub id: String,
    /// RFC 3339 timestamp as recorded by restic.
    pub time: String,
    #[serde(default)]
    pub parent: Option<String>,
    /// Root tree blob ID.
    #[serde(default)]
    pub tree: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct SnapshotJson {
    #[serde(default)]
    time: String,
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    tree: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    program_version: Option<String>,
}

/// One entry returned by [`ResticRepo::ls`] and [`ResticRepo::walk_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResticEntry {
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

/// Outcome of restoring a restic snapshot or subtree to a directory.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResticRestoreReport {
    /// Full restic snapshot ID restored.
    pub snapshot: String,
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub bytes: u64,
    #[serde(default)]
    pub skipped: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct RawNode {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    mode: u32,
    #[serde(default)]
    mtime: String,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    linktarget: String,
    #[serde(default)]
    linktarget_raw: Option<String>,
    #[serde(default)]
    content: Option<Vec<String>>,
    #[serde(default)]
    subtree: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct TreeJson {
    #[serde(default)]
    nodes: Vec<RawNode>,
}

#[derive(Clone, Debug)]
struct Node {
    name: String,
    kind: String,
    mode: u32,
    mtime: Option<String>,
    uid: u32,
    gid: u32,
    size: u64,
    link_target: Option<String>,
    content: Vec<String>,
    subtree: Option<String>,
}

impl Node {
    fn into_entry(self, path: String) -> ResticEntry {
        ResticEntry {
            path,
            name: self.name,
            kind: kind_label(&self.kind),
            size: self.size,
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            mtime: self.mtime,
            link_target: self.link_target,
        }
    }
}

/// Filters for searching one attached restic snapshot (#205).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResticFindQuery {
    /// Case-insensitive substring, or `*`/`?` glob for names/paths.
    pub query: String,
    /// Exact snapshot tag filter.
    pub tag: Option<String>,
    /// Snapshot source path prefix or glob.
    pub source: Option<String>,
    /// Snapshot-relative path prefix or glob.
    pub path: Option<String>,
    /// Extension filter without the dot.
    pub extension: Option<String>,
    /// `file` or `dir`.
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

/// One hit returned by [`ResticRepo::find`]; JSON-compatible with the
/// vault `find` hit shape plus the restic snapshot ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResticFindHit {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub content_truncated: bool,
    pub restic_snapshot: String,
}

/// Report returned by [`ResticRepo::find`]; mirrors the vault `find`
/// report fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResticFindReport {
    pub query: String,
    pub snapshots_total: usize,
    pub snapshots_scanned: usize,
    pub total_hits: usize,
    pub returned: usize,
    pub limit: usize,
    pub truncated: bool,
    pub hits: Vec<ResticFindHit>,
    pub content_enabled: bool,
    pub content_max_file_bytes: u64,
    pub content_budget_bytes: u64,
    pub content_scanned_files: usize,
    pub content_scanned_bytes: u64,
    pub content_redacted_files: usize,
    pub content_skipped_binary: usize,
    pub content_truncated: bool,
}

/// Opened read-only restic repository.
pub struct ResticRepo {
    root: PathBuf,
    master: MasterKey,
    version: u32,
    repo_id: String,
    index: BTreeMap<(ResticBlobKind, String), BlobLocation>,
}

impl std::fmt::Debug for ResticRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResticRepo")
            .field("root", &self.root)
            .field("version", &self.version)
            .field("repo_id", &self.repo_id)
            .field("index_entries", &self.index.len())
            .finish_non_exhaustive()
    }
}

impl ResticRepo {
    /// Open a local restic repository with the given password.
    ///
    /// # Errors
    ///
    /// Returns an error when the repository layout is invalid, the
    /// password matches no key file, authentication fails, or the
    /// repository version is unsupported.
    #[allow(clippy::too_many_lines)]
    pub fn open(root: &Path, password: &str) -> Result<Self> {
        if !root.is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "restic repository `{}` is not a directory",
                root.display()
            )));
        }
        let master = unlock_master_key(root, password)?;
        let config_raw = read_capped(&root.join("config"), MAX_KEY_FILE_BYTES)?;
        let config_plain = crypto_open(&master, &config_raw)?;
        let config: ConfigJson = serde_json::from_slice(&config_plain)
            .map_err(|error| corrupt(format!("invalid config JSON: {error}")))?;
        if config.version != 1 && config.version != 2 {
            return Err(corrupt(format!(
                "unsupported repository version {}",
                config.version
            )));
        }
        let mut index = BTreeMap::new();
        for (name, path) in sorted_files(&root.join("index"))? {
            let id = normalize_id(&name)?;
            let raw = read_capped(&path, MAX_UNPACKED_FILE_BYTES)?;
            verify_file_hash(&id, &raw)?;
            let plain = crypto_open(&master, &raw)?;
            let decoded = decode_unpacked(config.version, plain)?;
            let parsed: IndexFile = serde_json::from_slice(&decoded)
                .map_err(|error| corrupt(format!("invalid index JSON: {error}")))?;
            for pack in parsed.packs {
                let pack_id = normalize_id(&pack.id)?;
                for blob in pack.blobs {
                    let kind = ResticBlobKind::parse(&blob.kind)?;
                    let blob_id = normalize_id(&blob.id)?;
                    let blob = IndexBlob {
                        id: blob_id.clone(),
                        kind: String::new(),
                        offset: blob.offset,
                        length: blob.length,
                        uncompressed_length: blob.uncompressed_length,
                    };
                    if blob.length > MAX_DATA_BLOB_BYTES {
                        return Err(corrupt(format!(
                            "index blob {blob_id} length {} exceeds limit",
                            blob.length
                        )));
                    }
                    index.insert(
                        (kind, blob_id),
                        BlobLocation {
                            pack: pack_id.clone(),
                            offset: blob.offset,
                            length: blob.length,
                            uncompressed_length: blob.uncompressed_length,
                        },
                    );
                }
            }
        }
        Ok(Self {
            root: root.to_path_buf(),
            master,
            version: config.version,
            repo_id: config.id,
            index,
        })
    }

    /// Repository path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Repository format version (1 or 2).
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Repository ID from the config file.
    #[must_use]
    pub fn repository_id(&self) -> &str {
        &self.repo_id
    }

    /// All snapshots, sorted deterministically by `(time, id)`.
    ///
    /// # Errors
    ///
    /// Returns an error when any snapshot file fails authentication or
    /// parsing.
    pub fn snapshots(&self) -> Result<Vec<ResticSnapshot>> {
        let mut snapshots = Vec::new();
        for (name, path) in sorted_files(&self.root.join("snapshots"))? {
            let id = normalize_id(&name)?;
            let raw = read_capped(&path, MAX_SNAPSHOT_FILE_BYTES)?;
            verify_file_hash(&id, &raw)?;
            let plain = crypto_open(&self.master, &raw)?;
            let decoded = decode_unpacked(self.version, plain)?;
            let parsed: SnapshotJson = serde_json::from_slice(&decoded)
                .map_err(|error| corrupt(format!("invalid snapshot {id} JSON: {error}")))?;
            let tree = parsed.tree.unwrap_or_default();
            if !tree.is_empty() {
                let _ = normalize_id(&tree)?;
            }
            snapshots.push(ResticSnapshot {
                id,
                time: parsed.time,
                parent: parsed.parent,
                tree,
                paths: parsed.paths,
                hostname: parsed.hostname,
                username: parsed.username,
                tags: parsed.tags,
                program_version: parsed.program_version,
            });
        }
        snapshots.sort_by(|left, right| {
            left.time
                .cmp(&right.time)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(snapshots)
    }

    /// Resolve a snapshot by full ID or unique hex prefix (at least 4
    /// characters; an optional `restic:` prefix is accepted).
    ///
    /// # Errors
    ///
    /// Returns an error when no snapshot matches or the prefix is
    /// ambiguous.
    pub fn find_snapshot(&self, selector: &str) -> Result<ResticSnapshot> {
        let prefix = normalize_selector(selector)?;
        let matches: Vec<ResticSnapshot> = self
            .snapshots()?
            .into_iter()
            .filter(|snapshot| snapshot.id.starts_with(&prefix))
            .collect();
        match matches.len() {
            0 => Err(VaultError::InvalidInput(format!(
                "restic snapshot `{selector}` not found"
            ))),
            1 => Ok(matches.into_iter().next().expect("one match")),
            _ => Err(VaultError::InvalidInput(format!(
                "restic snapshot prefix `{selector}` is ambiguous ({} matches)",
                matches.len()
            ))),
        }
    }

    /// List one directory level (or a single file) of a snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when the snapshot or path does not exist or the
    /// tree data is corrupt.
    pub fn ls(&self, selector: &str, path: Option<&str>) -> Result<Vec<ResticEntry>> {
        let snapshot = self.find_snapshot(selector)?;
        let root_tree = require_tree(&snapshot.tree)?;
        let parts = split_path(path.unwrap_or(""))?;
        if parts.is_empty() {
            let nodes = self.load_tree(&root_tree)?;
            let mut entries: Vec<ResticEntry> = nodes
                .into_iter()
                .map(|node| {
                    let name = node.name.clone();
                    node.into_entry(name)
                })
                .collect();
            entries.sort_by(|left, right| left.name.cmp(&right.name));
            return Ok(entries);
        }
        let node = self.resolve_node(&root_tree, &parts)?;
        let prefix = parts.join("/");
        if node.kind == "dir" {
            let subtree = node
                .subtree
                .as_deref()
                .ok_or_else(|| corrupt(format!("directory `{prefix}` has no subtree")))?;
            let mut entries: Vec<ResticEntry> = self
                .load_tree(subtree)?
                .into_iter()
                .map(|child| {
                    let child_path = format!("{prefix}/{}", child.name);
                    child.into_entry(child_path)
                })
                .collect();
            entries.sort_by(|left, right| left.name.cmp(&right.name));
            Ok(entries)
        } else {
            Ok(vec![node.into_entry(prefix)])
        }
    }

    /// Every node in a snapshot (directories and files), sorted by path.
    ///
    /// # Errors
    ///
    /// Returns an error when the snapshot is missing or a tree is corrupt.
    pub fn walk_snapshot(&self, selector: &str) -> Result<Vec<ResticEntry>> {
        let snapshot = self.find_snapshot(selector)?;
        let root_tree = require_tree(&snapshot.tree)?;
        let mut entries = Vec::new();
        let mut visited = 0usize;
        self.walk_tree_entries(&root_tree, "", 0, &mut visited, &mut entries)?;
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(entries)
    }

    /// Read a regular file from a snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when the path is not a file, data
    /// authentication/hash verification fails, or the size does not match
    /// the tree metadata.
    pub fn read_file(&self, selector: &str, path: &str) -> Result<Vec<u8>> {
        let snapshot = self.find_snapshot(selector)?;
        let root_tree = require_tree(&snapshot.tree)?;
        let parts = split_path(path)?;
        if parts.is_empty() {
            return Err(VaultError::InvalidInput(
                "restic file path must not be empty".to_string(),
            ));
        }
        let node = self.resolve_node(&root_tree, &parts)?;
        if node.kind != "file" {
            return Err(VaultError::NotARegularFile(path.to_string()));
        }
        let mut out = Vec::new();
        for blob_id in &node.content {
            let bytes = self.load_blob(ResticBlobKind::Data, blob_id)?;
            out.extend_from_slice(&bytes);
        }
        if u64::try_from(out.len()).unwrap_or(u64::MAX) != node.size {
            return Err(corrupt(format!(
                "file `{path}` size mismatch: tree says {} bytes, decoded {} bytes",
                node.size,
                out.len()
            )));
        }
        Ok(out)
    }

    /// Restore a snapshot (or one subtree) into `dest`.
    ///
    /// With `subpath` unset the snapshot's root entries are materialized
    /// under `dest` (matching `restic restore --target`: absolute paths
    /// become `private/tmp/...`). With `subpath` set, a directory's
    /// children are restored directly under `dest`, and a file is written
    /// as `dest/<name>`.
    ///
    /// # Errors
    ///
    /// Returns an error on missing paths, corrupt blobs, or I/O failures.
    #[allow(clippy::too_many_lines)]
    pub fn restore(
        &self,
        selector: &str,
        subpath: Option<&str>,
        dest: &Path,
        overwrite: bool,
    ) -> Result<ResticRestoreReport> {
        let snapshot = self.find_snapshot(selector)?;
        let root_tree = require_tree(&snapshot.tree)?;
        std::fs::create_dir_all(dest)?;
        let mut report = ResticRestoreReport {
            snapshot: snapshot.id.clone(),
            ..ResticRestoreReport::default()
        };
        let parts = split_path(subpath.unwrap_or(""))?;
        if parts.is_empty() {
            let mut dir_modes = Vec::new();
            let mut visited = 0usize;
            self.restore_tree(
                &root_tree,
                "",
                dest,
                overwrite,
                0,
                &mut visited,
                &mut dir_modes,
                &mut report,
            )?;
            apply_dir_modes(&dir_modes);
            return Ok(report);
        }
        let node = self.resolve_node(&root_tree, &parts)?;
        if node.kind == "dir" {
            let subtree = node.subtree.as_deref().ok_or_else(|| {
                corrupt(format!("directory `{}` has no subtree", parts.join("/")))
            })?;
            let mut dir_modes = Vec::new();
            let mut visited = 0usize;
            self.restore_tree(
                subtree,
                "",
                dest,
                overwrite,
                0,
                &mut visited,
                &mut dir_modes,
                &mut report,
            )?;
            apply_dir_modes(&dir_modes);
        } else {
            let out_path = dest.join(&node.name);
            match node.kind.as_str() {
                "file" => {
                    if let Some(bytes) = self.write_node_file(&node, &out_path, overwrite)? {
                        report.files += 1;
                        report.bytes = report.bytes.saturating_add(bytes);
                    } else {
                        report.skipped.push(node.name.clone());
                    }
                }
                "symlink" => {
                    Self::restore_symlink(&node, &out_path, overwrite, &mut report)?;
                }
                _ => report.skipped.push(node.name.clone()),
            }
        }
        Ok(report)
    }

    // -----------------------------------------------------------------
    // Internal tree/blob access
    // -----------------------------------------------------------------

    fn load_blob(&self, kind: ResticBlobKind, id: &str) -> Result<Vec<u8>> {
        let blob_id = normalize_id(id)?;
        let location = self
            .index
            .get(&(kind, blob_id.clone()))
            .ok_or_else(|| corrupt(format!("blob {blob_id} not found in restic index")))?;
        let limit = match kind {
            ResticBlobKind::Tree => MAX_TREE_BLOB_BYTES,
            ResticBlobKind::Data => MAX_DATA_BLOB_BYTES,
        };
        if location.length > limit || location.uncompressed_length > limit {
            return Err(corrupt(format!(
                "blob {blob_id} size exceeds limit for {kind:?}"
            )));
        }
        let pack_path = self
            .root
            .join("data")
            .join(&location.pack[..2])
            .join(&location.pack);
        let length = usize::try_from(location.length)
            .map_err(|_| corrupt("blob length does not fit in memory"))?;
        let mut file = std::fs::File::open(&pack_path).map_err(|error| {
            corrupt(format!(
                "cannot open pack file {}: {error}",
                pack_path.display()
            ))
        })?;
        file.seek(SeekFrom::Start(location.offset))
            .map_err(|error| corrupt(format!("cannot seek pack {}: {error}", location.pack)))?;
        let mut raw = vec![0u8; length];
        file.read_exact(&mut raw).map_err(|error| {
            corrupt(format!(
                "cannot read blob {blob_id} from pack {}: {error}",
                location.pack
            ))
        })?;
        let plain = crypto_open(&self.master, &raw)?;
        let plain = if location.uncompressed_length == 0 {
            plain
        } else {
            let expected = usize::try_from(location.uncompressed_length)
                .map_err(|_| corrupt("blob uncompressed length too large"))?;
            let decompressed = omnizip::zstd::decompress(&plain, 0).map_err(|error| {
                corrupt(format!("zstd decompress failed for {blob_id}: {error}"))
            })?;
            if decompressed.len() != expected {
                return Err(corrupt(format!(
                    "blob {blob_id} decompressed to {} bytes, expected {expected}",
                    decompressed.len()
                )));
            }
            decompressed
        };
        let digest = sha256_hex(&plain);
        if digest != blob_id {
            return Err(corrupt(format!(
                "blob {blob_id} plaintext hash mismatch (got {digest})"
            )));
        }
        Ok(plain)
    }

    fn load_tree(&self, tree_id: &str) -> Result<Vec<Node>> {
        let bytes = self.load_blob(ResticBlobKind::Tree, tree_id)?;
        parse_tree_nodes(&bytes, tree_id)
    }

    fn resolve_node(&self, tree_id: &str, parts: &[String]) -> Result<Node> {
        let (last, parents) = parts
            .split_last()
            .ok_or_else(|| corrupt("cannot resolve an empty path"))?;
        let mut current_tree = tree_id.to_string();
        for component in parents {
            let nodes = self.load_tree(&current_tree)?;
            let node = nodes
                .into_iter()
                .find(|node| node.name == *component)
                .ok_or_else(|| VaultError::PathNotFound(parts.join("/")))?;
            if node.kind != "dir" {
                return Err(VaultError::PathNotFound(parts.join("/")));
            }
            current_tree = node
                .subtree
                .ok_or_else(|| corrupt(format!("directory `{component}` has no subtree")))?;
        }
        let nodes = self.load_tree(&current_tree)?;
        nodes
            .into_iter()
            .find(|node| node.name == *last)
            .ok_or_else(|| VaultError::PathNotFound(parts.join("/")))
    }

    fn walk_tree_entries(
        &self,
        tree_id: &str,
        prefix: &str,
        depth: usize,
        visited: &mut usize,
        entries: &mut Vec<ResticEntry>,
    ) -> Result<()> {
        if depth > MAX_TREE_DEPTH {
            return Err(corrupt(format!(
                "tree nesting exceeds {MAX_TREE_DEPTH} levels"
            )));
        }
        for node in self.load_tree(tree_id)? {
            *visited += 1;
            if *visited > MAX_WALK_NODES {
                return Err(corrupt(format!(
                    "snapshot walk exceeds {MAX_WALK_NODES} nodes"
                )));
            }
            let path = if prefix.is_empty() {
                node.name.clone()
            } else {
                format!("{prefix}/{}", node.name)
            };
            if node.kind == "dir" {
                let subtree = node
                    .subtree
                    .clone()
                    .ok_or_else(|| corrupt(format!("directory `{path}` has no subtree")))?;
                entries.push(node.into_entry(path.clone()));
                self.walk_tree_entries(&subtree, &path, depth + 1, visited, entries)?;
            } else {
                entries.push(node.into_entry(path));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn restore_tree(
        &self,
        tree_id: &str,
        prefix: &str,
        dest: &Path,
        overwrite: bool,
        depth: usize,
        visited: &mut usize,
        dir_modes: &mut Vec<(PathBuf, u32)>,
        report: &mut ResticRestoreReport,
    ) -> Result<()> {
        if depth > MAX_TREE_DEPTH {
            return Err(corrupt(format!(
                "tree nesting exceeds {MAX_TREE_DEPTH} levels"
            )));
        }
        for node in self.load_tree(tree_id)? {
            *visited += 1;
            if *visited > MAX_WALK_NODES {
                return Err(corrupt(format!(
                    "restore walk exceeds {MAX_WALK_NODES} nodes"
                )));
            }
            let rel = if prefix.is_empty() {
                node.name.clone()
            } else {
                format!("{prefix}/{}", node.name)
            };
            let out_path = rel
                .split('/')
                .fold(dest.to_path_buf(), |path, part| path.join(part));
            match node.kind.as_str() {
                "dir" => {
                    std::fs::create_dir_all(&out_path)?;
                    dir_modes.push((out_path, node.mode));
                    report.directories += 1;
                    let subtree = node
                        .subtree
                        .as_deref()
                        .ok_or_else(|| corrupt(format!("directory `{rel}` has no subtree")))?;
                    self.restore_tree(
                        subtree,
                        &rel,
                        dest,
                        overwrite,
                        depth + 1,
                        visited,
                        dir_modes,
                        report,
                    )?;
                }
                "file" => {
                    if let Some(bytes) = self.write_node_file(&node, &out_path, overwrite)? {
                        report.files += 1;
                        report.bytes = report.bytes.saturating_add(bytes);
                    } else {
                        report.skipped.push(rel);
                    }
                }
                "symlink" => {
                    Self::restore_symlink(&node, &out_path, overwrite, report).map_err(
                        |error| corrupt(format!("symlink restore `{rel}` failed: {error}")),
                    )?;
                }
                _ => report.skipped.push(rel),
            }
        }
        Ok(())
    }

    fn write_node_file(
        &self,
        node: &Node,
        out_path: &Path,
        overwrite: bool,
    ) -> Result<Option<u64>> {
        if out_path.symlink_metadata().is_ok() {
            if !overwrite {
                return Ok(None);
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
        let mut file = std::fs::File::create(out_path)?;
        let mut written = 0u64;
        for blob_id in &node.content {
            let bytes = self.load_blob(ResticBlobKind::Data, blob_id)?;
            file.write_all(&bytes)?;
            written = written
                .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
                .ok_or_else(|| corrupt("restored file size overflow"))?;
        }
        drop(file);
        if written != node.size {
            let _ = std::fs::remove_file(out_path);
            return Err(corrupt(format!(
                "file `{}` size mismatch: tree says {} bytes, decoded {written} bytes",
                node.name, node.size
            )));
        }
        set_file_mode(out_path, node.mode);
        Ok(Some(written))
    }

    fn restore_symlink(
        node: &Node,
        out_path: &Path,
        overwrite: bool,
        report: &mut ResticRestoreReport,
    ) -> Result<()> {
        if out_path.symlink_metadata().is_ok() {
            if !overwrite {
                report.skipped.push(node.name.clone());
                return Ok(());
            }
            std::fs::remove_file(out_path)?;
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let target = node
            .link_target
            .as_deref()
            .ok_or_else(|| corrupt(format!("symlink `{}` has no target", node.name)))?;
        create_symlink(target, out_path)
            .map_err(|error| corrupt(format!("symlink `{}`: {error}", node.name)))?;
        report.symlinks += 1;
        Ok(())
    }
}

impl ResticRepo {
    /// Search one snapshot for names/paths/metadata (and optionally
    /// content prefixes). Filters follow the vault `find` semantics.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty query or when the snapshot/tree
    /// cannot be read.
    #[allow(clippy::too_many_lines)]
    pub fn find(&self, selector: &str, query: &ResticFindQuery) -> Result<ResticFindReport> {
        let text = query.query.trim();
        if text.is_empty() {
            return Err(VaultError::InvalidSearch(
                "query must not be empty".to_string(),
            ));
        }
        let snapshot = self.find_snapshot(selector)?;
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
        let source_label = format!("restic:{}", snapshot.id);
        let mut report = ResticFindReport {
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
            if !snapshot.tags.iter().any(|candidate| candidate == tag) {
                return Ok(report);
            }
        }
        if let Some(source) = &query.source {
            let matches_source = snapshot.paths.iter().any(|path| {
                path.to_lowercase().starts_with(&source.to_lowercase())
                    || (has_glob(source) && glob_match_ci(source, path))
            });
            if !matches_source {
                return Ok(report);
            }
        }
        report.snapshots_scanned = 1;
        let root_tree = require_tree(&snapshot.tree)?;
        let entries = self.walk_snapshot(&snapshot.id)?;
        let mut budget_left = content_budget;
        let mut hits = Vec::new();
        for entry in entries {
            if !entry_matches_filters(&entry, query) {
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
                let metadata = metadata_text(&entry, &snapshot, &source_label);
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
                    let parts = split_path(&entry.path)?;
                    let node = self.resolve_node(&root_tree, &parts)?;
                    let max = content_max.min(budget_left).min(entry.size);
                    let (prefix, truncated) = self.read_node_prefix(&node, max)?;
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
            hits.push(ResticFindHit {
                path: entry.path.clone(),
                name: entry.name,
                kind: entry.kind,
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
                restic_snapshot: snapshot.id.clone(),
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

    fn read_node_prefix(&self, node: &Node, max: u64) -> Result<(Vec<u8>, bool)> {
        let cap = usize::try_from(max).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        let mut truncated = false;
        for blob_id in &node.content {
            if out.len() >= cap {
                truncated = true;
                break;
            }
            let bytes = self.load_blob(ResticBlobKind::Data, blob_id)?;
            let remaining = cap - out.len();
            if bytes.len() > remaining {
                out.extend_from_slice(&bytes[..remaining]);
                truncated = true;
                break;
            }
            out.extend_from_slice(&bytes);
        }
        if node.size > max {
            truncated = true;
        }
        Ok((out, truncated))
    }
}

fn entry_matches_filters(entry: &ResticEntry, query: &ResticFindQuery) -> bool {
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

fn metadata_text(entry: &ResticEntry, snapshot: &ResticSnapshot, source: &str) -> String {
    let extension = Path::new(&entry.name)
        .extension()
        .map(|ext| ext.to_string_lossy().into_owned())
        .unwrap_or_default();
    format!(
        "{} {} {} {} {} {} {} {} {} {}",
        entry.name,
        entry.kind,
        extension,
        entry.mode,
        entry.uid,
        entry.gid,
        entry.size,
        entry.mtime.as_deref().unwrap_or(""),
        source,
        snapshot.tags.join(" ")
    )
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
// Key unlocking and crypto
// ---------------------------------------------------------------------

fn parse_tree_nodes(bytes: &[u8], label: &str) -> Result<Vec<Node>> {
    let parsed: TreeJson = serde_json::from_slice(bytes)
        .map_err(|error| corrupt(format!("invalid tree {label} JSON: {error}")))?;
    if parsed.nodes.len() > MAX_WALK_NODES {
        return Err(corrupt(format!(
            "tree {label} has {} nodes (limit {MAX_WALK_NODES})",
            parsed.nodes.len()
        )));
    }
    let mut nodes = Vec::with_capacity(parsed.nodes.len());
    for raw in parsed.nodes {
        let name = go_unquote(&raw.name)?;
        validate_node_name(&name)?;
        let link_target = match raw.linktarget_raw {
            Some(encoded) => {
                let bytes = decode_b64("linktarget_raw", &encoded)?;
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
            None if raw.linktarget.is_empty() => None,
            None => Some(raw.linktarget),
        };
        let mut content = Vec::new();
        if let Some(ids) = raw.content {
            content.reserve(ids.len());
            for id in ids {
                content.push(normalize_id(&id)?);
            }
        }
        let subtree = match raw.subtree {
            Some(id) if !id.is_empty() => Some(normalize_id(&id)?),
            _ => None,
        };
        let mtime = if raw.mtime.is_empty() || raw.mtime.starts_with("0001-01-01") {
            None
        } else {
            Some(raw.mtime)
        };
        nodes.push(Node {
            name,
            kind: raw.kind,
            mode: raw.mode,
            mtime,
            uid: raw.uid,
            gid: raw.gid,
            size: raw.size,
            link_target,
            content,
            subtree,
        });
    }
    Ok(nodes)
}

/// Fuzz/security wrapper: parse arbitrary tree blob JSON with the same
/// validation as production tree loading; returns the node count.
///
/// # Errors
///
/// Returns the parse/validation error an untrusted tree would produce.
pub fn parse_tree_for_fuzz(bytes: &[u8]) -> Result<usize> {
    Ok(parse_tree_nodes(bytes, "fuzz")?.len())
}

/// Fuzz/security wrapper: parse arbitrary snapshot JSON and validate its
/// tree ID.
///
/// # Errors
///
/// Returns the parse/validation error an untrusted snapshot would produce.
pub fn parse_snapshot_for_fuzz(bytes: &[u8]) -> Result<()> {
    let parsed: SnapshotJson = serde_json::from_slice(bytes)
        .map_err(|error| corrupt(format!("invalid snapshot JSON: {error}")))?;
    if let Some(tree) = parsed.tree.as_deref() {
        if !tree.is_empty() {
            let _ = normalize_id(tree)?;
        }
    }
    Ok(())
}

/// Fuzz/security wrapper: parse arbitrary index JSON and validate blob
/// IDs/types/bounds.
///
/// # Errors
///
/// Returns the parse/validation error an untrusted index would produce.
pub fn parse_index_for_fuzz(bytes: &[u8]) -> Result<()> {
    let parsed: IndexFile = serde_json::from_slice(bytes)
        .map_err(|error| corrupt(format!("invalid index JSON: {error}")))?;
    for pack in parsed.packs {
        let _ = normalize_id(&pack.id)?;
        for blob in pack.blobs {
            let _ = ResticBlobKind::parse(&blob.kind)?;
            let _ = normalize_id(&blob.id)?;
            if blob.length > MAX_DATA_BLOB_BYTES {
                return Err(corrupt("index blob length exceeds limit"));
            }
        }
    }
    Ok(())
}

/// Fuzz/security wrapper: parse arbitrary key-file JSON and validate its
/// KDF parameters and base64 fields (without running scrypt).
///
/// # Errors
///
/// Returns the parse/validation error an untrusted key file would produce.
pub fn parse_key_file_for_fuzz(bytes: &[u8]) -> Result<()> {
    let key_file: KeyFile = serde_json::from_slice(bytes)
        .map_err(|error| corrupt(format!("invalid key file JSON: {error}")))?;
    validate_key_file(&key_file)
}

fn validate_key_file(key_file: &KeyFile) -> Result<()> {
    if key_file.kdf != "scrypt" {
        return Err(corrupt(format!(
            "unsupported key KDF `{}` (only scrypt is supported)",
            key_file.kdf
        )));
    }
    if key_file.n < 2 || !key_file.n.is_power_of_two() || key_file.r == 0 || key_file.p == 0 {
        return Err(corrupt("invalid scrypt parameters in key file"));
    }
    let log_n = u8::try_from(key_file.n.trailing_zeros())
        .map_err(|_| corrupt("invalid scrypt N in key file"))?;
    let salt = decode_b64("salt", &key_file.salt)?;
    if salt.len() != 64 {
        return Err(corrupt(format!(
            "invalid key salt length {} (expected 64)",
            salt.len()
        )));
    }
    let _ = scrypt::Params::new(log_n, key_file.r, key_file.p, 64)
        .map_err(|_| corrupt("invalid scrypt parameters in key file"))?;
    let data = decode_b64("data", &key_file.data)?;
    if data.len() < 32 {
        return Err(corrupt("invalid key file, data too short"));
    }
    Ok(())
}

fn unlock_master_key(root: &Path, password: &str) -> Result<MasterKey> {
    let key_files = sorted_files(&root.join("keys"))?;
    if key_files.is_empty() {
        return Err(corrupt("no key files in repository keys/ directory"));
    }
    let mut last_error: Option<String> = None;
    for (name, path) in key_files {
        let raw = match read_capped(&path, MAX_KEY_FILE_BYTES) {
            Ok(raw) => raw,
            Err(error) => {
                last_error = Some(error.to_string());
                continue;
            }
        };
        let key_file: KeyFile = match serde_json::from_slice(&raw) {
            Ok(parsed) => parsed,
            Err(error) => {
                last_error = Some(format!("key {name}: {error}"));
                continue;
            }
        };
        match decrypt_key_file(&key_file, password) {
            Ok(master) => return Ok(master),
            Err(error) => last_error = Some(format!("key {name}: {error}")),
        }
    }
    Err(corrupt(format!(
        "wrong password or no usable key file ({})",
        last_error.unwrap_or_else(|| "no key decrypted".to_string())
    )))
}

fn decrypt_key_file(key_file: &KeyFile, password: &str) -> Result<MasterKey> {
    validate_key_file(key_file)?;
    let log_n = u8::try_from(key_file.n.trailing_zeros())
        .map_err(|_| corrupt("invalid scrypt N in key file"))?;
    let salt = decode_b64("salt", &key_file.salt)?;
    let params = scrypt::Params::new(log_n, key_file.r, key_file.p, 64)
        .map_err(|_| corrupt("invalid scrypt parameters in key file"))?;
    let mut derived = [0u8; 64];
    scrypt::scrypt(password.as_bytes(), &salt, &params, &mut derived)
        .map_err(|_| corrupt("scrypt key derivation failed"))?;
    let user_key = MasterKey {
        encrypt: derived[..32].try_into().expect("32 bytes"),
        mac_k: derived[32..48].try_into().expect("16 bytes"),
        mac_r: derived[48..64].try_into().expect("16 bytes"),
    };
    let data = decode_b64("data", &key_file.data)?;
    let plain = crypto_open(&user_key, &data)?;
    let master_json: MasterKeyJson = serde_json::from_slice(&plain)
        .map_err(|error| corrupt(format!("invalid master key JSON: {error}")))?;
    let encrypt_vec = decode_b64("encrypt", &master_json.encrypt)?;
    let mac_k = decode_b64("mac.k", &master_json.mac.k)?;
    let mac_r = decode_b64("mac.r", &master_json.mac.r)?;
    let encrypt: [u8; 32] = encrypt_vec
        .try_into()
        .map_err(|_| corrupt("invalid master encryption key length"))?;
    let mac_k: [u8; 16] = mac_k
        .try_into()
        .map_err(|_| corrupt("invalid master MAC key length"))?;
    let mac_r: [u8; 16] = mac_r
        .try_into()
        .map_err(|_| corrupt("invalid master MAC r length"))?;
    if encrypt.iter().all(|&byte| byte == 0)
        || mac_k.iter().all(|&byte| byte == 0)
        || mac_r.iter().all(|&byte| byte == 0)
    {
        return Err(corrupt("master key contains an all-zero key component"));
    }
    Ok(MasterKey {
        encrypt,
        mac_k,
        mac_r,
    })
}

fn poly1305_aes_tag(key: &MasterKey, nonce: &[u8], ciphertext: &[u8]) -> Result<[u8; 16]> {
    let aes_k = aes::Aes128::new_from_slice(&key.mac_k)
        .map_err(|_| corrupt("invalid Poly1305-AES key length"))?;
    let mut pad = aes::Block::clone_from_slice(nonce);
    aes_k.encrypt_block(&mut pad);
    let mut prepared = [0u8; 32];
    prepared[..16].copy_from_slice(&key.mac_r);
    prepared[16..].copy_from_slice(&pad);
    let tag = Poly1305::new(poly1305::Key::from_slice(&prepared)).compute_unpadded(ciphertext);
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn crypto_open(key: &MasterKey, raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() < 32 {
        return Err(corrupt("ciphertext too short"));
    }
    let (nonce, rest) = raw.split_at(16);
    let (ciphertext, mac) = rest.split_at(rest.len() - 16);
    if nonce.iter().all(|&byte| byte == 0) {
        return Err(corrupt("nonce is invalid"));
    }
    let expected = poly1305_aes_tag(key, nonce, ciphertext)?;
    if !constant_time_eq(&expected, mac) {
        return Err(corrupt("ciphertext authentication failed"));
    }
    let mut out = ciphertext.to_vec();
    let mut cipher = ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&key.encrypt, nonce)
        .map_err(|_| corrupt("invalid AES-256-CTR key or nonce length"))?;
    cipher.apply_keystream(&mut out);
    Ok(out)
}

fn decode_unpacked(version: u32, plain: Vec<u8>) -> Result<Vec<u8>> {
    if version < 2 || plain.is_empty() || matches!(plain[0], b'{' | b'[') {
        return Ok(plain);
    }
    if plain[0] != 2 {
        return Err(corrupt(format!(
            "unsupported unpacked encoding version {}",
            plain[0]
        )));
    }
    omnizip::zstd::decompress(&plain[1..], 0)
        .map_err(|error| corrupt(format!("zstd decompress of unpacked JSON failed: {error}")))
}

// ---------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn verify_file_hash(expected: &str, bytes: &[u8]) -> Result<()> {
    let actual = sha256_hex(bytes);
    if actual != expected {
        return Err(corrupt(format!(
            "file {expected} hash mismatch (got {actual})"
        )));
    }
    Ok(())
}

fn decode_b64(field: &str, value: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|error| corrupt(format!("invalid base64 in {field}: {error}")))
}

fn normalize_id(text: &str) -> Result<String> {
    if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(text.to_ascii_lowercase())
    } else {
        Err(corrupt(format!("invalid hex id `{text}`")))
    }
}

fn normalize_selector(text: &str) -> Result<String> {
    let selector = text.strip_prefix("restic:").unwrap_or(text);
    if (4..=64).contains(&selector.len()) && selector.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(selector.to_ascii_lowercase())
    } else {
        Err(VaultError::InvalidInput(format!(
            "invalid restic snapshot selector `{text}` (expected a 4-64 character hex id)"
        )))
    }
}

fn require_tree(tree: &str) -> Result<String> {
    if tree.is_empty() {
        Err(corrupt("snapshot has no root tree"))
    } else {
        normalize_id(tree)
    }
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path)
        .map_err(|error| corrupt(format!("cannot open {}: {error}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| corrupt(format!("cannot read {}: {error}", path.display())))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > cap {
        return Err(corrupt(format!(
            "{} exceeds the {cap}-byte limit",
            path.display()
        )));
    }
    Ok(bytes)
}

fn sorted_files(dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut files = Vec::new();
    let entries = std::fs::read_dir(dir)
        .map_err(|error| corrupt(format!("cannot read {}: {error}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|error| corrupt(format!("dir entry: {error}")))?;
        let file_type = entry
            .file_type()
            .map_err(|error| corrupt(format!("dir entry type: {error}")))?;
        if !file_type.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        files.push((name, entry.path()));
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(files)
}

fn split_path(path: &str) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    for component in path.split(['/', '\\']) {
        if component.is_empty() {
            continue;
        }
        if component == "." || component == ".." {
            return Err(VaultError::InvalidInput(format!(
                "invalid restic path `{path}`: `.` and `..` are not allowed"
            )));
        }
        parts.push(component.to_string());
    }
    Ok(parts)
}

fn validate_node_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(corrupt(format!("unsafe node name `{name}` in tree")));
    }
    Ok(())
}

fn kind_label(kind: &str) -> String {
    match kind {
        "file" => "File".to_string(),
        "dir" => "Dir".to_string(),
        "symlink" => "Symlink".to_string(),
        _ => "Other".to_string(),
    }
}

/// Decode restic's `strconv.Quote`-escaped node names.
fn go_unquote(raw: &str) -> Result<String> {
    if !raw.contains('\\') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let escape = chars
            .next()
            .ok_or_else(|| corrupt("trailing backslash in node name"))?;
        match escape {
            'a' => out.push('\u{0007}'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000c}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\u{000b}'),
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            '\'' => out.push('\''),
            '?' => out.push('?'),
            'x' => out.push(read_escape_hex(&mut chars, 2)?),
            'u' => out.push(read_escape_hex(&mut chars, 4)?),
            'U' => out.push(read_escape_hex(&mut chars, 8)?),
            '0'..='7' => {
                let mut value = escape.to_digit(8).unwrap_or(0);
                for _ in 0..2 {
                    let next = chars
                        .next()
                        .and_then(|ch| ch.to_digit(8))
                        .ok_or_else(|| corrupt("invalid octal escape in node name"))?;
                    value = value * 8 + next;
                }
                out.push(
                    char::from_u32(value)
                        .ok_or_else(|| corrupt("invalid octal codepoint in node name"))?,
                );
            }
            other => return Err(corrupt(format!("invalid escape `\\{other}` in node name"))),
        }
    }
    Ok(out)
}

fn read_escape_hex(chars: &mut std::str::Chars<'_>, digits: usize) -> Result<char> {
    let mut value = 0u32;
    for _ in 0..digits {
        let digit = chars
            .next()
            .and_then(|ch| ch.to_digit(16))
            .ok_or_else(|| corrupt("invalid hex escape in node name"))?;
        value = value * 16 + digit;
    }
    char::from_u32(value).ok_or_else(|| corrupt("invalid Unicode escape in node name"))
}

fn set_file_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut unix_mode = mode & 0o777;
        if mode & (1 << 23) != 0 {
            unix_mode |= 0o4000;
        }
        if mode & (1 << 22) != 0 {
            unix_mode |= 0o2000;
        }
        if mode & (1 << 20) != 0 {
            unix_mode |= 0o1000;
        }
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(unix_mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

fn apply_dir_modes(dirs: &[(PathBuf, u32)]) {
    for (path, mode) in dirs.iter().rev() {
        set_file_mode(path, *mode);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_unquote_handles_escapes() {
        assert_eq!(go_unquote("plain.txt").expect("plain"), "plain.txt");
        assert_eq!(go_unquote("quote\\\"name").expect("quote"), "quote\"name");
        assert_eq!(go_unquote("line\\nbreak").expect("newline"), "line\nbreak");
        assert_eq!(go_unquote("tab\\there").expect("tab"), "tab\there");
        assert_eq!(go_unquote("\\x41\\u00e9").expect("hex"), "Aé");
        assert_eq!(go_unquote("\\101").expect("octal"), "A");
        assert!(go_unquote("trailing\\").is_err());
        assert!(go_unquote("bad\\q").is_err());
    }

    #[test]
    fn unsafe_node_names_and_paths_are_refused() {
        assert!(validate_node_name("ok.txt").is_ok());
        for bad in ["", ".", "..", "a/b", "a\\b", "nul\0"] {
            assert!(validate_node_name(bad).is_err(), "{bad:?}");
        }
        assert_eq!(split_path("a/b").expect("ok").len(), 2);
        assert_eq!(split_path("/a//b/").expect("ok").len(), 2);
        assert!(split_path("../escape").is_err());
        assert!(split_path("a/./b").is_err());
    }

    #[test]
    fn ids_and_selectors_validate_hex() {
        let id = "a".repeat(64);
        assert_eq!(normalize_id(&id).expect("id"), id);
        assert!(normalize_id("abc").is_err());
        assert!(normalize_id(&"z".repeat(64)).is_err());
        assert_eq!(normalize_selector("restic:ABCd").expect("sel"), "abcd");
        assert!(normalize_selector("abc").is_err());
        assert!(normalize_selector("not-hex!").is_err());
    }
}
