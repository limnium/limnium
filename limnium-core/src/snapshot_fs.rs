//! Read-only snapshot filesystem view for the opt-in FUSE mount
//! (`limnium mount`, `limnium-cli` feature `fuse`).
//!
//! Everything in this module is pure Rust over the parsed thin manifest
//! and the vault's slab source — no FUSE types, no OS calls beyond
//! reading the vault's manifest/index files for [`SnapshotFs::load`].
//! That keeps the filesystem logic (inode map, lookup/readdir, ranged
//! reads, read-only refusals) unit-testable without a kernel mount.
//!
//! ## Layout
//!
//! A [`SnapshotFs`] is an immutable in-memory view of one snapshot:
//!
//! - the snapshot's thin manifest is parsed once (`parse_manifest` +
//!   `query::path_map`) into a flat path map;
//! - paths are mapped to deterministic FUSE inode numbers: the mount root
//!   is always inode `1`, and every distinct manifest inode gets the next
//!   number in sorted path order (hardlinks share one inode);
//! - every node carries its manifest attributes (mode/uid/gid/times) so
//!   `getattr` is deterministic and needs no further I/O;
//! - `read` resolves a byte range against the manifest inode's content
//!   handle through a [`SlabSource`]: inline bytes are sliced directly,
//!   slice maps decode only the drops intersecting the range (bounded to
//!   [`MAX_READ_BYTES`] per call). Nothing is materialized.
//!
//! All mutating operations return [`FsError::ReadOnly`] (`EROFS` in the
//! FUSE adapter): the mount has no write path.
//!
//! ## Loading without the vault lock
//!
//! [`SnapshotFs::load`] scans `<vault>/snapshots/*.lim` directly (the
//! same read-only view as the `WebDAV` bridge): it never opens the
//! vault's single-writer lock or mutates vault state, so it works while
//! `limniumd` is running. Manifest selection mirrors the bridge: a
//! manifest file is `NNNNNNNN-<root>.lim`; if several manifests share a
//! sequence number the lexicographically last name wins.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use limnifs_core::inode::{
    ContentHandle, Inode, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
};
use limnifs_core::metadata::MetadataBlob;
use limnifs_core::query;
use limnifs_core::slab_source::SlabSource;
use limnifs_core::vault::VaultIndex;
use limnifs_core::vault_crypto::{DropKeyring, VaultKey};

use crate::error::{Result, VaultError};
use crate::hydrate::HydrationCache;
use crate::locator::{LocatorRegistry, LocatorSlabSource};
use crate::pit::normalize_snapshot_path;
use crate::vault::parse_manifest_at;
use crate::vaultkeys::{RecipientIdentity, VaultKeyStore};

/// FUSE root inode number: the kernel always addresses node `1` as the
/// mounted root.
pub const FUSE_ROOT_INO: u64 = 1;

/// Upper bound on a single [`SnapshotFs::read`] reply (1 MiB). Larger
/// kernel requests receive a short read and are retried by the caller.
pub const MAX_READ_BYTES: u32 = 1024 * 1024;

const SNAPSHOTS_DIR: &str = "snapshots";
const INDEX_FILE: &str = "vault.idx";
const BLOCK_SIZE: u64 = 4096;

// ---------------------------------------------------------------------------
// Public view types
// ---------------------------------------------------------------------------

/// Kind of a snapshot node as exposed to the filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsKind {
    Directory,
    RegularFile,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
    Unknown,
}

impl FsKind {
    fn from_mode(mode: u32) -> Self {
        match mode & S_IFMT {
            S_IFDIR => Self::Directory,
            S_IFREG => Self::RegularFile,
            S_IFLNK => Self::Symlink,
            S_IFCHR => Self::CharDevice,
            S_IFBLK => Self::BlockDevice,
            S_IFIFO => Self::Fifo,
            S_IFSOCK => Self::Socket,
            _ => Self::Unknown,
        }
    }
}

/// Stat attributes of one snapshot node (deterministic, manifest-backed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsAttr {
    /// FUSE inode number (root is [`FUSE_ROOT_INO`]).
    pub ino: u64,
    /// Logical byte length (regular files; symlink target length;
    /// directories and specials are 0).
    pub size: u64,
    /// Allocated 512-byte blocks (`size.div_ceil(512)`).
    pub blocks: u64,
    pub kind: FsKind,
    /// Permission bits (`mode & 0o7777`).
    pub perm: u16,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub atime_ns: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
}

/// One directory entry returned by [`SnapshotFs::readdir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsDirEntry {
    pub ino: u64,
    pub name: String,
    pub kind: FsKind,
    /// Opaque readdir offset to pass on the next call after this entry.
    pub next_offset: i64,
}

/// Aggregate usage reported by [`SnapshotFs::stats`] (`statfs(2)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsStats {
    pub blocks: u64,
    pub files: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub total_bytes: u64,
}

/// Filesystem operation error, independent of platform errno constants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsError {
    NotFound,
    NotDirectory,
    IsDirectory,
    NotRegularFile,
    NotSymlink,
    /// Any mutating operation on the read-only snapshot view.
    ReadOnly,
    Invalid(String),
    Io(String),
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("not found"),
            Self::NotDirectory => f.write_str("not a directory"),
            Self::IsDirectory => f.write_str("is a directory"),
            Self::NotRegularFile => f.write_str("not a regular file"),
            Self::NotSymlink => f.write_str("not a symbolic link"),
            Self::ReadOnly => f.write_str("read-only snapshot mount"),
            Self::Invalid(reason) => write!(f, "invalid operation: {reason}"),
            Self::Io(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for FsError {}

/// Snapshot argument accepted by `limnium mount <snapshot>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotSelector {
    Seq(u64),
    Latest,
}

impl SnapshotSelector {
    /// Parse a sequence number or `latest` (case-insensitive).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let trimmed = text.trim();
        if trimmed.eq_ignore_ascii_case("latest") {
            return Some(Self::Latest);
        }
        trimmed.parse::<u64>().ok().map(Self::Seq)
    }
}

/// One snapshot manifest chosen from the vault's `snapshots/` directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotChoice {
    pub seq: u64,
    pub name: String,
    pub created_ms: u64,
}

// ---------------------------------------------------------------------------
// Internal node table
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Node {
    manifest_inode: u64,
    kind: FsKind,
    perm: u16,
    size: u64,
    uid: u32,
    gid: u32,
    atime_ns: u64,
    mtime_ns: u64,
    ctime_ns: u64,
    nlink: u32,
    target: Option<String>,
    parent: u64,
    /// Sorted by name.
    children: Vec<(String, u64)>,
    /// Manifest path relative to the mounted root (first path for hardlinks).
    path: String,
}

/// Immutable read-only view of one snapshot (or one subtree of it).
#[derive(Clone, Debug)]
pub struct SnapshotFs {
    seq: u64,
    manifest_name: String,
    created_ms: u64,
    prefix: String,
    blob: MetadataBlob,
    inode_positions: BTreeMap<u64, usize>,
    /// Indexed by `ino - 1`; inode `1` is the mount root.
    nodes: Vec<Node>,
    total_bytes: u64,
}

impl SnapshotFs {
    /// Build the view from an already-parsed manifest. `prefix` selects a
    /// subtree (normalized snapshot path such as `Documents/thesis`, empty
    /// or `None` = the snapshot root); the selected directory becomes the
    /// mount root (inode `1`).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for a malformed `prefix`,
    /// [`VaultError::PathNotFound`] when the prefix is absent, and
    /// [`VaultError::NotADirectory`] when the prefix is not a directory.
    /// Structural manifest problems surface as [`VaultError::Corrupt`].
    #[allow(clippy::too_many_lines)]
    pub fn from_manifest(
        seq: u64,
        manifest_name: &str,
        created_ms: u64,
        blob: MetadataBlob,
        root_inode: u64,
        prefix: Option<&str>,
    ) -> Result<Self> {
        let prefix = normalize_prefix(prefix)?;
        let paths = query::path_map(&blob, root_inode)?;
        let prefix_path = PathBuf::from(&prefix);
        let root_entry = paths.get(&prefix_path).ok_or_else(|| {
            if prefix.is_empty() {
                VaultError::Corrupt("manifest path map has no root entry".to_string())
            } else {
                VaultError::PathNotFound(prefix.clone())
            }
        })?;
        if !query::is_directory(root_entry.mode) {
            return Err(VaultError::NotADirectory(if prefix.is_empty() {
                "<snapshot root>".to_string()
            } else {
                prefix.clone()
            }));
        }

        let mut inode_positions: BTreeMap<u64, usize> = BTreeMap::new();
        for (index, inode) in blob.inodes.iter().enumerate() {
            inode_positions.insert(inode.number, index);
        }

        let mut included: Vec<(PathBuf, &limnifs_core::query::PathEntry)> = Vec::new();
        for (path, entry) in &paths {
            let rel = if prefix_path.as_os_str().is_empty() {
                path.clone()
            } else {
                match path.strip_prefix(&prefix_path) {
                    Ok(rel) => rel.to_path_buf(),
                    Err(_) => continue,
                }
            };
            included.push((rel, entry));
        }
        // Parent directories sort before their children; the root (empty
        // relative path) sorts first.
        included.sort_by(|a, b| a.0.cmp(&b.0));

        let mut nodes: Vec<Node> = Vec::new();
        let mut manifest_to_fuse: BTreeMap<u64, u64> = BTreeMap::new();
        let mut rel_to_fuse: BTreeMap<PathBuf, u64> = BTreeMap::new();
        let mut total_bytes: u64 = 0;

        for (rel, entry) in &included {
            let inode = inode_positions
                .get(&entry.inode_number)
                .and_then(|index| blob.inodes.get(*index))
                .ok_or_else(|| {
                    VaultError::Corrupt(format!(
                        "inode {} missing from metadata",
                        entry.inode_number
                    ))
                })?;
            let rel_display = rel.to_string_lossy().replace('\\', "/");
            if rel.as_os_str().is_empty() {
                let node = make_node(entry, inode, FUSE_ROOT_INO, &rel_display)?;
                total_bytes = total_bytes.saturating_add(if node.kind == FsKind::RegularFile {
                    node.size
                } else {
                    0
                });
                manifest_to_fuse.insert(entry.inode_number, FUSE_ROOT_INO);
                rel_to_fuse.insert(PathBuf::new(), FUSE_ROOT_INO);
                nodes.push(node);
                continue;
            }
            let parent_rel = rel
                .parent()
                .map_or_else(PathBuf::new, std::path::Path::to_path_buf);
            let parent_ino = *rel_to_fuse.get(&parent_rel).ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "snapshot tree is missing the parent directory of `{rel_display}`"
                ))
            })?;
            let fuse_ino = if let Some(&existing) = manifest_to_fuse.get(&entry.inode_number) {
                existing
            } else {
                let ino = u64::try_from(nodes.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(1);
                let node = make_node(entry, inode, parent_ino, &rel_display)?;
                if node.kind == FsKind::RegularFile {
                    total_bytes = total_bytes.saturating_add(node.size);
                }
                nodes.push(node);
                manifest_to_fuse.insert(entry.inode_number, ino);
                ino
            };
            rel_to_fuse.insert(rel.clone(), fuse_ino);
            let name = rel
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| {
                    VaultError::Corrupt(format!(
                        "snapshot path is not valid UTF-8: `{rel_display}`"
                    ))
                })?
                .to_string();
            let parent_index =
                inode_index(parent_ino).map_err(|error| VaultError::Corrupt(error.to_string()))?;
            nodes
                .get_mut(parent_index)
                .ok_or_else(|| VaultError::Corrupt("internal inode table".to_string()))?
                .children
                .push((name, fuse_ino));
        }

        for node in &mut nodes {
            node.children.sort_by(|a, b| a.0.cmp(&b.0));
        }

        Ok(Self {
            seq,
            manifest_name: manifest_name.to_string(),
            created_ms,
            prefix,
            blob,
            inode_positions,
            nodes,
            total_bytes,
        })
    }

    /// Load one snapshot (or subtree) from a vault directory without
    /// taking the vault lock or writing anything.
    ///
    /// # Errors
    ///
    /// [`VaultError::NotAVault`] when `<vault>/snapshots` is absent,
    /// [`VaultError::SnapshotNotFound`] for an unknown sequence number,
    /// [`VaultError::InvalidInput`] when `latest` finds no snapshots.
    pub fn load(
        vault_dir: &Path,
        selector: SnapshotSelector,
        prefix: Option<&str>,
    ) -> Result<Self> {
        Self::load_with_metadata_key(vault_dir, selector, prefix, None)
    }

    /// Like [`SnapshotFs::load`], transparently unwrapping a sealed
    /// manifest envelope (#253) with `metadata_key`. Reads of a sealed
    /// vault without the key fail closed with a clear error.
    ///
    /// # Errors
    ///
    /// As [`SnapshotFs::load`], plus sealed-metadata errors (missing
    /// key, wrong key, tampered envelope).
    pub fn load_with_metadata_key(
        vault_dir: &Path,
        selector: SnapshotSelector,
        prefix: Option<&str>,
        metadata_key: Option<&crate::sealmeta::MetadataKey>,
    ) -> Result<Self> {
        let choice = resolve_snapshot(vault_dir, selector)?;
        let manifest_path = vault_dir.join(SNAPSHOTS_DIR).join(&choice.name);
        let raw = fs::read(&manifest_path)?;
        let sealed_state = crate::vaultkeys::vault_metadata_sealed(vault_dir)?;
        let bytes = crate::sealmeta::open_manifest(
            metadata_key,
            &raw,
            sealed_state,
            &format!("snapshot {} manifest", choice.seq),
        )?;
        let (blob, root_inode) = parse_manifest_at(&bytes, vault_dir)?;
        Self::from_manifest(
            choice.seq,
            &choice.name,
            choice.created_ms,
            blob,
            root_inode,
            prefix,
        )
    }

    /// Snapshot sequence number this view was built from.
    #[must_use]
    pub const fn seq(&self) -> u64 {
        self.seq
    }

    /// Manifest file name (`NNNNNNNN-<root>.lim`).
    #[must_use]
    pub fn manifest_name(&self) -> &str {
        &self.manifest_name
    }

    /// Manifest file modification time (unix ms).
    #[must_use]
    pub const fn created_ms(&self) -> u64 {
        self.created_ms
    }

    /// Normalized subtree prefix (`""` for the snapshot root).
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Number of inodes in the view (including the root).
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Sum of regular-file sizes in the view.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Resolve one directory entry name under `parent`.
    ///
    /// # Errors
    ///
    /// [`FsError::NotFound`] for a missing parent or name,
    /// [`FsError::NotDirectory`] when `parent` is not a directory.
    pub fn lookup(&self, parent: u64, name: &str) -> std::result::Result<u64, FsError> {
        let parent_node = self.node(parent)?;
        if name.is_empty() || name.contains('/') || name.contains('\0') {
            return Err(FsError::NotFound);
        }
        if name == "." {
            return Ok(parent);
        }
        if parent_node.kind != FsKind::Directory {
            return Err(FsError::NotDirectory);
        }
        if name == ".." {
            return Ok(parent_node.parent);
        }
        parent_node
            .children
            .binary_search_by(|(entry_name, _)| entry_name.as_str().cmp(name))
            .map(|index| parent_node.children[index].1)
            .map_err(|_| FsError::NotFound)
    }

    /// Walk a `/`-separated path relative to the mounted root.
    ///
    /// # Errors
    ///
    /// [`FsError::NotFound`] when any component is missing,
    /// [`FsError::Invalid`] for `.`/`..` components.
    pub fn lookup_path(&self, path: &str) -> std::result::Result<u64, FsError> {
        let trimmed = path.trim_matches('/');
        if trimmed.is_empty() {
            return Ok(FUSE_ROOT_INO);
        }
        let mut current = FUSE_ROOT_INO;
        for segment in trimmed.split('/') {
            if segment.is_empty() {
                return Err(FsError::NotFound);
            }
            if segment == "." || segment == ".." {
                return Err(FsError::Invalid(format!(
                    "path component `{segment}` is not allowed"
                )));
            }
            current = self.lookup(current, segment)?;
        }
        Ok(current)
    }

    /// Stat attributes of `ino`.
    ///
    /// # Errors
    ///
    /// [`FsError::NotFound`] when the inode is unknown.
    pub fn getattr(&self, ino: u64) -> std::result::Result<FsAttr, FsError> {
        let node = self.node(ino)?;
        Ok(FsAttr {
            ino,
            size: node.size,
            blocks: node.size.div_ceil(512),
            kind: node.kind,
            perm: node.perm,
            nlink: node.nlink,
            uid: node.uid,
            gid: node.gid,
            atime_ns: node.atime_ns,
            mtime_ns: node.mtime_ns,
            ctime_ns: node.ctime_ns,
        })
    }

    /// Directory entries of `ino` starting at `offset` (`0` = `.`).
    ///
    /// # Errors
    ///
    /// [`FsError::NotFound`] for an unknown inode,
    /// [`FsError::NotDirectory`] when `ino` is not a directory.
    pub fn readdir(
        &self,
        ino: u64,
        offset: usize,
    ) -> std::result::Result<Vec<FsDirEntry>, FsError> {
        let node = self.node(ino)?;
        if node.kind != FsKind::Directory {
            return Err(FsError::NotDirectory);
        }
        let total = node.children.len().saturating_add(2);
        if offset >= total {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(total - offset);
        if offset == 0 {
            out.push(FsDirEntry {
                ino,
                name: ".".to_string(),
                kind: FsKind::Directory,
                next_offset: 1,
            });
        }
        if offset <= 1 {
            out.push(FsDirEntry {
                ino: node.parent,
                name: "..".to_string(),
                kind: FsKind::Directory,
                next_offset: 2,
            });
        }
        let child_start = offset.saturating_sub(2);
        for (index, (name, child_ino)) in node.children.iter().enumerate().skip(child_start) {
            let child = self.node(*child_ino)?;
            let next_offset = i64::try_from(index).unwrap_or(i64::MAX).saturating_add(3);
            out.push(FsDirEntry {
                ino: *child_ino,
                name: name.clone(),
                kind: child.kind,
                next_offset,
            });
        }
        Ok(out)
    }

    /// Symlink target of `ino`.
    ///
    /// # Errors
    ///
    /// [`FsError::NotFound`] for an unknown inode,
    /// [`FsError::NotSymlink`] for a non-symlink.
    pub fn readlink(&self, ino: u64) -> std::result::Result<String, FsError> {
        let node = self.node(ino)?;
        if node.kind != FsKind::Symlink {
            return Err(FsError::NotSymlink);
        }
        node.target
            .clone()
            .ok_or_else(|| FsError::Io("symlink target missing from manifest".to_string()))
    }

    /// Validate an open request: `writable` is any write/truncate/create
    /// flag combination. Returns the (stateless) file handle `ino`.
    ///
    /// # Errors
    ///
    /// [`FsError::ReadOnly`] for any writable open,
    /// [`FsError::IsDirectory`] for a directory, [`FsError::NotRegularFile`]
    /// for symlinks and specials, [`FsError::NotFound`] for an unknown inode.
    pub fn open(&self, ino: u64, writable: bool) -> std::result::Result<u64, FsError> {
        let node = self.node(ino)?;
        if writable {
            return Err(FsError::ReadOnly);
        }
        match node.kind {
            FsKind::RegularFile => Ok(ino),
            FsKind::Directory => Err(FsError::IsDirectory),
            _ => Err(FsError::NotRegularFile),
        }
    }

    /// Validate opening a directory handle.
    ///
    /// # Errors
    ///
    /// [`FsError::NotFound`] / [`FsError::NotDirectory`].
    pub fn opendir(&self, ino: u64) -> std::result::Result<(), FsError> {
        let node = self.node(ino)?;
        if node.kind == FsKind::Directory {
            Ok(())
        } else {
            Err(FsError::NotDirectory)
        }
    }

    /// Read `[offset, offset + size)` of a regular file through `source`.
    ///
    /// The range is clamped to the file length, the requested size is
    /// capped at [`MAX_READ_BYTES`] (a short read), inline data is sliced
    /// directly, and slice-backed files decode only the drops intersecting
    /// the range.
    ///
    /// # Errors
    ///
    /// [`FsError::NotFound`], [`FsError::IsDirectory`],
    /// [`FsError::NotRegularFile`], or [`FsError::Io`] when a drop cannot
    /// be read or decoded.
    pub fn read(
        &self,
        ino: u64,
        offset: u64,
        size: u32,
        source: &dyn SlabSource,
    ) -> std::result::Result<Vec<u8>, FsError> {
        let node = self.node(ino)?;
        match node.kind {
            FsKind::RegularFile => {}
            FsKind::Directory => return Err(FsError::IsDirectory),
            _ => return Err(FsError::NotRegularFile),
        }
        if size == 0 || offset >= node.size {
            return Ok(Vec::new());
        }
        let capped = u64::from(size.min(MAX_READ_BYTES));
        let end_exclusive = offset.saturating_add(capped).min(node.size);
        let inode = self.manifest_inode(node.manifest_inode)?;
        read_inode_range(inode, source, offset, end_exclusive, &node.path).map_err(FsError::Io)
    }

    /// Aggregate filesystem statistics for `statfs(2)`.
    #[must_use]
    pub fn stats(&self) -> FsStats {
        FsStats {
            blocks: self.total_bytes.div_ceil(BLOCK_SIZE),
            files: u64::try_from(self.nodes.len()).unwrap_or(u64::MAX),
            bsize: u32::try_from(BLOCK_SIZE).unwrap_or(u32::MAX),
            namelen: 255,
            total_bytes: self.total_bytes,
        }
    }

    /// Whether the read-only view has any fixed metadata for `ino`.
    #[must_use]
    pub fn exists(&self, ino: u64) -> bool {
        self.node(ino).is_ok()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn write(
        &self,
        _ino: u64,
        _offset: u64,
        _data: &[u8],
    ) -> std::result::Result<usize, FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn create(
        &self,
        _parent: u64,
        _name: &str,
        _mode: u32,
    ) -> std::result::Result<u64, FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn mkdir(
        &self,
        _parent: u64,
        _name: &str,
        _mode: u32,
    ) -> std::result::Result<u64, FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn mknod(
        &self,
        _parent: u64,
        _name: &str,
        _mode: u32,
    ) -> std::result::Result<u64, FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn unlink(&self, _parent: u64, _name: &str) -> std::result::Result<(), FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn rmdir(&self, _parent: u64, _name: &str) -> std::result::Result<(), FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn rename(
        &self,
        _parent: u64,
        _name: &str,
        _new_parent: u64,
        _new_name: &str,
    ) -> std::result::Result<(), FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn link(
        &self,
        _ino: u64,
        _new_parent: u64,
        _new_name: &str,
    ) -> std::result::Result<u64, FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn symlink(
        &self,
        _parent: u64,
        _name: &str,
        _target: &str,
    ) -> std::result::Result<u64, FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn setattr(&self, _ino: u64) -> std::result::Result<(), FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn setxattr(&self, _ino: u64, _name: &str) -> std::result::Result<(), FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn removexattr(&self, _ino: u64, _name: &str) -> std::result::Result<(), FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn fallocate(
        &self,
        _ino: u64,
        _offset: u64,
        _length: u64,
    ) -> std::result::Result<(), FsError> {
        Self::read_only()
    }

    /// Always refused: the snapshot view is read-only.
    ///
    /// # Errors
    ///
    /// Always [`FsError::ReadOnly`].
    pub fn copy_file_range(
        &self,
        _ino: u64,
        _off_in: u64,
        _ino_out: u64,
        _off_out: u64,
        _length: u64,
    ) -> std::result::Result<u64, FsError> {
        Self::read_only()
    }

    fn read_only<T>() -> std::result::Result<T, FsError> {
        Err(FsError::ReadOnly)
    }

    fn node(&self, ino: u64) -> std::result::Result<&Node, FsError> {
        let index = inode_index(ino)?;
        self.nodes.get(index).ok_or(FsError::NotFound)
    }

    fn manifest_inode(&self, manifest_inode: u64) -> std::result::Result<&Inode, FsError> {
        self.inode_positions
            .get(&manifest_inode)
            .and_then(|index| self.blob.inodes.get(*index))
            .ok_or_else(|| {
                FsError::Io(format!(
                    "inode {manifest_inode} missing from snapshot manifest"
                ))
            })
    }
}

fn inode_index(ino: u64) -> std::result::Result<usize, FsError> {
    let zero_based = ino.checked_sub(1).ok_or(FsError::NotFound)?;
    usize::try_from(zero_based).map_err(|_| FsError::NotFound)
}

fn make_node(
    entry: &limnifs_core::query::PathEntry,
    inode: &Inode,
    parent: u64,
    path: &str,
) -> Result<Node> {
    let kind = FsKind::from_mode(entry.mode);
    let target = if kind == FsKind::Symlink {
        match &inode.content_handle {
            ContentHandle::Symlink(target) => Some(target.clone()),
            _ => {
                return Err(VaultError::Corrupt(format!(
                    "symlink inode {} has no target",
                    inode.number
                )));
            }
        }
    } else {
        None
    };
    let size = match kind {
        FsKind::Directory => 0,
        FsKind::Symlink => u64::try_from(target.as_ref().map_or(0, String::len)).unwrap_or(0),
        _ => entry.size,
    };
    Ok(Node {
        manifest_inode: inode.number,
        kind,
        perm: (entry.mode & 0o7777) as u16,
        size,
        uid: inode.uid,
        gid: inode.gid,
        atime_ns: inode.atime_ns.unwrap_or(inode.mtime_ns),
        mtime_ns: inode.mtime_ns,
        ctime_ns: inode.ctime_ns,
        nlink: inode.nlink.max(1),
        target,
        parent,
        children: Vec::new(),
        path: path.to_string(),
    })
}

/// Reject `.`, `..`, empty interior segments, backslashes, and NUL in a
/// `--path` subtree argument; returns the normalized manifest form.
fn normalize_prefix(prefix: Option<&str>) -> Result<String> {
    let raw_input = prefix.unwrap_or("");
    let normalized = normalize_snapshot_path(raw_input);
    if normalized.is_empty() {
        return Ok(normalized);
    }
    for segment in normalized.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.contains('\\')
            || segment.contains('\0')
        {
            return Err(VaultError::InvalidInput(format!(
                "invalid snapshot subpath: `{raw_input}`"
            )));
        }
    }
    Ok(normalized)
}

// ---------------------------------------------------------------------------
// Ranged inode reads (shared with the WebDAV bridge)
// ---------------------------------------------------------------------------

/// Read `[start, end_exclusive)` of an inode's bytes through `source`,
/// decoding only drops intersecting the range. Inline data is sliced
/// directly; slice maps are contiguous by construction and must cover the
/// requested range exactly.
///
/// # Errors
///
/// Returns a human-readable reason when the range is out of bounds, a
/// drop is absent, or the inode is not a readable regular file.
pub fn read_inode_range(
    inode: &Inode,
    source: &dyn SlabSource,
    start: u64,
    end_exclusive: u64,
    display: &str,
) -> std::result::Result<Vec<u8>, String> {
    if end_exclusive <= start {
        return Ok(Vec::new());
    }
    match &inode.content_handle {
        ContentHandle::InlineData(bytes) => {
            let want = usize::try_from(end_exclusive - start)
                .map_err(|_| "range too large".to_string())?;
            let start_us =
                usize::try_from(start).map_err(|_| "range offset too large".to_string())?;
            let end_us = start_us
                .checked_add(want)
                .ok_or_else(|| "range overflow".to_string())?;
            let slice = bytes
                .get(start_us..end_us)
                .ok_or_else(|| format!("{display}: range beyond inline data"))?;
            Ok(slice.to_vec())
        }
        ContentHandle::SliceMap(slices) => {
            let mut out: Vec<u8> = Vec::new();
            for slice in slices {
                if slice.file_byte_end <= start || slice.file_byte_start >= end_exclusive {
                    continue;
                }
                let inter_start = slice.file_byte_start.max(start);
                let inter_end = slice.file_byte_end.min(end_exclusive);
                if inter_end <= inter_start {
                    continue;
                }
                let offset_in_slice = inter_start - slice.file_byte_start;
                let want = inter_end - inter_start;
                let drop_start = u64::from(slice.drop_byte_start) + offset_in_slice;
                let drop_end = drop_start + want;
                let slice_end = u64::from(slice.drop_byte_start) + u64::from(slice.drop_byte_len);
                if drop_end > slice_end {
                    return Err(format!(
                        "{display}: slice range {drop_start}..{drop_end} exceeds drop slice {slice_end}"
                    ));
                }
                let plain = source
                    .plaintext_for(slice.drop_id.as_bytes())
                    .ok_or_else(|| format!("drop {} absent from vault", slice.drop_id))?
                    .map_err(|e| format!("drop {}: {e}", slice.drop_id))?;
                let d0 =
                    usize::try_from(drop_start).map_err(|_| "drop offset too large".to_string())?;
                let d1 =
                    usize::try_from(drop_end).map_err(|_| "drop offset too large".to_string())?;
                let chunk = plain
                    .get(d0..d1)
                    .ok_or_else(|| format!("{display}: drop range {d0}..{d1} out of bounds"))?;
                out.extend_from_slice(chunk);
            }
            let expected = usize::try_from(end_exclusive - start)
                .map_err(|_| "range too large".to_string())?;
            if out.len() != expected {
                return Err(format!(
                    "{display}: short read (got {} of {expected} bytes)",
                    out.len()
                ));
            }
            Ok(out)
        }
        ContentHandle::Symlink(target) => {
            let bytes = target.as_bytes();
            let start_us =
                usize::try_from(start).map_err(|_| "range offset too large".to_string())?;
            let end_us =
                usize::try_from(end_exclusive).map_err(|_| "range too large".to_string())?;
            Ok(bytes.get(start_us..end_us).unwrap_or_default().to_vec())
        }
        _ => Err(format!("{display}: not a regular file")),
    }
}

// ---------------------------------------------------------------------------
// Snapshot discovery + slab source (read-only, no vault lock)
// ---------------------------------------------------------------------------

/// Parse the sequence number out of a snapshot manifest file name
/// (`NNNNNNNN-<root-hex>.lim`). Shared with the `WebDAV` bridge.
#[must_use]
pub fn parse_snapshot_manifest_seq(name: &str) -> Option<u64> {
    let ext = Path::new(name).extension()?;
    if !ext.eq_ignore_ascii_case("lim") {
        return None;
    }
    let (stem, _ext) = name.rsplit_once('.')?;
    let (seq_text, root) = stem.split_once('-')?;
    if root.is_empty() || !root.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    seq_text.parse::<u64>().ok()
}

fn modified_ms(path: &Path) -> u64 {
    fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn discover_manifests(vault_dir: &Path) -> Result<BTreeMap<u64, SnapshotChoice>> {
    let snapshots_dir = vault_dir.join(SNAPSHOTS_DIR);
    let entries = fs::read_dir(&snapshots_dir).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            VaultError::NotAVault(vault_dir.to_string_lossy().to_string())
        } else {
            VaultError::Io(error)
        }
    })?;
    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || parse_snapshot_manifest_seq(&name).is_none() {
            continue;
        }
        names.push(name);
    }
    // Lexicographic order: inserting in order leaves the lexicographically
    // last manifest name for a repeated sequence number (WebDAV parity).
    names.sort();
    let mut chosen: BTreeMap<u64, SnapshotChoice> = BTreeMap::new();
    for name in names {
        let Some(seq) = parse_snapshot_manifest_seq(&name) else {
            continue;
        };
        let created_ms = modified_ms(&snapshots_dir.join(&name));
        chosen.insert(
            seq,
            SnapshotChoice {
                seq,
                name,
                created_ms,
            },
        );
    }
    Ok(chosen)
}

/// Resolve `selector` to one manifest file in `<vault>/snapshots`.
///
/// # Errors
///
/// See [`SnapshotFs::load`].
pub fn resolve_snapshot(vault_dir: &Path, selector: SnapshotSelector) -> Result<SnapshotChoice> {
    let manifests = discover_manifests(vault_dir)?;
    match selector {
        SnapshotSelector::Seq(seq) => manifests
            .get(&seq)
            .cloned()
            .ok_or(VaultError::SnapshotNotFound(seq)),
        SnapshotSelector::Latest => manifests.into_values().next_back().ok_or_else(|| {
            VaultError::InvalidInput(format!(
                "vault {} contains no snapshots to mount",
                vault_dir.display()
            ))
        }),
    }
}

/// Whether the vault has configured encryption keys (`vault.key` envelope
/// or legacy `keys/state.json`) — mirrors `Vault::has_encryption_keys`
/// without opening the vault.
#[must_use]
pub fn vault_has_encryption_keys(vault_dir: &Path) -> bool {
    vault_dir
        .join(limnifs_core::vault_crypto::VAULT_KEY_FILE)
        .exists()
        || VaultKeyStore::new(vault_dir).state_path().exists()
}

/// Load the vault master key for a read-only mount: unencrypted vaults
/// return `None`; encrypted vaults require `identity` and unwrap the key
/// envelope exactly like `Vault::unlock_with_identity`.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when the vault is encrypted and no
/// identity was supplied, and propagates identity/key load errors.
pub fn load_master_key(vault_dir: &Path, identity: Option<&Path>) -> Result<Option<VaultKey>> {
    if !vault_has_encryption_keys(vault_dir) {
        return Ok(None);
    }
    let store = VaultKeyStore::new(vault_dir);
    let policy = store.custody_policy()?;
    if store.custody_state()?.is_some() {
        return match store.load_vault_key_with_custody() {
            Ok(key) => Ok(Some(key)),
            Err(error) => {
                if policy.require_external {
                    return Err(error);
                }
                if let Some(path) = identity {
                    if let Ok(identity) = RecipientIdentity::load(path) {
                        if let Ok(key) = store.load_vault_key(&identity) {
                            return Ok(Some(key));
                        }
                    }
                }
                Err(error)
            }
        };
    }
    if policy.require_external {
        return Err(VaultError::Corrupt(
            "custody policy requires external key custody, but the vault is not bound to an \
             external/hardware key; run `limnium keys bind --to <provider>`"
                .to_string(),
        ));
    }
    let identity_path = identity.ok_or_else(|| {
        VaultError::Corrupt(
            "vault is encrypted: provide a recipient identity (--identity or $LIMNIUM_IDENTITY) to mount"
                .to_string(),
        )
    })?;
    let identity = RecipientIdentity::load(identity_path)?;
    let key = store.load_vault_key(&identity)?;
    Ok(Some(key))
}

/// Load the per-drop key ring for a read-only mount: unencrypted vaults
/// and vaults without `drop-keys/` return `None`; an encrypted vault
/// requires `identity`.
///
/// # Errors
///
/// [`VaultError::Corrupt`] when the vault is encrypted and no identity
/// was supplied, or when an envelope cannot be unwrapped.
pub fn load_drop_keyring(vault_dir: &Path, identity: Option<&Path>) -> Result<Option<DropKeyring>> {
    let store = VaultKeyStore::new(vault_dir);
    if !store.has_drop_key_envelopes()? {
        return Ok(None);
    }
    let identity_path = identity.ok_or_else(|| {
        VaultError::Corrupt(
            "vault has per-drop key envelopes: provide a recipient identity (--identity or $LIMNIUM_IDENTITY) to mount"
                .to_string(),
        )
    })?;
    let identity = RecipientIdentity::load(identity_path)?;
    Ok(Some(store.load_drop_keyring(&identity)?))
}

/// Build the read-only slab source over `<vault>/vault.idx` and the
/// vault's locator registry (local `file:` + configured providers). The
/// hydration cache is memory-only (capacity zero) so mounting never
/// writes into the vault directory.
///
/// # Errors
///
/// [`VaultError::Corrupt`] when `vault.idx` is missing or unreadable.
pub fn build_slab_source(
    vault_dir: &Path,
    key: Option<&VaultKey>,
) -> Result<Arc<LocatorSlabSource>> {
    build_slab_source_with_keys(vault_dir, key, None)
}

/// [`build_slab_source`] with a per-drop key ring attached (#498, #201).
///
/// # Errors
///
/// [`VaultError::Corrupt`] when `vault.idx` is missing or unreadable.
pub fn build_slab_source_with_keys(
    vault_dir: &Path,
    key: Option<&VaultKey>,
    drop_keyring: Option<&DropKeyring>,
) -> Result<Arc<LocatorSlabSource>> {
    let index_path = vault_dir.join(INDEX_FILE);
    let bytes = fs::read(&index_path).map_err(|error| {
        VaultError::Corrupt(format!("cannot read {}: {error}", index_path.display()))
    })?;
    let index = VaultIndex::deserialize(&bytes)
        .map_err(|error| VaultError::Corrupt(format!("{INDEX_FILE}: {error}")))?;
    let registry = LocatorRegistry::for_vault(vault_dir);
    let hydration = Arc::new(HydrationCache::ephemeral());
    let mut source = LocatorSlabSource::new(Arc::new(index), Arc::new(registry), hydration);
    if let Some(key) = key {
        source = source.with_master_key(key.clone());
    }
    if let Some(ring) = drop_keyring {
        source = source.with_drop_keyring(ring.clone());
    }
    Ok(Arc::new(source))
}

/// A loaded read-only snapshot view together with the slab source needed
/// to serve its bytes (the vault master key is attached when the vault
/// is encrypted). Built without taking the vault lock or writing to the
/// vault directory.
#[derive(Clone)]
pub struct SnapshotMountSource {
    pub fs: SnapshotFs,
    pub source: Arc<LocatorSlabSource>,
}

impl std::fmt::Debug for SnapshotMountSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotMountSource")
            .field("fs", &self.fs)
            .finish_non_exhaustive()
    }
}

/// Load everything needed for a read-only mount: the snapshot view and
/// its slab source, unlocking the vault with `identity` when encrypted.
///
/// # Errors
///
/// Propagates [`SnapshotFs::load`], [`load_master_key`], and
/// [`build_slab_source`] errors.
pub fn load_mount_source(
    vault_dir: &Path,
    selector: SnapshotSelector,
    prefix: Option<&str>,
    identity: Option<&Path>,
) -> Result<SnapshotMountSource> {
    let key = load_master_key(vault_dir, identity)?;
    let ring = load_drop_keyring(vault_dir, identity)?;
    let store = VaultKeyStore::new(vault_dir);
    let metadata_key = if vault_has_encryption_keys(vault_dir) {
        if store.custody_state()?.is_some() {
            Some(store.derive_metadata_key_with_custody()?)
        } else if let Some(path) = identity {
            let identity = RecipientIdentity::load(path)?;
            Some(store.derive_metadata_key(&identity)?)
        } else {
            None
        }
    } else {
        None
    };
    let fs =
        SnapshotFs::load_with_metadata_key(vault_dir, selector, prefix, metadata_key.as_ref())?;
    let source = build_slab_source_with_keys(vault_dir, key.as_ref(), ring.as_ref())?;
    Ok(SnapshotMountSource { fs, source })
}

// ---------------------------------------------------------------------------
// Mount-point safety + root detection (pure std, no unsafe)
// ---------------------------------------------------------------------------

/// Validate a mount point for the read-only FUSE mount: it must be an
/// existing real directory (not a symlink), empty, not the filesystem
/// root, and not the vault directory or inside it. Returns the canonical
/// mount-point path.
///
/// # Errors
///
/// [`VaultError::InvalidInput`] for any unsafe or non-empty mount point;
/// I/O errors propagate as [`VaultError::Io`].
pub fn validate_mountpoint(mountpoint: &Path, vault_dir: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(mountpoint)?;
    if meta.file_type().is_symlink() {
        return Err(VaultError::InvalidInput(format!(
            "mount point must be a real directory, not a symlink: {}",
            mountpoint.display()
        )));
    }
    if !meta.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "mount point is not a directory: {}",
            mountpoint.display()
        )));
    }
    let canonical = fs::canonicalize(mountpoint)?;
    if canonical == Path::new("/") {
        return Err(VaultError::InvalidInput(
            "refusing to mount on the filesystem root".to_string(),
        ));
    }
    if let Ok(vault_canonical) = fs::canonicalize(vault_dir) {
        if canonical == vault_canonical || canonical.starts_with(&vault_canonical) {
            return Err(VaultError::InvalidInput(format!(
                "mount point must not be the vault directory or inside it: {}",
                mountpoint.display()
            )));
        }
    }
    let mut entries = fs::read_dir(&canonical)?;
    if let Some(entry) = entries.next() {
        let entry = entry?;
        return Err(VaultError::InvalidInput(format!(
            "mount point is not empty: {} (found `{}`)",
            mountpoint.display(),
            entry.file_name().to_string_lossy()
        )));
    }
    Ok(canonical)
}

/// Best-effort "is this process running as root" test without `unsafe`:
/// reads effective uid from `/proc/self/status` on Linux, falling back to
/// `SUDO_USER` / `USER=root` / `HOME=/var/root` (macOS `sudo`/root shell).
#[must_use]
pub fn running_as_root() -> bool {
    #[cfg(target_os = "linux")]
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        if let Some(euid) = proc_status_euid(&status) {
            return euid == 0;
        }
    }
    std::env::var_os("SUDO_USER").is_some()
        || std::env::var("USER").is_ok_and(|user| user == "root")
        || std::env::var("HOME").is_ok_and(|home| home == "/var/root")
}

#[cfg_attr(not(test), allow(dead_code))]
fn proc_status_euid(status: &str) -> Option<u32> {
    status.lines().find_map(|line| {
        let rest = line.strip_prefix("Uid:")?;
        let euid = rest.split_whitespace().nth(1)?;
        euid.parse::<u32>().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnifs_core::directory_node::{
        entry_type, DirEntry, DirectoryNode, DIRECTORY_NODE_VERSION,
    };
    use limnifs_core::inode::{SliceRef, S_IFDIR, S_IFLNK, S_IFREG};
    use limnifs_core::metadata::dir_node_hash;
    use limnifs_core::CoreError;
    use limnifs_format::DropId;

    const DROP_BYTES: usize = 64;

    struct StaticSource {
        bytes: Vec<u8>,
    }

    impl SlabSource for StaticSource {
        fn plaintext_for(
            &self,
            drop_id: &[u8; 32],
        ) -> Option<std::result::Result<Vec<u8>, CoreError>> {
            if drop_id == &drop_id_bytes() {
                Some(Ok(self.bytes.clone()))
            } else {
                None
            }
        }

        fn slab_count(&self) -> usize {
            1
        }

        fn drop_count(&self) -> usize {
            1
        }
    }

    fn drop_id() -> DropId {
        DropId::from_bytes(drop_id_bytes())
    }

    fn drop_id_bytes() -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[0] = 0xAB;
        bytes[31] = 0xCD;
        bytes
    }

    fn inode(number: u64, mode: u32, content_handle: ContentHandle, nlink: u32) -> Inode {
        Inode {
            number,
            mode,
            uid: 1000 + number as u32,
            gid: 2000 + number as u32,
            mtime_ns: 1_700_000_000_000_000_000 + number,
            ctime_ns: 1_700_000_000_100_000_000 + number,
            nlink,
            atime_ns: Some(1_700_000_000_200_000_000 + number),
            xattrs: Vec::new(),
            content_handle,
        }
    }

    fn dir_blob() -> (MetadataBlob, u64) {
        let root_entries = vec![
            DirEntry {
                name: "a.txt".to_string(),
                inode_number: 3,
                entry_type: entry_type::FILE,
            },
            DirEntry {
                name: "big.bin".to_string(),
                inode_number: 5,
                entry_type: entry_type::FILE,
            },
            DirEntry {
                name: "hard.txt".to_string(),
                inode_number: 3,
                entry_type: entry_type::FILE,
            },
            DirEntry {
                name: "link".to_string(),
                inode_number: 4,
                entry_type: entry_type::SYMLINK,
            },
            DirEntry {
                name: "sub".to_string(),
                inode_number: 2,
                entry_type: entry_type::DIRECTORY,
            },
        ];
        let sub_entries = vec![DirEntry {
            name: "nested.txt".to_string(),
            inode_number: 6,
            entry_type: entry_type::FILE,
        }];
        let root_hash = dir_node_hash(&root_entries);
        let sub_hash = dir_node_hash(&sub_entries);
        let inodes = vec![
            inode(1, S_IFDIR | 0o755, ContentHandle::Directory(root_hash), 3),
            inode(2, S_IFDIR | 0o750, ContentHandle::Directory(sub_hash), 2),
            inode(
                3,
                S_IFREG | 0o640,
                ContentHandle::InlineData(b"hello world".to_vec()),
                2,
            ),
            inode(
                4,
                S_IFLNK | 0o777,
                ContentHandle::Symlink("a.txt".to_string()),
                1,
            ),
            inode(
                5,
                S_IFREG | 0o600,
                ContentHandle::SliceMap(vec![SliceRef {
                    file_byte_start: 0,
                    file_byte_end: DROP_BYTES as u64,
                    drop_id: drop_id(),
                    drop_byte_start: 4,
                    drop_byte_len: DROP_BYTES as u32,
                }]),
                1,
            ),
            inode(
                6,
                S_IFREG | 0o600,
                ContentHandle::InlineData(b"nested".to_vec()),
                1,
            ),
        ];
        let dir_nodes = vec![
            DirectoryNode {
                version: DIRECTORY_NODE_VERSION,
                entries: root_entries,
            },
            DirectoryNode {
                version: DIRECTORY_NODE_VERSION,
                entries: sub_entries,
            },
        ];
        (MetadataBlob { inodes, dir_nodes }, 1)
    }

    fn view() -> SnapshotFs {
        let (blob, root) = dir_blob();
        SnapshotFs::from_manifest(7, "00000007-deadbeef.lim", 42, blob, root, None)
            .expect("build snapshot view")
    }

    fn drop_source() -> StaticSource {
        let mut plain = vec![0u8; 4];
        plain.extend((0..DROP_BYTES).map(|i| b'A' + (i % 26) as u8));
        plain.extend(b"tail");
        StaticSource { bytes: plain }
    }

    #[test]
    fn selector_parses_seq_and_latest() {
        assert_eq!(
            SnapshotSelector::parse("latest"),
            Some(SnapshotSelector::Latest)
        );
        assert_eq!(
            SnapshotSelector::parse("LATEST"),
            Some(SnapshotSelector::Latest)
        );
        assert_eq!(
            SnapshotSelector::parse(" 12 "),
            Some(SnapshotSelector::Seq(12))
        );
        assert_eq!(SnapshotSelector::parse("0"), Some(SnapshotSelector::Seq(0)));
        assert_eq!(SnapshotSelector::parse("abc"), None);
        assert_eq!(SnapshotSelector::parse("-1"), None);
        assert_eq!(SnapshotSelector::parse(""), None);
    }

    #[test]
    fn manifest_name_parsing_matches_webdav_rules() {
        assert_eq!(parse_snapshot_manifest_seq("00000001-abcdef.lim"), Some(1));
        assert_eq!(parse_snapshot_manifest_seq("00000009-DEAD.LIM"), Some(9));
        assert_eq!(parse_snapshot_manifest_seq("1-ff.lim"), Some(1));
        assert_eq!(parse_snapshot_manifest_seq("1-abc.lim.sig"), None);
        assert_eq!(parse_snapshot_manifest_seq("1-.lim"), None);
        assert_eq!(parse_snapshot_manifest_seq("abc-1.lim"), None);
        assert_eq!(parse_snapshot_manifest_seq("00000001-abc.txt"), None);
    }

    #[test]
    fn lookup_readdir_and_attrs_are_deterministic() {
        let fs = view();
        assert_eq!(fs.seq(), 7);
        assert_eq!(fs.node_count(), 6);
        assert_eq!(fs.prefix(), "");
        assert_eq!(fs.manifest_name(), "00000007-deadbeef.lim");

        let root = fs.getattr(FUSE_ROOT_INO).expect("root attr");
        assert_eq!(root.kind, FsKind::Directory);
        assert_eq!(root.perm, 0o755);
        assert_eq!(root.ino, FUSE_ROOT_INO);
        assert_eq!(fs.lookup(FUSE_ROOT_INO, ".").expect("dot"), FUSE_ROOT_INO);
        assert_eq!(
            fs.lookup(FUSE_ROOT_INO, "..").expect("dotdot"),
            FUSE_ROOT_INO
        );

        let a = fs
            .getattr(fs.lookup(FUSE_ROOT_INO, "a.txt").expect("a.txt"))
            .expect("attr");
        assert_eq!(a.kind, FsKind::RegularFile);
        assert_eq!(a.perm, 0o640);
        assert_eq!(a.size, 11);
        assert_eq!(a.blocks, 1);
        assert_eq!(a.uid, 1003);
        assert_eq!(a.gid, 2003);
        assert_eq!(a.mtime_ns, 1_700_000_000_000_000_003);
        assert_eq!(a.atime_ns, 1_700_000_000_200_000_003);
        assert_eq!(a.nlink, 2);

        // Hardlink shares the inode with a.txt.
        let hard = fs.lookup(FUSE_ROOT_INO, "hard.txt").expect("hard.txt");
        assert_eq!(hard, a.ino);

        let entries = fs.readdir(FUSE_ROOT_INO, 0).expect("readdir");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            vec![".", "..", "a.txt", "big.bin", "hard.txt", "link", "sub"]
        );
        let offsets: Vec<i64> = entries.iter().map(|e| e.next_offset).collect();
        assert_eq!(offsets, vec![1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(entries[0].ino, FUSE_ROOT_INO);
        assert_eq!(entries[1].ino, FUSE_ROOT_INO);

        // Offset resume skips exactly the consumed entries.
        let tail = fs.readdir(FUSE_ROOT_INO, 4).expect("readdir tail");
        let tail_names: Vec<&str> = tail.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(tail_names, vec!["hard.txt", "link", "sub"]);
        assert_eq!(tail[0].next_offset, 5);
        assert!(
            fs.readdir(FUSE_ROOT_INO, 99).expect("past end").is_empty(),
            "offset past the last entry is empty"
        );

        // Subdirectory: child lookup, parent link, and non-dir readdir error.
        let sub = fs.lookup(FUSE_ROOT_INO, "sub").expect("sub");
        let nested = fs.lookup(sub, "nested.txt").expect("nested");
        assert_eq!(
            fs.readlink(nested).expect_err("not a symlink"),
            FsError::NotSymlink
        );
        assert_eq!(fs.lookup(sub, "..").expect("sub parent"), FUSE_ROOT_INO);
        assert_eq!(
            fs.readdir(nested, 0).expect_err("file readdir"),
            FsError::NotDirectory
        );
        assert_eq!(
            fs.lookup(FUSE_ROOT_INO, "missing").expect_err("missing"),
            FsError::NotFound
        );
        assert_eq!(fs.lookup_path("/sub/nested.txt").expect("path"), nested);
        assert!(
            fs.lookup_path("/sub/../a.txt").is_err(),
            "dotdot path refused"
        );

        // Deterministic ordering: a second build produces the same inodes.
        let again = view();
        assert_eq!(
            fs.lookup(FUSE_ROOT_INO, "link").expect("link"),
            again.lookup(FUSE_ROOT_INO, "link").expect("link again")
        );
    }

    #[test]
    fn attrs_expose_symlink_and_special_kinds() {
        let fs = view();
        let link = fs.lookup(FUSE_ROOT_INO, "link").expect("link");
        let attr = fs.getattr(link).expect("link attr");
        assert_eq!(attr.kind, FsKind::Symlink);
        assert_eq!(attr.size, 5);
        assert_eq!(fs.readlink(link).expect("readlink"), "a.txt");
        assert_eq!(
            fs.open(link, false).expect_err("symlink open"),
            FsError::NotRegularFile
        );

        // A device inode is surfaced with its kind and refuses regular reads.
        let device = inode(
            9,
            limnifs_core::inode::S_IFCHR | 0o600,
            ContentHandle::Device(1),
            1,
        );
        assert_eq!(FsKind::from_mode(device.mode), FsKind::CharDevice);
        assert_eq!(
            FsKind::from_mode(limnifs_core::inode::S_IFIFO),
            FsKind::Fifo
        );
        assert_eq!(
            FsKind::from_mode(limnifs_core::inode::S_IFSOCK),
            FsKind::Socket
        );
        assert_eq!(FsKind::from_mode(0), FsKind::Unknown);
    }

    #[test]
    fn ranged_reads_use_inline_and_slice_bytes() {
        let fs = view();
        let source = drop_source();
        let a = fs.lookup(FUSE_ROOT_INO, "a.txt").expect("a.txt");
        assert_eq!(
            fs.read(a, 0, 64, &source).expect("full inline read"),
            b"hello world"
        );
        assert_eq!(fs.read(a, 6, 5, &source).expect("inline range"), b"world");
        assert!(
            fs.read(a, 11, 10, &source).expect("eof read").is_empty(),
            "offset at EOF is empty"
        );
        assert!(
            fs.read(a, 100, 10, &source).expect("past EOF").is_empty(),
            "offset past EOF is empty"
        );
        assert_eq!(
            fs.read(a, 0, 0, &source).expect("zero read"),
            Vec::<u8>::new()
        );

        let big = fs.lookup(FUSE_ROOT_INO, "big.bin").expect("big.bin");
        let attr = fs.getattr(big).expect("big attr");
        assert_eq!(attr.size, DROP_BYTES as u64);
        let full = fs.read(big, 0, 1024, &source).expect("full slice read");
        let expected: Vec<u8> = (0..DROP_BYTES).map(|i| b'A' + (i % 26) as u8).collect();
        assert_eq!(full, expected);
        let mid = fs.read(big, 5, 10, &source).expect("slice read range");
        assert_eq!(mid, expected[5..15].to_vec());
        let tail = fs
            .read(big, (DROP_BYTES - 3) as u64, 100, &source)
            .expect("slice tail");
        assert_eq!(tail, expected[DROP_BYTES - 3..].to_vec());
        // A missing drop is an I/O error.
        let empty_source = StaticSource { bytes: Vec::new() };
        let err = fs
            .read(big, 0, 4, &empty_source)
            .expect_err("missing drop must fail");
        assert!(
            matches!(err, FsError::Io(_)),
            "expected Io error, got {err:?}"
        );
    }

    #[test]
    fn read_is_capped_at_max_read_bytes() {
        let payload = vec![7u8; (MAX_READ_BYTES as usize) + 10];
        let entries = vec![DirEntry {
            name: "huge.bin".to_string(),
            inode_number: 2,
            entry_type: entry_type::FILE,
        }];
        let hash = dir_node_hash(&entries);
        let blob = MetadataBlob {
            inodes: vec![
                inode(1, S_IFDIR | 0o755, ContentHandle::Directory(hash), 2),
                inode(2, S_IFREG | 0o644, ContentHandle::InlineData(payload), 1),
            ],
            dir_nodes: vec![DirectoryNode {
                version: DIRECTORY_NODE_VERSION,
                entries,
            }],
        };
        let fs = SnapshotFs::from_manifest(9, "00000009-deadbeef.lim", 0, blob, 1, None)
            .expect("huge view");
        let file = fs.lookup(FUSE_ROOT_INO, "huge.bin").expect("huge.bin");
        let source = StaticSource { bytes: Vec::new() };
        let bytes = fs.read(file, 0, u32::MAX, &source).expect("capped read");
        assert_eq!(bytes.len(), MAX_READ_BYTES as usize);
        // Continuing from the short read returns the remainder.
        let rest = fs
            .read(file, MAX_READ_BYTES as u64, u32::MAX, &source)
            .expect("remainder");
        assert_eq!(rest.len(), 10);
    }

    #[test]
    fn open_checks_and_handle_semantics() {
        let fs = view();
        let a = fs.lookup(FUSE_ROOT_INO, "a.txt").expect("a.txt");
        assert_eq!(fs.open(a, false).expect("read open"), a);
        assert_eq!(fs.open(a, true).expect_err("write open"), FsError::ReadOnly);
        assert_eq!(
            fs.open(FUSE_ROOT_INO, false).expect_err("dir open"),
            FsError::IsDirectory
        );
        assert_eq!(fs.opendir(FUSE_ROOT_INO), Ok(()));
        assert_eq!(fs.opendir(a), Err(FsError::NotDirectory));
        assert_eq!(
            fs.getattr(999).expect_err("unknown inode"),
            FsError::NotFound
        );
        assert!(!fs.exists(999));
        assert!(fs.exists(FUSE_ROOT_INO));
    }

    #[test]
    fn subtree_prefix_rebases_the_root() {
        let (blob, root) = dir_blob();
        let fs =
            SnapshotFs::from_manifest(7, "00000007-deadbeef.lim", 42, blob, root, Some("/sub/"))
                .expect("subtree");
        assert_eq!(fs.prefix(), "sub");
        assert_eq!(fs.node_count(), 2);
        let root_attr = fs.getattr(FUSE_ROOT_INO).expect("root attr");
        assert_eq!(root_attr.kind, FsKind::Directory);
        assert_eq!(root_attr.perm, 0o750);
        let entries = fs.readdir(FUSE_ROOT_INO, 0).expect("readdir");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec![".", "..", "nested.txt"]);
        let nested = fs.lookup(FUSE_ROOT_INO, "nested.txt").expect("nested.txt");
        assert_eq!(fs.getattr(nested).expect("attr").size, 6);
        assert_eq!(
            fs.lookup(FUSE_ROOT_INO, "a.txt")
                .expect_err("outside subtree"),
            FsError::NotFound
        );

        let (blob, root) = dir_blob();
        let err = SnapshotFs::from_manifest(7, "m.lim", 0, blob, root, Some("a.txt"))
            .expect_err("file prefix refused");
        assert!(matches!(err, VaultError::NotADirectory(_)), "{err:?}");

        let (blob, root) = dir_blob();
        let err = SnapshotFs::from_manifest(7, "m.lim", 0, blob, root, Some("nope"))
            .expect_err("missing prefix refused");
        assert!(matches!(err, VaultError::PathNotFound(_)), "{err:?}");

        let (blob, root) = dir_blob();
        let err = SnapshotFs::from_manifest(7, "m.lim", 0, blob, root, Some("../etc"))
            .expect_err("traversal refused");
        assert!(matches!(err, VaultError::InvalidInput(_)), "{err:?}");
    }

    #[test]
    fn every_mutation_returns_read_only() {
        let fs = view();
        assert_eq!(
            fs.write(FUSE_ROOT_INO, 0, b"x").expect_err("write"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.create(FUSE_ROOT_INO, "new", 0o644).expect_err("create"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.mkdir(FUSE_ROOT_INO, "d", 0o755).expect_err("mkdir"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.mknod(FUSE_ROOT_INO, "n", 0o600).expect_err("mknod"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.unlink(FUSE_ROOT_INO, "a.txt").expect_err("unlink"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.rmdir(FUSE_ROOT_INO, "sub").expect_err("rmdir"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.rename(FUSE_ROOT_INO, "a.txt", FUSE_ROOT_INO, "b.txt")
                .expect_err("rename"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.link(FUSE_ROOT_INO, FUSE_ROOT_INO, "x")
                .expect_err("link"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.symlink(FUSE_ROOT_INO, "s", "a.txt")
                .expect_err("symlink"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.setattr(FUSE_ROOT_INO).expect_err("setattr"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.setxattr(FUSE_ROOT_INO, "user.x").expect_err("setxattr"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.removexattr(FUSE_ROOT_INO, "user.x")
                .expect_err("removexattr"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.fallocate(FUSE_ROOT_INO, 0, 10).expect_err("fallocate"),
            FsError::ReadOnly
        );
        assert_eq!(
            fs.copy_file_range(FUSE_ROOT_INO, 0, FUSE_ROOT_INO, 0, 10)
                .expect_err("copy_file_range"),
            FsError::ReadOnly
        );
    }

    #[test]
    fn statfs_reports_snapshot_totals() {
        let fs = view();
        let stats = fs.stats();
        assert_eq!(stats.files, 6);
        assert_eq!(stats.total_bytes, 11 + DROP_BYTES as u64 + 6);
        assert_eq!(stats.bsize, 4096);
        assert_eq!(stats.namelen, 255);
        assert_eq!(stats.blocks, stats.total_bytes.div_ceil(4096));
    }

    #[test]
    fn proc_status_euid_is_parsed() {
        let sample = "Name:\tlimnium\nUid:\t1000\t1001\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(proc_status_euid(sample), Some(1001));
        let root = "Uid:\t0\t0\t0\t0\n";
        assert_eq!(proc_status_euid(root), Some(0));
        assert_eq!(proc_status_euid("Name:\tx\n"), None);
    }

    #[test]
    fn mountpoint_validation_refuses_unsafe_targets() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("limnium-snapshot-fs-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("base");

        let vault = base.join("vault");
        fs::create_dir_all(&vault).expect("vault");
        let empty = base.join("empty");
        fs::create_dir_all(&empty).expect("empty");
        let nonempty = base.join("nonempty");
        fs::create_dir_all(&nonempty).expect("nonempty");
        fs::write(nonempty.join("x"), b"x").expect("file");
        let file = base.join("file");
        fs::write(&file, b"x").expect("file");
        #[cfg(unix)]
        let link = base.join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&empty, &link).expect("symlink");

        assert_eq!(
            validate_mountpoint(&empty, &vault).expect("empty dir is valid"),
            fs::canonicalize(&empty).expect("canonical")
        );
        assert!(
            matches!(
                validate_mountpoint(&nonempty, &vault).expect_err("non-empty refused"),
                VaultError::InvalidInput(_)
            ),
            "non-empty mount point must be refused"
        );
        assert!(
            matches!(
                validate_mountpoint(&file, &vault).expect_err("file refused"),
                VaultError::InvalidInput(_)
            ),
            "file mount point must be refused"
        );
        assert!(
            matches!(
                validate_mountpoint(&vault, &vault).expect_err("vault dir refused"),
                VaultError::InvalidInput(_)
            ),
            "the vault directory itself must be refused"
        );
        let inside = vault.join("inside");
        fs::create_dir_all(&inside).expect("inside");
        assert!(
            matches!(
                validate_mountpoint(&inside, &vault).expect_err("inside vault refused"),
                VaultError::InvalidInput(_)
            ),
            "a mount point inside the vault must be refused"
        );
        #[cfg(unix)]
        assert!(
            matches!(
                validate_mountpoint(&link, &vault).expect_err("symlink refused"),
                VaultError::InvalidInput(_)
            ),
            "symlink mount point must be refused"
        );
        assert!(
            matches!(
                validate_mountpoint(Path::new("/"), &vault).expect_err("root refused"),
                VaultError::InvalidInput(_)
            ),
            "the filesystem root must be refused"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
