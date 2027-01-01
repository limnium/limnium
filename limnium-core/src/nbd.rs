//! Read-only NBD export of a snapshot (#252).
//!
//! Exposes a snapshot's deterministic GPT + EROFS virtual disk (the
//! same layout `limnium restore --export qcow2|vhdx` writes, #207) over
//! the Network Block Device protocol so a hypervisor or recovery
//! machine can attach or boot it without waiting for a full restore.
//!
//! The image is assembled on the fly: the GPT tables, EROFS superblock,
//! inode table, and directory blocks are computed from the snapshot
//! metadata at startup (no file content is read), and file data blocks
//! are decoded lazily from the vault's slab source with ranged reads.
//! The bytes are byte-identical to the EROFS partition of the
//! QCOW2/VHDX export for the same snapshot.
//!
//! Protocol support: fixed newstyle handshake (`NBD_OPT_GO`,
//! `NBD_OPT_INFO`, `NBD_OPT_EXPORT_NAME`, `NBD_OPT_LIST`,
//! `NBD_OPT_ABORT`, `NBD_OPT_STRUCTURED_REPLY`), the transmission
//! commands `NBD_CMD_READ`, `NBD_CMD_FLUSH`, `NBD_CMD_CACHE`, and
//! `NBD_CMD_DISC`. The export is strictly read-only: writes, trims, and
//! write-zeroes are refused with `EPERM` (and the transmission flags
//! advertise `NBD_FLAG_READ_ONLY`).
//!
//! Transports: TCP (`127.0.0.1:10809`, `host:port`, or port `0`) and,
//! on Unix, a Unix-domain socket (`unix:/path`). TCP listeners can
//! require a bearer-token preamble before the NBD handshake (the first
//! line must be `Bearer <token>\n`; invalid or missing tokens are
//! disconnected before any handshake bytes are sent). Unix sockets are
//! created owner-only (`0600`).
//!
//! Cost honesty: the projected retrieval cost of the whole snapshot is
//! reported in [`NbdInfo`] before any read is served. Reads touching
//! retrieval-tier slabs honor the retrieval-tier ceiling
//! (`max_retrieval_tier`) and a dry-run gate that refuses any slab
//! above the hot tier before fetching a single byte, naming the
//! projected cost in the protocol error.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::error::CoreError;
use limnifs_core::inode::{ContentHandle, Inode, SliceRef, S_IFBLK, S_IFCHR, S_IFMT, S_IFSOCK};
use limnifs_core::live_tree::{walk_live_tree, LiveTreeSink};
use limnifs_core::metadata::MetadataBlob;
use limnifs_core::slab_source::SlabSource;
use limnifs_core::vault::{VaultIndex, VaultSlabRecord};
use limnifs_format::SlabId;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::credentials::SecretString;
use crate::error::{Result, VaultError};
use crate::hydrate::HydrationCache;
use crate::locator::{LocatorRegistry, LocatorSlabSource};
use crate::snapshot_fs::{load_drop_keyring, load_master_key, resolve_snapshot, SnapshotSelector};
use crate::tier::RetrievalTier;
use crate::tombstone::encode_slab_id;
use crate::vm_export;

/// Default NBD export name advertised on the wire.
pub const NBD_DEFAULT_EXPORT_NAME: &str = "limnium";
/// Largest single `NBD_CMD_READ` the server accepts (32 MiB, the NBD
/// protocol maximum).
pub const NBD_MAX_READ_BYTES: u32 = 32 * 1024 * 1024;

const INDEX_FILE: &str = "vault.idx";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OPTION_PAYLOAD: u32 = 64 * 1024;
const MAX_DISCARD_WRITE: u64 = 64 * 1024 * 1024;
const AUTH_PREFIX: &[u8] = b"Bearer ";
const MAX_AUTH_LINE: usize = 512;

// NBD protocol constants (fixed newstyle, big-endian on the wire).
const NBD_FLAG_FIXED_NEWSTYLE: u16 = 1 << 0;
const NBD_FLAG_NO_ZEROES: u16 = 1 << 1;
const NBD_FLAG_C_FIXED_NEWSTYLE: u32 = 1 << 0;
const NBD_FLAG_C_NO_ZEROES: u32 = 1 << 1;

const NBD_FLAG_HAS_FLAGS: u16 = 1 << 0;
const NBD_FLAG_READ_ONLY: u16 = 1 << 1;
const NBD_FLAG_SEND_FLUSH: u16 = 1 << 2;
const NBD_FLAG_SEND_DF: u16 = 1 << 7;

const NBD_OPT_EXPORT_NAME: u32 = 1;
const NBD_OPT_ABORT: u32 = 2;
const NBD_OPT_LIST: u32 = 3;
const NBD_OPT_INFO: u32 = 6;
const NBD_OPT_GO: u32 = 7;
const NBD_OPT_STRUCTURED_REPLY: u32 = 8;

const NBD_REP_ACK: u32 = 1;
const NBD_REP_SERVER: u32 = 2;
const NBD_REP_INFO: u32 = 3;
const NBD_REP_ERR_UNSUP: u32 = 0x8000_0001;
const NBD_REP_ERR_INVALID: u32 = 0x8000_0003;
const NBD_REP_ERR_UNKNOWN: u32 = 0x8000_0006;
const NBD_REP_ERR_TOO_BIG: u32 = 0x8000_0009;

const NBD_INFO_EXPORT: u16 = 0;
const NBD_INFO_NAME: u16 = 1;
const NBD_INFO_DESCRIPTION: u16 = 2;
const NBD_INFO_BLOCK_SIZE: u16 = 3;

const NBD_REQUEST_MAGIC: u32 = 0x2560_9513;
const NBD_SIMPLE_REPLY_MAGIC: u32 = 0x6744_6698;
const NBD_STRUCTURED_REPLY_MAGIC: u32 = 0x668e_33ef;
const NBD_REPLY_MAGIC: u64 = 0x0003_e889_0455_65a9;

const NBD_CMD_READ: u16 = 0;
const NBD_CMD_WRITE: u16 = 1;
const NBD_CMD_DISC: u16 = 2;
const NBD_CMD_FLUSH: u16 = 3;
const NBD_CMD_TRIM: u16 = 4;
const NBD_CMD_CACHE: u16 = 5;
const NBD_CMD_WRITE_ZEROES: u16 = 6;
const NBD_CMD_BLOCK_STATUS: u16 = 7;

const NBD_CMD_FLAG_DF: u16 = 1 << 2;
const NBD_REPLY_FLAG_DONE: u16 = 1 << 0;
const NBD_REPLY_TYPE_OFFSET_DATA: u16 = 1;
const NBD_REPLY_TYPE_ERROR: u16 = 0x8001;

const NBD_EPERM: u32 = 1;
const NBD_EIO: u32 = 5;
const NBD_EINVAL: u32 = 22;
const NBD_ENOTSUP: u32 = 95;

// EROFS plain-profile constants matching the engine's image writer.
const EROFS_BLOCK_SIZE: usize = 4096;
const EROFS_BLOCK_BITS: u8 = 12;
const EROFS_SUPERBLOCK_OFFSET: usize = 1024;
const EROFS_MAGIC: u32 = 0xE0F5_E1E2;
const EROFS_FEATURE_COMPAT_SB_CHKSUM_MTIME: u32 = 0x0000_0003;
const EROFS_SB_CHKSUM_SEED: u32 = 0x5045_B54A;
const EROFS_META_BLKADDR: u32 = 1;
const EROFS_INODE_EXTENDED_LEN: usize = 64;

/// Bind target for the NBD listener: TCP (`host:port`) or a Unix
/// socket (`unix:/path`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NbdListen {
    /// TCP bind specification (`127.0.0.1:10809`, `[::1]:0`, …).
    Tcp(String),
    /// Unix-domain socket path.
    Unix(PathBuf),
}

impl Default for NbdListen {
    fn default() -> Self {
        Self::Tcp("127.0.0.1:10809".to_string())
    }
}

impl NbdListen {
    /// Parse a `--listen` value: `unix:/path` (or `unix:///path`) for a
    /// Unix socket, anything else as a TCP bind address.
    pub fn parse(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(VaultError::InvalidInput(
                "NBD --listen address is empty".to_string(),
            ));
        }
        if let Some(rest) = trimmed.strip_prefix("unix:") {
            let path = rest.strip_prefix("//").unwrap_or(rest);
            if path.is_empty() {
                return Err(VaultError::InvalidInput(
                    "NBD unix listen address needs a socket path (unix:/path)".to_string(),
                ));
            }
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        let rest = trimmed.strip_prefix("tcp:").unwrap_or(trimmed);
        if rest.is_empty() {
            return Err(VaultError::InvalidInput(
                "NBD TCP listen address is empty".to_string(),
            ));
        }
        Ok(Self::Tcp(rest.to_string()))
    }

    /// Human-readable form matching [`NbdListen::parse`].
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Tcp(addr) => addr.clone(),
            Self::Unix(path) => format!("unix:{}", path.display()),
        }
    }
}

/// Options for the read-only NBD server (#252).
#[derive(Clone, Debug)]
pub struct NbdOptions {
    /// Snapshot sequence number to export.
    pub snapshot: u64,
    /// Listener bind target.
    pub listen: NbdListen,
    /// Export name advertised on the wire (empty uses
    /// [`NBD_DEFAULT_EXPORT_NAME`]).
    pub export_name: String,
    /// Optional bearer token required on TCP connections before the
    /// NBD handshake (`Bearer <token>\n`). Unix sockets are protected
    /// by owner-only permissions instead.
    pub auth_token: Option<SecretString>,
    /// Refuse reads requiring a retrieval tier above this ceiling.
    pub max_retrieval_tier: Option<RetrievalTier>,
    /// Dry-run cost gate: refuse any read that would touch a slab
    /// above the hot tier, reporting the projected retrieval cost.
    pub dry_run: bool,
    /// Recipient identity for encrypted vaults.
    pub identity: Option<PathBuf>,
}

impl Default for NbdOptions {
    fn default() -> Self {
        Self {
            snapshot: 0,
            listen: NbdListen::default(),
            export_name: NBD_DEFAULT_EXPORT_NAME.to_string(),
            auth_token: None,
            max_retrieval_tier: None,
            dry_run: false,
            identity: None,
        }
    }
}

/// Summary of a running NBD export, safe to serialize (never contains
/// the bearer token).
#[derive(Clone, Debug, Serialize)]
pub struct NbdInfo {
    pub snapshot: u64,
    pub export_name: String,
    /// Bound listener: `host:port` for TCP, `unix:/path` for a Unix socket.
    pub listen: String,
    /// Virtual disk size in bytes (GPT disk).
    pub size: u64,
    pub partition_offset: u64,
    pub partition_bytes: u64,
    pub erofs_bytes: u64,
    pub files: u64,
    pub logical_bytes: u64,
    pub disk_guid: String,
    pub partition_guid: String,
    pub read_only: bool,
    /// Whether TCP clients must present the bearer-token preamble.
    pub auth_required: bool,
    /// Whether the dry-run cost gate is active.
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_retrieval_tier: Option<String>,
    /// Projected retrieval cost of the whole snapshot (computed before
    /// serving; manifests and the vault index are hot-tier and free).
    pub projected_cost: crate::tier::CostEstimate,
}

/// A read error from the on-the-fly disk image.
enum ImageReadError {
    OutOfRange,
    CostGate(String),
    Backend(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ErofsKind {
    Dir,
    File,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

impl ErofsKind {
    fn dirent_type(self) -> u8 {
        match self {
            Self::Dir => 2,
            Self::File => 1,
            Self::Symlink => 7,
            Self::CharDevice => 3,
            Self::BlockDevice => 4,
            Self::Fifo => 5,
            Self::Socket => 6,
        }
    }
}

struct ErofsNode {
    inode: Inode,
    kind: ErofsKind,
    parent: Option<usize>,
    children: Vec<(String, usize)>,
    nid: u64,
    size: u64,
    start_block: u32,
    blocks: u32,
    dir_data: Vec<u8>,
}

impl ErofsNode {
    fn new(inode: Inode, kind: ErofsKind) -> Self {
        Self {
            inode,
            kind,
            parent: None,
            children: Vec::new(),
            nid: 0,
            size: 0,
            start_block: 0,
            blocks: 0,
            dir_data: Vec::new(),
        }
    }

    fn byte_span(&self) -> u64 {
        u64::from(self.blocks) * EROFS_BLOCK_SIZE as u64
    }

    fn erofs_start(&self) -> u64 {
        u64::from(self.start_block) * EROFS_BLOCK_SIZE as u64
    }

    fn erofs_end(&self) -> u64 {
        self.erofs_start() + self.byte_span()
    }
}

#[derive(Default)]
struct ErofsCollector {
    nodes: Vec<ErofsNode>,
    by_inode_number: BTreeMap<u64, usize>,
    dir_paths: BTreeMap<PathBuf, usize>,
    root: Option<usize>,
}

impl ErofsCollector {
    fn parent_entry(&self, abs_path: &Path) -> std::result::Result<(usize, String), CoreError> {
        let parent_path = abs_path.parent().unwrap_or_else(|| Path::new(""));
        let name = abs_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!(
                    "nbd export: non-UTF-8 path component {}",
                    abs_path.display()
                ),
            })?;
        let parent_idx = *self
            .dir_paths
            .get(parent_path)
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!(
                    "nbd export: parent directory of {} missing",
                    abs_path.display()
                ),
            })?;
        Ok((parent_idx, name.to_owned()))
    }

    fn link_child(&mut self, abs_path: &Path, child: usize) -> std::result::Result<(), CoreError> {
        let (parent_idx, name) = self.parent_entry(abs_path)?;
        self.nodes[parent_idx].children.push((name, child));
        Ok(())
    }

    fn add_leaf(
        &mut self,
        abs_path: &Path,
        inode: &Inode,
        kind: ErofsKind,
    ) -> std::result::Result<(), CoreError> {
        if let Some(&idx) = self.by_inode_number.get(&inode.number) {
            return self.link_child(abs_path, idx);
        }
        let idx = self.nodes.len();
        self.nodes.push(ErofsNode::new(inode.clone(), kind));
        self.by_inode_number.insert(inode.number, idx);
        self.link_child(abs_path, idx)
    }
}

impl LiveTreeSink for ErofsCollector {
    fn on_directory(&mut self, _abs_path: &Path) -> std::result::Result<(), CoreError> {
        Ok(())
    }

    fn on_directory_inode(
        &mut self,
        abs_path: &Path,
        inode: &Inode,
    ) -> std::result::Result<(), CoreError> {
        let idx = self.nodes.len();
        self.nodes
            .push(ErofsNode::new(inode.clone(), ErofsKind::Dir));
        self.by_inode_number.insert(inode.number, idx);
        self.dir_paths.insert(abs_path.to_path_buf(), idx);
        if abs_path.as_os_str().is_empty() {
            self.root = Some(idx);
        } else {
            let (parent_idx, name) = self.parent_entry(abs_path)?;
            self.nodes[parent_idx].children.push((name, idx));
            self.nodes[idx].parent = Some(parent_idx);
        }
        Ok(())
    }

    fn on_regular_file(
        &mut self,
        abs_path: &Path,
        inode: &Inode,
    ) -> std::result::Result<(), CoreError> {
        self.add_leaf(abs_path, inode, ErofsKind::File)
    }

    fn on_symlink(
        &mut self,
        _abs_path: &Path,
        _target: &str,
    ) -> std::result::Result<(), CoreError> {
        Ok(())
    }

    fn on_symlink_inode(
        &mut self,
        abs_path: &Path,
        inode: &Inode,
        _target: &str,
    ) -> std::result::Result<(), CoreError> {
        self.add_leaf(abs_path, inode, ErofsKind::Symlink)
    }

    fn on_other(&mut self, abs_path: &Path, inode: &Inode) -> std::result::Result<(), CoreError> {
        let kind = match &inode.content_handle {
            ContentHandle::Device(_) => match inode.mode & S_IFMT {
                S_IFCHR => ErofsKind::CharDevice,
                S_IFBLK => ErofsKind::BlockDevice,
                other => {
                    return Err(CoreError::Corrupt {
                        reason: format!(
                            "nbd export: device inode {} with non-device mode 0x{other:x}",
                            abs_path.display()
                        ),
                    })
                }
            },
            ContentHandle::Pipe(_) => match inode.mode & S_IFMT {
                S_IFSOCK => ErofsKind::Socket,
                _ => ErofsKind::Fifo,
            },
            other => {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "nbd export: inode {} has unexpected content handle {other:?}",
                        abs_path.display()
                    ),
                })
            }
        };
        self.add_leaf(abs_path, inode, kind)
    }
}

/// CRC32-C (Castagnoli, reflected 0x82F63B78) in the raw seed-in /
/// result-out form the EROFS superblock checksum uses.
fn crc32c(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Linux `new_encode_dev` from a glibc-encoded Unix `dev_t`.
fn encode_dev(dev: u64) -> u32 {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000);
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffff_ff00);
    let enc = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
    u32::try_from(enc & u64::from(u32::MAX)).expect("masked to 32 bits")
}

fn pack_dir_entries(entries: &[(Vec<u8>, u64, u8)]) -> std::result::Result<Vec<u8>, VaultError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < entries.len() {
        let mut k = 0usize;
        let mut names_len = 0usize;
        while i + k < entries.len() {
            let entry_bytes = entries[i + k].0.len();
            if (k + 1) * 12 + names_len + entry_bytes > EROFS_BLOCK_SIZE {
                break;
            }
            names_len += entry_bytes;
            k += 1;
        }
        if k == 0 {
            return Err(VaultError::InvalidInput(format!(
                "directory entry name too long ({} bytes) for an EROFS block",
                entries[i].0.len()
            )));
        }
        let block_start = out.len();
        let mut nameoff = k * 12;
        for (name, nid, ft) in &entries[i..i + k] {
            out.extend_from_slice(&nid.to_le_bytes());
            let noff = u16::try_from(nameoff).expect("nameoff < block size");
            out.extend_from_slice(&noff.to_le_bytes());
            out.push(*ft);
            out.push(0);
            nameoff += name.len();
        }
        for (name, _, _) in &entries[i..i + k] {
            out.extend_from_slice(name);
        }
        out.resize(block_start + EROFS_BLOCK_SIZE, 0);
        i += k;
    }
    Ok(out)
}

fn build_dir_data(
    nodes: &[ErofsNode],
    dir_idx: usize,
    root_idx: usize,
) -> std::result::Result<Vec<u8>, VaultError> {
    let dir = &nodes[dir_idx];
    let parent_nid = if dir_idx == root_idx {
        dir.nid
    } else {
        dir.parent.map_or(dir.nid, |p| nodes[p].nid)
    };
    let mut entries: Vec<(Vec<u8>, u64, u8)> = Vec::with_capacity(dir.children.len() + 2);
    entries.push((b".".to_vec(), dir.nid, 2));
    entries.push((b"..".to_vec(), parent_nid, 2));
    for (name, child) in &dir.children {
        let child_node = &nodes[*child];
        entries.push((
            name.clone().into_bytes(),
            child_node.nid,
            child_node.kind.dirent_type(),
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    pack_dir_entries(&entries)
}

fn encode_inode(node: &ErofsNode, seq: u32) -> [u8; EROFS_INODE_EXTENDED_LEN] {
    let mut b = [0u8; EROFS_INODE_EXTENDED_LEN];
    b[0..2].copy_from_slice(&1u16.to_le_bytes()); // extended, flat plain
    let mode = u16::try_from(node.inode.mode & 0xFFFF).expect("mode masked to 16 bits");
    b[4..6].copy_from_slice(&mode.to_le_bytes());
    b[8..16].copy_from_slice(&node.size.to_le_bytes());
    let i_u: u32 = match node.kind {
        ErofsKind::CharDevice | ErofsKind::BlockDevice => match &node.inode.content_handle {
            ContentHandle::Device(dev) => encode_dev(*dev),
            _ => 0,
        },
        _ => node.start_block,
    };
    b[16..20].copy_from_slice(&i_u.to_le_bytes());
    b[20..24].copy_from_slice(&seq.to_le_bytes());
    b[24..28].copy_from_slice(&node.inode.uid.to_le_bytes());
    b[28..32].copy_from_slice(&node.inode.gid.to_le_bytes());
    let secs = node.inode.mtime_ns / 1_000_000_000;
    let nsec = u32::try_from(node.inode.mtime_ns % 1_000_000_000).expect("nsec < 1e9");
    b[32..40].copy_from_slice(&secs.to_le_bytes());
    b[40..44].copy_from_slice(&nsec.to_le_bytes());
    b[44..48].copy_from_slice(&node.inode.nlink.max(1).to_le_bytes());
    b
}

fn encode_superblock(root_nid: u16, inos: u64, blocks: u32) -> [u8; 128] {
    let mut sb = [0u8; 128];
    sb[0x00..0x04].copy_from_slice(&EROFS_MAGIC.to_le_bytes());
    sb[0x08..0x0C].copy_from_slice(&EROFS_FEATURE_COMPAT_SB_CHKSUM_MTIME.to_le_bytes());
    sb[0x0C] = EROFS_BLOCK_BITS;
    sb[0x0E..0x10].copy_from_slice(&root_nid.to_le_bytes());
    sb[0x10..0x18].copy_from_slice(&inos.to_le_bytes());
    sb[0x24..0x28].copy_from_slice(&blocks.to_le_bytes());
    sb[0x28..0x2C].copy_from_slice(&EROFS_META_BLKADDR.to_le_bytes());
    sb
}

struct ErofsLayout {
    nodes: Vec<ErofsNode>,
    block0: Vec<u8>,
    meta: Vec<u8>,
    erofs_bytes: u64,
    files: u64,
    logical_bytes: u64,
}

fn layout_error(error: &CoreError) -> VaultError {
    VaultError::Corrupt(format!("nbd erofs layout: {error}"))
}

#[allow(clippy::too_many_lines)]
fn build_erofs_layout(blob: &MetadataBlob, root_inode: u64) -> Result<ErofsLayout> {
    let mut collector = ErofsCollector::default();
    walk_live_tree(blob, root_inode, &mut collector).map_err(|error| layout_error(&error))?;
    let root_idx = collector
        .root
        .ok_or_else(|| VaultError::Corrupt("nbd erofs layout: root not visited".to_string()))?;
    let mut nodes = collector.nodes;
    for node in &mut nodes {
        node.children
            .sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    }
    for (i, node) in nodes.iter_mut().enumerate() {
        node.nid = 2 * (i as u64 + 1);
    }
    for i in 0..nodes.len() {
        if nodes[i].kind == ErofsKind::Dir {
            nodes[i].dir_data = build_dir_data(&nodes, i, root_idx)?;
        }
    }
    let mut files = 0u64;
    let mut logical_bytes = 0u64;
    for node in &mut nodes {
        node.size = match node.kind {
            ErofsKind::Dir => node.dir_data.len() as u64,
            ErofsKind::File => match &node.inode.content_handle {
                ContentHandle::InlineData(data) => data.len() as u64,
                ContentHandle::SliceMap(slices) => {
                    slices.last().map_or(0, |slice| slice.file_byte_end)
                }
                _ => 0,
            },
            ErofsKind::Symlink => match &node.inode.content_handle {
                ContentHandle::Symlink(target) => target.len() as u64,
                _ => 0,
            },
            _ => 0,
        };
        if node.kind == ErofsKind::File {
            files += 1;
            logical_bytes = logical_bytes.saturating_add(node.size);
        }
    }
    let meta_bytes = EROFS_INODE_EXTENDED_LEN
        .checked_mul(nodes.len() + 1)
        .ok_or_else(|| VaultError::Corrupt("nbd erofs layout: inode table overflow".to_string()))?;
    let meta_blocks = meta_bytes.div_ceil(EROFS_BLOCK_SIZE);
    let mut next_block = 1u32
        .checked_add(u32::try_from(meta_blocks).map_err(|_| {
            VaultError::Corrupt("nbd erofs layout: inode table exceeds u32 blocks".to_string())
        })?)
        .ok_or_else(|| VaultError::Corrupt("nbd erofs layout: block count overflow".to_string()))?;
    for node in &mut nodes {
        if node.size == 0 {
            node.blocks = 0;
            node.start_block = 0;
            continue;
        }
        let blocks = node.size.div_ceil(EROFS_BLOCK_SIZE as u64);
        node.blocks = u32::try_from(blocks)
            .map_err(|_| VaultError::Corrupt("nbd erofs layout: file too large".to_string()))?;
        node.start_block = next_block;
        next_block = next_block.checked_add(node.blocks).ok_or_else(|| {
            VaultError::Corrupt("nbd erofs layout: block count overflow".to_string())
        })?;
    }
    let total_blocks = next_block;
    let root_nid = u16::try_from(nodes[root_idx].nid)
        .map_err(|_| VaultError::Corrupt("nbd erofs layout: root NID overflow".to_string()))?;
    let mut block0 = vec![0u8; EROFS_BLOCK_SIZE];
    let sb = encode_superblock(root_nid, nodes.len() as u64, total_blocks);
    block0[EROFS_SUPERBLOCK_OFFSET..EROFS_SUPERBLOCK_OFFSET + 128].copy_from_slice(&sb);
    let crc = crc32c(EROFS_SB_CHKSUM_SEED, &block0[EROFS_SUPERBLOCK_OFFSET + 8..]);
    block0[EROFS_SUPERBLOCK_OFFSET + 4..EROFS_SUPERBLOCK_OFFSET + 8]
        .copy_from_slice(&crc.to_le_bytes());
    let mut meta = vec![0u8; meta_blocks * EROFS_BLOCK_SIZE];
    for (i, node) in nodes.iter().enumerate() {
        let off = EROFS_INODE_EXTENDED_LEN * (i + 1);
        let seq = u32::try_from(i + 1)
            .map_err(|_| VaultError::Corrupt("nbd erofs layout: inode sequence".to_string()))?;
        meta[off..off + EROFS_INODE_EXTENDED_LEN].copy_from_slice(&encode_inode(node, seq));
    }
    Ok(ErofsLayout {
        nodes,
        block0,
        meta,
        erofs_bytes: u64::from(total_blocks) * EROFS_BLOCK_SIZE as u64,
        files,
        logical_bytes,
    })
}

fn effective_tier(registry: &LocatorRegistry, record: &VaultSlabRecord) -> RetrievalTier {
    let class_tier = RetrievalTier::from_storage_class(record.storage_class);
    match registry.pick_locator(&record.locators) {
        Some((_, tier)) => tier.max(class_tier),
        None => class_tier,
    }
}

fn snapshot_slabs(nodes: &[ErofsNode], index: &VaultIndex) -> BTreeSet<SlabId> {
    let mut slabs = BTreeSet::new();
    for node in nodes {
        if let ContentHandle::SliceMap(slices) = &node.inode.content_handle {
            for slice in slices {
                if let Some(slab) = index.slab_of(slice.drop_id.as_bytes()) {
                    slabs.insert(slab);
                }
            }
        }
    }
    slabs
}

fn project_cost(
    index: &VaultIndex,
    registry: &LocatorRegistry,
    slabs: &BTreeSet<SlabId>,
) -> crate::tier::CostEstimate {
    let mut usage = Vec::with_capacity(slabs.len());
    for slab in slabs {
        let Some(record) = index.slab_record(slab) else {
            continue;
        };
        let tier = effective_tier(registry, record);
        let bytes = registry.slab_length(&record.locators).unwrap_or(0);
        usage.push((tier, bytes, 1));
    }
    registry.cost_model().estimate(&usage)
}

/// On-the-fly GPT + EROFS disk image over a snapshot's slab source.
struct SnapshotDiskImage {
    snapshot: u64,
    nodes: Vec<ErofsNode>,
    /// Indices into `nodes` for nodes with data blocks, in disk order.
    data_nodes: Vec<usize>,
    block0: Vec<u8>,
    meta: Vec<u8>,
    erofs_bytes: u64,
    partition_offset: u64,
    partition_bytes: u64,
    primary: Vec<u8>,
    backup: Vec<u8>,
    backup_offset: u64,
    disk_bytes: u64,
    files: u64,
    logical_bytes: u64,
    disk_guid: String,
    partition_guid: String,
    source: Arc<LocatorSlabSource>,
    index: Arc<VaultIndex>,
    registry: Arc<LocatorRegistry>,
    ceiling: Option<RetrievalTier>,
    dry_run: bool,
    projected_cost: crate::tier::CostEstimate,
}

impl SnapshotDiskImage {
    fn load(vault_dir: &Path, options: &NbdOptions) -> Result<Self> {
        let choice = resolve_snapshot(vault_dir, SnapshotSelector::Seq(options.snapshot))?;
        let manifest_path = vault_dir.join("snapshots").join(&choice.name);
        let manifest = std::fs::read(&manifest_path)?;
        let (blob, root_inode) = crate::vault::parse_manifest_at(&manifest, vault_dir)?;
        let manifest_digest = Sha256::digest(&manifest);
        let key = load_master_key(vault_dir, options.identity.as_deref())?;
        let ring = load_drop_keyring(vault_dir, options.identity.as_deref())?;

        let index_path = vault_dir.join(INDEX_FILE);
        let index_bytes = std::fs::read(&index_path).map_err(|error| {
            VaultError::Corrupt(format!("cannot read {}: {error}", index_path.display()))
        })?;
        let index = VaultIndex::deserialize(&index_bytes)
            .map_err(|error| VaultError::Corrupt(format!("{INDEX_FILE}: {error}")))?;
        let tier_config = crate::tier::TierConfig::load(vault_dir)?;
        let ceiling = options
            .max_retrieval_tier
            .or(tier_config.max_retrieval_tier);
        let mut registry = LocatorRegistry::for_vault(vault_dir);
        registry.set_ceiling(ceiling);
        let registry = Arc::new(registry);
        let index = Arc::new(index);
        let hydration = Arc::new(HydrationCache::ephemeral());
        let mut source =
            LocatorSlabSource::new(Arc::clone(&index), Arc::clone(&registry), hydration);
        if let Some(key) = key {
            source = source.with_master_key(key);
        }
        if let Some(ring) = ring {
            source = source.with_drop_keyring(ring);
        }
        let source = Arc::new(source);

        let layout = build_erofs_layout(&blob, root_inode)?;
        let partition_bytes = layout.erofs_bytes.div_ceil(4096) * 4096;
        let disk = vm_export::disk_layout(&manifest_digest, partition_bytes)?;
        let slabs = snapshot_slabs(&layout.nodes, &index);
        let projected_cost = project_cost(&index, &registry, &slabs);
        let data_nodes = layout
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| node.blocks > 0)
            .map(|(i, _)| i)
            .collect();

        Ok(Self {
            snapshot: options.snapshot,
            nodes: layout.nodes,
            data_nodes,
            block0: layout.block0,
            meta: layout.meta,
            erofs_bytes: layout.erofs_bytes,
            partition_offset: disk.partition_offset,
            partition_bytes: disk.partition_bytes,
            primary: disk.primary,
            backup: disk.backup,
            backup_offset: disk.backup_offset,
            disk_bytes: disk.disk_bytes,
            files: layout.files,
            logical_bytes: layout.logical_bytes,
            disk_guid: disk.disk_guid,
            partition_guid: disk.partition_guid,
            source,
            index,
            registry,
            ceiling,
            dry_run: options.dry_run,
            projected_cost,
        })
    }

    fn size(&self) -> u64 {
        self.disk_bytes
    }

    fn read_into(&self, offset: u64, buf: &mut [u8]) -> std::result::Result<(), ImageReadError> {
        buf.fill(0);
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(ImageReadError::OutOfRange)?;
        if end > self.disk_bytes {
            return Err(ImageReadError::OutOfRange);
        }
        copy_overlap(&self.primary, 0, offset, buf);
        let partition_start = self.partition_offset;
        let partition_end = partition_start + self.erofs_bytes;
        if end > partition_start && offset < partition_end {
            let from = partition_start.max(offset);
            let to = partition_end.min(end);
            let dst = &mut buf[(from - offset) as usize..(to - offset) as usize];
            self.read_erofs_into(from - partition_start, dst)?;
        }
        copy_overlap(&self.backup, self.backup_offset, offset, buf);
        Ok(())
    }

    fn read_erofs_into(
        &self,
        offset: u64,
        buf: &mut [u8],
    ) -> std::result::Result<(), ImageReadError> {
        let end = offset + buf.len() as u64;
        let block0_end = EROFS_BLOCK_SIZE as u64;
        if offset < block0_end && end > 0 {
            let from = offset;
            let to = block0_end.min(end);
            buf[..(to - from) as usize].copy_from_slice(&self.block0[from as usize..to as usize]);
        }
        let meta_start = block0_end;
        let meta_end = meta_start + self.meta.len() as u64;
        if end > meta_start && offset < meta_end {
            let from = meta_start.max(offset);
            let to = meta_end.min(end);
            let dst = &mut buf[(from - offset) as usize..(to - offset) as usize];
            dst.copy_from_slice(
                &self.meta[(from - meta_start) as usize..(to - meta_start) as usize],
            );
        }
        if end <= meta_end || self.data_nodes.is_empty() {
            return Ok(());
        }
        let first = self
            .data_nodes
            .partition_point(|&i| self.nodes[i].erofs_end() <= offset);
        for &index in &self.data_nodes[first..] {
            let node = &self.nodes[index];
            let node_start = node.erofs_start();
            if node_start >= end {
                break;
            }
            let node_end = node.erofs_end();
            if node_end <= offset {
                continue;
            }
            let from = node_start.max(offset);
            let to = node_end.min(end);
            let dst = &mut buf[(from - offset) as usize..(to - offset) as usize];
            self.read_node_into(node, from - node_start, dst)?;
        }
        Ok(())
    }

    fn read_node_into(
        &self,
        node: &ErofsNode,
        node_offset: u64,
        dst: &mut [u8],
    ) -> std::result::Result<(), ImageReadError> {
        if node_offset >= node.size || dst.is_empty() {
            return Ok(());
        }
        let avail =
            usize::try_from((node.size - node_offset).min(dst.len() as u64)).unwrap_or(dst.len());
        let dst = &mut dst[..avail];
        match node.kind {
            ErofsKind::Dir => {
                let start = node_offset as usize;
                dst.copy_from_slice(&node.dir_data[start..start + avail]);
            }
            ErofsKind::Symlink => {
                if let ContentHandle::Symlink(target) = &node.inode.content_handle {
                    copy_overlap(target.as_bytes(), 0, node_offset, dst);
                }
            }
            ErofsKind::File => self.read_file_range(&node.inode, node_offset, dst)?,
            _ => {}
        }
        Ok(())
    }

    fn read_file_range(
        &self,
        inode: &Inode,
        file_offset: u64,
        buf: &mut [u8],
    ) -> std::result::Result<(), ImageReadError> {
        match &inode.content_handle {
            ContentHandle::InlineData(data) => {
                copy_overlap(data, 0, file_offset, buf);
                Ok(())
            }
            ContentHandle::SliceMap(slices) => self.read_slice_map(slices, file_offset, buf),
            _ => Ok(()),
        }
    }

    fn read_slice_map(
        &self,
        slices: &[SliceRef],
        file_offset: u64,
        buf: &mut [u8],
    ) -> std::result::Result<(), ImageReadError> {
        let end = file_offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| ImageReadError::Backend("file range overflow".to_string()))?;
        let first = slices.partition_point(|slice| slice.file_byte_end <= file_offset);
        let mut work: Vec<(SliceRef, u64, usize, usize)> = Vec::new();
        let mut slabs = BTreeSet::new();
        for slice in &slices[first..] {
            if slice.file_byte_start >= end {
                break;
            }
            let from = slice.file_byte_start.max(file_offset);
            let to = slice.file_byte_end.min(end);
            if to <= from {
                continue;
            }
            let slice_len = u64::from(slice.drop_byte_len);
            let within = from - slice.file_byte_start;
            if within >= slice_len {
                return Err(ImageReadError::Backend(format!(
                    "file slice offset {within} outside drop slice length {slice_len}"
                )));
            }
            let take = (to - from).min(slice_len - within);
            let len = usize::try_from(take)
                .map_err(|_| ImageReadError::Backend("slice length overflow".to_string()))?;
            let drop_off = u64::from(slice.drop_byte_start) + within;
            let dest = usize::try_from(from - file_offset)
                .map_err(|_| ImageReadError::Backend("slice destination overflow".to_string()))?;
            let slab = self
                .index
                .slab_of(slice.drop_id.as_bytes())
                .ok_or_else(|| {
                    ImageReadError::Backend(format!(
                        "drop {:02x?} not in any slab",
                        &slice.drop_id.as_bytes()[..4]
                    ))
                })?;
            slabs.insert(slab);
            work.push((*slice, drop_off, len, dest));
        }
        self.check_gate(&slabs)?;
        for (slice, drop_off, len, dest) in work {
            let decoded = self
                .source
                .slice_plaintext(slice.drop_id.as_bytes(), drop_off, len)
                .ok_or_else(|| {
                    ImageReadError::Backend(format!(
                        "drop {:02x?} not in any slab",
                        &slice.drop_id.as_bytes()[..4]
                    ))
                })?
                .map_err(|error| ImageReadError::Backend(format!("decode drop: {error}")))?;
            let bytes = decoded.as_slice();
            if bytes.len() != len {
                return Err(ImageReadError::Backend(format!(
                    "short decode: got {} bytes, expected {len}",
                    bytes.len()
                )));
            }
            buf[dest..dest + len].copy_from_slice(bytes);
        }
        Ok(())
    }

    fn check_gate(&self, slabs: &BTreeSet<SlabId>) -> std::result::Result<(), ImageReadError> {
        if slabs.is_empty() || (!self.dry_run && self.ceiling.is_none()) {
            return Ok(());
        }
        let mut usage = Vec::with_capacity(slabs.len());
        let mut tiers = Vec::with_capacity(slabs.len());
        for slab in slabs {
            let Some(record) = self.index.slab_record(slab) else {
                return Err(ImageReadError::Backend(format!(
                    "slab {} not in vault index",
                    encode_slab_id(slab)
                )));
            };
            let tier = effective_tier(&self.registry, record);
            let bytes = self.registry.slab_length(&record.locators).unwrap_or(0);
            usage.push((tier, bytes, 1));
            tiers.push((*slab, tier));
        }
        let estimate = self.registry.cost_model().estimate(&usage);
        for (slab, tier) in tiers {
            if let Some(ceiling) = self.ceiling {
                if tier > ceiling {
                    return Err(ImageReadError::CostGate(format!(
                        "retrieval tier ceiling exceeded: slab {} requires {tier} retrieval but the ceiling is {ceiling}; {}",
                        encode_slab_id(&slab),
                        estimate.render()
                    )));
                }
            }
            if self.dry_run && tier > RetrievalTier::Hot {
                return Err(ImageReadError::CostGate(format!(
                    "dry-run cost gate: reading a {tier}-tier slab is refused; {}",
                    estimate.render()
                )));
            }
        }
        Ok(())
    }
}

/// Copy the intersections of `src` placed at `src_base` into `buf`
/// which covers `[buf_base, buf_base + buf.len())`.
fn copy_overlap(src: &[u8], src_base: u64, buf_base: u64, buf: &mut [u8]) {
    if src.is_empty() || buf.is_empty() {
        return;
    }
    let src_end = src_base.saturating_add(src.len() as u64);
    let buf_end = buf_base.saturating_add(buf.len() as u64);
    let from = src_base.max(buf_base);
    let to = src_end.min(buf_end);
    if to <= from {
        return;
    }
    let src_start = (from - src_base) as usize;
    let src_stop = (to - src_base) as usize;
    let dst_start = (from - buf_base) as usize;
    let dst_stop = dst_start + (src_stop - src_start);
    buf[dst_start..dst_stop].copy_from_slice(&src[src_start..src_stop]);
}

// ---------------------------------------------------------------------------
// Protocol framing and handshake.
// ---------------------------------------------------------------------------

struct Negotiated {
    structured: bool,
}

struct SessionCtx {
    image: Arc<SnapshotDiskImage>,
    export_name: String,
    auth_token: Option<SecretString>,
}

struct ExportRequest {
    name: String,
    info_requests: Vec<u16>,
}

fn export_name_matches(name: &str, export_name: &str, snapshot: u64) -> bool {
    name.is_empty() || name == export_name || name == format!("snapshot-{snapshot}")
}

fn transmission_flags(structured: bool) -> u16 {
    let mut flags = NBD_FLAG_HAS_FLAGS | NBD_FLAG_READ_ONLY | NBD_FLAG_SEND_FLUSH;
    if structured {
        flags |= NBD_FLAG_SEND_DF;
    }
    flags
}

fn parse_export_request(payload: &[u8]) -> Option<ExportRequest> {
    if payload.len() < 6 {
        return None;
    }
    let name_len = u32::from_be_bytes(payload[0..4].try_into().expect("4 bytes")) as usize;
    let names_end = 4usize.checked_add(name_len)?;
    let count_end = names_end.checked_add(2)?;
    if count_end > payload.len() {
        return None;
    }
    let name = String::from_utf8_lossy(&payload[4..names_end]).into_owned();
    let count = u16::from_be_bytes(payload[names_end..count_end].try_into().expect("2 bytes"));
    let mut position = count_end;
    let mut info_requests = Vec::with_capacity(usize::from(count).min(payload.len() / 4));
    for _ in 0..count {
        let entry_end = position.checked_add(4)?;
        if entry_end > payload.len() {
            return None;
        }
        let info_type =
            u16::from_be_bytes(payload[position..position + 2].try_into().expect("2 bytes"));
        let info_len = u16::from_be_bytes(
            payload[position + 2..position + 4]
                .try_into()
                .expect("2 bytes"),
        ) as usize;
        let next = entry_end.checked_add(info_len)?;
        if next > payload.len() {
            return None;
        }
        info_requests.push(info_type);
        position = next;
    }
    if position != payload.len() {
        return None;
    }
    Some(ExportRequest {
        name,
        info_requests,
    })
}

fn send_greeting<S: Write>(stream: &mut S) -> io::Result<()> {
    let mut greeting = [0u8; 18];
    greeting[0..8].copy_from_slice(b"NBDMAGIC");
    greeting[8..16].copy_from_slice(b"IHAVEOPT");
    greeting[16..18].copy_from_slice(&(NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES).to_be_bytes());
    stream.write_all(&greeting)
}

fn send_opt_reply<S: Write>(
    stream: &mut S,
    option: u32,
    reply_type: u32,
    payload: &[u8],
) -> io::Result<()> {
    let mut header = [0u8; 20];
    header[0..8].copy_from_slice(&NBD_REPLY_MAGIC.to_be_bytes());
    header[8..12].copy_from_slice(&option.to_be_bytes());
    header[12..16].copy_from_slice(&reply_type.to_be_bytes());
    header[16..20].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)
}

fn send_info_reply<S: Write>(
    stream: &mut S,
    option: u32,
    info_type: u16,
    data: &[u8],
) -> io::Result<()> {
    let mut payload = Vec::with_capacity(2 + data.len());
    payload.extend_from_slice(&info_type.to_be_bytes());
    payload.extend_from_slice(data);
    send_opt_reply(stream, option, NBD_REP_INFO, &payload)
}

fn send_export_info_replies<S: Write>(
    stream: &mut S,
    option: u32,
    info_requests: &[u16],
    image: &SnapshotDiskImage,
    export_name: &str,
    structured: bool,
) -> io::Result<()> {
    let mut export = Vec::with_capacity(10);
    export.extend_from_slice(&image.size().to_be_bytes());
    export.extend_from_slice(&transmission_flags(structured).to_be_bytes());
    send_info_reply(stream, option, NBD_INFO_EXPORT, &export)?;
    for &info_type in info_requests {
        match info_type {
            NBD_INFO_BLOCK_SIZE => {
                let mut block = Vec::with_capacity(12);
                block.extend_from_slice(&1u32.to_be_bytes());
                block.extend_from_slice(&(EROFS_BLOCK_SIZE as u32).to_be_bytes());
                block.extend_from_slice(&NBD_MAX_READ_BYTES.to_be_bytes());
                send_info_reply(stream, option, NBD_INFO_BLOCK_SIZE, &block)?;
            }
            NBD_INFO_NAME => {
                send_info_reply(stream, option, NBD_INFO_NAME, export_name.as_bytes())?;
            }
            NBD_INFO_DESCRIPTION => {
                let description = format!("Limnium snapshot {} (read-only)", image.snapshot);
                send_info_reply(stream, option, NBD_INFO_DESCRIPTION, description.as_bytes())?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn handshake<S: Read + Write>(
    stream: &mut S,
    image: &SnapshotDiskImage,
    export_name: &str,
) -> io::Result<Option<Negotiated>> {
    send_greeting(stream)?;
    stream.flush()?;
    let mut flags_bytes = [0u8; 4];
    stream.read_exact(&mut flags_bytes)?;
    let client_flags = u32::from_be_bytes(flags_bytes);
    if client_flags & !(NBD_FLAG_C_FIXED_NEWSTYLE | NBD_FLAG_C_NO_ZEROES) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown client handshake flags",
        ));
    }
    if client_flags & NBD_FLAG_C_FIXED_NEWSTYLE == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "fixed newstyle handshake required",
        ));
    }
    let no_zeroes = client_flags & NBD_FLAG_C_NO_ZEROES != 0;
    let mut structured = false;
    loop {
        let mut header = [0u8; 16];
        if let Err(error) = stream.read_exact(&mut header) {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                return Ok(None);
            }
            return Err(error);
        }
        if &header[0..8] != b"IHAVEOPT" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad option magic",
            ));
        }
        let option = u32::from_be_bytes(header[8..12].try_into().expect("4 bytes"));
        let length = u32::from_be_bytes(header[12..16].try_into().expect("4 bytes"));
        if length > MAX_OPTION_PAYLOAD {
            let _ = send_opt_reply(stream, option, NBD_REP_ERR_TOO_BIG, &[]);
            let _ = stream.flush();
            return Ok(None);
        }
        let mut payload = vec![0u8; length as usize];
        stream.read_exact(&mut payload)?;
        match option {
            NBD_OPT_EXPORT_NAME => {
                let name = String::from_utf8_lossy(&payload);
                if !export_name_matches(&name, export_name, image.snapshot) {
                    return Ok(None);
                }
                let mut reply = Vec::with_capacity(10 + if no_zeroes { 0 } else { 124 });
                reply.extend_from_slice(&image.size().to_be_bytes());
                reply.extend_from_slice(&transmission_flags(structured).to_be_bytes());
                if !no_zeroes {
                    reply.resize(reply.len() + 124, 0);
                }
                stream.write_all(&reply)?;
                stream.flush()?;
                return Ok(Some(Negotiated { structured }));
            }
            NBD_OPT_ABORT => {
                if payload.is_empty() {
                    send_opt_reply(stream, option, NBD_REP_ACK, &[])?;
                    stream.flush()?;
                    return Ok(None);
                }
                send_opt_reply(stream, option, NBD_REP_ERR_INVALID, &[])?;
            }
            NBD_OPT_LIST => {
                if payload.is_empty() {
                    let name = export_name.as_bytes();
                    let mut server = Vec::with_capacity(4 + name.len());
                    server.extend_from_slice(&(name.len() as u32).to_be_bytes());
                    server.extend_from_slice(name);
                    send_opt_reply(stream, option, NBD_REP_SERVER, &server)?;
                    send_opt_reply(stream, option, NBD_REP_ACK, &[])?;
                } else {
                    send_opt_reply(stream, option, NBD_REP_ERR_INVALID, &[])?;
                }
            }
            NBD_OPT_STRUCTURED_REPLY => {
                if payload.is_empty() {
                    structured = true;
                    send_opt_reply(stream, option, NBD_REP_ACK, &[])?;
                } else {
                    send_opt_reply(stream, option, NBD_REP_ERR_INVALID, &[])?;
                }
            }
            NBD_OPT_INFO | NBD_OPT_GO => {
                let Some(request) = parse_export_request(&payload) else {
                    send_opt_reply(stream, option, NBD_REP_ERR_INVALID, &[])?;
                    stream.flush()?;
                    continue;
                };
                if !export_name_matches(&request.name, export_name, image.snapshot) {
                    send_opt_reply(stream, option, NBD_REP_ERR_UNKNOWN, &[])?;
                    stream.flush()?;
                    continue;
                }
                send_export_info_replies(
                    stream,
                    option,
                    &request.info_requests,
                    image,
                    export_name,
                    structured,
                )?;
                send_opt_reply(stream, option, NBD_REP_ACK, &[])?;
                if option == NBD_OPT_GO {
                    stream.flush()?;
                    return Ok(Some(Negotiated { structured }));
                }
            }
            _ => {
                send_opt_reply(stream, option, NBD_REP_ERR_UNSUP, &[])?;
            }
        }
        stream.flush()?;
    }
}

// ---------------------------------------------------------------------------
// Transmission phase.
// ---------------------------------------------------------------------------

fn write_simple_success<S: Write>(stream: &mut S, handle: u64) -> io::Result<()> {
    let mut header = [0u8; 16];
    header[0..4].copy_from_slice(&NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
    header[8..16].copy_from_slice(&handle.to_be_bytes());
    stream.write_all(&header)
}

fn write_error<S: Write>(
    stream: &mut S,
    handle: u64,
    negotiated: &Negotiated,
    error: u32,
    message: &str,
) -> io::Result<()> {
    let bytes = message.as_bytes();
    let len = bytes.len().min(1024);
    if negotiated.structured {
        let mut header = [0u8; 20];
        header[0..4].copy_from_slice(&NBD_STRUCTURED_REPLY_MAGIC.to_be_bytes());
        header[4..6].copy_from_slice(&NBD_REPLY_FLAG_DONE.to_be_bytes());
        header[6..8].copy_from_slice(&NBD_REPLY_TYPE_ERROR.to_be_bytes());
        header[8..16].copy_from_slice(&handle.to_be_bytes());
        header[16..20].copy_from_slice(&(6u32 + len as u32).to_be_bytes());
        stream.write_all(&header)?;
        stream.write_all(&error.to_be_bytes())?;
        stream.write_all(&(len as u16).to_be_bytes())?;
        stream.write_all(&bytes[..len])?;
    } else {
        let mut header = [0u8; 16];
        header[0..4].copy_from_slice(&NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
        header[4..8].copy_from_slice(&error.to_be_bytes());
        header[8..16].copy_from_slice(&handle.to_be_bytes());
        stream.write_all(&header)?;
    }
    Ok(())
}

fn drain_payload<S: Read>(stream: &mut S, length: u32) -> io::Result<()> {
    let mut remaining = u64::from(length);
    let mut buffer = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        stream.read_exact(&mut buffer[..want])?;
        remaining -= want as u64;
    }
    Ok(())
}

fn handle_read<S: Read + Write>(
    stream: &mut S,
    image: &SnapshotDiskImage,
    negotiated: &Negotiated,
    handle: u64,
    flags: u16,
    offset: u64,
    length: u32,
) -> io::Result<()> {
    let allowed_flags = if negotiated.structured {
        NBD_CMD_FLAG_DF
    } else {
        0
    };
    if flags & !allowed_flags != 0 {
        return write_error(stream, handle, negotiated, NBD_EINVAL, "invalid read flags");
    }
    if length == 0 {
        return write_error(stream, handle, negotiated, NBD_EINVAL, "zero-length read");
    }
    if length > NBD_MAX_READ_BYTES {
        return write_error(
            stream,
            handle,
            negotiated,
            NBD_EINVAL,
            "read length exceeds maximum",
        );
    }
    let Some(end) = offset.checked_add(u64::from(length)) else {
        return write_error(stream, handle, negotiated, NBD_EINVAL, "read out of range");
    };
    if end > image.size() {
        return write_error(stream, handle, negotiated, NBD_EINVAL, "read out of range");
    }
    let Ok(len) = usize::try_from(length) else {
        return write_error(
            stream,
            handle,
            negotiated,
            NBD_EINVAL,
            "read length overflow",
        );
    };
    let mut buffer = vec![0u8; len];
    match image.read_into(offset, &mut buffer) {
        Ok(()) => {}
        Err(ImageReadError::OutOfRange) => {
            return write_error(stream, handle, negotiated, NBD_EINVAL, "read out of range")
        }
        Err(ImageReadError::CostGate(message)) => {
            return write_error(stream, handle, negotiated, NBD_EPERM, &message)
        }
        Err(ImageReadError::Backend(message)) => {
            return write_error(stream, handle, negotiated, NBD_EIO, &message)
        }
    }
    if negotiated.structured {
        let mut header = [0u8; 20];
        header[0..4].copy_from_slice(&NBD_STRUCTURED_REPLY_MAGIC.to_be_bytes());
        header[4..6].copy_from_slice(&NBD_REPLY_FLAG_DONE.to_be_bytes());
        header[6..8].copy_from_slice(&NBD_REPLY_TYPE_OFFSET_DATA.to_be_bytes());
        header[8..16].copy_from_slice(&handle.to_be_bytes());
        let payload_len = u32::try_from(len + 8).unwrap_or(u32::MAX);
        header[16..20].copy_from_slice(&payload_len.to_be_bytes());
        stream.write_all(&header)?;
        stream.write_all(&offset.to_be_bytes())?;
        stream.write_all(&buffer)?;
    } else {
        let mut header = [0u8; 16];
        header[0..4].copy_from_slice(&NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
        header[8..16].copy_from_slice(&handle.to_be_bytes());
        stream.write_all(&header)?;
        stream.write_all(&buffer)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn transmission<S: Read + Write>(
    stream: &mut S,
    image: &SnapshotDiskImage,
    negotiated: &Negotiated,
) -> io::Result<()> {
    loop {
        let mut header = [0u8; 28];
        let mut first = [0u8; 1];
        if stream.read(&mut first)? == 0 {
            return Ok(());
        }
        header[0] = first[0];
        stream.read_exact(&mut header[1..])?;
        let magic = u32::from_be_bytes(header[0..4].try_into().expect("4 bytes"));
        if magic != NBD_REQUEST_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad request magic",
            ));
        }
        let flags = u16::from_be_bytes(header[4..6].try_into().expect("2 bytes"));
        let command = u16::from_be_bytes(header[6..8].try_into().expect("2 bytes"));
        let handle = u64::from_be_bytes(header[8..16].try_into().expect("8 bytes"));
        let offset = u64::from_be_bytes(header[16..24].try_into().expect("8 bytes"));
        let length = u32::from_be_bytes(header[24..28].try_into().expect("4 bytes"));
        match command {
            NBD_CMD_DISC => return Ok(()),
            NBD_CMD_WRITE => {
                if u64::from(length) > MAX_DISCARD_WRITE {
                    write_error(
                        stream,
                        handle,
                        negotiated,
                        NBD_EPERM,
                        "read-only export: writes are not permitted",
                    )?;
                    return Ok(());
                }
                drain_payload(stream, length)?;
                write_error(
                    stream,
                    handle,
                    negotiated,
                    NBD_EPERM,
                    "read-only export: writes are not permitted",
                )?;
            }
            NBD_CMD_TRIM | NBD_CMD_WRITE_ZEROES => {
                write_error(
                    stream,
                    handle,
                    negotiated,
                    NBD_EPERM,
                    "read-only export: writes are not permitted",
                )?;
            }
            NBD_CMD_FLUSH => write_simple_success(stream, handle)?,
            NBD_CMD_CACHE => {
                if offset
                    .checked_add(u64::from(length))
                    .is_some_and(|end| end <= image.size())
                {
                    write_simple_success(stream, handle)?;
                } else {
                    write_error(
                        stream,
                        handle,
                        negotiated,
                        NBD_EINVAL,
                        "cache request out of range",
                    )?;
                }
            }
            NBD_CMD_READ => {
                handle_read(stream, image, negotiated, handle, flags, offset, length)?;
            }
            NBD_CMD_BLOCK_STATUS => {
                let message = if negotiated.structured {
                    "block status is not supported"
                } else {
                    "block status requires structured replies"
                };
                let code = if negotiated.structured {
                    NBD_ENOTSUP
                } else {
                    NBD_EINVAL
                };
                write_error(stream, handle, negotiated, code, message)?;
            }
            _ => {
                write_error(
                    stream,
                    handle,
                    negotiated,
                    NBD_EINVAL,
                    "unsupported command",
                )?;
            }
        }
        stream.flush()?;
    }
}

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

/// Read and validate the TCP bearer-token preamble (`Bearer <token>\n`).
/// Returns `Ok(false)` on any mismatch; callers close before sending
/// any handshake bytes.
fn read_auth_preamble<S: Read>(stream: &mut S, expected: &str) -> io::Result<bool> {
    let mut token = Vec::new();
    let mut prefix_pos = 0usize;
    loop {
        let mut byte = [0u8; 1];
        let read = stream.read(&mut byte)?;
        if read == 0 {
            return Ok(false);
        }
        let value = byte[0];
        if prefix_pos < AUTH_PREFIX.len() {
            if value != AUTH_PREFIX[prefix_pos] {
                return Ok(false);
            }
            prefix_pos += 1;
            continue;
        }
        if value == b'\n' {
            if token.last() == Some(&b'\r') {
                token.pop();
            }
            return Ok(constant_time_eq(&token, expected.as_bytes()));
        }
        if token.len() >= MAX_AUTH_LINE {
            return Ok(false);
        }
        token.push(value);
    }
}

enum BoundListener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixListener),
}

fn accept_loop(listener: &BoundListener, ctx: &Arc<SessionCtx>, stop: &Arc<AtomicBool>) {
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match &listener {
            BoundListener::Tcp(listener) => match listener.accept() {
                Ok((stream, _peer)) => {
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    let ctx = Arc::clone(ctx);
                    thread::spawn(move || {
                        let _ = handle_tcp_connection(stream, &ctx);
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            },
            #[cfg(unix)]
            BoundListener::Unix(listener) => match listener.accept() {
                Ok((stream, _peer)) => {
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    let ctx = Arc::clone(ctx);
                    thread::spawn(move || {
                        let _ = handle_unix_connection(stream, &ctx);
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            },
        }
    }
}

fn handle_tcp_connection(mut stream: TcpStream, ctx: &SessionCtx) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    if let Some(token) = ctx.auth_token.as_ref() {
        if !read_auth_preamble(&mut stream, token.expose())? {
            return Ok(());
        }
    }
    let Some(negotiated) = handshake(&mut stream, &ctx.image, &ctx.export_name)? else {
        return Ok(());
    };
    let _ = stream.set_read_timeout(None);
    transmission(&mut stream, &ctx.image, &negotiated)
}

#[cfg(unix)]
fn handle_unix_connection(
    mut stream: std::os::unix::net::UnixStream,
    ctx: &SessionCtx,
) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let Some(negotiated) = handshake(&mut stream, &ctx.image, &ctx.export_name)? else {
        return Ok(());
    };
    let _ = stream.set_read_timeout(None);
    transmission(&mut stream, &ctx.image, &negotiated)
}

/// A running read-only NBD export. Dropping the handle stops the
/// accept loop and removes a Unix socket the server created.
pub struct NbdServer {
    info: NbdInfo,
    local_addr: Option<SocketAddr>,
    unix_path: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl fmt::Debug for NbdServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NbdServer")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

impl NbdServer {
    /// Load the snapshot image and start serving on `options.listen`.
    ///
    /// # Errors
    ///
    /// Returns snapshot/manifest/index/key errors, listener bind errors,
    /// or Unix-socket permission errors before any client is served.
    #[allow(clippy::too_many_lines)]
    pub fn start(vault_dir: &Path, options: &NbdOptions) -> Result<Self> {
        let image = Arc::new(SnapshotDiskImage::load(vault_dir, options)?);
        let export_name = if options.export_name.trim().is_empty() {
            NBD_DEFAULT_EXPORT_NAME.to_string()
        } else {
            options.export_name.trim().to_string()
        };
        let stop = Arc::new(AtomicBool::new(false));
        let (listener, local_addr, unix_path, listen_text, auth_token) = match &options.listen {
            NbdListen::Tcp(spec) => {
                let listener = TcpListener::bind(spec)
                    .map_err(|error| VaultError::Corrupt(format!("cannot bind {spec}: {error}")))?;
                listener.set_nonblocking(true).map_err(|error| {
                    VaultError::Corrupt(format!("cannot configure listener {spec}: {error}"))
                })?;
                let addr = listener.local_addr().map_err(|error| {
                    VaultError::Corrupt(format!("cannot read local_addr for {spec}: {error}"))
                })?;
                (
                    BoundListener::Tcp(listener),
                    Some(addr),
                    None,
                    addr.to_string(),
                    options.auth_token.clone(),
                )
            }
            NbdListen::Unix(path) => {
                #[cfg(unix)]
                {
                    let listener =
                        std::os::unix::net::UnixListener::bind(path).map_err(|error| {
                            VaultError::Corrupt(format!(
                                "cannot bind unix:{}: {error}",
                                path.display()
                            ))
                        })?;
                    let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o600);
                    if let Err(error) = std::fs::set_permissions(path, permissions) {
                        let _ = std::fs::remove_file(path);
                        return Err(VaultError::Corrupt(format!(
                            "cannot restrict unix:{} to owner-only: {error}",
                            path.display()
                        )));
                    }
                    listener.set_nonblocking(true).map_err(|error| {
                        let _ = std::fs::remove_file(path);
                        VaultError::Corrupt(format!(
                            "cannot configure unix:{}: {error}",
                            path.display()
                        ))
                    })?;
                    (
                        BoundListener::Unix(listener),
                        None,
                        Some(path.clone()),
                        format!("unix:{}", path.display()),
                        None,
                    )
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    return Err(VaultError::InvalidInput(
                        "Unix-socket NBD listeners are only supported on Unix".to_string(),
                    ));
                }
            }
        };
        let info = NbdInfo {
            snapshot: options.snapshot,
            export_name: export_name.clone(),
            listen: listen_text,
            size: image.size(),
            partition_offset: image.partition_offset,
            partition_bytes: image.partition_bytes,
            erofs_bytes: image.erofs_bytes,
            files: image.files,
            logical_bytes: image.logical_bytes,
            disk_guid: image.disk_guid.clone(),
            partition_guid: image.partition_guid.clone(),
            read_only: true,
            auth_required: auth_token.is_some(),
            dry_run: options.dry_run,
            max_retrieval_tier: image.ceiling.map(|tier| tier.as_str().to_string()),
            projected_cost: image.projected_cost.clone(),
        };
        let ctx = Arc::new(SessionCtx {
            image,
            export_name,
            auth_token,
        });
        let thread = {
            let ctx = Arc::clone(&ctx);
            let stop = Arc::clone(&stop);
            thread::spawn(move || accept_loop(&listener, &ctx, &stop))
        };
        Ok(Self {
            info,
            local_addr,
            unix_path,
            stop,
            thread: Some(thread),
        })
    }

    /// Summary of the running export (bound address, size, projected cost).
    #[must_use]
    pub fn info(&self) -> &NbdInfo {
        &self.info
    }

    /// Bound TCP address (useful with port `0`), or `None` for a Unix socket.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Bound Unix socket path, if any.
    #[must_use]
    pub fn unix_path(&self) -> Option<&Path> {
        self.unix_path.as_deref()
    }

    /// Stop accepting connections (idempotent).
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Some(path) = self.unix_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Block until the server is stopped (used by the CLI).
    pub fn wait(&self) {
        while !self.stop.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for NbdServer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn workdir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("limnium-nbd-{}-{name}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("workdir");
        dir
    }

    struct Guard(PathBuf);

    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(work: &Path, cold: bool) -> (crate::Vault, PathBuf) {
        let source = work.join("src");
        std::fs::create_dir_all(source.join("docs")).expect("docs");
        std::fs::create_dir_all(source.join("data")).expect("data");
        std::fs::write(
            source.join("docs/hello.txt"),
            b"hello from limnium nbd export\n",
        )
        .expect("hello");
        let mut payload = Vec::with_capacity(200 * 1024);
        let mut state: u32 = 0x1234_5678;
        for _ in 0..200 * 1024 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            payload.push((state >> 24) as u8);
        }
        std::fs::write(source.join("data/blob.bin"), &payload).expect("blob");
        #[cfg(unix)]
        std::os::unix::fs::symlink("docs/hello.txt", source.join("link.txt")).expect("symlink");
        let vault_dir = work.join("vault");
        let mut vault = crate::Vault::open(&vault_dir).expect("open");
        let options = crate::SnapshotOptions {
            slab_storage_class: cold.then_some(limnifs_core::slab_hints::STORAGE_CLASS_COLD),
            ..crate::SnapshotOptions::default()
        };
        vault.snapshot(&source, "nbd", &options).expect("snapshot");
        (vault, vault_dir)
    }

    fn expected_disk(vault: &mut crate::Vault, seq: u64) -> Vec<u8> {
        let manifest = vault.manifest_bytes(seq).expect("manifest");
        let digest = Sha256::digest(&manifest);
        let (blob, root) = crate::vault::parse_manifest_at(&manifest, vault.dir()).expect("parse");
        let mut erofs = Vec::new();
        vault
            .with_slab_source(|source| {
                limnifs_write::erofs::write_erofs(&blob, root, Some(source), &mut erofs)
                    .map_err(|error| crate::VaultError::Corrupt(format!("erofs: {error}")))?;
                // The NBD export serves the same EROFS bytes; the image
                // must pass the engine's verifier against the source (#274).
                limnifs_write::erofs::verify_erofs(&erofs, &blob, root, Some(source)).map_err(
                    |error| crate::VaultError::Corrupt(format!("erofs verify: {error}")),
                )?;
                Ok(())
            })
            .expect("erofs");
        let partition_bytes = (erofs.len() as u64).div_ceil(4096) * 4096;
        let disk = crate::vm_export::disk_layout(&digest, partition_bytes).expect("layout");
        let mut bytes = vec![0u8; disk.disk_bytes as usize];
        bytes[..disk.primary.len()].copy_from_slice(&disk.primary);
        let offset = disk.partition_offset as usize;
        bytes[offset..offset + erofs.len()].copy_from_slice(&erofs);
        let backup = disk.backup_offset as usize;
        bytes[backup..backup + disk.backup.len()].copy_from_slice(&disk.backup);
        bytes
    }

    fn start_tcp(vault_dir: &Path, options: NbdOptions) -> NbdServer {
        let options = NbdOptions {
            listen: NbdListen::Tcp("127.0.0.1:0".to_string()),
            ..options
        };
        NbdServer::start(vault_dir, &options).expect("start nbd server")
    }

    fn connect_tcp(addr: SocketAddr) -> TcpStream {
        let stream = TcpStream::connect(addr).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .expect("write timeout");
        stream
    }

    fn read_greeting(stream: &mut impl Read) -> u16 {
        let mut greeting = [0u8; 18];
        stream.read_exact(&mut greeting).expect("greeting");
        assert_eq!(&greeting[..8], b"NBDMAGIC");
        assert_eq!(&greeting[8..16], b"IHAVEOPT");
        u16::from_be_bytes(greeting[16..18].try_into().unwrap())
    }

    /// An unauthorized client must see the server close without any
    /// handshake bytes (EOF or a reset when the close races pending data).
    fn assert_rejected_without_handshake(stream: &mut impl Read) {
        let mut buf = [0u8; 18];
        match stream.read(&mut buf) {
            Ok(0) => {}
            Ok(read) => panic!("rejected client received {read} handshake bytes"),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::UnexpectedEof
                ) => {}
            Err(error) => panic!("unexpected read error after rejection: {error}"),
        }
    }

    fn send_client_flags(stream: &mut impl Write, flags: u32) {
        stream.write_all(&flags.to_be_bytes()).expect("flags");
        stream.flush().expect("flush");
    }

    fn send_opt(stream: &mut impl Write, option: u32, payload: &[u8]) {
        stream.write_all(b"IHAVEOPT").expect("opt magic");
        stream.write_all(&option.to_be_bytes()).expect("opt");
        stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .expect("opt len");
        stream.write_all(payload).expect("opt payload");
        stream.flush().expect("flush");
    }

    fn read_opt_reply(stream: &mut impl Read) -> (u32, u32, Vec<u8>) {
        let mut header = [0u8; 20];
        stream.read_exact(&mut header).expect("opt reply");
        assert_eq!(
            u64::from_be_bytes(header[0..8].try_into().unwrap()),
            NBD_REPLY_MAGIC
        );
        let option = u32::from_be_bytes(header[8..12].try_into().unwrap());
        let reply = u32::from_be_bytes(header[12..16].try_into().unwrap());
        let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).expect("opt payload");
        (option, reply, payload)
    }

    fn go_payload(name: &str, info: &[u16]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&(name.len() as u32).to_be_bytes());
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(&(info.len() as u16).to_be_bytes());
        for &ty in info {
            payload.extend_from_slice(&ty.to_be_bytes());
            payload.extend_from_slice(&0u16.to_be_bytes());
        }
        payload
    }

    struct Handshake {
        flags: u16,
        info_types: Vec<u16>,
    }

    fn negotiate(
        stream: &mut (impl Read + Write),
        name: &str,
        structured: bool,
        info: &[u16],
    ) -> Handshake {
        let handshake_flags = read_greeting(stream);
        assert_ne!(handshake_flags & NBD_FLAG_FIXED_NEWSTYLE, 0);
        send_client_flags(stream, NBD_FLAG_C_FIXED_NEWSTYLE | NBD_FLAG_C_NO_ZEROES);
        if structured {
            send_opt(stream, NBD_OPT_STRUCTURED_REPLY, &[]);
            let (option, reply, _) = read_opt_reply(stream);
            assert_eq!(option, NBD_OPT_STRUCTURED_REPLY);
            assert_eq!(reply, NBD_REP_ACK);
        }
        send_opt(stream, NBD_OPT_GO, &go_payload(name, info));
        let mut flags = 0u16;
        let mut info_types = Vec::new();
        loop {
            let (option, reply, payload) = read_opt_reply(stream);
            assert_eq!(option, NBD_OPT_GO);
            match reply {
                NBD_REP_INFO => {
                    assert!(payload.len() >= 2);
                    let info_type = u16::from_be_bytes(payload[0..2].try_into().unwrap());
                    info_types.push(info_type);
                    if info_type == NBD_INFO_EXPORT {
                        assert_eq!(payload.len(), 12);
                        flags = u16::from_be_bytes(payload[10..12].try_into().unwrap());
                    }
                }
                NBD_REP_ACK => break,
                other => panic!("unexpected GO reply 0x{other:x}"),
            }
        }
        Handshake { flags, info_types }
    }

    fn send_request(
        stream: &mut impl Write,
        flags: u16,
        command: u16,
        handle: u64,
        offset: u64,
        length: u32,
    ) {
        let mut request = [0u8; 28];
        request[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        request[4..6].copy_from_slice(&flags.to_be_bytes());
        request[6..8].copy_from_slice(&command.to_be_bytes());
        request[8..16].copy_from_slice(&handle.to_be_bytes());
        request[16..24].copy_from_slice(&offset.to_be_bytes());
        request[24..28].copy_from_slice(&length.to_be_bytes());
        stream.write_all(&request).expect("request");
        stream.flush().expect("flush");
    }

    fn read_simple_reply(stream: &mut impl Read) -> (u32, u64) {
        let mut header = [0u8; 16];
        stream.read_exact(&mut header).expect("reply");
        assert_eq!(
            u32::from_be_bytes(header[0..4].try_into().unwrap()),
            NBD_SIMPLE_REPLY_MAGIC
        );
        (
            u32::from_be_bytes(header[4..8].try_into().unwrap()),
            u64::from_be_bytes(header[8..16].try_into().unwrap()),
        )
    }

    fn simple_read(
        stream: &mut (impl Read + Write),
        offset: u64,
        length: u32,
    ) -> std::result::Result<Vec<u8>, u32> {
        send_request(stream, 0, NBD_CMD_READ, 1, offset, length);
        let (error, handle) = read_simple_reply(stream);
        assert_eq!(handle, 1);
        if error != 0 {
            return Err(error);
        }
        let mut data = vec![0u8; length as usize];
        stream.read_exact(&mut data).expect("data");
        Ok(data)
    }

    fn simple_command(
        stream: &mut (impl Read + Write),
        command: u16,
        offset: u64,
        length: u32,
        payload: &[u8],
    ) -> std::result::Result<(), u32> {
        send_request(stream, 0, command, 2, offset, length);
        if !payload.is_empty() {
            stream.write_all(payload).expect("payload");
            stream.flush().expect("flush");
        }
        let (error, handle) = read_simple_reply(stream);
        assert_eq!(handle, 2);
        if error == 0 {
            Ok(())
        } else {
            Err(error)
        }
    }

    fn read_full_image(stream: &mut (impl Read + Write), size: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(size as usize);
        let mut offset = 0u64;
        while offset < size {
            let chunk = (size - offset).min(256 * 1024) as u32;
            let part = simple_read(stream, offset, chunk).expect("in-range read");
            out.extend_from_slice(&part);
            offset += u64::from(chunk);
        }
        out
    }

    fn read_structured_chunk(stream: &mut impl Read) -> (u16, u16, u64, Vec<u8>) {
        let mut header = [0u8; 20];
        stream.read_exact(&mut header).expect("chunk");
        assert_eq!(
            u32::from_be_bytes(header[0..4].try_into().unwrap()),
            NBD_STRUCTURED_REPLY_MAGIC
        );
        let flags = u16::from_be_bytes(header[4..6].try_into().unwrap());
        let ty = u16::from_be_bytes(header[6..8].try_into().unwrap());
        let handle = u64::from_be_bytes(header[8..16].try_into().unwrap());
        let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).expect("payload");
        (flags, ty, handle, payload)
    }

    fn parse_error_chunk(payload: &[u8]) -> (u32, String) {
        assert!(payload.len() >= 6);
        let code = u32::from_be_bytes(payload[0..4].try_into().unwrap());
        let len = u16::from_be_bytes(payload[4..6].try_into().unwrap()) as usize;
        assert!(payload.len() >= 6 + len);
        (
            code,
            String::from_utf8_lossy(&payload[6..6 + len]).into_owned(),
        )
    }

    #[test]
    fn listen_parse_covers_tcp_and_unix_forms() {
        assert_eq!(
            NbdListen::parse("127.0.0.1:0").expect("tcp"),
            NbdListen::Tcp("127.0.0.1:0".to_string())
        );
        assert_eq!(
            NbdListen::parse("tcp:127.0.0.1:10809").expect("tcp prefix"),
            NbdListen::Tcp("127.0.0.1:10809".to_string())
        );
        assert_eq!(
            NbdListen::parse("unix:/tmp/nbd.sock").expect("unix"),
            NbdListen::Unix(PathBuf::from("/tmp/nbd.sock"))
        );
        assert_eq!(
            NbdListen::parse("unix:///tmp/nbd.sock").expect("unix url"),
            NbdListen::Unix(PathBuf::from("/tmp/nbd.sock"))
        );
        assert!(NbdListen::parse("").is_err());
        assert!(NbdListen::parse("unix:").is_err());
    }

    #[test]
    fn export_request_parser_is_bounded() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        let parsed = parse_export_request(&payload).expect("empty go");
        assert_eq!(parsed.name, "");
        assert_eq!(parsed.info_requests.len(), 0);

        assert!(parse_export_request(&[]).is_none());
        assert!(parse_export_request(&[0, 0, 0, 0, 0]).is_none());
        assert!(parse_export_request(&[0, 0, 0, 10]).is_none());
        let mut bad = Vec::new();
        bad.extend_from_slice(&1u32.to_be_bytes());
        bad.extend_from_slice(b"x");
        bad.extend_from_slice(&1u16.to_be_bytes());
        assert!(parse_export_request(&bad).is_none());
        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(parse_export_request(&trailing).is_none());
        let mut huge = Vec::new();
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        huge.extend_from_slice(&[0; 8]);
        assert!(parse_export_request(&huge).is_none());
    }

    #[test]
    fn auth_preamble_accepts_exact_bearer_and_rejects_everything_else() {
        let mut ok = io::Cursor::new(b"Bearer s3cret\n".to_vec());
        assert!(read_auth_preamble(&mut ok, "s3cret").expect("read"));
        let mut crlf = io::Cursor::new(b"Bearer s3cret\r\n".to_vec());
        assert!(read_auth_preamble(&mut crlf, "s3cret").expect("read"));
        let mut wrong = io::Cursor::new(b"Bearer nope\n".to_vec());
        assert!(!read_auth_preamble(&mut wrong, "s3cret").expect("read"));
        let mut bare = io::Cursor::new(b"s3cret\n".to_vec());
        assert!(!read_auth_preamble(&mut bare, "s3cret").expect("read"));
        let mut nbd_magic = io::Cursor::new(b"NBDMAGIC".to_vec());
        assert!(!read_auth_preamble(&mut nbd_magic, "s3cret").expect("read"));
        let mut empty = io::Cursor::new(Vec::new());
        assert!(!read_auth_preamble(&mut empty, "s3cret").expect("read"));
    }

    #[test]
    fn serves_bytes_identical_to_the_exported_vm_disk() {
        let work = workdir("bytes");
        let _guard = Guard(work.clone());
        let (mut vault, vault_dir) = fixture(&work, false);
        let expected = expected_disk(&mut vault, 1);
        drop(vault);
        let server = start_tcp(
            &vault_dir,
            NbdOptions {
                snapshot: 1,
                ..NbdOptions::default()
            },
        );
        assert_eq!(server.info().size, expected.len() as u64);
        assert_eq!(server.info().files, 2);
        assert!(server.info().read_only);
        assert!(!server.info().auth_required);
        let addr = server.local_addr().expect("tcp addr");
        let mut stream = connect_tcp(addr);
        let handshake = negotiate(
            &mut stream,
            "limnium",
            false,
            &[NBD_INFO_BLOCK_SIZE, NBD_INFO_NAME],
        );
        assert_ne!(handshake.flags & NBD_FLAG_READ_ONLY, 0);
        assert_ne!(handshake.flags & NBD_FLAG_SEND_FLUSH, 0);
        assert!(handshake.info_types.contains(&NBD_INFO_EXPORT));
        assert!(handshake.info_types.contains(&NBD_INFO_BLOCK_SIZE));

        let bytes = read_full_image(&mut stream, server.info().size);
        assert_eq!(bytes.len(), expected.len());
        assert!(
            bytes == expected,
            "NBD image bytes differ from vm_export disk"
        );
        assert_eq!(&bytes[510..512], &[0x55, 0xAA]);
        assert_eq!(&bytes[512..520], b"EFI PART");
        let partition = server.info().partition_offset as usize;
        assert_eq!(
            &bytes[partition + 1024..partition + 1028],
            &[0xE2, 0xE1, 0xF5, 0xE0]
        );
        assert!(bytes
            .windows(b"hello from limnium nbd export\n".len())
            .any(|window| window == b"hello from limnium nbd export\n"));
        let last = bytes.len() - 512;
        assert_eq!(&bytes[last..last + 8], b"EFI PART");
    }

    #[test]
    fn out_of_range_reads_and_writes_return_protocol_errors() {
        let work = workdir("errors");
        let _guard = Guard(work.clone());
        let (vault, vault_dir) = fixture(&work, false);
        drop(vault);
        let server = start_tcp(
            &vault_dir,
            NbdOptions {
                snapshot: 1,
                ..NbdOptions::default()
            },
        );
        let size = server.info().size;
        let addr = server.local_addr().expect("tcp addr");
        let mut stream = connect_tcp(addr);
        negotiate(&mut stream, "", false, &[]);

        let good = simple_read(&mut stream, 0, 512).expect("baseline read");
        assert_eq!(&good[510..512], &[0x55, 0xAA]);

        assert_eq!(simple_read(&mut stream, size, 512), Err(NBD_EINVAL));
        assert_eq!(simple_read(&mut stream, size - 1, 512), Err(NBD_EINVAL));
        assert_eq!(simple_read(&mut stream, u64::MAX, 4096), Err(NBD_EINVAL));
        assert_eq!(simple_read(&mut stream, 0, 0), Err(NBD_EINVAL));
        assert_eq!(
            simple_read(&mut stream, 0, NBD_MAX_READ_BYTES + 1),
            Err(NBD_EINVAL)
        );

        // Writes, trims, and write-zeroes are refused with EPERM; the
        // write payload is drained so the stream stays in sync.
        let payload = vec![0xAAu8; 64];
        assert_eq!(
            simple_command(&mut stream, NBD_CMD_WRITE, 0, 64, &payload),
            Err(NBD_EPERM)
        );
        assert_eq!(
            simple_command(&mut stream, NBD_CMD_TRIM, 0, 4096, &[]),
            Err(NBD_EPERM)
        );
        assert_eq!(
            simple_command(&mut stream, NBD_CMD_WRITE_ZEROES, 0, 4096, &[]),
            Err(NBD_EPERM)
        );
        assert_eq!(
            simple_command(&mut stream, NBD_CMD_FLUSH, 0, 0, &[]),
            Ok(())
        );
        assert_eq!(
            simple_command(&mut stream, NBD_CMD_CACHE, 0, 4096, &[]),
            Ok(())
        );
        assert_eq!(
            simple_command(&mut stream, NBD_CMD_CACHE, size, 4096, &[]),
            Err(NBD_EINVAL)
        );

        // The export is unchanged and the connection still works.
        let after = simple_read(&mut stream, 0, 512).expect("read after errors");
        assert_eq!(after, good);
    }

    #[test]
    fn structured_replies_carry_reads_and_error_chunks() {
        let work = workdir("structured");
        let _guard = Guard(work.clone());
        let (vault, vault_dir) = fixture(&work, false);
        drop(vault);
        let server = start_tcp(
            &vault_dir,
            NbdOptions {
                snapshot: 1,
                ..NbdOptions::default()
            },
        );
        let addr = server.local_addr().expect("tcp addr");
        let mut stream = connect_tcp(addr);
        let handshake = negotiate(&mut stream, "snapshot-1", true, &[]);
        assert_ne!(handshake.flags & NBD_FLAG_SEND_DF, 0);

        send_request(&mut stream, NBD_CMD_FLAG_DF, NBD_CMD_READ, 7, 0, 512);
        let (flags, ty, handle, payload) = read_structured_chunk(&mut stream);
        assert_eq!(flags & NBD_REPLY_FLAG_DONE, NBD_REPLY_FLAG_DONE);
        assert_eq!(ty, NBD_REPLY_TYPE_OFFSET_DATA);
        assert_eq!(handle, 7);
        assert_eq!(payload.len(), 8 + 512);
        assert_eq!(u64::from_be_bytes(payload[0..8].try_into().unwrap()), 0);
        assert_eq!(&payload[8 + 510..], &[0x55, 0xAA]);

        // Out-of-range read -> structured error chunk (EINVAL).
        send_request(&mut stream, 0, NBD_CMD_READ, 9, server.info().size, 512);
        let (flags, ty, handle, payload) = read_structured_chunk(&mut stream);
        assert_eq!(flags & NBD_REPLY_FLAG_DONE, NBD_REPLY_FLAG_DONE);
        assert_eq!(ty, NBD_REPLY_TYPE_ERROR);
        assert_eq!(handle, 9);
        let (code, message) = parse_error_chunk(&payload);
        assert_eq!(code, NBD_EINVAL);
        assert!(message.contains("out of range"), "{message}");

        // Write -> structured error chunk (EPERM), payload drained.
        send_request(&mut stream, 0, NBD_CMD_WRITE, 10, 0, 8);
        stream.write_all(&[1u8; 8]).expect("write payload");
        stream.flush().expect("flush");
        let (_flags, ty, handle, payload) = read_structured_chunk(&mut stream);
        assert_eq!(ty, NBD_REPLY_TYPE_ERROR);
        assert_eq!(handle, 10);
        let (code, message) = parse_error_chunk(&payload);
        assert_eq!(code, NBD_EPERM);
        assert!(message.contains("read-only"), "{message}");

        // FLUSH still uses a simple success reply.
        send_request(&mut stream, 0, NBD_CMD_FLUSH, 11, 0, 0);
        let (error, handle) = read_simple_reply(&mut stream);
        assert_eq!(error, 0);
        assert_eq!(handle, 11);
    }

    #[test]
    fn export_name_list_abort_and_malformed_options_are_safe() {
        let work = workdir("options");
        let _guard = Guard(work.clone());
        let (vault, vault_dir) = fixture(&work, false);
        drop(vault);
        let server = start_tcp(
            &vault_dir,
            NbdOptions {
                snapshot: 1,
                ..NbdOptions::default()
            },
        );
        let size = server.info().size;
        let addr = server.local_addr().expect("tcp addr");

        // NBD_OPT_LIST then NBD_OPT_INFO then NBD_OPT_ABORT.
        {
            let mut stream = connect_tcp(addr);
            read_greeting(&mut stream);
            send_client_flags(&mut stream, NBD_FLAG_C_FIXED_NEWSTYLE);
            send_opt(&mut stream, NBD_OPT_LIST, &[]);
            let (option, reply, payload) = read_opt_reply(&mut stream);
            assert_eq!(option, NBD_OPT_LIST);
            assert_eq!(reply, NBD_REP_SERVER);
            assert_eq!(
                u32::from_be_bytes(payload[0..4].try_into().unwrap()) as usize,
                payload.len() - 4
            );
            assert_eq!(&payload[4..], b"limnium");
            let (_, reply, _) = read_opt_reply(&mut stream);
            assert_eq!(reply, NBD_REP_ACK);

            // Unknown export via INFO answers UNKNOWN, then valid INFO works.
            send_opt(&mut stream, NBD_OPT_INFO, &go_payload("other", &[]));
            let (_, reply, _) = read_opt_reply(&mut stream);
            assert_eq!(reply, NBD_REP_ERR_UNKNOWN);
            send_opt(&mut stream, NBD_OPT_INFO, &go_payload("", &[]));
            let (_, reply, payload) = read_opt_reply(&mut stream);
            assert_eq!(reply, NBD_REP_INFO);
            assert_eq!(
                u16::from_be_bytes(payload[0..2].try_into().unwrap()),
                NBD_INFO_EXPORT
            );
            assert_eq!(u64::from_be_bytes(payload[2..10].try_into().unwrap()), size);
            let (_, reply, _) = read_opt_reply(&mut stream);
            assert_eq!(reply, NBD_REP_ACK);

            // Malformed GO payload is rejected without closing.
            send_opt(&mut stream, NBD_OPT_GO, &[0, 0, 0, 9, b'x']);
            let (_, reply, _) = read_opt_reply(&mut stream);
            assert_eq!(reply, NBD_REP_ERR_INVALID);

            // Unsupported option gets ERR_UNSUP.
            send_opt(&mut stream, 99, &[]);
            let (_, reply, _) = read_opt_reply(&mut stream);
            assert_eq!(reply, NBD_REP_ERR_UNSUP);

            send_opt(&mut stream, NBD_OPT_ABORT, &[]);
            let (_, reply, _) = read_opt_reply(&mut stream);
            assert_eq!(reply, NBD_REP_ACK);
            let mut eof = [0u8; 1];
            assert_eq!(stream.read(&mut eof).expect("eof"), 0);
        }

        // Classic NBD_OPT_EXPORT_NAME handshake (with 124 zero pad).
        {
            let mut stream = connect_tcp(addr);
            read_greeting(&mut stream);
            send_client_flags(&mut stream, NBD_FLAG_C_FIXED_NEWSTYLE);
            send_opt(&mut stream, NBD_OPT_EXPORT_NAME, b"limnium");
            let mut reply = [0u8; 10 + 124];
            stream.read_exact(&mut reply).expect("export name reply");
            assert_eq!(u64::from_be_bytes(reply[0..8].try_into().unwrap()), size);
            assert_ne!(
                u16::from_be_bytes(reply[8..10].try_into().unwrap()) & NBD_FLAG_READ_ONLY,
                0
            );
            assert!(reply[10..].iter().all(|byte| *byte == 0));
            let head = simple_read(&mut stream, 0, 512).expect("read");
            assert_eq!(&head[512 - 2..], &[0x55, 0xAA]);
        }

        // Bad option magic and unknown client flags close the connection.
        {
            let mut stream = connect_tcp(addr);
            read_greeting(&mut stream);
            send_client_flags(&mut stream, NBD_FLAG_C_FIXED_NEWSTYLE | (1 << 31));
            let mut eof = [0u8; 1];
            assert_eq!(stream.read(&mut eof).expect("eof"), 0);
        }
        {
            let mut stream = connect_tcp(addr);
            read_greeting(&mut stream);
            send_client_flags(&mut stream, NBD_FLAG_C_FIXED_NEWSTYLE);
            stream.write_all(&[0u8; 16]).expect("bad option");
            stream.flush().expect("flush");
            let mut eof = [0u8; 1];
            assert_eq!(stream.read(&mut eof).expect("eof"), 0);
        }
        // Oversized option length gets ERR_TOO_BIG before closing.
        {
            let mut stream = connect_tcp(addr);
            read_greeting(&mut stream);
            send_client_flags(&mut stream, NBD_FLAG_C_FIXED_NEWSTYLE);
            stream.write_all(b"IHAVEOPT").expect("magic");
            stream.write_all(&NBD_OPT_GO.to_be_bytes()).expect("opt");
            stream
                .write_all(&(MAX_OPTION_PAYLOAD + 1).to_be_bytes())
                .expect("len");
            stream.flush().expect("flush");
            let (_, reply, _) = read_opt_reply(&mut stream);
            assert_eq!(reply, NBD_REP_ERR_TOO_BIG);
        }
    }

    #[test]
    fn unauthorized_tcp_clients_are_rejected_before_handshake() {
        let work = workdir("auth");
        let _guard = Guard(work.clone());
        let (vault, vault_dir) = fixture(&work, false);
        drop(vault);
        let server = start_tcp(
            &vault_dir,
            NbdOptions {
                snapshot: 1,
                auth_token: Some(SecretString::new("s3cret-token")),
                ..NbdOptions::default()
            },
        );
        assert!(server.info().auth_required);
        let serialized = serde_json::to_string(server.info()).expect("json");
        assert!(!serialized.contains("s3cret-token"));
        let addr = server.local_addr().expect("tcp addr");

        // Wrong token: closed with no handshake bytes.
        {
            let mut stream = connect_tcp(addr);
            stream.write_all(b"Bearer wrong-token\n").expect("preamble");
            stream.flush().expect("flush");
            assert_rejected_without_handshake(&mut stream);
        }
        // Raw NBD handshake without a token line: rejected immediately.
        {
            let mut stream = connect_tcp(addr);
            stream.write_all(b"NBDMAGIC").expect("raw magic");
            stream.flush().expect("flush");
            assert_rejected_without_handshake(&mut stream);
        }
        // Authorized client completes the handshake and reads.
        {
            let mut stream = connect_tcp(addr);
            stream
                .write_all(b"Bearer s3cret-token\n")
                .expect("preamble");
            stream.flush().expect("flush");
            let handshake = negotiate(&mut stream, "limnium", false, &[]);
            assert_ne!(handshake.flags & NBD_FLAG_READ_ONLY, 0);
            let head = simple_read(&mut stream, 0, 512).expect("read");
            assert_eq!(&head[510..512], &[0x55, 0xAA]);
        }
    }

    #[test]
    fn cold_tier_reads_honor_the_dry_run_and_ceiling_gates() {
        let work = workdir("gate");
        let _guard = Guard(work.clone());
        let (vault, vault_dir) = fixture(&work, true);
        drop(vault);
        let cold_server = start_tcp(
            &vault_dir,
            NbdOptions {
                snapshot: 1,
                dry_run: true,
                ..NbdOptions::default()
            },
        );
        assert!(cold_server.info().dry_run);
        assert!(
            cold_server.info().projected_cost.total_usd > 0.0,
            "cold snapshot projects a positive cost: {:?}",
            cold_server.info().projected_cost
        );
        let addr = cold_server.local_addr().expect("tcp addr");
        let mut stream = connect_tcp(addr);
        negotiate(&mut stream, "", false, &[]);

        // Metadata in block 0 is served from memory: no slab, no gate.
        let partition = cold_server.info().partition_offset;
        let superblock = simple_read(&mut stream, partition + 1024, 128).expect("metadata read");
        assert_eq!(&superblock[0..4], &[0xE2, 0xE1, 0xF5, 0xE0]);

        // Scanning the EROFS partition hits file data blocks; the first
        // read that needs a cold slab is refused with the gate message
        // and no bytes are returned.
        let mut offset = partition;
        let end = partition + cold_server.info().erofs_bytes;
        let mut gated = None;
        while offset + 4096 <= end {
            match simple_read(&mut stream, offset, 4096) {
                Ok(_) => offset += 4096,
                Err(code) => {
                    gated = Some(code);
                    break;
                }
            }
        }
        assert_eq!(gated, Some(NBD_EPERM), "cold data read must be gated");
        // The connection is still healthy after the gate refusal.
        let again = simple_read(&mut stream, partition + 1024, 128).expect("metadata again");
        assert_eq!(again, superblock);
        drop(stream);
        drop(cold_server);

        // Without dry-run the whole image reads successfully.
        let open_server = start_tcp(
            &vault_dir,
            NbdOptions {
                snapshot: 1,
                ..NbdOptions::default()
            },
        );
        let addr = open_server.local_addr().expect("tcp addr");
        let mut stream = connect_tcp(addr);
        negotiate(&mut stream, "", false, &[]);
        let bytes = read_full_image(&mut stream, open_server.info().size);
        assert_eq!(bytes.len(), open_server.info().size as usize);
        drop(stream);
        drop(open_server);

        // A retrieval ceiling above the slab's tier also gates the read,
        // before any byte is fetched.
        let ceiling_server = start_tcp(
            &vault_dir,
            NbdOptions {
                snapshot: 1,
                max_retrieval_tier: Some(RetrievalTier::Hot),
                ..NbdOptions::default()
            },
        );
        assert_eq!(
            ceiling_server.info().max_retrieval_tier.as_deref(),
            Some("hot")
        );
        let addr = ceiling_server.local_addr().expect("tcp addr");
        let mut stream = connect_tcp(addr);
        negotiate(&mut stream, "", true, &[]);
        let mut offset = partition;
        let mut refusal = None;
        while offset + 4096 <= end {
            send_request(&mut stream, 0, NBD_CMD_READ, 12, offset, 4096);
            let (_, ty, _, payload) = read_structured_chunk(&mut stream);
            if ty == NBD_REPLY_TYPE_ERROR {
                refusal = Some(parse_error_chunk(&payload));
                break;
            }
            assert_eq!(ty, NBD_REPLY_TYPE_OFFSET_DATA);
            offset += 4096;
        }
        let (code, message) = refusal.expect("ceiling refusal");
        assert_eq!(code, NBD_EPERM);
        assert!(
            message.contains("retrieval tier ceiling exceeded"),
            "{message}"
        );
        assert!(message.contains("projected retrieval cost"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_is_owner_only_and_serves_the_image() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixStream;

        let work = workdir("unix");
        let _guard = Guard(work.clone());
        let (mut vault, vault_dir) = fixture(&work, false);
        let expected = expected_disk(&mut vault, 1);
        drop(vault);
        let socket = work.join("nbd.sock");
        let mut server = NbdServer::start(
            &vault_dir,
            &NbdOptions {
                snapshot: 1,
                listen: NbdListen::Unix(socket.clone()),
                ..NbdOptions::default()
            },
        )
        .expect("start unix nbd server");
        assert_eq!(server.unix_path(), Some(socket.as_path()));
        assert!(server.info().listen.starts_with("unix:"));
        assert!(!server.info().auth_required);
        let mode = std::fs::metadata(&socket)
            .expect("stat socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "unix socket must be owner-only, got {mode:o}");

        let mut stream = UnixStream::connect(&socket).expect("connect unix");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let handshake = negotiate(&mut stream, "", false, &[]);
        assert_ne!(handshake.flags & NBD_FLAG_READ_ONLY, 0);
        let head = simple_read(&mut stream, 0, 4096).expect("read");
        assert_eq!(&head[..expected.len().min(4096)], &expected[..4096]);
        drop(stream);
        server.stop();
        assert!(!socket.exists(), "stop removes the socket we created");
    }
}
