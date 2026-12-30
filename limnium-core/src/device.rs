//! Block-device and VM disk-image backup (#251).
//!
//! Sources are read through a bounded pure-Rust [`BlockSource`]:
//!
//! - [`RawSource`]: a raw image file or block device (read-only).
//! - [`Qcow2Source`]: a QCOW2 v2/v3 image (uncompressed clusters, zero
//!   clusters, and zlib-compressed clusters; backing files, encryption,
//!   external data files, and extended L2 entries are rejected).
//!
//! A backup stages the image as a sparse `device.img` file and commits it
//! through the normal flat snapshot writer, so content-defined dedupe,
//! thin manifests, verification, and tiering are shared with file
//! snapshots. All-zero chunks are detected while streaming and never
//! written to the staging file, and the engine deduplicates the remaining
//! content-defined chunks against the vault's slab registry. A flat
//! snapshot never stores layer chains: each snapshot manifest describes
//! the complete image.
//!
//! Device metadata (`format`, `virtual_size`, `sector_size`,
//! `partition_table`, `partition_table_hash`, `cluster_size`) is stored on
//! the catalog's [`crate::vault::SnapshotEntry::device`] field — a
//! sidecar-free extension of the existing flat catalog model.
//!
//! Restores write a raw image file (sparse where the snapshot data is
//! all-zero) or, with explicit confirmation, a block device. Exports
//! preserve the original partition table byte-for-byte by writing the raw
//! image or wrapping it in a deterministic QCOW2 container.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use limnifs_core::inode::{ContentHandle, Inode};
use limnifs_core::slab_source::SlabSource;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VaultError};

/// Image-relative path of the device payload inside a device snapshot.
pub const DEVICE_IMAGE_NAME: &str = "device.img";
/// Read/write granularity for sparse staging and restore streams.
pub const DEFAULT_CHUNK_BYTES: u64 = 1024 * 1024;
/// Default QCOW2 cluster size for device exports (64 KiB).
pub const DEFAULT_QCOW2_CLUSTER_BYTES: u64 = 64 * 1024;
/// Upper bound on one stream chunk (keeps staging memory bounded).
const MAX_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
/// Bytes probed from the start of an image for partition-table detection.
const PARTITION_SCAN_BYTES: u64 = 8192;
/// Upper bound on a GPT partition-entry array we will hash.
const MAX_GPT_ENTRIES_BYTES: u64 = 1024 * 1024;
/// GPT header minimum size per the UEFI specification.
const GPT_HEADER_MIN_SIZE: u32 = 92;
const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
const QCOW2_MAGIC: [u8; 4] = *b"QFI\xfb";
const QCOW2_HEADER_V2: usize = 72;
const QCOW2_HEADER_V3: usize = 104;
const QCOW2_MIN_CLUSTER_BITS: u32 = 9;
const QCOW2_MAX_CLUSTER_BITS: u32 = 21;
const QCOW2_INCOMPAT_DIRTY: u64 = 1 << 0;
const QCOW2_OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
const QCOW2_COMPRESSED_FLAG: u64 = 1 << 62;
const QCOW2_COPIED_FLAG: u64 = 1 << 63;
const QCOW2_COMPRESSED_OFFSET_MASK: u64 = 0x3fff_ffff_ffff_ffff;

/// Container format of a device backup source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceImageFormat {
    Raw,
    Qcow2,
}

impl DeviceImageFormat {
    /// Parse `raw` or `qcow2`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "raw" => Some(Self::Raw),
            "qcow2" => Some(Self::Qcow2),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Qcow2 => "qcow2",
        }
    }
}

/// Device metadata recorded in the snapshot catalog entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMetadata {
    /// Source format: `raw` or `qcow2`.
    pub format: String,
    /// Logical size of the block device in bytes.
    pub virtual_size: u64,
    /// Logical sector size (512 or 4096; detected from GPT placement).
    pub sector_size: u32,
    /// Partition table kind: `gpt`, `mbr`, or `none`.
    pub partition_table: String,
    /// SHA-256 hex digest of the primary partition-table structures.
    pub partition_table_hash: String,
    /// QCOW2 cluster size when the source was qcow2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_size: Option<u64>,
    /// Byte size of the backing file/device.
    pub source_size: u64,
}

/// Options for [`crate::vault::Vault::snapshot_device`].
#[derive(Clone, Debug, Default)]
pub struct DeviceBackupOptions {
    /// Force a source format; `None` auto-detects qcow2 by its magic.
    pub format: Option<DeviceImageFormat>,
    /// Optional changed-region bitmap (JSON) for incremental backups.
    /// Unchanged regions are copied from the previous device snapshot of
    /// the same source instead of being re-read from the device.
    pub changed_bitmap: Option<PathBuf>,
    /// Sector size override for images with no partition table.
    pub sector_size: Option<u32>,
}

/// Result of a device snapshot.
#[derive(Clone, Debug, Serialize)]
pub struct DeviceBackupReport {
    pub snapshot: u64,
    pub source: String,
    pub format: String,
    pub virtual_size: u64,
    pub sector_size: u32,
    pub partition_table: String,
    pub partition_table_hash: String,
    pub cluster_size: Option<u64>,
    /// Non-zero bytes read from the live source.
    pub data_bytes: u64,
    /// All-zero bytes detected in the live source stream.
    pub sparse_bytes: u64,
    /// Total changed bytes when a changed-region bitmap was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_bytes: Option<u64>,
    pub new_slabs: u64,
    pub new_drops: u64,
    pub logical_bytes: u64,
    pub duration_ms: u64,
}

/// Options for restoring a device snapshot.
#[derive(Clone, Debug, Default)]
pub struct DeviceRestoreOptions {
    /// Replace an existing regular file (block devices use the explicit
    /// confirmation gate instead).
    pub overwrite: bool,
    /// Required before writing to a block device or `/dev/...` path.
    pub confirm_block_device: bool,
}

/// Restore/export target classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    RegularFile,
    BlockDevice,
    Other,
}

impl TargetKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegularFile => "file",
            Self::BlockDevice => "block-device",
            Self::Other => "other",
        }
    }
}

/// Result of restoring a device snapshot.
#[derive(Clone, Debug, Serialize)]
pub struct DeviceRestoreReport {
    pub seq: u64,
    pub target: String,
    pub target_kind: String,
    pub virtual_size: u64,
    pub data_bytes: u64,
    pub sparse_bytes: u64,
    pub format: String,
    pub sector_size: u32,
    pub partition_table: String,
    pub partition_table_hash: String,
    pub partition_table_verified: bool,
}

/// Export container format for a device snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeviceExportFormat {
    /// Raw disk image (byte-identical to the original image).
    #[default]
    Raw,
    /// Deterministic QCOW2 v3 container.
    Qcow2,
}

impl DeviceExportFormat {
    /// Parse `raw` or `qcow2`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "raw" => Some(Self::Raw),
            "qcow2" => Some(Self::Qcow2),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Qcow2 => "qcow2",
        }
    }
}

/// Options for exporting a device snapshot.
#[derive(Clone, Debug, Default)]
pub struct DeviceExportOptions {
    pub format: DeviceExportFormat,
    pub overwrite: bool,
}

/// Result of exporting a device snapshot.
#[derive(Clone, Debug, Serialize)]
pub struct DeviceExportReport {
    pub seq: u64,
    pub target: String,
    pub format: String,
    pub virtual_size: u64,
    pub file_size: u64,
    pub data_bytes: u64,
    pub sparse_bytes: u64,
    pub cluster_size: Option<u64>,
    pub partition_table: String,
    pub partition_table_hash: String,
    pub partition_table_verified: bool,
}

/// Changed-region bitmap for incremental device backups.
///
/// JSON shape: `{"block_size": 4096, "changed_blocks": [[0, 2], [10, 1]]}`
/// where each entry is `(first_block, block_count)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedBitmap {
    pub block_size: u64,
    #[serde(default)]
    pub changed_blocks: Vec<(u64, u64)>,
}

impl ChangedBitmap {
    /// Parse a bitmap from JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] when the JSON is malformed.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(|error| {
            VaultError::InvalidInput(format!("invalid changed-region bitmap: {error}"))
        })
    }

    /// Load a bitmap from a JSON file.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)?;
        Self::parse(&bytes)
    }

    /// Validate block ranges against the image size.
    pub fn validate(&self, virtual_size: u64) -> Result<()> {
        if self.block_size == 0 {
            return Err(VaultError::InvalidInput(
                "changed-region bitmap: block_size must be > 0".to_string(),
            ));
        }
        for &(start, count) in &self.changed_blocks {
            if count == 0 {
                continue;
            }
            let end_block = start.checked_add(count).ok_or_else(|| {
                VaultError::InvalidInput("changed-region bitmap: block range overflows".to_string())
            })?;
            let end_byte = end_block.checked_mul(self.block_size).ok_or_else(|| {
                VaultError::InvalidInput(
                    "changed-region bitmap: block byte range overflows".to_string(),
                )
            })?;
            if end_byte > virtual_size {
                return Err(VaultError::InvalidInput(format!(
                    "changed-region bitmap: range ends at byte {end_byte}, beyond image size {virtual_size}"
                )));
            }
        }
        Ok(())
    }

    /// Sorted, merged changed byte ranges as `(start, end_exclusive)`.
    pub fn regions(&self, virtual_size: u64) -> Result<Vec<(u64, u64)>> {
        self.validate(virtual_size)?;
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for &(start, count) in &self.changed_blocks {
            if count == 0 {
                continue;
            }
            let begin = start.checked_mul(self.block_size).ok_or_else(|| {
                VaultError::InvalidInput(
                    "changed-region bitmap: block byte range overflows".to_string(),
                )
            })?;
            let end = start
                .checked_add(count)
                .and_then(|blocks| blocks.checked_mul(self.block_size))
                .ok_or_else(|| {
                    VaultError::InvalidInput(
                        "changed-region bitmap: block byte range overflows".to_string(),
                    )
                })?
                .min(virtual_size);
            if end > begin {
                ranges.push((begin, end));
            }
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (begin, end) in ranges {
            if let Some(last) = merged.last_mut() {
                if begin <= last.1 {
                    last.1 = last.1.max(end);
                    continue;
                }
            }
            merged.push((begin, end));
        }
        Ok(merged)
    }
}

/// Statistics of a sparse chunk stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SparseStreamStats {
    pub chunks: u64,
    pub hole_chunks: u64,
    pub data_bytes: u64,
    pub hole_bytes: u64,
}

/// A readable block source (raw image/device or qcow2 image).
pub trait BlockSource {
    /// Source container format.
    fn format(&self) -> DeviceImageFormat;
    /// Logical size in bytes.
    fn virtual_size(&self) -> u64;
    /// Size of the backing file/device in bytes.
    fn source_size(&self) -> u64;
    /// QCOW2 cluster size, when applicable.
    fn cluster_size(&self) -> Option<u64> {
        None
    }

    /// Fill `buf` with bytes starting at logical `offset`. Reads that
    /// start past `virtual_size` yield zeros.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for out-of-bounds or malformed
    /// image structures and [`VaultError::Io`] for read failures.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

/// Shorthand bound for the seekable readers a [`Qcow2Source`] wraps.
pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

fn corrupt(message: impl Into<String>) -> VaultError {
    VaultError::Corrupt(message.into())
}

/// Raw image file or block device reader.
pub struct RawSource {
    file: File,
    size: u64,
}

impl RawSource {
    /// Open a raw image/device read-only.
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = File::open(path)?;
        let size = match file.seek(SeekFrom::End(0)) {
            Ok(len) => len,
            Err(_) => file.metadata()?.len(),
        };
        Ok(Self { file, size })
    }
}

impl BlockSource for RawSource {
    fn format(&self) -> DeviceImageFormat {
        DeviceImageFormat::Raw
    }

    fn virtual_size(&self) -> u64 {
        self.size
    }

    fn source_size(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| corrupt("raw read range overflows"))?;
        if offset >= self.size {
            buf.fill(0);
            return Ok(());
        }
        let available = self.size.saturating_sub(offset).min(buf.len() as u64) as usize;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut buf[..available])?;
        buf[available..].fill(0);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct Qcow2Header {
    cluster_size: u64,
    size: u64,
    l1_size: u64,
    l1_table_offset: u64,
}

impl Qcow2Header {
    fn l2_entries(&self) -> u64 {
        self.cluster_size / 8
    }

    fn needed_l1(size: u64, cluster_size: u64) -> u64 {
        let span = cluster_size.saturating_mul(cluster_size / 8).max(1);
        if size == 0 {
            0
        } else {
            size.div_ceil(span)
        }
    }
}

fn be_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let raw = bytes
        .get(offset..offset + 4)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .ok_or_else(|| corrupt("qcow2: truncated header"))?;
    Ok(u32::from_be_bytes(raw))
}

fn be_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let raw = bytes
        .get(offset..offset + 8)
        .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
        .ok_or_else(|| corrupt("qcow2: truncated header"))?;
    Ok(u64::from_be_bytes(raw))
}

fn le_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let raw = bytes
        .get(offset..offset + 4)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .ok_or_else(|| corrupt("gpt: truncated header"))?;
    Ok(u32::from_le_bytes(raw))
}

fn le_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let raw = bytes
        .get(offset..offset + 8)
        .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
        .ok_or_else(|| corrupt("gpt: truncated header"))?;
    Ok(u64::from_le_bytes(raw))
}

/// Bounded QCOW2 header parser (pure bytes; used by the fuzz wrapper).
fn parse_qcow2_header(bytes: &[u8], file_len: u64) -> Result<Qcow2Header> {
    if bytes.len() < QCOW2_HEADER_V2 {
        return Err(corrupt("qcow2: image shorter than header"));
    }
    if bytes[..4] != QCOW2_MAGIC {
        return Err(corrupt("qcow2: bad magic"));
    }
    let version = be_u32(bytes, 4)?;
    if version != 2 && version != 3 {
        return Err(corrupt(format!(
            "qcow2: unsupported version {version} (expected 2 or 3)"
        )));
    }
    let cluster_bits = be_u32(bytes, 20)?;
    if !(QCOW2_MIN_CLUSTER_BITS..=QCOW2_MAX_CLUSTER_BITS).contains(&cluster_bits) {
        return Err(corrupt(format!(
            "qcow2: cluster_bits {cluster_bits} outside supported range {QCOW2_MIN_CLUSTER_BITS}..={QCOW2_MAX_CLUSTER_BITS}"
        )));
    }
    let cluster_size = 1u64 << cluster_bits;
    let backing_file_offset = be_u64(bytes, 8)?;
    let backing_file_size = be_u32(bytes, 16)?;
    if backing_file_offset != 0 || backing_file_size != 0 {
        return Err(corrupt("qcow2: backing files are not supported"));
    }
    let size = be_u64(bytes, 24)?;
    let crypt_method = be_u32(bytes, 32)?;
    if crypt_method != 0 {
        return Err(corrupt("qcow2: encrypted images are not supported"));
    }
    let l1_size = u64::from(be_u32(bytes, 36)?);
    let l1_table_offset = be_u64(bytes, 40)?;
    let incompatible = if version >= 3 {
        if bytes.len() < QCOW2_HEADER_V3 {
            return Err(corrupt("qcow2: truncated v3 header"));
        }
        let incompatible = be_u64(bytes, 72)?;
        let header_len = be_u32(bytes, 100)?;
        if header_len < QCOW2_HEADER_V3 as u32 || u64::from(header_len) > cluster_size {
            return Err(corrupt(format!(
                "qcow2: invalid v3 header length {header_len}"
            )));
        }
        incompatible
    } else {
        0
    };
    if incompatible & !QCOW2_INCOMPAT_DIRTY != 0 {
        return Err(corrupt(format!(
            "qcow2: unsupported incompatible features 0x{incompatible:016x}"
        )));
    }
    let needed_l1 = Qcow2Header::needed_l1(size, cluster_size);
    if l1_size < needed_l1 {
        return Err(corrupt(format!(
            "qcow2: L1 table too small ({l1_size} entries, need {needed_l1})"
        )));
    }
    if l1_size > 0 {
        if l1_table_offset % cluster_size != 0 {
            return Err(corrupt("qcow2: L1 table offset is not cluster-aligned"));
        }
        let l1_bytes = l1_size
            .checked_mul(8)
            .ok_or_else(|| corrupt("qcow2: L1 table length overflows"))?;
        let l1_end = l1_table_offset
            .checked_add(l1_bytes)
            .ok_or_else(|| corrupt("qcow2: L1 table offset overflows"))?;
        if l1_end > file_len {
            return Err(corrupt("qcow2: L1 table extends past end of file"));
        }
    }
    Ok(Qcow2Header {
        cluster_size,
        size,
        l1_size,
        l1_table_offset,
    })
}

struct L2Cache {
    l1_index: u64,
    table: Vec<u8>,
}

enum ClusterState {
    Zero,
    Data { offset: u64 },
    Decoded(Vec<u8>),
}

/// QCOW2 v2/v3 image reader.
pub struct Qcow2Source {
    reader: Box<dyn ReadSeek>,
    file_len: u64,
    header: Qcow2Header,
    l2_cache: Option<L2Cache>,
}

impl Qcow2Source {
    /// Open a QCOW2 image file.
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        Self::from_reader(Box::new(file))
    }

    /// Open a QCOW2 image from any seekable reader.
    pub fn from_reader(mut reader: Box<dyn ReadSeek>) -> Result<Self> {
        let file_len = reader.seek(SeekFrom::End(0))?;
        let prefix_len = usize::try_from(file_len.min(QCOW2_HEADER_V3 as u64)).unwrap_or(0);
        let mut prefix = vec![0u8; prefix_len];
        reader.seek(SeekFrom::Start(0))?;
        if prefix_len > 0 {
            reader.read_exact(&mut prefix)?;
        }
        let header = parse_qcow2_header(&prefix, file_len)?;
        Ok(Self {
            reader,
            file_len,
            header,
            l2_cache: None,
        })
    }

    fn l2_entry(&mut self, l1_index: u64, l2_offset: u64, l2_index: u64) -> Result<u64> {
        let cache_miss = self
            .l2_cache
            .as_ref()
            .is_none_or(|cache| cache.l1_index != l1_index);
        if cache_miss {
            let size = usize::try_from(self.header.cluster_size)
                .map_err(|_| corrupt("qcow2: cluster size too large"))?;
            let mut table = vec![0u8; size];
            self.reader.seek(SeekFrom::Start(l2_offset))?;
            self.reader.read_exact(&mut table)?;
            self.l2_cache = Some(L2Cache { l1_index, table });
        }
        let cache = self
            .l2_cache
            .as_ref()
            .ok_or_else(|| corrupt("qcow2: L2 cache missing"))?;
        let offset = usize::try_from(l2_index.saturating_mul(8))
            .map_err(|_| corrupt("qcow2: L2 entry offset too large"))?;
        let raw = cache
            .table
            .get(offset..offset + 8)
            .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
            .ok_or_else(|| corrupt("qcow2: L2 entry out of bounds"))?;
        Ok(u64::from_be_bytes(raw))
    }

    fn cluster_state(&mut self, cluster_index: u64) -> Result<ClusterState> {
        let l2_entries = self.header.l2_entries();
        let l1_index = cluster_index / l2_entries;
        let l2_index = cluster_index % l2_entries;
        if l1_index >= self.header.l1_size {
            return Ok(ClusterState::Zero);
        }
        let l1_entry_offset = self
            .header
            .l1_table_offset
            .checked_add(l1_index * 8)
            .ok_or_else(|| corrupt("qcow2: L1 entry offset overflows"))?;
        let mut raw = [0u8; 8];
        self.reader.seek(SeekFrom::Start(l1_entry_offset))?;
        self.reader.read_exact(&mut raw)?;
        let l1_entry = u64::from_be_bytes(raw);
        if l1_entry == 0 {
            return Ok(ClusterState::Zero);
        }
        if l1_entry & !(QCOW2_OFFSET_MASK | QCOW2_COPIED_FLAG) != 0 {
            return Err(corrupt("qcow2: malformed L1 entry"));
        }
        let l2_offset = l1_entry & QCOW2_OFFSET_MASK;
        let cluster_size = self.header.cluster_size;
        if l2_offset == 0
            || l2_offset % cluster_size != 0
            || l2_offset
                .checked_add(cluster_size)
                .is_none_or(|end| end > self.file_len)
        {
            return Err(corrupt("qcow2: L2 table out of bounds"));
        }
        let entry = self.l2_entry(l1_index, l2_offset, l2_index)?;
        if entry == 0 {
            return Ok(ClusterState::Zero);
        }
        if entry & QCOW2_COMPRESSED_FLAG != 0 {
            let compressed_offset = entry & QCOW2_COMPRESSED_OFFSET_MASK;
            if compressed_offset == 0 || compressed_offset >= self.file_len {
                return Err(corrupt("qcow2: compressed cluster out of bounds"));
            }
            let cluster_start = compressed_offset - (compressed_offset % cluster_size);
            let cluster_end = cluster_start
                .saturating_add(cluster_size)
                .min(self.file_len);
            if cluster_end <= compressed_offset {
                return Err(corrupt("qcow2: compressed cluster out of bounds"));
            }
            let len = usize::try_from(cluster_end - compressed_offset)
                .map_err(|_| corrupt("qcow2: compressed cluster too large"))?;
            let mut compressed = vec![0u8; len];
            self.reader.seek(SeekFrom::Start(compressed_offset))?;
            self.reader.read_exact(&mut compressed)?;
            let decoded = decompress_zlib_cluster(&compressed, cluster_size)?;
            return Ok(ClusterState::Decoded(decoded));
        }
        if entry & !(QCOW2_OFFSET_MASK | QCOW2_COPIED_FLAG) != 0 {
            return Err(corrupt("qcow2: malformed L2 entry"));
        }
        let data_offset = entry & QCOW2_OFFSET_MASK;
        if data_offset == 0
            || data_offset % cluster_size != 0
            || data_offset
                .checked_add(cluster_size)
                .is_none_or(|end| end > self.file_len)
        {
            return Err(corrupt("qcow2: data cluster out of bounds"));
        }
        Ok(ClusterState::Data {
            offset: data_offset,
        })
    }

    fn fill_cluster_slice(
        &mut self,
        cluster_index: u64,
        in_cluster: usize,
        dst: &mut [u8],
    ) -> Result<()> {
        match self.cluster_state(cluster_index)? {
            ClusterState::Zero => dst.fill(0),
            ClusterState::Data { offset } => {
                let start = offset
                    .checked_add(in_cluster as u64)
                    .ok_or_else(|| corrupt("qcow2: read offset overflows"))?;
                self.reader.seek(SeekFrom::Start(start))?;
                self.reader.read_exact(dst)?;
            }
            ClusterState::Decoded(cluster) => {
                let end = in_cluster
                    .checked_add(dst.len())
                    .ok_or_else(|| corrupt("qcow2: cluster slice overflows"))?;
                let slice = cluster
                    .get(in_cluster..end)
                    .ok_or_else(|| corrupt("qcow2: decoded cluster slice out of bounds"))?;
                dst.copy_from_slice(slice);
            }
        }
        Ok(())
    }
}

fn decompress_zlib_cluster(bytes: &[u8], cluster_size: u64) -> Result<Vec<u8>> {
    let target =
        usize::try_from(cluster_size).map_err(|_| corrupt("qcow2: cluster size too large"))?;
    let decoder = flate2::read::ZlibDecoder::new(bytes);
    let mut out = Vec::new();
    decoder
        .take(cluster_size)
        .read_to_end(&mut out)
        .map_err(|error| corrupt(format!("qcow2: compressed cluster decode failed: {error}")))?;
    if out.len() > target {
        out.truncate(target);
    }
    if out.len() < target {
        out.resize(target, 0);
    }
    Ok(out)
}

impl BlockSource for Qcow2Source {
    fn format(&self) -> DeviceImageFormat {
        DeviceImageFormat::Qcow2
    }

    fn virtual_size(&self) -> u64 {
        self.header.size
    }

    fn source_size(&self) -> u64 {
        self.file_len
    }

    fn cluster_size(&self) -> Option<u64> {
        Some(self.header.cluster_size)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| corrupt("qcow2 read range overflows"))?;
        let virtual_size = self.header.size;
        let cluster_size = self.header.cluster_size;
        let window_bytes =
            usize::try_from(cluster_size).map_err(|_| corrupt("qcow2: cluster size too large"))?;
        let mut done = 0usize;
        while done < buf.len() {
            let current = offset + done as u64;
            if current >= virtual_size {
                buf[done..].fill(0);
                break;
            }
            let cluster_index = current / cluster_size;
            let in_cluster = usize::try_from(current % cluster_size)
                .map_err(|_| corrupt("qcow2: cluster offset too large"))?;
            let remaining = usize::try_from(virtual_size - current).unwrap_or(usize::MAX);
            let want = (buf.len() - done)
                .min(window_bytes - in_cluster)
                .min(remaining);
            let end = done + want;
            self.fill_cluster_slice(cluster_index, in_cluster, &mut buf[done..end])?;
            done = end;
        }
        Ok(())
    }
}

/// Open a raw or qcow2 source. With `format == None` qcow2 is detected by
/// its leading magic bytes.
pub fn open_block_source(
    path: &Path,
    format: Option<DeviceImageFormat>,
) -> Result<Box<dyn BlockSource>> {
    match format {
        Some(DeviceImageFormat::Qcow2) => Ok(Box::new(Qcow2Source::open(path)?)),
        Some(DeviceImageFormat::Raw) => Ok(Box::new(RawSource::open(path)?)),
        None => {
            let mut magic = [0u8; 4];
            let is_qcow2 = File::open(path)
                .and_then(|mut file| file.read_exact(&mut magic))
                .is_ok()
                && magic == QCOW2_MAGIC;
            if is_qcow2 {
                Ok(Box::new(Qcow2Source::open(path)?))
            } else {
                Ok(Box::new(RawSource::open(path)?))
            }
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn partition_table_probe(
    source: &mut dyn BlockSource,
    head: &[u8],
    virtual_size: u64,
) -> Result<Option<PartitionTableInfo>> {
    for sector_size in [512u64, 4096u64] {
        let Some(info) = probe_gpt(source, head, sector_size, virtual_size)? else {
            continue;
        };
        return Ok(Some(info));
    }
    if head.len() >= 512 && head[510] == 0x55 && head[511] == 0xAA {
        let has_entry = (0..4).any(|index| head[446 + index * 16 + 4] != 0);
        if has_entry {
            return Ok(Some(PartitionTableInfo {
                kind: "mbr",
                sector_size: 512,
                hash: sha256_hex(&head[..512]),
            }));
        }
    }
    Ok(None)
}

fn probe_gpt(
    source: &mut dyn BlockSource,
    head: &[u8],
    sector_size: u64,
    virtual_size: u64,
) -> Result<Option<PartitionTableInfo>> {
    let sig = usize::try_from(sector_size).unwrap_or(usize::MAX);
    let Some(signature) = head.get(sig..sig + 8) else {
        return Ok(None);
    };
    if signature != GPT_SIGNATURE {
        return Ok(None);
    }
    if head.len() < sig + GPT_HEADER_MIN_SIZE as usize {
        return Ok(None);
    }
    let header_size = le_u32(head, sig + 12)?;
    if header_size < GPT_HEADER_MIN_SIZE || u64::from(header_size) > sector_size {
        return Ok(None);
    }
    let header_size_usize = header_size as usize;
    if head.len() < sig + header_size_usize {
        return Ok(None);
    }
    let entry_lba = le_u64(head, sig + 72)?;
    let entry_count = u64::from(le_u32(head, sig + 80)?);
    let entry_size = u64::from(le_u32(head, sig + 84)?);
    if entry_count == 0 || entry_count > 4096 || !(128..=4096).contains(&entry_size) {
        return Ok(None);
    }
    let Some(entries_bytes) = entry_count.checked_mul(entry_size) else {
        return Ok(None);
    };
    if entries_bytes > MAX_GPT_ENTRIES_BYTES {
        return Ok(None);
    }
    let Some(entries_offset) = entry_lba.checked_mul(sector_size) else {
        return Ok(None);
    };
    let Some(entries_end) = entries_offset.checked_add(entries_bytes) else {
        return Ok(None);
    };
    if entry_lba < 1 || entries_end > virtual_size {
        return Ok(None);
    }
    let len = usize::try_from(entries_bytes).map_err(|_| corrupt("gpt: entries too large"))?;
    let mut entries = vec![0u8; len];
    source.read_at(entries_offset, &mut entries)?;
    let mut table = Vec::with_capacity(sig + header_size_usize + entries.len());
    table.extend_from_slice(&head[..sig]);
    table.extend_from_slice(&head[sig..sig + header_size_usize]);
    table.extend_from_slice(&entries);
    let hash = sha256_hex(&table);
    Ok(Some(PartitionTableInfo {
        kind: "gpt",
        sector_size: u32::try_from(sector_size).unwrap_or(512),
        hash,
    }))
}

struct PartitionTableInfo {
    kind: &'static str,
    sector_size: u32,
    hash: String,
}

fn detect_partition_table(source: &mut dyn BlockSource) -> Result<PartitionTableInfo> {
    let virtual_size = source.virtual_size();
    let head_len = usize::try_from(virtual_size.min(PARTITION_SCAN_BYTES))
        .map_err(|_| corrupt("device: size too large"))?;
    let mut head = vec![0u8; head_len];
    source.read_at(0, &mut head)?;
    if let Some(info) = partition_table_probe(source, &head, virtual_size)? {
        return Ok(info);
    }
    Ok(PartitionTableInfo {
        kind: "none",
        sector_size: 512,
        hash: sha256_hex(&[]),
    })
}

/// Detect device metadata (size, format, sector size, partition table and
/// its SHA-256 hash) for an open block source.
pub fn detect_metadata(source: &mut dyn BlockSource) -> Result<DeviceMetadata> {
    let table = detect_partition_table(source)?;
    Ok(DeviceMetadata {
        format: source.format().name().to_string(),
        virtual_size: source.virtual_size(),
        sector_size: table.sector_size,
        partition_table: table.kind.to_string(),
        partition_table_hash: table.hash,
        cluster_size: source.cluster_size(),
        source_size: source.source_size(),
    })
}

/// Apply a caller-supplied sector-size override for table-less images.
pub fn apply_sector_size_override(
    metadata: &mut DeviceMetadata,
    sector_size: Option<u32>,
) -> Result<()> {
    let Some(sector_size) = sector_size else {
        return Ok(());
    };
    if sector_size < 512 || !sector_size.is_power_of_two() || sector_size > 65536 {
        return Err(VaultError::InvalidInput(format!(
            "invalid sector size {sector_size} (expected a power of two between 512 and 65536)"
        )));
    }
    if metadata.partition_table != "none" {
        return Err(VaultError::InvalidInput(format!(
            "sector size is detected from the {} partition table; --sector-size only applies to images without one",
            metadata.partition_table
        )));
    }
    metadata.sector_size = sector_size;
    Ok(())
}

/// True when every byte is zero.
#[must_use]
pub fn is_all_zero(bytes: &[u8]) -> bool {
    let mut chunks = bytes.chunks_exact(8);
    if !chunks.all(|chunk| chunk == &[0u8; 8][..]) {
        return false;
    }
    chunks.remainder().iter().all(|&byte| byte == 0)
}

fn validate_chunk_size(chunk_bytes: u64) -> Result<()> {
    if chunk_bytes == 0 || chunk_bytes > MAX_CHUNK_BYTES {
        return Err(VaultError::InvalidInput(format!(
            "chunk size {chunk_bytes} outside supported range 1..={MAX_CHUNK_BYTES}"
        )));
    }
    Ok(())
}

/// Stream a block source in `chunk_bytes` chunks, calling `on_data` only
/// for non-zero chunks. All-zero chunks are counted as holes.
pub fn stream_sparse(
    source: &mut dyn BlockSource,
    chunk_bytes: u64,
    mut on_data: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<SparseStreamStats> {
    validate_chunk_size(chunk_bytes)?;
    let size = source.virtual_size();
    let mut stats = SparseStreamStats::default();
    if size == 0 {
        return Ok(stats);
    }
    let buffer_len = usize::try_from(chunk_bytes.min(size))
        .map_err(|_| corrupt("device: chunk size too large"))?;
    let mut buffer = vec![0u8; buffer_len];
    let mut offset = 0u64;
    while offset < size {
        let len = (size - offset).min(chunk_bytes);
        let len_usize = usize::try_from(len).map_err(|_| corrupt("device: chunk too large"))?;
        let chunk = &mut buffer[..len_usize];
        source.read_at(offset, chunk)?;
        stats.chunks += 1;
        if is_all_zero(chunk) {
            stats.hole_chunks += 1;
            stats.hole_bytes += len;
        } else {
            stats.data_bytes += len;
            on_data(offset, chunk)?;
        }
        offset += len;
    }
    Ok(stats)
}

/// Stage a block source as a sparse file: only non-zero chunks are
/// written; the file is sized to `virtual_size` with holes elsewhere.
pub fn stage_sparse_image(
    source: &mut dyn BlockSource,
    path: &Path,
    chunk_bytes: u64,
) -> Result<SparseStreamStats> {
    let size = source.virtual_size();
    let mut file = File::create(path)?;
    let stats = stream_sparse(source, chunk_bytes, |offset, bytes| {
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(bytes)?;
        Ok(())
    })?;
    file.set_len(size)?;
    file.flush()?;
    Ok(stats)
}

/// Normalize a staged image's timestamps so identical content produces an
/// identical flat manifest root (staging inodes are freshly created).
pub fn normalize_staged_file(path: &Path) -> Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_times(
        fs::FileTimes::new()
            .set_accessed(UNIX_EPOCH)
            .set_modified(UNIX_EPOCH),
    )?;
    Ok(())
}

/// Overlay changed `(start, end_exclusive)` regions from `source` onto an
/// existing staged image, writing zeros for changed holes so stale bytes
/// from the previous snapshot are cleared.
pub fn overlay_regions(
    source: &mut dyn BlockSource,
    staged_path: &Path,
    regions: &[(u64, u64)],
    chunk_bytes: u64,
) -> Result<SparseStreamStats> {
    validate_chunk_size(chunk_bytes)?;
    let mut file = OpenOptions::new().write(true).open(staged_path)?;
    let mut stats = SparseStreamStats::default();
    for &(start, end) in regions {
        let mut offset = start;
        while offset < end {
            let len = (end - offset).min(chunk_bytes);
            let len_usize = usize::try_from(len).map_err(|_| corrupt("device: chunk too large"))?;
            let mut buffer = vec![0u8; len_usize];
            source.read_at(offset, &mut buffer)?;
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(&buffer)?;
            stats.chunks += 1;
            if is_all_zero(&buffer) {
                stats.hole_chunks += 1;
                stats.hole_bytes += len;
            } else {
                stats.data_bytes += len;
            }
            offset += len;
        }
    }
    file.flush()?;
    Ok(stats)
}

fn read_snapshot_range(
    inode: &Inode,
    source: &dyn SlabSource,
    start: u64,
    end: u64,
) -> Result<Vec<u8>> {
    crate::snapshot_fs::read_inode_range(inode, source, start, end, DEVICE_IMAGE_NAME)
        .map_err(VaultError::Corrupt)
}

fn inode_file_size(inode: &Inode) -> Option<u64> {
    match &inode.content_handle {
        ContentHandle::InlineData(bytes) => Some(bytes.len() as u64),
        ContentHandle::SliceMap(slices) => slices.last().map(|slice| slice.file_byte_end),
        _ => None,
    }
}

/// Materialize the snapshot's `device.img` into a sparse file at `out`.
pub fn materialize_inode_sparse(
    inode: &Inode,
    source: &dyn SlabSource,
    expected_size: u64,
    out: &Path,
    chunk_bytes: u64,
) -> Result<SparseStreamStats> {
    validate_chunk_size(chunk_bytes)?;
    if let Some(actual) = inode_file_size(inode) {
        if actual != expected_size {
            return Err(corrupt(format!(
                "device image size mismatch: snapshot has {actual} bytes, metadata says {expected_size}"
            )));
        }
    }
    let mut file = File::create(out)?;
    let mut stats = SparseStreamStats::default();
    let mut offset = 0u64;
    while offset < expected_size {
        let end = (offset + chunk_bytes).min(expected_size);
        let len = end - offset;
        let bytes = read_snapshot_range(inode, source, offset, end)?;
        let len_usize = usize::try_from(len).map_err(|_| corrupt("device: chunk too large"))?;
        if bytes.len() != len_usize {
            return Err(corrupt(format!(
                "device image short read at {offset}: got {} of {len} bytes",
                bytes.len()
            )));
        }
        stats.chunks += 1;
        if is_all_zero(&bytes) {
            stats.hole_chunks += 1;
            stats.hole_bytes += len;
        } else {
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(&bytes)?;
            stats.data_bytes += len;
        }
        offset = end;
    }
    file.set_len(expected_size)?;
    file.flush()?;
    Ok(stats)
}

/// Classify a restore target path without opening it for writing.
pub fn classify_target(path: &Path) -> Result<TargetKind> {
    if path.exists() {
        let metadata = fs::metadata(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            let file_type = metadata.file_type();
            if file_type.is_block_device() {
                return Ok(TargetKind::BlockDevice);
            }
            if file_type.is_char_device() {
                return Ok(TargetKind::Other);
            }
        }
        if metadata.is_file() {
            return Ok(TargetKind::RegularFile);
        }
        return Ok(TargetKind::Other);
    }
    #[cfg(unix)]
    if is_under_dev(path) {
        return Ok(TargetKind::BlockDevice);
    }
    #[cfg(windows)]
    if path.to_string_lossy().starts_with(r"\\.\") {
        return Ok(TargetKind::BlockDevice);
    }
    Ok(TargetKind::RegularFile)
}

#[cfg(unix)]
fn is_under_dev(path: &Path) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(std::path::Component::RootDir))
        && matches!(
            components.next(),
            Some(std::path::Component::Normal(segment)) if segment == "dev"
        )
}

/// Validate a restore target against the safety policy. Pure so the
/// refusal rules are testable without real device nodes.
pub fn validate_restore_target(
    kind: TargetKind,
    existing_len: Option<u64>,
    virtual_size: u64,
    opts: &DeviceRestoreOptions,
) -> Result<()> {
    match kind {
        TargetKind::Other => Err(VaultError::InvalidInput(
            "refusing to restore to this target: not a regular file or block device".to_string(),
        )),
        TargetKind::BlockDevice => {
            if !opts.confirm_block_device {
                return Err(VaultError::InvalidInput(
                    "refusing to restore to a block device without explicit confirmation (pass --confirm-block-device)"
                        .to_string(),
                ));
            }
            if let Some(len) = existing_len {
                if len > 0 && len < virtual_size {
                    return Err(VaultError::InvalidInput(format!(
                        "target block device is too small: {len} bytes < image size {virtual_size} bytes"
                    )));
                }
            }
            Ok(())
        }
        TargetKind::RegularFile => {
            if existing_len.is_some() && !opts.overwrite {
                return Err(VaultError::InvalidInput(
                    "target file already exists; pass --overwrite to replace it".to_string(),
                ));
            }
            Ok(())
        }
    }
}

fn validate_target_path(
    path: &Path,
    virtual_size: u64,
    opts: &DeviceRestoreOptions,
) -> Result<TargetKind> {
    let kind = classify_target(path)?;
    let existing_len = if kind == TargetKind::Other || !path.exists() {
        None
    } else {
        Some(fs::metadata(path)?.len())
    };
    validate_restore_target(kind, existing_len, virtual_size, opts)?;
    Ok(kind)
}

fn table_matches(table: &PartitionTableInfo, metadata: &DeviceMetadata) -> bool {
    table.kind == metadata.partition_table
        && table.sector_size == metadata.sector_size
        && table.hash == metadata.partition_table_hash
}

fn finish_verification(probe: Result<bool>, path: &Path, kind: TargetKind) -> Result<bool> {
    match probe {
        Ok(true) => Ok(true),
        Ok(false) => Err(corrupt(format!(
            "partition table verification failed for {}",
            path.display()
        ))),
        Err(_) if kind == TargetKind::BlockDevice => Ok(false),
        Err(error) => Err(error),
    }
}

fn verify_partition_table(
    path: &Path,
    metadata: &DeviceMetadata,
    kind: TargetKind,
) -> Result<bool> {
    let probe = RawSource::open(path).and_then(|mut raw| {
        let table = detect_partition_table(&mut raw)?;
        Ok(table_matches(&table, metadata))
    });
    finish_verification(probe, path, kind)
}

fn verify_qcow2_partition_table(path: &Path, metadata: &DeviceMetadata) -> Result<bool> {
    let probe = Qcow2Source::open(path).and_then(|mut image| {
        let table = detect_partition_table(&mut image)?;
        Ok(table_matches(&table, metadata))
    });
    finish_verification(probe, path, TargetKind::RegularFile)
}

/// Restore a device snapshot's `device.img` to a raw file or block device.
#[allow(clippy::too_many_arguments)]
pub fn restore_image(
    seq: u64,
    inode: &Inode,
    source: &dyn SlabSource,
    metadata: &DeviceMetadata,
    target: &Path,
    opts: &DeviceRestoreOptions,
) -> Result<DeviceRestoreReport> {
    let kind = validate_target_path(target, metadata.virtual_size, opts)?;
    if let Some(actual) = inode_file_size(inode) {
        if actual != metadata.virtual_size {
            return Err(corrupt(format!(
                "device image size mismatch: snapshot has {actual} bytes, metadata says {}",
                metadata.virtual_size
            )));
        }
    }
    let mut file = match kind {
        TargetKind::RegularFile => OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(target)?,
        TargetKind::BlockDevice => OpenOptions::new().write(true).open(target)?,
        TargetKind::Other => {
            return Err(VaultError::InvalidInput(format!(
                "refusing to restore to {}: not a regular file or block device",
                target.display()
            )))
        }
    };
    let mut data_bytes = 0u64;
    let mut sparse_bytes = 0u64;
    let mut offset = 0u64;
    while offset < metadata.virtual_size {
        let end = (offset + DEFAULT_CHUNK_BYTES).min(metadata.virtual_size);
        let bytes = read_snapshot_range(inode, source, offset, end)?;
        let len = end - offset;
        let len_usize = usize::try_from(len).map_err(|_| corrupt("device: chunk too large"))?;
        if bytes.len() != len_usize {
            return Err(corrupt(format!(
                "device image short read at {offset}: got {} of {len} bytes",
                bytes.len()
            )));
        }
        let zero = is_all_zero(&bytes);
        if zero {
            sparse_bytes += len;
        } else {
            data_bytes += len;
        }
        if zero && kind == TargetKind::RegularFile {
            offset = end;
            continue;
        }
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&bytes)?;
        offset = end;
    }
    if kind == TargetKind::RegularFile {
        file.set_len(metadata.virtual_size)?;
    }
    file.flush()?;
    drop(file);
    let verified = verify_partition_table(target, metadata, kind)?;
    Ok(DeviceRestoreReport {
        seq,
        target: target.to_string_lossy().to_string(),
        target_kind: kind.as_str().to_string(),
        virtual_size: metadata.virtual_size,
        data_bytes,
        sparse_bytes,
        format: metadata.format.clone(),
        sector_size: metadata.sector_size,
        partition_table: metadata.partition_table.clone(),
        partition_table_hash: metadata.partition_table_hash.clone(),
        partition_table_verified: verified,
    })
}

/// Export a device snapshot as a raw image (byte-identical to the
/// original device/image; sparse holes stay holes in the output file).
pub fn export_raw_image(
    seq: u64,
    inode: &Inode,
    source: &dyn SlabSource,
    metadata: &DeviceMetadata,
    to: &Path,
    overwrite: bool,
) -> Result<DeviceExportReport> {
    if classify_target(to)? != TargetKind::RegularFile {
        return Err(VaultError::InvalidInput(format!(
            "export target {} must be a regular file",
            to.display()
        )));
    }
    let restore_opts = DeviceRestoreOptions {
        overwrite,
        confirm_block_device: false,
    };
    let report = restore_image(seq, inode, source, metadata, to, &restore_opts)?;
    Ok(DeviceExportReport {
        seq,
        target: to.to_string_lossy().to_string(),
        format: "raw".to_string(),
        virtual_size: metadata.virtual_size,
        file_size: metadata.virtual_size,
        data_bytes: report.data_bytes,
        sparse_bytes: report.sparse_bytes,
        cluster_size: None,
        partition_table: metadata.partition_table.clone(),
        partition_table_hash: metadata.partition_table_hash.clone(),
        partition_table_verified: report.partition_table_verified,
    })
}

fn qcow2_write_all_at(
    file: &mut File,
    bytes: &[u8],
    cluster_index: u64,
    cluster_size: u64,
) -> Result<()> {
    let offset = cluster_index
        .checked_mul(cluster_size)
        .ok_or_else(|| corrupt("qcow2 export: offset overflows"))?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(bytes)?;
    Ok(())
}

fn qcow2_refcount_layout(
    cluster_size: u64,
    l1_clusters: u64,
    max_l2_clusters: u64,
    max_data_clusters: u64,
) -> (u64, u64) {
    let entries_per_block = (cluster_size / 2).max(1);
    let mut ref_blocks = 1u64;
    let mut table_clusters = 1u64;
    for _ in 0..16 {
        let upper = 1u64
            .saturating_add(table_clusters)
            .saturating_add(ref_blocks)
            .saturating_add(l1_clusters)
            .saturating_add(max_l2_clusters)
            .saturating_add(max_data_clusters);
        let need_blocks = upper.div_ceil(entries_per_block).max(1);
        let need_table = (need_blocks * 8).div_ceil(cluster_size).max(1);
        if need_blocks == ref_blocks && need_table == table_clusters {
            break;
        }
        ref_blocks = need_blocks;
        table_clusters = need_table;
    }
    (ref_blocks, table_clusters)
}

fn refcount_increment(
    counts: &mut BTreeMap<u64, Vec<u16>>,
    cluster_index: u64,
    entries_per_block: u64,
) -> Result<()> {
    let block = cluster_index / entries_per_block;
    let slot = usize::try_from(cluster_index % entries_per_block)
        .map_err(|_| corrupt("qcow2 export: refcount slot too large"))?;
    let entries = counts
        .entry(block)
        .or_insert_with(|| vec![0u16; entries_per_block as usize]);
    let entry = entries
        .get_mut(slot)
        .ok_or_else(|| corrupt("qcow2 export: refcount slot out of bounds"))?;
    *entry = entry
        .checked_add(1)
        .ok_or_else(|| corrupt("qcow2 export: refcount overflow"))?;
    Ok(())
}

fn qcow2_header_bytes(
    cluster_bits: u32,
    virtual_size: u64,
    l1_size: u32,
    l1_table_offset: u64,
    refcount_table_offset: u64,
    refcount_table_clusters: u32,
    cluster_size: usize,
) -> Vec<u8> {
    let mut header = vec![0u8; cluster_size];
    header[..4].copy_from_slice(&QCOW2_MAGIC);
    header[4..8].copy_from_slice(&3u32.to_be_bytes());
    header[20..24].copy_from_slice(&cluster_bits.to_be_bytes());
    header[24..32].copy_from_slice(&virtual_size.to_be_bytes());
    header[36..40].copy_from_slice(&l1_size.to_be_bytes());
    header[40..48].copy_from_slice(&l1_table_offset.to_be_bytes());
    header[48..56].copy_from_slice(&refcount_table_offset.to_be_bytes());
    header[56..60].copy_from_slice(&refcount_table_clusters.to_be_bytes());
    header[96..100].copy_from_slice(&4u32.to_be_bytes());
    header[100..104].copy_from_slice(&(QCOW2_HEADER_V3 as u32).to_be_bytes());
    header
}

struct Qcow2WriterState {
    l1_entries: Vec<u64>,
    current_l1: Option<u64>,
    l2_table: Vec<u64>,
    l2_cluster: u64,
}

/// Export a device snapshot as a deterministic QCOW2 v3 image whose
/// virtual disk bytes equal the original raw image (partition table
/// included). All-zero clusters stay unallocated.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn export_qcow2_image(
    seq: u64,
    inode: &Inode,
    source: &dyn SlabSource,
    metadata: &DeviceMetadata,
    to: &Path,
    overwrite: bool,
    cluster_bytes: u64,
) -> Result<DeviceExportReport> {
    if classify_target(to)? != TargetKind::RegularFile {
        return Err(VaultError::InvalidInput(format!(
            "export target {} must be a regular file",
            to.display()
        )));
    }
    if to.exists() && !overwrite {
        return Err(VaultError::InvalidInput(format!(
            "{} already exists; pass --overwrite to replace it",
            to.display()
        )));
    }
    if !(512..=(2 * 1024 * 1024)).contains(&cluster_bytes) || !cluster_bytes.is_power_of_two() {
        return Err(VaultError::InvalidInput(format!(
            "invalid qcow2 cluster size {cluster_bytes} (power of two in 512..=2097152)"
        )));
    }
    if let Some(actual) = inode_file_size(inode) {
        if actual != metadata.virtual_size {
            return Err(corrupt(format!(
                "device image size mismatch: snapshot has {actual} bytes, metadata says {}",
                metadata.virtual_size
            )));
        }
    }
    let cluster_size = cluster_bytes;
    let cluster_bits = cluster_size.trailing_zeros();
    let l2_entries = cluster_size / 8;
    let virtual_size = metadata.virtual_size;
    let needed_l1 = Qcow2Header::needed_l1(virtual_size, cluster_size);
    let l1_size = needed_l1.max(1);
    if l1_size > u64::from(u32::MAX) || l1_size > 1 << 24 {
        return Err(VaultError::InvalidInput(
            "device image is too large for a qcow2 export with this cluster size".to_string(),
        ));
    }
    let l1_clusters = (l1_size * 8).div_ceil(cluster_size).max(1);
    let max_data_clusters = virtual_size.div_ceil(cluster_size);
    let (ref_blocks, ref_table_clusters) =
        qcow2_refcount_layout(cluster_size, l1_clusters, l1_size, max_data_clusters);
    if ref_blocks > 1 << 20 || ref_table_clusters > u64::from(u32::MAX) {
        return Err(VaultError::InvalidInput(
            "device image is too large for a qcow2 export".to_string(),
        ));
    }
    let ref_table_offset = cluster_size;
    let ref_blocks_cluster = 1 + ref_table_clusters;
    let l1_offset = (ref_blocks_cluster + ref_blocks) * cluster_size;
    let mut next_free = ref_blocks_cluster + ref_blocks + l1_clusters;
    let entries_per_refblock = (cluster_size / 2).max(1);
    let mut ref_counts: BTreeMap<u64, Vec<u16>> = BTreeMap::new();
    for cluster_index in 0..next_free {
        refcount_increment(&mut ref_counts, cluster_index, entries_per_refblock)?;
    }
    let mut state = Qcow2WriterState {
        l1_entries: vec![0u64; l1_size as usize],
        current_l1: None,
        l2_table: vec![0u64; l2_entries as usize],
        l2_cluster: 0,
    };
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(to)?;
    let mut data_bytes = 0u64;
    let mut sparse_bytes = 0u64;
    let mut offset = 0u64;
    while offset < virtual_size {
        let end = (offset + cluster_size).min(virtual_size);
        let remaining = usize::try_from(end - offset)
            .map_err(|_| corrupt("qcow2 export: cluster too large"))?;
        let mut cluster = read_snapshot_range(inode, source, offset, end)?;
        if cluster.len() != remaining {
            return Err(corrupt(format!(
                "device image short read at {offset}: got {} of {remaining} bytes",
                cluster.len()
            )));
        }
        let logical_len = end - offset;
        if is_all_zero(&cluster) {
            sparse_bytes += logical_len;
        } else {
            let window_bytes = usize::try_from(cluster_size)
                .map_err(|_| corrupt("qcow2 export: cluster too large"))?;
            if cluster.len() < window_bytes {
                cluster.resize(window_bytes, 0);
            }
            let cluster_index = offset / cluster_size;
            let l1_index = cluster_index / l2_entries;
            let l2_index = (cluster_index % l2_entries) as usize;
            if state.current_l1 != Some(l1_index) {
                flush_qcow2_l2(&mut file, &mut state, cluster_size)?;
                let l2_cluster = next_free;
                next_free += 1;
                refcount_increment(&mut ref_counts, l2_cluster, entries_per_refblock)?;
                state.current_l1 = Some(l1_index);
                state.l2_cluster = l2_cluster;
                state.l2_table.fill(0);
            }
            let data_cluster = next_free;
            next_free += 1;
            refcount_increment(&mut ref_counts, data_cluster, entries_per_refblock)?;
            qcow2_write_all_at(&mut file, &cluster, data_cluster, cluster_size)?;
            let data_offset = data_cluster * cluster_size;
            state.l2_table[l2_index] = data_offset | QCOW2_COPIED_FLAG;
            data_bytes += logical_len;
        }
        offset = end;
    }
    flush_qcow2_l2(&mut file, &mut state, cluster_size)?;
    let l1_clusters_usize =
        usize::try_from(l1_clusters).map_err(|_| corrupt("qcow2 export: L1 table too large"))?;
    let window_bytes = usize::try_from(cluster_size)
        .map_err(|_| corrupt("qcow2 export: cluster size too large"))?;
    let mut l1_bytes = vec![0u8; l1_clusters_usize * window_bytes];
    for (index, entry) in state.l1_entries.iter().enumerate() {
        let start = index * 8;
        l1_bytes[start..start + 8].copy_from_slice(&entry.to_be_bytes());
    }
    qcow2_write_all_at(
        &mut file,
        &l1_bytes,
        ref_blocks_cluster + ref_blocks,
        cluster_size,
    )?;
    write_qcow2_refcounts(
        &mut file,
        &ref_counts,
        ref_table_clusters,
        ref_blocks_cluster,
        ref_blocks,
        cluster_size,
        entries_per_refblock,
    )?;
    let header = qcow2_header_bytes(
        cluster_bits,
        virtual_size,
        u32::try_from(l1_size).unwrap_or(u32::MAX),
        l1_offset,
        ref_table_offset,
        u32::try_from(ref_table_clusters).unwrap_or(u32::MAX),
        window_bytes,
    );
    qcow2_write_all_at(&mut file, &header, 0, cluster_size)?;
    let total_len = next_free
        .checked_mul(cluster_size)
        .ok_or_else(|| corrupt("qcow2 export: output size overflows"))?;
    file.set_len(total_len)?;
    file.flush()?;
    drop(file);
    let verified = verify_qcow2_partition_table(to, metadata)?;
    Ok(DeviceExportReport {
        seq,
        target: to.to_string_lossy().to_string(),
        format: "qcow2".to_string(),
        virtual_size,
        file_size: total_len,
        data_bytes,
        sparse_bytes,
        cluster_size: Some(cluster_size),
        partition_table: metadata.partition_table.clone(),
        partition_table_hash: metadata.partition_table_hash.clone(),
        partition_table_verified: verified,
    })
}

fn flush_qcow2_l2(file: &mut File, state: &mut Qcow2WriterState, cluster_size: u64) -> Result<()> {
    let Some(l1_index) = state.current_l1 else {
        return Ok(());
    };
    let mut bytes = vec![0u8; state.l2_table.len() * 8];
    for (index, entry) in state.l2_table.iter().enumerate() {
        let start = index * 8;
        bytes[start..start + 8].copy_from_slice(&entry.to_be_bytes());
    }
    qcow2_write_all_at(file, &bytes, state.l2_cluster, cluster_size)?;
    let l1_offset = state.l2_cluster * cluster_size;
    let idx = usize::try_from(l1_index).map_err(|_| corrupt("qcow2 export: L1 index too large"))?;
    let slot = state
        .l1_entries
        .get_mut(idx)
        .ok_or_else(|| corrupt("qcow2 export: L1 index out of bounds"))?;
    *slot = l1_offset | QCOW2_COPIED_FLAG;
    state.current_l1 = None;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_qcow2_refcounts(
    file: &mut File,
    counts: &BTreeMap<u64, Vec<u16>>,
    ref_table_clusters: u64,
    ref_blocks_cluster: u64,
    ref_blocks: u64,
    cluster_size: u64,
    entries_per_refblock: u64,
) -> Result<()> {
    let window_bytes = usize::try_from(cluster_size)
        .map_err(|_| corrupt("qcow2 export: cluster size too large"))?;
    let table_entries = usize::try_from(ref_table_clusters * cluster_size / 8)
        .map_err(|_| corrupt("qcow2 export: refcount table too large"))?;
    let mut table = vec![0u64; table_entries];
    for block in 0..ref_blocks {
        let slot = usize::try_from(block).map_err(|_| corrupt("qcow2 export: refblock index"))?;
        if let Some(entry) = table.get_mut(slot) {
            *entry = (ref_blocks_cluster + block) * cluster_size;
        }
    }
    let mut table_bytes = vec![0u8; table_entries * 8];
    for (index, entry) in table.iter().enumerate() {
        let start = index * 8;
        table_bytes[start..start + 8].copy_from_slice(&entry.to_be_bytes());
    }
    let table_clusters_usize = usize::try_from(ref_table_clusters)
        .map_err(|_| corrupt("qcow2 export: refcount table too large"))?;
    let table_cluster_size = table_clusters_usize * window_bytes;
    if table_bytes.len() < table_cluster_size {
        table_bytes.resize(table_cluster_size, 0);
    }
    qcow2_write_all_at(file, &table_bytes, 1, cluster_size)?;
    let entries_usize = usize::try_from(entries_per_refblock)
        .map_err(|_| corrupt("qcow2 export: refcount block too large"))?;
    let _ = counts;
    for block in 0..ref_blocks {
        let mut values = vec![0u16; entries_usize];
        if let Some(entries) = counts.get(&block) {
            for (slot, value) in entries.iter().enumerate().take(entries_usize) {
                values[slot] = *value;
            }
        }
        let mut bytes = vec![0u8; entries_usize * 2];
        for (index, value) in values.iter().enumerate() {
            let start = index * 2;
            bytes[start..start + 2].copy_from_slice(&value.to_be_bytes());
        }
        qcow2_write_all_at(file, &bytes, ref_blocks_cluster + block, cluster_size)?;
    }
    Ok(())
}

/// Drive the QCOW2 parser over arbitrary bytes (fuzz wrapper): opens an
/// in-memory image, reads up to 64 KiB at a time (bounded to 128 KiB of
/// virtual data), and returns the number of bytes read.
#[must_use]
pub fn probe_qcow2_bytes(bytes: &[u8]) -> usize {
    let cursor = std::io::Cursor::new(bytes.to_vec());
    let Ok(mut source) = Qcow2Source::from_reader(Box::new(cursor)) else {
        return 0;
    };
    let mut total = 0usize;
    let limit = source.virtual_size().min(128 * 1024);
    let mut buffer = vec![0u8; 64 * 1024];
    let mut offset = 0u64;
    while offset < limit {
        let len = (limit - offset).min(buffer.len() as u64) as usize;
        if source.read_at(offset, &mut buffer[..len]).is_err() {
            return 0;
        }
        total += len;
        offset += len as u64;
    }
    total
}

/// A temporary staging directory; removed on drop. Only files created by
/// the device backup are inside it.
pub struct TempStaging {
    dir: PathBuf,
}

impl TempStaging {
    /// Create a unique staging directory under the system temp dir.
    pub fn new() -> Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for attempt in 0..1000u32 {
            let dir = base.join(format!("limnium-device-{pid}-{attempt}"));
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Self { dir }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(corrupt(
            "device staging: could not create a unique temporary directory",
        ))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempStaging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
#[allow(clippy::too_many_lines)]
mod tests {
    use super::*;
    use crate::vault::{SnapshotOptions, Vault};
    use std::io::Cursor;

    const RAW_IMAGE_SIZE: u64 = 4 * 1024 * 1024;
    const GPT_DATA_OFFSETS: [u64; 2] = [1024 * 1024, 3 * 1024 * 1024];
    const GPT_DATA_LEN: usize = 64 * 1024;
    const BITMAP_BLOCK: u64 = 65536;

    fn workdir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("limnium-device-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("workdir");
        dir
    }

    fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state & 0xff) as u8);
        }
        out
    }

    fn build_gpt_prefix() -> Vec<u8> {
        let mut table = vec![0u8; 512 + 512 + 128 * 128];
        // Protective MBR.
        table[446 + 4] = 0xEE;
        table[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        table[446 + 12..446 + 16].copy_from_slice(&u32::MAX.to_le_bytes());
        table[510] = 0x55;
        table[511] = 0xAA;
        // Primary GPT header at LBA 1.
        let header = &mut table[512..1024];
        header[..8].copy_from_slice(b"EFI PART");
        header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        header[12..16].copy_from_slice(&92u32.to_le_bytes());
        header[24..32].copy_from_slice(&1u64.to_le_bytes());
        header[32..40].copy_from_slice(&((RAW_IMAGE_SIZE / 512) - 1).to_le_bytes());
        header[40..48].copy_from_slice(&34u64.to_le_bytes());
        header[48..56].copy_from_slice(&((RAW_IMAGE_SIZE / 512) - 34).to_le_bytes());
        header[56..72].copy_from_slice(&[0xAB; 16]);
        header[72..80].copy_from_slice(&2u64.to_le_bytes());
        header[80..84].copy_from_slice(&128u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        // Partition entry 0.
        let entry = &mut table[1024..1152];
        entry[..16].copy_from_slice(&[0x11; 16]);
        entry[16..32].copy_from_slice(&[0x22; 16]);
        entry[32..40].copy_from_slice(&2048u64.to_le_bytes());
        entry[40..48].copy_from_slice(&4095u64.to_le_bytes());
        for (index, unit) in "limnium-test".encode_utf16().enumerate() {
            entry[56 + index * 2..58 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        table
    }

    fn write_gpt_raw(path: &Path, override_first_data: Option<&[u8]>) -> Vec<u8> {
        let prefix = build_gpt_prefix();
        let mut data: Vec<(u64, Vec<u8>)> = Vec::new();
        for (index, offset) in GPT_DATA_OFFSETS.iter().enumerate() {
            let bytes = if index == 0 {
                override_first_data
                    .map_or_else(|| pseudo_random_bytes(GPT_DATA_LEN, 0x51), <[u8]>::to_vec)
            } else {
                pseudo_random_bytes(GPT_DATA_LEN, 0x52)
            };
            data.push((*offset, bytes));
        }
        let mut file = File::create(path).expect("create raw image");
        file.seek(SeekFrom::Start(0)).expect("seek");
        file.write_all(&prefix).expect("write prefix");
        for (offset, bytes) in &data {
            file.seek(SeekFrom::Start(*offset)).expect("seek data");
            file.write_all(bytes).expect("write data");
        }
        file.set_len(RAW_IMAGE_SIZE).expect("set len");
        file.flush().expect("flush");
        let mut expected = vec![0u8; RAW_IMAGE_SIZE as usize];
        expected[..prefix.len()].copy_from_slice(&prefix);
        for (offset, bytes) in &data {
            let start = *offset as usize;
            expected[start..start + bytes.len()].copy_from_slice(bytes);
        }
        expected
    }

    fn vault_slab_bytes(vault: &Vault) -> u64 {
        let mut total = 0u64;
        for (_, path) in vault.slab_paths().expect("slab paths") {
            total += fs::metadata(path).map_or(0, |meta| meta.len());
        }
        total
    }

    fn build_qcow2(
        cluster_bits: u32,
        virtual_size: u64,
        data_clusters: &[(u64, Vec<u8>)],
        compressed: Option<(u64, Vec<u8>)>,
    ) -> (Vec<u8>, Vec<u8>) {
        let cluster_size = 1u64 << cluster_bits;
        let window_bytes = usize::try_from(cluster_size).expect("cluster size");
        let l2_entries = usize::try_from(cluster_size / 8).expect("l2 entries");
        assert_eq!(Qcow2Header::needed_l1(virtual_size, cluster_size).max(1), 1);
        let header_clusters = 1usize;
        let l1_clusters = 1usize;
        let l1_offset = header_clusters * window_bytes;
        let l2_cluster = header_clusters + l1_clusters;
        let mut file = vec![0u8; (header_clusters + l1_clusters + 1) * window_bytes];
        let mut l2 = vec![0u64; l2_entries];
        let mut raw = vec![0u8; usize::try_from(virtual_size).expect("virtual size")];
        let mut place_data = |cluster_index: u64, data: &[u8]| -> u64 {
            let host = (file.len() / window_bytes) as u64;
            file.resize(file.len() + window_bytes, 0);
            let start = host as usize * window_bytes;
            let n = data.len().min(window_bytes);
            file[start..start + n].copy_from_slice(&data[..n]);
            let raw_start = cluster_index as usize * window_bytes;
            if raw_start < raw.len() {
                let m = data.len().min(raw.len() - raw_start);
                raw[raw_start..raw_start + m].copy_from_slice(&data[..m]);
            }
            host
        };
        for (cluster_index, data) in data_clusters {
            let host = place_data(*cluster_index, data);
            l2[*cluster_index as usize % l2_entries] = (host * cluster_size) | QCOW2_COPIED_FLAG;
        }
        if let Some((cluster_index, data)) = compressed {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(&data).expect("compress");
            let compressed_bytes = encoder.finish().expect("finish zlib");
            assert!(compressed_bytes.len() + 17 <= window_bytes);
            let host = place_data(cluster_index, &data);
            let offset = host * cluster_size + 17;
            let start = offset as usize;
            file[start..start + compressed_bytes.len()].copy_from_slice(&compressed_bytes);
            l2[cluster_index as usize % l2_entries] = offset | QCOW2_COMPRESSED_FLAG;
        }
        let l2_start = l2_cluster * window_bytes;
        for (index, entry) in l2.iter().enumerate() {
            let start = l2_start + index * 8;
            file[start..start + 8].copy_from_slice(&entry.to_be_bytes());
        }
        let l2_offset = (l2_cluster as u64) * cluster_size;
        let l1_entry = l2_offset | QCOW2_COPIED_FLAG;
        file[l1_offset..l1_offset + 8].copy_from_slice(&l1_entry.to_be_bytes());
        let header = qcow2_header_bytes(
            cluster_bits,
            virtual_size,
            1,
            l1_offset as u64,
            0,
            0,
            window_bytes,
        );
        file[..window_bytes].copy_from_slice(&header);
        (file, raw)
    }

    const QCOW_CLUSTER_BITS: u32 = 16;
    const QCOW_CLUSTER_SIZE: u64 = 1 << QCOW_CLUSTER_BITS;
    const QCOW_VIRTUAL_SIZE: u64 = 4 * 1024 * 1024;

    fn qcow_clusters(first_cluster_data: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
        let cluster = QCOW_CLUSTER_SIZE as usize;
        build_qcow2(
            QCOW_CLUSTER_BITS,
            QCOW_VIRTUAL_SIZE,
            &[
                (1, first_cluster_data),
                (20, pseudo_random_bytes(cluster, 0x71)),
                (40, pseudo_random_bytes(cluster, 0x72)),
                (55, pseudo_random_bytes(cluster, 0x73)),
            ],
            Some((60, vec![0x44u8; cluster])),
        )
    }

    #[test]
    fn raw_gpt_sparse_roundtrip_and_metadata() {
        let work = workdir("raw-gpt");
        let raw_path = work.join("disk.raw");
        let expected = write_gpt_raw(&raw_path, None);
        let vault_dir = work.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        let report = vault
            .snapshot_device(
                &raw_path,
                "disk",
                &SnapshotOptions::default(),
                &DeviceBackupOptions::default(),
            )
            .expect("snapshot device");
        assert_eq!(report.format, "raw");
        assert_eq!(report.virtual_size, RAW_IMAGE_SIZE);
        assert_eq!(report.sector_size, 512);
        assert_eq!(report.partition_table, "gpt");
        assert_eq!(report.partition_table_hash.len(), 64);
        // The 2 MiB..3 MiB region is an untouched 1 MiB hole chunk.
        assert!(report.sparse_bytes >= 1024 * 1024, "{report:?}");
        assert!(report.changed_bytes.is_none());
        let slab_bytes = vault_slab_bytes(&vault);
        assert!(
            slab_bytes < 400 * 1024,
            "sparse image inflated stored bytes: {slab_bytes} of {RAW_IMAGE_SIZE}"
        );
        let metadata = vault.device_info(report.snapshot).expect("device info");
        assert_eq!(metadata.format, "raw");
        assert_eq!(metadata.partition_table, "gpt");
        assert_eq!(metadata.virtual_size, RAW_IMAGE_SIZE);
        drop(vault);

        // Metadata persists across reopen (catalog field, no sidecar).
        let mut vault = Vault::open(&vault_dir).expect("reopen vault");
        assert_eq!(
            vault.device_info(report.snapshot).expect("device info"),
            metadata
        );
        let restored = work.join("restored.raw");
        let restore_report = vault
            .restore_device(report.snapshot, &restored, &DeviceRestoreOptions::default())
            .expect("restore");
        assert_eq!(restore_report.target_kind, "file");
        assert!(restore_report.partition_table_verified);
        assert_eq!(restore_report.virtual_size, RAW_IMAGE_SIZE);
        assert!(restore_report.sparse_bytes > 0);
        let restored_bytes = fs::read(&restored).expect("read restored");
        assert_eq!(restored_bytes.len() as u64, RAW_IMAGE_SIZE);
        assert_eq!(restored_bytes, expected);
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn sparse_regions_do_not_inflate_stored_bytes() {
        let work = workdir("sparse-bytes");
        let raw_path = work.join("sparse.raw");
        let size = 4u64 * 1024 * 1024;
        let data_offset = 2u64 * 1024 * 1024;
        let data = pseudo_random_bytes(64 * 1024, 0x99);
        let mut file = File::create(&raw_path).expect("create");
        file.seek(SeekFrom::Start(data_offset)).expect("seek");
        file.write_all(&data).expect("write");
        file.set_len(size).expect("set len");
        drop(file);

        let vault_dir = work.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        let report = vault
            .snapshot_device(
                &raw_path,
                "disk",
                &SnapshotOptions::default(),
                &DeviceBackupOptions::default(),
            )
            .expect("snapshot");
        assert_eq!(report.partition_table, "none");
        assert!(report.sparse_bytes >= 3 * 1024 * 1024, "{report:?}");
        let slab_bytes = vault_slab_bytes(&vault);
        assert!(
            slab_bytes < 256 * 1024,
            "sparse regions inflated stored bytes: {slab_bytes} bytes for a {size}-byte image"
        );
        let restored = work.join("out.raw");
        vault
            .restore_device(report.snapshot, &restored, &DeviceRestoreOptions::default())
            .expect("restore");
        let restored_bytes = fs::read(&restored).expect("read");
        assert_eq!(restored_bytes.len() as u64, size);
        assert!(is_all_zero(&restored_bytes[..data_offset as usize]));
        assert_eq!(
            &restored_bytes[data_offset as usize..data_offset as usize + data.len()],
            &data[..]
        );
        assert!(is_all_zero(
            &restored_bytes[data_offset as usize + data.len()..]
        ));
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn qcow2_source_roundtrip_compressed_and_zero_clusters() {
        let work = workdir("qcow2");
        let qcow_path = work.join("disk.qcow2");
        let (qcow_bytes, raw_expected) = qcow_clusters(pseudo_random_bytes(65536, 0x33));
        fs::write(&qcow_path, &qcow_bytes).expect("write qcow2");

        let vault_dir = work.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        let report = vault
            .snapshot_device(
                &qcow_path,
                "vm",
                &SnapshotOptions::default(),
                &DeviceBackupOptions::default(),
            )
            .expect("snapshot qcow2");
        assert_eq!(report.format, "qcow2");
        assert_eq!(report.virtual_size, QCOW_VIRTUAL_SIZE);
        assert_eq!(report.cluster_size, Some(QCOW_CLUSTER_SIZE));
        assert_eq!(report.partition_table, "none");

        let restored = work.join("vm.raw");
        let restore_report = vault
            .restore_device(report.snapshot, &restored, &DeviceRestoreOptions::default())
            .expect("restore qcow2");
        assert!(restore_report.partition_table_verified);
        let restored_bytes = fs::read(&restored).expect("read restored");
        assert_eq!(restored_bytes.len(), raw_expected.len());
        assert_eq!(restored_bytes, raw_expected);

        assert_eq!(restore_report.virtual_size, QCOW_VIRTUAL_SIZE);
    }

    #[test]
    fn incremental_device_snapshots_dedupe_unchanged_chunks() {
        let work = workdir("incremental");
        let qcow_path = work.join("disk.qcow2");
        let first_data = pseudo_random_bytes(65536, 0x33);
        let (first_qcow, first_raw) = qcow_clusters(first_data.clone());
        fs::write(&qcow_path, &first_qcow).expect("write first qcow2");
        let vault_dir = work.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        let first = vault
            .snapshot_device(
                &qcow_path,
                "vm",
                &SnapshotOptions::default(),
                &DeviceBackupOptions::default(),
            )
            .expect("first snapshot");
        assert!(first.new_drops > 1, "{first:?}");

        // An unchanged image stores no new drops at all.
        let unchanged = vault
            .snapshot_device(
                &qcow_path,
                "vm",
                &SnapshotOptions::default(),
                &DeviceBackupOptions::default(),
            )
            .expect("unchanged snapshot");
        assert_eq!(unchanged.new_drops, 0, "unchanged image must dedupe fully");
        assert_eq!(unchanged.new_slabs, 0, "unchanged image writes no slab");

        let mut changed_data = first_data;
        changed_data[..128].fill(0xEE);
        let (second_qcow, second_raw) = qcow_clusters(changed_data);
        fs::write(&qcow_path, &second_qcow).expect("write second qcow2");
        let second = vault
            .snapshot_device(
                &qcow_path,
                "vm",
                &SnapshotOptions::default(),
                &DeviceBackupOptions::default(),
            )
            .expect("second snapshot");
        assert!(
            second.new_drops < first.new_drops,
            "unchanged chunks must dedupe: first={:?} second={:?}",
            first.new_drops,
            second.new_drops
        );
        assert_ne!(
            vault
                .device_info(second.snapshot)
                .expect("info")
                .partition_table_hash,
            ""
        );
        let out_one = work.join("one.raw");
        let out_two = work.join("two.raw");
        vault
            .restore_device(first.snapshot, &out_one, &DeviceRestoreOptions::default())
            .expect("restore first");
        vault
            .restore_device(second.snapshot, &out_two, &DeviceRestoreOptions::default())
            .expect("restore second");
        assert_eq!(fs::read(&out_one).expect("first raw"), first_raw);
        assert_eq!(fs::read(&out_two).expect("second raw"), second_raw);
        assert_ne!(first_raw, second_raw);
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn changed_region_bitmap_overlays_only_changed_blocks() {
        let work = workdir("bitmap");
        let raw_path = work.join("disk.raw");
        let first_expected = write_gpt_raw(&raw_path, None);
        let vault_dir = work.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");

        // A bitmap with no previous snapshot is refused.
        let bitmap_path = work.join("bitmap.json");
        fs::write(
            &bitmap_path,
            format!(r#"{{"block_size": {BITMAP_BLOCK}, "changed_blocks": [[16, 1]]}}"#),
        )
        .expect("write bitmap");
        let with_bitmap = DeviceBackupOptions {
            changed_bitmap: Some(bitmap_path.clone()),
            ..DeviceBackupOptions::default()
        };
        let error = vault
            .snapshot_device(&raw_path, "disk", &SnapshotOptions::default(), &with_bitmap)
            .expect_err("bitmap without previous snapshot must fail");
        assert!(
            error.to_string().contains("previous device snapshot"),
            "{error}"
        );

        let first = vault
            .snapshot_device(
                &raw_path,
                "disk",
                &SnapshotOptions::default(),
                &DeviceBackupOptions::default(),
            )
            .expect("first snapshot");

        let changed_override = pseudo_random_bytes(GPT_DATA_LEN, 0x7A);
        let modified_expected = write_gpt_raw(&raw_path, Some(&changed_override));
        assert_ne!(first_expected, modified_expected);
        let second = vault
            .snapshot_device(&raw_path, "disk", &SnapshotOptions::default(), &with_bitmap)
            .expect("bitmap snapshot");
        assert_eq!(second.changed_bytes, Some(BITMAP_BLOCK));
        assert!(second.new_drops <= first.new_drops);
        let restored = work.join("bitmap-restored.raw");
        vault
            .restore_device(second.snapshot, &restored, &DeviceRestoreOptions::default())
            .expect("restore");
        assert_eq!(fs::read(&restored).expect("read"), modified_expected);

        // Bitmap helpers: parse, merge adjacent blocks, reject overflow.
        let parsed = ChangedBitmap::parse(
            br#"{"block_size": 4096, "changed_blocks": [[2, 1], [0, 2], [1, 2]]}"#,
        )
        .expect("parse bitmap");
        assert_eq!(
            parsed.regions(4096 * 8).expect("regions"),
            vec![(0, 4096 * 3)]
        );
        assert!(ChangedBitmap::parse(b"{").is_err());
        let bad = ChangedBitmap {
            block_size: 4096,
            changed_blocks: vec![(0, u64::MAX)],
        };
        assert!(bad.validate(4096 * 8).is_err());
        let zero = ChangedBitmap {
            block_size: 0,
            changed_blocks: vec![],
        };
        assert!(zero.validate(4096).is_err());
    }

    fn assert_qcow2_no_panic(bytes: &[u8]) {
        if let Ok(mut source) = Qcow2Source::from_reader(Box::new(Cursor::new(bytes.to_vec()))) {
            let mut buf = vec![0u8; 4096];
            let limit = source.virtual_size().min(64 * 1024);
            let mut offset = 0u64;
            while offset < limit {
                let len = ((limit - offset) as usize).min(buf.len());
                let _ = source.read_at(offset, &mut buf[..len]);
                offset += len as u64;
            }
        }
        let _ = probe_qcow2_bytes(bytes);
    }

    #[test]
    fn malformed_qcow2_is_rejected_without_panic() {
        let (valid, _) = qcow_clusters(vec![0x5A; QCOW_CLUSTER_SIZE as usize]);
        assert!(probe_qcow2_bytes(&valid) > 0);
        assert_qcow2_no_panic(&valid);

        // Truncations at every interesting boundary.
        for len in [
            0usize,
            1,
            3,
            4,
            8,
            71,
            72,
            103,
            104,
            512,
            QCOW_CLUSTER_SIZE as usize,
            2 * QCOW_CLUSTER_SIZE as usize,
            3 * QCOW_CLUSTER_SIZE as usize,
            valid.len() - 1,
        ] {
            assert_qcow2_no_panic(&valid[..len.min(valid.len())]);
        }
        assert!(Qcow2Source::from_reader(Box::new(Cursor::new(Vec::<u8>::new()))).is_err());

        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 0xff;
        cases.push(("bad magic", bad_magic));
        let mut bad_version = valid.clone();
        bad_version[4..8].copy_from_slice(&9u32.to_be_bytes());
        cases.push(("version", bad_version));
        let mut bad_cluster_bits = valid.clone();
        bad_cluster_bits[20..24].copy_from_slice(&0u32.to_be_bytes());
        cases.push(("cluster_bits 0", bad_cluster_bits));
        let mut huge_cluster_bits = valid.clone();
        huge_cluster_bits[20..24].copy_from_slice(&30u32.to_be_bytes());
        cases.push(("cluster_bits huge", huge_cluster_bits));
        let mut backing = valid.clone();
        backing[16..20].copy_from_slice(&1u32.to_be_bytes());
        cases.push(("backing file", backing));
        let mut encrypted = valid.clone();
        encrypted[32..36].copy_from_slice(&1u32.to_be_bytes());
        cases.push(("encrypted", encrypted));
        let mut small_l1 = valid.clone();
        small_l1[36..40].copy_from_slice(&0u32.to_be_bytes());
        cases.push(("l1 too small", small_l1));
        let mut l1_oob = valid.clone();
        l1_oob[40..48].copy_from_slice(&(valid.len() as u64 + 4096).to_be_bytes());
        cases.push(("l1 out of bounds", l1_oob));
        let mut incompat = valid.clone();
        incompat[72..80].copy_from_slice(&(1u64 << 4).to_be_bytes());
        cases.push(("extended l2", incompat));
        let mut corrupt_flag = valid.clone();
        corrupt_flag[72..80].copy_from_slice(&(1u64 << 1).to_be_bytes());
        cases.push(("corrupt bit", corrupt_flag));
        let mut header_len = valid.clone();
        header_len[100..104].copy_from_slice(&12u32.to_be_bytes());
        cases.push(("header length", header_len));
        for (name, bytes) in &cases {
            assert!(
                Qcow2Source::from_reader(Box::new(Cursor::new(bytes.clone()))).is_err(),
                "{name} must be rejected at open"
            );
            assert_qcow2_no_panic(bytes);
        }

        // Malformed L2 entries (reserved bits, out-of-bounds data offset)
        // fail on read instead of opening.
        let l2_entry_offset = 2 * QCOW_CLUSTER_SIZE as usize + 8;
        let mut reserved = valid.clone();
        let original = u64::from_be_bytes(
            reserved[l2_entry_offset..l2_entry_offset + 8]
                .try_into()
                .expect("entry"),
        );
        reserved[l2_entry_offset..l2_entry_offset + 8]
            .copy_from_slice(&((original | 1) & !QCOW2_COMPRESSED_FLAG).to_be_bytes());
        let mut source = Qcow2Source::from_reader(Box::new(Cursor::new(reserved))).expect("opens");
        let mut buf = vec![0u8; 4096];
        assert!(source.read_at(QCOW_CLUSTER_SIZE, &mut buf).is_err());

        let mut oob = valid.clone();
        oob[l2_entry_offset..l2_entry_offset + 8]
            .copy_from_slice(&((valid.len() as u64 + 0x10000) | QCOW2_COPIED_FLAG).to_be_bytes());
        let mut source = Qcow2Source::from_reader(Box::new(Cursor::new(oob))).expect("opens");
        assert!(source.read_at(QCOW_CLUSTER_SIZE, &mut buf).is_err());

        let mut garbage_compressed = valid;
        garbage_compressed[l2_entry_offset..l2_entry_offset + 8]
            .copy_from_slice(&((QCOW_CLUSTER_SIZE + 5) | QCOW2_COMPRESSED_FLAG).to_be_bytes());
        let mut source =
            Qcow2Source::from_reader(Box::new(Cursor::new(garbage_compressed))).expect("opens");
        assert!(source.read_at(QCOW_CLUSTER_SIZE, &mut buf).is_err());

        // Deterministic mutations over the valid image and random junk.
        let (base, _) = qcow_clusters(vec![0x5A; QCOW_CLUSTER_SIZE as usize]);
        let mut state = 0x1234_5678_9ABC_DEF1u64;
        for round in 0..60u32 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut mutated = base.clone();
            let index = (state as usize) % mutated.len();
            mutated[index] ^= 1u8 << (round % 8);
            assert_qcow2_no_panic(&mutated);
            let junk_len = (state as usize) % 256;
            let junk = pseudo_random_bytes(junk_len, state);
            assert_qcow2_no_panic(&junk);
        }
    }

    #[test]
    fn restore_target_safety_refuses_unconfirmed_block_devices() {
        let strict = DeviceRestoreOptions::default();
        let error = validate_restore_target(
            TargetKind::BlockDevice,
            Some(10 * 1024 * 1024),
            1024,
            &strict,
        )
        .expect_err("unconfirmed block device must be refused");
        assert!(error.to_string().contains("confirm"), "{error}");
        let confirmed = DeviceRestoreOptions {
            overwrite: false,
            confirm_block_device: true,
        };
        validate_restore_target(
            TargetKind::BlockDevice,
            Some(10 * 1024 * 1024),
            1024,
            &confirmed,
        )
        .expect("confirmed large device");
        let too_small =
            validate_restore_target(TargetKind::BlockDevice, Some(100), 1024, &confirmed)
                .expect_err("too-small block device");
        assert!(too_small.to_string().contains("too small"), "{too_small}");
        assert!(validate_restore_target(TargetKind::Other, None, 1024, &confirmed).is_err());
        let exists = validate_restore_target(TargetKind::RegularFile, Some(0), 1024, &strict)
            .expect_err("existing file without overwrite");
        assert!(exists.to_string().contains("already exists"), "{exists}");
        let overwrite = DeviceRestoreOptions {
            overwrite: true,
            confirm_block_device: false,
        };
        validate_restore_target(TargetKind::RegularFile, Some(0), 1024, &overwrite)
            .expect("overwrite file");

        // Path-level checks against a real vault snapshot.
        let work = workdir("targets");
        let raw_path = work.join("disk.raw");
        write_gpt_raw(&raw_path, None);
        let vault_dir = work.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        let report = vault
            .snapshot_device(
                &raw_path,
                "disk",
                &SnapshotOptions::default(),
                &DeviceBackupOptions::default(),
            )
            .expect("snapshot");

        let dir_target = work.join("a-directory");
        fs::create_dir_all(&dir_target).expect("dir");
        assert!(vault
            .restore_device(report.snapshot, &dir_target, &strict)
            .is_err());

        let existing = work.join("existing.raw");
        fs::write(&existing, b"x").expect("existing");
        let error = vault
            .restore_device(report.snapshot, &existing, &strict)
            .expect_err("existing target without overwrite");
        assert!(error.to_string().contains("already exists"), "{error}");
        vault
            .restore_device(report.snapshot, &existing, &overwrite)
            .expect("overwrite restore");
        assert_eq!(
            fs::read(&existing).expect("read").len() as u64,
            RAW_IMAGE_SIZE
        );

        #[cfg(unix)]
        {
            let null = Path::new("/dev/null");
            assert_eq!(
                classify_target(null).expect("classify /dev/null"),
                TargetKind::Other
            );
            assert!(vault
                .restore_device(report.snapshot, null, &strict)
                .is_err());
            let unconfirmed_dev = Path::new("/dev/limnium-device-test-not-a-device");
            assert_eq!(
                classify_target(unconfirmed_dev).expect("classify /dev path"),
                TargetKind::BlockDevice
            );
            let error = vault
                .restore_device(report.snapshot, unconfirmed_dev, &strict)
                .expect_err("unconfirmed /dev target must be refused");
            assert!(error.to_string().contains("confirm"), "{error}");
        }
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn export_raw_and_qcow2_preserve_partition_table() {
        let work = workdir("export");
        let raw_path = work.join("disk.raw");
        let expected = write_gpt_raw(&raw_path, None);
        let vault_dir = work.join("vault");
        let mut vault = Vault::open(&vault_dir).expect("open vault");
        let report = vault
            .snapshot_device(
                &raw_path,
                "disk",
                &SnapshotOptions::default(),
                &DeviceBackupOptions::default(),
            )
            .expect("snapshot");
        let metadata = vault.device_info(report.snapshot).expect("info");

        let raw_out = work.join("export.raw");
        let raw_report = vault
            .export_device(
                report.snapshot,
                &raw_out,
                &DeviceExportOptions {
                    format: DeviceExportFormat::Raw,
                    overwrite: false,
                },
            )
            .expect("export raw");
        assert_eq!(raw_report.format, "raw");
        assert!(raw_report.partition_table_verified);
        assert_eq!(fs::read(&raw_out).expect("raw"), expected);
        assert!(vault
            .export_device(
                report.snapshot,
                &raw_out,
                &DeviceExportOptions {
                    format: DeviceExportFormat::Raw,
                    overwrite: false,
                },
            )
            .is_err());

        let qcow_out = work.join("export.qcow2");
        let qcow_report = vault
            .export_device(
                report.snapshot,
                &qcow_out,
                &DeviceExportOptions {
                    format: DeviceExportFormat::Qcow2,
                    overwrite: false,
                },
            )
            .expect("export qcow2");
        assert_eq!(qcow_report.format, "qcow2");
        assert_eq!(qcow_report.cluster_size, Some(DEFAULT_QCOW2_CLUSTER_BYTES));
        assert!(qcow_report.partition_table_verified);
        assert!(qcow_report.file_size < RAW_IMAGE_SIZE);
        assert!(qcow_report.sparse_bytes > 1024 * 1024);

        let mut source = Qcow2Source::open(&qcow_out).expect("open exported qcow2");
        let mut roundtrip = vec![0u8; RAW_IMAGE_SIZE as usize];
        source
            .read_at(0, &mut roundtrip)
            .expect("read exported qcow2");
        assert_eq!(roundtrip, expected);
        let exported_meta = detect_metadata(&mut source).expect("exported metadata");
        assert_eq!(exported_meta.partition_table, metadata.partition_table);
        assert_eq!(
            exported_meta.partition_table_hash,
            metadata.partition_table_hash
        );
        assert_eq!(exported_meta.sector_size, metadata.sector_size);
        assert_eq!(exported_meta.virtual_size, metadata.virtual_size);

        // Determinism: a second export is byte-identical.
        let qcow_again = work.join("export-again.qcow2");
        vault
            .export_device(
                report.snapshot,
                &qcow_again,
                &DeviceExportOptions {
                    format: DeviceExportFormat::Qcow2,
                    overwrite: false,
                },
            )
            .expect("export qcow2 again");
        assert_eq!(
            fs::read(&qcow_out).expect("first"),
            fs::read(&qcow_again).expect("second")
        );
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn partition_table_detection_handles_mbr_and_none() {
        let work = workdir("tables");
        let mbr_path = work.join("mbr.raw");
        let mut mbr = vec![0u8; 4096];
        mbr[446 + 4] = 0x83;
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        fs::write(&mbr_path, &mbr).expect("write mbr");
        let mut source = RawSource::open(&mbr_path).expect("open");
        let metadata = detect_metadata(&mut source).expect("metadata");
        assert_eq!(metadata.partition_table, "mbr");
        assert_eq!(metadata.sector_size, 512);
        assert_eq!(metadata.partition_table_hash, sha256_hex(&mbr[..512]));

        let none_path = work.join("none.raw");
        fs::write(&none_path, vec![0x11u8; 4096]).expect("write none");
        let mut source = RawSource::open(&none_path).expect("open");
        let mut metadata = detect_metadata(&mut source).expect("metadata");
        assert_eq!(metadata.partition_table, "none");
        assert_eq!(metadata.partition_table_hash, sha256_hex(&[]));
        apply_sector_size_override(&mut metadata, Some(4096)).expect("override");
        assert_eq!(metadata.sector_size, 4096);
        assert!(apply_sector_size_override(&mut metadata, Some(123)).is_err());
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn all_zero_detection_spans_chunk_boundaries() {
        assert!(is_all_zero(&[]));
        assert!(is_all_zero(&[0u8; 37]));
        let mut bytes = vec![0u8; 64];
        bytes[63] = 1;
        assert!(!is_all_zero(&bytes));
        let mut bytes = vec![0u8; 64];
        bytes[9] = 0x80;
        assert!(!is_all_zero(&bytes));
    }
}
