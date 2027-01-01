//! Universal restore phase 2: bootable VM disk images (#207).
//!
//! `limnium restore <seq> --export qcow2|vhdx --to <file>` builds a
//! GPT-partitioned virtual disk whose single partition is a plain EROFS
//! filesystem of the restored snapshot tree (the engine's read-only
//! image writer), wrapped in a pure-Rust QCOW2 or VHDX container.
//! `--initramfs-to <file>` additionally writes a tiny bootable initramfs
//! (busybox + `/init`) that mounts the EROFS root read-only and drops
//! into a shell. Boot the disk with any Linux kernel that provides
//! `virtio_blk` and `erofs` (see `docs/universal-restore.md`).
//!
//! Determinism: image bytes depend only on the snapshot content and the
//! format — fixed GPT/VHDX GUIDs derived from the manifest digest, no
//! timestamps, fixed gzip mtime. No random data enters the image.
//!
//! Scope: file-level payloads only — no Windows or macOS system
//! volumes, no kernel or bootloader payload inside the image. The disk
//! is a GPT disk with partition label `limnium-root`; EFI/BIOS boot is
//! kept minimal (protective MBR + GPT) and documented.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use limnifs_core::metadata::MetadataBlob;
use limnifs_core::slab_source::SlabSource;
use limnifs_write::erofs::{ErofsListing, ErofsStats};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VaultError};
use crate::vault::Vault;

const SECTOR: u64 = 512;
const MIB: u64 = 1024 * 1024;
/// First partition starts at 1 MiB (LBA 2048): 512-byte-sector aligned.
const PARTITION_OFFSET: u64 = MIB;
/// GPT partition type GUID for Linux filesystem data
/// (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`, mixed-endian on disk).
const LINUX_FS_TYPE_GUID: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];
const PARTITION_NAME: &str = "limnium-root";
const GPT_ENTRY_COUNT: u32 = 128;
const GPT_ENTRY_SIZE: u32 = 128;

/// VM disk-image container format for `--export` (#207, #305).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VmImageFormat {
    #[default]
    Qcow2,
    Vhdx,
    /// `VMware` monolithicSparse VMDK (64 KiB grains, redundant grain
    /// table). The descriptor embeds the target file name, so byte
    /// determinism holds for identical target basenames.
    Vmdk,
    /// Microsoft VHD fixed disk (raw data + 512-byte footer).
    Vhd,
}

impl VmImageFormat {
    /// Parse `qcow2`, `vhdx`, `vmdk`, or `vhd` (case-insensitive).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "qcow2" | "qcow" => Some(Self::Qcow2),
            "vhdx" => Some(Self::Vhdx),
            "vmdk" => Some(Self::Vmdk),
            "vhd" => Some(Self::Vhd),
            _ => None,
        }
    }

    /// Canonical format name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Qcow2 => "qcow2",
            Self::Vhdx => "vhdx",
            Self::Vmdk => "vmdk",
            Self::Vhd => "vhd",
        }
    }
}

/// Result of self-verifying an EROFS image against the snapshot tree it
/// was written from with the engine's `verify_erofs` (#274).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErofsVerificationReport {
    /// `true` when the image passed `verify_erofs` (structure, inode
    /// attributes, content BLAKE3, symlinks, devices, hard links).
    pub verified: bool,
    /// Reachable EROFS entries (the root directory included).
    #[serde(default)]
    pub entries: u64,
    /// Inode count declared by the EROFS superblock.
    #[serde(default)]
    pub inodes: u64,
    /// Block count declared by the EROFS superblock.
    #[serde(default)]
    pub blocks: u32,
    /// Size of the EROFS image in bytes.
    #[serde(default)]
    pub bytes: u64,
    /// SHA-256 of the EROFS image bytes (deterministic).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Failure reason when `verified` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ErofsVerificationReport {
    /// Build a passing report from a verified EROFS listing.
    #[must_use]
    pub fn verified(listing: &ErofsListing, image: &[u8]) -> Self {
        Self {
            verified: true,
            entries: u64::try_from(listing.entries.len()).unwrap_or(u64::MAX),
            inodes: listing.inodes,
            blocks: listing.blocks,
            bytes: u64::try_from(image.len()).unwrap_or(u64::MAX),
            sha256: Some(sha256_hex(image)),
            error: None,
        }
    }

    /// Build a failing report carrying the verification error.
    #[must_use]
    pub fn failed(image: &[u8], error: impl Into<String>) -> Self {
        Self {
            verified: false,
            entries: 0,
            inodes: 0,
            blocks: 0,
            bytes: u64::try_from(image.len()).unwrap_or(u64::MAX),
            sha256: (!image.is_empty()).then(|| sha256_hex(image)),
            error: Some(error.into()),
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Verify an EROFS image against the snapshot metadata blob and slab
/// store it was written from (`limnifs_write::erofs::verify_erofs`, #274).
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when the image is malformed,
/// truncated, or differs from the source tree in any entry.
pub fn verify_erofs_image(
    image: &[u8],
    blob: &MetadataBlob,
    root_inode: u64,
    source: &dyn SlabSource,
) -> Result<ErofsListing> {
    limnifs_write::erofs::verify_erofs(image, blob, root_inode, Some(source))
        .map_err(|error| VaultError::Corrupt(format!("erofs self-verification failed: {error}")))
}

/// Options for a VM disk-image export.
#[derive(Clone, Debug, Default)]
pub struct VmExportOptions {
    pub format: VmImageFormat,
    /// Also write the boot initramfs (`cpio.gz`) to this path.
    pub initramfs: Option<PathBuf>,
    /// Static busybox binary embedded in the initramfs. `None` searches
    /// `PATH` for `busybox`.
    pub busybox: Option<PathBuf>,
    /// Replace an existing image/initramfs file.
    pub overwrite: bool,
}

/// Outcome of a VM disk-image export (#207).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmExportReport {
    /// `qcow2` or `vhdx`.
    pub format: String,
    pub snapshot: u64,
    /// Destination image file.
    pub target: String,
    /// On-disk size of the container file in bytes.
    pub file_size: u64,
    /// Virtual disk size in bytes (GPT disk).
    pub virtual_size: u64,
    /// Byte offset of the EROFS partition inside the virtual disk.
    pub partition_offset: u64,
    /// Size of the EROFS partition payload in bytes.
    pub partition_bytes: u64,
    /// EROFS image size in bytes.
    pub erofs_bytes: u64,
    /// EROFS self-verification result (`verify_erofs`, #274).
    pub erofs_verification: ErofsVerificationReport,
    /// `true` when the EROFS self-verification passed (detail in
    /// `erofs_verification`).
    #[serde(default)]
    pub erofs_verified: bool,
    pub files: u64,
    pub logical_bytes: u64,
    pub disk_guid: String,
    pub partition_guid: String,
    /// SHA-256 of the image file.
    pub sha256: String,
    /// Initramfs path, when `--initramfs-to` was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busybox: Option<String>,
}

struct TempGuard(PathBuf);

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "limnium-vm-export-{tag}-{}-{n}",
        std::process::id()
    ))
}

fn partial_path(to: &Path) -> PathBuf {
    let mut raw = to.as_os_str().to_os_string();
    raw.push(".partial");
    PathBuf::from(raw)
}

/// Wrap raw payload bytes in a deterministic VHDX container (#301
/// workload image export). The virtual disk is zero-padded to a whole
/// number of 1 MiB blocks; GUIDs derive from the payload digest so the
/// same bytes always produce the same container.
pub(crate) fn write_vhdx_from_bytes(raw: &[u8], out_path: &Path) -> Result<u64> {
    let padded_len = raw
        .len()
        .div_ceil(MIB as usize)
        .max(1)
        .saturating_mul(MIB as usize);
    let mut data = raw.to_vec();
    data.resize(padded_len, 0);
    let digest = Sha256::digest(raw);
    let file_write_guid = derive_guid(&digest, "workload-vhdx-file");
    let data_write_guid = derive_guid(&digest, "workload-vhdx-data");
    let page83_guid = derive_guid(&digest, "workload-vhdx-page83");
    let mut disk = VirtualDisk {
        size: u64::try_from(padded_len).unwrap_or(u64::MAX),
        segments: vec![Segment {
            offset: 0,
            len: u64::try_from(padded_len).unwrap_or(u64::MAX),
            source: SegmentSource::Bytes(data),
        }],
    };
    write_vhdx(
        &mut disk,
        out_path,
        gpt_storage_guid(&file_write_guid),
        gpt_storage_guid(&data_write_guid),
        gpt_storage_guid(&page83_guid),
    )
}

/// Export snapshot `seq` as a bootable VM disk image (QCOW2 or VHDX).
///
/// # Errors
///
/// Returns an error for a missing snapshot, an unreadable manifest, an
/// EROFS/container write failure, an existing target without
/// `overwrite`, or a requested initramfs when no busybox binary can be
/// found.
#[allow(clippy::too_many_lines)]
pub fn export_vm_image(
    vault: &mut Vault,
    seq: u64,
    to: &Path,
    options: &VmExportOptions,
) -> Result<VmExportReport> {
    if to.exists() && !options.overwrite {
        return Err(VaultError::InvalidInput(format!(
            "{} already exists; pass --overwrite to replace it",
            to.display()
        )));
    }
    if let Some(initramfs) = &options.initramfs {
        if initramfs.exists() && !options.overwrite {
            return Err(VaultError::InvalidInput(format!(
                "{} already exists; pass --overwrite to replace it",
                initramfs.display()
            )));
        }
    }
    let listing = vault.restore_listing(seq)?;
    let rows: Vec<(String, u64)> = listing
        .rows
        .into_iter()
        .filter(|row| row.kind == crate::vault::NodeKind::File)
        .map(|row| (row.path, row.size))
        .collect();
    let files = rows.len() as u64;
    let logical_bytes: u64 = rows.iter().map(|(_, size)| *size).sum();

    let manifest = vault.manifest_bytes(seq)?;
    let manifest_digest = Sha256::digest(&manifest);
    let data_write_guid = derive_guid(&manifest_digest, "vhdx-data-write");
    let file_write_guid = derive_guid(&manifest_digest, "vhdx-file-write");
    let page83_guid = derive_guid(&manifest_digest, "vhdx-page83");

    let staging = unique_temp_dir("erofs");
    let _guard = TempGuard(staging.clone());
    std::fs::create_dir_all(&staging)?;
    let erofs_path = staging.join("root.erofs");
    let (blob, root_inode) = crate::vault::parse_manifest_at(&manifest, vault.dir())?;
    let (stats, erofs_verification) =
        vault.with_slab_source(|source| -> Result<(ErofsStats, ErofsVerificationReport)> {
            let mut writer = BufWriter::new(File::create(&erofs_path)?);
            let stats =
                limnifs_write::erofs::write_erofs(&blob, root_inode, Some(source), &mut writer)
                    .map_err(|error| VaultError::Corrupt(format!("erofs writer: {error}")))?;
            writer.flush()?;
            drop(writer);
            // Self-verify the exact bytes written to disk before wrapping
            // them into a VM container (#274): a corrupt or truncated
            // EROFS export must fail here, not at boot or restore.
            let image = std::fs::read(&erofs_path)?;
            let listing = verify_erofs_image(&image, &blob, root_inode, source)?;
            Ok((stats, ErofsVerificationReport::verified(&listing, &image)))
        })?;
    let erofs_bytes = stats.bytes.max(4096);
    let erofs_file = File::open(&erofs_path)?;
    let actual_erofs_len = erofs_file.metadata()?.len();
    if actual_erofs_len != erofs_bytes {
        return Err(VaultError::Corrupt(format!(
            "erofs image size mismatch: writer reported {erofs_bytes}, file has {actual_erofs_len}"
        )));
    }

    let partition_bytes = erofs_bytes.div_ceil(4096) * 4096;
    let layout = disk_layout(&manifest_digest, partition_bytes)?;
    let disk_bytes = layout.disk_bytes;
    let mut disk = VirtualDisk {
        size: disk_bytes,
        segments: vec![
            Segment {
                offset: 0,
                len: layout.primary.len() as u64,
                source: SegmentSource::Bytes(layout.primary),
            },
            Segment {
                offset: PARTITION_OFFSET,
                len: erofs_bytes,
                source: SegmentSource::File(erofs_file),
            },
            Segment {
                offset: layout.backup_offset,
                len: layout.backup.len() as u64,
                source: SegmentSource::Bytes(layout.backup),
            },
        ],
    };

    if let Some(parent) = to.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let partial = partial_path(to);
    let file_size = match options.format {
        VmImageFormat::Qcow2 => write_qcow2(&mut disk, &partial)?,
        VmImageFormat::Vhdx => write_vhdx(
            &mut disk,
            &partial,
            gpt_storage_guid(&file_write_guid),
            gpt_storage_guid(&data_write_guid),
            gpt_storage_guid(&page83_guid),
        )?,
        VmImageFormat::Vmdk => write_vmdk(&mut disk, &partial, to)?,
        VmImageFormat::Vhd => write_vhd(&mut disk, &partial, &page83_guid)?,
    };
    std::fs::rename(&partial, to)?;
    let sha256 = file_sha256(to)?;

    let mut initramfs_out = None;
    let mut initramfs_sha256 = None;
    let mut busybox_used = None;
    if let Some(initramfs_path) = &options.initramfs {
        let busybox = match &options.busybox {
            Some(path) => path.clone(),
            None => find_in_path("busybox").ok_or_else(|| {
                VaultError::InvalidInput(
                    "cannot build the boot initramfs: no `busybox` on PATH; pass --busybox <path>"
                        .to_string(),
                )
            })?,
        };
        if let Some(parent) = initramfs_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let partial_initramfs = partial_path(initramfs_path);
        write_boot_initramfs(&partial_initramfs, &busybox, seq)?;
        std::fs::rename(&partial_initramfs, initramfs_path)?;
        initramfs_sha256 = Some(file_sha256(initramfs_path)?);
        initramfs_out = Some(initramfs_path.to_string_lossy().to_string());
        busybox_used = Some(busybox.to_string_lossy().to_string());
    }

    let erofs_verified = erofs_verification.verified;
    Ok(VmExportReport {
        format: options.format.name().to_string(),
        snapshot: seq,
        target: to.to_string_lossy().to_string(),
        file_size,
        virtual_size: disk_bytes,
        partition_offset: PARTITION_OFFSET,
        partition_bytes,
        erofs_bytes,
        erofs_verification,
        erofs_verified,
        files,
        logical_bytes,
        disk_guid: layout.disk_guid,
        partition_guid: layout.partition_guid,
        sha256,
        initramfs: initramfs_out,
        initramfs_sha256,
        busybox: busybox_used,
    })
}

fn file_sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0F) as usize] as char);
    }
    out
}

/// Geometry and GPT tables of the deterministic virtual disk shared by
/// the QCOW2/VHDX export and the read-only NBD export (#207, #252).
pub(crate) struct VmDiskLayout {
    pub(crate) disk_bytes: u64,
    pub(crate) partition_offset: u64,
    pub(crate) partition_bytes: u64,
    pub(crate) backup_offset: u64,
    pub(crate) disk_guid: String,
    pub(crate) partition_guid: String,
    pub(crate) primary: Vec<u8>,
    pub(crate) backup: Vec<u8>,
}

/// Build the GPT disk layout for `partition_bytes` of EROFS payload,
/// deriving the fixed disk/partition GUIDs from the manifest digest.
pub(crate) fn disk_layout(manifest_digest: &[u8], partition_bytes: u64) -> Result<VmDiskLayout> {
    let disk_guid = derive_guid(manifest_digest, "disk");
    let partition_guid = derive_guid(manifest_digest, "partition");
    let disk_bytes = disk_size_for(partition_bytes);
    let (primary, backup) = build_gpt(
        disk_bytes,
        partition_bytes,
        gpt_storage_guid(&disk_guid),
        gpt_storage_guid(&partition_guid),
    )?;
    let backup_offset = disk_bytes - backup.len() as u64;
    Ok(VmDiskLayout {
        disk_bytes,
        partition_offset: PARTITION_OFFSET,
        partition_bytes,
        backup_offset,
        disk_guid: format_guid(&disk_guid),
        partition_guid: format_guid(&partition_guid),
        primary,
        backup,
    })
}

/// Total virtual disk size: partition end plus the backup GPT (33
/// sectors) rounded up to 1 MiB, with a 4 MiB floor so every container
/// tool sees a comfortably sized disk.
fn disk_size_for(partition_bytes: u64) -> u64 {
    let partition_end = PARTITION_OFFSET + partition_bytes;
    let needed = partition_end + 33 * SECTOR;
    let rounded = needed.div_ceil(MIB) * MIB;
    rounded.max(4 * MIB)
}

// ---------------------------------------------------------------------------
// GUID helpers (canonical textual order -> GPT/VHDX mixed-endian storage).
// ---------------------------------------------------------------------------

fn derive_guid(seed: &[u8], label: &str) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"limnium-vm-export-v1:");
    hasher.update(label.as_bytes());
    hasher.update(b":");
    hasher.update(seed);
    let digest = hasher.finalize();
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&digest[..16]);
    guid[7] = (guid[7] & 0x0F) | 0x40;
    guid[8] = (guid[8] & 0x3F) | 0x80;
    guid
}

/// Reorder a canonical (textual byte order) GUID into the mixed-endian
/// layout GPT and VHDX store on disk (first three fields little-endian).
fn gpt_storage_guid(raw: &[u8; 16]) -> [u8; 16] {
    let mut out = *raw;
    out[0..4].reverse();
    out[4..6].reverse();
    out[6..8].reverse();
    out
}

fn format_guid(raw: &[u8; 16]) -> String {
    format!(
        "{}-{}-{}-{}-{}",
        hex(&raw[0..4]),
        hex(&raw[4..6]),
        hex(&raw[6..8]),
        hex(&raw[8..10]),
        hex(&raw[10..16])
    )
}

// ---------------------------------------------------------------------------
// CRC helpers: GPT uses IEEE CRC-32; VHDX uses CRC-32C (Castagnoli).
// ---------------------------------------------------------------------------

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// GPT: primary MBR + header + entries and backup entries + header.
// ---------------------------------------------------------------------------

fn build_gpt(
    disk_bytes: u64,
    partition_bytes: u64,
    disk_guid: [u8; 16],
    partition_guid: [u8; 16],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let total_sectors = disk_bytes / SECTOR;
    if total_sectors < 68 {
        return Err(VaultError::InvalidInput(
            "virtual disk is too small for a GPT".to_string(),
        ));
    }
    let last_lba = total_sectors - 1;
    let first_usable = 34;
    let last_usable = last_lba - 33;
    let part_first_lba = PARTITION_OFFSET / SECTOR;
    let part_sectors = partition_bytes.div_ceil(SECTOR);
    let part_last_lba = part_first_lba + part_sectors - 1;
    if part_last_lba > last_usable {
        return Err(VaultError::InvalidInput(
            "EROFS partition does not fit the virtual disk".to_string(),
        ));
    }

    let mut entries = vec![0u8; (GPT_ENTRY_COUNT * GPT_ENTRY_SIZE) as usize];
    entries[0..16].copy_from_slice(&LINUX_FS_TYPE_GUID);
    entries[16..32].copy_from_slice(&partition_guid);
    entries[32..40].copy_from_slice(&part_first_lba.to_le_bytes());
    entries[40..48].copy_from_slice(&part_last_lba.to_le_bytes());
    let name: Vec<u16> = PARTITION_NAME.encode_utf16().collect();
    for (index, unit) in name.iter().enumerate() {
        entries[56 + index * 2..58 + index * 2].copy_from_slice(&unit.to_le_bytes());
    }
    let entries_crc = crc32_ieee(&entries);

    let primary_header = gpt_header(
        1,
        last_lba,
        first_usable,
        last_usable,
        &disk_guid,
        2,
        entries_crc,
    );
    let backup_entries_lba = last_lba - 32;
    let backup_header = gpt_header(
        last_lba,
        1,
        first_usable,
        last_usable,
        &disk_guid,
        backup_entries_lba,
        entries_crc,
    );

    let mut mbr = [0u8; 512];
    mbr[446] = 0x00;
    mbr[447] = 0x00;
    mbr[448] = 0x02;
    mbr[449] = 0x00;
    mbr[450] = 0xEE;
    mbr[451] = 0xFF;
    mbr[452] = 0xFF;
    mbr[453] = 0xFF;
    mbr[454..458].copy_from_slice(&1u32.to_le_bytes());
    let mbr_sectors = u32::try_from(total_sectors - 1).unwrap_or(u32::MAX);
    mbr[458..462].copy_from_slice(&mbr_sectors.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    let mut primary = Vec::with_capacity(34 * SECTOR as usize);
    primary.extend_from_slice(&mbr);
    primary.extend_from_slice(&primary_header);
    primary.extend_from_slice(&entries);

    let mut backup = Vec::with_capacity(33 * SECTOR as usize);
    backup.extend_from_slice(&entries);
    backup.extend_from_slice(&backup_header);
    Ok((primary, backup))
}

#[allow(clippy::too_many_arguments)]
fn gpt_header(
    current_lba: u64,
    backup_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: &[u8; 16],
    entries_lba: u64,
    entries_crc: u32,
) -> [u8; 512] {
    let mut header = [0u8; 512];
    header[0..8].copy_from_slice(b"EFI PART");
    header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    header[12..16].copy_from_slice(&92u32.to_le_bytes());
    header[24..32].copy_from_slice(&current_lba.to_le_bytes());
    header[32..40].copy_from_slice(&backup_lba.to_le_bytes());
    header[40..48].copy_from_slice(&first_usable.to_le_bytes());
    header[48..56].copy_from_slice(&last_usable.to_le_bytes());
    header[56..72].copy_from_slice(disk_guid);
    header[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    header[80..84].copy_from_slice(&GPT_ENTRY_COUNT.to_le_bytes());
    header[84..88].copy_from_slice(&GPT_ENTRY_SIZE.to_le_bytes());
    header[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let crc = crc32_ieee(&header[..92]);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    header
}

// ---------------------------------------------------------------------------
// Sparse virtual disk view assembled from memory and file segments.
// ---------------------------------------------------------------------------

enum SegmentSource {
    Bytes(Vec<u8>),
    File(File),
}

struct Segment {
    offset: u64,
    len: u64,
    source: SegmentSource,
}

struct VirtualDisk {
    size: u64,
    segments: Vec<Segment>,
}

impl VirtualDisk {
    /// Fill `buf` with the virtual disk bytes starting at `offset`;
    /// ranges outside every segment read as zeros.
    fn read_into(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        buf.fill(0);
        let end = offset + buf.len() as u64;
        for segment in &mut self.segments {
            let seg_start = segment.offset;
            let seg_end = segment.offset + segment.len;
            if seg_end <= offset || seg_start >= end {
                continue;
            }
            let from = seg_start.max(offset);
            let to = seg_end.min(end);
            let dst = &mut buf[(from - offset) as usize..(to - offset) as usize];
            match &mut segment.source {
                SegmentSource::Bytes(bytes) => {
                    let source = &bytes[(from - seg_start) as usize..(to - seg_start) as usize];
                    dst.copy_from_slice(source);
                }
                SegmentSource::File(file) => {
                    file.seek(SeekFrom::Start(from - seg_start))?;
                    file.read_exact(dst)?;
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// QCOW2 (version 3, 64 KiB clusters, 16-bit refcounts, standard L2).
// ---------------------------------------------------------------------------

const QCOW2_CLUSTER: u64 = 65_536;
const QCOW2_L2_ENTRIES: u64 = 512;
const QCOW2_COPIED: u64 = 1 << 63;

#[allow(clippy::too_many_lines)]
fn write_qcow2(disk: &mut VirtualDisk, out_path: &Path) -> Result<u64> {
    let virtual_size = disk.size;
    let virtual_clusters = virtual_size.div_ceil(QCOW2_CLUSTER);
    let mut buf = vec![0u8; QCOW2_CLUSTER as usize];

    // Pass 1: collect non-zero virtual clusters (all-zero clusters stay
    // unallocated and read back as zeros).
    let mut non_zero: Vec<u64> = Vec::new();
    for vc in 0..virtual_clusters {
        let start = vc * QCOW2_CLUSTER;
        let len = (virtual_size - start).min(QCOW2_CLUSTER) as usize;
        disk.read_into(start, &mut buf[..len])?;
        if buf[..len].iter().any(|byte| *byte != 0) {
            non_zero.push(vc);
        }
    }

    let l2_indices: Vec<u64> = non_zero
        .iter()
        .map(|vc| vc / QCOW2_L2_ENTRIES)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let l1_size = virtual_size.div_ceil(QCOW2_CLUSTER * QCOW2_L2_ENTRIES);
    let l1_clusters = (l1_size * 8).div_ceil(QCOW2_CLUSTER);

    // Fixed-point refcount block sizing: each 64 KiB refcount block
    // holds 32768 16-bit entries.
    let clusters_per_refblock = QCOW2_CLUSTER / 2;
    let mut refblocks = 1u64;
    loop {
        let total =
            1 + 1 + refblocks + l1_clusters + l2_indices.len() as u64 + non_zero.len() as u64;
        let needed = total.div_ceil(clusters_per_refblock);
        if needed == refblocks {
            break;
        }
        refblocks = needed;
    }
    let total_clusters =
        1 + 1 + refblocks + l1_clusters + l2_indices.len() as u64 + non_zero.len() as u64;
    let refblock_start = 2u64;
    let l1_start = refblock_start + refblocks;
    let l2_start = l1_start + l1_clusters;
    let data_start = l2_start + l2_indices.len() as u64;

    let l2_map: BTreeMap<u64, u64> = l2_indices
        .iter()
        .enumerate()
        .map(|(index, table_index)| (*table_index, l2_start + index as u64))
        .collect();
    let data_map: BTreeMap<u64, u64> = non_zero
        .iter()
        .enumerate()
        .map(|(index, vc)| (*vc, data_start + index as u64))
        .collect();

    let mut l1 = vec![0u8; (l1_size * 8) as usize];
    for (table_index, host_cluster) in &l2_map {
        let entry = (host_cluster * QCOW2_CLUSTER) | QCOW2_COPIED;
        let at = (table_index * 8) as usize;
        l1[at..at + 8].copy_from_slice(&entry.to_be_bytes());
    }
    let mut l2_tables: Vec<Vec<u8>> = Vec::with_capacity(l2_indices.len());
    for table_index in &l2_indices {
        let mut table = vec![0u8; QCOW2_CLUSTER as usize];
        for slot in 0..QCOW2_L2_ENTRIES {
            let vc = table_index * QCOW2_L2_ENTRIES + slot;
            if let Some(host_cluster) = data_map.get(&vc) {
                let entry = (host_cluster * QCOW2_CLUSTER) | QCOW2_COPIED;
                let at = (slot * 8) as usize;
                table[at..at + 8].copy_from_slice(&entry.to_be_bytes());
            }
        }
        l2_tables.push(table);
    }

    let file = File::create(out_path)?;
    let mut out = BufWriter::new(file);

    // Cluster 0: header (104 bytes) in a zero-padded cluster.
    let mut header_cluster = vec![0u8; QCOW2_CLUSTER as usize];
    write_qcow2_header(
        &mut header_cluster[..104],
        virtual_size,
        l1_size,
        l1_start * QCOW2_CLUSTER,
        QCOW2_CLUSTER,
        refblocks,
    )?;
    out.write_all(&header_cluster)?;

    // Cluster 1: refcount table.
    let mut refcount_table = vec![0u8; QCOW2_CLUSTER as usize];
    for index in 0..refblocks {
        let at = (index * 8) as usize;
        refcount_table[at..at + 8]
            .copy_from_slice(&((refblock_start + index) * QCOW2_CLUSTER).to_be_bytes());
    }
    out.write_all(&refcount_table)?;

    // Refcount blocks: every cluster below total_clusters has refcount 1.
    for block in 0..refblocks {
        let mut bytes = vec![0u8; QCOW2_CLUSTER as usize];
        let base = block * clusters_per_refblock;
        for index in 0..clusters_per_refblock {
            if base + index < total_clusters {
                let at = (index * 2) as usize;
                bytes[at..at + 2].copy_from_slice(&1u16.to_be_bytes());
            }
        }
        out.write_all(&bytes)?;
    }

    // L1 table, padded to whole clusters.
    out.write_all(&l1)?;
    let l1_padding = (l1_clusters * QCOW2_CLUSTER) as usize - l1.len();
    out.write_all(&vec![0u8; l1_padding])?;

    // L2 tables in host-cluster order (l2_indices is sorted, so the
    // table order matches the assigned clusters).
    for table in &l2_tables {
        out.write_all(table)?;
    }

    // Data clusters in ascending host-cluster order (non_zero order).
    for vc in &non_zero {
        let start = vc * QCOW2_CLUSTER;
        let len = (virtual_size - start).min(QCOW2_CLUSTER) as usize;
        disk.read_into(start, &mut buf[..len])?;
        out.write_all(&buf[..len])?;
        if len < QCOW2_CLUSTER as usize {
            out.write_all(&vec![0u8; QCOW2_CLUSTER as usize - len])?;
        }
    }
    out.flush()?;
    Ok(total_clusters * QCOW2_CLUSTER)
}

fn write_qcow2_header(
    header: &mut [u8],
    virtual_size: u64,
    l1_size: u64,
    l1_table_offset: u64,
    refcount_table_offset: u64,
    refcount_table_clusters: u64,
) -> Result<()> {
    let l1_size = u32::try_from(l1_size)
        .map_err(|_| VaultError::InvalidInput("qcow2 L1 table too large".to_string()))?;
    let rt_clusters = u32::try_from(refcount_table_clusters)
        .map_err(|_| VaultError::InvalidInput("qcow2 refcount table too large".to_string()))?;
    header[0..4].copy_from_slice(b"QFI\xfb");
    header[4..8].copy_from_slice(&3u32.to_be_bytes());
    // backing_file_offset/size = 0
    header[20..24].copy_from_slice(&16u32.to_be_bytes()); // cluster_bits = 16
    header[24..32].copy_from_slice(&virtual_size.to_be_bytes());
    // crypt_method = 0
    header[36..40].copy_from_slice(&l1_size.to_be_bytes());
    header[40..48].copy_from_slice(&l1_table_offset.to_be_bytes());
    header[48..56].copy_from_slice(&refcount_table_offset.to_be_bytes());
    header[56..60].copy_from_slice(&rt_clusters.to_be_bytes());
    // nb_snapshots, snapshots_offset, features = 0
    header[96..100].copy_from_slice(&4u32.to_be_bytes()); // refcount_order = 4 (16-bit)
    header[100..104].copy_from_slice(&104u32.to_be_bytes()); // header_length
    Ok(())
}

// ---------------------------------------------------------------------------
// VHDX (v1, 1 MiB blocks, dynamic layout, no log, fully-present payload).
// ---------------------------------------------------------------------------

const VHDX_BLOCK: u64 = MIB;
const VHDX_CHUNK_RATIO: u64 = (8 * MIB * SECTOR) / VHDX_BLOCK; // 4096
const VHDX_HEADER1_OFFSET: u64 = 64 * 1024;
const VHDX_HEADER2_OFFSET: u64 = 128 * 1024;
const VHDX_REGION1_OFFSET: u64 = 192 * 1024;
const VHDX_REGION2_OFFSET: u64 = 256 * 1024;
const VHDX_LOG_OFFSET: u64 = MIB;
const VHDX_LOG_LENGTH: u64 = MIB;
const VHDX_BAT_OFFSET: u64 = 2 * MIB;

const VHDX_BAT_GUID: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];
const VHDX_METADATA_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];

const VHDX_META_FILE_PARAMETERS: [u8; 16] = [
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
];
const VHDX_META_VIRTUAL_DISK_SIZE: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];
const VHDX_META_PAGE83: [u8; 16] = [
    0xAB, 0x12, 0xCA, 0xBE, 0xE6, 0xB2, 0x23, 0x45, 0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46,
];
const VHDX_META_LOGICAL_SECTOR: [u8; 16] = [
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
];
const VHDX_META_PHYSICAL_SECTOR: [u8; 16] = [
    0xC7, 0x48, 0xA3, 0xCD, 0x5D, 0x44, 0x71, 0x44, 0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56,
];

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn write_vhdx(
    disk: &mut VirtualDisk,
    out_path: &Path,
    file_write_guid: [u8; 16],
    data_write_guid: [u8; 16],
    page83_guid: [u8; 16],
) -> Result<u64> {
    let virtual_size = disk.size;
    if !virtual_size.is_multiple_of(VHDX_BLOCK) {
        return Err(VaultError::InvalidInput(
            "vhdx virtual disk size must be a multiple of 1 MiB".to_string(),
        ));
    }
    let payload_blocks = virtual_size / VHDX_BLOCK;
    let chunks = payload_blocks.div_ceil(VHDX_CHUNK_RATIO).max(1);
    let bat_entries = chunks * (VHDX_CHUNK_RATIO + 1);
    let bat_len = (bat_entries * 8).div_ceil(MIB).max(1) * MIB;
    let metadata_offset = VHDX_BAT_OFFSET + bat_len;
    let payload_offset = metadata_offset + MIB;

    let mut buf = vec![0u8; VHDX_BLOCK as usize];
    let mut non_zero: Vec<(u64, u64)> = Vec::new(); // (virtual block, file block index)
    for block in 0..payload_blocks {
        disk.read_into(block * VHDX_BLOCK, &mut buf)?;
        if buf.iter().any(|byte| *byte != 0) {
            non_zero.push((block, non_zero.len() as u64));
        }
    }

    let mut bat = vec![0u64; bat_entries as usize];
    for (block, file_block) in &non_zero {
        let chunk = block / VHDX_CHUNK_RATIO;
        let within = block % VHDX_CHUNK_RATIO;
        let slot = chunk * (VHDX_CHUNK_RATIO + 1) + within;
        let file_offset = payload_offset + file_block * VHDX_BLOCK;
        // State 6 = FULLY_PRESENT; bits 20.. hold the file offset in MB.
        bat[slot as usize] = 6 | ((file_offset / MIB) << 20);
    }
    let mut bat_bytes = vec![0u8; bat_len as usize];
    for (index, entry) in bat.iter().enumerate() {
        let at = index * 8;
        bat_bytes[at..at + 8].copy_from_slice(&entry.to_le_bytes());
    }

    let metadata = vhdx_metadata_region(VHDX_BLOCK, virtual_size, &page83_guid);
    let region_table = vhdx_region_table(VHDX_BAT_OFFSET, bat_len, metadata_offset, MIB);
    let header1 = vhdx_header(1, &file_write_guid, &data_write_guid);
    let header2 = vhdx_header(2, &file_write_guid, &data_write_guid);

    let file = File::create(out_path)?;
    let mut out = BufWriter::new(file);
    let mut file_id = vec![0u8; 4096];
    file_id[0..8].copy_from_slice(b"vhdxfile");
    for (index, unit) in "limnium".encode_utf16().enumerate() {
        file_id[8 + index * 2..10 + index * 2].copy_from_slice(&unit.to_le_bytes());
    }
    out.write_all(&file_id)?;

    write_zeros(&mut out, VHDX_HEADER1_OFFSET - 4096)?;
    out.write_all(&header1)?;
    write_zeros(&mut out, VHDX_HEADER2_OFFSET - VHDX_HEADER1_OFFSET - 4096)?;
    out.write_all(&header2)?;
    write_zeros(&mut out, VHDX_REGION1_OFFSET - VHDX_HEADER2_OFFSET - 4096)?;
    out.write_all(&region_table)?;
    write_zeros(&mut out, VHDX_REGION2_OFFSET - VHDX_REGION1_OFFSET - 65_536)?;
    out.write_all(&region_table)?;
    write_zeros(&mut out, VHDX_LOG_OFFSET - VHDX_REGION2_OFFSET - 65_536)?;
    write_zeros(&mut out, VHDX_LOG_LENGTH)?;
    debug_assert_eq!(VHDX_BAT_OFFSET, VHDX_LOG_OFFSET + VHDX_LOG_LENGTH);
    out.write_all(&bat_bytes)?;
    out.write_all(&metadata)?;
    debug_assert_eq!(out.stream_position()?, payload_offset);

    for (block, _) in &non_zero {
        disk.read_into(block * VHDX_BLOCK, &mut buf)?;
        out.write_all(&buf)?;
    }
    out.flush()?;
    Ok(payload_offset + non_zero.len() as u64 * VHDX_BLOCK)
}

fn write_zeros(out: &mut impl Write, mut len: u64) -> Result<()> {
    let zeros = [0u8; 8192];
    while len > 0 {
        let chunk = len.min(zeros.len() as u64) as usize;
        out.write_all(&zeros[..chunk])?;
        len -= chunk as u64;
    }
    Ok(())
}

fn vhdx_header(
    sequence: u64,
    file_write_guid: &[u8; 16],
    data_write_guid: &[u8; 16],
) -> [u8; 4096] {
    let mut block = [0u8; 4096];
    block[0..4].copy_from_slice(b"head");
    block[8..16].copy_from_slice(&sequence.to_le_bytes());
    block[16..32].copy_from_slice(file_write_guid);
    block[32..48].copy_from_slice(data_write_guid);
    // log_guid = zeros (log is empty), log_version = 0
    block[66..68].copy_from_slice(&1u16.to_le_bytes()); // version 1
    block[68..72].copy_from_slice(&u32::try_from(VHDX_LOG_LENGTH).unwrap_or(0).to_le_bytes());
    block[72..80].copy_from_slice(&VHDX_LOG_OFFSET.to_le_bytes());
    let crc = crc32c(&block);
    block[4..8].copy_from_slice(&crc.to_le_bytes());
    block
}

fn vhdx_region_table(
    bat_offset: u64,
    bat_length: u64,
    metadata_offset: u64,
    meta_len: u64,
) -> Vec<u8> {
    let mut table = vec![0u8; 65_536];
    table[0..4].copy_from_slice(b"regi");
    table[8..12].copy_from_slice(&2u32.to_le_bytes());
    let mut write_entry = |index: usize, guid: &[u8; 16], offset: u64, length: u64| {
        let at = 16 + index * 32;
        table[at..at + 16].copy_from_slice(guid);
        table[at + 16..at + 24].copy_from_slice(&offset.to_le_bytes());
        table[at + 24..at + 28].copy_from_slice(&u32::try_from(length).unwrap_or(0).to_le_bytes());
        table[at + 28..at + 32].copy_from_slice(&1u32.to_le_bytes()); // required
    };
    write_entry(0, &VHDX_BAT_GUID, bat_offset, bat_length);
    write_entry(1, &VHDX_METADATA_GUID, metadata_offset, meta_len);
    let crc = crc32c(&table);
    table[4..8].copy_from_slice(&crc.to_le_bytes());
    table
}

fn vhdx_metadata_region(block_size: u64, virtual_size: u64, page83: &[u8; 16]) -> Vec<u8> {
    let mut region = vec![0u8; MIB as usize];
    region[0..8].copy_from_slice(b"metadata");
    region[10..12].copy_from_slice(&5u16.to_le_bytes());
    let mut put_entry = |index: usize, guid: &[u8; 16], offset: u32, length: u32, flags: u32| {
        let at = 32 + index * 32;
        region[at..at + 16].copy_from_slice(guid);
        region[at + 16..at + 20].copy_from_slice(&offset.to_le_bytes());
        region[at + 20..at + 24].copy_from_slice(&length.to_le_bytes());
        region[at + 24..at + 28].copy_from_slice(&flags.to_le_bytes());
    };
    put_entry(0, &VHDX_META_FILE_PARAMETERS, 0x1_0000, 8, 4);
    put_entry(1, &VHDX_META_VIRTUAL_DISK_SIZE, 0x1_0008, 8, 6);
    put_entry(2, &VHDX_META_PAGE83, 0x1_0010, 16, 6);
    put_entry(3, &VHDX_META_LOGICAL_SECTOR, 0x1_0020, 4, 6);
    put_entry(4, &VHDX_META_PHYSICAL_SECTOR, 0x1_0024, 4, 6);
    let items = 0x1_0000usize;
    region[items..items + 4].copy_from_slice(&u32::try_from(block_size).unwrap_or(0).to_le_bytes());
    // file parameters flags = 0 (leave blocks not allocated)
    region[items + 8..items + 16].copy_from_slice(&virtual_size.to_le_bytes());
    region[items + 16..items + 32].copy_from_slice(page83);
    region[items + 32..items + 36]
        .copy_from_slice(&u32::try_from(SECTOR).unwrap_or(0).to_le_bytes());
    region[items + 36..items + 40]
        .copy_from_slice(&u32::try_from(SECTOR).unwrap_or(0).to_le_bytes());
    region
}

// ---------------------------------------------------------------------------
// VMware VMDK (monolithicSparse, 64 KiB grains, redundant grain table).
// ---------------------------------------------------------------------------

const VMDK_GRAIN_SECTORS: u64 = 128;
const VMDK_GRAIN_BYTES: u64 = VMDK_GRAIN_SECTORS * SECTOR;
const VMDK_GTES_PER_GT: u64 = 512;
const VMDK_DESCRIPTOR_SECTORS: u64 = 20;

#[allow(clippy::too_many_lines)]
fn write_vmdk(disk: &mut VirtualDisk, out_path: &Path, target: &Path) -> Result<u64> {
    let virtual_size = disk.size;
    if !virtual_size.is_multiple_of(SECTOR) {
        return Err(VaultError::InvalidInput(
            "vmdk virtual disk size must be a multiple of 512 bytes".to_string(),
        ));
    }
    let filename = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            VaultError::InvalidInput("vmdk target has no UTF-8 file name".to_string())
        })?;
    if filename.contains('"') || filename.contains('\n') || filename.contains('\r') {
        return Err(VaultError::InvalidInput(
            "vmdk file name must not contain quotes or newlines".to_string(),
        ));
    }
    let capacity_sectors = virtual_size / SECTOR;
    let num_grains = virtual_size.div_ceil(VMDK_GRAIN_BYTES).max(1);
    let num_gts = num_grains.div_ceil(VMDK_GTES_PER_GT).max(1);
    let gd_sectors = (num_gts * 4).div_ceil(SECTOR).max(1);
    let grain_table_sectors = (VMDK_GTES_PER_GT * 4) / SECTOR;
    let rgd_offset = 1 + VMDK_DESCRIPTOR_SECTORS;
    let rgt_offset = rgd_offset + gd_sectors;
    let gd_offset = rgt_offset + num_gts * grain_table_sectors;
    let gt_offset = gd_offset + gd_sectors;
    let overhead_end = gt_offset + num_gts * grain_table_sectors;
    let over_head = overhead_end.div_ceil(VMDK_GRAIN_SECTORS) * VMDK_GRAIN_SECTORS;

    // Pass 1: non-zero grains receive sequential grain slots after overHead.
    let mut buf = vec![0u8; VMDK_GRAIN_BYTES as usize];
    let mut nonzero: Vec<(u64, u32)> = Vec::new();
    for grain in 0..num_grains {
        let start = grain * VMDK_GRAIN_BYTES;
        let len = (virtual_size - start).min(VMDK_GRAIN_BYTES) as usize;
        disk.read_into(start, &mut buf[..len])?;
        if buf[..len].iter().any(|byte| *byte != 0) {
            let sector = over_head + (nonzero.len() as u64) * VMDK_GRAIN_SECTORS;
            let sector = u32::try_from(sector)
                .map_err(|_| VaultError::InvalidInput("vmdk virtual disk too large".to_string()))?;
            nonzero.push((grain, sector));
        }
    }
    let mut grain_tables =
        vec![vec![0u8; (grain_table_sectors * SECTOR) as usize]; num_gts as usize];
    for (grain, sector) in &nonzero {
        let table_index = (grain / VMDK_GTES_PER_GT) as usize;
        let slot = ((grain % VMDK_GTES_PER_GT) * 4) as usize;
        grain_tables[table_index][slot..slot + 4].copy_from_slice(&sector.to_le_bytes());
    }
    let gt_bytes: Vec<u8> = grain_tables.concat();
    let mut gd = vec![0u8; (gd_sectors * SECTOR) as usize];
    let mut rgd = vec![0u8; (gd_sectors * SECTOR) as usize];
    for gt in 0..num_gts {
        let primary = u32::try_from(gt_offset + gt * grain_table_sectors).map_err(|_| {
            VaultError::InvalidInput("vmdk grain directory offset overflow".to_string())
        })?;
        let redundant = u32::try_from(rgt_offset + gt * grain_table_sectors).map_err(|_| {
            VaultError::InvalidInput("vmdk grain directory offset overflow".to_string())
        })?;
        let slot = (gt * 4) as usize;
        gd[slot..slot + 4].copy_from_slice(&primary.to_le_bytes());
        rgd[slot..slot + 4].copy_from_slice(&redundant.to_le_bytes());
    }

    let mut header = [0u8; 512];
    header[0..4].copy_from_slice(b"KDMV");
    header[4..8].copy_from_slice(&1u32.to_le_bytes());
    header[8..12].copy_from_slice(&3u32.to_le_bytes()); // newline detection + RGD
    header[12..20].copy_from_slice(&capacity_sectors.to_le_bytes());
    header[20..28].copy_from_slice(&VMDK_GRAIN_SECTORS.to_le_bytes());
    header[28..36].copy_from_slice(&1u64.to_le_bytes()); // descriptorOffset
    header[36..44].copy_from_slice(&VMDK_DESCRIPTOR_SECTORS.to_le_bytes());
    header[44..48].copy_from_slice(&u32::try_from(VMDK_GTES_PER_GT).unwrap_or(512).to_le_bytes());
    header[48..56].copy_from_slice(&rgd_offset.to_le_bytes());
    header[56..64].copy_from_slice(&gd_offset.to_le_bytes());
    header[64..72].copy_from_slice(&over_head.to_le_bytes());
    header[72] = 0;
    header[73] = b'\n';
    header[74] = b' ';
    header[75] = b'\r';
    header[76] = b'\n';
    header[77..79].copy_from_slice(&0u16.to_le_bytes()); // no compression

    let cylinders = capacity_sectors / (16 * 63);
    let descriptor = format!(
        "# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType=\"monolithicSparse\"\n\n# Extent description\nRW {capacity_sectors} SPARSE \"{filename}\"\n\n# The Disk Data Base\n#DDB\n\nddb.virtualHWVersion = \"4\"\nddb.geometry.cylinders = \"{cylinders}\"\nddb.geometry.heads = \"16\"\nddb.geometry.sectors = \"63\"\nddb.adapterType = \"ide\"\nddb.toolsVersion = \"2147483647\"\n"
    );
    let descriptor_capacity = (VMDK_DESCRIPTOR_SECTORS * SECTOR) as usize;
    if descriptor.len() > descriptor_capacity {
        return Err(VaultError::InvalidInput(
            "vmdk descriptor exceeds 20 sectors".to_string(),
        ));
    }

    let file = File::create(out_path)?;
    let mut out = BufWriter::new(file);
    out.write_all(&header)?;
    out.write_all(descriptor.as_bytes())?;
    write_zeros(&mut out, (descriptor_capacity - descriptor.len()) as u64)?;
    out.write_all(&rgd)?;
    out.write_all(&gt_bytes)?;
    out.write_all(&gd)?;
    out.write_all(&gt_bytes)?;
    debug_assert_eq!(gd_offset, gt_offset.saturating_sub(gd_sectors));
    let written =
        (1 + VMDK_DESCRIPTOR_SECTORS + gd_sectors * 2 + grain_table_sectors * 2 * num_gts) * SECTOR;
    debug_assert!(written <= over_head * SECTOR);
    write_zeros(&mut out, over_head * SECTOR - written)?;
    for (grain, _) in &nonzero {
        let start = grain * VMDK_GRAIN_BYTES;
        let len = (virtual_size - start).min(VMDK_GRAIN_BYTES) as usize;
        disk.read_into(start, &mut buf[..len])?;
        out.write_all(&buf[..len])?;
        if len < VMDK_GRAIN_BYTES as usize {
            write_zeros(&mut out, (VMDK_GRAIN_BYTES as usize - len) as u64)?;
        }
    }
    out.flush()?;
    Ok((over_head + nonzero.len() as u64 * VMDK_GRAIN_SECTORS) * SECTOR)
}

// ---------------------------------------------------------------------------
// Microsoft VHD (fixed disk: raw data followed by the 512-byte footer).
// ---------------------------------------------------------------------------

fn vhd_geometry(total_sectors: u64) -> (u16, u8, u8) {
    const MAX_CHS: u64 = 65535 * 16 * 255;
    const FIRST_BOUNDARY: u64 = 65535 * 16 * 63;
    if total_sectors > MAX_CHS {
        return (65535, 16, 255);
    }
    if total_sectors >= FIRST_BOUNDARY {
        let cylinders = total_sectors / (16 * 255);
        return (cylinders.min(65535) as u16, 16, 255);
    }
    let mut sectors_per_track = 17u64;
    let mut cylinder_times_heads = total_sectors / sectors_per_track;
    let mut heads = cylinder_times_heads.div_ceil(1024).clamp(4, 16);
    if cylinder_times_heads >= heads * 1024 {
        sectors_per_track = 31;
        heads = 16;
        cylinder_times_heads = total_sectors / sectors_per_track;
    }
    if cylinder_times_heads >= heads * 1024 {
        sectors_per_track = 63;
        heads = 16;
        cylinder_times_heads = total_sectors / sectors_per_track;
    }
    let cylinders = cylinder_times_heads.div_ceil(heads).min(65535);
    (cylinders as u16, heads as u8, sectors_per_track as u8)
}

fn vhd_footer(
    virtual_size: u64,
    cylinders: u16,
    heads: u8,
    sectors_per_track: u8,
    unique_id: &[u8; 16],
) -> [u8; 512] {
    let mut footer = [0u8; 512];
    footer[0..8].copy_from_slice(b"conectix");
    footer[8..12].copy_from_slice(&2u32.to_be_bytes()); // features: reserved
    footer[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    footer[16..24].copy_from_slice(&u64::MAX.to_be_bytes()); // fixed: no dynamic header
    footer[24..28].copy_from_slice(&0u32.to_be_bytes()); // deterministic timestamp
    footer[28..32].copy_from_slice(b"limn");
    footer[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    footer[36..40].copy_from_slice(b"Lnux");
    footer[40..48].copy_from_slice(&virtual_size.to_be_bytes());
    footer[48..56].copy_from_slice(&virtual_size.to_be_bytes());
    footer[56..58].copy_from_slice(&cylinders.to_be_bytes());
    footer[58] = heads;
    footer[59] = sectors_per_track;
    footer[60..64].copy_from_slice(&2u32.to_be_bytes()); // fixed disk
    footer[68..84].copy_from_slice(unique_id);
    footer[84] = 0; // saved state
    let sum: u32 = footer
        .iter()
        .fold(0u32, |acc, byte| acc.wrapping_add(u32::from(*byte)));
    footer[64..68].copy_from_slice(&(!sum).to_be_bytes());
    footer
}

fn write_vhd(disk: &mut VirtualDisk, out_path: &Path, unique_id: &[u8; 16]) -> Result<u64> {
    let virtual_size = disk.size;
    if !virtual_size.is_multiple_of(SECTOR) {
        return Err(VaultError::InvalidInput(
            "vhd virtual disk size must be a multiple of 512 bytes".to_string(),
        ));
    }
    let (cylinders, heads, sectors_per_track) = vhd_geometry(virtual_size / SECTOR);
    let file = File::create(out_path)?;
    let mut out = BufWriter::new(file);
    let mut buf = vec![0u8; 1024 * 1024];
    let mut offset = 0u64;
    while offset < virtual_size {
        let len = (virtual_size - offset).min(buf.len() as u64) as usize;
        disk.read_into(offset, &mut buf[..len])?;
        out.write_all(&buf[..len])?;
        offset += len as u64;
    }
    let footer = vhd_footer(virtual_size, cylinders, heads, sectors_per_track, unique_id);
    out.write_all(&footer)?;
    out.flush()?;
    Ok(virtual_size + 512)
}

// ---------------------------------------------------------------------------
// Boot initramfs: gzipped newc cpio with busybox + /init.
// ---------------------------------------------------------------------------

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn init_script(seq: u64) -> String {
    format!(
        r#"#!/bin/busybox sh
# Limnium restore export boot initramfs (#207).
echo "limnium: init starting"
/bin/busybox --install -s
/bin/busybox mkdir -p /proc /sys /dev /mnt
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null
CMDLINE=$(/bin/busybox cat /proc/cmdline 2>/dev/null)
MODULE_ERRORS=""
if [ -f /modules.order ]; then
  while IFS= read -r m; do
    if ! /bin/busybox insmod "$m" 2>/tmp/limnium-insmod.err; then
      MODULE_ERRORS="$MODULE_ERRORS $(/bin/busybox cat /tmp/limnium-insmod.err 2>/dev/null)"
    fi
  done < /modules.order
fi
for m in virtio_blk virtio_pci erofs; do /bin/busybox modprobe "$m" 2>/dev/null; done
ROOT=""
for d in /dev/vda1 /dev/sda1 /dev/disk/by-partlabel/limnium-root; do
  if [ -b "$d" ]; then ROOT="$d"; break; fi
done
if [ -z "$ROOT" ] || ! /bin/busybox mount -t erofs -o ro "$ROOT" /mnt 2>/dev/null; then
  echo "limnium: cannot mount the restored root partition (erofs needs kernel support)"
  if [ -f /modules.order ]; then echo "limnium: modules.order: present"; else echo "limnium: modules.order: absent"; fi
  echo "limnium: module errors:$MODULE_ERRORS"
  echo "limnium: block devices: $(/bin/busybox ls /dev/vd* /dev/sd* 2>&1)"
  echo "limnium: loaded modules: $(/bin/busybox cut -d' ' -f1 /proc/modules 2>&1)"
  case "$CMDLINE" in
    *limnium.selftest*) echo "LIMNIUM_SELFTEST_FAILED"; /bin/busybox poweroff -f ;;
  esac
  exec /bin/busybox sh
fi
echo "limnium: restored snapshot {seq} mounted at /mnt on $ROOT (read-only erofs)"
case "$CMDLINE" in
  *limnium.selftest*)
    echo "LIMNIUM_SELFTEST_BEGIN"
    /bin/busybox find /mnt -type f | /bin/busybox sort | while IFS= read -r f; do
      echo "== $f"
      /bin/busybox head -c 65536 "$f"
      echo
    done
    echo "LIMNIUM_SELFTEST_OK"
    /bin/busybox poweroff -f
    ;;
esac
exec /bin/busybox sh
"#
    )
}

fn write_boot_initramfs(path: &Path, busybox: &Path, seq: u64) -> Result<u64> {
    let busybox_bytes = std::fs::read(busybox).map_err(|error| {
        VaultError::InvalidInput(format!(
            "cannot read busybox binary {}: {error}",
            busybox.display()
        ))
    })?;
    let script = init_script(seq);
    let mut archive = Vec::new();
    let mut ino = 1u32;
    cpio_entry(&mut archive, "bin", &mut ino, 0o040_755, &[]);
    cpio_entry(
        &mut archive,
        "bin/busybox",
        &mut ino,
        0o100_755,
        &busybox_bytes,
    );
    cpio_entry(&mut archive, "dev", &mut ino, 0o040_755, &[]);
    cpio_entry(&mut archive, "mnt", &mut ino, 0o040_755, &[]);
    cpio_entry(&mut archive, "proc", &mut ino, 0o040_755, &[]);
    cpio_entry(&mut archive, "sbin", &mut ino, 0o040_755, &[]);
    cpio_entry(&mut archive, "sys", &mut ino, 0o040_755, &[]);
    cpio_entry(&mut archive, "tmp", &mut ino, 0o040_777, &[]);
    cpio_entry(&mut archive, "usr", &mut ino, 0o040_755, &[]);
    cpio_entry(&mut archive, "usr/bin", &mut ino, 0o040_755, &[]);
    cpio_entry(&mut archive, "usr/sbin", &mut ino, 0o040_755, &[]);
    cpio_entry(&mut archive, "init", &mut ino, 0o100_755, script.as_bytes());
    cpio_trailer(&mut archive);

    let mut encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::new(6));
    encoder.write_all(&archive)?;
    let gz = encoder.finish()?;
    std::fs::write(path, &gz)?;
    Ok(gz.len() as u64)
}

fn cpio_entry(out: &mut Vec<u8>, name: &str, ino: &mut u32, mode: u32, data: &[u8]) {
    let namesize = name.len() + 1;
    let field = |value: u64| format!("{value:08X}");
    let nlink: u32 = if mode & 0o040_000 != 0 { 2 } else { 1 };
    let header = format!(
        "070701{}{}{}{}{}{}{}{}{}{}{}{}{}",
        field(u64::from(*ino)),
        field(u64::from(mode)),
        field(0),
        field(0),
        field(u64::from(nlink)),
        field(0),
        field(data.len() as u64),
        field(0),
        field(0),
        field(0),
        field(0),
        field(namesize as u64),
        field(0),
    );
    debug_assert_eq!(header.len(), 110);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    *ino += 1;
}

fn cpio_trailer(out: &mut Vec<u8>) {
    let name = "TRAILER!!!";
    let namesize = format!("{:08X}", name.len() + 1);
    let header = format!(
        "070701{}{}{}{}{}{}{}{}{}{}{}{}{}",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000001",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        "00000000",
        namesize,
        "00000000",
    );
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_vectors_match_reference() {
        // Well-known check values for "123456789".
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn guid_derivation_is_deterministic_and_versioned() {
        let first = derive_guid(b"seed", "disk");
        let second = derive_guid(b"seed", "disk");
        let other = derive_guid(b"seed", "partition");
        assert_eq!(first, second);
        assert_ne!(first, other);
        assert_eq!(first[7] & 0xF0, 0x40);
        assert_eq!(first[8] & 0xC0, 0x80);
        let storage = gpt_storage_guid(&first);
        assert_eq!(storage.len(), 16);
        assert_ne!(storage, first);
        let text = format_guid(&first);
        assert_eq!(text.len(), 36);
        assert_eq!(&text[8..9], "-");
        assert_eq!(&text[13..14], "-");
        assert_eq!(&text[18..19], "-");
        assert_eq!(&text[23..24], "-");
    }

    #[test]
    fn gpt_headers_checksum_and_partition_layout() {
        let disk_bytes = 8 * MIB;
        let partition_bytes = MIB;
        let disk_guid = derive_guid(b"disk", "disk");
        let part_guid = derive_guid(b"disk", "partition");
        let (primary, backup) = build_gpt(
            disk_bytes,
            partition_bytes,
            gpt_storage_guid(&disk_guid),
            gpt_storage_guid(&part_guid),
        )
        .expect("gpt");
        assert_eq!(primary.len(), 34 * 512);
        assert_eq!(backup.len(), 33 * 512);
        assert_eq!(&primary[510..512], &[0x55, 0xAA]);
        assert_eq!(&primary[512..520], b"EFI PART");
        // Primary header CRC.
        let mut header = primary[512..1024].to_vec();
        let stored = u32::from_le_bytes(header[16..20].try_into().unwrap());
        header[16..20].fill(0);
        assert_eq!(stored, crc32_ieee(&header[..92]));
        // Backup header at the end of the backup block.
        let backup_header = &backup[32 * 512..];
        assert_eq!(&backup_header[0..8], b"EFI PART");
        let mut bh = backup_header.to_vec();
        let stored = u32::from_le_bytes(bh[16..20].try_into().unwrap());
        bh[16..20].fill(0);
        assert_eq!(stored, crc32_ieee(&bh[..92]));
        // Partition entry: name, LFAs, CRC.
        let entries = &primary[1024..];
        let entries_crc = u32::from_le_bytes(header[88..92].try_into().unwrap());
        assert_eq!(entries_crc, crc32_ieee(entries));
        assert_eq!(&entries[0..16], &LINUX_FS_TYPE_GUID);
        assert_eq!(
            u64::from_le_bytes(entries[32..40].try_into().unwrap()),
            2048
        );
        assert_eq!(
            u64::from_le_bytes(entries[40..48].try_into().unwrap()),
            2048 + partition_bytes / 512 - 1
        );
        let name: String = (0..PARTITION_NAME.len())
            .map(|i| {
                char::from_u32(u32::from(u16::from_le_bytes(
                    entries[56 + i * 2..58 + i * 2].try_into().unwrap(),
                )))
                .unwrap()
            })
            .collect();
        assert_eq!(name, PARTITION_NAME);
    }

    #[test]
    fn qcow2_header_fields() {
        let mut header = [0u8; 104];
        write_qcow2_header(&mut header, 8 * MIB, 1, 0x1_0000, 0x1_0000, 1).expect("header");
        assert_eq!(&header[0..4], b"QFI\xfb");
        assert_eq!(u32::from_be_bytes(header[4..8].try_into().unwrap()), 3);
        assert_eq!(u32::from_be_bytes(header[20..24].try_into().unwrap()), 16);
        assert_eq!(
            u64::from_be_bytes(header[24..32].try_into().unwrap()),
            8 * MIB
        );
        assert_eq!(u32::from_be_bytes(header[36..40].try_into().unwrap()), 1);
        assert_eq!(u32::from_be_bytes(header[96..100].try_into().unwrap()), 4);
        assert_eq!(
            u32::from_be_bytes(header[100..104].try_into().unwrap()),
            104
        );
    }

    #[test]
    fn vhdx_header_checksum_and_metadata_layout() {
        let guid = derive_guid(b"seed", "vhdx");
        let header = vhdx_header(7, &guid, &guid);
        assert_eq!(&header[0..4], b"head");
        let stored = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let mut copy = header;
        copy[4..8].fill(0);
        assert_eq!(stored, crc32c(&copy));
        assert_eq!(u16::from_le_bytes(header[66..68].try_into().unwrap()), 1);

        let table = vhdx_region_table(2 * MIB, MIB, 3 * MIB, MIB);
        assert_eq!(&table[0..4], b"regi");
        let stored = u32::from_le_bytes(table[4..8].try_into().unwrap());
        let mut copy = table.clone();
        copy[4..8].fill(0);
        assert_eq!(stored, crc32c(&copy));
        assert_eq!(u32::from_le_bytes(table[8..12].try_into().unwrap()), 2);

        let region = vhdx_metadata_region(MIB, 8 * MIB, &guid);
        assert_eq!(&region[0..8], b"metadata");
        assert_eq!(u16::from_le_bytes(region[10..12].try_into().unwrap()), 5);
        assert_eq!(
            u64::from_le_bytes(region[0x1_0008..0x1_0010].try_into().unwrap()),
            8 * MIB
        );
        assert_eq!(
            u32::from_le_bytes(region[0x1_0000..0x1_0004].try_into().unwrap()),
            1_048_576
        );
    }

    #[test]
    fn cpio_archive_has_newc_headers_and_trailer() {
        let mut archive = Vec::new();
        let mut ino = 1;
        cpio_entry(&mut archive, "init", &mut ino, 0o100_755, b"hi");
        cpio_trailer(&mut archive);
        assert!(archive.starts_with(b"070701"));
        assert_eq!(archive.len() % 4, 0);
        let text = String::from_utf8_lossy(&archive);
        assert!(text.contains("init\0"));
        assert!(text.contains("TRAILER!!!\0"));
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn verify_erofs_image_rejects_truncated_image_and_fsck_accepts_full() {
        use crate::{SnapshotOptions, Vault};

        let dir = std::env::temp_dir().join(format!(
            "limnium-vm-erofs-verify-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("src");
        std::fs::create_dir_all(src.join("nested")).expect("nested dir");
        std::fs::write(src.join("nested/file.txt"), b"nested erofs payload\n").expect("file");
        std::os::unix::fs::symlink("file.txt", src.join("nested/link.txt")).expect("symlink");
        std::fs::hard_link(src.join("nested/file.txt"), src.join("nested/hard.txt"))
            .expect("hardlink");

        let mut vault = Vault::open(&dir.join("vault")).expect("open vault");
        vault
            .snapshot(&src, "erofs", &SnapshotOptions::default())
            .expect("snapshot");
        let manifest = vault.manifest_bytes(1).expect("manifest");
        let (blob, root) =
            crate::vault::parse_manifest_at(&manifest, vault.dir()).expect("parse manifest");
        let image_path = dir.join("root.erofs");
        let (stats, verification) = vault
            .with_slab_source(|source| {
                let mut writer = BufWriter::new(File::create(&image_path)?);
                let stats =
                    limnifs_write::erofs::write_erofs(&blob, root, Some(source), &mut writer)
                        .map_err(|error| VaultError::Corrupt(format!("erofs writer: {error}")))?;
                writer.flush()?;
                drop(writer);
                let image = std::fs::read(&image_path)?;
                let listing = verify_erofs_image(&image, &blob, root, source)?;
                Ok((stats, ErofsVerificationReport::verified(&listing, &image)))
            })
            .expect("write and verify erofs");
        assert!(verification.verified, "{verification:?}");
        assert_eq!(verification.bytes, stats.bytes);
        assert_eq!(verification.sha256.as_deref().map(str::len), Some(64));
        assert!(
            verification.entries > verification.inodes,
            "hard link must share an inode: {verification:?}"
        );
        assert!(verification.error.is_none());

        let image = std::fs::read(&image_path).expect("read image");
        let truncated = &image[..image.len() / 2];
        let error = vault
            .with_slab_source(|source| verify_erofs_image(truncated, &blob, root, source))
            .expect_err("a truncated EROFS image must be rejected");
        assert!(
            error.to_string().contains("erofs self-verification failed"),
            "{error}"
        );

        // fsck.erofs, when installed, accepts the full image.
        match std::process::Command::new("fsck.erofs")
            .arg(&image_path)
            .output()
        {
            Ok(out) => assert!(
                out.status.success(),
                "fsck.erofs rejected the image: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("fsck.erofs not installed; skipping conformance check");
            }
            Err(error) => panic!("failed to run fsck.erofs: {error}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn boot_initramfs_is_gzip_newc_with_init_script_and_busybox() {
        use std::io::Read as _;
        let dir = std::env::temp_dir().join(format!("limnium-vm-initramfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let busybox = dir.join("busybox");
        std::fs::write(&busybox, b"FAKE-BUSYBOX").expect("busybox");
        let archive_path = dir.join("initramfs.cpio.gz");
        let written = write_boot_initramfs(&archive_path, &busybox, 7).expect("initramfs");
        let bytes = std::fs::read(&archive_path).expect("read initramfs");
        assert_eq!(written as usize, bytes.len());
        assert_eq!(&bytes[..2], &[0x1f, 0x8b], "gzip magic");
        assert_eq!(&bytes[4..8], &[0, 0, 0, 0], "gzip mtime pinned to 0");
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&bytes[..])
            .read_to_end(&mut decoded)
            .expect("gunzip initramfs");

        let mut entries: BTreeMap<String, (u32, Vec<u8>)> = BTreeMap::new();
        let mut offset = 0usize;
        loop {
            assert!(offset + 110 <= decoded.len(), "truncated newc header");
            assert_eq!(&decoded[offset..offset + 6], b"070701", "newc magic");
            let field = |start: usize| -> usize {
                let text = std::str::from_utf8(&decoded[offset + start..offset + start + 8])
                    .expect("header field utf8");
                usize::from_str_radix(text, 16).expect("header field hex")
            };
            let mode = field(14) as u32;
            let filesize = field(54);
            let namesize = field(94);
            let name_end = offset + 110 + namesize - 1;
            let name = String::from_utf8_lossy(&decoded[offset + 110..name_end]).to_string();
            let data_start = (offset + 110 + namesize + 3) & !3;
            let data_end = data_start + filesize;
            if name == "TRAILER!!!" {
                break;
            }
            entries.insert(name, (mode, decoded[data_start..data_end].to_vec()));
            offset = (data_end + 3) & !3;
        }
        assert_eq!(
            entries.get("bin/busybox"),
            Some(&(0o100_755u32, b"FAKE-BUSYBOX".to_vec()))
        );
        let (mode, script) = entries.get("init").expect("init entry");
        assert_eq!(*mode, 0o100_755);
        let script = String::from_utf8(script.clone()).expect("init script utf8");
        assert!(script.starts_with("#!/bin/busybox sh\n"));
        assert!(script.contains("limnium: restored snapshot 7 mounted at /mnt"));
        assert!(script.contains("LIMNIUM_SELFTEST_OK"));
        for dir_name in ["bin", "dev", "mnt", "proc", "sys", "tmp"] {
            assert!(entries.contains_key(dir_name), "missing dir {dir_name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
