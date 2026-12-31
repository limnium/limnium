//! Workload image export/verification (#301): deterministic VMDK
//! (`monolithicSparse`) and VHDX (dynamic, 1 MiB blocks) containers
//! around a raw payload, plus readers used to verify exports
//! byte-for-byte against the stored SHA-256. QCOW2 exports reuse the
//! device-image writer (`vault.export_device`) and are read back with
//! `device::Qcow2Source`.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{WorkloadError, WorkloadResult};
use crate::device::{BlockSource, Qcow2Source};
use crate::sigv4::sha256_hex;

/// Export container format for workload disk images.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkloadImageFormat {
    /// Original raw payload bytes.
    #[default]
    Raw,
    /// QCOW2 v3 container (via the device writer).
    Qcow2,
    /// VMDK monolithicSparse container.
    Vmdk,
    /// VHDX dynamic container (1 MiB blocks).
    Vhdx,
}

impl WorkloadImageFormat {
    /// Parse `raw`, `qcow2`, `vmdk`, or `vhdx`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "raw" | "img" => Some(Self::Raw),
            "qcow2" => Some(Self::Qcow2),
            "vmdk" => Some(Self::Vmdk),
            "vhdx" => Some(Self::Vhdx),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Qcow2 => "qcow2",
            Self::Vmdk => "vmdk",
            Self::Vhdx => "vhdx",
        }
    }

    #[must_use]
    pub const fn extension(self) -> &'static str {
        self.as_str()
    }
}

/// Verify that decoded `bytes` start with `expected` and any trailing
/// container padding is all zero.
fn verify_decoded(
    format: &str,
    decoded: &[u8],
    expected: &[u8],
    expected_sha256: &str,
) -> WorkloadResult<()> {
    if decoded.len() < expected.len() {
        return Err(WorkloadError::Protocol(format!(
            "{format} export decoded {} bytes, expected at least {}",
            decoded.len(),
            expected.len()
        )));
    }
    if decoded[..expected.len()] != *expected {
        return Err(WorkloadError::Protocol(format!(
            "{format} export payload differs from the stored raw bytes"
        )));
    }
    if decoded[expected.len()..].iter().any(|byte| *byte != 0) {
        return Err(WorkloadError::Protocol(format!(
            "{format} export has non-zero trailing padding"
        )));
    }
    if sha256_hex(&decoded[..expected.len()]) != expected_sha256 {
        return Err(WorkloadError::Protocol(format!(
            "{format} export SHA-256 mismatch"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// VMDK monolithicSparse
// ---------------------------------------------------------------------------

const VMDK_SECTOR: u64 = 512;
const VMDK_GRAIN_SECTORS: u64 = 128;
const VMDK_GRAIN: u64 = VMDK_SECTOR * VMDK_GRAIN_SECTORS;
const VMDK_GTE_PER_GT: u64 = 512;
const VMDK_DESCRIPTOR_SECTORS: u64 = 20;

/// Write `raw` as a deterministic monolithicSparse VMDK file.
#[allow(clippy::too_many_lines)]
pub(crate) fn write_vmdk(raw: &[u8], out: &Path) -> WorkloadResult<u64> {
    let virtual_sectors = (raw.len() as u64).div_ceil(VMDK_SECTOR).max(1);
    let grains = virtual_sectors.div_ceil(VMDK_GRAIN_SECTORS).max(1);
    let gt_count = grains.div_ceil(VMDK_GTE_PER_GT).max(1);
    let gd_sectors = (gt_count * 4).div_ceil(VMDK_SECTOR).max(1);
    let header_sectors = 1u64;
    let descriptor_offset = header_sectors;
    let rgd_offset = descriptor_offset + VMDK_DESCRIPTOR_SECTORS;
    let gd_offset = rgd_offset + gd_sectors;
    let gt_offset = gd_offset + gd_sectors;
    let gt_sectors_per_gt = (VMDK_GTE_PER_GT * 4).div_ceil(VMDK_SECTOR);
    let over_head = gt_offset + gt_count * gt_sectors_per_gt;

    // Build grain tables and grain data plan.
    let mut grain_tables = vec![vec![0u32; VMDK_GTE_PER_GT as usize]; gt_count as usize];
    let mut grain_payloads: Vec<(u64, u64)> = Vec::new(); // (grain index, sector)
    let mut next_sector = over_head;
    for grain in 0..grains {
        let start = (grain * VMDK_GRAIN) as usize;
        let end = ((grain + 1) * VMDK_GRAIN).min(raw.len() as u64) as usize;
        let slice = if start < raw.len() && start < end {
            &raw[start..end]
        } else {
            &[]
        };
        if slice.iter().any(|byte| *byte != 0) {
            let gt = (grain / VMDK_GTE_PER_GT) as usize;
            let slot = (grain % VMDK_GTE_PER_GT) as usize;
            grain_tables[gt][slot] = u32::try_from(next_sector)
                .map_err(|_| WorkloadError::Protocol("VMDK image too large".to_string()))?;
            grain_payloads.push((grain, next_sector));
            next_sector += VMDK_GRAIN_SECTORS;
        }
    }
    let mut gd = vec![0u32; gt_count as usize];
    for (index, table) in grain_tables.iter().enumerate() {
        gd[index] = u32::try_from(gt_offset + index as u64 * gt_sectors_per_gt)
            .map_err(|_| WorkloadError::Protocol("VMDK grain directory too large".to_string()))?;
        let _ = table;
    }
    let mut gd_bytes = Vec::with_capacity((gd_sectors * VMDK_SECTOR) as usize);
    for entry in &gd {
        gd_bytes.extend_from_slice(&entry.to_le_bytes());
    }
    gd_bytes.resize((gd_sectors * VMDK_SECTOR) as usize, 0);

    let mut header = [0u8; 512];
    header[0..4].copy_from_slice(&0x564d_444bu32.to_le_bytes());
    header[4..8].copy_from_slice(&1u32.to_le_bytes());
    header[8..12].copy_from_slice(&3u32.to_le_bytes());
    header[12..20].copy_from_slice(&virtual_sectors.to_le_bytes());
    header[20..28].copy_from_slice(&VMDK_GRAIN_SECTORS.to_le_bytes());
    header[28..36].copy_from_slice(&descriptor_offset.to_le_bytes());
    header[36..44].copy_from_slice(&VMDK_DESCRIPTOR_SECTORS.to_le_bytes());
    header[44..48].copy_from_slice(&(VMDK_GTE_PER_GT as u32).to_le_bytes());
    header[48..56].copy_from_slice(&rgd_offset.to_le_bytes());
    header[56..64].copy_from_slice(&gd_offset.to_le_bytes());
    header[64..72].copy_from_slice(&over_head.to_le_bytes());
    header[72] = 0;
    header[73] = b'\n';
    header[74] = b' ';
    header[75] = b'\r';
    header[76] = b'\n';
    header[77..79].copy_from_slice(&0u16.to_le_bytes());

    let descriptor = format!(
        "# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\n\
         createType=\"monolithicSparse\"\n\n# Extent description\n\
         RW {virtual_sectors} SPARSE\n\n# The Disk Data Base\n#DDB\n\n\
         ddb.virtualHWVersion = \"4\"\nddb.geometry.cylinders = \"16383\"\n\
         ddb.geometry.heads = \"16\"\nddb.geometry.sectors = \"63\"\n\
         ddb.adapterType = \"ide\"\n"
    );
    let mut descriptor_bytes = descriptor.into_bytes();
    let descriptor_len = (VMDK_DESCRIPTOR_SECTORS * VMDK_SECTOR) as usize;
    descriptor_bytes.resize(descriptor_len, b'\n');

    let mut file = File::create(out)?;
    file.write_all(&header)?;
    file.write_all(&descriptor_bytes)?;
    file.write_all(&gd_bytes)?;
    file.write_all(&gd_bytes)?;
    for table in &grain_tables {
        let mut bytes = Vec::with_capacity((gt_sectors_per_gt * VMDK_SECTOR) as usize);
        for entry in table {
            bytes.extend_from_slice(&entry.to_le_bytes());
        }
        bytes.resize((gt_sectors_per_gt * VMDK_SECTOR) as usize, 0);
        file.write_all(&bytes)?;
    }
    for (grain, sector) in &grain_payloads {
        file.seek(SeekFrom::Start(sector * VMDK_SECTOR))?;
        let start = (*grain * VMDK_GRAIN) as usize;
        let end = ((*grain + 1) * VMDK_GRAIN).min(raw.len() as u64) as usize;
        let slice = if start < raw.len() && start < end {
            &raw[start..end]
        } else {
            &[]
        };
        file.write_all(slice)?;
        let pad = (VMDK_GRAIN as usize).saturating_sub(slice.len());
        if pad > 0 {
            file.write_all(&vec![0u8; pad])?;
        }
    }
    file.flush()?;
    let len = next_sector * VMDK_SECTOR;
    Ok(len)
}

fn read_u64_le(bytes: &[u8], offset: usize) -> WorkloadResult<u64> {
    bytes
        .get(offset..offset + 8)
        .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| WorkloadError::Protocol("truncated 64-bit field".to_string()))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> WorkloadResult<u32> {
    bytes
        .get(offset..offset + 4)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| WorkloadError::Protocol("truncated 32-bit field".to_string()))
}

/// Decode a VMDK monolithicSparse image into its virtual disk bytes
/// (padded to whole sectors).
pub(crate) fn read_vmdk(bytes: &[u8]) -> WorkloadResult<Vec<u8>> {
    if bytes.len() < 512 || &bytes[0..4] != b"KDMV" {
        return Err(WorkloadError::Protocol(
            "not a VMDK sparse image".to_string(),
        ));
    }
    let version = read_u32_le(bytes, 4)?;
    if version != 1 {
        return Err(WorkloadError::Protocol(format!(
            "unsupported VMDK version {version}"
        )));
    }
    let virtual_sectors = read_u64_le(bytes, 12)?;
    let grain_sectors = read_u64_le(bytes, 20)?;
    let gte_per_gt = u64::from(read_u32_le(bytes, 44)?);
    let gd_offset = read_u64_le(bytes, 56)?;
    if grain_sectors == 0 || grain_sectors > 4096 || gte_per_gt == 0 {
        return Err(WorkloadError::Protocol("invalid VMDK geometry".to_string()));
    }
    let grain = grain_sectors * VMDK_SECTOR;
    let grains = virtual_sectors.div_ceil(grain_sectors).max(1);
    let gts = grains.div_ceil(gte_per_gt).max(1);
    let directory_offset = usize::try_from(gd_offset * VMDK_SECTOR)
        .map_err(|_| WorkloadError::Protocol("VMDK GD offset too large".to_string()))?;
    let mut out = vec![
        0u8;
        usize::try_from(virtual_sectors * VMDK_SECTOR).map_err(|_| {
            WorkloadError::Protocol("VMDK virtual size too large".to_string())
        })?
    ];
    for gt in 0..gts {
        let gt_sector = bytes
            .get(directory_offset + (gt as usize) * 4..directory_offset + (gt as usize) * 4 + 4)
            .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
            .map(u32::from_le_bytes)
            .map(u64::from)
            .ok_or_else(|| WorkloadError::Protocol("truncated VMDK GD".to_string()))?;
        if gt_sector == 0 {
            continue;
        }
        let table_offset = usize::try_from(gt_sector * VMDK_SECTOR)
            .map_err(|_| WorkloadError::Protocol("VMDK GT offset too large".to_string()))?;
        for slot in 0..gte_per_gt {
            let grain_index = gt * gte_per_gt + slot;
            if grain_index >= grains {
                break;
            }
            let entry_at = table_offset + (slot as usize) * 4;
            let entry = bytes
                .get(entry_at..entry_at + 4)
                .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
                .map(u32::from_le_bytes)
                .ok_or_else(|| WorkloadError::Protocol("truncated VMDK GT".to_string()))?;
            if entry == 0 {
                continue;
            }
            let grain_offset = usize::try_from(u64::from(entry) * VMDK_SECTOR)
                .map_err(|_| WorkloadError::Protocol("VMDK grain offset too large".to_string()))?;
            let grain_len = usize::try_from(grain)
                .map_err(|_| WorkloadError::Protocol("VMDK grain size too large".to_string()))?;
            let source = bytes
                .get(grain_offset..grain_offset + grain_len)
                .ok_or_else(|| WorkloadError::Protocol("VMDK grain data truncated".to_string()))?;
            let target_start = grain_index as usize * grain_len;
            let target_end = (target_start + grain_len).min(out.len());
            if target_start < out.len() {
                out[target_start..target_end].copy_from_slice(&source[..target_end - target_start]);
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// VHDX (matches vm_export's dynamic 1 MiB-block writer)
// ---------------------------------------------------------------------------

const VHDX_BLOCK: u64 = 1024 * 1024;
const VHDX_CHUNK_RATIO: u64 = 4096;
const VHDX_BAT_GUID: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];
const VHDX_METADATA_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];
const VHDX_META_VIRTUAL_DISK_SIZE: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];

fn find_region(region_table: &[u8], guid: &[u8; 16]) -> WorkloadResult<(u64, u32)> {
    if region_table.len() < 16 || &region_table[0..4] != b"regi" {
        return Err(WorkloadError::Protocol(
            "invalid VHDX region table".to_string(),
        ));
    }
    let count = read_u32_le(region_table, 8)? as usize;
    for index in 0..count {
        let base = 16 + index * 32;
        if region_table.len() < base + 32 {
            break;
        }
        if &region_table[base..base + 16] == guid {
            let offset = read_u64_le(region_table, base + 16)?;
            let length = read_u32_le(region_table, base + 24)?;
            return Ok((offset, length));
        }
    }
    Err(WorkloadError::Protocol("VHDX region not found".to_string()))
}

/// Decode a VHDX written by [`crate::vm_export`]'s workload writer into
/// its virtual disk bytes.
pub(crate) fn read_vhdx(bytes: &[u8]) -> WorkloadResult<Vec<u8>> {
    if bytes.len() < 8 || &bytes[0..8] != b"vhdxfile" {
        return Err(WorkloadError::Protocol("not a VHDX image".to_string()));
    }
    let region_offset = 192 * 1024usize;
    let region_table = bytes
        .get(region_offset..region_offset + 65_536)
        .ok_or_else(|| WorkloadError::Protocol("VHDX truncated region table".to_string()))?;
    let (bat_offset, _bat_len) = find_region(region_table, &VHDX_BAT_GUID)?;
    let (metadata_offset, _metadata_len) = find_region(region_table, &VHDX_METADATA_GUID)?;
    let meta_start = usize::try_from(metadata_offset)
        .map_err(|_| WorkloadError::Protocol("VHDX metadata offset too large".to_string()))?;
    let header = bytes
        .get(meta_start..meta_start + 32)
        .ok_or_else(|| WorkloadError::Protocol("VHDX metadata table truncated".to_string()))?;
    if &header[0..8] != b"metadata" {
        return Err(WorkloadError::Protocol(
            "invalid VHDX metadata table".to_string(),
        ));
    }
    let entries = u16::from_le_bytes([header[10], header[11]]) as usize;
    let mut virtual_size = None;
    for index in 0..entries {
        let base = meta_start + 32 + index * 32;
        let entry = bytes
            .get(base..base + 32)
            .ok_or_else(|| WorkloadError::Protocol("VHDX metadata entry truncated".to_string()))?;
        if &entry[0..16] == &VHDX_META_VIRTUAL_DISK_SIZE {
            let offset = read_u32_le(entry, 16)? as usize;
            let length = read_u32_le(entry, 20)? as usize;
            if length < 8 {
                return Err(WorkloadError::Protocol(
                    "VHDX virtual disk size entry too short".to_string(),
                ));
            }
            let data_start = meta_start + offset;
            virtual_size = Some(read_u64_le(bytes, data_start)?);
        }
    }
    let virtual_size = virtual_size
        .ok_or_else(|| WorkloadError::Protocol("VHDX missing virtual disk size".to_string()))?;
    let payload_blocks = virtual_size / VHDX_BLOCK;
    let chunks = payload_blocks.div_ceil(VHDX_CHUNK_RATIO).max(1);
    let bat_entries = chunks * (VHDX_CHUNK_RATIO + 1);
    let bat_base = usize::try_from(bat_offset)
        .map_err(|_| WorkloadError::Protocol("VHDX BAT offset too large".to_string()))?;
    let mut out = vec![
        0u8;
        usize::try_from(virtual_size).map_err(|_| WorkloadError::Protocol(
            "VHDX virtual size too large".to_string()
        ))?
    ];
    for slot in 0..bat_entries {
        let entry_at = bat_base + slot as usize * 8;
        let entry = read_u64_le(bytes, entry_at)?;
        let state = entry & 0x7;
        if state != 6 {
            continue;
        }
        let file_offset = (entry >> 20) * VHDX_BLOCK;
        let chunk = slot / (VHDX_CHUNK_RATIO + 1);
        let within = slot % (VHDX_CHUNK_RATIO + 1);
        if within >= VHDX_CHUNK_RATIO {
            continue;
        }
        let block = chunk * VHDX_CHUNK_RATIO + within;
        if block >= payload_blocks {
            continue;
        }
        let start = usize::try_from(file_offset)
            .map_err(|_| WorkloadError::Protocol("VHDX payload offset too large".to_string()))?;
        let source = bytes
            .get(start..start + VHDX_BLOCK as usize)
            .ok_or_else(|| WorkloadError::Protocol("VHDX payload block truncated".to_string()))?;
        let target = block as usize * VHDX_BLOCK as usize;
        out[target..target + VHDX_BLOCK as usize].copy_from_slice(source);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Verification helpers
// ---------------------------------------------------------------------------

/// Read a QCOW2 export back into its raw virtual disk bytes.
pub(crate) fn read_qcow2_file(path: &Path) -> WorkloadResult<Vec<u8>> {
    let mut source = Qcow2Source::open(path)
        .map_err(|error| WorkloadError::Protocol(format!("QCOW2 export unreadable: {error}")))?;
    let size = usize::try_from(source.virtual_size())
        .map_err(|_| WorkloadError::Protocol("QCOW2 virtual size too large".to_string()))?;
    let mut out = vec![0u8; size];
    let mut offset = 0usize;
    while offset < size {
        let end = (offset + 1_048_576).min(size);
        source
            .read_at(offset as u64, &mut out[offset..end])
            .map_err(|error| WorkloadError::Protocol(format!("QCOW2 read-back failed: {error}")))?;
        offset = end;
    }
    Ok(out)
}

/// Verify an exported image file against the stored raw payload bytes
/// (byte-identical payload, zero padding allowed for container formats).
pub(crate) fn verify_image_file(
    format: WorkloadImageFormat,
    path: &Path,
    expected: &[u8],
    expected_sha256: &str,
) -> WorkloadResult<()> {
    match format {
        WorkloadImageFormat::Raw => {
            let bytes = std::fs::read(path)?;
            if bytes != expected {
                return Err(WorkloadError::Protocol(
                    "raw export differs from the stored payload".to_string(),
                ));
            }
            if sha256_hex(&bytes) != expected_sha256 {
                return Err(WorkloadError::Protocol(
                    "raw export SHA-256 mismatch".to_string(),
                ));
            }
            Ok(())
        }
        WorkloadImageFormat::Qcow2 => {
            let decoded = read_qcow2_file(path)?;
            verify_decoded("qcow2", &decoded, expected, expected_sha256)
        }
        WorkloadImageFormat::Vmdk => {
            let bytes = std::fs::read(path)?;
            let decoded = read_vmdk(&bytes)?;
            verify_decoded("vmdk", &decoded, expected, expected_sha256)
        }
        WorkloadImageFormat::Vhdx => {
            let bytes = std::fs::read(path)?;
            let decoded = read_vhdx(&bytes)?;
            verify_decoded("vhdx", &decoded, expected, expected_sha256)
        }
    }
}

/// Write raw payload bytes as `format` (raw only; QCOW2 goes through
/// `vault.export_device`, VMDK/VHDX through here).
pub(crate) fn write_container(
    format: WorkloadImageFormat,
    raw: &[u8],
    out: &Path,
    _seed: &[u8],
) -> WorkloadResult<u64> {
    match format {
        WorkloadImageFormat::Raw => {
            std::fs::write(out, raw)?;
            Ok(u64::try_from(raw.len()).unwrap_or(u64::MAX))
        }
        WorkloadImageFormat::Vmdk => write_vmdk(raw, out),
        WorkloadImageFormat::Vhdx => {
            crate::vm_export::write_vhdx_from_bytes(raw, out).map_err(WorkloadError::from)
        }
        WorkloadImageFormat::Qcow2 => Err(WorkloadError::Protocol(
            "QCOW2 exports are written through the device exporter".to_string(),
        )),
    }
}
