//! Reed-Solomon slab parity and repair (#65) over the engine's
//! `SlabParitySet`, `repair_slab_bytes` and the public
//! `deep_verify_and_repair` orchestrator: `.ec` sidecars next to each
//! slab file, with per-shard BLAKE3 hashes so bitrot is pinpointed and
//! up to `m` corrupt or missing shards are reconstructed byte-exactly.

use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::deep_repair::{DeepRepairReport, RepairStatus};
use limnifs_core::ec_repair::SlabParitySet;
use limnifs_core::slab_index::SlabIndexEntry;
use limnifs_core::LocatorEntry;
use limnifs_format::SlabId;
use serde::Serialize;

use crate::error::{Result, VaultError};

/// Sidecar extension for slab parity bundles.
pub const PARITY_EXT: &str = "ec";

/// Outcome of `parity create`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ParityCreateReport {
    pub slabs: usize,
    pub created: usize,
    pub skipped: usize,
    pub k: u8,
    pub m: u8,
}

/// Outcome of `repair` — the product-facing mapping of the engine's
/// [`DeepRepairReport`] (no product-side slab classification).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RepairReport {
    pub sidecars: usize,
    pub repaired: usize,
    pub shards_reconstructed: usize,
    pub healthy: usize,
    pub failed: Vec<String>,
}

impl RepairReport {
    /// Map an engine [`DeepRepairReport`] onto the product-facing
    /// repair summary: slabs inspected, slabs rebuilt, shards
    /// reconstructed across all issues, slabs needing no repair, and
    /// each unrepairable issue's detail.
    #[must_use]
    pub fn from_deep(report: &DeepRepairReport) -> Self {
        let mut shards_reconstructed = 0usize;
        let mut failed = Vec::new();
        for issue in &report.issues {
            shards_reconstructed += issue.reconstructed.len();
            if issue.status == RepairStatus::Unrepairable {
                let slab = SlabId::new(issue.ordinal, issue.slab_hash);
                let detail = issue.detail.as_deref().unwrap_or("unrepairable");
                failed.push(format!(
                    "slab {}: {detail}",
                    crate::tombstone::encode_slab_id(&slab)
                ));
            }
        }
        Self {
            sidecars: report.slabs_total,
            repaired: report.slabs_repaired,
            shards_reconstructed,
            healthy: report.slabs_ok.saturating_sub(report.slabs_repaired),
            failed,
        }
    }
}

fn sidecar_path(slab_path: &Path) -> PathBuf {
    let mut name = slab_path
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(".ec");
    slab_path.with_file_name(name)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp_name = path
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Create a `.ec` parity sidecar for every slab. Existing sidecars are
/// left alone unless `overwrite` (they are re-encoded).
pub fn parity_create(
    slabs: &[(SlabId, PathBuf)],
    k: u8,
    m: u8,
    overwrite: bool,
) -> Result<ParityCreateReport> {
    let mut report = ParityCreateReport {
        slabs: slabs.len(),
        k,
        m,
        ..ParityCreateReport::default()
    };
    for (slab_id, path) in slabs {
        let sidecar = sidecar_path(path);
        if sidecar.exists() && !overwrite {
            report.skipped += 1;
            continue;
        }
        let bytes = fs::read(path)?;
        let parity = SlabParitySet::encode(*slab_id, &bytes, k, m)
            .map_err(|e| VaultError::Corrupt(format!("parity encode: {e}")))?;
        write_atomic(&sidecar, &parity.serialize())?;
        report.created += 1;
    }
    Ok(report)
}

/// Regenerate `.ec` parity sidecars from the data slabs
/// (`parity-from-data`): sidecars that are missing or do not
/// deserialize are re-encoded from the slab bytes; healthy sidecars
/// are skipped unless `overwrite`.
///
/// # Errors
///
/// Propagates I/O errors and parity-encode failures.
pub fn regenerate_from_data(
    slabs: &[(SlabId, PathBuf)],
    k: u8,
    m: u8,
    overwrite: bool,
) -> Result<ParityCreateReport> {
    let mut report = ParityCreateReport {
        slabs: slabs.len(),
        k,
        m,
        ..ParityCreateReport::default()
    };
    for (slab_id, path) in slabs {
        let sidecar = sidecar_path(path);
        if sidecar.exists() && !overwrite {
            let healthy = fs::read(&sidecar)
                .ok()
                .and_then(|bytes| SlabParitySet::deserialize(&bytes).ok())
                .is_some();
            if healthy {
                report.skipped += 1;
                continue;
            }
        }
        let bytes = fs::read(path)?;
        let parity = SlabParitySet::encode(*slab_id, &bytes, k, m)
            .map_err(|e| VaultError::Corrupt(format!("parity encode: {e}")))?;
        write_atomic(&sidecar, &parity.serialize())?;
        report.created += 1;
    }
    Ok(report)
}

/// Regenerate a damaged slab from its `.ec` parity bundle
/// (`parity-from-parity`): reconstructs corrupt or missing shards from
/// the surviving shards in the sidecar (plus any intact slab shards)
/// without reading any other data copy. A slab file that is missing
/// entirely is rebuilt from the sidecar alone when `m >= k`; with the
/// usual `m < k` the provider layer spreads shards across providers
/// and reconstructs via
/// [`crate::redundancy::reconstruct_slab_from_shards`].
///
/// # Errors
///
/// Propagates I/O and decode errors.
pub fn regenerate_from_parity(vault_dir: &Path) -> Result<RepairReport> {
    repair(vault_dir)
}

/// Verify each `.ec` sidecar's slab through the engine
/// `deep_verify_and_repair` orchestrator and repair up to `m` corrupt
/// or missing shards. The engine classifies every slab, rebuilds
/// damaged ones from parity (atomic replacement, re-verified), and the
/// report is mapped through [`RepairReport::from_deep`].
pub fn repair(vault_dir: &Path) -> Result<RepairReport> {
    let mut sidecars: Vec<PathBuf> = fs::read_dir(vault_dir)?
        .filter_map(std::result::Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case(PARITY_EXT))
        })
        .collect();
    sidecars.sort();
    let mut entries: Vec<SlabIndexEntry> = Vec::new();
    let mut errors = Vec::new();
    let mut sidecar_count = 0usize;
    for sidecar in &sidecars {
        sidecar_count += 1;
        let label = sidecar
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let Ok(sidecar_bytes) = fs::read(sidecar) else {
            errors.push(format!("{label}: unreadable"));
            continue;
        };
        let parity = match SlabParitySet::deserialize(&sidecar_bytes) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("{label}: {e}"));
                continue;
            }
        };
        // The slab file is the sidecar name minus the `.ec` suffix.
        let slab_path = sidecar.with_extension("");
        let Some(name) = slab_path.file_name().and_then(std::ffi::OsStr::to_str) else {
            errors.push(format!("{label}: slab file name is not UTF-8"));
            continue;
        };
        let uri = format!("file:{name}");
        if limnifs_core::locator::local_sidecar_name(&uri).is_err() {
            errors.push(format!("{label}: invalid slab file name"));
            continue;
        }
        if entries
            .iter()
            .any(|entry: &SlabIndexEntry| entry.slab_id == parity.slab_id)
        {
            errors.push(format!("{label}: duplicate slab id"));
            continue;
        }
        entries.push(SlabIndexEntry {
            slab_id: parity.slab_id,
            locators: vec![LocatorEntry { uri }],
        });
    }
    let mut report = if entries.is_empty() {
        RepairReport::default()
    } else {
        let manifest = crate::scrub::minimal_manifest(&entries)?;
        let temp = crate::scrub::TempManifest::write(vault_dir, &manifest)?;
        let deep = limnifs_core::deep_repair::deep_verify_and_repair(
            temp.path(),
            &limnifs_core::deep_repair::DeepVerifyOptions {
                // Parity repair only: skip drop verification (the
                // engine still classifies every slab and repairs it).
                sample: Some((0, 0)),
                repair: true,
            },
        )?;
        RepairReport::from_deep(&deep)
    };
    report.sidecars = sidecar_count;
    report.failed.extend(errors);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal valid LIM1 slab with one stored, plaintext drop whose
    /// plaintext is `payload`.
    fn valid_slab(ordinal: u64, payload: &[u8]) -> (SlabId, Vec<u8>) {
        let drop_id = limnifs_core::hash_section(payload);
        let len = u32::try_from(payload.len()).expect("payload fits u32");
        let mut record = Vec::with_capacity(50);
        record.extend_from_slice(&drop_id);
        record.extend_from_slice(&len.to_le_bytes());
        record.extend_from_slice(&[0x00, 0x00, 0x00]);
        record.push(0x00);
        record.extend_from_slice(&0u32.to_le_bytes());
        record.extend_from_slice(&len.to_le_bytes());
        record.push(limnifs_core::drop_record::NO_DICT);
        record.push(0x00);
        let mut content = record;
        content.extend_from_slice(payload);
        let slab_id = SlabId::new(ordinal, limnifs_core::hash_section(&content));
        let total = u64::try_from(limnifs_core::SLAB_HEADER_LEN + content.len())
            .expect("slab length fits u64");
        let mut bytes = Vec::with_capacity(usize::try_from(total).expect("fits usize"));
        bytes.extend_from_slice(b"LIM1");
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&slab_id.to_bytes());
        bytes.extend_from_slice(&total.to_le_bytes());
        bytes.push(0x00);
        bytes.push(0x00);
        bytes.extend_from_slice(&content);
        (slab_id, bytes)
    }

    #[test]
    fn regenerate_restores_sidecars_and_slabs_from_parity() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-parity-test-{}-{}",
            std::process::id(),
            now_seq()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let slab_path = dir.join("slab-0.bin");
        let payload: Vec<u8> = (0..40_000).map(|i| ((i * 17 + 5) % 251) as u8).collect();
        let (id, bytes) = valid_slab(1, &payload);
        fs::write(&slab_path, &bytes).expect("slab");
        let slabs = vec![(id, slab_path.clone())];
        let report = regenerate_from_data(&slabs, 2, 2, false).expect("from data");
        assert_eq!(report.created, 1);
        let sidecar = dir.join("slab-0.bin.ec");
        let saved = fs::read(&sidecar).expect("sidecar");
        assert!(SlabParitySet::deserialize(&saved).is_ok());
        // Healthy sidecar is skipped; a corrupt one is rebuilt.
        let again = regenerate_from_data(&slabs, 2, 2, false).expect("again");
        assert_eq!(again.skipped, 1);
        assert_eq!(again.created, 0);
        fs::write(&sidecar, b"garbage").expect("corrupt");
        let rebuilt = regenerate_from_data(&slabs, 2, 2, false).expect("rebuilt");
        assert_eq!(rebuilt.created, 1);
        assert_eq!(
            fs::read(&sidecar).expect("sidecar").as_slice(),
            saved.as_slice()
        );

        // k=2, m=2: losing the whole slab file, the sidecar's two
        // parity shards (k shards) reconstruct it without re-reading
        // any data slab (parity-from-parity).
        fs::remove_file(&slab_path).expect("remove slab");
        let repaired = regenerate_from_parity(&dir).expect("from parity");
        assert_eq!(repaired.repaired, 1);
        assert!(repaired.failed.is_empty(), "{:?}", repaired.failed);
        assert_eq!(fs::read(&slab_path).expect("restored slab"), bytes);
        let _ = fs::remove_dir_all(&dir);
    }

    fn now_seq() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        SEQ.fetch_add(1, Ordering::Relaxed)
    }
}
