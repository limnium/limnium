//! Reed-Solomon slab parity and repair (#65) over the engine's
//! `SlabParitySet` / `repair_slab_bytes`: `.ec` sidecars next to each
//! slab file, with per-shard BLAKE3 hashes so bitrot is pinpointed and
//! up to `m` corrupt or missing shards are reconstructed byte-exactly.

use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::ec_repair::{repair_slab_bytes, SlabParitySet};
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

/// Outcome of `repair`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RepairReport {
    pub sidecars: usize,
    pub repaired: usize,
    pub shards_reconstructed: usize,
    pub healthy: usize,
    pub failed: Vec<String>,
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

/// Verify each slab against its `.ec` sidecar and repair up to `m`
/// corrupt or missing shards. Rewrites the slab and sidecar atomically
/// only when something was reconstructed.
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
    let mut report = RepairReport::default();
    for sidecar in &sidecars {
        repair_sidecar(sidecar, &mut report)?;
    }
    Ok(report)
}

/// Repair only the given slab paths (used by scrub `--repair`: the
/// failing slabs from the sampled findings, without a full-vault
/// parity pass). A slab without a sidecar is reported, never silently
/// skipped.
pub fn repair_slab_paths(slab_paths: &[PathBuf]) -> RepairReport {
    let mut report = RepairReport::default();
    let mut sidecars: Vec<PathBuf> = slab_paths.iter().map(|p| sidecar_path(p)).collect();
    sidecars.sort();
    sidecars.dedup();
    for sidecar in &sidecars {
        let label = sidecar
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if !sidecar.exists() {
            report.failed.push(format!("{label}: no parity sidecar"));
            continue;
        }
        if let Err(e) = repair_sidecar(sidecar, &mut report) {
            report.failed.push(format!("{label}: {e}"));
        }
    }
    report
}

fn repair_sidecar(sidecar: &Path, report: &mut RepairReport) -> Result<()> {
    report.sidecars += 1;
    let label = sidecar
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let Ok(sidecar_bytes) = fs::read(sidecar) else {
        report.failed.push(format!("{label}: unreadable"));
        return Ok(());
    };
    let parity = match SlabParitySet::deserialize(&sidecar_bytes) {
        Ok(p) => p,
        Err(e) => {
            report.failed.push(format!("{label}: {e}"));
            return Ok(());
        }
    };
    // The slab file is the sidecar name minus the `.ec` suffix.
    let slab_path = sidecar.with_extension("");
    let slab_bytes = fs::read(&slab_path).ok();
    match repair_slab_bytes(slab_bytes.as_deref(), &parity) {
        Ok(outcome) => {
            if outcome.reconstructed.is_empty() {
                report.healthy += 1;
            } else {
                write_atomic(&slab_path, &outcome.slab_bytes)?;
                write_atomic(sidecar, &outcome.parity.serialize())?;
                report.repaired += 1;
                report.shards_reconstructed += outcome.reconstructed.len();
            }
        }
        Err(e) => report.failed.push(format!("{label}: {e}")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let bytes: Vec<u8> = (0..40_000).map(|i| ((i * 17 + 5) % 251) as u8).collect();
        fs::write(&slab_path, &bytes).expect("slab");
        let id = SlabId::new(1, [7u8; 32]);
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
