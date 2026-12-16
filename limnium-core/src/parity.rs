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

/// Verify each slab against its `.ec` sidecar and repair up to `m`
/// corrupt or missing shards. Rewrites the slab and sidecar atomically
/// only when something was reconstructed.
pub fn repair(vault_dir: &Path) -> Result<RepairReport> {
    let mut report = RepairReport::default();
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

    for sidecar in sidecars {
        report.sidecars += 1;
        let label = sidecar
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let Ok(sidecar_bytes) = fs::read(&sidecar) else {
            report.failed.push(format!("{label}: unreadable"));
            continue;
        };
        let parity = match SlabParitySet::deserialize(&sidecar_bytes) {
            Ok(p) => p,
            Err(e) => {
                report.failed.push(format!("{label}: {e}"));
                continue;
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
                    write_atomic(&sidecar, &outcome.parity.serialize())?;
                    report.repaired += 1;
                    report.shards_reconstructed += outcome.reconstructed.len();
                }
            }
            Err(e) => report.failed.push(format!("{label}: {e}")),
        }
    }
    Ok(report)
}
