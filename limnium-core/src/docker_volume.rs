//! Universal restore phase 1: Docker/Podman volume exports (#207).
//!
//! `limnium restore <seq> --export docker-volume --to <dir|file.tar>`
//! materializes a snapshot as a container volume layout:
//!
//! * directory mode (`--to <dir>`): the restored tree sits at the root
//!   of `<dir>` with a hidden `.limnium-volume.json` manifest, so
//!   `docker run --rm -v "$PWD/<dir>:/data" alpine ls /data` sees the
//!   snapshot immediately;
//! * archive mode (`--to <file>.tar`): a deterministic USTAR TAR of the
//!   same layout (restored tree + `.limnium-volume.json` manifest) for
//!   `tar -C <dir> -xf <file>.tar`, `docker cp`, or populating a named
//!   volume.
//!
//! Phase 1 covers file-level payloads only: no Windows or macOS system
//! volumes, no block-device images (QCOW2/VHDX are phase 2). Existing
//! files are protected by the normal restore overwrite rules; an
//! existing volume manifest is only replaced with `--overwrite`.

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::restore::{FidelityMode, RestoreOptions};
use crate::vault::Vault;

/// Manifest file placed at the volume root.
pub const VOLUME_MANIFEST_FILE: &str = ".limnium-volume.json";
/// Volume export format version.
pub const DOCKER_VOLUME_VERSION: u32 = 1;
/// Format tag in the manifest.
pub const DOCKER_VOLUME_FORMAT: &str = "docker-volume";

/// The `.limnium-volume.json` manifest inside a volume export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeExportManifest {
    pub version: u32,
    pub format: String,
    /// Snapshot sequence number exported.
    pub snapshot: u64,
    /// Export time (unix ms).
    pub exported_at_ms: u64,
    /// Regular files exported.
    pub files: u64,
    /// Sum of the exported file sizes in bytes.
    pub logical_bytes: u64,
    /// Name of this manifest file at the volume root.
    pub manifest_file: String,
}

/// Outcome of a Docker volume export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerVolumeExport {
    /// Format tag (`docker-volume`).
    pub format: String,
    pub snapshot: u64,
    /// Destination directory or TAR file.
    pub target: String,
    /// True when `target` is a TAR archive (`.tar` suffix).
    pub archive: bool,
    pub files: u64,
    pub logical_bytes: u64,
    pub manifest_file: String,
    pub manifest: VolumeExportManifest,
}

struct StagingGuard(PathBuf);

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unique_staging_dir() -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("limnium-volume-export-{}-{n}", std::process::id()))
}

/// Export snapshot `seq` as a Docker/Podman volume layout.
///
/// `to` ending in `.tar` produces a TAR archive; any other path is a
/// directory whose root becomes the volume. `overwrite` allows
/// replacing existing files and an existing `.limnium-volume.json`
/// manifest.
///
/// # Errors
///
/// Returns an error for a missing snapshot, an unreadable manifest
/// listing, a snapshot that collides with the manifest name, an
/// existing export without `overwrite`, or any restore/archive I/O
/// failure.
pub fn export_docker_volume(
    vault: &mut Vault,
    seq: u64,
    to: &Path,
    overwrite: bool,
    now_ms: u64,
) -> Result<DockerVolumeExport> {
    let listing = vault.restore_listing(seq)?;
    let mut rows: Vec<(String, u64)> = listing
        .rows
        .into_iter()
        .filter(|row| row.kind == crate::vault::NodeKind::File)
        .map(|row| (row.path, row.size))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    if rows.iter().any(|(path, _)| path == VOLUME_MANIFEST_FILE) {
        return Err(VaultError::InvalidInput(format!(
            "snapshot {seq} contains a file named {VOLUME_MANIFEST_FILE}, which collides with the volume manifest"
        )));
    }
    let files = rows.len() as u64;
    let logical_bytes: u64 = rows.iter().map(|(_, size)| *size).sum();
    let manifest = VolumeExportManifest {
        version: DOCKER_VOLUME_VERSION,
        format: DOCKER_VOLUME_FORMAT.to_string(),
        snapshot: seq,
        exported_at_ms: now_ms,
        files,
        logical_bytes,
        manifest_file: VOLUME_MANIFEST_FILE.to_string(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let archive = to
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tar"));
    if archive {
        export_tar(vault, seq, to, &rows, &manifest_bytes, overwrite)?;
    } else {
        export_directory(vault, seq, to, &manifest_bytes, overwrite)?;
    }
    Ok(DockerVolumeExport {
        format: DOCKER_VOLUME_FORMAT.to_string(),
        snapshot: seq,
        target: to.to_string_lossy().to_string(),
        archive,
        files,
        logical_bytes,
        manifest_file: VOLUME_MANIFEST_FILE.to_string(),
        manifest,
    })
}

fn export_directory(
    vault: &mut Vault,
    seq: u64,
    to: &Path,
    manifest_bytes: &[u8],
    overwrite: bool,
) -> Result<()> {
    if to.exists() && !to.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "{} exists and is not a directory (use a `.tar` target for an archive)",
            to.display()
        )));
    }
    let manifest_path = to.join(VOLUME_MANIFEST_FILE);
    if manifest_path.exists() && !overwrite {
        return Err(VaultError::InvalidInput(format!(
            "{} already contains a Limnium volume export; pass --overwrite to replace it",
            to.display()
        )));
    }
    let options = RestoreOptions {
        overwrite,
        fidelity: FidelityMode::Off,
    };
    vault.restore_with(seq, None, to, &options)?;
    crate::vault::atomic_write(&manifest_path, manifest_bytes)?;
    Ok(())
}

fn export_tar(
    vault: &mut Vault,
    seq: u64,
    to: &Path,
    rows: &[(String, u64)],
    manifest_bytes: &[u8],
    overwrite: bool,
) -> Result<()> {
    if to.exists() && to.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "{} is a directory; a `.tar` target must be a file path",
            to.display()
        )));
    }
    if to.exists() && !overwrite {
        return Err(VaultError::InvalidInput(format!(
            "{} already exists; pass --overwrite to replace it",
            to.display()
        )));
    }
    let staging = unique_staging_dir();
    let _guard = StagingGuard(staging.clone());
    fs::create_dir_all(&staging)?;
    let options = RestoreOptions {
        overwrite: true,
        fidelity: FidelityMode::Off,
    };
    vault.restore_with(seq, None, &staging, &options)?;
    if let Some(parent) = to.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let partial = to.with_extension("tar.partial");
    {
        let file = File::create(&partial)?;
        let mut writer = BufWriter::new(file);
        let mut tar = crate::tar::TarWriter::new(&mut writer);
        for (path, expected_size) in rows {
            let source = staging.join(path);
            let metadata = fs::metadata(&source)?;
            let size = metadata.len();
            if size != *expected_size {
                return Err(VaultError::Corrupt(format!(
                    "restored size mismatch for {path}: {size} != {expected_size}"
                )));
            }
            let file = File::open(&source)?;
            let mut reader = BufReader::new(file);
            tar.append_reader(path, size, &mut reader)?;
        }
        tar.append(VOLUME_MANIFEST_FILE, manifest_bytes)?;
        let writer = tar.finish()?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
    }
    fs::rename(&partial, to)?;
    Ok(())
}
