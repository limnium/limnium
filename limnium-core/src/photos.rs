//! Photos/media library backup (#94): inspect a `.photoslibrary`
//! package, snapshot it into a vault with a `photos` tag, and export
//! the library — or only its `originals/` subtree — with a verification
//! report. The SQLite database is never parsed (no C dependencies in
//! the product); its presence and files are reported only.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::restore::{FidelityMode, RestoreOptions, RestoreReport};
use crate::snapshot_verify::{verify_restored_tree, RestoreVerification};
use crate::vault::{SnapshotEntry, SnapshotOptions, Vault};

/// Default snapshot tag recorded for a Photos library backup.
pub const DEFAULT_PHOTOS_TAG: &str = "photos";
/// Extension bucket for files without an extension.
pub const NO_EXTENSION: &str = "(none)";

/// Inspection of a `.photoslibrary` package: directory layout, asset
/// counts by extension, and database presence (not parsed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhotosLibraryInfo {
    pub path: String,
    pub package_name: String,
    pub has_originals: bool,
    pub has_resources: bool,
    pub has_database: bool,
    /// Files under `database/` (relative paths, sorted; never parsed).
    pub database_files: Vec<String>,
    pub database_bytes: u64,
    /// Files under `originals/` (assets) and their total bytes.
    pub asset_files: u64,
    pub asset_bytes: u64,
    /// Asset count per lowercase extension (`jpg`, `heic`, `mov`, …
    /// or `(none)`).
    pub assets_by_extension: BTreeMap<String, u64>,
    pub bytes_by_extension: BTreeMap<String, u64>,
    /// Files under `resources/`.
    pub resource_files: u64,
    pub resource_bytes: u64,
    /// Files elsewhere in the package (metadata plists, etc.).
    pub other_files: u64,
    pub other_bytes: u64,
    pub total_files: u64,
    pub total_bytes: u64,
}

fn extension_bucket(path: &Path) -> String {
    match path.extension().and_then(std::ffi::OsStr::to_str) {
        Some(ext) if !ext.is_empty() => ext.to_ascii_lowercase(),
        _ => NO_EXTENSION.to_string(),
    }
}

/// Inspect a `.photoslibrary` package.
///
/// Recognizes a directory named `*.photoslibrary` (case-insensitive) or
/// one containing both `originals/` and `database/`. Counts regular
/// files under `originals/`, `resources/`, `database/`, and elsewhere.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] when `path` is not a directory
/// or does not look like a Photos library, and I/O errors while walking
/// the package.
#[allow(clippy::too_many_lines)] // one deterministic walk over the package
pub fn inspect_photos_library(path: &Path) -> Result<PhotosLibraryInfo> {
    let metadata = fs::metadata(path).map_err(|error| {
        VaultError::InvalidInput(format!(
            "not a Photos library: {} ({error})",
            path.display()
        ))
    })?;
    if !metadata.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "not a Photos library: {} (not a directory)",
            path.display()
        )));
    }
    let package_name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().to_string());
    let originals = path.join("originals");
    let resources = path.join("resources");
    let database = path.join("database");
    let has_originals = originals.is_dir();
    let has_resources = resources.is_dir();
    let has_database = database.is_dir();
    let named_library = package_name
        .to_ascii_lowercase()
        .ends_with(".photoslibrary");
    let recognized = named_library || (has_originals && has_database);
    if !recognized {
        return Err(VaultError::InvalidInput(format!(
            "not a Photos library: {} (expected a .photoslibrary package with originals/ and database/)",
            path.display()
        )));
    }

    let mut info = PhotosLibraryInfo {
        path: path.to_string_lossy().to_string(),
        package_name,
        has_originals,
        has_resources,
        has_database,
        database_files: Vec::new(),
        database_bytes: 0,
        asset_files: 0,
        asset_bytes: 0,
        assets_by_extension: BTreeMap::new(),
        bytes_by_extension: BTreeMap::new(),
        resource_files: 0,
        resource_bytes: 0,
        other_files: 0,
        other_bytes: 0,
        total_files: 0,
        total_bytes: 0,
    };

    let mut stack = vec![path.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&directory)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let file_type = entry.file_type()?;
            let entry_path = entry.path();
            if file_type.is_dir() {
                stack.push(entry_path);
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            let len = entry.metadata()?.len();
            let relative = entry_path.strip_prefix(path).unwrap_or(&entry_path);
            let display = relative.to_string_lossy().replace('\\', "/");
            let first = relative
                .components()
                .next()
                .map(|component| component.as_os_str().to_string_lossy().to_string())
                .unwrap_or_default();
            info.total_files += 1;
            info.total_bytes = info.total_bytes.saturating_add(len);
            match first.as_str() {
                "originals" => {
                    info.asset_files += 1;
                    info.asset_bytes = info.asset_bytes.saturating_add(len);
                    let bucket = extension_bucket(&entry_path);
                    *info.assets_by_extension.entry(bucket.clone()).or_insert(0) += 1;
                    let bytes = info.bytes_by_extension.entry(bucket).or_insert(0);
                    *bytes = bytes.saturating_add(len);
                }
                "resources" => {
                    info.resource_files += 1;
                    info.resource_bytes = info.resource_bytes.saturating_add(len);
                }
                "database" => {
                    info.database_files.push(display);
                    info.database_bytes = info.database_bytes.saturating_add(len);
                }
                _ => {
                    info.other_files += 1;
                    info.other_bytes = info.other_bytes.saturating_add(len);
                }
            }
        }
    }
    info.database_files.sort();
    Ok(info)
}

/// Knobs for one Photos library backup.
#[derive(Clone, Debug)]
pub struct PhotosBackupOptions {
    /// Snapshot tag (default `photos`).
    pub tag: String,
    pub snapshot: SnapshotOptions,
}

impl Default for PhotosBackupOptions {
    fn default() -> Self {
        Self {
            tag: DEFAULT_PHOTOS_TAG.to_string(),
            snapshot: SnapshotOptions::default(),
        }
    }
}

/// What one Photos library backup did.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PhotosBackupReport {
    pub source: String,
    pub tag: String,
    pub snapshot: SnapshotEntry,
    pub info: PhotosLibraryInfo,
}

/// Snapshot a `.photoslibrary` package into the vault with a `photos`
/// tag (default). Incrementality is the snapshot engine's: unchanged
/// files carry forward and new content deduplicates against the vault.
///
/// # Errors
///
/// Propagates inspection and snapshot errors.
pub fn backup_photos_library(
    vault: &mut Vault,
    path: &Path,
    opts: &PhotosBackupOptions,
) -> Result<PhotosBackupReport> {
    let info = inspect_photos_library(path)?;
    let snapshot = vault.snapshot(path, &opts.tag, &opts.snapshot)?;
    Ok(PhotosBackupReport {
        source: path.to_string_lossy().to_string(),
        tag: opts.tag.clone(),
        snapshot,
        info,
    })
}

/// Knobs for one Photos library export.
#[derive(Clone, Debug, Default)]
pub struct PhotosExportOptions {
    /// Restore only the `originals/` subtree (assets land directly in
    /// `dest`).
    pub originals_only: bool,
    /// Replace existing files at the destination (otherwise existing
    /// paths are skipped, matching `limnium restore`).
    pub overwrite: bool,
}

/// Outcome of exporting a Photos library snapshot.
#[derive(Clone, Debug, Serialize)]
pub struct PhotosExportReport {
    pub seq: u64,
    pub dest: String,
    pub originals_only: bool,
    /// Subtree restored (`originals` when `originals_only`), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    pub restore: RestoreReport,
    pub verification: RestoreVerification,
    /// True when the restored tree matches the snapshot manifest.
    pub verified: bool,
}

/// Export a Photos library snapshot (full package) to `dest`, returning
/// a verification report.
///
/// # Errors
///
/// Propagates restore and manifest errors.
pub fn export_photos(
    vault: &mut Vault,
    seq: u64,
    dest: &Path,
    originals_only: bool,
) -> Result<PhotosExportReport> {
    export_photos_with(
        vault,
        seq,
        dest,
        &PhotosExportOptions {
            originals_only,
            overwrite: false,
        },
    )
}

/// [`export_photos`] with explicit options: only `originals/` and/or
/// overwrite handling. Restore uses the existing restore engine (every
/// decoded drop is BLAKE3-verified); the returned verification checks
/// the materialized tree against the snapshot manifest.
///
/// # Errors
///
/// Propagates restore and manifest errors.
pub fn export_photos_with(
    vault: &mut Vault,
    seq: u64,
    dest: &Path,
    opts: &PhotosExportOptions,
) -> Result<PhotosExportReport> {
    let subpath = if opts.originals_only {
        Some("originals")
    } else {
        None
    };
    let restore = vault.restore_with(
        seq,
        subpath,
        dest,
        &RestoreOptions {
            overwrite: opts.overwrite,
            fidelity: FidelityMode::Off,
        },
    )?;
    let verification = verify_restored_tree(vault, seq, subpath, dest)?;
    let verified = verification.verified;
    Ok(PhotosExportReport {
        seq,
        dest: dest.to_string_lossy().to_string(),
        originals_only: opts.originals_only,
        subpath: subpath.map(str::to_string),
        restore,
        verification,
        verified,
    })
}
