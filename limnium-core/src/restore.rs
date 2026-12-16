//! Restore: materialize files from the vault's content-addressed
//! slabs via a snapshot's thin manifest — ranged reads only, every
//! drop BLAKE3-verified by the engine on decode.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use limnifs_core::inode::ContentHandle;
use limnifs_core::metadata::MetadataBlob;
use limnifs_core::query::{self, PathEntry};
use limnifs_core::slab_source::SlabSource;

use crate::error::{Result, VaultError};

/// What a restore materialized.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct RestoreReport {
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub bytes: u64,
    /// Paths skipped: pre-existing without `overwrite`, or specials a
    /// userspace restore does not materialize.
    pub skipped: Vec<String>,
}

/// Materialize `paths` (already prefixed-filtered) under `dest`.
pub(crate) fn materialize(
    blob: &MetadataBlob,
    paths: &BTreeMap<PathBuf, PathEntry>,
    prefix: &Path,
    source: &dyn SlabSource,
    dest: &Path,
    overwrite: bool,
    mut progress: impl FnMut(u64, u64),
) -> Result<RestoreReport> {
    let mut report = RestoreReport::default();
    fs::create_dir_all(dest)?;
    let total = paths.len() as u64;
    for (done, (path, entry)) in paths.iter().enumerate() {
        let Some(rel) = rel_under(path, prefix) else {
            continue;
        };
        progress(done as u64, total);
        if query::is_directory(entry.mode) {
            fs::create_dir_all(dest.join(rel))?;
            report.directories += 1;
            continue;
        }
        let out_path = if rel.as_os_str().is_empty() {
            dest.join(path.file_name().unwrap_or(path.as_os_str()))
        } else {
            dest.join(rel)
        };
        if !overwrite && out_path.exists() {
            report.skipped.push(path.to_string_lossy().to_string());
            continue;
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let Some(inode) = blob.inode_by_number(entry.inode_number) else {
            return Err(VaultError::Corrupt(format!(
                "inode {} missing from metadata",
                entry.inode_number
            )));
        };
        match &inode.content_handle {
            ContentHandle::InlineData(bytes) => {
                fs::write(&out_path, bytes)?;
                report.files += 1;
                report.bytes += bytes.len() as u64;
            }
            ContentHandle::SliceMap(slices) => {
                write_sliced(&out_path, slices, source, &mut report)?;
                report.files += 1;
            }
            ContentHandle::Symlink(target) => {
                #[cfg(unix)]
                {
                    let _ = fs::remove_file(&out_path);
                    std::os::unix::fs::symlink(target, &out_path)?;
                }
                #[cfg(not(unix))]
                {
                    report.skipped.push(format!(
                        "{} (symlink to {})",
                        path.to_string_lossy(),
                        target
                    ));
                }
                report.symlinks += 1;
            }
            ContentHandle::SharedInline(_) => {
                return Err(VaultError::Corrupt(
                    "shared inline handle unresolved after metadata parse".to_string(),
                ));
            }
            _ => {
                report.skipped.push(path.to_string_lossy().to_string());
                continue;
            }
        }
        restore_metadata(&out_path, entry);
    }
    Ok(report)
}

fn write_sliced(
    out_path: &Path,
    slices: &[limnifs_core::inode::SliceRef],
    source: &dyn SlabSource,
    report: &mut RestoreReport,
) -> Result<()> {
    let file = File::create(out_path)?;
    let mut writer = BufWriter::new(file);
    for slice in slices {
        let plain = source
            .plaintext_for(slice.drop_id.as_bytes())
            .ok_or_else(|| {
                VaultError::Corrupt(format!("drop {} absent from vault", slice.drop_id))
            })??;
        let start = slice.drop_byte_start as usize;
        let end = start + slice.drop_byte_len as usize;
        let Some(chunk) = plain.get(start..end) else {
            return Err(VaultError::Corrupt(format!(
                "slice range {start}..{end} exceeds drop {} length {}",
                slice.drop_id,
                plain.len()
            )));
        };
        writer.write_all(chunk)?;
        report.bytes += slice.drop_byte_len as u64;
    }
    writer.flush()?;
    Ok(())
}

/// mtime and permission bits — the degree of metadata fidelity a
/// userspace restore allows (#23).
fn restore_metadata(out_path: &Path, entry: &PathEntry) {
    // mtime: std::fs::FileTimes on every platform (#23).
    let modified = std::time::SystemTime::UNIX_EPOCH
        + std::time::Duration::new(
            entry.mtime_ns / 1_000_000_000,
            (entry.mtime_ns % 1_000_000_000) as u32,
        );
    if let Ok(file) = fs::OpenOptions::new().write(true).open(out_path) {
        file.set_times(fs::FileTimes::new().set_modified(modified))
            .ok();
    }
    // Permission bits: unix-only today.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(out_path) {
            let mut perms = meta.permissions();
            perms.set_mode(entry.mode & 0o7_777);
            fs::set_permissions(out_path, perms).ok();
        }
    }
}

/// `path` relative to `prefix`, or `None` when outside the subtree.
fn rel_under<'a>(path: &'a Path, prefix: &Path) -> Option<&'a Path> {
    if prefix.as_os_str().is_empty() {
        return Some(path);
    }
    path.strip_prefix(prefix).ok()
}

/// Deduplicated, sorted drop ids of one snapshot — the verify universe.
pub fn drop_universe(blob: &MetadataBlob, root_inode: u64) -> Result<Vec<limnifs_format::DropId>> {
    let paths = query::path_map(blob, root_inode)?;
    let mut ids = std::collections::BTreeSet::new();
    for entry in paths.values() {
        if let Some(inode) = blob.inode_by_number(entry.inode_number) {
            for drop in query::file_drops(inode) {
                ids.insert(drop);
            }
        }
    }
    Ok(ids.into_iter().collect())
}

/// Deduplicated, sorted drop ids referenced by the files under
/// `prefix` (all files when the prefix is empty).
pub fn selected_drops(
    blob: &MetadataBlob,
    paths: &BTreeMap<PathBuf, PathEntry>,
    prefix: &Path,
) -> Result<Vec<limnifs_format::DropId>> {
    let mut ids = std::collections::BTreeSet::new();
    for (path, entry) in paths {
        if rel_under(path, prefix).is_none() {
            continue;
        }
        if let Some(inode) = blob.inode_by_number(entry.inode_number) {
            for drop in query::file_drops(inode) {
                ids.insert(drop);
            }
        }
    }
    Ok(ids.into_iter().collect())
}
