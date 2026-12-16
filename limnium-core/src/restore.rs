//! Restore: materialize files from the vault's content-addressed
//! slabs via a snapshot's thin manifest — ranged reads only, every
//! drop BLAKE3-verified by the engine on decode.
//!
//! Metadata fidelity (#19, #23): each materialized entry gets the
//! recorded mode/ownership/timestamps, host xattrs, and the engine's
//! extended metadata fields through [`crate::fidelity`]; `--fidelity
//! report` returns the preservation report and `--fidelity strict`
//! refuses lossy restores.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use limnifs_core::inode::{ContentHandle, Inode};
use limnifs_core::metadata::MetadataBlob;
use limnifs_core::query::{self, PathEntry};
use limnifs_core::slab_source::SlabSource;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::fidelity::{enforce_strict, FidelityAccum, FidelityReport};

/// Restore fidelity handling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FidelityMode {
    /// Restore with no fidelity report.
    #[default]
    Off,
    /// Materialize what the target supports and return a preservation
    /// report (`preserved` / `unsupported` fields per entry).
    Report,
    /// Refuse the restore if any field cannot be materialized.
    Strict,
}

impl FidelityMode {
    /// Parse `off`, `report`, or `strict`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "report" => Some(Self::Report),
            "strict" => Some(Self::Strict),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Report => "report",
            Self::Strict => "strict",
        }
    }
}

/// Options for a restore.
#[derive(Clone, Debug, Default)]
pub struct RestoreOptions {
    /// Replace existing files (otherwise existing paths are skipped).
    pub overwrite: bool,
    pub fidelity: FidelityMode,
}

/// What a restore materialized.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct RestoreReport {
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    /// Regular-file entries materialized as hard links to an earlier
    /// entry of the same inode.
    pub hardlinks: u64,
    pub bytes: u64,
    /// Paths skipped: pre-existing without `overwrite`, or specials a
    /// userspace restore does not materialize.
    pub skipped: Vec<String>,
    /// Preservation report (`--fidelity report` / `strict`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fidelity: Option<FidelityReport>,
}

/// Materialize `paths` (already prefixed-filtered) under `dest`.
pub(crate) fn materialize(
    blob: &MetadataBlob,
    paths: &BTreeMap<PathBuf, PathEntry>,
    prefix: &Path,
    source: &dyn SlabSource,
    dest: &Path,
    opts: &RestoreOptions,
    mut progress: impl FnMut(u64, u64),
) -> Result<RestoreReport> {
    fs::create_dir_all(dest)?;
    if opts.fidelity == FidelityMode::Strict {
        preflight_strict(blob, paths, prefix)?;
    }
    let mut state = MaterializeState {
        report: RestoreReport::default(),
        fidelity: FidelityAccum::new(),
        hardlinks: BTreeMap::new(),
        dir_meta: Vec::new(),
    };
    let total = paths.len() as u64;
    for (done, (path, entry)) in paths.iter().enumerate() {
        let Some(rel) = rel_under(path, prefix) else {
            continue;
        };
        progress(done as u64, total);
        let display = path.to_string_lossy().replace('\\', "/");
        let inode = inode_for(blob, entry)?;
        if query::is_directory(entry.mode) {
            let out_path = dest.join(rel);
            fs::create_dir_all(&out_path)?;
            state.report.directories += 1;
            state.dir_meta.push((out_path, entry.inode_number, display));
            continue;
        }
        let out_path = dest_out_path(dest, path, rel);
        if !opts.overwrite && out_path.exists() {
            state
                .report
                .skipped
                .push(path.to_string_lossy().to_string());
            continue;
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        materialize_node(
            blob,
            entry,
            inode,
            &out_path,
            &display,
            source,
            opts.overwrite,
            &mut state,
        )?;
    }
    apply_directory_metadata(blob, &state.dir_meta, &mut state.fidelity);
    finish_fidelity(&mut state.report, state.fidelity, opts.fidelity)
}

struct MaterializeState {
    report: RestoreReport,
    fidelity: FidelityAccum,
    hardlinks: BTreeMap<u64, PathBuf>,
    dir_meta: Vec<(PathBuf, u64, String)>,
}

fn inode_for<'a>(blob: &'a MetadataBlob, entry: &PathEntry) -> Result<&'a Inode> {
    blob.inode_by_number(entry.inode_number).ok_or_else(|| {
        VaultError::Corrupt(format!(
            "inode {} missing from metadata",
            entry.inode_number
        ))
    })
}

#[allow(clippy::too_many_arguments)]
fn materialize_node(
    blob: &MetadataBlob,
    entry: &PathEntry,
    inode: &Inode,
    out_path: &Path,
    display: &str,
    source: &dyn SlabSource,
    overwrite: bool,
    state: &mut MaterializeState,
) -> Result<()> {
    if is_regular(inode) {
        if let Some(link_target) = state.hardlinks.get(&entry.inode_number) {
            if overwrite {
                let _ = fs::remove_file(out_path);
            }
            fs::hard_link(link_target, out_path)?;
            state.report.files += 1;
            state.report.hardlinks += 1;
            state.fidelity.apply(out_path, display, inode, false);
            return Ok(());
        }
    }
    match &inode.content_handle {
        ContentHandle::InlineData(bytes) => {
            fs::write(out_path, bytes)?;
            state.report.files += 1;
            state.report.bytes += bytes.len() as u64;
            state
                .hardlinks
                .insert(entry.inode_number, out_path.to_path_buf());
            state.fidelity.apply(out_path, display, inode, false);
        }
        ContentHandle::SliceMap(slices) => {
            let bytes = write_slices(out_path, slices, source)?;
            state.report.files += 1;
            state.report.bytes += bytes;
            state
                .hardlinks
                .insert(entry.inode_number, out_path.to_path_buf());
            state.fidelity.apply(out_path, display, inode, false);
        }
        ContentHandle::Symlink(target) => {
            #[cfg(unix)]
            {
                let _ = fs::remove_file(out_path);
                std::os::unix::fs::symlink(target, out_path)?;
                state.report.symlinks += 1;
                state.fidelity.apply(out_path, display, inode, true);
            }
            #[cfg(not(unix))]
            {
                state
                    .report
                    .skipped
                    .push(format!("{display} (symlink to {target})"));
            }
        }
        ContentHandle::SharedInline(_) => {
            return Err(VaultError::Corrupt(
                "shared inline handle unresolved after metadata parse".to_string(),
            ));
        }
        _ => {
            state.report.skipped.push(display.to_string());
        }
    }
    let _ = blob;
    Ok(())
}

fn is_regular(inode: &Inode) -> bool {
    matches!(
        inode.content_handle,
        ContentHandle::InlineData(_) | ContentHandle::SliceMap(_)
    )
}

pub(crate) fn apply_directory_metadata(
    blob: &MetadataBlob,
    dir_meta: &[(PathBuf, u64, String)],
    fidelity: &mut FidelityAccum,
) {
    // Deepest first: creating children updates a directory's mtime, so
    // directory timestamps are applied bottom-up after the tree exists.
    let mut order: Vec<usize> = (0..dir_meta.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(dir_meta[i].0.components().count()));
    for i in order {
        let (out_path, inode_number, display) = &dir_meta[i];
        if let Some(inode) = blob.inode_by_number(*inode_number) {
            fidelity.apply(out_path, display, inode, false);
        }
    }
}

fn finish_fidelity(
    report: &mut RestoreReport,
    fidelity: FidelityAccum,
    mode: FidelityMode,
) -> Result<RestoreReport> {
    let lossy = fidelity.loss_count() > 0;
    let finished = if mode == FidelityMode::Off {
        None
    } else {
        Some(fidelity.finish())
    };
    if let Some(ref fidelity) = finished {
        if mode == FidelityMode::Strict && lossy {
            let first = fidelity.losses.first();
            let detail = first.map_or_else(String::new, |l| {
                format!("{}: {} ({})", l.path, l.attribute, l.reason)
            });
            return Err(VaultError::FidelityStrict(detail));
        }
        report.fidelity = Some(fidelity.clone());
    }
    Ok(std::mem::take(report))
}

fn preflight_strict(
    blob: &MetadataBlob,
    paths: &BTreeMap<PathBuf, PathEntry>,
    prefix: &Path,
) -> Result<()> {
    for (path, entry) in paths {
        if rel_under(path, prefix).is_none() {
            continue;
        }
        let inode = inode_for(blob, entry)?;
        let display = path.to_string_lossy().replace('\\', "/");
        enforce_strict(inode, &display)?;
    }
    Ok(())
}

fn dest_out_path(dest: &Path, path: &Path, rel: &Path) -> PathBuf {
    if rel.as_os_str().is_empty() {
        dest.join(path.file_name().unwrap_or(path.as_os_str()))
    } else {
        dest.join(rel)
    }
}

fn write_slices(
    out_path: &Path,
    slices: &[limnifs_core::inode::SliceRef],
    source: &dyn SlabSource,
) -> Result<u64> {
    let file = File::create(out_path)?;
    let mut writer = BufWriter::new(file);
    let mut written = 0u64;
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
        written += slice.drop_byte_len as u64;
    }
    writer.flush()?;
    Ok(written)
}

/// Write one regular file's bytes from its inode (inline or sliced).
/// Returns the payload bytes written. Used by delta restore.
pub(crate) fn write_regular_file(
    out_path: &Path,
    inode: &Inode,
    source: &dyn SlabSource,
) -> Result<u64> {
    match &inode.content_handle {
        ContentHandle::InlineData(bytes) => {
            fs::write(out_path, bytes)?;
            Ok(bytes.len() as u64)
        }
        ContentHandle::SliceMap(slices) => write_slices(out_path, slices, source),
        _ => Err(VaultError::Corrupt(
            "inode is not a regular file".to_string(),
        )),
    }
}

/// Stream one file's bytes into `out` without touching the filesystem
/// (`limnium cat`, no materialization). Returns bytes written.
pub(crate) fn write_inode_bytes<W: Write>(
    inode: &Inode,
    source: &dyn SlabSource,
    out: &mut W,
    path: &str,
) -> Result<u64> {
    match &inode.content_handle {
        ContentHandle::InlineData(bytes) => {
            out.write_all(bytes)?;
            Ok(bytes.len() as u64)
        }
        ContentHandle::SliceMap(slices) => {
            let mut total = 0u64;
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
                out.write_all(chunk)?;
                total += slice.drop_byte_len as u64;
            }
            Ok(total)
        }
        _ => Err(VaultError::NotARegularFile(path.to_string())),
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
