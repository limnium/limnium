//! Restore verification for device and Photos imports (#94): restore
//! snapshot files into a scratch tree and compare them byte-for-byte
//! against the source directory (import validation), or check a
//! materialized export tree against the snapshot manifest.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::metadata::MetadataBlob;
use limnifs_core::query::{self, PathEntry};
use serde::{Deserialize, Serialize};

use crate::drill::{create_scratch, select_files, ScratchGuard};
use crate::error::{Result, VaultError};
use crate::restore::{self, FidelityMode, RestoreOptions};
use crate::vault::{parse_manifest_at, Vault};

/// Default number of snapshot files restored and compared for an
/// import validation sample.
pub const DEFAULT_VERIFY_SAMPLE: usize = 8;

/// How much of an imported snapshot to restore-verify.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VerifyMode {
    /// Skip verification (`mode: "none"`).
    #[default]
    None,
    /// Restore a deterministic sample of regular files.
    Sample(usize),
    /// Restore every regular file in the snapshot.
    Full,
}

impl VerifyMode {
    /// Stable report label: `none`, `sample`, or `full`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Sample(_) => "sample",
            Self::Full => "full",
        }
    }

    /// Parse `none`/`off`, `sample`, or `full`.
    #[must_use]
    pub fn parse(text: &str, sample: usize) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Some(Self::None),
            "sample" => Some(Self::Sample(sample)),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Outcome of restoring snapshot content and comparing it byte-for-byte
/// with the expected tree.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreVerification {
    /// `sample`, `full`, `restored`, or `none`.
    pub mode: String,
    /// Regular files in the verified snapshot (or subtree).
    pub files_total: u64,
    /// Logical bytes of those regular files.
    pub bytes_total: u64,
    /// Files restored and compared.
    pub files_checked: u64,
    /// Logical bytes of the checked files.
    pub bytes_checked: u64,
    /// Files whose restored bytes matched.
    pub files_verified: u64,
    /// Bytes of the verified files.
    pub bytes_verified: u64,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

fn snapshot_manifest(
    vault: &Vault,
    seq: u64,
) -> Result<(MetadataBlob, BTreeMap<PathBuf, PathEntry>)> {
    let manifest = vault.manifest_bytes(seq)?;
    let (blob, root_inode) = parse_manifest_at(&manifest, vault.dir())?;
    let paths = query::path_map(&blob, root_inode)?;
    Ok((blob, paths))
}

fn regular_totals(paths: &BTreeMap<PathBuf, PathEntry>) -> (u64, u64) {
    let mut files = 0u64;
    let mut bytes = 0u64;
    for (path, entry) in paths {
        if path.as_os_str().is_empty() || !query::is_regular_file(entry.mode) {
            continue;
        }
        files += 1;
        bytes = bytes.saturating_add(entry.size);
    }
    (files, bytes)
}

/// Restore a snapshot's files (all or a deterministic sample) into an
/// isolated scratch directory and byte-compare each restored file with
/// the same relative path under `source`.
///
/// The scratch directory is created outside the vault and removed on
/// every exit path. `mode: None` returns an unverified report without
/// touching the vault or the filesystem.
#[allow(clippy::too_many_lines)] // one restore + byte-compare pass
pub fn verify_snapshot_from_source(
    vault: &mut Vault,
    seq: u64,
    source: &Path,
    mode: VerifyMode,
    seed: u64,
    scratch_parent: Option<&Path>,
) -> Result<RestoreVerification> {
    let (blob, paths) = snapshot_manifest(vault, seq)?;
    let (files_total, bytes_total) = regular_totals(&paths);
    if mode == VerifyMode::None {
        return Ok(RestoreVerification {
            mode: "none".to_string(),
            files_total,
            bytes_total,
            ..RestoreVerification::default()
        });
    }
    vault.require_key_for_encrypted("verify the snapshot")?;
    let selected: Vec<PathBuf> = match mode {
        VerifyMode::None => Vec::new(),
        VerifyMode::Full => paths
            .iter()
            .filter(|(path, entry)| {
                !path.as_os_str().is_empty() && query::is_regular_file(entry.mode)
            })
            .map(|(path, _)| path.clone())
            .collect(),
        VerifyMode::Sample(count) => select_files(&paths, seed, count),
    };
    let mut subset = BTreeMap::new();
    let mut bytes_checked = 0u64;
    for path in &selected {
        if let Some(entry) = paths.get(path) {
            bytes_checked = bytes_checked.saturating_add(entry.size);
            subset.insert(path.clone(), entry.clone());
        }
    }
    let scratch = create_scratch(vault.dir(), scratch_parent, vault.clock_ms())?;
    let guard = ScratchGuard::new(scratch);
    let dest = guard.path().to_path_buf();
    let restore_opts = RestoreOptions {
        overwrite: true,
        fidelity: FidelityMode::Off,
    };
    vault.with_slab_source(|slab_source| {
        restore::materialize(
            &blob,
            &subset,
            Path::new(""),
            slab_source,
            &dest,
            &restore_opts,
            |_, _| {},
        )
    })?;

    let mut errors = Vec::new();
    let mut files_verified = 0u64;
    let mut bytes_verified = 0u64;
    for path in &selected {
        let display = path.to_string_lossy().replace('\\', "/");
        let restored = dest.join(path);
        let original = source.join(path);
        match (fs::read(&restored), fs::read(&original)) {
            (Ok(restored_bytes), Ok(original_bytes)) => {
                if restored_bytes == original_bytes {
                    files_verified += 1;
                    bytes_verified = bytes_verified.saturating_add(restored_bytes.len() as u64);
                } else {
                    errors.push(format!(
                        "{display}: restored content differs from source ({} vs {} bytes)",
                        restored_bytes.len(),
                        original_bytes.len()
                    ));
                }
            }
            (Err(error), _) => {
                errors.push(format!("{display}: restored file unreadable: {error}"));
            }
            (_, Err(error)) => {
                errors.push(format!("{display}: source file unreadable: {error}"));
            }
        }
    }
    let verified = errors.is_empty()
        && files_verified == selected.len() as u64
        && !(files_total > 0 && selected.is_empty());
    drop(guard);
    Ok(RestoreVerification {
        mode: mode.label().to_string(),
        files_total,
        bytes_total,
        files_checked: selected.len() as u64,
        bytes_checked,
        files_verified,
        bytes_verified,
        verified,
        errors,
    })
}

fn in_subtree(path: &Path, prefix: &Path) -> bool {
    prefix.as_os_str().is_empty() || path == prefix || path.starts_with(prefix)
}

/// Check a tree already materialized by a restore: every regular file
/// expected from the snapshot manifest under `subpath` exists at `dest`
/// with the recorded size. Restore itself BLAKE3-verifies every decoded
/// drop, so a complete tree with matching sizes proves the export.
pub fn verify_restored_tree(
    vault: &Vault,
    seq: u64,
    subpath: Option<&str>,
    dest: &Path,
) -> Result<RestoreVerification> {
    let (_, paths) = snapshot_manifest(vault, seq)?;
    let prefix = PathBuf::from(crate::pit::normalize_snapshot_path(subpath.unwrap_or("")));
    if !prefix.as_os_str().is_empty() && !paths.contains_key(&prefix) {
        return Err(VaultError::PathNotFound(subpath.unwrap_or("").to_string()));
    }
    let mut files_total = 0u64;
    let mut bytes_total = 0u64;
    let mut files_verified = 0u64;
    let mut bytes_verified = 0u64;
    let mut errors = Vec::new();
    for (path, entry) in &paths {
        if path.as_os_str().is_empty() || !in_subtree(path, &prefix) {
            continue;
        }
        if !query::is_regular_file(entry.mode) {
            continue;
        }
        let rel = if prefix.as_os_str().is_empty() {
            path.clone()
        } else {
            match path.strip_prefix(&prefix) {
                Ok(rel) if !rel.as_os_str().is_empty() => rel.to_path_buf(),
                _ => continue,
            }
        };
        files_total += 1;
        bytes_total = bytes_total.saturating_add(entry.size);
        let display = path.to_string_lossy().replace('\\', "/");
        let out = dest.join(&rel);
        match fs::symlink_metadata(&out) {
            Ok(meta) if meta.is_file() && meta.len() == entry.size => {
                files_verified += 1;
                bytes_verified = bytes_verified.saturating_add(entry.size);
            }
            Ok(meta) => errors.push(format!(
                "{display}: restored size {} does not match manifest {}",
                meta.len(),
                entry.size
            )),
            Err(_) => errors.push(format!("{display}: missing from destination")),
        }
    }
    let verified = errors.is_empty() && files_verified == files_total;
    Ok(RestoreVerification {
        mode: "restored".to_string(),
        files_total,
        bytes_total,
        files_checked: files_total,
        bytes_checked: bytes_total,
        files_verified,
        bytes_verified,
        verified,
        errors,
    })
}
