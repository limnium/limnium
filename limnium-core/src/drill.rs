//! Automated restore fire drills (#112).
//!
//! A drill proves that a snapshot really restores: it deterministically
//! samples regular files from a snapshot manifest, restores only those
//! files into an isolated scratch directory outside the vault, compares
//! the materialized bytes and metadata against the manifest, and
//! BLAKE3-verifies every referenced drop through the normal slab source.
//! It also writes the snapshot tree to an EROFS image, verifies it
//! against the source tree with the engine's `verify_erofs`, and
//! records the EROFS SHA-256 checksum (#274).
//!
//! Safety: the drill only reads the vault (`manifest_bytes` and the
//! locator source); it never snapshots, prunes, repairs, or writes to
//! the vault or the source tree. The scratch directory is created with
//! owner-only permissions on Unix and removed on every exit path
//! (including failures) unless `keep_scratch` is requested.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use limnifs_core::inode::{ContentHandle, Inode};
use limnifs_core::query::{self, PathEntry};
use limnifs_core::verify;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::restore::{self, FidelityMode, RestoreOptions};
use crate::vault::{parse_manifest_at, Vault};
use crate::vm_export::{verify_erofs_image, ErofsVerificationReport};

/// Default number of files sampled per drill.
pub const DEFAULT_DRILL_SAMPLE: usize = 8;
/// Default deterministic selection seed.
pub const DEFAULT_DRILL_SEED: u64 = 42;

/// Filesystem timestamp granularity tolerance for drill metadata checks
/// (FAT/NTFS and some network filesystems round mtimes by up to 2 s).
const MTIME_TOLERANCE_NS: u64 = 2_000_000_000;
/// Process-wide scratch directory sequence for unique drill paths.
static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

/// Knobs for one restore drill.
#[derive(Clone, Debug)]
pub struct DrillOptions {
    /// Snapshot sequence number (`None` = latest).
    pub seq: Option<u64>,
    /// Deterministic selection seed.
    pub seed: u64,
    /// Number of regular files to sample (clamped to the universe).
    pub sample_count: usize,
    /// Parent directory for the isolated scratch restore (default: the
    /// system temp directory). Must be outside the vault.
    pub scratch_parent: Option<PathBuf>,
    /// Keep the scratch directory after the drill (default: remove it).
    pub keep_scratch: bool,
    /// Optional RPO target in milliseconds: the drill reports
    /// `rpo_compliant = false` when the tested snapshot's age exceeds it.
    pub rpo_target_ms: Option<u64>,
    /// Optional RTO target in milliseconds: the drill reports `rto_ok =
    /// false` when the measured restore+verify wall time exceeds it.
    pub rto_target_ms: Option<u64>,
}

impl Default for DrillOptions {
    fn default() -> Self {
        Self {
            seq: None,
            seed: DEFAULT_DRILL_SEED,
            sample_count: DEFAULT_DRILL_SAMPLE,
            scratch_parent: None,
            keep_scratch: false,
            rpo_target_ms: None,
            rto_target_ms: None,
        }
    }
}

/// Result for one sampled file.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillFileReport {
    pub path: String,
    pub size: u64,
    pub passed: bool,
    pub restored: bool,
    pub content_verified: bool,
    pub metadata_verified: bool,
    /// BLAKE3 of the materialized file (`None` when not restored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    /// BLAKE3 of the manifest-derived expected content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_blake3: Option<String>,
    /// Distinct drops referenced by the file.
    pub drops: usize,
    /// Drops whose plaintext BLAKE3 matched their drop id.
    pub drops_verified: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Serializable pass/fail report for one drill (RPO/RTO evidence).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillReport {
    pub snapshot: u64,
    pub snapshot_root: String,
    pub snapshot_created_ms: u64,
    pub started_ms: u64,
    pub finished_ms: u64,
    /// Measured restore+verify wall time in milliseconds (RTO).
    pub duration_ms: u64,
    pub rto_ms: u64,
    /// Age of the tested snapshot at drill start, in milliseconds (RPO).
    pub rpo_age_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpo_target_ms: Option<u64>,
    pub rpo_compliant: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rto_target_ms: Option<u64>,
    pub rto_ok: bool,
    pub seed: u64,
    pub requested_sample: usize,
    /// Regular files in the snapshot universe.
    pub files_total: usize,
    pub files_selected: usize,
    pub files_passed: usize,
    pub files_failed: usize,
    pub bytes_restored: u64,
    pub bytes_verified: u64,
    pub drops_total: usize,
    pub drops_verified: usize,
    /// EROFS export self-verification (#274): the snapshot tree written
    /// to an EROFS image, checked with the engine's `verify_erofs`, and
    /// SHA-256 checksummed.
    #[serde(default)]
    pub erofs_verification: ErofsVerificationReport,
    /// `true` when the EROFS export self-verification passed (#274);
    /// detail in `erofs_verification`.
    #[serde(default)]
    pub erofs_verified: bool,
    pub passed: bool,
    pub files: Vec<DrillFileReport>,
    /// Whether the isolated scratch directory was removed.
    pub scratch_cleaned: bool,
    /// Scratch path retained for inspection (`keep_scratch` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_path: Option<String>,
    /// Top-level error (for example, an empty snapshot or a cleanup
    /// failure), independent of per-file failures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Deterministically sample `count` regular files from a snapshot path
/// map: candidates are sorted by path and chosen with the engine's
/// seeded `sample_plan` (same seed → same file set).
#[must_use]
pub fn select_files(paths: &BTreeMap<PathBuf, PathEntry>, seed: u64, count: usize) -> Vec<PathBuf> {
    let candidates: Vec<&PathBuf> = paths
        .iter()
        .filter(|(_, entry)| query::is_regular_file(entry.mode))
        .map(|(path, _)| path)
        .collect();
    if candidates.is_empty() || count == 0 {
        return Vec::new();
    }
    verify::sample_plan(seed, candidates.len(), count)
        .into_iter()
        .filter_map(|index| candidates.get(index).map(|path| (*path).clone()))
        .collect()
}

/// Count regular files in a snapshot path map.
fn regular_file_count(paths: &BTreeMap<PathBuf, PathEntry>) -> usize {
    paths
        .values()
        .filter(|entry| query::is_regular_file(entry.mode))
        .count()
}

/// Run a restore drill against `vault`.
pub fn run_drill(vault: &mut Vault, opts: &DrillOptions) -> Result<DrillReport> {
    if vault.master_key().is_none() && vault.has_encryption_keys() {
        return Err(VaultError::Corrupt(
            "vault is encrypted: provide a recipient identity (--identity or $LIMNIUM_IDENTITY) to run a drill"
                .to_string(),
        ));
    }
    let started_ms = vault.clock_ms();
    let wall_start = Instant::now();
    let (seq, entry) = resolve_snapshot(vault, opts.seq)?;
    let manifest = vault.manifest_bytes(seq)?;
    let (blob, root_inode) = parse_manifest_at(&manifest, vault.dir())?;
    let paths = query::path_map(&blob, root_inode)?;
    let files_total = regular_file_count(&paths);
    let selected = select_files(&paths, opts.seed, opts.sample_count);
    let scratch = create_scratch(vault.dir(), opts.scratch_parent.as_deref(), started_ms)?;
    let guard = ScratchGuard::new(scratch);

    let mut top_error = empty_selection_error(selected.is_empty(), files_total);
    let (files, erofs_verification) = vault.with_slab_source(|source| {
        let erofs_verification = drill_erofs(&blob, root_inode, source);
        let files = if selected.is_empty() {
            Vec::new()
        } else {
            let restore_opts = RestoreOptions {
                overwrite: true,
                fidelity: FidelityMode::Off,
            };
            let dest = guard.path().to_path_buf();
            run_selected(&blob, &paths, &selected, source, &dest, &restore_opts)
        };
        Ok((files, erofs_verification))
    })?;
    if !erofs_verification.verified {
        append_error(
            &mut top_error,
            erofs_verification
                .error
                .clone()
                .unwrap_or_else(|| "EROFS export self-verification failed".to_string()),
        );
    }

    let duration_ms = u64::try_from(wall_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let finished_ms = vault.clock_ms();
    let rpo_age_ms = started_ms.saturating_sub(entry.created_ms);
    let rpo_compliant = opts.rpo_target_ms.is_none_or(|target| rpo_age_ms <= target);
    let rto_ok = opts
        .rto_target_ms
        .is_none_or(|target| duration_ms <= target);

    let (scratch_cleaned, scratch_path, cleanup_error) = finish_scratch(guard, opts.keep_scratch);
    if let Some(error) = cleanup_error {
        append_error(&mut top_error, error);
    }

    let totals = aggregate_files(&files);
    let passed = totals.files_failed == 0
        && !files.is_empty()
        && rpo_compliant
        && rto_ok
        && erofs_verification.verified
        && scratch_cleaned_or_kept(opts.keep_scratch, scratch_cleaned)
        && top_error.is_none();

    Ok(DrillReport {
        snapshot: seq,
        snapshot_root: entry.root,
        snapshot_created_ms: entry.created_ms,
        started_ms,
        finished_ms,
        duration_ms,
        rto_ms: duration_ms,
        rpo_age_ms,
        rpo_target_ms: opts.rpo_target_ms,
        rpo_compliant,
        rto_target_ms: opts.rto_target_ms,
        rto_ok,
        seed: opts.seed,
        requested_sample: opts.sample_count,
        files_total,
        files_selected: files.len(),
        files_passed: totals.files_passed,
        files_failed: totals.files_failed,
        bytes_restored: totals.bytes_restored,
        bytes_verified: totals.bytes_verified,
        drops_total: totals.drops_total,
        drops_verified: totals.drops_verified,
        erofs_verified: erofs_verification.verified,
        erofs_verification,
        passed,
        files,
        scratch_cleaned,
        scratch_path,
        error: top_error,
    })
}

/// Write the snapshot tree to an in-memory EROFS image, verify it with
/// the engine's `verify_erofs`, and SHA-256 checksum it (#274).
fn drill_erofs(
    blob: &limnifs_core::metadata::MetadataBlob,
    root_inode: u64,
    source: &crate::locator::LocatorSlabSource,
) -> ErofsVerificationReport {
    let mut image = Vec::new();
    if let Err(error) =
        limnifs_write::erofs::write_erofs(blob, root_inode, Some(source), &mut image)
    {
        return ErofsVerificationReport::failed(&image, format!("erofs writer: {error}"));
    }
    match verify_erofs_image(&image, blob, root_inode, source) {
        Ok(listing) => ErofsVerificationReport::verified(&listing, &image),
        Err(error) => ErofsVerificationReport::failed(&image, error.to_string()),
    }
}

fn resolve_snapshot(
    vault: &Vault,
    requested: Option<u64>,
) -> Result<(u64, crate::vault::SnapshotEntry)> {
    let seq = requested
        .or_else(|| vault.latest().map(|entry| entry.seq))
        .ok_or(VaultError::SnapshotNotFound(0))?;
    let entry = vault
        .snapshots()
        .iter()
        .find(|snapshot| snapshot.seq == seq)
        .cloned()
        .ok_or(VaultError::SnapshotNotFound(seq))?;
    Ok((seq, entry))
}

fn empty_selection_error(empty: bool, files_total: usize) -> Option<String> {
    if !empty {
        return None;
    }
    Some(if files_total == 0 {
        "snapshot contains no regular files".to_string()
    } else {
        "drill sample selected no files".to_string()
    })
}

fn finish_scratch(
    guard: ScratchGuard,
    keep_scratch: bool,
) -> (bool, Option<String>, Option<String>) {
    if keep_scratch {
        let kept = guard.keep();
        (false, Some(kept.to_string_lossy().to_string()), None)
    } else {
        match guard.cleanup() {
            Ok(()) => (true, None, None),
            Err(error) => (
                false,
                None,
                Some(format!("scratch cleanup failed: {error}")),
            ),
        }
    }
}

struct FileTotals {
    files_passed: usize,
    files_failed: usize,
    bytes_restored: u64,
    bytes_verified: u64,
    drops_total: usize,
    drops_verified: usize,
}

fn aggregate_files(files: &[DrillFileReport]) -> FileTotals {
    let files_passed = files.iter().filter(|file| file.passed).count();
    FileTotals {
        files_passed,
        files_failed: files.len() - files_passed,
        bytes_restored: files
            .iter()
            .filter(|file| file.restored)
            .map(|file| file.size)
            .sum(),
        bytes_verified: files
            .iter()
            .filter(|file| file.content_verified)
            .map(|file| file.size)
            .sum(),
        drops_total: files.iter().map(|file| file.drops).sum(),
        drops_verified: files.iter().map(|file| file.drops_verified).sum(),
    }
}

fn scratch_cleaned_or_kept(keep: bool, cleaned: bool) -> bool {
    if keep {
        true
    } else {
        cleaned
    }
}

fn append_error(slot: &mut Option<String>, message: String) {
    match slot {
        Some(existing) => {
            existing.push_str("; ");
            existing.push_str(&message);
        }
        None => *slot = Some(message),
    }
}

fn run_selected(
    blob: &limnifs_core::metadata::MetadataBlob,
    paths: &BTreeMap<PathBuf, PathEntry>,
    selected: &[PathBuf],
    source: &crate::locator::LocatorSlabSource,
    dest: &Path,
    restore_opts: &RestoreOptions,
) -> Vec<DrillFileReport> {
    let mut reports = Vec::with_capacity(selected.len());
    for path in selected {
        let Some(entry) = paths.get(path) else {
            continue;
        };
        reports.push(drill_one(blob, path, entry, source, dest, restore_opts));
    }
    reports
}

fn drill_one(
    blob: &limnifs_core::metadata::MetadataBlob,
    path: &Path,
    entry: &PathEntry,
    source: &crate::locator::LocatorSlabSource,
    dest: &Path,
    restore_opts: &RestoreOptions,
) -> DrillFileReport {
    let display = path.to_string_lossy().replace('\\', "/");
    let mut report = DrillFileReport {
        path: display.clone(),
        size: entry.size,
        passed: false,
        restored: false,
        content_verified: false,
        metadata_verified: false,
        blake3: None,
        expected_blake3: None,
        drops: 0,
        drops_verified: 0,
        errors: Vec::new(),
    };
    let Some(inode) = blob.inode_by_number(entry.inode_number) else {
        report.errors.push(format!(
            "inode {} missing from manifest",
            entry.inode_number
        ));
        return report;
    };
    let drops = query::file_drops(inode);
    report.drops = drops.len();

    // Restore just this file into the isolated scratch tree.
    let mut one = BTreeMap::new();
    one.insert(path.to_path_buf(), entry.clone());
    match restore::materialize(
        blob,
        &one,
        Path::new(""),
        source,
        dest,
        restore_opts,
        |_, _| {},
    ) {
        Ok(result) => {
            if result.files >= 1 {
                report.restored = true;
            } else {
                report.errors.push(if result.skipped.is_empty() {
                    "file was not materialized".to_string()
                } else {
                    format!("file was skipped: {}", result.skipped.join(", "))
                });
            }
        }
        Err(error) => report.errors.push(format!("restore: {error}")),
    }

    // Verify every referenced drop's plaintext BLAKE3 against its drop id.
    for drop in &drops {
        match verify::verify_drop(source, drop) {
            Ok(_) => report.drops_verified += 1,
            Err(error) => report
                .errors
                .push(format!("drop {}: {error}", drop.to_text())),
        }
    }

    if report.restored {
        let out_path = dest.join(path);
        match fs::read(&out_path) {
            Ok(actual) => {
                let actual_hash = hex(&limnifs_core::merkle::hash_section(&actual));
                report.blake3 = Some(actual_hash.clone());
                match expected_content(inode, source, &display) {
                    Ok(expected) => {
                        let expected_hash = hex(&limnifs_core::merkle::hash_section(&expected));
                        report.expected_blake3 = Some(expected_hash.clone());
                        if actual.len() as u64 == entry.size
                            && actual.len() == expected.len()
                            && actual_hash == expected_hash
                        {
                            report.content_verified = true;
                        } else {
                            report.errors.push(format!(
                                "content mismatch: restored {} bytes (blake3 {actual_hash}), manifest expects {} bytes (blake3 {expected_hash})",
                                actual.len(),
                                entry.size
                            ));
                        }
                    }
                    Err(error) => report
                        .errors
                        .push(format!("manifest content unreadable: {error}")),
                }
                match verify_metadata(&out_path, inode, entry) {
                    Ok(()) => report.metadata_verified = true,
                    Err(error) => report.errors.push(error),
                }
            }
            Err(error) => report
                .errors
                .push(format!("restored file unreadable: {error}")),
        }
    }

    report.passed = report.restored
        && report.content_verified
        && report.metadata_verified
        && report.drops_verified == report.drops
        && report.errors.is_empty();
    report
}

fn expected_content(
    inode: &Inode,
    source: &crate::locator::LocatorSlabSource,
    path: &str,
) -> Result<Vec<u8>> {
    match &inode.content_handle {
        ContentHandle::InlineData(bytes) => Ok(bytes.clone()),
        ContentHandle::SliceMap(_) => {
            let mut out = Vec::new();
            restore::write_inode_bytes(inode, source, &mut out, path)?;
            Ok(out)
        }
        _ => Err(VaultError::Corrupt(format!(
            "inode is not a regular file: {path}"
        ))),
    }
}

fn verify_metadata(
    path: &Path,
    inode: &Inode,
    entry: &PathEntry,
) -> std::result::Result<(), String> {
    let meta = fs::metadata(path).map_err(|error| format!("metadata: {error}"))?;
    let mut errors = Vec::new();
    if meta.len() != entry.size {
        errors.push(format!(
            "size mismatch: restored {} bytes, manifest {} bytes",
            meta.len(),
            entry.size
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let actual = meta.permissions().mode() & 0o7777;
        let expected = inode.mode & 0o7777;
        if actual != expected {
            errors.push(format!(
                "mode mismatch: restored {actual:#o}, manifest {expected:#o}"
            ));
        }
    }
    if inode.mtime_ns != 0 {
        if let Ok(modified) = meta.modified() {
            if let Ok(duration) = modified.duration_since(std::time::UNIX_EPOCH) {
                let actual_ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
                let diff = actual_ns.abs_diff(inode.mtime_ns);
                if diff > MTIME_TOLERANCE_NS {
                    errors.push(format!(
                        "mtime mismatch: restored {actual_ns} ns, manifest {} ns (diff {diff} ns)",
                        inode.mtime_ns
                    ));
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

pub(crate) struct ScratchGuard {
    path: PathBuf,
    armed: bool,
}

impl ScratchGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn cleanup(mut self) -> std::io::Result<()> {
        self.armed = false;
        fs::remove_dir_all(&self.path)
    }

    pub(crate) fn keep(mut self) -> PathBuf {
        self.armed = false;
        self.path.clone()
    }
}

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Create an isolated, owner-only scratch directory outside the vault.
pub(crate) fn create_scratch(
    vault_dir: &Path,
    parent: Option<&Path>,
    started_ms: u64,
) -> Result<PathBuf> {
    let parent = parent.map_or_else(std::env::temp_dir, Path::to_path_buf);
    let vault_canon = fs::canonicalize(vault_dir)?;
    if canonical_nearest(&parent)?.starts_with(&vault_canon) {
        return Err(VaultError::Corrupt(
            "drill scratch directory must be outside the vault".to_string(),
        ));
    }
    fs::create_dir_all(&parent)?;
    let parent_canon = fs::canonicalize(&parent)?;
    for _ in 0..1_000 {
        let n = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent_canon.join(format!(
            "limnium-drill-{}-{started_ms}-{n}",
            std::process::id()
        ));
        match create_private_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(VaultError::Corrupt(
        "could not create a unique drill scratch directory".to_string(),
    ))
}

/// Canonicalize `path` or its nearest existing ancestor, appending the
/// non-existent tail so a not-yet-created directory under the vault is
/// still detected.
fn canonical_nearest(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut tail = Vec::new();
    let mut cursor = absolute.as_path();
    loop {
        if let Ok(mut canonical) = fs::canonicalize(cursor) {
            for component in tail.iter().rev() {
                canonical.push(component);
            }
            return Ok(canonical);
        }
        let Some(name) = cursor.file_name() else {
            return Ok(absolute);
        };
        tail.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return Ok(absolute);
        };
        cursor = parent;
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_files_is_deterministic_and_bounded() {
        let mut paths = BTreeMap::new();
        for index in 0..10u32 {
            paths.insert(
                PathBuf::from(format!("f{index}.bin")),
                PathEntry {
                    inode_number: u64::from(index) + 1,
                    mode: 0o100_644,
                    size: 10,
                    mtime_ns: 0,
                    ctime_ns: 0,
                },
            );
        }
        paths.insert(
            PathBuf::from("dir"),
            PathEntry {
                inode_number: 99,
                mode: 0o040_755,
                size: 0,
                mtime_ns: 0,
                ctime_ns: 0,
            },
        );
        let a = select_files(&paths, 7, 4);
        let b = select_files(&paths, 7, 4);
        assert_eq!(a, b, "same seed must select the same files");
        assert_eq!(a.len(), 4);
        assert!(a
            .iter()
            .all(|path| path.to_string_lossy().ends_with(".bin")));
        let c = select_files(&paths, 8, 4);
        assert_ne!(a, c, "a different seed selects a different sample");
        assert_eq!(
            select_files(&paths, 7, 100).len(),
            10,
            "clamped to universe"
        );
        assert!(select_files(&paths, 7, 0).is_empty(), "expected empty");
    }

    #[test]
    fn create_scratch_refuses_vault_containment_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-drill-unit-{}-{}",
            std::process::id(),
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let vault_dir = dir.join("vault");
        fs::create_dir_all(&vault_dir).expect("vault dir");
        assert!(
            create_scratch(&vault_dir, Some(&vault_dir.join("scratch")), 1).is_err(),
            "a scratch directory inside the vault must be refused"
        );
        let parent = dir.join("scratch");
        let scratch = create_scratch(&vault_dir, Some(&parent), 1).expect("scratch");
        assert!(scratch.is_dir());
        let guard = ScratchGuard::new(scratch.clone());
        guard.cleanup().expect("cleanup");
        assert!(!scratch.exists(), "cleanup removes the scratch tree");
        let _ = fs::remove_dir_all(&dir);
    }
}
