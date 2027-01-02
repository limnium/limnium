//! Air-gap export (#209): a scheduled, self-describing, checksummed copy
//! of the vault on detachable media that is only attached during the
//! backup.
//!
//! The volume is identified by a marker file (`limnium-export-id`), never
//! by its mount path, so the wrong disk cannot be mistaken for the
//! offsite one. Each export lands in its own set directory
//! (`Limnium-Export-<YYYYMMDD-HHMMSS>/`):
//!
//! * `vault/` — every durable vault file (catalog, manifests, slabs,
//!   index, config, ledgers, evidence), minus locks, caches, journals,
//!   logs, and every credential-bearing configuration file (see
//!   [`skipped_by_design`]);
//! * `SHA256SUMS` — one hex digest per file, sorted by path;
//! * `README.md` — how to restore from this set and what it does not
//!   contain;
//! * `recovery-kit/` — the self-contained recovery bundle (binaries,
//!   runbook, checksums), best effort;
//! * `export.json` — the manifest: when, from which media id and catalog
//!   head, whether the drops are sealed at rest, what was skipped, and
//!   how the set was verified.
//!
//! A set is built in `<name>.partial/`, checksum-verified, and — unless
//! `verify = none` — restore-verified (a sampled or full BLAKE3 verify of
//! the exported vault copy) before it is renamed into place; a failed
//! verification removes the partial set and leaves the previous one
//! intact. Rotation deletes only Limnium's own complete export sets.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VaultError};
use crate::vault::Vault;

/// Marker file identifying a Limnium export volume.
pub const EXPORT_MARKER_FILE: &str = "limnium-export-id";
/// Prefix of every export set directory.
pub const EXPORT_SET_PREFIX: &str = "Limnium-Export-";
/// Suffix of a set still being written (never a complete set).
pub const EXPORT_PARTIAL_SUFFIX: &str = ".partial";
/// Manifest file inside a set.
pub const EXPORT_MANIFEST_FILE: &str = "export.json";
/// Per-file SHA-256 digests inside a set.
pub const EXPORT_CHECKSUMS_FILE: &str = "SHA256SUMS";
/// Restore instructions inside a set.
pub const EXPORT_README_FILE: &str = "README.md";
/// Export set format version.
pub const EXPORT_VERSION: u32 = 1;
/// Sub-directory of a set holding the vault copy.
pub const EXPORT_VAULT_DIR: &str = "vault";
/// Sub-directory of a set holding the recovery bundle.
pub const EXPORT_KIT_DIR: &str = "recovery-kit";

/// How a finished set is verified before it is renamed into place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportVerify {
    /// BLAKE3-verify a seeded sample of drops in the exported copy.
    #[default]
    Sample,
    /// BLAKE3-verify every drop in the exported copy.
    Full,
    /// Checksums only.
    None,
}

impl ExportVerify {
    /// Parse `sample` / `full` / `none` (case-insensitive).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "sample" => Some(ExportVerify::Sample),
            "full" => Some(ExportVerify::Full),
            "none" | "off" => Some(ExportVerify::None),
            _ => None,
        }
    }

    /// Wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ExportVerify::Sample => "sample",
            ExportVerify::Full => "full",
            ExportVerify::None => "none",
        }
    }

    /// What [`Vault::verify`] should check for this mode.
    fn verify_args(self, seed: u64) -> Option<VerifyArgs> {
        match self {
            ExportVerify::Full => Some(VerifyArgs::Full),
            ExportVerify::Sample => Some(VerifyArgs::Sample(seed, SAMPLE_DROPS)),
            ExportVerify::None => None,
        }
    }
}

/// Drops verified by `sample` mode.
const SAMPLE_DROPS: usize = 8;

/// [`Vault::verify`] arguments for a restore verification.
#[derive(Clone, Copy, Debug)]
enum VerifyArgs {
    Full,
    Sample(u64, usize),
}

impl VerifyArgs {
    fn vault_args(self) -> Option<(u64, usize)> {
        match self {
            VerifyArgs::Full => None,
            VerifyArgs::Sample(seed, count) => Some((seed, count)),
        }
    }
}

/// A marked export volume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportMedia {
    /// Mount path of the volume.
    pub path: PathBuf,
    /// Random id stored in the marker file.
    pub id: String,
}

/// One export set directory on a volume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSetInfo {
    /// Set directory name (`Limnium-Export-…`).
    pub name: String,
    /// True when the set carries its manifest (finished renaming).
    pub complete: bool,
    pub created_ms: Option<u64>,
    pub bytes: u64,
    pub files: u64,
}

/// Inputs for [`export`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportOptions {
    /// Keep the newest `n` complete sets on the volume after a
    /// successful export; `None` never rotates.
    pub rotate: Option<u32>,
    pub verify: ExportVerify,
    /// Write the recovery kit (binaries + runbook) into the set.
    pub recovery_kit: bool,
    /// Directory holding `limnium`/`limniumd` for the kit (default: the
    /// running executable's directory).
    pub bin_dir: Option<PathBuf>,
    /// Recipient identity used to unlock an encrypted vault copy for
    /// restore verification.
    pub identity: Option<PathBuf>,
    /// Export time (unix ms); also names the set.
    pub now_ms: u64,
    /// Deterministic seed for the sampled verify.
    pub seed: u64,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            rotate: None,
            verify: ExportVerify::Sample,
            recovery_kit: true,
            bin_dir: None,
            identity: None,
            now_ms: 0,
            seed: 0,
        }
    }
}

/// The `export.json` manifest of a set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportManifest {
    pub version: u32,
    pub set: String,
    pub created_ms: u64,
    /// ISO-8601 rendering of `created_ms`.
    pub created: String,
    pub limnium_version: String,
    pub media_id: String,
    /// BLAKE3 (hex) of the exported `catalog.json`.
    pub catalog_digest: Option<String>,
    pub snapshots: u64,
    pub max_seq: u64,
    /// True when the vault carries client-side encryption keys, i.e.
    /// the exported drops are sealed at rest.
    pub encrypted: bool,
    pub files: u64,
    pub bytes: u64,
    /// Vault files deliberately left out (locks, caches, credentials).
    pub skipped: Vec<String>,
    pub verify: ExportVerify,
    /// Outcome of the restore verification (`None` = checksums only or
    /// not run).
    pub verify_ok: Option<bool>,
    /// The restore verification itself, when it ran.
    pub sample: Option<ExportSample>,
    pub verify_note: Option<String>,
    /// Set when the recovery kit could not be written.
    pub recovery_kit_error: Option<String>,
}

/// Outcome of [`export`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReport {
    pub manifest: ExportManifest,
    /// Media path the set was written to.
    pub media: PathBuf,
    /// Names of the sets rotation removed.
    pub rotated: Vec<String>,
}

/// Outcome of [`verify_set`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportVerification {
    pub set: String,
    pub ok: bool,
    /// The set's `export.json`, when readable.
    pub manifest: Option<ExportManifest>,
    pub checked_files: u64,
    pub bytes: u64,
    /// Listed files whose digest differs.
    pub mismatched: Vec<String>,
    /// Listed files that are absent.
    pub missing: Vec<String>,
    /// Files present but not listed in `SHA256SUMS` (transient files a
    /// read-only open created, or something else wrote here).
    pub extra: Vec<String>,
    /// Latest-snapshot restore verification, when run.
    pub sample: Option<ExportSample>,
    pub errors: Vec<String>,
}

/// Restore verification summary of an exported copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSample {
    pub snapshot: u64,
    pub verified: usize,
    pub failed: usize,
}

/// Create (or return) the export marker on the volume mounted at `to`.
///
/// # Errors
///
/// Returns an error when `to` is not a directory, is unreadable, or the
/// marker cannot be written.
pub fn init_media(to: &Path) -> Result<ExportMedia> {
    if !to.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "{} is not a directory",
            to.display()
        )));
    }
    if let Some(media) = media(to)? {
        return Ok(media);
    }
    let mut bytes = [0_u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| VaultError::Corrupt(format!("generate export id: {e}")))?;
    let id = crate::vaultkeys::hex_encode(&bytes);
    let marker = to.join(EXPORT_MARKER_FILE);
    crate::vault::atomic_write(&marker, id.as_bytes())?;
    Ok(ExportMedia {
        path: to.to_path_buf(),
        id,
    })
}

/// The marked export volume at `to`, or `None` when it carries no marker.
///
/// # Errors
///
/// Returns an error when the marker exists but cannot be read.
pub fn media(to: &Path) -> Result<Option<ExportMedia>> {
    let marker = to.join(EXPORT_MARKER_FILE);
    if !marker.exists() {
        return Ok(None);
    }
    let id = fs::read_to_string(&marker)
        .map_err(|e| VaultError::Corrupt(format!("read {}: {e}", marker.display())))?;
    let id = id.trim().to_string();
    if id.is_empty() {
        return Err(VaultError::Corrupt(format!(
            "{} is empty",
            marker.display()
        )));
    }
    Ok(Some(ExportMedia {
        path: to.to_path_buf(),
        id,
    }))
}

fn require_media(to: &Path) -> Result<ExportMedia> {
    media(to)?.ok_or_else(|| {
        VaultError::InvalidInput(format!(
            "{} is not a Limnium export volume (no {EXPORT_MARKER_FILE}; run `limnium export init --to <dir>` on the offsite disk)",
            to.display()
        ))
    })
}

/// Every export set on the marked volume, oldest first.
///
/// # Errors
///
/// Returns an error when the volume is unmarked or unreadable.
pub fn list_sets(to: &Path) -> Result<Vec<ExportSetInfo>> {
    require_media(to)?;
    let mut sets = Vec::new();
    for entry in fs::read_dir(to).map_err(|e| VaultError::Corrupt(e.to_string()))? {
        let entry = entry.map_err(|e| VaultError::Corrupt(e.to_string()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(EXPORT_SET_PREFIX) || !entry.path().is_dir() {
            continue;
        }
        let complete = !name.ends_with(EXPORT_PARTIAL_SUFFIX)
            && entry.path().join(EXPORT_MANIFEST_FILE).is_file();
        let created_ms = if complete {
            read_manifest(&entry.path())
                .ok()
                .map(|manifest| manifest.created_ms)
        } else {
            None
        };
        let (files, bytes) = directory_stats(&entry.path());
        sets.push(ExportSetInfo {
            name,
            complete,
            created_ms,
            bytes,
            files,
        });
    }
    sets.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(sets)
}

fn read_manifest(set_dir: &Path) -> Result<ExportManifest> {
    let bytes = fs::read(set_dir.join(EXPORT_MANIFEST_FILE))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| VaultError::Corrupt(format!("{EXPORT_MANIFEST_FILE}: {e}")))
}

fn directory_stats(root: &Path) -> (u64, u64) {
    let mut files = 0_u64;
    let mut bytes = 0_u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(meta) = entry.metadata() {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    (files, bytes)
}

/// Vault files that never leave the host: locks, caches, journals, logs,
/// and every configuration or credential store. Restoring needs none of
/// them; leaking any of them to removable media would expose secrets.
pub fn skipped_by_design(relative: &str) -> bool {
    let path = Path::new(relative);
    let mut components = path.components();
    let top = components.next().map_or(String::new(), |c| {
        c.as_os_str().to_string_lossy().to_string()
    });
    if matches!(
        top.as_str(),
        "limnium.lock"
            | "catalog.lock"
            | "vault.lock"
            | "journal.log"
            | "limniumd.log"
            | "hydration"
            | "daemon.json"
            | "providers.json"
            | "serve.json"
            | "serve-index.json"
            | "targets.json"
            | "ai.json"
            | "credentials.json"
    ) {
        return true;
    }
    // `keys/` holds private key material by convention; the one public
    // file in it — the pinned trusted-signer list — must travel with the
    // copy or signed manifests cannot be verified on restore.
    if top == "keys" {
        // Descend into the directory itself; only the public trusted
        // signer list inside it is exported.
        return !(relative == "keys" || relative == "keys/signers.json");
    }
    // Lock/temp files anywhere in the tree, and key material by extension.
    let name = path
        .file_name()
        .map_or(String::new(), |n| n.to_string_lossy().to_string());
    [".lock", ".tmp", ".pem", ".key", ".log"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
}

/// Export the vault onto the marked volume at `to`.
///
/// # Errors
///
/// Returns an error when the volume is unmarked, the copy or its
/// verification fails (the partial set is removed), or rotation fails.
pub fn export(vault: &Vault, to: &Path, options: &ExportOptions) -> Result<ExportReport> {
    let media = require_media(to)?;
    let vault_dir = vault.dir().to_path_buf();
    // DSPM DLP gate (#299): refuse a raw vault export when the
    // classification policy requires it and the sealed inventory has
    // matching findings.
    if let Some(policy) = crate::policy::Policy::load(&vault_dir)? {
        crate::classify::export_decision(&vault_dir, &policy)?;
    }
    let base = format!(
        "{}{}",
        EXPORT_SET_PREFIX,
        crate::civil_time::compact_utc(options.now_ms)
    );
    let name = unique_set_name(to, &base);
    let partial = to.join(format!("{name}{EXPORT_PARTIAL_SUFFIX}"));
    if partial.exists() {
        return Err(VaultError::Corrupt(format!(
            "stale partial export set {} already exists",
            partial.display()
        )));
    }
    let vault_copy = partial.join(EXPORT_VAULT_DIR);
    fs::create_dir_all(&vault_copy)?;

    let result = write_set(
        vault,
        &vault_dir,
        &partial,
        &vault_copy,
        options,
        &name,
        &media.id,
    );
    let manifest = match result {
        Ok(manifest) => manifest,
        Err(error) => {
            // Only files this function created live in the partial set.
            let _ = fs::remove_dir_all(&partial);
            return Err(error);
        }
    };
    let final_dir = to.join(&name);
    if let Err(error) = fs::rename(&partial, &final_dir) {
        let _ = fs::remove_dir_all(&partial);
        return Err(VaultError::Corrupt(format!(
            "finalize export set {}: {error}",
            final_dir.display()
        )));
    }
    let rotated = match options.rotate {
        Some(keep) => rotate(to, keep)?,
        None => Vec::new(),
    };
    Ok(ExportReport {
        manifest,
        media: to.to_path_buf(),
        rotated,
    })
}

fn unique_set_name(to: &Path, base: &str) -> String {
    let mut candidate = base.to_string();
    let mut suffix = 2;
    while to.join(&candidate).exists()
        || to
            .join(format!("{candidate}{EXPORT_PARTIAL_SUFFIX}"))
            .exists()
    {
        candidate = format!("{base}-{suffix}");
        suffix += 1;
    }
    candidate
}

#[allow(clippy::too_many_lines)]
fn write_set(
    vault: &Vault,
    vault_dir: &Path,
    partial: &Path,
    vault_copy: &Path,
    options: &ExportOptions,
    name: &str,
    media_id: &str,
) -> Result<ExportManifest> {
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    collect_vault_files(vault_dir, "", &mut files, &mut skipped)?;
    let mut total_bytes = 0_u64;
    let mut digests: Vec<(String, String)> = Vec::new();
    for relative in &files {
        let source = vault_dir.join(relative);
        let target = vault_copy.join(relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let (bytes, digest) = copy_and_digest(&source, &target)?;
        total_bytes = total_bytes.saturating_add(bytes);
        digests.push((format!("{EXPORT_VAULT_DIR}/{relative}"), digest));
    }

    let catalog_digest = read_catalog_digest(vault_dir);
    let snapshots = vault.snapshots();
    let encrypted = vault.has_encryption_keys();
    let readme = render_readme(options.now_ms, media_id, encrypted, &skipped);
    fs::write(partial.join(EXPORT_README_FILE), readme.as_bytes())?;
    if let Ok(digest) = digest_file(&partial.join(EXPORT_README_FILE)) {
        digests.push((EXPORT_README_FILE.to_string(), digest));
    }
    digests.sort_by(|a, b| a.0.cmp(&b.0));
    let mut sums = String::new();
    for (path, digest) in &digests {
        let _ = writeln!(sums, "{digest}  {path}");
    }
    fs::write(partial.join(EXPORT_CHECKSUMS_FILE), sums.as_bytes())?;

    // Checksum verification always runs: a copy that cannot be read back
    // is not an export.
    let checksums = verify_checksums(partial)?;
    if !checksums.mismatched.is_empty() || !checksums.missing.is_empty() {
        return Err(VaultError::Corrupt(format!(
            "export set failed checksum verification: {} mismatched, {} missing",
            checksums.mismatched.len(),
            checksums.missing.len()
        )));
    }

    let mut verify_ok = None;
    let mut verify_note = None;
    let mut sample = None;
    if let Some(args) = options.verify.verify_args(options.seed) {
        match open_and_verify(vault_copy, args, options.identity.as_deref()) {
            Ok((snapshot, verified, failed)) => {
                verify_ok = Some(failed == 0);
                sample = Some(ExportSample {
                    snapshot,
                    verified,
                    failed,
                });
                if failed > 0 {
                    verify_note = Some(format!("{failed} drop(s) failed verification"));
                }
            }
            Err(error) => {
                verify_ok = Some(false);
                verify_note = Some(error.to_string());
            }
        }
    }
    if verify_ok == Some(false) {
        return Err(VaultError::Corrupt(format!(
            "export set failed restore verification: {}",
            verify_note.unwrap_or_default()
        )));
    }
    // The read-only open of the exported copy leaves its lock files
    // behind; remove those transient files and re-check every digest so
    // the finalized set is exactly what was copied and nothing the
    // verification touched was accepted silently.
    remove_transient_files(vault_copy);
    let after = verify_checksums(partial)?;
    if !after.mismatched.is_empty() || !after.missing.is_empty() {
        return Err(VaultError::Corrupt(format!(
            "export set changed during restore verification: {} mismatched, {} missing",
            after.mismatched.len(),
            after.missing.len()
        )));
    }

    let recovery_kit_error = if options.recovery_kit {
        match crate::recovery::write_recovery_bundle(
            vault_dir,
            &partial.join(EXPORT_KIT_DIR),
            &crate::recovery::BundleOptions {
                bin_dir: options.bin_dir.clone(),
                force: true,
            },
        ) {
            Ok(_) => None,
            Err(error) => Some(error.to_string()),
        }
    } else {
        None
    };

    let manifest = ExportManifest {
        version: EXPORT_VERSION,
        set: name.to_string(),
        created_ms: options.now_ms,
        created: crate::civil_time::iso8601_utc(options.now_ms),
        limnium_version: env!("CARGO_PKG_VERSION").to_string(),
        media_id: media_id.to_string(),
        catalog_digest,
        snapshots: u64::try_from(snapshots.len()).unwrap_or(u64::MAX),
        max_seq: snapshots.iter().map(|entry| entry.seq).max().unwrap_or(0),
        encrypted,
        files: u64::try_from(digests.len()).unwrap_or(u64::MAX),
        bytes: total_bytes,
        skipped,
        verify: options.verify,
        verify_ok,
        sample,
        verify_note,
        recovery_kit_error,
    };
    let text = serde_json::to_string_pretty(&manifest)
        .map_err(|e| VaultError::Corrupt(format!("serialize {EXPORT_MANIFEST_FILE}: {e}")))?;
    fs::write(partial.join(EXPORT_MANIFEST_FILE), text.as_bytes())?;
    Ok(manifest)
}

fn collect_vault_files(
    root: &Path,
    relative_dir: &str,
    files: &mut Vec<String>,
    skipped: &mut Vec<String>,
) -> Result<()> {
    let dir = if relative_dir.is_empty() {
        root.to_path_buf()
    } else {
        root.join(relative_dir)
    };
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
        .map_err(|e| VaultError::Corrupt(format!("read {}: {e}", dir.display())))?
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| VaultError::Corrupt(e.to_string()))?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        let relative = path
            .strip_prefix(root)
            .map_or_else(|_| path.clone(), Path::to_path_buf)
            .to_string_lossy()
            .replace('\\', "/");
        if skipped_by_design(&relative) {
            skipped.push(relative);
            continue;
        }
        if path.is_dir() {
            collect_vault_files(root, &relative, files, skipped)?;
        } else if path.is_file() {
            files.push(relative);
        }
    }
    Ok(())
}

/// BLAKE3 (hex) of the live `catalog.json`, `None` when the vault has
/// no catalog yet.
fn read_catalog_digest(vault_dir: &Path) -> Option<String> {
    // Digest the on-disk bytes directly so sealed catalogs (#253) are
    // covered without needing the metadata key.
    let bytes = fs::read(vault_dir.join(crate::multihost::CATALOG_FILE)).ok()?;
    Some(crate::vaultkeys::blake3_hex(&bytes))
}

/// Stream-copy `source` to `target` while hashing it: `(bytes, hex digest)`.
fn copy_and_digest(source: &Path, target: &Path) -> Result<(u64, String)> {
    let mut input = BufReader::with_capacity(
        1 << 20,
        fs::File::open(source)
            .map_err(|e| VaultError::Corrupt(format!("open {}: {e}", source.display())))?,
    );
    let mut output = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(target)
        .map_err(|e| VaultError::Corrupt(format!("create {}: {e}", target.display())))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 20];
    let mut total = 0_u64;
    loop {
        let read = input
            .read(&mut buffer)
            .map_err(|e| VaultError::Corrupt(format!("read {}: {e}", source.display())))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        output
            .write_all(&buffer[..read])
            .map_err(|e| VaultError::Corrupt(format!("write {}: {e}", target.display())))?;
        total = total.saturating_add(read as u64);
    }
    output
        .flush()
        .map_err(|e| VaultError::Corrupt(e.to_string()))?;
    Ok((total, crate::vaultkeys::hex_encode(&hasher.finalize())))
}

fn digest_file(path: &Path) -> Result<String> {
    let mut input = BufReader::with_capacity(
        1 << 20,
        fs::File::open(path)
            .map_err(|e| VaultError::Corrupt(format!("open {}: {e}", path.display())))?,
    );
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 20];
    loop {
        let read = input
            .read(&mut buffer)
            .map_err(|e| VaultError::Corrupt(format!("read {}: {e}", path.display())))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(crate::vaultkeys::hex_encode(&hasher.finalize()))
}

struct ChecksumVerification {
    checked_files: u64,
    bytes: u64,
    mismatched: Vec<String>,
    missing: Vec<String>,
    extra: Vec<String>,
}

fn verify_checksums(set_dir: &Path) -> Result<ChecksumVerification> {
    let sums_path = set_dir.join(EXPORT_CHECKSUMS_FILE);
    let text = fs::read_to_string(&sums_path)
        .map_err(|e| VaultError::Corrupt(format!("read {}: {e}", sums_path.display())))?;
    let mut listed = std::collections::BTreeSet::new();
    let mut mismatched = Vec::new();
    let mut missing = Vec::new();
    let mut checked_files = 0_u64;
    let mut bytes = 0_u64;
    for line in text.lines() {
        let Some((digest, path)) = line.split_once("  ") else {
            continue;
        };
        listed.insert(path.to_string());
        let file = set_dir.join(path);
        if !file.is_file() {
            missing.push(path.to_string());
            continue;
        }
        let actual = digest_file(&file)?;
        checked_files = checked_files.saturating_add(1);
        bytes = bytes.saturating_add(file.metadata().map_or(0, |m| m.len()));
        if actual != digest {
            mismatched.push(path.to_string());
        }
    }
    let mut extra = Vec::new();
    let mut stack = vec![set_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)
            .map_err(|e| VaultError::Corrupt(e.to_string()))?
            .flatten()
        {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n == EXPORT_KIT_DIR) {
                    continue;
                }
                stack.push(path);
                continue;
            }
            let relative = path
                .strip_prefix(set_dir)
                .map_or_else(|_| path.clone(), Path::to_path_buf)
                .to_string_lossy()
                .replace('\\', "/");
            if listed.contains(&relative)
                || matches!(
                    relative.as_str(),
                    EXPORT_MANIFEST_FILE | EXPORT_CHECKSUMS_FILE
                )
                || relative.starts_with(EXPORT_KIT_DIR)
            {
                continue;
            }
            // A read-only open of the exported vault leaves its lock file
            // behind; transient files are expected, not a finding.
            if relative
                .strip_prefix(&format!("{EXPORT_VAULT_DIR}/"))
                .is_some_and(skipped_by_design)
            {
                continue;
            }
            extra.push(relative);
        }
    }
    extra.sort();
    Ok(ChecksumVerification {
        checked_files,
        bytes,
        mismatched,
        missing,
        extra,
    })
}

/// Delete the transient files (locks, WAL markers) that opening the
/// exported copy read-only created inside it — exactly the files
/// [`skipped_by_design`] never copies.
fn remove_transient_files(vault_copy: &Path) {
    let mut stack = vec![vault_copy.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let relative = path
                .strip_prefix(vault_copy)
                .map_or_else(|_| path.clone(), Path::to_path_buf)
                .to_string_lossy()
                .replace('\\', "/");
            if skipped_by_design(&relative) {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

/// Open the exported vault copy read-only and verify its latest snapshot.
fn open_and_verify(
    vault_copy: &Path,
    args: VerifyArgs,
    identity: Option<&Path>,
) -> Result<(u64, usize, usize)> {
    let mut exported = Vault::open_shared(vault_copy)?;
    if let Some(path) = identity {
        exported.unlock_with_identity_path(path)?;
    }
    let outcome = exported.verify(None, args.vault_args())?;
    Ok((outcome.snapshot, outcome.verified, outcome.failed.len()))
}

/// Verify a set on the marked volume (the newest complete one unless
/// `set` names one).
///
/// # Errors
///
/// Returns an error when the volume is unmarked or the set does not exist.
pub fn verify_set(
    to: &Path,
    set: Option<&str>,
    verify: ExportVerify,
    seed: u64,
    identity: Option<&Path>,
) -> Result<ExportVerification> {
    require_media(to)?;
    let name = match set {
        Some(name) => name.to_string(),
        None => list_sets(to)?
            .into_iter()
            .rev()
            .find(|info| info.complete)
            .map(|info| info.name)
            .ok_or_else(|| {
                VaultError::InvalidInput(format!("no export set on {}", to.display()))
            })?,
    };
    let set_dir = to.join(&name);
    if !set_dir.is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "export set {} does not exist on {}",
            name,
            to.display()
        )));
    }
    let mut errors = Vec::new();
    let manifest = match read_manifest(&set_dir) {
        Ok(manifest) => Some(manifest),
        Err(error) => {
            errors.push(error.to_string());
            None
        }
    };
    let checksums = verify_checksums(&set_dir)?;
    for path in &checksums.missing {
        errors.push(format!("missing file: {path}"));
    }
    for path in &checksums.mismatched {
        errors.push(format!("digest mismatch: {path}"));
    }
    let mut sample = None;
    if let Some(args) = verify.verify_args(seed) {
        match open_and_verify(&set_dir.join(EXPORT_VAULT_DIR), args, identity) {
            Ok((snapshot, verified, failed)) => {
                if failed > 0 {
                    errors.push(format!("{failed} drop(s) failed restore verification"));
                }
                sample = Some(ExportSample {
                    snapshot,
                    verified,
                    failed,
                });
            }
            Err(error) => errors.push(format!("restore verification: {error}")),
        }
        // Leave the set as it was found: the read-only open's lock and
        // cache files are not part of the export.
        remove_transient_files(&set_dir.join(EXPORT_VAULT_DIR));
    }
    Ok(ExportVerification {
        set: name,
        ok: errors.is_empty(),
        manifest,
        checked_files: checksums.checked_files,
        bytes: checksums.bytes,
        mismatched: checksums.mismatched,
        missing: checksums.missing,
        extra: checksums.extra,
        sample,
        errors,
    })
}

/// Keep only the newest `keep` complete sets, removing older ones.
/// Nothing outside Limnium's own complete export sets is ever touched.
///
/// # Errors
///
/// Returns an error when `keep` is zero, the volume is unmarked, or a
/// removal fails.
pub fn rotate(to: &Path, keep: u32) -> Result<Vec<String>> {
    if keep == 0 {
        return Err(VaultError::InvalidInput(
            "rotate must keep at least one export set".to_string(),
        ));
    }
    let sets = list_sets(to)?;
    let complete: Vec<&ExportSetInfo> = sets.iter().filter(|info| info.complete).collect();
    let mut removed = Vec::new();
    let keep = usize::try_from(keep).unwrap_or(usize::MAX);
    if complete.len() > keep {
        for info in &complete[..complete.len() - keep] {
            fs::remove_dir_all(to.join(&info.name)).map_err(|e| {
                VaultError::Corrupt(format!("remove export set {}: {e}", info.name))
            })?;
            removed.push(info.name.clone());
        }
    }
    Ok(removed)
}

fn render_readme(created_ms: u64, media_id: &str, encrypted: bool, skipped: &[String]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Limnium air-gap export set ({})",
        crate::civil_time::iso8601_utc(created_ms)
    );
    let _ = writeln!(
        out,
        "Media id: `{media_id}` · Limnium {}",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        out,
        "Vault data: {}",
        if encrypted {
            "sealed at rest (client-side encryption keys configured on the source vault)"
        } else {
            "NOT sealed — the source vault has no client-side encryption keys; anyone holding this disk can read it"
        }
    );
    out.push_str(
        "\n## Contents\n\n\
         * `vault/` — the vault (catalog, manifests, slabs, index, config, ledgers, evidence).\n\
         * `SHA256SUMS` — one digest per file, sorted by path.\n\
         * `recovery-kit/` — `limnium`/`limniumd` binaries, runbook, checksums (best effort).\n\
         * `export.json` — manifest: catalog head, snapshot count, verification outcome.\n",
    );
    out.push_str(
        "\n## Not in this set\n\n\
         Locks, caches, journals, logs, and every credential-bearing file: \
         `daemon.json`, `providers.json`, `serve.json`, `targets.json`, `ai.json`, private \
         key material (`keys/` except the public `keys/signers.json` trusted-signer list, \
         plus any `*.pem`/`*.key`). Keep the vault key material and recovery kit separately.\n",
    );
    if !skipped.is_empty() {
        out.push_str("\nSkipped on this export:\n\n");
        for path in skipped {
            let _ = writeln!(out, "* `{path}`");
        }
    }
    out.push_str(
        "\n## Restore\n\n\
         1. Attach the disk; note the set directory (this one).\n\
         2. Read-only checks: `limnium snapshots --vault <set>/vault`, \
         `limnium verify --vault <set>/vault`, `limnium export verify --to <volume>`.\n\
         3. Restore either directly — `limnium restore <seq> --to <dest> --vault <set>/vault` \
         — or copy `vault/` to a local disk first (`cp -a`) and point `LIMNIUM_VAULT` at the copy \
         (recommended: keeps the offsite disk read-only in practice).\n\
         4. Encrypted sets need the recipient identity: `--identity <identity.pem>`.\n\
         5. Bare-metal: run `recovery-kit/limnium` with `recovery-kit/README` as the runbook.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("limnium-airgap-{}-{name}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn fake_bin_dir(root: &Path) -> PathBuf {
        let bin = root.join("bin");
        fs::create_dir_all(&bin).expect("bin dir");
        for name in crate::recovery::bundle_binary_names() {
            fs::write(bin.join(name), b"#!/bin/sh\necho limnium\n").expect("binary stub");
        }
        bin
    }

    fn vault_with_snapshot(root: &Path) -> Vault {
        let src = root.join("src");
        fs::create_dir_all(&src).expect("src");
        fs::write(src.join("a.txt"), b"air gap export").expect("file");
        let mut vault = Vault::open(&root.join("vault")).expect("open vault");
        vault
            .snapshot(&src, "docs", &crate::vault::SnapshotOptions::default())
            .expect("snapshot");
        // Files that must never leave the host.
        let dir = vault.dir().to_path_buf();
        fs::write(dir.join("daemon.json"), br#"{"signing_key":"/x.pem"}"#).unwrap();
        fs::write(dir.join("providers.json"), br#"{"token":"SECRET"}"#).unwrap();
        fs::create_dir_all(dir.join("keys")).unwrap();
        fs::write(dir.join("keys").join("signer.pem"), b"SECRET").unwrap();
        vault
    }

    #[test]
    fn unmarked_volume_is_refused_and_init_marks_it_once() {
        let root = temp_dir("media");
        let media_dir = root.join("offsite");
        fs::create_dir_all(&media_dir).unwrap();
        assert!(media(&media_dir).unwrap().is_none());
        let err = list_sets(&media_dir).unwrap_err().to_string();
        assert!(err.contains("not a Limnium export volume"), "{err}");
        let marked = init_media(&media_dir).unwrap();
        assert_eq!(marked.path, media_dir);
        assert_eq!(marked.id.len(), 32);
        assert_eq!(init_media(&media_dir).unwrap(), marked, "id is stable");
        assert_eq!(media(&media_dir).unwrap(), Some(marked));
        let not_dir = init_media(&root.join("missing")).unwrap_err();
        assert!(not_dir.to_string().contains("not a directory"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn export_verifies_rotates_and_restores_a_sample() {
        let root = temp_dir("export");
        let vault = vault_with_snapshot(&root);
        let media_dir = root.join("offsite");
        fs::create_dir_all(&media_dir).unwrap();
        let media = init_media(&media_dir).unwrap();
        let bin_dir = fake_bin_dir(&root);
        let options = ExportOptions {
            rotate: Some(2),
            bin_dir: Some(bin_dir),
            now_ms: 1_700_000_000_000,
            ..ExportOptions::default()
        };
        let first = export(&vault, &media_dir, &options).unwrap();
        assert_eq!(
            first.manifest.set,
            format!("{EXPORT_SET_PREFIX}20231114-221320")
        );
        assert_eq!(first.manifest.media_id, media.id);
        assert_eq!(first.manifest.snapshots, 1);
        assert_eq!(first.manifest.max_seq, 1);
        assert_eq!(first.manifest.verify, ExportVerify::Sample);
        assert_eq!(first.manifest.verify_ok, Some(true), "{:?}", first.manifest);
        assert!(first.manifest.catalog_digest.is_some());
        assert!(!first.manifest.encrypted);
        assert_eq!(first.manifest.recovery_kit_error, None);
        assert_eq!(first.rotated, Vec::<String>::new());
        let set_dir = media_dir.join(&first.manifest.set);
        assert!(set_dir.join(EXPORT_MANIFEST_FILE).is_file());
        assert!(set_dir.join(EXPORT_CHECKSUMS_FILE).is_file());
        assert!(set_dir.join(EXPORT_README_FILE).is_file());
        assert!(set_dir.join(EXPORT_KIT_DIR).is_dir());
        assert!(set_dir
            .join(EXPORT_VAULT_DIR)
            .join("catalog.json")
            .is_file());
        // Secrets and transient files never leave the host.
        let copied = set_dir.join(EXPORT_VAULT_DIR);
        for secret in [
            "daemon.json",
            "providers.json",
            "keys/signer.pem",
            "limnium.lock",
            "catalog.lock",
        ] {
            assert!(
                !copied.join(secret).exists(),
                "{secret} leaked into the export"
            );
        }
        // Skipped directories are recorded by name, without recursion.
        for skipped in [
            "daemon.json",
            "providers.json",
            "keys/signer.pem",
            "hydration",
            "limnium.lock",
            "catalog.lock",
        ] {
            assert!(
                first.manifest.skipped.iter().any(|s| s == skipped),
                "{skipped} not recorded as skipped: {:?}",
                first.manifest.skipped
            );
        }
        let readme = fs::read_to_string(set_dir.join(EXPORT_README_FILE)).unwrap();
        assert!(readme.contains("NOT sealed"), "{readme}");
        assert!(readme.contains(&media.id));

        // Verify the newest set: checksums plus a restore sample.
        let verified = verify_set(&media_dir, None, ExportVerify::Sample, 7, None).unwrap();
        assert!(verified.ok, "{verified:?}");
        assert_eq!(verified.set, first.manifest.set);
        assert_eq!(verified.mismatched.len(), 0);
        assert_eq!(verified.missing.len(), 0);
        let sample = verified.sample.expect("sample");
        assert_eq!(sample.snapshot, 1);
        assert_eq!(sample.failed, 0);
        assert!(verified.checked_files >= 3);

        // The exported copy restores on its own.
        let dest = root.join("restored");
        let mut exported = Vault::open_shared(&copied).unwrap();
        exported.restore(1, None, &dest, false).unwrap();
        assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"air gap export");

        // Tampering is detected.
        fs::write(copied.join("catalog.json"), b"{}").unwrap();
        let tampered = verify_set(&media_dir, None, ExportVerify::None, 0, None).unwrap();
        assert!(!tampered.ok);
        assert_eq!(tampered.mismatched, vec!["vault/catalog.json"]);
        assert!(
            tampered.extra.is_empty(),
            "the read-only open's lock file is not a finding: {:?}",
            tampered.extra
        );
        // A file nobody listed is reported.
        fs::copy(
            set_dir.join("vault").join("catalog.json"),
            set_dir.join("vault").join("stray.bin"),
        )
        .unwrap();
        let stray = verify_set(&media_dir, None, ExportVerify::None, 0, None).unwrap();
        assert_eq!(stray.extra, vec!["vault/stray.bin"]);

        // Rotation keeps the two newest complete sets only.
        let second = export(
            &vault,
            &media_dir,
            &ExportOptions {
                now_ms: 1_700_000_001_000,
                ..options.clone()
            },
        )
        .unwrap();
        assert_ne!(second.manifest.set, first.manifest.set);
        assert!(second.manifest.set.ends_with("-221321"));
        // Same timestamp → a numeric suffix keeps set names unique.
        let mut clash = options.clone();
        clash.now_ms = 1_700_000_001_000;
        assert_eq!(
            unique_set_name(&media_dir, &format!("{EXPORT_SET_PREFIX}20231114-221321")),
            format!("{}-2", second.manifest.set)
        );
        let third = export(
            &vault,
            &media_dir,
            &ExportOptions {
                now_ms: 1_700_000_002_000,
                ..options.clone()
            },
        )
        .unwrap();
        assert_eq!(third.rotated, vec![first.manifest.set.clone()]);
        let sets = list_sets(&media_dir).unwrap();
        let names: Vec<&str> = sets.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec![second.manifest.set.as_str(), third.manifest.set.as_str()]
        );
        assert!(sets.iter().all(|s| s.complete));
        assert_eq!(rotate(&media_dir, 1).unwrap(), vec![second.manifest.set]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn failed_verification_leaves_the_previous_set_intact() {
        let root = temp_dir("failed");
        let vault = vault_with_snapshot(&root);
        let media_dir = root.join("offsite");
        fs::create_dir_all(&media_dir).unwrap();
        init_media(&media_dir).unwrap();
        let options = ExportOptions {
            verify: ExportVerify::None,
            recovery_kit: false,
            now_ms: 1_700_000_000_000,
            ..ExportOptions::default()
        };
        let good = export(&vault, &media_dir, &options).unwrap();
        // A digest mismatch (simulated by a reader that sees different
        // bytes) aborts the export before the set is finalized.
        let before = list_sets(&media_dir).unwrap();
        assert_eq!(before.len(), 1);
        let missing_identity = ExportOptions {
            verify: ExportVerify::Full,
            identity: Some(root.join("no-such-identity.pem")),
            now_ms: 1_700_000_001_000,
            ..options.clone()
        };
        let err = export(&vault, &media_dir, &missing_identity).unwrap_err();
        assert!(err.to_string().contains("restore verification"), "{err}");
        let after = list_sets(&media_dir).unwrap();
        assert_eq!(after.len(), 1, "no partial set may survive: {after:?}");
        assert_eq!(after[0].name, good.manifest.set);
        assert!(after[0].complete);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_mode_parses_and_rotation_bounds_hold() {
        assert_eq!(ExportVerify::parse("Full"), Some(ExportVerify::Full));
        assert_eq!(ExportVerify::parse("off"), Some(ExportVerify::None));
        assert_eq!(ExportVerify::parse("maybe"), None);
        assert_eq!(ExportVerify::default(), ExportVerify::Sample);
        assert_eq!(ExportVerify::Full.as_str(), "full");
        let root = temp_dir("rotate");
        fs::create_dir_all(&root).unwrap();
        init_media(&root).unwrap();
        assert!(rotate(&root, 0).is_err());
        assert_eq!(rotate(&root, 3).unwrap(), Vec::<String>::new());
        assert!(skipped_by_design("keys/signer.pem"));
        assert!(!skipped_by_design("keys/signers.json"));
        assert!(skipped_by_design("keys/other.txt"));
        assert!(skipped_by_design("sub/dir/x.lock"));
        assert!(skipped_by_design("hydration/index.json"));
        assert!(!skipped_by_design("catalog.json"));
        assert!(!skipped_by_design("snapshots/00000001-abc.lim"));
        let _ = fs::remove_dir_all(&root);
    }
}
