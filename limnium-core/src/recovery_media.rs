//! Bootable recovery media writer: a deterministic plan → exact
//! plan-id confirmation → bounded write → read-back verification flow
//! for user-supplied OS installer images and an optional Limnium
//! recovery kit.
//!
//! The plan is read-only: it hashes the image, classifies the target
//! (a regular image file, or a Unix block device), checks capacity and
//! the optional kit directory's writability, and derives a
//! deterministic `plan_id` from the canonical inputs. Writing requires
//! the exact `plan_id`; the target is opened only after the
//! confirmation matches and the optional kit prerequisites have been
//! validated, so a refused plan or a missing kit binary never follows a
//! destructive write. Unix block devices are opened read+write with
//! `O_EXCL` (fails `EBUSY` when mounted or otherwise in use).
//!
//! All writes go through plain `std::fs` calls: regular-file targets
//! work on every platform; raw block-device targets are Unix-only
//! (Windows supports regular image files only).

use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VaultError};
use crate::recovery::{
    bundle_binary_names, plan_recovery, verify_recovery_bundle, write_recovery_bundle,
    BundleOptions, RecoveryBundleReport,
};

/// Deterministic subdirectory of the optional kit destination volume
/// that receives the generated recovery kit.
pub const RECOVERY_MEDIA_KIT_SUBDIR: &str = "limnium-recovery";

/// Stream buffer size for image write and verification passes.
const WRITE_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Stream buffer size for planning (image SHA-256) and verification.
const HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Deterministic recovery-media plan: what would be written where.
///
/// Field order is stable and the struct carries no timestamps, so
/// identical inputs produce byte-identical JSON and the same `plan_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryMediaPlan {
    /// SHA-256 hex over the canonical inputs (canonical target path,
    /// canonical image path, image byte length, image SHA-256, optional
    /// canonical kit directory). Required verbatim to write.
    pub plan_id: String,
    /// Canonical path of the OS installer image (source).
    pub image: String,
    /// Image length in bytes.
    pub image_bytes: u64,
    /// SHA-256 hex of the image bytes.
    pub image_sha256: String,
    /// Canonical path of the write target (regular file or Unix block
    /// device).
    pub target: String,
    /// `"file"` or `"block-device"` (Unix only).
    pub target_kind: String,
    /// Target capacity in bytes when known (existing regular file size
    /// or seek-to-end on an opened block device); absent when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_capacity_bytes: Option<u64>,
    /// Canonical directory that receives `limnium-recovery/` after the
    /// image write, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kit_to: Option<String>,
    /// Deterministic warnings (destructive-write notice, kit target,
    /// and so on).
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Options for [`recovery_media_write`].
#[derive(Clone, Debug)]
pub struct RecoveryMediaWriteOptions {
    /// Read the target back from offset 0 and compare its SHA-256 with
    /// the image (default on).
    pub verify: bool,
    /// Directory containing `limnium`/`limniumd` for the optional
    /// recovery kit (default: the current executable's directory).
    pub bin_dir: Option<PathBuf>,
    /// Vault directory the optional recovery kit is derived from
    /// (required when `kit_to` is set).
    pub vault_dir: Option<PathBuf>,
}

impl Default for RecoveryMediaWriteOptions {
    fn default() -> Self {
        Self {
            verify: true,
            bin_dir: None,
            vault_dir: None,
        }
    }
}

/// Result of [`recovery_media_write`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryMediaReport {
    /// The plan the write was confirmed against (recomputed at write
    /// time from the current image and target state).
    pub plan: RecoveryMediaPlan,
    /// Bytes of the image written to the target.
    pub bytes_written: u64,
    /// SHA-256 hex of the bytes written (computed while streaming).
    pub sha256: String,
    /// True when the read-back digest matched the image digest.
    pub verified: bool,
    /// SHA-256 hex read back from the target, when verification ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_sha256: Option<String>,
    /// Optional recovery kit report, when `kit_to` was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kit: Option<RecoveryBundleReport>,
    /// True when the image was written intact, verified (or verification
    /// was explicitly skipped), and the optional kit was written and
    /// verified.
    pub ok: bool,
    /// Plan warnings plus write/verify/kit notes (deterministic order).
    #[serde(default)]
    pub warnings: Vec<String>,
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn sha256_bytes(bytes: &[u8]) -> String {
    hex(Sha256::digest(bytes).as_slice())
}

fn invalid(message: impl Into<String>) -> VaultError {
    VaultError::InvalidInput(message.into())
}

fn canonical_image_path(image: &Path) -> Result<PathBuf> {
    if image.as_os_str().is_empty() {
        return Err(invalid("image path is empty"));
    }
    let metadata = fs::metadata(image).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            invalid(format!("image not found: {}", image.display()))
        } else {
            invalid(format!("image is unreadable: {}: {error}", image.display()))
        }
    })?;
    if metadata.is_dir() {
        return Err(invalid(format!(
            "image is a directory, not a regular file: {}",
            image.display()
        )));
    }
    if !metadata.is_file() {
        return Err(invalid(format!(
            "image is not a regular file: {}",
            image.display()
        )));
    }
    fs::canonicalize(image).map_err(VaultError::from)
}

/// Resolve the target path without creating it. Existing paths are
/// canonicalized (so `target == image` through symlinks is caught);
/// a non-existent path resolves through its canonical parent directory.
fn canonical_target_path(target: &Path) -> Result<PathBuf> {
    if target.as_os_str().is_empty() {
        return Err(invalid("target path is empty"));
    }
    match fs::symlink_metadata(target) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                let resolved = fs::canonicalize(target).map_err(|_| {
                    invalid(format!(
                        "target is a dangling symlink: {}",
                        target.display()
                    ))
                })?;
                if fs::metadata(&resolved)?.is_dir() {
                    return Err(invalid(format!(
                        "target is a directory: {}",
                        target.display()
                    )));
                }
                return Ok(resolved);
            }
            if metadata.is_dir() {
                return Err(invalid(format!(
                    "target is a directory: {}",
                    target.display()
                )));
            }
            fs::canonicalize(target).map_err(VaultError::from)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = target
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map_or_else(|| Path::new("."), |parent| parent);
            let canonical_parent = fs::canonicalize(parent).map_err(|_| {
                invalid(format!(
                    "target parent directory does not exist: {}",
                    parent.display()
                ))
            })?;
            let name = target.file_name().ok_or_else(|| {
                invalid(format!(
                    "target path has no file name: {}",
                    target.display()
                ))
            })?;
            Ok(canonical_parent.join(name))
        }
        Err(error) => Err(VaultError::Io(error)),
    }
}

/// Classify an existing target path: `"file"` or (Unix only)
/// `"block-device"`; anything else (directory, char device, fifo,
/// socket) is refused. Non-Unix platforms accept regular files only.
fn classify_target_type(canonical: &Path, metadata: &fs::Metadata) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let file_type = metadata.file_type();
        if metadata.is_file() {
            Ok("file".to_string())
        } else if file_type.is_block_device() {
            Ok("block-device".to_string())
        } else {
            Err(invalid(format!(
                "target is neither a regular file nor a block device: {}",
                canonical.display()
            )))
        }
    }
    #[cfg(not(unix))]
    {
        if metadata.is_file() {
            Ok("file".to_string())
        } else {
            Err(invalid(format!(
                "target is not a regular file: {} (raw block-device writing is only supported on \
                 Unix; write an image file instead)",
                canonical.display()
            )))
        }
    }
}

/// Capacity probe: try reading the target to end (safe read-only open;
/// block devices are never opened for writing during planning). Falls
/// back to the metadata length for regular files; `None` when unknown.
fn probe_target_capacity(canonical: &Path, metadata: &fs::Metadata) -> Option<u64> {
    if let Ok(mut file) = fs::File::open(canonical) {
        if let Ok(end) = file.seek(SeekFrom::End(0)) {
            return Some(end);
        }
    }
    metadata.is_file().then_some(metadata.len())
}

/// Refuse an image that cannot fit the target's known capacity.
pub fn check_target_capacity(image_bytes: u64, capacity_bytes: Option<u64>) -> Result<()> {
    if let Some(capacity) = capacity_bytes {
        if capacity < image_bytes {
            return Err(invalid(format!(
                "image ({image_bytes} bytes) does not fit the target (capacity {capacity} bytes)"
            )));
        }
    }
    Ok(())
}

fn stream_sha256(path: &Path) -> Result<(String, u64)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; HASH_CHUNK_BYTES];
    let mut bytes = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes += u64::try_from(read).unwrap_or(0);
    }
    Ok((hex(hasher.finalize().as_slice()), bytes))
}

/// Create and remove a uniquely named probe file inside `dir` to prove
/// the optional kit destination is writable without touching anything
/// else.
fn probe_writable_dir(dir: &Path) -> std::io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(
            ".limnium-recovery-probe-{}-{serial}",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => {
                let _ = fs::remove_file(&path);
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique probe file name",
    ))
}

fn validate_kit_dir(kit_to: &Path, image_canon: &Path, target_canon: &Path) -> Result<PathBuf> {
    if kit_to.as_os_str().is_empty() {
        return Err(invalid("kit directory path is empty"));
    }
    let metadata = fs::metadata(kit_to).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            invalid(format!(
                "kit directory does not exist: {}",
                kit_to.display()
            ))
        } else {
            invalid(format!(
                "kit directory is unreadable: {}: {error}",
                kit_to.display()
            ))
        }
    })?;
    if !metadata.is_dir() {
        return Err(invalid(format!(
            "kit destination is not a directory: {}",
            kit_to.display()
        )));
    }
    let canonical = fs::canonicalize(kit_to)?;
    if canonical == image_canon {
        return Err(invalid(format!(
            "kit directory is the image itself: {}",
            canonical.display()
        )));
    }
    if canonical == target_canon {
        return Err(invalid(format!(
            "kit directory is the write target itself: {}",
            canonical.display()
        )));
    }
    if target_canon == canonical.join(RECOVERY_MEDIA_KIT_SUBDIR) {
        return Err(invalid(format!(
            "target is the recovery kit directory that would be written: {}",
            target_canon.display()
        )));
    }
    probe_writable_dir(&canonical).map_err(|error| {
        invalid(format!(
            "kit directory is not writable: {}: {error}",
            canonical.display()
        ))
    })?;
    Ok(canonical)
}

/// Deterministic plan id: full SHA-256 hex over the canonical JSON of
/// the ordered inputs (canonical target path, canonical image path,
/// image byte length, image SHA-256, canonical kit directory option).
fn recovery_media_plan_id(
    target: &str,
    image: &str,
    image_bytes: u64,
    image_sha256: &str,
    kit_to: Option<&str>,
) -> Result<String> {
    #[derive(Serialize)]
    struct PlanIdInputs<'a> {
        target: &'a str,
        image: &'a str,
        image_bytes: u64,
        image_sha256: &'a str,
        kit_to: Option<&'a str>,
    }
    let inputs = PlanIdInputs {
        target,
        image,
        image_bytes,
        image_sha256,
        kit_to,
    };
    let bytes = serde_json::to_vec(&inputs)
        .map_err(|error| VaultError::Unavailable(format!("recovery media plan id: {error}")))?;
    Ok(sha256_bytes(&bytes))
}

/// Derive the recovery-media plan (read-only: no target writes, no
/// destructive checks; a safe read-only capacity probe on an existing
/// target).
pub fn recovery_media_plan(
    image: &Path,
    target: &Path,
    kit_to: Option<&Path>,
) -> Result<RecoveryMediaPlan> {
    let image_canon = canonical_image_path(image)?;
    let (image_sha256, image_bytes) = stream_sha256(&image_canon)?;
    if image_bytes == 0 {
        return Err(invalid(format!(
            "image is empty: {}",
            image_canon.display()
        )));
    }

    let target_canon = canonical_target_path(target)?;
    if target_canon == image_canon {
        return Err(invalid(format!(
            "target is the image itself: {}",
            target_canon.display()
        )));
    }
    let (target_kind, target_capacity_bytes, target_exists) = match fs::metadata(&target_canon) {
        Ok(metadata) => {
            let kind = classify_target_type(&target_canon, &metadata)?;
            let capacity = probe_target_capacity(&target_canon, &metadata);
            (kind, capacity, true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            ("file".to_string(), None, false)
        }
        Err(error) => return Err(VaultError::Io(error)),
    };
    check_target_capacity(image_bytes, target_capacity_bytes)?;

    let kit_canon = match kit_to {
        Some(dir) => Some(validate_kit_dir(dir, &image_canon, &target_canon)?),
        None => None,
    };

    let image_text = image_canon.to_string_lossy().to_string();
    let target_text = target_canon.to_string_lossy().to_string();
    let kit_text = kit_canon
        .as_ref()
        .map(|dir| dir.to_string_lossy().to_string());

    let mut warnings = Vec::new();
    if target_kind == "block-device" {
        warnings.push(
            "target is a block device: writing replaces its existing contents and filesystem — \
             unmount it first; block devices are opened exclusively (O_EXCL)"
                .to_string(),
        );
    } else if target_exists {
        let existing = target_capacity_bytes.unwrap_or(0);
        if existing > 0 {
            warnings.push(format!(
                "target file already exists and its {existing} existing byte(s) will be overwritten"
            ));
        } else {
            warnings.push("target file already exists and will be overwritten".to_string());
        }
    } else {
        warnings.push("target file does not exist yet and will be created".to_string());
    }
    if let Some(kit_dir) = &kit_text {
        warnings.push(format!(
            "optional recovery kit will be written to {kit_dir}/{RECOVERY_MEDIA_KIT_SUBDIR} after \
             the media write"
        ));
    }

    let plan_id = recovery_media_plan_id(
        &target_text,
        &image_text,
        image_bytes,
        &image_sha256,
        kit_text.as_deref(),
    )?;

    Ok(RecoveryMediaPlan {
        plan_id,
        image: image_text,
        image_bytes,
        image_sha256,
        target: target_text,
        target_kind,
        target_capacity_bytes,
        kit_to: kit_text,
        warnings,
    })
}

#[cfg(unix)]
fn open_target_for_write(plan: &RecoveryMediaPlan) -> Result<fs::File> {
    let path = Path::new(&plan.target);
    if plan.target_kind == "block-device" {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).custom_flags(libc::O_EXCL);
        match options.open(path) {
            Ok(file) => Ok(file),
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => Err(invalid(format!(
                "target block device is busy (mounted or in use): {} — unmount it first; block \
                 devices are opened exclusively (O_EXCL): {error}",
                path.display()
            ))),
            Err(error) => Err(invalid(format!(
                "cannot open block device exclusively: {}: {error}",
                path.display()
            ))),
        }
    } else {
        Ok(fs::File::create(path)?)
    }
}

#[cfg(not(unix))]
fn open_target_for_write(plan: &RecoveryMediaPlan) -> Result<fs::File> {
    if plan.target_kind != "file" {
        return Err(invalid(format!(
            "target is not a regular file: {} (raw block-device writing is only supported on \
             Unix; write an image file instead)",
            plan.target
        )));
    }
    Ok(fs::File::create(&plan.target)?)
}

/// Read back `expected_len` bytes from offset 0 of `path` and return
/// their SHA-256 hex. Short reads are an error.
fn verify_written_bytes(path: &Path, expected_len: u64) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; HASH_CHUNK_BYTES];
    let mut remaining = expected_len;
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = file.read(&mut buffer[..want])?;
        if read == 0 {
            return Err(VaultError::Corrupt(format!(
                "short read while verifying {}: read {} of {expected_len} byte(s)",
                path.display(),
                expected_len - remaining
            )));
        }
        hasher.update(&buffer[..read]);
        remaining -= u64::try_from(read).unwrap_or(0);
    }
    Ok(hex(hasher.finalize().as_slice()))
}

/// Write the image to the target after confirming the exact plan id,
/// then optionally verify the written bytes and write the recovery kit.
///
/// A confirmation mismatch or any planning/kit-preflight error returns
/// `Err` before the target is opened. Verification failures and kit
/// write failures after the image write return a report with
/// `ok: false` and a warning stating that the image bytes were already
/// written.
#[allow(clippy::too_many_lines)] // linear plan → confirm → write → verify → kit flow
pub fn recovery_media_write(
    image: &Path,
    target: &Path,
    kit_to: Option<&Path>,
    confirm: &str,
    options: &RecoveryMediaWriteOptions,
    mut on_progress: Option<&mut dyn FnMut(u64, u64)>,
) -> Result<RecoveryMediaReport> {
    let plan = recovery_media_plan(image, target, kit_to)?;
    if confirm != plan.plan_id {
        return Err(VaultError::PolicyRefused(format!(
            "refusing to write recovery media without the exact plan id: expected --confirm {} \
             (plan with the same --image/--device/--kit-to first; nothing was written)",
            plan.plan_id
        )));
    }

    // Kit preflight: validate the vault and the kit binaries BEFORE the
    // destructive image write, so a missing kit prerequisite never
    // surfaces after the target has been overwritten.
    let vault_dir = if plan.kit_to.is_some() {
        let Some(vault_dir) = &options.vault_dir else {
            return Err(invalid(
                "writing the optional recovery kit requires a vault directory (pass --vault \
                 <dir> or omit --kit-to)",
            ));
        };
        plan_recovery(vault_dir)?;
        let bin_dir = options.bin_dir.clone().or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(Path::to_path_buf))
        });
        let Some(bin_dir) = bin_dir else {
            return Err(invalid(
                "cannot locate the recovery kit binaries (pass --bin-dir with `limnium` and \
                 `limniumd`)",
            ));
        };
        for name in bundle_binary_names() {
            let source = bin_dir.join(name);
            if !source.is_file() {
                return Err(invalid(format!(
                    "recovery kit binary not found: {} (pass --bin-dir with `limnium` and \
                     `limniumd`)",
                    source.display()
                )));
            }
        }
        Some(vault_dir.clone())
    } else {
        None
    };

    let mut output = open_target_for_write(&plan)?;
    let mut source = fs::File::open(&plan.image)?;
    let mut buffer = vec![0_u8; WRITE_CHUNK_BYTES];
    let mut hasher = Sha256::new();
    let mut written = 0_u64;
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        output.write_all(&buffer[..read])?;
        hasher.update(&buffer[..read]);
        written += u64::try_from(read).unwrap_or(0);
        if let Some(callback) = on_progress.as_deref_mut() {
            callback(written, plan.image_bytes);
        }
    }
    output.sync_all()?;
    drop(output);

    let sha256 = hex(hasher.finalize().as_slice());
    if written != plan.image_bytes || sha256 != plan.image_sha256 {
        return Err(VaultError::Corrupt(format!(
            "image changed while writing (wrote {written} byte(s), sha256 {sha256}; planned {} \
             byte(s), sha256 {}); {} byte(s) may remain on {}",
            plan.image_bytes, plan.image_sha256, written, plan.target
        )));
    }

    let mut warnings = plan.warnings.clone();
    let mut ok = true;

    let mut verified = false;
    let mut verified_sha256 = None;
    if options.verify {
        match verify_written_bytes(Path::new(&plan.target), plan.image_bytes) {
            Ok(actual) => {
                verified = actual == plan.image_sha256;
                if !verified {
                    ok = false;
                    warnings.push(format!(
                        "verification failed: read-back sha256 {actual} does not match image \
                         sha256 {}; {written} byte(s) remain written to {}",
                        plan.image_sha256, plan.target
                    ));
                }
                verified_sha256 = Some(actual);
            }
            Err(error) => {
                ok = false;
                warnings.push(format!(
                    "verification failed: could not read back the target ({error}); {written} \
                     byte(s) remain written to {}",
                    plan.target
                ));
            }
        }
    } else {
        warnings.push(
            "verification skipped (--no-verify): written bytes were not read back".to_string(),
        );
    }

    let mut kit = None;
    if let (Some(kit_root), Some(vault_dir)) = (&plan.kit_to, &vault_dir) {
        let kit_dir = Path::new(kit_root).join(RECOVERY_MEDIA_KIT_SUBDIR);
        let bundle_options = BundleOptions {
            bin_dir: options.bin_dir.clone(),
            force: false,
        };
        match write_recovery_bundle(vault_dir, &kit_dir, &bundle_options) {
            Ok(bundle_report) => {
                match verify_recovery_bundle(&kit_dir) {
                    Ok(verification) if verification.ok => {}
                    Ok(verification) => {
                        ok = false;
                        warnings.push(format!(
                            "recovery kit written to {} but verification failed: {} missing, {} \
                             mismatch(es), {} error(s); the image at {} was written",
                            kit_dir.display(),
                            verification.missing.len(),
                            verification.mismatches.len(),
                            verification.errors.len(),
                            plan.target
                        ));
                    }
                    Err(error) => {
                        ok = false;
                        warnings.push(format!(
                            "recovery kit written to {} but could not be verified ({error}); the \
                             image at {} was written",
                            kit_dir.display(),
                            plan.target
                        ));
                    }
                }
                kit = Some(bundle_report);
            }
            Err(error) => {
                ok = false;
                warnings.push(format!(
                    "recovery kit write failed after the image was written ({written} byte(s) at \
                     {}): {error}",
                    plan.target
                ));
            }
        }
    }

    Ok(RecoveryMediaReport {
        plan,
        bytes_written: written,
        sha256,
        verified,
        verified_sha256,
        kit,
        ok,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::bundle_binary_names;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-recovery-media-test-{}-{name}-{serial}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn fake_bin_dir(root: &Path) -> PathBuf {
        let bin = root.join("bin");
        fs::create_dir_all(&bin).expect("bin dir");
        let [limnium, daemon] = bundle_binary_names();
        fs::write(bin.join(limnium), b"#!/bin/sh\necho limnium\n").expect("limnium");
        fs::write(bin.join(daemon), b"#!/bin/sh\necho limniumd\n").expect("limniumd");
        bin
    }

    fn write_image(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).expect("image");
    }

    #[test]
    fn plan_is_deterministic_and_hashes_canonical_inputs() {
        let root = temp_dir("plan");
        let image = root.join("installer.img");
        let bytes = b"limnium recovery media fixture bytes\n".repeat(64);
        write_image(&image, &bytes);
        let target = root.join("target.img");
        fs::write(&target, vec![0_u8; bytes.len() + 10]).expect("target");

        let a = recovery_media_plan(&image, &target, None).expect("plan a");
        let b = recovery_media_plan(&image, &target, None).expect("plan b");
        assert_eq!(a, b, "identical inputs produce identical plans");
        assert_eq!(a.plan_id.len(), 64, "plan id is a full SHA-256 hex");
        assert_eq!(a.image, fs::canonicalize(&image).unwrap().to_string_lossy());
        assert_eq!(
            a.target,
            fs::canonicalize(&target).unwrap().to_string_lossy()
        );
        assert_eq!(a.image_bytes, bytes.len() as u64);
        assert_eq!(a.image_sha256, sha256_bytes(&bytes));
        assert_eq!(a.target_kind, "file");
        assert_eq!(a.target_capacity_bytes, Some((bytes.len() + 10) as u64));
        assert!(!a.warnings.is_empty(), "destructive notice expected");
        assert!(a.warnings.iter().any(|w| w.contains("will be overwritten")));

        // Canonical JSON is stable and round-trips.
        let json_a = serde_json::to_string(&a).expect("json");
        let decoded: RecoveryMediaPlan = serde_json::from_str(&json_a).expect("decode");
        assert_eq!(decoded, a);
        assert_eq!(json_a, serde_json::to_string(&b).expect("json b"));

        // A new target path (non-existent file) plans too and warns.
        let fresh = root.join("fresh.img");
        let fresh_plan = recovery_media_plan(&image, &fresh, None).expect("fresh plan");
        assert_eq!(fresh_plan.target_kind, "file");
        assert_eq!(fresh_plan.target_capacity_bytes, None);
        assert!(fresh_plan
            .warnings
            .iter()
            .any(|w| w.contains("will be created")));
        assert_ne!(
            fresh_plan.plan_id, a.plan_id,
            "target input changes plan id"
        );

        // Changing the image changes the plan id.
        fs::write(&image, b"different image bytes").expect("different image");
        let changed = recovery_media_plan(&image, &target, None).expect("changed plan");
        assert_ne!(changed.plan_id, a.plan_id);
        assert_ne!(changed.image_sha256, a.image_sha256);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_refuses_invalid_images_targets_and_mismatched_plan_id_never_writes() {
        let root = temp_dir("refuse");
        let image = root.join("installer.img");
        let bytes = b"installer image payload".repeat(16);
        write_image(&image, &bytes);

        // Image problems: missing, directory, empty.
        let missing = root.join("missing.img");
        let err = recovery_media_plan(&missing, &root.join("t.img"), None).expect_err("missing");
        assert!(err.to_string().contains("image not found"), "{err}");
        let err = recovery_media_plan(&root, &root.join("t.img"), None).expect_err("directory");
        assert!(err.to_string().contains("directory"), "{err}");
        let empty = root.join("empty.img");
        fs::write(&empty, b"").expect("empty");
        let err = recovery_media_plan(&empty, &root.join("t.img"), None).expect_err("empty");
        assert!(err.to_string().contains("empty"), "{err}");

        // Target problems: empty path, same as image, directory.
        let err = recovery_media_plan(&image, Path::new(""), None).expect_err("empty target");
        assert!(err.to_string().contains("target path is empty"), "{err}");
        let err = recovery_media_plan(&image, &image, None).expect_err("same file");
        assert!(err.to_string().contains("target is the image"), "{err}");
        let err = recovery_media_plan(&image, &root, None).expect_err("directory target");
        assert!(err.to_string().contains("directory"), "{err}");
        let nested = root.join("sub");
        fs::create_dir_all(&nested).expect("nested");
        let err = recovery_media_plan(&image, &nested, None).expect_err("dir target");
        assert!(err.to_string().contains("directory"), "{err}");

        // Capacity: an existing file smaller than the image refuses.
        let small = root.join("small.img");
        fs::write(&small, b"tiny").expect("small");
        let err = recovery_media_plan(&image, &small, None).expect_err("capacity");
        assert!(err.to_string().contains("does not fit"), "{err}");
        assert_eq!(fs::read(&small).expect("read small"), b"tiny");
        // Pure helper mirrors the same check.
        assert!(check_target_capacity(100, Some(99)).is_err());
        assert!(check_target_capacity(100, Some(100)).is_ok());
        assert!(check_target_capacity(100, None).is_ok());

        // A wrong confirmation never opens the target.
        let target = root.join("target.img");
        let plan = recovery_media_plan(&image, &target, None).expect("plan");
        let before = fs::read(&image).expect("image read");
        let err = recovery_media_write(
            &image,
            &target,
            None,
            "wrong-plan-id",
            &RecoveryMediaWriteOptions::default(),
            None,
        )
        .expect_err("wrong confirmation");
        assert!(err.to_string().contains("plan id"), "{err}");
        assert!(
            !target.exists(),
            "a mismatched confirmation must never create or touch the target"
        );
        assert_eq!(fs::read(&image).expect("image read"), before);
        let err = recovery_media_write(
            &image,
            &target,
            None,
            "",
            &RecoveryMediaWriteOptions::default(),
            None,
        )
        .expect_err("empty confirmation");
        assert!(!target.exists());
        assert!(err.to_string().contains(&plan.plan_id), "{err}");

        // kit_to validation: missing, file, same as target, unwritable.
        let not_dir = root.join("not-a-dir");
        fs::write(&not_dir, b"x").expect("file");
        let err = recovery_media_plan(&image, &target, Some(&root.join("nope")))
            .expect_err("missing kit dir");
        assert!(
            err.to_string().contains("kit directory does not exist"),
            "{err}"
        );
        let err = recovery_media_plan(&image, &target, Some(&not_dir)).expect_err("file kit dir");
        assert!(err.to_string().contains("not a directory"), "{err}");
        let kit = root.join("kit");
        fs::create_dir_all(&kit).expect("kit");
        // A target file is not a directory, so it cannot be the kit
        // destination either.
        fs::write(&target, vec![0_u8; 4096]).expect("target file");
        let err = recovery_media_plan(&image, &target, Some(&target)).expect_err("kit == target");
        assert!(err.to_string().contains("not a directory"), "{err}");
        // kit == image is refused too (the image is a file, not a dir).
        let err = recovery_media_plan(&image, &target, Some(&image)).expect_err("kit == image");
        assert!(err.to_string().contains("not a directory"), "{err}");
        // kit == target directory is refused.
        let target_dir = root.join("tdir");
        fs::create_dir_all(&target_dir).expect("tdir");
        let err = recovery_media_plan(&image, &target_dir, Some(&target_dir))
            .expect_err("kit == target dir");
        assert!(err.to_string().contains("directory"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn write_and_verify_stream_bytes_with_progress_and_no_verify() {
        let root = temp_dir("write");
        let image = root.join("installer.img");
        let bytes: Vec<u8> = (0..4096_u32).map(|i| (i % 251) as u8).collect();
        write_image(&image, &bytes);
        let target = root.join("target.img");
        let plan = recovery_media_plan(&image, &target, None).expect("plan");

        let mut progress: Vec<(u64, u64)> = Vec::new();
        let report = recovery_media_write(
            &image,
            &target,
            None,
            &plan.plan_id,
            &RecoveryMediaWriteOptions::default(),
            Some(&mut |done, total| progress.push((done, total))),
        )
        .expect("write");
        assert!(report.ok, "{report:?}");
        assert!(report.verified);
        assert_eq!(
            report.verified_sha256.as_deref(),
            Some(report.sha256.as_str())
        );
        assert_eq!(report.sha256, plan.image_sha256);
        assert_eq!(report.bytes_written, bytes.len() as u64);
        assert_eq!(report.kit, None);
        assert_eq!(fs::read(&target).expect("target read"), bytes);
        assert_eq!(
            progress.last(),
            Some(&(bytes.len() as u64, bytes.len() as u64))
        );
        assert!(progress.windows(2).all(|pair| pair[0].0 <= pair[1].0));

        // Overwrite with an existing longer target: the file is truncated
        // to the image length.
        fs::write(&target, vec![0xAA; bytes.len() * 2]).expect("bigger target");
        let plan = recovery_media_plan(&image, &target, None).expect("plan existing");
        let report = recovery_media_write(
            &image,
            &target,
            None,
            &plan.plan_id,
            &RecoveryMediaWriteOptions::default(),
            None,
        )
        .expect("overwrite");
        assert!(report.ok, "{report:?}");
        assert_eq!(fs::read(&target).expect("target read"), bytes);

        // Verification skipped: ok with a warning, verified false.
        let report = recovery_media_write(
            &image,
            &target,
            None,
            &plan.plan_id,
            &RecoveryMediaWriteOptions {
                verify: false,
                ..RecoveryMediaWriteOptions::default()
            },
            None,
        )
        .expect("no verify");
        assert!(report.ok, "{report:?}");
        assert!(!report.verified);
        assert_eq!(report.verified_sha256, None);
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("verification skipped")));

        // The read-back helper detects tampering and short reads.
        let actual = verify_written_bytes(&target, bytes.len() as u64).expect("read back");
        assert_eq!(actual, plan.image_sha256);
        let mut tampered = bytes.clone();
        tampered[0] ^= 0xFF;
        fs::write(&target, &tampered).expect("tamper");
        let actual = verify_written_bytes(&target, bytes.len() as u64).expect("read tampered");
        assert_ne!(actual, plan.image_sha256, "tamper changes the digest");
        fs::write(&target, &bytes[..10]).expect("truncate");
        let err = verify_written_bytes(&target, bytes.len() as u64).expect_err("short read");
        assert!(err.to_string().contains("short read"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn write_streams_across_chunk_boundary() {
        let root = temp_dir("chunks");
        let image = root.join("big.img");
        let len = WRITE_CHUNK_BYTES + 37;
        let bytes: Vec<u8> = (0..len).map(|i| (i % 239) as u8).collect();
        write_image(&image, &bytes);
        let target = root.join("big-target.img");
        let plan = recovery_media_plan(&image, &target, None).expect("plan");
        let mut calls = 0_usize;
        let mut last = 0_u64;
        let report = recovery_media_write(
            &image,
            &target,
            None,
            &plan.plan_id,
            &RecoveryMediaWriteOptions::default(),
            Some(&mut |done, total| {
                calls += 1;
                assert_eq!(total, len as u64);
                assert!(done > last);
                last = done;
            }),
        )
        .expect("write big");
        assert!(report.ok, "{report:?}");
        assert_eq!(calls, 2, "two bounded chunks");
        assert_eq!(last, len as u64);
        assert_eq!(fs::metadata(&target).expect("meta").len(), len as u64);
        assert_eq!(
            verify_written_bytes(&target, len as u64).expect("verify"),
            plan.image_sha256
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn kit_writes_bundle_under_kit_subdir_and_verifies() {
        let root = temp_dir("kit");
        let vault = root.join("vault");
        let src = root.join("src");
        fs::create_dir_all(&src).expect("src");
        fs::write(src.join("data.txt"), b"kit payload").expect("file");
        let mut vault_handle = crate::vault::Vault::open(&vault).expect("open");
        vault_handle
            .snapshot(&src, "s1", &crate::vault::SnapshotOptions::default())
            .expect("snapshot");
        drop(vault_handle);
        let bin = fake_bin_dir(&root);

        let image = root.join("installer.img");
        let bytes = b"installer bytes for kit".repeat(32);
        write_image(&image, &bytes);
        let target = root.join("target.img");
        let kit = root.join("kit-volume");
        fs::create_dir_all(&kit).expect("kit volume");

        let plan = recovery_media_plan(&image, &target, Some(&kit)).expect("plan");
        assert_eq!(
            plan.kit_to.as_deref(),
            Some(fs::canonicalize(&kit).unwrap().to_string_lossy().as_ref())
        );
        assert!(plan.warnings.iter().any(|w| w.contains("limnium-recovery")));

        let options = RecoveryMediaWriteOptions {
            verify: true,
            bin_dir: Some(bin.clone()),
            vault_dir: Some(vault.clone()),
        };
        let report =
            recovery_media_write(&image, &target, Some(&kit), &plan.plan_id, &options, None)
                .expect("write with kit");
        assert!(report.ok, "{report:?}");
        assert!(report.verified);
        let bundle = report.kit.as_ref().expect("kit report");
        assert_eq!(bundle.latest_seq, Some(1));
        let kit_dir = fs::canonicalize(&kit)
            .unwrap()
            .join(RECOVERY_MEDIA_KIT_SUBDIR);
        assert!(kit_dir.join("SHA256SUMS").is_file());
        let verification = verify_recovery_bundle(&kit_dir).expect("verify kit");
        assert!(verification.ok, "{verification:?}");
        assert_eq!(fs::read(&target).expect("target read"), bytes);

        // Missing kit prerequisites fail BEFORE the destructive write.
        let no_bin = root.join("no-bin");
        fs::create_dir_all(&no_bin).expect("empty bin");
        let fresh_target = root.join("untouched.img");
        let plan = recovery_media_plan(&image, &fresh_target, Some(&kit)).expect("plan");
        let err = recovery_media_write(
            &image,
            &fresh_target,
            Some(&kit),
            &plan.plan_id,
            &RecoveryMediaWriteOptions {
                verify: true,
                bin_dir: Some(no_bin),
                vault_dir: Some(vault.clone()),
            },
            None,
        )
        .expect_err("missing binary");
        assert!(err.to_string().contains("binary not found"), "{err}");
        assert!(
            !fresh_target.exists(),
            "a kit preflight failure must not create the target"
        );

        // Missing vault directory fails before writing.
        let err = recovery_media_write(
            &image,
            &fresh_target,
            Some(&kit),
            &plan.plan_id,
            &RecoveryMediaWriteOptions {
                verify: true,
                bin_dir: Some(bin),
                vault_dir: None,
            },
            None,
        )
        .expect_err("no vault");
        assert!(err.to_string().contains("vault directory"), "{err}");
        assert!(!fresh_target.exists());

        // A kit destination that is a file (not a dir) is refused at plan
        // time.
        let kit_file = root.join("kit-file");
        fs::write(&kit_file, b"x").expect("file");
        assert!(recovery_media_plan(&image, &target, Some(&kit_file)).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
