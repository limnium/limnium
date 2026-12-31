//! Isolated recovery environment (clean room) orchestration (#297).
//!
//! `limnium cleanroom run` stands up an owner-only recovery sandbox
//! outside the vault, restores a snapshot into it, verifies the restored
//! tree against the snapshot manifest (missing, unexpected, size and
//! sampled content drift), scans the restored tree for ransomware
//! artifacts, optionally runs an attestation drill, tears the sandbox
//! down, and returns a deterministic report.
//!
//! Isolation is explicit: the operator supplies a [`CleanRoomProfile`]
//! naming the target, the network policy (`none` / `isolated` /
//! `airgap`; anything else is refused), and optionally an isolated host
//! identifier. The `local-sandbox` target creates only an owner-only
//! directory and opens no network sockets. The `qemu-vm` target writes a
//! self-verifying bootable QCOW2 image (pure Rust) and a QEMU launch
//! plan with `-nic none -snapshot`; the `container` target emits a
//! `docker run --network none --read-only` launch plan. Neither spawns a
//! subprocess: product paths stay pure Rust, and the report says honestly
//! that VM/container boot is operator-driven (`executed: false`,
//! `honest_skip` explains). The `mock` target behaves like the local
//! sandbox for tests.
//!
//! The sandbox lives in a temporary scratch directory (or the profile's
//! `scratch_parent`); it is removed on every exit path unless
//! `keep_scratch` is set. Nothing in the vault is modified.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::anomaly::{self, AnomalyThresholds, RestoreTargetScan};
use crate::drill::{self, DrillOptions, DrillReport};
use crate::error::{Result, VaultError};
use crate::restore::{self, FidelityMode, RestoreOptions};
use crate::vault::{parse_manifest, NodeKind, Vault};
use crate::vaultkeys::blake3_hex;
use crate::vm_export::{export_vm_image, VmExportOptions, VmImageFormat};

/// Clean-room report schema version.
pub const CLEANROOM_REPORT_VERSION: u32 = 1;
/// Default clean-room profile file name (when saved next to the vault).
pub const CLEANROOM_PROFILE_FILE: &str = "cleanroom-profile.json";
/// Default number of files content-verified for drift.
pub const DEFAULT_DRIFT_SAMPLE: usize = 8;
/// Default drill seed.
pub const DEFAULT_CLEANROOM_SEED: u64 = 42;

/// Recovery target kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CleanRoomTarget {
    /// Owner-only directory sandbox on the operator's isolated host.
    #[default]
    LocalSandbox,
    /// Bootable QCOW2 image prepared in the sandbox plus a QEMU launch
    /// plan (network disabled).
    QemuVm,
    /// Container sandbox launch plan (`--network none --read-only`).
    Container,
    /// Local sandbox used by deterministic tests/mocks.
    Mock,
}

impl CleanRoomTarget {
    /// Parse a target name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "local-sandbox" | "sandbox" | "local" => Some(Self::LocalSandbox),
            "qemu" | "qemu-vm" | "vm" => Some(Self::QemuVm),
            "container" | "docker" => Some(Self::Container),
            "mock" => Some(Self::Mock),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalSandbox => "local-sandbox",
            Self::QemuVm => "qemu-vm",
            Self::Container => "container",
            Self::Mock => "mock",
        }
    }
}

/// Operator-supplied isolated recovery profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CleanRoomProfile {
    pub name: String,
    pub target: CleanRoomTarget,
    /// Network policy: `none`, `isolated`, or `airgap` (anything else is
    /// refused — no bridged or host network in a clean room).
    pub network: String,
    /// Operator-supplied isolated host identifier (documented in the
    /// report; the caller is responsible for running on it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Parent directory for the sandbox (default: system temp dir; must
    /// be outside the vault).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_parent: Option<PathBuf>,
    /// Container image for the `container` target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,
    /// QEMU machine type for the `qemu-vm` target (default `q35`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu_machine: Option<String>,
    /// Keep the sandbox after the run for inspection.
    pub keep_scratch: bool,
    /// Run the attestation drill after restoring.
    pub drill: bool,
    /// Restrict drift checks to these snapshot-relative paths (empty = all).
    pub verify_paths: Vec<String>,
    /// Refuse to restore more than this many logical bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_restore_bytes: Option<u64>,
}

impl Default for CleanRoomProfile {
    fn default() -> Self {
        Self {
            name: "default".to_string(),
            target: CleanRoomTarget::LocalSandbox,
            network: "none".to_string(),
            host: None,
            scratch_parent: None,
            container_image: None,
            qemu_machine: None,
            keep_scratch: false,
            drill: true,
            verify_paths: Vec::new(),
            max_restore_bytes: None,
        }
    }
}

impl CleanRoomProfile {
    /// Validate the profile: non-empty name, an isolation-only network
    /// policy, a container image for the container target, and clean
    /// relative verify paths.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] on an unsafe profile.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(VaultError::InvalidInput(
                "cleanroom: profile name must not be empty".to_string(),
            ));
        }
        let network = self.network.trim().to_ascii_lowercase();
        if !matches!(network.as_str(), "none" | "isolated" | "airgap") {
            return Err(VaultError::InvalidInput(format!(
                "cleanroom: network policy `{}` is not isolated (use none, isolated, or airgap)",
                self.network
            )));
        }
        if self.target == CleanRoomTarget::Container
            && self
                .container_image
                .as_deref()
                .is_none_or(|image| image.trim().is_empty())
        {
            return Err(VaultError::InvalidInput(
                "cleanroom: the container target requires container_image in the profile"
                    .to_string(),
            ));
        }
        for path in &self.verify_paths {
            let normalized = path.trim().replace('\\', "/");
            if normalized.is_empty()
                || normalized.starts_with('/')
                || normalized.split('/').any(|part| part == "..")
            {
                return Err(VaultError::InvalidInput(format!(
                    "cleanroom: verify_paths entry `{path}` must be a clean relative path"
                )));
            }
        }
        if self.max_restore_bytes == Some(0) {
            return Err(VaultError::InvalidInput(
                "cleanroom: max_restore_bytes must be > 0".to_string(),
            ));
        }
        Ok(())
    }
}

/// Inputs for [`run_cleanroom`].
#[derive(Clone, Debug)]
pub struct CleanRoomOptions {
    pub profile: CleanRoomProfile,
    pub seq: Option<u64>,
    pub seed: u64,
    /// Files content-verified for drift (clamped to the snapshot universe).
    pub drift_sample: usize,
    pub rpo_target_ms: Option<u64>,
    pub rto_target_ms: Option<u64>,
    /// Plan only: validate and estimate, create nothing.
    pub dry_run: bool,
    /// Restore destination overwrite policy (default: overwrite).
    pub overwrite: bool,
    /// Label of the recovery source (`vault` or an air-gap set path).
    pub source_label: String,
    pub now_ms: u64,
}

impl Default for CleanRoomOptions {
    fn default() -> Self {
        Self {
            profile: CleanRoomProfile::default(),
            seq: None,
            seed: DEFAULT_CLEANROOM_SEED,
            drift_sample: DEFAULT_DRIFT_SAMPLE,
            rpo_target_ms: None,
            rto_target_ms: None,
            dry_run: false,
            overwrite: true,
            source_label: "vault".to_string(),
            now_ms: 0,
        }
    }
}

/// Isolation evidence recorded in the report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRoomIsolation {
    pub network: String,
    pub isolated: bool,
    pub mechanism: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// True when the sandbox creates no network interfaces/sockets.
    pub no_network_sockets_opened: bool,
}

/// Drift verification between the snapshot manifest and the restored tree.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftReport {
    pub files_expected: usize,
    pub files_restored: usize,
    pub bytes_expected: u64,
    pub bytes_restored: u64,
    #[serde(default)]
    pub missing: Vec<String>,
    #[serde(default)]
    pub unexpected: Vec<String>,
    #[serde(default)]
    pub size_mismatch: Vec<String>,
    #[serde(default)]
    pub content_mismatch: Vec<String>,
    pub sample_checked: usize,
    pub sample_matched: usize,
    pub drift: bool,
}

/// Launch plan prepared for the chosen target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchPlan {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    pub args: Vec<String>,
    /// True when the target ran in-process (the local sandbox).
    pub executed: bool,
    /// Honest note when VM/container execution is left to the operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub honest_skip: Option<String>,
    /// Prepared disk image, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_sha256: Option<String>,
    #[serde(default)]
    pub image_erofs_verified: bool,
}

/// Summary of what the restore materialized.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreSummary {
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub hardlinks: u64,
    pub bytes: u64,
    #[serde(default)]
    pub skipped: Vec<String>,
}

impl RestoreSummary {
    fn from_report(report: &restore::RestoreReport) -> Self {
        Self {
            files: report.files,
            directories: report.directories,
            symlinks: report.symlinks,
            hardlinks: report.hardlinks,
            bytes: report.bytes,
            skipped: report.skipped.clone(),
        }
    }
}

/// One orchestration step in the report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRoomStep {
    pub name: String,
    /// `ok`, `planned`, `skipped`, or `failed`.
    pub status: String,
    pub detail: String,
}

/// Result of one clean-room recovery run.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CleanRoomReport {
    pub version: u32,
    pub profile: CleanRoomProfile,
    pub target: CleanRoomTarget,
    /// `vault`, or the air-gap set directory the recovery read from.
    pub source: String,
    pub snapshot: u64,
    pub snapshot_created_ms: u64,
    pub started_ms: u64,
    pub finished_ms: u64,
    pub duration_ms: u64,
    pub dry_run: bool,
    pub isolation: CleanRoomIsolation,
    pub restored: RestoreSummary,
    pub bytes_restored: u64,
    pub files_restored: u64,
    pub drift: DriftReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<RestoreTargetScan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drill: Option<DrillReport>,
    pub launch: LaunchPlan,
    pub steps: Vec<CleanRoomStep>,
    pub scratch_cleaned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub passed: bool,
}

fn collect_restored_files(root: &Path) -> Result<BTreeMap<String, u64>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<_>>()?;
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                files.insert(rel, meta.len());
            }
        }
    }
    Ok(files)
}

fn path_selected(verify_paths: &[String], path: &str) -> bool {
    if verify_paths.is_empty() {
        return true;
    }
    verify_paths.iter().any(|prefix| {
        let norm = prefix.trim().replace('\\', "/");
        path == norm || path.starts_with(&format!("{norm}/"))
    })
}

#[allow(clippy::too_many_lines)]
fn verify_drift(
    vault: &mut Vault,
    seq: u64,
    root: &Path,
    profile: &CleanRoomProfile,
    seed: u64,
    sample_count: usize,
) -> Result<DriftReport> {
    let listing = vault.restore_listing(seq)?;
    let mut expected: BTreeMap<String, u64> = BTreeMap::new();
    let mut bytes_expected = 0u64;
    for row in &listing.rows {
        if row.kind == NodeKind::File && path_selected(&profile.verify_paths, &row.path) {
            expected.insert(row.path.clone(), row.size);
            bytes_expected = bytes_expected.saturating_add(row.size);
        }
    }
    let actual_all = collect_restored_files(root)?;
    let actual: BTreeMap<String, u64> = actual_all
        .into_iter()
        .filter(|(path, _)| path_selected(&profile.verify_paths, path))
        .collect();
    let bytes_restored: u64 = actual.values().copied().sum();
    let expected_keys: BTreeSet<&String> = expected.keys().collect();
    let actual_keys: BTreeSet<&String> = actual.keys().collect();
    let missing: Vec<String> = expected_keys
        .difference(&actual_keys)
        .map(|path| (*path).clone())
        .collect();
    let unexpected: Vec<String> = actual_keys
        .difference(&expected_keys)
        .map(|path| (*path).clone())
        .collect();
    let mut size_mismatch = Vec::new();
    for (path, size) in &expected {
        if let Some(actual_size) = actual.get(path) {
            if actual_size != size {
                size_mismatch.push(path.clone());
            }
        }
    }
    // Content-verify a deterministic sample against the manifest bytes.
    let manifest = vault.manifest_bytes(seq)?;
    let (blob, root_inode) = parse_manifest(&manifest)?;
    let paths = limnifs_core::query::path_map(&blob, root_inode)?;
    let full_selected: Vec<PathBuf> = drill::select_files(&paths, seed, sample_count)
        .into_iter()
        .filter(|path| {
            let rel = path.to_string_lossy().replace('\\', "/");
            path_selected(&profile.verify_paths, &rel)
        })
        .collect();
    let mut content_mismatch = Vec::new();
    let mut sample_checked = 0usize;
    let mut sample_matched = 0usize;
    if !full_selected.is_empty() {
        let sample = full_selected.clone();
        vault.with_slab_source(|source| -> Result<()> {
            for path in &sample {
                let rel = path.to_string_lossy().replace('\\', "/");
                let Some(entry) = paths.get(path) else {
                    continue;
                };
                let Some(inode) = blob.inode_by_number(entry.inode_number) else {
                    content_mismatch.push(rel);
                    continue;
                };
                sample_checked += 1;
                let mut expected_bytes = Vec::new();
                if restore::write_inode_bytes(inode, source, &mut expected_bytes, &rel).is_err() {
                    content_mismatch.push(rel);
                    continue;
                }
                let out_path = root.join(path);
                match fs::read(&out_path) {
                    Ok(actual_bytes)
                        if blake3_hex(&actual_bytes) == blake3_hex(&expected_bytes) =>
                    {
                        sample_matched += 1;
                    }
                    _ => content_mismatch.push(rel),
                }
            }
            Ok(())
        })?;
    }
    let drift = !missing.is_empty()
        || !unexpected.is_empty()
        || !size_mismatch.is_empty()
        || !content_mismatch.is_empty()
        || sample_matched != sample_checked;
    Ok(DriftReport {
        files_expected: expected.len(),
        files_restored: actual.len(),
        bytes_expected,
        bytes_restored,
        missing,
        unexpected,
        size_mismatch,
        content_mismatch,
        sample_checked,
        sample_matched,
        drift,
    })
}

fn launch_plan(
    profile: &CleanRoomProfile,
    root: &Path,
    prepared: Option<(&str, &str)>,
) -> LaunchPlan {
    match profile.target {
        CleanRoomTarget::Container => {
            let image = profile
                .container_image
                .clone()
                .unwrap_or_else(|| "limnium-cleanroom:latest".to_string());
            let args = vec![
                "run".to_string(),
                "--rm".to_string(),
                "--network".to_string(),
                "none".to_string(),
                "--read-only".to_string(),
                "--tmpfs".to_string(),
                "/tmp".to_string(),
                "-v".to_string(),
                format!("{}:/restore:ro", root.display()),
                image,
                "ls".to_string(),
                "-la".to_string(),
                "/restore".to_string(),
            ];
            LaunchPlan {
                target: profile.target.as_str().to_string(),
                executable: Some("docker".to_string()),
                args,
                executed: false,
                honest_skip: Some(
                    "container execution is operator-driven (Limnium emits the --network none plan; no subprocess is spawned)"
                        .to_string(),
                ),
                image: None,
                image_sha256: None,
                image_erofs_verified: false,
            }
        }
        CleanRoomTarget::QemuVm => {
            let machine = profile
                .qemu_machine
                .clone()
                .unwrap_or_else(|| "q35".to_string());
            let (image_path, sha256, erofs_ok) = prepared.map_or(
                (String::from("<pending>"), String::new(), false),
                |(path, digest)| (path.to_string(), digest.to_string(), true),
            );
            let args = vec![
                "-machine".to_string(),
                machine,
                "-m".to_string(),
                "512".to_string(),
                "-nographic".to_string(),
                "-nic".to_string(),
                "none".to_string(),
                "-snapshot".to_string(),
                "-drive".to_string(),
                format!("file={image_path},format=qcow2,if=virtio,readonly=on"),
            ];
            LaunchPlan {
                target: profile.target.as_str().to_string(),
                executable: Some("qemu-system-x86_64".to_string()),
                args,
                executed: false,
                honest_skip: Some(
                    "VM boot is operator-driven: Limnium prepared the EROFS-verified QCOW2 image and a -nic none launch plan without spawning a subprocess"
                        .to_string(),
                ),
                image: Some(image_path),
                image_sha256: if sha256.is_empty() {
                    None
                } else {
                    Some(sha256)
                },
                image_erofs_verified: erofs_ok,
            }
        }
        CleanRoomTarget::LocalSandbox | CleanRoomTarget::Mock => LaunchPlan {
            target: profile.target.as_str().to_string(),
            executable: None,
            args: Vec::new(),
            executed: true,
            honest_skip: None,
            image: None,
            image_sha256: None,
            image_erofs_verified: false,
        },
    }
}

fn isolation_for(profile: &CleanRoomProfile) -> CleanRoomIsolation {
    let network = profile.network.trim().to_ascii_lowercase();
    let mechanism = match profile.target {
        CleanRoomTarget::Container => "container --network none --read-only launch plan",
        CleanRoomTarget::QemuVm => "QEMU -nic none -snapshot launch plan with EROFS-verified image",
        CleanRoomTarget::LocalSandbox | CleanRoomTarget::Mock => {
            "owner-only scratch directory; no network sockets opened by Limnium"
        }
    };
    CleanRoomIsolation {
        network,
        isolated: true,
        mechanism: mechanism.to_string(),
        host: profile.host.clone(),
        no_network_sockets_opened: true,
    }
}

fn resolve_entry(vault: &Vault, seq: Option<u64>) -> Result<(u64, crate::vault::SnapshotEntry)> {
    let seq = seq
        .or_else(|| vault.latest().map(|entry| entry.seq))
        .ok_or(VaultError::SnapshotNotFound(0))?;
    let entry = vault
        .snapshots()
        .iter()
        .find(|entry| entry.seq == seq)
        .cloned()
        .ok_or(VaultError::SnapshotNotFound(seq))?;
    Ok((seq, entry))
}

/// Run the clean-room orchestration against `vault`.
///
/// # Errors
///
/// Returns an error for an invalid profile, a missing snapshot, a
/// restored byte estimate above `max_restore_bytes`, or an I/O failure.
#[allow(clippy::too_many_lines)]
pub fn run_cleanroom(vault: &mut Vault, opts: &CleanRoomOptions) -> Result<CleanRoomReport> {
    opts.profile.validate()?;
    let started_ms = if opts.now_ms == 0 {
        vault.clock_ms()
    } else {
        opts.now_ms
    };
    let wall_start = Instant::now();
    let (seq, entry) = resolve_entry(vault, opts.seq)?;
    let listing = vault.restore_listing(seq)?;
    let estimated_bytes: u64 = listing
        .rows
        .iter()
        .filter(|row| row.kind == NodeKind::File)
        .map(|row| row.size)
        .sum();
    let estimated_files = listing
        .rows
        .iter()
        .filter(|row| row.kind == NodeKind::File)
        .count();
    if let Some(limit) = opts.profile.max_restore_bytes {
        if estimated_bytes > limit {
            return Err(VaultError::InvalidInput(format!(
                "cleanroom: snapshot #{seq} restores {estimated_bytes} byte(s), above max_restore_bytes {limit}"
            )));
        }
    }
    let isolation = isolation_for(&opts.profile);
    let mut steps = vec![
        CleanRoomStep {
            name: "profile".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "profile `{}` target {} network {}",
                opts.profile.name,
                opts.profile.target.as_str(),
                isolation.network
            ),
        },
        CleanRoomStep {
            name: "estimate".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "{estimated_files} file(s), {estimated_bytes} byte(s) to restore into the isolated target"
            ),
        },
    ];
    if opts.dry_run {
        let finished_ms = vault.clock_ms().max(started_ms);
        steps.push(CleanRoomStep {
            name: "dry-run".to_string(),
            status: "planned".to_string(),
            detail: "no sandbox was created and nothing was restored".to_string(),
        });
        return Ok(CleanRoomReport {
            version: CLEANROOM_REPORT_VERSION,
            profile: opts.profile.clone(),
            target: opts.profile.target,
            source: opts.source_label.clone(),
            snapshot: seq,
            snapshot_created_ms: entry.created_ms,
            started_ms,
            finished_ms,
            duration_ms: u64::try_from(wall_start.elapsed().as_millis()).unwrap_or(u64::MAX),
            dry_run: true,
            isolation,
            restored: RestoreSummary::default(),
            bytes_restored: 0,
            files_restored: 0,
            drift: DriftReport::default(),
            scan: None,
            drill: None,
            launch: launch_plan(&opts.profile, Path::new("<dry-run>"), None),
            steps,
            scratch_cleaned: true,
            scratch_path: None,
            error: None,
            passed: false,
        });
    }
    let scratch = drill::create_scratch(
        vault.dir(),
        opts.profile.scratch_parent.as_deref(),
        started_ms,
    )?;
    let guard = drill::ScratchGuard::new(scratch.clone());
    let root = scratch.join("root");
    let mut error: Option<String> = None;
    let mut prepared: Option<(String, String)> = None;
    let run_result =
        (|| -> Result<(RestoreSummary, DriftReport, RestoreTargetScan, Option<DrillReport>)> {
        // QEMU target: prepare the bootable image (pure Rust export).
        if opts.profile.target == CleanRoomTarget::QemuVm {
            let image_path = scratch.join("image.qcow2");
            let exported = export_vm_image(
                vault,
                seq,
                &image_path,
                &VmExportOptions {
                    format: VmImageFormat::Qcow2,
                    initramfs: None,
                    busybox: None,
                    overwrite: true,
                },
            )?;
            if !exported.erofs_verified {
                return Err(VaultError::Corrupt(
                    "cleanroom: QEMU image EROFS self-verification failed".to_string(),
                ));
            }
            prepared = Some((
                image_path.to_string_lossy().to_string(),
                exported.sha256.clone(),
            ));
            steps.push(CleanRoomStep {
                name: "prepare-image".to_string(),
                status: "ok".to_string(),
                detail: format!(
                    "prepared {} ({} byte(s), EROFS verified, sha256 {})",
                    image_path.display(),
                    exported.file_size,
                    exported.sha256
                ),
            });
        }
        let restore_opts = RestoreOptions {
            overwrite: opts.overwrite,
            fidelity: FidelityMode::Off,
        };
        let restored = vault.restore_with(seq, None, &root, &restore_opts)?;
        steps.push(CleanRoomStep {
            name: "restore".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "restored {} regular file(s), {} byte(s)",
                restored.files, restored.bytes
            ),
        });
        let drift = verify_drift(
            vault,
            seq,
            &root,
            &opts.profile,
            opts.seed,
            opts.drift_sample,
        )?;
        steps.push(CleanRoomStep {
            name: "drift".to_string(),
            status: if drift.drift { "failed" } else { "ok" }.to_string(),
            detail: format!(
                "{} expected / {} restored file(s); sample {}/{} content-verified; missing {}, unexpected {}, size {}, content {}",
                drift.files_expected,
                drift.files_restored,
                drift.sample_matched,
                drift.sample_checked,
                drift.missing.len(),
                drift.unexpected.len(),
                drift.size_mismatch.len(),
                drift.content_mismatch.len()
            ),
        });
        let scan = anomaly::scan_restore_target(&root, &AnomalyThresholds::default())?;
        steps.push(CleanRoomStep {
            name: "scan".to_string(),
            status: if scan.safe { "ok" } else { "failed" }.to_string(),
            detail: format!(
                "{} file(s) scanned; {} suspicious extension(s), {} high-entropy file(s)",
                scan.files, scan.suspicious_extensions, scan.high_entropy_files
            ),
        });
        let drill_report = if opts.profile.drill {
            let drill_opts = DrillOptions {
                seq: Some(seq),
                seed: opts.seed,
                sample_count: drill::DEFAULT_DRILL_SAMPLE,
                scratch_parent: opts.profile.scratch_parent.clone(),
                keep_scratch: false,
                rpo_target_ms: opts.rpo_target_ms,
                rto_target_ms: opts.rto_target_ms,
            };
            let report = drill::run_drill(vault, &drill_opts)?;
            steps.push(CleanRoomStep {
                name: "drill".to_string(),
                status: if report.passed { "ok" } else { "failed" }.to_string(),
                detail: format!(
                    "{}/{} sampled file(s) verified, EROFS {}, RTO {} ms (target {}), RPO age {} ms (target {})",
                    report.files_passed,
                    report.files_selected,
                    if report.erofs_verified { "ok" } else { "FAILED" },
                    report.rto_ms,
                    report
                        .rto_target_ms
                        .map_or_else(|| "none".to_string(), |target| target.to_string()),
                    report.rpo_age_ms,
                    report
                        .rpo_target_ms
                        .map_or_else(|| "none".to_string(), |target| target.to_string()),
                ),
            });
            Some(report)
        } else {
            steps.push(CleanRoomStep {
                name: "drill".to_string(),
                status: "skipped".to_string(),
                detail: "drill disabled in profile".to_string(),
            });
            None
        };
        Ok((
            RestoreSummary::from_report(&restored),
            drift,
            scan,
            drill_report,
        ))
    })();
    let (restored, drift, scan, drill_report) = match run_result {
        Ok(values) => values,
        Err(failure) => {
            error = Some(failure.to_string());
            steps.push(CleanRoomStep {
                name: "failed".to_string(),
                status: "failed".to_string(),
                detail: failure.to_string(),
            });
            (
                RestoreSummary::default(),
                DriftReport::default(),
                RestoreTargetScan::default(),
                None,
            )
        }
    };
    let launch = launch_plan(
        &opts.profile,
        &root,
        prepared
            .as_ref()
            .map(|(path, sha)| (path.as_str(), sha.as_str())),
    );
    steps.push(CleanRoomStep {
        name: "launch-plan".to_string(),
        status: if launch.executed { "ok" } else { "planned" }.to_string(),
        detail: launch
            .honest_skip
            .clone()
            .unwrap_or_else(|| "restored in-process into the isolated sandbox".to_string()),
    });
    let (scratch_cleaned, scratch_path, cleanup_error) = if opts.profile.keep_scratch {
        let kept = guard.keep();
        steps.push(CleanRoomStep {
            name: "teardown".to_string(),
            status: "ok".to_string(),
            detail: format!("sandbox kept at {}", kept.display()),
        });
        (false, Some(kept.to_string_lossy().to_string()), None)
    } else {
        match guard.cleanup() {
            Ok(()) => {
                steps.push(CleanRoomStep {
                    name: "teardown".to_string(),
                    status: "ok".to_string(),
                    detail: "sandbox removed".to_string(),
                });
                (true, None, None)
            }
            Err(failure) => {
                let message = format!("sandbox cleanup failed: {failure}");
                steps.push(CleanRoomStep {
                    name: "teardown".to_string(),
                    status: "failed".to_string(),
                    detail: message.clone(),
                });
                (false, None, Some(message))
            }
        }
    };
    if let Some(cleanup) = cleanup_error {
        if let Some(existing) = error.as_mut() {
            existing.push_str("; ");
            existing.push_str(&cleanup);
        } else {
            error = Some(cleanup);
        }
    }
    let drill_ok = drill_report.as_ref().is_none_or(|report| report.passed);
    let passed = error.is_none()
        && !drift.drift
        && scan.safe
        && drill_ok
        && (opts.profile.keep_scratch || scratch_cleaned);
    let finished_ms = vault.clock_ms().max(started_ms);
    Ok(CleanRoomReport {
        version: CLEANROOM_REPORT_VERSION,
        profile: opts.profile.clone(),
        target: opts.profile.target,
        source: opts.source_label.clone(),
        snapshot: seq,
        snapshot_created_ms: entry.created_ms,
        started_ms,
        finished_ms,
        duration_ms: u64::try_from(wall_start.elapsed().as_millis()).unwrap_or(u64::MAX),
        dry_run: false,
        isolation,
        bytes_restored: restored.bytes,
        files_restored: restored.files,
        restored,
        drift,
        scan: Some(scan),
        drill: drill_report,
        launch,
        steps,
        scratch_cleaned,
        scratch_path,
        error,
        passed,
    })
}

/// Render a clean-room report as deterministic Markdown.
#[must_use]
pub fn render_markdown(report: &CleanRoomReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Limnium clean-room recovery report\n");
    let _ = writeln!(
        out,
        "- **Result**: {}\n- **Profile**: `{}` ({})\n- **Source**: `{}`\n- **Snapshot**: #{}\n- **Started**: {}\n- **Duration**: {} ms\n- **Isolation**: network `{}` ({}){}\n",
        if report.passed {
            "PASS"
        } else if report.dry_run {
            "DRY-RUN"
        } else {
            "FAIL"
        },
        report.profile.name,
        report.target.as_str(),
        report.source,
        report.snapshot,
        crate::civil_time::iso8601_utc(report.started_ms),
        report.duration_ms,
        report.isolation.network,
        report.isolation.mechanism,
        report
            .isolation
            .host
            .as_deref()
            .map_or_else(String::new, |host| format!(", host `{host}`")),
    );
    out.push_str("## Steps\n\n| Step | Status | Detail |\n|---|---|---|\n");
    for step in &report.steps {
        let _ = writeln!(out, "| {} | {} | {} |", step.name, step.status, step.detail);
    }
    out.push_str("\n## Drift verification\n\n");
    let _ = writeln!(
        out,
        "- Expected {} file(s) ({} bytes); restored {} file(s) ({} bytes)\n- Missing: {}\n- Unexpected: {}\n- Size mismatch: {}\n- Content mismatch: {}\n- Sample content-verified: {}/{}\n- Drift: {}\n",
        report.drift.files_expected,
        report.drift.bytes_expected,
        report.drift.files_restored,
        report.drift.bytes_restored,
        report.drift.missing.len(),
        report.drift.unexpected.len(),
        report.drift.size_mismatch.len(),
        report.drift.content_mismatch.len(),
        report.drift.sample_matched,
        report.drift.sample_checked,
        if report.drift.drift { "yes" } else { "no" },
    );
    if let Some(scan) = &report.scan {
        out.push_str("## Restored-tree scan\n\n");
        let _ = writeln!(
            out,
            "- Files scanned: {}\n- Suspicious extensions: {}\n- High-entropy files: {}\n- Safe: {}\n",
            scan.files,
            scan.suspicious_extensions,
            scan.high_entropy_files,
            if scan.safe { "yes" } else { "no" },
        );
    }
    if let Some(drill) = &report.drill {
        out.push_str("## Attestation drill\n\n");
        let _ = writeln!(
            out,
            "- Passed: {}\n- Files {}/{} verified\n- RTO {} ms; RPO age {} ms\n- EROFS verified: {}\n",
            if drill.passed { "yes" } else { "no" },
            drill.files_passed,
            drill.files_selected,
            drill.rto_ms,
            drill.rpo_age_ms,
            if drill.erofs_verified { "yes" } else { "no" },
        );
    }
    out.push_str("## Launch plan\n\n");
    let _ = writeln!(
        out,
        "- Target: `{}`\n- Executed in-process: {}\n- Executable: {}\n- Args: `{}`\n",
        report.launch.target,
        report.launch.executed,
        report.launch.executable.as_deref().unwrap_or("none"),
        report.launch.args.join(" "),
    );
    if let Some(note) = &report.launch.honest_skip {
        let _ = writeln!(out, "- Honest skip: {note}\n");
    }
    if let Some(error) = &report.error {
        let _ = writeln!(out, "## Error\n\n{error}\n");
    }
    out
}
