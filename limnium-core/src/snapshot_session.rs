//! Crash-consistent capture sessions (#195, #194) — snapshot providers.
//!
//! On macOS a source can be snapshotted before it is read through the
//! APFS local-snapshot hook (#93). On Linux a source can be snapshotted
//! through the providers below so open databases and VM images are
//! captured from a point-in-time-consistent filesystem view:
//!
//! * `btrfs` — read-only subvolume snapshot via the
//!   `BTRFS_IOC_SNAP_CREATE` ioctl (`libc`, audited `unsafe`); requires
//!   the source to be a btrfs subvolume and `CAP_SYS_ADMIN` / root;
//! * `zfs:<cmd>` — `zfs snapshot <dataset>@<name>` / `destroy` through
//!   the configured helper binary (default `zfs`), reading the snapshot
//!   under `<mountpoint>/.zfs/snapshot/<name>/<relative path>`;
//! * `lvm:<cmd>` — explicit user-configured helper command contract:
//!   `<cmd> snapshot <source> <name>` prints the mounted read-only
//!   snapshot path, `<cmd> release <path>` tears it down.
//!
//! On Windows a source is snapshotted through a Volume Shadow Copy
//! (`IVssBackupComponents`, `vssapi.dll`, audited `unsafe`) so open and
//! exclusively locked files are read from the shadow device object.
//!
//! Policy `sources.<n>.linux.snapshot` (or `--linux-snapshot`):
//! `auto` (probe the filesystem type on Linux; fall back to live reads
//! when not snapshottable), `btrfs`, `zfs:<cmd>`, `lvm:<cmd>`, or `off`
//! (default off outside Linux). `auto` falls back to live reads on
//! failure; an explicitly requested provider fails the snapshot rather
//! than silently reading torn live data. Policy `sources.<n>.windows.vss`
//! (or `--windows-vss`): `required`, `preferred` (default on Windows;
//! falls back to live reads and lists locked files), or `off`. The
//! outcome is recorded in the snapshot's catalog entry as
//! `snapshot_session` (`provider`, `status`, `detail`, plus `vss: true`
//! and the shadow-copy ids for VSS).

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

/// `sources.<n>.linux` configuration block: crash-consistency snapshot
/// policy on Linux (#195).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxSnapshotConfig {
    /// `auto` | `btrfs` | `zfs:<cmd>` | `lvm:<cmd>` | `off`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
}

/// Parsed Linux crash-consistency snapshot policy (#195).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotPolicy {
    /// Live reads only (no snapshot session).
    Off,
    /// Probe the source filesystem; fall back to live reads.
    Auto,
    /// btrfs subvolume snapshot via ioctl.
    Btrfs,
    /// ZFS snapshot through `<cmd>` (default `zfs`).
    Zfs(String),
    /// Explicit LVM helper command (`snapshot`/`release` contract).
    Lvm(String),
}

impl SnapshotPolicy {
    /// Parse `auto`, `btrfs`, `zfs:<cmd>`, `lvm:<cmd>`, `off`
    /// (case-insensitive; bare `zfs`/`lvm` default the command).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for an unknown policy or an
    /// empty helper command.
    pub fn parse(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        let lower = trimmed.to_ascii_lowercase();
        let policy = match lower.as_str() {
            "off" | "none" | "disabled" => SnapshotPolicy::Off,
            "auto" => SnapshotPolicy::Auto,
            "btrfs" => SnapshotPolicy::Btrfs,
            "zfs" => SnapshotPolicy::Zfs("zfs".to_string()),
            "lvm" => SnapshotPolicy::Lvm("lvm".to_string()),
            _ => {
                if let Some(command) = trimmed
                    .strip_prefix("zfs:")
                    .or_else(|| trimmed.strip_prefix("ZFS:"))
                {
                    let command = command.trim();
                    if command.is_empty() {
                        return Err(VaultError::InvalidInput(
                            "linux snapshot policy `zfs:` needs a helper command".to_string(),
                        ));
                    }
                    SnapshotPolicy::Zfs(command.to_string())
                } else if let Some(command) = trimmed
                    .strip_prefix("lvm:")
                    .or_else(|| trimmed.strip_prefix("LVM:"))
                {
                    let command = command.trim();
                    if command.is_empty() {
                        return Err(VaultError::InvalidInput(
                            "linux snapshot policy `lvm:` needs a helper command".to_string(),
                        ));
                    }
                    SnapshotPolicy::Lvm(command.to_string())
                } else {
                    return Err(VaultError::InvalidInput(format!(
                        "unknown linux snapshot policy `{text}` (expected auto, btrfs, zfs:<cmd>, lvm:<cmd>, or off)"
                    )));
                }
            }
        };
        Ok(policy)
    }

    /// Canonical policy spelling.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            SnapshotPolicy::Off => "off".to_string(),
            SnapshotPolicy::Auto => "auto".to_string(),
            SnapshotPolicy::Btrfs => "btrfs".to_string(),
            SnapshotPolicy::Zfs(command) => format!("zfs:{command}"),
            SnapshotPolicy::Lvm(command) => format!("lvm:{command}"),
        }
    }
}

/// Resolve a configured policy string (`None` = platform default: `auto`
/// on Linux, `off` elsewhere).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for a malformed setting.
pub fn resolve_policy(setting: Option<&str>) -> Result<SnapshotPolicy> {
    match setting.map(str::trim).filter(|text| !text.is_empty()) {
        Some(text) => SnapshotPolicy::parse(text),
        None => Ok(default_policy()),
    }
}

/// Default policy when none is configured.
#[must_use]
pub fn default_policy() -> SnapshotPolicy {
    if cfg!(target_os = "linux") {
        SnapshotPolicy::Auto
    } else {
        SnapshotPolicy::Off
    }
}

/// `sources.<n>.windows` configuration block: crash-consistency snapshot
/// policy on Windows (#194).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsSnapshotConfig {
    /// `required` | `preferred` | `off`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vss: Option<String>,
}

/// Parsed Windows VSS crash-consistency policy (#194).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsVssPolicy {
    /// Live reads only (no VSS shadow copy).
    Off,
    /// Try VSS; fall back to live reads and list locked files on failure.
    Preferred,
    /// VSS must succeed or the snapshot fails.
    Required,
}

impl WindowsVssPolicy {
    /// Parse `required`, `preferred`, or `off` (case-insensitive).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for an unknown policy.
    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Ok(WindowsVssPolicy::Off),
            "preferred" | "prefer" => Ok(WindowsVssPolicy::Preferred),
            "required" | "require" => Ok(WindowsVssPolicy::Required),
            _ => Err(VaultError::InvalidInput(format!(
                "unknown windows vss policy `{text}` (expected required, preferred, or off)"
            ))),
        }
    }

    /// Canonical policy spelling.
    #[must_use]
    pub fn describe(&self) -> &'static str {
        match self {
            WindowsVssPolicy::Off => "off",
            WindowsVssPolicy::Preferred => "preferred",
            WindowsVssPolicy::Required => "required",
        }
    }
}

/// Resolve a configured Windows VSS policy (`None` = default: `preferred`
/// on Windows, `off` elsewhere).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for a malformed setting.
pub fn resolve_windows_policy(setting: Option<&str>) -> Result<WindowsVssPolicy> {
    match setting.map(str::trim).filter(|text| !text.is_empty()) {
        Some(text) => WindowsVssPolicy::parse(text),
        None => Ok(default_windows_policy()),
    }
}

/// Default Windows VSS policy when none is configured.
#[must_use]
pub fn default_windows_policy() -> WindowsVssPolicy {
    if cfg!(target_os = "windows") {
        WindowsVssPolicy::Preferred
    } else {
        WindowsVssPolicy::Off
    }
}

/// Recorded in `SnapshotEntry.snapshot_session` (#195, #194).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSessionRecord {
    /// `off`, `live`, `btrfs`, `zfs`, `lvm`, or `vss`.
    pub provider: String,
    /// `disabled`, `created`, or `fallback`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Whether the snapshot read from a Windows VSS shadow copy (#194).
    /// Omitted when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub vss: bool,
    /// VSS shadow copy GUID (`VSS_SNAPSHOT_PROP.m_SnapshotId`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_copy_id: Option<String>,
    /// VSS snapshot set GUID (`VSS_SNAPSHOT_PROP.m_SnapshotSetId`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_set_id: Option<String>,
    /// VSS shadow device object the snapshot read from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_device: Option<String>,
    /// Preflight-found files that refused a live read (Windows locked
    /// files); empty when none were found or not scanned.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locked_files: Vec<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// Captured result of one external helper command (test-injectable).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Injectable helper-command runner (zfs / lvm providers).
pub trait SessionRunner {
    /// Run one helper command.
    fn run(&self, program: &str, args: &[&str]) -> std::io::Result<CommandOutput>;
}

/// Production runner using the OS process API.
pub struct SystemRunner;

impl SessionRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> std::io::Result<CommandOutput> {
        let output = Command::new(program).args(args).output()?;
        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum Release {
    Btrfs {
        parent: PathBuf,
        name: String,
    },
    Command {
        program: String,
        args: Vec<String>,
    },
    #[cfg(target_os = "windows")]
    Vss(vss::VssHandle),
}

/// An open capture session: [`Self::read_path`] is the point-in-time
/// path the snapshot should read; [`Self::finish`] (or drop) releases
/// the underlying snapshot.
pub struct SnapshotSession {
    read_path: PathBuf,
    record: SnapshotSessionRecord,
    release: Option<Release>,
    finished: bool,
}

impl SnapshotSession {
    /// Path the snapshot should read.
    #[must_use]
    pub fn read_path(&self) -> &Path {
        &self.read_path
    }

    /// The session outcome recorded in snapshot metadata.
    #[must_use]
    pub fn record(&self) -> &SnapshotSessionRecord {
        &self.record
    }

    /// Release the snapshot using the production runner.
    #[must_use]
    pub fn finish(self) -> SnapshotSessionRecord {
        self.finish_with(&SystemRunner)
    }

    /// Release the snapshot using an injected runner.
    #[must_use]
    pub fn finish_with(mut self, runner: &dyn SessionRunner) -> SnapshotSessionRecord {
        self.release_with(runner, true);
        self.finished = true;
        self.record.clone()
    }

    fn release_with(&mut self, runner: &dyn SessionRunner, complete: bool) {
        #[cfg(not(target_os = "windows"))]
        let _ = complete;
        let Some(release) = self.release.take() else {
            return;
        };
        match release {
            Release::Btrfs { parent, name } => {
                #[cfg(target_os = "linux")]
                {
                    if let Err(error) = linux::destroy_btrfs(&parent, &name) {
                        self.record.detail = Some(format!(
                            "{}; snapshot cleanup failed: {error}",
                            self.record.detail.as_deref().unwrap_or("btrfs snapshot")
                        ));
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (parent, name);
                }
            }
            Release::Command { program, args } => {
                let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
                if let Err(error) = runner.run(&program, &borrowed) {
                    self.record.detail = Some(format!(
                        "{}; snapshot cleanup failed: {error}",
                        self.record.detail.as_deref().unwrap_or("snapshot")
                    ));
                }
            }
            #[cfg(target_os = "windows")]
            Release::Vss(handle) => {
                if let Err(error) = handle.finish(complete) {
                    self.record.detail = Some(format!(
                        "{}; vss cleanup failed: {error}",
                        self.record.detail.as_deref().unwrap_or("vss snapshot")
                    ));
                }
            }
        }
    }
}

impl std::fmt::Debug for SnapshotSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotSession")
            .field("read_path", &self.read_path)
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

impl Drop for SnapshotSession {
    fn drop(&mut self) {
        if !self.finished {
            self.release_with(&SystemRunner, false);
        }
    }
}

fn live_session(
    source: &Path,
    provider: &str,
    status: &str,
    detail: Option<String>,
) -> SnapshotSession {
    SnapshotSession {
        read_path: source.to_path_buf(),
        record: SnapshotSessionRecord {
            provider: provider.to_string(),
            status: status.to_string(),
            detail,
            ..SnapshotSessionRecord::default()
        },
        release: None,
        finished: false,
    }
}

/// Begin a Windows VSS snapshot session for `source` under `policy`.
///
/// `Off` returns a live session; `Preferred` tries a VSS shadow copy and
/// falls back to live reads (recording any locked files found by a
/// preflight walk); `Required` fails the snapshot when VSS is unavailable
/// or fails.
///
/// # Errors
///
/// Returns an error when `Required` is configured and VSS fails or the
/// platform is not Windows.
pub fn begin_windows(
    source: &Path,
    policy: &WindowsVssPolicy,
    now_ms: u64,
) -> Result<SnapshotSession> {
    match policy {
        WindowsVssPolicy::Off => Ok(live_session(source, "off", "disabled", None)),
        WindowsVssPolicy::Preferred => Ok(begin_windows_preferred(source, now_ms)),
        WindowsVssPolicy::Required => {
            begin_vss_entry(source, now_ms).map_err(|error| explicit_error("vss", error))
        }
    }
}

fn begin_windows_preferred(source: &Path, now_ms: u64) -> SnapshotSession {
    #[cfg(target_os = "windows")]
    {
        let _ = now_ms;
        match vss::begin_vss(source) {
            Ok(session) => session,
            Err(error) => {
                let locked = preflight_locked_files(source);
                let mut detail = format!("vss snapshot unavailable: {error}");
                if !locked.is_empty() {
                    detail = format!(
                        "{detail}; preflight found {} locked file(s): {}",
                        locked.len(),
                        locked.join(", ")
                    );
                }
                let mut session = live_session(source, "live", "fallback", Some(detail));
                session.record.locked_files = locked;
                session
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = now_ms;
        let mut session = live_session(
            source,
            "live",
            "fallback",
            Some("VSS snapshot sessions are Windows-only; live read".to_string()),
        );
        session.record.locked_files = preflight_locked_files(source);
        session
    }
}

fn begin_vss_entry(source: &Path, now_ms: u64) -> Result<SnapshotSession> {
    #[cfg(target_os = "windows")]
    {
        let _ = now_ms;
        vss::begin_vss(source)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (source, now_ms);
        Err(VaultError::InvalidInput(
            "vss snapshot sessions are only supported on Windows".to_string(),
        ))
    }
}

/// Preflight: list files under `source` that currently refuse a live
/// read because they are exclusively locked or access-denied (Windows
/// sharing-violation preflight, bounded walk). Empty on other platforms.
#[must_use]
pub fn preflight_locked_files(source: &Path) -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        vss::preflight_locked_files(source)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = source;
        Vec::new()
    }
}

/// Begin a snapshot session for `source` under `policy`.
///
/// `Off` returns a live session; `Auto` probes the filesystem on Linux
/// and falls back to live reads when the snapshot provider fails; an
/// explicitly requested provider fails the snapshot on error.
///
/// # Errors
///
/// Returns an error when an explicit provider is unavailable or fails
/// (privilege, missing dataset, helper command failure, unsupported
/// platform).
pub fn begin(
    source: &Path,
    policy: &SnapshotPolicy,
    runner: &dyn SessionRunner,
    now_ms: u64,
) -> Result<SnapshotSession> {
    match policy {
        SnapshotPolicy::Off => Ok(live_session(source, "off", "disabled", None)),
        SnapshotPolicy::Auto => Ok(begin_auto(source, runner, now_ms)),
        SnapshotPolicy::Btrfs => begin_btrfs_entry(source, now_ms),
        SnapshotPolicy::Zfs(command) => {
            begin_zfs(source, command, runner, now_ms).map_err(|error| explicit_error("zfs", error))
        }
        SnapshotPolicy::Lvm(command) => {
            begin_lvm(source, command, runner, now_ms).map_err(|error| explicit_error("lvm", error))
        }
    }
}

fn explicit_error(provider: &str, error: VaultError) -> VaultError {
    match error {
        VaultError::InvalidInput(message) => {
            VaultError::InvalidInput(format!("{provider} snapshot session: {message}"))
        }
        other => VaultError::Corrupt(format!("{provider} snapshot session failed: {other}")),
    }
}

fn begin_btrfs_entry(source: &Path, now_ms: u64) -> Result<SnapshotSession> {
    #[cfg(target_os = "linux")]
    {
        linux::begin_btrfs(source, now_ms)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (source, now_ms);
        Err(VaultError::InvalidInput(
            "btrfs snapshot sessions are only supported on Linux".to_string(),
        ))
    }
}

fn begin_auto(source: &Path, runner: &dyn SessionRunner, now_ms: u64) -> SnapshotSession {
    #[cfg(target_os = "linux")]
    {
        match linux::detect_filesystem(source) {
            Ok(linux::DetectedFs::Btrfs) => match linux::begin_btrfs(source, now_ms) {
                Ok(session) => session,
                Err(error) => live_session(
                    source,
                    "live",
                    "fallback",
                    Some(format!("btrfs snapshot unavailable: {error}")),
                ),
            },
            Ok(linux::DetectedFs::Zfs) => match begin_zfs(source, "zfs", runner, now_ms) {
                Ok(session) => session,
                Err(error) => live_session(
                    source,
                    "live",
                    "fallback",
                    Some(format!("zfs snapshot unavailable: {error}")),
                ),
            },
            Ok(linux::DetectedFs::Other) => live_session(
                source,
                "live",
                "fallback",
                Some("filesystem is not snapshottable (auto policy)".to_string()),
            ),
            Err(error) => live_session(
                source,
                "live",
                "fallback",
                Some(format!("filesystem detection failed: {error}")),
            ),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (runner, now_ms);
        live_session(
            source,
            "live",
            "fallback",
            Some("snapshot sessions are Linux-only; live read".to_string()),
        )
    }
}

fn begin_zfs(
    source: &Path,
    command: &str,
    runner: &dyn SessionRunner,
    now_ms: u64,
) -> Result<SnapshotSession> {
    let list = runner
        .run(
            command,
            &[
                "list",
                "-H",
                "-p",
                "-o",
                "name,mountpoint",
                "-t",
                "filesystem",
            ],
        )
        .map_err(|error| {
            VaultError::InvalidInput(format!("cannot run `{command} list`: {error}"))
        })?;
    if !list.success {
        return Err(VaultError::Corrupt(format!(
            "`{command} list` failed: {}",
            list.stderr.trim()
        )));
    }
    let source_text = source.to_string_lossy().replace('\\', "/");
    let mut best: Option<(String, String)> = None;
    for line in list.stdout.lines() {
        let mut parts = line.split('\t');
        let Some(dataset) = parts.next().map(str::trim).filter(|text| !text.is_empty()) else {
            continue;
        };
        let Some(mountpoint) = parts.next().map(str::trim).filter(|text| !text.is_empty()) else {
            continue;
        };
        let mountpoint_norm = mountpoint.replace('\\', "/");
        let mountpoint_trimmed = mountpoint_norm.trim_end_matches('/');
        let matches = if mountpoint_trimmed.is_empty() {
            source_text.starts_with('/')
        } else {
            source_text == mountpoint_trimmed
                || source_text.starts_with(&format!("{mountpoint_trimmed}/"))
        };
        if matches
            && best
                .as_ref()
                .is_none_or(|(_, current)| mountpoint.len() > current.len())
        {
            best = Some((dataset.to_string(), mountpoint.to_string()));
        }
    }
    let (dataset, mountpoint) = best.ok_or_else(|| {
        VaultError::InvalidInput(format!(
            "no ZFS filesystem contains source {}",
            source.display()
        ))
    })?;
    let snapshot_name = format!("limnium-{}-{now_ms}", std::process::id());
    let full = format!("{dataset}@{snapshot_name}");
    let created = runner.run(command, &["snapshot", &full]).map_err(|error| {
        VaultError::InvalidInput(format!("cannot run `{command} snapshot`: {error}"))
    })?;
    if !created.success {
        return Err(VaultError::Corrupt(format!(
            "`{command} snapshot {full}` failed: {}",
            created.stderr.trim()
        )));
    }
    let mount_path = PathBuf::from(&mountpoint);
    let relative = source
        .strip_prefix(&mount_path)
        .unwrap_or_else(|_| Path::new(""));
    let read_path = mount_path
        .join(".zfs")
        .join("snapshot")
        .join(&snapshot_name)
        .join(relative);
    Ok(SnapshotSession {
        read_path,
        record: SnapshotSessionRecord {
            provider: "zfs".to_string(),
            status: "created".to_string(),
            detail: Some(format!("zfs snapshot {full}")),
            ..SnapshotSessionRecord::default()
        },
        release: Some(Release::Command {
            program: command.to_string(),
            args: vec!["destroy".to_string(), full],
        }),
        finished: false,
    })
}

fn begin_lvm(
    source: &Path,
    command: &str,
    runner: &dyn SessionRunner,
    now_ms: u64,
) -> Result<SnapshotSession> {
    let snapshot_name = format!("limnium-{}-{now_ms}", std::process::id());
    let source_text = source.to_string_lossy().to_string();
    let created = runner
        .run(command, &["snapshot", &source_text, &snapshot_name])
        .map_err(|error| {
            VaultError::InvalidInput(format!("cannot run `{command} snapshot`: {error}"))
        })?;
    if !created.success {
        return Err(VaultError::Corrupt(format!(
            "`{command} snapshot {source_text} {snapshot_name}` failed: {}",
            created.stderr.trim()
        )));
    }
    let snapshot_path = created
        .stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| {
            VaultError::Corrupt(format!(
                "`{command} snapshot` printed no read-only snapshot path"
            ))
        })?;
    Ok(SnapshotSession {
        read_path: PathBuf::from(snapshot_path),
        record: SnapshotSessionRecord {
            provider: "lvm".to_string(),
            status: "created".to_string(),
            detail: Some(format!("lvm snapshot {snapshot_name} at {snapshot_path}")),
            ..SnapshotSessionRecord::default()
        },
        release: Some(Release::Command {
            program: command.to_string(),
            args: vec!["release".to_string(), snapshot_path.to_string()],
        }),
        finished: false,
    })
}

#[cfg(target_os = "linux")]
mod linux {
    #![allow(unsafe_code)]

    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;

    use super::{Release, SnapshotSession, SnapshotSessionRecord};
    use crate::error::{Result, VaultError};

    const BTRFS_SUPER_MAGIC: libc::c_long = 0x9123_683E;
    const ZFS_SUPER_MAGIC: libc::c_long = 0x2FC1_2FC1;
    const BTRFS_IOCTL_MAGIC: u64 = 0x94;
    const BTRFS_IOC_SNAP_CREATE_NR: u64 = 1;
    const BTRFS_IOC_SNAP_DESTROY_NR: u64 = 15;

    const fn iow(magic: u64, nr: u64, size: usize) -> libc::c_ulong {
        ((1u64 << 30) | ((size as u64) << 16) | (magic << 8) | nr) as libc::c_ulong
    }

    const BTRFS_IOC_SNAP_CREATE: libc::c_ulong =
        iow(BTRFS_IOCTL_MAGIC, BTRFS_IOC_SNAP_CREATE_NR, 4096);
    const BTRFS_IOC_SNAP_DESTROY: libc::c_ulong =
        iow(BTRFS_IOCTL_MAGIC, BTRFS_IOC_SNAP_DESTROY_NR, 4096);

    #[repr(C)]
    struct BtrfsIoctlVolArgs {
        fd: i64,
        name: [u8; 4088],
    }

    /// Filesystem type detected for `auto`.
    pub(super) enum DetectedFs {
        Btrfs,
        Zfs,
        Other,
    }

    pub(super) fn detect_filesystem(source: &Path) -> Result<DetectedFs> {
        if !source.is_dir() {
            return Ok(DetectedFs::Other);
        }
        let c_path = CString::new(source.as_os_str().as_bytes())
            .map_err(|_| VaultError::InvalidInput("source path contains a NUL byte".to_string()))?;
        let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `c_path` is a valid NUL-terminated path and `buf` is a
        // properly aligned `statfs` buffer; statfs writes only into it.
        let rc = unsafe { libc::statfs(c_path.as_ptr(), buf.as_mut_ptr()) };
        if rc != 0 {
            return Ok(DetectedFs::Other);
        }
        // SAFETY: statfs returned 0, so the buffer is initialized.
        let stat = unsafe { buf.assume_init() };
        let magic = stat.f_type;
        Ok(if magic == BTRFS_SUPER_MAGIC {
            DetectedFs::Btrfs
        } else if magic == ZFS_SUPER_MAGIC {
            DetectedFs::Zfs
        } else {
            DetectedFs::Other
        })
    }

    fn open_dir(path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)
    }

    fn vol_args(fd: i64, name: &str) -> Result<BtrfsIoctlVolArgs> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() >= 4088 || bytes.contains(&0) {
            return Err(VaultError::InvalidInput(format!(
                "invalid btrfs snapshot name `{name}`"
            )));
        }
        let mut args = BtrfsIoctlVolArgs {
            fd,
            name: [0u8; 4088],
        };
        args.name[..bytes.len()].copy_from_slice(bytes);
        Ok(args)
    }

    pub(super) fn begin_btrfs(source: &Path, now_ms: u64) -> Result<SnapshotSession> {
        if !source.is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "btrfs snapshot source {} is not a directory",
                source.display()
            )));
        }
        let parent = source.parent().ok_or_else(|| {
            VaultError::InvalidInput(
                "btrfs snapshot source has no parent directory to hold the snapshot".to_string(),
            )
        })?;
        let name = format!(".limnium-session-{}-{now_ms}", std::process::id());
        let source_dir = open_dir(source)?;
        let parent_dir = open_dir(parent)?;
        let mut args = vol_args(source_dir.as_raw_fd() as i64, &name)?;
        // SAFETY: both fds are open directory descriptors; `args` is a
        // live 4096-byte `btrfs_ioctl_vol_args` (fd + NUL-padded name).
        let rc =
            unsafe { libc::ioctl(parent_dir.as_raw_fd(), BTRFS_IOC_SNAP_CREATE, &raw mut args) };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            return Err(VaultError::Corrupt(format!(
                "btrfs snapshot ioctl failed for {} in {}: {error}",
                source.display(),
                parent.display()
            )));
        }
        Ok(SnapshotSession {
            read_path: parent.join(&name),
            record: SnapshotSessionRecord {
                provider: "btrfs".to_string(),
                status: "created".to_string(),
                detail: Some(format!("btrfs snapshot {name}")),
                ..SnapshotSessionRecord::default()
            },
            release: Some(Release::Btrfs {
                parent: parent.to_path_buf(),
                name,
            }),
            finished: false,
        })
    }

    pub(super) fn destroy_btrfs(parent: &Path, name: &str) -> Result<()> {
        let parent_dir = open_dir(parent)?;
        let mut args = vol_args(0, name)?;
        // SAFETY: `parent_dir` is an open directory fd and `args` is a
        // live `btrfs_ioctl_vol_args` naming the snapshot to destroy.
        let rc = unsafe {
            libc::ioctl(
                parent_dir.as_raw_fd(),
                BTRFS_IOC_SNAP_DESTROY,
                &raw mut args,
            )
        };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            return Err(VaultError::Corrupt(format!(
                "btrfs snapshot destroy failed for {name}: {error}"
            )));
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod vss {
    #![allow(unsafe_code)]
    // SAFETY-REVIEWED: this module is the core crate's single boundary to
    // the Windows Volume Shadow Copy Service (VSS). `unsafe` is limited
    // to: calling `CreateVssBackupComponentsInternal` /
    // `VssFreeSnapshotPropertiesInternal` exported by `vssapi.dll`;
    // dispatching the `IVssBackupComponents` COM vtable slots through a
    // `#[repr(C)]` layout matching the SDK's `vsbackup.h`; COM
    // initialization on the calling thread (balanced by
    // `CoUninitialize` in `ComInit::drop`); and reading NUL-terminated
    // UTF-16 strings owned by `VSS_SNAPSHOT_PROP` before freeing them.
    // Every interface pointer is null-checked and released exactly once
    // (`VssHandle::release` clears the pointer before dropping COM).

    use std::ffi::c_void;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    use windows::core::{Interface as _, GUID, HRESULT, PCWSTR};
    use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, RPC_E_TOO_LATE};
    use windows::Win32::Storage::FileSystem::GetVolumePathNameW;
    use windows::Win32::Storage::Vss::{
        IVssAsync, VSS_BT_COPY, VSS_CTX_BACKUP, VSS_SNAPSHOT_PROP, VSS_S_ASYNC_CANCELLED,
        VSS_S_ASYNC_FINISHED, VSS_S_ASYNC_PENDING,
    };
    use windows::Win32::System::Com::{
        CoInitializeEx, CoInitializeSecurity, CoUninitialize, COINIT_MULTITHREADED,
        EOAC_STATIC_CLOAKING, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
    };

    use super::{Release, SnapshotSession, SnapshotSessionRecord};
    use crate::error::{Result, VaultError};

    const VSS_E_SNAPSHOT_SET_IN_PROGRESS: HRESULT = HRESULT(0x8004_2316_u32 as _);
    const VSS_ASYNC_TIMEOUT_MS: u32 = 300_000;
    const VSS_SNAPSHOT_SET_RETRIES: u32 = 10;
    const PREFLIGHT_MAX_ENTRIES: usize = 50_000;
    const PREFLIGHT_MAX_LOCKED: usize = 64;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const VERBATIM_PREFIX: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
    const VERBATIM_UNC: [u16; 4] = [b'U' as u16, b'N' as u16, b'C' as u16, b'\\' as u16];

    #[link(name = "vssapi", kind = "raw-dylib")]
    extern "system" {
        fn CreateVssBackupComponentsInternal(ppbackup: *mut *mut c_void) -> HRESULT;
        fn VssFreeSnapshotPropertiesInternal(prop: *mut VSS_SNAPSHOT_PROP);
    }

    /// `IVssBackupComponents` vtable (`vsbackup.h`). Unused slots are
    /// placeholders so the named slots keep their ABI offsets: 0-2
    /// `IUnknown`, 3-4 writer components, 5 `InitializeForBackup`, 6
    /// `SetBackupState`, 9 `GatherWriterMetadata`, 12
    /// `FreeWriterMetadata`, 14 `PrepareForBackup`, 15 `AbortBackup`,
    /// 27 `BackupComplete`, 35 `SetContext`, 36 `StartSnapshotSet`, 37
    /// `AddToSnapshotSet`, 38 `DoSnapshotSet`, 42
    /// `GetSnapshotProperties`.
    #[repr(C)]
    #[allow(dead_code)]
    struct VssBackupComponentsVtbl {
        query_interface: usize,
        add_ref: usize,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_writer_components_count: usize,
        get_writer_components: usize,
        initialize_for_backup: unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT,
        set_backup_state: unsafe extern "system" fn(*mut c_void, i32, i32, i32, i32) -> HRESULT,
        initialize_for_restore: usize,
        set_restore_state: usize,
        gather_writer_metadata: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        get_writer_metadata_count: usize,
        get_writer_metadata: usize,
        free_writer_metadata: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        add_component: usize,
        prepare_for_backup: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        abort_backup: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        gather_writer_status: usize,
        get_writer_status_count: usize,
        free_writer_status: usize,
        get_writer_status: usize,
        set_backup_succeeded: usize,
        set_backup_options: usize,
        set_selected_for_restore: usize,
        set_restore_options: usize,
        set_additional_restores: usize,
        set_previous_backup_stamp: usize,
        save_as_xml: usize,
        backup_complete: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        add_alternative_location_mapping: usize,
        add_restore_subcomponent: usize,
        set_file_restore_status: usize,
        add_new_target: usize,
        set_ranges_file_path: usize,
        pre_restore: usize,
        post_restore: usize,
        set_context: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
        start_snapshot_set: unsafe extern "system" fn(*mut c_void, *mut GUID) -> HRESULT,
        add_to_snapshot_set:
            unsafe extern "system" fn(*mut c_void, *const u16, *const GUID, *mut GUID) -> HRESULT,
        do_snapshot_set: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
        delete_snapshots: usize,
        import_snapshots: usize,
        break_snapshot_set: usize,
        get_snapshot_properties:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut VSS_SNAPSHOT_PROP) -> HRESULT,
        query: usize,
        is_volume_supported: usize,
        disable_writer_classes: usize,
        enable_writer_classes: usize,
        disable_writer_instances: usize,
        expose_snapshot: usize,
        revert_to_snapshot: usize,
        query_revert_status: usize,
    }

    #[repr(C)]
    struct BackupComponents {
        vtbl: *const VssBackupComponentsVtbl,
    }

    /// RAII COM initialization: `CoUninitialize` runs when dropped if
    /// this thread's `CoInitializeEx` succeeded.
    struct ComInit {
        balanced: bool,
    }

    impl ComInit {
        fn init() -> Result<Self> {
            // SAFETY: COM initialization with no reserved pointer; the
            // call returns S_OK/S_FALSE when the thread is initialized
            // (both must be balanced by CoUninitialize) or
            // RPC_E_CHANGED_MODE when the thread already uses another
            // apartment, which VSS still accepts without balancing.
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            let balanced = hr.is_ok();
            if !balanced && hr != RPC_E_CHANGED_MODE {
                return Err(VssError::hr("CoInitializeEx", hr));
            }
            // SAFETY: default COM security descriptor (None), -1
            // authentication services, PKT_PRIVACY/IMPERSONATE levels for
            // VSS writer callbacks. RPC_E_TOO_LATE means security was
            // already set process-wide and is ignored.
            let security = unsafe {
                CoInitializeSecurity(
                    None,
                    -1,
                    None,
                    None,
                    RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                    RPC_C_IMP_LEVEL_IMPERSONATE,
                    None,
                    EOAC_STATIC_CLOAKING,
                    None,
                )
            };
            match security {
                Ok(()) => {}
                Err(error) if error.code() == RPC_E_TOO_LATE => {}
                Err(error) => {
                    if balanced {
                        // SAFETY: balances the CoInitializeEx above.
                        unsafe { CoUninitialize() };
                    }
                    return Err(VssError::msg(format!(
                        "CoInitializeSecurity failed: {error}"
                    )));
                }
            }
            Ok(Self { balanced })
        }
    }

    impl Drop for ComInit {
        fn drop(&mut self) {
            if self.balanced {
                // SAFETY: balances this thread's successful CoInitializeEx.
                unsafe { CoUninitialize() };
                self.balanced = false;
            }
        }
    }

    struct VssError;

    impl VssError {
        fn hr(operation: &str, hr: HRESULT) -> VaultError {
            VaultError::Corrupt(format!(
                "VSS {operation} failed: {}",
                windows::core::Error::from_hresult(hr)
            ))
        }

        fn msg(message: impl std::fmt::Display) -> VaultError {
            VaultError::Corrupt(format!("VSS {message}"))
        }
    }

    fn check(hr: HRESULT, operation: &str) -> Result<()> {
        if hr.is_ok() {
            Ok(())
        } else {
            Err(VssError::hr(operation, hr))
        }
    }

    /// Open VSS backup components and keep them alive until the snapshot
    /// session finishes; `finish(true)` reports `BackupComplete`, while
    /// drop/error paths call `AbortBackup`. Releases the COM object and
    /// balances COM initialization exactly once.
    pub(super) struct VssHandle {
        components: *mut c_void,
        com: Option<ComInit>,
    }

    impl VssHandle {
        pub(super) fn finish(mut self, complete: bool) -> Result<()> {
            self.release(complete)
        }

        fn release(&mut self, complete: bool) -> Result<()> {
            let mut first_error: Option<VaultError> = None;
            if !self.components.is_null() {
                let this = self.components;
                // SAFETY: `this` is a live IVssBackupComponents COM
                // pointer whose first field is the vtable pointer; each
                // slot invoked matches the #[repr(C)] layout above.
                unsafe {
                    let vtbl = &*(*(this.cast::<BackupComponents>())).vtbl;
                    if complete {
                        let mut async_ptr: *mut c_void = std::ptr::null_mut();
                        let hr = (vtbl.backup_complete)(this, &raw mut async_ptr);
                        if let Err(error) = check(hr, "BackupComplete")
                            .and_then(|()| wait_async(async_ptr, "BackupComplete"))
                        {
                            let _ = (vtbl.abort_backup)(this);
                            first_error = Some(error);
                        }
                    } else {
                        let _ = (vtbl.abort_backup)(this);
                    }
                    let _ = (vtbl.release)(this);
                }
                self.components = std::ptr::null_mut();
            }
            drop(self.com.take());
            match first_error {
                Some(error) => Err(error),
                None => Ok(()),
            }
        }
    }

    impl Drop for VssHandle {
        fn drop(&mut self) {
            let _ = self.release(false);
        }
    }

    /// Wait for an `IVssAsync` operation and check its final status.
    unsafe fn wait_async(ptr: *mut c_void, operation: &str) -> Result<()> {
        if ptr.is_null() {
            return Err(VssError::msg(format!(
                "{operation} returned no async object"
            )));
        }
        // SAFETY: `ptr` is the IVssAsync pointer written by the VSS
        // method; `IVssAsync::from_raw` takes ownership of that
        // reference and drops (Releases) it at the end of this scope.
        let async_obj: IVssAsync = unsafe { IVssAsync::from_raw(ptr) };
        // SAFETY: calling the IVssAsync vtable wrapper on a live object.
        if let Err(error) = unsafe { async_obj.Wait(VSS_ASYNC_TIMEOUT_MS) } {
            // SAFETY: cancels the still-running async operation.
            let _ = unsafe { async_obj.Cancel() };
            return Err(VssError::msg(format!("{operation} wait failed: {error}")));
        }
        let mut status = HRESULT(0);
        // SAFETY: `status` is a live out-parameter; reserved is null.
        if let Err(error) = unsafe { async_obj.QueryStatus(&raw mut status, std::ptr::null_mut()) }
        {
            return Err(VssError::msg(format!(
                "{operation} status query failed: {error}"
            )));
        }
        if status == VSS_S_ASYNC_FINISHED {
            Ok(())
        } else if status == VSS_S_ASYNC_CANCELLED {
            Err(VssError::msg(format!("{operation} was cancelled")))
        } else if status == VSS_S_ASYNC_PENDING {
            // SAFETY: cancels the pending operation.
            let _ = unsafe { async_obj.Cancel() };
            Err(VssError::msg(format!("{operation} still pending")))
        } else {
            Err(VssError::hr(operation, status))
        }
    }

    fn ascii_lower(unit: u16) -> Option<u8> {
        u8::try_from(unit)
            .ok()
            .filter(u8::is_ascii)
            .map(|byte| byte.to_ascii_lowercase())
    }

    fn ascii_eq_ignore_case(a: u16, b: u16) -> bool {
        a == b
            || ascii_lower(a)
                .zip(ascii_lower(b))
                .is_some_and(|(left, right)| left == right)
    }

    fn starts_with_ignore_case(full: &[u16], prefix: &[u16]) -> bool {
        full.len() >= prefix.len()
            && full
                .iter()
                .zip(prefix)
                .all(|(&a, &b)| ascii_eq_ignore_case(a, b))
    }

    fn strip_verbatim(units: Vec<u16>) -> Vec<u16> {
        if units.starts_with(&VERBATIM_PREFIX) {
            let rest = &units[VERBATIM_PREFIX.len()..];
            if rest.starts_with(&VERBATIM_UNC) {
                let mut joined = vec![b'\\' as u16, b'\\' as u16];
                joined.extend_from_slice(&rest[VERBATIM_UNC.len()..]);
                return joined;
            }
            return rest.to_vec();
        }
        units
    }

    fn volume_root(full: &[u16]) -> Result<Vec<u16>> {
        let mut input = full.to_vec();
        input.push(0);
        let mut buffer = vec![0u16; 32_768];
        // SAFETY: `input` is NUL-terminated UTF-16 and `buffer` is a
        // live 32768-unit writable buffer (the API's maximum path).
        unsafe { GetVolumePathNameW(PCWSTR(input.as_ptr()), &mut buffer) }
            .map_err(|error| VssError::msg(format!("GetVolumePathNameW failed: {error}")))?;
        let len = buffer.iter().position(|&unit| unit == 0).unwrap_or(0);
        if len == 0 {
            return Err(VssError::msg(
                "GetVolumePathNameW returned an empty volume path".to_string(),
            ));
        }
        let mut root = buffer[..len].to_vec();
        if root.last() != Some(&(b'\\' as u16)) {
            root.push(b'\\' as u16);
        }
        Ok(root)
    }

    fn pcwstr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut units = Vec::new();
        // SAFETY: VSS snapshot properties own NUL-terminated UTF-16
        // strings; read until the terminator while `props` is alive.
        unsafe {
            let mut cursor = ptr;
            while *cursor != 0 {
                units.push(*cursor);
                cursor = cursor.add(1);
            }
        }
        String::from_utf16_lossy(&units)
    }

    fn guid_text(guid: GUID) -> String {
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            guid.data1,
            guid.data2,
            guid.data3,
            guid.data4[0],
            guid.data4[1],
            guid.data4[2],
            guid.data4[3],
            guid.data4[4],
            guid.data4[5],
            guid.data4[6],
            guid.data4[7]
        )
    }

    /// Create a VSS shadow copy of the source's volume and return a
    /// session that reads through the shadow device object.
    #[allow(clippy::too_many_lines)]
    pub(super) fn begin_vss(source: &Path) -> Result<SnapshotSession> {
        if !source.is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "VSS snapshot source {} is not a directory",
                source.display()
            )));
        }
        let canonical = std::fs::canonicalize(source).map_err(|error| {
            VaultError::InvalidInput(format!(
                "cannot resolve VSS snapshot source {}: {error}",
                source.display()
            ))
        })?;
        let full = strip_verbatim(canonical.as_os_str().encode_wide().collect::<Vec<u16>>());
        let root = volume_root(&full)?;
        if !starts_with_ignore_case(&full, &root) {
            return Err(VssError::msg(
                "source path is not under its volume root".to_string(),
            ));
        }
        let relative: Vec<u16> = full[root.len()..]
            .iter()
            .copied()
            .skip_while(|&unit| unit == b'\\' as u16)
            .collect();

        let com = ComInit::init()?;
        let mut raw_components: *mut c_void = std::ptr::null_mut();
        // SAFETY: `raw_components` is a live out-pointer receiving the
        // new IVssBackupComponents COM object.
        let hr = unsafe { CreateVssBackupComponentsInternal(&raw mut raw_components) };
        check(hr, "CreateVssBackupComponents")?;
        if raw_components.is_null() {
            return Err(VssError::msg(
                "CreateVssBackupComponents returned null".to_string(),
            ));
        }
        let handle = VssHandle {
            components: raw_components,
            com: Some(com),
        };
        let this = handle.components;
        // SAFETY: `this` stays alive in `handle` for the whole block
        // (any error drops `handle`, which releases it); vtable slots
        // match the SDK layout.
        unsafe {
            let vtbl = &*(*(this.cast::<BackupComponents>())).vtbl;
            check(
                (vtbl.initialize_for_backup)(this, std::ptr::null()),
                "InitializeForBackup",
            )?;
            check((vtbl.set_context)(this, VSS_CTX_BACKUP.0), "SetContext")?;
            check(
                (vtbl.set_backup_state)(this, 0, 0, VSS_BT_COPY.0, 0),
                "SetBackupState",
            )?;

            let mut gather_async: *mut c_void = std::ptr::null_mut();
            check(
                (vtbl.gather_writer_metadata)(this, &raw mut gather_async),
                "GatherWriterMetadata",
            )?;
            wait_async(gather_async, "GatherWriterMetadata")?;
            check((vtbl.free_writer_metadata)(this), "FreeWriterMetadata")?;

            let mut snapshot_set_guid = GUID::zeroed();
            let mut snapshot_guid = GUID::zeroed();
            let mut attempts = 0;
            loop {
                let hr = (vtbl.start_snapshot_set)(this, &raw mut snapshot_set_guid);
                if hr == VSS_E_SNAPSHOT_SET_IN_PROGRESS && attempts + 1 < VSS_SNAPSHOT_SET_RETRIES {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    continue;
                }
                check(hr, "StartSnapshotSet")?;
                break;
            }
            let mut volume_name = root.clone();
            volume_name.push(0);
            let provider_id = GUID::zeroed();
            check(
                (vtbl.add_to_snapshot_set)(
                    this,
                    volume_name.as_ptr(),
                    &raw const provider_id,
                    &raw mut snapshot_guid,
                ),
                "AddToSnapshotSet",
            )?;

            let mut prepare_async: *mut c_void = std::ptr::null_mut();
            check(
                (vtbl.prepare_for_backup)(this, &raw mut prepare_async),
                "PrepareForBackup",
            )?;
            wait_async(prepare_async, "PrepareForBackup")?;

            let mut do_async: *mut c_void = std::ptr::null_mut();
            check(
                (vtbl.do_snapshot_set)(this, &raw mut do_async),
                "DoSnapshotSet",
            )?;
            wait_async(do_async, "DoSnapshotSet")?;

            let mut props = VSS_SNAPSHOT_PROP::default();
            check(
                (vtbl.get_snapshot_properties)(this, &raw const snapshot_guid, &raw mut props),
                "GetSnapshotProperties",
            )?;
            let device = pcwstr_to_string(props.m_pwszSnapshotDeviceObject);
            let shadow_copy_id = guid_text(props.m_SnapshotId);
            let snapshot_set_text = guid_text(props.m_SnapshotSetId);
            // SAFETY: frees the strings allocated by VSS inside `props`.
            VssFreeSnapshotPropertiesInternal(&raw mut props);
            if device.is_empty() {
                return Err(VssError::msg(
                    "GetSnapshotProperties returned no device object".to_string(),
                ));
            }

            let read_path = if relative.is_empty() {
                PathBuf::from(device.as_str())
            } else {
                let mut device_wide: Vec<u16> = device.encode_utf16().collect();
                if device_wide.last() != Some(&(b'\\' as u16)) {
                    device_wide.push(b'\\' as u16);
                }
                device_wide.extend_from_slice(&relative);
                PathBuf::from(std::ffi::OsString::from_wide(&device_wide))
            };
            Ok(SnapshotSession {
                read_path,
                record: SnapshotSessionRecord {
                    provider: "vss".to_string(),
                    status: "created".to_string(),
                    detail: Some(format!("vss shadow copy {shadow_copy_id} at {device}")),
                    vss: true,
                    shadow_copy_id: Some(shadow_copy_id),
                    snapshot_set_id: Some(snapshot_set_text),
                    snapshot_device: Some(device),
                    locked_files: Vec::new(),
                },
                release: Some(Release::Vss(handle)),
                finished: false,
            })
        }
    }

    /// Bounded preflight walk listing files that refuse a live read
    /// (sharing violation or access denied), relative to `source`.
    pub(super) fn preflight_locked_files(source: &Path) -> Vec<String> {
        let mut locked = Vec::new();
        let mut stack = vec![source.to_path_buf()];
        let mut seen = 0usize;
        while let Some(dir) = stack.pop() {
            if seen >= PREFLIGHT_MAX_ENTRIES || locked.len() >= PREFLIGHT_MAX_LOCKED {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if seen >= PREFLIGHT_MAX_ENTRIES || locked.len() >= PREFLIGHT_MAX_LOCKED {
                    break;
                }
                seen += 1;
                let path = entry.path();
                let Ok(metadata) = entry.metadata() else {
                    continue;
                };
                if metadata.is_dir() {
                    stack.push(path);
                } else if metadata.is_file() {
                    if let Err(error) = std::fs::File::open(&path) {
                        let blocked = error.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
                            || error.kind() == std::io::ErrorKind::PermissionDenied;
                        if blocked {
                            let relative = path.strip_prefix(source).unwrap_or(&path);
                            locked.push(relative.to_string_lossy().replace('\\', "/"));
                        }
                    }
                }
            }
        }
        locked.sort();
        locked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeRunner {
        responses: RefCell<Vec<std::result::Result<CommandOutput, std::io::Error>>>,
        calls: RefCell<Vec<(String, Vec<String>)>>,
    }

    impl FakeRunner {
        fn new(responses: Vec<CommandOutput>) -> Self {
            Self {
                responses: RefCell::new(responses.into_iter().map(Ok).collect()),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl SessionRunner for FakeRunner {
        fn run(&self, program: &str, args: &[&str]) -> std::io::Result<CommandOutput> {
            self.calls.borrow_mut().push((
                program.to_string(),
                args.iter().map(ToString::to_string).collect(),
            ));
            self.responses.borrow_mut().remove(0)
        }
    }

    fn ok(stdout: &str) -> CommandOutput {
        CommandOutput {
            success: true,
            stdout: stdout.to_string(),
            stderr: String::new(),
        }
    }

    fn fail(stderr: &str) -> CommandOutput {
        CommandOutput {
            success: false,
            stdout: String::new(),
            stderr: stderr.to_string(),
        }
    }

    #[test]
    fn policy_parses_all_spellings() {
        assert_eq!(
            SnapshotPolicy::parse("off").expect("off"),
            SnapshotPolicy::Off
        );
        assert_eq!(
            SnapshotPolicy::parse("AUTO").expect("auto"),
            SnapshotPolicy::Auto
        );
        assert_eq!(
            SnapshotPolicy::parse("btrfs").expect("btrfs"),
            SnapshotPolicy::Btrfs
        );
        assert_eq!(
            SnapshotPolicy::parse("zfs:/usr/bin/zfs").expect("zfs"),
            SnapshotPolicy::Zfs("/usr/bin/zfs".to_string())
        );
        assert_eq!(
            SnapshotPolicy::parse("lvm:my-lvm-helper").expect("lvm"),
            SnapshotPolicy::Lvm("my-lvm-helper".to_string())
        );
        assert_eq!(SnapshotPolicy::Zfs("zfs".to_string()).describe(), "zfs:zfs");
        assert!(SnapshotPolicy::parse("zfs:").is_err());
        assert!(SnapshotPolicy::parse("lvm:   ").is_err());
        assert!(SnapshotPolicy::parse("ext4").is_err());
        assert_eq!(resolve_policy(None).expect("default"), default_policy());
        assert_eq!(
            resolve_policy(Some(" off ")).expect("explicit"),
            SnapshotPolicy::Off
        );
    }

    #[test]
    fn off_is_a_live_session_and_records_disabled() {
        let dir = std::env::temp_dir();
        let session = begin(&dir, &SnapshotPolicy::Off, &SystemRunner, 1).expect("off");
        assert_eq!(session.read_path(), dir.as_path());
        assert_eq!(session.record().provider, "off");
        assert_eq!(session.record().status, "disabled");
        let record = session.finish();
        assert_eq!(record.provider, "off");
    }

    #[test]
    fn zfs_helper_uses_longest_dataset_mountpoint_and_cleans_up() {
        let work = std::env::temp_dir().join(format!("limnium-zfs-test-{}", std::process::id()));
        let source = work.join("data");
        std::fs::create_dir_all(&source).expect("source");
        let list = format!(
            "pool\t{}\npool/data\t{}\n",
            work.display(),
            work.join("data").display()
        );
        let runner = FakeRunner::new(vec![ok(&list), ok(""), ok("")]);
        let session = begin(
            &source,
            &SnapshotPolicy::Zfs("zfs".to_string()),
            &runner,
            42,
        )
        .expect("zfs session");
        let expected_snapshot = format!("pool/data@limnium-{}-42", std::process::id());
        assert!(session
            .record()
            .detail
            .as_deref()
            .expect("detail")
            .contains(&expected_snapshot));
        assert_eq!(
            session.read_path(),
            source
                .join(".zfs/snapshot")
                .join(format!("limnium-{}-42", std::process::id()))
        );
        let record = session.finish_with(&runner);
        assert_eq!(record.provider, "zfs");
        assert_eq!(record.status, "created");
        let calls = runner.calls.borrow();
        assert_eq!(calls[0].0, "zfs");
        assert_eq!(calls[1].0, "zfs");
        assert_eq!(
            calls[1].1,
            vec!["snapshot".to_string(), expected_snapshot.clone()]
        );
        assert_eq!(calls[2].1, vec!["destroy".to_string(), expected_snapshot]);
        let _ = std::fs::remove_dir_all(&work);
    }

    #[test]
    fn zfs_failure_and_missing_dataset_are_errors() {
        let runner = FakeRunner::new(vec![ok("pool\t/tank\n")]);
        assert!(begin(
            Path::new("/nonexistent-dataset-path"),
            &SnapshotPolicy::Zfs("zfs".to_string()),
            &runner,
            1
        )
        .is_err());
        let runner = FakeRunner::new(vec![ok("pool\t/\n"), fail("permission denied")]);
        let error = begin(
            Path::new("/"),
            &SnapshotPolicy::Zfs("zfs".to_string()),
            &runner,
            1,
        )
        .expect_err("snapshot failure must error");
        assert!(error.to_string().contains("permission denied"), "{error}");
    }

    #[test]
    fn lvm_helper_uses_snapshot_and_release_contract() {
        let source = std::env::temp_dir().join(format!("limnium-lvm-src-{}", std::process::id()));
        std::fs::create_dir_all(&source).expect("source");
        let snapshot_path = "/var/run/limnium-lvm-snap-1";
        let runner = FakeRunner::new(vec![ok(snapshot_path), ok("")]);
        let session = begin(
            &source,
            &SnapshotPolicy::Lvm("/usr/local/bin/lvm-helper".to_string()),
            &runner,
            7,
        )
        .expect("lvm session");
        assert_eq!(session.read_path(), Path::new(snapshot_path));
        let record = session.finish_with(&runner);
        assert_eq!(record.provider, "lvm");
        assert_eq!(record.status, "created");
        let calls = runner.calls.borrow();
        assert_eq!(calls[0].0, "/usr/local/bin/lvm-helper");
        assert_eq!(calls[0].1[0], "snapshot");
        assert_eq!(calls[0].1[1], source.to_string_lossy());
        assert_eq!(calls[0].1[2], format!("limnium-{}-7", std::process::id()));
        assert_eq!(
            calls[1].1,
            vec!["release".to_string(), snapshot_path.to_string()]
        );
        assert!(begin(
            &source,
            &SnapshotPolicy::Lvm("helper".to_string()),
            &FakeRunner::new(vec![ok("")]),
            7
        )
        .is_err());
        assert!(begin(
            &source,
            &SnapshotPolicy::Lvm("helper".to_string()),
            &FakeRunner::new(vec![fail("no space")]),
            7
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&source);
    }

    #[test]
    fn auto_falls_back_to_live_on_non_linux_and_on_unknown_fs() {
        let dir = std::env::temp_dir();
        let session = begin(&dir, &SnapshotPolicy::Auto, &SystemRunner, 1).expect("auto");
        if cfg!(target_os = "linux") {
            // A temp dir may be btrfs (then created), zfs (fallback),
            // or another fs (fallback with live provider).
            if session.record().status == "fallback" {
                assert_eq!(session.record().provider, "live");
                assert_eq!(session.read_path(), dir.as_path());
            }
        } else {
            assert_eq!(session.record().provider, "live");
            assert_eq!(session.record().status, "fallback");
            assert_eq!(session.read_path(), dir.as_path());
        }
        let _ = session.finish();
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn btrfs_is_refused_off_linux() {
        let error = begin(
            &std::env::temp_dir(),
            &SnapshotPolicy::Btrfs,
            &SystemRunner,
            1,
        )
        .expect_err("btrfs is Linux-only");
        assert!(
            error.to_string().contains("only supported on Linux"),
            "{error}"
        );
    }

    #[test]
    fn windows_vss_policy_parses_and_record_serializes_vss_fields() {
        assert_eq!(
            WindowsVssPolicy::parse("required").expect("required"),
            WindowsVssPolicy::Required
        );
        assert_eq!(
            WindowsVssPolicy::parse("Preferred").expect("preferred"),
            WindowsVssPolicy::Preferred
        );
        assert_eq!(
            WindowsVssPolicy::parse("off").expect("off"),
            WindowsVssPolicy::Off
        );
        assert_eq!(WindowsVssPolicy::Required.describe(), "required");
        let error = WindowsVssPolicy::parse("sometimes").expect_err("unknown policy");
        assert!(
            error.to_string().contains("unknown windows vss policy"),
            "{error}"
        );
        assert_eq!(
            resolve_windows_policy(None).expect("default"),
            default_windows_policy()
        );
        assert_eq!(
            resolve_windows_policy(Some(" preferred ")).expect("explicit"),
            WindowsVssPolicy::Preferred
        );

        let record = SnapshotSessionRecord {
            provider: "vss".to_string(),
            status: "created".to_string(),
            detail: Some("vss shadow copy".to_string()),
            vss: true,
            shadow_copy_id: Some("shadow".to_string()),
            snapshot_set_id: Some("set".to_string()),
            snapshot_device: Some("device".to_string()),
            locked_files: vec!["app.db".to_string()],
        };
        let json = serde_json::to_value(&record).expect("json");
        assert_eq!(json["vss"], true);
        assert_eq!(json["shadow_copy_id"], "shadow");
        assert_eq!(json["snapshot_set_id"], "set");
        assert_eq!(json["snapshot_device"], "device");
        assert_eq!(json["locked_files"][0], "app.db");

        let live = SnapshotSessionRecord {
            provider: "live".to_string(),
            status: "fallback".to_string(),
            ..SnapshotSessionRecord::default()
        };
        let live_json = serde_json::to_value(&live).expect("json");
        assert!(live_json.get("vss").is_none(), "{live_json}");
        assert!(live_json.get("locked_files").is_none(), "{live_json}");
        assert!(live_json.get("shadow_copy_id").is_none(), "{live_json}");
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn windows_vss_off_and_preferred_are_live_off_windows() {
        let dir = std::env::temp_dir();
        let off = begin_windows(&dir, &WindowsVssPolicy::Off, 1).expect("off");
        assert_eq!(off.record().provider, "off");
        assert_eq!(off.record().status, "disabled");
        assert!(!off.record().vss);
        let _ = off.finish();

        let preferred =
            begin_windows(&dir, &WindowsVssPolicy::Preferred, 1).expect("preferred fallback");
        assert_eq!(preferred.record().provider, "live");
        assert_eq!(preferred.record().status, "fallback");
        assert!(!preferred.record().vss);
        assert_eq!(preferred.read_path(), dir.as_path());
        let _ = preferred.finish();

        let error = begin_windows(&dir, &WindowsVssPolicy::Required, 1)
            .expect_err("required is Windows-only");
        assert!(
            error.to_string().contains("only supported on Windows"),
            "{error}"
        );
    }
}
