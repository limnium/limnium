//! Crash-consistent capture sessions (#195) — Linux snapshot providers.
//!
//! On Linux a source can be snapshotted before it is read so open
//! databases and VM images are captured from a point-in-time-consistent
//! filesystem view (the macOS APFS local-snapshot hook is the macOS
//! equivalent, #93):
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
//! Policy `sources.<n>.linux.snapshot` (or `--linux-snapshot`):
//! `auto` (probe the filesystem type on Linux; fall back to live reads
//! when not snapshottable), `btrfs`, `zfs:<cmd>`, `lvm:<cmd>`, or `off`
//! (default off outside Linux). `auto` falls back to live reads on
//! failure; an explicitly requested provider fails the snapshot rather
//! than silently reading torn live data. The outcome is recorded in the
//! snapshot's catalog entry as `snapshot_session` (`provider`, `status`,
//! `detail`).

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

/// Recorded in `SnapshotEntry.snapshot_session` (#195).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSessionRecord {
    /// `off`, `live`, `btrfs`, `zfs`, or `lvm`.
    pub provider: String,
    /// `disabled`, `created`, or `fallback`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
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
    Btrfs { parent: PathBuf, name: String },
    Command { program: String, args: Vec<String> },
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
        self.release_with(runner);
        self.finished = true;
        self.record.clone()
    }

    fn release_with(&mut self, runner: &dyn SessionRunner) {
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
            self.release_with(&SystemRunner);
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
        },
        release: None,
        finished: false,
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
}
