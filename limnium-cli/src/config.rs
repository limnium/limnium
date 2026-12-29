//! Daemon configuration (`<vault>/daemon.json`): what to protect and
//! how often. Written by `limnium schedule`, read by `limniumd`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use limnium_core::continuous::ContinuousSyncConfig;
use limnium_core::duplicates_monitor::{DuplicatesMonitorConfig, MIN_MONITOR_INTERVAL_SECS};
use limnium_core::error::{Result, VaultError};
use limnium_core::exclusions::ExclusionRules;
use limnium_core::{RateLimitConfig, RetentionPolicy};

pub const CONFIG_FILE: &str = "daemon.json";

/// Scheduled cloud sync policy (#90): uploads new slabs to the listed
/// providers after each successful snapshot/prune.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct CloudSyncSchedule {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Provider ids in `providers.json` to sync to.
    #[serde(default)]
    pub providers: Vec<String>,
    /// Run after a successful snapshot (and its retention prune).
    #[serde(default = "default_true")]
    pub after_snapshot: bool,
    /// Cap uploads per scheduled run (bounded work).
    #[serde(default)]
    pub max_objects_per_run: Option<usize>,
    /// Optional upload rate limit in bytes per second.
    #[serde(default)]
    pub bytes_per_second: Option<u64>,
    /// List remote objects and skip already-uploaded slabs.
    #[serde(default = "default_true")]
    pub resume: bool,
    /// Allow scheduled sync to retrieval-class (cold) providers.
    #[serde(default)]
    pub allow_archive: bool,
    /// Optional sync cadence override in seconds (#114 policy). `None`
    /// follows the snapshot schedule (`after_snapshot`); `Some(secs)`
    /// runs from the policy maintenance cycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every_secs: Option<u64>,
}

fn default_true() -> bool {
    true
}

impl Default for CloudSyncSchedule {
    fn default() -> Self {
        Self {
            enabled: true,
            providers: Vec::new(),
            after_snapshot: true,
            max_objects_per_run: None,
            bytes_per_second: None,
            resume: true,
            allow_archive: false,
            every_secs: None,
        }
    }
}

/// One protected tree.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Source {
    pub path: PathBuf,
    #[serde(default = "default_tag")]
    pub tag: String,
    /// Per-source exclusions (#157): path patterns and optional size
    /// bounds applied to snapshots of this source, combined with the
    /// global `DaemonConfig::exclusions`. Serde-defaulted so older
    /// configs load with no per-source exclusions.
    #[serde(default, skip_serializing_if = "ExclusionRules::is_empty")]
    pub exclusions: ExclusionRules,
    /// Pre/post-snapshot command hooks (#196). Serde-defaulted so older
    /// configs load with no hooks; omitted from `daemon.json` when empty.
    #[serde(default, skip_serializing_if = "crate::hooks::SourceHooks::is_empty")]
    pub hooks: crate::hooks::SourceHooks,
    /// Linux crash-consistency snapshot policy (#195): `linux.snapshot`
    /// (`auto`, `btrfs`, `zfs:<cmd>`, `lvm:<cmd>`, `off`). Omitted when
    /// unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<limnium_core::snapshot_session::LinuxSnapshotConfig>,
    /// Windows crash-consistency snapshot policy (#194): `windows.vss`
    /// (`required`, `preferred`, `off`). Omitted when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<limnium_core::snapshot_session::WindowsSnapshotConfig>,
}

fn default_tag() -> String {
    "auto".to_string()
}

/// Schedule policy: RPO in seconds and the protected sources.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default)]
    pub sources: Vec<Source>,
    #[serde(default = "default_rpo")]
    pub rpo_secs: u64,
    /// Retention applied automatically after each snapshot (#18).
    #[serde(default)]
    pub retention: Option<RetentionPolicy>,
    /// Loopback `ip:port` for the Prometheus `/metrics` endpoint (#202).
    /// `None` (the default) serves nothing; `limniumd --metrics-listen`
    /// overrides it. Only literal loopback addresses are accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_listen: Option<String>,
    /// Opt-in OpenTelemetry (OTLP/HTTP JSON) export (#202): `None` (the
    /// default) keeps the daemon fully air-gapped; requires a build with
    /// the `otel` feature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otlp: Option<OtlpConfig>,
    /// Power policy for the RPO schedule (#56): `"ac-only"` (the
    /// default) defers scheduled snapshots while the host is on
    /// battery or seriously thermally throttled; `"always"` snapshots
    /// unconditionally. Unknown values act as `"always"`.
    #[serde(default = "default_power_policy")]
    pub power_policy: String,
    /// Resource class for the daemon (#215): `background` (the default)
    /// moves the process to the OS background priority class at startup
    /// and defers scheduled maintenance while the user is active;
    /// `normal` changes nothing. Serde-defaulted so older configs load.
    #[serde(default)]
    pub throttle: crate::throttle::ThrottleMode,
    /// Ed25519 PKCS#8 PEM identity used to sign snapshot manifests
    /// (#5); `None` leaves daemon snapshots unsigned.
    #[serde(default)]
    pub signing_key: Option<PathBuf>,
    /// X25519 recipient identity used to unlock the vault master key
    /// for encrypted vaults (#5); `None` means the daemon cannot read
    /// or seal drops in an encrypted vault.
    #[serde(default)]
    pub identity_key: Option<PathBuf>,
    /// Scheduled cloud sync after snapshot/prune (#90). `None` (the
    /// default) keeps the daemon fully air-gapped.
    #[serde(default)]
    pub cloud_sync: Option<CloudSyncSchedule>,
    /// Bandwidth limits and pause windows for daemon/provider
    /// transfers (#97); serde-defaulted so older configs load.
    #[serde(default)]
    pub limits: RateLimitConfig,
    /// Alert webhooks (#91). Empty by default: an air-gapped vault with
    /// no configured webhook sends nothing over the network.
    #[serde(default)]
    pub notifications: limnium_core::notify::NotificationConfig,
    /// Continuous encrypted sync (#94): optional debounce/idle-window
    /// snapshotting driven by the OS event journal. Disabled by default
    /// (serde-defaulted so older configs load off).
    #[serde(default)]
    pub continuous: ContinuousSyncConfig,
    /// Opt-in macOS APFS local-snapshot consistency hook (#93). Off by
    /// default; a no-op warning on non-macOS hosts.
    #[serde(default)]
    pub apfs_snapshot: bool,
    /// Recurring duplicates monitor (#96, #111): opt-in, off by
    /// default (serde-defaulted so older configs load off).
    #[serde(default)]
    pub duplicates_monitor: DuplicatesMonitorConfig,
    /// Scheduled air-gap export onto a marked, detachable volume (#209);
    /// `None` disables the schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<ExportSchedule>,
    /// User-paused scheduled snapshot cycles (`limnium schedule --pause`,
    /// menu-bar Pause). Off by default so older configs load running.
    /// Manual backups (`Request::Backup`, `limnium backup`, `--once`)
    /// still run while paused.
    #[serde(default)]
    pub paused: bool,
    /// Timed pause deadline in unix milliseconds (`limnium schedule
    /// --pause-for`): while `now < paused_until_ms` scheduled cycles are
    /// skipped and the pause expires automatically. The indefinite
    /// `paused` flag stays separate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_until_ms: Option<u64>,
    /// Global exclusions (#157) applied to every source, combined with
    /// each source's own `exclusions`. Serde-defaulted so older configs
    /// load with no exclusions.
    #[serde(default, skip_serializing_if = "ExclusionRules::is_empty")]
    pub exclusions: ExclusionRules,
}

fn default_rpo() -> u64 {
    300
}

fn default_power_policy() -> String {
    "ac-only".to_string()
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            rpo_secs: default_rpo(),
            retention: None,
            metrics_listen: None,
            otlp: None,
            power_policy: default_power_policy(),
            throttle: crate::throttle::ThrottleMode::Background,
            signing_key: None,
            identity_key: None,
            cloud_sync: None,
            limits: RateLimitConfig::default(),
            notifications: limnium_core::notify::NotificationConfig::default(),
            continuous: ContinuousSyncConfig::default(),
            apfs_snapshot: false,
            duplicates_monitor: DuplicatesMonitorConfig::default(),
            export: None,
            paused: false,
            paused_until_ms: None,
            exclusions: ExclusionRules::default(),
        }
    }
}

fn default_export_every_secs() -> u64 {
    86_400
}

/// Scheduled air-gap export onto a marked, detachable volume (#209).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSchedule {
    /// Mount path of the marked export volume.
    pub to: PathBuf,
    /// Keep the newest N complete sets after each export (`None` never
    /// rotates).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotate: Option<u32>,
    /// Restore verification of a finished set.
    #[serde(default)]
    pub verify: limnium_core::airgap::ExportVerify,
    /// Cadence in seconds (default: one day).
    #[serde(default = "default_export_every_secs")]
    pub every_secs: u64,
    /// Last successful export (unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_ms: Option<u64>,
}

impl ExportSchedule {
    /// Refuse an empty path, a zero cadence, or a zero keep count.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for an invalid schedule.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.to.as_os_str().is_empty() {
            return Err("export path is empty".to_string());
        }
        if self.every_secs == 0 {
            return Err("export every_secs must be greater than zero".to_string());
        }
        if self.rotate == Some(0) {
            return Err("export rotate must keep at least one set".to_string());
        }
        Ok(())
    }

    /// True when an export is due at `now_ms`.
    #[must_use]
    pub fn is_due(&self, now_ms: u64) -> bool {
        self.last_run_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= self.every_secs.saturating_mul(1_000))
    }
}

impl DaemonConfig {
    #[must_use]
    pub fn path(vault_dir: &Path) -> PathBuf {
        vault_dir.join(CONFIG_FILE)
    }

    /// Load the config, or defaults when none exists yet.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = Self::path(vault_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Persist atomically (temp + fsync + rename).
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let path = Self::path(vault_dir);
        let bytes = serde_json::to_string_pretty(self)?;
        limnium_core::vault::atomic_write(&path, bytes.as_bytes())
    }

    /// Set or replace the config's RPO, returning the previous value.
    pub fn set_rpo(&mut self, rpo_secs: u64) -> u64 {
        let prev = self.rpo_secs;
        self.rpo_secs = rpo_secs;
        prev
    }

    /// Set or replace the power policy (`"ac-only"` | `"always"`,
    /// #56), returning the previous value.
    /// Set or replace the daemon's resource class (#215), returning the
    /// previous mode.
    pub fn set_throttle(
        &mut self,
        mode: crate::throttle::ThrottleMode,
    ) -> crate::throttle::ThrottleMode {
        std::mem::replace(&mut self.throttle, mode)
    }

    pub fn set_power_policy(&mut self, policy: impl Into<String>) -> String {
        std::mem::replace(&mut self.power_policy, policy.into())
    }

    /// Set or replace the manifest-signing identity path (#5),
    /// returning the previous value.
    pub fn set_signing_key(&mut self, path: Option<PathBuf>) -> Option<PathBuf> {
        std::mem::replace(&mut self.signing_key, path)
    }

    /// Set or replace the vault recipient identity path (#5),
    /// returning the previous value.
    pub fn set_identity_key(&mut self, path: Option<PathBuf>) -> Option<PathBuf> {
        std::mem::replace(&mut self.identity_key, path)
    }

    /// Set or replace the scheduled cloud sync policy (#90),
    /// returning the previous value.
    pub fn set_cloud_sync(
        &mut self,
        schedule: Option<CloudSyncSchedule>,
    ) -> Option<CloudSyncSchedule> {
        std::mem::replace(&mut self.cloud_sync, schedule)
    }

    /// Set or replace the transfer rate limits / pause windows (#97),
    /// returning the previous value.
    pub fn set_limits(&mut self, limits: RateLimitConfig) -> RateLimitConfig {
        std::mem::replace(&mut self.limits, limits)
    }

    /// Set or replace the continuous sync config (#94), returning the
    /// previous value.
    pub fn set_continuous(&mut self, continuous: ContinuousSyncConfig) -> ContinuousSyncConfig {
        std::mem::replace(&mut self.continuous, continuous)
    }

    /// Set or replace the scheduled air-gap export (#209), returning the
    /// previous schedule.
    pub fn set_export(&mut self, export: Option<ExportSchedule>) -> Option<ExportSchedule> {
        std::mem::replace(&mut self.export, export)
    }

    /// Apply a partial export-schedule update (#209): `clear` removes the
    /// schedule, `rotate = 0` clears rotation, and the other set fields
    /// replace the configured ones.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for invalid values or a schedule
    /// with no volume path.
    pub fn apply_export_patch(
        &mut self,
        patch: &crate::ipc::ExportSchedulePatch,
    ) -> std::result::Result<(), String> {
        if patch.clear {
            self.export = None;
            return Ok(());
        }
        let mut schedule = self.export.clone().unwrap_or(ExportSchedule {
            to: PathBuf::new(),
            rotate: None,
            verify: limnium_core::airgap::ExportVerify::default(),
            every_secs: default_export_every_secs(),
            last_run_ms: None,
        });
        if let Some(to) = &patch.to {
            schedule.to = PathBuf::from(to.trim());
        }
        if let Some(rotate) = patch.rotate {
            schedule.rotate = if rotate == 0 { None } else { Some(rotate) };
        }
        if let Some(text) = &patch.verify {
            schedule.verify = limnium_core::airgap::ExportVerify::parse(text).ok_or_else(|| {
                format!("invalid export verify `{text}` (use sample, full, or none)")
            })?;
        }
        if let Some(secs) = patch.every_secs {
            schedule.every_secs = secs;
        }
        if schedule.to.as_os_str().is_empty() {
            return Err("export volume path is required (--export-to <dir>)".to_string());
        }
        schedule.validate()?;
        self.export = Some(schedule);
        Ok(())
    }

    /// Set or replace the recurring duplicates monitor config (#96,
    /// #111), returning the previous value.
    pub fn set_duplicates_monitor(
        &mut self,
        monitor: DuplicatesMonitorConfig,
    ) -> DuplicatesMonitorConfig {
        std::mem::replace(&mut self.duplicates_monitor, monitor)
    }

    /// Set or replace the global exclusion rules (#157), returning the
    /// previous value.
    pub fn set_exclusions(&mut self, exclusions: ExclusionRules) -> ExclusionRules {
        std::mem::replace(&mut self.exclusions, exclusions)
    }

    /// Command hooks configured for the source at `path` (or with this
    /// `tag`); empty when the source has none configured (#196).
    #[must_use]
    pub fn hooks_for(&self, path: &Path, tag: &str) -> crate::hooks::SourceHooks {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.sources
            .iter()
            .find(|source| source.path == canonical || source.path == path || source.tag == tag)
            .map_or_else(Default::default, |source| source.hooks.clone())
    }

    /// Locate a configured source by path (canonicalized when it exists
    /// on disk) or by tag, for per-source settings such as hooks (#196).
    pub fn source_mut_by_path_or_tag(&mut self, key: &str) -> Option<&mut Source> {
        let trimmed = key.trim();
        let canonical = std::fs::canonicalize(trimmed).unwrap_or_else(|_| PathBuf::from(trimmed));
        let raw = PathBuf::from(trimmed);
        self.sources
            .iter_mut()
            .find(|source| source.path == canonical || source.path == raw || source.tag == trimmed)
    }

    /// Effective exclusion rules for `source`: the global rules combined
    /// with that source's own rules (union of patterns, tightest size
    /// bounds).
    #[must_use]
    pub fn exclusions_for(&self, source: &Source) -> ExclusionRules {
        self.exclusions.combined(&source.exclusions)
    }

    /// Linux crash-consistency snapshot policy configured for `path` or
    /// `tag` (#195), if any.
    #[must_use]
    pub fn linux_snapshot_for(&self, path: &Path, tag: &str) -> Option<String> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.sources
            .iter()
            .find(|source| source.path == canonical || source.path == path || source.tag == tag)
            .and_then(|source| source.linux.as_ref())
            .and_then(|linux| linux.snapshot.clone())
    }

    /// Windows VSS crash-consistency policy configured for `path` or
    /// `tag` (#194), if any.
    #[must_use]
    pub fn windows_vss_for(&self, path: &Path, tag: &str) -> Option<String> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.sources
            .iter()
            .find(|source| source.path == canonical || source.path == path || source.tag == tag)
            .and_then(|source| source.windows.as_ref())
            .and_then(|windows| windows.vss.clone())
    }

    /// Pause or resume scheduled snapshot cycles, returning the previous
    /// value. Also clears any timed pause.
    pub fn set_paused(&mut self, paused: bool) -> bool {
        let previous = std::mem::replace(&mut self.paused, paused);
        self.paused_until_ms = None;
        previous
    }

    /// True when scheduled cycles are paused now: the indefinite
    /// `paused` flag or an unexpired timed pause (`paused_until_ms`).
    #[must_use]
    pub fn is_schedule_paused(&self, now_ms: u64) -> bool {
        self.paused || self.paused_until_ms.is_some_and(|until| now_ms < until)
    }

    /// Pause scheduled cycles until `until_ms` (unix milliseconds) or
    /// resume when `None` / a past deadline. Returns the resulting
    /// paused state.
    pub fn set_paused_until(&mut self, until_ms: Option<u64>, now_ms: u64) -> bool {
        match until_ms {
            Some(until) if until > now_ms => {
                self.paused = false;
                self.paused_until_ms = Some(until);
            }
            _ => {
                self.paused = false;
                self.paused_until_ms = None;
            }
        }
        self.is_schedule_paused(now_ms)
    }
}

/// Parse an RPO literal such as `90`, `5m`, `15m`, `1h`, `2h30m`.
pub fn parse_rpo(text: &str) -> Result<u64> {
    let text = text.trim();
    if let Ok(secs) = text.parse::<u64>() {
        return Ok(secs);
    }
    let mut total: u64 = 0;
    let mut number = String::new();
    let mut saw_unit = false;
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            number.push(ch);
            continue;
        }
        let value: u64 = number
            .parse()
            .map_err(|_| VaultError::Corrupt(format!("invalid RPO literal: {text}")))?;
        number.clear();
        let mult = match ch {
            's' => 1,
            'm' => 60,
            'h' => 3_600,
            'd' => 86_400,
            _ => return Err(VaultError::Corrupt(format!("invalid RPO literal: {text}"))),
        };
        total += value * mult;
        saw_unit = true;
    }
    if !number.is_empty() || !saw_unit {
        return Err(VaultError::Corrupt(format!("invalid RPO literal: {text}")));
    }
    Ok(total)
}

/// Parse a `--continuous` value: `off` (or `0`) disables continuous
/// sync; otherwise an RPO-style duration (`30`, `30s`, `1m`) sets the
/// debounce/idle window (#94).
pub fn parse_continuous(text: &str) -> Result<ContinuousSyncConfig> {
    let trimmed = text.trim().to_ascii_lowercase();
    if matches!(trimmed.as_str(), "off" | "false" | "no" | "0") {
        return Ok(ContinuousSyncConfig::disabled());
    }
    let secs = parse_rpo(&trimmed)?;
    if secs == 0 {
        return Err(VaultError::Corrupt(
            "--continuous debounce must be greater than zero".to_string(),
        ));
    }
    Ok(ContinuousSyncConfig::from_secs(secs))
}

/// Parse a `--duplicates-monitor` value: `off` (or `0`/`false`/`no`)
/// disables the monitor; otherwise an RPO-style duration (`3600`,
/// `30m`, `1h`) sets the interval and enables it. Returns the enabled
/// interval, or `None` for `off`.
pub fn parse_duplicates_monitor(text: &str) -> Result<Option<u64>> {
    let trimmed = text.trim().to_ascii_lowercase();
    if matches!(trimmed.as_str(), "off" | "false" | "no" | "0") {
        return Ok(None);
    }
    let secs = parse_rpo(&trimmed)?;
    if secs < MIN_MONITOR_INTERVAL_SECS {
        return Err(VaultError::Corrupt(format!(
            "--duplicates-monitor interval must be at least {MIN_MONITOR_INTERVAL_SECS} s"
        )));
    }
    Ok(Some(secs))
}

/// `$HOME` (or `%USERPROFILE%` on Windows shells without `HOME`).
#[must_use]
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Resolve an explicit home override or `$HOME` / `%USERPROFILE%`.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] when neither is available.
pub fn resolve_home_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    explicit
        .map(Path::to_path_buf)
        .or_else(home_dir)
        .ok_or_else(|| {
            VaultError::InvalidInput(
                "cannot determine home directory; pass --home <dir>".to_string(),
            )
        })
}

/// The default vault directory (`$HOME/.limnium/vault`), shared by
/// `limnium` and `limniumd` so both derive the same IPC endpoint.
/// Windows shells do not export `HOME`, so `%USERPROFILE%` is the
/// fallback there (#55).
#[must_use]
pub fn default_vault_dir() -> PathBuf {
    home_dir().map_or_else(
        || PathBuf::from("limnium.vault"),
        |home| home.join(".limnium").join("vault"),
    )
}

/// Opt-in OpenTelemetry OTLP/HTTP JSON export configuration (#202).
///
/// `endpoint` is the OTLP base URL (`http://` or `https://`), optionally
/// written as an `env:NAME` reference so the URL does not have to live
/// in `daemon.json`. `headers` entries override/add request headers;
/// values may be `env:NAME` references (resolved at export time, never
/// logged). `interval_secs` is the push cadence (default 60);
/// `traces` also exports one `snapshot` span per completed snapshot.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OtlpConfig {
    pub endpoint: String,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default = "default_otlp_interval_secs")]
    pub interval_secs: u64,
    #[serde(default)]
    pub traces: bool,
}

fn default_otlp_interval_secs() -> u64 {
    60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpo_literals() {
        assert_eq!(parse_rpo("90").unwrap(), 90);
        assert_eq!(parse_rpo("5m").unwrap(), 300);
        assert_eq!(parse_rpo("1h").unwrap(), 3_600);
        assert_eq!(parse_rpo("2h30m").unwrap(), 9_000);
        assert_eq!(parse_rpo("1d").unwrap(), 86_400);
        assert!(parse_rpo("soon").is_err());
        assert!(parse_rpo("5x").is_err());
        assert!(parse_rpo("h").is_err());
    }

    #[test]
    fn config_roundtrip() {
        let dir = std::env::temp_dir().join(format!("limnium-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = DaemonConfig::load(&dir).unwrap();
        assert_eq!(cfg.rpo_secs, 300);
        cfg.sources.push(Source {
            path: dir.clone(),
            tag: "laptop".to_string(),
            exclusions: ExclusionRules::default(),
            hooks: crate::hooks::SourceHooks::default(),
            linux: None,
            windows: None,
        });
        cfg.set_rpo(900);
        cfg.save(&dir).unwrap();
        let back = DaemonConfig::load(&dir).unwrap();
        assert_eq!(back.rpo_secs, 900);
        assert_eq!(back.sources.len(), 1);
        assert_eq!(back.sources[0].tag, "laptop");
    }

    #[test]
    fn linux_snapshot_policy_roundtrips_and_resolves_by_path_or_tag() {
        let legacy: DaemonConfig =
            serde_json::from_str(r#"{"sources": [{"path": "/data/docs", "tag": "docs"}]}"#)
                .unwrap();
        assert!(legacy.sources[0].linux.is_none());
        assert_eq!(
            legacy.linux_snapshot_for(Path::new("/data/docs"), "docs"),
            None
        );

        let json = r#"{"sources": [{"path": "/data/docs", "tag": "docs",
            "linux": {"snapshot": "btrfs"}}]}"#;
        let cfg: DaemonConfig = serde_json::from_str(json).unwrap();
        assert_eq!(
            cfg.linux_snapshot_for(Path::new("/data/docs"), "other")
                .as_deref(),
            Some("btrfs")
        );
        assert_eq!(
            cfg.linux_snapshot_for(Path::new("/elsewhere"), "docs")
                .as_deref(),
            Some("btrfs")
        );
        assert_eq!(
            cfg.linux_snapshot_for(Path::new("/data/other"), "other"),
            None
        );
        let back = serde_json::to_string(&cfg).unwrap();
        assert!(
            back.contains("\"linux\":{\"snapshot\":\"btrfs\"}"),
            "{back}"
        );
    }

    #[test]
    fn windows_vss_policy_roundtrips_and_resolves_by_path_or_tag() {
        let legacy: DaemonConfig =
            serde_json::from_str(r#"{"sources": [{"path": "C:/data/docs", "tag": "docs"}]}"#)
                .unwrap();
        assert!(legacy.sources[0].windows.is_none());
        assert_eq!(
            legacy.windows_vss_for(Path::new("C:/data/docs"), "docs"),
            None
        );

        let json = r#"{"sources": [{"path": "C:/data/docs", "tag": "docs",
            "windows": {"vss": "required"}}]}"#;
        let cfg: DaemonConfig = serde_json::from_str(json).unwrap();
        assert_eq!(
            cfg.windows_vss_for(Path::new("C:/data/docs"), "other")
                .as_deref(),
            Some("required")
        );
        assert_eq!(
            cfg.windows_vss_for(Path::new("C:/elsewhere"), "docs")
                .as_deref(),
            Some("required")
        );
        assert_eq!(
            cfg.windows_vss_for(Path::new("C:/data/other"), "other"),
            None
        );
        let back = serde_json::to_string(&cfg).unwrap();
        assert!(
            back.contains("\"windows\":{\"vss\":\"required\"}"),
            "{back}"
        );
    }

    #[test]
    fn power_policy_defaults_and_roundtrip() {
        assert_eq!(DaemonConfig::default().power_policy, "ac-only");
        // Pre-#56 configs without the field load with the default.
        let legacy: DaemonConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.power_policy, "ac-only");
        let mut cfg = DaemonConfig::default();
        assert_eq!(cfg.set_power_policy("always"), "ac-only");
        assert_eq!(cfg.power_policy, "always");
        assert_eq!(cfg.throttle, crate::throttle::ThrottleMode::Background);
        assert_eq!(cfg.power_policy, "always");
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"power_policy\":\"always\""));
        let back: DaemonConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.power_policy, "always");
    }

    #[test]
    fn paused_defaults_off_and_roundtrips() {
        // Pre-pause configs load running; the default is not paused.
        let legacy: DaemonConfig = serde_json::from_str("{}").unwrap();
        assert!(!legacy.paused, "paused must default off");
        let mut cfg = DaemonConfig::default();
        assert!(!cfg.set_paused(true), "previous value was running");
        assert!(cfg.paused);
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"paused\":true"), "{json}");
        let back: DaemonConfig = serde_json::from_str(&json).unwrap();
        assert!(back.paused);
        assert!(cfg.set_paused(false), "previous value was paused");
        assert!(!cfg.paused);
    }

    #[test]
    fn timed_pause_expires_and_roundtrips() {
        let mut cfg = DaemonConfig::default();
        let now = 1_000u64;
        assert!(!cfg.is_schedule_paused(now));
        assert!(cfg.set_paused_until(Some(now + 600_000), now));
        assert!(!cfg.paused);
        assert!(cfg.is_schedule_paused(now + 599_999));
        assert!(
            !cfg.is_schedule_paused(now + 600_000),
            "timed pause expires at its deadline"
        );
        cfg.set_paused(false);
        assert_eq!(cfg.paused_until_ms, None, "resume clears the timed pause");
        cfg.set_paused(true);
        assert!(cfg.is_schedule_paused(now + 10_000_000));
        assert_eq!(
            cfg.paused_until_ms, None,
            "indefinite pause supersedes timed"
        );
        assert!(
            !cfg.set_paused_until(Some(now), now),
            "past deadline resumes"
        );
        let mut cfg = DaemonConfig::default();
        cfg.set_paused_until(Some(42_000), 1_000);
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("paused_until_ms"), "{json}");
        let back: DaemonConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.paused_until_ms, Some(42_000));
        let legacy: DaemonConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.paused_until_ms, None);
    }

    #[test]
    fn exclusions_default_empty_and_roundtrip() {
        // Pre-#157 configs and sources load with no exclusions.
        let legacy: DaemonConfig =
            serde_json::from_str(r#"{"sources": [{"path": "/data/docs", "tag": "docs"}]}"#)
                .unwrap();
        assert!(legacy.exclusions.is_empty());
        assert!(legacy.sources[0].exclusions.is_empty());

        let mut cfg = DaemonConfig::default();
        cfg.set_exclusions(ExclusionRules {
            patterns: vec!["*.iso".to_string(), "node_modules/".to_string()],
            min_size: Some(1024),
            max_size: Some(1_000_000),
        });
        cfg.sources.push(Source {
            path: PathBuf::from("/data/docs"),
            tag: "docs".to_string(),
            exclusions: ExclusionRules::from_patterns(["*.tmp"]),
            hooks: crate::hooks::SourceHooks::default(),
            linux: None,
            windows: None,
        });
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(
            json.contains("\"patterns\":[\"*.iso\",\"node_modules/\"]"),
            "{json}"
        );
        let back: DaemonConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.exclusions, cfg.exclusions);
        assert_eq!(back.sources[0].exclusions, cfg.sources[0].exclusions);
        let effective = back.exclusions_for(&back.sources[0]);
        assert_eq!(effective.patterns, vec!["*.iso", "node_modules/", "*.tmp"]);
        assert_eq!(effective.min_size, Some(1024));
        assert_eq!(effective.max_size, Some(1_000_000));

        // An empty rule set is omitted from serialized configs.
        let empty_json = serde_json::to_string(&DaemonConfig::default()).unwrap();
        assert!(!empty_json.contains("exclusions"), "{empty_json}");
    }

    #[test]
    fn apfs_snapshot_defaults_off_and_roundtrips() {
        let legacy: DaemonConfig = serde_json::from_str("{}").unwrap();
        assert!(!legacy.apfs_snapshot, "APFS hook must default off");
        let cfg = DaemonConfig {
            apfs_snapshot: true,
            ..DaemonConfig::default()
        };
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"apfs_snapshot\":true"), "{json}");
        let back: DaemonConfig = serde_json::from_str(&json).unwrap();
        assert!(back.apfs_snapshot);
    }

    #[test]
    fn limits_default_and_roundtrip() {
        // Pre-#97 configs without `limits` load unlimited.
        let legacy: DaemonConfig = serde_json::from_str("{}").unwrap();
        assert!(legacy.limits.is_unlimited());
        let limits = RateLimitConfig {
            upload_bps: Some(1_000_000),
            download_bps: Some(500_000),
            burst_bytes: Some(65_536),
            pause_windows: vec![limnium_core::parse_pause_window("22:00-06:00").unwrap()],
        };
        let mut cfg = DaemonConfig::default();
        cfg.set_limits(limits.clone());
        let json = serde_json::to_string(&cfg).unwrap();
        let back: DaemonConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.limits, limits);
        assert!(json.contains("\"upload_bps\":1000000"), "{json}");
    }

    #[test]
    fn duplicates_monitor_defaults_roundtrip_and_parse() {
        // Pre-#96/#111 configs load with the monitor off and bounded defaults.
        let legacy: DaemonConfig = serde_json::from_str("{}").unwrap();
        assert!(!legacy.duplicates_monitor.enabled);
        assert_eq!(
            legacy.duplicates_monitor.interval_secs,
            limnium_core::DEFAULT_MONITOR_INTERVAL_SECS
        );
        assert_eq!(
            legacy.duplicates_monitor.max_files,
            Some(limnium_core::DEFAULT_MONITOR_MAX_FILES)
        );
        assert_eq!(parse_duplicates_monitor("1h").unwrap(), Some(3_600));
        assert_eq!(parse_duplicates_monitor("30m").unwrap(), Some(1_800));
        assert_eq!(parse_duplicates_monitor("90").unwrap(), Some(90));
        assert_eq!(parse_duplicates_monitor("off").unwrap(), None);
        assert_eq!(parse_duplicates_monitor("OFF").unwrap(), None);
        assert_eq!(parse_duplicates_monitor("0").unwrap(), None);
        assert!(parse_duplicates_monitor("soon").is_err());
        assert!(parse_duplicates_monitor("10").is_err(), "below minimum");
        let mut cfg = DaemonConfig::default();
        let monitor = limnium_core::DuplicatesMonitorConfig {
            enabled: true,
            interval_secs: 600,
            paths: vec![PathBuf::from("/data/pictures")],
            ..limnium_core::DuplicatesMonitorConfig::default()
        };
        assert!(
            !cfg.set_duplicates_monitor(monitor.clone()).enabled,
            "monitor defaults off"
        );
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"duplicates_monitor\""), "{json}");
        let back: DaemonConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.duplicates_monitor, monitor);
    }

    #[test]
    fn continuous_defaults_roundtrip_and_parse() {
        // Pre-#94 configs load with continuous sync off.
        let legacy: DaemonConfig = serde_json::from_str("{}").unwrap();
        assert!(!legacy.continuous.enabled);
        let enabled = parse_continuous("30").expect("parse 30");
        assert!(enabled.enabled);
        assert_eq!(enabled.debounce_secs, 30);
        assert_eq!(enabled.max_delay_secs, 120);
        assert_eq!(enabled.min_interval_secs, 30);
        assert_eq!(parse_continuous("1m").expect("1m").debounce_secs, 60);
        assert!(!parse_continuous("off").expect("off").enabled);
        assert!(!parse_continuous("OFF").expect("OFF").enabled);
        assert!(parse_continuous("soon").is_err());
        let mut cfg = DaemonConfig::default();
        cfg.set_continuous(enabled.clone());
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"continuous\""), "{json}");
        let back: DaemonConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.continuous, enabled);
        let disabled = parse_continuous("off").expect("off");
        assert_eq!(cfg.set_continuous(disabled.clone()), enabled);
        assert_eq!(cfg.continuous, disabled);
    }

    #[test]
    fn throttle_defaults_to_background_and_roundtrips() {
        let cfg = DaemonConfig::default();
        assert_eq!(cfg.throttle, crate::throttle::ThrottleMode::Background);
        let legacy: DaemonConfig = serde_json::from_str("{}").expect("legacy config");
        assert_eq!(legacy.throttle, crate::throttle::ThrottleMode::Background);
        let mut cfg = cfg;
        assert_eq!(
            cfg.set_throttle(crate::throttle::ThrottleMode::Normal),
            crate::throttle::ThrottleMode::Background
        );
        let json = serde_json::to_string(&cfg).expect("serialize");
        assert!(json.contains("\"throttle\":\"normal\""), "{json}");
        let back: DaemonConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.throttle, crate::throttle::ThrottleMode::Normal);
    }
}
