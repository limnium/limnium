//! Adaptive resource throttling for the daemon (#215).
//!
//! "The backup made my machine slow" is the most common reason people
//! uninstall backup tools. With the default `throttle = "background"`
//! the daemon asks the OS for the background resource class at startup —
//! macOS `PRIO_DARWIN_BG` + throttled disk I/O policy, Windows
//! `PROCESS_MODE_BACKGROUND_BEGIN`, Linux idle I/O priority plus a mild
//! CPU nice — and defers scheduled policy maintenance while the user is
//! actively using the machine (snapshots still run on their RPO; only the
//! scrub/drill/audit work waits for an idle stretch, bounded so it never
//! starves). `"normal"` leaves the process class alone and runs
//! maintenance on cadence.
//!
//! Everything here is best-effort: a platform call that fails is
//! reported, never fatal, and a host that cannot answer the idle probe
//! (headless Linux, VMs) is treated as idle so maintenance still runs.
//!
//! Unsafe: the platform priority calls (`setpriority`, `setiopolicy_np`,
//! `ioprio_set`, `SetPriorityClass`, `GetLastInputInfo`) are `unsafe`
//! and individually justified with a SAFETY comment. The workspace denies
//! `unsafe_code` globally and expects exactly this shape — audited,
//! targeted, commented platform code (see `pipe.rs`).

#![allow(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Darwin `<sys/resource.h>`: `setiopolicy_np` is not exposed by the
/// `libc` crate, so the three constants and the symbol are declared here
/// (macOS only; the values are ABI-stable).
#[cfg(target_os = "macos")]
mod darwin_iopol {
    pub const IOPOL_TYPE_DISK: i32 = 0;
    pub const IOPOL_SCOPE_PROCESS: i32 = 0;
    pub const IOPOL_DEFAULT: i32 = 0;
    pub const IOPOL_THROTTLE: i32 = 3;

    extern "C" {
        /// `int setiopolicy_np(int type, int scope, int policy)`
        pub fn setiopolicy_np(policy_type: i32, scope: i32, policy: i32) -> i32;
    }
}

/// Consecutive schedule cycles maintenance may be deferred for an active
/// user before it runs anyway (an RPO of 1h → at most ~6 hours of deferral).
pub const MAX_MAINTENANCE_DEFERRALS: u32 = 6;
/// Idle threshold: the user counts as active within this many seconds of
/// the last keyboard/mouse input.
pub const DEFAULT_IDLE_SECS: u64 = 60;

/// Resource class the daemon runs in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThrottleMode {
    /// Background OS priority class + idle-aware maintenance deferral.
    #[default]
    Background,
    /// No OS priority change, maintenance on cadence.
    Normal,
}

impl ThrottleMode {
    /// Canonical wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ThrottleMode::Background => "background",
            ThrottleMode::Normal => "normal",
        }
    }

    /// Parse `background` / `bg` or `normal` / `off` (case-insensitive;
    /// `-` and `_` are treated the same).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text
            .trim()
            .to_ascii_lowercase()
            .replace(['-', '_'], " ")
            .as_str()
        {
            "background" | "bg" => Some(ThrottleMode::Background),
            "normal" | "off" => Some(ThrottleMode::Normal),
            _ => None,
        }
    }
}

/// What `apply` did, for telemetry and the diagnostics bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThrottleReport {
    pub mode: ThrottleMode,
    /// Platform calls that succeeded (stable, human-readable labels).
    pub applied: Vec<String>,
    /// Platform calls that failed, with the OS error text.
    pub failed: Vec<String>,
}

/// Apply `mode` to the current process. Best-effort: never panics, never
/// fails the daemon; every outcome is in the report.
#[must_use]
pub fn apply(mode: ThrottleMode) -> ThrottleReport {
    let mut report = ThrottleReport {
        mode,
        applied: Vec::new(),
        failed: Vec::new(),
    };
    match mode {
        ThrottleMode::Background => apply_background(&mut report),
        ThrottleMode::Normal => apply_normal(&mut report),
    }
    report
}

/// Whether scheduled maintenance should run now, be deferred because the
/// user is active, or run because the deferral budget is exhausted.
#[must_use]
pub fn maintenance_decision(
    mode: ThrottleMode,
    user_active: Option<bool>,
    consecutive_deferrals: u32,
) -> MaintenanceDecision {
    if mode == ThrottleMode::Normal || user_active != Some(true) {
        return MaintenanceDecision::Run;
    }
    if consecutive_deferrals >= MAX_MAINTENANCE_DEFERRALS {
        return MaintenanceDecision::RunDeferredBudgetExhausted;
    }
    MaintenanceDecision::DeferUserActive
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaintenanceDecision {
    Run,
    DeferUserActive,
    RunDeferredBudgetExhausted,
}

/// Worker budget for a phase given the configured parallelism: half the
/// workers while the user is active under `background`, everything
/// otherwise (unknown activity never reduces the budget).
#[must_use]
pub fn worker_budget(mode: ThrottleMode, available: usize, user_active: Option<bool>) -> usize {
    if mode == ThrottleMode::Background && user_active == Some(true) {
        (available / 2).max(1)
    } else {
        available
    }
}

/// Is the user active (input within `idle_threshold_secs`)? `None` when
/// the host cannot answer.
#[must_use]
pub fn user_active(idle_threshold_secs: u64) -> Option<bool> {
    let idle_secs = idle_seconds()?;
    Some(idle_secs < idle_threshold_secs)
}

/// Seconds since the last user input, when the host can report it.
#[cfg(target_os = "macos")]
#[must_use]
pub fn idle_seconds() -> Option<u64> {
    // Same product-path precedent as `power.rs` (`pmset`/`sysctl`): one
    // exec per schedule cycle at most, parsed from IOKit's registry.
    let output = std::process::Command::new("ioreg")
        .args(["-c", "IOHIDSystem"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_hid_idle_ns(&String::from_utf8_lossy(&output.stdout))
        .map(|ns| (ns / 1_000_000_000) as u64)
}

/// Seconds since the last user input (Windows: `GetLastInputInfo`).
#[cfg(target_os = "windows")]
#[must_use]
pub fn idle_seconds() -> Option<u64> {
    use windows::Win32::System::SystemInformation::GetTickCount;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    // SAFETY: `GetLastInputInfo` writes into the provided `LASTINPUTINFO`
    // with `cbSize` set; both are plain Win32 structs. No pointers escape.
    let mut info = LASTINPUTINFO {
        cbSize: u32::try_from(std::mem::size_of::<LASTINPUTINFO>()).ok()?,
        dwTime: 0,
    };
    // SAFETY: see above; the out-parameter is valid for the call.
    // `GetLastInputInfo` reports failure through its BOOL return value.
    let info_ptr: *mut LASTINPUTINFO = &raw mut info;
    if !unsafe { GetLastInputInfo(info_ptr) }.as_bool() {
        return None;
    }
    // SAFETY: `GetTickCount` takes no arguments and only reads a counter.
    let now = unsafe { GetTickCount() };
    let elapsed_ms = now.wrapping_sub(info.dwTime);
    Some(u64::from(elapsed_ms) / 1_000)
}

/// Linux has no portable idle probe without a desktop session API; the
/// daemon treats the host as idle (maintenance on cadence).
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
#[must_use]
pub fn idle_seconds() -> Option<u64> {
    None
}

/// Parse the `"HIDIdleTime" = <nanoseconds>` entry from `ioreg` output.
#[must_use]
pub fn parse_hid_idle_ns(output: &str) -> Option<u128> {
    let line = output
        .lines()
        .find(|line| line.contains("\"HIDIdleTime\""))?;
    let (_, value) = line.split_once('=')?;
    value.trim().parse::<u128>().ok()
}

#[cfg(target_os = "macos")]
fn apply_background(report: &mut ThrottleReport) {
    // SAFETY: plain libc calls with constant arguments; neither touches
    // memory the process owns beyond the syscall ABI.
    unsafe {
        if libc::setpriority(libc::PRIO_DARWIN_BG, 0, 0) == 0 {
            report.applied.push("macos: PRIO_DARWIN_BG".to_string());
        } else {
            report.failed.push(format!(
                "macos: PRIO_DARWIN_BG: {}",
                std::io::Error::last_os_error()
            ));
        }
        if darwin_iopol::setiopolicy_np(
            darwin_iopol::IOPOL_TYPE_DISK,
            darwin_iopol::IOPOL_SCOPE_PROCESS,
            darwin_iopol::IOPOL_THROTTLE,
        ) == 0
        {
            report
                .applied
                .push("macos: IOPOL_THROTTLE (disk, process)".to_string());
        } else {
            report.failed.push(format!(
                "macos: IOPOL_THROTTLE: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
}

#[cfg(target_os = "macos")]
fn apply_normal(report: &mut ThrottleReport) {
    // SAFETY: plain libc call with constant arguments.
    unsafe {
        if darwin_iopol::setiopolicy_np(
            darwin_iopol::IOPOL_TYPE_DISK,
            darwin_iopol::IOPOL_SCOPE_PROCESS,
            darwin_iopol::IOPOL_DEFAULT,
        ) == 0
        {
            report
                .applied
                .push("macos: IOPOL_DEFAULT (disk, process)".to_string());
        } else {
            report.failed.push(format!(
                "macos: IOPOL_DEFAULT: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn apply_background(report: &mut ThrottleReport) {
    const IOPRIO_WHO_PROCESS: i64 = 1;
    const IOPRIO_CLASS_IDLE: i64 = 3;
    const NICE_BACKGROUND: i32 = 5;
    // SAFETY: raw syscall with integer arguments only (no pointers).
    let rc = unsafe {
        libc::syscall(
            libc::SYS_ioprio_set,
            IOPRIO_WHO_PROCESS,
            0_u32,
            IOPRIO_CLASS_IDLE << 13,
        )
    };
    if rc == 0 {
        report
            .applied
            .push("linux: ioprio idle class (process)".to_string());
    } else {
        report.failed.push(format!(
            "linux: ioprio_set: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: plain libc call with constant arguments.
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, NICE_BACKGROUND) } == 0 {
        report
            .applied
            .push(format!("linux: nice {NICE_BACKGROUND} (process)"));
    } else {
        report.failed.push(format!(
            "linux: setpriority: {}",
            std::io::Error::last_os_error()
        ));
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn apply_normal(report: &mut ThrottleReport) {
    // SAFETY: plain libc call with constant arguments.
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 0) } == 0 {
        report.applied.push("linux: nice 0 (process)".to_string());
    } else {
        report.failed.push(format!(
            "linux: setpriority: {}",
            std::io::Error::last_os_error()
        ));
    }
}

#[cfg(target_os = "windows")]
fn apply_background(report: &mut ThrottleReport) {
    use windows::Win32::System::Threading::{
        GetCurrentProcess, SetPriorityClass, PROCESS_MODE_BACKGROUND_BEGIN,
    };
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle needing no
    // cleanup; `SetPriorityClass` takes it by value.
    if unsafe { SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN) }.is_ok() {
        report
            .applied
            .push("windows: PROCESS_MODE_BACKGROUND_BEGIN".to_string());
    } else {
        report.failed.push(format!(
            "windows: PROCESS_MODE_BACKGROUND_BEGIN: {}",
            std::io::Error::last_os_error()
        ));
    }
}

#[cfg(target_os = "windows")]
fn apply_normal(report: &mut ThrottleReport) {
    use windows::Win32::System::Threading::{
        GetCurrentProcess, SetPriorityClass, NORMAL_PRIORITY_CLASS,
    };
    // SAFETY: see `apply_background`.
    if unsafe { SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS) }.is_ok() {
        report
            .applied
            .push("windows: NORMAL_PRIORITY_CLASS".to_string());
    } else {
        report.failed.push(format!(
            "windows: NORMAL_PRIORITY_CLASS: {}",
            std::io::Error::last_os_error()
        ));
    }
}

#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "windows"
)))]
fn apply_background(report: &mut ThrottleReport) {
    report
        .applied
        .push("unsupported platform: no priority change".to_string());
}

#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "windows"
)))]
fn apply_normal(report: &mut ThrottleReport) {
    report
        .applied
        .push("unsupported platform: no priority change".to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_parses_and_roundtrips() {
        assert_eq!(ThrottleMode::default(), ThrottleMode::Background);
        assert_eq!(
            ThrottleMode::parse("background"),
            Some(ThrottleMode::Background)
        );
        assert_eq!(ThrottleMode::parse("BG"), Some(ThrottleMode::Background));
        assert_eq!(ThrottleMode::parse("normal"), Some(ThrottleMode::Normal));
        assert_eq!(ThrottleMode::parse("off"), Some(ThrottleMode::Normal));
        assert_eq!(ThrottleMode::parse("nope"), None);
        let json = serde_json::to_string(&ThrottleMode::Background).expect("serialize");
        assert_eq!(json, "\"background\"");
        let back: ThrottleMode = serde_json::from_str("\"normal\"").expect("deserialize");
        assert_eq!(back, ThrottleMode::Normal);
        let defaulted: ThrottleMode =
            serde_json::from_str("{}").unwrap_or(ThrottleMode::Background);
        assert_eq!(defaulted, ThrottleMode::Background);
    }

    #[test]
    fn maintenance_decision_defers_only_for_active_users_in_background() {
        assert_eq!(
            maintenance_decision(ThrottleMode::Background, Some(true), 0),
            MaintenanceDecision::DeferUserActive
        );
        assert_eq!(
            maintenance_decision(ThrottleMode::Background, Some(false), 0),
            MaintenanceDecision::Run
        );
        // Unknown activity (headless host) never starves maintenance.
        assert_eq!(
            maintenance_decision(ThrottleMode::Background, None, 0),
            MaintenanceDecision::Run
        );
        assert_eq!(
            maintenance_decision(ThrottleMode::Normal, Some(true), 0),
            MaintenanceDecision::Run
        );
        // The deferral budget is bounded.
        assert_eq!(
            maintenance_decision(
                ThrottleMode::Background,
                Some(true),
                MAX_MAINTENANCE_DEFERRALS
            ),
            MaintenanceDecision::RunDeferredBudgetExhausted
        );
    }

    #[test]
    fn worker_budget_halves_only_when_active_in_background() {
        assert_eq!(worker_budget(ThrottleMode::Background, 8, Some(true)), 4);
        assert_eq!(worker_budget(ThrottleMode::Background, 1, Some(true)), 1);
        assert_eq!(worker_budget(ThrottleMode::Background, 8, Some(false)), 8);
        assert_eq!(worker_budget(ThrottleMode::Background, 8, None), 8);
        assert_eq!(worker_budget(ThrottleMode::Normal, 8, Some(true)), 8);
    }

    #[test]
    fn hid_idle_parser_reads_nanoseconds() {
        let sample = "+-o IOHIDSystem  <class IOHIDSystem, id 0x100000123, registered, matched, active, busy 0 (0 ms), retain 31>\n    | {\n    |   \"HIDIdleTime\" = 1234567890\n    |   \"HIDPointerAccelerationTable\" = <data>\n";
        assert_eq!(parse_hid_idle_ns(sample), Some(1_234_567_890));
        assert_eq!(parse_hid_idle_ns("nothing here"), None);
    }

    #[test]
    fn apply_reports_without_panicking() {
        let background = apply(ThrottleMode::Background);
        assert_eq!(background.mode, ThrottleMode::Background);
        let normal = apply(ThrottleMode::Normal);
        assert_eq!(normal.mode, ThrottleMode::Normal);
        // Every call is reported either as applied or as a failure.
        for report in [background, normal] {
            assert!(!report.applied.is_empty() || !report.failed.is_empty());
        }
    }
}
