//! Native menu-bar extra (`NSStatusItem`) on macOS and system tray on
//! Linux (`StatusNotifierItem`).
//!
//! On macOS `scripts/package-macos-app.sh` compiles
//! `packaging/macos/status/LimniumStatus.m` into
//! `Contents/Frameworks/LimniumStatus.dylib`. The shim owns one
//! `NSStatusItem` with a fixed menu (status line, Open Limnium, Back Up
//! Now, Pause/Resume, separator, progress line) behind a small C ABI;
//! [`start_runtime`] probes for it, loads it with `dlopen()` and verifies
//! availability. Every entry point degrades to an `Err` when the shim is
//! absent or broken, so dev builds and `cargo test` never need it (and
//! tests never create a real status item).
//!
//! On Linux the same display/action model is served through a pure-Rust
//! `org.kde.StatusNotifierItem` + `com.canonical.dbusmenu` D-Bus service
//! (`crate::tray`) on a background thread; it is active only when a session
//! bus and a `StatusNotifierItem` host are present and is a graceful no-op
//! otherwise. On Windows the same model is served through the Win32
//! notification area (`Shell_NotifyIconW` + `TrackPopupMenu` in
//! `crate::win_tray`) on a background message thread and degrades to a
//! graceful no-op without an Explorer shell. Other platforms compile the
//! unavailable stub.
//!
//! Menu clicks enqueue action codes in the shim (or the Linux/Windows tray
//! queue); the app polls them about once a second and maps them to
//! [`StatusAction`]. [`display_for`] is the pure derivation from
//! `VaultStatus` to the title, status line, progress line, tooltip, and
//! state flags; [`drain_actions`] bounds how many actions one poll consumes.
//!
//! All raw FFI lives in the `ffi` module below (the app's audited-allow
//! `unsafe` boundary, mirroring `notify.rs` and `updater/sparkle.rs`).

#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::sync::OnceLock;

use crate::model::{Health, VaultStatus};

/// File name of the menu-bar shim embedded in `Contents/Frameworks/`.
pub const STATUS_SHIM_FILE: &str = "LimniumStatus.dylib";

/// Maximum menu-bar actions dispatched for one poll tick (a burst keeps
/// the queue bounded while preserving click order).
pub const MAX_ACTIONS_PER_POLL: usize = 8;

/// State flag: scheduled snapshots are paused (`limnium schedule --pause`).
pub const FLAG_PAUSED: i32 = 1 << 0;
/// State flag: a snapshot is running right now.
pub const FLAG_BACKING_UP: i32 = 1 << 1;
/// State flag: the daemon is unreachable.
pub const FLAG_OFFLINE: i32 = 1 << 2;
/// State flag: the vault is beyond 24x RPO (at risk).
pub const FLAG_AT_RISK: i32 = 1 << 3;

/// Maximum characters kept in the status item title.
const MAX_TITLE_CHARS: usize = 60;
/// Maximum characters kept in the menu status line.
const MAX_STATUS_CHARS: usize = 140;
/// Maximum characters kept in the menu progress line.
const MAX_PROGRESS_CHARS: usize = 100;
/// Maximum characters kept in the status item tooltip.
const MAX_TOOLTIP_CHARS: usize = 240;

/// One menu-bar action queued by the Objective-C shim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusAction {
    /// Bring the app window / application to the front.
    Open,
    /// Trigger a manual backup through daemon IPC.
    BackupNow,
    /// Pause or resume the daemon's scheduled snapshots.
    TogglePause,
    /// Pause scheduled snapshots for one hour (#159).
    PauseOneHour,
    /// Pause scheduled snapshots until the next UTC midnight (#159).
    PauseUntilTomorrow,
    /// Quit the app process (#159).
    Quit,
}

impl StatusAction {
    /// Wire code understood by the shim (`limnium_status_take_action`).
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::Open => 1,
            Self::BackupNow => 2,
            Self::TogglePause => 3,
            Self::PauseOneHour => 4,
            Self::PauseUntilTomorrow => 5,
            Self::Quit => 6,
        }
    }

    /// Decode a shim action code; `0` and unknown future codes map to
    /// `None` so newer shims degrade gracefully.
    #[must_use]
    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            1 => Some(Self::Open),
            2 => Some(Self::BackupNow),
            3 => Some(Self::TogglePause),
            4 => Some(Self::PauseOneHour),
            5 => Some(Self::PauseUntilTomorrow),
            6 => Some(Self::Quit),
            _ => None,
        }
    }
}

/// Everything the shim renders, derived from one `VaultStatus` reading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusDisplay {
    /// Status item button title (for example `Limnium (paused)`).
    pub title: String,
    /// Disabled menu status line.
    pub status_line: String,
    /// Disabled menu progress line (empty unless a snapshot is running).
    pub progress_line: String,
    /// Status item tooltip.
    pub tooltip: String,
    /// Bitmask of `FLAG_*` state flags.
    pub flags: i32,
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Derive the menu-bar title, status line, progress line, tooltip, and
/// state flags from `VaultStatus`. `paused` is the daemon's scheduled-
/// snapshot pause flag (`VaultStatus::schedule_paused`). Offline wins
/// over everything; a running snapshot wins over paused/at-risk so the
/// live progress line stays visible; paused wins over at-risk. All text
/// is length-bounded.
#[must_use]
pub fn display_for(status: &VaultStatus, paused: bool) -> StatusDisplay {
    let offline = !status.online();
    let backing_up = status.backup_in_progress;
    let at_risk = !offline && status.health() == Health::Bad;
    let paused_state = !offline && (paused || !status.protected);

    let mut flags = 0;
    if paused_state {
        flags |= FLAG_PAUSED;
    }
    if backing_up {
        flags |= FLAG_BACKING_UP;
    }
    if offline {
        flags |= FLAG_OFFLINE;
    }
    if at_risk {
        flags |= FLAG_AT_RISK;
    }

    let minutes = status.last_snapshot_secs_ago / 60;
    let next_minutes = status.next_snapshot_secs / 60;
    let (title, status_line, progress_line) = if offline {
        (
            "Limnium (offline)",
            "Offline · limniumd unreachable".to_string(),
            String::new(),
        )
    } else if backing_up {
        (
            "Limnium (backing up)",
            "Backup in progress".to_string(),
            status.backup_sentence(),
        )
    } else if paused_state {
        (
            "Limnium (paused)",
            "Paused · scheduled snapshots paused until resumed".to_string(),
            String::new(),
        )
    } else if at_risk {
        let hours = status.last_snapshot_secs_ago / 3600;
        (
            "Limnium (at risk)",
            format!("At risk · last snapshot {hours} h ago"),
            String::new(),
        )
    } else if status.health() == Health::Warn {
        (
            "Limnium (delayed)",
            format!(
                "Delayed · last snapshot {minutes} m ago (RPO {} m)",
                status.rpo_secs / 60
            ),
            String::new(),
        )
    } else {
        (
            "Limnium",
            format!("Protected · last snapshot {minutes} m ago · next in {next_minutes} m"),
            String::new(),
        )
    };

    let title = truncate_chars(title, MAX_TITLE_CHARS);
    let status_line = truncate_chars(&status_line, MAX_STATUS_CHARS);
    let progress_line = truncate_chars(&progress_line, MAX_PROGRESS_CHARS);
    let tooltip = if status.name.trim().is_empty() {
        format!("{title} — {status_line}")
    } else {
        format!("{title} — {status_line} · {}", status.name.trim())
    };
    let tooltip = truncate_chars(&tooltip, MAX_TOOLTIP_CHARS);

    StatusDisplay {
        title,
        status_line,
        progress_line,
        tooltip,
        flags,
    }
}

/// Drain at most [`MAX_ACTIONS_PER_POLL`] (and at most `limit`) actions
/// from a `take` source, preserving order and stopping at the first
/// `None`.
#[must_use]
pub fn drain_actions(
    mut take: impl FnMut() -> Option<StatusAction>,
    limit: usize,
) -> Vec<StatusAction> {
    let cap = limit.min(MAX_ACTIONS_PER_POLL);
    let mut actions = Vec::new();
    while actions.len() < cap {
        match take() {
            Some(action) => actions.push(action),
            None => break,
        }
    }
    actions
}

/// Live state of the menu-bar shim runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeStatus {
    /// No menu-bar shim is bundled (dev build) or the probe has not run.
    Unavailable,
    /// The shim was found but is unusable (failed to load or unavailable).
    Failed(String),
    /// The shim is loaded and available; `set_enabled` can create/destroy
    /// the status item.
    Active,
}

impl RuntimeStatus {
    /// True when the menu-bar extra / tray runtime is loaded and usable.
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }

    /// One-line human-readable status for Settings → Alerts.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Unavailable => unavailable_summary(),
            Self::Failed(error) => failed_summary(error),
            Self::Active => active_summary(),
        }
    }
}

#[cfg(target_os = "macos")]
fn unavailable_summary() -> String {
    "Menu-bar extra is not embedded in this build — it needs the packaged Limnium.app on macOS; `limnium schedule --pause`/`--resume` stays available in the CLI"
        .to_string()
}

#[cfg(target_os = "linux")]
fn unavailable_summary() -> String {
    "System tray is unavailable — it needs a D-Bus session bus and a StatusNotifierItem host (KDE Plasma, XFCE panel, GNOME AppIndicator extension, waybar); `limnium schedule --pause`/`--resume` stays available in the CLI"
        .to_string()
}

#[cfg(target_os = "windows")]
fn unavailable_summary() -> String {
    "System tray is unavailable — it needs the Windows notification area (Explorer shell); `limnium schedule --pause`/`--resume` stays available in the CLI"
        .to_string()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn unavailable_summary() -> String {
    "Menu-bar extra is not embedded in this build — it needs the packaged Limnium.app on macOS; `limnium schedule --pause`/`--resume` stays available in the CLI"
        .to_string()
}

#[cfg(target_os = "macos")]
fn failed_summary(error: &str) -> String {
    format!("Menu-bar extra unavailable — {error}")
}

#[cfg(target_os = "linux")]
fn failed_summary(error: &str) -> String {
    format!("System tray unavailable — {error}")
}

#[cfg(target_os = "windows")]
fn failed_summary(error: &str) -> String {
    format!("System tray unavailable — {error}")
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn failed_summary(error: &str) -> String {
    format!("Menu-bar extra unavailable — {error}")
}

#[cfg(target_os = "macos")]
fn active_summary() -> String {
    "Menu-bar extra active — status, Open Limnium, Back Up Now, and Pause/Resume in the macOS menu bar"
        .to_string()
}

#[cfg(target_os = "linux")]
fn active_summary() -> String {
    "System tray active — status, Open Limnium, Back Up Now, and Pause/Resume in the StatusNotifierItem tray"
        .to_string()
}

#[cfg(target_os = "windows")]
fn active_summary() -> String {
    "System tray active — status, Open Limnium, Back Up Now, and Pause/Resume in the Windows notification area"
        .to_string()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn active_summary() -> String {
    "Menu-bar extra active — status, Open Limnium, Back Up Now, and Pause/Resume in the macOS menu bar"
        .to_string()
}

#[cfg(target_os = "linux")]
fn unavailable_error() -> String {
    "system tray runtime is unavailable (needs a D-Bus session bus and a StatusNotifierItem host)"
        .to_string()
}

#[cfg(target_os = "windows")]
fn unavailable_error() -> String {
    "system tray runtime is unavailable (needs the Windows notification area / Explorer shell)"
        .to_string()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn unavailable_error() -> String {
    "menu-bar extra runtime is not embedded in this build".to_string()
}

#[cfg(target_os = "linux")]
fn failed_error(error: &str) -> String {
    format!("system tray runtime failed: {error}")
}

#[cfg(target_os = "windows")]
fn failed_error(error: &str) -> String {
    format!("system tray runtime failed: {error}")
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn failed_error(error: &str) -> String {
    format!("menu-bar extra runtime failed: {error}")
}

enum State {
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    Unavailable,
    Failed(String),
    Active(StatusRuntime),
}

static STATE: OnceLock<State> = OnceLock::new();

/// Probe for the platform tray runtime. Safe to call more than once; the
/// first result wins. Creation of the actual status item is deferred to
/// [`set_enabled`] so the persisted `menu_bar_status` preference decides
/// it. Never panics: a missing or broken tray leaves the app fully usable.
pub fn start_runtime() {
    let _ = STATE.set(probe_state());
}

#[cfg(target_os = "macos")]
fn probe_state() -> State {
    match shim_path() {
        Some(path) => match StatusRuntime::load(&path) {
            Ok(runtime) => match runtime.available() {
                Ok(true) => State::Active(runtime),
                Ok(false) => {
                    let detail = runtime.last_error();
                    State::Failed(if detail.is_empty() {
                        "menu-bar shim reported unavailable".to_string()
                    } else {
                        format!("menu-bar shim unavailable: {detail}")
                    })
                }
                Err(error) => State::Failed(error),
            },
            Err(error) => State::Failed(format!("cannot load {STATUS_SHIM_FILE}: {error}")),
        },
        None => State::Unavailable,
    }
}

#[cfg(target_os = "linux")]
fn probe_state() -> State {
    match crate::tray::start() {
        crate::tray::StartResult::Active(runtime) => State::Active(StatusRuntime::new(runtime)),
        crate::tray::StartResult::Unavailable => State::Unavailable,
        crate::tray::StartResult::Failed(error) => State::Failed(error),
    }
}

#[cfg(target_os = "windows")]
fn probe_state() -> State {
    match crate::win_tray::start() {
        crate::win_tray::StartResult::Active(runtime) => State::Active(StatusRuntime::new(runtime)),
        crate::win_tray::StartResult::Failed(error) => State::Failed(error),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn probe_state() -> State {
    State::Unavailable
}

#[cfg(target_os = "macos")]
fn shim_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let candidate = exe
        .parent()?
        .join("..")
        .join("Frameworks")
        .join(STATUS_SHIM_FILE);
    candidate.is_file().then_some(candidate)
}

/// Current runtime status; `Unavailable` before [`start_runtime`] has run.
#[must_use]
pub fn runtime_status() -> RuntimeStatus {
    match STATE.get() {
        Some(State::Active(_)) => RuntimeStatus::Active,
        Some(State::Failed(error)) => RuntimeStatus::Failed(error.clone()),
        Some(State::Unavailable) | None => RuntimeStatus::Unavailable,
    }
}

/// Show or hide the Dock icon (menu-bar-only mode; #159). macOS only:
/// sets `NSApplicationActivationPolicyAccessory` (hidden) or `Regular`
/// (shown) through the menu-bar shim.
///
/// # Errors
///
/// Returns a human-readable error when the runtime is inactive, the
/// platform is not macOS, or the shim has no support for it.
pub fn set_dock_visible(visible: bool) -> Result<(), String> {
    match STATE.get() {
        Some(State::Active(runtime)) => runtime.set_dock_visible(visible),
        Some(State::Failed(error)) => Err(failed_error(error)),
        Some(State::Unavailable) | None => Err(unavailable_error()),
    }
}

/// Create or destroy the real status item (idempotent). Called at
/// startup from the persisted `menu_bar_status` preference and from the
/// Settings → Alerts toggle.
///
/// # Errors
///
/// Returns a human-readable error when the runtime is not active or the
/// shim reports a failure.
pub fn set_enabled(enabled: bool) -> Result<(), String> {
    match STATE.get() {
        Some(State::Active(runtime)) => {
            if enabled {
                runtime.create()
            } else {
                runtime.destroy()
            }
        }
        Some(State::Failed(error)) => Err(failed_error(error)),
        Some(State::Unavailable) | None => Err(unavailable_error()),
    }
}

/// Push one derived display to the status item/menu.
///
/// # Errors
///
/// Returns a human-readable error when the runtime is not active or the
/// shim reports a failure.
pub fn update(display: &StatusDisplay) -> Result<(), String> {
    match STATE.get() {
        Some(State::Active(runtime)) => runtime.update(display),
        Some(State::Failed(error)) => Err(failed_error(error)),
        Some(State::Unavailable) | None => Err(unavailable_error()),
    }
}

/// Take the next queued menu-bar action, if any. Gracefully returns
/// `None` when the runtime is unavailable or the shim reports an error.
#[must_use]
pub fn take_action() -> Option<StatusAction> {
    match STATE.get() {
        Some(State::Active(runtime)) => runtime.take_action().ok().flatten(),
        Some(State::Failed(_) | State::Unavailable) | None => None,
    }
}

/// Show one native notification through the Windows tray runtime (the
/// Windows native-notification backend): a `WinRT` toast first, falling
/// back to a `Shell_NotifyIconW` `NIF_INFO` balloon on the existing tray
/// icon. Returns an error when the tray runtime is unavailable or both
/// paths fail; never panics.
///
/// # Errors
///
/// Returns a human-readable error when the tray runtime is not active,
/// the toast path fails and the tray icon is disabled, or the tray
/// window cannot be reached.
#[cfg(target_os = "windows")]
pub fn notify(title: &str, body: &str, level: crate::notify::NotifyLevel) -> Result<(), String> {
    match STATE.get() {
        Some(State::Active(runtime)) => runtime.notify(title, body, level),
        Some(State::Failed(error)) => Err(failed_error(error)),
        Some(State::Unavailable) | None => Err(unavailable_error()),
    }
}

#[cfg(target_os = "linux")]
// The shared runtime API returns `Result` for every backend; the Linux
// queue has no error path for `take_action`.
#[allow(clippy::unnecessary_wraps, clippy::unused_self)]
mod imp {
    use super::{StatusAction, StatusDisplay};

    /// Handle to the background `StatusNotifierItem` tray thread.
    pub(crate) struct StatusRuntime {
        runtime: crate::tray::SniRuntime,
    }

    impl StatusRuntime {
        pub(crate) fn new(runtime: crate::tray::SniRuntime) -> Self {
            Self { runtime }
        }

        pub(crate) fn create(&self) -> Result<(), String> {
            self.runtime.enable(true)
        }

        pub(crate) fn destroy(&self) -> Result<(), String> {
            self.runtime.enable(false)
        }

        pub(crate) fn update(&self, display: &StatusDisplay) -> Result<(), String> {
            self.runtime.update(display)
        }

        pub(crate) fn take_action(&self) -> Result<Option<StatusAction>, String> {
            Ok(self.runtime.take_action())
        }

        pub(crate) fn set_dock_visible(&self, _visible: bool) -> Result<(), String> {
            Err("menu-bar-only mode is supported on macOS only".to_string())
        }
    }
}

#[cfg(target_os = "windows")]
// The shared runtime API returns `Result` for every backend; the Windows
// queue has no error path for `take_action`.
#[allow(clippy::unnecessary_wraps, clippy::unused_self)]
mod imp {
    use super::{StatusAction, StatusDisplay};

    /// Handle to the background Windows notification-area tray thread.
    pub(crate) struct StatusRuntime {
        runtime: crate::win_tray::WinTrayRuntime,
    }

    impl StatusRuntime {
        pub(crate) fn new(runtime: crate::win_tray::WinTrayRuntime) -> Self {
            Self { runtime }
        }

        pub(crate) fn create(&self) -> Result<(), String> {
            self.runtime.enable(true)
        }

        pub(crate) fn destroy(&self) -> Result<(), String> {
            self.runtime.enable(false)
        }

        pub(crate) fn update(&self, display: &StatusDisplay) -> Result<(), String> {
            self.runtime.update(display)
        }

        pub(crate) fn take_action(&self) -> Result<Option<StatusAction>, String> {
            Ok(self.runtime.take_action())
        }

        pub(crate) fn set_dock_visible(&self, _visible: bool) -> Result<(), String> {
            Err("menu-bar-only mode is supported on macOS only".to_string())
        }

        pub(crate) fn notify(
            &self,
            title: &str,
            body: &str,
            level: crate::notify::NotifyLevel,
        ) -> Result<(), String> {
            self.runtime.notify(title, body, level)
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
#[allow(clippy::unused_self, clippy::unnecessary_wraps, dead_code)]
mod imp {
    use std::path::Path;

    use super::{StatusAction, StatusDisplay};

    /// Stub for platforms without a tray backend: they keep the in-app
    /// status bar and CLI schedule pause.
    pub(crate) struct StatusRuntime;

    impl StatusRuntime {
        pub(crate) fn load(_shim_path: &Path) -> Result<Self, String> {
            Err("the menu-bar extra is only supported on macOS".to_string())
        }

        pub(crate) fn available(&self) -> Result<bool, String> {
            Ok(false)
        }

        pub(crate) fn create(&self) -> Result<(), String> {
            Err("the menu-bar extra is only supported on macOS".to_string())
        }

        pub(crate) fn destroy(&self) -> Result<(), String> {
            Ok(())
        }

        pub(crate) fn update(&self, _display: &StatusDisplay) -> Result<(), String> {
            Err("the menu-bar extra is only supported on macOS".to_string())
        }

        pub(crate) fn take_action(&self) -> Result<Option<StatusAction>, String> {
            Ok(None)
        }

        pub(crate) fn set_dock_visible(&self, _visible: bool) -> Result<(), String> {
            Err("menu-bar-only mode is supported on macOS only".to_string())
        }

        pub(crate) fn last_error(&self) -> String {
            String::new()
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::path::Path;

    use super::{ffi, StatusAction, StatusDisplay};

    /// Handle to the loaded menu-bar shim. Cheap to hold for the process
    /// lifetime; the underlying `dlopen` handle is intentionally never
    /// closed.
    pub(crate) struct StatusRuntime {
        symbols: ffi::Symbols,
    }

    impl StatusRuntime {
        /// Load the shim from `shim_path` and resolve every entry point.
        ///
        /// # Errors
        ///
        /// Returns a human-readable error when `dlopen` fails, the shim ABI
        /// version is not supported, or a required symbol is missing.
        pub(crate) fn load(shim_path: &Path) -> Result<Self, String> {
            let bytes = shim_path
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 shim path {}", shim_path.display()))?;
            let c_path = CString::new(bytes)
                .map_err(|_| format!("invalid shim path {}", shim_path.display()))?;
            let symbols = ffi::load(&c_path)?;
            Ok(Self { symbols })
        }

        pub(crate) fn available(&self) -> Result<bool, String> {
            match (self.symbols.available)() {
                0 => Ok(false),
                1 => Ok(true),
                code => Err(self.error_for("menu-bar availability probe failed", code)),
            }
        }

        pub(crate) fn create(&self) -> Result<(), String> {
            let code = (self.symbols.create)();
            if code == 0 {
                Ok(())
            } else {
                Err(self.error_for("menu-bar status item creation failed", code))
            }
        }

        pub(crate) fn destroy(&self) -> Result<(), String> {
            let code = (self.symbols.destroy)();
            if code == 0 {
                Ok(())
            } else {
                Err(self.error_for("menu-bar status item removal failed", code))
            }
        }

        pub(crate) fn update(&self, display: &StatusDisplay) -> Result<(), String> {
            let title = CString::new(display.title.as_str())
                .map_err(|_| "menu-bar title contains a NUL byte".to_string())?;
            let status_line = CString::new(display.status_line.as_str())
                .map_err(|_| "menu-bar status line contains a NUL byte".to_string())?;
            let progress_line = CString::new(display.progress_line.as_str())
                .map_err(|_| "menu-bar progress line contains a NUL byte".to_string())?;
            let tooltip = CString::new(display.tooltip.as_str())
                .map_err(|_| "menu-bar tooltip contains a NUL byte".to_string())?;
            let code = (self.symbols.update)(
                title.as_ptr(),
                status_line.as_ptr(),
                progress_line.as_ptr(),
                tooltip.as_ptr(),
                display.flags,
            );
            if code == 0 {
                Ok(())
            } else {
                Err(self.error_for("menu-bar status update failed", code))
            }
        }

        pub(crate) fn take_action(&self) -> Result<Option<StatusAction>, String> {
            let code = (self.symbols.take_action)();
            if code < 0 {
                return Err(self.error_for("menu-bar action poll failed", code));
            }
            Ok(StatusAction::from_code(code))
        }

        pub(crate) fn set_dock_visible(&self, visible: bool) -> Result<(), String> {
            let Some(function) = self.symbols.set_dock_visible else {
                return Err(
                    "the bundled menu-bar shim does not support menu-bar-only mode".to_string(),
                );
            };
            let code = function(i32::from(visible));
            if code == 0 {
                Ok(())
            } else {
                Err(self.error_for("dock visibility update failed", code))
            }
        }

        pub(crate) fn last_error(&self) -> String {
            ffi::c_string((self.symbols.last_error)())
        }

        fn error_for(&self, context: &str, code: i32) -> String {
            let detail = ffi::c_string((self.symbols.last_error)());
            if detail.is_empty() {
                format!("{context} (code {code})")
            } else {
                format!("{context}: {detail} (code {code})")
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod ffi {
    // SAFETY-REVIEWED: this module is the app's single boundary to macOS's
    // dynamic loader for the menu-bar shim. Every `unsafe` block below is
    // a thin wrapper around `dlopen(3)` / `dlsym(3)` / `CStr` with pointer
    // validity documented at each call site. The resolved function pointers
    // target the fixed C ABI declared by
    // `packaging/macos/status/LimniumStatus.m`; the shim itself marshals
    // AppKit work to the main thread, guards its action queue with a lock,
    // and catches AppKit exceptions.

    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 4;
    const SHIM_ABI_VERSION: c_int = 1;

    type FnAbi = extern "C" fn() -> c_int;
    type FnAvailable = extern "C" fn() -> c_int;
    type FnCreate = extern "C" fn() -> c_int;
    type FnDestroy = extern "C" fn() -> c_int;
    type FnUpdate =
        extern "C" fn(*const c_char, *const c_char, *const c_char, *const c_char, c_int) -> c_int;
    type FnTakeAction = extern "C" fn() -> c_int;
    type FnLastError = extern "C" fn() -> *const c_char;
    type FnSetDockVisible = extern "C" fn(c_int) -> c_int;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub(super) struct Symbols {
        pub(super) available: FnAvailable,
        pub(super) create: FnCreate,
        pub(super) destroy: FnDestroy,
        pub(super) update: FnUpdate,
        pub(super) take_action: FnTakeAction,
        pub(super) last_error: FnLastError,
        /// Optional (ABI 1 shims without it fall back to text-only mode).
        pub(super) set_dock_visible: Option<FnSetDockVisible>,
    }

    /// Load the shim and resolve its C entry points. The `dlopen` handle is
    /// deliberately leaked: the shim must stay loaded for the process
    /// lifetime so the returned function pointers remain valid.
    pub(super) fn load(path: &CString) -> Result<Symbols, String> {
        // SAFETY: `path` is a valid NUL-terminated C string. `dlopen`
        // returns a handle or null; on null we read the thread-local loader
        // error before returning.
        let handle = unsafe { dlopen(path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        if handle.is_null() {
            return Err(match last_loader_error() {
                Some(message) => format!("dlopen failed: {message}"),
                None => "dlopen failed".to_string(),
            });
        }

        let abi: FnAbi = resolve(handle, "limnium_status_abi_version")?;
        let abi_version = abi();
        if abi_version != SHIM_ABI_VERSION {
            return Err(format!(
                "unsupported LimniumStatus ABI {abi_version} (expected {SHIM_ABI_VERSION})"
            ));
        }

        Ok(Symbols {
            available: resolve(handle, "limnium_status_available")?,
            create: resolve(handle, "limnium_status_create")?,
            destroy: resolve(handle, "limnium_status_destroy")?,
            update: resolve(handle, "limnium_status_update")?,
            take_action: resolve(handle, "limnium_status_take_action")?,
            last_error: resolve(handle, "limnium_status_last_error")?,
            set_dock_visible: resolve_optional(handle, "limnium_status_set_dock_visible"),
        })
    }

    fn resolve_optional<T: Copy>(handle: *mut c_void, name: &str) -> Option<T> {
        let c_name = CString::new(name).ok()?;
        // SAFETY: `handle` is a live handle returned by `dlopen`; `c_name`
        // is NUL-terminated. `dlsym` returns the symbol address or null.
        let pointer = unsafe { dlsym(handle, c_name.as_ptr()) };
        if pointer.is_null() {
            return None;
        }
        // SAFETY: same ABI contract as `resolve` above (fixed shim C ABI).
        Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&pointer) })
    }

    fn resolve<T: Copy>(handle: *mut c_void, name: &str) -> Result<T, String> {
        let c_name = CString::new(name).map_err(|_| format!("invalid symbol name {name}"))?;
        // SAFETY: `handle` is a live handle returned by `dlopen`; `c_name`
        // is NUL-terminated. `dlsym` returns the symbol address or null.
        let pointer = unsafe { dlsym(handle, c_name.as_ptr()) };
        if pointer.is_null() {
            return Err(match last_loader_error() {
                Some(message) => format!("missing symbol {name}: {message}"),
                None => format!("missing symbol {name}"),
            });
        }
        // SAFETY: the requested symbol is one of the fixed `limnium_status_*`
        // C functions from the shim, whose signature matches `T` at each
        // call site in `imp` (same ABI; pointers and function pointers are
        // pointer-sized on macOS).
        Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&pointer) })
    }

    fn last_loader_error() -> Option<String> {
        // SAFETY: `dlerror` returns a thread-local NUL-terminated string or
        // null; the pointer is only read immediately here.
        let pointer = unsafe { dlerror() };
        if pointer.is_null() {
            None
        } else {
            Some(c_string(pointer))
        }
    }

    /// Copy a NUL-terminated string returned by the shim.
    pub(super) fn c_string(pointer: *const c_char) -> String {
        if pointer.is_null() {
            return String::new();
        }
        // SAFETY: the shim returns a NUL-terminated string that stays valid
        // until the next shim call on this thread; it is copied immediately.
        unsafe { CStr::from_ptr(pointer).to_string_lossy().into_owned() }
    }
}

pub(crate) use imp::StatusRuntime;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Connection;

    fn live_status() -> VaultStatus {
        let mut status = VaultStatus::offline();
        status.name = "lake".to_string();
        status.connection = Connection::Live;
        status.protected = true;
        status.rpo_secs = 300;
        status.last_snapshot_secs_ago = 240;
        status.next_snapshot_secs = 60;
        status
    }

    #[test]
    fn protected_display_has_no_state_flags_and_minute_sentences() {
        let display = display_for(&live_status(), false);
        assert_eq!(display.title, "Limnium");
        assert!(
            display
                .status_line
                .contains("Protected · last snapshot 4 m ago · next in 1 m"),
            "unexpected status line: {}",
            display.status_line
        );
        assert!(
            display.progress_line.is_empty(),
            "no snapshot -> no progress line"
        );
        assert_eq!(display.flags, 0, "protected idles without state flags");
        assert!(
            display.tooltip.contains("lake") && display.tooltip.contains("Protected"),
            "tooltip: {}",
            display.tooltip
        );
    }

    #[test]
    fn offline_display_wins_over_paused_and_flags_only_offline() {
        let display = display_for(&VaultStatus::offline(), true);
        assert_eq!(display.title, "Limnium (offline)");
        assert!(
            display.status_line.starts_with("Offline"),
            "{}",
            display.status_line
        );
        assert_eq!(display.flags, FLAG_OFFLINE, "offline only");
        assert!(display.progress_line.is_empty(), "offline has no progress");
    }

    #[test]
    fn paused_display_changes_title_flag_and_status_line() {
        let display = display_for(&live_status(), true);
        assert_eq!(display.title, "Limnium (paused)");
        assert_ne!(display.flags & FLAG_PAUSED, 0, "paused flag set");
        assert_eq!(display.flags & FLAG_OFFLINE, 0, "live is not offline");
        assert!(
            display.status_line.starts_with("Paused"),
            "{}",
            display.status_line
        );
        assert!(
            display.progress_line.is_empty(),
            "paused has no progress line"
        );
    }

    #[test]
    fn at_risk_display_uses_bad_health_and_hours() {
        let mut status = live_status();
        status.last_snapshot_secs_ago = 300 * 24 + 1;
        let display = display_for(&status, false);
        assert_eq!(display.title, "Limnium (at risk)");
        assert_ne!(display.flags & FLAG_AT_RISK, 0, "at-risk flag set");
        assert!(
            display.status_line.contains("last snapshot 2 h ago"),
            "unexpected at-risk line: {}",
            display.status_line
        );
    }

    #[test]
    fn delayed_display_maps_warn_health() {
        let mut status = live_status();
        status.last_snapshot_secs_ago = 700;
        let display = display_for(&status, false);
        assert_eq!(display.title, "Limnium (delayed)");
        assert!(
            display.status_line.contains("last snapshot 11 m ago"),
            "unexpected delayed line: {}",
            display.status_line
        );
        assert_eq!(display.flags, 0, "delayed is not at-risk");
    }

    #[test]
    fn backing_up_display_shows_live_progress_and_wins_over_paused() {
        let mut status = live_status();
        status.backup_in_progress = true;
        status.backup_progress = Some(limnium_core::SnapshotProgress {
            files_done: 4,
            files_total: 10,
            bytes_done: 400,
            bytes_total: 1_000,
        });
        let display = display_for(&status, true);
        assert_eq!(display.title, "Limnium (backing up)");
        assert_eq!(
            display.progress_line, "Backing up · 4 / 10 files",
            "progress line from SnapshotProgress"
        );
        assert_ne!(display.flags & FLAG_BACKING_UP, 0, "backing-up flag");
        assert_ne!(display.flags & FLAG_PAUSED, 0, "paused flag still reported");

        status.backup_progress = None;
        let fallback = display_for(&status, false);
        assert!(
            fallback.progress_line.starts_with("Backing up now"),
            "fallback progress line: {}",
            fallback.progress_line
        );
    }

    #[test]
    fn display_text_is_bounded() {
        let mut status = live_status();
        status.name = "x".repeat(500);
        let display = display_for(&status, false);
        assert!(
            display.tooltip.chars().count() <= MAX_TOOLTIP_CHARS + 1,
            "tooltip is bounded: {} chars",
            display.tooltip.chars().count()
        );
        assert!(
            display.tooltip.ends_with('…'),
            "truncated tooltip is marked"
        );
        assert!(display.title.chars().count() <= MAX_TITLE_CHARS);
        assert!(display.status_line.chars().count() <= MAX_STATUS_CHARS);
        assert!(display.progress_line.chars().count() <= MAX_PROGRESS_CHARS);
    }

    #[test]
    fn action_codes_roundtrip_and_unknown_codes_are_ignored() {
        for action in [
            StatusAction::Open,
            StatusAction::BackupNow,
            StatusAction::TogglePause,
            StatusAction::PauseOneHour,
            StatusAction::PauseUntilTomorrow,
            StatusAction::Quit,
        ] {
            assert_eq!(StatusAction::from_code(action.code()), Some(action));
        }
        assert_eq!(StatusAction::Open.code(), 1);
        assert_eq!(StatusAction::BackupNow.code(), 2);
        assert_eq!(StatusAction::TogglePause.code(), 3);
        assert_eq!(StatusAction::PauseOneHour.code(), 4);
        assert_eq!(StatusAction::PauseUntilTomorrow.code(), 5);
        assert_eq!(StatusAction::Quit.code(), 6);
        assert_eq!(StatusAction::from_code(0), None, "0 is no action");
        assert_eq!(StatusAction::from_code(99), None, "unknown future code");
        assert_eq!(StatusAction::from_code(-1), None, "negative code");
    }

    #[test]
    fn drain_actions_is_ordered_and_bounded() {
        let queue = [
            StatusAction::Open,
            StatusAction::BackupNow,
            StatusAction::TogglePause,
            StatusAction::Open,
            StatusAction::BackupNow,
            StatusAction::TogglePause,
            StatusAction::Open,
            StatusAction::BackupNow,
            StatusAction::TogglePause,
            StatusAction::Open,
        ];
        let mut iter = queue.iter().copied();
        let drained = drain_actions(|| iter.next(), 100);
        assert_eq!(
            drained.len(),
            MAX_ACTIONS_PER_POLL,
            "drain is clamped to MAX_ACTIONS_PER_POLL"
        );
        assert_eq!(
            drained,
            queue[..MAX_ACTIONS_PER_POLL].to_vec(),
            "order preserved"
        );

        let mut iter = queue.iter().copied();
        assert_eq!(
            drain_actions(|| iter.next(), 2),
            vec![StatusAction::Open, StatusAction::BackupNow],
            "explicit limit respected"
        );

        let mut empty = std::iter::empty();
        assert!(
            drain_actions(|| empty.next(), 5).is_empty(),
            "empty source yields no actions"
        );
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    #[test]
    fn runtime_is_a_graceful_noop_without_bundled_shim() {
        start_runtime();
        assert_eq!(runtime_status(), RuntimeStatus::Unavailable);
        assert!(!runtime_status().is_active());
        let error = set_enabled(true).expect_err("shim is absent");
        assert!(
            error.contains("not embedded"),
            "unexpected enable error: {error}"
        );
        let error = update(&display_for(&live_status(), false)).expect_err("shim is absent");
        assert!(
            error.contains("not embedded"),
            "unexpected update error: {error}"
        );
        assert_eq!(take_action(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_runtime_is_a_graceful_noop_without_host() {
        start_runtime();
        // Headless CI has no session bus (or no StatusNotifierItem host);
        // either outcome must be graceful and never panic. On a real
        // desktop host the test leaves the tray untouched (no item is
        // created by tests).
        match runtime_status() {
            RuntimeStatus::Unavailable => {
                let error = set_enabled(true).expect_err("tray is unavailable");
                assert!(
                    error.contains("tray") && error.contains("StatusNotifierItem"),
                    "unexpected enable error: {error}"
                );
                let error =
                    update(&display_for(&live_status(), false)).expect_err("tray is unavailable");
                assert!(error.contains("tray"), "unexpected update error: {error}");
                assert_eq!(take_action(), None, "no queued actions without host");
            }
            RuntimeStatus::Failed(error) => {
                assert!(!error.is_empty(), "failed status carries an error message");
                let enable_error = set_enabled(true).expect_err("tray is unusable");
                assert!(
                    enable_error.contains("system tray runtime failed"),
                    "unexpected enable error: {enable_error}"
                );
                assert_eq!(take_action(), None, "no queued actions");
            }
            RuntimeStatus::Active => {}
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_runtime_is_a_graceful_noop_without_shell() {
        start_runtime();
        // A headless CI session may have no Explorer taskbar; either outcome
        // must be graceful and never panic. On a desktop shell the test
        // leaves the tray untouched (no icon is added by tests).
        match runtime_status() {
            RuntimeStatus::Unavailable => {
                let error = set_enabled(true).expect_err("tray is unavailable");
                assert!(error.contains("tray"), "unexpected enable error: {error}");
                assert_eq!(take_action(), None, "no queued actions without host");
            }
            RuntimeStatus::Failed(error) => {
                assert!(!error.is_empty(), "failed status carries an error message");
                let enable_error = set_enabled(true).expect_err("tray is unusable");
                assert!(
                    enable_error.contains("system tray runtime failed"),
                    "unexpected enable error: {enable_error}"
                );
                assert_eq!(take_action(), None, "no queued actions");
            }
            RuntimeStatus::Active => {}
        }
    }

    #[test]
    fn status_summaries_describe_fallback_and_active_states() {
        let unavailable = RuntimeStatus::Unavailable.summary();
        #[cfg(target_os = "linux")]
        assert!(
            unavailable.contains("StatusNotifierItem"),
            "unavailable summary explains the host requirement: {unavailable}"
        );
        #[cfg(target_os = "windows")]
        assert!(
            unavailable.contains("System tray is unavailable"),
            "unavailable summary explains the host requirement: {unavailable}"
        );
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        assert!(
            unavailable.contains("not embedded"),
            "unavailable summary explains the missing shim: {unavailable}"
        );
        assert!(
            RuntimeStatus::Failed("boom".to_string())
                .summary()
                .contains("boom"),
            "failed summary carries the error"
        );
        let active = RuntimeStatus::Active.summary();
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        assert!(
            active.contains("System tray active"),
            "active summary: {active}"
        );
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        assert!(
            active.contains("Menu-bar extra active"),
            "active summary: {active}"
        );
    }
}
