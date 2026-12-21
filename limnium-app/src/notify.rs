//! Native alert notifications for the GPUI app.
//!
//! Three platform backends sit behind one runtime state:
//!
//! * **macOS** — `scripts/package-macos-app.sh` compiles
//!   `packaging/macos/notify/LimniumNotify.m` into
//!   `Contents/Frameworks/LimniumNotify.dylib`. The shim wraps
//!   `UNUserNotificationCenter` (with a legacy `NSUserNotificationCenter`
//!   fallback) behind a small C ABI; [`start_runtime`] probes for it, loads it
//!   with `dlopen()` and requests notification authorization once.
//! * **Linux** — [`crate::linux_notify`] calls
//!   `org.freedesktop.Notifications.Notify` on the session bus over pure-Rust
//!   `zbus`; it is active only when a session bus and a notification server
//!   are present.
//! * **Windows** — a native Windows toast through `WinRT`
//!   (`ToastNotificationManager` with the `ToastGeneric` template in
//!   [`crate::win_tray`]), falling back to the notification-area balloon
//!   (`Shell_NotifyIconW` `NIF_INFO`) shown by the running tray runtime;
//!   it is active only when the tray runtime is.
//!
//! Every entry point degrades to an `Err` when its backend is absent or
//! broken, so dev builds and `cargo test` never need one.
//!
//! The daemon already records alerts in the alert center
//! (`<vault>/alerts.json`); the app polls `VaultClient::notifications()` and
//! posts a native notification once for each alert that appears after the
//! startup baseline. [`AlertTracker`] is the pure selection/dedup helper
//! (identity = timestamp + kind + message hash, callers never post duplicates
//! or flood on a burst).
//!
//! All raw FFI lives in the `ffi` module below (the app's audited-allow
//! `unsafe` boundary, mirroring `updater/sparkle.rs`). The Linux backend
//! needs no `unsafe` at all.

use std::collections::{BTreeSet, VecDeque};
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::sync::OnceLock;

use limnium_core::notify::AlertRecord;

/// File name of the notification shim embedded in `Contents/Frameworks/`.
pub const NOTIFY_SHIM_FILE: &str = "LimniumNotify.dylib";

/// Maximum number of alert identities remembered for deduplication.
pub const MAX_SEEN_ALERTS: usize = 200;
/// Maximum native notifications posted for one poll (a burst keeps the
/// newest alerts; older ones are still marked seen).
pub const MAX_NOTIFICATIONS_PER_POLL: usize = 3;
/// Maximum characters kept in a notification title.
const MAX_NOTIFICATION_TITLE_CHARS: usize = 120;
/// Maximum characters kept in a notification body.
const MAX_NOTIFICATION_BODY_CHARS: usize = 400;

/// Severity of one native notification. Mapped to platform presentation:
/// the freedesktop urgency hint on Linux (`0` low, `1` normal, `2`
/// critical) and the Windows balloon fallback icon (`NIIF_INFO` /
/// `NIIF_WARNING` / `NIIF_ERROR`); macOS ignores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotifyLevel {
    /// Informational (snapshot success, duplicates, test).
    Info,
    /// Needs attention (at-risk RPO, low space).
    Warning,
    /// Failure or integrity anomaly.
    Error,
}

/// Severity derived from an alert kind wire name. Unknown future kinds
/// default to [`NotifyLevel::Info`].
#[must_use]
pub fn level_for_kind(kind: &str) -> NotifyLevel {
    match kind {
        "snapshot_failure" | "audit_anomaly" => NotifyLevel::Error,
        "at_risk" | "low_space" => NotifyLevel::Warning,
        _ => NotifyLevel::Info,
    }
}

/// One native notification derived from an alert-center record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertNotification {
    /// Stable notification identifier (same identity as the alert).
    pub identifier: String,
    /// Notification title (`AlertRecord::title` or a kind fallback).
    pub title: String,
    /// Notification body (redacted `AlertRecord::message`, truncated).
    pub body: String,
    /// Presentation severity derived from the alert kind.
    pub level: NotifyLevel,
}

/// Stable identity of an alert record: timestamp, kind, and an FNV-1a hash
/// of the message. Re-reading the same daemon alert yields the same value.
#[must_use]
pub fn alert_identity(alert: &AlertRecord) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in alert.message.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{}:{}:{hash:016x}", alert.ts_ms, alert.kind.as_str())
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

fn fallback_title(kind: &str) -> &'static str {
    match kind {
        "snapshot_success" => "Snapshot succeeded",
        "snapshot_failure" => "Snapshot failed",
        "at_risk" => "Backup at risk",
        "low_space" => "Low disk space",
        "audit_anomaly" => "Audit anomaly",
        "duplicates_found" => "New duplicates found",
        "test" => "Test alert",
        _ => "Limnium alert",
    }
}

fn fallback_body(kind: &str) -> &'static str {
    match kind {
        "snapshot_success" => "A snapshot completed.",
        "snapshot_failure" => "A snapshot failed.",
        "at_risk" => "The backup RPO is at risk.",
        "low_space" => "The backup destination is low on free space.",
        "audit_anomaly" => "An integrity audit reported an anomaly.",
        "duplicates_found" => "New duplicate files were found.",
        _ => "Limnium recorded a new alert.",
    }
}

/// Build the notification payload for one alert record. The title and body
/// prefer the record's redacted `title`/`message`; empty fields fall back to
/// kind-specific copy. Kinds are matched by wire name so newer daemon alert
/// kinds (for example `duplicates_found`) work without an app update.
#[must_use]
pub fn notification_for(alert: &AlertRecord) -> AlertNotification {
    let kind = alert.kind.as_str();
    let title = alert.title.trim();
    let title = if title.is_empty() {
        fallback_title(kind).to_string()
    } else {
        truncate_chars(title, MAX_NOTIFICATION_TITLE_CHARS)
    };
    let message = alert.message.trim();
    let body = if message.is_empty() {
        fallback_body(kind).to_string()
    } else {
        truncate_chars(message, MAX_NOTIFICATION_BODY_CHARS)
    };
    AlertNotification {
        identifier: format!("limnium.alert.{}", alert_identity(alert)),
        title,
        body,
        level: level_for_kind(kind),
    }
}

/// Bounded, deterministic alert-deduplication ledger.
///
/// The daemon appends alerts oldest-to-newest (`alerts.json` keeps the newest
/// 50). Call [`AlertTracker::baseline`] once at startup with the alerts that
/// already exist so they are not replayed; then call
/// [`AlertTracker::observe`] with each poll's alert list and post the
/// returned notifications.
#[derive(Clone, Debug)]
pub struct AlertTracker {
    seen: BTreeSet<String>,
    order: VecDeque<String>,
    max_seen: usize,
}

impl Default for AlertTracker {
    fn default() -> Self {
        Self::new(MAX_SEEN_ALERTS)
    }
}

impl AlertTracker {
    /// Create a tracker that remembers at most `max_seen` identities
    /// (clamped to at least one).
    #[must_use]
    pub fn new(max_seen: usize) -> Self {
        Self {
            seen: BTreeSet::new(),
            order: VecDeque::new(),
            max_seen: max_seen.max(1),
        }
    }

    /// Remember every alert currently present without notifying them.
    pub fn baseline(&mut self, alerts: &[AlertRecord]) {
        for alert in alerts {
            self.remember(&alert_identity(alert));
        }
    }

    /// Return notifications for alerts not seen before, bounded to
    /// [`MAX_NOTIFICATIONS_PER_POLL`]. Every observed alert is marked seen,
    /// including ones dropped by the bound.
    #[must_use]
    pub fn observe(&mut self, alerts: &[AlertRecord]) -> Vec<AlertNotification> {
        self.observe_bounded(alerts, MAX_NOTIFICATIONS_PER_POLL)
    }

    /// Like [`AlertTracker::observe`] with an explicit per-call bound. When
    /// more than `limit` alerts are new, the newest ones (the tail of the
    /// chronological daemon list) are returned.
    #[must_use]
    pub fn observe_bounded(
        &mut self,
        alerts: &[AlertRecord],
        limit: usize,
    ) -> Vec<AlertNotification> {
        let mut fresh = Vec::new();
        for alert in alerts {
            if self.remember(&alert_identity(alert)) {
                fresh.push(notification_for(alert));
            }
        }
        if fresh.len() > limit {
            let skip = fresh.len() - limit;
            fresh.drain(..skip);
        }
        fresh
    }

    /// Number of identities currently remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// True when no identities are remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    fn remember(&mut self, identity: &str) -> bool {
        if !self.seen.insert(identity.to_string()) {
            return false;
        }
        self.order.push_back(identity.to_string());
        while self.order.len() > self.max_seen {
            if let Some(evicted) = self.order.pop_front() {
                self.seen.remove(&evicted);
            }
        }
        true
    }
}

/// Live state of the native notification runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeStatus {
    /// No notification shim is bundled (dev build) or the probe has not run.
    Unavailable,
    /// The shim was found but is unusable (for example unbundled or failed to
    /// load).
    Failed(String),
    /// The shim is loaded and notification permission has been requested.
    Active,
}

impl RuntimeStatus {
    /// True when native notifications can be posted.
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }

    /// One-line human-readable status for Settings → Alerts and logs.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Unavailable => unavailable_summary(),
            Self::Failed(error) => format!("Native notifications unavailable — {error}"),
            Self::Active => active_summary(),
        }
    }
}

#[cfg(target_os = "macos")]
fn unavailable_summary() -> String {
    "Native notifications are not embedded in this build — alerts stay in the app and are delivered by webhooks"
        .to_string()
}

#[cfg(target_os = "linux")]
fn unavailable_summary() -> String {
    "Native notifications are unavailable — no org.freedesktop.Notifications server on the D-Bus session bus; alerts stay in the app and are delivered by webhooks"
        .to_string()
}

#[cfg(target_os = "windows")]
fn unavailable_summary() -> String {
    "Native notifications are unavailable — they need the Windows notification area (Explorer shell) and the tray runtime; alerts stay in the app and are delivered by webhooks"
        .to_string()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn unavailable_summary() -> String {
    "Native notifications are unavailable on this platform — alerts stay in the app and are delivered by webhooks"
        .to_string()
}

#[cfg(target_os = "macos")]
fn active_summary() -> String {
    "Native notifications active — new daemon alerts post one macOS notification".to_string()
}

#[cfg(target_os = "linux")]
fn active_summary() -> String {
    "Native notifications active — new daemon alerts post one freedesktop notification".to_string()
}

#[cfg(target_os = "windows")]
fn active_summary() -> String {
    "Native notifications active — new daemon alerts show a Windows toast (balloon fallback)"
        .to_string()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn active_summary() -> String {
    "Native notifications active".to_string()
}

#[cfg(target_os = "macos")]
fn unavailable_error() -> String {
    "native notification runtime is not embedded in this build".to_string()
}

#[cfg(target_os = "linux")]
fn unavailable_error() -> String {
    "native notifications need a freedesktop.org notification server (org.freedesktop.Notifications) on the D-Bus session bus"
        .to_string()
}

#[cfg(target_os = "windows")]
fn unavailable_error() -> String {
    "native notifications need the Windows notification area (Explorer shell) and the tray runtime"
        .to_string()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn unavailable_error() -> String {
    "native notifications are not supported on this platform".to_string()
}

fn failed_error(error: &str) -> String {
    format!("native notification runtime failed: {error}")
}

enum State {
    Unavailable,
    Failed(String),
    Active(NotifyRuntime),
}

static STATE: OnceLock<State> = OnceLock::new();

/// Probe for the platform backend, start its runtime, and (on macOS)
/// request notification authorization once. Safe to call more than once;
/// the first result wins. Never panics: a missing backend leaves the app
/// fully usable.
///
/// On Windows the notification backend is the notification-area tray
/// started by [`crate::statusbar::start_runtime`]; call that first.
pub fn start_runtime() {
    let _ = STATE.set(probe_state());
}

#[cfg(target_os = "macos")]
fn probe_state() -> State {
    match shim_path() {
        Some(path) => match NotifyRuntime::load(&path) {
            Ok(runtime) => match runtime.available() {
                Ok(true) => match runtime.request_authorization() {
                    Ok(()) => State::Active(runtime),
                    Err(error) => State::Failed(format!(
                        "notification authorization request failed: {error}"
                    )),
                },
                Ok(false) => {
                    let detail = runtime.last_error();
                    State::Failed(if detail.is_empty() {
                        "notification shim reported unavailable".to_string()
                    } else {
                        format!("notification shim unavailable: {detail}")
                    })
                }
                Err(error) => State::Failed(error),
            },
            Err(error) => State::Failed(format!("cannot load {NOTIFY_SHIM_FILE}: {error}")),
        },
        None => State::Unavailable,
    }
}

#[cfg(target_os = "linux")]
fn probe_state() -> State {
    match crate::linux_notify::start() {
        crate::linux_notify::StartResult::Active(runtime) => {
            State::Active(NotifyRuntime::new(runtime))
        }
        crate::linux_notify::StartResult::Unavailable => State::Unavailable,
        crate::linux_notify::StartResult::Failed(error) => State::Failed(error),
    }
}

#[cfg(target_os = "windows")]
fn probe_state() -> State {
    match crate::statusbar::runtime_status() {
        crate::statusbar::RuntimeStatus::Active => State::Active(NotifyRuntime),
        crate::statusbar::RuntimeStatus::Failed(error) => State::Failed(error),
        crate::statusbar::RuntimeStatus::Unavailable => State::Unavailable,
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
        .join(NOTIFY_SHIM_FILE);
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

/// Ask the platform for notification permission again (for example when
/// the user enables native notifications in Settings). Permission state
/// is also refreshed on each [`post`]. Linux/Windows have no
/// authorization step and return `Ok(())` while active.
///
/// # Errors
///
/// Returns a human-readable error when the runtime is not active or the
/// backend reports a failure.
pub fn request_authorization() -> Result<(), String> {
    match STATE.get() {
        Some(State::Active(runtime)) => runtime.request_authorization(),
        Some(State::Failed(error)) => Err(failed_error(error)),
        Some(State::Unavailable) | None => Err(unavailable_error()),
    }
}

/// Post one native notification at [`NotifyLevel::Info`].
///
/// # Errors
///
/// Returns a human-readable error when the runtime is unavailable,
/// permission was denied, or the backend reports a failure.
pub fn post(title: &str, body: &str, identifier: &str) -> Result<(), String> {
    post_with_level(title, body, identifier, NotifyLevel::Info)
}

/// Post one native notification with an explicit severity level. Returns
/// `Ok(())` when the backend accepted the request (macOS permission may
/// still be pending on first use).
///
/// # Errors
///
/// Returns a human-readable error when the runtime is unavailable,
/// permission was denied, or the backend reports a failure.
pub fn post_with_level(
    title: &str,
    body: &str,
    identifier: &str,
    level: NotifyLevel,
) -> Result<(), String> {
    match STATE.get() {
        Some(State::Active(runtime)) => runtime.post(title, body, identifier, level),
        Some(State::Failed(error)) => Err(failed_error(error)),
        Some(State::Unavailable) | None => Err(unavailable_error()),
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::unused_self, clippy::unnecessary_wraps)]
mod imp {
    use super::NotifyLevel;

    /// Handle to the background freedesktop notification service thread.
    pub(crate) struct NotifyRuntime {
        runtime: crate::linux_notify::LinuxNotifyRuntime,
    }

    impl NotifyRuntime {
        pub(crate) fn new(runtime: crate::linux_notify::LinuxNotifyRuntime) -> Self {
            Self { runtime }
        }

        pub(crate) fn request_authorization(&self) -> Result<(), String> {
            // The freedesktop notification server has no authorization step.
            Ok(())
        }

        pub(crate) fn post(
            &self,
            title: &str,
            body: &str,
            identifier: &str,
            level: NotifyLevel,
        ) -> Result<(), String> {
            self.runtime.post(title, body, identifier, level)
        }
    }
}

#[cfg(target_os = "windows")]
#[allow(clippy::unused_self, clippy::unnecessary_wraps)]
mod imp {
    use super::NotifyLevel;

    /// Handle to the Windows notification backend. The tray runtime
    /// itself lives in `statusbar`; this unit handle delegates (`WinRT`
    /// toast first, notification-area balloon fallback).
    pub(crate) struct NotifyRuntime;

    impl NotifyRuntime {
        pub(crate) fn request_authorization(&self) -> Result<(), String> {
            // Toasts and the balloon fallback have no authorization step.
            Ok(())
        }

        pub(crate) fn post(
            &self,
            title: &str,
            body: &str,
            identifier: &str,
            level: NotifyLevel,
        ) -> Result<(), String> {
            // Windows notifications have no stable string identity; each
            // post replaces any balloon already shown by the tray icon.
            let _ = identifier;
            crate::statusbar::notify(title, body, level)
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
#[allow(clippy::unused_self, clippy::unnecessary_wraps)]
mod imp {
    use super::NotifyLevel;

    /// Stub for platforms without a notification backend.
    pub(crate) struct NotifyRuntime;

    impl NotifyRuntime {
        pub(crate) fn request_authorization(&self) -> Result<(), String> {
            Err(super::unavailable_error())
        }

        pub(crate) fn post(
            &self,
            _title: &str,
            _body: &str,
            _identifier: &str,
            _level: NotifyLevel,
        ) -> Result<(), String> {
            Err(super::unavailable_error())
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::path::Path;

    use super::{ffi, NotifyLevel};

    /// Handle to the loaded notification shim. Cheap to hold for the process
    /// lifetime; the underlying `dlopen` handle is intentionally never closed.
    pub(crate) struct NotifyRuntime {
        symbols: ffi::Symbols,
    }

    impl NotifyRuntime {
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
                code => Err(self.error_for("notification availability probe failed", code)),
            }
        }

        pub(crate) fn request_authorization(&self) -> Result<(), String> {
            let code = (self.symbols.request_authorization)();
            if code == 0 {
                Ok(())
            } else {
                Err(self.error_for("notification authorization request failed", code))
            }
        }

        pub(crate) fn post(
            &self,
            title: &str,
            body: &str,
            identifier: &str,
            _level: NotifyLevel,
        ) -> Result<(), String> {
            let title = CString::new(title)
                .map_err(|_| "notification title contains a NUL byte".to_string())?;
            let body = CString::new(body)
                .map_err(|_| "notification body contains a NUL byte".to_string())?;
            let identifier = CString::new(identifier)
                .map_err(|_| "notification identifier contains a NUL byte".to_string())?;
            let code = (self.symbols.post)(title.as_ptr(), body.as_ptr(), identifier.as_ptr());
            if code == 0 {
                Ok(())
            } else {
                Err(self.error_for("native notification post failed", code))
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
    // dynamic loader for the notification shim. Every `unsafe` block below is
    // a thin wrapper around `dlopen(3)` / `dlsym(3)` / `CStr` with pointer
    // validity documented at each call site. The resolved function pointers
    // target the fixed C ABI declared by
    // `packaging/macos/notify/LimniumNotify.m`; the shim itself marshals
    // notification-center work to the main thread and guards its state.

    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 4;
    const SHIM_ABI_VERSION: c_int = 1;

    type FnAbi = extern "C" fn() -> c_int;
    type FnAvailable = extern "C" fn() -> c_int;
    type FnRequestAuthorization = extern "C" fn() -> c_int;
    type FnPost = extern "C" fn(*const c_char, *const c_char, *const c_char) -> c_int;
    type FnLastError = extern "C" fn() -> *const c_char;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub(super) struct Symbols {
        pub(super) available: FnAvailable,
        pub(super) request_authorization: FnRequestAuthorization,
        pub(super) post: FnPost,
        pub(super) last_error: FnLastError,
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

        let abi: FnAbi = resolve(handle, "limnium_notify_abi_version")?;
        let abi_version = abi();
        if abi_version != SHIM_ABI_VERSION {
            return Err(format!(
                "unsupported LimniumNotify ABI {abi_version} (expected {SHIM_ABI_VERSION})"
            ));
        }

        Ok(Symbols {
            available: resolve(handle, "limnium_notify_available")?,
            request_authorization: resolve(handle, "limnium_notify_request_authorization")?,
            post: resolve(handle, "limnium_notify_post")?,
            last_error: resolve(handle, "limnium_notify_last_error")?,
        })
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
        // SAFETY: the requested symbol is one of the fixed `limnium_notify_*`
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

pub(crate) use imp::NotifyRuntime;

#[cfg(test)]
mod tests {
    use super::*;
    use limnium_core::notify::AlertKind;
    use serde_json::Map;

    fn alert(ts_ms: u64, kind: AlertKind, message: &str) -> AlertRecord {
        AlertRecord {
            ts_ms,
            kind,
            title: kind.title().to_string(),
            message: message.to_string(),
            details: Map::new(),
        }
    }

    #[test]
    fn identity_is_stable_and_distinguishes_each_component() {
        let base = alert(
            1_700_000_000_000,
            AlertKind::SnapshotFailure,
            "tag docs: timeout",
        );
        let same = alert(
            1_700_000_000_000,
            AlertKind::SnapshotFailure,
            "tag docs: timeout",
        );
        assert_eq!(alert_identity(&base), alert_identity(&same));
        let other_ts = alert(
            1_700_000_000_001,
            AlertKind::SnapshotFailure,
            "tag docs: timeout",
        );
        let other_kind = alert(1_700_000_000_000, AlertKind::AtRisk, "tag docs: timeout");
        let other_message = alert(
            1_700_000_000_000,
            AlertKind::SnapshotFailure,
            "tag docs: refused",
        );
        assert_ne!(alert_identity(&base), alert_identity(&other_ts));
        assert_ne!(alert_identity(&base), alert_identity(&other_kind));
        assert_ne!(alert_identity(&base), alert_identity(&other_message));
        assert!(alert_identity(&base).starts_with("1700000000000:snapshot_failure:"));
        assert!(alert_identity(&base).ends_with(&format!("{:016x}", {
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            for byte in base.message.as_bytes() {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            hash
        })));
    }

    #[test]
    fn baseline_suppresses_existing_alerts_and_new_ones_notify_once() {
        let first = alert(100, AlertKind::SnapshotSuccess, "Snapshot #1 completed");
        let second = alert(200, AlertKind::AtRisk, "No snapshot for 30 m");
        let mut tracker = AlertTracker::default();
        tracker.baseline(&[first.clone(), second.clone()]);
        assert_eq!(tracker.len(), 2);
        assert!(
            tracker.observe(&[first.clone(), second.clone()]).is_empty(),
            "baseline alerts must not notify"
        );

        let third = alert(300, AlertKind::SnapshotFailure, "Snapshot #3 failed");
        let pending = tracker.observe(&[first.clone(), second.clone(), third.clone()]);
        assert_eq!(pending.len(), 1, "only the new alert should notify");
        assert_eq!(pending[0].title, "Snapshot failed");
        assert_eq!(pending[0].body, "Snapshot #3 failed");
        assert_eq!(
            pending[0].identifier,
            format!("limnium.alert.{}", alert_identity(&third))
        );
        assert!(
            tracker.observe(&[second, third.clone()]).is_empty(),
            "already notified alert must not repeat"
        );
        assert_eq!(pending, vec![notification_for(&third)]);
    }

    #[test]
    fn duplicate_records_in_one_batch_notify_once() {
        let duplicate = alert(400, AlertKind::LowSpace, "destination disk is full");
        let mut tracker = AlertTracker::default();
        tracker.baseline(&[]);
        let pending = tracker.observe(&[duplicate.clone(), duplicate.clone()]);
        assert_eq!(
            pending.len(),
            1,
            "duplicate identities must dedupe in a batch"
        );
        assert!(
            tracker.observe(&[duplicate]).is_empty(),
            "seen duplicate must stay deduped"
        );
    }

    #[test]
    fn burst_is_bounded_to_newest_and_all_marked_seen() {
        let alerts: Vec<AlertRecord> = (1..=6)
            .map(|index| {
                alert(
                    1_000 + index,
                    AlertKind::AuditAnomaly,
                    &format!("anomaly {index}"),
                )
            })
            .collect();
        let mut tracker = AlertTracker::default();
        tracker.baseline(&[]);
        let pending = tracker.observe(&alerts);
        assert_eq!(pending.len(), MAX_NOTIFICATIONS_PER_POLL);
        assert_eq!(
            pending.iter().map(|n| n.body.as_str()).collect::<Vec<_>>(),
            vec!["anomaly 4", "anomaly 5", "anomaly 6"],
            "a burst keeps the newest alerts"
        );
        assert!(
            tracker.observe(&alerts).is_empty(),
            "dropped burst alerts stay marked seen"
        );
    }

    #[test]
    fn seen_identities_are_bounded_and_oldest_are_evicted() {
        let mut tracker = AlertTracker::new(2);
        let alerts = [
            alert(1, AlertKind::SnapshotSuccess, "one"),
            alert(2, AlertKind::SnapshotSuccess, "two"),
            alert(3, AlertKind::SnapshotSuccess, "three"),
        ];
        tracker.baseline(&alerts);
        assert_eq!(tracker.len(), 2, "seen set is bounded");
        assert!(!tracker.is_empty(), "seen set should not be empty");
        let pending = tracker.observe(&[alerts[0].clone()]);
        assert_eq!(pending.len(), 1, "evicted oldest identity notifies again");
    }

    #[test]
    fn payload_prefers_record_title_and_message_and_truncates_long_bodies() {
        let long = "é".repeat(MAX_NOTIFICATION_BODY_CHARS + 25);
        let record = alert(500, AlertKind::SnapshotFailure, &long);
        let notification = notification_for(&record);
        assert_eq!(notification.title, "Snapshot failed");
        assert_eq!(
            notification.body.chars().count(),
            MAX_NOTIFICATION_BODY_CHARS + 1,
            "long body keeps the cap plus the ellipsis"
        );
        assert!(notification.body.ends_with('…'));

        let empty = AlertRecord {
            ts_ms: 600,
            kind: AlertKind::AtRisk,
            title: String::new(),
            message: "  ".to_string(),
            details: Map::new(),
        };
        let fallback = notification_for(&empty);
        assert_eq!(fallback.title, "Backup at risk");
        assert!(
            !fallback.body.is_empty(),
            "empty message gets kind fallback copy"
        );
    }

    #[test]
    fn kind_fallbacks_cover_alert_kinds_including_duplicates() {
        for kind in [
            "snapshot_success",
            "snapshot_failure",
            "at_risk",
            "low_space",
            "audit_anomaly",
            "duplicates_found",
        ] {
            assert!(!fallback_title(kind).is_empty(), "title for {kind}");
            assert!(!fallback_body(kind).is_empty(), "body for {kind}");
        }
        assert_eq!(fallback_title("duplicates_found"), "New duplicates found");
        assert_eq!(fallback_title("audit_anomaly"), "Audit anomaly");
        assert_eq!(
            fallback_body("low_space"),
            "The backup destination is low on free space."
        );
        assert_eq!(
            fallback_body("unknown_future_kind"),
            "Limnium recorded a new alert."
        );
    }

    #[test]
    fn level_for_kind_maps_alert_severities() {
        assert_eq!(level_for_kind("snapshot_success"), NotifyLevel::Info);
        assert_eq!(level_for_kind("duplicates_found"), NotifyLevel::Info);
        assert_eq!(level_for_kind("test"), NotifyLevel::Info);
        assert_eq!(level_for_kind("snapshot_failure"), NotifyLevel::Error);
        assert_eq!(level_for_kind("audit_anomaly"), NotifyLevel::Error);
        assert_eq!(level_for_kind("at_risk"), NotifyLevel::Warning);
        assert_eq!(level_for_kind("low_space"), NotifyLevel::Warning);
        assert_eq!(level_for_kind("unknown_future_kind"), NotifyLevel::Info);
    }

    #[test]
    fn notification_carries_level_from_alert_kind() {
        let failure = alert(10, AlertKind::SnapshotFailure, "failed");
        assert_eq!(notification_for(&failure).level, NotifyLevel::Error);
        let success = alert(11, AlertKind::SnapshotSuccess, "ok");
        assert_eq!(notification_for(&success).level, NotifyLevel::Info);
        let risk = alert(12, AlertKind::AtRisk, "late");
        assert_eq!(notification_for(&risk).level, NotifyLevel::Warning);
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    #[test]
    fn runtime_is_a_graceful_noop_without_bundled_shim() {
        start_runtime();
        assert_eq!(runtime_status(), RuntimeStatus::Unavailable);
        assert!(!runtime_status().is_active());
        let error = post("Limnium", "test", "limnium.test").expect_err("shim is absent");
        assert!(
            error.contains("not embedded"),
            "unexpected post error: {error}"
        );
        let error = request_authorization().expect_err("shim is absent");
        assert!(
            error.contains("not embedded"),
            "unexpected authorization error: {error}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_runtime_is_a_graceful_noop_without_notification_server() {
        start_runtime();
        // Headless CI has no session bus (or no notification server); either
        // outcome must be graceful and never panic. On a real desktop host
        // the test does not post any OS notification.
        match runtime_status() {
            RuntimeStatus::Unavailable => {
                let error = post("Limnium", "test", "limnium.test")
                    .expect_err("notification server is absent");
                assert!(
                    error.contains("org.freedesktop.Notifications"),
                    "unexpected post error: {error}"
                );
                let error = request_authorization().expect_err("notification server is absent");
                assert!(
                    error.contains("org.freedesktop.Notifications"),
                    "unexpected authorization error: {error}"
                );
            }
            RuntimeStatus::Failed(error) => {
                assert!(!error.is_empty(), "failed status carries an error");
                let post_error = post("Limnium", "test", "limnium.test")
                    .expect_err("notification runtime failed");
                assert!(
                    post_error.contains("native notification runtime failed"),
                    "unexpected post error: {post_error}"
                );
            }
            RuntimeStatus::Active => {
                assert_eq!(request_authorization(), Ok(()));
            }
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_runtime_is_a_graceful_noop_without_tray_shell() {
        start_runtime();
        match runtime_status() {
            RuntimeStatus::Unavailable => {
                let error =
                    post("Limnium", "test", "limnium.test").expect_err("tray shell is absent");
                assert!(
                    error.contains("Explorer shell") || error.contains("notification area"),
                    "unexpected post error: {error}"
                );
            }
            RuntimeStatus::Failed(error) => {
                assert!(!error.is_empty(), "failed status carries an error");
                let post_error = post("Limnium", "test", "limnium.test")
                    .expect_err("notification runtime failed");
                assert!(
                    post_error.contains("native notification runtime failed"),
                    "unexpected post error: {post_error}"
                );
            }
            RuntimeStatus::Active => {
                assert_eq!(request_authorization(), Ok(()));
            }
        }
    }

    #[test]
    fn status_summaries_describe_fallback_and_active_states() {
        assert!(RuntimeStatus::Unavailable.summary().contains("webhooks"));
        assert!(RuntimeStatus::Failed("boom".to_string())
            .summary()
            .contains("boom"));
        assert!(RuntimeStatus::Active
            .summary()
            .contains("Native notifications active"));
    }
}
