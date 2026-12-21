//! Windows notification-area (system tray) backend (#137).
//!
//! The pinned GPUI 0.2.2 exposes no tray API on Windows, so the tray is
//! implemented directly against the Win32 shell: a hidden message window on
//! a background thread owns one `Shell_NotifyIconW` icon, updates its
//! tooltip/icon through `NIM_MODIFY`, and opens a Win32 popup menu
//! (`TrackPopupMenu`) on right-click with the same entries as the macOS
//! menu-bar extra and the Linux `StatusNotifierItem` tray. Left-clicking the
//! icon queues `Open`. Every failure (no Explorer shell, `Shell_NotifyIconW`
//! error, missing window) degrades to a graceful no-op.
//!
//! Alert notifications (#165) prefer a native Windows toast through `WinRT`
//! (`ToastNotificationManager` with the `ToastGeneric` template, attributed
//! to [`APP_USER_MODEL_ID`]) so they land in Action Center with Focus Assist
//! and per-app notification settings. When the toast path fails (for example
//! an unpackaged build with no Start-menu registration), the notification
//! falls back to the notification-area balloon (`Shell_NotifyIconW`
//! `NIF_INFO`) on the existing tray icon; when neither is available it is a
//! graceful no-op.
//!
//! The pure model helpers below (including [`toast_xml`]) are compiled and
//! tested on every platform, while the Win32/`WinRT` service is `cfg(windows)`
//! and lives behind the audited `unsafe` boundary mirroring
//! `limnium-cli/src/pipe.rs` and `limnium-core/src/trash.rs`.

use crate::notify::NotifyLevel;
use crate::statusbar::{StatusDisplay, FLAG_AT_RISK, FLAG_OFFLINE};
use crate::tray::{menu_entries, MenuEntry, MenuEntryKind};

/// Application User Model ID the Windows toast notifier is created with
/// (`ToastNotificationManager::CreateToastNotifierWithId`).
pub const APP_USER_MODEL_ID: &str = "com.limnium.Limnium";

/// Maximum characters kept in the tray tooltip (`NOTIFYICONDATAW::szTip`
/// holds 128 UTF-16 units including the NUL terminator).
pub const TOOLTIP_MAX_CHARS: usize = 127;
/// Maximum characters kept in a balloon title (`NOTIFYICONDATAW::szInfoTitle`
/// holds 64 UTF-16 units including the NUL terminator).
pub const BALLOON_TITLE_MAX_CHARS: usize = 63;
/// Maximum characters kept in a balloon body (`NOTIFYICONDATAW::szInfo`
/// holds 256 UTF-16 units including the NUL terminator).
pub const BALLOON_BODY_MAX_CHARS: usize = 255;

/// Presentation of one notification-area balloon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BalloonKind {
    /// Informational (`NIIF_INFO`).
    Info,
    /// Warning (`NIIF_WARNING`).
    Warning,
    /// Error (`NIIF_ERROR`).
    Error,
}

/// Map a notification severity to the balloon icon kind.
#[must_use]
pub const fn balloon_kind(level: NotifyLevel) -> BalloonKind {
    match level {
        NotifyLevel::Info => BalloonKind::Info,
        NotifyLevel::Warning => BalloonKind::Warning,
        NotifyLevel::Error => BalloonKind::Error,
    }
}

/// Truncate `text` to at most `max_chars` characters, appending `…` when
/// shortened.
#[must_use]
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut out: String = text.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Copy `text` into a fixed UTF-16 buffer, NUL-terminated, never
/// splitting a surrogate pair and never exceeding `out.len() - 1` units.
/// Returns the number of UTF-16 units written (excluding the NUL).
#[must_use]
pub fn copy_wide(text: &str, out: &mut [u16]) -> usize {
    let max = out.len().saturating_sub(1);
    let mut len = 0;
    for ch in text.chars() {
        let mut units = [0u16; 2];
        let enc = ch.encode_utf16(&mut units);
        if len + enc.len() > max {
            break;
        }
        out[len..len + enc.len()].copy_from_slice(enc);
        len += enc.len();
    }
    if !out.is_empty() {
        out[len] = 0;
    }
    len
}

/// Escape `text` for inclusion in XML character data.
fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Build the XML payload for one Windows toast notification: the
/// `ToastGeneric` template with a title line and a body line, both
/// XML-escaped. Pure so it is unit-tested on every platform; the
/// `cfg(windows)` toast path hands it to `XmlDocument::LoadXml`.
#[must_use]
pub fn toast_xml(title: &str, body: &str) -> String {
    format!(
        "<toast><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual></toast>",
        xml_escape(title),
        xml_escape(body)
    )
}

/// Truncated `(title, body)` for the fixed-size balloon buffers.
#[must_use]
pub fn balloon_text(title: &str, body: &str) -> (String, String) {
    (
        truncate_chars(title, BALLOON_TITLE_MAX_CHARS),
        truncate_chars(body, BALLOON_BODY_MAX_CHARS),
    )
}

/// Icon variant drawn for the tray item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayIconKind {
    /// Healthy / idle vault.
    Default,
    /// Vault at risk or behind schedule.
    Warning,
    /// Daemon unreachable or icon unavailable.
    Error,
}

/// Icon variant derived from the state flags.
#[must_use]
pub fn icon_kind(flags: i32) -> TrayIconKind {
    if flags & FLAG_OFFLINE != 0 {
        TrayIconKind::Error
    } else if flags & FLAG_AT_RISK != 0 {
        TrayIconKind::Warning
    } else {
        TrayIconKind::Default
    }
}

/// One-line tray tooltip: the derived tooltip, falling back to the title
/// and status line, bounded to [`TOOLTIP_MAX_CHARS`].
#[must_use]
pub fn tooltip_text(display: &StatusDisplay) -> String {
    let full = if display.tooltip.trim().is_empty() {
        if display.status_line.is_empty() {
            display.title.clone()
        } else {
            format!("{} — {}", display.title, display.status_line)
        }
    } else {
        display.tooltip.clone()
    };
    truncate_chars(&full, TOOLTIP_MAX_CHARS)
}

/// Popup-menu entries to render: invisible entries (the idle progress line)
/// are dropped and trailing separators are trimmed.
#[must_use]
pub fn visible_menu_entries(display: &StatusDisplay) -> Vec<MenuEntry> {
    let visible: Vec<MenuEntry> = menu_entries(display)
        .into_iter()
        .filter(|entry| entry.visible)
        .collect();
    // Collapse consecutive separators (the idle progress line leaves the
    // separator before it and the one after it adjacent).
    let mut entries: Vec<MenuEntry> = Vec::with_capacity(visible.len());
    for entry in visible {
        if entry.kind == MenuEntryKind::Separator
            && entries
                .last()
                .is_some_and(|last| last.kind == MenuEntryKind::Separator)
        {
            continue;
        }
        entries.push(entry);
    }
    while entries
        .last()
        .is_some_and(|entry| entry.kind == MenuEntryKind::Separator)
    {
        entries.pop();
    }
    entries
}

#[cfg(windows)]
pub(crate) use service::{start, StartResult, WinTrayRuntime};

#[cfg(windows)]
mod service {
    #![allow(unsafe_code)]
    // SAFETY-REVIEWED: this module is the app's single boundary to the
    // Windows notification-area shell. Every `unsafe` block below is a thin
    // wrapper around a Win32 call with its pointer/ownership preconditions
    // documented at the call site: the hidden message window handle is owned
    // by the tray thread (`PostMessageW` only queues a message), the popup
    // menu handle is created and destroyed in `show_menu`, and
    // `NOTIFYICONDATAW` is fully initialized with inline buffers.

    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::mpsc::{self, Sender};
    use std::sync::{Arc, Mutex, OnceLock, PoisonError};
    use std::time::Duration;

    use windows::core::{HSTRING, PCWSTR};
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR, NIIF_INFO,
        NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, NOTIFYICONDATAW_0,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
        DispatchMessageW, FindWindowW, GetCursorPos, GetMessageW, LoadIconW, PostMessageW,
        PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SetForegroundWindow,
        TrackPopupMenu, TranslateMessage, HICON, HMENU, IDI_APPLICATION, IDI_ERROR, IDI_WARNING,
        MF_DISABLED, MF_GRAYED, MF_SEPARATOR, MF_STRING, TPM_BOTTOMALIGN, TPM_RETURNCMD,
        TPM_RIGHTBUTTON, WINDOW_EX_STYLE, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK,
        WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSEXW, WS_OVERLAPPED,
    };
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};

    use crate::notify::NotifyLevel;
    use crate::statusbar::{StatusAction, StatusDisplay};
    use crate::tray::{action_for_menu_id, MenuEntryKind};

    use super::{
        balloon_kind, balloon_text, copy_wide, icon_kind, toast_xml, tooltip_text,
        visible_menu_entries, BalloonKind, TrayIconKind, APP_USER_MODEL_ID,
    };

    const TRAY_WINDOW_CLASS: &str = "LimniumTrayWindow";
    const TRAY_UID: u32 = 1;
    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_TRAY_REFRESH: u32 = WM_APP + 2;
    const WM_TRAY_NOTIFY: u32 = WM_APP + 3;
    const READY_TIMEOUT: Duration = Duration::from_secs(2);
    const MAX_QUEUED_ACTIONS: usize = 32;
    const MAX_QUEUED_BALLOONS: usize = 16;
    const BALLOON_TIMEOUT_MS: u32 = 10_000;

    struct Balloon {
        title: String,
        body: String,
        kind: BalloonKind,
    }

    struct Shared {
        display: Mutex<StatusDisplay>,
        actions: Mutex<VecDeque<StatusAction>>,
        balloons: Mutex<VecDeque<Balloon>>,
        enabled: AtomicBool,
        icon_added: AtomicBool,
        taskbar_created: AtomicU32,
    }

    impl Shared {
        fn new() -> Self {
            Self {
                display: Mutex::new(default_display()),
                actions: Mutex::new(VecDeque::new()),
                balloons: Mutex::new(VecDeque::new()),
                enabled: AtomicBool::new(false),
                icon_added: AtomicBool::new(false),
                taskbar_created: AtomicU32::new(0),
            }
        }

        fn display(&self) -> StatusDisplay {
            self.display
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        fn set_display(&self, next: StatusDisplay) {
            *self.display.lock().unwrap_or_else(PoisonError::into_inner) = next;
        }

        fn push_action(&self, action: StatusAction) {
            let mut actions = self.actions.lock().unwrap_or_else(PoisonError::into_inner);
            if actions.len() < MAX_QUEUED_ACTIONS {
                actions.push_back(action);
            }
        }

        fn take_action(&self) -> Option<StatusAction> {
            self.actions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
        }

        fn clear_actions(&self) {
            self.actions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        }

        fn push_balloon(&self, balloon: Balloon) {
            let mut balloons = self.balloons.lock().unwrap_or_else(PoisonError::into_inner);
            if balloons.len() >= MAX_QUEUED_BALLOONS {
                balloons.pop_front();
            }
            balloons.push_back(balloon);
        }

        fn take_balloon(&self) -> Option<Balloon> {
            self.balloons
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
        }

        fn clear_balloons(&self) {
            self.balloons
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        }
    }

    fn default_display() -> StatusDisplay {
        StatusDisplay {
            title: "Limnium".to_string(),
            status_line: String::new(),
            progress_line: String::new(),
            tooltip: "Limnium".to_string(),
            flags: 0,
        }
    }

    static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();

    /// Handle to the background Windows tray message thread.
    pub struct WinTrayRuntime {
        hwnd: isize,
        shared: Arc<Shared>,
    }

    /// Outcome of probing for a usable Windows notification area.
    pub enum StartResult {
        /// The hidden message window is running on the tray thread.
        Active(WinTrayRuntime),
        /// No Explorer shell or the window could not be created.
        Failed(String),
    }

    impl WinTrayRuntime {
        /// Create or destroy the tray icon (idempotent).
        pub(crate) fn enable(&self, enabled: bool) -> Result<(), String> {
            if !enabled {
                self.shared.clear_actions();
                self.shared.clear_balloons();
            }
            self.shared.enabled.store(enabled, Ordering::Relaxed);
            post_refresh(self.hwnd)
        }

        /// Push one display to the tray icon's tooltip and menu state.
        pub(crate) fn update(&self, display: &StatusDisplay) -> Result<(), String> {
            self.shared.set_display(display.clone());
            post_refresh(self.hwnd)
        }

        /// Post one native notification (#165): a `WinRT` toast first
        /// (`ToastGeneric`, attributed to [`APP_USER_MODEL_ID`]), falling
        /// back to a queued notification-area balloon (`NIF_INFO`) on the
        /// existing tray icon whenever the toast path fails. Fails
        /// gracefully when the toast fails and the tray icon is disabled or
        /// the tray window is gone.
        pub(crate) fn notify(
            &self,
            title: &str,
            body: &str,
            level: NotifyLevel,
        ) -> Result<(), String> {
            let toast_error = match show_toast(title, body) {
                Ok(()) => return Ok(()),
                Err(error) => error,
            };
            if !self.shared.enabled.load(Ordering::Relaxed)
                || !self.shared.icon_added.load(Ordering::Relaxed)
            {
                return Err(format!(
                    "the Windows tray icon is not enabled and the toast notification failed ({toast_error}); enable the tray to show notification balloons"
                ));
            }
            let (title, body) = balloon_text(title, body);
            self.shared.push_balloon(Balloon {
                title,
                body,
                kind: balloon_kind(level),
            });
            post_notify(self.hwnd)
        }

        /// Pop the next queued tray action, if any.
        pub(crate) fn take_action(&self) -> Option<StatusAction> {
            self.shared.take_action()
        }
    }

    /// Show one Windows toast notification through `WinRT` with the
    /// `ToastGeneric` template. Every failure (`WinRT` unavailable, no
    /// registration for the `AppUserModelID`, notifications disabled by
    /// policy) is returned so [`WinTrayRuntime::notify`] can fall back to
    /// the tray balloon. The `toast_xml` output is well-formed XML with
    /// escaped text; `XmlDocument::LoadXml` parses it into the DOM `WinRT`
    /// expects.
    fn show_toast(title: &str, body: &str) -> Result<(), String> {
        let document =
            XmlDocument::new().map_err(|error| format!("toast XML document: {error}"))?;
        document
            .LoadXml(&HSTRING::from(toast_xml(title, body)))
            .map_err(|error| format!("toast XML load: {error}"))?;
        let toast = ToastNotification::CreateToastNotification(&document)
            .map_err(|error| format!("toast creation: {error}"))?;
        let notifier =
            ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_USER_MODEL_ID))
                .map_err(|error| format!("toast notifier: {error}"))?;
        notifier
            .Show(&toast)
            .map_err(|error| format!("toast show: {error}"))
    }

    fn post_refresh(hwnd: isize) -> Result<(), String> {
        // SAFETY: `hwnd` is the hidden message window created by the tray
        // thread and valid until the process exits; `PostMessageW` only
        // queues a message and does not dereference user pointers.
        unsafe {
            PostMessageW(
                HWND(hwnd as *mut core::ffi::c_void),
                WM_TRAY_REFRESH,
                WPARAM(0),
                LPARAM(0),
            )
        }
        .map_err(|error| format!("tray window is unavailable: {error}"))
    }

    fn post_notify(hwnd: isize) -> Result<(), String> {
        // SAFETY: same as `post_refresh`: `hwnd` is our hidden tray window
        // and `PostMessageW` only queues a message.
        unsafe {
            PostMessageW(
                HWND(hwnd as *mut core::ffi::c_void),
                WM_TRAY_NOTIFY,
                WPARAM(0),
                LPARAM(0),
            )
        }
        .map_err(|error| format!("tray window is unavailable: {error}"))
    }

    /// Probe for the Explorer shell and start the background tray thread.
    pub(crate) fn start() -> StartResult {
        let shared = Arc::new(Shared::new());
        if SHARED.set(Arc::clone(&shared)).is_err() {
            return StartResult::Failed("Windows tray runtime is already running".to_string());
        }
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread_shared = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("limnium-win-tray".to_string())
            .spawn(move || service_main(&thread_shared, &ready_tx));
        if let Err(error) = spawned {
            return StartResult::Failed(format!("cannot start tray thread: {error}"));
        }
        match ready_rx.recv_timeout(READY_TIMEOUT) {
            Ok(Ok(hwnd)) => StartResult::Active(WinTrayRuntime { hwnd, shared }),
            Ok(Err(error)) => StartResult::Failed(error),
            Err(_) => StartResult::Failed("tray thread did not report readiness".to_string()),
        }
    }

    fn service_main(shared: &Arc<Shared>, ready: &Sender<Result<isize, String>>) {
        match create_window(shared) {
            Ok(hwnd) => {
                let _ = ready.send(Ok(hwnd.0 as isize));
                message_loop(hwnd, shared);
            }
            Err(error) => {
                let _ = ready.send(Err(error));
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn create_window(shared: &Shared) -> Result<HWND, String> {
        let shell_class = wide("Shell_TrayWnd");
        // SAFETY: `shell_class` is a NUL-terminated UTF-16 buffer alive for
        // the call; a failed lookup means no Explorer taskbar is present.
        if unsafe { FindWindowW(PCWSTR(shell_class.as_ptr()), PCWSTR::null()) }.is_err() {
            return Err("no Windows taskbar (Explorer shell) is running".to_string());
        }
        let taskbar_created = wide("TaskbarCreated");
        // SAFETY: `taskbar_created` is a NUL-terminated UTF-16 string for the
        // duration of the call.
        let taskbar_message = unsafe { RegisterWindowMessageW(PCWSTR(taskbar_created.as_ptr())) };
        shared
            .taskbar_created
            .store(taskbar_message, Ordering::Relaxed);

        // SAFETY: a null module name requests the current process module
        // handle and takes no pointers.
        let module = unsafe { GetModuleHandleW(PCWSTR::null()) }
            .map_err(|error| format!("GetModuleHandleW failed: {error}"))?;
        let instance = HINSTANCE(module.0);
        let class_name = wide(TRAY_WINDOW_CLASS);
        let class = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wnd_proc),
            hInstance: instance,
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        // SAFETY: `class` is fully initialized with a live NUL-terminated
        // class name and a valid window procedure.
        let atom = unsafe { RegisterClassExW(&raw const class) };
        if atom == 0 {
            let error = std::io::Error::last_os_error();
            // ERROR_CLASS_ALREADY_EXISTS (1410): reuse the existing class.
            if error.raw_os_error() != Some(1410) {
                return Err(format!("RegisterClassExW failed: {error}"));
            }
        }
        let title = wide("Limnium");
        // SAFETY: class/title are live NUL-terminated UTF-16 buffers,
        // `instance` matches the registered class, and the window is created
        // without WS_VISIBLE so it stays hidden.
        unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(title.as_ptr()),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                HWND::default(),
                HMENU::default(),
                instance,
                None,
            )
        }
        .map_err(|error| format!("CreateWindowExW failed: {error}"))
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let Some(shared) = SHARED.get() else {
            // SAFETY: forwarding the received window message to the default
            // window procedure with unchanged parameters.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        };
        match msg {
            WM_TRAY_CALLBACK => {
                handle_callback(hwnd, lparam.0 as u32, shared);
                LRESULT(0)
            }
            WM_TRAY_REFRESH => {
                sync_icon(hwnd, shared);
                LRESULT(0)
            }
            WM_TRAY_NOTIFY => {
                show_balloons(hwnd, shared);
                LRESULT(0)
            }
            WM_DESTROY => {
                // SAFETY: PostQuitMessage has no pointer preconditions.
                unsafe { PostQuitMessage(0) };
                LRESULT(0)
            }
            _ if msg != 0 && msg == shared.taskbar_created.load(Ordering::Relaxed) => {
                // Explorer restarted: re-add the icon on the next sync.
                shared.icon_added.store(false, Ordering::Relaxed);
                sync_icon(hwnd, shared);
                LRESULT(0)
            }
            _ => {
                // SAFETY: forwarding the received window message to the
                // default window procedure with unchanged parameters.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
    }

    fn handle_callback(hwnd: HWND, event: u32, shared: &Shared) {
        match event {
            WM_LBUTTONUP | WM_LBUTTONDBLCLK => shared.push_action(StatusAction::Open),
            WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd, shared),
            _ => {}
        }
    }

    fn show_menu(hwnd: HWND, shared: &Shared) {
        let display = shared.display();
        let mut point = POINT::default();
        // SAFETY: GetCursorPos writes one POINT and has no other
        // preconditions.
        let _ = unsafe { GetCursorPos(&raw mut point) };
        // SAFETY: CreatePopupMenu takes no pointers and returns a live menu
        // handle or an error.
        let Ok(menu) = (unsafe { CreatePopupMenu() }) else {
            return;
        };
        for entry in visible_menu_entries(&display) {
            if entry.kind == MenuEntryKind::Separator {
                // SAFETY: `menu` is the live popup menu handle; separator
                // entries take no string pointer.
                let _ = unsafe { AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null()) };
                continue;
            }
            let label = wide(&entry.label);
            let flags = if entry.enabled {
                MF_STRING
            } else {
                MF_STRING | MF_DISABLED | MF_GRAYED
            };
            // SAFETY: `label` is a live NUL-terminated UTF-16 string for the
            // call and `menu` is a live menu handle.
            let _ = unsafe { AppendMenuW(menu, flags, entry.id as usize, PCWSTR(label.as_ptr())) };
        }
        // SAFETY: `hwnd` is our hidden window; making it foreground lets the
        // popup dismiss when the user clicks elsewhere.
        let _ = unsafe { SetForegroundWindow(hwnd) };
        // SAFETY: `menu` is the live popup menu built above, `hwnd` is our
        // window, and `point` was filled by GetCursorPos.
        let selected = unsafe {
            TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
                point.x,
                point.y,
                0,
                hwnd,
                None,
            )
        };
        // SAFETY: queues a no-op message to our own window; all inputs are
        // valid handles/values.
        let _ = unsafe { PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0)) };
        // SAFETY: `menu` was created by CreatePopupMenu and is not used
        // after this call.
        let _ = unsafe { DestroyMenu(menu) };
        // With TPM_RETURNCMD, the BOOL result carries the selected id.
        if let Some(action) = action_for_menu_id(selected.0) {
            shared.push_action(action);
        }
    }

    fn sync_icon(hwnd: HWND, shared: &Shared) {
        let wanted = shared.enabled.load(Ordering::Relaxed);
        let added = shared.icon_added.load(Ordering::Relaxed);
        if wanted {
            let data = notify_data(hwnd, &shared.display());
            let op = if added { NIM_MODIFY } else { NIM_ADD };
            // SAFETY: `data` is a fully initialized NOTIFYICONDATAW with a
            // live hWnd and inline fixed-size buffers; Shell_NotifyIconW only
            // reads it.
            let ok = unsafe { Shell_NotifyIconW(op, &raw const data) }.as_bool();
            if ok && !added {
                shared.icon_added.store(true, Ordering::Relaxed);
            }
        } else if added {
            let data = notify_data(hwnd, &shared.display());
            // SAFETY: same as above; NIM_DELETE removes our own
            // notification-area icon.
            let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &raw const data) };
            shared.icon_added.store(false, Ordering::Relaxed);
        }
    }

    fn notify_data(hwnd: HWND, display: &StatusDisplay) -> NOTIFYICONDATAW {
        let mut data = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_UID,
            ..Default::default()
        };
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = WM_TRAY_CALLBACK;
        data.hIcon = load_icon(icon_kind(display.flags));
        let tooltip: Vec<u16> = tooltip_text(display).encode_utf16().collect();
        let len = tooltip.len().min(data.szTip.len() - 1);
        data.szTip[..len].copy_from_slice(&tooltip[..len]);
        data
    }

    /// Show every queued balloon on the existing tray icon. This is the
    /// fallback when the `WinRT` toast path failed: each `NIM_MODIFY` with
    /// `NIF_INFO` replaces the previous balloon if one is still visible.
    fn show_balloons(hwnd: HWND, shared: &Shared) {
        while let Some(balloon) = shared.take_balloon() {
            if !shared.icon_added.load(Ordering::Relaxed) {
                continue;
            }
            let data = balloon_data(hwnd, &balloon);
            // SAFETY: `data` is a fully initialized NOTIFYICONDATAW with a
            // live hWnd and inline fixed-size NUL-terminated buffers;
            // Shell_NotifyIconW only reads it.
            let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &raw const data) };
        }
    }

    fn balloon_data(hwnd: HWND, balloon: &Balloon) -> NOTIFYICONDATAW {
        let mut data = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_UID,
            ..Default::default()
        };
        data.uFlags = NIF_INFO;
        let _ = copy_wide(&balloon.title, &mut data.szInfoTitle);
        let _ = copy_wide(&balloon.body, &mut data.szInfo);
        data.dwInfoFlags = match balloon.kind {
            BalloonKind::Info => NIIF_INFO,
            BalloonKind::Warning => NIIF_WARNING,
            BalloonKind::Error => NIIF_ERROR,
        };
        data.Anonymous = NOTIFYICONDATAW_0 {
            uTimeout: BALLOON_TIMEOUT_MS,
        };
        data
    }

    fn load_icon(kind: TrayIconKind) -> HICON {
        let resource = match kind {
            TrayIconKind::Default => IDI_APPLICATION,
            TrayIconKind::Warning => IDI_WARNING,
            TrayIconKind::Error => IDI_ERROR,
        };
        // SAFETY: a null instance selects the shared system icon and the
        // resource id is one of the documented IDI_* constants; the handle
        // is a shared system icon and is never destroyed by us.
        unsafe { LoadIconW(HINSTANCE::default(), resource) }.unwrap_or_default()
    }

    fn message_loop(hwnd: HWND, shared: &Shared) {
        let mut msg = windows::Win32::UI::WindowsAndMessaging::MSG::default();
        loop {
            // SAFETY: `msg` is a valid out-pointer and `hwnd` is our own
            // window; GetMessageW blocks until a message arrives
            // (0 = WM_QUIT, -1 = error).
            let status = unsafe { GetMessageW(&raw mut msg, hwnd, 0, 0) };
            if status.0 <= 0 {
                break;
            }
            // SAFETY: GetMessageW succeeded and initialized `msg`.
            unsafe {
                let _ = TranslateMessage(&raw const msg);
                DispatchMessageW(&raw const msg);
            }
        }
        if shared.icon_added.load(Ordering::Relaxed) {
            let data = notify_data(hwnd, &shared.display());
            // SAFETY: removes our notification-area icon before the thread
            // ends; `data` is initialized as in `sync_icon`.
            let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &raw const data) };
            shared.icon_added.store(false, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statusbar::{FLAG_AT_RISK, FLAG_BACKING_UP, FLAG_OFFLINE, FLAG_PAUSED};
    use crate::tray::{
        MENU_ID_BACKUP_NOW, MENU_ID_OPEN, MENU_ID_PROGRESS, MENU_ID_STATUS, MENU_ID_TOGGLE_PAUSE,
    };

    fn display(flags: i32) -> StatusDisplay {
        StatusDisplay {
            title: "Limnium".to_string(),
            status_line: "Protected · last snapshot 4 m ago".to_string(),
            progress_line: String::new(),
            tooltip: "Limnium — Protected".to_string(),
            flags,
        }
    }

    #[test]
    fn icon_kind_maps_state_flags() {
        assert_eq!(icon_kind(0), TrayIconKind::Default);
        assert_eq!(icon_kind(FLAG_AT_RISK), TrayIconKind::Warning);
        assert_eq!(icon_kind(FLAG_OFFLINE), TrayIconKind::Error);
        assert_eq!(
            icon_kind(FLAG_OFFLINE | FLAG_AT_RISK),
            TrayIconKind::Error,
            "offline wins over at-risk"
        );
    }

    #[test]
    fn tooltip_text_is_bounded_and_falls_back() {
        let mut status = display(0);
        assert_eq!(tooltip_text(&status), "Limnium — Protected");
        status.tooltip = "x".repeat(500);
        let bounded = tooltip_text(&status);
        assert_eq!(
            bounded.chars().count(),
            TOOLTIP_MAX_CHARS,
            "tooltip fits NOTIFYICONDATAW::szTip"
        );
        assert!(bounded.ends_with('…'), "truncated tooltip is marked");

        let mut fallback = display(0);
        fallback.tooltip.clear();
        assert_eq!(
            tooltip_text(&fallback),
            "Limnium — Protected · last snapshot 4 m ago"
        );
        fallback.status_line.clear();
        assert_eq!(tooltip_text(&fallback), "Limnium");
    }

    #[test]
    fn balloon_kind_maps_notify_levels() {
        assert_eq!(balloon_kind(NotifyLevel::Info), BalloonKind::Info);
        assert_eq!(balloon_kind(NotifyLevel::Warning), BalloonKind::Warning);
        assert_eq!(balloon_kind(NotifyLevel::Error), BalloonKind::Error);
    }

    #[test]
    fn toast_xml_uses_generic_template_with_escaped_text() {
        assert_eq!(
            toast_xml("Snapshot failed", "Tag docs: timed out"),
            "<toast><visual><binding template=\"ToastGeneric\"><text>Snapshot failed</text><text>Tag docs: timed out</text></binding></visual></toast>"
        );
        let xml = toast_xml("Backup & \"restore\" <check>", "a < b > c & 'd'");
        assert_eq!(
            xml,
            "<toast><visual><binding template=\"ToastGeneric\"><text>Backup &amp; &quot;restore&quot; &lt;check&gt;</text><text>a &lt; b &gt; c &amp; &apos;d&apos;</text></binding></visual></toast>",
            "XML metacharacters are escaped in both text lines"
        );
        assert_eq!(
            APP_USER_MODEL_ID, "com.limnium.Limnium",
            "the notifier id stays stable for per-app notification settings"
        );
    }

    #[test]
    fn balloon_text_is_bounded_for_fixed_buffers() {
        let (title, body) = balloon_text(&"t".repeat(500), &"b".repeat(900));
        assert_eq!(title.chars().count(), BALLOON_TITLE_MAX_CHARS);
        assert_eq!(body.chars().count(), BALLOON_BODY_MAX_CHARS);
        assert!(title.ends_with('…'), "truncated title is marked: {title}");
        assert!(body.ends_with('…'), "truncated body is marked");
        let (short_title, short_body) = balloon_text("Limnium", "body");
        assert_eq!(short_title, "Limnium");
        assert_eq!(short_body, "body");
    }

    #[test]
    fn copy_wide_nul_terminates_and_respects_capacity() {
        let mut buf = [0xffffu16; 8];
        let len = copy_wide("abc", &mut buf);
        assert_eq!(len, 3);
        assert_eq!(&buf[..4], &[b'a' as u16, b'b' as u16, b'c' as u16, 0]);
        assert_eq!(buf[4], 0xffff, "buffer beyond terminator untouched");

        let mut tiny = [0xffffu16; 4];
        let len = copy_wide("abcdef", &mut tiny);
        assert_eq!(len, 3);
        assert_eq!(tiny[3], 0, "terminated at capacity");

        // A non-BMP char (two UTF-16 units) is dropped whole when it would
        // not fit in the remaining capacity.
        let mut tight = [0u16; 3];
        let len = copy_wide("a\u{1F30A}", &mut tight);
        assert_eq!(len, 1, "surrogate pair dropped when only one unit fits");
        assert_eq!(tight[1], 0);
    }

    #[test]
    fn visible_menu_entries_drops_hidden_progress_and_trailing_separator() {
        let idle = display(0);
        let entries = visible_menu_entries(&idle);
        let ids: Vec<i32> = entries.iter().map(|entry| entry.id).collect();
        assert_eq!(
            ids,
            vec![
                MENU_ID_STATUS,
                MENU_ID_OPEN,
                MENU_ID_BACKUP_NOW,
                MENU_ID_TOGGLE_PAUSE,
                crate::tray::MENU_ID_PAUSE_ONE_HOUR,
                crate::tray::MENU_ID_PAUSE_UNTIL_TOMORROW,
                crate::tray::MENU_ID_SEPARATOR,
                crate::tray::MENU_ID_QUIT
            ],
            "idle menu hides progress and collapses adjacent separators"
        );

        let mut backing_up = display(FLAG_BACKING_UP | FLAG_PAUSED);
        backing_up.progress_line = "Backing up · 4 / 10 files".to_string();
        let entries = visible_menu_entries(&backing_up);
        let ids: Vec<i32> = entries.iter().map(|entry| entry.id).collect();
        assert_eq!(
            ids,
            vec![
                MENU_ID_STATUS,
                MENU_ID_OPEN,
                MENU_ID_BACKUP_NOW,
                MENU_ID_TOGGLE_PAUSE,
                crate::tray::MENU_ID_PAUSE_ONE_HOUR,
                crate::tray::MENU_ID_PAUSE_UNTIL_TOMORROW,
                crate::tray::MENU_ID_SEPARATOR,
                MENU_ID_PROGRESS,
                crate::tray::MENU_ID_SEPARATOR_QUIT,
                crate::tray::MENU_ID_QUIT
            ],
            "backing up shows the separator, progress line, and Quit"
        );
        let progress = entries
            .iter()
            .find(|entry| entry.id == MENU_ID_PROGRESS)
            .expect("progress entry");
        assert_eq!(progress.label, "Backing up · 4 / 10 files");
        assert!(!progress.enabled, "progress line is disabled");
    }
}
