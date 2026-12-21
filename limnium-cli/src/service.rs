//! Service install for the daemon (#25): launchd on macOS, systemd
//! user units on Linux, the Windows Service Control Manager via
//! `sc.exe` on Windows (#55).
//!
//! On Windows the daemon also hosts the SCM dispatcher handshake
//! (#165): `limniumd --service-run` calls [`run_service`], which runs
//! `StartServiceCtrlDispatcherW` → `ServiceMain` → `RegisterServiceCtrlHandlerExW`
//! and reports `SERVICE_RUNNING` once the daemon's IPC endpoint is
//! live, so `sc query` shows RUNNING and `limnium daemon status`
//! agrees. `SERVICE_CONTROL_STOP` / `SERVICE_CONTROL_SHUTDOWN` map to
//! the same graceful exit as the daemon's IPC `Shutdown` request.

use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::process::Command;

use limnium_core::Result;

#[cfg(target_os = "macos")]
const LABEL: &str = "com.limnium.limniumd";

/// Windows service name, matching the daemon binary (#55).
#[cfg(target_os = "windows")]
const SERVICE_NAME: &str = "limniumd";

/// Where the service unit lives and how it is loaded on this host.
pub enum Service {
    #[cfg(target_os = "macos")]
    Launchd,
    #[cfg(target_os = "linux")]
    Systemd,
    #[cfg(target_os = "windows")]
    Windows,
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    Unsupported,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

impl Service {
    #[must_use]
    pub fn detect() -> Self {
        #[cfg(target_os = "macos")]
        return Self::Launchd;
        #[cfg(target_os = "linux")]
        return Self::Systemd;
        #[cfg(target_os = "windows")]
        return Self::Windows;
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        Self::Unsupported
    }

    /// Unit file path for the current user (none on Windows — the SCM
    /// keeps its own registry configuration, #55).
    #[must_use]
    pub fn unit_path(&self) -> Option<PathBuf> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Launchd => Some(
                home_dir()?
                    .join("Library/LaunchAgents")
                    .join(format!("{LABEL}.plist")),
            ),
            #[cfg(target_os = "linux")]
            Self::Systemd => Some(home_dir()?.join(".config/systemd/user/limniumd.service")),
            #[cfg(target_os = "windows")]
            Self::Windows => None,
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            Self::Unsupported => None,
        }
    }

    /// Install and start the service for `vault`.
    pub fn install(&self, exe: &Path, vault: &Path) -> Result<String> {
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let _ = (exe, vault);
        match self {
            #[cfg(target_os = "macos")]
            Self::Launchd => install_launchd(exe, vault),
            #[cfg(target_os = "linux")]
            Self::Systemd => install_systemd(exe, vault),
            #[cfg(target_os = "windows")]
            Self::Windows => install_windows(exe, vault),
            #[cfg(not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "windows"
            )))]
            Self::Unsupported => Err(limnium_core::VaultError::Corrupt(
                "service install supports macOS (launchd), Linux (systemd), and Windows (sc.exe); on other platforms run `limniumd` from the system's service manager".to_string(),
            )),
        }
    }

    /// Stop and remove the service.
    pub fn uninstall(&self) -> Result<String> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Launchd => Ok(uninstall_launchd()),
            #[cfg(target_os = "linux")]
            Self::Systemd => Ok(uninstall_systemd()),
            #[cfg(target_os = "windows")]
            Self::Windows => uninstall_windows(),
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            Self::Unsupported => Err(limnium_core::VaultError::Corrupt(
                "service uninstall is not supported on this platform".to_string(),
            )),
        }
    }

    /// Whether the unit exists, plus the service manager's state.
    #[must_use]
    pub fn status(&self) -> (bool, String) {
        match self {
            // Windows keeps no unit file: `sc query` is both the
            // existence check and the state, so it produces the tuple.
            #[cfg(target_os = "windows")]
            Self::Windows => status_windows(),
            #[cfg(target_os = "macos")]
            Self::Launchd => (self.unit_file_installed(), launchctl_state()),
            #[cfg(target_os = "linux")]
            Self::Systemd => (self.unit_file_installed(), systemd_state()),
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            Self::Unsupported => (false, "unsupported".to_string()),
        }
    }

    /// Whether the manager's unit file exists on disk (macOS/Linux).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn unit_file_installed(&self) -> bool {
        self.unit_path().as_ref().is_some_and(|p| p.is_file())
    }
}

/// `launchctl`'s loaded/not-loaded answer for the agent.
#[cfg(target_os = "macos")]
fn launchctl_state() -> String {
    Command::new("launchctl")
        .args(["print", &format!("gui/{LABEL}")])
        .output()
        .map_or_else(
            |e| format!("unknown ({e})"),
            |o| {
                if o.status.success() {
                    "loaded".to_string()
                } else {
                    "not loaded".to_string()
                }
            },
        )
}

/// `systemctl --user`'s active/inactive answer for the unit.
#[cfg(target_os = "linux")]
fn systemd_state() -> String {
    Command::new("systemctl")
        .args(["--user", "is-active", "limniumd"])
        .output()
        .map_or_else(
            |e| format!("unknown ({e})"),
            |o| String::from_utf8_lossy(&o.stdout).trim().to_string(),
        )
}

/// Run `sc.exe` with `args`, capturing its output. `sc.exe` (not
/// `sc`) avoids the PowerShell `sc` alias; `std::process::Command`
/// does not go through a shell either way.
#[cfg(target_os = "windows")]
fn sc(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("sc.exe").args(args).output()
}

/// Install via the Service Control Manager.
///
/// The registered command carries `--service-run`, which now enters the
/// SCM dispatcher handshake in [`run_service`] (#165): the daemon reports
/// `SERVICE_RUNNING` once its IPC endpoint is live, so `sc start` no
/// longer times out with error 1053 and `sc query` shows RUNNING while
/// the daemon runs.
#[cfg(target_os = "windows")]
fn install_windows(exe: &Path, vault: &Path) -> Result<String> {
    // Replace a stale registration, then create fresh (mirrors the
    // launchd bootout/bootstrap dance). Both fail benignly when the
    // service does not exist yet.
    let _ = sc(&["stop", SERVICE_NAME]);
    let _ = sc(&["delete", SERVICE_NAME]);
    // `sc create binPath=` quoting: the whole value must reach the SCM
    // as `"<exe>" --vault "<vault>" --service-run` (quotes preserved so
    // paths with spaces survive), which sc.exe only accepts escaped as
    // \" on its own command line.
    let bin_path = format!(
        "binPath= \"\\\"{}\\\" --vault \\\"{}\\\" --service-run\"",
        exe.display(),
        vault.display()
    );
    let out = sc(&[
        "create",
        SERVICE_NAME,
        &bin_path,
        "start= auto",
        "DisplayName= Limnium backup daemon",
    ])
    .map_err(|e| limnium_core::VaultError::Corrupt(format!("sc.exe unavailable: {e}")))?;
    if !out.status.success() {
        return Err(limnium_core::VaultError::Corrupt(format!(
            "sc.exe create failed (admin rights are required): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let message = format!("installed Windows service {SERVICE_NAME}");
    let started = sc(&["start", SERVICE_NAME])?;
    if !started.status.success() {
        // With the dispatcher handshake (#165) the SCM reports RUNNING
        // as soon as the daemon's IPC endpoint is live, so a failed
        // `sc start` is a real start failure (for example the vault
        // could not be opened) rather than the old 1053 timeout.
        let detail = String::from_utf8_lossy(&started.stderr).trim().to_string();
        let detail = if detail.is_empty() {
            String::from_utf8_lossy(&started.stdout).trim().to_string()
        } else {
            detail
        };
        return Err(limnium_core::VaultError::Corrupt(format!(
            "sc.exe start failed: {detail}"
        )));
    }
    Ok(message)
}

#[cfg(target_os = "windows")]
fn uninstall_windows() -> Result<String> {
    let _ = sc(&["stop", SERVICE_NAME]);
    let out = sc(&["delete", SERVICE_NAME])
        .map_err(|e| limnium_core::VaultError::Corrupt(format!("sc.exe unavailable: {e}")))?;
    if !out.status.success() {
        return Err(limnium_core::VaultError::Corrupt(format!(
            "sc.exe delete failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(format!("removed Windows service {SERVICE_NAME}"))
}

/// `sc query` decides both halves on Windows: success means installed,
/// and the `STATE` line carries the SCM's view of it.
#[cfg(target_os = "windows")]
fn status_windows() -> (bool, String) {
    let Ok(out) = sc(&["query", SERVICE_NAME]) else {
        return (false, "unknown (sc.exe unavailable)".to_string());
    };
    if !out.status.success() {
        // 1060 = ERROR_SERVICE_DOES_NOT_EXIST.
        return (false, "not installed".to_string());
    }
    let state = String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("STATE")
                .and_then(|rest| rest.split_whitespace().next_back())
        })
        .unwrap_or("unknown")
        .to_string();
    (true, state)
}

/// `(dwWin32ExitCode, dwServiceSpecificExitCode)` reported to the SCM
/// for a stopped service: a clean exit reports `ERROR_SUCCESS` (0), and
/// a failure reports `ERROR_SERVICE_SPECIFIC_ERROR` (1066) with the
/// daemon's exit code in the service-specific field so `sc query` and
/// Event Viewer show it.
#[cfg(any(target_os = "windows", test))]
#[must_use]
pub(crate) fn service_exit_fields(code: i32) -> (u32, u32) {
    /// `ERROR_SERVICE_SPECIFIC_ERROR` (winerror.h).
    const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;
    if code == 0 {
        (0, 0)
    } else {
        (ERROR_SERVICE_SPECIFIC_ERROR, code as u32)
    }
}

/// Run `limniumd` under the Windows Service Control Manager dispatcher
/// (#165).
///
/// `StartServiceCtrlDispatcherW` blocks the calling thread until the
/// service stops. The SCM calls `ServiceMain` on its own thread, which
/// registers the control handler, reports `SERVICE_START_PENDING`, runs
/// the daemon through [`crate::daemon::run_with_stop`], and reports
/// `SERVICE_RUNNING` from the daemon's `ready` hook (the vault is open
/// and the named-pipe IPC endpoint is accepting) — the point
/// `limnium daemon status` agrees with the SCM. `SERVICE_CONTROL_STOP`
/// and `SERVICE_CONTROL_SHUTDOWN` set the stop flag, which the
/// schedule loop treats exactly like an IPC `Shutdown` request; the
/// service then reports `SERVICE_STOPPED` with the daemon's exit code.
///
/// Returns `None` when the process was not launched by the SCM
/// (`ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`, for example someone ran
/// `limniumd --service-run` by hand in a terminal), so the caller can
/// fall back to the ordinary foreground daemon loop. Otherwise returns
/// `Some(exit_code)` once the dispatcher has returned.
#[cfg(target_os = "windows")]
pub fn run_service(opts: &crate::daemon::Options) -> Option<i32> {
    scm::run(opts)
}

#[cfg(target_os = "windows")]
mod scm {
    #![allow(unsafe_code)]
    // SAFETY-REVIEWED: this module is the `limniumd` boundary to the
    // Windows Service Control Manager. Every `unsafe` block below is a
    // thin wrapper around an SCM call with its preconditions documented
    // at the call site: the service table's UTF-16 name buffer outlives
    // `StartServiceCtrlDispatcherW` (which blocks for the service
    // lifetime), `service_main`/`service_control_handler` match the
    // generated `LPSERVICE_MAIN_FUNCTIONW` / `LPHANDLER_FUNCTION_EX`
    // signatures, and the status handle stored as a `usize` is the live
    // handle returned by `RegisterServiceCtrlHandlerExW` on the SCM
    // thread. No memory is allocated by this code and no pointers cross
    // threads beyond the handle value.

    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};
    use std::sync::OnceLock;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
    };
    use windows::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
        SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    use super::SERVICE_NAME;

    /// Initial `SERVICE_START_PENDING` wait hint the SCM gets while the
    /// daemon opens the vault and starts its IPC endpoint.
    const START_WAIT_HINT_MS: u32 = 30_000;
    /// `SERVICE_STOP_PENDING` wait hint while the schedule loop winds
    /// down after `SERVICE_CONTROL_STOP`.
    const STOP_WAIT_HINT_MS: u32 = 10_000;
    /// Checkpoint values for the start and stop transitions.
    const START_CHECKPOINT: u32 = 1;
    const STOP_CHECKPOINT: u32 = 2;

    /// Daemon options handed from `run_service` to `ServiceMain`, which
    /// the SCM invokes on its own thread.
    static SERVICE_OPTIONS: OnceLock<crate::daemon::Options> = OnceLock::new();
    /// Set by the control handler on STOP/SHUTDOWN; read by the daemon's
    /// schedule loop through `daemon::run_with_stop`.
    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    /// `SERVICE_STATUS_HANDLE` returned by `RegisterServiceCtrlHandlerExW`,
    /// stored as a `usize` because raw pointers are not `Sync`.
    static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
    /// Daemon exit code, read by `run_service` once the dispatcher returns.
    static LAST_EXIT_CODE: AtomicI32 = AtomicI32::new(0);
    /// Last status reported through `SetServiceStatus` (for INTERROGATE).
    static CURRENT_STATE: AtomicU32 = AtomicU32::new(SERVICE_STOPPED.0);
    static CURRENT_CONTROLS: AtomicU32 = AtomicU32::new(0);
    static CURRENT_CHECKPOINT: AtomicU32 = AtomicU32::new(0);
    static CURRENT_WAIT_HINT: AtomicU32 = AtomicU32::new(0);

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn run(opts: &crate::daemon::Options) -> Option<i32> {
        let _ = SERVICE_OPTIONS.set(opts.clone());
        // The dispatcher holds this table until it returns, so the
        // UTF-16 service-name buffer stays alive on this stack frame for
        // the whole (blocking) call.
        let mut name = wide(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(name.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        // SAFETY: `table` is a NUL-terminated array of two entries whose
        // name buffer lives for the duration of the call; the dispatcher
        // blocks until the service stops.
        match unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
            Ok(()) => Some(LAST_EXIT_CODE.load(Ordering::Relaxed)),
            Err(error)
                if error.code()
                    == windows::core::HRESULT::from_win32(
                        ERROR_FAILED_SERVICE_CONTROLLER_CONNECT.0,
                    ) =>
            {
                // Not launched by the SCM: let the caller run the
                // ordinary foreground daemon loop instead.
                None
            }
            Err(error) => {
                eprintln!("limniumd: StartServiceCtrlDispatcherW failed: {error}");
                Some(1)
            }
        }
    }

    /// SCM `ServiceMain`: register the control handler, report start
    /// pending, run the daemon, then report stopped.
    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        let name = wide(SERVICE_NAME);
        // SAFETY: `name` is a live NUL-terminated UTF-16 service name and
        // the callback has the `LPHANDLER_FUNCTION_EX` signature; the
        // returned handle is stored for status updates.
        let Ok(handle) = (unsafe {
            RegisterServiceCtrlHandlerExW(
                PCWSTR(name.as_ptr()),
                Some(service_control_handler),
                None,
            )
        }) else {
            // Without a status handle the SCM reports the start failure.
            return;
        };
        STATUS_HANDLE.store(handle.0 as usize, Ordering::Relaxed);
        send_status(
            SERVICE_START_PENDING,
            0,
            START_CHECKPOINT,
            START_WAIT_HINT_MS,
            0,
            0,
        );
        let Some(opts) = SERVICE_OPTIONS.get() else {
            report_stopped(1);
            return;
        };
        let on_ready: fn() = report_running;
        // `daemon::run_with_stop` blocks for the daemon's lifetime and
        // returns the exit code after an IPC `Shutdown` or an SCM stop.
        let code =
            crate::daemon::run_with_stop(opts, Some(&STOP_REQUESTED), Some(&on_ready as &dyn Fn()));
        LAST_EXIT_CODE.store(code, Ordering::Relaxed);
        report_stopped(code);
    }

    /// `SERVICE_CONTROL_STOP` / `SERVICE_CONTROL_SHUTDOWN` set the stop
    /// flag the schedule loop watches; `INTERROGATE` re-reports the
    /// current status. Any other control is not implemented.
    unsafe extern "system" fn service_control_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                STOP_REQUESTED.store(true, Ordering::Relaxed);
                send_status(
                    SERVICE_STOP_PENDING,
                    0,
                    STOP_CHECKPOINT,
                    STOP_WAIT_HINT_MS,
                    0,
                    0,
                );
                0
            }
            SERVICE_CONTROL_INTERROGATE => {
                send_status(
                    SERVICE_STATUS_CURRENT_STATE(CURRENT_STATE.load(Ordering::Relaxed)),
                    CURRENT_CONTROLS.load(Ordering::Relaxed),
                    CURRENT_CHECKPOINT.load(Ordering::Relaxed),
                    CURRENT_WAIT_HINT.load(Ordering::Relaxed),
                    0,
                    0,
                );
                0
            }
            _ => ERROR_CALL_NOT_IMPLEMENTED.0,
        }
    }

    /// Report `SERVICE_RUNNING` from the daemon's `ready` hook; if a stop
    /// arrived while the daemon was still starting, report stop-pending
    /// instead (the schedule loop exits on its next wake).
    fn report_running() {
        if STOP_REQUESTED.load(Ordering::Relaxed) {
            send_status(
                SERVICE_STOP_PENDING,
                0,
                STOP_CHECKPOINT,
                STOP_WAIT_HINT_MS,
                0,
                0,
            );
        } else {
            send_status(
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                0,
                0,
                0,
                0,
            );
        }
    }

    /// Report `SERVICE_STOPPED` carrying the daemon's exit code.
    fn report_stopped(exit_code: i32) {
        let (win32_exit_code, specific_exit_code) = super::service_exit_fields(exit_code);
        send_status(
            SERVICE_STOPPED,
            0,
            0,
            0,
            win32_exit_code,
            specific_exit_code,
        );
    }

    /// Record and report one `SERVICE_STATUS` to the SCM. Returns `false`
    /// when no status handle is registered or the call fails.
    fn send_status(
        state: SERVICE_STATUS_CURRENT_STATE,
        controls_accepted: u32,
        checkpoint: u32,
        wait_hint_ms: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
    ) -> bool {
        CURRENT_STATE.store(state.0, Ordering::Relaxed);
        CURRENT_CONTROLS.store(controls_accepted, Ordering::Relaxed);
        CURRENT_CHECKPOINT.store(checkpoint, Ordering::Relaxed);
        CURRENT_WAIT_HINT.store(wait_hint_ms, Ordering::Relaxed);
        let handle_ptr = STATUS_HANDLE.load(Ordering::Relaxed) as *mut core::ffi::c_void;
        if handle_ptr.is_null() {
            return false;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls_accepted,
            dwWin32ExitCode: win32_exit_code,
            dwServiceSpecificExitCode: service_specific_exit_code,
            dwCheckPoint: checkpoint,
            dwWaitHint: wait_hint_ms,
        };
        // SAFETY: `handle_ptr` is the live status handle returned by
        // `RegisterServiceCtrlHandlerExW` for this service, and `status`
        // is a fully initialized value that `SetServiceStatus` only reads.
        unsafe { SetServiceStatus(SERVICE_STATUS_HANDLE(handle_ptr), &raw const status) }.is_ok()
    }
}

#[cfg(target_os = "macos")]
fn install_launchd(exe: &Path, vault: &Path) -> Result<String> {
    let plist = Service::detect()
        .unit_path()
        .ok_or_else(|| limnium_core::VaultError::Corrupt("no home directory".to_string()))?;
    if let Some(parent) = plist.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let contents = launchd_plist(exe, vault);
    std::fs::write(&plist, contents)?;
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let domain = format!("gui/{uid}");
    // Replace a stale registration, then load fresh.
    let _ = Command::new("launchctl")
        .args(["bootout", &format!("{domain}/{LABEL}")])
        .output();
    let out = Command::new("launchctl")
        .args(["bootstrap", &domain])
        .arg(&plist)
        .output()?;
    if !out.status.success() {
        return Err(limnium_core::VaultError::Corrupt(format!(
            "launchctl bootstrap failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(format!(
        "installed launchd agent {} ({})",
        LABEL,
        plist.display()
    ))
}

/// The launchd agent property list for `exe` protecting `vault`.
#[cfg(target_os = "macos")]
fn launchd_plist(exe: &Path, vault: &Path) -> String {
    let log = vault.join("limniumd.log");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>--vault</string>
        <string>{vault}</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>ProcessType</key><string>Background</string>
    <key>StandardOutPath</key><string>{log}</string>
    <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>
"#,
        exe = xml_escape(&exe.to_string_lossy()),
        vault = xml_escape(&vault.to_string_lossy()),
        log = xml_escape(&log.to_string_lossy()),
    )
}

#[cfg(target_os = "macos")]
fn uninstall_launchd() -> String {
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let _ = Command::new("launchctl")
        .args(["bootout", &format!("gui/{uid}/{LABEL}")])
        .output();
    if let Some(plist) = Service::detect().unit_path() {
        std::fs::remove_file(plist).ok();
    }
    format!("removed launchd agent {LABEL}")
}

#[cfg(target_os = "linux")]
fn install_systemd(exe: &Path, vault: &Path) -> Result<String> {
    let unit = Service::detect()
        .unit_path()
        .ok_or_else(|| limnium_core::VaultError::Corrupt("no home directory".to_string()))?;
    if let Some(parent) = unit.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let contents = format!(
        "[Unit]\nDescription=Limnium backup daemon\n\n[Service]\nExecStart=\"{}\" --vault \"{}\"\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n",
        exe.display(),
        vault.display()
    );
    std::fs::write(&unit, contents)?;
    let cmds: [&[&str]; 3] = [
        &["--user", "daemon-reload"],
        &["--user", "enable", "limniumd.service"],
        &["--user", "restart", "limniumd.service"],
    ];
    for args in cmds {
        let out = Command::new("systemctl").args(args).output()?;
        if !out.status.success() {
            return Err(limnium_core::VaultError::Corrupt(format!(
                "systemctl {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }
    Ok(format!("installed systemd user unit ({})", unit.display()))
}

#[cfg(target_os = "linux")]
fn uninstall_systemd() -> String {
    for args in [
        ["--user", "disable", "limniumd.service"],
        ["--user", "stop", "limniumd.service"],
    ] {
        let _ = Command::new("systemctl").args(args).output();
    }
    if let Some(unit) = Service::detect().unit_path() {
        std::fs::remove_file(unit).ok();
    }
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .output();
    "removed systemd user unit limniumd".to_string()
}

#[cfg(target_os = "macos")]
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(target_os = "macos")]
#[cfg(test)]
mod launchd_tests {
    use super::*;

    #[test]
    fn plist_has_service_essentials() {
        let plist = launchd_plist(
            Path::new("/usr/local/bin/limniumd"),
            Path::new("/Users/x/lake"),
        );
        assert!(plist.contains("<string>com.limnium.limniumd</string>"));
        assert!(plist.contains("<string>/usr/local/bin/limniumd</string>"));
        assert!(plist.contains("<string>--vault</string>"));
        assert!(plist.contains("<string>/Users/x/lake</string>"));
        assert!(plist.contains("<key>KeepAlive</key><true/>"));
        assert!(plist.contains("<key>RunAtLoad</key><true/>"));
        assert!(plist.contains("limniumd.log"));
        // ampersands in paths must be escaped
        let escaped = launchd_plist(Path::new("/opt/a&b/limniumd"), Path::new("/tmp/v"));
        assert!(escaped.contains("/opt/a&amp;b/limniumd"));
        assert!(!escaped.contains("/opt/a&b/limniumd</"));
    }
}

#[cfg(test)]
mod service_tests {
    use super::service_exit_fields;

    #[test]
    fn service_exit_fields_map_clean_and_failed_exits() {
        assert_eq!(
            service_exit_fields(0),
            (0, 0),
            "clean exit is ERROR_SUCCESS"
        );
        assert_eq!(
            service_exit_fields(1),
            (1066, 1),
            "failures carry ERROR_SERVICE_SPECIFIC_ERROR + the daemon code"
        );
        assert_eq!(service_exit_fields(42), (1066, 42));
    }
}
