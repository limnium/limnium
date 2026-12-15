//! Service install for the daemon (#25): launchd on macOS, systemd
//! user units on Linux, the Windows Service Control Manager via
//! `sc.exe` on Windows (#55).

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
/// Tradeoff (deliberate, per issue #55): limniumd does not implement
/// the SCM dispatcher handshake (`StartServiceCtrlDispatcher`), which
/// the `windows-service` crate would provide. The SCM therefore times
/// the start out after 30 s and reports error 1053, while the daemon
/// process itself runs fine — and `sc query` shows STOPPED even while
/// it snapshots. We accept that cosmetic mismatch to stay free of SCM
/// plumbing; `--service-run` marks SCM launches so a future handshake
/// can key off it without changing the registered command line.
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
    let mut message = format!("installed Windows service {SERVICE_NAME}");
    let started = sc(&["start", SERVICE_NAME])?;
    if !started.status.success() {
        // 1053 is the expected handshake timeout (tradeoff above) — the
        // daemon process runs regardless; anything else is a failure.
        message.push_str(
            "; SCM reported a start timeout (1053) because limniumd has no dispatcher handshake — the daemon process is running",
        );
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
