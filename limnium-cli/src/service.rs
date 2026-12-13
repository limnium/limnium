//! Service install for the daemon (#25): launchd on macOS, systemd
//! user units on Linux. Windows service install is a follow-up.

use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;

use limnium_core::Result;

#[cfg(target_os = "macos")]
const LABEL: &str = "com.limnium.limniumd";

/// Where the service unit lives and how it is loaded on this host.
pub enum Service {
    #[cfg(target_os = "macos")]
    Launchd,
    #[cfg(target_os = "linux")]
    Systemd,
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    Unsupported,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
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
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        Self::Unsupported
    }

    /// Unit file path for the current user.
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
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            Self::Unsupported => None,
        }
    }

    /// Install and start the service for `vault`.
    pub fn install(&self, exe: &Path, vault: &Path) -> Result<String> {
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let _ = (exe, vault);
        match self {
            #[cfg(target_os = "macos")]
            Self::Launchd => install_launchd(exe, vault),
            #[cfg(target_os = "linux")]
            Self::Systemd => install_systemd(exe, vault),
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            Self::Unsupported => Err(limnium_core::VaultError::Corrupt(
                "service install supports macOS (launchd) and Linux (systemd); on other platforms run `limniumd` from the system's service manager".to_string(),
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
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            Self::Unsupported => Err(limnium_core::VaultError::Corrupt(
                "service uninstall is not supported on this platform".to_string(),
            )),
        }
    }

    /// Whether the unit file exists, plus the service manager's state.
    #[must_use]
    pub fn status(&self) -> (bool, String) {
        let path = self.unit_path();
        let installed = path.as_ref().is_some_and(|p| p.is_file());
        let state = match self {
            #[cfg(target_os = "macos")]
            Self::Launchd => Command::new("launchctl")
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
                ),
            #[cfg(target_os = "linux")]
            Self::Systemd => Command::new("systemctl")
                .args(["--user", "is-active", "limniumd"])
                .output()
                .map_or_else(
                    |e| format!("unknown ({e})"),
                    |o| String::from_utf8_lossy(&o.stdout).trim().to_string(),
                ),
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            Self::Unsupported => "unsupported".to_string(),
        };
        (installed, state)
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
