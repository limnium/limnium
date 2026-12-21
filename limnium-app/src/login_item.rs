//! Launch-at-login helper for the desktop app (#159): writes or removes a
//! per-user macOS `LaunchAgent` plist (`~/Library/LaunchAgents/com.limnium.Limnium.plist`)
//! pointing at the running app executable. Pure file operations — launchd
//! loads the plist at the next login; no subprocess is spawned.
//!
//! The plist generation and enable/disable file operations are plain
//! functions over paths so they are unit-tested on every platform; only
//! [`set_launch_at_login`] is macOS-specific.

use std::path::{Path, PathBuf};

/// Per-user `LaunchAgent` label for the desktop app.
pub const LABEL: &str = "com.limnium.Limnium";

/// Default plist path (`$HOME/Library/LaunchAgents/com.limnium.Limnium.plist`).
#[must_use]
pub fn launch_agent_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{LABEL}.plist")),
    )
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// `LaunchAgent` plist XML that runs `exe` at login.
#[must_use]
pub fn plist_for_exe(exe: &Path) -> String {
    let escaped = xml_escape(&exe.display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array><string>{escaped}</string></array>
    <key>RunAtLoad</key><true/>
    <key>ProcessType</key><string>Interactive</string>
</dict>
</plist>
"#
    )
}

/// Enable or disable launch-at-login by writing/removing the plist at
/// `plist_path` for the app executable `exe`.
///
/// # Errors
///
/// Returns a human-readable error when the directory/file cannot be
/// created or removed.
pub fn set_launch_at_login_in(exe: &Path, plist_path: &Path, enabled: bool) -> Result<(), String> {
    if enabled {
        if let Some(parent) = plist_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create {}: {error}", parent.display()))?;
        }
        std::fs::write(plist_path, plist_for_exe(exe))
            .map_err(|error| format!("write {}: {error}", plist_path.display()))?;
        Ok(())
    } else if plist_path.exists() {
        std::fs::remove_file(plist_path)
            .map_err(|error| format!("remove {}: {error}", plist_path.display()))
    } else {
        Ok(())
    }
}

/// Enable or disable launch-at-login for the running app.
///
/// # Errors
///
/// Returns a human-readable error on unsupported platforms or when the
/// `LaunchAgent` plist cannot be written/removed.
pub fn set_launch_at_login(enabled: bool) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let exe =
            std::env::current_exe().map_err(|error| format!("resolve app executable: {error}"))?;
        let path = launch_agent_path()
            .ok_or_else(|| "HOME is not set; cannot locate Library/LaunchAgents".to_string())?;
        set_launch_at_login_in(&exe, &path, enabled)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = enabled;
        Err("launch at login is supported on macOS only".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-login-item-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn plist_escapes_xml_and_sets_run_at_load() {
        let plist = plist_for_exe(Path::new(
            "/Applications/A&B <Limnium>.app/Contents/MacOS/Limnium",
        ));
        assert!(plist.contains("A&amp;B &lt;Limnium&gt;.app"), "{plist}");
        assert!(plist.contains("<key>RunAtLoad</key><true/>"), "{plist}");
        assert!(plist.contains("<key>ProgramArguments</key>"), "{plist}");
        assert!(plist.contains(LABEL), "{plist}");
    }

    #[test]
    fn enable_writes_and_disable_removes_the_plist() {
        let dir = temp_dir("toggle");
        let plist_path = dir
            .join("Library/LaunchAgents")
            .join(format!("{LABEL}.plist"));
        let exe = dir.join("Limnium.app/Contents/MacOS/Limnium");
        set_launch_at_login_in(&exe, &plist_path, true).expect("enable");
        assert!(plist_path.is_file(), "plist written");
        let text = std::fs::read_to_string(&plist_path).expect("read");
        assert!(text.contains("Contents/MacOS/Limnium"), "{text}");
        set_launch_at_login_in(&exe, &plist_path, false).expect("disable");
        assert!(!plist_path.exists(), "plist removed");
        set_launch_at_login_in(&exe, &plist_path, false).expect("disable is idempotent");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
