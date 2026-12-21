//! In-app background-service setup for `limniumd` (#25): lets the
//! desktop app install, start, and remove the per-user daemon service
//! (launchd `LaunchAgent` on macOS, systemd user unit on Linux, Windows
//! Service Control Manager service) without asking the user to open a
//! terminal.
//!
//! The app bundles the daemon as `Contents/Helpers/limniumd` on macOS
//! and next to the app binary elsewhere (see
//! [`daemon_helper_for`]); the service itself is installed by the
//! shared [`limnium_cli::service`] module that `limnium daemon install`
//! uses, so the app and CLI cannot drift.

use std::path::{Path, PathBuf};

use limnium_cli::service::Service;

/// Snapshot of the daemon service's install state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceStatus {
    /// Whether the per-user unit/registration exists.
    pub installed: bool,
    /// Service manager state (`loaded`, `not loaded`, `active`, ...).
    pub state: String,
}

impl ServiceStatus {
    /// One-line summary for the Settings card.
    #[must_use]
    pub fn summary(&self) -> String {
        if self.installed {
            format!("installed · {}", self.state)
        } else {
            "not installed".to_string()
        }
    }
}

fn daemon_binary_name() -> &'static str {
    if cfg!(windows) {
        "limniumd.exe"
    } else {
        "limniumd"
    }
}

/// Resolve the `limniumd` helper binary for the app at `exe`.
///
/// Inside a macOS `Limnium.app` bundle the daemon lives at
/// `Contents/Helpers/limniumd` (next to `Contents/MacOS/Limnium`);
/// elsewhere a sibling `limniumd` (`limniumd.exe` on Windows) next to
/// the app executable is used. `None` when no helper file is present.
#[must_use]
pub fn daemon_helper_for(exe: &Path) -> Option<PathBuf> {
    let bin = daemon_binary_name();
    let dir = exe.parent()?;
    if dir.file_name().is_some_and(|name| name == "MacOS") {
        if let Some(contents) = dir.parent() {
            let bundled = contents.join("Helpers").join(bin);
            if bundled.is_file() {
                return Some(bundled);
            }
        }
    }
    let sibling = dir.join(bin);
    if sibling.is_file() {
        Some(sibling)
    } else {
        None
    }
}

/// The daemon helper for the currently running app executable.
#[must_use]
pub fn current_daemon_helper() -> Option<PathBuf> {
    daemon_helper_for(&std::env::current_exe().ok()?)
}

/// Read the current daemon service install state and manager status.
#[must_use]
pub fn service_status() -> ServiceStatus {
    let (installed, state) = Service::detect().status();
    ServiceStatus { installed, state }
}

/// Install and start the daemon service for `vault` using the helper
/// bundled with this app. Errors are human-readable and name the cause.
pub fn install_service(vault: &Path) -> Result<String, String> {
    let exe = current_daemon_helper().ok_or_else(|| {
        "limniumd helper not found next to this app (packaged app: Contents/Helpers/limniumd)"
            .to_string()
    })?;
    Service::detect()
        .install(&exe, vault)
        .map_err(|error| error.to_string())
}

/// Stop and remove the daemon service.
pub fn uninstall_service() -> Result<String, String> {
    Service::detect()
        .uninstall()
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-service-ui-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn macos_bundle_layout_prefers_contents_helpers() {
        let root = temp_dir("bundle");
        let macos = root.join("Contents").join("MacOS");
        let helpers = root.join("Contents").join("Helpers");
        std::fs::create_dir_all(&macos).expect("macos");
        std::fs::create_dir_all(&helpers).expect("helpers");
        let exe = macos.join("Limnium");
        std::fs::write(&exe, b"exe").expect("exe");
        let helper = helpers.join(daemon_binary_name());
        std::fs::write(&helper, b"daemon").expect("helper");
        assert_eq!(daemon_helper_for(&exe), Some(helper));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sibling_helper_is_used_outside_a_bundle() {
        let root = temp_dir("sibling");
        let exe = root.join("Limnium");
        std::fs::write(&exe, b"exe").expect("exe");
        assert_eq!(daemon_helper_for(&exe), None, "no helper yet");
        let helper = root.join(daemon_binary_name());
        std::fs::write(&helper, b"daemon").expect("helper");
        assert_eq!(daemon_helper_for(&exe), Some(helper));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn status_summary_is_explicit() {
        let not_installed = ServiceStatus {
            installed: false,
            state: "not loaded".to_string(),
        };
        assert_eq!(not_installed.summary(), "not installed");
        let loaded = ServiceStatus {
            installed: true,
            state: "loaded".to_string(),
        };
        assert_eq!(loaded.summary(), "installed · loaded");
    }
}
