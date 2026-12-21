//! Persisted desktop-app preferences (first-run onboarding state,
//! chosen vault path, crash-reporting consent).
//!
//! Stored as JSON at `$LIMNIUM_APP_PREFS`, else
//! `~/.limnium/app-settings.json`. The daemon never reads this file —
//! it is app-local state, not vault config.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::theme::AppearancePref;

/// App-local settings. Every field defaults to a safe first-run state:
/// onboarding not yet handled, no vault override, crash reporting
/// **off** (no consent, nothing uploaded), and native macOS alert
/// notifications **on** when the bundled shim is available.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
pub struct AppPrefs {
    /// Vault directory the user chose (`None` = default vault dir).
    pub vault_path: Option<String>,
    /// The onboarding wizard was finished.
    pub onboarding_completed: bool,
    /// The onboarding wizard was finished or skipped; it should not
    /// reopen automatically.
    pub onboarding_dismissed: bool,
    /// Explicit opt-in consent for crash reporting. Off by default;
    /// this build has no uploader — consent only records the choice.
    pub crash_reports_consent: bool,
    /// Saved interface locale tag (`None` = follow the environment /
    /// system locale, then English). See `limnium_cli::i18n`.
    pub locale: Option<String>,
    /// Post native OS notifications for new daemon alerts (macOS shim;
    /// off/unavailable elsewhere). Default on; the OS permission prompt
    /// still gates delivery.
    pub native_notifications: bool,
    /// Show the macOS menu-bar extra (`NSStatusItem`), the Linux
    /// `StatusNotifierItem` tray, or the Windows notification-area tray when
    /// its runtime is available. Default on; the Settings → Alerts toggle
    /// persists it.
    pub menu_bar_status: bool,
    /// Launch the app at login (macOS `LaunchAgent`; #159).
    pub launch_at_login: bool,
    /// Hide the Dock icon and run from the menu bar only (#159; macOS).
    pub menu_bar_only: bool,
    /// Interface appearance preference (#156): follow the OS (`System`,
    /// the default), or force `Dark` / `Light`. Persists the Settings →
    /// Appearance choice.
    pub appearance: AppearancePref,
}

impl Default for AppPrefs {
    fn default() -> Self {
        Self {
            vault_path: None,
            onboarding_completed: false,
            onboarding_dismissed: false,
            crash_reports_consent: false,
            locale: None,
            native_notifications: true,
            menu_bar_status: true,
            launch_at_login: false,
            menu_bar_only: false,
            appearance: AppearancePref::System,
        }
    }
}

impl AppPrefs {
    /// Load the prefs from the default location. A missing or malformed
    /// file yields defaults, never an error.
    #[must_use]
    pub fn load() -> Self {
        Self::load_from(&prefs_path())
    }

    /// Load prefs from `path` (missing/malformed => defaults).
    #[must_use]
    pub fn load_from(path: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&text).unwrap_or_default()
    }

    /// Persist to the default location.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error when the file cannot be written.
    pub fn save(&self) -> Result<(), String> {
        self.save_to(&prefs_path())
    }

    /// Persist to `path`, creating parent directories.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error when the file cannot be written.
    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| format!("create {}: {error}", parent.display()))?;
            }
        }
        let text = serde_json::to_string_pretty(self)
            .map_err(|error| format!("serialize app settings: {error}"))?;
        std::fs::write(path, text).map_err(|error| format!("write {}: {error}", path.display()))
    }
}

/// Default prefs path: `$LIMNIUM_APP_PREFS`, else
/// `$HOME/.limnium/app-settings.json`.
#[must_use]
pub fn prefs_path() -> PathBuf {
    if let Some(path) = std::env::var_os("LIMNIUM_APP_PREFS") {
        return PathBuf::from(path);
    }
    crate::model::home_dir().map_or_else(
        || PathBuf::from("limnium-app-settings.json"),
        |home| home.join(".limnium").join("app-settings.json"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-app-prefs-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn defaults_are_safe_first_run_state() {
        let prefs = AppPrefs::default();
        assert!(!prefs.onboarding_completed);
        assert!(!prefs.onboarding_dismissed);
        assert!(!prefs.crash_reports_consent, "crash reporting is opt-in");
        assert_eq!(prefs.vault_path, None);
        assert_eq!(prefs.locale, None);
        assert!(
            prefs.native_notifications,
            "native notifications default on when the shim is available"
        );
        assert!(
            prefs.menu_bar_status,
            "menu-bar extra defaults on when the shim is available"
        );
        assert_eq!(
            prefs.appearance,
            AppearancePref::System,
            "appearance follows the OS by default"
        );
    }

    #[test]
    fn roundtrips_and_tolerates_missing_or_corrupt_files() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("nested").join("app-settings.json");
        assert_eq!(AppPrefs::load_from(&path), AppPrefs::default());
        let prefs = AppPrefs {
            vault_path: Some("/tmp/lake-vault".to_string()),
            onboarding_completed: true,
            onboarding_dismissed: true,
            crash_reports_consent: true,
            locale: Some("de".to_string()),
            native_notifications: false,
            menu_bar_status: false,
            launch_at_login: true,
            menu_bar_only: true,
            appearance: AppearancePref::Light,
        };
        prefs.save_to(&path).expect("save");
        assert_eq!(AppPrefs::load_from(&path), prefs);
        std::fs::write(&path, "not json").expect("corrupt");
        assert_eq!(AppPrefs::load_from(&path), AppPrefs::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_json_uses_defaults_for_missing_fields() {
        let dir = temp_dir("partial");
        let path = dir.join("settings.json");
        std::fs::write(&path, r#"{"onboarding_completed": true}"#).expect("write");
        let prefs = AppPrefs::load_from(&path);
        assert!(prefs.onboarding_completed);
        assert!(!prefs.crash_reports_consent);
        assert!(!prefs.onboarding_dismissed);
        assert!(
            prefs.native_notifications,
            "older settings files keep native notifications on by default"
        );
        assert!(
            prefs.menu_bar_status,
            "older settings files keep the menu-bar extra on by default"
        );
        std::fs::write(&path, r#"{"native_notifications": false}"#).expect("write");
        let prefs = AppPrefs::load_from(&path);
        assert!(!prefs.native_notifications);
        assert!(!prefs.onboarding_completed);
        assert!(prefs.menu_bar_status, "missing menu_bar_status defaults on");
        assert_eq!(
            prefs.appearance,
            AppearancePref::System,
            "missing appearance defaults to System"
        );
        std::fs::write(&path, r#"{"menu_bar_status": false}"#).expect("write");
        let prefs = AppPrefs::load_from(&path);
        assert!(!prefs.menu_bar_status);
        assert!(prefs.native_notifications, "other fields stay default");
        std::fs::write(&path, r#"{"appearance": "light"}"#).expect("write");
        let prefs = AppPrefs::load_from(&path);
        assert_eq!(prefs.appearance, AppearancePref::Light);
        assert!(
            prefs.menu_bar_status,
            "other fields stay default (menu-bar extra on)"
        );
        assert!(prefs.native_notifications, "other fields stay default");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
