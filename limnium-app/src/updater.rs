//! Update-check surface for the GPUI app.
//!
//! Sparkle 2 owns the actual update download/install. The Info.plist keys
//! live in `packaging/macos/Info.plist.in` (`SUFeedURL`, `SUPublicEDKey`,
//! `SUEnableAutomaticChecks`, `SUScheduledCheckInterval`,
//! `SUAutomaticallyUpdate=false`, ...), the appcast feed template lives in
//! `packaging/appcast/appcast.xml`, and the release workflow signs each
//! DMG with Sparkle's `sign_update`. See `docs/release.md`.
//!
//! Runtime model:
//! * `scripts/package-macos-app.sh` embeds `Sparkle.framework` and a small
//!   Objective-C shim (`Contents/Frameworks/LimniumSparkle.dylib`, source in
//!   `packaging/macos/sparkle/LimniumSparkle.m`) in `Limnium.app`.
//! * At app launch [`install`] probes for the shim, loads it with `dlopen`
//!   and starts `SPUStandardUpdaterController`. Automatic checks are opt-out
//!   and follow the Info.plist defaults (`SUEnableAutomaticChecks=true`,
//!   `SUScheduledCheckInterval=604800`); the user can toggle them in
//!   Settings → Updates (persisted by Sparkle in the app's user defaults).
//! * When the shim is absent (dev builds) or fails to start, the app keeps
//!   launching normally and **Check for Updates…** opens the public releases
//!   page in the default browser instead of doing nothing.

use std::path::PathBuf;
use std::sync::OnceLock;

use gpui::{actions, App, KeyBinding, Menu, MenuItem, SystemMenuType};

mod sparkle;

use sparkle::SparkleRuntime;

/// Canonical Sparkle appcast feed (`SUFeedURL`).
pub const APPCAST_URL: &str = "https://www.limnium.org/updates/appcast.xml";

/// Human-readable release page opened by the update action when the
/// Sparkle runtime is not embedded or could not be started.
pub const RELEASES_URL: &str = "https://github.com/limnium/limnium/releases/latest";

/// File name of the Sparkle shim embedded in `Contents/Frameworks/`.
pub const SPARKLE_SHIM_FILE: &str = "LimniumSparkle.dylib";

actions!(limnium, [CheckForUpdates, Quit]);

/// Live state of the Sparkle updater controller, as reported by the shim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparkleStatus {
    /// Sparkle framework version (for example `2.11.0`).
    pub version: String,
    /// Feed URL Sparkle is using (`SUFeedURL`).
    pub feed_url: String,
    /// `SPUUpdater.automaticallyChecksForUpdates`, when queryable.
    pub automatic_checks: Option<bool>,
    /// `SPUUpdater.updateCheckInterval` in whole seconds, when queryable.
    pub check_interval_secs: Option<u64>,
}

/// Result of probing and starting the Sparkle runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeStatus {
    /// No Sparkle shim is bundled (dev build) or the probe has not run.
    Unavailable,
    /// The shim was found but failed to load or start; manual checks use
    /// the releases-page fallback.
    Failed(String),
    /// Sparkle's updater controller is running.
    Active(SparkleStatus),
}

impl RuntimeStatus {
    /// True when Sparkle is actively managing updates.
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active(_))
    }

    /// One-line human-readable status used by Settings → Updates and logs.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Unavailable => {
                "Sparkle 2 runtime not embedded — Check for Updates opens the releases page"
                    .to_string()
            }
            Self::Failed(error) => format!(
                "Sparkle runtime failed to start — Check for Updates opens the releases page ({error})"
            ),
            Self::Active(status) => {
                let checks = match status.automatic_checks {
                    Some(true) => "automatic checks on",
                    Some(false) => "automatic checks off",
                    None => "automatic checks unknown",
                };
                format!("Sparkle {} active — {checks}", status.version)
            }
        }
    }
}

/// Where a manual "Check for Updates…" request was routed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateAction {
    /// Sparkle's updater controller accepted the check.
    Sparkle,
    /// Sparkle is unavailable; the public releases page was opened instead.
    ReleasesPage,
}

enum State {
    Unavailable,
    Failed(String),
    Active(SparkleRuntime),
}

static STATE: OnceLock<State> = OnceLock::new();

/// Install the app menu and the update/quit action handlers, then start
/// the Sparkle runtime if it is bundled. Never panics: a missing or broken
/// Sparkle installation leaves the app fully usable with the releases-page
/// fallback.
pub fn install(cx: &mut App) {
    cx.on_action(quit);
    cx.on_action(check_for_updates);
    // `secondary` is cmd on macOS and ctrl elsewhere; the Sparkle runtime
    // itself is macOS-only (non-macOS builds fall back to the releases page).
    cx.bind_keys([KeyBinding::new("secondary-q", Quit, None)]);
    cx.set_menus(vec![Menu {
        name: "Limnium".into(),
        items: vec![
            MenuItem::action("Check for Updates…", CheckForUpdates),
            MenuItem::separator(),
            MenuItem::os_submenu("Services", SystemMenuType::Services),
            MenuItem::separator(),
            MenuItem::action("Quit Limnium", Quit),
        ],
    }]);
    start_runtime();
}

/// Exit the application.
pub fn quit(_: &Quit, cx: &mut App) {
    cx.quit();
}

/// Manual "Check for Updates…" entry point (menu or Settings button).
pub fn check_for_updates(_: &CheckForUpdates, cx: &mut App) {
    check_now(cx);
}

/// Route a manual update check: invoke Sparkle when its runtime is active,
/// otherwise open the public releases page in the default browser.
pub fn check_now(cx: &App) {
    if perform_check() == UpdateAction::ReleasesPage {
        cx.open_url(RELEASES_URL);
    }
}

/// Probe for the bundled shim and start Sparkle's standard updater
/// controller. Safe to call more than once; the first result wins.
/// Non-macOS builds have no shim, so they stay `Unavailable`.
pub fn start_runtime() {
    let state = match shim_path() {
        Some(path) => match SparkleRuntime::load(&path) {
            Ok(runtime) => match runtime.start() {
                Ok(()) => State::Active(runtime),
                Err(error) => State::Failed(error),
            },
            Err(error) => State::Failed(format!("cannot load {SPARKLE_SHIM_FILE}: {error}")),
        },
        None => State::Unavailable,
    };
    let _ = STATE.set(state);
}

/// Path of the bundled shim next to the running executable:
/// `Contents/MacOS/../Frameworks/LimniumSparkle.dylib`. Returns `None` in
/// dev/test builds where no shim is embedded (and on systems without a
/// bundled shim).
fn shim_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let candidate = exe
        .parent()?
        .join("..")
        .join("Frameworks")
        .join(SPARKLE_SHIM_FILE);
    candidate.is_file().then_some(candidate)
}

/// Current runtime status. Reports `Unavailable` before [`start_runtime`]
/// has run (for example in `--self-test`).
#[must_use]
pub fn runtime_status() -> RuntimeStatus {
    match STATE.get() {
        Some(State::Active(runtime)) => RuntimeStatus::Active(SparkleStatus {
            version: runtime.version(),
            feed_url: runtime.feed_url(),
            automatic_checks: runtime.automatic_checks().ok(),
            check_interval_secs: runtime
                .check_interval()
                .ok()
                .map(|seconds| seconds.round() as u64),
        }),
        Some(State::Failed(error)) => RuntimeStatus::Failed(error.clone()),
        Some(State::Unavailable) | None => RuntimeStatus::Unavailable,
    }
}

/// Attempt a manual update check. Returns which UI path handled it; errors
/// from Sparkle are treated as a fallback to the releases page rather than
/// surfacing a dead menu action.
#[must_use]
pub fn perform_check() -> UpdateAction {
    let outcome = match STATE.get() {
        Some(State::Active(runtime)) => runtime.request_check(),
        Some(State::Failed(_) | State::Unavailable) | None => {
            Err("Sparkle runtime is not active".to_string())
        }
    };
    manual_check_outcome(&outcome)
}

fn manual_check_outcome(outcome: &Result<(), String>) -> UpdateAction {
    match outcome {
        Ok(()) => UpdateAction::Sparkle,
        Err(_) => UpdateAction::ReleasesPage,
    }
}

/// Current `automaticallyChecksForUpdates` value, or `None` when the
/// Sparkle runtime is not active (dev build / failed start).
#[must_use]
pub fn automatic_checks_enabled() -> Option<bool> {
    match STATE.get() {
        Some(State::Active(runtime)) => runtime.automatic_checks().ok(),
        Some(State::Failed(_) | State::Unavailable) | None => None,
    }
}

/// Enable or disable Sparkle's automatic weekly checks. Sparkle persists
/// the choice in the app's user defaults and reschedules its check cycle.
///
/// # Errors
///
/// Returns a human-readable error when the Sparkle runtime is not active or
/// the shim reports a failure.
pub fn set_automatic_checks(enabled: bool) -> Result<(), String> {
    match STATE.get() {
        Some(State::Active(runtime)) => runtime.set_automatic_checks(enabled),
        Some(State::Failed(error)) => Err(format!("Sparkle runtime failed to start: {error}")),
        Some(State::Unavailable) | None => {
            Err("Sparkle runtime is not embedded in this build".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_check_outcome_prefers_sparkle_and_falls_back_to_releases_page() {
        assert_eq!(manual_check_outcome(&Ok(())), UpdateAction::Sparkle);
        assert_eq!(
            manual_check_outcome(&Err("updater busy".to_string())),
            UpdateAction::ReleasesPage
        );
    }

    #[test]
    fn runtime_is_a_graceful_noop_without_bundled_shim() {
        start_runtime();
        assert_eq!(runtime_status(), RuntimeStatus::Unavailable);
        assert_eq!(perform_check(), UpdateAction::ReleasesPage);
        assert_eq!(automatic_checks_enabled(), None);
        let error = set_automatic_checks(false).expect_err("Sparkle should be unavailable");
        assert!(
            error.contains("not embedded") || error.contains("not active"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn status_summaries_describe_fallback_and_active_states() {
        assert!(RuntimeStatus::Unavailable
            .summary()
            .contains("releases page"));
        assert!(RuntimeStatus::Failed("boom".to_string())
            .summary()
            .contains("boom"));
        let active = RuntimeStatus::Active(SparkleStatus {
            version: "2.11.0".to_string(),
            feed_url: APPCAST_URL.to_string(),
            automatic_checks: Some(true),
            check_interval_secs: Some(604_800),
        });
        assert!(active.is_active());
        let summary = active.summary();
        assert!(summary.contains("Sparkle 2.11.0"));
        assert!(summary.contains("automatic checks on"));

        let disabled = RuntimeStatus::Active(SparkleStatus {
            version: "2.11.0".to_string(),
            feed_url: APPCAST_URL.to_string(),
            automatic_checks: Some(false),
            check_interval_secs: Some(604_800),
        });
        assert!(disabled.summary().contains("automatic checks off"));
    }
}
