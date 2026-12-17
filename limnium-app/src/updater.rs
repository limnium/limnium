//! Update-check surface for the GPUI app.
//!
//! Sparkle 2 owns the actual update download/install. The Info.plist keys
//! live in `packaging/macos/Info.plist.in` (`SUFeedURL`, `SUPublicEDKey`,
//! `SUAutomaticallyUpdate=false`, ...), the appcast feed template lives in
//! `packaging/appcast/appcast.xml`, and the release workflow signs each
//! DMG with Sparkle's `sign_update`. See `docs/release.md` for the
//! bundling status.
//!
//! Until `Sparkle.framework` is embedded in the app bundle, the
//! **Check for Updates…** menu action opens the public releases page in
//! the default browser instead of silently doing nothing.

use gpui::{actions, App, KeyBinding, Menu, MenuItem, SystemMenuType};

/// Canonical Sparkle appcast feed (`SUFeedURL`).
pub const APPCAST_URL: &str = "https://www.limnium.org/updates/appcast.xml";

/// Human-readable release page opened by the update action while the
/// Sparkle runtime is not embedded.
pub const RELEASES_URL: &str = "https://github.com/limnium/limnium/releases/latest";

actions!(limnium, [CheckForUpdates, Quit]);

/// Install the app menu and the update/quit action handlers.
pub fn install(cx: &mut App) {
    cx.on_action(quit);
    cx.on_action(check_for_updates);
    cx.bind_keys([KeyBinding::new("cmd-q", Quit, None)]);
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
}

/// Exit the application.
pub fn quit(_: &Quit, cx: &mut App) {
    cx.quit();
}

/// Manual "Check for Updates…" entry point (optionally bound to a Sparkle
/// updater controller once the framework is embedded).
pub fn check_for_updates(_: &CheckForUpdates, cx: &mut App) {
    cx.open_url(RELEASES_URL);
}
