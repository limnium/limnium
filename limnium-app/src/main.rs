//! `limnium-app` — the GPUI desktop client. A replaceable client of
//! `limniumd`, never a second implementation of vault logic.
//!
//! Real operations (backup, cancel, schedule/sources, restore) ride
//! the daemon's local IPC; when `limniumd` is unreachable the client
//! falls back to the labelled sample data in `MockClient` (see
//! docs/design/app-ux.md §8).
//!
//! Headless flags used by packaging/release smoke tests:
//!   `--version`    print `Limnium X.Y.Z` and exit
//!   `--self-test`  verify the packaged app (macOS bundle checks; helper
//!                  binaries next to the executable on other platforms)
//!   `--help`       print usage and exit
//!
//! Interface localization: `--locale <tag>` overrides `$LIMNIUM_LOCALE`,
//! the saved preference, and the system locale (see
//! `limnium_cli::i18n` and docs/i18n.md).

use std::cell::RefCell;
use std::rc::Rc;

use gpui::{prelude::*, App, Application, Entity};

use limnium_app::screens::{open_app_window, LimniumApp};
use limnium_app::{notify, privilege, quicklook, self_test, statusbar, updater};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!("Limnium {VERSION}");
        return;
    }
    if args.iter().any(|arg| arg == "--self-test") {
        std::process::exit(self_test::run());
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!(
            "Limnium {VERSION} desktop client\n\nUsage: Limnium [--version] [--self-test] [--locale <tag>] [--help]\n\nLimnium is a client of the limniumd daemon; start `limniumd --vault <dir>` or install the service with `limnium daemon install`."
        );
        return;
    }
    let cli_locale = limnium_cli::i18n::locale_flag_value(&args);

    // Single-instance guard (#164): a second launch asks the running
    // instance to come forward and exits instead of opening a second
    // window and menu-bar item.
    if let Err(error) = limnium_app::single_instance::claim() {
        limnium_app::single_instance::request_show();
        eprintln!("Limnium is already running ({error})");
        return;
    }

    // Shared handle to the shell entity so the platform's reopen callback
    // (Dock click / Finder activation) can reopen the main window after
    // the user closed it.
    let root_slot: Rc<RefCell<Option<Entity<LimniumApp>>>> = Rc::new(RefCell::new(None));
    let reopen_slot = Rc::clone(&root_slot);
    let app = Application::new();
    app.on_reopen(move |cx: &mut App| {
        let Some(root) = reopen_slot.borrow().clone() else {
            return;
        };
        if cx.windows().is_empty() {
            let _ = open_app_window(cx, root);
        } else {
            for handle in cx.windows() {
                let _ = handle.update(cx, |_, window, _| window.activate_window());
            }
        }
        cx.activate(true);
    });
    app.on_open_urls(|urls| {
        for url in urls {
            limnium_app::deeplink::queue(&url);
        }
    });
    app.run(move |cx: &mut App| {
        // Windows notifications (WinRT toast with tray balloon fallback)
        // ride the tray runtime, so the tray runtime must be probed
        // before the notification runtime.
        statusbar::start_runtime();
        notify::start_runtime();
        quicklook::start_runtime();
        privilege::start_runtime();
        updater::install(cx);
        let root = cx.new(|cx| LimniumApp::new_with_locale(cx, cli_locale.as_deref()));
        // The shell entity is retained across window closes so the
        // menu-bar extra and alert polling keep running with no window
        // open, and Dock/Finder activation reopens the window.
        *root_slot.borrow_mut() = Some(root.clone());
        let _ = open_app_window(cx, root);
        cx.activate(true);
    });
}
