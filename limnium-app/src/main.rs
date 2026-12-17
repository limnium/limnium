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
//!   `--self-test`  verify the app bundle (Info.plist, icon, helpers)

use gpui::{prelude::*, px, size, App, Application, Bounds, WindowBounds, WindowOptions};

use limnium_app::screens::LimniumApp;
use limnium_app::{self_test, updater};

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

    Application::new().run(|cx: &mut App| {
        updater::install(cx);
        let bounds = Bounds::centered(None, size(px(1180.), px(760.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(gpui::TitlebarOptions {
                    title: Some("Limnium".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |_, cx| cx.new(LimniumApp::new),
        )
        .unwrap();
        cx.activate(true);
    });
}
