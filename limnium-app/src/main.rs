//! `limnium-app` — the GPUI desktop client. A replaceable client of
//! `limniumd`, never a second implementation of vault logic.
//!
//! Real operations (backup, cancel, schedule/sources, restore) ride
//! the daemon's local IPC; when `limniumd` is unreachable the client
//! falls back to the labelled sample data in `MockClient` (see
//! docs/design/app-ux.md §8).

use gpui::{prelude::*, px, size, App, Application, Bounds, WindowBounds, WindowOptions};

use limnium_app::screens::LimniumApp;

fn main() {
    Application::new().run(|cx: &mut App| {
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
