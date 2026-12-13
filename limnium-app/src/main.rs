//! `limnium-app` — the GPUI desktop client. A replaceable client of
//! `limniumd`, never a second implementation of vault logic.
//!
//! Current state: the UI shell with mock data behind the `VaultClient`
//! seam (see docs/design/app-ux.md §8) — the daemon IPC client (#25)
//! will replace the mock without screen redesign.

mod geometry;
mod model;
mod screens;
mod theme;
mod widgets;

use gpui::{prelude::*, px, size, App, Application, Bounds, WindowBounds, WindowOptions};

use screens::LimniumApp;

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
            |_, cx| cx.new(|_| LimniumApp::new()),
        )
        .unwrap();
        cx.activate(true);
    });
}
