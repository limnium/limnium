//! `limnium-app` — the GPUI desktop client. A replaceable client of
//! `limniumd`, never a second implementation of vault logic.

use gpui::{
    div, prelude::*, px, rgb, size, App, Application, Bounds, Context, Window, WindowBounds,
    WindowOptions,
};

struct LimniumWindow;

impl Render for LimniumWindow {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .size_full()
            .justify_center()
            .items_center()
            .bg(rgb(0x10_14_18))
            .text_xl()
            .text_color(rgb(0xdf_e6_ee))
            .child("Limnium — the place of the lake")
    }
}

fn main() {
    Application::new().run(|cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(640.), px(400.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            |_, cx| cx.new(|_| LimniumWindow),
        )
        .unwrap();
        cx.activate(true);
    });
}
