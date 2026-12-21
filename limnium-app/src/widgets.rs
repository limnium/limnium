//! Custom-painted widgets: the sunburst map and small shared bits.

use crate::geometry::{point_on_circle, Segment, TAU};
use crate::model::NodeKind;
use crate::theme::{self, dim};
use gpui::{point, prelude::*, px, Bounds, PathBuilder, Pixels, Rgba, Window};

/// Layout constants for the sunburst (docs/design/app-ux.md §3.3).
pub const SUN_SIZE: f32 = 380.0;
const HOLE: f64 = 40.0;
const MIN_SPAN: f64 = 0.05;
const MAX_DEPTH: usize = 4;

pub fn partition_segments(root: &crate::model::TreeNode) -> Vec<Segment> {
    crate::geometry::partition(root, MIN_SPAN, MAX_DEPTH)
}

/// Hue for a segment: its top-level ancestor's palette slot; files are
/// grey; consolidated groups get muted grey-blue.
fn color_for(seg: &Segment, top_slot: usize) -> Rgba {
    if seg.consolidated {
        return dim(theme::file_grey(), 0.5);
    }
    if seg.kind == NodeKind::File {
        theme::file_grey()
    } else {
        let base = theme::palette(top_slot);
        if seg.carried {
            dim(base, 0.45)
        } else {
            base
        }
    }
}

/// Paint the sunburst into `bounds`. Segments must come from
/// [`partition_segments`]; draw order carries the top-level palette
/// slot.
pub fn paint(window: &mut Window, bounds: Bounds<Pixels>, segments: &[Segment]) {
    let ox = f64::from(bounds.origin.x);
    let oy = f64::from(bounds.origin.y);
    let side = f64::from(bounds.size.width.min(bounds.size.height));
    let cx = ox + side / 2.0;
    let cy = oy + side / 2.0;
    let max_r = side / 2.0 - 2.0;
    let max_rings = MAX_DEPTH;
    let ring = (max_r - HOLE) / max_rings as f64;

    let mut slot = 0usize;
    for seg in segments {
        if seg.depth == 0 {
            slot += 1;
        }
        let r_in = HOLE + ring * seg.depth as f64;
        let r_out = r_in + ring;
        let span = seg.end - seg.start;
        if span <= 1e-4 {
            continue;
        }
        let color = color_for(seg, slot.wrapping_sub(1));
        paint_sector(
            window,
            &Sector {
                cx,
                cy,
                r_in,
                r_out,
                a0: seg.start,
                a1: seg.end,
            },
            color,
        );
    }
}

struct Sector {
    cx: f64,
    cy: f64,
    r_in: f64,
    r_out: f64,
    a0: f64,
    a1: f64,
}

fn paint_sector(window: &mut Window, sector: &Sector, color: Rgba) {
    let Sector {
        cx,
        cy,
        r_in,
        r_out,
        a0,
        a1,
    } = *sector;
    let span = a1 - a0;
    // A near-full ring cannot be a single arc (degenerate endpoints);
    // split it into two half-circles.
    let splits: Vec<(f64, f64)> = if span >= TAU - 1e-6 {
        let mid = a0 + span / 2.0;
        vec![(a0, mid), (mid, a1)]
    } else {
        vec![(a0, a1)]
    };
    for (s0, s1) in splits {
        let large = (s1 - s0) > std::f64::consts::PI;
        let (x0, y0) = point_on_circle(cx, cy, r_out, s0);
        let (x1, y1) = point_on_circle(cx, cy, r_out, s1);
        let (x2, y2) = point_on_circle(cx, cy, r_in, s1);
        let (x3, y3) = point_on_circle(cx, cy, r_in, s0);
        let mut b = PathBuilder::fill();
        b.move_to(point(px(x0 as f32), px(y0 as f32)));
        b.arc_to(
            point(px(r_out as f32), px(r_out as f32)),
            px(0.0),
            large,
            true,
            point(px(x1 as f32), px(y1 as f32)),
        );
        b.line_to(point(px(x2 as f32), px(y2 as f32)));
        b.arc_to(
            point(px(r_in as f32), px(r_in as f32)),
            px(0.0),
            large,
            false,
            point(px(x3 as f32), px(y3 as f32)),
        );
        b.close();
        if let Ok(path) = b.build() {
            window.paint_path(path, color);
        }
    }
}

/// Small circular status dot.
pub fn dot(color: Rgba, size: f32) -> gpui::Div {
    gpui::div().size(px(size)).rounded_full().bg(color)
}

// ---- vector icon kit ---------------------------------------------------

/// Stroke glyphs drawn on a 16×16 grid — zero assets, crisp at any size.
#[derive(Clone, Copy, Debug)]
pub enum Glyph {
    Overview,
    Timeline,
    Explorer,
    Restore,
    Review,
    Costs,
    Settings,
    Play,
    Stop,
    Check,
    Shield,
    Lock,
    Folder,
    Clock,
}

struct Pen {
    b: PathBuilder,
    ox: f32,
    oy: f32,
    s: f32,
}

impl Pen {
    fn stroke(ox: f32, oy: f32, s: f32, width: f32) -> Self {
        Self {
            b: PathBuilder::stroke(px(width * s)),
            ox,
            oy,
            s,
        }
    }

    fn fill(ox: f32, oy: f32, s: f32) -> Self {
        Self {
            b: PathBuilder::fill(),
            ox,
            oy,
            s,
        }
    }

    fn pt(&self, x: f32, y: f32) -> gpui::Point<Pixels> {
        point(px(self.ox + x * self.s), px(self.oy + y * self.s))
    }

    fn move_to(&mut self, x: f32, y: f32) {
        let q = self.pt(x, y);
        self.b.move_to(q);
    }

    fn line_to(&mut self, x: f32, y: f32) {
        let q = self.pt(x, y);
        self.b.line_to(q);
    }

    fn close(&mut self) {
        self.b.close();
    }

    fn circle(&mut self, cx: f32, cy: f32, r: f32) {
        let rad = point(px(r * self.s), px(r * self.s));
        self.move_to(cx + r, cy);
        let right = self.pt(cx + r, cy);
        let left = self.pt(cx - r, cy);
        self.b.arc_to(rad, px(0.0), false, true, left);
        self.b.arc_to(rad, px(0.0), false, true, right);
    }

    fn paint(self, window: &mut Window, color: Rgba) {
        if let Ok(path) = self.b.build() {
            window.paint_path(path, color);
        }
    }
}

fn paint_line(window: &mut Window, pen: &mut Pen, points: &[(f32, f32)]) {
    if let Some((x, y)) = points.first() {
        pen.move_to(*x, *y);
        for (x, y) in points.iter().skip(1) {
            pen.line_to(*x, *y);
        }
    }
    let _ = window;
}

#[allow(clippy::too_many_lines)]
fn paint_glyph(window: &mut Window, bounds: Bounds<Pixels>, kind: Glyph, color: Rgba) {
    let ox = f64::from(bounds.origin.x) as f32;
    let oy = f64::from(bounds.origin.y) as f32;
    let s = f64::from(bounds.size.width.min(bounds.size.height)) as f32 / 16.0;
    match kind {
        Glyph::Overview => {
            let mut p = Pen::stroke(ox, oy, s, 1.55);
            p.circle(8.0, 8.4, 5.6);
            p.paint(window, color);
            let mut p = Pen::stroke(ox, oy, s, 1.7);
            paint_line(window, &mut p, &[(5.6, 9.2), (8.0, 6.6), (10.4, 8.6)]);
            p.paint(window, color);
        }
        Glyph::Timeline => {
            let mut p = Pen::stroke(ox, oy, s, 1.5);
            paint_line(window, &mut p, &[(2.2, 8.2), (13.8, 8.2)]);
            paint_line(window, &mut p, &[(4.6, 8.2), (4.6, 4.8)]);
            paint_line(window, &mut p, &[(8.0, 8.2), (8.0, 11.6)]);
            paint_line(window, &mut p, &[(11.4, 8.2), (11.4, 3.4)]);
            p.paint(window, color);
            for (cx, cy, r) in [(4.6, 4.4, 1.45), (8.0, 11.2, 1.45), (11.4, 3.0, 1.45)] {
                let mut dot_pen = Pen::fill(ox, oy, s);
                dot_pen.circle(cx, cy, r);
                dot_pen.paint(window, color);
            }
        }
        Glyph::Explorer => {
            let mut p = Pen::stroke(ox, oy, s, 1.45);
            p.circle(8.0, 8.0, 6.0);
            p.circle(8.0, 8.0, 2.5);
            for k in 0..6 {
                let a = std::f32::consts::TAU * (k as f32) / 6.0;
                let (sin, cos) = a.sin_cos();
                let (x0, y0) = (8.0 + cos * 2.5, 8.0 + sin * 2.5);
                let (x1, y1) = (8.0 + cos * 6.0, 8.0 + sin * 6.0);
                paint_line(window, &mut p, &[(x0, y0), (x1, y1)]);
            }
            p.paint(window, color);
        }
        Glyph::Restore => {
            let mut p = Pen::stroke(ox, oy, s, 1.55);
            paint_line(window, &mut p, &[(8.0, 2.6), (8.0, 10.2)]);
            paint_line(window, &mut p, &[(5.0, 7.5), (8.0, 10.6), (11.0, 7.5)]);
            paint_line(
                window,
                &mut p,
                &[(2.6, 10.8), (2.6, 13.2), (13.4, 13.2), (13.4, 10.8)],
            );
            p.paint(window, color);
        }
        Glyph::Review => {
            let mut p = Pen::stroke(ox, oy, s, 1.45);
            for y in [4.2, 8.0, 11.8] {
                paint_line(window, &mut p, &[(6.2, y), (13.4, y)]);
            }
            p.paint(window, color);
            for y in [4.2, 8.0, 11.8] {
                let mut d = Pen::fill(ox, oy, s);
                d.circle(3.6, y, 1.35);
                d.paint(window, color);
            }
        }
        Glyph::Costs => {
            let mut p = Pen::stroke(ox, oy, s, 1.5);
            p.circle(8.0, 8.0, 6.0);
            paint_line(window, &mut p, &[(8.0, 4.8), (8.0, 11.2)]);
            p.paint(window, color);
            let mut p = Pen::stroke(ox, oy, s, 1.35);
            paint_line(window, &mut p, &[(9.8, 6.4), (6.2, 6.4)]);
            paint_line(window, &mut p, &[(9.8, 9.6), (6.2, 9.6)]);
            p.paint(window, color);
        }
        Glyph::Settings => {
            let mut p = Pen::stroke(ox, oy, s, 1.45);
            p.circle(8.0, 8.0, 2.8);
            for k in 0..8 {
                let a = std::f32::consts::TAU * (k as f32) / 8.0;
                let (sin, cos) = a.sin_cos();
                paint_line(
                    window,
                    &mut p,
                    &[
                        (8.0 + cos * 4.4, 8.0 + sin * 4.4),
                        (8.0 + cos * 6.4, 8.0 + sin * 6.4),
                    ],
                );
            }
            p.paint(window, color);
        }
        Glyph::Play => {
            let mut p = Pen::fill(ox, oy, s);
            paint_line(window, &mut p, &[(5.0, 3.2), (12.8, 8.0), (5.0, 12.8)]);
            p.close();
            p.paint(window, color);
        }
        Glyph::Stop => {
            let mut p = Pen::fill(ox, oy, s);
            paint_line(
                window,
                &mut p,
                &[(4.4, 4.4), (11.6, 4.4), (11.6, 11.6), (4.4, 11.6)],
            );
            p.close();
            p.paint(window, color);
        }
        Glyph::Check => {
            let mut p = Pen::stroke(ox, oy, s, 1.9);
            paint_line(window, &mut p, &[(3.2, 8.4), (6.6, 11.6), (12.8, 4.6)]);
            p.paint(window, color);
        }
        Glyph::Shield => {
            let mut p = Pen::stroke(ox, oy, s, 1.5);
            paint_line(
                window,
                &mut p,
                &[
                    (8.0, 2.2),
                    (13.0, 4.0),
                    (13.0, 8.0),
                    (11.4, 11.4),
                    (8.0, 14.0),
                ],
            );
            paint_line(
                window,
                &mut p,
                &[(8.0, 2.2), (3.0, 4.0), (3.0, 8.0), (4.6, 11.4), (8.0, 14.0)],
            );
            paint_line(window, &mut p, &[(5.8, 8.0), (7.4, 9.6), (10.4, 6.2)]);
            p.paint(window, color);
        }
        Glyph::Lock => {
            let mut p = Pen::stroke(ox, oy, s, 1.5);
            paint_line(
                window,
                &mut p,
                &[(3.6, 7.4), (12.4, 7.4), (12.4, 13.6), (3.6, 13.6)],
            );
            p.close();
            paint_line(window, &mut p, &[(5.4, 7.4), (5.4, 5.4)]);
            paint_line(window, &mut p, &[(10.6, 7.4), (10.6, 5.4)]);
            p.paint(window, color);
            let mut p = Pen::fill(ox, oy, s);
            p.circle(8.0, 10.4, 1.25);
            p.paint(window, color);
        }
        Glyph::Folder => {
            let mut p = Pen::stroke(ox, oy, s, 1.5);
            paint_line(
                window,
                &mut p,
                &[
                    (2.2, 4.2),
                    (6.2, 4.2),
                    (7.6, 5.8),
                    (13.8, 5.8),
                    (13.8, 12.6),
                    (2.2, 12.6),
                ],
            );
            p.close();
            p.paint(window, color);
        }
        Glyph::Clock => {
            let mut p = Pen::stroke(ox, oy, s, 1.5);
            p.circle(8.0, 8.0, 6.0);
            paint_line(window, &mut p, &[(8.0, 4.8), (8.0, 8.0), (10.8, 9.6)]);
            p.paint(window, color);
        }
    }
}

/// Rendered icon glyph in a sized box.
pub fn glyph(kind: Glyph, color: Rgba, size: f32) -> gpui::Div {
    gpui::div().size(px(size)).child(
        gpui::canvas(
            move |_, _, _| {},
            move |bounds, (), window, _cx| paint_glyph(window, bounds, kind, color),
        )
        .size(px(size)),
    )
}

/// Compact lake-mark brand tile with ripple arcs.
pub fn logo(size: f32) -> gpui::Div {
    gpui::div()
        .size(px(size))
        .rounded_lg()
        .bg(theme::accent_gradient())
        .flex()
        .items_center()
        .justify_center()
        .child(
            gpui::canvas(
                move |_, _, _| {},
                move |bounds, (), window, _cx| {
                    let ox = f64::from(bounds.origin.x) as f32;
                    let oy = f64::from(bounds.origin.y) as f32;
                    let s = f64::from(bounds.size.width) as f32 / 16.0;
                    for (r, alpha) in [(5.1_f32, 0.95_f32), (3.4, 0.75), (1.7, 0.55)] {
                        let cx = ox + 8.0 * s;
                        let cy = oy + 9.6 * s;
                        let rad = point(px(r * s), px(r * s));
                        let start = point(px(cx - r * s), px(cy));
                        let end = point(px(cx + r * s), px(cy));
                        let mut b = PathBuilder::stroke(px(1.55 * s));
                        b.move_to(start);
                        b.arc_to(rad, px(0.0), false, true, end);
                        if let Ok(path) = b.build() {
                            window.paint_path(path, dim(theme::bg(), alpha));
                        }
                    }
                },
            )
            .size(px(size)),
        )
}

/// Horizontal progress bar.
pub fn progress_bar(width: f32, fraction: f32, color: Rgba) -> gpui::Div {
    let frac = fraction.clamp(0.0, 1.0);
    gpui::div()
        .w(px(width))
        .h(px(6.))
        .rounded_full()
        .bg(theme::muted())
        .overflow_hidden()
        .child(
            gpui::div()
                .h_full()
                .w(px(width * frac))
                .rounded_full()
                .bg(color),
        )
}

/// Circular progress ring (0..=1) painted with arcs.
pub fn ring(fraction: f32, size: f32, color: Rgba) -> gpui::Div {
    let frac = fraction.clamp(0.0, 1.0);
    gpui::div().size(px(size)).child(
        gpui::canvas(
            move |_, _, _| {},
            move |bounds, (), window, _cx| {
                let ox = f64::from(bounds.origin.x) as f32;
                let oy = f64::from(bounds.origin.y) as f32;
                let diameter = f64::from(bounds.size.width.min(bounds.size.height)) as f32;
                let cx = ox + diameter / 2.0;
                let cy = oy + diameter / 2.0;
                let stroke = (diameter * 0.085).max(2.5);
                let r = diameter / 2.0 - stroke / 2.0 - 1.0;
                let rad = point(px(r), px(r));
                // Track ring.
                let mut track = PathBuilder::stroke(px(stroke));
                track.move_to(point(px(cx + r), px(cy)));
                track.arc_to(rad, px(0.0), false, true, point(px(cx - r), px(cy)));
                track.arc_to(rad, px(0.0), false, true, point(px(cx + r), px(cy)));
                if let Ok(path) = track.build() {
                    window.paint_path(path, theme::border_hi());
                }
                if frac <= 0.0 {
                    return;
                }
                // Progress arc from 12 o'clock, clockwise.
                let start_angle = -std::f32::consts::FRAC_PI_2;
                let sweep = std::f32::consts::TAU * frac;
                let end_angle = start_angle + sweep;
                let sx = cx + r * start_angle.cos();
                let sy = cy + r * start_angle.sin();
                let ex = cx + r * end_angle.cos();
                let ey = cy + r * end_angle.sin();
                let mut arc = PathBuilder::stroke(px(stroke));
                arc.move_to(point(px(sx), px(sy)));
                arc.arc_to(
                    rad,
                    px(0.0),
                    sweep > std::f32::consts::PI,
                    true,
                    point(px(ex), px(ey)),
                );
                if let Ok(path) = arc.build() {
                    window.paint_path(path, color);
                }
            },
        )
        .size(px(size)),
    )
}
