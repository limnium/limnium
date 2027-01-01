//! Custom-painted widgets: the sunburst map, timeline chart, donut ring,
//! and small shared components.

use std::sync::Arc;

use crate::geometry::{
    nearest_timeline_index, point_on_circle, timeline_layout, Segment, SUN_MAX_DEPTH, TAU,
};
use crate::model::NodeKind;
use crate::theme::{self, dim};
use gpui::{
    point, prelude::*, px, relative, Bounds, Font, FontFeatures, FontWeight, PathBuilder, Pixels,
    Rgba, Window,
};

/// Layout constants for the sunburst (docs/design/app-ux.md §3.3).
pub const SUN_SIZE: f32 = 380.0;
const MIN_SPAN: f64 = 0.05;
/// Horizontal inset reserved for the first/last timeline dots.
pub const TIMELINE_MARGIN: f64 = 28.0;
/// Vertical extent of the timeline canvas.
pub const TIMELINE_HEIGHT: f32 = 240.0;

pub fn partition_segments(root: &crate::model::TreeNode) -> Vec<Segment> {
    crate::geometry::partition(root, MIN_SPAN, SUN_MAX_DEPTH)
}

/// Visual options for [`paint`]. `hover` highlights one segment (the
/// pointer target of the interactive explorer); `color_change` swaps the
/// kind palette for the change dimension — new in this snapshot versus
/// carried forward by reference (docs/design/app-ux.md §3.3).
#[derive(Clone, Debug, Default)]
pub struct SunburstStyle {
    pub hover: Option<usize>,
    pub color_change: bool,
}

/// Hue for a segment in kind mode: its top-level ancestry's palette
/// slot; files are grey; consolidated groups get muted grey-blue.
/// Carried-forward content is desaturated to 45% so the change
/// dimension reads even in kind mode.
fn color_for(seg: &Segment, color_change: bool) -> Rgba {
    if color_change {
        if seg.consolidated {
            return dim(theme::file_grey(), 0.22);
        }
        return if seg.carried {
            dim(theme::file_grey(), 0.4)
        } else {
            theme::accent()
        };
    }
    if seg.consolidated {
        return dim(theme::file_grey(), 0.5);
    }
    if seg.kind == NodeKind::File {
        return theme::file_grey();
    }
    // Top-level ancestry index drives the palette slot, so a slice keeps
    // the same colour however deep the tree is drawn (and the legend in
    // the list can use the same index).
    let top = seg.path.first().copied().unwrap_or(0);
    let base = theme::palette(top % theme::active().palette.len());
    if seg.carried {
        dim(base, 0.45)
    } else {
        base
    }
}

/// Paint the sunburst into `bounds`. Segments must come from
/// [`partition_segments`].
pub fn paint(
    window: &mut Window,
    bounds: Bounds<Pixels>,
    segments: &[Segment],
    style: &SunburstStyle,
) {
    let ox = f64::from(bounds.origin.x);
    let oy = f64::from(bounds.origin.y);
    let side = f64::from(bounds.size.width.min(bounds.size.height));
    let cx = ox + side / 2.0;
    let cy = oy + side / 2.0;
    let (hole, ring) = crate::geometry::sunburst_ring(side);

    for (index, seg) in segments.iter().enumerate() {
        let r_in = hole + ring * seg.depth as f64;
        let r_out = r_in + ring;
        let span = seg.end - seg.start;
        if span <= 1e-4 {
            continue;
        }
        // Hairline gaps between neighbours keep the rings legible at a
        // glance without drawing explicit separators.
        let pad = (span * 0.02).min(0.006);
        let sector = Sector {
            cx,
            cy,
            r_in,
            r_out,
            a0: seg.start + pad,
            a1: seg.end - pad,
        };
        let base = color_for(seg, style.color_change);
        let hovered = style.hover == Some(index);
        let color = if hovered { highlighted(base) } else { base };
        paint_sector(window, &sector, color);
        if hovered {
            stroke_sector(window, &sector, dim(theme::fg(), 0.9), 1.5);
        }
    }
}

fn highlighted(color: Rgba) -> Rgba {
    let hsla = gpui::Hsla::from(color);
    Rgba::from(gpui::Hsla {
        l: (hsla.l + 0.12).min(1.0),
        ..hsla
    })
}

struct Sector {
    cx: f64,
    cy: f64,
    r_in: f64,
    r_out: f64,
    a0: f64,
    a1: f64,
}

/// Build a closed annular-sector path (or its outline) into `b`.
fn sector_path(b: &mut PathBuilder, sector: &Sector) {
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
    }
}

fn paint_sector(window: &mut Window, sector: &Sector, color: Rgba) {
    let mut b = PathBuilder::fill();
    sector_path(&mut b, sector);
    if let Ok(path) = b.build() {
        window.paint_path(path, color);
    }
}

fn stroke_sector(window: &mut Window, sector: &Sector, color: Rgba, width: f32) {
    let mut b = PathBuilder::stroke(px(width));
    sector_path(&mut b, sector);
    if let Ok(path) = b.build() {
        window.paint_path(path, color);
    }
}

// ---- donut ring chart ------------------------------------------------

/// Multi-segment donut (Gemini-style summary ring). `segments` are
/// `(fraction, colour)` pairs painted clockwise from 12 o'clock; the
/// caller overlays centre content with an absolutely positioned child.
pub fn donut(segments: Vec<(f32, Rgba)>, size: f32, thickness: f32) -> gpui::Div {
    let total: f32 = segments.iter().map(|(fraction, _)| fraction.max(0.0)).sum();
    gpui::div().size(px(size)).child(
        gpui::canvas(
            move |_, _, _| {},
            move |bounds, (), window, _cx| {
                paint_donut(window, bounds, &segments, total, thickness);
            },
        )
        .size(px(size)),
    )
}

fn paint_donut(
    window: &mut Window,
    bounds: Bounds<Pixels>,
    segments: &[(f32, Rgba)],
    total: f32,
    thickness: f32,
) {
    let ox = f64::from(bounds.origin.x);
    let oy = f64::from(bounds.origin.y);
    let diameter = f64::from(bounds.size.width.min(bounds.size.height));
    let cx = ox + diameter / 2.0;
    let cy = oy + diameter / 2.0;
    let r_out = diameter / 2.0 - 1.0;
    let r_in = (r_out - f64::from(thickness)).max(0.0);
    // Empty track ring so a zero-value chart still reads as a chart.
    let track = Sector {
        cx,
        cy,
        r_in,
        r_out,
        a0: 0.0,
        a1: TAU,
    };
    paint_sector(window, &track, dim(theme::border_hi(), 0.55));
    if total <= 0.0 {
        return;
    }
    let gap = 0.022_f64;
    let mut start = 0.0_f64;
    for (fraction, color) in segments {
        let fraction = fraction.max(0.0);
        if fraction <= 0.0 {
            continue;
        }
        let sweep = f64::from(fraction / total) * TAU;
        if sweep <= gap * 2.0 {
            start += sweep;
            continue;
        }
        let sector = Sector {
            cx,
            cy,
            r_in,
            r_out,
            a0: start + gap,
            a1: start + sweep - gap,
        };
        paint_sector(window, &sector, *color);
        start += sweep;
    }
}

// ---- interactive timeline --------------------------------------------

/// One plotted point on the timeline chart.
#[derive(Clone, Copy, Debug)]
pub struct TimelinePoint {
    pub time_ms: u64,
    /// Normalized 0..1 magnitude (dot size and stem height).
    pub weight: f32,
    /// `true` draws the bright accent mark (new data / changed version);
    /// `false` draws the muted carried-forward mark.
    pub changed: bool,
}

/// Paint the timeline: a soft grid, stems from the baseline, dots sized
/// by `weight`, a selection ring and a hover halo. Horizontal positions
/// use the same [`timeline_layout`] the pointer hit-test uses, so clicks
/// always land on the dot that was painted.
#[allow(clippy::too_many_lines)]
pub fn paint_timeline(
    window: &mut Window,
    bounds: Bounds<Pixels>,
    points: &[TimelinePoint],
    selected: Option<usize>,
    hover: Option<usize>,
) {
    let ox = f64::from(bounds.origin.x);
    let oy = f64::from(bounds.origin.y);
    let width = f64::from(bounds.size.width);
    let height = f64::from(bounds.size.height);
    if width <= TIMELINE_MARGIN * 2.0 || height <= 40.0 {
        return;
    }
    let baseline = oy + height - 26.0;
    let top = oy + 18.0;
    let usable_h = (baseline - top).max(1.0);
    let left = ox + TIMELINE_MARGIN;
    let right = ox + width - TIMELINE_MARGIN;

    // Horizontal guides at 25/50/75% of the plot, plus a baseline.
    for fraction in [0.25_f64, 0.5, 0.75] {
        let y = top + usable_h * fraction;
        let mut b = PathBuilder::stroke(px(1.0));
        b.move_to(point(px(left as f32), px(y as f32)));
        b.line_to(point(px(right as f32), px(y as f32)));
        if let Ok(path) = b.build() {
            window.paint_path(path, dim(theme::border(), 0.45));
        }
    }
    let mut base = PathBuilder::stroke(px(1.0));
    base.move_to(point(px(left as f32), px(baseline as f32)));
    base.line_to(point(px(right as f32), px(baseline as f32)));
    if let Ok(path) = base.build() {
        window.paint_path(path, theme::border_hi());
    }

    let times: Vec<u64> = points.iter().map(|p| p.time_ms).collect();
    let xs = timeline_layout(&times, width, TIMELINE_MARGIN);
    for (index, mark) in points.iter().enumerate() {
        let x = ox + xs[index];
        let weight = f64::from(mark.weight.clamp(0.0, 1.0));
        let stem_h = usable_h * (0.18 + weight * 0.78);
        let dot_cy = baseline - stem_h;
        let radius = 4.5 + weight * 7.5;
        let is_selected = selected == Some(index);
        let is_hover = hover == Some(index);
        let accent = if mark.changed {
            theme::accent()
        } else {
            theme::fg_muted()
        };
        let dimmed = if mark.changed {
            dim(accent, if is_selected || is_hover { 1.0 } else { 0.55 })
        } else {
            dim(accent, if is_selected || is_hover { 0.9 } else { 0.45 })
        };
        // Stem.
        let mut stem = PathBuilder::stroke(px(if is_selected { 2.4 } else { 1.6 }));
        stem.move_to(point(px(x as f32), px(baseline as f32)));
        stem.line_to(point(px(x as f32), px((dot_cy + radius) as f32)));
        if let Ok(path) = stem.build() {
            window.paint_path(
                path,
                if is_selected {
                    accent
                } else {
                    dim(accent, 0.35)
                },
            );
        }
        // Hover halo, then dot, then selection ring.
        if is_hover || is_selected {
            paint_circle(
                window,
                x,
                dot_cy,
                radius + if is_selected { 6.0 } else { 5.0 },
                dim(if is_selected { theme::fg() } else { accent }, 0.14),
            );
        }
        paint_circle(window, x, dot_cy, radius, dimmed);
        if is_selected {
            paint_circle_stroke(window, x, dot_cy, radius + 2.5, theme::fg(), 1.8);
        } else if is_hover {
            paint_circle_stroke(window, x, dot_cy, radius + 2.0, accent, 1.4);
        }
    }
}

fn paint_circle(window: &mut Window, cx: f64, cy: f64, radius: f64, color: Rgba) {
    let mut b = PathBuilder::fill();
    let rad = point(px(radius as f32), px(radius as f32));
    let right = point(px((cx + radius) as f32), px(cy as f32));
    let left = point(px((cx - radius) as f32), px(cy as f32));
    b.move_to(right);
    b.arc_to(rad, px(0.0), false, true, left);
    b.arc_to(rad, px(0.0), false, true, right);
    b.close();
    if let Ok(path) = b.build() {
        window.paint_path(path, color);
    }
}

fn paint_circle_stroke(
    window: &mut Window,
    cx: f64,
    cy: f64,
    radius: f64,
    color: Rgba,
    width: f32,
) {
    let mut b = PathBuilder::stroke(px(width));
    let rad = point(px(radius as f32), px(radius as f32));
    let right = point(px((cx + radius) as f32), px(cy as f32));
    let left = point(px((cx - radius) as f32), px(cy as f32));
    b.move_to(right);
    b.arc_to(rad, px(0.0), false, true, left);
    b.arc_to(rad, px(0.0), false, true, right);
    if let Ok(path) = b.build() {
        window.paint_path(path, color);
    }
}

/// Hit-test a timeline canvas: local `x` (pixels from the canvas left)
/// resolves to the nearest dot index within 22 px.
pub fn timeline_hit(times_ms: &[u64], width: f64, x: f64) -> Option<usize> {
    let xs = timeline_layout(times_ms, width, TIMELINE_MARGIN);
    nearest_timeline_index(&xs, x, 22.0)
}

// ---- typography & shared components ---------------------------------

/// System UI font with tabular lining figures so changing numbers do
/// not jitter (docs/design/app-ux.md §5).
#[must_use]
pub fn tabular(weight: FontWeight) -> Font {
    let mut font = gpui::font(".SystemUIFont");
    font.features = FontFeatures(Arc::new(vec![
        ("tnum".to_string(), 1),
        ("lnum".to_string(), 1),
    ]));
    font.weight = weight;
    font
}

/// Rounded tinted glyph tile used for card/icon headers.
#[must_use]
pub fn icon_badge(kind: Glyph, tone: Rgba, size: f32) -> gpui::Div {
    gpui::div()
        .size(px(size))
        .flex_none()
        .rounded_lg()
        .bg(dim(tone, 0.14))
        .border_1()
        .border_color(dim(tone, 0.22))
        .flex()
        .items_center()
        .justify_center()
        .child(glyph(kind, tone, (size * 0.54).round()))
}

/// Quiet lake-ripple motif (zero assets) — the calm-water accent for
/// empty states (P8).
#[must_use]
pub fn lake_motif(size: f32) -> gpui::Div {
    gpui::div().size(px(size)).child(
        gpui::canvas(
            move |_, _, _| {},
            move |bounds, (), window, _cx| {
                let ox = f64::from(bounds.origin.x) as f32;
                let oy = f64::from(bounds.origin.y) as f32;
                let extent = f64::from(bounds.size.width.min(bounds.size.height)) as f32;
                let cx = ox + extent / 2.0;
                let cy = oy + extent / 2.0;
                for (index, ring) in [0.12_f32, 0.24, 0.38, 0.54, 0.72, 0.9].iter().enumerate() {
                    let radius = extent * ring;
                    let alpha = (0.26 - index as f32 * 0.036).max(0.04);
                    let rad = point(px(radius), px(radius));
                    let mut b = PathBuilder::stroke(px(1.2));
                    b.move_to(point(px(cx - radius), px(cy)));
                    b.arc_to(rad, px(0.0), false, true, point(px(cx + radius), px(cy)));
                    if let Ok(path) = b.build() {
                        window.paint_path(path, dim(theme::accent(), alpha));
                    }
                }
            },
        )
        .size(px(size)),
    )
}

/// Centered empty state for a card or section: ripple motif, icon,
/// title, and a one-line explanation. Callers can append action
/// children after this block.
#[must_use]
pub fn empty_card(icon: Glyph, title: &str, description: &str) -> gpui::Div {
    gpui::div()
        .relative()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_2()
        .w_full()
        .py(px(30.))
        .overflow_hidden()
        .child(
            gpui::div()
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .child(lake_motif(190.)),
        )
        .child(icon_badge(icon, theme::accent(), 40.))
        .child(
            gpui::div()
                .text_size(px(14.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme::fg_soft())
                .child(title.to_string()),
        )
        .child(
            gpui::div()
                .max_w(px(430.))
                .text_size(px(12.))
                .text_color(theme::fg_muted())
                .child(description.to_string()),
        )
}

/// Inline status notice used for offline banners, errors, and calm
/// confirmations. Tinted by `tone` with a leading glyph.
#[must_use]
pub fn notice(tone: Rgba, kind: Glyph, message: impl Into<String>) -> gpui::Div {
    let message: String = message.into();
    gpui::div()
        .flex()
        .items_center()
        .gap_2()
        .rounded_lg()
        .px_3()
        .py_2()
        .bg(dim(tone, 0.10))
        .border_1()
        .border_color(dim(tone, 0.34))
        .child(glyph(kind, tone, 14.))
        .child(
            gpui::div()
                .flex_grow()
                .text_size(px(12.))
                .text_color(tone)
                .child(message),
        )
}

/// Full-width thin meter (fills its parent).
#[must_use]
pub fn meter(fraction: f32, color: Rgba) -> gpui::Div {
    let frac = if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };
    gpui::div()
        .w_full()
        .h(px(5.))
        .rounded_full()
        .bg(theme::muted())
        .overflow_hidden()
        .child(
            gpui::div()
                .h_full()
                .w(relative(frac))
                .rounded_full()
                .bg(color),
        )
}

/// Full-width stacked bar built from `(fraction, colour)` segments;
/// fractions are normalized so the bar always spans the parent width.
#[must_use]
pub fn stacked_bar(segments: Vec<(f32, Rgba)>, height: f32) -> gpui::Div {
    let total: f32 = segments.iter().map(|(fraction, _)| fraction.max(0.0)).sum();
    let mut bar = gpui::div()
        .flex()
        .w_full()
        .h(px(height))
        .rounded_lg()
        .overflow_hidden()
        .bg(theme::muted());
    if total <= 0.0 {
        return bar;
    }
    for (fraction, color) in segments {
        if fraction <= 0.0 {
            continue;
        }
        bar = bar.child(gpui::div().h_full().w(relative(fraction / total)).bg(color));
    }
    bar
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
    Alert,
    File,
    Info,
    ChevronLeft,
    ChevronRight,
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
        Glyph::Alert => {
            let mut p = Pen::stroke(ox, oy, s, 1.5);
            paint_line(window, &mut p, &[(8.0, 2.4), (14.2, 13.4), (1.8, 13.4)]);
            p.close();
            p.paint(window, color);
            let mut p = Pen::stroke(ox, oy, s, 1.7);
            paint_line(window, &mut p, &[(8.0, 6.4), (8.0, 9.8)]);
            p.paint(window, color);
            let mut d = Pen::fill(ox, oy, s);
            d.circle(8.0, 11.6, 0.95);
            d.paint(window, color);
        }
        Glyph::File => {
            let mut p = Pen::stroke(ox, oy, s, 1.5);
            paint_line(
                window,
                &mut p,
                &[
                    (3.8, 2.4),
                    (9.2, 2.4),
                    (12.4, 5.6),
                    (12.4, 13.6),
                    (3.8, 13.6),
                ],
            );
            p.close();
            paint_line(window, &mut p, &[(9.2, 2.4), (9.2, 5.6), (12.4, 5.6)]);
            paint_line(window, &mut p, &[(6.0, 8.4), (10.2, 8.4)]);
            paint_line(window, &mut p, &[(6.0, 11.0), (10.2, 11.0)]);
            p.paint(window, color);
        }
        Glyph::Info => {
            let mut p = Pen::stroke(ox, oy, s, 1.5);
            p.circle(8.0, 8.0, 6.0);
            paint_line(window, &mut p, &[(8.0, 7.2), (8.0, 11.2)]);
            p.paint(window, color);
            let mut d = Pen::fill(ox, oy, s);
            d.circle(8.0, 4.8, 0.95);
            d.paint(window, color);
        }
        Glyph::ChevronLeft => {
            let mut p = Pen::stroke(ox, oy, s, 1.8);
            paint_line(window, &mut p, &[(10.2, 3.4), (5.6, 8.0), (10.2, 12.6)]);
            p.paint(window, color);
        }
        Glyph::ChevronRight => {
            let mut p = Pen::stroke(ox, oy, s, 1.8);
            paint_line(window, &mut p, &[(5.8, 3.4), (10.4, 8.0), (5.8, 12.6)]);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeline_hit_finds_nearest_dot_inside_tolerance() {
        let times = [1_000u64, 2_000, 3_000];
        // 900 px wide: dots at 28, 450, 872.
        assert_eq!(timeline_hit(&times, 900.0, 30.0), Some(0));
        assert_eq!(timeline_hit(&times, 900.0, 455.0), Some(1));
        assert_eq!(timeline_hit(&times, 900.0, 870.0), Some(2));
        assert_eq!(timeline_hit(&times, 900.0, 240.0), None);
        assert_eq!(timeline_hit(&[], 900.0, 450.0), None);
    }

    #[test]
    fn timeline_points_well_formed() {
        let p = TimelinePoint {
            time_ms: 5,
            weight: 0.5,
            changed: true,
        };
        assert!(p.changed);
        assert!((p.weight - 0.5).abs() < f32::EPSILON);
    }
}
