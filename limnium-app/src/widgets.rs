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
        return dim(theme::FILE_GREY, 0.5);
    }
    if seg.kind == NodeKind::File {
        theme::FILE_GREY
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
    let cx = f64::from(bounds.size.width / 2.0);
    let cy = f64::from(bounds.size.height / 2.0);
    let side = bounds.size.width.min(bounds.size.height);
    let max_r = f64::from(side / 2.0) - 2.0;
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
