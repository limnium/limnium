//! Sunburst partition and chart geometry — pure math, no GPUI types,
//! so it is unit-testable without a window.

use crate::model::{NodeKind, TreeNode};

/// A drawn sunburst segment. Angles are radians, clockwise from 12
/// o'clock. `path` addresses the node from the rendered root's
/// children (`path = [2, 0]` = third child, its first child).
#[derive(Debug, Clone, PartialEq)]
pub struct Segment {
    pub depth: usize,
    pub start: f64,
    pub end: f64,
    pub path: Vec<usize>,
    pub label: String,
    pub size: u64,
    pub kind: NodeKind,
    pub carried: bool,
    /// True when this segment merges sub-threshold siblings into a
    /// DaisyDisk-style "smaller objects" group.
    pub consolidated: bool,
}

pub const TAU: f64 = std::f64::consts::TAU;

/// Children whose span falls below `min_span` merge into one trailing
/// consolidated segment, keeping the map readable (P7).
pub fn partition(root: &TreeNode, min_span: f64, max_depth: usize) -> Vec<Segment> {
    let mut out = Vec::new();
    partition_level(
        Level {
            children: &root.children,
            span: TAU,
            start: 0.0,
            depth: 0,
            path: &[],
        },
        min_span,
        max_depth,
        &mut out,
    );
    out
}

/// One ring level of the recursive partition.
#[derive(Clone, Copy)]
struct Level<'a> {
    children: &'a [TreeNode],
    span: f64,
    start: f64,
    depth: usize,
    path: &'a [usize],
}

fn partition_level(level: Level<'_>, min_span: f64, max_depth: usize, out: &mut Vec<Segment>) {
    if level.children.is_empty() || level.depth >= max_depth || level.span <= 0.0 {
        return;
    }
    let total: u64 = level.children.iter().map(|c| c.size).sum();
    if total == 0 {
        return;
    }
    let mut sorted: Vec<&TreeNode> = level.children.iter().collect();
    sorted.sort_by(|a, b| b.size.cmp(&a.size).then(a.label.cmp(&b.label)));

    let mut start = level.start;
    let mut small: Vec<&TreeNode> = Vec::new();
    let mut small_start = start;
    for child in sorted {
        let span = level.span * (child.size as f64) / (total as f64);
        if span < min_span {
            if small.is_empty() {
                small_start = start;
            }
            small.push(child);
            start += span;
            continue;
        }
        if !small.is_empty() {
            push_consolidated(
                small.len(),
                &small,
                small_start,
                start,
                level.depth,
                level.path,
                out,
            );
            small = Vec::new();
        }
        let mut path = level.path.to_vec();
        path.push(index_of(level.children, &child.label));
        out.push(Segment {
            depth: level.depth,
            start,
            end: start + span,
            path: path.clone(),
            label: child.label.clone(),
            size: child.size,
            kind: child.kind,
            carried: is_carried(child),
            consolidated: false,
        });
        partition_level(
            Level {
                children: &child.children,
                span,
                start,
                depth: level.depth + 1,
                path: &path,
            },
            min_span,
            max_depth,
            out,
        );
        start += span;
    }
    if !small.is_empty() {
        push_consolidated(
            small.len(),
            &small,
            small_start,
            start,
            level.depth,
            level.path,
            out,
        );
    }
}

#[allow(clippy::needless_pass_by_value)]
fn push_consolidated(
    count: usize,
    small: &[&TreeNode],
    start: f64,
    end: f64,
    depth: usize,
    parent_path: &[usize],
    out: &mut Vec<Segment>,
) {
    let size: u64 = small.iter().map(|c| c.size).sum();
    let label = format!("{count} smaller objects");
    let mut path = parent_path.to_vec();
    path.push(usize::MAX);
    out.push(Segment {
        depth,
        start,
        end,
        path,
        label,
        size,
        kind: NodeKind::Group,
        carried: false,
        consolidated: true,
    });
}

fn index_of(children: &[TreeNode], label: &str) -> usize {
    children
        .iter()
        .position(|c| c.label == label)
        .unwrap_or(usize::MAX)
}

/// A node counts as carried forward when all of its bytes were
/// referenced from the previous snapshot.
fn is_carried(node: &TreeNode) -> bool {
    node.carried_ratio >= 1.0
}

/// Point on a circle, clockwise from 12 o'clock. Screen coordinates
/// (y grows downward).
pub fn point_on_circle(cx: f64, cy: f64, r: f64, angle: f64) -> (f64, f64) {
    let a = angle - std::f64::consts::FRAC_PI_2;
    (cx + r * a.cos(), cy + r * a.sin())
}

/// x-positions for timeline dots across `width`, proportional to
/// timestamp, with the first and last pinned to the margins.
pub fn timeline_layout(times_ms: &[u64], width: f64, margin: f64) -> Vec<f64> {
    let usable = (width - 2.0 * margin).max(0.0);
    match times_ms.len() {
        0 => Vec::new(),
        1 => vec![width / 2.0],
        _ => {
            let lo = *times_ms.iter().min().unwrap() as f64;
            let hi = *times_ms.iter().max().unwrap() as f64;
            let span = (hi - lo).max(1.0);
            times_ms
                .iter()
                .map(|t| margin + usable * ((*t as f64) - lo) / span)
                .collect()
        }
    }
}

pub fn reduction_ratio(logical_bytes: u64, stored_bytes: u64) -> f64 {
    if stored_bytes == 0 {
        return 1.0;
    }
    (logical_bytes as f64) / (stored_bytes as f64)
}

/// Human byte size, one decimal below 10, integral above.
pub fn fmt_bytes(bytes: u64) -> String {
    const UNIT: f64 = 1024.0;
    let b = bytes as f64;
    if b >= UNIT.powi(4) {
        format!("{:.1} TB", b / UNIT.powi(4))
    } else if b >= UNIT.powi(3) {
        if b / UNIT.powi(3) >= 10.0 {
            format!("{:.0} GB", b / UNIT.powi(3))
        } else {
            format!("{:.1} GB", b / UNIT.powi(3))
        }
    } else if b >= UNIT.powi(2) {
        format!("{:.0} MB", b / UNIT.powi(2))
    } else if b >= UNIT {
        format!("{:.0} KB", b / UNIT)
    } else {
        format!("{bytes} B")
    }
}

/// Decimal thousands grouping for counts (`4,213`, `18,002`) — the
/// timeline chip's live file counter (#57). Deterministic, no locale.
pub fn fmt_count(count: u64) -> String {
    let digits = count.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{dir, file};

    fn sample_tree() -> TreeNode {
        dir(
            "root",
            0,
            false,
            vec![
                dir(
                    "Documents",
                    412,
                    false,
                    vec![
                        file("thesis.ch", 4_200_000_000, false),
                        file("tax-2022.pdf", 1_100_000, true),
                    ],
                ),
                dir(
                    "Photos",
                    188,
                    true,
                    vec![
                        file("img_0001.jpg", 3_400_000, true),
                        file("img_0002.jpg", 3_100_000, false),
                    ],
                ),
                dir("Music", 42, true, vec![]),
                file("bench.txt", 5_000, false),
                file("note.txt", 2_000, false),
                file("dot.bash", 1_000, false),
                file("tiny.log", 500, false),
            ],
        )
    }

    #[test]
    fn covers_full_circle_sorted_desc() {
        let tree = sample_tree();
        let segs = partition(&tree, 0.05, 4);
        let top: Vec<&Segment> = segs.iter().filter(|s| s.depth == 0).collect();
        let span: f64 = top.iter().map(|s| s.end - s.start).sum();
        assert!(
            (span - TAU).abs() < 1e-9,
            "top-level spans must cover 2π, got {span}"
        );
        let sizes: Vec<u64> = top
            .iter()
            .filter(|s| !s.consolidated)
            .map(|s| s.size)
            .collect();
        let mut sorted = sizes.clone();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(sizes, sorted, "big items sorted desc, consolidated last");
        assert!(
            top.last().unwrap().consolidated,
            "smallest items end up consolidated"
        );
    }

    #[test]
    fn consolidates_small_children() {
        let tree = sample_tree();
        let segs = partition(&tree, 0.05, 4);
        let consolidated: Vec<&Segment> = segs.iter().filter(|s| s.consolidated).collect();
        // Two consolidation sites: the tiny top-level files, and
        // tax-2022.pdf inside Documents (1.1 MB of a 4.2 GB parent).
        assert_eq!(consolidated.len(), 2);
        let top = consolidated
            .iter()
            .find(|s| s.depth == 0)
            .expect("depth-0 group");
        assert!(top.label.contains("smaller objects"));
        // bench+note+dot+tiny = 8.5 KB out of ~642 GB — well under min_span.
        assert_eq!(top.size, 5_000 + 2_000 + 1_000 + 500);
        assert_eq!(
            consolidated.iter().find(|s| s.depth == 1).map(|s| s.size),
            Some(1_100_000)
        );
    }

    #[test]
    fn deterministic_order() {
        let tree = sample_tree();
        let a = partition(&tree, 0.05, 4);
        let b = partition(&tree, 0.05, 4);
        assert_eq!(a, b);
    }

    #[test]
    fn respects_max_depth() {
        let tree = sample_tree();
        let segs = partition(&tree, 0.0, 2);
        assert!(segs.iter().all(|s| s.depth < 2));
    }

    #[test]
    fn path_indexing_round_trips() {
        let tree = sample_tree();
        let segs = partition(&tree, 0.05, 4);
        let doc = segs
            .iter()
            .find(|s| s.depth == 0 && s.label == "Documents")
            .expect("Documents segment");
        assert_eq!(doc.path, vec![0]);
        let kid = segs
            .iter()
            .find(|s| s.depth == 1 && s.label == "thesis.ch")
            .expect("thesis.ch segment");
        assert_eq!(kid.path, vec![0, 0]);
    }

    #[test]
    fn circle_math() {
        let (x, y) = point_on_circle(100.0, 100.0, 50.0, 0.0);
        // angle 0 = 12 o'clock.
        assert!((x - 100.0).abs() < 1e-9 && (y - 50.0).abs() < 1e-9);
        let (x, y) = point_on_circle(100.0, 100.0, 50.0, TAU / 4.0);
        // quarter turn clockwise = 3 o'clock.
        assert!((x - 150.0).abs() < 1e-9 && (y - 100.0).abs() < 1e-9);
    }

    #[test]
    fn timeline_pins_margins() {
        let xs = timeline_layout(&[100, 200, 300], 900.0, 24.0);
        assert_eq!(xs.len(), 3);
        assert!((xs[0] - 24.0).abs() < 1e-9);
        assert!((xs[2] - 876.0).abs() < 1e-9);
        assert!(xs[0] < xs[1] && xs[1] < xs[2]);
        assert_eq!(timeline_layout(&[7], 900.0, 24.0), vec![450.0]);
        assert_eq!(timeline_layout(&[], 900.0, 24.0).len(), 0);
    }

    #[test]
    fn reduction_and_bytes() {
        assert!((reduction_ratio(5_200_000_000_000, 1_800_000_000_000) - 2.888).abs() < 0.01);
        assert_eq!(fmt_bytes(5_200_000_000_000), "4.7 TB");
        assert_eq!(fmt_bytes(3_100_000_000), "2.9 GB");
        assert_eq!(fmt_bytes(41_200_000_000), "38 GB");
        assert_eq!(fmt_bytes(4_200_000), "4 MB");
        assert_eq!(fmt_bytes(512), "512 B");
    }

    #[test]
    fn counts_group_thousands() {
        assert_eq!(fmt_count(0), "0");
        assert_eq!(fmt_count(999), "999");
        assert_eq!(fmt_count(1_000), "1,000");
        assert_eq!(fmt_count(4_213), "4,213");
        assert_eq!(fmt_count(18_002), "18,002");
        assert_eq!(fmt_count(1_234_567), "1,234,567");
    }
}

/// Approximate display width of `text` in UI columns: East Asian
/// wide/fullwidth characters (CJK, Hangul, fullwidth forms) count 2,
/// combining marks count 0, everything else counts 1. Deterministic and
/// dependency-free, used for localized-label truncation tests.
#[must_use]
pub fn display_width(text: &str) -> usize {
    text.chars().map(char_width).sum()
}

fn char_width(ch: char) -> usize {
    let code = ch as u32;
    if (0x0300..=0x036F).contains(&code)
        || (0x1AB0..=0x1AFF).contains(&code)
        || (0x1DC0..=0x1DFF).contains(&code)
        || (0x20D0..=0x20FF).contains(&code)
        || (0xFE20..=0xFE2F).contains(&code)
    {
        return 0;
    }
    if code == 0x2329
        || code == 0x232A
        || (0x1100..=0x115F).contains(&code)
        || (0x2E80..=0xA4CF).contains(&code)
        || (0xAC00..=0xD7A3).contains(&code)
        || (0xF900..=0xFAFF).contains(&code)
        || (0xFE30..=0xFE4F).contains(&code)
        || (0xFF00..=0xFF60).contains(&code)
        || (0xFFE0..=0xFFE6).contains(&code)
        || (0x1F300..=0x1FAFF).contains(&code)
        || (0x20000..=0x3FFFD).contains(&code)
    {
        return 2;
    }
    1
}

/// Fit a localized label into `max_cols` display columns, appending an
/// ellipsis when truncated. Labels that already fit are returned
/// unchanged so short translations are never altered.
#[must_use]
pub fn truncate_to_width(text: &str, max_cols: usize) -> String {
    if display_width(text) <= max_cols {
        return text.to_string();
    }
    if max_cols == 0 {
        return String::new();
    }
    let target = max_cols.saturating_sub(1);
    let mut output = String::new();
    let mut width = 0;
    for ch in text.chars() {
        let next = width + char_width(ch);
        if next > target {
            break;
        }
        output.push(ch);
        width = next;
    }
    output.push('…');
    output
}

#[cfg(test)]
mod i18n_layout_tests {
    use super::*;
    use crate::model::Screen;
    use limnium_cli::i18n::Locale;

    #[test]
    fn display_width_handles_ascii_cjk_and_combining() {
        assert_eq!(display_width("Overview"), 8);
        assert_eq!(display_width("日本語"), 6);
        assert_eq!(display_width("한국어"), 6);
        assert_eq!(display_width("Übersicht"), 9);
        assert_eq!(display_width("e\u{0301}"), 1);
        assert_eq!(display_width(""), 0);
    }

    #[test]
    fn truncate_to_width_fits_short_labels_and_ellipsizes_long_ones() {
        assert_eq!(truncate_to_width("Overview", 16), "Overview");
        assert_eq!(truncate_to_width("Übersicht", 9), "Übersicht");
        assert_eq!(truncate_to_width("Wiederherstellen", 10), "Wiederher…");
        assert_eq!(
            display_width(&truncate_to_width("Wiederherstellen", 10)),
            10
        );
        assert_eq!(truncate_to_width("日本語のラベル", 5), "日本…");
        assert!(display_width(&truncate_to_width("日本語のラベル", 5)) <= 5);
        assert_eq!(truncate_to_width("abc", 0), "");
        assert_eq!(truncate_to_width("abc", 1), "…");
        assert_eq!(display_width(&truncate_to_width("日本語", 1)), 1);
    }

    #[test]
    fn every_localized_nav_label_truncates_within_sidebar_budget() {
        for locale in Locale::ALL {
            for screen in Screen::ALL {
                let label = screen.label_localized(locale);
                let fitted = truncate_to_width(label, 14);
                assert!(!fitted.is_empty(), "{} {locale:?}", screen.label());
                assert!(
                    display_width(&fitted) <= 14,
                    "nav label over budget: {label} ({locale:?})"
                );
            }
        }
    }
}
