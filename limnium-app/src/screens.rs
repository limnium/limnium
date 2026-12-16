//! The application shell: sidebar navigation and all screens from
//! docs/design/app-ux.md, fed by a `VaultClient` (`MockClient` today).

use std::collections::{BTreeMap, BTreeSet};

use gpui::{
    div, prelude::*, px, ClickEvent, Context, Div, FontWeight, IntoElement, Rgba, SharedString,
    Window,
};

use crate::geometry::{fmt_bytes, reduction_ratio, timeline_layout};
use crate::model::{
    Decisions, Health, NodeKind, Policy, Provenance, RestoreListing, RestoreRow, ReviewCluster,
    ReviewSummary, Screen, SnapshotInfo, TreeNode, Variant, VaultClient, VaultStatus,
};
use crate::theme::{
    dim, ACCENT, BG, BORDER, CARD, DANGER, EXACT, FG, FG_MUTED, MUTED, OK, PALETTE, SIMILAR, WARN,
};
use crate::widgets::{dot, paint, partition_segments, SUN_SIZE};

const RPO_CHOICES: [&str; 4] = ["5 m", "15 m", "1 h", "Daily"];

pub struct LimniumApp {
    client: Box<dyn VaultClient>,
    screen: Screen,
    tl_file_mode: bool,
    tl_selected: Option<usize>,
    explorer_physical: bool,
    explorer_path: Vec<usize>,
    restore_snapshot_ix: usize,
    restore_selected: BTreeSet<usize>,
    restore_sheet: bool,
    decisions: Decisions,
    rpo_ix: usize,
    toast: Option<SharedString>,
}

#[derive(Clone, Copy)]
enum ModePane {
    Timeline,
    Explorer,
}

impl Default for LimniumApp {
    fn default() -> Self {
        Self::new()
    }
}

impl LimniumApp {
    pub fn new() -> Self {
        let (client, _offline) = crate::client::pick();
        Self {
            client,
            screen: Screen::Overview,
            tl_file_mode: false,
            tl_selected: None,
            explorer_physical: false,
            explorer_path: Vec::new(),
            restore_snapshot_ix: 0,
            restore_selected: BTreeSet::new(),
            restore_sheet: false,
            decisions: BTreeMap::new(),
            rpo_ix: 0,
            toast: None,
        }
    }

    // ----- shared bits -------------------------------------------------

    fn button(
        cx: &Context<Self>,
        id: &'static str,
        label: &'static str,
        bg: Rgba,
        fg: Rgba,
        on_click: impl Fn(&mut Self, &ClickEvent, &mut Window, &mut Context<Self>) + 'static,
    ) -> impl IntoElement {
        div()
            .id(id)
            .cursor_pointer()
            .rounded_md()
            .px_4()
            .py_2()
            .bg(bg)
            .text_color(fg)
            .text_size(px(13.))
            .font_weight(FontWeight::MEDIUM)
            .hover(|s| s.opacity(0.85))
            .on_click(cx.listener(move |this, ev, win, cx| on_click(this, ev, win, cx)))
            .child(label.to_string())
    }

    fn chip(label: &str, color: Rgba) -> Div {
        div()
            .rounded_md()
            .px_2()
            .pt(px(2.))
            .pb(px(2.))
            .bg(dim(color, 0.16))
            .text_color(color)
            .text_size(px(11.))
            .child(label.to_string())
    }

    fn status_sentence(status: &VaultStatus) -> (&'static str, Rgba, String) {
        if !status.protected {
            return (
                "Paused",
                WARN,
                "Paused · backups will resume on your schedule".to_string(),
            );
        }
        if status.backup_in_progress {
            return ("Backing up", ACCENT, status.backup_sentence());
        }
        match status.health() {
            Health::Good => (
                "Protected",
                OK,
                format!(
                    "Protected · last snapshot {} m ago · next in {} m",
                    status.last_snapshot_secs_ago / 60,
                    status.next_snapshot_secs / 60
                ),
            ),
            Health::Warn => (
                "Delayed",
                WARN,
                format!(
                    "Delayed · last snapshot {} m ago (RPO {} m)",
                    status.last_snapshot_secs_ago / 60,
                    status.rpo_secs / 60
                ),
            ),
            Health::Bad => (
                "At risk",
                DANGER,
                format!(
                    "At risk · last snapshot {} h ago",
                    status.last_snapshot_secs_ago / 3600
                ),
            ),
        }
    }

    fn card(title: &str, lines: Vec<String>) -> Div {
        let mut col = div()
            .flex()
            .flex_col()
            .gap_2()
            .flex_grow()
            .rounded_lg()
            .p_5()
            .bg(CARD)
            .border_1()
            .border_color(BORDER)
            .child(
                div()
                    .text_size(px(11.))
                    .text_color(FG_MUTED)
                    .child(title.to_string()),
            );
        for line in lines {
            col = col.child(div().text_size(px(13.)).text_color(FG).child(line));
        }
        col
    }

    fn mode_button(
        cx: &mut Context<Self>,
        id: &'static str,
        label: &'static str,
        selected: bool,
        pane: ModePane,
        value: bool,
    ) -> impl IntoElement {
        div()
            .id(id)
            .cursor_pointer()
            .rounded_md()
            .px_3()
            .py_1_5()
            .text_size(px(12.))
            .bg(if selected { MUTED } else { BG })
            .border_1()
            .border_color(if selected { ACCENT } else { BORDER })
            .text_color(if selected { FG } else { FG_MUTED })
            .on_click(cx.listener(move |this, _, _, cx| {
                match pane {
                    ModePane::Timeline => this.tl_file_mode = value,
                    ModePane::Explorer => this.explorer_physical = value,
                }
                this.tl_selected = None;
                cx.notify();
            }))
            .child(label.to_string())
    }

    // ----- navigation --------------------------------------------------

    fn render_sidebar(&mut self, cx: &mut Context<Self>) -> Div {
        let status = self.client.status();
        let (_, dot_color, _) = Self::status_sentence(&status);
        let undecided = {
            let clusters = self.client.review_clusters();
            clusters
                .iter()
                .filter(|cluster| !self.decisions.contains_key(&cluster.id))
                .count()
        };

        let mut nav = div().flex().flex_col().gap_1();
        for screen in Screen::ALL {
            let selected = self.screen == screen;
            let mut row = div()
                .id(nav_id(screen))
                .cursor_pointer()
                .rounded_md()
                .px_3()
                .py_2()
                .flex()
                .items_center()
                .justify_between()
                .text_size(px(13.))
                .text_color(if selected { FG } else { FG_MUTED })
                .bg(if selected { MUTED } else { BG })
                .hover(|s| s.bg(MUTED))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.screen = screen;
                    cx.notify();
                }))
                .child(screen.label().to_string());
            if screen == Screen::Review && undecided > 0 {
                row = row.child(Self::chip(&undecided.to_string(), SIMILAR));
            }
            nav = nav.child(row);
        }

        div()
            .flex()
            .flex_col()
            .justify_between()
            .w(px(210.))
            .h_full()
            .bg(CARD)
            .border_r_1()
            .border_color(BORDER)
            .px_3()
            .py_4()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        div()
                            .px_2()
                            .text_size(px(17.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG)
                            .child("Limnium"),
                    )
                    .child(nav),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .px_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(dot(dot_color, 9.))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(FG_MUTED)
                                    .child(status.name.clone()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(FG_MUTED)
                            .child("the place of the lake"),
                    ),
            )
    }

    fn render_status_bar(&mut self) -> Div {
        let status = self.client.status();
        let (_, dot_color, sentence) = Self::status_sentence(&status);
        div()
            .flex()
            .items_center()
            .justify_between()
            .w_full()
            .px_4()
            .py_2()
            .bg(CARD)
            .border_t_1()
            .border_color(BORDER)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(dot_color, 8.))
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(FG_MUTED)
                            .child(sentence),
                    ),
            )
            .child(
                div()
                    .text_size(px(11.))
                    .text_color(FG_MUTED)
                    .child(if self.client.offline() {
                        "Sample data — daemon offline".to_string()
                    } else {
                        "Live — via limniumd IPC".to_string()
                    }),
            )
    }

    fn render_toast(&self) -> Div {
        match &self.toast {
            Some(msg) => div()
                .absolute()
                .bottom(px(48.))
                .right(px(16.))
                .rounded_md()
                .px_4()
                .py_3()
                .bg(CARD)
                .border_1()
                .border_color(ACCENT)
                .text_size(px(12.))
                .text_color(FG)
                .shadow_lg()
                .child(msg.clone()),
            None => div(),
        }
    }

    // ----- overview ----------------------------------------------------

    fn render_overview(&mut self, cx: &mut Context<Self>) -> Div {
        let status = self.client.status();
        let (_, dot_color, sentence) = Self::status_sentence(&status);
        let ratio = reduction_ratio(status.logical_bytes, status.stored_bytes);

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .rounded_lg()
                    .p_6()
                    .bg(CARD)
                    .border_1()
                    .border_color(BORDER)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(dot(dot_color, 10.))
                            .child(
                                div()
                                    .text_size(px(22.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(FG)
                                    .child(status.name.clone()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(34.))
                            .font_weight(FontWeight::BOLD)
                            .text_color(FG)
                            .child(format!(
                                "{} logical → {} stored",
                                fmt_bytes(status.logical_bytes),
                                fmt_bytes(status.stored_bytes)
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(15.))
                            .text_color(ACCENT)
                            .child(format!("{ratio:.1}× reduction")),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_4()
                    .child(Self::card("RPO", vec![sentence]))
                    .child(Self::card(
                        "Vault health",
                        vec![
                            format!(
                                "scrub {:.0}% · audit {} h ago",
                                status.scrub_coverage * 100.0,
                                status.audit_hours_ago
                            ),
                            if status.redundancy_ok {
                                "3-2-1 redundancy ✓".to_string()
                            } else {
                                "redundancy incomplete".to_string()
                            },
                        ],
                    )),
            )
            .child(Self::overview_actions(cx, status.backup_in_progress))
    }

    /// Overview action row: backup / pause, plus Stop while a snapshot
    /// is in flight (#57).
    fn overview_actions(cx: &mut Context<Self>, backup_in_progress: bool) -> Div {
        let mut actions = div()
            .flex()
            .gap_3()
            .child(Self::button(
                cx,
                "backup-now",
                "Back Up Now",
                ACCENT,
                BG,
                |this, _, _, cx| {
                    this.toast = Some("Snapshot requested (mock — daemon owns the run)".into());
                    cx.notify();
                },
            ))
            .child(Self::button(
                cx,
                "pause",
                "Pause 1 h",
                MUTED,
                FG,
                |this, _, _, cx| {
                    this.toast = Some("Paused for 1 h (mock)".into());
                    cx.notify();
                },
            ));
        if backup_in_progress {
            actions = actions.child(Self::button(
                cx,
                "backup-stop",
                "Stop",
                DANGER,
                BG,
                |this, _, _, cx| {
                    this.toast = Some(
                        this.client
                            .cancel_backup()
                            .unwrap_or_else(|| "Cancel is unavailable for this client".to_string())
                            .into(),
                    );
                    cx.notify();
                },
            ));
        }
        actions
    }

    // ----- timeline ----------------------------------------------------

    fn render_timeline(&mut self, cx: &mut Context<Self>) -> Div {
        let chart = if self.tl_file_mode {
            self.timeline_chart_versions()
        } else {
            self.timeline_chart_snapshots()
        };

        let mut root = div().flex().flex_col().gap_4();
        root = root.child(
            div()
                .flex()
                .gap_2()
                .child(Self::mode_button(
                    cx,
                    "tl-all",
                    "All files",
                    !self.tl_file_mode,
                    ModePane::Timeline,
                    false,
                ))
                .child(Self::mode_button(
                    cx,
                    "tl-file",
                    "This file: thesis.ch",
                    self.tl_file_mode,
                    ModePane::Timeline,
                    true,
                )),
        );
        root = root.child(chart);
        root = root.child(self.timeline_details(cx));
        root
    }

    fn timeline_chart_snapshots(&mut self) -> Div {
        let snapshots = self.client.snapshots();
        let times: Vec<u64> = snapshots.iter().map(|s| s.created_ms).collect();
        let xs = timeline_layout(&times, 900.0, 24.0);
        let max_new = snapshots
            .iter()
            .map(|s| s.new_drops)
            .max()
            .unwrap_or(1)
            .max(1);
        let mut chart = div()
            .relative()
            .w_full()
            .h(px(220.))
            .rounded_lg()
            .bg(CARD)
            .border_1()
            .border_color(BORDER);
        for (i, x) in xs.iter().enumerate() {
            let snap = &snapshots[i];
            let t = ((snap.new_drops as f64) / (max_new as f64).max(1.0)).powf(0.4);
            let d = 8.0 + t * 16.0;
            let y = 12.0 + t * 30.0;
            let selected = self.tl_selected == Some(i);
            let mut dot_view = div()
                .id(("tl-dot", i))
                .cursor_pointer()
                .absolute()
                .left(px(*x as f32))
                .bottom(px(y as f32))
                .size(px(d as f32))
                .rounded_full()
                .bg(if selected { ACCENT } else { dim(ACCENT, 0.75) });
            if selected {
                dot_view = dot_view.border_2().border_color(FG);
            }
            chart = chart.child(dot_view);
        }
        chart
    }

    fn timeline_chart_versions(&mut self) -> Div {
        let versions = self.client.file_versions("thesis.ch");
        let times: Vec<u64> = versions.iter().map(|v| v.at_ms).collect();
        let xs = timeline_layout(&times, 900.0, 24.0);
        let mut chart = div()
            .relative()
            .w_full()
            .h(px(220.))
            .rounded_lg()
            .bg(CARD)
            .border_1()
            .border_color(BORDER);
        for (i, x) in xs.iter().enumerate() {
            let v = &versions[i];
            let selected = self.tl_selected == Some(i);
            let mut dot_view = div()
                .id(("tlv-dot", i))
                .cursor_pointer()
                .absolute()
                .left(px(*x as f32))
                .bottom(px(24.))
                .size(px(10.))
                .rounded_full()
                .bg(if v.delta_bytes > 0 { ACCENT } else { FG_MUTED });
            if selected {
                dot_view = dot_view.border_2().border_color(FG);
            }
            chart = chart.child(dot_view);
        }
        chart
    }

    fn timeline_details(&mut self, cx: &mut Context<Self>) -> Div {
        if self.tl_file_mode {
            let versions = self.client.file_versions("thesis.ch");
            let selected = self.tl_selected.and_then(|i| versions.get(i).cloned());
            let lines = match selected {
                Some(v) => vec![
                    format!("size {} · Δ {} B", fmt_bytes(v.size), v.delta_bytes),
                    "carried forward where Δ = 0".to_string(),
                ],
                None => vec!["select a version dot — dots show when the file changed".to_string()],
            };
            return Self::card("thesis.ch — every version", lines);
        }
        let snapshots = self.client.snapshots();
        let selected = self.tl_selected.and_then(|i| snapshots.get(i).cloned());
        let lines = match selected {
            Some(s) => vec![
                format!(
                    "+{} new drops · {} files · {} s",
                    s.new_drops,
                    s.regular_files,
                    s.duration_ms / 1_000
                ),
                format!("snapshot {}", s.seq),
            ],
            None => vec!["select a snapshot dot — dot size shows new bytes".to_string()],
        };
        let mut card = Self::card("Selected snapshot", lines);
        if self.tl_selected.is_some() {
            card = card.child(
                div()
                    .flex()
                    .gap_2()
                    .mt_2()
                    .child(Self::button(
                        cx,
                        "tl-restore",
                        "Restore this snapshot",
                        MUTED,
                        FG,
                        |this, _, _, cx| {
                            this.screen = Screen::Restore;
                            cx.notify();
                        },
                    ))
                    .child(Self::button(
                        cx,
                        "tl-browse",
                        "Browse →",
                        MUTED,
                        FG,
                        |this, _, _, cx| {
                            this.screen = Screen::Explorer;
                            cx.notify();
                        },
                    )),
            );
        }
        card
    }

    // ----- explorer ----------------------------------------------------

    fn explorer_node<'a>(&self, root: &'a TreeNode) -> &'a TreeNode {
        let mut node = root;
        for &i in &self.explorer_path {
            match node.children.get(i) {
                Some(child) => node = child,
                None => break,
            }
        }
        node
    }

    fn render_explorer(&mut self, cx: &mut Context<Self>) -> Div {
        let mut root = div().flex().flex_col().gap_4();
        root = root.child(
            div()
                .flex()
                .gap_2()
                .child(Self::mode_button(
                    cx,
                    "ex-logical",
                    "Logical — what is in this snapshot",
                    !self.explorer_physical,
                    ModePane::Explorer,
                    false,
                ))
                .child(Self::mode_button(
                    cx,
                    "ex-physical",
                    "Physical — why is my vault 1.8 TB",
                    self.explorer_physical,
                    ModePane::Explorer,
                    true,
                )),
        );
        if self.explorer_physical {
            return root.child(self.render_explorer_physical());
        }

        let tree = self.client.snapshot_tree();
        let node = self.explorer_node(&tree);
        let segments = partition_segments(&tree);

        root.child(
            div()
                .flex()
                .gap_6()
                .child(Self::sunburst_map(&segments, node))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .w(px(360.))
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(FG_MUTED)
                                .child("the list is the map's twin — click a row to drill down"),
                        )
                        .child(
                            self.explorer_list(node, cx)
                                .id("explorer-list")
                                .overflow_y_scroll(),
                        ),
                ),
        )
    }

    fn sunburst_map(segments: &[crate::geometry::Segment], node: &TreeNode) -> Div {
        let canvas_segments = segments.to_vec();
        let label = node.label.clone();
        div()
            .relative()
            .size(px(SUN_SIZE))
            .child(div().absolute().size(px(SUN_SIZE)).child(gpui::canvas(
                move |_, _, _| {},
                move |bounds, (), window, _cx| paint(window, bounds, &canvas_segments),
            )))
            .child(
                div()
                    .id("sb-up")
                    .cursor_pointer()
                    .absolute()
                    .left(px((SUN_SIZE - 72.) / 2.))
                    .top(px((SUN_SIZE - 72.) / 2.))
                    .size(px(72.))
                    .rounded_full()
                    .bg(BG)
                    .flex()
                    .items_center()
                    .justify_center()
                    .hover(|s| s.bg(MUTED))
                    .child(div().text_size(px(11.)).text_color(FG_MUTED).child(label)),
            )
    }

    fn explorer_list(&mut self, node: &TreeNode, cx: &mut Context<Self>) -> Div {
        let mut list = div().flex().flex_col().gap_1();
        if !self.explorer_path.is_empty() {
            list = list.child(
                div()
                    .id("sb-parent")
                    .cursor_pointer()
                    .rounded_md()
                    .px_3()
                    .py_2()
                    .text_size(px(12.))
                    .text_color(ACCENT)
                    .hover(|s| s.bg(MUTED))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.explorer_path.pop();
                        cx.notify();
                    }))
                    .child("… up one level"),
            );
        }
        for (i, child) in node.children.iter().enumerate() {
            let carried_note = if child.carried_ratio >= 1.0 {
                " · carried forward"
            } else {
                ""
            };
            let label = format!(
                "{}{}",
                if child.kind == NodeKind::Dir {
                    "▸ "
                } else {
                    "  "
                },
                child.label
            );
            list = list.child(
                div()
                    .id(("sb-row", i))
                    .cursor_pointer()
                    .rounded_md()
                    .px_3()
                    .py_2()
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_size(px(12.))
                    .text_color(FG)
                    .hover(|s| s.bg(MUTED))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.explorer_path.push(i);
                        cx.notify();
                    }))
                    .child(div().child(label))
                    .child(
                        div()
                            .text_color(FG_MUTED)
                            .child(format!("{}{carried_note}", fmt_bytes(child.size))),
                    ),
            );
        }
        list
    }

    fn render_explorer_physical(&mut self) -> Div {
        let status = self.client.status();
        let unique = status.stored_bytes;
        let logical = status.logical_bytes;
        let dedup_saved = logical.saturating_sub(unique * 2);
        let parity = unique / 10;
        let metadata = unique / 100;
        let shares = [
            ("unique data", unique, OK),
            ("deduplicated savings", dedup_saved, ACCENT),
            ("parity + EC", parity, WARN),
            ("metadata + index", metadata, FG_MUTED),
        ];
        let total: u64 = shares.iter().map(|(_, v, _)| *v).sum();

        let mut bar = div()
            .flex()
            .w_full()
            .h(px(28.))
            .rounded_md()
            .overflow_hidden();
        for (_, value, color) in shares {
            bar = bar.child(
                div()
                    .w(px((value as f32 / total as f32) * 900.))
                    .h_full()
                    .bg(color),
            );
        }
        let mut rows = div().flex().flex_col().gap_2();
        for (label, value, color) in shares {
            rows = rows.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(color, 8.))
                    .child(div().text_size(px(12.)).text_color(FG).child(label))
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(FG_MUTED)
                            .child(fmt_bytes(value)),
                    ),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(Self::card(
                "Why is my vault 1.8 TB when my disk is 5.2 TB",
                vec![format!(
                    "{} logical, {} stored — {} never stored twice",
                    fmt_bytes(logical),
                    fmt_bytes(unique),
                    fmt_bytes(dedup_saved)
                )],
            ))
            .child(bar)
            .child(rows)
    }

    // ----- restore -----------------------------------------------------

    fn render_restore(&mut self, cx: &mut Context<Self>) -> Div {
        let snapshots = self.client.snapshots();
        let snap_id = snapshots.get(self.restore_snapshot_ix).map_or(0, |s| s.seq);
        let listing = self.client.restore_listing(snap_id);

        let selected_bytes: u64 = self.selected_bytes(&listing, |r| r.size);
        let selected_cold: u64 = self.selected_bytes(&listing, |r| r.cold_bytes);

        let mut root = div().flex().flex_col().gap_4();
        root = root.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(self.restore_picker(&snapshots, cx))
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(FG_MUTED)
                        .child(format!("browsing snapshot #{}", listing.snapshot_id)),
                ),
        );
        root = root.child(
            div()
                .flex()
                .flex_col()
                .rounded_lg()
                .border_1()
                .border_color(BORDER)
                .child(self.restore_rows(&listing, cx)),
        );
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(div().text_size(px(12.)).text_color(FG_MUTED).child(format!(
                    "{} items · {} selected{}",
                    self.restore_selected.len(),
                    fmt_bytes(selected_bytes),
                    if selected_cold > 0 {
                        format!(" ({} cold)", fmt_bytes(selected_cold))
                    } else {
                        String::new()
                    }
                )))
                .child(Self::button(
                    cx,
                    "restore-btn",
                    "Restore…",
                    ACCENT,
                    BG,
                    |this, _, _, cx| {
                        if !this.restore_selected.is_empty() {
                            this.restore_sheet = true;
                        }
                        cx.notify();
                    },
                )),
        );
        if self.restore_sheet {
            let costs = self.client.costs();
            root = root.child(Self::render_cost_sheet(
                selected_bytes,
                selected_cold,
                costs.cold_restore_per_tb_usd,
                &costs.cold_restore_time,
                cx,
            ));
        }
        root
    }

    fn selected_bytes(&self, listing: &RestoreListing, pick: impl Fn(&RestoreRow) -> u64) -> u64 {
        listing
            .rows
            .iter()
            .enumerate()
            .filter(|(i, _)| self.restore_selected.contains(i))
            .map(|(_, r)| pick(r))
            .sum()
    }

    fn restore_picker(&mut self, snapshots: &[SnapshotInfo], cx: &mut Context<Self>) -> Div {
        let mut picker = div().flex().gap_2();
        for (i, _s) in snapshots.iter().take(4).enumerate() {
            let selected = self.restore_snapshot_ix == i;
            picker = picker.child(
                div()
                    .id(("snap", i))
                    .cursor_pointer()
                    .rounded_md()
                    .px_3()
                    .py_1_5()
                    .text_size(px(12.))
                    .bg(if selected { MUTED } else { BG })
                    .border_1()
                    .border_color(if selected { ACCENT } else { BORDER })
                    .text_color(if selected { FG } else { FG_MUTED })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.restore_snapshot_ix = i;
                        this.restore_selected.clear();
                        cx.notify();
                    }))
                    .child(format!("snapshot {}", i + 1)),
            );
        }
        picker
    }

    fn restore_rows(&mut self, listing: &RestoreListing, cx: &mut Context<Self>) -> Div {
        let mut rows = div().flex().flex_col().gap_1();
        for (i, row) in listing.rows.iter().enumerate() {
            let checked = self.restore_selected.contains(&i);
            let mut size_text = div().text_color(FG).child(fmt_bytes(row.size));
            if row.cold_bytes > 0 {
                size_text = size_text.child(Self::chip(
                    &format!("cold {}", fmt_bytes(row.cold_bytes)),
                    WARN,
                ));
            }
            rows = rows.child(
                div()
                    .id(("rs-row", i))
                    .cursor_pointer()
                    .rounded_md()
                    .px_3()
                    .py_2()
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_size(px(13.))
                    .hover(|s| s.bg(MUTED))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if this.restore_selected.contains(&i) {
                            this.restore_selected.remove(&i);
                        } else {
                            this.restore_selected.insert(i);
                        }
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .size(px(14.))
                                    .rounded_sm()
                                    .border_1()
                                    .border_color(if checked { ACCENT } else { BORDER })
                                    .bg(if checked { ACCENT } else { BG }),
                            )
                            .child(div().text_color(FG).child(format!(
                                "{}{}",
                                if row.kind == NodeKind::Dir {
                                    "▸ "
                                } else {
                                    ""
                                },
                                row.name
                            ))),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .text_color(FG_MUTED)
                            .child(div().child(format!("v{}", row.versions)))
                            .child(div().child(row.last_change.clone()))
                            .child(size_text),
                    ),
            );
        }
        rows
    }

    fn render_cost_sheet(
        hot_bytes: u64,
        cold_bytes: u64,
        cold_restore_per_tb_usd: f64,
        cold_restore_time: &str,
        cx: &mut Context<Self>,
    ) -> Div {
        let cost_usd = cold_bytes as f64 / 1e12 * cold_restore_per_tb_usd;
        let cold_line = if cold_restore_time.is_empty() {
            format!(
                "{} on the cold tier — ~${cost_usd:.2} to restore",
                fmt_bytes(cold_bytes)
            )
        } else {
            format!(
                "{} on the cold tier — ~${cost_usd:.2} to restore, {cold_restore_time}",
                fmt_bytes(cold_bytes)
            )
        };
        div()
            .absolute()
            .inset_0()
            .bg(gpui::rgba(0x00_00_00_AA))
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .w(px(520.))
                    .rounded_lg()
                    .p_6()
                    .bg(CARD)
                    .border_1()
                    .border_color(BORDER)
                    .shadow_lg()
                    .child(
                        div()
                            .text_size(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG)
                            .child("Restore cost preview"),
                    )
                    .child(div().text_size(px(13.)).text_color(FG).child(format!(
                        "{} hot — free, instant",
                        fmt_bytes(hot_bytes.saturating_sub(cold_bytes))
                    )))
                    .child(
                        div()
                            .text_size(px(13.))
                            .text_color(if cold_bytes > 0 { WARN } else { FG_MUTED })
                            .child(if cold_bytes > 0 {
                                cold_line
                            } else {
                                "no cold-tier bytes touched".to_string()
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(FG_MUTED)
                            .child("every slab is BLAKE3-verified on arrival"),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .justify_end()
                            .mt_2()
                            .child(Self::button(
                                cx,
                                "sheet-cancel",
                                "Cancel",
                                MUTED,
                                FG,
                                |this, _, _, cx| {
                                    this.restore_sheet = false;
                                    cx.notify();
                                },
                            ))
                            .child(Self::button(
                                cx,
                                "sheet-confirm",
                                "Restore now",
                                ACCENT,
                                BG,
                                |this, _, _, cx| {
                                    this.restore_sheet = false;
                                    this.toast = Some("Restore queued (mock)".into());
                                    cx.notify();
                                },
                            )),
                    ),
            )
    }

    // ----- review ------------------------------------------------------

    fn render_review(&mut self, cx: &mut Context<Self>) -> Div {
        let summary = self.client.review_summary();
        let clusters = self.client.review_clusters();

        let decided = clusters
            .iter()
            .filter(|cluster| self.decisions.contains_key(&cluster.id))
            .count();

        let mut cards = div().flex().flex_col().gap_3();
        for cluster in &clusters {
            cards = cards.child(self.cluster_card(cluster, cx));
        }

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(Self::review_summary_cards(&summary))
            .child(Self::card(
                "What will happen",
                vec![
                    format!(
                        "{} exact groups collapse to one identity each — nothing is removed",
                        summary.exact_groups
                    ),
                    format!(
                        "{} similar clusters get a suggested winner, decided by you",
                        summary.similar_clusters
                    ),
                    format!(
                        "{} recovered files regain original paths from the TM oracle",
                        summary.recovered_files_with_path
                    ),
                ],
            ))
            .child(cards)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(FG_MUTED)
                            .child(format!("{decided}/{} clusters decided", clusters.len())),
                    )
                    .child(Self::button(
                        cx,
                        "review-commit",
                        "Build decision report",
                        ACCENT,
                        BG,
                        |this, _, _, cx| {
                            let policy = this
                                .decisions
                                .values()
                                .copied()
                                .find(|p| *p != Policy::DecideLater)
                                .unwrap_or(Policy::NewestWins);
                            let staging = this.merge_staging_dir();
                            this.toast = match this.client.apply_merge(policy, &staging) {
                                Some(message) => Some(message.into()),
                                None => Some(
                                    "Decision report drafted (offline — connect the daemon to apply)"
                                        .into(),
                                ),
                            };
                            cx.notify();
                        },
                    )),
            )
    }

    fn merge_staging_dir(&self) -> std::path::PathBuf {
        let _ = self;
        std::env::temp_dir().join(format!("limnium-merged-{}", limnium_core::now_ms()))
    }

    fn review_summary_cards(summary: &ReviewSummary) -> Div {
        div()
            .flex()
            .gap_4()
            .child(Self::card(
                "Auto-resolved (exact duplicates)",
                vec![format!(
                    "{} · {} groups",
                    fmt_bytes(summary.exact_bytes),
                    summary.exact_groups
                )],
            ))
            .child(Self::card(
                "Needs review (similar)",
                vec![format!(
                    "{} · {} clusters",
                    fmt_bytes(summary.similar_bytes),
                    summary.similar_clusters
                )],
            ))
            .child(Self::card(
                "Unique data",
                vec![fmt_bytes(summary.unique_bytes)],
            ))
    }

    fn cluster_card(&mut self, cluster: &ReviewCluster, cx: &mut Context<Self>) -> Div {
        let decided = self.decisions.get(&cluster.id).copied();
        let mut card = div()
            .flex()
            .flex_col()
            .gap_3()
            .rounded_lg()
            .p_5()
            .bg(CARD)
            .border_1()
            .border_color(if decided.is_some() { EXACT } else { BORDER });

        let mut variants = div().flex().flex_col().gap_1();
        for v in &cluster.variants {
            variants = variants.child(Self::variant_row(v));
        }
        card = card.child(variants);

        let mut evidence = div().flex().gap_2();
        for e in &cluster.evidence {
            evidence = evidence.child(Self::chip(&format!("{}: {}", e.kind, e.detail), FG_MUTED));
        }
        card = card.child(evidence);
        card.child(Self::policy_buttons(cluster, decided, cx))
    }

    fn variant_row(v: &Variant) -> Div {
        let prov_color = match v.provenance {
            Provenance::Known => OK,
            Provenance::Inferred => FG_MUTED,
            Provenance::Untrusted => WARN,
        };
        div()
            .flex()
            .items_center()
            .gap_2()
            .text_size(px(12.))
            .child(Self::chip(&v.source, source_color(&v.source)))
            .child(div().text_color(FG).child(v.path.clone()))
            .child(div().text_color(FG_MUTED).child(fmt_bytes(v.size)))
            .child(div().text_color(FG_MUTED).child(v.modified.clone()))
            .child(Self::chip(v.provenance.label(), prov_color))
    }

    fn policy_buttons(
        cluster: &ReviewCluster,
        decided: Option<Policy>,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut policies = div().flex().items_center().gap_2().mt_1();
        policies = policies.child(div().text_size(px(12.)).text_color(FG_MUTED).child(format!(
            "suggested: {} ({}% shared chunks)",
            cluster.suggested.label(),
            (cluster.shared_chunk_ratio * 100.0) as u64
        )));
        for policy in [
            Policy::NewestWins,
            Policy::LargestWins,
            Policy::KeepAll,
            Policy::DecideLater,
        ] {
            let active = decided == Some(policy);
            let id = SharedString::from(format!("policy-{}-{}", cluster.id, policy.label()));
            let cluster_id = cluster.id;
            policies = policies.child(
                div()
                    .id(id)
                    .cursor_pointer()
                    .rounded_md()
                    .px_2()
                    .py_1()
                    .text_size(px(11.))
                    .bg(if active { dim(EXACT, 0.2) } else { BG })
                    .border_1()
                    .border_color(if active { EXACT } else { BORDER })
                    .text_color(if active { EXACT } else { FG_MUTED })
                    .hover(|s| s.bg(MUTED))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.decisions.insert(cluster_id, policy);
                        cx.notify();
                    }))
                    .child(policy.label().to_string()),
            );
        }
        policies
    }

    // ----- costs -------------------------------------------------------

    fn render_costs(&mut self) -> Div {
        let costs = self.client.costs();
        let audit_lines = if costs.has_audit {
            vec![
                format!("{:.0}% bytes verified", costs.audit_coverage * 100.0),
                format!("last audit {} h ago", costs.last_audit_hours_ago),
            ]
        } else {
            vec!["no audit recorded yet".to_string()]
        };
        let mut rows = div().flex().flex_col().gap_2();
        for r in &costs.rows {
            rows = rows.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_size(px(13.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(div().text_color(FG).child(r.provider.clone()))
                            .child(Self::chip(&r.tier, tier_color(&r.tier))),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_4()
                            .child(div().text_color(FG_MUTED).child(fmt_bytes(r.bytes)))
                            .child(
                                div()
                                    .text_color(FG)
                                    .child(format!("${:.2}/mo", r.month_cost_usd)),
                            ),
                    ),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .gap_4()
                    .child(Self::card(
                        "Spend",
                        vec![
                            format!("${:.2} month to date", costs.month_to_date_usd),
                            format!("${:.2} projected this month", costs.projected_month_usd),
                        ],
                    ))
                    .child(Self::card("Audit", audit_lines)),
            )
            .child(Self::card("Per provider", vec![String::new()]).child(rows))
    }

    // ----- settings ----------------------------------------------------

    fn render_settings(&mut self, cx: &mut Context<Self>) -> Div {
        let mut rpo_row = div().flex().gap_2();
        for (i, choice) in RPO_CHOICES.iter().enumerate() {
            let selected = self.rpo_ix == i;
            rpo_row = rpo_row.child(
                div()
                    .id(("rpo", i))
                    .cursor_pointer()
                    .rounded_md()
                    .px_3()
                    .py_1_5()
                    .text_size(px(12.))
                    .bg(if selected { MUTED } else { BG })
                    .border_1()
                    .border_color(if selected { ACCENT } else { BORDER })
                    .text_color(if selected { FG } else { FG_MUTED })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.rpo_ix = i;
                        this.toast =
                            Some("this sets `--rpo` in ~/.limnium/config.toml (mock)".into());
                        cx.notify();
                    }))
                    .child((*choice).to_string()),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                Self::card(
                    "Schedule (RPO)",
                    vec!["pause on battery ≤ 20% · resume on power".to_string()],
                )
                .child(rpo_row),
            )
            .child(Self::card(
                "Sources & exclusions",
                vec![
                    "~/Desktop · ~/Documents · ~/Photos (tagged: this-mac)".to_string(),
                    "excluded: node_modules, .cache, VM scratch — 143 files would match today"
                        .to_string(),
                ],
            ))
            .child(Self::card(
                "Retention",
                vec![
                    "hourly 7 d · daily 30 d · weekly 1 y · monthly forever".to_string(),
                    "projected vault size with this policy: 1.9 TB".to_string(),
                ],
            ))
            .child(Self::card(
                "Providers",
                vec![
                    "Backblaze B2 (hot) · Cloudflare R2 (warm) · S3 Glacier Deep (archive)"
                        .to_string(),
                    "pricing estimator: ~$5.30/mo at current sizes".to_string(),
                ],
            ))
            .child(Self::card(
                "Encryption",
                vec!["2 recipients · HPKE key wrap · last rotation 2026-11-02".to_string()],
            ))
            .child(Self::card(
                "Daemon",
                vec!["connected · launchd service · limniumd 0.1.0".to_string()],
            ))
    }

    // ----- root --------------------------------------------------------

    fn render_screen(&mut self, cx: &mut Context<Self>) -> Div {
        let title = self.screen.label();
        let body = match self.screen {
            Screen::Overview => self.render_overview(cx),
            Screen::Timeline => self.render_timeline(cx),
            Screen::Explorer => self.render_explorer(cx),
            Screen::Restore => self.render_restore(cx),
            Screen::Review => self.render_review(cx),
            Screen::Costs => self.render_costs(),
            Screen::Settings => self.render_settings(cx),
        };
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_size(px(15.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(FG_MUTED)
                    .child(title.to_string()),
            )
            .child(body)
    }
}

impl Render for LimniumApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let screen = div()
            .id("screen-scroll")
            .flex_grow()
            .h_full()
            .overflow_y_scroll()
            .px_6()
            .py_5()
            .child(self.render_screen(cx));
        div()
            .relative()
            .flex()
            .size_full()
            .bg(BG)
            .text_color(FG)
            .child(self.render_sidebar(cx))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_grow()
                    .h_full()
                    .child(screen)
                    .child(self.render_status_bar()),
            )
            .child(self.render_toast())
    }
}

fn source_color(source: &str) -> Rgba {
    match source {
        "macA" | "this-mac" => ACCENT,
        "macB-recovered" => DANGER,
        "icloud-now" => OK,
        "tm-macA" => PALETTE[2],
        _ => FG_MUTED,
    }
}

fn tier_color(tier: &str) -> Rgba {
    match tier {
        "hot" => OK,
        "warm" => ACCENT,
        "cold" | "archive" => WARN,
        _ => FG_MUTED,
    }
}

fn nav_id(screen: Screen) -> &'static str {
    match screen {
        Screen::Overview => "nav-overview",
        Screen::Timeline => "nav-timeline",
        Screen::Explorer => "nav-explorer",
        Screen::Restore => "nav-restore",
        Screen::Review => "nav-review",
        Screen::Costs => "nav-costs",
        Screen::Settings => "nav-settings",
    }
}
