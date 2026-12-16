//! The application shell: sidebar navigation and all screens from
//! docs/design/app-ux.md, fed by a `VaultClient` (`MockClient` today).

use std::collections::{BTreeMap, BTreeSet};

use gpui::{
    div, prelude::*, px, ClickEvent, Context, CursorStyle, Div, FocusHandle, FontWeight,
    IntoElement, KeyDownEvent, Rgba, SharedString, Window,
};

use crate::geometry::{fmt_bytes, reduction_ratio, timeline_layout};
use crate::model::{
    expand_home, rpo_literal, Decisions, Health, NodeKind, Outcome, Policy, Provenance,
    RestoreListing, ReviewCluster, ReviewSummary, Screen, Settings, SnapshotInfo, TreeNode,
    Variant, VaultClient, VaultStatus,
};
use crate::plan::{
    default_restore_root, edit_path_input, restore_selection, PathInputEdit, RestoreSelection,
};
use crate::theme::{
    dim, ACCENT, BG, BORDER, CARD, DANGER, EXACT, FG, FG_MUTED, MUTED, OK, PALETTE, SIMILAR, WARN,
};
use crate::widgets::{dot, paint, partition_segments, SUN_SIZE};

const RPO_CHOICES: [(&str, u64); 4] = [
    ("5 m", 300),
    ("15 m", 900),
    ("1 h", 3_600),
    ("Daily", 86_400),
];

pub struct LimniumApp {
    client: Box<dyn VaultClient>,
    screen: Screen,
    tl_file_mode: bool,
    tl_path: Option<String>,
    tl_selected: Option<usize>,
    explorer_physical: bool,
    explorer_path: Vec<usize>,
    restore_snapshot: Option<u64>,
    restore_selected: BTreeSet<usize>,
    restore_sheet: bool,
    restore_result: Option<String>,
    source_input: String,
    source_focus: FocusHandle,
    decisions: Decisions,
    toast: Option<SharedString>,
}

#[derive(Clone, Copy)]
enum ModePane {
    Timeline,
    Explorer,
}

impl LimniumApp {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let (client, _offline) = crate::client::pick();
        Self {
            client,
            screen: Screen::Overview,
            tl_file_mode: false,
            tl_path: None,
            tl_selected: None,
            explorer_physical: false,
            explorer_path: Vec::new(),
            restore_snapshot: None,
            restore_selected: BTreeSet::new(),
            restore_sheet: false,
            restore_result: None,
            source_input: String::new(),
            source_focus: cx.focus_handle(),
            decisions: BTreeMap::new(),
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
        if !status.online() {
            return (
                "Offline",
                WARN,
                "Offline · limniumd unreachable".to_string(),
            );
        }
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

    /// Card shell: title chip + column body.
    fn panel(title: &str) -> Div {
        div()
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
            )
    }

    fn card(title: &str, lines: Vec<String>) -> Div {
        let mut col = Self::panel(title);
        for line in lines {
            col = col.child(div().text_size(px(13.)).text_color(FG).child(line));
        }
        col
    }

    fn mode_button(
        cx: &mut Context<Self>,
        id: &'static str,
        label: &str,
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

    /// Overview action row: Back Up Now through daemon IPC, plus Stop
    /// while a snapshot is in flight (#57).
    fn overview_actions(cx: &mut Context<Self>, backup_in_progress: bool) -> Div {
        let mut actions = div().flex().gap_3().child(Self::button(
            cx,
            "backup-now",
            "Back Up Now",
            ACCENT,
            BG,
            |this, _, _, cx| {
                let outcome = this.client.trigger_backup();
                this.toast = Some(
                    outcome_message(
                        outcome,
                        "Sample data — connect limniumd to request a backup",
                    )
                    .into(),
                );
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

    /// The path whose revision timeline is shown: the file picked from
    /// the restore browser, else the first file of the latest snapshot.
    fn timeline_file_path(&self) -> Option<String> {
        if let Some(path) = &self.tl_path {
            return Some(path.clone());
        }
        let latest = self.client.snapshots().iter().map(|s| s.seq).max()?;
        self.client
            .restore_listing(latest)
            .rows
            .into_iter()
            .find(|row| row.kind == NodeKind::File)
            .map(|row| row.name)
    }

    fn render_timeline(&mut self, cx: &mut Context<Self>) -> Div {
        let file_path = self.timeline_file_path();
        let chart = if self.tl_file_mode {
            self.timeline_chart_versions(file_path.as_deref())
        } else {
            self.timeline_chart_snapshots()
        };
        let file_label = match &file_path {
            Some(path) => format!("This file: {}", path.rsplit('/').next().unwrap_or(path)),
            None => "This file".to_string(),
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
                    &file_label,
                    self.tl_file_mode,
                    ModePane::Timeline,
                    true,
                )),
        );
        root = root.child(chart);
        root = root.child(self.timeline_details(file_path.as_deref(), cx));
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

    fn timeline_chart_versions(&mut self, path: Option<&str>) -> Div {
        let versions = path.map_or_else(Vec::new, |path| self.client.file_versions(path));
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

    fn timeline_details(&mut self, file_path: Option<&str>, cx: &mut Context<Self>) -> Div {
        if self.tl_file_mode {
            let versions = file_path.map_or_else(Vec::new, |path| self.client.file_versions(path));
            let selected = self.tl_selected.and_then(|i| versions.get(i).cloned());
            let lines = match (file_path, selected) {
                (None, _) => vec!["no snapshots yet — back up a source first".to_string()],
                (Some(_), Some(v)) => vec![
                    format!("size {} · Δ {} B", fmt_bytes(v.size), v.delta_bytes),
                    "carried forward where Δ = 0".to_string(),
                ],
                (Some(_), None) => {
                    vec!["select a version dot — dots show when the file changed".to_string()]
                }
            };
            let title = format!("{} — every version", file_path.unwrap_or("file"));
            return Self::card(&title, lines);
        }
        let snapshots = self.client.snapshots();
        let selected = self.tl_selected.and_then(|i| snapshots.get(i).cloned());
        let selected_seq = selected.as_ref().map(|s| s.seq);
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
                        move |this, _, _, cx| {
                            this.restore_snapshot = selected_seq;
                            this.restore_selected.clear();
                            this.restore_sheet = false;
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
        let snap_id = self
            .restore_snapshot
            .unwrap_or_else(|| snapshots.iter().map(|s| s.seq).max().unwrap_or(0));
        let listing = self.client.restore_listing(snap_id);
        let plan = restore_selection(&listing, &self.restore_selected);
        let dest_root = default_restore_root(snap_id);

        let mut root = div().flex().flex_col().gap_4();
        root = root.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(Self::restore_picker(&snapshots, snap_id, cx))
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
                    "{} target(s) selected · {}{}",
                    plan.targets.len(),
                    fmt_bytes(plan.bytes),
                    if plan.cold_bytes > 0 {
                        format!(" ({} cold)", fmt_bytes(plan.cold_bytes))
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
        if let Some(result) = &self.restore_result {
            let lines = result
                .lines()
                .map(std::string::ToString::to_string)
                .collect();
            root = root.child(Self::card("Last restore", lines));
        }
        if self.restore_sheet {
            let costs = self.client.costs();
            root = root.child(Self::render_cost_sheet(
                &plan,
                &dest_root,
                costs.cold_restore_per_tb_usd,
                &costs.cold_restore_time,
                snap_id,
                cx,
            ));
        }
        root
    }

    fn restore_picker(snapshots: &[SnapshotInfo], current: u64, cx: &mut Context<Self>) -> Div {
        let mut picker = div().flex().items_center().gap_2();
        if snapshots.is_empty() {
            return picker.child(
                div()
                    .text_size(px(12.))
                    .text_color(FG_MUTED)
                    .child("no snapshots yet"),
            );
        }
        for snap in snapshots.iter().rev().take(4) {
            let seq = snap.seq;
            let selected = current == seq;
            picker = picker.child(
                div()
                    .id(SharedString::from(format!("snap-{seq}")))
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
                        this.restore_snapshot = Some(seq);
                        this.restore_selected.clear();
                        this.restore_sheet = false;
                        cx.notify();
                    }))
                    .child(format!("snapshot #{seq}")),
            );
        }
        picker
    }

    fn restore_rows(&mut self, listing: &RestoreListing, cx: &mut Context<Self>) -> Div {
        let mut rows = div().flex().flex_col().gap_1();
        if listing.rows.is_empty() {
            rows = rows.child(
                div()
                    .px_3()
                    .py_4()
                    .text_size(px(12.))
                    .text_color(FG_MUTED)
                    .child("no rows — the snapshot is empty or the daemon is offline"),
            );
        }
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
                    .child(Self::restore_row_meta(row, i, size_text, cx)),
            );
        }
        rows
    }

    /// Row metadata: version count, last change, size, and (for files)
    /// the jump to the timeline's per-file revision view.
    fn restore_row_meta(
        row: &crate::model::RestoreRow,
        index: usize,
        size_text: Div,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut meta = div()
            .flex()
            .items_center()
            .gap_3()
            .text_color(FG_MUTED)
            .child(div().child(format!("v{}", row.versions)))
            .child(div().child(row.last_change.clone()))
            .child(size_text);
        if row.kind == NodeKind::File {
            let path = row.name.clone();
            meta = meta.child(
                div()
                    .id(SharedString::from(format!("rs-versions-{index}")))
                    .cursor_pointer()
                    .rounded_md()
                    .px_2()
                    .py_1()
                    .text_size(px(11.))
                    .text_color(ACCENT)
                    .hover(|s| s.bg(MUTED))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.tl_path = Some(path.clone());
                        this.tl_file_mode = true;
                        this.tl_selected = None;
                        this.screen = Screen::Timeline;
                        cx.notify();
                    }))
                    .child("versions →"),
            );
        }
        meta
    }

    fn render_cost_sheet(
        plan: &RestoreSelection,
        dest_root: &std::path::Path,
        cold_restore_per_tb_usd: f64,
        cold_restore_time: &str,
        seq: u64,
        cx: &mut Context<Self>,
    ) -> Div {
        let cold_bytes = plan.cold_bytes;
        let hot_bytes = plan.bytes.saturating_sub(cold_bytes);
        let cold_line = cold_preview_line(cold_bytes, cold_restore_per_tb_usd, cold_restore_time);
        let targets = plan.targets.clone();
        let dest = dest_root.to_path_buf();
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
                    .child(
                        div()
                            .text_size(px(13.))
                            .text_color(FG)
                            .child(format!("{} hot — free, instant", fmt_bytes(hot_bytes))),
                    )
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
                            .text_size(px(12.))
                            .text_color(FG)
                            .child(format!("destination: {}", dest.display())),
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
                                move |this, _, _, cx| {
                                    this.restore_sheet = false;
                                    let result = this.execute_restore(seq, &targets, &dest);
                                    this.toast = Some(result.clone().into());
                                    this.restore_result = Some(result);
                                    cx.notify();
                                },
                            )),
                    ),
            )
    }

    /// Run the selected restore targets through the client, one IPC
    /// `Restore` per target (each lands under `root/<snapshot path>`).
    fn execute_restore(
        &mut self,
        seq: u64,
        targets: &[crate::plan::RestoreTarget],
        dest_root: &std::path::Path,
    ) -> String {
        if targets.is_empty() {
            return "Nothing selected to restore".to_string();
        }
        let mut messages = Vec::new();
        for target in targets {
            let to = target.destination(dest_root);
            match self.client.restore(seq, Some(&target.path), &to, false) {
                Some(message) => messages.push(message),
                None => {
                    return "Restore unavailable offline — sample data only; connect limniumd"
                        .to_string()
                }
            }
        }
        messages.join(" · ")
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

    fn hint(text: String) -> Div {
        div().text_size(px(11.)).text_color(FG_MUTED).child(text)
    }

    fn render_settings(&mut self, cx: &mut Context<Self>) -> Div {
        let settings = self.client.settings();
        let offline = self.client.offline();
        let mut root = div().flex().flex_col().gap_4();
        if offline {
            root = root.child(
                div()
                    .rounded_md()
                    .px_4()
                    .py_2()
                    .bg(dim(WARN, 0.14))
                    .text_size(px(12.))
                    .text_color(WARN)
                    .child("Sample data — daemon offline; changes need a running limniumd"),
            );
        }
        root.child(Self::settings_vault_card(&settings))
            .child(Self::settings_schedule_card(&settings, cx))
            .child(self.settings_sources_card(&settings, cx))
            .child(Self::settings_retention_card(&settings))
            .child(Self::settings_providers_card(&settings))
            .child(Self::settings_daemon_card(&settings, offline))
    }

    fn settings_vault_card(settings: &Settings) -> Div {
        let vault_path = if settings.vault_path.is_empty() {
            "unknown"
        } else {
            &settings.vault_path
        };
        Self::card(
            "Vault",
            vec![
                format!("vault path: {vault_path}"),
                format!(
                    "encryption profile: {} · locator: {}",
                    settings.encryption_profile, settings.locator_class
                ),
                "CLI: limnium status".to_string(),
            ],
        )
    }

    fn settings_schedule_card(settings: &Settings, cx: &mut Context<Self>) -> Div {
        let current_rpo = settings.schedule.rpo_secs;
        let rpo_text = if current_rpo == 0 {
            "unknown".to_string()
        } else {
            rpo_literal(current_rpo)
        };
        let mut card = Self::panel("Schedule (RPO)").child(
            div().text_size(px(13.)).text_color(FG).child(format!(
                "RPO {rpo_text} ({current_rpo} s) · power policy {}",
                settings.schedule.power_policy
            )),
        );
        let mut choices_row = div().flex().items_center().gap_2();
        for (label, secs) in RPO_CHOICES {
            let selected = current_rpo == secs;
            choices_row = choices_row.child(
                div()
                    .id(SharedString::from(format!("rpo-{secs}")))
                    .cursor_pointer()
                    .rounded_md()
                    .px_3()
                    .py_1_5()
                    .text_size(px(12.))
                    .bg(if selected { MUTED } else { BG })
                    .border_1()
                    .border_color(if selected { ACCENT } else { BORDER })
                    .text_color(if selected { FG } else { FG_MUTED })
                    .hover(|s| s.bg(MUTED))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let outcome = this.client.set_rpo(secs);
                        this.toast = Some(
                            outcome_message(
                                outcome,
                                "Sample data — connect limniumd to change the schedule",
                            )
                            .into(),
                        );
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        card = card.child(choices_row);
        if !RPO_CHOICES.iter().any(|(_, secs)| *secs == current_rpo) && current_rpo > 0 {
            card = card.child(Self::chip(&format!("custom {rpo_text}"), WARN));
        }
        card.child(Self::hint(format!(
            "CLI: limnium --daemon schedule --rpo {}",
            if current_rpo == 0 {
                "5m"
            } else {
                rpo_text.as_str()
            }
        )))
    }

    fn settings_sources_card(&mut self, settings: &Settings, cx: &mut Context<Self>) -> Div {
        let mut card = Self::panel("Sources");
        if settings.schedule.sources.is_empty() {
            card = card.child(div().text_size(px(13.)).text_color(FG_MUTED).child(
                "no sources configured — add one below or run `limnium schedule --source <dir>`",
            ));
        }
        for source in &settings.schedule.sources {
            let path = source.path.clone();
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_size(px(13.))
                    .child(
                        div()
                            .text_color(FG)
                            .child(format!("{}  (tag {})", source.path, source.tag)),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("remove-src-{path}")))
                            .cursor_pointer()
                            .rounded_md()
                            .px_2()
                            .py_1()
                            .text_size(px(11.))
                            .text_color(FG_MUTED)
                            .hover(|s| s.bg(MUTED))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let outcome = this.client.remove_source(&path);
                                this.toast = Some(
                                    outcome_message(
                                        outcome,
                                        "Sample data — connect limniumd to change sources",
                                    )
                                    .into(),
                                );
                                cx.notify();
                            }))
                            .child("Remove"),
                    ),
            );
        }
        let focus = self.source_focus.clone();
        let focus_click = focus.clone();
        let field_text = if self.source_input.is_empty() {
            "path to a directory — e.g. ~/Documents".to_string()
        } else {
            self.source_input.clone()
        };
        let field = div()
            .id("source-input")
            .track_focus(&focus)
            .cursor(CursorStyle::IBeam)
            .flex_grow()
            .rounded_md()
            .px_3()
            .py_2()
            .text_size(px(12.))
            .bg(BG)
            .border_1()
            .border_color(BORDER)
            .text_color(if self.source_input.is_empty() {
                FG_MUTED
            } else {
                FG
            })
            .on_click(cx.listener(move |_this, _, window, cx| {
                window.focus(&focus_click);
                cx.notify();
            }))
            .on_key_down(cx.listener(Self::on_source_key))
            .child(field_text);
        let add_row = div().flex().gap_2().mt_2().child(field).child(Self::button(
            cx,
            "source-add",
            "Add",
            ACCENT,
            BG,
            |this, _, _, cx| {
                this.submit_source();
                cx.notify();
            },
        ));
        card.child(add_row).child(Self::hint(
            "CLI: limnium --daemon schedule --source <dir> · --remove-source <dir>".to_string(),
        ))
    }

    fn settings_retention_card(settings: &Settings) -> Div {
        let retention = settings
            .schedule
            .retention
            .as_deref()
            .unwrap_or("none configured");
        Self::panel("Retention")
            .child(
                div()
                    .text_size(px(13.))
                    .text_color(FG)
                    .child(retention.to_string()),
            )
            .child(Self::hint(
                "CLI: limnium retention · limnium prune --dry-run".to_string(),
            ))
    }

    fn settings_providers_card(settings: &Settings) -> Div {
        let mut card = Self::panel("Providers & costs");
        if settings.providers.is_empty() {
            card = card.child(
                div()
                    .text_size(px(13.))
                    .text_color(FG_MUTED)
                    .child("no provider costs recorded yet"),
            );
        }
        for row in &settings.providers {
            card = card.child(
                div()
                    .flex()
                    .justify_between()
                    .text_size(px(13.))
                    .child(
                        div().flex().items_center().gap_2().child(
                            div()
                                .text_color(FG)
                                .child(format!("{} · {}", row.provider, row.tier)),
                        ),
                    )
                    .child(div().text_color(FG_MUTED).child(format!(
                        "{} · ${:.2}/mo",
                        fmt_bytes(row.bytes),
                        row.month_cost_usd
                    ))),
            );
        }
        card.child(div().text_size(px(13.)).text_color(FG).child(format!(
            "projected ${:.2}/mo · cold restore ${:.2}/TB",
            settings.projected_month_usd, settings.cold_restore_per_tb_usd
        )))
        .child(Self::hint("CLI: limnium costs".to_string()))
    }

    fn settings_daemon_card(settings: &Settings, offline: bool) -> Div {
        let connection = if offline {
            "sample data — daemon offline"
        } else {
            "connected · live via limniumd IPC"
        };
        Self::card(
            "Daemon",
            vec![
                connection.to_string(),
                format!(
                    "encryption {} · locator {} · signing key {}",
                    settings.encryption_profile,
                    settings.locator_class,
                    settings.schedule.signing_key.as_deref().unwrap_or("none")
                ),
                "CLI: limnium daemon status".to_string(),
            ],
        )
    }

    /// Settings → Add source: send the typed path to the daemon.
    fn submit_source(&mut self) {
        let raw = self.source_input.trim().to_string();
        if raw.is_empty() {
            self.toast = Some("Enter a source directory path first".into());
            return;
        }
        let path = expand_home(&raw, crate::model::home_dir().as_deref());
        let outcome = self.client.add_source(&path);
        let ok = outcome.as_ref().is_some_and(|outcome| outcome.ok);
        self.toast = Some(
            outcome_message(outcome, "Sample data — connect limniumd to change sources").into(),
        );
        if ok {
            self.source_input.clear();
        }
    }

    fn on_source_key(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        match edit_path_input(
            &self.source_input,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                self.source_input = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_source();
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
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

/// Cold-tier restore preview sentence: stored cold bytes × the
/// vault's configured $/TB, plus the configured retrieval delay.
fn cold_preview_line(cold_bytes: u64, per_tb_usd: f64, cold_time: &str) -> String {
    let cost_usd = cold_bytes as f64 / 1e12 * per_tb_usd;
    if cold_time.is_empty() {
        format!(
            "{} on the cold tier — ~${cost_usd:.2} to restore",
            fmt_bytes(cold_bytes)
        )
    } else {
        format!(
            "{} on the cold tier — ~${cost_usd:.2} to restore, {cold_time}",
            fmt_bytes(cold_bytes)
        )
    }
}

fn outcome_message(outcome: Option<Outcome>, offline: &str) -> String {
    outcome.map_or_else(|| offline.to_string(), |outcome| outcome.message)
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
