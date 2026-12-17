//! The application shell: sidebar navigation and all screens from
//! docs/design/app-ux.md, fed by a `VaultClient` (`MockClient` today).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use gpui::{
    div, point, prelude::*, px, ClickEvent, Context, CursorStyle, Div, FocusHandle, FontWeight,
    IntoElement, KeyDownEvent, PathBuilder, PathPromptOptions, Rgba, SharedString, Window,
};

use crate::geometry::{fmt_bytes, fmt_count, reduction_ratio, timeline_layout};
use crate::model::{
    expand_home, rpo_literal, Decisions, Health, NodeKind, Outcome, Policy, Provenance,
    RestoreListing, ReviewCluster, ReviewSummary, Screen, Settings, SnapshotInfo, TreeNode,
    Variant, VaultClient, VaultStatus,
};
use crate::plan::{
    edit_path_input, normalize_restore_destination, resolve_restore_root, restore_selection,
    PathInputEdit, RestoreConflict, RestoreSelection,
};
use crate::shortcuts::{shortcut_for, KeyChord, Shortcut};
use crate::theme::{
    accent_gradient, backdrop, card_bg, dim, hero_bg, ACCENT, BG, BORDER, BORDER_HI, CARD, DANGER,
    FG, FG_FAINT, FG_MUTED, FG_SOFT, MIN_HIT, MUTED, MUTED_HI, OK, PALETTE, SIDEBAR, SIMILAR, WARN,
};
use crate::widgets::{
    dot, glyph, logo, paint, partition_segments, progress_bar, ring, Glyph, SUN_SIZE,
};

const RPO_CHOICES: [(&str, u64); 4] = [
    ("5 m", 300),
    ("15 m", 900),
    ("1 h", 3_600),
    ("Daily", 86_400),
];

const PICK_SOURCE_PROMPT: &str = "Choose Folder";
const PICK_RESTORE_PROMPT: &str = "Choose Destination";

/// Keyboard hint shown in the status bar (macOS shows ⌘, elsewhere Ctrl).
const KEYBOARD_HINT: &str = if cfg!(target_os = "macos") {
    "⌘1…7 screens · Tab focus · Esc close"
} else {
    "Ctrl+1…7 screens · Tab focus · Esc close"
};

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
    /// User-chosen restore destination (`None` = deterministic default
    /// `<home>/Limnium Restore/snapshot-<seq>`).
    restore_dest: Option<PathBuf>,
    restore_dest_input: String,
    restore_dest_focus: FocusHandle,
    /// Conflict handling forwarded as `VaultClient::restore(.., overwrite)`.
    restore_conflict: RestoreConflict,
    source_input: String,
    source_focus: FocusHandle,
    /// Shell-level focus fallback so app shortcuts keep working even
    /// when the previously focused control disappears on navigation.
    root_focus: FocusHandle,
    nav_focus: [FocusHandle; 7],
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
        let screen = std::env::var("LIMNIUM_START_SCREEN")
            .ok()
            .and_then(|key| Screen::from_key(&key))
            .unwrap_or(Screen::Overview);
        let root_focus = cx.focus_handle();
        let nav_focus = std::array::from_fn(|_| cx.focus_handle().tab_stop(true));
        let source_focus = cx.focus_handle().tab_stop(true);
        let restore_dest_focus = cx.focus_handle().tab_stop(true);
        Self {
            client,
            screen,
            tl_file_mode: false,
            tl_path: None,
            tl_selected: None,
            explorer_physical: false,
            explorer_path: Vec::new(),
            restore_snapshot: None,
            restore_selected: BTreeSet::new(),
            restore_sheet: false,
            restore_result: None,
            restore_dest: None,
            restore_dest_input: String::new(),
            restore_dest_focus,
            restore_conflict: RestoreConflict::default(),
            source_input: String::new(),
            source_focus,
            root_focus,
            nav_focus,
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
        _fg: Rgba,
        on_click: impl Fn(&mut Self, &ClickEvent, &mut Window, &mut Context<Self>) + 'static,
    ) -> impl IntoElement {
        let primary = bg == ACCENT;
        let base = div()
            .id(id)
            .focusable()
            .tab_index(0)
            .cursor_pointer()
            .rounded_lg()
            .px_4()
            .py(px(8.))
            .min_h(px(MIN_HIT))
            .flex()
            .items_center()
            .justify_center()
            .gap_2()
            .text_size(px(13.))
            .font_weight(FontWeight::SEMIBOLD)
            .on_click(cx.listener(move |this, ev, win, cx| on_click(this, ev, win, cx)))
            .child(label.to_string());
        if primary {
            base.bg(accent_gradient())
                .text_color(BG)
                .border_1()
                .border_color(dim(FG, 0.18))
                .shadow_md()
                .hover(|s| s.opacity(0.92))
                .focus(|s| s.border_color(FG))
        } else if bg == DANGER {
            base.bg(dim(DANGER, 0.14))
                .text_color(DANGER)
                .border_1()
                .border_color(dim(DANGER, 0.42))
                .hover(|s| s.bg(dim(DANGER, 0.22)))
                .focus(|s| s.border_color(ACCENT))
        } else {
            base.bg(MUTED)
                .text_color(FG_SOFT)
                .border_1()
                .border_color(BORDER_HI)
                .hover(|s| s.bg(MUTED_HI).text_color(FG))
                .focus(|s| s.border_color(ACCENT).text_color(FG))
        }
    }

    fn chip(label: &str, color: Rgba) -> Div {
        div()
            .rounded_full()
            .px_2()
            .py(px(1.5))
            .bg(dim(color, 0.14))
            .border_1()
            .border_color(dim(color, 0.32))
            .text_color(color)
            .text_size(px(10.5))
            .font_weight(FontWeight::SEMIBOLD)
            .child(label.to_string())
    }

    fn section_label(text: &str) -> Div {
        div()
            .flex()
            .items_center()
            .gap_2()
            .child(div().w(px(3.)).h(px(12.)).rounded_full().bg(ACCENT))
            .child(
                div()
                    .text_size(px(11.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(FG_MUTED)
                    .child(text.to_string()),
            )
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

    /// Card shell: accent-ticked title + column body.
    fn panel(title: &str) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .flex_grow()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(Self::section_label(title))
    }

    fn card(title: &str, lines: Vec<String>) -> Div {
        let mut col = Self::panel(title);
        for line in lines {
            if line.is_empty() {
                continue;
            }
            col = col.child(div().text_size(px(13.)).text_color(FG_SOFT).child(line));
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
            .focusable()
            .tab_index(0)
            .cursor_pointer()
            .rounded_full()
            .px_3()
            .py(px(6.))
            .min_h(px(MIN_HIT))
            .flex()
            .items_center()
            .text_size(px(12.))
            .font_weight(FontWeight::MEDIUM)
            .bg(if selected { dim(ACCENT, 0.16) } else { CARD })
            .border_1()
            .border_color(if selected { dim(ACCENT, 0.55) } else { BORDER })
            .text_color(if selected { FG } else { FG_MUTED })
            .hover(|s| s.bg(if selected { dim(ACCENT, 0.2) } else { MUTED }))
            .focus(|s| s.border_color(ACCENT).text_color(FG).bg(dim(ACCENT, 0.2)))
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

    /// Switch screens from a click or keyboard shortcut. Sidebar rows stay
    /// mounted, so focus on them is kept; any other focused control (source
    /// path input, screen button) may disappear with the old screen, so
    /// focus falls back to the shell root and shortcuts keep working.
    fn navigate(&mut self, screen: Screen, window: &mut Window) {
        if self.screen != screen {
            self.screen = screen;
            self.restore_sheet = false;
            let nav_has_focus = self
                .nav_focus
                .iter()
                .any(|handle| handle.is_focused(window));
            if !nav_has_focus {
                window.focus(&self.root_focus);
            }
        }
    }

    /// Close the topmost dismissible layer: the restore sheet first, then
    /// a toast. Returns `true` when something was dismissed.
    fn dismiss_top_layer(&mut self) -> bool {
        if self.restore_sheet {
            self.restore_sheet = false;
            return true;
        }
        self.toast.take().is_some()
    }

    /// App-level key handling: `⌘1…7` (Ctrl fallback) screen navigation,
    /// `Esc` dismisses the sheet then the toast, `Tab`/`Shift+Tab` move
    /// through the focus stops. Path inputs keep their own editing handler
    /// (unmodified keys bubble here untouched and are ignored).
    fn on_app_key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let m = &event.keystroke.modifiers;
        let chord = KeyChord {
            platform: m.platform,
            control: m.control,
            alt: m.alt,
            shift: m.shift,
            function: m.function,
        };
        match shortcut_for(&event.keystroke.key, chord) {
            Some(Shortcut::Screen(screen)) => {
                self.navigate(screen, window);
                cx.notify();
                cx.stop_propagation();
            }
            Some(Shortcut::Dismiss) => {
                if self.dismiss_top_layer() {
                    cx.notify();
                }
                cx.stop_propagation();
            }
            Some(Shortcut::FocusNext) => {
                window.focus_next();
                cx.stop_propagation();
            }
            Some(Shortcut::FocusPrev) => {
                window.focus_prev();
                cx.stop_propagation();
            }
            None => {}
        }
    }

    // ----- navigation --------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn render_sidebar(&mut self, cx: &mut Context<Self>) -> Div {
        let status = self.client.status();
        let (state_label, dot_color, _) = Self::status_sentence(&status);
        let undecided = {
            let clusters = self.client.review_clusters();
            clusters
                .iter()
                .filter(|cluster| !self.decisions.contains_key(&cluster.id))
                .count()
        };

        let mut nav = div().flex().flex_col().gap_1();
        for i in 0..Screen::ALL.len() {
            let screen = Screen::ALL[i];
            let selected = self.screen == screen;
            let focus = self.nav_focus[i].clone();
            let mut row = div()
                .id(nav_id(screen))
                .track_focus(&focus)
                .relative()
                .cursor_pointer()
                .rounded_lg()
                .border_1()
                .border_color(dim(ACCENT, 0.0))
                .px_3()
                .py(px(8.))
                .min_h(px(MIN_HIT))
                .flex()
                .items_center()
                .gap_3()
                .text_size(px(13.))
                .font_weight(if selected {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                })
                .text_color(if selected { FG } else { FG_MUTED })
                .bg(if selected { dim(ACCENT, 0.13) } else { SIDEBAR })
                .hover(|s| s.bg(if selected { dim(ACCENT, 0.18) } else { MUTED }))
                .focus(|s| s.border_color(ACCENT).text_color(FG))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.navigate(screen, window);
                    cx.notify();
                }))
                .child(glyph(
                    nav_glyph(screen),
                    if selected { ACCENT } else { FG_FAINT },
                    16.,
                ))
                .child(div().flex_grow().child(screen.label().to_string()));
            if screen == Screen::Review && undecided > 0 {
                row = row.child(Self::chip(&undecided.to_string(), SIMILAR));
            }
            nav = nav.child(row);
        }

        div()
            .flex()
            .flex_col()
            .justify_between()
            .w(px(232.))
            .h_full()
            .bg(SIDEBAR)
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
                            .flex()
                            .items_center()
                            .gap_3()
                            .px_2()
                            .child(logo(32.))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .text_size(px(17.))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(FG)
                                            .child("Limnium"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.))
                                            .text_color(FG_FAINT)
                                            .child("calm, deep backup"),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .px_3()
                                    .pt_2()
                                    .text_size(px(10.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(FG_FAINT)
                                    .child("WORKSPACE"),
                            )
                            .child(nav),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .px_2()
                    .child(
                        div()
                            .rounded_lg()
                            .p_3()
                            .bg(card_bg())
                            .border_1()
                            .border_color(BORDER)
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(glyph(Glyph::Shield, ACCENT, 14.))
                                    .child(
                                        div()
                                            .flex_grow()
                                            .text_size(px(12.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(FG)
                                            .child(status.name.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(dot(dot_color, 7.))
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(FG_MUTED)
                                            .child(state_label.to_string()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.))
                                            .text_color(FG_FAINT)
                                            .child("· local vault"),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .px_1()
                            .text_size(px(10.))
                            .text_color(FG_FAINT)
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
            .px_6()
            .py(px(8.))
            .bg(SIDEBAR)
            .border_t_1()
            .border_color(BORDER)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(dot_color, 7.))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(FG_MUTED)
                            .child(sentence),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(FG_FAINT)
                            .child(KEYBOARD_HINT),
                    )
                    .child(dot(if self.client.offline() { WARN } else { OK }, 6.))
                    .child(div().text_size(px(11.)).text_color(FG_FAINT).child(
                        if self.client.offline() {
                            "Sample data — daemon offline".to_string()
                        } else {
                            "Live — via limniumd IPC".to_string()
                        },
                    )),
            )
    }

    fn render_toast(&self) -> Div {
        match &self.toast {
            Some(msg) => div()
                .absolute()
                .bottom(px(54.))
                .right(px(24.))
                .rounded_xl()
                .px_4()
                .py_3()
                .flex()
                .items_center()
                .gap_2()
                .bg(card_bg())
                .border_1()
                .border_color(dim(ACCENT, 0.5))
                .text_size(px(12.))
                .text_color(FG)
                .shadow_lg()
                .child(dot(ACCENT, 6.))
                .child(msg.clone()),
            None => div(),
        }
    }

    // ----- overview ----------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn render_overview(&mut self, cx: &mut Context<Self>) -> Div {
        let status = self.client.status();
        let (state_label, dot_color, sentence) = Self::status_sentence(&status);
        let ratio = reduction_ratio(status.logical_bytes, status.stored_bytes);
        let snapshots = self.client.snapshots().len();
        let coverage = status.scrub_coverage.clamp(0.0, 1.0);

        let hero =
            div()
                .relative()
                .flex()
                .flex_col()
                .gap_3()
                .w_full()
                .rounded_xl()
                .p(px(26.))
                .bg(hero_bg())
                .border_1()
                .border_color(dim(ACCENT, 0.22))
                .shadow_md()
                .overflow_hidden()
                .child(lake_ripples())
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(glyph(Glyph::Shield, ACCENT, 15.))
                        .child(
                            div()
                                .text_size(px(11.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(ACCENT)
                                .child("VAULT PROTECTION"),
                        )
                        .child(dot(dot_color, 7.))
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(FG_SOFT)
                                .child(state_label.to_string()),
                        )
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(FG_FAINT)
                                .child(format!("· {}", status.name)),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_end()
                        .justify_between()
                        .gap_6()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(29.))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(FG)
                                        .child(format!(
                                            "{} logical → {} stored",
                                            fmt_bytes(status.logical_bytes),
                                            fmt_bytes(status.stored_bytes)
                                        )),
                                )
                                .child(div().text_size(px(12.5)).text_color(FG_MUTED).child(
                                    format!(
                                        "{} snapshot{} · deduplicated, compressed, verified",
                                        snapshots,
                                        if snapshots == 1 { "" } else { "s" }
                                    ),
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .items_end()
                                .gap_1()
                                .child(
                                    div()
                                        .text_size(px(42.))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(ACCENT)
                                        .child(format!("{ratio:.1}×")),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(FG_MUTED)
                                        .child("space saved"),
                                ),
                        ),
                );

        let rpo_value = if status.backup_in_progress {
            "Backing up now".to_string()
        } else if status.rpo_secs == 0 {
            "Manual".to_string()
        } else {
            format!("every {}", rpo_literal(status.rpo_secs))
        };
        let rpo_card = Self::stat_card(
            "RPO SCHEDULE",
            Glyph::Clock,
            dot_color,
            rpo_value,
            sentence.clone(),
        );

        let mut health_card = Self::stat_card(
            "VAULT HEALTH",
            Glyph::Shield,
            OK,
            format!("{:.0}% verified", coverage * 100.0),
            format!("last audit {} h ago", status.audit_hours_ago),
        );
        health_card = health_card
            .child(progress_bar(220., coverage as f32, OK))
            .child(div().flex().items_center().gap_2().child(Self::chip(
                if status.redundancy_ok {
                    "3-2-1 redundancy ✓"
                } else {
                    "redundancy incomplete"
                },
                if status.redundancy_ok { OK } else { WARN },
            )));

        let storage_card = Self::stat_card(
            "SNAPSHOTS",
            Glyph::Folder,
            ACCENT,
            format!("{snapshots}"),
            format!(
                "{} on disk · {} logical",
                fmt_bytes(status.stored_bytes),
                fmt_bytes(status.logical_bytes)
            ),
        );

        let mut root = div().flex().flex_col().gap_4().child(hero).child(
            div()
                .flex()
                .gap_4()
                .child(rpo_card)
                .child(health_card)
                .child(storage_card),
        );

        if status.backup_in_progress {
            root = root.child(Self::backup_progress_panel(&status, cx));
        }

        root.child(Self::overview_actions(cx, status.backup_in_progress))
    }

    fn stat_card(title: &str, icon_kind: Glyph, tone: Rgba, value: String, sub: String) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .flex_grow()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .size(px(28.))
                            .rounded_lg()
                            .bg(dim(tone, 0.16))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(glyph(icon_kind, tone, 15.)),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG_MUTED)
                            .child(title.to_string()),
                    ),
            )
            .child(
                div()
                    .text_size(px(22.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(FG)
                    .child(value),
            )
            .child(div().text_size(px(12.)).text_color(FG_MUTED).child(sub))
    }

    fn backup_progress_panel(status: &VaultStatus, cx: &mut Context<Self>) -> Div {
        let progress = status.backup_progress;
        let fraction = progress.as_ref().map_or(0.0, |p| {
            if p.bytes_total > 0 {
                p.bytes_done as f32 / p.bytes_total as f32
            } else if p.files_total > 0 {
                p.files_done as f32 / p.files_total as f32
            } else {
                0.0
            }
        });
        let detail = progress.as_ref().map_or_else(
            || status.backup_sentence(),
            |p| {
                format!(
                    "{} / {} files · {} / {}",
                    p.files_done,
                    p.files_total,
                    fmt_bytes(p.bytes_done),
                    fmt_bytes(p.bytes_total)
                )
            },
        );
        div()
            .flex()
            .flex_col()
            .gap_3()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(dim(ACCENT, 0.4))
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(dot(ACCENT, 8.))
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(FG)
                                    .child("Snapshot in flight"),
                            ),
                    )
                    .child(Self::button(
                        cx,
                        "backup-stop",
                        "Stop",
                        DANGER,
                        BG,
                        |this, _, _, cx| {
                            this.toast = Some(
                                this.client
                                    .cancel_backup()
                                    .unwrap_or_else(|| {
                                        "Cancel is unavailable for this client".to_string()
                                    })
                                    .into(),
                            );
                            cx.notify();
                        },
                    )),
            )
            .child(progress_bar(760., fraction, ACCENT))
            .child(div().text_size(px(12.)).text_color(FG_MUTED).child(detail))
    }

    /// Overview action row: Back Up Now through daemon IPC, plus Stop
    /// while a snapshot is in flight (#57).
    fn overview_actions(cx: &mut Context<Self>, backup_in_progress: bool) -> Div {
        let mut actions = div().flex().items_center().gap_3().child(Self::button(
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
        let legend = if self.tl_file_mode {
            "every dot is a revision — bright dots changed, dim dots carried"
        } else {
            "dot size echoes new data — click a dot to inspect"
        };

        let mut root = div().flex().flex_col().gap_4();
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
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
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(dot(ACCENT, 6.))
                        .child(div().text_size(px(11.5)).text_color(FG_MUTED).child(legend)),
                ),
        );
        root = root.child(chart);
        root = root.child(self.timeline_details(file_path.as_deref(), cx));
        root
    }

    fn timeline_chart_snapshots(&mut self) -> Div {
        let snapshots = self.client.snapshots();
        let times: Vec<u64> = snapshots.iter().map(|s| s.created_ms).collect();
        let xs = timeline_layout(&times, 820.0, 28.0);
        let max_new = snapshots
            .iter()
            .map(|s| s.new_drops)
            .max()
            .unwrap_or(1)
            .max(1);
        let mut chart = div().relative().w_full().h(px(230.));
        for frac in [0.22_f32, 0.46, 0.70, 0.94] {
            chart = chart.child(
                div()
                    .absolute()
                    .left_0()
                    .right_0()
                    .top(px(230.0 * frac))
                    .h(px(1.))
                    .bg(dim(BORDER, 0.45)),
            );
        }
        chart = chart.child(
            div()
                .absolute()
                .left_0()
                .right_0()
                .bottom(px(22.))
                .h(px(1.))
                .bg(BORDER_HI),
        );
        if snapshots.is_empty() {
            chart = chart.child(empty_state(
                Glyph::Timeline,
                "No snapshots yet",
                "Back up a source and its history will appear here",
            ));
        }
        for (i, x) in xs.iter().enumerate() {
            let snap = &snapshots[i];
            let t = ((snap.new_drops as f64) / (max_new as f64).max(1.0)).powf(0.4) as f32;
            let d = 12.0 + t * 18.0;
            let y = 26.0 + t * 140.0;
            let selected = self.tl_selected == Some(i);
            let stem_h = (y + d / 2.0 - 22.0).max(0.0);
            chart = chart.child(
                div()
                    .absolute()
                    .left(px(*x as f32 - 1.0))
                    .bottom(px(22.))
                    .w(px(2.))
                    .h(px(stem_h))
                    .bg(if selected { ACCENT } else { dim(ACCENT, 0.28) }),
            );
            let mut dot_view = div()
                .id(("tl-dot", i))
                .cursor_pointer()
                .absolute()
                .left(px(*x as f32 - d / 2.0))
                .bottom(px(y))
                .size(px(d))
                .rounded_full()
                .bg(if selected { ACCENT } else { dim(ACCENT, 0.78) })
                .border_1()
                .border_color(dim(ACCENT, 0.55));
            if selected {
                dot_view = dot_view.border_2().border_color(FG);
            }
            chart = chart.child(dot_view);
        }
        div()
            .flex()
            .flex_col()
            .gap_2()
            .w_full()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(Self::section_label("Snapshot history"))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(FG_FAINT)
                            .child(format!("{} snapshots", snapshots.len())),
                    ),
            )
            .child(chart)
    }

    fn timeline_chart_versions(&mut self, path: Option<&str>) -> Div {
        let versions = path.map_or_else(Vec::new, |path| self.client.file_versions(path));
        let times: Vec<u64> = versions.iter().map(|v| v.at_ms).collect();
        let xs = timeline_layout(&times, 820.0, 28.0);
        let max_size = versions.iter().map(|v| v.size).max().unwrap_or(1).max(1);
        let mut chart = div().relative().w_full().h(px(230.));
        for frac in [0.22_f32, 0.46, 0.70, 0.94] {
            chart = chart.child(
                div()
                    .absolute()
                    .left_0()
                    .right_0()
                    .top(px(230.0 * frac))
                    .h(px(1.))
                    .bg(dim(BORDER, 0.45)),
            );
        }
        chart = chart.child(
            div()
                .absolute()
                .left_0()
                .right_0()
                .bottom(px(22.))
                .h(px(1.))
                .bg(BORDER_HI),
        );
        if versions.is_empty() {
            chart = chart.child(empty_state(
                Glyph::Timeline,
                "No versions recorded",
                "Pick a file with history to see its revisions",
            ));
        }
        for (i, x) in xs.iter().enumerate() {
            let v = &versions[i];
            let changed = v.delta_bytes > 0;
            let t = ((v.size as f64) / (max_size as f64).max(1.0)).sqrt() as f32;
            let stem_h = 34.0 + t * 120.0;
            let selected = self.tl_selected == Some(i);
            let color = if changed { ACCENT } else { FG_MUTED };
            chart = chart.child(
                div()
                    .absolute()
                    .left(px(*x as f32 - 1.0))
                    .bottom(px(22.))
                    .w(px(2.))
                    .h(px(stem_h))
                    .bg(if selected { color } else { dim(color, 0.32) }),
            );
            let mut dot_view = div()
                .id(("tlv-dot", i))
                .cursor_pointer()
                .absolute()
                .left(px(*x as f32 - 5.0))
                .bottom(px(22.0 + stem_h - 5.0))
                .size(px(10.))
                .rounded_full()
                .bg(if changed { ACCENT } else { dim(FG_MUTED, 0.8) })
                .border_1()
                .border_color(dim(color, 0.6));
            if selected {
                dot_view = dot_view.border_2().border_color(FG);
            }
            chart = chart.child(dot_view);
        }
        let title = path
            .and_then(|p| p.rsplit('/').next())
            .unwrap_or("Select a file");
        div()
            .flex()
            .flex_col()
            .gap_2()
            .w_full()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(Self::section_label("File history"))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(FG_FAINT)
                            .child(format!("{title} · {} revisions", versions.len())),
                    ),
            )
            .child(chart)
    }

    #[allow(clippy::too_many_lines)]
    fn timeline_details(&mut self, file_path: Option<&str>, cx: &mut Context<Self>) -> Div {
        if self.tl_file_mode {
            let versions = file_path.map_or_else(Vec::new, |path| self.client.file_versions(path));
            let selected = self.tl_selected.and_then(|i| versions.get(i).cloned());
            let mut panel = Self::panel("Selected version");
            match (file_path, selected) {
                (None, _) => {
                    panel = panel.child(Self::hint(
                        "No snapshots yet — back up a source first".to_string(),
                    ));
                }
                (Some(path), Some(v)) => {
                    let name = path.rsplit('/').next().unwrap_or(path);
                    let delta = if v.delta_bytes >= 0 {
                        format!("+{}", fmt_bytes(v.delta_bytes as u64))
                    } else {
                        format!("-{}", fmt_bytes(v.delta_bytes.unsigned_abs()))
                    };
                    panel = panel
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_size(px(16.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(FG)
                                        .child(name.to_string()),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(FG_FAINT)
                                        .child(path.to_string()),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .gap_3()
                                .child(Self::detail_stat("SIZE", fmt_bytes(v.size), FG))
                                .child(Self::detail_stat(
                                    "CHANGE",
                                    delta,
                                    if v.delta_bytes > 0 { ACCENT } else { FG_MUTED },
                                ))
                                .child(Self::detail_stat("SNAPSHOT", format!("#{}", v.seq), FG)),
                        )
                        .child(Self::hint("carried forward where Δ = 0".to_string()));
                }
                (Some(path), None) => {
                    let name = path.rsplit('/').next().unwrap_or(path);
                    panel = panel
                        .child(
                            div()
                                .text_size(px(16.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(FG)
                                .child(name.to_string()),
                        )
                        .child(Self::hint(
                            "Select a version dot — bright dots show when the file changed"
                                .to_string(),
                        ));
                }
            }
            return panel;
        }
        let snapshots = self.client.snapshots();
        let selected = self.tl_selected.and_then(|i| snapshots.get(i).cloned());
        let selected_seq = selected.as_ref().map(|s| s.seq);
        let mut card = Self::panel("Selected snapshot");
        match selected {
            Some(s) => {
                card = card
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(18.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(FG)
                                    .child(format!("Snapshot #{}", s.seq)),
                            )
                            .child(Self::chip(
                                if s.tag.is_empty() { "untagged" } else { &s.tag },
                                ACCENT,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(Self::detail_stat(
                                "NEW DROPS",
                                format!("+{}", s.new_drops),
                                ACCENT,
                            ))
                            .child(Self::detail_stat("FILES", fmt_count(s.regular_files), FG))
                            .child(Self::detail_stat(
                                "DURATION",
                                format!("{:.1} s", s.duration_ms as f64 / 1000.0),
                                FG,
                            ))
                            .child(Self::detail_stat("LOGICAL", fmt_bytes(s.logical_bytes), FG)),
                    );
            }
            None => {
                card = card.child(Self::hint(
                    "Select a snapshot dot — dot size shows new bytes".to_string(),
                ));
            }
        }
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
                        ACCENT,
                        BG,
                        move |this, _, window, cx| {
                            this.restore_snapshot = selected_seq;
                            this.restore_selected.clear();
                            this.restore_sheet = false;
                            this.navigate(Screen::Restore, window);
                            cx.notify();
                        },
                    ))
                    .child(Self::button(
                        cx,
                        "tl-browse",
                        "Browse →",
                        MUTED,
                        FG,
                        |this, _, window, cx| {
                            this.navigate(Screen::Explorer, window);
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

    #[allow(clippy::too_many_lines)]
    fn render_explorer(&mut self, cx: &mut Context<Self>) -> Div {
        let mut root = div().flex().flex_col().gap_4();
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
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
                )
                .child(div().text_size(px(11.5)).text_color(FG_MUTED).child(
                    if self.explorer_physical {
                        "Where every stored byte is accounted for"
                    } else {
                        "The list is the map's twin — click a row to drill down"
                    },
                )),
        );
        if self.explorer_physical {
            return root.child(self.render_explorer_physical());
        }

        let tree = self.client.snapshot_tree();
        let node = self.explorer_node(&tree);
        let segments = partition_segments(&tree);

        let mut legend = div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_center()
            .gap_3();
        for (i, child) in tree.children.iter().take(7).enumerate() {
            let color = if child.kind == NodeKind::Dir {
                crate::theme::palette(i)
            } else {
                crate::theme::FILE_GREY
            };
            legend = legend.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(color, 8.))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(FG_MUTED)
                            .child(child.label.clone()),
                    ),
            );
        }
        let map_card = div()
            .flex()
            .flex_col()
            .items_center()
            .gap_3()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(Self::sunburst_map(
                &segments,
                node,
                if self.explorer_path.is_empty() {
                    "vault".to_string()
                } else {
                    node.label.clone()
                },
            ))
            .child(legend);

        let count = node.children.len();
        let list_card = div()
            .flex()
            .flex_col()
            .gap_2()
            .h(px(452.))
            .rounded_xl()
            .p_4()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_1()
                    .child(Self::section_label(if self.explorer_path.is_empty() {
                        "Vault contents"
                    } else {
                        "Folder contents"
                    }))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(FG_FAINT)
                            .child(format!("{count} items")),
                    ),
            )
            .child(
                self.explorer_list(node, cx)
                    .id("explorer-list")
                    .flex_grow()
                    .min_h(px(0.))
                    .overflow_y_scroll(),
            );

        root.child(
            div()
                .flex()
                .items_start()
                .gap_5()
                .child(map_card)
                .child(div().flex_grow().child(list_card)),
        )
    }

    fn sunburst_map(
        segments: &[crate::geometry::Segment],
        _node: &TreeNode,
        center_label: String,
    ) -> Div {
        let canvas_segments = segments.to_vec();
        let label = if center_label.chars().count() > 12 {
            format!("{}…", center_label.chars().take(11).collect::<String>())
        } else {
            center_label
        };
        let halo = SUN_SIZE - 28.0;
        div()
            .relative()
            .size(px(SUN_SIZE))
            .child(
                div()
                    .absolute()
                    .left(px(14.))
                    .top(px(14.))
                    .size(px(halo))
                    .rounded_full()
                    .bg(dim(MUTED, 0.45)),
            )
            .child(
                div().absolute().size(px(SUN_SIZE)).child(
                    gpui::canvas(
                        move |_, _, _| {},
                        move |bounds, (), window, _cx| paint(window, bounds, &canvas_segments),
                    )
                    .size(px(SUN_SIZE)),
                ),
            )
            .child(
                div()
                    .id("sb-up")
                    .cursor_pointer()
                    .absolute()
                    .left(px((SUN_SIZE - 76.) / 2.))
                    .top(px((SUN_SIZE - 76.) / 2.))
                    .size(px(76.))
                    .rounded_full()
                    .bg(SIDEBAR)
                    .border_1()
                    .border_color(BORDER_HI)
                    .shadow_md()
                    .flex()
                    .items_center()
                    .justify_center()
                    .hover(|s| s.bg(MUTED))
                    .child(
                        div()
                            .text_size(px(10.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG_SOFT)
                            .child(label),
                    ),
            )
    }

    #[allow(clippy::too_many_lines)]
    fn explorer_list(&mut self, node: &TreeNode, cx: &mut Context<Self>) -> Div {
        let top_slot = self.explorer_path.first().copied().unwrap_or(0);
        let mut list = div().flex().flex_col().gap_1().child(
            div().flex().items_center().gap_2().px_1().pb_1().child(
                div()
                    .text_size(px(12.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(FG_SOFT)
                    .child(format!("/{}", node.label)),
            ),
        );
        if !self.explorer_path.is_empty() {
            list = list.child(
                div()
                    .id("sb-parent")
                    .focusable()
                    .tab_index(0)
                    .cursor_pointer()
                    .rounded_lg()
                    .border_1()
                    .border_color(dim(ACCENT, 0.0))
                    .px_3()
                    .py_2()
                    .min_h(px(MIN_HIT))
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_size(px(12.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(ACCENT)
                    .hover(|s| s.bg(MUTED))
                    .focus(|s| s.border_color(ACCENT).text_color(FG))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.explorer_path.pop();
                        cx.notify();
                    }))
                    .child("← Up one level"),
            );
        }
        for (i, child) in node.children.iter().enumerate() {
            let carried = child.carried_ratio >= 1.0;
            let is_dir = child.kind == NodeKind::Dir;
            let color = if is_dir {
                crate::theme::palette(if self.explorer_path.is_empty() {
                    i
                } else {
                    top_slot
                })
            } else {
                crate::theme::FILE_GREY
            };
            let mut row = div()
                .id(("sb-row", i))
                .focusable()
                .tab_index(0)
                .cursor_pointer()
                .rounded_lg()
                .border_1()
                .border_color(dim(ACCENT, 0.0))
                .px_3()
                .py(px(8.))
                .min_h(px(MIN_HIT))
                .flex()
                .items_center()
                .gap_3()
                .hover(|s| s.bg(MUTED))
                .focus(|s| s.border_color(ACCENT))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.explorer_path.push(i);
                    cx.notify();
                }))
                .child(dot(color, 8.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .flex_grow()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(if is_dir {
                                    FontWeight::MEDIUM
                                } else {
                                    FontWeight::NORMAL
                                })
                                .text_color(FG)
                                .child(child.label.clone()),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(FG_FAINT)
                                .child(if is_dir { "folder" } else { "file" }),
                        ),
                );
            if carried {
                row = row.child(Self::chip("carried", FG_MUTED));
            }
            row = row
                .child(
                    div()
                        .text_size(px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(FG_MUTED)
                        .child(fmt_bytes(child.size)),
                )
                .child(if is_dir {
                    div().text_size(px(14.)).text_color(FG_FAINT).child("›")
                } else {
                    div()
                });
            list = list.child(row);
        }
        list
    }

    #[allow(clippy::too_many_lines)]
    fn render_explorer_physical(&mut self) -> Div {
        let status = self.client.status();
        let unique = status.stored_bytes;
        let logical = status.logical_bytes;
        let dedup_saved = logical.saturating_sub(unique * 2);
        let parity = unique / 10;
        let metadata = unique / 100;
        let shares = [
            ("Unique data", unique, OK, "stored once, content-addressed"),
            (
                "Deduplicated savings",
                dedup_saved,
                ACCENT,
                "bytes never stored twice",
            ),
            ("Parity + EC", parity, WARN, "repair capacity"),
            (
                "Metadata + index",
                metadata,
                FG_MUTED,
                "manifests and catalog",
            ),
        ];
        let total: u64 = shares.iter().map(|(_, v, _, _)| *v).sum();
        let pct = |v: u64| -> f32 {
            if total == 0 {
                0.0
            } else {
                (v as f64 / total as f64 * 100.0) as f32
            }
        };

        let mut bar = div()
            .flex()
            .w_full()
            .h(px(30.))
            .rounded_lg()
            .overflow_hidden()
            .bg(MUTED);
        for (_, value, color, _) in shares {
            bar = bar.child(div().w(px(pct(value) / 100.0 * 820.0)).h_full().bg(color));
        }
        let mut tiles = div().flex().gap_3();
        for (label, value, color, note) in shares {
            tiles = tiles.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .flex_1()
                    .rounded_xl()
                    .p_4()
                    .bg(card_bg())
                    .border_1()
                    .border_color(BORDER)
                    .shadow_sm()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(dot(color, 8.))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(FG_SOFT)
                                    .child(label.to_string()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(19.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG)
                            .child(fmt_bytes(value)),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(FG_FAINT)
                            .child(format!("{:.1}% · {note}", pct(value))),
                    ),
            );
        }
        let header = div()
            .flex()
            .flex_col()
            .gap_2()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(Self::section_label("Physical footprint"))
            .child(div().text_size(px(13.)).text_color(FG_SOFT).child(format!(
                "{} logical → {} stored · {} never stored twice",
                fmt_bytes(logical),
                fmt_bytes(unique),
                fmt_bytes(dedup_saved)
            )))
            .child(bar);
        div().flex().flex_col().gap_4().child(header).child(tiles)
    }

    // ----- restore -----------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn render_restore(&mut self, cx: &mut Context<Self>) -> Div {
        let snapshots = self.client.snapshots();
        let snap_id = self
            .restore_snapshot
            .unwrap_or_else(|| snapshots.iter().map(|s| s.seq).max().unwrap_or(0));
        let listing = self.client.restore_listing(snap_id);
        let plan = restore_selection(&listing, &self.restore_selected);
        let dest_root = self.restore_root(snap_id);

        let mut root = div().flex().flex_col().gap_4();
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .rounded_xl()
                .px_5()
                .py_4()
                .bg(card_bg())
                .border_1()
                .border_color(BORDER)
                .shadow_sm()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(Self::section_label("Snapshot"))
                        .child(Self::restore_picker(&snapshots, snap_id, cx)),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(dot(ACCENT, 6.))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(FG_MUTED)
                                .child(format!(
                                    "browsing snapshot #{} · {} items",
                                    listing.snapshot_id,
                                    listing.rows.len()
                                )),
                        ),
                ),
        );
        let rows = self.restore_rows(&listing, cx);
        root = root.child(self.restore_destination_panel(&dest_root, cx));
        let table = div()
            .flex()
            .flex_col()
            .rounded_xl()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_5()
                    .py_2()
                    .bg(dim(MUTED, 0.5))
                    .border_b_1()
                    .border_color(BORDER)
                    .child(
                        div()
                            .text_size(px(10.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG_FAINT)
                            .child("NAME"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(Self::table_head("VER", 32.))
                            .child(Self::table_head("LAST CHANGE", 96.))
                            .child(Self::table_head_end("SIZE", 100.))
                            .child(Self::table_head_end("", 70.)),
                    ),
            )
            .child(div().p_2().child(rows));
        root = root.child(table);
        let summary = div()
            .flex()
            .items_center()
            .justify_between()
            .rounded_xl()
            .px_5()
            .py_4()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(FG)
                            .child(format!(
                                "{} target{} selected",
                                plan.targets.len(),
                                if plan.targets.len() == 1 { "" } else { "s" }
                            )),
                    )
                    .child(Self::chip(&fmt_bytes(plan.bytes), ACCENT))
                    .child(if plan.cold_bytes > 0 {
                        Self::chip(&format!("cold {}", fmt_bytes(plan.cold_bytes)), WARN)
                    } else {
                        div()
                    }),
            )
            .child(Self::button(
                cx,
                "restore-btn",
                "Restore…",
                ACCENT,
                BG,
                |this, _, _, cx| {
                    if !this.restore_selected.is_empty() {
                        this.restore_sheet = true;
                        this.restore_conflict = RestoreConflict::Skip;
                    }
                    cx.notify();
                },
            ));
        root = root.child(summary);
        if let Some(result) = &self.restore_result {
            let lines = result
                .lines()
                .map(std::string::ToString::to_string)
                .collect();
            root = root.child(Self::card("Last restore", lines));
        }
        if self.restore_sheet {
            let costs = self.client.costs();
            let conflict = self.restore_conflict;
            root = root.child(Self::render_cost_sheet(
                &plan,
                &dest_root,
                conflict,
                costs.cold_restore_per_tb_usd,
                &costs.cold_restore_time,
                snap_id,
                cx,
            ));
        }
        root
    }

    /// Effective restore root for snapshot `seq`: the user-chosen folder
    /// when set, otherwise the deterministic default for that snapshot.
    fn restore_root(&self, seq: u64) -> PathBuf {
        let home = crate::model::home_dir().unwrap_or_else(std::env::temp_dir);
        resolve_restore_root(self.restore_dest.as_deref(), &home, seq)
    }

    /// Restore destination bar: shows the effective root, offers the native
    /// folder picker (GPUI `prompt_for_paths`), a reset to the deterministic
    /// default, and a manual path fallback that stays fully typable.
    #[allow(clippy::too_many_lines)]
    fn restore_destination_panel(&mut self, dest_root: &Path, cx: &mut Context<Self>) -> Div {
        let custom = self.restore_dest.is_some();
        let focus = self.restore_dest_focus.clone();
        let focus_click = focus.clone();
        let field_text = if self.restore_dest_input.is_empty() {
            "or type a destination folder path — e.g. ~/Restore".to_string()
        } else {
            self.restore_dest_input.clone()
        };
        let field = div()
            .id("restore-dest-input")
            .track_focus(&focus)
            .cursor(CursorStyle::IBeam)
            .flex_grow()
            .min_h(px(MIN_HIT))
            .rounded_lg()
            .px_3()
            .py(px(8.))
            .text_size(px(12.5))
            .bg(BG)
            .border_1()
            .border_color(BORDER_HI)
            .text_color(if self.restore_dest_input.is_empty() {
                FG_FAINT
            } else {
                FG
            })
            .focus(|s| s.border_color(ACCENT))
            .on_click(cx.listener(move |_this, _, window, cx| {
                window.focus(&focus_click);
                cx.notify();
            }))
            .on_key_down(cx.listener(Self::on_restore_dest_key))
            .child(field_text);
        let mut actions = div().flex().items_center().gap_2().child(Self::button(
            cx,
            "restore-dest-pick",
            "Choose Folder…",
            MUTED,
            FG,
            |_this, _, _, cx| {
                Self::pick_restore_destination(cx);
            },
        ));
        if custom {
            actions = actions.child(Self::button(
                cx,
                "restore-dest-reset",
                "Reset to default",
                MUTED,
                FG,
                |this, _, _, cx| {
                    this.restore_dest = None;
                    cx.notify();
                },
            ));
        }
        let top = div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .flex_grow()
                    .child(Self::section_label("Restore destination"))
                    .child(glyph(Glyph::Folder, ACCENT, 14.))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(FG_SOFT)
                            .child(dest_root.display().to_string()),
                    )
                    .child(if custom {
                        Self::chip("custom", ACCENT)
                    } else {
                        Self::chip("default", FG_MUTED)
                    }),
            )
            .child(actions);
        let manual = div()
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .text_size(px(11.))
                    .text_color(FG_MUTED)
                    .child("Manual path"),
            )
            .child(field)
            .child(Self::button(
                cx,
                "restore-dest-use",
                "Use path",
                MUTED,
                FG,
                |this, _, _, cx| {
                    this.submit_restore_dest();
                    cx.notify();
                },
            ));
        div()
            .flex()
            .flex_col()
            .gap_3()
            .rounded_xl()
            .px_5()
            .py_4()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(top)
            .child(manual)
    }

    /// Native folder picker for the restore destination. The GPUI modal
    /// relays its result asynchronously through a oneshot channel; the
    /// spawned future updates the view on the entity and notifies.
    fn pick_restore_destination(cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(PICK_RESTORE_PROMPT.into()),
        });
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(paths))) => {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |this, cx| {
                        this.restore_dest = Some(path);
                        cx.notify();
                    });
                }
            }
            Ok(Err(error)) => {
                let _ = this.update(cx, |this, cx| {
                    this.toast = Some(format!("Folder picker failed: {error}").into());
                    cx.notify();
                });
            }
            Ok(Ok(None)) | Err(_) => {}
        })
        .detach();
    }

    /// Manual fallback for the restore destination: expand `~/`, reject
    /// blank input, and adopt the path as the custom root.
    fn submit_restore_dest(&mut self) {
        let home = crate::model::home_dir();
        let Some(path) = normalize_restore_destination(&self.restore_dest_input, home.as_deref())
        else {
            self.toast = Some("Enter a destination folder path first".into());
            return;
        };
        self.restore_dest = Some(path);
        self.restore_dest_input.clear();
    }

    fn on_restore_dest_key(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        match edit_path_input(
            &self.restore_dest_input,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                self.restore_dest_input = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_restore_dest();
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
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
                    .focusable()
                    .tab_index(0)
                    .cursor_pointer()
                    .rounded_full()
                    .px_3()
                    .py(px(6.))
                    .min_h(px(MIN_HIT))
                    .flex()
                    .items_center()
                    .text_size(px(12.))
                    .font_weight(FontWeight::MEDIUM)
                    .bg(if selected { dim(ACCENT, 0.16) } else { CARD })
                    .border_1()
                    .border_color(if selected { dim(ACCENT, 0.55) } else { BORDER })
                    .text_color(if selected { FG } else { FG_MUTED })
                    .hover(|s| s.bg(if selected { dim(ACCENT, 0.2) } else { MUTED }))
                    .focus(|s| s.border_color(ACCENT).text_color(FG))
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
            let mut size_text = div()
                .w(px(100.))
                .flex()
                .justify_end()
                .items_center()
                .gap_2()
                .text_color(FG)
                .child(fmt_bytes(row.size));
            if row.cold_bytes > 0 {
                size_text = size_text.child(Self::chip(
                    &format!("cold {}", fmt_bytes(row.cold_bytes)),
                    WARN,
                ));
            }
            let is_dir = row.kind == NodeKind::Dir;
            let mut checkbox = div()
                .size(px(16.))
                .rounded_md()
                .border_1()
                .border_color(if checked { ACCENT } else { BORDER_HI })
                .bg(if checked { ACCENT } else { BG })
                .flex()
                .items_center()
                .justify_center();
            if checked {
                checkbox = checkbox.child(glyph(Glyph::Check, BG, 10.));
            }
            let mut name_cell = div().flex().items_center().gap_2().text_color(FG).child(
                div()
                    .font_weight(if is_dir {
                        FontWeight::MEDIUM
                    } else {
                        FontWeight::NORMAL
                    })
                    .child(row.name.clone()),
            );
            if is_dir {
                name_cell = name_cell.child(Self::chip("folder", FG_MUTED));
            }
            rows = rows.child(
                div()
                    .id(("rs-row", i))
                    .focusable()
                    .tab_index(0)
                    .cursor_pointer()
                    .rounded_lg()
                    .border_1()
                    .border_color(dim(ACCENT, 0.0))
                    .px_3()
                    .py(px(9.))
                    .min_h(px(MIN_HIT))
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_size(px(13.))
                    .bg(if checked {
                        dim(ACCENT, 0.08)
                    } else {
                        dim(CARD, 0.0)
                    })
                    .hover(|s| s.bg(MUTED))
                    .focus(|s| s.border_color(ACCENT).bg(dim(ACCENT, 0.1)))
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
                            .flex_grow()
                            .child(checkbox)
                            .child(name_cell),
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
            .child(
                div()
                    .w(px(32.))
                    .text_size(px(12.))
                    .child(format!("v{}", row.versions)),
            )
            .child(
                div()
                    .w(px(96.))
                    .text_size(px(12.))
                    .child(row.last_change.clone()),
            )
            .child(size_text);
        if row.kind == NodeKind::File {
            let path = row.name.clone();
            meta = meta.child(
                div()
                    .id(SharedString::from(format!("rs-versions-{index}")))
                    .focusable()
                    .tab_index(0)
                    .cursor_pointer()
                    .w(px(70.))
                    .min_h(px(MIN_HIT))
                    .flex()
                    .items_center()
                    .justify_end()
                    .rounded_md()
                    .px_2()
                    .py_1()
                    .text_size(px(11.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(ACCENT)
                    .hover(|s| s.bg(dim(ACCENT, 0.14)))
                    .focus(|s| s.bg(dim(ACCENT, 0.22)).text_color(FG))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.tl_path = Some(path.clone());
                        this.tl_file_mode = true;
                        this.tl_selected = None;
                        this.navigate(Screen::Timeline, window);
                        cx.notify();
                    }))
                    .child("versions →"),
            );
        } else {
            meta = meta.child(div().w(px(70.)));
        }
        meta
    }

    #[allow(clippy::too_many_lines)]
    fn render_cost_sheet(
        plan: &RestoreSelection,
        dest_root: &Path,
        conflict: RestoreConflict,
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
        let landing = plan.destinations(dest_root);
        let overwrite = conflict.overwrite();
        div()
            .absolute()
            .inset_0()
            .bg(gpui::rgba(0x04_08_12_E6))
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .w(px(540.))
                    .rounded_2xl()
                    .p_6()
                    .bg(card_bg())
                    .border_1()
                    .border_color(dim(ACCENT, 0.35))
                    .shadow_lg()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .size(px(36.))
                                    .rounded_lg()
                                    .bg(dim(ACCENT, 0.16))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(glyph(Glyph::Restore, ACCENT, 18.)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_size(px(16.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(FG)
                                            .child("Restore cost preview"),
                                    )
                                    .child(div().text_size(px(11.5)).text_color(FG_MUTED).child(
                                        format!("snapshot #{} · {} target(s)", seq, targets.len()),
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .rounded_lg()
                            .px_4()
                            .py_3()
                            .bg(dim(OK, 0.10))
                            .border_1()
                            .border_color(dim(OK, 0.28))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(dot(OK, 8.))
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(FG_SOFT)
                                            .child("Hot tier — free, instant"),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(FG)
                                    .child(fmt_bytes(hot_bytes)),
                            ),
                    )
                    .child(
                        div()
                            .rounded_lg()
                            .px_4()
                            .py_3()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .bg(dim(if cold_bytes > 0 { WARN } else { FG_MUTED }, 0.08))
                            .border_1()
                            .border_color(dim(if cold_bytes > 0 { WARN } else { BORDER_HI }, 0.28))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(dot(if cold_bytes > 0 { WARN } else { FG_FAINT }, 8.))
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(FG_SOFT)
                                            .child("Cold tier"),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(if cold_bytes > 0 { WARN } else { FG_MUTED })
                                    .child(if cold_bytes > 0 {
                                        cold_line
                                    } else {
                                        "no cold-tier bytes touched".to_string()
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .rounded_lg()
                            .px_4()
                            .py_3()
                            .bg(MUTED)
                            .border_1()
                            .border_color(BORDER)
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(9.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(FG_FAINT)
                                    .child("IF A FILE ALREADY EXISTS"),
                            )
                            .child(Self::restore_conflict_choices(conflict, cx))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(FG_MUTED)
                                    .child(conflict.detail()),
                            ),
                    )
                    .child(
                        div()
                            .rounded_lg()
                            .px_4()
                            .py_3()
                            .bg(MUTED)
                            .border_1()
                            .border_color(BORDER)
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(9.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(FG_FAINT)
                                    .child("DESTINATION"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(FG_SOFT)
                                    .child(dest.display().to_string()),
                            )
                            .child({
                                let mut paths = div().flex().flex_col().gap_1();
                                for path in landing.iter().take(3) {
                                    paths = paths.child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(FG_MUTED)
                                            .child(format!("→ {}", path.display())),
                                    );
                                }
                                if landing.len() > 3 {
                                    paths = paths.child(
                                        div().text_size(px(11.)).text_color(FG_MUTED).child(
                                            format!("+{} more target(s)", landing.len() - 3),
                                        ),
                                    );
                                }
                                paths
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(glyph(Glyph::Check, OK, 13.))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(FG_MUTED)
                                    .child("every slab is BLAKE3-verified on arrival"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .justify_end()
                            .mt_1()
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
                                    let result =
                                        this.execute_restore(seq, &targets, &dest, overwrite);
                                    this.toast = Some(result.clone().into());
                                    this.restore_result = Some(result);
                                    cx.notify();
                                },
                            )),
                    ),
            )
    }

    /// Skip / Overwrite choice rendered in the restore cost sheet. The
    /// choice maps onto `VaultClient::restore(.., overwrite)` (the CLI's
    /// `limnium restore --overwrite` flag).
    fn restore_conflict_choices(current: RestoreConflict, cx: &mut Context<Self>) -> Div {
        let mut row = div().flex().items_center().gap_2();
        for (id, option) in [
            ("restore-conflict-skip", RestoreConflict::Skip),
            ("restore-conflict-overwrite", RestoreConflict::Overwrite),
        ] {
            let selected = current == option;
            row = row.child(
                div()
                    .id(id)
                    .focusable()
                    .tab_index(0)
                    .cursor_pointer()
                    .rounded_full()
                    .px_3()
                    .py(px(6.))
                    .min_h(px(MIN_HIT))
                    .flex()
                    .items_center()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::MEDIUM)
                    .bg(if selected { dim(ACCENT, 0.16) } else { CARD })
                    .border_1()
                    .border_color(if selected { dim(ACCENT, 0.55) } else { BORDER })
                    .text_color(if selected { FG } else { FG_MUTED })
                    .hover(|s| s.bg(if selected { dim(ACCENT, 0.2) } else { MUTED_HI }))
                    .focus(|s| s.border_color(ACCENT).text_color(FG))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.restore_conflict = option;
                        cx.notify();
                    }))
                    .child(option.label().to_string()),
            );
        }
        row
    }

    /// Run the selected restore targets through the client, one IPC
    /// `Restore` per target (each lands under `root/<snapshot path>`).
    fn execute_restore(
        &mut self,
        seq: u64,
        targets: &[crate::plan::RestoreTarget],
        dest_root: &Path,
        overwrite: bool,
    ) -> String {
        if targets.is_empty() {
            return "Nothing selected to restore".to_string();
        }
        let mut messages = Vec::new();
        for target in targets {
            let to = target.destination(dest_root);
            match self.client.restore(seq, Some(&target.path), &to, overwrite) {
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
        let fraction = if clusters.is_empty() {
            0.0
        } else {
            decided as f32 / clusters.len() as f32
        };

        let mut cards = div().flex().flex_col().gap_3();
        for cluster in &clusters {
            cards = cards.child(self.cluster_card(cluster, cx));
        }

        let mut what = Self::panel("What will happen");
        for line in [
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
        ] {
            what = what.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(dot(ACCENT, 6.))
                    .child(div().text_size(px(12.5)).text_color(FG_SOFT).child(line)),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(Self::review_summary_cards(&summary))
            .child(what)
            .child(cards)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .rounded_xl()
                    .px_5()
                    .py_4()
                    .bg(card_bg())
                    .border_1()
                    .border_color(BORDER)
                    .shadow_sm()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(progress_bar(150., fraction, OK))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(FG_MUTED)
                                    .child(format!(
                                        "{decided}/{} clusters decided",
                                        clusters.len()
                                    )),
                            ),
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
            .child(Self::stat_card(
                "AUTO-RESOLVED · EXACT",
                Glyph::Check,
                OK,
                fmt_bytes(summary.exact_bytes),
                format!("{} groups collapse to one copy each", summary.exact_groups),
            ))
            .child(Self::stat_card(
                "NEEDS REVIEW · SIMILAR",
                Glyph::Review,
                SIMILAR,
                fmt_bytes(summary.similar_bytes),
                format!("{} clusters wait for your call", summary.similar_clusters),
            ))
            .child(Self::stat_card(
                "UNIQUE DATA",
                Glyph::Folder,
                ACCENT,
                fmt_bytes(summary.unique_bytes),
                "stored once, no variants".to_string(),
            ))
    }

    fn cluster_card(&mut self, cluster: &ReviewCluster, cx: &mut Context<Self>) -> Div {
        let decided = self.decisions.get(&cluster.id).copied();
        let tone = if decided.is_some() { OK } else { SIMILAR };
        let mut variants = div()
            .flex()
            .flex_col()
            .gap_1()
            .rounded_lg()
            .p_1()
            .bg(dim(BG, 0.45))
            .border_1()
            .border_color(BORDER);
        for v in &cluster.variants {
            variants = variants.child(Self::variant_row(v));
        }
        let decision_chip = if let Some(policy) = decided {
            Self::chip(&format!("decided: {}", policy.label()), OK)
        } else {
            Self::chip("undecided", FG_MUTED)
        };
        let mut card = div()
            .flex()
            .flex_col()
            .gap_3()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(if decided.is_some() {
                dim(OK, 0.55)
            } else {
                BORDER
            })
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .size(px(28.))
                                    .rounded_lg()
                                    .bg(dim(tone, 0.16))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(glyph(Glyph::Review, tone, 15.)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(FG)
                                            .child(format!("Cluster #{}", cluster.id)),
                                    )
                                    .child(div().text_size(px(11.)).text_color(FG_MUTED).child(
                                        format!(
                                            "{} variants · {}% shared chunks",
                                            cluster.variants.len(),
                                            (cluster.shared_chunk_ratio * 100.0) as u64
                                        ),
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(Self::chip(
                                &format!("suggested: {}", cluster.suggested.label()),
                                SIMILAR,
                            ))
                            .child(decision_chip),
                    ),
            )
            .child(variants);

        let mut evidence = div().flex().flex_wrap().items_center().gap_2();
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
            .gap_3()
            .rounded_md()
            .px_3()
            .py_2()
            .text_size(px(12.))
            .hover(|s| s.bg(MUTED))
            .child(Self::chip(&v.source, source_color(&v.source)))
            .child(
                div()
                    .flex_grow()
                    .truncate()
                    .text_color(FG)
                    .child(v.path.clone()),
            )
            .child(
                div()
                    .text_color(FG_MUTED)
                    .font_weight(FontWeight::MEDIUM)
                    .child(fmt_bytes(v.size)),
            )
            .child(div().text_color(FG_FAINT).child(v.modified.clone()))
            .child(Self::chip(v.provenance.label(), prov_color))
    }

    fn policy_buttons(
        cluster: &ReviewCluster,
        decided: Option<Policy>,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut policies = div().flex().flex_wrap().items_center().gap_2();
        policies = policies.child(
            div()
                .text_size(px(11.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(FG_FAINT)
                .child("DECIDE"),
        );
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
                    .focusable()
                    .tab_index(0)
                    .cursor_pointer()
                    .rounded_full()
                    .px_3()
                    .py(px(5.))
                    .min_h(px(MIN_HIT))
                    .flex()
                    .items_center()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::MEDIUM)
                    .bg(if active { dim(OK, 0.18) } else { CARD })
                    .border_1()
                    .border_color(if active { dim(OK, 0.55) } else { BORDER })
                    .text_color(if active { OK } else { FG_MUTED })
                    .hover(|s| s.bg(if active { dim(OK, 0.24) } else { MUTED_HI }))
                    .focus(|s| s.border_color(ACCENT).text_color(FG))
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

    #[allow(clippy::too_many_lines)]
    fn render_costs(&mut self) -> Div {
        let costs = self.client.costs();
        let coverage = costs.audit_coverage.clamp(0.0, 1.0) as f32;
        let mtd_fraction = if costs.projected_month_usd > 0.0 {
            (costs.month_to_date_usd / costs.projected_month_usd).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };
        let spend_card = div()
            .flex()
            .flex_col()
            .gap_2()
            .flex_1()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .size(px(28.))
                            .rounded_lg()
                            .bg(dim(ACCENT, 0.16))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(glyph(Glyph::Costs, ACCENT, 15.)),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG_MUTED)
                            .child("MONTH TO DATE"),
                    ),
            )
            .child(
                div()
                    .text_size(px(30.))
                    .font_weight(FontWeight::BOLD)
                    .text_color(FG)
                    .child(format!("${:.2}", costs.month_to_date_usd)),
            )
            .child(div().text_size(px(12.)).text_color(FG_MUTED).child(format!(
                "${:.2} projected this month",
                costs.projected_month_usd
            )))
            .child(progress_bar(300., mtd_fraction, ACCENT));

        let audit_tone = if costs.has_audit { OK } else { FG_FAINT };
        let audit_card = div()
            .flex()
            .flex_col()
            .gap_2()
            .flex_1()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .size(px(28.))
                            .rounded_lg()
                            .bg(dim(audit_tone, 0.16))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(glyph(Glyph::Shield, audit_tone, 15.)),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG_MUTED)
                            .child("AUDIT COVERAGE"),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_4()
                    .child(ring(
                        if costs.has_audit { coverage } else { 0.0 },
                        64.,
                        audit_tone,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(22.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(FG)
                                    .child(if costs.has_audit {
                                        format!("{:.0}% verified", costs.audit_coverage * 100.0)
                                    } else {
                                        "Not yet audited".to_string()
                                    }),
                            )
                            .child(div().text_size(px(12.)).text_color(FG_MUTED).child(
                                if costs.has_audit {
                                    format!("last audit {} h ago", costs.last_audit_hours_ago)
                                } else {
                                    "no audit recorded yet".to_string()
                                },
                            )),
                    ),
            );

        let mut table = div().flex().flex_col().gap_2();
        table = table.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .px_3()
                .pb_1()
                .child(
                    div()
                        .flex_grow()
                        .text_size(px(10.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG_FAINT)
                        .child("PROVIDER"),
                )
                .child(
                    div()
                        .w(px(64.))
                        .text_size(px(10.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG_FAINT)
                        .child("CLASS"),
                )
                .child(
                    div()
                        .w(px(100.))
                        .flex()
                        .justify_end()
                        .text_size(px(10.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG_FAINT)
                        .child("STORED"),
                )
                .child(
                    div()
                        .w(px(90.))
                        .flex()
                        .justify_end()
                        .text_size(px(10.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG_FAINT)
                        .child("MONTH"),
                ),
        );
        if costs.rows.is_empty() {
            table = table.child(
                div()
                    .px_3()
                    .py_3()
                    .text_size(px(12.))
                    .text_color(FG_MUTED)
                    .child("No provider spend recorded yet"),
            );
        }
        for r in &costs.rows {
            table = table.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .rounded_lg()
                    .px_3()
                    .py(px(9.))
                    .bg(dim(MUTED, 0.35))
                    .border_1()
                    .border_color(dim(BORDER, 0.7))
                    .text_size(px(13.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .flex_grow()
                            .child(dot(tier_color(&r.tier), 8.))
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(FG)
                                    .child(r.provider.clone()),
                            ),
                    )
                    .child(
                        div()
                            .w(px(64.))
                            .child(Self::chip(&r.tier, tier_color(&r.tier))),
                    )
                    .child(
                        div()
                            .w(px(100.))
                            .flex()
                            .justify_end()
                            .text_color(FG_MUTED)
                            .child(fmt_bytes(r.bytes)),
                    )
                    .child(
                        div()
                            .w(px(90.))
                            .flex()
                            .justify_end()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(FG)
                            .child(format!("${:.2}/mo", r.month_cost_usd)),
                    ),
            );
        }
        let cold_note = if costs.cold_restore_time.is_empty() {
            format!("Cold restore ~${:.2}/TB", costs.cold_restore_per_tb_usd)
        } else {
            format!(
                "Cold restore ~${:.2}/TB · {}",
                costs.cold_restore_per_tb_usd, costs.cold_restore_time
            )
        };
        let provider_card = div()
            .flex()
            .flex_col()
            .gap_3()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(BORDER)
            .shadow_sm()
            .child(Self::section_label("Per provider"))
            .child(table)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .pt_1()
                    .child(glyph(Glyph::Clock, FG_FAINT, 13.))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(FG_MUTED)
                            .child(cold_note),
                    ),
            );
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(div().flex().gap_4().child(spend_card).child(audit_card))
            .child(provider_card)
    }

    // ----- settings ----------------------------------------------------

    fn detail_stat(label: &str, value: String, tone: Rgba) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .rounded_lg()
            .px_3()
            .py_2()
            .bg(MUTED)
            .border_1()
            .border_color(BORDER)
            .child(
                div()
                    .text_size(px(9.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(FG_FAINT)
                    .child(label.to_string()),
            )
            .child(
                div()
                    .text_size(px(15.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(tone)
                    .child(value),
            )
    }

    fn kv_row(label: &str, value: String) -> Div {
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(FG_MUTED)
                    .child(label.to_string()),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(FG_SOFT)
                    .child(value),
            )
    }

    fn table_head(label: &str, width: f32) -> Div {
        div()
            .w(px(width))
            .text_size(px(10.))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(FG_FAINT)
            .child(label.to_string())
    }

    fn table_head_end(label: &str, width: f32) -> Div {
        div()
            .w(px(width))
            .flex()
            .justify_end()
            .text_size(px(10.))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(FG_FAINT)
            .child(label.to_string())
    }

    fn hint(text: String) -> Div {
        div().text_size(px(11.)).text_color(FG_MUTED).child(text)
    }

    fn render_settings(&mut self, cx: &mut Context<Self>) -> Div {
        let settings = self.client.settings();
        let offline = self.client.offline();
        let mut root = div().flex().flex_col().gap_4();
        if offline {
            root =
                root.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .rounded_lg()
                        .px_4()
                        .py_3()
                        .bg(dim(WARN, 0.10))
                        .border_1()
                        .border_color(dim(WARN, 0.35))
                        .child(dot(WARN, 8.))
                        .child(div().text_size(px(12.5)).text_color(WARN).child(
                            "Sample data — daemon offline; changes need a running limniumd",
                        )),
                );
        }
        root.child(
            div()
                .flex()
                .items_start()
                .gap_4()
                .child(Self::settings_vault_card(&settings))
                .child(Self::settings_daemon_card(&settings, offline)),
        )
        .child(
            div()
                .flex()
                .items_start()
                .gap_4()
                .child(Self::settings_schedule_card(&settings, cx))
                .child(Self::settings_retention_card(&settings)),
        )
        .child(self.settings_sources_card(&settings, cx))
        .child(Self::settings_providers_card(&settings))
    }

    fn settings_vault_card(settings: &Settings) -> Div {
        let vault_path = if settings.vault_path.is_empty() {
            "unknown"
        } else {
            &settings.vault_path
        };
        Self::panel("Vault")
            .flex_1()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(10.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(FG_FAINT)
                            .child("VAULT PATH"),
                    )
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(FG)
                            .child(vault_path.to_string()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(Self::chip(&settings.encryption_profile, ACCENT))
                    .child(Self::chip(
                        &format!("locator: {}", settings.locator_class),
                        FG_MUTED,
                    )),
            )
            .child(Self::hint("CLI: limnium status".to_string()))
    }

    fn settings_schedule_card(settings: &Settings, cx: &mut Context<Self>) -> Div {
        let current_rpo = settings.schedule.rpo_secs;
        let rpo_text = if current_rpo == 0 {
            "unknown".to_string()
        } else {
            rpo_literal(current_rpo)
        };
        let mut card = Self::panel("Schedule (RPO)").flex_1().child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(
                    div()
                        .text_size(px(20.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG)
                        .child(format!("RPO {rpo_text}")),
                )
                .child(Self::chip(
                    &format!("power policy {}", settings.schedule.power_policy),
                    ACCENT,
                )),
        );
        let mut choices_row = div().flex().flex_wrap().items_center().gap_2();
        for (label, secs) in RPO_CHOICES {
            let selected = current_rpo == secs;
            choices_row = choices_row.child(
                div()
                    .id(SharedString::from(format!("rpo-{secs}")))
                    .focusable()
                    .tab_index(0)
                    .cursor_pointer()
                    .rounded_full()
                    .px_3()
                    .py(px(6.))
                    .min_h(px(MIN_HIT))
                    .flex()
                    .items_center()
                    .text_size(px(12.))
                    .font_weight(FontWeight::MEDIUM)
                    .bg(if selected { dim(ACCENT, 0.16) } else { CARD })
                    .border_1()
                    .border_color(if selected { dim(ACCENT, 0.55) } else { BORDER })
                    .text_color(if selected { FG } else { FG_MUTED })
                    .hover(|s| s.bg(if selected { dim(ACCENT, 0.2) } else { MUTED }))
                    .focus(|s| s.border_color(ACCENT).text_color(FG))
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

    #[allow(clippy::too_many_lines)]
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
                    .gap_3()
                    .rounded_lg()
                    .px_4()
                    .py_3()
                    .bg(dim(BG, 0.4))
                    .border_1()
                    .border_color(BORDER)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(glyph(Glyph::Folder, ACCENT, 15.))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(FG)
                                            .child(source.path.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(FG_FAINT)
                                            .child(format!("tag {}", source.tag)),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("remove-src-{path}")))
                            .focusable()
                            .tab_index(0)
                            .cursor_pointer()
                            .rounded_lg()
                            .px_3()
                            .py(px(5.))
                            .min_h(px(MIN_HIT))
                            .flex()
                            .items_center()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(FG_MUTED)
                            .border_1()
                            .border_color(BORDER_HI)
                            .hover(|s| {
                                s.bg(dim(DANGER, 0.14))
                                    .text_color(DANGER)
                                    .border_color(dim(DANGER, 0.45))
                            })
                            .focus(|s| s.bg(dim(ACCENT, 0.14)).text_color(FG).border_color(ACCENT))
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
            .min_h(px(MIN_HIT))
            .rounded_lg()
            .px_3()
            .py(px(8.))
            .text_size(px(12.5))
            .bg(BG)
            .border_1()
            .border_color(BORDER_HI)
            .text_color(if self.source_input.is_empty() {
                FG_FAINT
            } else {
                FG
            })
            .focus(|s| s.border_color(ACCENT))
            .on_click(cx.listener(move |_this, _, window, cx| {
                window.focus(&focus_click);
                cx.notify();
            }))
            .on_key_down(cx.listener(Self::on_source_key))
            .child(field_text);
        let add_row = div()
            .flex()
            .gap_2()
            .mt_2()
            .child(field)
            .child(Self::button(
                cx,
                "source-add",
                "Add",
                ACCENT,
                BG,
                |this, _, _, cx| {
                    this.submit_source();
                    cx.notify();
                },
            ))
            .child(Self::button(
                cx,
                "source-pick",
                "Choose Folder…",
                MUTED,
                FG,
                |_this, _, _, cx| {
                    Self::pick_source_folder(cx);
                },
            ));
        card.child(add_row).child(Self::hint(
            "CLI: limnium --daemon schedule --source <dir> · --remove-source <dir>".to_string(),
        ))
    }

    fn settings_retention_card(settings: &Settings) -> Div {
        let configured = settings.schedule.retention.is_some();
        let retention = settings
            .schedule
            .retention
            .as_deref()
            .unwrap_or("none configured");
        Self::panel("Retention")
            .flex_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(glyph(
                        Glyph::Clock,
                        if configured { ACCENT } else { FG_FAINT },
                        16.,
                    ))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(if configured { FG } else { FG_MUTED })
                            .child(retention.to_string()),
                    ),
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
                    .items_center()
                    .justify_between()
                    .rounded_lg()
                    .px_4()
                    .py(px(9.))
                    .bg(dim(BG, 0.4))
                    .border_1()
                    .border_color(BORDER)
                    .text_size(px(13.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(dot(tier_color(&row.tier), 8.))
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(FG)
                                    .child(row.provider.clone()),
                            )
                            .child(Self::chip(&row.tier, tier_color(&row.tier))),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(div().text_color(FG_MUTED).child(fmt_bytes(row.bytes)))
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(FG)
                                    .child(format!("${:.2}/mo", row.month_cost_usd)),
                            ),
                    ),
            );
        }
        card.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .rounded_lg()
                .px_4()
                .py_3()
                .bg(dim(ACCENT, 0.07))
                .border_1()
                .border_color(dim(ACCENT, 0.22))
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(FG_MUTED)
                        .child("Projected this month"),
                )
                .child(
                    div()
                        .text_size(px(16.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(FG)
                        .child(format!("${:.2}/mo", settings.projected_month_usd)),
                ),
        )
        .child(Self::hint(format!(
            "cold restore ${:.2}/TB · CLI: limnium costs",
            settings.cold_restore_per_tb_usd
        )))
    }

    fn settings_daemon_card(settings: &Settings, offline: bool) -> Div {
        let (tone, label) = if offline {
            (WARN, "sample data — daemon offline")
        } else {
            (OK, "connected · live via limniumd IPC")
        };
        Self::panel("Daemon")
            .flex_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(tone, 8.))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(FG)
                            .child(label),
                    ),
            )
            .child(Self::kv_row(
                "Encryption",
                settings.encryption_profile.clone(),
            ))
            .child(Self::kv_row("Locator", settings.locator_class.clone()))
            .child(Self::kv_row(
                "Signing key",
                settings
                    .schedule
                    .signing_key
                    .clone()
                    .unwrap_or_else(|| "none".to_string()),
            ))
            .child(Self::hint("CLI: limnium daemon status".to_string()))
    }

    /// Native folder picker for Settings → Add source. GPUI relays the
    /// modal result asynchronously over a oneshot channel; the spawned
    /// future updates the view on the entity and notifies. Cancelling the
    /// modal is a silent no-op; platform errors surface as a toast.
    fn pick_source_folder(cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(PICK_SOURCE_PROMPT.into()),
        });
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(paths))) => {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |this, cx| {
                        this.apply_picked_source(&path);
                        cx.notify();
                    });
                }
            }
            Ok(Err(error)) => {
                let _ = this.update(cx, |this, cx| {
                    this.toast = Some(format!("Folder picker failed: {error}").into());
                    cx.notify();
                });
            }
            Ok(Ok(None)) | Err(_) => {}
        })
        .detach();
    }

    /// Apply a folder chosen in the native picker to the add-source flow:
    /// put it in the manual path field and submit it (the manual text
    /// input remains the fallback when the daemon is offline).
    fn apply_picked_source(&mut self, path: &Path) {
        self.source_input = path.display().to_string();
        self.submit_source();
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
        let subtitle = self.screen.subtitle();
        let status = self.client.status();
        let (state_label, dot_color, _) = Self::status_sentence(&status);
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
            .gap_5()
            .child(
                div()
                    .flex()
                    .items_end()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(26.))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(FG)
                                    .child(title.to_string()),
                            )
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .text_color(FG_MUTED)
                                    .child(subtitle.to_string()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .rounded_full()
                                    .px_3()
                                    .py(px(5.))
                                    .bg(card_bg())
                                    .border_1()
                                    .border_color(BORDER)
                                    .child(dot(dot_color, 7.))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(FG_SOFT)
                                            .child(state_label.to_string()),
                                    ),
                            )
                            .child(
                                div()
                                    .rounded_full()
                                    .px_3()
                                    .py(px(5.))
                                    .bg(card_bg())
                                    .border_1()
                                    .border_color(BORDER)
                                    .text_size(px(11.))
                                    .text_color(FG_FAINT)
                                    .child(if self.client.offline() {
                                        "Sample data"
                                    } else {
                                        "Live"
                                    }),
                            ),
                    ),
            )
            .child(body)
    }
}

impl Render for LimniumApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // The shell root is the keyboard-focus fallback: make sure some
        // live element owns focus so app shortcuts always dispatch.
        if window.focused(cx).is_none() {
            window.focus(&self.root_focus);
        }
        let screen = div()
            .id("screen-scroll")
            .flex_grow()
            .h_full()
            .overflow_y_scroll()
            .px_8()
            .py_6()
            .child(self.render_screen(cx));
        div()
            .id("app-root")
            .track_focus(&self.root_focus)
            .on_key_down(cx.listener(Self::on_app_key))
            .relative()
            .flex()
            .size_full()
            .bg(backdrop())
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

/// Decorative calm-water ripples for the Overview hero.
fn lake_ripples() -> Div {
    div()
        .absolute()
        .right(px(16.))
        .top(px(2.))
        .size(px(220.))
        .child(
            gpui::canvas(
                move |_, _, _| {},
                move |bounds, (), window, _cx| {
                    let ox = f64::from(bounds.origin.x) as f32;
                    let oy = f64::from(bounds.origin.y) as f32;
                    let cx = ox + f64::from(bounds.size.width) as f32 * 0.62;
                    let cy = oy + f64::from(bounds.size.height) as f32 * 0.5;
                    for (i, r) in [18.0_f32, 36.0, 56.0, 78.0, 102.0, 128.0]
                        .iter()
                        .enumerate()
                    {
                        let alpha = (0.22 - i as f32 * 0.032).max(0.035);
                        let rad = point(px(*r), px(*r));
                        let mut b = PathBuilder::stroke(px(1.2));
                        b.move_to(point(px(cx - r), px(cy)));
                        b.arc_to(rad, px(0.0), false, true, point(px(cx + r), px(cy)));
                        if let Ok(path) = b.build() {
                            window.paint_path(path, dim(ACCENT, alpha));
                        }
                    }
                },
            )
            .size(px(220.)),
        )
}

/// Empty-state overlay for charts: icon, title, one-line hint.
fn empty_state(icon: Glyph, title: &str, sub: &str) -> Div {
    div()
        .absolute()
        .inset_0()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_2()
        .child(glyph(icon, FG_FAINT, 26.))
        .child(
            div()
                .text_size(px(13.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(FG_SOFT)
                .child(title.to_string()),
        )
        .child(
            div()
                .text_size(px(11.5))
                .text_color(FG_MUTED)
                .child(sub.to_string()),
        )
}

fn nav_glyph(screen: Screen) -> Glyph {
    match screen {
        Screen::Overview => Glyph::Overview,
        Screen::Timeline => Glyph::Timeline,
        Screen::Explorer => Glyph::Explorer,
        Screen::Restore => Glyph::Restore,
        Screen::Review => Glyph::Review,
        Screen::Costs => Glyph::Costs,
        Screen::Settings => Glyph::Settings,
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
