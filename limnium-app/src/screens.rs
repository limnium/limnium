//! The application shell: sidebar navigation and all screens from
//! docs/design/app-ux.md, fed by a `VaultClient` (`MockClient` today).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use gpui::{
    div, point, prelude::*, px, relative, size, AnyWindowHandle, App, Bounds, ClickEvent,
    ClipboardItem, Context, CursorStyle, Div, Entity, FocusHandle, FontWeight, IntoElement,
    KeyDownEvent, MouseMoveEvent, PathBuilder, PathPromptOptions, Pixels, Rgba, SharedString,
    Subscription, Timer, TitlebarOptions, Window, WindowAppearance, WindowBounds, WindowOptions,
};

use crate::ai_ui::{
    self, AiAskField, AiAskForm, AiConfigField, AiConfigForm, AiConfigStatus, AiConversation,
    AiOrganizeField, AiOrganizeFlow, AiStreamBuffer,
};
use crate::drill_ui::ReportFormat;
use crate::duplicates_ui::{self, DuplicatesField, DuplicatesForm};
use crate::exclusions_ui::{ExclusionField, ExclusionsForm};
use crate::geometry::{
    fmt_bytes, fmt_count, fmt_day_label, fmt_short_timestamp, fmt_timestamp, reduction_ratio,
    sunburst_center_hit, sunburst_hit, truncate_to_width,
};
use crate::holds_ui;
use crate::junk_ui::{self, JunkField, JunkForm};
use crate::model::{
    expand_home, rpo_literal, AiAskStreamEvent, AiConfigView, CleanupFlow, CloudSyncScheduleUpdate,
    Decisions, DrillRequest, Health, NodeKind, Outcome, Policy, PolicyInfo, Provenance,
    ProviderField, ProviderForm, ProviderKind, RestoreListing, ReviewCluster, ReviewSummary,
    Screen, Settings, SnapshotInfo, TreeNode, Variant, VaultClient, VaultStatus, RPO_CHOICES,
};
use crate::onboarding::{
    finish_onboarding, probe_vault, reopen_onboarding, should_show_onboarding, skip_onboarding,
    OnboardingStep, VaultProbe,
};
use crate::plan::{
    edit_path_input, normalize_restore_destination, original_location_warning,
    original_restore_root, original_source_root, resolve_restore_root, restore_selection,
    safe_restore_destination, PathInputEdit, RestoreConflict, RestoreSelection,
};
use crate::prefs::AppPrefs;
use crate::recovery_media_ui::{self, RecoveryMediaField, RecoveryMediaFlow};
use crate::search_ui::{SearchField, SearchForm};
use crate::shortcuts::{shortcut_for, KeyChord, Shortcut};
use crate::space_ui::{self, SpaceField, SpaceForm, SpaceSubmit};
use crate::statusbar::StatusAction;
use crate::theme::{
    self, accent_gradient, backdrop, card_bg, dim, hero_bg, AppearancePref, MIN_HIT,
};
use crate::widgets::{
    donut, dot, empty_card, glyph, icon_badge, logo, meter, notice, paint, paint_timeline,
    partition_segments, progress_bar, ring, stacked_bar, tabular, timeline_hit, Glyph,
    SunburstStyle, TimelinePoint, SUN_SIZE,
};
use limnium_cli::i18n::{self, keys as i18n_keys, Locale};

const PICK_SPACE_PROMPT: &str = "Choose Folder or Volume to Scan";
const PICK_DUPLICATES_PROMPT: &str = "Choose Folders to Scan";
const PICK_JUNK_PROMPT: &str = "Choose Folder or Volume to Scan for Junk";
/// How often the app polls daemon alert history for new native notifications.
const ALERT_POLL_INTERVAL_SECS: u64 = 15;
/// How often the app drains menu-bar actions and refreshes the status item.
const STATUS_POLL_INTERVAL_SECS: u64 = 1;
/// How often the app checks for an activation request from a second
/// launch (#164).
const ACTIVATION_POLL_MILLIS: u64 = 500;
/// How often the UI task drains streamed Q&A deltas from the
/// background IPC thread.
const AI_ASK_STREAM_POLL_MILLIS: u64 = 25;

/// Open the main application window with `entity` as its root view.
/// Used at startup and to reopen the window after it was closed (Dock
/// click, Finder activation, or the menu-bar Open action).
#[must_use]
pub fn open_app_window(cx: &mut App, entity: Entity<LimniumApp>) -> Option<AnyWindowHandle> {
    let bounds = Bounds::centered(None, size(px(1180.), px(760.)), cx);
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Limnium".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            move |_, _| entity,
        )
        .ok()?;
    Some(handle.into())
}

/// Keyboard hint shown in the status bar (macOS shows ⌘, elsewhere Ctrl).
fn keyboard_hint(locale: Locale) -> &'static str {
    if cfg!(target_os = "macos") {
        i18n::tr(locale, i18n_keys::APP_KEYBOARD_HINT_MAC)
    } else {
        i18n::tr(locale, i18n_keys::APP_KEYBOARD_HINT_OTHER)
    }
}

/// Platform wording for revealing a restored preview copy.
fn reveal_label() -> &'static str {
    if cfg!(target_os = "macos") {
        "Reveal in Finder"
    } else {
        "Show in file manager"
    }
}

/// Platform-appropriate toast wording (macOS mentions System Settings and
/// the notification permission prompt; other platforms do not).
fn platform_toast(macos: &'static str, other: &'static str) -> &'static str {
    if cfg!(target_os = "macos") {
        macos
    } else {
        other
    }
}

/// Mutable state of the first-run onboarding wizard (#91).
struct OnboardingUi {
    step: OnboardingStep,
    vault_input: String,
    source_input: String,
    identity_input: String,
    rpo_secs: u64,
    /// `(ok, message)` inline feedback for the current step.
    message: Option<(bool, String)>,
}

impl OnboardingUi {
    fn new(vault_dir: &Path) -> Self {
        let rpo_secs = limnium_cli::config::DaemonConfig::load(vault_dir)
            .map_or(300, |config| config.rpo_secs);
        Self {
            step: OnboardingStep::Vault,
            vault_input: vault_dir.display().to_string(),
            source_input: String::new(),
            identity_input: limnium_cli::setup::default_identity_path()
                .display()
                .to_string(),
            rpo_secs,
            message: None,
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
pub struct LimniumApp {
    client: Box<dyn VaultClient>,
    screen: Screen,
    /// Active vault directory (default, `$LIMNIUM_VAULT`, saved pref, or
    /// chosen in onboarding).
    vault_dir: PathBuf,
    prefs: AppPrefs,
    /// Active interface locale (CLI flag > env > prefs > system > EN).
    locale: Locale,
    /// The first-run wizard while it is open.
    onboarding: Option<OnboardingUi>,
    tl_file_mode: bool,
    tl_path: Option<String>,
    tl_selected: Option<usize>,
    /// Timeline: hovered dot index (pointer readout).
    timeline_hover: Option<usize>,
    /// Last painted timeline chart bounds, for pointer hit-testing.
    timeline_bounds: Rc<RefCell<Option<Bounds<Pixels>>>>,
    explorer_physical: bool,
    /// Explorer third pane: live disk / space explorer (#95, #110).
    explorer_live: bool,
    explorer_path: Vec<usize>,
    /// Explorer sunburst: hovered segment index in the current partition.
    explorer_hover: Option<usize>,
    /// Explorer sunburst: colour arcs by change (new vs carried) instead of kind.
    explorer_color_change: bool,
    /// Last painted sunburst bounds, for pointer hit-testing.
    explorer_bounds: Rc<RefCell<Option<Bounds<Pixels>>>>,
    restore_snapshot: Option<u64>,
    restore_selected: BTreeSet<usize>,
    restore_sheet: bool,
    restore_result: Option<String>,
    /// User-chosen restore destination (`None` = deterministic default
    /// `<home>/Limnium Restore/snapshot-<seq>`).
    restore_dest: Option<PathBuf>,
    restore_dest_input: String,
    restore_dest_focus: FocusHandle,
    /// Error from an invalid/unsafe "Restore to original location"
    /// attempt; the destination fell back to the deterministic default.
    restore_dest_error: Option<String>,
    /// Conflict handling forwarded as `VaultClient::restore(.., overwrite)`.
    restore_conflict: RestoreConflict,
    source_input: String,
    source_focus: FocusHandle,
    /// Settings → Backup exclusions editor (#157).
    exclusions_form: ExclusionsForm,
    exclusions_focus: [FocusHandle; 3],
    exclusions_error: Option<String>,
    exclusions_loaded: bool,
    /// Alert webhook URL input (Settings → Alerts).
    webhook_input: String,
    webhook_focus: FocusHandle,
    /// Deduplication ledger for native OS alert notifications (#91).
    native_alerts: crate::notify::AlertTracker,
    /// Last display pushed to the menu-bar extra / Linux tray; avoids redundant
    /// shim updates when neither status nor progress changed.
    last_status_display: Option<crate::statusbar::StatusDisplay>,
    /// Root window handle captured on first render; used by the Windows tray
    /// `Open` action to restore and foreground the app window.
    window_handle: Option<AnyWindowHandle>,
    /// Last OS window appearance reported by GPUI; combined with
    /// `prefs.appearance` to resolve the active palette (#156).
    os_appearance: WindowAppearance,
    /// Window whose appearance observer is currently installed.
    appearance_window: Option<AnyWindowHandle>,
    /// Keeps the window-appearance observer alive across renders.
    appearance_subscription: Option<Subscription>,
    /// Settings → Providers setup form state (#90).
    provider_form: ProviderForm,
    provider_editing: bool,
    provider_active_field: ProviderField,
    provider_focus: FocusHandle,
    /// Shared text-input focus for the onboarding wizard.
    wizard_focus: FocusHandle,
    /// Diagnostics panel cache (#107): collected on first Settings open
    /// or when Refresh/Export runs.
    diag_panel: Option<limnium_core::DiagnosticsBundle>,
    diag_attempted: bool,
    /// Settings → Background protection: cached daemon service state.
    service_status: Option<crate::service_ui::ServiceStatus>,
    /// Settings → Finder integration: cached File Provider domain status.
    finder_status: Option<crate::file_provider_domain::DomainStatus>,
    /// Shell-level focus fallback so app shortcuts keep working even
    /// when the previously focused control disappears on navigation.
    root_focus: FocusHandle,
    nav_focus: [FocusHandle; 8],
    /// Snapshot-wide search / time-travel state (#113).
    search_form: SearchForm,
    search_focus: FocusHandle,
    search_filter_focus: [FocusHandle; 6],
    search_report: Option<limnium_core::SearchReport>,
    search_error: Option<String>,
    search_selected: Option<usize>,
    history_report: Option<limnium_core::PathHistoryReport>,
    history_error: Option<String>,
    diff_report: Option<limnium_core::DiffReport>,
    diff_error: Option<String>,
    preview_result: Option<String>,
    /// Live disk / space explorer state (#95, #110).
    space_form: SpaceForm,
    space_focus: [FocusHandle; 19],
    space_scan_report: Option<limnium_core::space::SpaceScanReport>,
    space_scan_error: Option<String>,
    /// True when `space_scan_report` came from the opt-in administrator
    /// ("Scan as administrator…") flow (#160); reset by normal scans.
    space_scan_elevated: bool,
    space_snapshot_report: Option<limnium_core::space::SpaceScanReport>,
    space_snapshot_error: Option<String>,
    space_history_report: Option<limnium_core::space::HistoryReport>,
    space_history_error: Option<String>,
    space_diff_report: Option<limnium_core::space::TimeTravelReport>,
    space_diff_error: Option<String>,
    space_reclaim_report: Option<limnium_core::space::ReclaimReport>,
    space_reclaim_error: Option<String>,
    /// Live disk safe-cleanup flow (plan → confirm → execute → undo).
    space_cleanup: CleanupFlow,
    /// Live duplicates scan panel state (#96, #111).
    duplicates_form: DuplicatesForm,
    duplicates_focus: [FocusHandle; 8],
    /// Review → live duplicates: advanced filters disclosure.
    duplicates_filters_open: bool,
    duplicates_report: Option<limnium_core::duplicates::DuplicateReport>,
    duplicates_error: Option<String>,
    duplicates_keeps: BTreeMap<String, String>,
    duplicates_preview_policy: limnium_core::duplicates::DuplicatePolicy,
    /// Duplicates exact-only safe-cleanup flow.
    duplicates_cleanup: CleanupFlow,
    /// Review → smart junk scan state (#158).
    junk_form: JunkForm,
    junk_focus: [FocusHandle; 5],
    junk_report: Option<limnium_core::junk::JunkReport>,
    junk_error: Option<String>,
    junk_cleanup: CleanupFlow,
    /// Advisory AI duplicate review state (read-only; never mutates).
    ai_dup_report: Option<limnium_core::ai::AiDuplicateReviewReport>,
    ai_dup_error: Option<String>,
    /// Settings → AI assistant config card state.
    ai_config_view: Option<AiConfigView>,
    ai_config_loaded: bool,
    ai_config_form: AiConfigForm,
    ai_config_focus: [FocusHandle; 4],
    ai_config_error: Option<String>,
    ai_test_report: Option<limnium_core::ai::AiTestReport>,
    ai_test_error: Option<String>,
    /// Settings → AI assistant read-only Q&A panel state.
    ai_ask_form: AiAskForm,
    ai_ask_focus: [FocusHandle; 2],
    ai_ask_report: Option<limnium_core::ai::AiAskReport>,
    ai_ask_error: Option<String>,
    /// Bounded in-memory Q&A transcript (prior turns sent with each ask).
    ai_ask_conversation: AiConversation,
    /// In-flight streamed Q&A answer state (generation-gated buffer).
    ai_ask_stream: AiStreamBuffer,
    /// AI folder organizer flow (plan → exact-id confirm → apply → undo).
    ai_organize: AiOrganizeFlow,
    ai_organize_focus: [FocusHandle; 2],
    /// Settings → Bootable recovery media flow (plan → exact-id confirm →
    /// write → verify). Nothing is written until the plan id is typed.
    recovery_media: RecoveryMediaFlow,
    recovery_media_focus: [FocusHandle; 4],
    /// Last restore-drill report (app-local store) + export format (#112).
    drill_report: Option<limnium_core::DrillReport>,
    drill_error: Option<String>,
    drill_format: ReportFormat,
    decisions: Decisions,
    /// Policy screen: confirmation step before applying the resolved policy.
    policy_confirm: bool,
    /// Policy screen: legal holds panel state (#115).
    holds_input: String,
    holds_dry_run: bool,
    holds_focus: FocusHandle,
    holds_view: Option<holds_ui::HoldsView>,
    holds_error: Option<String>,
    holds_loaded: bool,
    toast: Option<SharedString>,
    /// ⌘K command palette overlay state (#163).
    palette_open: bool,
    palette_query: String,
    palette_selected: usize,
}

#[derive(Clone, Copy)]
enum ModePane {
    Timeline,
    Explorer,
    ExplorerLive,
}

/// Which live panel owns a safe-cleanup flow.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CleanupWhich {
    Space,
    Duplicates,
    Junk,
}

/// Tone class for the Settings → Finder integration status line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FinderStatusTone {
    Ok,
    Muted,
    Warn,
}

impl CleanupWhich {
    const fn key(self) -> &'static str {
        match self {
            Self::Space => "space",
            Self::Duplicates => "dups",
            Self::Junk => "junk",
        }
    }
}

/// What a search-result preview copy is handed to (#113).
#[derive(Clone, Copy)]
enum PreviewAction {
    Reveal,
    Open,
}

impl LimniumApp {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self::new_with_locale(cx, None)
    }

    /// Construct the shell with an optional `--locale` CLI override.
    #[allow(clippy::too_many_lines)]
    pub fn new_with_locale(cx: &mut Context<Self>, cli_locale: Option<&str>) -> Self {
        let prefs = AppPrefs::load();
        let locale = i18n::resolve_app_locale(cli_locale, prefs.locale.as_deref());
        let vault_dir = crate::client::resolve_vault_dir(prefs.vault_path.as_deref());
        let client = crate::client::connect_vault(&vault_dir);
        let probe = probe_vault(&vault_dir, !client.offline());
        let show_onboarding = should_show_onboarding(&prefs, &probe);
        let screen = std::env::var("LIMNIUM_START_SCREEN")
            .ok()
            .and_then(|key| Screen::from_key(&key))
            .unwrap_or(Screen::Overview);
        let root_focus = cx.focus_handle();
        let nav_focus = std::array::from_fn(|_| cx.focus_handle().tab_stop(true));
        let source_focus = cx.focus_handle().tab_stop(true);
        let exclusions_focus: [FocusHandle; 3] =
            std::array::from_fn(|_| cx.focus_handle().tab_stop(true));
        let webhook_focus = cx.focus_handle().tab_stop(true);
        let provider_focus = cx.focus_handle().tab_stop(true);
        let holds_focus = cx.focus_handle().tab_stop(true);
        let wizard_focus = cx.focus_handle().tab_stop(true);
        let restore_dest_focus = cx.focus_handle().tab_stop(true);
        let search_focus = cx.focus_handle().tab_stop(true);
        let search_filter_focus: [FocusHandle; 6] =
            std::array::from_fn(|_| cx.focus_handle().tab_stop(true));
        let space_focus: [FocusHandle; 19] =
            std::array::from_fn(|_| cx.focus_handle().tab_stop(true));
        let duplicates_focus: [FocusHandle; 8] =
            std::array::from_fn(|_| cx.focus_handle().tab_stop(true));
        let ai_config_focus: [FocusHandle; 4] =
            std::array::from_fn(|_| cx.focus_handle().tab_stop(true));
        let ai_ask_focus: [FocusHandle; 2] =
            std::array::from_fn(|_| cx.focus_handle().tab_stop(true));
        let ai_organize_focus: [FocusHandle; 2] =
            std::array::from_fn(|_| cx.focus_handle().tab_stop(true));
        let recovery_media_focus: [FocusHandle; 4] =
            std::array::from_fn(|_| cx.focus_handle().tab_stop(true));
        let drill_report = crate::drill_ui::load_last_drill(&vault_dir);
        let onboarding = show_onboarding.then(|| OnboardingUi::new(&vault_dir));
        let mut native_alerts = crate::notify::AlertTracker::default();
        if !client.offline() {
            let existing = client.notifications();
            native_alerts.baseline(&existing.alerts);
        }
        let os_appearance = cx.window_appearance();
        theme::apply(prefs.appearance, os_appearance);
        let mut app = Self {
            client,
            screen,
            vault_dir,
            prefs,
            locale,
            onboarding,
            tl_file_mode: false,
            tl_path: None,
            tl_selected: None,
            timeline_hover: None,
            timeline_bounds: Rc::new(RefCell::new(None)),
            explorer_physical: false,
            explorer_live: false,
            explorer_path: Vec::new(),
            explorer_hover: None,
            explorer_color_change: false,
            explorer_bounds: Rc::new(RefCell::new(None)),
            restore_snapshot: None,
            restore_selected: BTreeSet::new(),
            restore_sheet: false,
            restore_result: None,
            restore_dest: None,
            restore_dest_input: String::new(),
            restore_dest_focus,
            restore_dest_error: None,
            restore_conflict: RestoreConflict::default(),
            source_input: String::new(),
            source_focus,
            exclusions_form: ExclusionsForm::default(),
            exclusions_focus,
            exclusions_error: None,
            exclusions_loaded: false,
            webhook_input: String::new(),
            webhook_focus,
            native_alerts,
            last_status_display: None,
            provider_form: ProviderForm::default(),
            provider_editing: false,
            provider_active_field: ProviderField::Id,
            provider_focus,
            wizard_focus,
            diag_panel: None,
            diag_attempted: false,
            service_status: None,
            finder_status: None,
            root_focus,
            nav_focus,
            search_form: SearchForm::default(),
            search_focus,
            search_filter_focus,
            search_report: None,
            search_error: None,
            search_selected: None,
            history_report: None,
            history_error: None,
            diff_report: None,
            diff_error: None,
            preview_result: None,
            space_form: SpaceForm::default(),
            space_focus,
            space_scan_report: None,
            space_scan_error: None,
            space_scan_elevated: false,
            space_snapshot_report: None,
            space_snapshot_error: None,
            space_history_report: None,
            space_history_error: None,
            space_diff_report: None,
            space_diff_error: None,
            space_reclaim_report: None,
            space_reclaim_error: None,
            space_cleanup: CleanupFlow::default(),
            duplicates_form: DuplicatesForm::default(),
            duplicates_focus,
            duplicates_filters_open: false,
            duplicates_report: None,
            duplicates_error: None,
            duplicates_keeps: BTreeMap::new(),
            duplicates_preview_policy: limnium_core::duplicates::DuplicatePolicy::NewestWins,
            duplicates_cleanup: CleanupFlow::default(),
            junk_form: JunkForm::default(),
            junk_focus: std::array::from_fn(|_| cx.focus_handle().tab_stop(true)),
            junk_report: None,
            junk_error: None,
            junk_cleanup: CleanupFlow::default(),
            ai_dup_report: None,
            ai_dup_error: None,
            ai_config_view: None,
            ai_config_loaded: false,
            ai_config_form: AiConfigForm::default(),
            ai_config_focus,
            ai_config_error: None,
            ai_test_report: None,
            ai_test_error: None,
            ai_ask_form: AiAskForm::default(),
            ai_ask_focus,
            ai_ask_report: None,
            ai_ask_error: None,
            ai_ask_conversation: AiConversation::default(),
            ai_ask_stream: AiStreamBuffer::default(),
            ai_organize: AiOrganizeFlow::default(),
            ai_organize_focus,
            recovery_media: RecoveryMediaFlow::default(),
            recovery_media_focus,
            drill_report,
            drill_error: None,
            drill_format: ReportFormat::Json,
            decisions: BTreeMap::new(),
            policy_confirm: false,
            holds_input: String::new(),
            holds_dry_run: false,
            holds_focus,
            holds_view: None,
            holds_error: None,
            holds_loaded: false,
            toast: None,
            palette_open: false,
            palette_query: String::new(),
            palette_selected: 0,
            window_handle: None,
            os_appearance,
            appearance_window: None,
            appearance_subscription: None,
        };
        if !app.client.offline() && crate::notify::runtime_status().is_active() {
            Self::spawn_alert_poll(cx);
        }
        if crate::statusbar::runtime_status().is_active() {
            if app.prefs.menu_bar_status && crate::statusbar::set_enabled(true).is_ok() {
                let status = app.client.status();
                app.apply_statusbar_display(&status);
            }
            Self::spawn_status_poll(cx);
        }
        if app.prefs.menu_bar_only && crate::statusbar::runtime_status().is_active() {
            let _ = crate::statusbar::set_dock_visible(false);
        }
        if app.prefs.launch_at_login {
            let _ = crate::login_item::set_launch_at_login(true);
        }
        Self::spawn_activation_poll(cx);
        app
    }

    /// Poll for a show request from a second launch (#164) and for
    /// OS-delivered `limnium://` deep links (#163).
    fn spawn_activation_poll(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            Timer::after(Duration::from_millis(ACTIVATION_POLL_MILLIS)).await;
            let show = crate::single_instance::take_show_request();
            let links = crate::deeplink::take_pending();
            if !show && links.is_empty() {
                continue;
            }
            let updated = this.update(cx, |this, cx| {
                this.show_main_window(cx);
                this.apply_deep_links(&links);
                cx.notify();
            });
            if updated.is_err() {
                break;
            }
        })
        .detach();
    }

    /// Apply queued `limnium://` deep links (#163).
    fn apply_deep_links(&mut self, links: &[String]) {
        for url in links {
            match crate::deeplink::parse(url) {
                crate::deeplink::DeepLink::Screen(screen) => {
                    self.screen = screen;
                    self.restore_sheet = false;
                    self.palette_open = false;
                    if screen == Screen::Settings {
                        self.refresh_finder_status();
                    }
                }
                crate::deeplink::DeepLink::Backup => {
                    let outcome = self.client.trigger_backup();
                    let offline = i18n::tr(self.locale, i18n_keys::MESSAGE_CONNECT_BACKUP);
                    self.toast = Some(outcome_message(outcome, offline).into());
                }
                crate::deeplink::DeepLink::Pause => {
                    let outcome = self.client.set_schedule_paused(true);
                    self.toast = Some(
                        outcome_message(
                            outcome,
                            "Connect to limniumd to pause scheduled snapshots",
                        )
                        .into(),
                    );
                }
                crate::deeplink::DeepLink::Resume => {
                    let outcome = self.client.set_schedule_paused(false);
                    self.toast = Some(
                        outcome_message(
                            outcome,
                            "Connect to limniumd to resume scheduled snapshots",
                        )
                        .into(),
                    );
                }
                crate::deeplink::DeepLink::Unknown(raw) => {
                    self.toast = Some(format!("Unsupported Limnium link: {raw}").into());
                }
            }
        }
    }

    /// Keyboard handling while the ⌘K command palette is open (#163).
    fn on_palette_key(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) {
        let keystroke = &event.keystroke;
        let modifiers = &keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        match keystroke.key.as_str() {
            "escape" => {
                self.palette_open = false;
                cx.notify();
            }
            "enter" => {
                self.execute_palette_selected(cx);
            }
            "up" => {
                let len = self.palette_matches().len();
                self.palette_selected =
                    crate::palette::move_selection(self.palette_selected, len, -1);
                cx.notify();
            }
            "down" => {
                let len = self.palette_matches().len();
                self.palette_selected =
                    crate::palette::move_selection(self.palette_selected, len, 1);
                cx.notify();
            }
            "backspace" if !modified => {
                self.palette_query.pop();
                self.palette_selected = 0;
                cx.notify();
            }
            _ if !modified => {
                if let Some(ch) = keystroke.key_char.as_deref() {
                    if ch.chars().count() == 1 && !ch.chars().any(char::is_control) {
                        self.palette_query.push_str(ch);
                        self.palette_selected = 0;
                        cx.notify();
                    }
                }
            }
            _ => {}
        }
    }

    /// Indices into the palette command list matching the current query.
    fn palette_matches(&self) -> Vec<usize> {
        let commands = crate::palette::commands(self.client.status().schedule_paused);
        crate::palette::filter(&commands, &self.palette_query)
    }

    fn execute_palette_selected(&mut self, cx: &mut Context<Self>) {
        let commands = crate::palette::commands(self.client.status().schedule_paused);
        let matches = crate::palette::filter(&commands, &self.palette_query);
        if matches.is_empty() {
            return;
        }
        let row = self.palette_selected.min(matches.len() - 1);
        let action = commands[matches[row]].action.clone();
        self.palette_open = false;
        self.palette_query.clear();
        self.palette_selected = 0;
        self.run_palette_action(&action, cx);
        cx.notify();
    }

    fn run_palette_action(
        &mut self,
        action: &crate::palette::PaletteAction,
        cx: &mut Context<Self>,
    ) {
        match action {
            crate::palette::PaletteAction::Screen(screen) => {
                self.screen = *screen;
                self.restore_sheet = false;
                if *screen == Screen::Settings {
                    self.refresh_finder_status();
                }
            }
            crate::palette::PaletteAction::Backup => {
                let outcome = self.client.trigger_backup();
                let offline = i18n::tr(self.locale, i18n_keys::MESSAGE_CONNECT_BACKUP);
                self.toast = Some(outcome_message(outcome, offline).into());
            }
            crate::palette::PaletteAction::SetPaused(paused) => {
                let outcome = self.client.set_schedule_paused(*paused);
                let offline = if *paused {
                    "Connect to limniumd to pause scheduled snapshots"
                } else {
                    "Connect to limniumd to resume scheduled snapshots"
                };
                self.toast = Some(outcome_message(outcome, offline).into());
            }
            crate::palette::PaletteAction::CheckUpdates => {
                self.screen = Screen::Settings;
                crate::updater::check_now(cx);
                self.toast = Some("Checking for updates…".into());
            }
        }
    }

    /// ⌘K command palette overlay (#163).
    #[allow(clippy::too_many_lines)]
    fn render_palette(&mut self, cx: &mut Context<Self>) -> Div {
        if !self.palette_open {
            return div();
        }
        let commands = crate::palette::commands(self.client.status().schedule_paused);
        let matches = crate::palette::filter(&commands, &self.palette_query);
        let selected = crate::palette::move_selection(self.palette_selected, matches.len(), 0);
        let mut list = div().flex().flex_col().gap_1();
        for (row, &index) in matches.iter().enumerate() {
            let command = &commands[index];
            let label = command.label.clone();
            let action = command.action.clone();
            let active = row == selected;
            list = list.child(
                div()
                    .id(SharedString::from(format!("palette-item-{index}")))
                    .focusable()
                    .tab_index(0)
                    .cursor_pointer()
                    .rounded_lg()
                    .px_3()
                    .py(px(7.))
                    .min_h(px(MIN_HIT))
                    .flex()
                    .items_center()
                    .text_size(px(12.5))
                    .bg(if active {
                        dim(theme::accent(), 0.16)
                    } else {
                        theme::card()
                    })
                    .border_1()
                    .border_color(if active {
                        dim(theme::accent(), 0.55)
                    } else {
                        theme::border()
                    })
                    .text_color(if active {
                        theme::fg()
                    } else {
                        theme::fg_soft()
                    })
                    .hover(|style| style.bg(dim(theme::accent(), 0.2)))
                    .focus(|style| style.border_color(theme::accent()).text_color(theme::fg()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.palette_open = false;
                        this.palette_query.clear();
                        this.palette_selected = 0;
                        this.run_palette_action(&action, cx);
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        if matches.is_empty() {
            list = list.child(
                div()
                    .px_3()
                    .py_2()
                    .text_size(px(12.))
                    .text_color(theme::fg_faint())
                    .child("No matching commands"),
            );
        }
        div()
            .absolute()
            .inset_0()
            .bg(theme::scrim())
            .flex()
            .justify_center()
            .child(
                div()
                    .mt(px(90.))
                    .flex()
                    .flex_col()
                    .gap_3()
                    .w(px(560.))
                    .h(px(420.))
                    .rounded_2xl()
                    .p_4()
                    .bg(card_bg())
                    .border_1()
                    .border_color(dim(theme::accent(), 0.35))
                    .shadow_lg()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .rounded_lg()
                            .px_3()
                            .py(px(8.))
                            .bg(theme::bg())
                            .border_1()
                            .border_color(theme::border_hi())
                            .text_size(px(13.))
                            .text_color(if self.palette_query.is_empty() {
                                theme::fg_faint()
                            } else {
                                theme::fg()
                            })
                            .child(if self.palette_query.is_empty() {
                                "Type a command…".to_string()
                            } else {
                                self.palette_query.clone()
                            }),
                    )
                    .child(
                        div()
                            .id("palette-list")
                            .flex()
                            .flex_col()
                            .gap_1()
                            .overflow_y_scroll()
                            .child(list),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::fg_faint())
                            .child("↑↓ move · Enter run · Esc close · ⌘K"),
                    ),
            )
    }

    /// Show the main window: reopen it when it was closed, otherwise
    /// activate every existing window and bring the app forward.
    fn show_main_window(&mut self, cx: &mut Context<Self>) {
        let windows = cx.windows();
        if windows.is_empty() {
            let entity = cx.entity();
            if let Some(handle) = open_app_window(cx, entity) {
                self.window_handle = Some(handle);
            }
        } else {
            for handle in &windows {
                let _ = handle.update(cx, |_, window, _| window.activate_window());
            }
            self.window_handle = windows.first().copied();
        }
        cx.activate(true);
    }

    /// Poll the daemon's alert history while the app runs; every new alert
    /// after the startup baseline becomes one native notification.
    fn spawn_alert_poll(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            Timer::after(Duration::from_secs(ALERT_POLL_INTERVAL_SECS)).await;
            let updated = this.update(cx, |this, cx| {
                if this.poll_native_alerts() {
                    cx.notify();
                }
            });
            if updated.is_err() {
                break;
            }
        })
        .detach();
    }

    fn poll_native_alerts(&mut self) -> bool {
        if self.client.offline() || !crate::notify::runtime_status().is_active() {
            return false;
        }
        let alerts = self.client.notifications().alerts;
        let fresh = self.native_alerts.observe(&alerts);
        let observed = !fresh.is_empty();
        if self.prefs.native_notifications {
            for notification in fresh {
                let _ = crate::notify::post_with_level(
                    &notification.title,
                    &notification.body,
                    &notification.identifier,
                    notification.level,
                );
            }
        }
        observed
    }

    /// Poll the menu-bar / tray action queue every second and keep the
    /// item's title/status/tooltip/progress in sync with `VaultStatus`.
    fn spawn_status_poll(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| loop {
            Timer::after(Duration::from_secs(STATUS_POLL_INTERVAL_SECS)).await;
            let updated = this.update(cx, |this, cx| {
                if this.poll_statusbar(cx) {
                    cx.notify();
                }
            });
            if updated.is_err() {
                break;
            }
        })
        .detach();
    }

    /// Push `status` to the menu-bar extra / tray when the pref is on and
    /// the runtime is active. Returns true when the rendered display changed.
    fn apply_statusbar_display(&mut self, status: &VaultStatus) -> bool {
        if !self.prefs.menu_bar_status || !crate::statusbar::runtime_status().is_active() {
            return false;
        }
        let display = crate::statusbar::display_for(status, status.schedule_paused);
        if self.last_status_display.as_ref() == Some(&display) {
            return false;
        }
        if crate::statusbar::update(&display).is_ok() {
            self.last_status_display = Some(display);
            true
        } else {
            false
        }
    }

    fn refresh_statusbar(&mut self) -> bool {
        if !self.prefs.menu_bar_status || !crate::statusbar::runtime_status().is_active() {
            return false;
        }
        let status = self.client.status();
        self.apply_statusbar_display(&status)
    }

    /// Dispatch one tray action: Open activates the app/window,
    /// Back Up Now rides the existing daemon `Request::Backup` path, and
    /// Pause/Resume toggles the daemon's scheduled snapshot pause.
    fn dispatch_status_action(&mut self, action: StatusAction, cx: &mut Context<Self>) -> bool {
        match action {
            StatusAction::Open => {
                self.show_main_window(cx);
                false
            }
            StatusAction::BackupNow => {
                let outcome = self.client.trigger_backup();
                self.toast = Some(
                    outcome_message(
                        outcome,
                        i18n::tr(self.locale, i18n_keys::MESSAGE_CONNECT_BACKUP),
                    )
                    .into(),
                );
                true
            }
            StatusAction::TogglePause => {
                let paused = self.client.status().schedule_paused;
                let next = !paused;
                let message = match self.client.set_schedule_paused(next) {
                    Some(outcome) => outcome.message,
                    None => {
                        "Connect to limniumd to pause or resume scheduled snapshots".to_string()
                    }
                };
                self.toast = Some(message.into());
                true
            }
            StatusAction::PauseOneHour => {
                let until = limnium_core::now_ms().saturating_add(3_600_000);
                let message = match self.client.set_schedule_paused_until(until) {
                    Some(outcome) => outcome.message,
                    None => "Connect to limniumd to pause scheduled snapshots".to_string(),
                };
                self.toast = Some(message.into());
                true
            }
            StatusAction::PauseUntilTomorrow => {
                let now = limnium_core::now_ms();
                let until = (now / 86_400_000 + 1) * 86_400_000;
                let message = match self.client.set_schedule_paused_until(until) {
                    Some(outcome) => outcome.message,
                    None => "Connect to limniumd to pause scheduled snapshots".to_string(),
                };
                self.toast = Some(message.into());
                true
            }
            StatusAction::Quit => {
                cx.quit();
                false
            }
        }
    }

    fn poll_statusbar(&mut self, cx: &mut Context<Self>) -> bool {
        if !self.prefs.menu_bar_status || !crate::statusbar::runtime_status().is_active() {
            return false;
        }
        let mut changed = false;
        let actions = crate::statusbar::drain_actions(
            crate::statusbar::take_action,
            crate::statusbar::MAX_ACTIONS_PER_POLL,
        );
        for action in actions {
            changed |= self.dispatch_status_action(action, cx);
        }
        changed |= self.refresh_statusbar();
        changed
    }

    fn text(&self, key: &'static str) -> &'static str {
        i18n::tr(self.locale, key)
    }

    fn format_text(&self, key: &'static str, args: &[(&str, &str)]) -> String {
        i18n::format(self.locale, key, args)
    }

    /// Switch the interface language at runtime and remember the choice
    /// in app preferences. Layout is re-rendered on the next `cx.notify()`.
    pub fn set_locale(&mut self, locale: Locale) {
        self.locale = locale;
        self.prefs.locale = Some(locale.code().to_string());
        let _ = self.prefs.save();
    }

    /// Switch the interface appearance (Settings → Appearance, #156) and
    /// remember the choice in app preferences. The resolved palette is
    /// applied immediately; the next `cx.notify()` re-renders the shell.
    pub fn set_appearance(&mut self, appearance: AppearancePref) {
        self.prefs.appearance = appearance;
        let _ = self.prefs.save();
        theme::apply(appearance, self.os_appearance);
    }

    // ----- shared bits -------------------------------------------------

    fn button(
        cx: &Context<Self>,
        id: impl Into<SharedString>,
        label: impl Into<String>,
        bg: Rgba,
        _fg: Rgba,
        on_click: impl Fn(&mut Self, &ClickEvent, &mut Window, &mut Context<Self>) + 'static,
    ) -> impl IntoElement {
        let primary = bg == theme::accent();
        let base = div()
            .id(id.into())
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
            .child(label.into());
        if primary {
            base.bg(accent_gradient())
                .text_color(theme::bg())
                .border_1()
                .border_color(dim(theme::fg(), 0.18))
                .shadow_md()
                .hover(|s| s.opacity(0.92))
                .focus(|s| s.border_color(theme::fg()))
        } else if bg == theme::danger() {
            base.bg(dim(theme::danger(), 0.14))
                .text_color(theme::danger())
                .border_1()
                .border_color(dim(theme::danger(), 0.42))
                .hover(|s| s.bg(dim(theme::danger(), 0.22)))
                .focus(|s| s.border_color(theme::accent()))
        } else {
            base.bg(theme::muted())
                .text_color(theme::fg_soft())
                .border_1()
                .border_color(theme::border_hi())
                .hover(|s| s.bg(theme::muted_hi()).text_color(theme::fg()))
                .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
        }
    }

    /// Non-interactive visual twin of a primary action (e.g. Restore with
    /// nothing selected): same footprint, clearly unavailable.
    fn disabled_button(label: impl Into<String>) -> Div {
        div()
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
            .bg(theme::muted())
            .text_color(theme::fg_faint())
            .border_1()
            .border_color(theme::border())
            .child(label.into())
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

    /// Chip with a leading status dot — never colour alone (P8/a11y).
    fn chip_dot(label: &str, color: Rgba) -> Div {
        div()
            .flex()
            .items_center()
            .gap_1()
            .rounded_full()
            .px_2()
            .py(px(1.5))
            .bg(dim(color, 0.12))
            .border_1()
            .border_color(dim(color, 0.28))
            .child(dot(color, 5.))
            .child(
                div()
                    .text_size(px(10.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(color)
                    .child(label.to_string()),
            )
    }

    fn section_label(text: &str) -> Div {
        div()
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .w(px(3.))
                    .h(px(12.))
                    .rounded_full()
                    .bg(theme::accent()),
            )
            .child(
                div()
                    .text_size(px(11.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_muted())
                    .child(text.to_string()),
            )
    }

    fn status_sentence(status: &VaultStatus, locale: Locale) -> (&'static str, Rgba, String) {
        if !status.online() {
            return (
                i18n::tr(locale, i18n_keys::STATUS_OFFLINE),
                theme::warn(),
                i18n::tr(locale, i18n_keys::STATUS_OFFLINE_SENTENCE).to_string(),
            );
        }
        if !status.protected || status.schedule_paused {
            return (
                i18n::tr(locale, i18n_keys::STATUS_PAUSED),
                theme::warn(),
                i18n::tr(locale, i18n_keys::STATUS_PAUSED_SENTENCE).to_string(),
            );
        }
        if status.backup_in_progress {
            return (
                i18n::tr(locale, i18n_keys::STATUS_BACKING_UP),
                theme::accent(),
                status.backup_sentence_localized(locale),
            );
        }
        match status.health() {
            Health::Good => {
                let minutes = (status.last_snapshot_secs_ago / 60).to_string();
                let next = (status.next_snapshot_secs / 60).to_string();
                (
                    i18n::tr(locale, i18n_keys::STATUS_PROTECTED),
                    theme::ok(),
                    i18n::format(
                        locale,
                        i18n_keys::STATUS_PROTECTED_SENTENCE,
                        &[("minutes", &minutes), ("next", &next)],
                    ),
                )
            }
            Health::Warn => {
                let minutes = (status.last_snapshot_secs_ago / 60).to_string();
                let rpo = (status.rpo_secs / 60).to_string();
                (
                    i18n::tr(locale, i18n_keys::STATUS_DELAYED),
                    theme::warn(),
                    i18n::format(
                        locale,
                        i18n_keys::STATUS_DELAYED_SENTENCE,
                        &[("minutes", &minutes), ("rpo", &rpo)],
                    ),
                )
            }
            Health::Bad => {
                let hours = (status.last_snapshot_secs_ago / 3600).to_string();
                (
                    i18n::tr(locale, i18n_keys::STATUS_AT_RISK),
                    theme::danger(),
                    i18n::format(
                        locale,
                        i18n_keys::STATUS_AT_RISK_SENTENCE,
                        &[("hours", &hours)],
                    ),
                )
            }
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
            .border_color(theme::border())
            .shadow_sm()
            .child(Self::section_label(title))
    }

    fn card(title: &str, lines: Vec<String>) -> Div {
        let mut col = Self::panel(title);
        for line in lines {
            if line.is_empty() {
                continue;
            }
            col = col.child(
                div()
                    .text_size(px(13.))
                    .text_color(theme::fg_soft())
                    .child(line),
            );
        }
        col
    }

    /// Generic selectable pill (search mode toggles, drill report format).
    fn toggle_pill(
        cx: &Context<Self>,
        id: impl Into<SharedString>,
        label: impl Into<String>,
        selected: bool,
        on_click: impl Fn(&mut Self, &ClickEvent, &mut Window, &mut Context<Self>) + 'static,
    ) -> impl IntoElement {
        div()
            .id(id.into())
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
            .bg(if selected {
                dim(theme::accent(), 0.16)
            } else {
                theme::card()
            })
            .border_1()
            .border_color(if selected {
                dim(theme::accent(), 0.55)
            } else {
                theme::border()
            })
            .text_color(if selected {
                theme::fg()
            } else {
                theme::fg_muted()
            })
            .hover(|s| {
                s.bg(if selected {
                    dim(theme::accent(), 0.2)
                } else {
                    theme::muted()
                })
            })
            .focus(|s| {
                s.border_color(theme::accent())
                    .text_color(theme::fg())
                    .bg(dim(theme::accent(), 0.2))
            })
            .on_click(cx.listener(move |this, ev, win, cx| on_click(this, ev, win, cx)))
            .child(label.into())
    }

    fn segmented_group(children: Vec<gpui::AnyElement>) -> Div {
        div()
            .flex()
            .items_center()
            .gap_1()
            .rounded_full()
            .bg(dim(theme::muted(), 0.55))
            .border_1()
            .border_color(theme::border())
            .p(px(2.))
            .children(children)
    }

    /// Small square icon button (timeline step arrows, carry actions).
    fn icon_button(
        cx: &Context<Self>,
        id: &'static str,
        icon: Glyph,
        on_click: impl Fn(&mut Self, &ClickEvent, &mut Window, &mut Context<Self>) + 'static,
    ) -> impl IntoElement {
        div()
            .id(id)
            .focusable()
            .tab_index(0)
            .cursor_pointer()
            .size(px(MIN_HIT))
            .flex_none()
            .rounded_lg()
            .flex()
            .items_center()
            .justify_center()
            .bg(theme::muted())
            .border_1()
            .border_color(theme::border_hi())
            .hover(|s| s.bg(theme::muted_hi()))
            .focus(|s| s.border_color(theme::accent()))
            .on_click(cx.listener(on_click))
            .child(glyph(icon, theme::fg_soft(), 14.))
    }

    /// Previous / next step button for the timeline selection.
    fn step_button(
        cx: &Context<Self>,
        id: &'static str,
        icon: Glyph,
        delta: isize,
        count: usize,
    ) -> impl IntoElement {
        Self::icon_button(cx, id, icon, move |this, _, _, cx| {
            if count == 0 {
                return;
            }
            let count_i = count as isize;
            let next = match this.tl_selected {
                None => {
                    if delta >= 0 {
                        0
                    } else {
                        count - 1
                    }
                }
                Some(current) => (current as isize + delta).rem_euclid(count_i) as usize,
            };
            this.tl_selected = Some(next.min(count - 1));
            this.timeline_hover = None;
            cx.notify();
        })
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
            .py(px(5.))
            .min_h(px(MIN_HIT))
            .flex()
            .items_center()
            .text_size(px(12.))
            .font_weight(if selected {
                FontWeight::SEMIBOLD
            } else {
                FontWeight::MEDIUM
            })
            .bg(if selected {
                dim(theme::accent(), 0.18)
            } else {
                dim(theme::accent(), 0.0)
            })
            .border_1()
            .border_color(if selected {
                dim(theme::accent(), 0.55)
            } else {
                dim(theme::accent(), 0.0)
            })
            .text_color(if selected {
                theme::fg()
            } else {
                theme::fg_muted()
            })
            .hover(|s| {
                s.bg(if selected {
                    dim(theme::accent(), 0.22)
                } else {
                    theme::muted()
                })
                .text_color(theme::fg())
            })
            .focus(|s| {
                s.border_color(theme::accent())
                    .text_color(theme::fg())
                    .bg(dim(theme::accent(), 0.2))
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                match pane {
                    ModePane::Timeline => this.tl_file_mode = value,
                    ModePane::Explorer => {
                        this.explorer_physical = value;
                        this.explorer_live = false;
                    }
                    ModePane::ExplorerLive => {
                        this.explorer_physical = false;
                        this.explorer_live = true;
                    }
                }
                this.tl_selected = None;
                this.timeline_hover = None;
                this.explorer_hover = None;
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
            self.timeline_hover = None;
            self.explorer_hover = None;
            if screen == Screen::Settings {
                self.refresh_finder_status();
            }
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
    /// a toast, then the search form/results (#113). Returns `true` when
    /// something was dismissed.
    fn dismiss_top_layer(&mut self) -> bool {
        if self.palette_open {
            self.palette_open = false;
            return true;
        }
        if self.restore_sheet {
            self.restore_sheet = false;
            return true;
        }
        if self.toast.take().is_some() {
            return true;
        }
        if self.search_has_state() {
            self.reset_search();
            return true;
        }
        if self.space_has_state() {
            self.reset_space();
            return true;
        }
        if self.duplicates_has_state() {
            self.reset_duplicates();
            return true;
        }
        false
    }

    /// App-level key handling: `⌘1…8` (Ctrl fallback) screen navigation,
    /// `⌘F`/`Ctrl+F` focus the Timeline search box (#113), `Esc` dismisses
    /// the sheet then toast then search, `Tab`/`Shift+Tab` move through
    /// the focus stops. Path inputs keep their own editing handler
    /// (unmodified keys bubble here untouched and are ignored).
    fn on_app_key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        // The onboarding wizard owns the window while it is open.
        if self.onboarding.is_some() {
            return;
        }
        if self.palette_open {
            self.on_palette_key(event, cx);
            cx.stop_propagation();
            return;
        }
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
            Some(Shortcut::FocusSearch) => {
                self.navigate(Screen::Timeline, window);
                window.focus(&self.search_focus);
                cx.notify();
                cx.stop_propagation();
            }
            Some(Shortcut::CommandPalette) => {
                self.palette_open = true;
                self.palette_query.clear();
                self.palette_selected = 0;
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

    // ----- snapshot search & time travel (#113) ------------------------

    fn reset_search(&mut self) {
        self.search_form = SearchForm::default();
        self.search_report = None;
        self.search_error = None;
        self.search_selected = None;
        self.clear_search_detail();
    }

    fn clear_search_detail(&mut self) {
        self.history_report = None;
        self.history_error = None;
        self.diff_report = None;
        self.diff_error = None;
        self.preview_result = None;
    }

    fn search_has_state(&self) -> bool {
        let result_state = self.search_report.is_some()
            || self.search_error.is_some()
            || self.search_selected.is_some()
            || self.history_report.is_some()
            || self.history_error.is_some()
            || self.diff_report.is_some()
            || self.diff_error.is_some()
            || self.preview_result.is_some();
        self.search_form.has_state(result_state)
    }

    fn space_has_state(&self) -> bool {
        self.space_form != SpaceForm::default()
            || self.space_scan_report.is_some()
            || self.space_scan_error.is_some()
            || self.space_scan_elevated
            || self.space_snapshot_report.is_some()
            || self.space_snapshot_error.is_some()
            || self.space_history_report.is_some()
            || self.space_history_error.is_some()
            || self.space_diff_report.is_some()
            || self.space_diff_error.is_some()
            || self.space_reclaim_report.is_some()
            || self.space_reclaim_error.is_some()
            || self.space_cleanup.has_state()
    }

    fn reset_space(&mut self) {
        self.space_form = SpaceForm::default();
        self.space_scan_report = None;
        self.space_scan_error = None;
        self.space_scan_elevated = false;
        self.space_snapshot_report = None;
        self.space_snapshot_error = None;
        self.space_history_report = None;
        self.space_history_error = None;
        self.space_diff_report = None;
        self.space_diff_error = None;
        self.space_reclaim_report = None;
        self.space_reclaim_error = None;
        self.space_cleanup.clear();
    }

    fn duplicates_has_state(&self) -> bool {
        self.duplicates_form != DuplicatesForm::default()
            || self.duplicates_report.is_some()
            || self.duplicates_error.is_some()
            || !self.duplicates_keeps.is_empty()
            || self.duplicates_preview_policy
                != limnium_core::duplicates::DuplicatePolicy::NewestWins
            || self.duplicates_cleanup.has_state()
    }

    fn reset_duplicates(&mut self) {
        self.duplicates_form = DuplicatesForm::default();
        self.duplicates_report = None;
        self.duplicates_error = None;
        self.duplicates_keeps.clear();
        self.duplicates_preview_policy = limnium_core::duplicates::DuplicatePolicy::NewestWins;
        self.duplicates_cleanup.clear();
    }

    fn submit_search(&mut self) {
        let query = match self.search_form.build_query() {
            Ok(query) => query,
            Err(error) => {
                self.search_report = None;
                self.search_error = Some(error);
                self.search_selected = None;
                self.clear_search_detail();
                return;
            }
        };
        match self.client.search(&query) {
            Some(Ok(report)) => {
                self.search_report = Some(report);
                self.search_error = None;
                self.search_selected = None;
                self.clear_search_detail();
            }
            Some(Err(error)) => {
                self.search_report = None;
                self.search_selected = None;
                self.search_error = Some(error);
                self.clear_search_detail();
            }
            None => {
                self.search_report = None;
                self.search_selected = None;
                let message = crate::search_ui::unavailable_message(
                    self.client.offline(),
                    "search snapshots",
                );
                self.search_error = Some(message);
                self.clear_search_detail();
            }
        }
    }

    fn select_search_hit(&mut self, index: usize) {
        let Some(path) = self
            .search_report
            .as_ref()
            .and_then(|report| report.hits.get(index))
            .map(|hit| hit.path.clone())
        else {
            return;
        };
        self.search_selected = Some(index);
        self.clear_search_detail();
        let source = self.search_form.source.trim().to_string();
        let tag = self.search_form.tag.trim().to_string();
        let outcome = self.client.path_history(
            &path,
            (!source.is_empty()).then_some(source.as_str()),
            (!tag.is_empty()).then_some(tag.as_str()),
        );
        match outcome {
            Some(Ok(report)) => {
                self.history_report = Some(report);
                self.history_error = None;
            }
            Some(Err(error)) => {
                self.history_report = None;
                self.history_error = Some(error);
            }
            None => {
                self.history_report = None;
                self.history_error = Some(crate::search_ui::unavailable_message(
                    self.client.offline(),
                    "load version history",
                ));
            }
        }
    }

    fn compare_version(&mut self, index: usize) {
        let pair = self.history_report.as_ref().and_then(|history| {
            crate::search_ui::diff_pair(history, index)
                .map(|(from, to)| (from, to, history.path.clone()))
        });
        let Some((from, to, path)) = pair else {
            self.diff_report = None;
            self.diff_error = Some("No previous version of this path to compare".to_string());
            return;
        };
        match self.client.diff(from, to, Some(&path)) {
            Some(Ok(report)) => {
                self.diff_report = Some(report);
                self.diff_error = None;
            }
            Some(Err(error)) => {
                self.diff_report = None;
                self.diff_error = Some(error);
            }
            None => {
                self.diff_report = None;
                self.diff_error = Some(crate::search_ui::unavailable_message(
                    self.client.offline(),
                    "diff snapshots",
                ));
            }
        }
    }

    /// Select `path` in snapshot `seq` in the Restore browser.
    fn preselect_restore_path(&mut self, seq: u64, path: &str) -> bool {
        let listing = self.client.restore_listing(seq);
        let Some(index) = listing.rows.iter().position(|row| row.name == path) else {
            return false;
        };
        self.restore_snapshot = Some(seq);
        self.restore_selected.clear();
        self.restore_selected.insert(index);
        self.restore_sheet = false;
        self.restore_conflict = RestoreConflict::Skip;
        self.restore_dest_error = None;
        true
    }

    /// Validate snapshot `seq`'s recorded `source` plus the current
    /// restore selection and adopt the source directory as the restore
    /// root ("Restore to original location", #162). On an invalid or
    /// unsafe source/target the destination falls back to the
    /// deterministic default root and an error message is recorded.
    fn adopt_original_restore_root(&mut self, seq: u64, source: &str) -> bool {
        let listing = self.client.restore_listing(seq);
        let plan = restore_selection(&listing, &self.restore_selected);
        match original_restore_root(source, &plan) {
            Ok(root) => {
                self.restore_dest = Some(root);
                self.restore_dest_input.clear();
                self.restore_dest_error = None;
                true
            }
            Err(error) => {
                let message = format!("{error} — using the default restore folder");
                self.restore_dest = None;
                self.restore_dest_input.clear();
                self.restore_dest_error = Some(message.clone());
                self.toast = Some(message.into());
                false
            }
        }
    }

    /// "Restore to original location" from the destination panel/sheet:
    /// look up snapshot `seq`'s recorded source and adopt it when usable.
    fn use_original_restore_destination(&mut self, seq: u64) -> bool {
        let snapshots = self.client.snapshots();
        let Some(source) = snapshots
            .iter()
            .find(|snapshot| snapshot.seq == seq)
            .map(|snapshot| snapshot.source.clone())
        else {
            self.restore_dest = None;
            let message = format!(
                "snapshot #{seq} has no recorded source path — using the default restore folder"
            );
            self.restore_dest_error = Some(message.clone());
            self.toast = Some(message.into());
            return false;
        };
        self.adopt_original_restore_root(seq, &source)
    }

    /// Restore one version straight to its original location: preselect
    /// the row in the Restore browser, validate and adopt the snapshot's
    /// original source root, and open the confirmation sheet (#162).
    fn prepare_original_restore(&mut self, seq: u64, path: &str, source: &str) -> bool {
        if !self.preselect_restore_path(seq, path) {
            self.toast = Some(format!("{path} was not found in snapshot #{seq}").into());
            return false;
        }
        let ok = self.adopt_original_restore_root(seq, source);
        self.restore_sheet = ok;
        ok
    }

    fn jump_to_timeline_path(&mut self, path: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.tl_path = Some(path.to_string());
        self.tl_file_mode = true;
        self.tl_selected = None;
        self.navigate(Screen::Timeline, window);
        cx.notify();
    }

    /// Restore a single version to a deterministic preview copy and hand
    /// it to the platform file manager (`reveal_path`) or the system
    /// default app (`open_with_system`). Search preview copies use
    /// Reveal/Open; live-disk and live duplicate rows carry the separate
    /// macOS Quick Look action.
    fn preview_version(
        &mut self,
        action: PreviewAction,
        seq: u64,
        path: &str,
        kind: NodeKind,
        cx: &mut Context<Self>,
    ) {
        let home = crate::model::home_dir().unwrap_or_else(std::env::temp_dir);
        let preview_root = crate::search_ui::preview_root(&home);
        let local = crate::search_ui::preview_local_path(&preview_root, seq, path);
        let dest = crate::search_ui::preview_dest_dir(&preview_root, seq, path, kind);
        match self.client.restore_version(seq, path, &dest, true) {
            Some(Ok(message)) => {
                if !local.exists() {
                    let text = format!(
                        "Preview restore reported success but {} was not created",
                        local.display()
                    );
                    self.preview_result = Some(text.clone());
                    self.toast = Some(text.into());
                    return;
                }
                match action {
                    PreviewAction::Reveal => {
                        cx.reveal_path(&local);
                        self.preview_result = Some(format!(
                            "Revealed preview copy of {path} from snapshot #{seq} at {} ({message})",
                            local.display()
                        ));
                    }
                    PreviewAction::Open => {
                        cx.open_with_system(&local);
                        self.preview_result = Some(format!(
                            "Opened preview copy of {path} from snapshot #{seq} with the system default app ({message})"
                        ));
                    }
                }
                self.toast = Some(format!("Preview copy at {}", local.display()).into());
            }
            Some(Err(error)) => {
                self.preview_result = Some(format!("Preview restore failed: {error}"));
                self.toast = Some(format!("Preview restore failed: {error}").into());
            }
            None => {
                let text = crate::search_ui::unavailable_message(
                    self.client.offline(),
                    "restore a preview copy",
                );
                self.preview_result = Some(text.clone());
                self.toast = Some(text.into());
            }
        }
    }

    /// Reveal (`reveal_path`) or open (`open_with_system`) a live-scan
    /// report entry. The report-relative path is re-resolved against the
    /// scan root on click, so stale, missing, or escaping paths are
    /// refused with a toast instead of being handed to the platform.
    fn live_disk_action(
        &mut self,
        action: PreviewAction,
        root: &str,
        entry: &str,
        cx: &mut Context<Self>,
    ) {
        let Some(path) = self.resolve_live_entry(root, entry) else {
            return;
        };
        match action {
            PreviewAction::Reveal => {
                cx.reveal_path(&path);
                self.toast = Some(format!("Revealed {} at {}", entry, path.display()).into());
            }
            PreviewAction::Open => {
                cx.open_with_system(&path);
                self.toast =
                    Some(format!("Opened {} with the system default app", path.display()).into());
            }
        }
    }

    /// Open the macOS Quick Look panel for a live-scan report entry,
    /// re-resolving the path against the scan root first.
    fn live_disk_quicklook(&mut self, root: &str, entry: &str) {
        let Some(path) = self.resolve_live_entry(root, entry) else {
            return;
        };
        self.quicklook_path(&path);
    }

    fn resolve_live_entry(&mut self, root: &str, entry: &str) -> Option<PathBuf> {
        if let Some(path) = space_ui::resolve_live_path(root, entry) {
            Some(path)
        } else {
            self.toast = Some(
                format!(
                    "{entry} is no longer available under {root} (missing or outside the scan root)"
                )
                .into(),
            );
            None
        }
    }

    fn quicklook_path(&mut self, path: &Path) {
        match crate::quicklook::preview(path) {
            Ok(()) => {
                self.toast =
                    Some(format!("Opened Quick Look preview for {}", path.display()).into());
            }
            Err(error) => {
                self.toast =
                    Some(format!("Quick Look unavailable for {}: {error}", path.display()).into());
            }
        }
    }

    fn on_search_query_key(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        match edit_path_input(
            &self.search_form.query,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                self.search_form.query = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_search();
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    fn on_search_field_key(
        &mut self,
        field: SearchField,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        let current = field.get(&self.search_form).to_string();
        match edit_path_input(
            &current,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                *field.get_mut(&mut self.search_form) = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_search();
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    // ----- live disk / space explorer (#95, #110) ----------------------

    fn submit_space_scan(&mut self) {
        let home = crate::model::home_dir();
        let request = match self.space_form.build_scan(home.as_deref()) {
            Ok(request) => request,
            Err(error) => {
                self.space_scan_report = None;
                self.space_scan_error = Some(error);
                self.space_scan_elevated = false;
                return;
            }
        };
        self.space_scan_elevated = false;
        match self.client.space_scan(&request) {
            Some(Ok(report)) => {
                self.space_scan_report = Some(report);
                self.space_scan_error = None;
            }
            Some(Err(error)) => {
                self.space_scan_report = None;
                self.space_scan_error = Some(error);
            }
            None => {
                self.space_scan_report = None;
                self.space_scan_error = Some(space_ui::unavailable_message(
                    self.client.offline(),
                    "scan a live directory",
                ));
            }
        }
    }

    /// Opt-in privileged scan (#160): only runs when the user clicks "Scan as
    /// administrator…"; the privilege shim shows the standard macOS
    /// authorization prompt and runs the bundled read-only helper. On success
    /// the elevated report replaces the live scan report and is marked as
    /// elevated; on cancellation/unavailability/failure the previous results
    /// stay on screen and the reason is toasted.
    fn submit_space_scan_elevated(&mut self) {
        let home = crate::model::home_dir();
        let request = match self.space_form.build_scan(home.as_deref()) {
            Ok(request) => request,
            Err(error) => {
                self.toast = Some(format!("Elevated scan: {error}").into());
                return;
            }
        };
        match crate::privilege::elevated_scan(&request) {
            Ok(report) => {
                self.space_scan_report = Some(report);
                self.space_scan_error = None;
                self.space_scan_elevated = true;
                self.toast = Some(
                    "Elevated scan complete — read-only results, administrator privileges used"
                        .into(),
                );
            }
            Err(error) => {
                self.toast = Some(error.toast_message().into());
            }
        }
    }

    fn submit_space_snapshot(&mut self) {
        match self
            .client
            .space_snapshot(None, None, limnium_core::space::DEFAULT_TOP)
        {
            Some(Ok(report)) => {
                self.space_snapshot_report = Some(report);
                self.space_snapshot_error = None;
            }
            Some(Err(error)) => {
                self.space_snapshot_report = None;
                self.space_snapshot_error = Some(error);
            }
            None => {
                self.space_snapshot_report = None;
                self.space_snapshot_error = Some(space_ui::unavailable_message(
                    self.client.offline(),
                    "scan a snapshot tree",
                ));
            }
        }
    }

    fn submit_space_history(&mut self) {
        let (source, limit) = match self.space_form.build_history() {
            Ok(request) => request,
            Err(error) => {
                self.space_history_report = None;
                self.space_history_error = Some(error);
                return;
            }
        };
        match self.client.space_history(source.as_deref(), limit) {
            Some(Ok(report)) => {
                self.space_history_report = Some(report);
                self.space_history_error = None;
            }
            Some(Err(error)) => {
                self.space_history_report = None;
                self.space_history_error = Some(error);
            }
            None => {
                self.space_history_report = None;
                self.space_history_error = Some(space_ui::unavailable_message(
                    self.client.offline(),
                    "load snapshot history",
                ));
            }
        }
    }

    fn submit_space_diff(&mut self) {
        let (from, to, path) = match self.space_form.build_diff() {
            Ok(request) => request,
            Err(error) => {
                self.space_diff_report = None;
                self.space_diff_error = Some(error);
                return;
            }
        };
        match self
            .client
            .space_diff(from, to, path.as_deref(), limnium_core::space::DEFAULT_TOP)
        {
            Some(Ok(report)) => {
                self.space_diff_report = Some(report);
                self.space_diff_error = None;
            }
            Some(Err(error)) => {
                self.space_diff_report = None;
                self.space_diff_error = Some(error);
            }
            None => {
                self.space_diff_report = None;
                self.space_diff_error = Some(space_ui::unavailable_message(
                    self.client.offline(),
                    "diff snapshots",
                ));
            }
        }
    }

    fn submit_space_reclaim(&mut self) {
        let home = crate::model::home_dir();
        let request = match self.space_form.build_reclaim(home.as_deref()) {
            Ok(request) => request,
            Err(error) => {
                self.space_reclaim_report = None;
                self.space_reclaim_error = Some(error);
                return;
            }
        };
        match self.client.space_reclaim(&request) {
            Some(Ok(report)) => {
                self.space_reclaim_report = Some(report);
                self.space_reclaim_error = None;
            }
            Some(Err(error)) => {
                self.space_reclaim_report = None;
                self.space_reclaim_error = Some(error);
            }
            None => {
                self.space_reclaim_report = None;
                self.space_reclaim_error = Some(space_ui::unavailable_message(
                    self.client.offline(),
                    "simulate reclaim",
                ));
            }
        }
    }

    // ----- safe cleanup: plan → confirm → execute → undo ----------------

    fn cleanup_flow(&self, which: CleanupWhich) -> &CleanupFlow {
        match which {
            CleanupWhich::Space => &self.space_cleanup,
            CleanupWhich::Duplicates => &self.duplicates_cleanup,
            CleanupWhich::Junk => &self.junk_cleanup,
        }
    }

    fn cleanup_flow_mut(&mut self, which: CleanupWhich) -> &mut CleanupFlow {
        match which {
            CleanupWhich::Space => &mut self.space_cleanup,
            CleanupWhich::Duplicates => &mut self.duplicates_cleanup,
            CleanupWhich::Junk => &mut self.junk_cleanup,
        }
    }

    fn submit_space_cleanup_plan(&mut self) {
        let home = crate::model::home_dir();
        let backup = self.space_cleanup.backup;
        let request =
            match self
                .space_form
                .build_cleanup_plan(backup, Some("pre-cleanup"), home.as_deref())
            {
                Ok(request) => request,
                Err(error) => {
                    self.space_cleanup.set_plan_error(error);
                    return;
                }
            };
        let offline = self.client.offline();
        match self.client.space_cleanup_plan(&request) {
            Some(Ok(plan)) => self.space_cleanup.set_plan(plan),
            Some(Err(error)) => self.space_cleanup.set_plan_error(error),
            None => self
                .space_cleanup
                .set_plan_error(space_ui::unavailable_message(
                    offline,
                    "build a cleanup plan",
                )),
        }
    }

    fn submit_duplicates_cleanup_plan(&mut self) {
        let home = crate::model::home_dir();
        let backup = self.duplicates_cleanup.backup;
        let policy = self.duplicates_preview_policy;
        let request = match self.duplicates_form.build_cleanup_plan(
            policy,
            backup,
            Some("pre-cleanup"),
            home.as_deref(),
        ) {
            Ok(request) => request,
            Err(error) => {
                self.duplicates_cleanup.set_plan_error(error);
                return;
            }
        };
        let offline = self.client.offline();
        match self.client.duplicates_cleanup_plan(&request) {
            Some(Ok(outcome)) => self.duplicates_cleanup.set_duplicates_outcome(outcome),
            Some(Err(error)) => self.duplicates_cleanup.set_plan_error(error),
            None => self
                .duplicates_cleanup
                .set_plan_error(duplicates_ui::unavailable_message(
                    offline,
                    "build a duplicate cleanup plan",
                )),
        }
    }

    fn submit_cleanup_execute(&mut self, which: CleanupWhich) {
        let Some(plan) = self.cleanup_flow(which).plan.clone() else {
            return;
        };
        let confirmed = self.cleanup_flow(which).confirmed_plan_id.clone();
        let request = match space_ui::cleanup_execute_request(&plan, confirmed.as_deref()) {
            Ok(request) => request,
            Err(error) => {
                self.cleanup_flow_mut(which).execute_error = Some(error);
                return;
            }
        };
        let offline = self.client.offline();
        let outcome = self.client.space_cleanup_execute(&request);
        let flow = self.cleanup_flow_mut(which);
        match outcome {
            Some(Ok(report)) => {
                flow.report = Some(report);
                flow.execute_error = None;
                flow.confirmed_plan_id = None;
                flow.undo_report = None;
                flow.undo_error = None;
                flow.undo_destination = None;
            }
            Some(Err(error)) => {
                flow.execute_error = Some(error);
                flow.report = None;
            }
            None => {
                flow.execute_error = Some(space_ui::unavailable_message(
                    offline,
                    "execute the cleanup plan",
                ));
                flow.report = None;
            }
        }
    }

    fn submit_cleanup_undo(&mut self, which: CleanupWhich) {
        let Some(plan) = self.cleanup_flow(which).plan.clone() else {
            return;
        };
        let home = crate::model::home_dir();
        let Some(destination) = space_ui::cleanup_restore_dir(&plan, home.as_deref()) else {
            self.cleanup_flow_mut(which).undo_error =
                Some("cannot locate the home directory for the restore destination".to_string());
            return;
        };
        let request = match space_ui::cleanup_undo_request(&plan, &destination, None, false) {
            Ok(request) => request,
            Err(error) => {
                self.cleanup_flow_mut(which).undo_error = Some(error);
                return;
            }
        };
        let offline = self.client.offline();
        let outcome = self.client.space_cleanup_undo(&request);
        let flow = self.cleanup_flow_mut(which);
        match outcome {
            Some(Ok(report)) => {
                flow.undo_report = Some(report);
                flow.undo_error = None;
                flow.undo_destination = Some(destination);
            }
            Some(Err(error)) => {
                flow.undo_error = Some(error);
                flow.undo_report = None;
            }
            None => {
                flow.undo_error = Some(space_ui::unavailable_message(
                    offline,
                    "restore the cleanup backup",
                ));
                flow.undo_report = None;
            }
        }
    }

    fn toggle_cleanup_confirmation(&mut self, which: CleanupWhich) {
        let flow = self.cleanup_flow_mut(which);
        if flow.is_confirmed() {
            flow.clear_confirmation();
        } else {
            flow.confirm_current_plan();
        }
    }

    fn toggle_cleanup_backup(&mut self, which: CleanupWhich) {
        let flow = self.cleanup_flow_mut(which);
        flow.backup = !flow.backup;
    }

    fn clear_cleanup_plan(&mut self, which: CleanupWhich) {
        self.cleanup_flow_mut(which).reset_plan();
    }

    #[allow(clippy::too_many_lines)]
    fn cleanup_flow_panel(&mut self, which: CleanupWhich, cx: &mut Context<Self>) -> Div {
        let flow = self.cleanup_flow(which).clone();
        let id_prefix = which.key();
        let mut block = div().flex().flex_col().gap_2();
        if let Some(error) = flow.plan_error.clone() {
            block = block.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Cleanup plan failed: {error}")),
            );
        }
        let Some(plan) = flow.plan.clone() else {
            return block;
        };
        block = block.child(Self::section_label("SAFE CLEANUP — REVIEW & CONFIRM"));
        block = block.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(Self::chip(
                    "moves files to Trash · never deletes",
                    theme::ok(),
                ))
                .child(Self::chip(
                    &format!("plan {}", space_ui::short_plan_id(&plan)),
                    theme::fg_muted(),
                )),
        );
        if let Some(outcome) = flow.duplicates_outcome.as_ref() {
            block = block.child(Self::render_text_lines(
                "EXACT-ONLY DECISION REPORT",
                &duplicates_ui::cleanup_outcome_lines(outcome),
            ));
        } else {
            block = block.child(Self::render_text_lines(
                "CLEANUP PLAN",
                &space_ui::cleanup_plan_summary_lines(&plan),
            ));
        }
        let confirmed = flow.is_confirmed();
        let confirm_label = format!(
            "Confirm plan {} — {} file(s), {}",
            space_ui::short_plan_id(&plan),
            plan.files.len(),
            fmt_bytes(plan.total_bytes)
        );
        let mut actions = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(Self::toggle_pill(
                cx,
                format!("{id_prefix}-cleanup-confirm"),
                confirm_label,
                confirmed,
                move |this, _, _, cx| {
                    this.toggle_cleanup_confirmation(which);
                    cx.notify();
                },
            ))
            .child(Self::button(
                cx,
                format!("{id_prefix}-cleanup-clear"),
                "Clear plan",
                theme::muted(),
                theme::fg(),
                move |this, _, _, cx| {
                    this.clear_cleanup_plan(which);
                    cx.notify();
                },
            ));
        if confirmed {
            actions = actions.child(Self::button(
                cx,
                format!("{id_prefix}-cleanup-execute"),
                format!("Move {} file(s) to Trash (confirmed)", plan.files.len()),
                theme::danger(),
                theme::danger(),
                move |this, _, _, cx| {
                    this.submit_cleanup_execute(which);
                    cx.notify();
                },
            ));
        }
        block = block.child(actions);
        if confirmed {
            block = block.child(Self::hint(
                "Confirmed: executing revalidates the plan digest and every listed file, then moves them to Trash (a rename; nothing is deleted).".to_string(),
            ));
        } else {
            block = block.child(Self::hint(
                "Review the file list first. Moving files to Trash requires confirming this exact plan id; a rebuilt plan always needs a new confirmation.".to_string(),
            ));
        }
        if let Some(error) = flow.execute_error.clone() {
            block = block.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Cleanup execute failed: {error}")),
            );
        }
        if let Some(report) = flow.report.as_ref() {
            block = block.child(Self::render_text_lines(
                "EXECUTION REPORT",
                &space_ui::cleanup_execute_lines(report),
            ));
            if space_ui::cleanup_undo_available(&plan) {
                let home = crate::model::home_dir();
                let destination = space_ui::cleanup_restore_dir(&plan, home.as_deref())
                    .unwrap_or_else(|| "<home>/Limnium Restore".to_string());
                block = block.child(Self::button(
                    cx,
                    format!("{id_prefix}-cleanup-undo"),
                    "Undo — restore from vault",
                    theme::muted(),
                    theme::fg(),
                    move |this, _, _, cx| {
                        this.submit_cleanup_undo(which);
                        cx.notify();
                    },
                ));
                block = block.child(Self::hint(format!(
                    "Vault-backed undo restores the pre-cleanup snapshot #{} into {destination} (existing files skipped).",
                    plan.backup_seq.unwrap_or(0)
                )));
            } else {
                block = block.child(Self::hint(
                    "No pre-cleanup vault snapshot is attached to this plan — vault undo is unavailable; moved files are still in Trash.".to_string(),
                ));
            }
            if let Some(error) = flow.undo_error.clone() {
                block = block.child(
                    div()
                        .text_size(px(12.5))
                        .text_color(theme::danger())
                        .child(format!("Cleanup undo failed: {error}")),
                );
            }
            if let Some(report) = flow.undo_report.as_ref() {
                let destination = flow
                    .undo_destination
                    .clone()
                    .unwrap_or_else(|| "<destination>".to_string());
                block = block.child(Self::render_text_lines(
                    "UNDO REPORT",
                    &space_ui::cleanup_undo_lines(report, &destination),
                ));
            }
        }
        block
    }

    // ----- Review: smart junk scan & safe cleanup (#158) ----------------

    fn pick_junk_folder(cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(PICK_JUNK_PROMPT.into()),
        });
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(paths))) => {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |this, cx| {
                        this.junk_form.path = path.display().to_string();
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

    fn on_junk_field_key(
        &mut self,
        field: JunkField,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        let current = field.value(&self.junk_form).to_string();
        match edit_path_input(
            &current,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                *field.value_mut(&mut self.junk_form) = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_junk_scan();
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    fn junk_input_field(&self, cx: &mut Context<Self>, field: JunkField, width: f32) -> Div {
        let focus = self.junk_focus[field.index()].clone();
        let focus_click = focus.clone();
        let raw = field.value(&self.junk_form);
        let empty = raw.trim().is_empty();
        let text = if empty {
            field.placeholder().to_string()
        } else {
            raw.to_string()
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_muted())
                    .child(field.label().to_string()),
            )
            .child(
                div()
                    .id(field.id())
                    .track_focus(&focus)
                    .cursor(CursorStyle::IBeam)
                    .w(px(width))
                    .min_h(px(MIN_HIT))
                    .rounded_lg()
                    .px_3()
                    .py(px(6.))
                    .text_size(px(12.))
                    .bg(theme::bg())
                    .border_1()
                    .border_color(theme::border_hi())
                    .text_color(if empty {
                        theme::fg_faint()
                    } else {
                        theme::fg()
                    })
                    .focus(|style| style.border_color(theme::accent()))
                    .on_click(cx.listener(move |_this, _, window, cx| {
                        window.focus(&focus_click);
                        cx.notify();
                    }))
                    .on_key_down(cx.listener(move |this, event, window, cx| {
                        this.on_junk_field_key(field, event, window, cx);
                    }))
                    .child(text),
            )
    }

    fn submit_junk_scan(&mut self) {
        let home = crate::model::home_dir();
        let request = match self.junk_form.build_request(home.as_deref()) {
            Ok(request) => request,
            Err(error) => {
                self.junk_error = Some(error);
                self.junk_report = None;
                self.junk_cleanup = CleanupFlow::default();
                return;
            }
        };
        match self.client.space_junk(&request) {
            Some(Ok(outcome)) => {
                self.junk_error = None;
                self.junk_report = Some(outcome.report);
                self.junk_cleanup.set_plan(outcome.plan);
            }
            Some(Err(error)) => {
                self.junk_error = Some(error);
                self.junk_report = None;
                self.junk_cleanup = CleanupFlow::default();
            }
            None => {
                self.junk_error = Some(space_ui::unavailable_message(
                    self.client.offline(),
                    "junk scans",
                ));
                self.junk_report = None;
                self.junk_cleanup = CleanupFlow::default();
            }
        }
    }

    /// Review → smart junk & old large files (#158): read-only scan plus
    /// the confirmed safe cleanup flow (plan id, Trash, vault undo).
    #[allow(clippy::too_many_lines)]
    fn render_junk_panel(&mut self, cx: &mut Context<Self>) -> Div {
        let mut panel = Self::panel("Smart junk & old large files").child(Self::hint(
            "Read-only scan for cache/temp/log directories, stale installers, old large files, and empty items. Nothing moves until you confirm a cleanup plan."
                .to_string(),
        ));
        let mut row = div().flex().flex_wrap().items_end().gap_3();
        row = row.child(self.junk_input_field(cx, JunkField::Path, 360.0));
        row = row.child(Self::button(
            cx,
            "junk-pick",
            "Choose Folder…",
            theme::muted(),
            theme::fg(),
            |_, _, _, cx| Self::pick_junk_folder(cx),
        ));
        row = row.child(Self::button(
            cx,
            "junk-scan",
            "Scan & plan",
            theme::accent(),
            theme::bg(),
            |this, _, _, cx| {
                this.submit_junk_scan();
                cx.notify();
            },
        ));
        panel = panel.child(row);
        let mut numbers = div().flex().flex_wrap().items_end().gap_3();
        for field in [
            JunkField::MinAgeDays,
            JunkField::LargeFileBytes,
            JunkField::MaxEntries,
            JunkField::MaxDepth,
        ] {
            numbers = numbers.child(self.junk_input_field(cx, field, 150.0));
        }
        panel = panel.child(numbers);
        let mut categories = div().flex().flex_wrap().items_center().gap_2();
        for (index, category) in limnium_core::junk::JunkCategory::ALL.iter().enumerate() {
            let enabled = self.junk_form.categories[index];
            let label = junk_ui::category_label(*category);
            categories = categories.child(Self::toggle_pill(
                cx,
                format!("junk-cat-{}", category.as_str()),
                label,
                enabled,
                move |this, _, _, cx| {
                    this.junk_form.categories[index] = !this.junk_form.categories[index];
                    cx.notify();
                },
            ));
        }
        panel = panel
            .child(Self::section_label("CATEGORIES"))
            .child(categories);
        let mut toggles = div().flex().flex_wrap().items_center().gap_2();
        toggles = toggles.child(Self::toggle_pill(
            cx,
            "junk-include-hidden",
            "Include hidden items",
            self.junk_form.include_hidden,
            |this, _, _, cx| {
                this.junk_form.include_hidden = !this.junk_form.include_hidden;
                cx.notify();
            },
        ));
        toggles = toggles.child(Self::toggle_pill(
            cx,
            "junk-backup",
            "Snapshot source before cleanup",
            self.junk_form.backup,
            |this, _, _, cx| {
                this.junk_form.backup = !this.junk_form.backup;
                cx.notify();
            },
        ));
        panel = panel.child(toggles);
        if let Some(error) = self.junk_error.clone() {
            panel = panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Junk scan failed: {error}")),
            );
        }
        if let Some(report) = self.junk_report.clone() {
            panel = panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::fg_soft())
                    .child(junk_ui::headline(&report)),
            );
            panel = panel.child(Self::render_text_lines(
                "JUNK BY CATEGORY",
                &junk_ui::category_lines(&report),
            ));
            let warnings = junk_ui::warning_lines(&report);
            if !warnings.is_empty() {
                panel = panel.child(Self::render_text_lines("SCAN NOTES", &warnings));
            }
            if report.entries.is_empty() {
                panel = panel.child(Self::hint(
                    "No junk candidates found under this root with the current filters."
                        .to_string(),
                ));
            } else {
                panel = panel.child(Self::section_label("CANDIDATES"));
                for (index, entry) in report.entries.iter().take(12).enumerate() {
                    let line = junk_ui::entry_line(entry);
                    let root = entry.root.clone();
                    let path = entry.path.clone();
                    let ql_root = root.clone();
                    let ql_path = path.clone();
                    let entry_row = div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .rounded_lg()
                        .border_1()
                        .border_color(theme::border())
                        .px_3()
                        .py_2()
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(theme::fg_soft())
                                .child(line),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(Self::button(
                                    cx,
                                    SharedString::from(format!("junk-ql-{index}")),
                                    "Quick Look",
                                    theme::muted(),
                                    theme::fg(),
                                    move |this, _, _, cx| {
                                        this.live_disk_quicklook(&ql_root, &ql_path);
                                        cx.notify();
                                    },
                                ))
                                .child(Self::button(
                                    cx,
                                    SharedString::from(format!("junk-reveal-{index}")),
                                    reveal_label(),
                                    theme::muted(),
                                    theme::fg(),
                                    move |this, _, _, cx| {
                                        this.live_disk_action(
                                            PreviewAction::Reveal,
                                            &root,
                                            &path,
                                            cx,
                                        );
                                        cx.notify();
                                    },
                                )),
                        );
                    panel = panel.child(entry_row);
                }
                if report.entries.len() > 12 {
                    panel = panel.child(Self::hint(format!(
                        "Showing 12 of {} candidates — the cleanup plan covers every candidate.",
                        report.entries.len()
                    )));
                }
            }
        }
        panel.child(self.cleanup_flow_panel(CleanupWhich::Junk, cx))
    }

    fn on_space_field_key(
        &mut self,
        field: SpaceField,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        let current = field.get(&self.space_form).to_string();
        match edit_path_input(
            &current,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                *field.get_mut(&mut self.space_form) = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                match space_ui::submit_target(field) {
                    SpaceSubmit::Scan => self.submit_space_scan(),
                    SpaceSubmit::History => self.submit_space_history(),
                    SpaceSubmit::Diff => self.submit_space_diff(),
                    SpaceSubmit::Reclaim => self.submit_space_reclaim(),
                }
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    fn space_input_field(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        field: SpaceField,
        width: f32,
    ) -> Div {
        let focus = self.space_focus[field.index()].clone();
        let focus_click = focus.clone();
        let raw = field.get(&self.space_form);
        let empty = raw.trim().is_empty();
        let text = if empty {
            field.placeholder().to_string()
        } else {
            raw.to_string()
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_muted())
                    .child(field.label().to_string()),
            )
            .child(
                div()
                    .id(id)
                    .track_focus(&focus)
                    .cursor(CursorStyle::IBeam)
                    .w(px(width))
                    .min_h(px(MIN_HIT))
                    .rounded_lg()
                    .px_3()
                    .py(px(6.))
                    .text_size(px(12.))
                    .bg(theme::bg())
                    .border_1()
                    .border_color(theme::border_hi())
                    .text_color(if empty {
                        theme::fg_faint()
                    } else {
                        theme::fg()
                    })
                    .focus(|s| s.border_color(theme::accent()))
                    .on_click(cx.listener(move |_this, _, window, cx| {
                        window.focus(&focus_click);
                        cx.notify();
                    }))
                    .on_key_down(cx.listener(move |this, event, window, cx| {
                        this.on_space_field_key(field, event, window, cx);
                    }))
                    .child(text),
            )
    }

    fn pick_space_folder(cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(PICK_SPACE_PROMPT.into()),
        });
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(paths))) => {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |this, cx| {
                        this.space_form.path = path.display().to_string();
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

    fn render_text_lines(title: &str, lines: &[String]) -> Div {
        let mut block = div().flex().flex_col().gap_1();
        if lines.is_empty() {
            return block.child(Self::hint(format!("{title}: none")));
        }
        block = block.child(Self::section_label(title));
        for line in lines {
            block = block.child(
                div()
                    .text_size(px(11.5))
                    .text_color(theme::fg_soft())
                    .child(line.clone()),
            );
        }
        block
    }

    fn render_space_scan_report(
        report: &limnium_core::space::SpaceScanReport,
        elevated: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let live = report.snapshot_seq.is_none();
        let mut block = div().flex().flex_col().gap_2();
        if let Some(badge) = space_ui::elevated_scan_badge(elevated) {
            block = block.child(Self::chip(badge, theme::ok()));
        }
        block = block.child(
            div()
                .text_size(px(12.5))
                .text_color(theme::fg_soft())
                .child(space_ui::scan_headline(report)),
        );
        block = block.child(
            div()
                .text_size(px(11.5))
                .text_color(theme::fg_muted())
                .child(space_ui::scan_counts_line(report)),
        );
        let flags = space_ui::scan_flags(report);
        if !flags.is_empty() {
            let mut row = div().flex().flex_wrap().items_center().gap_2();
            for flag in flags {
                let tone = if flag.contains("unreadable") {
                    theme::danger()
                } else {
                    theme::warn()
                };
                row = row.child(Self::chip(&flag, tone));
            }
            block = block.child(row);
        }
        if live && (!report.top_directories.is_empty() || !report.largest_files.is_empty()) {
            block = block.child(Self::hint(format!(
                "Live results: {} / Quick Look / Open hand a listed path to the system file manager, the macOS Quick Look panel (packaged app), or the default app. Nonexistent or out-of-root paths are refused; snapshot rows stay manifest-only.",
                reveal_label()
            )));
        }
        if !report.top_directories.is_empty() {
            block = block.child(Self::section_label("TOP DIRECTORIES"));
            for (index, node) in report.top_directories.iter().enumerate() {
                block = block.child(Self::space_report_row(
                    space_ui::directory_row_line(node),
                    &report.root,
                    &node.path,
                    &format!("space-dir-{index}"),
                    live,
                    false,
                    cx,
                ));
            }
        }
        if !report.largest_files.is_empty() {
            block = block.child(Self::section_label("LARGEST FILES"));
            for (index, file) in report.largest_files.iter().enumerate() {
                block = block.child(Self::space_report_row(
                    space_ui::file_row_line(file),
                    &report.root,
                    &file.path,
                    &format!("space-file-{index}"),
                    live,
                    true,
                    cx,
                ));
            }
        }
        if !report.errors.is_empty() {
            let issue_lines: Vec<String> = report
                .errors
                .iter()
                .take(10)
                .map(space_ui::scan_issue_line)
                .collect();
            block = block.child(Self::render_text_lines("SCAN ERRORS", &issue_lines));
        }
        if let Some(hint) = report.privilege_hint.clone() {
            block = block.child(Self::hint(format!("Privilege note: {hint}")));
        }
        block
    }

    /// One live-scan report row. Live rows with an existing, in-root
    /// target get compact Reveal / Quick Look (and, for largest files,
    /// Open) actions; snapshot rows and stale/escaping paths stay text-only.
    fn space_report_row(
        text: String,
        root: &str,
        entry: &str,
        id_base: &str,
        live: bool,
        open: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let row = div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_2()
            .rounded_lg()
            .border_1()
            .border_color(theme::border())
            .px_3()
            .py_2()
            .bg(dim(theme::bg(), 0.3))
            .child(
                div()
                    .flex_grow()
                    .min_w(px(180.))
                    .text_size(px(11.5))
                    .text_color(theme::fg_soft())
                    .child(text),
            );
        if !live || space_ui::resolve_live_path(root, entry).is_none() {
            return row;
        }
        let mut actions = div().flex().flex_wrap().items_center().gap_2();
        let reveal_root = root.to_string();
        let reveal_entry = entry.to_string();
        actions = actions.child(Self::button(
            cx,
            SharedString::from(format!("{id_base}-reveal")),
            reveal_label(),
            theme::muted(),
            theme::fg(),
            move |this, _, _, cx| {
                this.live_disk_action(PreviewAction::Reveal, &reveal_root, &reveal_entry, cx);
                cx.notify();
            },
        ));
        let quicklook_root = root.to_string();
        let quicklook_entry = entry.to_string();
        actions = actions.child(Self::button(
            cx,
            SharedString::from(format!("{id_base}-quicklook")),
            crate::quicklook::QUICKLOOK_LABEL,
            theme::muted(),
            theme::fg(),
            move |this, _, _, cx| {
                this.live_disk_quicklook(&quicklook_root, &quicklook_entry);
                cx.notify();
            },
        ));
        if open {
            let open_root = root.to_string();
            let open_entry = entry.to_string();
            actions = actions.child(Self::button(
                cx,
                SharedString::from(format!("{id_base}-open")),
                "Open",
                theme::muted(),
                theme::fg(),
                move |this, _, _, cx| {
                    this.live_disk_action(PreviewAction::Open, &open_root, &open_entry, cx);
                    cx.notify();
                },
            ));
        }
        row.child(actions)
    }

    /// Live-volume or snapshot-tree sunburst in the Live disk panel. Uses
    /// the same pure partition/painting widgets as the snapshot explorer;
    /// the summary text above and the top-directory/largest-file lists
    /// below are its accessible text-labelled twin.
    fn render_live_sunburst(report: &limnium_core::space::SpaceScanReport) -> Div {
        let tree = space_ui::usage_tree_to_tree_node(&report.tree);
        let segments = partition_segments(&tree);
        let scope = match report.snapshot_seq {
            Some(seq) => format!("snapshot #{seq}"),
            None => "live volume".to_string(),
        };
        let title = if tree.label.is_empty() {
            "SUNBURST — LIVE VOLUME".to_string()
        } else {
            format!("SUNBURST — {}", tree.label)
        };
        let mut card = div()
            .flex()
            .flex_col()
            .items_center()
            .gap_3()
            .rounded_xl()
            .p_4()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .child(Self::section_label(&title))
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(theme::fg_muted())
                    .child(format!(
                        "{scope} · {}",
                        space_ui::sunburst_label(&report.tree)
                    )),
            );
        if segments.is_empty() {
            return card.child(Self::hint(
                "No child items to draw: the folder is empty, the scan's summary depth is 0, or the entry cap was reached. The scan report below remains the text-labelled twin.".to_string(),
            ));
        }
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
                crate::theme::file_grey()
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
                            .text_color(theme::fg_muted())
                            .child(format!("{} ({})", child.label, fmt_bytes(child.size))),
                    ),
            );
        }
        let map_id = if report.snapshot_seq.is_some() {
            "sb-snapshot-up"
        } else {
            "sb-live-up"
        };
        card = card
            .child(Self::sunburst_map_with_id(
                map_id,
                &segments,
                tree.label.clone(),
                None,
                &SunburstStyle::default(),
                None,
                false,
            ))
            .child(legend)
            .child(Self::hint(
                "Rings follow the report's deterministic tree order; files are grey, folders use the legend palette, and tiny siblings merge into \"smaller objects\". The scan report's top directories and largest files are the text-labelled twin.".to_string(),
            ));
        card
    }

    fn render_reclaim_report(report: &limnium_core::space::ReclaimReport) -> Div {
        let mut block = div().flex().flex_col().gap_2();
        block = block.child(Self::chip("SIMULATION ONLY — nothing changed", theme::ok()));
        block = block.child(
            div()
                .text_size(px(12.5))
                .text_color(theme::fg_soft())
                .child(space_ui::reclaim_headline(report)),
        );
        block = block.child(Self::render_text_lines(
            "RETENTION",
            &space_ui::retention_lines(report),
        ));
        block = block.child(Self::render_text_lines(
            "CLEANUP PLAN PREVIEW",
            &space_ui::cleanup_lines(&report.cleanup),
        ));
        block = block.child(Self::render_text_lines(
            "TIER PROJECTION",
            &space_ui::tier_lines(report),
        ));
        block = block.child(Self::render_text_lines(
            "COST PROJECTION",
            &space_ui::cost_lines(report),
        ));
        block = block.child(Self::render_text_lines(
            "GROWTH & DISK FILL",
            &space_ui::fill_lines(report),
        ));
        block = block.child(Self::render_text_lines(
            "NOTES",
            &space_ui::reclaim_notes(report),
        ));
        block
    }

    #[allow(clippy::too_many_lines)]
    fn render_space_live(&mut self, cx: &mut Context<Self>) -> Div {
        let offline = self.client.offline();
        let mut root = div().flex().flex_col().gap_4();

        let mut scan_panel = Self::panel("Live disk scan");
        scan_panel = scan_panel.child(Self::hint(
            "Read-only scan of a live folder or volume. Symlinks are recorded and never followed; hardlinks are counted once; unreadable paths are reported, never fatal.".to_string(),
        ));
        if offline {
            scan_panel = scan_panel.child(Self::hint(
                "Sample data — connect limniumd to scan a live directory, load snapshot history, diff snapshots, and preview reclaim.".to_string(),
            ));
        }
        scan_panel = scan_panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_end()
                .gap_2()
                .child(self.space_input_field(cx, "space-path", SpaceField::Path, 420.0))
                .child(Self::button(
                    cx,
                    "space-scan-run",
                    "Scan",
                    theme::accent(),
                    theme::bg(),
                    |this, _, _, cx| {
                        this.submit_space_scan();
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "space-scan-pick",
                    "Choose Folder…",
                    theme::muted(),
                    theme::fg(),
                    |_this, _, _, cx| {
                        Self::pick_space_folder(cx);
                    },
                ))
                .child(Self::button(
                    cx,
                    "space-snapshot-run",
                    "Scan latest snapshot",
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.submit_space_snapshot();
                        cx.notify();
                    },
                )),
        );
        if let Some(error) = self.space_scan_error.clone() {
            scan_panel = scan_panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Live scan failed: {error}")),
            );
        }
        if let Some(report) = self.space_scan_report.clone() {
            scan_panel = scan_panel.child(Self::render_live_sunburst(&report));
            scan_panel = scan_panel.child(Self::render_space_scan_report(
                &report,
                self.space_scan_elevated,
                cx,
            ));
            let shim_active = crate::privilege::runtime_status().is_active();
            if space_ui::elevation_action_visible(&report, shim_active) {
                scan_panel = scan_panel.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(Self::button(
                            cx,
                            "space-scan-elevate",
                            crate::privilege::ELEVATE_SCAN_LABEL,
                            theme::accent(),
                            theme::bg(),
                            |this, _, _, cx| {
                                this.submit_space_scan_elevated();
                                cx.notify();
                            },
                        ))
                        .child(Self::hint(crate::privilege::ELEVATE_SCAN_HINT.to_string())),
                );
            }
        }
        if let Some(error) = self.space_snapshot_error.clone() {
            scan_panel = scan_panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Snapshot scan failed: {error}")),
            );
        }
        if let Some(report) = self.space_snapshot_report.clone() {
            scan_panel = scan_panel.child(Self::section_label("SNAPSHOT TREE"));
            scan_panel = scan_panel.child(Self::render_live_sunburst(&report));
            scan_panel = scan_panel.child(Self::render_space_scan_report(&report, false, cx));
        }
        root = root.child(scan_panel);

        let mut history_panel = Self::panel("Snapshot history & time travel");
        history_panel = history_panel.child(Self::hint(
            "Manifest-only history and diffs — zero slab reads. Load history, then enter two snapshot numbers to see what grew, what disappeared, and the largest files.".to_string(),
        ));
        history_panel = history_panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_end()
                .gap_2()
                .child(self.space_input_field(
                    cx,
                    "space-history-source",
                    SpaceField::HistorySource,
                    220.0,
                ))
                .child(self.space_input_field(
                    cx,
                    "space-history-limit",
                    SpaceField::HistoryLimit,
                    110.0,
                ))
                .child(Self::button(
                    cx,
                    "space-history-run",
                    "Load history",
                    theme::accent(),
                    theme::bg(),
                    |this, _, _, cx| {
                        this.submit_space_history();
                        cx.notify();
                    },
                )),
        );
        if let Some(error) = self.space_history_error.clone() {
            history_panel = history_panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("History failed: {error}")),
            );
        }
        if let Some(report) = self.space_history_report.clone() {
            history_panel = history_panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::fg_soft())
                    .child(space_ui::history_headline(&report)),
            );
            for row in &report.snapshots {
                history_panel = history_panel.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(theme::fg_soft())
                        .child(space_ui::history_row_line(row)),
                );
            }
            for summary in &report.sources {
                history_panel = history_panel.child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::fg_muted())
                        .child(space_ui::source_history_line(summary)),
                );
            }
        }
        history_panel = history_panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_end()
                .gap_2()
                .child(self.space_input_field(cx, "space-diff-from", SpaceField::DiffFrom, 120.0))
                .child(self.space_input_field(cx, "space-diff-to", SpaceField::DiffTo, 120.0))
                .child(self.space_input_field(cx, "space-diff-path", SpaceField::DiffPath, 190.0))
                .child(Self::button(
                    cx,
                    "space-diff-run",
                    "Diff snapshots",
                    theme::accent(),
                    theme::bg(),
                    |this, _, _, cx| {
                        this.submit_space_diff();
                        cx.notify();
                    },
                )),
        );
        if let Some(error) = self.space_diff_error.clone() {
            history_panel = history_panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Diff failed: {error}")),
            );
        }
        if let Some(report) = self.space_diff_report.clone() {
            history_panel = history_panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::fg_soft())
                    .child(space_ui::diff_headline(&report)),
            );
            history_panel = history_panel.child(
                div()
                    .text_size(px(11.5))
                    .text_color(theme::fg_muted())
                    .child(space_ui::diff_bytes_line(&report)),
            );
            let growth: Vec<String> = report
                .top_growth
                .iter()
                .map(space_ui::diff_entry_line)
                .collect();
            let removed: Vec<String> = report
                .top_removed
                .iter()
                .map(space_ui::diff_entry_line)
                .collect();
            let folders: Vec<String> = report
                .top_folders
                .iter()
                .map(space_ui::folder_delta_line)
                .collect();
            let largest: Vec<String> = report
                .largest_files
                .iter()
                .map(space_ui::file_size_row_line)
                .collect();
            history_panel = history_panel.child(Self::render_text_lines("TOP GROWTH", &growth));
            history_panel = history_panel.child(Self::render_text_lines("TOP REMOVED", &removed));
            history_panel = history_panel.child(Self::render_text_lines("FOLDER DELTAS", &folders));
            history_panel =
                history_panel.child(Self::render_text_lines("LARGEST FILES IN TARGET", &largest));
        }
        root = root.child(history_panel);

        let mut reclaim_panel = Self::panel("Reclaim simulator & safe cleanup");
        reclaim_panel = reclaim_panel.child(Self::hint(
            "Simulate reclaim: previews retention policy effects, cleanup candidates, tier schedule, monthly cost delta, and disk-fill forecasts. Simulation only: nothing is pruned, moved, tiered, or deleted.".to_string(),
        ));
        reclaim_panel = reclaim_panel.child(Self::hint(
            "Safe cleanup: build a reviewed plan from the cleanup source and candidate files, confirm its exact plan id, then move the listed files to Trash (never deleted). With the vault snapshot option on, the source is backed up first so Undo restores it. CLI twin: limnium reclaim cleanup / execute --confirm <plan_id> / undo (also over --daemon).".to_string(),
        ));
        reclaim_panel = reclaim_panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_end()
                .gap_2()
                .child(self.space_input_field(
                    cx,
                    "space-cleanup-source",
                    SpaceField::CleanupSource,
                    240.0,
                ))
                .child(self.space_input_field(
                    cx,
                    "space-candidates",
                    SpaceField::Candidates,
                    320.0,
                ))
                .child(self.space_input_field(cx, "space-free", SpaceField::FreeBytes, 110.0))
                .child(self.space_input_field(
                    cx,
                    "space-capacity",
                    SpaceField::CapacityBytes,
                    110.0,
                ))
                .child(self.space_input_field(
                    cx,
                    "space-growth-window",
                    SpaceField::GrowthWindow,
                    120.0,
                ))
                .child(Self::button(
                    cx,
                    "space-use-scan-folder",
                    "Use scanned folder",
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        let path = this.space_form.path.trim().to_string();
                        if !path.is_empty() {
                            this.space_form.cleanup_source = path;
                        }
                        cx.notify();
                    },
                )),
        );
        let backup_label = "Snapshot source into vault first (restorable undo)";
        reclaim_panel = reclaim_panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(Self::toggle_pill(
                    cx,
                    "space-cleanup-backup",
                    backup_label,
                    self.space_cleanup.backup,
                    |this, _, _, cx| {
                        this.toggle_cleanup_backup(CleanupWhich::Space);
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "space-cleanup-plan",
                    "Build cleanup plan",
                    theme::accent(),
                    theme::bg(),
                    |this, _, _, cx| {
                        this.submit_space_cleanup_plan();
                        cx.notify();
                    },
                )),
        );
        reclaim_panel =
            reclaim_panel.child(Self::section_label("RETENTION POLICY (empty = keep all)"));
        reclaim_panel = reclaim_panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_end()
                .gap_2()
                .child(self.space_input_field(
                    cx,
                    "space-keep-latest",
                    SpaceField::KeepLatest,
                    110.0,
                ))
                .child(self.space_input_field(cx, "space-hourly", SpaceField::Hourly, 80.0))
                .child(self.space_input_field(cx, "space-daily", SpaceField::Daily, 80.0))
                .child(self.space_input_field(cx, "space-weekly", SpaceField::Weekly, 80.0))
                .child(self.space_input_field(cx, "space-monthly", SpaceField::Monthly, 80.0))
                .child(self.space_input_field(cx, "space-yearly", SpaceField::Yearly, 80.0)),
        );
        reclaim_panel = reclaim_panel.child(Self::section_label(
            "TIER POLICY (optional — default vault config)",
        ));
        reclaim_panel = reclaim_panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_end()
                .gap_2()
                .child(self.space_input_field(cx, "space-hot-days", SpaceField::HotDays, 110.0))
                .child(self.space_input_field(cx, "space-warm-days", SpaceField::WarmDays, 110.0))
                .child(Self::button(
                    cx,
                    "space-reclaim-run",
                    "Simulate reclaim",
                    theme::accent(),
                    theme::bg(),
                    |this, _, _, cx| {
                        this.submit_space_reclaim();
                        cx.notify();
                    },
                )),
        );
        if let Some(error) = self.space_reclaim_error.clone() {
            reclaim_panel = reclaim_panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Reclaim simulation failed: {error}")),
            );
        }
        if let Some(report) = self.space_reclaim_report.clone() {
            reclaim_panel = reclaim_panel.child(Self::render_reclaim_report(&report));
        }
        if self.space_cleanup.has_state() {
            reclaim_panel = reclaim_panel.child(self.cleanup_flow_panel(CleanupWhich::Space, cx));
        }
        root = root.child(reclaim_panel);
        root.child(self.ai_organize_panel(cx))
    }

    // ----- AI duplicate review + AI organizer panels -------------------

    #[allow(clippy::too_many_lines)]
    fn ai_duplicate_review_panel(&mut self, cx: &mut Context<Self>) -> Div {
        let offline = self.client.offline();
        let has_scan = self.duplicates_report.is_some();
        let mut block = div().flex().flex_col().gap_2();
        block = block.child(Self::section_label("AI DUPLICATE REVIEW — ADVISORY ONLY"));
        block = block.child(Self::hint(
            "Sends cluster metadata (paths, sizes, evidence) to the configured model endpoint — never file contents. Uses the scan form's live folders and/or vault snapshot filters (snapshot-only scans included). Exact clusters stay advisory and feed the confirmed cleanup flow; near/perceptual clusters always require manual review; snapshot members are immutable and suggestions are advisory only. Nothing is deleted or moved.".to_string(),
        ));
        if offline {
            block = block.child(Self::hint(
                "Sample data — connect limniumd to ask AI for a duplicate review.".to_string(),
            ));
        }
        let mut actions = div().flex().flex_wrap().items_center().gap_2();
        if has_scan {
            actions = actions.child(Self::button(
                cx,
                "ai-dups-dry",
                "Ask AI · dry run",
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| {
                    this.submit_ai_duplicate_review(true);
                    cx.notify();
                },
            ));
            actions = actions.child(Self::button(
                cx,
                "ai-dups-live",
                "Ask AI for review (advisory)",
                theme::accent(),
                theme::bg(),
                |this, _, _, cx| {
                    this.submit_ai_duplicate_review(false);
                    cx.notify();
                },
            ));
        } else {
            actions = actions.child(Self::hint(
                "Run a duplicates scan first to enable the AI review.".to_string(),
            ));
        }
        block = block.child(actions);
        if let Some(error) = self.ai_dup_error.clone() {
            block = block.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("AI duplicate review failed: {error}")),
            );
        }
        if let Some(report) = self.ai_dup_report.clone() {
            block = block.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::fg_soft())
                    .child(ai_ui::review_headline(&report)),
            );
            block = block.child(Self::hint(ai_ui::review_state_line(&report)));
            if let Some(line) = ai_ui::review_preview_line(&report) {
                block = block.child(Self::hint(line));
            }
            if report.sent {
                block = block.child(Self::hint(ai_ui::usage_line(
                    &report.usage,
                    report.estimated_cost_usd,
                )));
            }
            for suggestion in &report.suggestions {
                let tone = if ai_ui::trust_requires_review(&suggestion.trust) {
                    theme::warn()
                } else {
                    theme::exact()
                };
                let mut card = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .rounded_lg()
                    .px_4()
                    .py_3()
                    .bg(dim(theme::bg(), 0.4))
                    .border_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(Self::chip(
                                ai_ui::trust_badge_label(&suggestion.trust),
                                tone,
                            ))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(theme::fg_soft())
                                    .child(ai_ui::review_suggestion_headline(suggestion)),
                            ),
                    );
                for line in ai_ui::review_suggestion_lines(suggestion, ai_ui::MAX_PATH_LINES) {
                    card = card.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme::fg_muted())
                            .child(line),
                    );
                }
                block = block.child(card);
            }
            for note in &report.notes {
                block = block.child(Self::hint(note.clone()));
            }
        }
        block.child(Self::hint(
            "CLI twin: limnium ai duplicates --path <dir> [--from-snapshots] [--include-snapshots] [--seq N] [--dry-run] --json (also over --daemon). Advisory only — review before acting.".to_string(),
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn ai_organize_panel(&mut self, cx: &mut Context<Self>) -> Div {
        let offline = self.client.offline();
        let mut panel = Self::panel("AI folder organizer — advisory plan, confirmed apply");
        panel = panel.child(Self::hint(
            "Uses the folder in the Live disk scan field above as the root. The model receives only the bounded file inventory (paths, sizes, extensions — never contents). A plan is advisory and moves nothing; apply requires typing the exact plan id, takes a pre-organize vault snapshot by default, moves regular files by same-root rename without overwriting, and journals every move for undo.".to_string(),
        ));
        if offline {
            panel = panel.child(Self::hint(
                "Sample data — connect limniumd to generate and apply AI organize plans."
                    .to_string(),
            ));
        }
        panel = panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_end()
                .gap_2()
                .child(self.ai_organize_input_field(
                    cx,
                    "ai-organize-max-files",
                    AiOrganizeField::MaxFiles,
                    130.0,
                ))
                .child(Self::button(
                    cx,
                    "ai-organize-dry",
                    "Organize with AI · dry run",
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.submit_ai_organize_plan(true);
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "ai-organize-plan",
                    "Organize with AI",
                    theme::accent(),
                    theme::bg(),
                    |this, _, _, cx| {
                        this.submit_ai_organize_plan(false);
                        cx.notify();
                    },
                )),
        );
        if let Some(error) = self.ai_organize.plan_error.clone() {
            panel = panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Organize plan failed: {error}")),
            );
        }
        if let Some(report) = self.ai_organize.plan_report.clone() {
            panel = panel.child(Self::render_text_lines(
                "AI ORGANIZE PLAN",
                &ai_ui::organize_plan_report_lines(&report),
            ));
        }
        if let Some(plan) = self.ai_organize.plan().cloned() {
            panel = panel.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(Self::chip(
                        "same-root rename only · never overwrites",
                        theme::ok(),
                    ))
                    .child(Self::toggle_pill(
                        cx,
                        "ai-organize-backup",
                        "Snapshot folder into vault first (restorable undo)",
                        self.ai_organize.backup,
                        |this, _, _, cx| {
                            this.ai_organize.backup = !this.ai_organize.backup;
                            cx.notify();
                        },
                    )),
            );
            panel = panel.child(self.ai_organize_input_field(
                cx,
                "ai-organize-confirm",
                AiOrganizeField::Confirm,
                320.0,
            ));
            let confirmed = self.ai_organize.confirm_matches();
            let mut actions = div().flex().flex_wrap().items_center().gap_2();
            if confirmed {
                actions = actions.child(Self::button(
                    cx,
                    "ai-organize-apply",
                    format!("Apply {} move(s) (confirmed)", plan.moves.len()),
                    theme::danger(),
                    theme::danger(),
                    |this, _, _, cx| {
                        this.submit_ai_organize_apply();
                        cx.notify();
                    },
                ));
            } else {
                actions = actions.child(Self::hint(
                    "Type the exact plan id above to enable Apply.".to_string(),
                ));
            }
            actions = actions.child(Self::button(
                cx,
                "ai-organize-undo",
                "Undo journaled moves",
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| {
                    this.submit_ai_organize_undo();
                    cx.notify();
                },
            ));
            actions = actions.child(Self::button(
                cx,
                "ai-organize-clear",
                "Clear plan",
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| {
                    this.ai_organize.reset_plan_state();
                    cx.notify();
                },
            ));
            panel = panel.child(actions);
            if confirmed {
                let hint = if self.ai_organize.backup {
                    "Confirmed: apply revalidates the plan digest and every file, takes a pre-organize vault snapshot, then performs same-root renames (no overwrites) and journals each move."
                } else {
                    "Confirmed without a vault snapshot: apply revalidates the plan and files and journals each move; undo relies on the journal alone."
                };
                panel = panel.child(Self::hint(hint.to_string()));
            }
        }
        if let Some(error) = self.ai_organize.apply_error.clone() {
            panel = panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Organize apply failed: {error}")),
            );
        }
        if let Some(report) = self.ai_organize.apply_report.clone() {
            panel = panel.child(Self::render_text_lines(
                "ORGANIZE APPLY",
                &ai_ui::organize_apply_report_lines(&report),
            ));
        }
        if let Some(error) = self.ai_organize.undo_error.clone() {
            panel = panel.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Organize undo failed: {error}")),
            );
        }
        if let Some(report) = self.ai_organize.undo_report.clone() {
            panel = panel.child(Self::render_text_lines(
                "ORGANIZE UNDO",
                &ai_ui::organize_undo_report_lines(&report),
            ));
        }
        panel.child(Self::hint(
            "CLI twin: limnium ai organize plan <dir> --plan-out plan.json, limnium ai organize apply --plan plan.json --confirm <plan_id>, limnium ai organize undo --plan plan.json (also over --daemon). AI output is advisory: review before confirming.".to_string(),
        ))
    }

    // ----- live duplicates scan (#96, #111) ----------------------------

    fn submit_duplicates_scan(&mut self) {
        self.duplicates_cleanup.reset_plan();
        self.ai_dup_report = None;
        self.ai_dup_error = None;
        let home = crate::model::home_dir();
        let request = match self.duplicates_form.build_request(home.as_deref()) {
            Ok(request) => request,
            Err(error) => {
                self.duplicates_report = None;
                self.duplicates_error = Some(error);
                return;
            }
        };
        match self.client.duplicates_scan(&request) {
            Some(Ok(report)) => {
                self.duplicates_report = Some(report);
                self.duplicates_error = None;
                self.duplicates_keeps.clear();
            }
            Some(Err(error)) => {
                self.duplicates_report = None;
                self.duplicates_error = Some(error);
            }
            None => {
                self.duplicates_report = None;
                self.duplicates_error = Some(duplicates_ui::unavailable_message(
                    self.client.offline(),
                    "scan for duplicates",
                ));
            }
        }
    }

    // ----- AI assistant (Settings card, duplicate review, organizer) ---

    fn ensure_ai_config_loaded(&mut self) {
        if self.ai_config_loaded {
            return;
        }
        self.ai_config_loaded = true;
        if self.client.offline() {
            return;
        }
        match self.client.ai_config() {
            Some(Ok(view)) => {
                self.ai_config_form = AiConfigForm::from_view(&view);
                self.ai_config_view = Some(view);
                self.ai_config_error = None;
            }
            Some(Err(error)) => {
                self.ai_config_error = Some(error);
            }
            None => {
                self.ai_config_view = None;
            }
        }
    }

    fn on_ai_config_field_key(
        &mut self,
        field: AiConfigField,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        let current = field.get(&self.ai_config_form).to_string();
        match edit_path_input(
            &current,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                *field.get_mut(&mut self.ai_config_form) = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_ai_config();
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    fn ai_config_input_field(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        field: AiConfigField,
        width: f32,
    ) -> Div {
        let focus = self.ai_config_focus[field.index()].clone();
        let focus_click = focus.clone();
        let raw = field.get(&self.ai_config_form);
        let empty = raw.trim().is_empty();
        let text = if empty {
            field.placeholder().to_string()
        } else {
            raw.to_string()
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_muted())
                    .child(field.label().to_string()),
            )
            .child(
                div()
                    .id(id)
                    .track_focus(&focus)
                    .cursor(CursorStyle::IBeam)
                    .w(px(width))
                    .min_h(px(MIN_HIT))
                    .rounded_lg()
                    .px_3()
                    .py(px(6.))
                    .text_size(px(12.))
                    .bg(theme::bg())
                    .border_1()
                    .border_color(theme::border_hi())
                    .text_color(if empty {
                        theme::fg_faint()
                    } else {
                        theme::fg()
                    })
                    .focus(|s| s.border_color(theme::accent()))
                    .on_click(cx.listener(move |_this, _, window, cx| {
                        window.focus(&focus_click);
                        cx.notify();
                    }))
                    .on_key_down(cx.listener(move |this, event, window, cx| {
                        this.on_ai_config_field_key(field, event, window, cx);
                    }))
                    .child(text),
            )
    }

    fn submit_ai_config(&mut self) {
        let request = match self.ai_config_form.build_request() {
            Ok(request) => request,
            Err(error) => {
                self.ai_config_error = Some(error);
                return;
            }
        };
        let offline = self.client.offline();
        match self.client.save_ai_config(&request) {
            Some(Ok(view)) => {
                self.ai_config_form = AiConfigForm::from_view(&view);
                self.ai_config_view = Some(view);
                self.ai_config_error = None;
                self.ai_test_report = None;
                self.ai_test_error = None;
                self.toast = Some("AI assistant configuration saved".into());
            }
            Some(Err(error)) => {
                self.ai_config_error = Some(error);
            }
            None => {
                self.ai_config_error = Some(ai_ui::unavailable_message(
                    offline,
                    "save the AI assistant configuration",
                ));
            }
        }
    }

    fn run_ai_test(&mut self, dry_run: bool) {
        let offline = self.client.offline();
        match self.client.test_ai(dry_run) {
            Some(Ok(report)) => {
                self.ai_test_report = Some(report);
                self.ai_test_error = None;
            }
            Some(Err(error)) => {
                self.ai_test_report = None;
                self.ai_test_error = Some(error);
            }
            None => {
                self.ai_test_report = None;
                self.ai_test_error = Some(ai_ui::unavailable_message(
                    offline,
                    "test the AI connection",
                ));
            }
        }
    }

    fn on_ai_ask_field_key(
        &mut self,
        field: AiAskField,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        let current = field.get(&self.ai_ask_form).to_string();
        match edit_path_input(
            &current,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                *field.get_mut(&mut self.ai_ask_form) = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_ai_ask(false, cx);
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    fn ai_ask_input_field(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        field: AiAskField,
        width: f32,
    ) -> Div {
        let focus = self.ai_ask_focus[field.index()].clone();
        let focus_click = focus.clone();
        let raw = field.get(&self.ai_ask_form);
        let empty = raw.trim().is_empty();
        let text = if empty {
            field.placeholder().to_string()
        } else {
            raw.to_string()
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_muted())
                    .child(field.label().to_string()),
            )
            .child(
                div()
                    .id(id)
                    .track_focus(&focus)
                    .cursor(CursorStyle::IBeam)
                    .w(px(width))
                    .min_h(px(MIN_HIT))
                    .rounded_lg()
                    .px_3()
                    .py(px(6.))
                    .text_size(px(12.))
                    .bg(theme::bg())
                    .border_1()
                    .border_color(theme::border_hi())
                    .text_color(if empty {
                        theme::fg_faint()
                    } else {
                        theme::fg()
                    })
                    .focus(|s| s.border_color(theme::accent()))
                    .on_click(cx.listener(move |_this, _, window, cx| {
                        window.focus(&focus_click);
                        cx.notify();
                    }))
                    .on_key_down(cx.listener(move |this, event, window, cx| {
                        this.on_ai_ask_field_key(field, event, window, cx);
                    }))
                    .child(text),
            )
    }

    fn submit_ai_ask(&mut self, dry_run: bool, cx: &mut Context<Self>) {
        let mut form = self.ai_ask_form.clone();
        let home = crate::model::home_dir();
        form.path = crate::model::expand_home(&form.path, home.as_deref());
        let request =
            match form.build_request_with_history(dry_run, self.ai_ask_conversation.turns()) {
                Ok(request) => request,
                Err(error) => {
                    self.ai_ask_stream.reset();
                    self.ai_ask_report = None;
                    self.ai_ask_error = Some(error);
                    return;
                }
            };
        let offline = self.client.offline();
        if dry_run {
            // Dry-run previews are non-streaming (nothing is sent).
            self.ai_ask_stream.reset();
            match self.client.ai_ask(&request) {
                Some(Ok(report)) => {
                    self.ai_ask_report = Some(report);
                    self.ai_ask_error = None;
                }
                Some(Err(error)) => {
                    self.ai_ask_report = None;
                    self.ai_ask_error = Some(error);
                }
                None => {
                    self.ai_ask_report = None;
                    self.ai_ask_error =
                        Some(ai_ui::unavailable_message(offline, "ask the AI assistant"));
                }
            }
            return;
        }
        // Live asks stream over daemon IPC. Beginning a new generation
        // supersedes any in-flight stream (its events are ignored); the
        // background thread sends deltas + Done over an mpsc channel that
        // a UI task drains with bounded polling.
        let generation = self.ai_ask_stream.begin(&request.question);
        self.ai_ask_report = None;
        self.ai_ask_error = None;
        if let Some(receiver) = self.client.ai_ask_streaming(&request) {
            Self::spawn_ai_ask_stream(generation, receiver, cx);
        } else {
            self.ai_ask_stream.reset();
            self.ai_ask_error = Some(ai_ui::unavailable_message(offline, "ask the AI assistant"));
        }
    }

    /// Poll the background streaming channel from a UI task, applying
    /// drained deltas and the final result for `generation` and
    /// notifying the UI. Stale generations (superseded asks or reset)
    /// stop polling.
    fn spawn_ai_ask_stream(
        generation: u64,
        receiver: std::sync::mpsc::Receiver<AiAskStreamEvent>,
        cx: &mut Context<Self>,
    ) {
        cx.spawn(async move |this, cx| loop {
            let mut deltas: Vec<String> = Vec::new();
            let mut done: Option<Result<limnium_core::ai::AiAskReport, String>> = None;
            loop {
                match receiver.try_recv() {
                    Ok(AiAskStreamEvent::Delta(delta)) => deltas.push(delta),
                    Ok(AiAskStreamEvent::Done(result)) => {
                        done = Some(result);
                        break;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        done = Some(Err(
                            "AI ask stream ended unexpectedly without a result".to_string()
                        ));
                        break;
                    }
                }
            }
            let mut finished = false;
            if !deltas.is_empty() || done.is_some() {
                let updated = this.update(cx, |this, cx| {
                    let finished = this.apply_ai_ask_stream(generation, &deltas, done);
                    cx.notify();
                    finished
                });
                match updated {
                    Ok(value) => finished = value,
                    Err(_) => break,
                }
            }
            if finished {
                break;
            }
            let stale = this
                .update(cx, |this, _| {
                    !this.ai_ask_stream.owns_generation(generation)
                })
                .unwrap_or(true);
            if stale {
                break;
            }
            Timer::after(Duration::from_millis(AI_ASK_STREAM_POLL_MILLIS)).await;
        })
        .detach();
    }

    /// Apply drained stream events for `generation`; returns true when
    /// this generation's stream is finished (or stale) so polling can
    /// stop.
    fn apply_ai_ask_stream(
        &mut self,
        generation: u64,
        deltas: &[String],
        done: Option<Result<limnium_core::ai::AiAskReport, String>>,
    ) -> bool {
        if !self.ai_ask_stream.owns_generation(generation) {
            return true;
        }
        for delta in deltas {
            self.ai_ask_stream.apply_delta(generation, delta);
        }
        let Some(result) = done else {
            return false;
        };
        self.ai_ask_stream.finish(generation);
        match result {
            Ok(report) => {
                let question = self.ai_ask_stream.question().to_string();
                let mut history_error = None;
                if report.sent && !report.dry_run && !report.answer.trim().is_empty() {
                    if let Err(error) = self.ai_ask_conversation.record(&question, &report.answer) {
                        history_error = Some(format!(
                            "answer received but conversation history could not be updated: {error}"
                        ));
                    }
                }
                self.ai_ask_report = Some(report);
                self.ai_ask_error = history_error;
            }
            Err(error) => {
                self.ai_ask_report = None;
                self.ai_ask_error = Some(error);
            }
        }
        true
    }

    fn submit_ai_duplicate_review(&mut self, dry_run: bool) {
        if self.duplicates_report.is_none() {
            self.ai_dup_report = None;
            self.ai_dup_error =
                Some("run a duplicates scan first — the AI review needs a scan result".to_string());
            return;
        }
        let home = crate::model::home_dir();
        let scan_request = match self.duplicates_form.build_request(home.as_deref()) {
            Ok(request) => request,
            Err(error) => {
                self.ai_dup_report = None;
                self.ai_dup_error = Some(error);
                return;
            }
        };
        let request = match ai_ui::build_ai_review_request(&scan_request, dry_run) {
            Ok(request) => request,
            Err(error) => {
                self.ai_dup_report = None;
                self.ai_dup_error = Some(error);
                return;
            }
        };
        let offline = self.client.offline();
        match self.client.ai_review_duplicates(&request) {
            Some(Ok(report)) => {
                self.ai_dup_report = Some(report);
                self.ai_dup_error = None;
            }
            Some(Err(error)) => {
                self.ai_dup_report = None;
                self.ai_dup_error = Some(error);
            }
            None => {
                self.ai_dup_report = None;
                self.ai_dup_error = Some(ai_ui::unavailable_message(
                    offline,
                    "review duplicates with AI",
                ));
            }
        }
    }

    fn on_ai_organize_field_key(
        &mut self,
        field: AiOrganizeField,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        let current = field.get(&self.ai_organize).to_string();
        match edit_path_input(
            &current,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                *field.get_mut(&mut self.ai_organize) = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                if field == AiOrganizeField::MaxFiles {
                    self.submit_ai_organize_plan(false);
                    cx.notify();
                }
            }
            PathInputEdit::Ignore => {}
        }
    }

    fn ai_organize_input_field(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        field: AiOrganizeField,
        width: f32,
    ) -> Div {
        let focus = self.ai_organize_focus[field.index()].clone();
        let focus_click = focus.clone();
        let raw = field.get(&self.ai_organize);
        let empty = raw.trim().is_empty();
        let text = if empty {
            field.placeholder().to_string()
        } else {
            raw.to_string()
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_muted())
                    .child(field.label().to_string()),
            )
            .child(
                div()
                    .id(id)
                    .track_focus(&focus)
                    .cursor(CursorStyle::IBeam)
                    .w(px(width))
                    .min_h(px(MIN_HIT))
                    .rounded_lg()
                    .px_3()
                    .py(px(6.))
                    .text_size(px(12.))
                    .bg(theme::bg())
                    .border_1()
                    .border_color(theme::border_hi())
                    .text_color(if empty {
                        theme::fg_faint()
                    } else {
                        theme::fg()
                    })
                    .focus(|s| s.border_color(theme::accent()))
                    .on_click(cx.listener(move |_this, _, window, cx| {
                        window.focus(&focus_click);
                        cx.notify();
                    }))
                    .on_key_down(cx.listener(move |this, event, window, cx| {
                        this.on_ai_organize_field_key(field, event, window, cx);
                    }))
                    .child(text),
            )
    }

    fn submit_ai_organize_plan(&mut self, dry_run: bool) {
        let request = match ai_ui::organize_plan_request(
            &self.space_form.path,
            &self.ai_organize.max_files,
            dry_run,
        ) {
            Ok(request) => request,
            Err(error) => {
                self.ai_organize.set_plan_error(error);
                return;
            }
        };
        let offline = self.client.offline();
        match self.client.ai_organize_plan(&request) {
            Some(Ok(report)) => self.ai_organize.set_plan_report(report),
            Some(Err(error)) => self.ai_organize.set_plan_error(error),
            None => self.ai_organize.set_plan_error(ai_ui::unavailable_message(
                offline,
                "generate an organize plan with AI",
            )),
        }
    }

    fn submit_ai_organize_apply(&mut self) {
        let Some(plan) = self.ai_organize.plan().cloned() else {
            return;
        };
        let no_backup = !self.ai_organize.backup;
        let request = match ai_ui::organize_apply_request(
            &plan,
            &self.ai_organize.confirm_input,
            no_backup,
        ) {
            Ok(request) => request,
            Err(error) => {
                self.ai_organize.set_apply_error(error);
                return;
            }
        };
        let offline = self.client.offline();
        match self.client.ai_organize_apply(&request) {
            Some(Ok(report)) => self.ai_organize.set_apply_report(report),
            Some(Err(error)) => self.ai_organize.set_apply_error(error),
            None => self.ai_organize.set_apply_error(ai_ui::unavailable_message(
                offline,
                "apply the organize plan",
            )),
        }
    }

    fn submit_ai_organize_undo(&mut self) {
        let Some(plan) = self.ai_organize.plan().cloned() else {
            return;
        };
        let offline = self.client.offline();
        match self.client.ai_organize_undo(&plan) {
            Some(Ok(report)) => self.ai_organize.set_undo_report(report),
            Some(Err(error)) => self.ai_organize.set_undo_error(error),
            None => self.ai_organize.set_undo_error(ai_ui::unavailable_message(
                offline,
                "undo the organize plan",
            )),
        }
    }

    fn on_duplicates_field_key(
        &mut self,
        field: DuplicatesField,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        let current = field.get(&self.duplicates_form).to_string();
        match edit_path_input(
            &current,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                *field.get_mut(&mut self.duplicates_form) = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_duplicates_scan();
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    fn duplicates_input_field(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        field: DuplicatesField,
        width: f32,
    ) -> Div {
        let focus = self.duplicates_focus[field.index()].clone();
        let focus_click = focus.clone();
        let raw = field.get(&self.duplicates_form);
        let empty = raw.trim().is_empty();
        let text = if empty {
            field.placeholder().to_string()
        } else {
            raw.to_string()
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_muted())
                    .child(field.label().to_string()),
            )
            .child(
                div()
                    .id(id)
                    .track_focus(&focus)
                    .cursor(CursorStyle::IBeam)
                    .w(px(width))
                    .min_h(px(MIN_HIT))
                    .rounded_lg()
                    .px_3()
                    .py(px(6.))
                    .text_size(px(12.))
                    .bg(theme::bg())
                    .border_1()
                    .border_color(theme::border_hi())
                    .text_color(if empty {
                        theme::fg_faint()
                    } else {
                        theme::fg()
                    })
                    .focus(|s| s.border_color(theme::accent()))
                    .on_click(cx.listener(move |_this, _, window, cx| {
                        window.focus(&focus_click);
                        cx.notify();
                    }))
                    .on_key_down(cx.listener(move |this, event, window, cx| {
                        this.on_duplicates_field_key(field, event, window, cx);
                    }))
                    .child(text),
            )
    }

    fn pick_duplicates_folder(cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: true,
            prompt: Some(PICK_DUPLICATES_PROMPT.into()),
        });
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(paths))) => {
                let _ = this.update(cx, |this, cx| {
                    for path in paths {
                        this.duplicates_form.paths = duplicates_ui::append_path(
                            &this.duplicates_form.paths,
                            &path.display().to_string(),
                        );
                    }
                    cx.notify();
                });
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

    fn duplicate_section(
        &mut self,
        title: &str,
        caption: &str,
        tone: Rgba,
        clusters: &[limnium_core::duplicates::DuplicateCluster],
        cx: &mut Context<Self>,
    ) -> Div {
        let mut block = div().flex().flex_col().gap_2();
        block = block.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .w_full()
                .rounded_lg()
                .px_3()
                .py_2()
                .bg(dim(tone, 0.08))
                .border_1()
                .border_color(dim(tone, 0.28))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(dot(tone, 8.))
                        .child(
                            div()
                                .text_size(px(11.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(tone)
                                .child(title.to_string()),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(theme::fg_muted())
                                .child(caption.to_string()),
                        )
                        .child(Self::chip(&clusters.len().to_string(), tone)),
                ),
        );
        if clusters.is_empty() {
            return block.child(Self::hint(
                "No clusters found in this category.".to_string(),
            ));
        }
        for cluster in clusters {
            block = block.child(self.duplicate_cluster_card(cluster, cx));
        }
        block
    }

    #[allow(clippy::too_many_lines)]
    fn duplicate_cluster_card(
        &mut self,
        cluster: &limnium_core::duplicates::DuplicateCluster,
        cx: &mut Context<Self>,
    ) -> Div {
        let tone = match cluster.kind {
            limnium_core::duplicates::DuplicateKind::Exact => theme::exact(),
            limnium_core::duplicates::DuplicateKind::Near => theme::similar(),
            limnium_core::duplicates::DuplicateKind::Perceptual => theme::accent(),
        };
        let trust_tone = if cluster.auto_selectable {
            theme::ok()
        } else {
            theme::similar()
        };
        let mut members = div()
            .flex()
            .flex_col()
            .gap_1()
            .rounded_lg()
            .p_1()
            .bg(dim(theme::bg(), 0.45))
            .border_1()
            .border_color(theme::border());
        for member in &cluster.members {
            let keep = duplicates_ui::is_keep(cluster, &self.duplicates_keeps, &member.path);
            let cluster_id = cluster.id.clone();
            let member_path = member.path.clone();
            let live_root = match &member.origin {
                limnium_core::duplicates::MemberOrigin::Live { root } => Some(root.clone()),
                limnium_core::duplicates::MemberOrigin::Snapshot { .. } => None,
            };
            let quicklook_ready =
                live_root.is_some() && duplicates_ui::resolve_live_member_path(member).is_some();
            let mut row = div()
                .id(SharedString::from(format!(
                    "dup-member-{}-{}",
                    cluster.id, member.path
                )))
                .focusable()
                .tab_index(0)
                .cursor_pointer()
                .rounded_md()
                .px_3()
                .py_2()
                .min_h(px(MIN_HIT))
                .flex()
                .flex_wrap()
                .items_center()
                .gap_3()
                .border_1()
                .border_color(if keep {
                    dim(theme::ok(), 0.55)
                } else {
                    dim(theme::accent(), 0.0)
                })
                .bg(if keep {
                    dim(theme::ok(), 0.10)
                } else {
                    dim(theme::bg(), 0.0)
                })
                .hover(|s| s.bg(theme::muted()))
                .focus(|s| s.border_color(theme::accent()))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.duplicates_keeps
                        .insert(cluster_id.clone(), member_path.clone());
                    cx.notify();
                }))
                .child(if keep {
                    div()
                        .size(px(16.))
                        .flex_none()
                        .rounded_full()
                        .bg(theme::ok())
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(glyph(Glyph::Check, theme::bg(), 10.))
                } else {
                    div()
                        .size(px(16.))
                        .flex_none()
                        .rounded_full()
                        .border_1()
                        .border_color(theme::border_hi())
                        .bg(theme::bg())
                })
                .child(
                    div()
                        .text_size(px(10.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(if keep { theme::ok() } else { theme::fg_faint() })
                        .child(if keep { "KEEP" } else { "CHOOSE KEEP" }),
                )
                .child(
                    div()
                        .flex_grow()
                        .min_w(px(0.))
                        .truncate()
                        .text_size(px(12.))
                        .text_color(theme::fg())
                        .child(member.path.clone()),
                )
                .child(
                    div()
                        .font(tabular(FontWeight::MEDIUM))
                        .text_size(px(11.5))
                        .text_color(theme::fg_soft())
                        .child(fmt_bytes(member.size)),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::fg_faint())
                        .child(duplicates_ui::member_origin_label(&member.origin)),
                );
            if !member.origin.is_live() {
                row = row.child(Self::chip(
                    "snapshot history — immutable",
                    theme::fg_muted(),
                ));
            }
            if quicklook_ready {
                if let Some(root) = live_root {
                    let ql_path = member.path.clone();
                    row = row.child(Self::button(
                        cx,
                        SharedString::from(format!(
                            "dup-member-quicklook-{}-{}",
                            cluster.id, member.path
                        )),
                        crate::quicklook::QUICKLOOK_LABEL,
                        theme::muted(),
                        theme::fg(),
                        move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.live_disk_quicklook(&root, &ql_path);
                            cx.notify();
                        },
                    ));
                }
            }
            members = members.child(row);
        }
        let mut evidence = div().flex().flex_wrap().items_center().gap_2();
        for line in duplicates_ui::evidence_lines(cluster) {
            evidence = evidence.child(Self::chip(&line, theme::fg_muted()));
        }
        let keep_label = match duplicates_ui::effective_keep(cluster, &self.duplicates_keeps) {
            Some(path) => format!("effective keep: {path}"),
            None => "no keep suggestion — review manually".to_string(),
        };
        let mut card = div()
            .flex()
            .flex_col()
            .gap_2()
            .rounded_xl()
            .p_4()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(dot(tone, 8.))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::fg())
                                    .child(duplicates_ui::cluster_heading(cluster)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_end()
                            .gap_2()
                            .child(if cluster.auto_selectable {
                                Self::chip(
                                    &format!(
                                        "reclaimable ≤ {}",
                                        fmt_bytes(cluster.reclaimable_bytes)
                                    ),
                                    theme::ok(),
                                )
                            } else {
                                Self::chip("never auto-selected — review only", theme::similar())
                            })
                            .child(Self::chip(&duplicates_ui::trust_badge(cluster), trust_tone)),
                    ),
            )
            .child(members);
        if !cluster.evidence.is_empty() {
            card = card.child(evidence);
        }
        card.child(
            div()
                .text_size(px(11.5))
                .text_color(theme::fg_soft())
                .child(duplicates_ui::policy_line(cluster)),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(dot(
                    if duplicates_ui::effective_keep(cluster, &self.duplicates_keeps).is_some() {
                        theme::ok()
                    } else {
                        theme::fg_faint()
                    },
                    6.,
                ))
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::fg_muted())
                        .child(keep_label),
                ),
        )
    }

    fn duplicate_cleanup_preview(
        &mut self,
        report: &limnium_core::duplicates::DuplicateReport,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut block = div()
            .flex()
            .flex_col()
            .gap_2()
            .rounded_xl()
            .p_4()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .child(Self::section_label(
                "EXACT-ONLY CLEANUP PREVIEW & PLAN (TRUST LAW)",
            ));
        let mut policies = div().flex().flex_wrap().items_center().gap_2();
        for policy in duplicates_ui::PREVIEW_POLICIES {
            let selected = self.duplicates_preview_policy == policy;
            let id = SharedString::from(format!("dups-preview-{}", policy.as_str()));
            policies = policies.child(Self::toggle_pill(
                cx,
                id,
                policy.as_str(),
                selected,
                move |this, _, _, cx| {
                    this.duplicates_preview_policy = policy;
                    this.duplicates_cleanup.reset_plan();
                    cx.notify();
                },
            ));
        }
        block = block.child(policies);
        let preview = duplicates_ui::exact_cleanup_preview(report, self.duplicates_preview_policy);
        block = block.child(Self::render_text_lines(
            "DECISION REPORT PREVIEW",
            &duplicates_ui::cleanup_preview_lines(&preview),
        ));
        let backup_label = "Snapshot source into vault first (restorable undo)";
        block = block.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(Self::toggle_pill(
                    cx,
                    "dups-cleanup-backup",
                    backup_label,
                    self.duplicates_cleanup.backup,
                    |this, _, _, cx| {
                        this.toggle_cleanup_backup(CleanupWhich::Duplicates);
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "dups-cleanup-plan",
                    "Build exact-duplicate cleanup plan",
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.submit_duplicates_cleanup_plan();
                        cx.notify();
                    },
                )),
        );
        block.child(Self::hint(
            "Only exact duplicates are ever selected; near/perceptual clusters and snapshot copies stay untouched. Building a plan touches nothing; moving files to Trash requires confirming the exact plan id, and undo restores the pre-cleanup vault snapshot.".to_string(),
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn render_duplicates_panel(&mut self, cx: &mut Context<Self>) -> Div {
        let offline = self.client.offline();
        let mut panel = Self::panel("Live duplicates & similarity scan");
        panel = panel.child(Self::hint(
            "Scans live folders and/or vault snapshots: exact content-defined chunk matches, near-duplicate chunk overlap, and pure-Rust perceptual image similarity (PNG, JPEG, BMP, PNM). Only exact duplicates are auto-selectable; similar clusters always require review (Trust law).".to_string(),
        ));
        if offline {
            panel = panel.child(notice(
                theme::warn(),
                Glyph::Info,
                "Sample data — connect limniumd to scan for duplicates and similarity clusters.",
            ));
        }
        panel = panel.child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .rounded_lg()
                .p_3()
                .bg(dim(theme::bg(), 0.35))
                .border_1()
                .border_color(theme::border())
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_end()
                        .gap_2()
                        .child(self.duplicates_input_field(
                            cx,
                            "dups-paths",
                            DuplicatesField::Paths,
                            340.0,
                        ))
                        .child(Self::button(
                            cx,
                            "dups-scan-run",
                            "Scan",
                            theme::accent(),
                            theme::bg(),
                            |this, _, _, cx| {
                                this.submit_duplicates_scan();
                                cx.notify();
                            },
                        ))
                        .child(Self::button(
                            cx,
                            "dups-scan-pick",
                            "Choose Folders…",
                            theme::muted(),
                            theme::fg(),
                            |_this, _, _, cx| {
                                Self::pick_duplicates_folder(cx);
                            },
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(Self::toggle_pill(
                            cx,
                            "dups-from-snapshots",
                            "From snapshots",
                            self.duplicates_form.from_snapshots,
                            |this, _, _, cx| {
                                this.duplicates_form.from_snapshots =
                                    !this.duplicates_form.from_snapshots;
                                cx.notify();
                            },
                        ))
                        .child(Self::toggle_pill(
                            cx,
                            "dups-include-snapshots",
                            "Include snapshots",
                            self.duplicates_form.include_snapshots,
                            |this, _, _, cx| {
                                this.duplicates_form.include_snapshots =
                                    !this.duplicates_form.include_snapshots;
                                cx.notify();
                            },
                        ))
                        .child(Self::toggle_pill(
                            cx,
                            "dups-perceptual",
                            "Perceptual images",
                            self.duplicates_form.perceptual,
                            |this, _, _, cx| {
                                this.duplicates_form.perceptual = !this.duplicates_form.perceptual;
                                cx.notify();
                            },
                        ))
                        .child(Self::toggle_pill(
                            cx,
                            "dups-only-exact",
                            "Only exact",
                            self.duplicates_form.only_exact,
                            |this, _, _, cx| {
                                this.duplicates_form.only_exact = !this.duplicates_form.only_exact;
                                cx.notify();
                            },
                        ))
                        .child(Self::toggle_pill(
                            cx,
                            "dups-filters-toggle",
                            "Filters",
                            self.duplicates_filters_open,
                            |this, _, _, cx| {
                                this.duplicates_filters_open = !this.duplicates_filters_open;
                                cx.notify();
                            },
                        )),
                ),
        );
        if self.duplicates_filters_open {
            panel = panel.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .rounded_lg()
                    .p_3()
                    .bg(dim(theme::bg(), 0.25))
                    .border_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_end()
                            .gap_2()
                            .child(self.duplicates_input_field(
                                cx,
                                "dups-seqs",
                                DuplicatesField::Seqs,
                                130.0,
                            ))
                            .child(self.duplicates_input_field(
                                cx,
                                "dups-min-size",
                                DuplicatesField::MinSize,
                                100.0,
                            ))
                            .child(self.duplicates_input_field(
                                cx,
                                "dups-max-size",
                                DuplicatesField::MaxSize,
                                100.0,
                            ))
                            .child(self.duplicates_input_field(
                                cx,
                                "dups-extensions",
                                DuplicatesField::Extensions,
                                160.0,
                            ))
                            .child(self.duplicates_input_field(
                                cx,
                                "dups-min-jaccard",
                                DuplicatesField::MinJaccard,
                                90.0,
                            ))
                            .child(self.duplicates_input_field(
                                cx,
                                "dups-perceptual-distance",
                                DuplicatesField::PerceptualDistance,
                                100.0,
                            ))
                            .child(self.duplicates_input_field(
                                cx,
                                "dups-max-files",
                                DuplicatesField::MaxFiles,
                                110.0,
                            )),
                    )
                    .child(Self::hint(
                        "Snapshot inclusion: From snapshots scans vault history instead of live paths; Include snapshots adds vault files to live paths; snapshot ids narrow the snapshot set. Enter runs the scan · Esc clears.".to_string(),
                    )),
            );
        }
        if let Some(error) = self.duplicates_error.clone() {
            panel = panel.child(notice(
                theme::danger(),
                Glyph::Alert,
                format!("Duplicates scan failed: {error}"),
            ));
        }
        if let Some(report) = self.duplicates_report.clone() {
            panel = panel.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .rounded_lg()
                    .px_4()
                    .py_3()
                    .bg(dim(theme::accent(), 0.07))
                    .border_1()
                    .border_color(dim(theme::accent(), 0.28))
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg())
                            .child(duplicates_ui::report_headline(&report)),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme::fg_muted())
                            .child(duplicates_ui::report_counters_line(&report)),
                    ),
            );
            if !report.errors.is_empty() {
                let lines: Vec<String> = report
                    .errors
                    .iter()
                    .take(10)
                    .map(duplicates_ui::issue_line)
                    .collect();
                panel = panel.child(Self::render_text_lines("SCAN ERRORS", &lines));
            }
            let exact = report.exact_clusters.clone();
            let near = report.near_clusters.clone();
            let perceptual = report.perceptual_clusters.clone();
            panel = panel.child(self.duplicate_section(
                "EXACT DUPLICATES",
                "Auto-selectable · exact content match",
                theme::exact(),
                &exact,
                cx,
            ));
            panel = panel.child(self.duplicate_section(
                "NEAR DUPLICATES",
                "Review required · chunk overlap",
                theme::similar(),
                &near,
                cx,
            ));
            panel = panel.child(self.duplicate_section(
                "PERCEPTUAL SIMILARITY",
                "Review required · perceptual image similarity",
                theme::accent(),
                &perceptual,
                cx,
            ));
            panel = panel.child(self.ai_duplicate_review_panel(cx));
            panel = panel.child(self.duplicate_cleanup_preview(&report, cx));
            if self.duplicates_cleanup.has_state() {
                panel = panel.child(self.cleanup_flow_panel(CleanupWhich::Duplicates, cx));
            }
        } else {
            panel = panel.child(empty_card(
                Glyph::Review,
                "No duplicates scan yet",
                "Choose one or more folders (or snapshot ids) above and press Scan. Results split into exact, near, and perceptual tiers — exact is auto-selectable, the rest always needs review.",
            ));
        }
        panel.child(Self::hint(
            "Only exact duplicates are ever selected; near/perceptual clusters and snapshot copies stay untouched. Building a plan touches nothing; moving files to Trash requires confirming the exact plan id, and undo restores the pre-cleanup vault snapshot.".to_string(),
        ))
        .child(Self::hint(
            "CLI twin: limnium duplicates cleanup --path <dir> --policy newest-wins --out plan.json, then limnium reclaim execute --plan plan.json --confirm <plan_id> (moves to Trash), with limnium reclaim undo --plan plan.json --to <dir>. Files are never deleted; undo restores from the vault snapshot.".to_string(),
        ))
    }

    // ----- onboarding wizard (#91) -------------------------------------

    fn daemon_online_for_path(path: &Path) -> bool {
        limnium_cli::ipc::call(path, &limnium_cli::ipc::Request::Ping).is_ok_and(|reply| reply.ok)
    }

    fn vault_probe_for(path: &Path) -> VaultProbe {
        probe_vault(path, Self::daemon_online_for_path(path))
    }

    fn wizard_set_message(&mut self, ok: bool, message: impl Into<String>) {
        if let Some(ui) = self.onboarding.as_mut() {
            ui.message = Some((ok, message.into()));
        }
    }

    fn wizard_vault_path(&self) -> PathBuf {
        let raw = self
            .onboarding
            .as_ref()
            .map_or_else(String::new, |ui| ui.vault_input.clone());
        PathBuf::from(expand_home(&raw, crate::model::home_dir().as_deref()))
    }

    /// Switch the app to `path`: rebuild the client (daemon or labelled
    /// sample), remember it in app prefs, and reset the diagnostics cache.
    fn wizard_adopt_vault(&mut self, path: PathBuf) {
        self.vault_dir = path;
        self.client = crate::client::connect_vault(&self.vault_dir);
        self.prefs.vault_path = Some(self.vault_dir.display().to_string());
        let _ = self.prefs.save();
        self.diag_panel = None;
        self.diag_attempted = false;
        self.drill_report = crate::drill_ui::load_last_drill(&self.vault_dir);
        self.drill_error = None;
        self.reset_search();
        // A conversation belongs to the vault it was asked about.
        self.ai_ask_conversation.clear();
        self.ai_ask_stream.reset();
        self.ai_ask_report = None;
        self.ai_ask_error = None;
    }

    fn wizard_initialize_vault(&mut self) {
        let path = self.wizard_vault_path();
        match limnium_cli::setup::init_vault(&path, &[]) {
            Ok(_) => {
                self.wizard_adopt_vault(path.clone());
                let online = !self.client.offline();
                let note = if online {
                    "Vault initialized — limniumd is connected".to_string()
                } else {
                    format!(
                        "Vault ready at {} — limniumd is not running yet; start it to begin snapshots",
                        path.display()
                    )
                };
                if let Some(ui) = self.onboarding.as_mut() {
                    ui.vault_input = path.display().to_string();
                }
                self.wizard_set_message(true, note);
            }
            Err(error) => {
                self.wizard_set_message(false, format!("Initialize vault failed: {error}"));
            }
        }
    }

    fn apply_picked_vault(&mut self, path: &Path) {
        if limnium_cli::setup::vault_initialized(path) {
            self.wizard_adopt_vault(path.to_path_buf());
            if let Some(ui) = self.onboarding.as_mut() {
                ui.vault_input = path.display().to_string();
            }
            self.wizard_set_message(true, format!("Opened existing vault at {}", path.display()));
        } else {
            self.wizard_set_message(
                false,
                format!(
                    "{} is not an initialized Limnium vault (no catalog.json)",
                    path.display()
                ),
            );
        }
    }

    fn wizard_pick_vault_folder(cx: &mut Context<Self>, locale: Locale) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(i18n::tr(locale, i18n_keys::ACTION_CHOOSE_VAULT_PROMPT).into()),
        });
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(paths))) => {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |this, cx| {
                        this.apply_picked_vault(&path);
                        cx.notify();
                    });
                }
            }
            Ok(Err(error)) => {
                let _ = this.update(cx, |this, cx| {
                    this.wizard_set_message(false, format!("Folder picker failed: {error}"));
                    cx.notify();
                });
            }
            Ok(Ok(None)) | Err(_) => {}
        })
        .detach();
    }

    fn wizard_add_source(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            self.wizard_set_message(false, "Enter a source directory path first");
            return;
        }
        let expanded = expand_home(trimmed, crate::model::home_dir().as_deref());
        let outcome = if self.client.offline() {
            match limnium_cli::setup::apply_schedule_update(
                &self.vault_dir,
                &limnium_cli::setup::ScheduleUpdate {
                    source: Some(Path::new(&expanded)),
                    ..limnium_cli::setup::ScheduleUpdate::default()
                },
            ) {
                Ok(config) => Some(Outcome::done(format!(
                    "Source added: {expanded} — {} source(s) saved to daemon.json (takes effect when limniumd starts)",
                    config.sources.len()
                ))),
                Err(error) => Some(Outcome::failed(format!("add source failed: {error}"))),
            }
        } else {
            self.client.add_source(&expanded)
        };
        let ok = outcome.as_ref().is_some_and(|outcome| outcome.ok);
        self.wizard_set_message(
            ok,
            outcome_message(outcome, "limniumd is unreachable — source not saved"),
        );
        if ok {
            if let Some(ui) = self.onboarding.as_mut() {
                ui.source_input.clear();
            }
        }
    }

    fn apply_wizard_picked_source(&mut self, path: &Path) {
        if let Some(ui) = self.onboarding.as_mut() {
            ui.source_input = path.display().to_string();
        }
        self.wizard_add_source(&path.display().to_string());
    }

    fn wizard_pick_source_folder(cx: &mut Context<Self>, locale: Locale) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(i18n::tr(locale, i18n_keys::ACTION_CHOOSE_FOLDER_PROMPT).into()),
        });
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(paths))) => {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |this, cx| {
                        this.apply_wizard_picked_source(&path);
                        cx.notify();
                    });
                }
            }
            Ok(Err(error)) => {
                let _ = this.update(cx, |this, cx| {
                    this.wizard_set_message(false, format!("Folder picker failed: {error}"));
                    cx.notify();
                });
            }
            Ok(Ok(None)) | Err(_) => {}
        })
        .detach();
    }

    fn wizard_submit_source(&mut self) {
        let raw = self
            .onboarding
            .as_ref()
            .map_or_else(String::new, |ui| ui.source_input.clone());
        self.wizard_add_source(&raw);
    }

    fn wizard_set_rpo(&mut self, secs: u64) {
        let outcome = if self.client.offline() {
            match limnium_cli::setup::apply_schedule_update(
                &self.vault_dir,
                &limnium_cli::setup::ScheduleUpdate {
                    rpo_secs: Some(secs),
                    ..limnium_cli::setup::ScheduleUpdate::default()
                },
            ) {
                Ok(config) => Some(Outcome::done(format!(
                    "RPO set to {} — saved to daemon.json (takes effect when limniumd starts)",
                    rpo_literal(config.rpo_secs)
                ))),
                Err(error) => Some(Outcome::failed(format!("set RPO failed: {error}"))),
            }
        } else {
            self.client.set_rpo(secs)
        };
        let ok = outcome.as_ref().is_some_and(|outcome| outcome.ok);
        if ok {
            if let Some(ui) = self.onboarding.as_mut() {
                ui.rpo_secs = secs;
            }
        }
        self.wizard_set_message(
            ok,
            outcome_message(outcome, "limniumd is unreachable — RPO not changed"),
        );
    }

    fn wizard_identity_path(&self) -> PathBuf {
        let raw = self
            .onboarding
            .as_ref()
            .map_or_else(String::new, |ui| ui.identity_input.clone());
        PathBuf::from(expand_home(&raw, crate::model::home_dir().as_deref()))
    }

    fn wizard_create_identity(&mut self) {
        let path = self.wizard_identity_path();
        match limnium_cli::setup::create_recipient_identity(&path) {
            Ok(public) => {
                match limnium_cli::setup::enable_encryption_with_identity_file(&self.vault_dir, &path)
                {
                    Ok(_) => self.wizard_set_message(
                        true,
                        format!(
                            "Encryption enabled — recipient {public} saved to {}. Keep this identity file private: it unlocks the vault.",
                            path.display()
                        ),
                    ),
                    Err(error) => {
                        self.wizard_set_message(false, format!("Enable encryption failed: {error}"));
                    }
                }
            }
            Err(error) => {
                self.wizard_set_message(false, format!("Create identity failed: {error}"));
            }
        }
    }

    fn wizard_use_identity(&mut self) {
        let path = self.wizard_identity_path();
        match limnium_cli::setup::enable_encryption_with_identity_file(&self.vault_dir, &path) {
            Ok(report) => {
                let recipients = report["recipients"].as_u64().unwrap_or(0);
                let action = if report["initialized"].as_bool().unwrap_or(false) {
                    "Encryption enabled"
                } else if report["added"].as_bool().unwrap_or(false) {
                    "Recipient added"
                } else {
                    "Identity already configured"
                };
                let public = report["public_key"].as_str().unwrap_or("?");
                self.wizard_set_message(
                    true,
                    format!(
                        "{action} — recipient {public} · {recipients} recipient(s) · daemon.json identity_key set"
                    ),
                );
            }
            Err(error) => {
                self.wizard_set_message(false, format!("Use identity failed: {error}"));
            }
        }
    }

    fn apply_wizard_picked_identity(&mut self, path: &Path) {
        if let Some(ui) = self.onboarding.as_mut() {
            ui.identity_input = path.display().to_string();
        }
        self.wizard_use_identity();
    }

    fn wizard_pick_identity_file(cx: &mut Context<Self>, locale: Locale) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(i18n::tr(locale, i18n_keys::ACTION_CHOOSE_IDENTITY_PROMPT).into()),
        });
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(paths))) => {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |this, cx| {
                        this.apply_wizard_picked_identity(&path);
                        cx.notify();
                    });
                }
            }
            Ok(Err(error)) => {
                let _ = this.update(cx, |this, cx| {
                    this.wizard_set_message(false, format!("File picker failed: {error}"));
                    cx.notify();
                });
            }
            Ok(Ok(None)) | Err(_) => {}
        })
        .detach();
    }

    fn wizard_create_signing_key(&mut self) {
        let path = limnium_cli::setup::default_signing_key_path();
        let created = if path.exists() {
            Ok(String::new())
        } else {
            limnium_cli::setup::create_signing_identity(&path)
        };
        match created.and_then(|public| {
            limnium_cli::setup::set_signing_key(&self.vault_dir, &path).map(|()| public)
        }) {
            Ok(public) => {
                let label = if public.is_empty() {
                    format!("Signing key configured: {}", path.display())
                } else {
                    format!(
                        "Signing key generated ({public}) and configured: {}",
                        path.display()
                    )
                };
                self.wizard_set_message(true, label);
            }
            Err(error) => {
                self.wizard_set_message(false, format!("Signing key setup failed: {error}"));
            }
        }
    }

    fn wizard_next(&mut self) {
        let Some(step) = self.onboarding.as_ref().map(|ui| ui.step) else {
            return;
        };
        if step == OnboardingStep::Vault {
            let path = self.wizard_vault_path();
            if !limnium_cli::setup::vault_initialized(&path) {
                self.wizard_set_message(false, "Initialize or open a vault before continuing");
                return;
            }
            if self.vault_dir != path {
                self.wizard_adopt_vault(path);
            }
        }
        if let Some(next) = step.next() {
            if let Some(ui) = self.onboarding.as_mut() {
                ui.step = next;
                ui.message = None;
            }
        }
    }

    fn wizard_back(&mut self) {
        let Some(ui) = self.onboarding.as_ref() else {
            return;
        };
        if let Some(prev) = ui.step.prev() {
            if let Some(ui) = self.onboarding.as_mut() {
                ui.step = prev;
                ui.message = None;
            }
        }
    }

    fn wizard_finish(&mut self) {
        if !limnium_cli::setup::vault_initialized(&self.vault_dir) {
            self.wizard_set_message(false, "Initialize or open a vault before finishing");
            return;
        }
        finish_onboarding(&mut self.prefs);
        self.prefs.vault_path = Some(self.vault_dir.display().to_string());
        let _ = self.prefs.save();
        let offline = self.client.offline();
        self.onboarding = None;
        self.screen = Screen::Overview;
        self.toast = Some(if offline {
            "Setup complete — your settings are saved; start limniumd to begin snapshots".into()
        } else {
            "Setup complete — limniumd is connected".into()
        });
    }

    fn wizard_skip(&mut self) {
        skip_onboarding(&mut self.prefs);
        let _ = self.prefs.save();
        let offline = self.client.offline();
        self.onboarding = None;
        self.screen = Screen::Overview;
        self.toast = Some(if offline {
            "Setup skipped — limniumd is offline; finish setup later from Settings → Help & diagnostics → Setup Wizard".into()
        } else {
            "Setup skipped — reopen it any time from Settings → Help & diagnostics".into()
        });
    }

    fn on_wizard_key(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(step) = self.onboarding.as_ref().map(|ui| ui.step) else {
            return;
        };
        if !matches!(
            step,
            OnboardingStep::Vault | OnboardingStep::Sources | OnboardingStep::Encryption
        ) {
            return;
        }
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        let field = self
            .onboarding
            .as_ref()
            .map(|ui| match step {
                OnboardingStep::Vault => ui.vault_input.clone(),
                OnboardingStep::Sources => ui.source_input.clone(),
                OnboardingStep::Encryption => ui.identity_input.clone(),
                _ => String::new(),
            })
            .unwrap_or_default();
        match edit_path_input(
            &field,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                if let Some(ui) = self.onboarding.as_mut() {
                    match step {
                        OnboardingStep::Vault => ui.vault_input = next,
                        OnboardingStep::Sources => ui.source_input = next,
                        OnboardingStep::Encryption => ui.identity_input = next,
                        _ => {}
                    }
                }
                cx.notify();
            }
            PathInputEdit::Submit => {
                match step {
                    OnboardingStep::Vault => {
                        let path = self.wizard_vault_path();
                        if limnium_cli::setup::vault_initialized(&path) {
                            self.wizard_adopt_vault(path);
                            self.wizard_set_message(true, "Vault ready");
                        } else {
                            self.wizard_initialize_vault();
                        }
                    }
                    OnboardingStep::Sources => self.wizard_submit_source(),
                    OnboardingStep::Encryption => self.wizard_use_identity(),
                    _ => {}
                }
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    fn wizard_text_field(
        &self,
        id: &'static str,
        value: &str,
        placeholder: &str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let focus = self.wizard_focus.clone();
        let focus_click = focus.clone();
        let text = if value.is_empty() {
            placeholder.to_string()
        } else {
            value.to_string()
        };
        div()
            .id(id)
            .track_focus(&focus)
            .cursor(CursorStyle::IBeam)
            .flex_grow()
            .min_h(px(MIN_HIT))
            .rounded_lg()
            .px_3()
            .py(px(8.))
            .text_size(px(12.5))
            .bg(theme::bg())
            .border_1()
            .border_color(theme::border_hi())
            .text_color(if value.is_empty() {
                theme::fg_faint()
            } else {
                theme::fg()
            })
            .focus(|s| s.border_color(theme::accent()))
            .on_click(cx.listener(move |_this, _, window, cx| {
                window.focus(&focus_click);
                cx.notify();
            }))
            .on_key_down(cx.listener(Self::on_wizard_key))
            .child(text)
    }

    fn onboarding_vault_step(&mut self, cx: &mut Context<Self>) -> Div {
        let vault_input = self
            .onboarding
            .as_ref()
            .map_or_else(String::new, |ui| ui.vault_input.clone());
        let path = PathBuf::from(expand_home(
            &vault_input,
            crate::model::home_dir().as_deref(),
        ));
        let probe = Self::vault_probe_for(&path);
        let field = self.wizard_text_field(
            "wizard-vault-input",
            &vault_input,
            "vault directory — e.g. ~/.limnium/vault",
            cx,
        );
        let (tone, label) = if probe.initialized {
            (
                theme::ok(),
                self.text(i18n_keys::ONBOARDING_VAULT_INITIALIZED),
            )
        } else if probe.exists {
            (
                theme::warn(),
                self.text(i18n_keys::ONBOARDING_NOT_INITIALIZED),
            )
        } else {
            (theme::fg_muted(), self.text(i18n_keys::ONBOARDING_MISSING))
        };
        let daemon_note = if probe.daemon_online {
            "limniumd is answering on this vault's IPC socket."
        } else {
            "limniumd is not running yet — you can initialize the vault and save settings now; snapshots start when limniumd runs."
        };
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(Self::chip(label, tone))
                    .child(Self::hint(probe.readiness_sentence_localized(self.locale))),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(Self::section_label(
                        self.text(i18n_keys::ONBOARDING_VAULT_LOCATION),
                    ))
                    .child(field),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(Self::button(
                        cx,
                        "wizard-init",
                        self.text(i18n_keys::ACTION_INITIALIZE_VAULT),
                        theme::accent(),
                        theme::bg(),
                        |this, _, _, cx| {
                            this.wizard_initialize_vault();
                            cx.notify();
                        },
                    ))
                    .child(Self::button(
                        cx,
                        "wizard-open",
                        self.text(i18n_keys::ACTION_OPEN_EXISTING_VAULT),
                        theme::muted(),
                        theme::fg(),
                        |this, _, _, cx| {
                            Self::wizard_pick_vault_folder(cx, this.locale);
                        },
                    )),
            )
            .child(Self::hint(
                "CLI: limnium init [--recipient <hex>]".to_string(),
            ))
            .child(Self::hint(daemon_note.to_string()))
    }

    fn onboarding_sources_step(&mut self, cx: &mut Context<Self>) -> Div {
        let source_input = self
            .onboarding
            .as_ref()
            .map_or_else(String::new, |ui| ui.source_input.clone());
        let daemon_online = !self.client.offline();
        let config = limnium_cli::config::DaemonConfig::load(&self.vault_dir).unwrap_or_default();
        let field = self.wizard_text_field(
            "wizard-source-input",
            &source_input,
            "folder to protect — e.g. ~/Documents",
            cx,
        );
        let mut column = div().flex().flex_col().gap_3();
        if config.sources.is_empty() {
            column = column.child(
                div()
                    .text_size(px(13.))
                    .text_color(theme::fg_muted())
                    .child(self.text(i18n_keys::ONBOARDING_NO_SOURCES)),
            );
        }
        for source in &config.sources {
            column = column.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .rounded_lg()
                    .px_4()
                    .py_3()
                    .bg(dim(theme::bg(), 0.4))
                    .border_1()
                    .border_color(theme::border())
                    .child(glyph(Glyph::Folder, theme::accent(), 15.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::fg())
                                    .child(source.path.display().to_string()),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme::fg_faint())
                                    .child(format!("tag {}", source.tag)),
                            ),
                    ),
            );
        }
        let daemon_note = if daemon_online {
            "limniumd is connected — sources apply immediately."
        } else {
            "limniumd is not running — sources are saved to daemon.json and picked up when it starts."
        };
        column
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(field)
                    .child(Self::button(
                        cx,
                        "wizard-source-add",
                        "Add",
                        theme::accent(),
                        theme::bg(),
                        |this, _, _, cx| {
                            this.wizard_submit_source();
                            cx.notify();
                        },
                    ))
                    .child(Self::button(
                        cx,
                        "wizard-source-pick",
                        "Choose Folder…",
                        theme::muted(),
                        theme::fg(),
                        |this, _, _, cx| {
                            Self::wizard_pick_source_folder(cx, this.locale);
                        },
                    )),
            )
            .child(Self::hint(
                "CLI: limnium schedule --source <dir>".to_string(),
            ))
            .child(Self::hint(daemon_note.to_string()))
    }

    fn onboarding_schedule_step(&mut self, cx: &mut Context<Self>) -> Div {
        let current = self.onboarding.as_ref().map_or(300, |ui| ui.rpo_secs);
        let daemon_online = !self.client.offline();
        let mut choices = div().flex().flex_wrap().items_center().gap_2();
        for (label, secs) in RPO_CHOICES {
            let selected = current == secs;
            choices = choices.child(
                div()
                    .id(SharedString::from(format!("wizard-rpo-{secs}")))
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
                    .bg(if selected {
                        dim(theme::accent(), 0.16)
                    } else {
                        theme::card()
                    })
                    .border_1()
                    .border_color(if selected {
                        dim(theme::accent(), 0.55)
                    } else {
                        theme::border()
                    })
                    .text_color(if selected {
                        theme::fg()
                    } else {
                        theme::fg_muted()
                    })
                    .hover(|s| {
                        s.bg(if selected {
                            dim(theme::accent(), 0.2)
                        } else {
                            theme::muted()
                        })
                    })
                    .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.wizard_set_rpo(secs);
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        let daemon_note = if daemon_online {
            "limniumd is connected — the RPO applies immediately."
        } else {
            "limniumd is not running — the RPO is saved to daemon.json and used when it starts."
        };
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(20.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg())
                            .child(format!("RPO {}", rpo_literal(current))),
                    )
                    .child(Self::chip("snapshots at least this often", theme::accent())),
            )
            .child(choices)
            .child(Self::hint(
                "CLI: limnium --daemon schedule --rpo <literal>".to_string(),
            ))
            .child(Self::hint(daemon_note.to_string()))
    }

    #[allow(clippy::too_many_lines)]
    fn onboarding_encryption_step(&mut self, cx: &mut Context<Self>) -> Div {
        let identity_input = self
            .onboarding
            .as_ref()
            .map_or_else(String::new, |ui| ui.identity_input.clone());
        let status = limnium_cli::setup::encryption_status(&self.vault_dir).ok();
        let config = limnium_cli::config::DaemonConfig::load(&self.vault_dir).unwrap_or_default();
        let enabled = status.as_ref().is_some_and(|listing| listing.enabled);
        let recipients = status
            .as_ref()
            .map_or(0, |listing| listing.recipients.len());
        let field = self.wizard_text_field(
            "wizard-identity-input",
            &identity_input,
            "identity file path — e.g. ~/.limnium/keys/identity.json",
            cx,
        );
        let signing_text = config.signing_key.as_ref().map_or_else(
            || "not configured".to_string(),
            |path| path.display().to_string(),
        );
        let identity_key_text = config.identity_key.as_ref().map_or_else(
            || "not configured".to_string(),
            |path| path.display().to_string(),
        );
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(Self::chip(
                        if enabled {
                            "encryption enabled"
                        } else {
                            "encryption not configured"
                        },
                        if enabled { theme::ok() } else { theme::warn() },
                    ))
                    .child(Self::hint(format!("{recipients} recipient(s)"))),
            )
            .child(Self::hint(
                "Encryption wraps a vault master key to your recipient identity for new snapshots. Keep the identity file private — it is the only way to unlock the vault."
                    .to_string(),
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(Self::section_label("RECIPIENT IDENTITY FILE"))
                    .child(field),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(Self::button(
                        cx,
                        "wizard-identity-create",
                        self.text(i18n_keys::ACTION_CREATE_IDENTITY),
                        theme::accent(),
                        theme::bg(),
                        |this, _, _, cx| {
                            this.wizard_create_identity();
                            cx.notify();
                        },
                    ))
                    .child(Self::button(
                        cx,
                        "wizard-identity-use",
                        self.text(i18n_keys::ACTION_USE_IDENTITY),
                        theme::muted(),
                        theme::fg(),
                        |this, _, _, cx| {
                            this.wizard_use_identity();
                            cx.notify();
                        },
                    ))
                    .child(Self::button(
                        cx,
                        "wizard-identity-pick",
                        self.text(i18n_keys::ACTION_CHOOSE_IDENTITY_PROMPT),
                        theme::muted(),
                        theme::fg(),
                        |this, _, _, cx| {
                            Self::wizard_pick_identity_file(cx, this.locale);
                        },
                    )),
            )
            .child(Self::kv_row("Daemon identity key", identity_key_text))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(Self::kv_row("Daemon signing key", signing_text))
                    .child(Self::button(
                        cx,
                        "wizard-signing",
                        self.text(i18n_keys::ACTION_GENERATE_SIGNING_KEY),
                        theme::muted(),
                        theme::fg(),
                        |this, _, _, cx| {
                            this.wizard_create_signing_key();
                            cx.notify();
                        },
                    )),
            )
            .child(Self::hint(
                "Already encrypted? Add another recipient with `limnium key add <public-key> --identity <existing-identity>`. Restart limniumd after key changes."
                    .to_string(),
            ))
    }

    fn onboarding_provider_step(&self) -> Div {
        let providers = limnium_core::ProviderConfig::load(&self.vault_dir)
            .map_or(0, |config| config.providers.len());
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(div().flex().items_center().gap_3().child(Self::chip(
                &format!("{providers} provider(s) configured"),
                if providers > 0 { theme::ok() } else { theme::fg_muted() },
            )))
            .child(
                div()
                    .text_size(px(13.))
                    .text_color(theme::fg_soft())
                    .child(
                        "Cloud providers are optional — a vault on local storage works with zero providers. Provider endpoint setup is not implemented in this wizard yet; configure it from the CLI (limnium provider add …). This step is a placeholder so you can continue.",
                    ),
            )
            .child(Self::hint(
                "CLI: limnium provider add … · limnium provider list".to_string(),
            ))
    }

    fn onboarding_finish_step(&mut self, cx: &mut Context<Self>) -> Div {
        let probe = probe_vault(&self.vault_dir, !self.client.offline());
        let config = limnium_cli::config::DaemonConfig::load(&self.vault_dir).unwrap_or_default();
        let status = limnium_cli::setup::encryption_status(&self.vault_dir).ok();
        let enabled = status.as_ref().is_some_and(|listing| listing.enabled);
        let recipients = status
            .as_ref()
            .map_or(0, |listing| listing.recipients.len());
        let encryption = if enabled {
            format!("enabled · {recipients} recipient(s)")
        } else {
            "not configured (you can enable it later)".to_string()
        };
        let mut lines = vec![
            format!("Vault: {}", self.vault_dir.display()),
            format!("Readiness: {}", probe.readiness_sentence()),
            format!(
                "Sources: {} folder(s){}",
                config.sources.len(),
                if config.sources.is_empty() {
                    " — you can add one later in Settings"
                } else {
                    ""
                }
            ),
            format!(
                "RPO: {} ({} s)",
                rpo_literal(config.rpo_secs),
                config.rpo_secs
            ),
            format!("Encryption: {encryption}"),
        ];
        if !probe.initialized {
            lines.insert(
                1,
                "The vault must be initialized or opened on the Vault step first.".to_string(),
            );
        }
        let mut column = div().flex().flex_col().gap_2();
        for line in lines {
            column = column.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::fg_soft())
                    .child(line),
            );
        }
        if !probe.daemon_online {
            let mut banner = div()
                .rounded_lg()
                .px_4()
                .py_3()
                .bg(dim(theme::warn(), 0.10))
                .border_1()
                .border_color(dim(theme::warn(), 0.35))
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(theme::warn())
                        .child(
                            "limniumd is not running. Your vault and settings are saved — install the background service to start snapshotting automatically at login, or finish and explore the app now.",
                        ),
                );
            banner = banner.child(Self::button(
                cx,
                "wizard-install-service",
                "Install & start background service",
                theme::accent(),
                theme::bg(),
                |this, _, _, cx| {
                    match crate::service_ui::install_service(&this.vault_dir) {
                        Ok(message) => {
                            this.wizard_set_message(true, format!("Background service: {message}"));
                        }
                        Err(error) => {
                            this.wizard_set_message(
                                false,
                                format!("Install background service failed: {error}"),
                            );
                        }
                    }
                    this.client = crate::client::connect_vault(&this.vault_dir);
                    cx.notify();
                },
            ));
            column = column.child(banner);
        }
        column
    }

    #[allow(clippy::too_many_lines)]
    fn render_onboarding(&mut self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let Some(step) = self.onboarding.as_ref().map(|ui| ui.step) else {
            return div().into_any_element();
        };
        let message = self.onboarding.as_ref().and_then(|ui| ui.message.clone());
        let body = match step {
            OnboardingStep::Vault => self.onboarding_vault_step(cx),
            OnboardingStep::Sources => self.onboarding_sources_step(cx),
            OnboardingStep::Schedule => self.onboarding_schedule_step(cx),
            OnboardingStep::Encryption => self.onboarding_encryption_step(cx),
            OnboardingStep::Provider => self.onboarding_provider_step(),
            OnboardingStep::Finish => self.onboarding_finish_step(cx),
        };
        let mut left = div().flex().items_center().gap_2();
        if step.prev().is_some() {
            left = left.child(Self::button(
                cx,
                "wizard-back",
                self.text(i18n_keys::ACTION_BACK),
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| {
                    this.wizard_back();
                    cx.notify();
                },
            ));
        }
        let right: gpui::AnyElement = if step.is_last() {
            Self::button(
                cx,
                "wizard-finish",
                self.text(i18n_keys::ACTION_FINISH),
                theme::accent(),
                theme::bg(),
                |this, _, _, cx| {
                    this.wizard_finish();
                    cx.notify();
                },
            )
            .into_any_element()
        } else {
            Self::button(
                cx,
                "wizard-next",
                self.text(i18n_keys::ACTION_NEXT),
                theme::accent(),
                theme::bg(),
                |this, _, _, cx| {
                    this.wizard_next();
                    cx.notify();
                },
            )
            .into_any_element()
        };
        let footer = div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .child(left)
            .child(right);
        let mut steps = div().flex().items_center().gap_1();
        for candidate in OnboardingStep::ALL {
            let color = if candidate == step {
                theme::accent()
            } else if candidate.index() < step.index() {
                theme::ok()
            } else {
                theme::fg_faint()
            };
            steps = steps.child(div().h(px(4.)).w(px(36.)).rounded_full().bg(color));
        }
        let mut card = div()
            .w(px(760.))
            .flex()
            .flex_col()
            .gap_4()
            .rounded_xl()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .p_8()
            .shadow_lg()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div().flex().items_center().gap_3().child(logo(28.)).child(
                            div()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .text_size(px(20.))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(theme::fg())
                                        .child(self.text(i18n_keys::ONBOARDING_SETUP_TITLE)),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(theme::fg_muted())
                                        .child(self.format_text(
                                            i18n_keys::ONBOARDING_STEP_INDICATOR,
                                            &[
                                                ("current", &step.number().to_string()),
                                                ("total", &OnboardingStep::total().to_string()),
                                                ("title", step.title_localized(self.locale)),
                                            ],
                                        )),
                                ),
                        ),
                    )
                    .child(Self::button(
                        cx,
                        "wizard-skip",
                        self.text(i18n_keys::ACTION_SKIP),
                        theme::muted(),
                        theme::fg(),
                        |this, _, _, cx| {
                            this.wizard_skip();
                            cx.notify();
                        },
                    )),
            )
            .child(steps)
            .child(
                div()
                    .text_size(px(16.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg())
                    .child(step.title_localized(self.locale).to_string()),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::fg_muted())
                    .child(step.subtitle_localized(self.locale).to_string()),
            )
            .child(body);
        if let Some((ok, text)) = message {
            let tone = if ok { theme::ok() } else { theme::warn() };
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .rounded_lg()
                    .px_4()
                    .py_3()
                    .bg(dim(tone, 0.10))
                    .border_1()
                    .border_color(dim(tone, 0.35))
                    .child(dot(tone, 7.))
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(if ok { theme::fg() } else { theme::warn() })
                            .child(text),
                    ),
            );
        }
        card = card.child(footer);
        div()
            .id("onboarding-root")
            .track_focus(&self.root_focus)
            .relative()
            .flex()
            .size_full()
            .overflow_y_scroll()
            .justify_center()
            .bg(backdrop())
            .text_color(theme::fg())
            .py_8()
            .child(card)
            .child(self.render_toast())
            .into_any_element()
    }

    // ----- navigation --------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn render_sidebar(&mut self, cx: &mut Context<Self>) -> Div {
        let status = self.client.status();
        let (state_label, dot_color, _) = Self::status_sentence(&status, self.locale);
        let undecided = {
            let clusters = self.client.review_clusters();
            clusters
                .iter()
                .filter(|cluster| !self.decisions.contains_key(&cluster.id))
                .count()
        };
        let storage_line = if status.stored_bytes > 0 {
            format!("{} stored", fmt_bytes(status.stored_bytes))
        } else if status.online() {
            "No snapshot yet".to_string()
        } else {
            "Connect limniumd".to_string()
        };

        let mut nav = div().flex().flex_col().gap_1();
        for i in 0..Screen::ALL.len() {
            let screen = Screen::ALL[i];
            let selected = self.screen == screen;
            let focus = self.nav_focus[i].clone();
            let heading = match i {
                0 => Some("PROTECT"),
                4 => Some("REVIEW & INSIGHT"),
                7 => Some("SYSTEM"),
                _ => None,
            };
            if let Some(heading) = heading {
                nav = nav.child(
                    div()
                        .px_3()
                        .pt(if i == 0 { px(2.) } else { px(12.) })
                        .pb(px(3.))
                        .text_size(px(9.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::fg_faint())
                        .child(heading),
                );
            }
            let mut row = div()
                .id(nav_id(screen))
                .track_focus(&focus)
                .relative()
                .cursor_pointer()
                .rounded_lg()
                .border_1()
                .border_color(dim(theme::accent(), 0.0))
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
                .text_color(if selected {
                    theme::fg()
                } else {
                    theme::fg_muted()
                })
                .bg(if selected {
                    dim(theme::accent(), 0.13)
                } else {
                    theme::sidebar()
                })
                .hover(|s| {
                    s.bg(if selected {
                        dim(theme::accent(), 0.18)
                    } else {
                        theme::muted()
                    })
                })
                .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.navigate(screen, window);
                    cx.notify();
                }))
                .child(
                    div()
                        .absolute()
                        .left(px(0.))
                        .top(px(9.))
                        .bottom(px(9.))
                        .w(px(3.))
                        .rounded_full()
                        .bg(if selected {
                            theme::accent()
                        } else {
                            dim(theme::accent(), 0.0)
                        }),
                )
                .child(glyph(
                    nav_glyph(screen),
                    if selected {
                        theme::accent()
                    } else {
                        theme::fg_faint()
                    },
                    16.,
                ))
                .child(
                    div()
                        .flex_grow()
                        .flex_shrink()
                        .truncate()
                        .child(truncate_to_width(screen.label_localized(self.locale), 14)),
                );
            if screen == Screen::Review && undecided > 0 {
                row = row.child(Self::chip(&undecided.to_string(), theme::similar()));
            }
            let shortcut_hint = if cfg!(target_os = "macos") {
                format!("⌘{}", i + 1)
            } else {
                format!("Ctrl+{}", i + 1)
            };
            row = row.child(
                div()
                    .flex_none()
                    .text_size(px(9.5))
                    .text_color(if selected {
                        theme::fg_muted()
                    } else {
                        theme::fg_faint()
                    })
                    .child(shortcut_hint),
            );
            nav = nav.child(row);
        }

        div()
            .flex()
            .flex_col()
            .justify_between()
            .w(px(232.))
            .h_full()
            .bg(theme::sidebar())
            .border_r_1()
            .border_color(theme::border())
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
                                            .text_color(theme::fg())
                                            .child("Limnium"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.))
                                            .text_color(theme::fg_faint())
                                            .child(self.text(i18n_keys::APP_TAGLINE)),
                                    ),
                            ),
                    )
                    .child(div().flex().flex_col().pt_1().child(nav)),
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
                            .border_color(theme::border())
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(icon_badge(Glyph::Shield, theme::accent(), 26.))
                                    .child(
                                        div()
                                            .flex_grow()
                                            .truncate()
                                            .text_size(px(12.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme::fg())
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
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme::fg_muted())
                                            .child(state_label.to_string()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.))
                                            .text_color(theme::fg_faint())
                                            .child(self.text(i18n_keys::APP_LOCAL_VAULT)),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .rounded_md()
                                    .px_2()
                                    .py(px(4.))
                                    .bg(dim(theme::bg(), 0.55))
                                    .child(dot(theme::accent(), 5.))
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme::fg_muted())
                                            .child(storage_line),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .px_1()
                            .text_size(px(10.))
                            .text_color(theme::fg_faint())
                            .child(self.text(i18n_keys::APP_LAKE_PHRASE)),
                    ),
            )
    }

    fn render_status_bar(&mut self) -> Div {
        let status = self.client.status();
        self.apply_statusbar_display(&status);
        let (_, dot_color, sentence) = Self::status_sentence(&status, self.locale);
        div()
            .flex()
            .items_center()
            .justify_between()
            .w_full()
            .px_6()
            .py(px(8.))
            .bg(theme::sidebar())
            .border_t_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(dot_color, 7.))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme::fg_muted())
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
                            .text_color(theme::fg_faint())
                            .child(keyboard_hint(self.locale)),
                    )
                    .child(dot(
                        if self.client.offline() {
                            theme::warn()
                        } else {
                            theme::ok()
                        },
                        6.,
                    ))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::fg_faint())
                            .child(if self.client.offline() {
                                self.text(i18n_keys::APP_STATUS_OFFLINE)
                            } else {
                                self.text(i18n_keys::APP_STATUS_LIVE)
                            }),
                    ),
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
                .border_color(dim(theme::accent(), 0.5))
                .text_size(px(12.))
                .text_color(theme::fg())
                .shadow_lg()
                .child(dot(theme::accent(), 6.))
                .child(msg.clone()),
            None => div(),
        }
    }

    // ----- restore fire drill (#112) ----------------------------------

    fn run_drill_now(&mut self, rpo_secs: u64) {
        let request = DrillRequest::for_schedule(rpo_secs);
        match self.client.run_drill(&request) {
            Some(Ok(report)) => {
                let saved = crate::drill_ui::save_last_drill(&self.vault_dir, &report);
                let headline = crate::drill_ui::drill_headline(&report);
                let verdict = if report.passed { "passed" } else { "failed" };
                self.drill_error = None;
                self.drill_report = Some(report);
                let message = match saved {
                    Ok(()) => format!("Restore drill {verdict} — {headline}"),
                    Err(error) => format!(
                        "Restore drill {verdict} — {headline} (last-drill store failed: {error})"
                    ),
                };
                self.toast = Some(message.into());
            }
            Some(Err(error)) => {
                self.drill_error = Some(error.clone());
                self.toast = Some(
                    self.format_text(
                        i18n_keys::MESSAGE_DRILL_FAILED,
                        &[("error", error.as_str())],
                    )
                    .into(),
                );
            }
            None => {
                let message = crate::search_ui::unavailable_message(
                    self.client.offline(),
                    "run a restore drill",
                );
                self.drill_error = Some(message.clone());
                self.toast = Some(message.into());
            }
        }
    }

    /// Export the last drill report via the native save panel
    /// (`prompt_for_new_path`) in the selected format (#112).
    fn export_drill_report(&mut self, cx: &mut Context<Self>) {
        let Some(report) = self.drill_report.clone() else {
            self.toast = Some(self.text(i18n_keys::MESSAGE_DRILL_EXPORT_EMPTY).into());
            return;
        };
        let format = self.drill_format;
        let contents = format.render(&report);
        let suggested = format.suggested_filename();
        let directory = crate::model::home_dir().unwrap_or_else(std::env::temp_dir);
        let receiver = cx.prompt_for_new_path(&directory, Some(&suggested));
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(path))) => {
                let result = std::fs::write(&path, contents).map(|()| path);
                let _ = this.update(cx, |this, cx| {
                    match result {
                        Ok(path) => {
                            this.toast =
                                Some(format!("Drill report written to {}", path.display()).into());
                        }
                        Err(error) => {
                            this.toast =
                                Some(format!("Export drill report failed: {error}").into());
                        }
                    }
                    cx.notify();
                });
            }
            Ok(Err(error)) => {
                let _ = this.update(cx, |this, cx| {
                    this.toast = Some(
                        i18n::format(
                            this.locale,
                            i18n_keys::MESSAGE_SAVE_PANEL_FAILED,
                            &[("error", &error.to_string())],
                        )
                        .into(),
                    );
                    cx.notify();
                });
            }
            Ok(Ok(None)) | Err(_) => {}
        })
        .detach();
    }

    #[allow(clippy::too_many_lines)]
    fn render_drill_panel(&mut self, cx: &mut Context<Self>) -> Div {
        let offline = self.client.offline();
        let alerts = crate::drill_ui::drill_alerts(&self.client.notifications().alerts);
        let rpo_secs = self.client.status().rpo_secs;
        let mut panel = Self::panel(self.text(i18n_keys::MESSAGE_DRILL_PANEL_TITLE));
        panel = panel.child(Self::hint(
            self.text(i18n_keys::MESSAGE_DRILL_PANEL_DESCRIPTION)
                .to_string(),
        ));
        if offline {
            panel = panel.child(Self::hint(
                self.text(i18n_keys::MESSAGE_CONNECT_DRILL).to_string(),
            ));
        }
        let mut actions = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(Self::button(
                cx,
                "drill-run",
                self.text(i18n_keys::ACTION_RUN_DRILL_NOW),
                theme::accent(),
                theme::bg(),
                move |this, _, _, cx| {
                    this.run_drill_now(rpo_secs);
                    cx.notify();
                },
            ));
        for format in ReportFormat::ALL {
            actions = actions.child(Self::toggle_pill(
                cx,
                SharedString::from(format!("drill-fmt-{}", format.extension())),
                format.label(),
                self.drill_format == format,
                move |this, _, _, cx| {
                    this.drill_format = format;
                    cx.notify();
                },
            ));
        }
        actions = actions.child(Self::button(
            cx,
            "drill-export",
            self.text(i18n_keys::ACTION_EXPORT_REPORT),
            theme::muted(),
            theme::fg(),
            |this, _, _, cx| {
                this.export_drill_report(cx);
            },
        ));
        panel = panel.child(actions);
        if let Some(error) = self.drill_error.clone() {
            panel = panel.child(notice(
                theme::danger(),
                Glyph::Alert,
                format!("Restore drill: {error}"),
            ));
        }
        if let Some(report) = self.drill_report.clone() {
            panel = panel.child(Self::hint(format!(
                "Last drill saved app-locally for this vault · export format {}",
                self.drill_format.label()
            )));
            panel = panel.child(Self::render_drill_report(&report));
        } else if !offline {
            panel = panel.child(Self::hint(
                "No restore drill has been run from this app yet — run one now, or let limniumd's scheduled drill raise an alert on failure.".to_string(),
            ));
        }
        if alerts.is_empty() {
            panel = panel.child(Self::hint(
                "No drill alerts recorded — scheduled drills raise an audit_anomaly alert only when they fail.".to_string(),
            ));
        } else {
            panel = panel.child(Self::section_label("RECENT DRILL ALERTS"));
            for alert in alerts.iter().take(5) {
                let tone = match alert.kind {
                    limnium_core::AlertKind::SnapshotSuccess => theme::ok(),
                    limnium_core::AlertKind::SnapshotFailure
                    | limnium_core::AlertKind::HookFailure
                    | limnium_core::AlertKind::ExportFailure
                    | limnium_core::AlertKind::RemoteReadFailure
                    | limnium_core::AlertKind::RansomwareSuspected
                    | limnium_core::AlertKind::Anomaly
                    | limnium_core::AlertKind::SlaBreach
                    | limnium_core::AlertKind::DataExfiltration
                    | limnium_core::AlertKind::AgentBlocked
                    | limnium_core::AlertKind::AgentAnomaly => theme::danger(),
                    limnium_core::AlertKind::AtRisk
                    | limnium_core::AlertKind::LowSpace
                    | limnium_core::AlertKind::DuplicatesFound
                    | limnium_core::AlertKind::HoldChange
                    | limnium_core::AlertKind::WaitingForMedia
                    | limnium_core::AlertKind::SensitiveData => theme::warn(),
                    limnium_core::AlertKind::AuditAnomaly
                    | limnium_core::AlertKind::VerifyFailure
                    | limnium_core::AlertKind::PorFailure
                    | limnium_core::AlertKind::AnchorRollback => theme::similar(),
                    limnium_core::AlertKind::Test => theme::accent(),
                };
                panel = panel.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .rounded_lg()
                        .px_4()
                        .py_2()
                        .bg(dim(theme::bg(), 0.35))
                        .border_1()
                        .border_color(theme::border())
                        .child(Self::chip(alert.kind.title(), tone))
                        .child(
                            div()
                                .flex_grow()
                                .text_size(px(12.))
                                .text_color(theme::fg_soft())
                                .child(alert.message.clone()),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(theme::fg_faint())
                                .child(limnium_cli::fmtutil::fmt_time(alert.ts_ms)),
                        ),
                );
            }
        }
        panel.child(Self::hint(
            "CLI parity: limnium drill [--sample N] [--rpo-target 5m] [--rto-target 1m] [--json]"
                .to_string(),
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn render_drill_report(report: &limnium_core::DrillReport) -> Div {
        let (verdict, tone) = if report.passed {
            ("PASS", theme::ok())
        } else {
            ("FAIL", theme::danger())
        };
        let mut col = div().flex().flex_col().gap_3();
        col = col.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(Self::chip(verdict, tone))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::fg())
                        .child(crate::drill_ui::drill_headline(report)),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::fg_faint())
                        .child(format!(
                            "ran {} → {}",
                            limnium_cli::fmtutil::fmt_time(report.started_ms),
                            limnium_cli::fmtutil::fmt_time(report.finished_ms),
                        )),
                ),
        );
        col = col.child(
            div()
                .flex()
                .flex_wrap()
                .gap_3()
                .child(Self::detail_stat(
                    "SNAPSHOT",
                    format!(
                        "#{} · {}",
                        report.snapshot,
                        limnium_cli::fmtutil::fmt_time(report.snapshot_created_ms)
                    ),
                    theme::fg(),
                ))
                .child(Self::detail_stat(
                    "RPO",
                    crate::drill_ui::rpo_summary(report),
                    if report.rpo_compliant {
                        theme::ok()
                    } else {
                        theme::danger()
                    },
                ))
                .child(Self::detail_stat(
                    "RTO",
                    crate::drill_ui::rto_summary(report),
                    if report.rto_ok {
                        theme::ok()
                    } else {
                        theme::danger()
                    },
                ))
                .child(Self::detail_stat(
                    "DROPS",
                    format!("{} / {}", report.drops_verified, report.drops_total),
                    if report.drops_verified == report.drops_total {
                        theme::ok()
                    } else {
                        theme::danger()
                    },
                ))
                .child(Self::detail_stat(
                    "BYTES",
                    format!(
                        "{} restored · {} verified",
                        fmt_bytes(report.bytes_restored),
                        fmt_bytes(report.bytes_verified)
                    ),
                    theme::fg(),
                ))
                .child(Self::detail_stat(
                    "SAMPLE",
                    format!(
                        "seed {} · {} of {} regular file(s)",
                        report.seed, report.files_selected, report.files_total
                    ),
                    theme::fg_soft(),
                )),
        );
        col = col.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(Self::chip(
                    if report.scratch_cleaned {
                        "scratch cleaned"
                    } else {
                        "scratch retained"
                    },
                    if report.scratch_cleaned {
                        theme::ok()
                    } else {
                        theme::warn()
                    },
                ))
                .child(Self::chip(
                    if report.rpo_compliant {
                        "RPO compliant"
                    } else {
                        "RPO breach"
                    },
                    if report.rpo_compliant {
                        theme::ok()
                    } else {
                        theme::danger()
                    },
                ))
                .child(Self::chip(
                    if report.rto_ok {
                        "RTO ok"
                    } else {
                        "RTO breach"
                    },
                    if report.rto_ok {
                        theme::ok()
                    } else {
                        theme::danger()
                    },
                )),
        );
        if let Some(error) = &report.error {
            col = col.child(
                div()
                    .text_size(px(12.))
                    .text_color(theme::danger())
                    .child(format!("Error: {error}")),
            );
        }
        col = col.child(Self::section_label("PER-FILE RESULTS"));
        if report.files.is_empty() {
            col = col.child(Self::hint(
                "No files were sampled — the snapshot has no regular files.".to_string(),
            ));
        }
        for file in &report.files {
            let tone = if file.passed {
                theme::ok()
            } else {
                theme::danger()
            };
            let mut row = div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_3()
                .rounded_lg()
                .px_4()
                .py_2()
                .min_h(px(MIN_HIT))
                .bg(dim(theme::bg(), 0.35))
                .border_1()
                .border_color(theme::border())
                .child(Self::chip(if file.passed { "PASS" } else { "FAIL" }, tone))
                .child(
                    div()
                        .flex_grow()
                        .text_size(px(12.))
                        .text_color(theme::fg_soft())
                        .child(file.path.clone()),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::fg_muted())
                        .child(crate::drill_ui::drill_file_meta(file)),
                );
            if !file.errors.is_empty() {
                row = row.child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::danger())
                        .child(file.errors.join("; ")),
                );
            }
            col = col.child(row);
        }
        if let Some(scratch) = &report.scratch_path {
            col = col.child(Self::hint(format!("Scratch copy kept at {scratch}")));
        }
        col
    }

    // ----- snapshot search & time travel rendering (#113) --------------

    fn search_filter_field(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        label: &'static str,
        field: SearchField,
        placeholder: &'static str,
        width: f32,
    ) -> Div {
        let focus = self.search_filter_focus[field.index()].clone();
        let focus_click = focus.clone();
        let raw = field.get(&self.search_form);
        let empty = raw.trim().is_empty();
        let text = if empty {
            placeholder.to_string()
        } else {
            raw.to_string()
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_muted())
                    .child(label.to_string()),
            )
            .child(
                div()
                    .id(id)
                    .track_focus(&focus)
                    .cursor(CursorStyle::IBeam)
                    .w(px(width))
                    .min_h(px(MIN_HIT))
                    .rounded_lg()
                    .px_3()
                    .py(px(6.))
                    .text_size(px(12.))
                    .bg(theme::bg())
                    .border_1()
                    .border_color(theme::border_hi())
                    .text_color(if empty {
                        theme::fg_faint()
                    } else {
                        theme::fg()
                    })
                    .focus(|s| s.border_color(theme::accent()))
                    .on_click(cx.listener(move |_this, _, window, cx| {
                        window.focus(&focus_click);
                        cx.notify();
                    }))
                    .on_key_down(cx.listener(move |this, event, window, cx| {
                        this.on_search_field_key(field, event, window, cx);
                    }))
                    .child(text),
            )
    }

    #[allow(clippy::too_many_lines)]
    fn render_search_panel(&mut self, cx: &mut Context<Self>) -> Div {
        let offline = self.client.offline();
        let mut panel = Self::panel(self.text(i18n_keys::MESSAGE_SEARCH_PANEL_TITLE));
        panel = panel.child(Self::hint(
            "Search filenames and paths across every snapshot; enable Metadata or Content to widen the match. Hits show every snapshot and version run that contains a match.".to_string(),
        ));
        if offline {
            panel = panel.child(Self::hint(
                "Sample data — connect limniumd to search snapshots, load version history, and restore preview copies.".to_string(),
            ));
        }
        let focus = self.search_focus.clone();
        let focus_click = focus.clone();
        let query_empty = self.search_form.query.is_empty();
        let query_text = if query_empty {
            "Search filenames and paths — or metadata/content when enabled".to_string()
        } else {
            self.search_form.query.clone()
        };
        let box_field = div()
            .id("search-input")
            .track_focus(&focus)
            .cursor(CursorStyle::IBeam)
            .flex_grow()
            .min_h(px(MIN_HIT))
            .rounded_lg()
            .px_3()
            .py(px(8.))
            .text_size(px(13.))
            .bg(theme::bg())
            .border_1()
            .border_color(theme::border_hi())
            .text_color(if query_empty {
                theme::fg_faint()
            } else {
                theme::fg()
            })
            .focus(|s| s.border_color(theme::accent()))
            .on_click(cx.listener(move |_this, _, window, cx| {
                window.focus(&focus_click);
                cx.notify();
            }))
            .on_key_down(cx.listener(Self::on_search_query_key))
            .child(query_text);
        panel = panel.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(box_field)
                .child(Self::button(
                    cx,
                    "search-run",
                    "Search",
                    theme::accent(),
                    theme::bg(),
                    |this, _, _, cx| {
                        this.submit_search();
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "search-clear",
                    "Clear",
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.reset_search();
                        cx.notify();
                    },
                )),
        );
        let mut modes = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(Self::chip("filename + path", theme::accent()))
            .child(Self::toggle_pill(
                cx,
                "search-meta",
                "Metadata",
                self.search_form.metadata,
                |this, _, _, cx| {
                    this.search_form.metadata = !this.search_form.metadata;
                    cx.notify();
                },
            ))
            .child(Self::toggle_pill(
                cx,
                "search-content",
                "Content",
                self.search_form.content,
                |this, _, _, cx| {
                    this.search_form.content = !this.search_form.content;
                    cx.notify();
                },
            ));
        if self.search_form.content {
            modes = modes.child(Self::toggle_pill(
                cx,
                "search-secrets",
                "Include secrets",
                self.search_form.include_secrets,
                |this, _, _, cx| {
                    this.search_form.include_secrets = !this.search_form.include_secrets;
                    cx.notify();
                },
            ));
        }
        panel = panel.child(modes);
        if self.search_form.content {
            panel = panel.child(Self::hint(if self.search_form.include_secrets {
                "Content search reads bounded file prefixes locally and includes key/.env/credential paths (explicit opt-in). Nothing is uploaded and content is never cached.".to_string()
            } else {
                "Content search reads bounded file prefixes locally; key, .env, and credential paths are skipped unless Include secrets is on. Nothing is uploaded and content is never cached.".to_string()
            }));
        }
        let mut filters = div().flex().flex_wrap().items_end().gap_3();
        for (field, id, label, placeholder, width) in [
            (
                SearchField::Source,
                "search-source",
                "SOURCE",
                "path prefix or glob",
                190.0,
            ),
            (SearchField::Tag, "search-tag", "TAG", "exact tag", 130.0),
            (
                SearchField::Extension,
                "search-ext",
                "EXTENSION",
                "e.g. md",
                100.0,
            ),
            (
                SearchField::SeqFrom,
                "search-from",
                "SNAPSHOT FROM",
                "first seq",
                110.0,
            ),
            (
                SearchField::SeqTo,
                "search-to",
                "SNAPSHOT TO",
                "last seq",
                110.0,
            ),
            (SearchField::Limit, "search-limit", "LIMIT", "100", 80.0),
        ] {
            filters =
                filters.child(self.search_filter_field(cx, id, label, field, placeholder, width));
        }
        panel = panel.child(filters);
        panel = panel.child(Self::hint(
            "Source is a path prefix or glob · tag is exact · snapshot range is inclusive sequence numbers · limit defaults to 100 · Enter runs the search · Esc clears · ⌘F focuses (Ctrl+F elsewhere).".to_string(),
        ));
        if let Some(error) = self.search_error.clone() {
            panel = panel.child(notice(
                theme::danger(),
                Glyph::Alert,
                format!("Search failed: {error}"),
            ));
        }
        if let Some(report) = self.search_report.clone() {
            panel = panel.child(self.render_search_results(&report, cx));
            panel = panel.child(self.render_search_detail(cx));
        } else if self.search_error.is_none() {
            panel = panel.child(empty_card(
                Glyph::Timeline,
                "Search every snapshot",
                "Type a filename or path above and press Search, or pick a file from the results to see its full revision history.",
            ));
        }
        panel
    }

    #[allow(clippy::too_many_lines)]
    fn render_search_results(
        &mut self,
        report: &limnium_core::SearchReport,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut col = div().flex().flex_col().gap_2();
        col = col.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(Self::section_label("Results"))
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(theme::fg_muted())
                        .child(crate::search_ui::search_report_summary(report)),
                ),
        );
        if let Some(content) = crate::search_ui::content_stats_line(report) {
            col = col.child(Self::hint(content));
        }
        if report.hits.is_empty() {
            col = col.child(Self::hint(format!(
                "No matches for \"{}\" — try fewer filters or enable Metadata/Content.",
                report.query
            )));
            return col;
        }
        for (index, hit) in report.hits.iter().enumerate() {
            let selected = self.search_selected == Some(index);
            let change_tone = match hit.change {
                limnium_core::SearchChange::Added => theme::ok(),
                limnium_core::SearchChange::Changed => theme::similar(),
            };
            let mut row = div()
                .id(("search-hit", index))
                .focusable()
                .tab_index(0)
                .cursor_pointer()
                .rounded_lg()
                .border_1()
                .border_color(if selected {
                    dim(theme::accent(), 0.6)
                } else {
                    theme::border()
                })
                .px_4()
                .py_3()
                .min_h(px(MIN_HIT))
                .flex()
                .flex_col()
                .gap_2()
                .bg(if selected {
                    dim(theme::accent(), 0.10)
                } else {
                    dim(theme::bg(), 0.35)
                })
                .hover(|s| s.bg(theme::muted()))
                .focus(|s| {
                    s.border_color(theme::accent())
                        .bg(dim(theme::accent(), 0.12))
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.select_search_hit(index);
                    cx.notify();
                }))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(13.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme::fg())
                                .child(hit.path.clone()),
                        )
                        .child(Self::chip(
                            crate::search_ui::change_text(hit.change),
                            change_tone,
                        ))
                        .child(Self::chip(
                            &crate::search_ui::matched_fields_text(&hit.matched),
                            theme::fg_muted(),
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_3()
                        .text_size(px(11.5))
                        .text_color(theme::fg_muted())
                        .child(crate::search_ui::hit_snapshot_line(hit))
                        .child(crate::search_ui::hit_change_line(hit))
                        .child(format!("source {}", hit.source))
                        .child(format!("score {}", hit.score)),
                );
            if let Some(snippet) = crate::search_ui::hit_snippet_line(hit) {
                row = row.child(
                    div()
                        .text_size(px(12.))
                        .text_color(theme::fg_soft())
                        .child(snippet),
                );
            }
            col = col.child(row);
        }
        col
    }

    #[allow(clippy::too_many_lines)]
    fn render_search_detail(&mut self, cx: &mut Context<Self>) -> Div {
        let Some(hit) = self.search_selected.and_then(|index| {
            self.search_report
                .as_ref()
                .and_then(|report| report.hits.get(index))
                .cloned()
        }) else {
            return div();
        };
        let mut panel = Self::panel("Selected result");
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
                            .text_color(theme::fg())
                            .child(hit.path.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::fg_faint())
                            .child(format!(
                                "{} · {} · source {}",
                                crate::search_ui::kind_label(hit.kind),
                                fmt_bytes(hit.size),
                                hit.source
                            )),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_3()
                    .child(Self::detail_stat("SIZE", fmt_bytes(hit.size), theme::fg()))
                    .child(Self::detail_stat(
                        "CHANGE",
                        crate::search_ui::change_text(hit.change).to_string(),
                        if hit.change == limnium_core::SearchChange::Changed {
                            theme::similar()
                        } else {
                            theme::ok()
                        },
                    ))
                    .child(Self::detail_stat(
                        "SNAPSHOTS",
                        hit.snapshot_count.to_string(),
                        theme::accent(),
                    ))
                    .child(Self::detail_stat(
                        "FIRST SEEN",
                        limnium_cli::fmtutil::fmt_time(hit.first_seen_ms),
                        theme::fg_soft(),
                    ))
                    .child(Self::detail_stat(
                        "LAST SEEN",
                        limnium_cli::fmtutil::fmt_time(hit.last_seen_ms),
                        theme::fg_soft(),
                    )),
            )
            .child(Self::hint(format!(
                "snapshots: {} · matched: {}",
                crate::search_ui::hit_snapshots_list(&hit),
                crate::search_ui::matched_fields_text(&hit.matched),
            )));
        let timeline_path = hit.path.clone();
        let restore_path = hit.path.clone();
        let last_seq = hit.last_seq;
        panel = panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(Self::button(
                    cx,
                    "search-show-timeline",
                    "Show in Timeline",
                    theme::muted(),
                    theme::fg(),
                    move |this, _, window, cx| {
                        this.jump_to_timeline_path(&timeline_path, window, cx);
                    },
                ))
                .child(Self::button(
                    cx,
                    "search-restore-latest",
                    self.text(i18n_keys::ACTION_RESTORE),
                    theme::accent(),
                    theme::bg(),
                    move |this, _, window, cx| {
                        if this.preselect_restore_path(last_seq, &restore_path) {
                            this.navigate(Screen::Restore, window);
                        } else {
                            this.toast = Some(
                                format!("{restore_path} was not found in snapshot #{last_seq}")
                                    .into(),
                            );
                        }
                        cx.notify();
                    },
                )),
        );
        panel = panel.child(Self::section_label("VERSION HISTORY"));
        panel = panel.child(Self::hint(
            if cfg!(target_os = "macos") {
                "Reveal in Finder / Open restore that version to a preview copy under ~/Limnium Restore/preview/snapshot-<seq>/… and hand it to Finder or the system default app. Live-disk and live duplicate rows additionally offer Quick Look in the packaged macOS app."
            } else {
                "Show in file manager / Open restore that version to a preview copy under ~/Limnium Restore/preview/snapshot-<seq>/… and hand it to the system file manager or the default app."
            }
            .to_string(),
        ));
        if let Some(error) = self.history_error.clone() {
            panel = panel.child(
                div()
                    .text_size(px(12.))
                    .text_color(theme::danger())
                    .child(format!("Version history unavailable: {error}")),
            );
        }
        if let Some(history) = self.history_report.clone() {
            panel = panel.child(Self::hint(crate::search_ui::history_summary(&history)));
            for (index, version) in history.versions.iter().enumerate() {
                panel = panel.child(Self::search_version_row(
                    &history.path,
                    index,
                    version,
                    self.locale,
                    cx,
                ));
            }
        }
        if let Some(diff) = self.diff_report.clone() {
            panel = panel.child(Self::render_diff_report(&diff));
        }
        if let Some(error) = self.diff_error.clone() {
            panel = panel.child(
                div()
                    .text_size(px(12.))
                    .text_color(theme::danger())
                    .child(format!("Diff unavailable: {error}")),
            );
        }
        if let Some(preview) = self.preview_result.clone() {
            panel = panel.child(Self::hint(preview));
        }
        panel
    }

    #[allow(clippy::too_many_lines)]
    fn search_version_row(
        path: &str,
        index: usize,
        version: &limnium_core::PathVersion,
        locale: Locale,
        cx: &mut Context<Self>,
    ) -> Div {
        let tone = match version.change {
            limnium_core::SearchChange::Added => theme::ok(),
            limnium_core::SearchChange::Changed => theme::similar(),
        };
        let seq = version.last_seq;
        let kind = version.kind;
        let path_restore = path.to_string();
        let path_reveal = path.to_string();
        let path_open = path.to_string();
        let path_original = path.to_string();
        let original_source = version.source.clone();
        let original_ok = original_source_root(&original_source).is_ok();
        let mut actions = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(Self::button(
                cx,
                SharedString::from(format!("search-restore-{index}")),
                i18n::tr(locale, i18n_keys::ACTION_RESTORE),
                theme::accent(),
                theme::bg(),
                move |this, _, window, cx| {
                    if this.preselect_restore_path(seq, &path_restore) {
                        this.navigate(Screen::Restore, window);
                    } else {
                        this.toast =
                            Some(format!("{path_restore} was not found in snapshot #{seq}").into());
                    }
                    cx.notify();
                },
            ));
        if original_ok {
            actions = actions.child(Self::button(
                cx,
                SharedString::from(format!("search-restore-original-{index}")),
                "Restore to original location",
                theme::muted(),
                theme::fg(),
                move |this, _, window, cx| {
                    this.prepare_original_restore(seq, &path_original, &original_source);
                    this.navigate(Screen::Restore, window);
                    cx.notify();
                },
            ));
        }
        actions = actions
            .child(Self::button(
                cx,
                SharedString::from(format!("search-reveal-{index}")),
                reveal_label(),
                theme::muted(),
                theme::fg(),
                move |this, _, _, cx| {
                    this.preview_version(PreviewAction::Reveal, seq, &path_reveal, kind, cx);
                    cx.notify();
                },
            ))
            .child(Self::button(
                cx,
                SharedString::from(format!("search-open-{index}")),
                "Open",
                theme::muted(),
                theme::fg(),
                move |this, _, _, cx| {
                    this.preview_version(PreviewAction::Open, seq, &path_open, kind, cx);
                    cx.notify();
                },
            ));
        if index > 0 {
            actions = actions.child(Self::button(
                cx,
                SharedString::from(format!("search-diff-{index}")),
                "Compare previous",
                theme::muted(),
                theme::fg(),
                move |this, _, _, cx| {
                    this.compare_version(index);
                    cx.notify();
                },
            ));
        }
        div()
            .flex()
            .flex_col()
            .gap_2()
            .rounded_lg()
            .border_1()
            .border_color(theme::border())
            .px_4()
            .py_3()
            .bg(dim(theme::bg(), 0.3))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg())
                            .child(format!("v{} · seq #{seq}", index + 1)),
                    )
                    .child(Self::chip(
                        crate::search_ui::change_text(version.change),
                        tone,
                    ))
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(theme::fg_soft())
                            .child(crate::search_ui::version_change_line(version)),
                    ),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(theme::fg_muted())
                    .child(format!(
                        "source {} · {} · in snapshots: {}",
                        version.source,
                        crate::search_ui::version_range_line(version),
                        crate::search_ui::version_snapshots_text(version),
                    )),
            )
            .child(actions)
    }

    fn render_diff_report(report: &limnium_core::DiffReport) -> Div {
        let mut col = Self::panel("Manifest diff");
        col = col.child(Self::hint(crate::search_ui::diff_summary(report)));
        if report.entries.is_empty() {
            col = col.child(Self::hint(
                "No manifest differences in this range".to_string(),
            ));
            return col;
        }
        for entry in report.entries.iter().take(20) {
            let tone = match entry.change {
                limnium_core::DiffChange::Added => theme::ok(),
                limnium_core::DiffChange::Removed => theme::danger(),
                limnium_core::DiffChange::Changed => theme::similar(),
            };
            col = col.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .text_size(px(11.5))
                    .text_color(theme::fg_soft())
                    .child(Self::chip(
                        crate::search_ui::diff_change_text(entry.change),
                        tone,
                    ))
                    .child(entry.path.clone())
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::fg_muted())
                            .child(crate::search_ui::diff_entry_meta(entry)),
                    ),
            );
        }
        if report.entries.len() > 20 {
            col = col.child(Self::hint(format!(
                "… and {} more entries",
                report.entries.len() - 20
            )));
        }
        col
    }

    // ----- overview ----------------------------------------------------

    #[allow(clippy::too_many_lines)]
    fn render_overview(&mut self, cx: &mut Context<Self>) -> Div {
        let status = self.client.status();
        let (state_label, dot_color, sentence) = Self::status_sentence(&status, self.locale);
        let ratio = reduction_ratio(status.logical_bytes, status.stored_bytes);
        let snapshots = self.client.snapshots().len();
        let coverage = status.scrub_coverage.clamp(0.0, 1.0);
        let saved_bytes = status.logical_bytes.saturating_sub(status.stored_bytes);
        let stored_fraction = if status.logical_bytes > 0 {
            (status.stored_bytes as f64 / status.logical_bytes as f64).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };

        let mut hero = div()
            .relative()
            .flex()
            .flex_col()
            .gap_4()
            .w_full()
            .rounded_xl()
            .p(px(26.))
            .bg(hero_bg())
            .border_1()
            .border_color(dim(theme::accent(), 0.22))
            .shadow_md()
            .overflow_hidden()
            .child(lake_ripples())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon_badge(Glyph::Shield, theme::accent(), 26.))
                    .child(
                        div()
                            .text_size(px(11.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::accent())
                            .child(self.text(i18n_keys::OVERVIEW_VAULT_PROTECTION)),
                    )
                    .child(dot(dot_color, 7.))
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::fg_soft())
                            .child(state_label.to_string()),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::fg_faint())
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
                                    .text_color(theme::fg())
                                    .child(self.format_text(
                                        i18n_keys::OVERVIEW_LOGICAL_STORED,
                                        &[
                                            ("logical", &fmt_bytes(status.logical_bytes)),
                                            ("stored", &fmt_bytes(status.stored_bytes)),
                                        ],
                                    )),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(theme::fg_muted())
                                    .child(self.format_text(
                                        if snapshots == 1 {
                                            i18n_keys::OVERVIEW_SNAPSHOTS_SUMMARY_ONE
                                        } else {
                                            i18n_keys::OVERVIEW_SNAPSHOTS_SUMMARY_OTHER
                                        },
                                        &[("count", &snapshots.to_string())],
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .items_end()
                            .gap_1()
                            .child(
                                div()
                                    .font(tabular(FontWeight::BOLD))
                                    .text_size(px(theme::TEXT_HERO))
                                    .text_color(theme::accent())
                                    .child(format!("{ratio:.1}×")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::fg_muted())
                                    .child(self.text(i18n_keys::OVERVIEW_SPACE_SAVED)),
                            ),
                    ),
            );
        // Reduction bar: stored bytes against the logical bytes saved by
        // dedup + compression (P2 — the one number that matters, drawn).
        if status.logical_bytes > 0 && status.stored_bytes > 0 {
            hero = hero
                .child(
                    div()
                        .w_full()
                        .h(px(8.))
                        .rounded_full()
                        .bg(dim(theme::accent(), 0.14))
                        .overflow_hidden()
                        .flex()
                        .child(
                            div()
                                .h_full()
                                .w(relative(stored_fraction))
                                .bg(accent_gradient()),
                        ),
                )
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
                                .child(dot(theme::accent(), 6.))
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(theme::fg_muted())
                                        .child(format!(
                                            "{} stored",
                                            fmt_bytes(status.stored_bytes)
                                        )),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(dot(dim(theme::accent(), 0.35), 6.))
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(theme::fg_muted())
                                        .child(format!("{} deduplicated", fmt_bytes(saved_bytes))),
                                ),
                        ),
                );
        }

        let rpo_value = if status.backup_in_progress {
            self.text(i18n_keys::OVERVIEW_RPO_BACKING_UP).to_string()
        } else if status.rpo_secs == 0 {
            self.text(i18n_keys::OVERVIEW_RPO_MANUAL).to_string()
        } else {
            self.format_text(
                i18n_keys::OVERVIEW_RPO_EVERY,
                &[("rpo", &rpo_literal(status.rpo_secs))],
            )
        };
        let mut rpo_card = Self::stat_card(
            self.text(i18n_keys::OVERVIEW_RPO_SCHEDULE),
            Glyph::Clock,
            dot_color,
            rpo_value,
            sentence.clone(),
        );
        if status.rpo_secs > 0 && !status.backup_in_progress {
            let elapsed = ((status.rpo_secs.saturating_sub(status.next_snapshot_secs)) as f64
                / status.rpo_secs as f64)
                .clamp(0.0, 1.0) as f32;
            rpo_card = rpo_card.child(meter(elapsed, dot_color)).child(
                div()
                    .text_size(px(10.5))
                    .text_color(theme::fg_faint())
                    .child(format!(
                        "next snapshot in {} m",
                        status.next_snapshot_secs / 60
                    )),
            );
        }

        let mut health_card = Self::stat_card(
            self.text(i18n_keys::OVERVIEW_VAULT_HEALTH),
            Glyph::Shield,
            theme::ok(),
            self.format_text(
                i18n_keys::OVERVIEW_VERIFIED_PERCENT,
                &[("percent", &format!("{:.0}", coverage * 100.0))],
            ),
            self.format_text(
                i18n_keys::OVERVIEW_LAST_AUDIT,
                &[("hours", &status.audit_hours_ago.to_string())],
            ),
        );
        health_card = health_card
            .child(meter(coverage as f32, theme::ok()))
            .child(div().flex().items_center().gap_2().child(Self::chip(
                if status.redundancy_ok {
                    self.text(i18n_keys::OVERVIEW_REDUNDANCY_OK)
                } else {
                    self.text(i18n_keys::OVERVIEW_REDUNDANCY_INCOMPLETE)
                },
                if status.redundancy_ok {
                    theme::ok()
                } else {
                    theme::warn()
                },
            )));

        let storage_card = Self::stat_card(
            self.text(i18n_keys::OVERVIEW_SNAPSHOTS),
            Glyph::Folder,
            theme::accent(),
            format!("{snapshots}"),
            self.format_text(
                i18n_keys::OVERVIEW_STORAGE_SUMMARY,
                &[
                    ("stored", &fmt_bytes(status.stored_bytes)),
                    ("logical", &fmt_bytes(status.logical_bytes)),
                ],
            ),
        );

        // Health checks: the vault's protection posture in four rows.
        let drill_summary = match &self.drill_report {
            Some(report) if report.passed => {
                format!("PASS · {}", fmt_timestamp(report.finished_ms))
            }
            Some(report) => format!("FAIL · {}", fmt_timestamp(report.finished_ms)),
            None => "Not run yet".to_string(),
        };
        let drill_tone = match &self.drill_report {
            Some(report) if report.passed => theme::ok(),
            Some(_) => theme::danger(),
            None => theme::fg_muted(),
        };
        let checks = Self::panel("Health checks")
            .child(Self::hint(
                "A quick read on the vault's protection posture.".to_string(),
            ))
            .child(Self::health_row(
                "Scrub coverage",
                &format!("{:.0}% of bytes verified", coverage * 100.0),
                if coverage >= 0.99 {
                    theme::ok()
                } else if coverage >= 0.9 {
                    theme::warn()
                } else {
                    theme::danger()
                },
                Some(coverage as f32),
            ))
            .child(Self::health_row(
                "Last audit",
                &format!("{} h ago", status.audit_hours_ago),
                if status.audit_hours_ago <= 24 {
                    theme::ok()
                } else {
                    theme::warn()
                },
                None,
            ))
            .child(Self::health_row(
                "Redundancy (3-2-1)",
                if status.redundancy_ok {
                    "Satisfied"
                } else {
                    "Incomplete — add a copy"
                },
                if status.redundancy_ok {
                    theme::ok()
                } else {
                    theme::warn()
                },
                None,
            ))
            .child(Self::health_row(
                "Restore drill",
                &drill_summary,
                drill_tone,
                None,
            ));

        // Recent alerts: the alert center's four newest entries, honestly
        // empty when the daemon has recorded none.
        let alerts = self.client.notifications().alerts;
        let mut alert_rows = div().flex().flex_col().gap_2();
        if alerts.is_empty() {
            alert_rows = alert_rows.child(notice(
                if self.client.offline() {
                    theme::fg_muted()
                } else {
                    theme::ok()
                },
                Glyph::Shield,
                if self.client.offline() {
                    "Sample data — connect limniumd to see live alerts for this vault."
                } else {
                    "No alerts — your vault is quiet."
                },
            ));
        } else {
            for alert in alerts.iter().rev().take(4) {
                let tone = alert_tone(alert.kind);
                alert_rows = alert_rows.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .rounded_lg()
                        .px_3()
                        .py_2()
                        .bg(dim(theme::bg(), 0.35))
                        .border_1()
                        .border_color(theme::border())
                        .child(dot(tone, 7.))
                        .child(Self::chip(alert.kind.title(), tone))
                        .child(
                            div()
                                .flex_grow()
                                .truncate()
                                .text_size(px(11.5))
                                .text_color(theme::fg_soft())
                                .child(alert.message.clone()),
                        )
                        .child(
                            div()
                                .flex_none()
                                .text_size(px(10.))
                                .text_color(theme::fg_faint())
                                .child(fmt_short_timestamp(alert.ts_ms)),
                        ),
                );
            }
        }
        let alert_panel = Self::panel("Recent alerts")
            .child(Self::hint(
                "Native notifications and webhooks are configured in Settings → Alerts."
                    .to_string(),
            ))
            .child(alert_rows);

        let mut root = div().flex().flex_col().gap_4().child(hero).child(
            div()
                .flex()
                .items_start()
                .gap_4()
                .child(rpo_card)
                .child(health_card)
                .child(storage_card),
        );
        root = root.child(
            div()
                .flex()
                .items_start()
                .gap_4()
                .child(checks)
                .child(alert_panel),
        );

        if status.backup_in_progress {
            root = root.child(Self::backup_progress_panel(&status, self.locale, cx));
        }

        root = root.child(Self::overview_actions(
            cx,
            status.backup_in_progress,
            self.locale,
        ));
        root.child(self.render_drill_panel(cx))
    }

    /// One row of the Overview health checks: tone dot, label, value and
    /// an optional inline meter.
    fn health_row(label: &str, detail: &str, tone: Rgba, fraction: Option<f32>) -> Div {
        let mut row = div()
            .flex()
            .flex_col()
            .gap_1()
            .rounded_lg()
            .px_3()
            .py_2()
            .bg(dim(theme::bg(), 0.35))
            .border_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(tone, 7.))
                    .child(
                        div()
                            .flex_grow()
                            .text_size(px(12.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::fg())
                            .child(label.to_string()),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::fg_muted())
                            .child(detail.to_string()),
                    ),
            );
        if let Some(fraction) = fraction {
            row = row.child(meter(fraction, tone));
        }
        row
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
            .border_color(theme::border())
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon_badge(icon_kind, tone, 28.))
                    .child(
                        div()
                            .text_size(px(theme::TEXT_MICRO))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg_muted())
                            .child(title.to_string()),
                    ),
            )
            .child(
                div()
                    .font(tabular(FontWeight::SEMIBOLD))
                    .text_size(px(22.))
                    .text_color(theme::fg())
                    .child(value),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(theme::fg_muted())
                    .child(sub),
            )
    }

    fn backup_progress_panel(status: &VaultStatus, locale: Locale, cx: &mut Context<Self>) -> Div {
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
            || status.backup_sentence_localized(locale),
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
            .border_color(dim(theme::accent(), 0.4))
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
                            .child(dot(theme::accent(), 8.))
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::fg())
                                    .child(i18n::tr(
                                        locale,
                                        i18n_keys::OVERVIEW_SNAPSHOT_IN_FLIGHT,
                                    )),
                            ),
                    )
                    .child(Self::button(
                        cx,
                        "backup-stop",
                        i18n::tr(locale, i18n_keys::ACTION_STOP),
                        theme::danger(),
                        theme::bg(),
                        move |this, _, _, cx| {
                            this.toast = Some(
                                this.client
                                    .cancel_backup()
                                    .unwrap_or_else(|| {
                                        i18n::tr(locale, i18n_keys::MESSAGE_CANCEL_UNAVAILABLE)
                                            .to_string()
                                    })
                                    .into(),
                            );
                            cx.notify();
                        },
                    )),
            )
            .child(progress_bar(760., fraction, theme::accent()))
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(theme::fg_muted())
                    .child(detail),
            )
    }

    /// Overview action row: Back Up Now through daemon IPC, plus Stop
    /// while a snapshot is in flight (#57).
    fn overview_actions(cx: &mut Context<Self>, backup_in_progress: bool, locale: Locale) -> Div {
        let mut actions = div().flex().items_center().gap_3().child(Self::button(
            cx,
            "backup-now",
            i18n::tr(locale, i18n_keys::ACTION_BACK_UP_NOW),
            theme::accent(),
            theme::bg(),
            move |this, _, _, cx| {
                let outcome = this.client.trigger_backup();
                this.toast = Some(
                    outcome_message(outcome, i18n::tr(locale, i18n_keys::MESSAGE_CONNECT_BACKUP))
                        .into(),
                );
                cx.notify();
            },
        ));
        if backup_in_progress {
            actions = actions.child(Self::button(
                cx,
                "backup-stop",
                i18n::tr(locale, i18n_keys::ACTION_STOP),
                theme::danger(),
                theme::bg(),
                move |this, _, _, cx| {
                    this.toast = Some(
                        this.client
                            .cancel_backup()
                            .unwrap_or_else(|| {
                                i18n::tr(locale, i18n_keys::MESSAGE_CANCEL_UNAVAILABLE).to_string()
                            })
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
            self.timeline_chart_versions(file_path.as_deref(), cx)
        } else {
            self.timeline_chart_snapshots(cx)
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
        root = root.child(self.render_search_panel(cx));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(Self::segmented_group(vec![
                    Self::mode_button(
                        cx,
                        "tl-all",
                        "All files",
                        !self.tl_file_mode,
                        ModePane::Timeline,
                        false,
                    )
                    .into_any_element(),
                    Self::mode_button(
                        cx,
                        "tl-file",
                        &file_label,
                        self.tl_file_mode,
                        ModePane::Timeline,
                        true,
                    )
                    .into_any_element(),
                ]))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(Self::chip_dot(
                            if self.tl_file_mode {
                                "revisions"
                            } else {
                                "snapshots"
                            },
                            theme::accent(),
                        ))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(theme::fg_muted())
                                .child(legend),
                        ),
                ),
        );
        root = root.child(chart);
        root = root.child(self.timeline_details(file_path.as_deref(), cx));
        root
    }

    #[allow(clippy::too_many_lines)]
    fn timeline_chart_snapshots(&mut self, cx: &mut Context<Self>) -> Div {
        let snapshots = self.client.snapshots();
        let times: Vec<u64> = snapshots.iter().map(|s| s.created_ms).collect();
        let max_new = snapshots
            .iter()
            .map(|s| s.new_drops)
            .max()
            .unwrap_or(1)
            .max(1);
        let points: Vec<TimelinePoint> = snapshots
            .iter()
            .map(|snap| TimelinePoint {
                time_ms: snap.created_ms,
                weight: ((snap.new_drops as f64) / (max_new as f64))
                    .sqrt()
                    .clamp(0.0, 1.0) as f32,
                changed: true,
            })
            .collect();
        let selected = self.tl_selected;
        let hover = self.timeline_hover;
        let paint_points = points.clone();
        let bounds_paint = Rc::clone(&self.timeline_bounds);
        let bounds_move = Rc::clone(&self.timeline_bounds);
        let bounds_click = Rc::clone(&self.timeline_bounds);
        let times_move = times.clone();
        let times_click = times.clone();
        let canvas = gpui::canvas(
            move |bounds, _, _| {
                *bounds_paint.borrow_mut() = Some(bounds);
            },
            move |bounds, (), window, _cx| {
                paint_timeline(window, bounds, &paint_points, selected, hover);
            },
        )
        .size_full();

        let readout = if let Some(snap) = hover.and_then(|i| snapshots.get(i)) {
            format!(
                "{} · +{} new drops · {} files",
                fmt_short_timestamp(snap.created_ms),
                snap.new_drops,
                fmt_count(snap.regular_files)
            )
        } else if let Some(snap) = selected.and_then(|i| snapshots.get(i)) {
            format!(
                "selected {} · snapshot #{}",
                fmt_short_timestamp(snap.created_ms),
                snap.seq
            )
        } else if snapshots.is_empty() {
            "No snapshots yet".to_string()
        } else {
            "Hover a dot to inspect · click to select".to_string()
        };
        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .child(Self::section_label("Snapshot history"))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::fg_muted())
                            .child(readout),
                    )
                    .child(Self::step_button(
                        cx,
                        "tl-prev",
                        Glyph::ChevronLeft,
                        -1,
                        snapshots.len(),
                    ))
                    .child(Self::step_button(
                        cx,
                        "tl-next",
                        Glyph::ChevronRight,
                        1,
                        snapshots.len(),
                    )),
            );

        let mut chart = div()
            .id("tl-chart-snapshots")
            .relative()
            .w_full()
            .h(px(crate::widgets::TIMELINE_HEIGHT))
            .child(canvas)
            .on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, _, cx| {
                let Some(bounds) = *bounds_move.borrow() else {
                    return;
                };
                let width = f64::from(bounds.size.width);
                let x = f64::from(ev.position.x - bounds.origin.x);
                let hit = timeline_hit(&times_move, width, x);
                if this.timeline_hover != hit {
                    this.timeline_hover = hit;
                    cx.notify();
                }
            }))
            .on_hover(cx.listener(|this, hovered: &bool, _, cx| {
                if !*hovered && this.timeline_hover.is_some() {
                    this.timeline_hover = None;
                    cx.notify();
                }
            }))
            .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                let Some(bounds) = *bounds_click.borrow() else {
                    return;
                };
                let width = f64::from(bounds.size.width);
                let x = f64::from(ev.position().x - bounds.origin.x);
                if let Some(index) = timeline_hit(&times_click, width, x) {
                    this.tl_selected = Some(index);
                    cx.notify();
                }
            }));
        if snapshots.is_empty() {
            chart = chart.child(empty_state(
                Glyph::Timeline,
                "No snapshots yet",
                "Back up a source and its history will appear here",
            ));
        }
        let oldest = snapshots.iter().map(|s| s.created_ms).min();
        let newest = snapshots.iter().map(|s| s.created_ms).max();
        let axis = match (oldest, newest) {
            (Some(oldest), Some(newest)) if snapshots.len() > 1 => div()
                .flex()
                .items_center()
                .justify_between()
                .px(px(22.))
                .child(axis_label(&format!("oldest · {}", fmt_day_label(oldest))))
                .child(axis_label(&format!("{} snapshots", snapshots.len())))
                .child(axis_label(&format!("newest · {}", fmt_day_label(newest)))),
            _ => div(),
        };
        div()
            .flex()
            .flex_col()
            .gap_2()
            .w_full()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .child(header)
            .child(chart)
            .child(axis)
    }

    #[allow(clippy::too_many_lines)]
    fn timeline_chart_versions(&mut self, path: Option<&str>, cx: &mut Context<Self>) -> Div {
        let versions = path.map_or_else(Vec::new, |path| self.client.file_versions(path));
        let times: Vec<u64> = versions.iter().map(|v| v.at_ms).collect();
        let max_size = versions.iter().map(|v| v.size).max().unwrap_or(1).max(1);
        let points: Vec<TimelinePoint> = versions
            .iter()
            .map(|v| TimelinePoint {
                time_ms: v.at_ms,
                weight: ((v.size as f64) / (max_size as f64)).sqrt().clamp(0.0, 1.0) as f32,
                changed: v.delta_bytes > 0,
            })
            .collect();
        let selected = self.tl_selected;
        let hover = self.timeline_hover;
        let paint_points = points.clone();
        let bounds_paint = Rc::clone(&self.timeline_bounds);
        let bounds_move = Rc::clone(&self.timeline_bounds);
        let bounds_click = Rc::clone(&self.timeline_bounds);
        let times_move = times.clone();
        let times_click = times.clone();
        let canvas = gpui::canvas(
            move |bounds, _, _| {
                *bounds_paint.borrow_mut() = Some(bounds);
            },
            move |bounds, (), window, _cx| {
                paint_timeline(window, bounds, &paint_points, selected, hover);
            },
        )
        .size_full();

        let version_readout = |index: usize| -> Option<String> {
            let version = versions.get(index)?;
            let delta = if version.delta_bytes > 0 {
                format!("+{}", fmt_bytes(version.delta_bytes as u64))
            } else {
                "carried forward".to_string()
            };
            Some(format!(
                "{} · {} · {}",
                fmt_short_timestamp(version.at_ms),
                fmt_bytes(version.size),
                delta
            ))
        };
        let readout = if let Some(text) = hover.and_then(version_readout) {
            text
        } else if let Some(text) = selected.and_then(version_readout) {
            format!("selected {text}")
        } else if versions.is_empty() {
            "No versions recorded".to_string()
        } else {
            "Hover a dot to inspect · click to select".to_string()
        };
        let title = path
            .and_then(|p| p.rsplit('/').next())
            .unwrap_or("Select a file");
        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .child(Self::section_label(&format!("File history · {title}")))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::fg_muted())
                            .child(readout),
                    )
                    .child(Self::step_button(
                        cx,
                        "tlv-prev",
                        Glyph::ChevronLeft,
                        -1,
                        versions.len(),
                    ))
                    .child(Self::step_button(
                        cx,
                        "tlv-next",
                        Glyph::ChevronRight,
                        1,
                        versions.len(),
                    )),
            );

        let mut chart = div()
            .id("tl-chart-versions")
            .relative()
            .w_full()
            .h(px(crate::widgets::TIMELINE_HEIGHT))
            .child(canvas)
            .on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, _, cx| {
                let Some(bounds) = *bounds_move.borrow() else {
                    return;
                };
                let width = f64::from(bounds.size.width);
                let x = f64::from(ev.position.x - bounds.origin.x);
                let hit = timeline_hit(&times_move, width, x);
                if this.timeline_hover != hit {
                    this.timeline_hover = hit;
                    cx.notify();
                }
            }))
            .on_hover(cx.listener(|this, hovered: &bool, _, cx| {
                if !*hovered && this.timeline_hover.is_some() {
                    this.timeline_hover = None;
                    cx.notify();
                }
            }))
            .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                let Some(bounds) = *bounds_click.borrow() else {
                    return;
                };
                let width = f64::from(bounds.size.width);
                let x = f64::from(ev.position().x - bounds.origin.x);
                if let Some(index) = timeline_hit(&times_click, width, x) {
                    this.tl_selected = Some(index);
                    cx.notify();
                }
            }));
        if versions.is_empty() {
            chart = chart.child(empty_state(
                Glyph::Timeline,
                "No versions recorded",
                "Pick a file with history to see its revisions",
            ));
        }
        let oldest = versions.iter().map(|v| v.at_ms).min();
        let newest = versions.iter().map(|v| v.at_ms).max();
        let axis = match (oldest, newest) {
            (Some(oldest), Some(newest)) if versions.len() > 1 => div()
                .flex()
                .items_center()
                .justify_between()
                .px(px(22.))
                .child(axis_label(&format!("oldest · {}", fmt_day_label(oldest))))
                .child(axis_label(&format!("{} revisions", versions.len())))
                .child(axis_label(&format!("newest · {}", fmt_day_label(newest)))),
            _ => div(),
        };
        div()
            .flex()
            .flex_col()
            .gap_2()
            .w_full()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .child(header)
            .child(chart)
            .child(axis)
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
                                        .text_color(theme::fg())
                                        .child(name.to_string()),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(theme::fg_faint())
                                        .child(path.to_string()),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .gap_3()
                                .child(Self::detail_stat("SIZE", fmt_bytes(v.size), theme::fg()))
                                .child(Self::detail_stat(
                                    "CHANGE",
                                    delta,
                                    if v.delta_bytes > 0 {
                                        theme::accent()
                                    } else {
                                        theme::fg_muted()
                                    },
                                ))
                                .child(Self::detail_stat(
                                    "SNAPSHOT",
                                    format!("#{}", v.seq),
                                    theme::fg(),
                                )),
                        )
                        .child(Self::hint("carried forward where Δ = 0".to_string()));
                    let snapshot_source = self
                        .client
                        .snapshots()
                        .into_iter()
                        .find(|snapshot| snapshot.seq == v.seq)
                        .map(|snapshot| snapshot.source);
                    if let Some(source) =
                        snapshot_source.filter(|source| original_source_root(source).is_ok())
                    {
                        let seq = v.seq;
                        let path_original = path.to_string();
                        panel = panel.child(div().flex().gap_2().mt_2().child(Self::button(
                            cx,
                            "tl-version-original",
                            "Restore to original location",
                            theme::muted(),
                            theme::fg(),
                            move |this, _, window, cx| {
                                this.prepare_original_restore(seq, &path_original, &source);
                                this.navigate(Screen::Restore, window);
                                cx.notify();
                            },
                        )));
                    }
                }
                (Some(path), None) => {
                    let name = path.rsplit('/').next().unwrap_or(path);
                    panel = panel
                        .child(
                            div()
                                .text_size(px(16.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::fg())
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
        let selected_source = selected.as_ref().map(|s| s.source.clone());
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
                                    .text_color(theme::fg())
                                    .child(format!("Snapshot #{}", s.seq)),
                            )
                            .child(Self::chip(
                                if s.tag.is_empty() { "untagged" } else { &s.tag },
                                theme::accent(),
                            ))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme::fg_muted())
                                    .child(fmt_short_timestamp(s.created_ms)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(Self::detail_stat(
                                "NEW DROPS",
                                format!("+{}", s.new_drops),
                                theme::accent(),
                            ))
                            .child(Self::detail_stat(
                                "FILES",
                                fmt_count(s.regular_files),
                                theme::fg(),
                            ))
                            .child(Self::detail_stat(
                                "DURATION",
                                format!("{:.1} s", s.duration_ms as f64 / 1000.0),
                                theme::fg(),
                            ))
                            .child(Self::detail_stat(
                                "LOGICAL",
                                fmt_bytes(s.logical_bytes),
                                theme::fg(),
                            )),
                    );
            }
            None => {
                card = card.child(Self::hint(
                    "Select a snapshot dot — dot size shows new bytes".to_string(),
                ));
            }
        }
        if self.tl_selected.is_some() {
            let original_ok = selected_source
                .as_deref()
                .is_some_and(|source| original_source_root(source).is_ok());
            let mut restore_actions =
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .mt_2()
                    .child(Self::button(
                        cx,
                        "tl-restore",
                        self.text(i18n_keys::ACTION_RESTORE_THIS_SNAPSHOT),
                        theme::accent(),
                        theme::bg(),
                        move |this, _, window, cx| {
                            this.restore_snapshot = selected_seq;
                            this.restore_selected.clear();
                            this.restore_sheet = false;
                            this.restore_dest_error = None;
                            this.navigate(Screen::Restore, window);
                            cx.notify();
                        },
                    ));
            if original_ok {
                let original_source = selected_source.clone().unwrap_or_default();
                restore_actions = restore_actions.child(Self::button(
                    cx,
                    "tl-restore-original",
                    "Restore to original location",
                    theme::muted(),
                    theme::fg(),
                    move |this, _, window, cx| {
                        let Some(seq) = selected_seq else {
                            return;
                        };
                        this.restore_snapshot = Some(seq);
                        this.restore_selected.clear();
                        this.restore_sheet = false;
                        this.adopt_original_restore_root(seq, &original_source);
                        this.navigate(Screen::Restore, window);
                        cx.notify();
                    },
                ));
            }
            restore_actions = restore_actions.child(Self::button(
                cx,
                "tl-browse",
                self.text(i18n_keys::ACTION_BROWSE),
                theme::muted(),
                theme::fg(),
                |this, _, window, cx| {
                    this.navigate(Screen::Explorer, window);
                    cx.notify();
                },
            ));
            card = card.child(restore_actions);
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
                .gap_4()
                .child(Self::segmented_group(vec![
                    Self::mode_button(
                        cx,
                        "ex-logical",
                        "Logical — what is in this snapshot",
                        !self.explorer_physical && !self.explorer_live,
                        ModePane::Explorer,
                        false,
                    )
                    .into_any_element(),
                    Self::mode_button(
                        cx,
                        "ex-physical",
                        "Physical — why is my vault 1.8 TB",
                        self.explorer_physical && !self.explorer_live,
                        ModePane::Explorer,
                        true,
                    )
                    .into_any_element(),
                    Self::mode_button(
                        cx,
                        "ex-live",
                        "Live disk — what is using space now",
                        self.explorer_live,
                        ModePane::ExplorerLive,
                        true,
                    )
                    .into_any_element(),
                ]))
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(theme::fg_muted())
                        .child(if self.explorer_live {
                            "Live scans and sunburst, snapshot time travel, reclaim preview, and confirmed vault-backed cleanup"
                        } else if self.explorer_physical {
                            "Where every stored byte is accounted for"
                        } else {
                            "Hover the map to inspect · click a ring to drill · centre to go up"
                        }),
                ),
        );
        if self.explorer_live {
            return root.child(self.render_space_live(cx));
        }
        if self.explorer_physical {
            return root.child(self.render_explorer_physical());
        }

        let tree = self.client.snapshot_tree();
        let node = self.explorer_node(&tree);
        // The map zooms with the list: partition the current node, not the
        // root, so drilling into a folder re-centres the rings (DaisyDisk).
        let segments = partition_segments(node);
        let color_change = self.explorer_color_change;
        let hovered = self
            .explorer_hover
            .and_then(|index| segments.get(index))
            .filter(|seg| !seg.consolidated)
            .cloned();
        let center_label = hovered
            .as_ref()
            .map_or_else(|| node.label.clone(), |seg| seg.label.clone());
        let center_sub = hovered
            .as_ref()
            .map(|seg| fmt_bytes(seg.size))
            .or_else(|| (node.size > 0).then(|| fmt_bytes(node.size)));
        let style = SunburstStyle {
            hover: self.explorer_hover,
            color_change,
        };
        let mut map = Self::sunburst_map_with_id(
            "sb-up",
            &segments,
            center_label,
            center_sub,
            &style,
            Some(Rc::clone(&self.explorer_bounds)),
            !self.explorer_path.is_empty(),
        );
        let segments_move = segments.clone();
        let segments_click = segments.clone();
        let bounds_move = Rc::clone(&self.explorer_bounds);
        let bounds_click = Rc::clone(&self.explorer_bounds);
        map = map
            .on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, _, cx| {
                let Some(bounds) = *bounds_move.borrow() else {
                    return;
                };
                let side = f64::from(bounds.size.width.min(bounds.size.height));
                let lx = f64::from(ev.position.x - bounds.origin.x);
                let ly = f64::from(ev.position.y - bounds.origin.y);
                let hit = sunburst_hit(&segments_move, side, lx, ly);
                if this.explorer_hover != hit {
                    this.explorer_hover = hit;
                    cx.notify();
                }
            }))
            .on_hover(cx.listener(|this, hovered: &bool, _, cx| {
                if !*hovered && this.explorer_hover.is_some() {
                    this.explorer_hover = None;
                    cx.notify();
                }
            }))
            .on_click(cx.listener(move |this, ev: &ClickEvent, _, cx| {
                let Some(bounds) = *bounds_click.borrow() else {
                    return;
                };
                let side = f64::from(bounds.size.width.min(bounds.size.height));
                let lx = f64::from(ev.position().x - bounds.origin.x);
                let ly = f64::from(ev.position().y - bounds.origin.y);
                if sunburst_center_hit(side, lx, ly) {
                    if !this.explorer_path.is_empty() {
                        this.explorer_path.pop();
                        this.explorer_hover = None;
                        cx.notify();
                    }
                    return;
                }
                let Some(index) = sunburst_hit(&segments_click, side, lx, ly) else {
                    return;
                };
                let seg = segments_click[index].clone();
                if seg.consolidated {
                    // "Smaller objects" stays a consolidated petal; its
                    // members are all present in the list beside the map.
                    this.explorer_hover = Some(index);
                    cx.notify();
                    return;
                }
                if seg.kind == NodeKind::Dir {
                    this.explorer_path.extend(seg.path.iter().copied());
                    this.explorer_hover = None;
                    cx.notify();
                }
            }));

        // Breadcrumb trail: every ancestor is one click away (and the
        // centre hole pops a single level).
        let mut crumbs: Vec<(String, Vec<usize>)> = vec![(tree.label.clone(), Vec::new())];
        let mut walk = &tree;
        for (depth, &index) in self.explorer_path.iter().enumerate() {
            let Some(child) = walk.children.get(index) else {
                break;
            };
            crumbs.push((child.label.clone(), self.explorer_path[..=depth].to_vec()));
            walk = child;
        }
        let mut crumb_row = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_1()
            .px_1()
            .child(
                div()
                    .text_size(px(11.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_faint())
                    .mr_1()
                    .child("PATH"),
            );
        for (position, (label, path)) in crumbs.iter().enumerate() {
            if position > 0 {
                crumb_row = crumb_row.child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::fg_faint())
                        .child("›"),
                );
            }
            let is_current = position + 1 == crumbs.len();
            let target = path.clone();
            crumb_row = crumb_row.child(
                div()
                    .id(("sb-crumb", position))
                    .focusable()
                    .tab_index(0)
                    .cursor_pointer()
                    .rounded_md()
                    .px_2()
                    .py(px(3.))
                    .min_h(px(MIN_HIT))
                    .flex()
                    .items_center()
                    .text_size(px(11.5))
                    .font_weight(if is_current {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    })
                    .text_color(if is_current {
                        theme::fg()
                    } else {
                        theme::accent()
                    })
                    .bg(if is_current {
                        dim(theme::accent(), 0.12)
                    } else {
                        dim(theme::accent(), 0.0)
                    })
                    .hover(|s| s.bg(theme::muted()))
                    .focus(|s| s.border_color(theme::accent()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.explorer_path.clone_from(&target);
                        this.explorer_hover = None;
                        cx.notify();
                    }))
                    .child(label.clone()),
            );
        }

        let mut legend = div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_center()
            .gap_3()
            .w_full();
        if color_change {
            legend = legend
                .child(legend_item(theme::accent(), "new in this snapshot"))
                .child(legend_item(dim(theme::file_grey(), 0.4), "carried forward"));
        } else {
            for (i, child) in node.children.iter().take(7).enumerate() {
                let color = if child.kind == NodeKind::Dir {
                    theme::palette(i)
                } else {
                    theme::file_grey()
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
                                .text_color(theme::fg_muted())
                                .child(child.label.clone()),
                        ),
                );
            }
            if !node.children.is_empty() {
                legend = legend.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(dot(dim(theme::file_grey(), 0.42), 8.))
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(theme::fg_faint())
                                .child("faded = carried forward"),
                        ),
                );
            }
        }

        let map_card = div()
            .flex()
            .flex_col()
            .gap_3()
            .w(px(SUN_SIZE + 40.))
            .flex_none()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .w_full()
                    .child(Self::section_label("Storage map"))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(9.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::fg_faint())
                                    .mr_1()
                                    .child("COLOR BY"),
                            )
                            .child(Self::toggle_pill(
                                cx,
                                "ex-color-kind",
                                "Kind",
                                !color_change,
                                |this, _, _, cx| {
                                    this.explorer_color_change = false;
                                    cx.notify();
                                },
                            ))
                            .child(Self::toggle_pill(
                                cx,
                                "ex-color-change",
                                "Change",
                                color_change,
                                |this, _, _, cx| {
                                    this.explorer_color_change = true;
                                    cx.notify();
                                },
                            )),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .w_full()
                    .child(map),
            )
            .child(crumb_row)
            .child(legend);

        let count = node.children.len();
        let list_meta = if let Some(seg) = hovered.as_ref() {
            format!(
                "{} · {:.0}% of {}",
                fmt_bytes(seg.size),
                if node.size > 0 {
                    seg.size as f64 / node.size as f64 * 100.0
                } else {
                    0.0
                },
                node.label
            )
        } else {
            format!("{count} items · {}", fmt_bytes(node.size))
        };
        let list_card = div()
            .flex()
            .flex_col()
            .gap_2()
            .flex_grow()
            .min_w(px(0.))
            .h(px(548.))
            .rounded_xl()
            .p_4()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .px_1()
                    .child(Self::section_label(if self.explorer_path.is_empty() {
                        "Vault contents"
                    } else {
                        "Folder contents"
                    }))
                    .child(
                        div()
                            .truncate()
                            .text_size(px(11.))
                            .text_color(theme::fg_faint())
                            .child(list_meta),
                    ),
            )
            .child(
                self.explorer_list(node, &segments, cx)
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
                .child(list_card),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sunburst_map_with_id(
        id: &'static str,
        segments: &[crate::geometry::Segment],
        center_label: String,
        center_sub: Option<String>,
        style: &SunburstStyle,
        bounds_cell: Option<Rc<RefCell<Option<Bounds<Pixels>>>>>,
        center_clickable: bool,
    ) -> gpui::Stateful<Div> {
        let canvas_segments = segments.to_vec();
        let canvas_style = style.clone();
        let label = if center_label.chars().count() > 12 {
            format!("{}…", center_label.chars().take(11).collect::<String>())
        } else {
            center_label
        };
        let halo = SUN_SIZE - 28.0;
        let prepaint_cell = bounds_cell;
        let map_id = SharedString::from(format!("{id}-map"));
        let center_id = SharedString::from(format!("{id}-center"));
        div()
            .id(map_id)
            .relative()
            .size(px(SUN_SIZE))
            .child(
                div()
                    .absolute()
                    .left(px(14.))
                    .top(px(14.))
                    .size(px(halo))
                    .rounded_full()
                    .bg(dim(theme::muted(), 0.45)),
            )
            .child(
                div().absolute().size(px(SUN_SIZE)).child(
                    gpui::canvas(
                        move |bounds, _, _| {
                            if let Some(cell) = &prepaint_cell {
                                *cell.borrow_mut() = Some(bounds);
                            }
                        },
                        move |bounds, (), window, _cx| {
                            paint(window, bounds, &canvas_segments, &canvas_style);
                        },
                    )
                    .size(px(SUN_SIZE)),
                ),
            )
            .child(
                div()
                    .id(center_id)
                    .cursor_pointer()
                    .absolute()
                    .left(px((SUN_SIZE - 84.) / 2.))
                    .top(px((SUN_SIZE - 84.) / 2.))
                    .size(px(84.))
                    .rounded_full()
                    .bg(theme::sidebar())
                    .border_1()
                    .border_color(if center_clickable {
                        dim(theme::accent(), 0.5)
                    } else {
                        theme::border_hi()
                    })
                    .shadow_md()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap_1()
                    .hover(|s| s.bg(theme::muted()))
                    .child(
                        div()
                            .text_size(px(10.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg_soft())
                            .child(label),
                    )
                    .child(if let Some(sub) = center_sub {
                        div()
                            .text_size(px(9.))
                            .text_color(theme::fg_muted())
                            .child(sub)
                    } else {
                        div()
                    }),
            )
    }

    #[allow(clippy::too_many_lines)]
    fn explorer_list(
        &mut self,
        node: &TreeNode,
        segments: &[crate::geometry::Segment],
        cx: &mut Context<Self>,
    ) -> Div {
        let hovered_child = self
            .explorer_hover
            .and_then(|index| segments.get(index))
            .filter(|seg| seg.depth == 0 && !seg.consolidated)
            .and_then(|seg| seg.path.first().copied());
        let mut list = div().flex().flex_col().gap_1();
        if !self.explorer_path.is_empty() {
            list = list.child(
                div()
                    .id("sb-parent")
                    .focusable()
                    .tab_index(0)
                    .cursor_pointer()
                    .rounded_lg()
                    .border_1()
                    .border_color(dim(theme::accent(), 0.0))
                    .px_3()
                    .py_2()
                    .min_h(px(MIN_HIT))
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_size(px(12.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme::accent())
                    .hover(|s| s.bg(theme::muted()))
                    .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.explorer_path.pop();
                        this.explorer_hover = None;
                        cx.notify();
                    }))
                    .child("← Up one level"),
            );
        }
        if node.children.is_empty() {
            return list.child(empty_card(
                Glyph::Folder,
                "This folder is empty",
                "No files are recorded at this point in the snapshot.",
            ));
        }
        for (i, child) in node.children.iter().enumerate() {
            let carried = child.carried_ratio >= 1.0;
            let is_dir = child.kind == NodeKind::Dir;
            let color = if is_dir {
                crate::theme::palette(i)
            } else {
                crate::theme::file_grey()
            };
            let percent = if node.size > 0 {
                (child.size as f64 / node.size as f64 * 100.0) as f32
            } else {
                0.0
            };
            let highlighted = hovered_child == Some(i);
            let row = div()
                .id(("sb-row", i))
                .focusable()
                .tab_index(0)
                .cursor_pointer()
                .rounded_lg()
                .border_1()
                .border_color(if highlighted {
                    dim(theme::accent(), 0.45)
                } else {
                    dim(theme::accent(), 0.0)
                })
                .px_3()
                .py(px(8.))
                .min_h(px(MIN_HIT))
                .flex()
                .items_center()
                .gap_3()
                .bg(if highlighted {
                    dim(theme::accent(), 0.10)
                } else {
                    dim(theme::accent(), 0.0)
                })
                .hover(|s| s.bg(theme::muted()))
                .focus(|s| s.border_color(theme::accent()))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.explorer_path.push(i);
                    this.explorer_hover = None;
                    cx.notify();
                }))
                .child(dot(color, 8.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .flex_grow()
                        .min_w(px(0.))
                        .child(
                            div()
                                .truncate()
                                .text_size(px(12.5))
                                .font_weight(if is_dir {
                                    FontWeight::MEDIUM
                                } else {
                                    FontWeight::NORMAL
                                })
                                .text_color(theme::fg())
                                .child(child.label.clone()),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(theme::fg_faint())
                                        .child(if is_dir { "folder" } else { "file" }),
                                )
                                .child(Self::chip(
                                    if carried { "carried" } else { "new" },
                                    if carried {
                                        theme::fg_muted()
                                    } else {
                                        theme::accent()
                                    },
                                ))
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(theme::fg_faint())
                                        .child(format!("{percent:.0}% of parent")),
                                ),
                        ),
                )
                .child(
                    div()
                        .font(tabular(FontWeight::MEDIUM))
                        .text_size(px(12.))
                        .text_color(theme::fg_muted())
                        .child(fmt_bytes(child.size)),
                )
                .child(if is_dir {
                    div()
                        .text_size(px(14.))
                        .text_color(theme::fg_faint())
                        .child("›")
                } else {
                    div().w(px(4.))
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
            (
                "Unique data",
                unique,
                theme::ok(),
                "stored once, content-addressed",
            ),
            (
                "Deduplicated savings",
                dedup_saved,
                theme::accent(),
                "bytes never stored twice",
            ),
            ("Parity + EC", parity, theme::warn(), "repair capacity"),
            (
                "Metadata + index",
                metadata,
                theme::fg_muted(),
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

        let bar = stacked_bar(
            shares
                .iter()
                .map(|(_, value, color, _)| (pct(*value) / 100.0, *color))
                .collect(),
            30.0,
        );
        let mut tiles = div().flex().items_start().gap_3();
        for (label, value, color, note) in shares {
            tiles = tiles.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .flex_1()
                    .rounded_xl()
                    .p_4()
                    .bg(card_bg())
                    .border_1()
                    .border_color(theme::border())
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
                                    .text_color(theme::fg_soft())
                                    .child(label.to_string()),
                            ),
                    )
                    .child(
                        div()
                            .font(tabular(FontWeight::SEMIBOLD))
                            .text_size(px(19.))
                            .text_color(theme::fg())
                            .child(fmt_bytes(value)),
                    )
                    .child(meter(pct(value) / 100.0, color))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::fg_faint())
                            .child(format!("{:.1}% · {note}", pct(value))),
                    ),
            );
        }
        let header = div()
            .flex()
            .flex_col()
            .gap_3()
            .w_full()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .child(Self::section_label("Physical footprint"))
            .child(
                div()
                    .text_size(px(13.))
                    .text_color(theme::fg_soft())
                    .child(format!(
                        "{} logical → {} stored · {} never stored twice",
                        fmt_bytes(logical),
                        fmt_bytes(unique),
                        fmt_bytes(dedup_saved)
                    )),
            )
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
        let original_root = snapshots
            .iter()
            .find(|snapshot| snapshot.seq == snap_id)
            .and_then(|snapshot| original_source_root(&snapshot.source).ok());
        let dest_is_original = original_root.as_deref() == Some(dest_root.as_path());
        let total_bytes: u64 = listing.rows.iter().map(|row| row.size).sum();
        let all_selected = !listing.rows.is_empty()
            && listing
                .rows
                .iter()
                .enumerate()
                .all(|(index, _)| self.restore_selected.contains(&index));

        let mut root = div().flex().flex_col().gap_4();
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_4()
                .rounded_xl()
                .px_5()
                .py_4()
                .bg(card_bg())
                .border_1()
                .border_color(theme::border())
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
                        .child(Self::chip_dot("browsing", theme::accent()))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(theme::fg_muted())
                                .child(format!(
                                    "snapshot #{} · {} items · {}",
                                    listing.snapshot_id,
                                    listing.rows.len(),
                                    fmt_bytes(total_bytes)
                                )),
                        ),
                ),
        );
        let rows = self.restore_rows(&listing, cx);
        root = root.child(self.restore_destination_panel(
            snap_id,
            &dest_root,
            original_root.as_deref(),
            dest_is_original,
            cx,
        ));
        let row_count = listing.rows.len();
        let table_head = div()
            .flex()
            .items_center()
            .justify_between()
            .px_5()
            .py_2()
            .bg(dim(theme::muted(), 0.5))
            .border_b_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_4()
                    .child(
                        div()
                            .id("restore-select-all")
                            .focusable()
                            .tab_index(0)
                            .cursor_pointer()
                            .rounded_md()
                            .p_1()
                            .focus(|s| s.border_color(theme::accent()))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if all_selected {
                                    this.restore_selected.clear();
                                } else {
                                    this.restore_selected = (0..row_count).collect();
                                }
                                cx.notify();
                            }))
                            .child(Self::checkbox(all_selected)),
                    )
                    .child(
                        div()
                            .text_size(px(10.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg_faint())
                            .child(if all_selected {
                                "NAME · ALL SELECTED"
                            } else {
                                "NAME"
                            }),
                    ),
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
            );
        let table = div()
            .flex()
            .flex_col()
            .rounded_xl()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .overflow_hidden()
            .child(table_head)
            .child(div().p_2().child(rows));
        root = root.child(table);

        // Selection bar: the one primary action on the screen, clearly
        // unavailable until something is selected.
        let left = if plan.targets.is_empty() {
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(glyph(Glyph::Info, theme::fg_faint(), 15.))
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(theme::fg_muted())
                        .child("Select files or folders below to begin a restore"),
                )
                .into_any_element()
        } else {
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme::fg())
                        .child(format!(
                            "{} target{} selected",
                            plan.targets.len(),
                            if plan.targets.len() == 1 { "" } else { "s" }
                        )),
                )
                .child(Self::chip(&fmt_bytes(plan.bytes), theme::accent()))
                .child(if plan.cold_bytes > 0 {
                    Self::chip(
                        &format!("cold {}", fmt_bytes(plan.cold_bytes)),
                        theme::warn(),
                    )
                } else {
                    div()
                })
                .child(
                    div()
                        .id("restore-clear")
                        .focusable()
                        .tab_index(0)
                        .cursor_pointer()
                        .rounded_md()
                        .px_2()
                        .py(px(4.))
                        .text_size(px(11.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme::fg_muted())
                        .hover(|s| s.bg(theme::muted()).text_color(theme::fg()))
                        .focus(|s| s.border_color(theme::accent()))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.restore_selected.clear();
                            cx.notify();
                        }))
                        .child("Clear selection"),
                )
                .into_any_element()
        };
        let action: gpui::AnyElement = if plan.targets.is_empty() {
            Self::disabled_button(self.text(i18n_keys::ACTION_RESTORE)).into_any_element()
        } else {
            Self::button(
                cx,
                "restore-btn",
                self.text(i18n_keys::ACTION_RESTORE),
                theme::accent(),
                theme::bg(),
                |this, _, _, cx| {
                    if !this.restore_selected.is_empty() {
                        this.restore_sheet = true;
                        this.restore_conflict = RestoreConflict::Skip;
                    }
                    cx.notify();
                },
            )
            .into_any_element()
        };
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .rounded_xl()
                .px_5()
                .py_4()
                .bg(card_bg())
                .border_1()
                .border_color(if plan.targets.is_empty() {
                    theme::border()
                } else {
                    dim(theme::accent(), 0.45)
                })
                .shadow_sm()
                .child(left)
                .child(action),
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
            let conflict = self.restore_conflict;
            let dest_error = self.restore_dest_error.clone();
            root = root.child(Self::render_cost_sheet(
                &plan,
                &dest_root,
                conflict,
                costs.cold_restore_per_tb_usd,
                &costs.cold_restore_time,
                snap_id,
                self.locale,
                original_root.is_some(),
                dest_is_original,
                dest_error,
                cx,
            ));
        }
        root
    }

    /// 16 px checkbox visual used by restore rows and the select-all header.
    fn checkbox(checked: bool) -> Div {
        let mut box_view = div()
            .size(px(16.))
            .flex_none()
            .rounded_md()
            .border_1()
            .border_color(if checked {
                theme::accent()
            } else {
                theme::border_hi()
            })
            .bg(if checked {
                theme::accent()
            } else {
                theme::bg()
            })
            .flex()
            .items_center()
            .justify_center();
        if checked {
            box_view = box_view.child(glyph(Glyph::Check, theme::bg(), 10.));
        }
        box_view
    }

    /// Effective restore root for snapshot `seq`: the user-chosen folder
    /// when set, otherwise the deterministic default for that snapshot.
    fn restore_root(&self, seq: u64) -> PathBuf {
        let home = crate::model::home_dir().unwrap_or_else(std::env::temp_dir);
        resolve_restore_root(self.restore_dest.as_deref(), &home, seq)
    }

    /// Restore destination bar: shows the effective root, offers the native
    /// folder picker (GPUI `prompt_for_paths`), a reset to the deterministic
    /// default, an explicit "Restore to original location" choice when the
    /// snapshot's recorded source is usable (#162), and a manual path
    /// fallback that stays fully typable.
    #[allow(clippy::too_many_lines)]
    fn restore_destination_panel(
        &mut self,
        seq: u64,
        dest_root: &Path,
        original_root: Option<&Path>,
        dest_is_original: bool,
        cx: &mut Context<Self>,
    ) -> Div {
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
            .bg(theme::bg())
            .border_1()
            .border_color(theme::border_hi())
            .text_color(if self.restore_dest_input.is_empty() {
                theme::fg_faint()
            } else {
                theme::fg()
            })
            .focus(|s| s.border_color(theme::accent()))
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
            theme::muted(),
            theme::fg(),
            |this, _, _, cx| {
                Self::pick_restore_destination(cx, this.locale);
            },
        ));
        if original_root.is_some() && !dest_is_original {
            actions = actions.child(Self::button(
                cx,
                "restore-dest-original",
                "Restore to original location",
                theme::muted(),
                theme::fg(),
                move |this, _, _, cx| {
                    this.use_original_restore_destination(seq);
                    cx.notify();
                },
            ));
        }
        if custom {
            actions = actions.child(Self::button(
                cx,
                "restore-dest-reset",
                "Reset to default",
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| {
                    this.restore_dest = None;
                    this.restore_dest_error = None;
                    cx.notify();
                },
            ));
        }
        let dest_label = if dest_is_original {
            format!("original location: {}", dest_root.display())
        } else {
            dest_root.display().to_string()
        };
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
                    .child(if dest_is_original {
                        Self::chip("original location", theme::ok())
                    } else if custom {
                        Self::chip("custom", theme::accent())
                    } else {
                        Self::chip("default", theme::fg_muted())
                    }),
            )
            .child(actions);
        let path_well = div()
            .flex()
            .items_center()
            .gap_3()
            .w_full()
            .rounded_lg()
            .px_3()
            .py_2()
            .min_h(px(MIN_HIT))
            .bg(theme::muted())
            .border_1()
            .border_color(theme::border())
            .child(icon_badge(Glyph::Folder, theme::accent(), 24.))
            .child(
                div()
                    .flex_grow()
                    .min_w(px(0.))
                    .text_size(px(12.5))
                    .text_color(theme::fg_soft())
                    .child(dest_label),
            );
        let manual = div()
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .text_size(px(11.))
                    .text_color(theme::fg_muted())
                    .child("Manual path"),
            )
            .child(field)
            .child(Self::button(
                cx,
                "restore-dest-use",
                "Use path",
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| {
                    this.submit_restore_dest();
                    cx.notify();
                },
            ));
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_3()
            .rounded_xl()
            .px_5()
            .py_4()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .child(top)
            .child(path_well)
            .child(manual);
        if dest_is_original {
            let warning = original_location_warning(dest_root, dest_root.exists());
            if let Some(warning) = warning {
                panel = panel.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(theme::warn())
                        .child(warning),
                );
            }
        }
        if let Some(error) = self.restore_dest_error.clone() {
            panel = panel.child(notice(theme::danger(), Glyph::Alert, error));
        }
        panel
    }

    /// Native folder picker for the restore destination. The GPUI modal
    /// relays its result asynchronously through a oneshot channel; the
    /// spawned future updates the view on the entity and notifies.
    fn pick_restore_destination(cx: &mut Context<Self>, locale: Locale) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(i18n::tr(locale, i18n_keys::ACTION_CHOOSE_DESTINATION_PROMPT).into()),
        });
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(paths))) => {
                if let Some(path) = paths.into_iter().next() {
                    let _ = this.update(cx, |this, cx| {
                        this.restore_dest = Some(path);
                        this.restore_dest_error = None;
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
        self.restore_dest_error = None;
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
                    .text_color(theme::fg_muted())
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
                    .bg(if selected {
                        dim(theme::accent(), 0.16)
                    } else {
                        theme::card()
                    })
                    .border_1()
                    .border_color(if selected {
                        dim(theme::accent(), 0.55)
                    } else {
                        theme::border()
                    })
                    .text_color(if selected {
                        theme::fg()
                    } else {
                        theme::fg_muted()
                    })
                    .hover(|s| {
                        s.bg(if selected {
                            dim(theme::accent(), 0.2)
                        } else {
                            theme::muted()
                        })
                    })
                    .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.restore_snapshot = Some(seq);
                        this.restore_selected.clear();
                        this.restore_sheet = false;
                        this.restore_dest_error = None;
                        cx.notify();
                    }))
                    .child(format!("#{seq} · {}", fmt_short_timestamp(snap.created_ms))),
            );
        }
        picker
    }

    #[allow(clippy::too_many_lines)]
    fn restore_rows(&mut self, listing: &RestoreListing, cx: &mut Context<Self>) -> Div {
        let mut rows = div().flex().flex_col().gap_1();
        if listing.rows.is_empty() {
            return rows.child(empty_card(
                Glyph::Folder,
                "Nothing to restore here",
                "This snapshot has no rows — pick another snapshot above, or connect limniumd if the listing failed to load.",
            ));
        }
        for (i, row) in listing.rows.iter().enumerate() {
            let checked = self.restore_selected.contains(&i);
            let mut size_text = div()
                .w(px(100.))
                .flex()
                .justify_end()
                .items_center()
                .gap_2()
                .font(tabular(FontWeight::MEDIUM))
                .text_color(if checked {
                    theme::fg()
                } else {
                    theme::fg_soft()
                })
                .child(fmt_bytes(row.size));
            if row.cold_bytes > 0 {
                size_text = size_text.child(Self::chip(
                    &format!("cold {}", fmt_bytes(row.cold_bytes)),
                    theme::warn(),
                ));
            }
            let is_dir = row.kind == NodeKind::Dir;
            let mut name_cell = div()
                .flex()
                .items_center()
                .gap_3()
                .min_w(px(0.))
                .text_color(theme::fg())
                .child(icon_badge(
                    if is_dir { Glyph::Folder } else { Glyph::File },
                    if is_dir {
                        theme::accent()
                    } else {
                        theme::fg_muted()
                    },
                    24.,
                ))
                .child(
                    div()
                        .truncate()
                        .font_weight(if is_dir {
                            FontWeight::MEDIUM
                        } else {
                            FontWeight::NORMAL
                        })
                        .child(row.name.clone()),
                );
            if is_dir {
                name_cell = name_cell.child(Self::chip("folder", theme::fg_muted()));
            }
            rows = rows.child(
                div()
                    .id(("rs-row", i))
                    .focusable()
                    .tab_index(0)
                    .cursor_pointer()
                    .rounded_lg()
                    .border_1()
                    .border_color(if checked {
                        dim(theme::accent(), 0.5)
                    } else {
                        dim(theme::accent(), 0.0)
                    })
                    .px_3()
                    .py(px(8.))
                    .min_h(px(42.))
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_size(px(13.))
                    .bg(if checked {
                        dim(theme::accent(), 0.09)
                    } else {
                        dim(theme::card(), 0.0)
                    })
                    .hover(|s| s.bg(theme::muted()))
                    .focus(|s| {
                        s.border_color(theme::accent())
                            .bg(dim(theme::accent(), 0.1))
                    })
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
                            .min_w(px(0.))
                            .child(Self::checkbox(checked))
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
            .text_color(theme::fg_muted())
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
                    .text_color(theme::accent())
                    .hover(|s| s.bg(dim(theme::accent(), 0.14)))
                    .focus(|s| s.bg(dim(theme::accent(), 0.22)).text_color(theme::fg()))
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
    #[allow(clippy::too_many_arguments)]
    fn render_cost_sheet(
        plan: &RestoreSelection,
        dest_root: &Path,
        conflict: RestoreConflict,
        cold_restore_per_tb_usd: f64,
        cold_restore_time: &str,
        seq: u64,
        locale: Locale,
        original_available: bool,
        dest_is_original: bool,
        dest_error: Option<String>,
        cx: &mut Context<Self>,
    ) -> Div {
        let cold_bytes = plan.cold_bytes;
        let hot_bytes = plan.bytes.saturating_sub(cold_bytes);
        let cold_line = cold_preview_line(cold_bytes, cold_restore_per_tb_usd, cold_restore_time);
        let targets = plan.targets.clone();
        let dest = dest_root.to_path_buf();
        let landing = plan.destinations(dest_root);
        let overwrite = conflict.overwrite();
        let dest_label = if dest_is_original {
            format!("original location: {}", dest.display())
        } else {
            dest.display().to_string()
        };
        let mut dest_block = div()
            .rounded_lg()
            .px_4()
            .py_3()
            .bg(theme::muted())
            .border_1()
            .border_color(theme::border())
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_size(px(9.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_faint())
                    .child("DESTINATION"),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::fg_soft())
                    .child(dest_label),
            );
        if dest_is_original {
            let warning = original_location_warning(&dest, dest.exists());
            if let Some(warning) = warning {
                dest_block = dest_block.child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::warn())
                        .child(warning),
                );
            }
        }
        if let Some(error) = dest_error {
            dest_block = dest_block.child(notice(theme::danger(), Glyph::Alert, error));
        }
        let mut landing_paths = div().flex().flex_col().gap_1();
        for path in landing.iter().take(3) {
            landing_paths = landing_paths.child(
                div()
                    .text_size(px(11.))
                    .text_color(theme::fg_muted())
                    .child(format!("→ {}", path.display())),
            );
        }
        if landing.len() > 3 {
            landing_paths = landing_paths.child(
                div()
                    .text_size(px(11.))
                    .text_color(theme::fg_muted())
                    .child(format!("+{} more target(s)", landing.len() - 3)),
            );
        }
        dest_block = dest_block.child(landing_paths);
        if original_available && !dest_is_original {
            dest_block = dest_block.child(Self::button(
                cx,
                "sheet-restore-original",
                "Restore to original location",
                theme::muted(),
                theme::fg(),
                move |this, _, _, cx| {
                    this.use_original_restore_destination(seq);
                    cx.notify();
                },
            ));
        }
        div()
            .absolute()
            .inset_0()
            .bg(theme::scrim())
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
                    .border_color(dim(theme::accent(), 0.35))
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
                                    .bg(dim(theme::accent(), 0.16))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(glyph(Glyph::Restore, theme::accent(), 18.)),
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
                                            .text_color(theme::fg())
                                            .child("Restore cost preview"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(theme::fg_muted())
                                            .child(format!(
                                                "snapshot #{} · {} target(s)",
                                                seq,
                                                targets.len()
                                            )),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .rounded_lg()
                            .px_4()
                            .py_3()
                            .bg(dim(theme::ok(), 0.10))
                            .border_1()
                            .border_color(dim(theme::ok(), 0.28))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(dot(theme::ok(), 8.))
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme::fg_soft())
                                            .child("Hot tier — free, instant"),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::fg())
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
                            .bg(dim(
                                if cold_bytes > 0 {
                                    theme::warn()
                                } else {
                                    theme::fg_muted()
                                },
                                0.08,
                            ))
                            .border_1()
                            .border_color(dim(
                                if cold_bytes > 0 {
                                    theme::warn()
                                } else {
                                    theme::border_hi()
                                },
                                0.28,
                            ))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(dot(
                                        if cold_bytes > 0 {
                                            theme::warn()
                                        } else {
                                            theme::fg_faint()
                                        },
                                        8.,
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(theme::fg_soft())
                                            .child("Cold tier"),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(if cold_bytes > 0 {
                                        theme::warn()
                                    } else {
                                        theme::fg_muted()
                                    })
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
                            .bg(theme::muted())
                            .border_1()
                            .border_color(theme::border())
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(9.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::fg_faint())
                                    .child("IF A FILE ALREADY EXISTS"),
                            )
                            .child(Self::restore_conflict_choices(conflict, cx))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme::fg_muted())
                                    .child(conflict.detail()),
                            ),
                    )
                    .child(dest_block)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(glyph(Glyph::Check, theme::ok(), 13.))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme::fg_muted())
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
                                i18n::tr(locale, i18n_keys::ACTION_CANCEL),
                                theme::muted(),
                                theme::fg(),
                                |this, _, _, cx| {
                                    this.restore_sheet = false;
                                    cx.notify();
                                },
                            ))
                            .child(Self::button(
                                cx,
                                "sheet-confirm",
                                i18n::tr(locale, i18n_keys::ACTION_RESTORE_NOW),
                                theme::accent(),
                                theme::bg(),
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
                    .bg(if selected {
                        dim(theme::accent(), 0.16)
                    } else {
                        theme::card()
                    })
                    .border_1()
                    .border_color(if selected {
                        dim(theme::accent(), 0.55)
                    } else {
                        theme::border()
                    })
                    .text_color(if selected {
                        theme::fg()
                    } else {
                        theme::fg_muted()
                    })
                    .hover(|s| {
                        s.bg(if selected {
                            dim(theme::accent(), 0.2)
                        } else {
                            theme::muted_hi()
                        })
                    })
                    .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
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
        let mut destinations = Vec::with_capacity(targets.len());
        for target in targets {
            let Some(to) = safe_restore_destination(dest_root, target) else {
                return format!(
                    "Refused to restore {} — its path escapes {}",
                    target.path,
                    dest_root.display()
                );
            };
            destinations.push((target, to));
        }
        let mut messages = Vec::new();
        for (target, to) in destinations {
            match self.client.restore(seq, Some(&target.path), &to, overwrite) {
                Some(message) => messages.push(message),
                None => {
                    return i18n::tr(self.locale, i18n_keys::MESSAGE_RESTORE_UNAVAILABLE_OFFLINE)
                        .to_string()
                }
            }
        }
        messages.join(" · ")
    }

    // ----- review ------------------------------------------------------

    #[allow(clippy::too_many_lines)]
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

        let mut root = div().flex().flex_col().gap_4();
        root = root.child(Self::review_hero(
            &summary,
            decided,
            clusters.len(),
            fraction,
            cx,
        ));
        root = root.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(Self::section_label("Similar clusters — needs review"))
                .child(Self::chip_dot(
                    &format!(
                        "{} cluster{}",
                        clusters.len(),
                        if clusters.len() == 1 { "" } else { "s" }
                    ),
                    theme::similar(),
                )),
        );
        if clusters.is_empty() {
            root = root.child(
                Self::panel("Similar clusters")
                    .child(empty_card(
                        Glyph::Review,
                        "No similar clusters to review",
                        "Run analyze in limniumd, or a duplicates scan below, to populate the review queue.",
                    )),
            );
        } else {
            root = root.child(cards);
        }
        root.child(self.render_duplicates_panel(cx))
            .child(self.render_junk_panel(cx))
    }

    /// Gemini-style summary: a donut ring of exact / similar / unique
    /// bytes, the hero auto-resolved figure, and the staged plan.
    #[allow(clippy::too_many_lines)]
    fn review_hero(
        summary: &ReviewSummary,
        decided: usize,
        total: usize,
        fraction: f32,
        cx: &mut Context<Self>,
    ) -> Div {
        let total_bytes = summary
            .exact_bytes
            .saturating_add(summary.similar_bytes)
            .saturating_add(summary.unique_bytes);
        let ring = donut(
            vec![
                (summary.exact_bytes as f32, theme::ok()),
                (summary.similar_bytes as f32, theme::similar()),
                (summary.unique_bytes as f32, theme::palette(1)),
            ],
            150.,
            16.,
        )
        .child(
            div()
                .absolute()
                .size(px(150.))
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap_1()
                .child(
                    div()
                        .font(tabular(FontWeight::BOLD))
                        .text_size(px(21.))
                        .text_color(theme::fg())
                        .child(fmt_bytes(summary.exact_bytes)),
                )
                .child(
                    div()
                        .text_size(px(9.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::ok())
                        .child("AUTO-RESOLVED"),
                ),
        );
        let mut legend = div().flex().flex_col().gap_2().flex_none();
        for (label, bytes, count, tone) in [
            (
                "Exact duplicates",
                summary.exact_bytes,
                format!("{} groups", summary.exact_groups),
                theme::ok(),
            ),
            (
                "Needs review",
                summary.similar_bytes,
                format!("{} clusters", summary.similar_clusters),
                theme::similar(),
            ),
            (
                "Unique data",
                summary.unique_bytes,
                "stored once".to_string(),
                theme::palette(1),
            ),
        ] {
            let share = if total_bytes > 0 {
                bytes as f64 / total_bytes as f64 * 100.0
            } else {
                0.0
            };
            legend = legend.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(tone, 8.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::fg_soft())
                                    .child(label),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme::fg_faint())
                                    .child(format!(
                                        "{} · {} · {share:.0}%",
                                        fmt_bytes(bytes),
                                        count
                                    )),
                            ),
                    ),
            );
        }

        let mut will_happen = div().flex().flex_col().gap_2();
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
            will_happen = will_happen.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(dot(theme::accent(), 6.))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(theme::fg_soft())
                            .child(line),
                    ),
            );
        }
        let progress = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(11.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg_muted())
                            .child("REVIEW PROGRESS"),
                    )
                    .child(
                        div()
                            .font(tabular(FontWeight::MEDIUM))
                            .text_size(px(11.5))
                            .text_color(theme::fg_soft())
                            .child(format!("{decided}/{total} clusters decided")),
                    ),
            )
            .child(meter(fraction, theme::ok()));
        let commit = Self::button(
            cx,
            "review-commit",
            "Build decision report",
            theme::accent(),
            theme::bg(),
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
                        "Decision report drafted (offline — connect the daemon to apply)".into(),
                    ),
                };
                cx.notify();
            },
        );
        div()
            .flex()
            .flex_col()
            .gap_4()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .child(Self::section_label("Review at a glance"))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_6()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_5()
                            .child(ring)
                            .child(legend),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .flex_grow()
                            .min_w(px(280.))
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::fg())
                                    .child("What will happen"),
                            )
                            .child(will_happen)
                            .child(progress)
                            .child(div().flex().items_center().justify_end().child(commit)),
                    ),
            )
    }

    fn merge_staging_dir(&self) -> std::path::PathBuf {
        let _ = self;
        std::env::temp_dir().join(format!("limnium-merged-{}", limnium_core::now_ms()))
    }

    #[allow(clippy::too_many_lines)]
    fn cluster_card(&mut self, cluster: &ReviewCluster, cx: &mut Context<Self>) -> Div {
        let decided = self.decisions.get(&cluster.id).copied();
        let tone = if decided.is_some() {
            theme::ok()
        } else {
            theme::similar()
        };
        let keep = suggested_keep(cluster);
        let mut variants = div()
            .flex()
            .flex_col()
            .gap_1()
            .rounded_lg()
            .p_1()
            .bg(dim(theme::bg(), 0.45))
            .border_1()
            .border_color(theme::border());
        for (index, v) in cluster.variants.iter().enumerate() {
            variants = variants.child(Self::variant_row(v, keep == Some(index)));
        }
        let decision_chip = if let Some(policy) = decided {
            Self::chip(&format!("decided: {}", policy.label()), theme::ok())
        } else {
            Self::chip("undecided", theme::fg_muted())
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
                dim(theme::ok(), 0.55)
            } else {
                theme::border()
            })
            .shadow_sm()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(icon_badge(Glyph::Review, tone, 28.))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme::fg())
                                            .child(format!("Cluster #{}", cluster.id)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(theme::fg_muted())
                                            .child(format!(
                                                "{} variants · {}% shared chunks",
                                                cluster.variants.len(),
                                                (cluster.shared_chunk_ratio * 100.0) as u64
                                            )),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(Self::chip(
                                &format!("suggested: {}", cluster.suggested.label()),
                                theme::similar(),
                            ))
                            .child(decision_chip),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(10.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::fg_faint())
                                    .child("SHARED CHUNKS"),
                            )
                            .child(
                                div()
                                    .font(tabular(FontWeight::MEDIUM))
                                    .text_size(px(11.))
                                    .text_color(theme::fg_soft())
                                    .child(format!("{:.0}%", cluster.shared_chunk_ratio * 100.0)),
                            ),
                    )
                    .child(meter(cluster.shared_chunk_ratio as f32, tone)),
            )
            .child(variants);

        if !cluster.evidence.is_empty() {
            let mut evidence = div().flex().flex_wrap().items_center().gap_2();
            for e in &cluster.evidence {
                evidence = evidence.child(Self::chip(
                    &format!("{}: {}", e.kind, e.detail),
                    theme::fg_muted(),
                ));
            }
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(10.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg_faint())
                            .child("EVIDENCE"),
                    )
                    .child(evidence),
            );
        }
        card.child(Self::policy_buttons(cluster, decided, cx))
    }

    fn variant_row(v: &Variant, suggested_keep: bool) -> Div {
        let prov_color = match v.provenance {
            Provenance::Known => theme::ok(),
            Provenance::Inferred => theme::fg_muted(),
            Provenance::Untrusted => theme::warn(),
        };
        let mut row = div()
            .flex()
            .items_center()
            .gap_3()
            .rounded_md()
            .border_1()
            .border_color(if suggested_keep {
                dim(theme::ok(), 0.42)
            } else {
                dim(theme::accent(), 0.0)
            })
            .bg(if suggested_keep {
                dim(theme::ok(), 0.08)
            } else {
                dim(theme::accent(), 0.0)
            })
            .px_3()
            .py_2()
            .min_h(px(MIN_HIT))
            .text_size(px(12.))
            .hover(|s| s.bg(theme::muted()))
            .child(dot(prov_color, 7.))
            .child(Self::chip(&v.source, source_color(&v.source)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .flex_grow()
                    .min_w(px(0.))
                    .child(
                        div()
                            .truncate()
                            .text_color(theme::fg())
                            .child(v.path.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(theme::fg_faint())
                                    .child(v.modified.clone()),
                            )
                            .child(Self::chip(v.provenance.label(), prov_color)),
                    ),
            )
            .child(
                div()
                    .font(tabular(FontWeight::MEDIUM))
                    .text_color(theme::fg_soft())
                    .child(fmt_bytes(v.size)),
            );
        if suggested_keep {
            row = row.child(Self::chip("suggested keep", theme::ok()));
        }
        row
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
                .text_color(theme::fg_faint())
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
                    .bg(if active {
                        dim(theme::ok(), 0.18)
                    } else {
                        theme::card()
                    })
                    .border_1()
                    .border_color(if active {
                        dim(theme::ok(), 0.55)
                    } else {
                        theme::border()
                    })
                    .text_color(if active {
                        theme::ok()
                    } else {
                        theme::fg_muted()
                    })
                    .hover(|s| {
                        s.bg(if active {
                            dim(theme::ok(), 0.24)
                        } else {
                            theme::muted_hi()
                        })
                    })
                    .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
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
            .border_color(theme::border())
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
                            .bg(dim(theme::accent(), 0.16))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(glyph(Glyph::Costs, theme::accent(), 15.)),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg_muted())
                            .child("MONTH TO DATE"),
                    ),
            )
            .child(
                div()
                    .text_size(px(30.))
                    .font_weight(FontWeight::BOLD)
                    .text_color(theme::fg())
                    .child(format!("${:.2}", costs.month_to_date_usd)),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(theme::fg_muted())
                    .child(format!(
                        "${:.2} projected this month",
                        costs.projected_month_usd
                    )),
            )
            .child(progress_bar(300., mtd_fraction, theme::accent()));

        let audit_tone = if costs.has_audit {
            theme::ok()
        } else {
            theme::fg_faint()
        };
        let audit_card = div()
            .flex()
            .flex_col()
            .gap_2()
            .flex_1()
            .rounded_xl()
            .p_5()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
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
                            .text_color(theme::fg_muted())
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
                                    .text_color(theme::fg())
                                    .child(if costs.has_audit {
                                        format!("{:.0}% verified", costs.audit_coverage * 100.0)
                                    } else {
                                        "Not yet audited".to_string()
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(theme::fg_muted())
                                    .child(if costs.has_audit {
                                        format!("last audit {} h ago", costs.last_audit_hours_ago)
                                    } else {
                                        "no audit recorded yet".to_string()
                                    }),
                            ),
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
                        .text_color(theme::fg_faint())
                        .child("PROVIDER"),
                )
                .child(
                    div()
                        .w(px(64.))
                        .text_size(px(10.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::fg_faint())
                        .child("CLASS"),
                )
                .child(
                    div()
                        .w(px(100.))
                        .flex()
                        .justify_end()
                        .text_size(px(10.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::fg_faint())
                        .child("STORED"),
                )
                .child(
                    div()
                        .w(px(90.))
                        .flex()
                        .justify_end()
                        .text_size(px(10.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::fg_faint())
                        .child("MONTH"),
                ),
        );
        if costs.rows.is_empty() {
            table = table.child(
                div()
                    .px_3()
                    .py_3()
                    .text_size(px(12.))
                    .text_color(theme::fg_muted())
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
                    .bg(dim(theme::muted(), 0.35))
                    .border_1()
                    .border_color(dim(theme::border(), 0.7))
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
                                    .text_color(theme::fg())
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
                            .text_color(theme::fg_muted())
                            .child(fmt_bytes(r.bytes)),
                    )
                    .child(
                        div()
                            .w(px(90.))
                            .flex()
                            .justify_end()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::fg())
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
            .border_color(theme::border())
            .shadow_sm()
            .child(Self::section_label("Per provider"))
            .child(table)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .pt_1()
                    .child(glyph(Glyph::Clock, theme::fg_faint(), 13.))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme::fg_muted())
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
            .bg(theme::muted())
            .border_1()
            .border_color(theme::border())
            .child(
                div()
                    .text_size(px(9.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_faint())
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
                    .text_color(theme::fg_muted())
                    .child(label.to_string()),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme::fg_soft())
                    .child(value),
            )
    }

    fn table_head(label: &str, width: f32) -> Div {
        div()
            .w(px(width))
            .text_size(px(10.))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(theme::fg_faint())
            .child(label.to_string())
    }

    fn table_head_end(label: &str, width: f32) -> Div {
        div()
            .w(px(width))
            .flex()
            .justify_end()
            .text_size(px(10.))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(theme::fg_faint())
            .child(label.to_string())
    }

    fn hint(text: String) -> Div {
        div()
            .text_size(px(11.))
            .text_color(theme::fg_muted())
            .child(text)
    }

    // ----- policy ------------------------------------------------------

    fn policy_sections_card(info: &PolicyInfo) -> Div {
        let mut card = Self::panel("Resolved policy").child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(Self::chip(
                    &format!("source: {}", info.source),
                    theme::accent(),
                ))
                .child(Self::chip(
                    if info.policy_file {
                        "policy.json present"
                    } else {
                        "policy.json absent"
                    },
                    if info.policy_file {
                        theme::ok()
                    } else {
                        theme::warn()
                    },
                ))
                .child(Self::chip(
                    info.name.as_deref().unwrap_or("unnamed"),
                    theme::fg_muted(),
                )),
        );
        if info.sections.is_empty() {
            card = card.child(
                div()
                    .text_size(px(13.))
                    .text_color(theme::fg_muted())
                    .child("no policy sections available"),
            );
        }
        for section in &info.sections {
            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(10.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg_faint())
                            .child(section.section.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(theme::fg_soft())
                            .child(section.summary.clone()),
                    ),
            );
        }
        card.child(Self::hint("CLI: limnium policy show".to_string()))
    }

    fn policy_guardrails_card(info: &PolicyInfo) -> Div {
        let tone = if info.guardrails_ok {
            theme::ok()
        } else {
            theme::danger()
        };
        let mut card = Self::panel("Guardrails")
            .flex_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(dot(tone, 8.))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(tone)
                            .child(if info.guardrails_ok {
                                "All guardrails pass"
                            } else {
                                "Guardrail refusal"
                            }),
                    ),
            )
            .child(Self::kv_row(
                "Projected peak monthly",
                format!("${:.2}/mo", info.peak_monthly_usd),
            ));
        for violation in &info.violations {
            card = card.child(
                div()
                    .text_size(px(11.5))
                    .text_color(theme::danger())
                    .child(violation.clone()),
            );
        }
        card.child(Self::hint("CLI: limnium policy plan --enforce".to_string()))
    }

    fn policy_projection_card(info: &PolicyInfo) -> Div {
        let mut card = Self::panel("What-if projection (3 years)")
            .flex_1()
            .child(Self::kv_row(
                "Final stored",
                fmt_bytes(info.final_stored_bytes),
            ))
            .child(Self::kv_row(
                "Final monthly",
                format!("${:.2}/mo", info.final_monthly_usd),
            ))
            .child(Self::kv_row(
                "Average monthly",
                format!("${:.2}/mo", info.average_monthly_usd),
            ))
            .child(Self::kv_row(
                "Full restore",
                format!("${:.2}", info.full_restore_usd),
            ))
            .child(Self::kv_row(
                "Worst RTO",
                if info.rto_worst_case.is_empty() {
                    "unknown".to_string()
                } else {
                    info.rto_worst_case.clone()
                },
            ));
        if let (Some(kept), Some(pruned)) = (info.retention_kept, info.retention_pruned) {
            card = card.child(Self::kv_row(
                "Retention",
                format!("{kept} kept · {pruned} pruned"),
            ));
        }
        card.child(Self::hint(
            "CLI: limnium policy explain --years 3".to_string(),
        ))
    }

    fn policy_maintenance_card(info: &PolicyInfo) -> Div {
        let mut card = Self::panel("Maintenance").flex_1();
        if let Some(last) = info.maintenance_last_ms {
            let (label, tone) = match info.maintenance_ok {
                Some(true) => ("last run ok", theme::ok()),
                Some(false) => ("last run has failures", theme::danger()),
                None => ("last run", theme::fg_muted()),
            };
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(tone, 8.))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(theme::fg_soft())
                            .child(format!(
                                "{label} · {}",
                                limnium_cli::fmtutil::fmt_time(last)
                            )),
                    ),
            );
        } else {
            card = card.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::fg_muted())
                    .child("no maintenance run yet"),
            );
        }
        for action in &info.maintenance_actions {
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(dot(
                        if action.ok {
                            theme::ok()
                        } else {
                            theme::danger()
                        },
                        7.,
                    ))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg_soft())
                            .child(action.action.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme::fg_muted())
                            .child(action.summary.clone()),
                    ),
            );
        }
        card.child(Self::hint("CLI: limnium policy run --force".to_string()))
    }

    fn policy_actions_card(&mut self, cx: &mut Context<Self>) -> Div {
        let mut card = Self::panel("Apply & reload");
        if self.policy_confirm {
            card = card.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::fg_soft())
                    .child(
                        "Apply the resolved policy to daemon schedule/sources/retention, tier, \
                         cost, cloud sync, limits, and alert configs? Legal holds are preserved.",
                    ),
            );
            card = card.child(
                div()
                    .flex()
                    .gap_2()
                    .child(Self::button(
                        cx,
                        "policy-apply-confirm",
                        self.text(i18n_keys::ACTION_CONFIRM_APPLY),
                        theme::accent(),
                        theme::bg(),
                        |this, _, _, cx| {
                            let outcome = this.client.apply_policy();
                            this.toast = Some(
                                outcome_message(
                                    outcome,
                                    "Sample data — connect limniumd to apply the policy",
                                )
                                .into(),
                            );
                            this.policy_confirm = false;
                            cx.notify();
                        },
                    ))
                    .child(Self::button(
                        cx,
                        "policy-apply-cancel",
                        self.text(i18n_keys::ACTION_CANCEL),
                        theme::muted(),
                        theme::fg(),
                        |this, _, _, cx| {
                            this.policy_confirm = false;
                            cx.notify();
                        },
                    )),
            );
        } else {
            card = card.child(
                div()
                    .flex()
                    .gap_2()
                    .child(Self::button(
                        cx,
                        "policy-apply-open",
                        self.text(i18n_keys::ACTION_APPLY_POLICY),
                        theme::accent(),
                        theme::bg(),
                        |this, _, _, cx| {
                            this.policy_confirm = true;
                            cx.notify();
                        },
                    ))
                    .child(Self::button(
                        cx,
                        "policy-reload",
                        self.text(i18n_keys::ACTION_RELOAD),
                        theme::muted(),
                        theme::fg(),
                        |this, _, _, cx| {
                            let outcome = this.client.reload_policy();
                            this.toast = Some(
                                outcome_message(
                                    outcome,
                                    "Sample data — connect limniumd to reload the policy",
                                )
                                .into(),
                            );
                            cx.notify();
                        },
                    )),
            );
        }
        card.child(Self::hint(
            "CLI: limnium policy apply · limnium --daemon policy run".to_string(),
        ))
    }

    /// Policy screen: refresh the legal-holds view from the daemon.
    fn refresh_holds(&mut self) {
        self.holds_loaded = true;
        if self.client.offline() {
            self.holds_view = None;
            self.holds_error = None;
            return;
        }
        if let Some(view) = self.client.holds() {
            self.holds_view = Some(view);
            self.holds_error = None;
        } else {
            self.holds_view = None;
            self.holds_error = Some("daemon did not return the holds list".to_string());
        }
    }

    /// Policy screen: load legal holds on screen entry (cached while the
    /// screen stays open; actions and Refresh reload explicitly).
    fn ensure_holds_loaded(&mut self) {
        if !self.holds_loaded {
            self.refresh_holds();
        }
    }

    /// Policy screen: pin (`pin == true`) or release the entered snapshot
    /// sequence numbers via `Request::HoldsSet` (dry run previews without
    /// writing).
    fn submit_holds(&mut self, pin: bool) {
        let offline = "Sample data — connect limniumd to manage legal holds";
        match holds_ui::parse_seq_list(&self.holds_input) {
            Ok(seqs) => {
                let dry_run = self.holds_dry_run;
                let outcome = if pin {
                    self.client.holds_set(&seqs, &[], dry_run)
                } else {
                    self.client.holds_set(&[], &seqs, dry_run)
                };
                let ok = outcome.as_ref().is_some_and(|outcome| outcome.ok);
                if ok {
                    self.holds_error = None;
                    if !dry_run {
                        self.holds_input.clear();
                    }
                    self.refresh_holds();
                } else {
                    self.holds_error = Some(outcome_message(outcome.clone(), offline));
                }
                self.toast = Some(outcome_message(outcome, offline).into());
            }
            Err(message) => {
                self.holds_error = Some(message.clone());
                self.toast = Some(format!("Invalid holds: {message}").into());
            }
        }
    }

    fn on_holds_input_key(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        match edit_path_input(
            &self.holds_input,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                self.holds_input = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_holds(true);
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    fn holds_input_field(&self, cx: &mut Context<Self>) -> Div {
        let focus = self.holds_focus.clone();
        let focus_click = focus.clone();
        let empty = self.holds_input.trim().is_empty();
        let text = if empty {
            "e.g. 1, 4, 12".to_string()
        } else {
            self.holds_input.clone()
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_muted())
                    .child("Snapshot sequence numbers"),
            )
            .child(
                div()
                    .id("holds-seq-input")
                    .track_focus(&focus)
                    .cursor(CursorStyle::IBeam)
                    .w(px(260.))
                    .min_h(px(MIN_HIT))
                    .rounded_lg()
                    .px_3()
                    .py(px(6.))
                    .text_size(px(12.))
                    .bg(theme::bg())
                    .border_1()
                    .border_color(theme::border_hi())
                    .text_color(if empty {
                        theme::fg_faint()
                    } else {
                        theme::fg()
                    })
                    .focus(|s| s.border_color(theme::accent()))
                    .on_click(cx.listener(move |_this, _, window, cx| {
                        window.focus(&focus_click);
                        cx.notify();
                    }))
                    .on_key_down(cx.listener(|this, event, _window, cx| {
                        this.on_holds_input_key(event, cx);
                    }))
                    .child(text),
            )
    }

    #[allow(clippy::too_many_lines)] // one card: holds list, anomaly summary, editor
    fn policy_holds_card(&mut self, cx: &mut Context<Self>) -> Div {
        let offline = self.client.offline();
        let mut card = Self::panel("Legal holds").child(Self::hint(
            "Held snapshots are exempt from retention and prune; anomaly scans pin \
             pre-incident recovery points here as ransomware recovery anchors."
                .to_string(),
        ));
        if offline {
            return card.child(Self::hint(
                "Sample data — connect limniumd to list and manage legal holds.".to_string(),
            ));
        }
        let view = self.holds_view.clone();
        match &view {
            Some(view) => {
                if view.holds.is_empty() {
                    card = card.child(
                        div()
                            .text_size(px(12.5))
                            .text_color(theme::fg_muted())
                            .child("No legal holds pinned."),
                    );
                } else {
                    let mut chips = div().flex().flex_wrap().items_center().gap_2();
                    for seq in &view.holds {
                        chips = chips.child(Self::chip(&format!("#{seq}"), theme::accent()));
                    }
                    card = card.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::fg_faint())
                                    .child(format!("Held snapshots ({})", view.holds.len())),
                            )
                            .child(chips),
                    );
                }
                let lines = holds_ui::anomaly_summary_lines(view.anomaly.as_ref());
                let tone = match view.anomaly.as_ref() {
                    Some(summary) if summary.anomalous => theme::danger(),
                    Some(_) => theme::ok(),
                    None => theme::fg_muted(),
                };
                let mut anomaly = div().flex().flex_col().gap_1().child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(dot(tone, 7.))
                        .child(
                            div()
                                .text_size(px(10.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme::fg_faint())
                                .child("Latest anomaly scan"),
                        ),
                );
                for line in lines {
                    anomaly = anomaly.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme::fg_soft())
                            .child(line),
                    );
                }
                card = card.child(anomaly);
            }
            None => {
                card =
                    card.child(div().text_size(px(12.5)).text_color(theme::warn()).child(
                        "Legal holds unavailable — the daemon did not return the holds list.",
                    ));
            }
        }
        if let Some(error) = &self.holds_error {
            card = card.child(
                div()
                    .text_size(px(11.5))
                    .text_color(theme::danger())
                    .child(format!("Legal holds: {error}")),
            );
        }
        let dry_run = self.holds_dry_run;
        if view.is_some() {
            card = card.child(self.holds_input_field(cx));
            card = card.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(Self::button(
                        cx,
                        "holds-pin",
                        if dry_run {
                            "Preview pin (dry run)"
                        } else {
                            "Pin holds"
                        },
                        theme::accent(),
                        theme::bg(),
                        |this, _, _, cx| {
                            this.submit_holds(true);
                            cx.notify();
                        },
                    ))
                    .child(Self::button(
                        cx,
                        "holds-release",
                        if dry_run {
                            "Preview release (dry run)"
                        } else {
                            "Release holds"
                        },
                        theme::danger(),
                        theme::danger(),
                        |this, _, _, cx| {
                            this.submit_holds(false);
                            cx.notify();
                        },
                    ))
                    .child(Self::toggle_pill(
                        cx,
                        "holds-dry-run",
                        "Dry run (preview only)",
                        dry_run,
                        |this, _, _, cx| {
                            this.holds_dry_run = !this.holds_dry_run;
                            cx.notify();
                        },
                    ))
                    .child(Self::button(
                        cx,
                        "holds-refresh",
                        "Refresh",
                        theme::muted(),
                        theme::fg(),
                        |this, _, _, cx| {
                            this.refresh_holds();
                            cx.notify();
                        },
                    )),
            );
        } else {
            card = card.child(Self::button(
                cx,
                "holds-refresh",
                "Refresh",
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| {
                    this.refresh_holds();
                    cx.notify();
                },
            ));
        }
        card.child(Self::hint(
            "CLI: limnium hold list · limnium hold add <seq> · limnium hold remove <seq>"
                .to_string(),
        ))
    }

    fn render_policy(&mut self, cx: &mut Context<Self>) -> Div {
        self.ensure_holds_loaded();
        let info = self.client.policy();
        let offline = self.client.offline();
        let mut root = div().flex().flex_col().gap_4();
        if offline {
            root = root.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .rounded_lg()
                    .px_4()
                    .py_3()
                    .bg(dim(theme::warn(), 0.10))
                    .border_1()
                    .border_color(dim(theme::warn(), 0.35))
                    .child(dot(theme::warn(), 8.))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(theme::warn())
                            .child(self.text(i18n_keys::MESSAGE_POLICY_OFFLINE)),
                    ),
            );
        }
        root.child(
            div()
                .flex()
                .items_start()
                .gap_4()
                .child(Self::policy_sections_card(&info))
                .child(Self::policy_guardrails_card(&info)),
        )
        .child(
            div()
                .flex()
                .items_start()
                .gap_4()
                .child(Self::policy_projection_card(&info))
                .child(Self::policy_maintenance_card(&info)),
        )
        .child(self.policy_holds_card(cx))
        .child(self.policy_actions_card(cx))
    }

    #[allow(clippy::too_many_lines)]
    fn render_settings(&mut self, cx: &mut Context<Self>) -> Div {
        self.ensure_diagnostics_loaded();
        self.ensure_ai_config_loaded();
        self.ensure_service_status_loaded();
        self.ensure_finder_status_loaded();
        let settings = self.client.settings();
        if !self.exclusions_loaded {
            self.exclusions_form = ExclusionsForm::from_schedule(
                self.exclusions_form.target.clone(),
                &settings.schedule,
            );
            self.exclusions_error = None;
            self.exclusions_loaded = true;
        }
        let offline = self.client.offline();
        let mut root = div().flex().flex_col().gap_4();
        if offline {
            root = root.child(notice(
                theme::warn(),
                Glyph::Alert,
                self.text(i18n_keys::SETTINGS_OFFLINE_BANNER),
            ));
        }
        root = root.child(Self::settings_section(
            "Vault & daemon",
            "Where this vault lives, whether limniumd is reachable, and the background service.",
        ));
        root = root
            .child(
                div()
                    .flex()
                    .gap_4()
                    .child(Self::settings_vault_card(&settings, self.locale))
                    .child(Self::settings_daemon_card(&settings, offline, self.locale)),
            )
            .child(self.settings_service_card(cx));
        root = root.child(Self::settings_section(
            "Backup & protection",
            "Schedule, retention, sources, exclusions, and bootable recovery media.",
        ));
        root = root
            .child(
                div()
                    .flex()
                    .gap_4()
                    .child(Self::settings_schedule_card(&settings, self.locale, cx))
                    .child(Self::settings_retention_card(&settings, self.locale)),
            )
            .child(self.settings_sources_card(&settings, cx))
            .child(self.settings_exclusions_card(&settings, cx))
            .child(self.settings_recovery_media_card(cx));
        root = root.child(Self::settings_section(
            "Storage & cloud",
            "Providers, bucket credentials, and per-TB pricing for this vault.",
        ));
        root = root
            .child(Self::settings_providers_card(&settings, self.locale))
            .child(self.settings_provider_setup_card(cx));
        root = root.child(Self::settings_section(
            "Interface",
            "Appearance and interface language — applied immediately.",
        ));
        root = root.child(
            div()
                .flex()
                .gap_4()
                .child(self.settings_appearance_card(cx))
                .child(self.settings_language_card(cx)),
        );
        root = root.child(Self::settings_section(
            "Alerts & assistant",
            "Webhooks, native notifications, alert history, and the opt-in AI assistant.",
        ));
        root = root
            .child(self.settings_alerts_card(cx))
            .child(self.settings_ai_card(cx));
        root = root.child(Self::settings_section(
            "System",
            "Startup, Finder integration, updates, keys, diagnostics, and about.",
        ));
        root = root
            .child(self.settings_startup_card(cx))
            .child(self.settings_finder_card(cx))
            .child(Self::settings_updates_card(cx))
            .child(self.settings_keys_card());
        root.child(self.settings_diagnostics_card(cx))
            .child(Self::settings_about_card(cx))
    }

    /// Settings group heading: title, hairline rule, and a one-line
    /// description — the system-settings information architecture.
    fn settings_section(title: &str, subtitle: &str) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .pt_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(theme::TEXT_SECTION))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg())
                            .child(title.to_string()),
                    )
                    .child(div().flex_grow().h(px(1.)).bg(theme::border())),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(theme::fg_muted())
                    .child(subtitle.to_string()),
            )
    }

    /// Settings → Appearance (#156): follow the OS appearance or override
    /// it with dark/light. Applies immediately and persists in app prefs.
    fn settings_appearance_card(&self, cx: &mut Context<Self>) -> Div {
        let selected = self.prefs.appearance;
        let mut row = div().flex().flex_wrap().items_center().gap_2();
        for option in AppearancePref::ALL {
            row = row.child(Self::toggle_pill(
                cx,
                format!("appearance-{}", option.key()),
                option.label(),
                option == selected,
                move |this, _, _, cx| {
                    this.set_appearance(option);
                    cx.notify();
                },
            ));
        }
        Self::panel("APPEARANCE")
            .child(Self::hint(
                "Choose System to follow the OS appearance, or override with Dark or Light. Changes apply immediately and persist in app-settings.json."
                    .to_string(),
            ))
            .child(row)
    }

    /// Interface-language selector in Settings: switches the whole app at
    /// runtime and persists the choice in app preferences.
    fn settings_language_card(&self, cx: &mut Context<Self>) -> Div {
        let mut card = Self::panel(self.text(i18n_keys::SETTINGS_LANGUAGE));
        card = card.child(Self::hint(
            self.text(i18n_keys::SETTINGS_LANGUAGE_HINT).to_string(),
        ));
        let mut row = div().flex().flex_wrap().items_center().gap_2();
        for locale in Locale::ALL {
            let selected = locale == self.locale;
            row = row.child(
                div()
                    .id(SharedString::from(format!("locale-{}", locale.code())))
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
                    .bg(if selected {
                        dim(theme::accent(), 0.16)
                    } else {
                        theme::card()
                    })
                    .border_1()
                    .border_color(if selected {
                        dim(theme::accent(), 0.55)
                    } else {
                        theme::border()
                    })
                    .text_color(if selected {
                        theme::fg()
                    } else {
                        theme::fg_muted()
                    })
                    .hover(|s| {
                        s.bg(if selected {
                            dim(theme::accent(), 0.2)
                        } else {
                            theme::muted()
                        })
                    })
                    .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.set_locale(locale);
                        cx.notify();
                    }))
                    .child(locale.native_name()),
            );
        }
        card.child(row).child(Self::hint(self.format_text(
            i18n_keys::SETTINGS_LANGUAGE_CURRENT,
            &[("locale", self.locale.native_name())],
        )))
    }

    fn settings_vault_card(settings: &Settings, locale: Locale) -> Div {
        let vault_path = if settings.vault_path.is_empty() {
            i18n::tr(locale, i18n_keys::SETTINGS_UNKNOWN)
        } else {
            &settings.vault_path
        };
        Self::panel(i18n::tr(locale, i18n_keys::SETTINGS_VAULT))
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
                            .text_color(theme::fg_faint())
                            .child(i18n::tr(locale, i18n_keys::SETTINGS_VAULT_PATH)),
                    )
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme::fg())
                            .child(vault_path.to_string()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(Self::chip(&settings.encryption_profile, theme::accent()))
                    .child(Self::chip(
                        &i18n::format(
                            locale,
                            i18n_keys::SETTINGS_LOCATOR,
                            &[("class", &settings.locator_class)],
                        ),
                        theme::fg_muted(),
                    )),
            )
            .child(Self::hint("CLI: limnium status".to_string()))
    }

    #[allow(clippy::too_many_lines)]
    fn settings_schedule_card(settings: &Settings, locale: Locale, cx: &mut Context<Self>) -> Div {
        let current_rpo = settings.schedule.rpo_secs;
        let rpo_text = if current_rpo == 0 {
            i18n::tr(locale, i18n_keys::SETTINGS_UNKNOWN).to_string()
        } else {
            rpo_literal(current_rpo)
        };
        let mut card = Self::panel(i18n::tr(locale, i18n_keys::SETTINGS_SCHEDULE))
            .flex_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(20.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::fg())
                            .child(format!("RPO {rpo_text}")),
                    )
                    .child(Self::chip(
                        &i18n::format(
                            locale,
                            i18n_keys::SETTINGS_POWER_POLICY,
                            &[("policy", &settings.schedule.power_policy)],
                        ),
                        theme::accent(),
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
                    .bg(if selected {
                        dim(theme::accent(), 0.16)
                    } else {
                        theme::card()
                    })
                    .border_1()
                    .border_color(if selected {
                        dim(theme::accent(), 0.55)
                    } else {
                        theme::border()
                    })
                    .text_color(if selected {
                        theme::fg()
                    } else {
                        theme::fg_muted()
                    })
                    .hover(|s| {
                        s.bg(if selected {
                            dim(theme::accent(), 0.2)
                        } else {
                            theme::muted()
                        })
                    })
                    .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let outcome = this.client.set_rpo(secs);
                        this.toast = Some(
                            outcome_message(
                                outcome,
                                i18n::tr(locale, i18n_keys::MESSAGE_CONNECT_SCHEDULE),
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
            card = card.child(Self::chip(
                &i18n::format(
                    locale,
                    i18n_keys::SETTINGS_CUSTOM_RPO,
                    &[("rpo", &rpo_text)],
                ),
                theme::warn(),
            ));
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
        let locale = self.locale;
        let mut card = Self::panel(self.text(i18n_keys::SETTINGS_SOURCES));
        if settings.schedule.sources.is_empty() {
            card = card.child(
                div()
                    .text_size(px(13.))
                    .text_color(theme::fg_muted())
                    .child(self.text(i18n_keys::SETTINGS_NO_SOURCES)),
            );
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
                    .bg(dim(theme::bg(), 0.4))
                    .border_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(glyph(Glyph::Folder, theme::accent(), 15.))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme::fg())
                                            .child(source.path.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme::fg_faint())
                                            .child(i18n::format(
                                                locale,
                                                i18n_keys::SETTINGS_TAG,
                                                &[("tag", &source.tag)],
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme::fg_faint())
                                            .child(format!(
                                                "Exclusions: {}",
                                                crate::exclusions_ui::summary(&source.exclusions)
                                            )),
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
                            .text_color(theme::fg_muted())
                            .border_1()
                            .border_color(theme::border_hi())
                            .hover(|s| {
                                s.bg(dim(theme::danger(), 0.14))
                                    .text_color(theme::danger())
                                    .border_color(dim(theme::danger(), 0.45))
                            })
                            .focus(|s| {
                                s.bg(dim(theme::accent(), 0.14))
                                    .text_color(theme::fg())
                                    .border_color(theme::accent())
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let outcome = this.client.remove_source(&path);
                                this.toast = Some(
                                    outcome_message(
                                        outcome,
                                        i18n::tr(locale, i18n_keys::MESSAGE_CONNECT_SOURCES),
                                    )
                                    .into(),
                                );
                                cx.notify();
                            }))
                            .child(self.text(i18n_keys::ACTION_REMOVE)),
                    ),
            );
        }
        let focus = self.source_focus.clone();
        let focus_click = focus.clone();
        let field_text = if self.source_input.is_empty() {
            self.text(i18n_keys::SETTINGS_SOURCE_PLACEHOLDER)
                .to_string()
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
            .bg(theme::bg())
            .border_1()
            .border_color(theme::border_hi())
            .text_color(if self.source_input.is_empty() {
                theme::fg_faint()
            } else {
                theme::fg()
            })
            .focus(|s| s.border_color(theme::accent()))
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
                self.text(i18n_keys::ACTION_ADD),
                theme::accent(),
                theme::bg(),
                |this, _, _, cx| {
                    this.submit_source();
                    cx.notify();
                },
            ))
            .child(Self::button(
                cx,
                "source-pick",
                self.text(i18n_keys::ACTION_CHOOSE_FOLDER),
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| {
                    Self::pick_source_folder(cx, this.locale);
                },
            ));
        card.child(add_row).child(Self::hint(
            "CLI: limnium --daemon schedule --source <dir> · --remove-source <dir>".to_string(),
        ))
    }

    /// Settings → Backup exclusions (#157): edit the global rules or
    /// one configured source's rules; show the active summary.
    #[allow(clippy::too_many_lines)]
    fn settings_exclusions_card(&mut self, settings: &Settings, cx: &mut Context<Self>) -> Div {
        let current_target = self.exclusions_form.target.clone();
        let active: Vec<(String, limnium_core::exclusions::ExclusionRules)> = settings
            .schedule
            .sources
            .iter()
            .map(|source| (source.path.clone(), source.exclusions.clone()))
            .collect();
        let mut card = Self::panel("Exclusions").child(Self::hint(
            crate::exclusions_ui::active_summary(&settings.schedule.exclusions, &active),
        ));
        // Scope selector: the global rules or one source's own rules.
        let mut scope_row = div().flex().flex_wrap().items_center().gap_2();
        let mut targets: Vec<(Option<String>, String)> =
            vec![(None, "All sources (global)".to_string())];
        for source in &settings.schedule.sources {
            targets.push((Some(source.path.clone()), source.path.clone()));
        }
        for (target, label) in targets {
            let selected = current_target == target;
            let click_target = target.clone();
            let scope_id = target.as_deref().unwrap_or("global").to_string();
            scope_row = scope_row.child(
                div()
                    .id(SharedString::from(format!("exclusions-scope-{scope_id}")))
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
                    .bg(if selected {
                        dim(theme::accent(), 0.16)
                    } else {
                        theme::card()
                    })
                    .border_1()
                    .border_color(if selected {
                        dim(theme::accent(), 0.55)
                    } else {
                        theme::border()
                    })
                    .text_color(if selected {
                        theme::fg()
                    } else {
                        theme::fg_muted()
                    })
                    .hover(|s| {
                        s.bg(if selected {
                            dim(theme::accent(), 0.2)
                        } else {
                            theme::muted()
                        })
                    })
                    .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let settings = this.client.settings();
                        this.exclusions_form =
                            ExclusionsForm::from_schedule(click_target.clone(), &settings.schedule);
                        this.exclusions_error = None;
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        card = card.child(scope_row);
        card = card
            .child(self.exclusion_input_field(
                cx,
                "exclusions-patterns",
                ExclusionField::Patterns,
                420.0,
            ))
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(self.exclusion_input_field(
                        cx,
                        "exclusions-min",
                        ExclusionField::MinSize,
                        140.0,
                    ))
                    .child(self.exclusion_input_field(
                        cx,
                        "exclusions-max",
                        ExclusionField::MaxSize,
                        140.0,
                    )),
            );
        if let Some(error) = &self.exclusions_error {
            card = card.child(
                div()
                    .text_size(px(11.5))
                    .text_color(theme::danger())
                    .child(format!("Exclusions: {error}")),
            );
        }
        card = card.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(Self::button(
                    cx,
                    "exclusions-apply",
                    "Apply exclusions",
                    theme::accent(),
                    theme::bg(),
                    |this, _, _, cx| {
                        this.submit_exclusions();
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "exclusions-clear",
                    "Clear exclusions",
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.clear_exclusions();
                        cx.notify();
                    },
                )),
        );
        card.child(Self::hint(
            "Patterns are path prefixes (node_modules/) or globs (*.iso, *.tmp), comma-separated. \
             Size bounds are inclusive (files are kept when min <= size <= max). \
             CLI: limnium schedule --exclude <glob> --exclude-max-size 1GB"
                .to_string(),
        ))
    }

    /// Settings → Bootable recovery media: write a user-supplied OS
    /// installer image to a block device (Unix) or regular image file,
    /// optionally followed by the self-contained Limnium recovery kit.
    /// Planning is read-only; writing requires typing the exact plan id
    /// shown in the plan summary (same gating as the AI organizer).
    #[allow(clippy::too_many_lines)]
    fn settings_recovery_media_card(&mut self, cx: &mut Context<Self>) -> Div {
        let offline = self.client.offline();
        let mut card = Self::panel("Bootable recovery media");
        card = card.child(Self::hint(
            "Write a user-supplied OS installer image to a USB stick/disk or an image file, then optionally place the self-contained Limnium recovery kit on the same volume under limnium-recovery/. Plan media is read-only; writing requires typing the exact plan id, overwrites the target, and reads the bytes back to verify (Unix block devices are opened exclusively after unmounting; Windows supports regular image files only)."
                .to_string(),
        ));
        card = card.child(
            div()
                .text_size(px(11.5))
                .text_color(theme::danger())
                .child(
                    "DESTRUCTIVE: writing replaces the target device/file and any filesystem on it — existing contents are lost. Double-check the target path before confirming."
                        .to_string(),
                ),
        );
        if offline {
            card = card.child(Self::hint(
                "Sample data — connect limniumd to plan and write recovery media. Nothing is written offline."
                    .to_string(),
            ));
        }
        card = card
            .child(self.recovery_media_input_field(
                cx,
                "recovery-media-image",
                RecoveryMediaField::Image,
                420.0,
            ))
            .child(self.recovery_media_input_field(
                cx,
                "recovery-media-device",
                RecoveryMediaField::Device,
                420.0,
            ))
            .child(self.recovery_media_input_field(
                cx,
                "recovery-media-kit",
                RecoveryMediaField::KitTo,
                360.0,
            ));
        let mut actions = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(Self::button(
                cx,
                "recovery-media-plan",
                "Plan media",
                theme::accent(),
                theme::bg(),
                |this, _, _, cx| {
                    this.submit_recovery_media_plan();
                    cx.notify();
                },
            ));
        if self.recovery_media.plan.is_some() {
            actions = actions
                .child(Self::toggle_pill(
                    cx,
                    "recovery-media-verify",
                    "Verify written bytes (SHA-256 read-back)",
                    self.recovery_media.verify,
                    |this, _, _, cx| {
                        this.recovery_media.verify = !this.recovery_media.verify;
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "recovery-media-clear",
                    "Clear plan",
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.recovery_media.reset_plan_state();
                        cx.notify();
                    },
                ));
        }
        card = card.child(actions);
        if let Some(error) = self.recovery_media.plan_error.clone() {
            card = card.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Recovery media plan failed: {error}")),
            );
        }
        if let Some(plan) = self.recovery_media.plan.clone() {
            card = card.child(Self::render_text_lines(
                "RECOVERY MEDIA PLAN",
                &recovery_media_ui::plan_lines(&plan),
            ));
            card = card.child(self.recovery_media_input_field(
                cx,
                "recovery-media-confirm",
                RecoveryMediaField::Confirm,
                360.0,
            ));
            if self.recovery_media.confirm_matches() {
                let label = if plan.kit_to.is_some() {
                    "Write media + recovery kit (confirmed)".to_string()
                } else {
                    "Write media (confirmed)".to_string()
                };
                let verify = self.recovery_media.verify;
                let has_kit = plan.kit_to.is_some();
                card = card.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(Self::button(
                            cx,
                            "recovery-media-write",
                            label,
                            theme::danger(),
                            theme::danger(),
                            move |this, _, _, cx| {
                                this.submit_recovery_media_write(verify);
                                cx.notify();
                            },
                        ))
                        .child(Self::hint(if has_kit {
                            "Confirmed: writes the image to the target, reads it back to verify, then writes and verifies the recovery kit (or reports that the kit write failed after the image was written)."
                                .to_string()
                        } else {
                            "Confirmed: writes the image to the target and reads it back to verify."
                                .to_string()
                        })),
                );
            } else {
                card = card.child(Self::hint(
                    "Type the exact plan id above to enable Write media.".to_string(),
                ));
            }
        }
        if let Some(error) = self.recovery_media.write_error.clone() {
            card = card.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("Recovery media write failed: {error}")),
            );
        }
        if let Some(report) = self.recovery_media.report.clone() {
            card = card.child(Self::render_text_lines(
                "RECOVERY MEDIA WRITE",
                &recovery_media_ui::report_lines(&report),
            ));
        }
        card.child(Self::hint(
            "CLI twin: limnium recovery media --image <installer> --device <disk-or-file> [--kit-to <dir>] [--confirm <plan_id>] [--no-verify] [--bin-dir <dir>] (also over --daemon). Planning never writes; OS installer images are user-supplied."
                .to_string(),
        ))
    }

    fn recovery_media_input_field(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        field: RecoveryMediaField,
        width: f32,
    ) -> Div {
        let focus = self.recovery_media_focus[field.index()].clone();
        let focus_click = focus.clone();
        let raw = field.get(&self.recovery_media);
        let empty = raw.trim().is_empty();
        let text = if empty {
            field.placeholder().to_string()
        } else {
            raw.to_string()
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_muted())
                    .child(field.label().to_string()),
            )
            .child(
                div()
                    .id(id)
                    .track_focus(&focus)
                    .cursor(CursorStyle::IBeam)
                    .w(px(width))
                    .min_h(px(MIN_HIT))
                    .rounded_lg()
                    .px_3()
                    .py(px(6.))
                    .text_size(px(12.))
                    .bg(theme::bg())
                    .border_1()
                    .border_color(theme::border_hi())
                    .text_color(if empty {
                        theme::fg_faint()
                    } else {
                        theme::fg()
                    })
                    .focus(|s| s.border_color(theme::accent()))
                    .on_click(cx.listener(move |_this, _, window, cx| {
                        window.focus(&focus_click);
                        cx.notify();
                    }))
                    .on_key_down(cx.listener(move |this, event, window, cx| {
                        this.on_recovery_media_field_key(field, event, window, cx);
                    }))
                    .child(text),
            )
    }

    fn on_recovery_media_field_key(
        &mut self,
        field: RecoveryMediaField,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        let current = field.get(&self.recovery_media).to_string();
        match edit_path_input(
            &current,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                *field.get_mut(&mut self.recovery_media) = next;
                cx.notify();
            }
            PathInputEdit::Submit | PathInputEdit::Ignore => {}
        }
    }

    fn submit_recovery_media_plan(&mut self) {
        let request = match recovery_media_ui::plan_request(
            &self.recovery_media.image,
            &self.recovery_media.device,
            &self.recovery_media.kit_to,
        ) {
            Ok(request) => request,
            Err(error) => {
                self.recovery_media.set_plan_error(error);
                return;
            }
        };
        let offline = self.client.offline();
        match self.client.recovery_media_plan(&request) {
            Some(Ok(plan)) => self.recovery_media.set_plan(plan),
            Some(Err(error)) => self.recovery_media.set_plan_error(error),
            None => self
                .recovery_media
                .set_plan_error(recovery_media_ui::unavailable_message(
                    offline,
                    "plan recovery media",
                )),
        }
    }

    fn submit_recovery_media_write(&mut self, verify: bool) {
        let Some(plan) = self.recovery_media.plan.clone() else {
            return;
        };
        let request = match recovery_media_ui::write_request(
            &plan,
            &self.recovery_media.confirm_input,
            verify,
        ) {
            Ok(request) => request,
            Err(error) => {
                self.recovery_media.set_write_error(error);
                return;
            }
        };
        let offline = self.client.offline();
        match self.client.recovery_media_write(&request) {
            Some(Ok(report)) => self.recovery_media.set_report(report),
            Some(Err(error)) => self.recovery_media.set_write_error(error),
            None => self
                .recovery_media
                .set_write_error(recovery_media_ui::unavailable_message(
                    offline,
                    "write recovery media",
                )),
        }
    }

    fn exclusion_input_field(
        &self,
        cx: &mut Context<Self>,
        id: &'static str,
        field: ExclusionField,
        width: f32,
    ) -> Div {
        let focus = self.exclusions_focus[field.index()].clone();
        let focus_click = focus.clone();
        let raw = self.exclusions_form.field(field);
        let empty = raw.trim().is_empty();
        let text = if empty {
            field.placeholder().to_string()
        } else {
            raw.to_string()
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_muted())
                    .child(field.label().to_string()),
            )
            .child(
                div()
                    .id(id)
                    .track_focus(&focus)
                    .cursor(CursorStyle::IBeam)
                    .w(px(width))
                    .min_h(px(MIN_HIT))
                    .rounded_lg()
                    .px_3()
                    .py(px(6.))
                    .text_size(px(12.))
                    .bg(theme::bg())
                    .border_1()
                    .border_color(theme::border_hi())
                    .text_color(if empty {
                        theme::fg_faint()
                    } else {
                        theme::fg()
                    })
                    .focus(|s| s.border_color(theme::accent()))
                    .on_click(cx.listener(move |_this, _, window, cx| {
                        window.focus(&focus_click);
                        cx.notify();
                    }))
                    .on_key_down(cx.listener(move |this, event, window, cx| {
                        this.on_exclusion_field_key(field, event, window, cx);
                    }))
                    .child(text),
            )
    }

    fn settings_retention_card(settings: &Settings, locale: Locale) -> Div {
        let configured = settings.schedule.retention.is_some();
        let retention = settings
            .schedule
            .retention
            .as_deref()
            .unwrap_or_else(|| i18n::tr(locale, i18n_keys::SETTINGS_RETENTION_NONE));
        Self::panel(i18n::tr(locale, i18n_keys::SETTINGS_RETENTION))
            .flex_1()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(glyph(
                        Glyph::Clock,
                        if configured {
                            theme::accent()
                        } else {
                            theme::fg_faint()
                        },
                        16.,
                    ))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(if configured {
                                theme::fg()
                            } else {
                                theme::fg_muted()
                            })
                            .child(retention.to_string()),
                    ),
            )
            .child(Self::hint(
                "CLI: limnium retention · limnium prune --dry-run".to_string(),
            ))
    }

    fn settings_providers_card(settings: &Settings, locale: Locale) -> Div {
        let mut card = Self::panel(i18n::tr(locale, i18n_keys::SETTINGS_PROVIDERS));
        if settings.providers.is_empty() {
            card = card.child(
                div()
                    .text_size(px(13.))
                    .text_color(theme::fg_muted())
                    .child(i18n::tr(locale, i18n_keys::SETTINGS_NO_PROVIDERS)),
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
                    .bg(dim(theme::bg(), 0.4))
                    .border_1()
                    .border_color(theme::border())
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
                                    .text_color(theme::fg())
                                    .child(row.provider.clone()),
                            )
                            .child(Self::chip(&row.tier, tier_color(&row.tier))),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .text_color(theme::fg_muted())
                                    .child(fmt_bytes(row.bytes)),
                            )
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::fg())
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
                .bg(dim(theme::accent(), 0.07))
                .border_1()
                .border_color(dim(theme::accent(), 0.22))
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(theme::fg_muted())
                        .child(i18n::tr(locale, i18n_keys::SETTINGS_PROJECTED_MONTH)),
                )
                .child(
                    div()
                        .text_size(px(16.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::fg())
                        .child(format!("${:.2}/mo", settings.projected_month_usd)),
                ),
        )
        .child(Self::hint(i18n::format(
            locale,
            i18n_keys::SETTINGS_COLD_RESTORE_CLI,
            &[("usd", &format!("{:.2}", settings.cold_restore_per_tb_usd))],
        )))
    }

    // ----- Settings: provider setup (#90, #105) ------------------------

    fn provider_text_field(
        &mut self,
        cx: &mut Context<Self>,
        field: ProviderField,
        label: &str,
        placeholder: &str,
    ) -> Div {
        let value = self.provider_form.field(field).to_string();
        let active = self.provider_active_field == field;
        let focus = self.provider_focus.clone();
        let focus_click = focus.clone();
        let field_text = if value.is_empty() {
            placeholder.to_string()
        } else {
            value.clone()
        };
        let input = div()
            .id(SharedString::from(format!(
                "provider-field-{}",
                provider_field_key(field)
            )))
            .track_focus(&focus)
            .cursor(CursorStyle::IBeam)
            .flex_grow()
            .min_h(px(MIN_HIT))
            .rounded_lg()
            .px_3()
            .py(px(7.))
            .text_size(px(12.))
            .bg(theme::bg())
            .border_1()
            .border_color(if active {
                theme::accent()
            } else {
                theme::border_hi()
            })
            .text_color(if value.is_empty() {
                theme::fg_faint()
            } else {
                theme::fg()
            })
            .focus(|s| s.border_color(theme::accent()))
            .on_click(cx.listener(move |this, _, window, cx| {
                this.provider_active_field = field;
                window.focus(&focus_click);
                cx.notify();
            }))
            .on_key_down(cx.listener(Self::on_provider_key))
            .child(field_text);
        div()
            .flex()
            .flex_col()
            .gap_1()
            .flex_grow()
            .min_w(px(220.))
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::fg_faint())
                    .child(label.to_string()),
            )
            .child(input)
    }

    fn on_provider_key(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        let field = self.provider_active_field;
        let current = self.provider_form.field(field).to_string();
        match edit_path_input(
            &current,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                *self.provider_form.field_mut(field) = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_provider();
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    fn submit_provider(&mut self) {
        match self.provider_form.build_endpoint() {
            Ok(endpoint) => {
                let allow_archive = self.provider_form.allow_archive;
                let outcome = self.client.save_provider(&endpoint, allow_archive);
                let ok = outcome.as_ref().is_some_and(|outcome| outcome.ok);
                self.toast = Some(
                    outcome_message(
                        outcome,
                        "Sample data — connect limniumd to configure providers",
                    )
                    .into(),
                );
                if ok {
                    self.provider_editing = false;
                    self.provider_form = ProviderForm::default();
                    self.provider_active_field = ProviderField::Id;
                }
            }
            Err(error) => {
                self.toast = Some(format!("Provider form: {error}").into());
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn settings_provider_setup_card(&mut self, cx: &mut Context<Self>) -> Div {
        let offline = self.client.offline();
        let view = self.client.providers_view();
        let mut card = Self::panel("Provider setup");
        card = card.child(Self::hint(
            "Add, edit, test, bootstrap, and sync cloud/NAS providers over limniumd IPC. \
             Credentials are environment-variable names or a credentials-file path only — \
             raw secrets are never stored or sent over IPC."
                .to_string(),
        ));
        if offline {
            card = card.child(Self::hint(
                "Sample data — limniumd is offline; provider setup needs a running daemon."
                    .to_string(),
            ));
        }

        let schedule = view.cloud_sync.clone();
        let schedule_enabled = schedule.as_ref().is_some_and(|schedule| schedule.enabled);
        let schedule_line = match &schedule {
            Some(schedule) if schedule.enabled => {
                let providers = if schedule.providers.is_empty() {
                    "none".to_string()
                } else {
                    schedule.providers.join(", ")
                };
                let caps = match (schedule.max_objects_per_run, schedule.bytes_per_second) {
                    (Some(max), Some(rate)) => format!(" · max {max} objects/run · {rate} B/s"),
                    (Some(max), None) => format!(" · max {max} objects/run"),
                    (None, Some(rate)) => format!(" · {rate} B/s"),
                    (None, None) => String::new(),
                };
                format!("Scheduled cloud sync: on after snapshots · providers {providers}{caps}")
            }
            _ => "Scheduled cloud sync: off".to_string(),
        };
        let mut schedule_row = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(dot(
                if schedule_enabled {
                    theme::ok()
                } else {
                    theme::fg_muted()
                },
                8.,
            ))
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::fg_soft())
                    .child(schedule_line),
            );
        let all_ids: Vec<String> = view
            .providers
            .iter()
            .map(|entry| entry.id().to_string())
            .collect();
        let all_ids_sync = all_ids.clone();
        let allow_archive = view.allow_archive;
        schedule_row = schedule_row.child(Self::button(
            cx,
            "provider-sync-all",
            "Sync all now",
            theme::accent(),
            theme::bg(),
            move |this, _, _, cx| {
                let outcome =
                    this.client
                        .cloud_sync(false, &all_ids_sync, true, allow_archive, None);
                this.toast = Some(
                    outcome_message(outcome, "Sample data — connect limniumd to sync providers")
                        .into(),
                );
                cx.notify();
            },
        ));
        let all_ids_dry = all_ids.clone();
        schedule_row = schedule_row.child(Self::button(
            cx,
            "provider-dry-run-all",
            "Dry run all",
            theme::muted(),
            theme::fg(),
            move |this, _, _, cx| {
                let outcome = this
                    .client
                    .cloud_sync(true, &all_ids_dry, true, allow_archive, None);
                this.toast = Some(
                    outcome_message(outcome, "Sample data — connect limniumd to preview sync")
                        .into(),
                );
                cx.notify();
            },
        ));
        if schedule_enabled {
            schedule_row = schedule_row.child(Self::button(
                cx,
                "provider-schedule-off",
                "Disable schedule",
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| {
                    let update = CloudSyncScheduleUpdate::default();
                    let outcome = this.client.set_cloud_sync_schedule(&update);
                    this.toast = Some(
                        outcome_message(
                            outcome,
                            "Sample data — connect limniumd to change the schedule",
                        )
                        .into(),
                    );
                    cx.notify();
                },
            ));
        }
        card = card.child(schedule_row);

        if view.providers.is_empty() {
            card = card.child(
                div()
                    .text_size(px(13.))
                    .text_color(theme::fg_muted())
                    .child("no providers configured — add one below"),
            );
        }
        for entry in &view.providers {
            let id = entry.id().to_string();
            let endpoint = entry.endpoint.clone();
            let stats = view.stats.get(&id).cloned().unwrap_or_default();
            let scheduled =
                schedule_enabled && schedule.as_ref().is_some_and(|s| s.providers.contains(&id));
            let mut meta = format!("{} · {}", entry.kind, entry.location);
            if !entry.detail.is_empty() {
                let _ = write!(meta, " · {}", entry.detail);
            }
            if !entry.credential_summary.is_empty() {
                let _ = write!(meta, " · creds {}", entry.credential_summary);
            }
            if endpoint.latency_ms > 0 {
                let _ = write!(meta, " · {} ms", endpoint.latency_ms);
            }
            let stats_line = format!(
                "{} uploaded ({}), {} read ({}), {} failure(s) · scheduled {}",
                stats.objects_written,
                fmt_bytes(stats.bytes_written),
                stats.requests,
                fmt_bytes(stats.bytes_fetched),
                stats.failures,
                if scheduled { "yes" } else { "no" },
            );

            let edit_id = id.clone();
            let test_id = id.clone();
            let probe_id = id.clone();
            let bootstrap_id = id.clone();
            let sync_id = id.clone();
            let schedule_id = id.clone();
            let schedule_existing = schedule.clone();
            let remove_id = id.clone();
            let allow_archive_row = allow_archive;

            let mut buttons = div().flex().flex_wrap().items_center().gap_2();
            buttons = buttons
                .child(Self::button(
                    cx,
                    SharedString::from(format!("provider-edit-{edit_id}")),
                    "Edit",
                    theme::muted(),
                    theme::fg(),
                    move |this, _, _, cx| {
                        this.provider_form = ProviderForm::from_endpoint(&endpoint);
                        this.provider_editing = true;
                        this.provider_active_field = ProviderField::Id;
                        this.toast = Some(
                            format!("Editing provider `{edit_id}` — update fields and save").into(),
                        );
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    SharedString::from(format!("provider-test-{test_id}")),
                    "Test",
                    theme::muted(),
                    theme::fg(),
                    move |this, _, _, cx| {
                        let outcome = this.client.test_provider(&test_id, false);
                        this.toast = Some(
                            outcome_message(
                                outcome,
                                "Sample data — connect limniumd to test providers",
                            )
                            .into(),
                        );
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    SharedString::from(format!("provider-probe-{probe_id}")),
                    "Test + write probe",
                    theme::muted(),
                    theme::fg(),
                    move |this, _, _, cx| {
                        let outcome = this.client.test_provider(&probe_id, true);
                        this.toast = Some(
                            outcome_message(
                                outcome,
                                "Sample data — connect limniumd to test providers",
                            )
                            .into(),
                        );
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    SharedString::from(format!("provider-bootstrap-{bootstrap_id}")),
                    "Bootstrap",
                    theme::muted(),
                    theme::fg(),
                    move |this, _, _, cx| {
                        let outcome = this.client.bootstrap_provider(&bootstrap_id, true);
                        this.toast = Some(
                            outcome_message(
                                outcome,
                                "Sample data — connect limniumd to bootstrap providers",
                            )
                            .into(),
                        );
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    SharedString::from(format!("provider-sync-{sync_id}")),
                    "Sync now",
                    theme::accent(),
                    theme::bg(),
                    move |this, _, _, cx| {
                        let outcome = this.client.cloud_sync(
                            false,
                            std::slice::from_ref(&sync_id),
                            true,
                            allow_archive_row,
                            None,
                        );
                        this.toast = Some(
                            outcome_message(
                                outcome,
                                "Sample data — connect limniumd to sync providers",
                            )
                            .into(),
                        );
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    SharedString::from(format!("provider-schedule-{schedule_id}")),
                    if scheduled { "Unschedule" } else { "Schedule" },
                    theme::muted(),
                    theme::fg(),
                    move |this, _, _, cx| {
                        let mut update = if scheduled {
                            let mut base = schedule_existing
                                .as_ref()
                                .map(CloudSyncScheduleUpdate::from_schedule)
                                .unwrap_or_default();
                            base.providers.retain(|provider| provider != &schedule_id);
                            if base.providers.is_empty() {
                                base.enabled = false;
                            }
                            base
                        } else {
                            let mut base = schedule_existing
                                .as_ref()
                                .filter(|existing| existing.enabled)
                                .map_or_else(
                                    || CloudSyncScheduleUpdate {
                                        enabled: true,
                                        providers: Vec::new(),
                                        max_objects_per_run: None,
                                        bytes_per_second: None,
                                        resume: true,
                                        allow_archive: allow_archive_row,
                                    },
                                    CloudSyncScheduleUpdate::from_schedule,
                                );
                            if !base.providers.contains(&schedule_id) {
                                base.providers.push(schedule_id.clone());
                            }
                            base.enabled = true;
                            base
                        };
                        if update.providers.is_empty() {
                            update.enabled = false;
                        }
                        let outcome = this.client.set_cloud_sync_schedule(&update);
                        this.toast = Some(
                            outcome_message(
                                outcome,
                                "Sample data — connect limniumd to change the schedule",
                            )
                            .into(),
                        );
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    SharedString::from(format!("provider-remove-{remove_id}")),
                    "Remove",
                    theme::danger(),
                    theme::fg(),
                    move |this, _, _, cx| {
                        let outcome = this.client.remove_provider(&remove_id);
                        this.toast = Some(
                            outcome_message(
                                outcome,
                                "Sample data — connect limniumd to configure providers",
                            )
                            .into(),
                        );
                        cx.notify();
                    },
                ));

            card = card.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .rounded_lg()
                    .px_4()
                    .py_3()
                    .bg(dim(theme::bg(), 0.4))
                    .border_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::fg())
                                    .child(id.clone()),
                            )
                            .child(Self::chip(&entry.kind, theme::accent()))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme::fg_muted())
                                    .child(meta),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme::fg_faint())
                            .child(stats_line),
                    )
                    .child(buttons),
            );
        }

        // Add/edit form.
        card = card.child(Self::section_label(if self.provider_editing {
            "EDIT PROVIDER"
        } else {
            "ADD PROVIDER"
        }));
        let mut kinds_row = div().flex().flex_wrap().items_center().gap_2();
        for kind in ProviderKind::ALL {
            let selected = self.provider_form.kind == kind;
            kinds_row = kinds_row.child(
                div()
                    .id(SharedString::from(format!("provider-kind-{}", kind.key())))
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
                    .bg(if selected {
                        dim(theme::accent(), 0.16)
                    } else {
                        theme::card()
                    })
                    .border_1()
                    .border_color(if selected {
                        dim(theme::accent(), 0.55)
                    } else {
                        theme::border()
                    })
                    .text_color(if selected {
                        theme::fg()
                    } else {
                        theme::fg_muted()
                    })
                    .hover(|s| {
                        s.bg(if selected {
                            dim(theme::accent(), 0.2)
                        } else {
                            theme::muted()
                        })
                    })
                    .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.provider_form.kind = kind;
                        cx.notify();
                    }))
                    .child(kind.label()),
            );
        }
        card = card.child(kinds_row);

        let kind = self.provider_form.kind;
        let mut form_rows: Vec<Div> = Vec::new();
        let id_field = self.provider_text_field(cx, ProviderField::Id, "Provider id", "b2");
        match kind {
            ProviderKind::LocalDir => {
                let path = self.provider_text_field(
                    cx,
                    ProviderField::Path,
                    "Local directory root",
                    "/mnt/provider/slabs",
                );
                form_rows.push(div().flex().flex_wrap().gap_3().child(id_field).child(path));
            }
            ProviderKind::Http => {
                let url = self.provider_text_field(
                    cx,
                    ProviderField::BaseUrl,
                    "HTTP range base URL",
                    "http://127.0.0.1:8080/slabs",
                );
                let ca = self.provider_text_field(
                    cx,
                    ProviderField::TlsCaFile,
                    "TLS CA PEM (optional)",
                    "/etc/limnium/ca.pem",
                );
                let cert = self.provider_text_field(
                    cx,
                    ProviderField::TlsClientCert,
                    "Client certificate PEM (optional)",
                    "/etc/limnium/client.pem",
                );
                let key = self.provider_text_field(
                    cx,
                    ProviderField::TlsClientKey,
                    "Client key PEM (optional)",
                    "/etc/limnium/client.key",
                );
                form_rows.push(div().flex().flex_wrap().gap_3().child(id_field).child(url));
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(ca)
                        .child(cert)
                        .child(key),
                );
            }
            ProviderKind::S3 => {
                let endpoint = self.provider_text_field(
                    cx,
                    ProviderField::Endpoint,
                    "S3 endpoint URL",
                    "http://127.0.0.1:9000",
                );
                let bucket = self.provider_text_field(
                    cx,
                    ProviderField::Bucket,
                    "Bucket",
                    "limnium-backups",
                );
                let prefix =
                    self.provider_text_field(cx, ProviderField::Prefix, "Key prefix", "slabs/");
                let region =
                    self.provider_text_field(cx, ProviderField::Region, "Region", "us-east-1");
                let access_env = self.provider_text_field(
                    cx,
                    ProviderField::AccessKeyEnv,
                    "Access key env var or ref",
                    "AWS_ACCESS_KEY_ID",
                );
                let secret_env = self.provider_text_field(
                    cx,
                    ProviderField::SecretKeyEnv,
                    "Secret key env var or ref",
                    "AWS_SECRET_ACCESS_KEY",
                );
                let session_env = self.provider_text_field(
                    cx,
                    ProviderField::SessionTokenEnv,
                    "Session token env var or ref (optional)",
                    "",
                );
                let creds_file = self.provider_text_field(
                    cx,
                    ProviderField::CredentialsFile,
                    "Credentials file path (optional)",
                    "~/.aws/credentials",
                );
                let creds_profile = self.provider_text_field(
                    cx,
                    ProviderField::CredentialsProfile,
                    "Credentials profile (optional)",
                    "default",
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(id_field)
                        .child(endpoint)
                        .child(bucket)
                        .child(prefix)
                        .child(region),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(access_env)
                        .child(secret_env)
                        .child(session_env),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(creds_file)
                        .child(creds_profile),
                );
            }
            ProviderKind::WebDav => {
                let endpoint = self.provider_text_field(
                    cx,
                    ProviderField::Endpoint,
                    "WebDAV endpoint URL",
                    "http://127.0.0.1:8080/dav",
                );
                let prefix = self.provider_text_field(
                    cx,
                    ProviderField::Prefix,
                    "Key prefix",
                    "limnium/slabs/",
                );
                let user_env = self.provider_text_field(
                    cx,
                    ProviderField::UsernameEnv,
                    "Username env var or ref",
                    "WEBDAV_USERNAME",
                );
                let pass_env = self.provider_text_field(
                    cx,
                    ProviderField::PasswordEnv,
                    "Password env var or ref",
                    "WEBDAV_PASSWORD",
                );
                let creds_file = self.provider_text_field(
                    cx,
                    ProviderField::CredentialsFile,
                    "Credentials file path (optional)",
                    "~/.config/limnium/webdav.credentials",
                );
                let creds_profile = self.provider_text_field(
                    cx,
                    ProviderField::CredentialsProfile,
                    "Credentials profile (optional)",
                    "default",
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(id_field)
                        .child(endpoint)
                        .child(prefix),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(user_env)
                        .child(pass_env),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(creds_file)
                        .child(creds_profile),
                );
            }
            ProviderKind::Sftp => {
                let host =
                    self.provider_text_field(cx, ProviderField::SftpHost, "SFTP host", "nas.lan");
                let port = self.provider_text_field(cx, ProviderField::SftpPort, "SSH port", "22");
                let username = self.provider_text_field(
                    cx,
                    ProviderField::SftpUsername,
                    "SSH username",
                    "backup",
                );
                let prefix = self.provider_text_field(
                    cx,
                    ProviderField::Prefix,
                    "Remote directory prefix",
                    "/srv/limnium/slabs",
                );
                let password_ref = self.provider_text_field(
                    cx,
                    ProviderField::SftpPasswordRef,
                    "Password reference (env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT; also answers keyboard-interactive)",
                    "env:LIMNIUM_SFTP_PASSWORD",
                );
                let key_ref = self.provider_text_field(
                    cx,
                    ProviderField::SftpKeyRef,
                    "Private key reference (Ed25519/ECDSA/RSA; env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT)",
                    "file:/home/me/.ssh/id_ed25519",
                );
                let passphrase_ref = self.provider_text_field(
                    cx,
                    ProviderField::SftpKeyPassphraseRef,
                    "Key passphrase reference (optional)",
                    "env:LIMNIUM_SFTP_KEY_PASSPHRASE",
                );
                let fingerprint = self.provider_text_field(
                    cx,
                    ProviderField::SftpHostKeyFingerprint,
                    "Host key fingerprint (SHA256:...; any key type)",
                    "SHA256:...",
                );
                let known_hosts = self.provider_text_field(
                    cx,
                    ProviderField::SftpKnownHostsRef,
                    "known_hosts reference (plain or hashed; env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT)",
                    "file:/home/me/.ssh/known_hosts",
                );
                let config_ref = self.provider_text_field(
                    cx,
                    ProviderField::SftpConfigRef,
                    "OpenSSH config reference (file:PATH; ProxyJump hop aliases)",
                    "file:/home/me/.ssh/config",
                );
                let host_alias = self.provider_text_field(
                    cx,
                    ProviderField::SftpHostAlias,
                    "SSH config host alias (optional; resolves host/port/user/key)",
                    "nas",
                );
                let proxy_jump = self.provider_text_field(
                    cx,
                    ProviderField::SftpProxyJump,
                    "ProxyJump hops ([user@]host[:port], comma-separated)",
                    "bastion",
                );
                let agent_label = if self.provider_form.sftp_agent {
                    "ssh-agent auth: on"
                } else {
                    "ssh-agent auth: off"
                };
                let agent_row = div().flex().items_center().gap_2().child(Self::button(
                    cx,
                    "provider-sftp-agent",
                    agent_label,
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.provider_form.sftp_agent = !this.provider_form.sftp_agent;
                        cx.notify();
                    },
                ));
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(id_field)
                        .child(host)
                        .child(port)
                        .child(username)
                        .child(prefix),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(password_ref)
                        .child(key_ref)
                        .child(passphrase_ref),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(fingerprint)
                        .child(known_hosts),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(config_ref)
                        .child(host_alias)
                        .child(proxy_jump),
                );
                form_rows.push(agent_row);
            }
            ProviderKind::Gcs => {
                let endpoint = self.provider_text_field(
                    cx,
                    ProviderField::Endpoint,
                    "GCS JSON API endpoint",
                    "https://storage.googleapis.com",
                );
                let bucket = self.provider_text_field(
                    cx,
                    ProviderField::Bucket,
                    "GCS bucket",
                    "limnium-backups",
                );
                let prefix =
                    self.provider_text_field(cx, ProviderField::Prefix, "Key prefix", "slabs/");
                let credentials_ref = self.provider_text_field(
                    cx,
                    ProviderField::CredentialsRef,
                    "Credential reference (env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT)",
                    "env:GOOGLE_APPLICATION_CREDENTIALS",
                );
                let subject_token_ref = self.provider_text_field(
                    cx,
                    ProviderField::SubjectTokenRef,
                    "Workload identity subject-token reference (optional)",
                    "file:/var/run/secrets/tokens/gcp",
                );
                let storage_class = self.provider_text_field(
                    cx,
                    ProviderField::NativeStorageClass,
                    "Storage class (STANDARD, NEARLINE, COLDLINE, ARCHIVE; optional)",
                    "COLDLINE",
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(id_field)
                        .child(endpoint)
                        .child(bucket),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(prefix)
                        .child(storage_class),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(credentials_ref)
                        .child(subject_token_ref),
                );
            }
            ProviderKind::Azure => {
                let account = self.provider_text_field(
                    cx,
                    ProviderField::AzureAccount,
                    "Azure storage account",
                    "devstoreaccount1",
                );
                let container = self.provider_text_field(
                    cx,
                    ProviderField::Bucket,
                    "Azure container",
                    "limnium-backups",
                );
                let endpoint = self.provider_text_field(
                    cx,
                    ProviderField::Endpoint,
                    "Blob endpoint (optional override)",
                    "https://account.blob.core.windows.net",
                );
                let prefix =
                    self.provider_text_field(cx, ProviderField::Prefix, "Blob prefix", "slabs/");
                let auth_mode = self.provider_text_field(
                    cx,
                    ProviderField::AzureAuthMode,
                    "Auth mode (oauth2 or sas)",
                    "oauth2",
                );
                let tenant = self.provider_text_field(
                    cx,
                    ProviderField::AzureTenantId,
                    "Entra ID tenant id",
                    "tenant-id",
                );
                let client_id = self.provider_text_field(
                    cx,
                    ProviderField::AzureClientId,
                    "Entra ID client id",
                    "client-id",
                );
                let client_secret_ref = self.provider_text_field(
                    cx,
                    ProviderField::AzureClientSecretRef,
                    "Client secret reference (env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT)",
                    "env:LIMNIUM_AZURE_CLIENT_SECRET",
                );
                let sas_ref = self.provider_text_field(
                    cx,
                    ProviderField::AzureSasRef,
                    "SAS reference (env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT)",
                    "keychain:limnium/azure-sas",
                );
                let storage_class = self.provider_text_field(
                    cx,
                    ProviderField::NativeStorageClass,
                    "Access tier (Hot, Cool, Cold, Archive; optional)",
                    "Cool",
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(id_field)
                        .child(account)
                        .child(container)
                        .child(endpoint),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(prefix)
                        .child(auth_mode)
                        .child(storage_class),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(tenant)
                        .child(client_id)
                        .child(client_secret_ref)
                        .child(sas_ref),
                );
            }
            ProviderKind::Smb => {
                let host =
                    self.provider_text_field(cx, ProviderField::SmbHost, "SMB host", "nas.lan");
                let port = self.provider_text_field(cx, ProviderField::SmbPort, "SMB port", "445");
                let share =
                    self.provider_text_field(cx, ProviderField::SmbShare, "SMB share", "backups");
                let username = self.provider_text_field(
                    cx,
                    ProviderField::SmbUsername,
                    "SMB username",
                    "backup",
                );
                let prefix = self.provider_text_field(
                    cx,
                    ProviderField::Prefix,
                    "Share-relative directory prefix",
                    "limnium/slabs",
                );
                let password_ref = self.provider_text_field(
                    cx,
                    ProviderField::SmbPasswordRef,
                    "Password reference (env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT)",
                    "env:LIMNIUM_SMB_PASSWORD",
                );
                let domain = self.provider_text_field(
                    cx,
                    ProviderField::SmbDomain,
                    "NetBIOS/NT domain (optional)",
                    "CORP",
                );
                let signing_label = if self.provider_form.smb_require_signing {
                    "Require signing: on"
                } else {
                    "Require signing: off"
                };
                let signing_row = div().flex().items_center().gap_2().child(Self::button(
                    cx,
                    "provider-smb-require-signing",
                    signing_label,
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.provider_form.smb_require_signing =
                            !this.provider_form.smb_require_signing;
                        cx.notify();
                    },
                ));
                let encryption_label = if self.provider_form.smb_require_encryption {
                    "Require encryption: on"
                } else {
                    "Require encryption: off"
                };
                let encryption_row = div().flex().items_center().gap_2().child(Self::button(
                    cx,
                    "provider-smb-require-encryption",
                    encryption_label,
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.provider_form.smb_require_encryption =
                            !this.provider_form.smb_require_encryption;
                        cx.notify();
                    },
                ));
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(id_field)
                        .child(host)
                        .child(port)
                        .child(share)
                        .child(username)
                        .child(prefix),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(password_ref)
                        .child(domain),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(signing_row)
                        .child(encryption_row),
                );
            }
            ProviderKind::Dropbox | ProviderKind::GoogleDrive | ProviderKind::OneDrive => {
                let token_ref = self.provider_text_field(
                    cx,
                    ProviderField::TokenRef,
                    "OAuth token reference (file:PATH)",
                    "file:/home/me/.config/limnium/oauth/dropbox.token.json",
                );
                let client_id = self.provider_text_field(
                    cx,
                    ProviderField::ClientId,
                    "OAuth client id",
                    "app-client-id",
                );
                let client_secret_ref = self.provider_text_field(
                    cx,
                    ProviderField::ClientSecretRef,
                    "Client secret reference (env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT, optional)",
                    "env:LIMNIUM_OAUTH_CLIENT_SECRET",
                );
                let prefix = self.provider_text_field(
                    cx,
                    ProviderField::Prefix,
                    "Key prefix / folder",
                    "limnium/slabs/",
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(id_field)
                        .child(token_ref)
                        .child(client_id),
                );
                form_rows.push(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_3()
                        .child(client_secret_ref)
                        .child(prefix),
                );
            }
        }
        let latency =
            self.provider_text_field(cx, ProviderField::LatencyMs, "Tie-break latency (ms)", "0");
        form_rows.push(div().flex().flex_wrap().gap_3().child(latency));

        for row in form_rows {
            card = card.child(row);
        }

        // Storage class + allow archive controls.
        let mut class_row = div().flex().flex_wrap().items_center().gap_2();
        for (label, value) in [
            ("Default tier", ""),
            ("Hot", "hot"),
            ("Warm", "warm"),
            ("Cold", "cold"),
        ] {
            let selected = self.provider_form.storage_class == value;
            let stored = value.to_string();
            class_row = class_row.child(
                div()
                    .id(SharedString::from(format!("provider-class-{label}")))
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
                    .bg(if selected {
                        dim(theme::accent(), 0.16)
                    } else {
                        theme::card()
                    })
                    .border_1()
                    .border_color(if selected {
                        dim(theme::accent(), 0.55)
                    } else {
                        theme::border()
                    })
                    .text_color(if selected {
                        theme::fg()
                    } else {
                        theme::fg_muted()
                    })
                    .hover(|s| {
                        s.bg(if selected {
                            dim(theme::accent(), 0.2)
                        } else {
                            theme::muted()
                        })
                    })
                    .focus(|s| s.border_color(theme::accent()).text_color(theme::fg()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.provider_form.storage_class.clone_from(&stored);
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        let allow_label = if self.provider_form.allow_archive {
            "Allow cold replicas: on"
        } else {
            "Allow cold replicas: off"
        };
        class_row = class_row.child(Self::button(
            cx,
            "provider-allow-archive",
            allow_label,
            theme::muted(),
            theme::fg(),
            |this, _, _, cx| {
                this.provider_form.allow_archive = !this.provider_form.allow_archive;
                cx.notify();
            },
        ));
        card = card.child(class_row);

        let selected_id = self.provider_form.id.trim().to_string();
        let mut action_row = div().flex().items_center().gap_2();
        action_row = action_row.child(Self::button(
            cx,
            "provider-save",
            if self.provider_editing {
                "Save changes"
            } else {
                "Add provider"
            },
            theme::accent(),
            theme::bg(),
            |this, _, _, cx| {
                this.submit_provider();
                cx.notify();
            },
        ));
        action_row = action_row.child(Self::button(
            cx,
            "provider-form-clear",
            "Clear",
            theme::muted(),
            theme::fg(),
            |this, _, _, cx| {
                this.provider_form = ProviderForm::default();
                this.provider_editing = false;
                this.provider_active_field = ProviderField::Id;
                cx.notify();
            },
        ));
        if !selected_id.is_empty() {
            action_row = action_row.child(Self::hint(format!(
                "Editing/saving provider id `{selected_id}` replaces any existing endpoint with that id"
            )));
        }
        card = card.child(action_row);
        card.child(Self::hint(
            "CLI: limnium provider add --sftp-host --sftp-username --sftp-key-ref \
             --sftp-host-key-fingerprint [--sftp-config --sftp-host-alias] \
             [--sftp-proxy-jump] [--sftp-agent] … · --smb-host --smb-share \
             --smb-username --smb-password-ref … · limnium provider test/bootstrap/sync · \
             limnium schedule --cloud-sync-providers …"
                .to_string(),
        ))
    }

    /// Settings → Startup & window (#159): launch at login and
    /// menu-bar-only mode (macOS).
    fn settings_startup_card(&mut self, cx: &mut Context<Self>) -> Div {
        let launch = self.prefs.launch_at_login;
        let only = self.prefs.menu_bar_only;
        div()
            .flex()
            .flex_col()
            .gap_2()
            .rounded_xl()
            .px_5()
            .py_4()
            .bg(card_bg())
            .border_1()
            .border_color(theme::border())
            .shadow_sm()
            .child(Self::section_label("STARTUP & WINDOW"))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(Self::toggle_pill(
                        cx,
                        "startup-launch-at-login",
                        "Launch Limnium at login",
                        launch,
                        |this, _, _, cx| {
                            let next = !this.prefs.launch_at_login;
                            match crate::login_item::set_launch_at_login(next) {
                                Ok(()) => {
                                    this.prefs.launch_at_login = next;
                                    let _ = this.prefs.save();
                                    this.toast = Some(if next {
                                        "Limnium will launch at login".into()
                                    } else {
                                        "Launch at login disabled".into()
                                    });
                                }
                                Err(error) => {
                                    this.toast =
                                        Some(format!("Launch at login failed: {error}").into());
                                }
                            }
                            cx.notify();
                        },
                    ))
                    .child(Self::toggle_pill(
                        cx,
                        "startup-menu-bar-only",
                        "Menu-bar only (hide Dock icon)",
                        only,
                        |this, _, _, cx| {
                            let next = !this.prefs.menu_bar_only;
                            match crate::statusbar::set_dock_visible(!next) {
                                Ok(()) => {
                                    this.prefs.menu_bar_only = next;
                                    let _ = this.prefs.save();
                                    this.toast = Some(if next {
                                        "Menu-bar only — Dock icon hidden".into()
                                    } else {
                                        "Dock icon shown".into()
                                    });
                                }
                                Err(error) => {
                                    this.toast =
                                        Some(format!("Menu-bar only failed: {error}").into());
                                }
                            }
                            cx.notify();
                        },
                    )),
            )
            .child(Self::hint(
                "Launch at login writes a per-user LaunchAgent plist; menu-bar only hides the Dock icon and keeps the menu-bar extra (macOS packaged app). Preferences persist in app-settings.json."
                    .to_string(),
            ))
    }

    // ----- Settings: Finder integration (File Provider domain) ---------

    /// Re-read the File Provider domain registration status.
    fn refresh_finder_status(&mut self) {
        self.finder_status = Some(crate::file_provider_domain::status());
    }

    /// Load the cached Finder integration status once per Settings open.
    fn ensure_finder_status_loaded(&mut self) {
        if self.finder_status.is_none() {
            self.refresh_finder_status();
        }
    }

    /// Pure presentation helper for Settings → Finder integration: the
    /// status line's tone class (mapped to a theme color in the card) and
    /// one-line text.
    fn finder_status_presentation(
        status: &crate::file_provider_domain::DomainStatus,
    ) -> (FinderStatusTone, String) {
        use crate::file_provider_domain::DomainStatus;
        let tone = match status {
            DomainStatus::Registered => FinderStatusTone::Ok,
            DomainStatus::NotRegistered => FinderStatusTone::Muted,
            DomainStatus::Unavailable(_) | DomainStatus::Failed(_) => FinderStatusTone::Warn,
        };
        (tone, status.summary())
    }

    /// Register the `com.limnium.Limnium.FileProvider` domain so Finder can
    /// show Limnium snapshots through the embedded File Provider extension.
    fn enable_finder_browsing(&mut self, cx: &mut Context<Self>) {
        match crate::file_provider_domain::add_domain() {
            Ok(()) => {
                self.toast = Some(
                    "Finder browsing enabled — the Limnium snapshots File Provider domain is registered"
                        .into(),
                );
            }
            Err(error) => {
                self.toast = Some(format!("Enable Finder browsing failed: {error}").into());
            }
        }
        self.refresh_finder_status();
        cx.notify();
    }

    /// Unregister the Limnium File Provider domain (the `WebDAV` fallback and
    /// the embedded extension stay in place).
    fn disable_finder_browsing(&mut self, cx: &mut Context<Self>) {
        match crate::file_provider_domain::remove_domain() {
            Ok(()) => {
                self.toast = Some("Finder browsing disabled — domain removed".into());
            }
            Err(error) => {
                self.toast = Some(format!("Disable Finder browsing failed: {error}").into());
            }
        }
        self.refresh_finder_status();
        cx.notify();
    }

    /// Settings → Finder integration: register/unregister the read-only
    /// File Provider domain and show its current registration status.
    fn settings_finder_card(&mut self, cx: &mut Context<Self>) -> Div {
        let status = self
            .finder_status
            .clone()
            .unwrap_or_else(crate::file_provider_domain::status);
        let (tone, state_line) = Self::finder_status_presentation(&status);
        let tone = match tone {
            FinderStatusTone::Ok => theme::ok(),
            FinderStatusTone::Muted => theme::fg_muted(),
            FinderStatusTone::Warn => theme::warn(),
        };
        let card = Self::panel("Finder integration")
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
                            .text_color(theme::fg())
                            .child(state_line),
                    ),
            )
            .child(Self::hint(
                "The read-only File Provider extension ships in the app bundle. Enabling \
                 registers the com.limnium.Limnium.FileProvider domain so Finder can show \
                 Limnium snapshots; Finder visibility requires a signed, notarized build. \
                 The WebDAV fallback (limnium serve --webdav) stays available."
                    .to_string(),
            ));
        let row = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .child(Self::button(
                cx,
                "finder-enable",
                "Enable Finder browsing",
                theme::accent(),
                theme::bg(),
                |this, _, _, cx| this.enable_finder_browsing(cx),
            ))
            .child(Self::button(
                cx,
                "finder-disable",
                "Disable Finder browsing",
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| this.disable_finder_browsing(cx),
            ))
            .child(Self::button(
                cx,
                "finder-refresh",
                "Refresh",
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| {
                    this.refresh_finder_status();
                    cx.notify();
                },
            ));
        card.child(row)
    }

    /// Settings → About Limnium (#163): version, license, and links.
    fn settings_about_card(cx: &mut Context<Self>) -> Div {
        let version = env!("CARGO_PKG_VERSION");
        Self::panel("About Limnium")
            .child(Self::kv_row("Version", format!("Limnium {version}")))
            .child(Self::kv_row("License", "Apache License 2.0".to_string()))
            .child(Self::kv_row(
                "Website",
                "https://www.limnium.org".to_string(),
            ))
            .child(Self::kv_row(
                "Source",
                "https://github.com/limnium/limnium".to_string(),
            ))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(Self::button(
                        cx,
                        "about-website",
                        "Open website",
                        theme::muted(),
                        theme::fg(),
                        |_, _, _, cx| cx.open_url("https://www.limnium.org"),
                    ))
                    .child(Self::button(
                        cx,
                        "about-docs",
                        "Documentation",
                        theme::muted(),
                        theme::fg(),
                        |_, _, _, cx| cx.open_url("https://www.limnium.org/docs/"),
                    ))
                    .child(Self::button(
                        cx,
                        "about-releases",
                        "Releases",
                        theme::muted(),
                        theme::fg(),
                        |_, _, _, cx| cx.open_url("https://github.com/limnium/limnium/releases"),
                    )),
            )
    }

    fn settings_daemon_card(settings: &Settings, offline: bool, locale: Locale) -> Div {
        let (tone, label) = if offline {
            (theme::warn(), "sample data — daemon offline")
        } else {
            (theme::ok(), "connected · live via limniumd IPC")
        };
        Self::panel(i18n::tr(locale, i18n_keys::SETTINGS_DAEMON))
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
                            .text_color(theme::fg())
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

    // ----- Settings: background daemon service -------------------------

    /// Load the cached daemon-service state once per Settings open.
    fn ensure_service_status_loaded(&mut self) {
        if self.service_status.is_none() {
            self.service_status = Some(crate::service_ui::service_status());
        }
    }

    fn refresh_service_status(&mut self) {
        self.service_status = Some(crate::service_ui::service_status());
    }

    /// Install and start the per-user `limniumd` service (launchd /
    /// systemd --user / Windows SCM) from the bundled daemon helper.
    fn install_daemon_service(&mut self, cx: &mut Context<Self>) {
        match crate::service_ui::install_service(&self.vault_dir) {
            Ok(message) => {
                self.toast = Some(format!("Background protection: {message}").into());
                self.client = crate::client::connect_vault(&self.vault_dir);
                self.diag_panel = None;
                self.diag_attempted = false;
            }
            Err(error) => {
                self.toast = Some(format!("Install background service failed: {error}").into());
            }
        }
        self.refresh_service_status();
        cx.notify();
    }

    /// Stop and remove the per-user `limniumd` service.
    fn remove_daemon_service(&mut self, cx: &mut Context<Self>) {
        match crate::service_ui::uninstall_service() {
            Ok(message) => {
                self.toast = Some(format!("Background protection removed: {message}").into());
            }
            Err(error) => {
                self.toast = Some(format!("Remove background service failed: {error}").into());
            }
        }
        self.refresh_service_status();
        cx.notify();
    }

    /// Settings → Background protection: install, start, or remove the
    /// `limniumd` service so scheduled snapshots run automatically at
    /// login without opening a terminal.
    fn settings_service_card(&mut self, cx: &mut Context<Self>) -> Div {
        let status = self
            .service_status
            .clone()
            .unwrap_or_else(crate::service_ui::service_status);
        let online = !self.client.offline();
        let (tone, state_line) = if online {
            (
                theme::ok(),
                format!("limniumd running · service {}", status.summary()),
            )
        } else if status.installed {
            (
                theme::warn(),
                format!("limniumd not reachable · service {}", status.summary()),
            )
        } else {
            (
                theme::warn(),
                "limniumd not running · background service not installed".to_string(),
            )
        };
        let card = Self::panel("Background protection")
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
                            .text_color(theme::fg())
                            .child(state_line),
                    ),
            )
            .child(Self::hint(
                "Runs limniumd at login and keeps scheduled snapshots going when Limnium is closed. Uses launchd (macOS), systemd --user (Linux), or the Windows service manager."
                    .to_string(),
            ));
        let mut row = div().flex().flex_wrap().items_center().gap_2();
        row = row.child(Self::button(
            cx,
            "service-install",
            "Install & start background service",
            theme::accent(),
            theme::bg(),
            |this, _, _, cx| this.install_daemon_service(cx),
        ));
        if status.installed {
            row = row.child(Self::button(
                cx,
                "service-remove",
                "Stop & remove service",
                theme::muted(),
                theme::fg(),
                |this, _, _, cx| this.remove_daemon_service(cx),
            ));
        }
        row = row.child(Self::button(
            cx,
            "service-refresh",
            "Refresh",
            theme::muted(),
            theme::fg(),
            |this, _, _, cx| {
                this.refresh_service_status();
                cx.notify();
            },
        ));
        card.child(row)
    }

    // ----- Settings: alerts, keys, diagnostics (#91, #107) -------------

    /// Collect the diagnostics bundle once when Settings first opens
    /// (cheap, local, and degraded gracefully to `None`).
    fn ensure_diagnostics_loaded(&mut self) {
        if self.diag_attempted {
            return;
        }
        self.diag_attempted = true;
        self.diag_panel = limnium_cli::diagnostics::collect_bundle(&self.vault_dir, None, 50).ok();
    }

    fn refresh_diagnostics(&mut self) {
        self.diag_attempted = true;
        self.diag_panel = limnium_cli::diagnostics::collect_bundle(&self.vault_dir, None, 50).ok();
    }

    fn submit_webhook(&mut self) {
        let raw = self.webhook_input.trim().to_string();
        if raw.is_empty() {
            self.toast = Some(self.text(i18n_keys::MESSAGE_ENTER_WEBHOOK_URL).into());
            return;
        }
        let outcome = self.client.add_webhook(&raw);
        let ok = outcome.as_ref().is_some_and(|outcome| outcome.ok);
        let offline = self.text(i18n_keys::MESSAGE_CONNECT_ALERTS);
        self.toast = Some(outcome_message(outcome, offline).into());
        if ok {
            self.webhook_input.clear();
        }
    }

    fn on_webhook_key(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        match edit_path_input(
            &self.webhook_input,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                self.webhook_input = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_webhook();
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    /// Help/Settings → Export Diagnostics: native save panel via
    /// `prompt_for_new_path`, then the existing redacted bundle
    /// collector + writer. Cancelling is a silent no-op; errors toast.
    fn export_diagnostics(vault_dir: PathBuf, cx: &mut Context<Self>) {
        let directory = crate::model::home_dir().unwrap_or_else(std::env::temp_dir);
        let receiver = cx.prompt_for_new_path(&directory, Some("limnium-diagnostics.json"));
        cx.spawn(async move |this, cx| match receiver.await {
            Ok(Ok(Some(path))) => {
                let result = limnium_cli::diagnostics::collect_bundle(&vault_dir, None, 50)
                    .and_then(|bundle| limnium_core::write_bundle(&path, &bundle));
                let _ = this.update(cx, |this, cx| {
                    match result {
                        Ok(written) => {
                            this.diag_panel =
                                limnium_cli::diagnostics::collect_bundle(&vault_dir, None, 50).ok();
                            this.diag_attempted = true;
                            this.toast = Some(
                                format!("Diagnostics written to {}", written.display()).into(),
                            );
                        }
                        Err(error) => {
                            this.toast = Some(format!("Export diagnostics failed: {error}").into());
                        }
                    }
                    cx.notify();
                });
            }
            Ok(Err(error)) => {
                let _ = this.update(cx, |this, cx| {
                    this.toast = Some(
                        i18n::format(
                            this.locale,
                            i18n_keys::MESSAGE_SAVE_PANEL_FAILED,
                            &[("error", &error.to_string())],
                        )
                        .into(),
                    );
                    cx.notify();
                });
            }
            Ok(Ok(None)) | Err(_) => {}
        })
        .detach();
    }

    /// Settings → Updates: Sparkle 2 runtime status, manual "Check for
    /// Updates…" action, and the opt-out automatic weekly checks toggle.
    /// Sparkle persists the toggle in the app's user defaults; when the
    /// runtime is not embedded (dev build) only the releases-page fallback
    /// is offered.
    #[allow(clippy::too_many_lines)]
    fn settings_updates_card(cx: &mut Context<Self>) -> Div {
        use crate::updater::{self, RuntimeStatus};

        let status = updater::runtime_status();
        let (chip_label, chip_color) = match &status {
            RuntimeStatus::Active(_) => ("Sparkle 2 runtime active", theme::ok()),
            RuntimeStatus::Failed(_) => ("Sparkle runtime failed", theme::warn()),
            RuntimeStatus::Unavailable => ("releases-page fallback", theme::fg_muted()),
        };
        let mut card = Self::panel("Updates").child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_3()
                .child(Self::chip(chip_label, chip_color))
                .child(Self::hint(status.summary())),
        );

        let check_button = Self::button(
            cx,
            "updates-check-now",
            "Check for Updates…",
            theme::accent(),
            theme::bg(),
            |this, _, _, cx| {
                updater::check_now(cx);
                this.toast = Some("Checking for updates…".into());
                cx.notify();
            },
        );

        match &status {
            RuntimeStatus::Active(info) => {
                let feed = if info.feed_url.is_empty() {
                    updater::APPCAST_URL
                } else {
                    info.feed_url.as_str()
                };
                let interval = info.check_interval_secs.map_or_else(
                    || "scheduled interval".to_string(),
                    |seconds| format!("every {seconds} s"),
                );
                let enabled = info.automatic_checks.unwrap_or(false);
                card = card
                    .child(Self::hint(format!(
                        "Sparkle {} checks {feed} automatically {interval} (SUScheduledCheckInterval) and prompts before downloading or installing an update (SUAutomaticallyUpdate=false). Disable automatic checks on air-gapped or privacy-sensitive Macs.",
                        info.version
                    )))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_3()
                            .child(Self::chip(
                                if enabled {
                                    "automatic weekly checks: on"
                                } else {
                                    "automatic weekly checks: off"
                                },
                                if enabled { theme::ok() } else { theme::fg_muted() },
                            ))
                            .child(Self::button(
                                cx,
                                "updates-auto-toggle",
                                if enabled {
                                    "Disable Automatic Checks"
                                } else {
                                    "Enable Automatic Checks"
                                },
                                theme::muted(),
                                theme::fg(),
                                |this, _, _, cx| {
                                    let next = !updater::automatic_checks_enabled().unwrap_or(false);
                                    match updater::set_automatic_checks(next) {
                                        Ok(()) => {
                                            this.toast = Some(
                                                if next {
                                                    "Automatic update checks enabled (weekly)"
                                                } else {
                                                    "Automatic update checks disabled"
                                                }
                                                .into(),
                                            );
                                        }
                                        Err(error) => {
                                            this.toast = Some(
                                                format!(
                                                    "Could not change automatic update checks: {error}"
                                                )
                                                .into(),
                                            );
                                        }
                                    }
                                    cx.notify();
                                },
                            ))
                            .child(check_button),
                    );
            }
            RuntimeStatus::Unavailable | RuntimeStatus::Failed(_) => {
                card = card
                    .child(Self::hint(
                        "Sparkle.framework is not active in this build, so automatic checks do not run and Check for Updates opens the public releases page. The packaged Limnium.app embeds Sparkle 2; automatic weekly checks are opt-out (SUEnableAutomaticChecks) and never install an update without confirmation (SUAutomaticallyUpdate=false)."
                            .to_string(),
                    ))
                    .child(div().flex().items_center().gap_3().child(check_button));
            }
        }
        card.child(Self::hint(format!(
            "Feed: {} · releases: {}",
            updater::APPCAST_URL,
            updater::RELEASES_URL
        )))
    }

    /// Settings → Alerts: native notification runtime status, the persisted
    /// opt-out toggle, and a test button when the shim is active.
    #[allow(clippy::too_many_lines)]
    fn native_notifications_row(&mut self, cx: &mut Context<Self>) -> Div {
        use crate::notify::{self, RuntimeStatus};

        let status = notify::runtime_status();
        let mut row = div().flex().flex_col().gap_2();
        match &status {
            RuntimeStatus::Active => {
                let enabled = self.prefs.native_notifications;
                let mut controls = div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_3()
                    .child(Self::chip(
                        if enabled {
                            "native notifications: on"
                        } else {
                            "native notifications: off"
                        },
                        if enabled { theme::ok() } else { theme::fg_muted() },
                    ))
                    .child(Self::button(
                        cx,
                        "native-notifications-toggle",
                        if enabled {
                            "Disable Native Notifications"
                        } else {
                            "Enable Native Notifications"
                        },
                        theme::muted(),
                        theme::fg(),
                        |this, _, _, cx| {
                            let next = !this.prefs.native_notifications;
                            this.prefs.native_notifications = next;
                            let saved = this.prefs.save();
                            if next {
                                let _ = crate::notify::request_authorization();
                                let alerts = this.client.notifications().alerts;
                                this.native_alerts.baseline(&alerts);
                            }
                            let message = match saved {
                                Ok(()) if next => platform_toast(
                                    "Native notifications enabled — allow Limnium in macOS notifications if prompted",
                                    "Native notifications enabled",
                                )
                                .to_string(),
                                Ok(()) => "Native notifications disabled".to_string(),
                                Err(error) => {
                                    format!("Native notifications preference not saved: {error}")
                                }
                            };
                            this.toast = Some(message.into());
                            cx.notify();
                        },
                    ));
                if enabled {
                    controls = controls.child(Self::button(
                        cx,
                        "native-notifications-test",
                        "Send Test Notification",
                        theme::muted(),
                        theme::fg(),
                        |this, _, _, cx| {
                            let message = match crate::notify::post(
                                "Limnium",
                                "Native notifications are working. New alerts will appear here.",
                                "limnium.test",
                            ) {
                                Ok(()) => platform_toast(
                                    "Test notification posted — allow Limnium in macOS notifications if prompted",
                                    "Test notification posted",
                                ),
                                Err(_) => platform_toast(
                                    "Test notification failed — check notification permission in System Settings",
                                    "Test notification failed — the notification service did not accept it",
                                ),
                            };
                            this.toast = Some(message.into());
                            cx.notify();
                        },
                    ));
                }
                row = row
                    .child(Self::hint(status.summary()))
                    .child(controls)
                    .child(Self::hint(
                        "New alerts trigger one notification each; the startup baseline is never replayed. Toggle off to keep alerts in the in-app history and webhooks only."
                            .to_string(),
                    ));
            }
            RuntimeStatus::Failed(error) => {
                row = row
                    .child(Self::chip("native notifications unavailable", theme::fg_muted()))
                    .child(Self::hint(format!(
                        "The notification runtime is present but not usable ({error}). Alerts stay in the in-app history below and are delivered by webhooks."
                    )));
            }
            RuntimeStatus::Unavailable => {
                let hint = if cfg!(target_os = "macos") {
                    "Native notifications need the packaged Limnium.app with its embedded notification shim; this build has none. Alerts stay in the in-app history below and are delivered by webhooks."
                } else if cfg!(target_os = "linux") {
                    "Native notifications need a freedesktop.org notification server (org.freedesktop.Notifications) on the D-Bus session bus; this session has none. Alerts stay in the in-app history below and are delivered by webhooks."
                } else if cfg!(target_os = "windows") {
                    "Native notifications post a Windows toast (falling back to a notification-area balloon) and need the Windows notification area (Explorer shell), with the tray enabled for the balloon fallback; this session has none. Alerts stay in the in-app history below and are delivered by webhooks."
                } else {
                    "Native OS notifications are not available on this platform; alerts stay in the in-app history below and are delivered by webhooks."
                };
                row = row
                    .child(Self::chip(
                        "native notifications unavailable",
                        theme::fg_muted(),
                    ))
                    .child(Self::hint(hint.to_string()));
            }
        }
        row
    }

    /// Settings → Alerts: macOS menu-bar extra / Linux `StatusNotifierItem`
    /// tray / Windows notification-area tray runtime status, the persisted
    /// `menu_bar_status` toggle, and honest unavailable copy.
    #[allow(clippy::too_many_lines)]
    fn menu_bar_status_row(&mut self, cx: &mut Context<Self>) -> Div {
        use crate::statusbar::{self, RuntimeStatus};

        let status = statusbar::runtime_status();
        let is_tray = cfg!(any(target_os = "linux", target_os = "windows"));
        let kind = if is_tray { "tray" } else { "menu-bar extra" };
        let kind_title = if is_tray { "Tray" } else { "Menu-bar extra" };
        let mut row = div().flex().flex_col().gap_2();
        match &status {
            RuntimeStatus::Active => {
                let enabled = self.prefs.menu_bar_status;
                let chip = format!("{kind}: {}", if enabled { "on" } else { "off" });
                let controls = div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_3()
                    .child(Self::chip(
                        &chip,
                        if enabled {
                            theme::ok()
                        } else {
                            theme::fg_muted()
                        },
                    ))
                    .child(Self::button(
                        cx,
                        "menu-bar-status-toggle",
                        if enabled {
                            format!("Disable {kind_title}")
                        } else {
                            format!("Enable {kind_title}")
                        },
                        theme::muted(),
                        theme::fg(),
                        move |this, _, _, cx| {
                            let next = !this.prefs.menu_bar_status;
                            let message = match statusbar::set_enabled(next) {
                                Ok(()) => {
                                    this.prefs.menu_bar_status = next;
                                    if next {
                                        let status = this.client.status();
                                        this.apply_statusbar_display(&status);
                                    } else {
                                        this.last_status_display = None;
                                    }
                                    match this.prefs.save() {
                                        Ok(()) if next => format!("{kind_title} enabled"),
                                        Ok(()) => format!("{kind_title} disabled"),
                                        Err(error) => {
                                            format!("{kind_title} preference not saved: {error}")
                                        }
                                    }
                                }
                                Err(error) => format!("{kind_title} unavailable: {error}"),
                            };
                            this.toast = Some(message.into());
                            cx.notify();
                        },
                    ));
                row = row
                    .child(Self::hint(status.summary()))
                    .child(controls)
                    .child(Self::hint(format!(
                        "The {kind} shows Protected / At risk / Paused / backing-up state and live `Backing up · N / M files` progress. Actions: Open Limnium, Back Up Now, and Pause/Resume scheduled snapshots (manual backups still run while paused)."
                    )));
            }
            RuntimeStatus::Failed(error) => {
                row = row
                    .child(Self::chip(&format!("{kind} unavailable"), theme::fg_muted()))
                    .child(Self::hint(format!(
                        "The {kind} runtime is present but not usable ({error}). The in-app status bar and `limnium schedule --pause`/`--resume` stay available."
                    )));
            }
            RuntimeStatus::Unavailable => {
                let (chip, hint) = if cfg!(target_os = "macos") {
                    (
                        "menu-bar extra unavailable",
                        "The menu-bar extra needs the packaged Limnium.app with its embedded LimniumStatus.dylib; this build has none. Pause/Resume scheduled snapshots with `limnium schedule --pause` / `--resume`.".to_string(),
                    )
                } else if cfg!(target_os = "linux") {
                    (
                        "tray unavailable",
                        "The tray needs a D-Bus session bus and a StatusNotifierItem host (KDE Plasma, XFCE panel, GNOME AppIndicator extension, waybar); this session has none. Pause/Resume scheduled snapshots with `limnium schedule --pause` / `--resume`.".to_string(),
                    )
                } else if cfg!(target_os = "windows") {
                    (
                        "tray unavailable",
                        "The tray needs the Windows notification area (Explorer shell); this session has none. Pause/Resume scheduled snapshots with `limnium schedule --pause` / `--resume`.".to_string(),
                    )
                } else {
                    (
                        "menu-bar extra unavailable",
                        "The menu-bar extra / tray is not available on this platform; pause/resume scheduled snapshots with `limnium schedule --pause` / `--resume`.".to_string(),
                    )
                };
                row = row
                    .child(Self::chip(chip, theme::fg_muted()))
                    .child(Self::hint(hint));
            }
        }
        row
    }

    #[allow(clippy::too_many_lines)]
    fn settings_ai_card(&mut self, cx: &mut Context<Self>) -> Div {
        let offline = self.client.offline();
        let status = AiConfigStatus::from_view(self.ai_config_view.as_ref(), offline);
        let tone = match status {
            AiConfigStatus::Configured => theme::ok(),
            AiConfigStatus::NotConfigured => theme::fg_muted(),
            AiConfigStatus::Invalid | AiConfigStatus::Offline | AiConfigStatus::Unavailable => {
                theme::warn()
            }
        };
        let mut card = Self::panel("AI assistant");
        card = card.child(Self::hint(
            "Opt-in, advisory, air-gapped by default: nothing leaves this machine until an endpoint is configured and a request is sent. Credentials are stored as references only (env:VAR or file:PATH) — raw secrets are refused and never displayed. There is no raw secret field.".to_string(),
        ));
        card = card.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(Self::chip(status.label(), tone)),
        );
        if let Some(view) = self.ai_config_view.clone() {
            for line in ai_ui::config_detail_lines(&view) {
                card = card.child(Self::hint(line));
            }
            if let Some(error) = ai_ui::config_validation_line(&view) {
                card = card.child(
                    div()
                        .text_size(px(12.))
                        .text_color(theme::warn())
                        .child(format!("not valid yet: {error}")),
                );
            }
        }
        card = card.child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_end()
                        .gap_2()
                        .child(self.ai_config_input_field(
                            cx,
                            "ai-config-endpoint",
                            AiConfigField::Endpoint,
                            320.0,
                        ))
                        .child(self.ai_config_input_field(
                            cx,
                            "ai-config-model",
                            AiConfigField::Model,
                            150.0,
                        ))
                        .child(self.ai_config_input_field(
                            cx,
                            "ai-config-key-ref",
                            AiConfigField::KeyRef,
                            270.0,
                        ))
                        .child(self.ai_config_input_field(
                            cx,
                            "ai-config-max-tokens",
                            AiConfigField::MaxOutputTokens,
                            110.0,
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(Self::toggle_pill(
                            cx,
                            "ai-config-json-mode",
                            "JSON mode (structured calls)",
                            self.ai_config_form.json_mode,
                            |this, _, _, cx| {
                                this.ai_config_form.json_mode = !this.ai_config_form.json_mode;
                                cx.notify();
                            },
                        ))
                        .child(Self::button(
                            cx,
                            "ai-config-save",
                            "Save AI settings",
                            theme::accent(),
                            theme::bg(),
                            |this, _, _, cx| {
                                this.submit_ai_config();
                                cx.notify();
                            },
                        ))
                        .child(Self::button(
                            cx,
                            "ai-config-test-dry",
                            "Test · dry run",
                            theme::muted(),
                            theme::fg(),
                            |this, _, _, cx| {
                                this.run_ai_test(true);
                                cx.notify();
                            },
                        ))
                        .child(Self::button(
                            cx,
                            "ai-config-test-live",
                            "Test connection",
                            theme::muted(),
                            theme::fg(),
                            |this, _, _, cx| {
                                this.run_ai_test(false);
                                cx.notify();
                            },
                        )),
                ),
        );
        if let Some(error) = self.ai_config_error.clone() {
            card = card.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("AI config failed: {error}")),
            );
        }
        if let Some(error) = self.ai_test_error.clone() {
            card = card.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme::danger())
                    .child(format!("AI connection test failed: {error}")),
            );
        }
        if let Some(report) = self.ai_test_report.clone() {
            card = card.child(Self::render_text_lines(
                "AI CONNECTION TEST",
                &ai_ui::test_report_lines(&report),
            ));
        }
        card = card.child(Self::hint(
            "Dry run sends nothing and resolves no credential. Test connection sends one tiny JSON request and may cost tokens; usage and estimated cost are reported when the endpoint and price table provide them. CLI twin: limnium ai config / limnium ai test (also over --daemon).".to_string(),
        ));
        card.child(self.ai_ask_section(cx))
    }

    #[allow(clippy::too_many_lines)]
    fn ai_ask_section(&mut self, cx: &mut Context<Self>) -> Div {
        let offline = self.client.offline();
        let mut section = div()
            .flex()
            .flex_col()
            .gap_2()
            .pt_2()
            .mt_2()
            .border_t_1()
            .border_color(theme::border());
        section = section.child(Self::section_label("ASK AI — READ-ONLY Q&A"));
        section = section.child(Self::hint(
            "Ask a question about your vault or a folder. Only deterministic metadata summaries (vault status, latest snapshot rows, bounded space-scan summary) are sent — never file contents. Prior Q/A turns are kept in a bounded in-memory conversation (same limits as the CLI history: at most 8 turns / 16 KiB, long answers truncated) and sent with each ask; Clear conversation forgets them. Allow read-only tools lets the model call four bounded metadata-only tools over that same context (no file contents, no vault access, no mutation; needs max_requests_per_call >= 2 in the daemon's ai.json). The answer is advisory and read-only: nothing is deleted, moved, or changed. Answers are bounded on screen; remember the model can be wrong. Live asks stream over daemon IPC: Streaming… shows the partial answer as deltas arrive (bounded to 4000 characters on screen), and a new ask supersedes an in-flight one."
                .to_string(),
        ));
        if offline {
            section = section.child(Self::hint(
                "Sample data — connect limniumd to ask the AI assistant.".to_string(),
            ));
        }
        section = section.child(
            div()
                .flex()
                .flex_wrap()
                .items_end()
                .gap_2()
                .child(self.ai_ask_input_field(cx, "ai-ask-question", AiAskField::Question, 420.0))
                .child(self.ai_ask_input_field(cx, "ai-ask-path", AiAskField::Path, 240.0)),
        );
        section = section.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(Self::toggle_pill(
                    cx,
                    "ai-ask-context",
                    "Include vault context (metadata only)",
                    self.ai_ask_form.include_vault,
                    |this, _, _, cx| {
                        this.ai_ask_form.include_vault = !this.ai_ask_form.include_vault;
                        cx.notify();
                    },
                ))
                .child(Self::toggle_pill(
                    cx,
                    "ai-ask-tools",
                    "Allow read-only tools",
                    self.ai_ask_form.tools,
                    |this, _, _, cx| {
                        this.ai_ask_form.tools = !this.ai_ask_form.tools;
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "ai-ask-clear",
                    "Clear conversation",
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.ai_ask_conversation.clear();
                        this.ai_ask_stream.reset();
                        this.ai_ask_report = None;
                        this.ai_ask_error = None;
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "ai-ask-dry",
                    "Ask AI · dry run",
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.submit_ai_ask(true, cx);
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "ai-ask-live",
                    "Ask AI",
                    theme::accent(),
                    theme::bg(),
                    |this, _, _, cx| {
                        this.submit_ai_ask(false, cx);
                        cx.notify();
                    },
                )),
        );
        if let Some(error) = self.ai_ask_error.clone() {
            section = section.child(notice(
                theme::danger(),
                Glyph::Alert,
                format!("AI ask failed: {error}"),
            ));
        }
        if self.ai_ask_stream.is_active() {
            section = section.child(notice(
                theme::accent(),
                Glyph::Clock,
                "Streaming answer — partial deltas arrive as the daemon generates them…",
            ));
            section = section.child(Self::render_text_lines(
                "AI ASK — STREAMING",
                &ai_ui::stream_lines(&self.ai_ask_stream),
            ));
        }
        if !self.ai_ask_conversation.is_empty() {
            section = section.child(Self::render_text_lines(
                "AI CONVERSATION — PRIOR TURNS",
                &ai_ui::conversation_lines(&self.ai_ask_conversation),
            ));
        }
        if let Some(report) = self.ai_ask_report.clone() {
            section = section.child(Self::render_text_lines(
                "AI ASK",
                &ai_ui::ask_report_lines(&report),
            ));
        }
        section.child(Self::hint(
            "Dry run sends nothing (redacted preview only). Enter in the question field runs a live ask. CLI twin: limnium ai ask <question> [--context] [--path DIR] [--stream] [--tools] [--history-file FILE] [--dry-run] --json and limnium ai chat (also over --daemon; live asks stream their partial answer as it arrives).".to_string(),
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn settings_alerts_card(&mut self, cx: &mut Context<Self>) -> Div {
        let locale = self.locale;
        let offline = self.client.offline();
        let view = self.client.notifications();
        let mut card = Self::panel(self.text(i18n_keys::SETTINGS_ALERTS));
        card = card.child(Self::hint(
            "Webhook alerts fire on snapshot success/failure, at-risk RPO, low disk space, and audit anomalies. Webhooks are opt-in — with none configured nothing leaves this machine."
                .to_string(),
        ));
        card = card.child(Self::hint(
            "Native notifications post one OS notification per new daemon alert (snapshot success/failure, at-risk RPO, low disk space, audit anomalies, and duplicates found when the duplicates monitor is configured). They stay on this machine; macOS asks for permission the first time, Linux needs a desktop notification daemon, and Windows posts a native toast with a notification-area balloon fallback."
                .to_string(),
        ));
        card = card.child(self.native_notifications_row(cx));
        card = card.child(self.menu_bar_status_row(cx));
        if offline {
            card = card.child(Self::hint(
                "Sample data — limniumd is offline; webhook settings and alert history need a running daemon."
                    .to_string(),
            ));
        }
        if view.webhooks.is_empty() {
            card = card.child(
                div()
                    .text_size(px(13.))
                    .text_color(theme::fg_muted())
                    .child(i18n::tr(locale, i18n_keys::SETTINGS_NO_WEBHOOKS)),
            );
        }
        for (index, webhook) in view.webhooks.iter().enumerate() {
            let url = webhook.url.clone();
            let events = if webhook.all_events {
                "all events".to_string()
            } else {
                webhook.events.join(", ")
            };
            let meta = if webhook.enabled {
                format!("events: {events}")
            } else {
                format!("events: {events} · disabled")
            };
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .rounded_lg()
                    .px_4()
                    .py_3()
                    .bg(dim(theme::bg(), 0.4))
                    .border_1()
                    .border_color(theme::border())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(glyph(Glyph::Shield, theme::accent(), 15.))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme::fg())
                                            .child(webhook.label.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(theme::fg_faint())
                                            .child(meta),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("remove-webhook-{index}")))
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
                            .text_color(theme::fg_muted())
                            .border_1()
                            .border_color(theme::border_hi())
                            .hover(|s| {
                                s.bg(dim(theme::danger(), 0.14))
                                    .text_color(theme::danger())
                                    .border_color(dim(theme::danger(), 0.45))
                            })
                            .focus(|s| {
                                s.bg(dim(theme::accent(), 0.14))
                                    .text_color(theme::fg())
                                    .border_color(theme::accent())
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let outcome = this.client.remove_webhook(&url);
                                this.toast = Some(
                                    outcome_message(
                                        outcome,
                                        i18n::tr(locale, i18n_keys::MESSAGE_CONNECT_ALERTS),
                                    )
                                    .into(),
                                );
                                cx.notify();
                            }))
                            .child(i18n::tr(locale, i18n_keys::ACTION_REMOVE)),
                    ),
            );
        }
        let focus = self.webhook_focus.clone();
        let focus_click = focus.clone();
        let field_text = if self.webhook_input.is_empty() {
            self.text(i18n_keys::SETTINGS_WEBHOOK_PLACEHOLDER)
                .to_string()
        } else {
            self.webhook_input.clone()
        };
        let field = div()
            .id("webhook-input")
            .track_focus(&focus)
            .cursor(CursorStyle::IBeam)
            .flex_grow()
            .min_h(px(MIN_HIT))
            .rounded_lg()
            .px_3()
            .py(px(8.))
            .text_size(px(12.5))
            .bg(theme::bg())
            .border_1()
            .border_color(theme::border_hi())
            .text_color(if self.webhook_input.is_empty() {
                theme::fg_faint()
            } else {
                theme::fg()
            })
            .focus(|s| s.border_color(theme::accent()))
            .on_click(cx.listener(move |_this, _, window, cx| {
                window.focus(&focus_click);
                cx.notify();
            }))
            .on_key_down(cx.listener(Self::on_webhook_key))
            .child(field_text);
        card = card.child(
            div()
                .flex()
                .gap_2()
                .mt_2()
                .child(field)
                .child(Self::button(
                    cx,
                    "webhook-add",
                    self.text(i18n_keys::ACTION_ADD_WEBHOOK),
                    theme::accent(),
                    theme::bg(),
                    |this, _, _, cx| {
                        this.submit_webhook();
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "webhook-test",
                    self.text(i18n_keys::ACTION_SEND_TEST_ALERT),
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        let outcome = this.client.test_notification();
                        this.toast = Some(
                            outcome_message(
                                outcome,
                                "Sample data — connect limniumd to send a test alert",
                            )
                            .into(),
                        );
                        cx.notify();
                    },
                )),
        );
        card = card.child(Self::hint(
            "A new webhook receives every alert event; narrow it with `limnium notify --webhook <url> --events …`. `http://` and `https://` are both accepted; HTTPS verifies the server certificate against the OS trust store."
                .to_string(),
        ));
        let alerts = view.alerts;
        if alerts.is_empty() {
            card = card.child(Self::hint("No alerts recorded yet.".to_string()));
        } else {
            card = card.child(Self::section_label("RECENT ALERTS"));
            for alert in alerts.iter().rev().take(6) {
                let tone = match alert.kind {
                    limnium_core::notify::AlertKind::SnapshotSuccess => theme::ok(),
                    limnium_core::notify::AlertKind::SnapshotFailure
                    | limnium_core::notify::AlertKind::HookFailure
                    | limnium_core::notify::AlertKind::ExportFailure
                    | limnium_core::notify::AlertKind::RemoteReadFailure
                    | limnium_core::notify::AlertKind::RansomwareSuspected
                    | limnium_core::notify::AlertKind::Anomaly
                    | limnium_core::notify::AlertKind::SlaBreach
                    | limnium_core::notify::AlertKind::DataExfiltration
                    | limnium_core::notify::AlertKind::AgentBlocked
                    | limnium_core::notify::AlertKind::AgentAnomaly => theme::danger(),
                    limnium_core::notify::AlertKind::AtRisk
                    | limnium_core::notify::AlertKind::LowSpace
                    | limnium_core::notify::AlertKind::DuplicatesFound
                    | limnium_core::notify::AlertKind::HoldChange
                    | limnium_core::notify::AlertKind::WaitingForMedia
                    | limnium_core::notify::AlertKind::SensitiveData => theme::warn(),
                    limnium_core::notify::AlertKind::AuditAnomaly
                    | limnium_core::notify::AlertKind::VerifyFailure
                    | limnium_core::notify::AlertKind::PorFailure
                    | limnium_core::notify::AlertKind::AnchorRollback => theme::similar(),
                    limnium_core::notify::AlertKind::Test => theme::accent(),
                };
                card = card.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .rounded_lg()
                        .px_4()
                        .py_2()
                        .bg(dim(theme::bg(), 0.35))
                        .border_1()
                        .border_color(theme::border())
                        .child(Self::chip(alert.kind.title(), tone))
                        .child(
                            div()
                                .flex_grow()
                                .text_size(px(12.))
                                .text_color(theme::fg_soft())
                                .child(alert.message.clone()),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(theme::fg_faint())
                                .child(limnium_cli::fmtutil::fmt_time(alert.ts_ms)),
                        ),
                );
            }
        }
        card.child(Self::hint(
            "CLI: limnium notify --list · --webhook <url> · --test".to_string(),
        ))
    }

    fn settings_keys_card(&self) -> Div {
        let status = limnium_cli::setup::encryption_status(&self.vault_dir).ok();
        let enabled = status.as_ref().is_some_and(|listing| listing.enabled);
        let recipients = status
            .as_ref()
            .map_or(0, |listing| listing.recipients.len());
        let config = limnium_cli::config::DaemonConfig::load(&self.vault_dir).unwrap_or_default();
        let mut card = Self::panel(self.text(i18n_keys::SETTINGS_KEYS));
        card = card.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(Self::chip(
                    if enabled {
                        "encryption enabled"
                    } else {
                        "encryption not configured"
                    },
                    if enabled { theme::ok() } else { theme::warn() },
                ))
                .child(Self::hint(format!("{recipients} recipient(s)"))),
        );
        if let Some(listing) = status.filter(|listing| listing.enabled) {
            for recipient in listing.recipients.iter().take(4) {
                card = card.child(Self::kv_row("Recipient", recipient.recipient_id.clone()));
            }
        }
        card = card.child(Self::kv_row(
            "Signing key",
            config
                .signing_key
                .as_ref()
                .map_or_else(|| "none".to_string(), |path| path.display().to_string()),
        ));
        card.child(Self::hint(
            "Create or import a recipient identity in Setup Wizard (Help & diagnostics → Setup Wizard…); CLI: limnium key …"
                .to_string(),
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn settings_diagnostics_card(&mut self, cx: &mut Context<Self>) -> Div {
        let mut card = Self::panel(self.text(i18n_keys::SETTINGS_DIAGNOSTICS));
        card = card.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(Self::button(
                    cx,
                    "diag-export",
                    self.text(i18n_keys::ACTION_EXPORT_DIAGNOSTICS),
                    theme::accent(),
                    theme::bg(),
                    |this, _, _, cx| {
                        Self::export_diagnostics(this.vault_dir.clone(), cx);
                    },
                ))
                .child(Self::button(
                    cx,
                    "diag-refresh",
                    self.text(i18n_keys::ACTION_REFRESH_LOGS),
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.refresh_diagnostics();
                        this.toast = Some("Diagnostics refreshed".into());
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "diag-copy",
                    self.text(i18n_keys::ACTION_COPY_REDACTED_LOGS),
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        if let Some(bundle) = &this.diag_panel {
                            let text = crate::diagnostics_ui::logs_copy_text(bundle);
                            cx.write_to_clipboard(ClipboardItem::new_string(text));
                            this.toast =
                                Some("Copied redacted diagnostics excerpt to clipboard".into());
                        } else {
                            this.toast = Some("No diagnostics loaded yet".into());
                        }
                        cx.notify();
                    },
                ))
                .child(Self::button(
                    cx,
                    "diag-wizard",
                    self.text(i18n_keys::ACTION_SETUP_WIZARD),
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        reopen_onboarding(&mut this.prefs);
                        let _ = this.prefs.save();
                        this.onboarding = Some(OnboardingUi::new(&this.vault_dir));
                        cx.notify();
                    },
                )),
        );
        card = card.child(Self::hint(crate::quicklook::runtime_status().summary()));
        card = card.child(Self::hint(crate::privilege::runtime_status().summary()));
        if let Some(bundle) = self.diag_panel.clone() {
            for line in crate::diagnostics_ui::summary_lines(&bundle) {
                card = card.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(theme::fg_muted())
                        .child(line),
                );
            }
            card = card.child(Self::section_label("RECENT LOGS (REDACTED)"));
            let mut log_box = div()
                .id("diag-log-scroll")
                .flex()
                .flex_col()
                .gap_1()
                .rounded_lg()
                .p_3()
                .bg(theme::bg())
                .border_1()
                .border_color(theme::border())
                .h(px(180.))
                .overflow_y_scroll();
            if bundle.recent_logs.is_empty() {
                log_box = log_box.child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::fg_faint())
                        .child("(no daemon log lines captured)"),
                );
            } else {
                for line in &bundle.recent_logs {
                    log_box = log_box.child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme::fg_soft())
                            .child(line.clone()),
                    );
                }
            }
            card = card.child(log_box);
            card = card.child(Self::section_label("RECENT ERRORS (REDACTED)"));
            let mut error_box = div()
                .id("diag-error-scroll")
                .flex()
                .flex_col()
                .gap_1()
                .rounded_lg()
                .p_3()
                .bg(theme::bg())
                .border_1()
                .border_color(theme::border())
                .h(px(120.))
                .overflow_y_scroll();
            if bundle.recent_errors.is_empty() {
                error_box = error_box.child(
                    div()
                        .text_size(px(11.))
                        .text_color(theme::fg_faint())
                        .child("(no recent errors)"),
                );
            } else {
                for line in &bundle.recent_errors {
                    error_box = error_box.child(
                        div()
                            .text_size(px(10.5))
                            .text_color(theme::danger())
                            .child(line.clone()),
                    );
                }
            }
            card = card.child(error_box);
            for warning in &bundle.warnings {
                card = card.child(
                    div()
                        .text_size(px(10.5))
                        .text_color(theme::warn())
                        .child(format!("warning: {warning}")),
                );
            }
        } else {
            card = card.child(Self::hint(
                self.text(i18n_keys::SETTINGS_NO_DIAGNOSTICS).to_string(),
            ));
        }
        let consent = self.prefs.crash_reports_consent;
        card = card.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .mt_2()
                .child(Self::chip(
                    if consent {
                        "crash reporting consent: on"
                    } else {
                        "crash reporting consent: off"
                    },
                    if consent { theme::ok() } else { theme::fg_muted() },
                ))
                .child(Self::button(
                    cx,
                    "diag-crash-toggle",
                    if consent {
                        "Withdraw Consent"
                    } else {
                        "Give Consent"
                    },
                    theme::muted(),
                    theme::fg(),
                    |this, _, _, cx| {
                        this.prefs.crash_reports_consent = !this.prefs.crash_reports_consent;
                        match this.prefs.save() {
                            Ok(()) => {
                                this.toast = Some(if this.prefs.crash_reports_consent {
                                    "Crash reporting consent recorded — no crash data is uploaded in this build"
                                        .into()
                                } else {
                                    "Crash reporting consent withdrawn".into()
                                });
                            }
                            Err(error) => {
                                this.toast =
                                    Some(format!("Could not save app settings: {error}").into());
                            }
                        }
                        cx.notify();
                    },
                )),
        );
        card = card.child(Self::hint(
            "Crash reporting is off by default and nothing is uploaded automatically. Consent is only recorded for a future opt-in uploader; to share evidence with support today, use Export Diagnostics."
                .to_string(),
        ));
        card.child(Self::hint(
            "CLI: limnium diagnostics [--out <file|dir>]".to_string(),
        ))
    }

    /// Native folder picker for Settings → Add source. GPUI relays the
    /// modal result asynchronously over a oneshot channel; the spawned
    /// future updates the view on the entity and notifies. Cancelling the
    /// modal is a silent no-op; platform errors surface as a toast.
    fn pick_source_folder(cx: &mut Context<Self>, locale: Locale) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(i18n::tr(locale, i18n_keys::ACTION_CHOOSE_FOLDER_PROMPT).into()),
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

    fn on_exclusion_field_key(
        &mut self,
        field: ExclusionField,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let modifiers = &event.keystroke.modifiers;
        let modified =
            modifiers.control || modifiers.alt || modifiers.platform || modifiers.function;
        let current = self.exclusions_form.field(field).to_string();
        match edit_path_input(
            &current,
            &event.keystroke.key,
            event.keystroke.key_char.as_deref(),
            modified,
        ) {
            PathInputEdit::Text(next) => {
                *self.exclusions_form.field_mut(field) = next;
                cx.notify();
            }
            PathInputEdit::Submit => {
                self.submit_exclusions();
                cx.notify();
            }
            PathInputEdit::Ignore => {}
        }
    }

    /// Settings → Exclusions: validate the form and send the rules to
    /// the daemon for the selected scope (global or one source).
    fn submit_exclusions(&mut self) {
        let offline = "Sample data — connect limniumd to change exclusions";
        match self.exclusions_form.rules() {
            Ok(rules) => {
                let target = self.exclusions_form.target.clone();
                let outcome = self.client.set_exclusions(target.as_deref(), &rules);
                let ok = outcome.as_ref().is_some_and(|outcome| outcome.ok);
                if ok {
                    self.exclusions_error = None;
                    let settings = self.client.settings();
                    self.exclusions_form =
                        ExclusionsForm::from_schedule(target, &settings.schedule);
                } else {
                    self.exclusions_error = Some(outcome_message(outcome.clone(), offline));
                }
                self.toast = Some(outcome_message(outcome, offline).into());
            }
            Err(message) => {
                self.exclusions_error = Some(message.clone());
                self.toast = Some(format!("Invalid exclusions: {message}").into());
            }
        }
    }

    /// Settings → Exclusions: clear the rules for the selected scope.
    fn clear_exclusions(&mut self) {
        let offline = "Sample data — connect limniumd to change exclusions";
        let target = self.exclusions_form.target.clone();
        let outcome = self.client.set_exclusions(
            target.as_deref(),
            &limnium_core::exclusions::ExclusionRules::default(),
        );
        let ok = outcome.as_ref().is_some_and(|outcome| outcome.ok);
        if ok {
            self.exclusions_error = None;
            let settings = self.client.settings();
            self.exclusions_form = ExclusionsForm::from_schedule(target, &settings.schedule);
        }
        self.toast = Some(outcome_message(outcome, offline).into());
    }

    // ----- root --------------------------------------------------------

    fn render_screen(&mut self, cx: &mut Context<Self>) -> Div {
        let title = self.screen.label_localized(self.locale);
        let subtitle = self.screen.subtitle_localized(self.locale);
        let status = self.client.status();
        let (state_label, dot_color, _) = Self::status_sentence(&status, self.locale);
        if self.screen != Screen::Policy {
            // Re-entering the Policy screen reloads the legal-holds view.
            self.holds_loaded = false;
        }
        let body = match self.screen {
            Screen::Overview => self.render_overview(cx),
            Screen::Timeline => self.render_timeline(cx),
            Screen::Explorer => self.render_explorer(cx),
            Screen::Restore => self.render_restore(cx),
            Screen::Review => self.render_review(cx),
            Screen::Costs => self.render_costs(),
            Screen::Policy => self.render_policy(cx),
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
                                    .text_size(px(theme::TEXT_TITLE))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(theme::fg())
                                    .child(title.to_string()),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::TEXT_BODY))
                                    .text_color(theme::fg_muted())
                                    .truncate()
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
                                    .border_color(theme::border())
                                    .child(dot(dot_color, 7.))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme::fg_soft())
                                            .child(state_label.to_string()),
                                    ),
                            )
                            .child(Self::chip_dot(
                                if self.client.offline() {
                                    self.text(i18n_keys::APP_SAMPLE_DATA)
                                } else {
                                    self.text(i18n_keys::APP_LIVE)
                                },
                                if self.client.offline() {
                                    theme::warn()
                                } else {
                                    theme::ok()
                                },
                            )),
                    ),
            )
            .child(body)
    }
}

impl Render for LimniumApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let window_handle = window.window_handle();
        self.window_handle = Some(window_handle);
        // Observe OS appearance changes on the current window so System
        // mode follows macOS/Windows/Linux live (#156). Re-subscribe when
        // the window is reopened under a new handle.
        if self.appearance_window != Some(window_handle) {
            self.appearance_window = Some(window_handle);
            self.appearance_subscription =
                Some(cx.observe_window_appearance(window, |this, window, cx| {
                    this.os_appearance = window.appearance();
                    theme::apply(this.prefs.appearance, this.os_appearance);
                    cx.notify();
                }));
        }
        self.os_appearance = window.appearance();
        theme::apply(self.prefs.appearance, self.os_appearance);
        // The shell root is the keyboard-focus fallback: make sure some
        // live element owns focus so app shortcuts always dispatch.
        if window.focused(cx).is_none() {
            window.focus(&self.root_focus);
        }
        if self.onboarding.is_some() {
            return self.render_onboarding(cx);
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
            .text_color(theme::fg())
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
            .child(self.render_palette(cx))
            .into_any_element()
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

fn provider_field_key(field: ProviderField) -> &'static str {
    match field {
        ProviderField::Id => "id",
        ProviderField::Path => "path",
        ProviderField::BaseUrl => "base-url",
        ProviderField::Endpoint => "endpoint",
        ProviderField::Bucket => "bucket",
        ProviderField::Prefix => "prefix",
        ProviderField::Region => "region",
        ProviderField::AccessKeyEnv => "access-key-env",
        ProviderField::SecretKeyEnv => "secret-key-env",
        ProviderField::SessionTokenEnv => "session-token-env",
        ProviderField::UsernameEnv => "username-env",
        ProviderField::PasswordEnv => "password-env",
        ProviderField::CredentialsFile => "credentials-file",
        ProviderField::CredentialsProfile => "credentials-profile",
        ProviderField::TokenRef => "token-ref",
        ProviderField::ClientId => "client-id",
        ProviderField::ClientSecretRef => "client-secret-ref",
        ProviderField::SftpHost => "sftp-host",
        ProviderField::SftpPort => "sftp-port",
        ProviderField::SftpUsername => "sftp-username",
        ProviderField::SftpPasswordRef => "sftp-password-ref",
        ProviderField::SftpKeyRef => "sftp-key-ref",
        ProviderField::SftpKeyPassphraseRef => "sftp-key-passphrase-ref",
        ProviderField::SftpHostKeyFingerprint => "sftp-host-key-fingerprint",
        ProviderField::SftpKnownHostsRef => "sftp-known-hosts-ref",
        ProviderField::SftpConfigRef => "sftp-config-ref",
        ProviderField::SftpHostAlias => "sftp-host-alias",
        ProviderField::SftpProxyJump => "sftp-proxy-jump",
        ProviderField::SmbHost => "smb-host",
        ProviderField::SmbPort => "smb-port",
        ProviderField::SmbShare => "smb-share",
        ProviderField::SmbUsername => "smb-username",
        ProviderField::SmbPasswordRef => "smb-password-ref",
        ProviderField::SmbDomain => "smb-domain",
        ProviderField::TlsCaFile => "tls-ca-file",
        ProviderField::TlsClientCert => "tls-client-cert",
        ProviderField::TlsClientKey => "tls-client-key",
        ProviderField::CredentialsRef => "credentials-ref",
        ProviderField::SubjectTokenRef => "subject-token-ref",
        ProviderField::NativeStorageClass => "native-storage-class",
        ProviderField::AzureAccount => "azure-account",
        ProviderField::AzureAuthMode => "azure-auth-mode",
        ProviderField::AzureTenantId => "azure-tenant-id",
        ProviderField::AzureClientId => "azure-client-id",
        ProviderField::AzureClientSecretRef => "azure-client-secret-ref",
        ProviderField::AzureSasRef => "azure-sas-ref",
        ProviderField::LatencyMs => "latency-ms",
    }
}

fn outcome_message(outcome: Option<Outcome>, offline: &str) -> String {
    outcome.map_or_else(|| offline.to_string(), |outcome| outcome.message)
}

fn source_color(source: &str) -> Rgba {
    match source {
        "macA" | "this-mac" => theme::accent(),
        "macB-recovered" => theme::danger(),
        "icloud-now" => theme::ok(),
        "tm-macA" => theme::palette(2),
        _ => theme::fg_muted(),
    }
}

fn tier_color(tier: &str) -> Rgba {
    match tier {
        "hot" => theme::ok(),
        "warm" => theme::accent(),
        "cold" | "archive" => theme::warn(),
        _ => theme::fg_muted(),
    }
}

/// Severity tone for an alert kind (shared by the Overview alert center
/// and the drill panel).
fn alert_tone(kind: limnium_core::AlertKind) -> Rgba {
    use limnium_core::AlertKind;
    match kind {
        AlertKind::SnapshotSuccess => theme::ok(),
        AlertKind::SnapshotFailure
        | AlertKind::HookFailure
        | AlertKind::ExportFailure
        | AlertKind::RemoteReadFailure
        | AlertKind::RansomwareSuspected
        | AlertKind::Anomaly
        | AlertKind::SlaBreach
        | AlertKind::DataExfiltration
        | AlertKind::AgentBlocked
        | AlertKind::AgentAnomaly => theme::danger(),
        AlertKind::AtRisk
        | AlertKind::LowSpace
        | AlertKind::DuplicatesFound
        | AlertKind::HoldChange
        | AlertKind::WaitingForMedia
        | AlertKind::SensitiveData => theme::warn(),
        AlertKind::AuditAnomaly
        | AlertKind::VerifyFailure
        | AlertKind::PorFailure
        | AlertKind::AnchorRollback => theme::similar(),
        AlertKind::Test => theme::accent(),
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
                            window.paint_path(path, dim(theme::accent(), alpha));
                        }
                    }
                },
            )
            .size(px(220.)),
        )
}

/// Tiny axis label under a chart.
fn axis_label(text: &str) -> Div {
    div()
        .text_size(px(10.5))
        .text_color(theme::fg_faint())
        .child(text.to_string())
}

/// Index of the variant a cluster's suggested policy would keep, shown
/// as the "suggested keep" row in the review queue (Gemini's selected
/// row — a reading aid only; nothing is removed without a decision).
fn suggested_keep(cluster: &ReviewCluster) -> Option<usize> {
    if cluster.variants.is_empty() {
        return None;
    }
    match cluster.suggested {
        Policy::NewestWins => cluster
            .variants
            .iter()
            .enumerate()
            .max_by(|(ia, a), (ib, b)| a.modified.cmp(&b.modified).then_with(|| ib.cmp(ia)))
            .map(|(index, _)| index),
        Policy::LargestWins => cluster
            .variants
            .iter()
            .enumerate()
            .max_by(|(ia, a), (ib, b)| a.size.cmp(&b.size).then_with(|| ib.cmp(ia)))
            .map(|(index, _)| index),
        Policy::KeepAll | Policy::DecideLater => None,
    }
}

/// Colour swatch + label for a chart legend.
fn legend_item(color: Rgba, label: &str) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .child(dot(color, 8.))
        .child(
            div()
                .text_size(px(11.))
                .text_color(theme::fg_muted())
                .child(label.to_string()),
        )
}

/// Empty-state overlay for charts: icon badge, title, one-line hint.
fn empty_state(icon: Glyph, title: &str, sub: &str) -> Div {
    div()
        .absolute()
        .inset_0()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_2()
        .child(icon_badge(icon, theme::accent(), 38.))
        .child(
            div()
                .text_size(px(13.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme::fg_soft())
                .child(title.to_string()),
        )
        .child(
            div()
                .text_size(px(11.5))
                .text_color(theme::fg_muted())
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
        Screen::Policy => Glyph::Shield,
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
        Screen::Policy => "nav-policy",
        Screen::Settings => "nav-settings",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggested_keep_follows_cluster_policy() {
        use crate::model::{Evidence, Policy, Provenance, ReviewCluster, Variant};
        let variant = |path: &str, size: u64, modified: &str| Variant {
            source: "macA".into(),
            path: path.into(),
            size,
            modified: modified.into(),
            provenance: Provenance::Known,
        };
        let mut cluster = ReviewCluster {
            id: 1,
            variants: vec![
                variant("a", 10, "2024-01-01"),
                variant("b", 20, "2024-03-01"),
                variant("c", 20, "2024-02-01"),
            ],
            shared_chunk_ratio: 0.9,
            suggested: Policy::NewestWins,
            evidence: vec![Evidence {
                kind: "chunks".into(),
                detail: "90% shared".into(),
            }],
        };
        assert_eq!(suggested_keep(&cluster), Some(1));
        cluster.suggested = Policy::LargestWins;
        assert_eq!(suggested_keep(&cluster), Some(1), "tie keeps lower index");
        cluster.suggested = Policy::KeepAll;
        assert_eq!(suggested_keep(&cluster), None);
        cluster.suggested = Policy::DecideLater;
        assert_eq!(suggested_keep(&cluster), None);
        cluster.variants.clear();
        cluster.suggested = Policy::NewestWins;
        assert_eq!(suggested_keep(&cluster), None);
    }

    #[test]
    fn policy_screen_mapping_is_complete_and_unique() {
        assert_eq!(Screen::Policy.label(), "Policy");
        assert_eq!(Screen::from_key("policy"), Some(Screen::Policy));
        assert!(!Screen::Policy.subtitle().is_empty(), "expected empty");
        assert!(matches!(nav_glyph(Screen::Policy), Glyph::Shield));
        assert_eq!(nav_id(Screen::Policy), "nav-policy");
        let ids: std::collections::BTreeSet<&str> =
            Screen::ALL.iter().map(|s| nav_id(*s)).collect();
        assert_eq!(ids.len(), Screen::ALL.len());
        let glyphs: Vec<&'static str> = Screen::ALL
            .iter()
            .map(|screen| match nav_glyph(*screen) {
                Glyph::Overview => "overview",
                Glyph::Timeline => "timeline",
                Glyph::Explorer => "explorer",
                Glyph::Restore => "restore",
                Glyph::Review => "review",
                Glyph::Costs => "costs",
                Glyph::Settings => "settings",
                Glyph::Shield => "shield",
                _ => "other",
            })
            .collect();
        assert_eq!(glyphs.len(), Screen::ALL.len());
        assert!(glyphs.contains(&"shield"));
    }

    #[test]
    fn finder_status_presentation_maps_each_state() {
        use crate::file_provider_domain::DomainStatus;
        let (tone, line) = LimniumApp::finder_status_presentation(&DomainStatus::Registered);
        assert_eq!(tone, FinderStatusTone::Ok);
        assert!(line.contains("Finder browsing enabled"));
        let (tone, line) = LimniumApp::finder_status_presentation(&DomainStatus::NotRegistered);
        assert_eq!(tone, FinderStatusTone::Muted);
        assert!(line.contains("not enabled"));
        let (tone, line) = LimniumApp::finder_status_presentation(&DomainStatus::Unavailable(
            "no shim".to_string(),
        ));
        assert_eq!(tone, FinderStatusTone::Warn);
        assert!(line.contains("no shim"));
        let (tone, line) =
            LimniumApp::finder_status_presentation(&DomainStatus::Failed("boom".to_string()));
        assert_eq!(tone, FinderStatusTone::Warn);
        assert!(line.contains("boom"));
    }
}

#[cfg(test)]
mod i18n_tests {
    use super::*;
    use crate::model::Connection;

    #[test]
    fn status_sentences_localize_and_interpolate() {
        let offline = VaultStatus::offline();
        let (label, _, sentence) = LimniumApp::status_sentence(&offline, Locale::De);
        assert_eq!(label, "Offline");
        assert_eq!(sentence, "Offline · limniumd nicht erreichbar");
        let (_, _, english) = LimniumApp::status_sentence(&offline, Locale::En);
        assert_eq!(english, "Offline · limniumd unreachable");

        let mut live = VaultStatus::offline();
        live.connection = Connection::Live;
        live.protected = true;
        live.rpo_secs = 300;
        live.last_snapshot_secs_ago = 60;
        live.next_snapshot_secs = 240;
        let (label, _, sentence) = LimniumApp::status_sentence(&live, Locale::En);
        assert_eq!(label, "Protected");
        assert_eq!(sentence, "Protected · last snapshot 1 m ago · next in 4 m");
        let (label_de, _, sentence_de) = LimniumApp::status_sentence(&live, Locale::De);
        assert_eq!(label_de, "Geschützt");
        assert!(sentence_de.contains('1') && sentence_de.contains('4'));
    }
}
