//! View-model types and the client seam.
//!
//! IPC-first law: the GUI never implements vault logic. Every screen
//! consumes a [`VaultClient`]: [`crate::client::DaemonClient`] serves
//! live daemon IPC, and [`MockClient`] serves deterministic fixtures
//! only when the daemon is unreachable — labelled as sample data.

use std::collections::BTreeMap;

use limnium_cli::config::DaemonConfig;
use limnium_cli::i18n::{self, keys as i18n_keys, Locale};
use limnium_core::duplicates::DuplicateReport;
use limnium_core::search::{PathHistoryReport, SearchQuery, SearchReport};
use limnium_core::space::{
    CleanupCandidate, HistoryReport, ReclaimReport, SpaceScanReport, TimeTravelReport,
};
use limnium_core::{DiffReport, DrillReport, RetentionPolicy, TierPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Overview,
    Timeline,
    Explorer,
    Restore,
    Review,
    Costs,
    Policy,
    Settings,
}

impl Screen {
    /// Catalog key for the sidebar/screen title.
    #[must_use]
    pub const fn label_key(self) -> &'static str {
        match self {
            Screen::Overview => i18n_keys::NAV_OVERVIEW,
            Screen::Timeline => i18n_keys::NAV_TIMELINE,
            Screen::Explorer => i18n_keys::NAV_EXPLORER,
            Screen::Restore => i18n_keys::NAV_RESTORE,
            Screen::Review => i18n_keys::NAV_REVIEW,
            Screen::Costs => i18n_keys::NAV_COSTS,
            Screen::Policy => i18n_keys::NAV_POLICY,
            Screen::Settings => i18n_keys::NAV_SETTINGS,
        }
    }

    /// Catalog key for the one-line screen subtitle.
    #[must_use]
    pub const fn subtitle_key(self) -> &'static str {
        match self {
            Screen::Overview => i18n_keys::SUBTITLE_OVERVIEW,
            Screen::Timeline => i18n_keys::SUBTITLE_TIMELINE,
            Screen::Explorer => i18n_keys::SUBTITLE_EXPLORER,
            Screen::Restore => i18n_keys::SUBTITLE_RESTORE,
            Screen::Review => i18n_keys::SUBTITLE_REVIEW,
            Screen::Costs => i18n_keys::SUBTITLE_COSTS,
            Screen::Policy => i18n_keys::SUBTITLE_POLICY,
            Screen::Settings => i18n_keys::SUBTITLE_SETTINGS,
        }
    }

    /// English screen title (catalog lookup keeps the tests and keys in
    /// one place).
    #[must_use]
    pub fn label(self) -> &'static str {
        i18n::tr(Locale::En, self.label_key())
    }

    /// Localized screen title.
    #[must_use]
    pub fn label_localized(self, locale: Locale) -> &'static str {
        i18n::tr(locale, self.label_key())
    }

    pub const ALL: [Screen; 8] = [
        Screen::Overview,
        Screen::Timeline,
        Screen::Explorer,
        Screen::Restore,
        Screen::Review,
        Screen::Costs,
        Screen::Policy,
        Screen::Settings,
    ];

    /// Parse a screen key (`overview`, `timeline`, `explore`, `restore`,
    /// `review`, `costs`, `policy`, `settings`) — used by the launch
    /// screen env hint.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        match key.trim().to_ascii_lowercase().as_str() {
            "overview" => Some(Screen::Overview),
            "timeline" => Some(Screen::Timeline),
            "explore" | "explorer" => Some(Screen::Explorer),
            "restore" => Some(Screen::Restore),
            "review" => Some(Screen::Review),
            "costs" => Some(Screen::Costs),
            "policy" => Some(Screen::Policy),
            "settings" => Some(Screen::Settings),
            _ => None,
        }
    }

    /// One-line description shown under the screen title.
    pub fn subtitle(self) -> &'static str {
        i18n::tr(Locale::En, self.subtitle_key())
    }

    /// Localized one-line description shown under the screen title.
    #[must_use]
    pub fn subtitle_localized(self, locale: Locale) -> &'static str {
        i18n::tr(locale, self.subtitle_key())
    }
}

use std::path::Path;

pub use limnium_core::{FileNode as TreeNode, FileVersion as VersionPoint, NodeKind};

pub type Bytes = u64;

pub fn dir(label: &str, size_mb: u64, carried: bool, children: Vec<TreeNode>) -> TreeNode {
    TreeNode {
        label: label.into(),
        size: size_mb * 1_000_000,
        kind: NodeKind::Dir,
        carried_ratio: if carried { 1.0 } else { 0.0 },
        children,
    }
}

pub fn file(label: &str, size: Bytes, carried: bool) -> TreeNode {
    TreeNode {
        label: label.into(),
        size,
        kind: NodeKind::File,
        carried_ratio: if carried { 1.0 } else { 0.0 },
        children: Vec::new(),
    }
}

pub use limnium_core::SnapshotEntry as SnapshotInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Good,
    Warn,
    Bad,
}

/// Whether a status reading came from a live daemon or an offline
/// placeholder/sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connection {
    Live,
    Offline,
}

#[derive(Debug, Clone)]
pub struct VaultStatus {
    pub name: String,
    /// Live daemon vs offline placeholder/sample.
    pub connection: Connection,
    pub protected: bool,
    pub rpo_secs: u64,
    pub last_snapshot_secs_ago: u64,
    pub next_snapshot_secs: u64,
    pub logical_bytes: Bytes,
    pub stored_bytes: Bytes,
    pub scrub_coverage: f64,
    pub audit_hours_ago: u64,
    pub redundancy_ok: bool,
    /// A snapshot is running right now (daemon `in_progress`, #25).
    pub backup_in_progress: bool,
    /// Live progress of the in-flight snapshot (`in_progress.progress`, #57).
    pub backup_progress: Option<limnium_core::SnapshotProgress>,
}

impl VaultStatus {
    /// True when served live by `limniumd`.
    pub fn online(&self) -> bool {
        self.connection == Connection::Live
    }

    /// Honest placeholder when no daemon answers: no fabricated
    /// snapshot or byte figures.
    pub fn offline() -> Self {
        Self {
            name: "Vault unavailable".into(),
            connection: Connection::Offline,
            protected: false,
            rpo_secs: 300,
            last_snapshot_secs_ago: 0,
            next_snapshot_secs: 0,
            logical_bytes: 0,
            stored_bytes: 0,
            scrub_coverage: 0.0,
            audit_hours_ago: 0,
            redundancy_ok: false,
            backup_in_progress: false,
            backup_progress: None,
        }
    }

    /// Status-chip sentence while a snapshot runs (#57): the live
    /// `Backing up · 4,213 / 18,002 files` form when progress is known.
    pub fn backup_sentence(&self) -> String {
        self.backup_sentence_localized(Locale::En)
    }

    /// Localized status-chip sentence while a snapshot runs (#57).
    #[must_use]
    pub fn backup_sentence_localized(&self, locale: Locale) -> String {
        match self.backup_progress {
            Some(progress) if progress.files_total > 0 => i18n::format(
                locale,
                i18n_keys::STATUS_BACKING_UP_FILES,
                &[
                    ("done", &crate::geometry::fmt_count(progress.files_done)),
                    ("total", &crate::geometry::fmt_count(progress.files_total)),
                ],
            ),
            _ => i18n::tr(locale, i18n_keys::STATUS_BACKING_UP_NOW).to_string(),
        }
    }
    pub fn health(&self) -> Health {
        if self.last_snapshot_secs_ago > self.rpo_secs * 24 {
            Health::Bad
        } else if self.last_snapshot_secs_ago > self.rpo_secs * 2 {
            Health::Warn
        } else {
            Health::Good
        }
    }
}

/// One revision of a file for the timeline's per-file mode.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    Known,
    Inferred,
    Untrusted,
}

impl Provenance {
    pub fn label(self) -> &'static str {
        match self {
            Provenance::Known => "known",
            Provenance::Inferred => "inferred",
            Provenance::Untrusted => "untrusted",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Variant {
    pub source: String,
    pub path: String,
    pub size: Bytes,
    pub modified: String,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    NewestWins,
    LargestWins,
    KeepAll,
    DecideLater,
}

impl Policy {
    pub fn label(self) -> &'static str {
        match self {
            Policy::NewestWins => "newest-wins",
            Policy::LargestWins => "largest-wins",
            Policy::KeepAll => "keep-all",
            Policy::DecideLater => "decide later",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Evidence {
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ReviewCluster {
    pub id: u64,
    pub variants: Vec<Variant>,
    pub shared_chunk_ratio: f64,
    pub suggested: Policy,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, Default)]
pub struct ReviewSummary {
    /// Exact duplicates — auto-resolved under the Trust law.
    pub exact_groups: u64,
    pub exact_bytes: Bytes,
    /// Similars — need human review.
    pub similar_clusters: u64,
    pub similar_bytes: Bytes,
    pub unique_bytes: Bytes,
    pub recovered_files_with_path: u64,
}

#[derive(Debug, Clone)]
pub struct SpendRow {
    pub provider: String,
    pub tier: String,
    pub bytes: Bytes,
    pub month_cost_usd: f64,
}

#[derive(Debug, Clone, Default)]
pub struct Costs {
    pub month_to_date_usd: f64,
    pub projected_month_usd: f64,
    pub rows: Vec<SpendRow>,
    pub audit_coverage: f64,
    pub last_audit_hours_ago: u64,
    /// Whether an audit has actually been recorded (`false` = show
    /// "no audit yet" instead of a fabricated coverage figure).
    pub has_audit: bool,
    /// Configured cold-tier restore price ($/TB, retrieval + egress)
    /// for the restore cost preview.
    pub cold_restore_per_tb_usd: f64,
    /// Cold-tier restore-time description from the price table.
    pub cold_restore_time: String,
}

#[derive(Debug, Clone)]
pub struct RestoreRow {
    pub name: String,
    pub kind: NodeKind,
    pub size: Bytes,
    pub versions: u64,
    pub last_change: String,
    pub cold_bytes: Bytes,
}

#[derive(Debug, Clone)]
pub struct RestoreListing {
    pub snapshot_id: u64,
    pub rows: Vec<RestoreRow>,
}

/// One protected source from the daemon's schedule config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceConfig {
    pub path: String,
    pub tag: String,
}

/// The daemon's schedule config as the Settings screen shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScheduleInfo {
    pub rpo_secs: u64,
    pub sources: Vec<SourceConfig>,
    pub retention: Option<String>,
    pub power_policy: String,
    pub signing_key: Option<String>,
}

/// RPO choices offered by Settings and the onboarding wizard:
/// (label, seconds).
pub const RPO_CHOICES: [(&str, u64); 4] = [
    ("5 m", 300),
    ("15 m", 900),
    ("1 h", 3_600),
    ("Daily", 86_400),
];

/// One configured alert webhook as the app shows it. `label` is the
/// redacted display form; `url` is kept only so the Remove button can
/// address the exact entry over local IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookView {
    pub url: String,
    pub label: String,
    pub events: Vec<String>,
    pub all_events: bool,
    pub enabled: bool,
}

/// Notification settings + recent alert-center records from the daemon.
#[derive(Debug, Clone, Default)]
pub struct NotificationView {
    pub webhooks: Vec<WebhookView>,
    pub alerts: Vec<limnium_core::notify::AlertRecord>,
}

/// Parse a daemon `Notifications` reply
/// (`{config, webhooks, alerts}`) into the app view-model. The raw
/// config URL is kept only in `WebhookView::url`; everything meant for
/// display uses the redacted label.
#[must_use]
pub fn notification_view_from_value(value: &serde_json::Value) -> NotificationView {
    let mut view = NotificationView::default();
    let configs = value
        .pointer("/config/webhooks")
        .and_then(serde_json::Value::as_array);
    let summaries = value.get("webhooks").and_then(serde_json::Value::as_array);
    if let Some(configs) = configs {
        for (index, webhook) in configs.iter().enumerate() {
            let url = webhook
                .get("url")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            let summary = summaries.and_then(|list| list.get(index));
            let label = summary
                .and_then(|entry| entry.get("webhook"))
                .and_then(serde_json::Value::as_str)
                .map_or_else(
                    || limnium_core::notify::redact_webhook_url(&url),
                    str::to_string,
                );
            let events: Vec<String> = webhook
                .get("events")
                .and_then(serde_json::Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(|entry| entry.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let enabled = webhook
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            view.webhooks.push(WebhookView {
                url,
                label,
                all_events: events.is_empty(),
                events,
                enabled,
            });
        }
    }
    if let Some(alerts) = value.get("alerts").and_then(serde_json::Value::as_array) {
        view.alerts = alerts
            .iter()
            .filter_map(|alert| {
                serde_json::from_value::<limnium_core::notify::AlertRecord>(alert.clone()).ok()
            })
            .collect();
    }
    view
}

/// One explained policy section (Policy screen).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySection {
    pub section: String,
    pub summary: String,
}

/// One maintenance action from the last policy maintenance pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyMaintenanceAction {
    pub action: String,
    pub ok: bool,
    pub summary: String,
}

/// Policy view-model parsed from the daemon's `Policy` reply (#114).
#[derive(Debug, Clone)]
pub struct PolicyInfo {
    pub source: String,
    pub name: Option<String>,
    pub policy_file: bool,
    pub guardrails_ok: bool,
    pub violations: Vec<String>,
    pub peak_monthly_usd: f64,
    pub final_monthly_usd: f64,
    pub average_monthly_usd: f64,
    pub final_stored_bytes: u64,
    pub full_restore_usd: f64,
    pub rto_worst_case: String,
    pub retention_kept: Option<u64>,
    pub retention_pruned: Option<u64>,
    pub sections: Vec<PolicySection>,
    pub maintenance_last_ms: Option<u64>,
    pub maintenance_ok: Option<bool>,
    pub maintenance_actions: Vec<PolicyMaintenanceAction>,
}

impl Default for PolicyInfo {
    fn default() -> Self {
        Self {
            source: "unavailable".to_string(),
            name: None,
            policy_file: false,
            guardrails_ok: false,
            violations: Vec::new(),
            peak_monthly_usd: 0.0,
            final_monthly_usd: 0.0,
            average_monthly_usd: 0.0,
            final_stored_bytes: 0,
            full_restore_usd: 0.0,
            rto_worst_case: String::new(),
            retention_kept: None,
            retention_pruned: None,
            sections: Vec::new(),
            maintenance_last_ms: None,
            maintenance_ok: None,
            maintenance_actions: Vec::new(),
        }
    }
}

/// Parse a daemon `Request::Policy` reply into the Policy screen view.
#[must_use]
pub fn policy_info_from_value(value: &serde_json::Value) -> PolicyInfo {
    let guardrails = value
        .get("guardrails")
        .or_else(|| value.pointer("/projection/guardrails"))
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let violations = guardrails["violations"]
        .as_array()
        .map(|list| {
            list.iter()
                .map(|violation| {
                    format!(
                        "{}: {}",
                        violation["code"].as_str().unwrap_or("?"),
                        violation["message"].as_str().unwrap_or("?")
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let sections = value["sections"]
        .as_array()
        .map(|list| {
            list.iter()
                .map(|section| PolicySection {
                    section: section["section"].as_str().unwrap_or("?").to_string(),
                    summary: section["summary"].as_str().unwrap_or("?").to_string(),
                })
                .collect()
        })
        .unwrap_or_default();
    let maintenance = value
        .get("maintenance")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let last_report = maintenance
        .get("last_report")
        .unwrap_or(&serde_json::Value::Null);
    let maintenance_actions = last_report["actions"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter(|action| action["due"].as_bool() != Some(false))
                .map(|action| PolicyMaintenanceAction {
                    action: action["action"].as_str().unwrap_or("?").to_string(),
                    ok: action["ok"].as_bool().unwrap_or(true),
                    summary: action["summary"].as_str().unwrap_or("").to_string(),
                })
                .collect()
        })
        .unwrap_or_default();
    PolicyInfo {
        source: value["source"].as_str().unwrap_or("unknown").to_string(),
        name: value
            .pointer("/policy/name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string),
        policy_file: value["policy_file"].as_bool().unwrap_or(false),
        guardrails_ok: guardrails["ok"].as_bool().unwrap_or(false),
        violations,
        peak_monthly_usd: guardrails["projected_peak_monthly_cost_usd"]
            .as_f64()
            .unwrap_or(0.0),
        final_monthly_usd: value
            .pointer("/projection/final_monthly_cost_usd")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0),
        average_monthly_usd: value
            .pointer("/projection/average_monthly_cost_usd")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0),
        final_stored_bytes: value
            .pointer("/projection/final_stored_bytes")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        full_restore_usd: value
            .pointer("/projection/restore/full_restore_usd")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0),
        rto_worst_case: value
            .pointer("/projection/restore/rto_worst_case")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string(),
        retention_kept: value
            .pointer("/projection/retention/snapshots_kept")
            .and_then(serde_json::Value::as_u64),
        retention_pruned: value
            .pointer("/projection/retention/snapshots_pruned")
            .and_then(serde_json::Value::as_u64),
        sections,
        maintenance_last_ms: maintenance["last_run_ms"].as_u64(),
        maintenance_ok: last_report["ok"].as_bool(),
        maintenance_actions,
    }
}

/// Real config values for the Settings screen (no fixtures when the
/// daemon is reachable; the offline sample client labels its own).
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub vault_path: String,
    pub schedule: ScheduleInfo,
    pub encryption_profile: String,
    pub locator_class: String,
    pub providers: Vec<SpendRow>,
    pub projected_month_usd: f64,
    pub cold_restore_per_tb_usd: f64,
}

/// Result of a client action; `None` from the trait methods means the
/// client cannot perform it (offline sample data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub ok: bool,
    pub message: String,
}

impl Outcome {
    pub fn done(message: impl Into<String>) -> Self {
        Self {
            ok: true,
            message: message.into(),
        }
    }

    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
        }
    }
}

/// Map the daemon's persisted `daemon.json` config onto the Settings
/// view-model (`limnium schedule --list` is the CLI twin).
pub fn schedule_info(cfg: &DaemonConfig) -> ScheduleInfo {
    ScheduleInfo {
        rpo_secs: cfg.rpo_secs,
        sources: cfg
            .sources
            .iter()
            .map(|s| SourceConfig {
                path: s.path.display().to_string(),
                tag: s.tag.clone(),
            })
            .collect(),
        retention: cfg.retention.as_ref().map(retention_summary),
        power_policy: cfg.power_policy.clone(),
        signing_key: cfg.signing_key.as_ref().map(|p| p.display().to_string()),
    }
}

/// Plain-language retention summary for the Settings screen.
pub fn retention_summary(policy: &RetentionPolicy) -> String {
    if policy.is_empty() {
        return "keep everything (no retention policy)".to_string();
    }
    let mut parts = Vec::new();
    for (label, value) in [
        ("hourly", policy.hourly),
        ("daily", policy.daily),
        ("weekly", policy.weekly),
        ("monthly", policy.monthly),
        ("yearly", policy.yearly),
    ] {
        if let Some(count) = value {
            parts.push(format!("{label} {count}"));
        }
    }
    if let Some(count) = policy.keep_latest {
        parts.push(format!("keep latest {count}"));
    }
    if !policy.hold.is_empty() {
        parts.push(format!("{} held", policy.hold.len()));
    }
    if !policy.paths.is_empty() {
        parts.push(format!("{} path rule(s)", policy.paths.len()));
    }
    parts.join(" · ")
}

/// Compact RPO literal accepted by `limnium schedule --rpo`
/// (`5m`, `15m`, `1h`, `1d`, or `<n>s`).
pub fn rpo_literal(secs: u64) -> String {
    if secs > 0 && secs % 86_400 == 0 {
        format!("{}d", secs / 86_400)
    } else if secs > 0 && secs % 3_600 == 0 {
        format!("{}h", secs / 3_600)
    } else if secs > 0 && secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Expand a leading `~/` (or bare `~`) against `home` — the GUI has no
/// shell to do it.
pub fn expand_home(path: &str, home: Option<&Path>) -> String {
    let trimmed = path.trim();
    if trimmed == "~" {
        return home.map_or_else(|| trimmed.to_string(), |h| h.display().to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = home {
            return home.join(rest).display().to_string();
        }
    }
    trimmed.to_string()
}

/// `$HOME`, or `%USERPROFILE%` on Windows shells without HOME.
pub fn home_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
}

/// One GUI restore-drill request (`Request::Drill`, #112). `Default`
/// mirrors the CLI defaults (latest snapshot, the core seed/sample
/// constants, no RPO/RTO target).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrillRequest {
    pub seq: Option<u64>,
    pub seed: u64,
    pub sample: usize,
    pub rpo_target_ms: Option<u64>,
    pub rto_target_ms: Option<u64>,
}

impl Default for DrillRequest {
    fn default() -> Self {
        Self {
            seq: None,
            seed: limnium_core::DEFAULT_DRILL_SEED,
            sample: limnium_core::DEFAULT_DRILL_SAMPLE,
            rpo_target_ms: None,
            rto_target_ms: None,
        }
    }
}

impl DrillRequest {
    /// "Run Drill Now": latest snapshot, CLI defaults, and the daemon's
    /// configured RPO as the compliance target (no target when RPO is
    /// manual / zero).
    #[must_use]
    pub fn for_schedule(rpo_secs: u64) -> Self {
        Self {
            rpo_target_ms: (rpo_secs > 0).then(|| rpo_secs.saturating_mul(1_000)),
            ..Self::default()
        }
    }
}

/// One live-directory space scan (`Request::SpaceScan`, #95/#110).
/// Defaults mirror the CLI (`DEFAULT_TOP`, default summary depth).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceScanRequest {
    pub path: String,
    pub summary_depth: Option<usize>,
    pub top: usize,
    pub max_depth: Option<usize>,
    pub max_entries: Option<usize>,
}

impl Default for SpaceScanRequest {
    fn default() -> Self {
        Self {
            path: String::new(),
            summary_depth: None,
            top: limnium_core::space::DEFAULT_TOP,
            max_depth: None,
            max_entries: None,
        }
    }
}

/// One read-only reclaim simulation request (`Request::SpaceReclaim`,
/// #110). An empty retention policy keeps everything; nothing here can
/// prune, move, tier, or write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReclaimRequest {
    pub retention: RetentionPolicy,
    pub source: Option<String>,
    pub candidates: Vec<CleanupCandidate>,
    pub tier_policy: Option<TierPolicy>,
    pub free_bytes: Option<u64>,
    pub capacity_bytes: Option<u64>,
    pub growth_window: Option<usize>,
}

/// One live/snapshot duplicate/similarity scan request
/// (`Request::DuplicatesScan`, #96/#111). Defaults mirror the CLI and
/// the core `DuplicateOptions::default()`.
#[allow(clippy::struct_excessive_bools)] // independent request flags match the IPC shape
#[derive(Debug, Clone, PartialEq)]
pub struct DuplicatesScanRequest {
    pub paths: Vec<String>,
    pub from_snapshots: bool,
    pub include_snapshots: bool,
    pub seqs: Vec<u64>,
    pub min_jaccard: f64,
    pub chunk_kb: Option<u32>,
    pub min_file_size: u64,
    pub max_file_size: Option<u64>,
    pub extensions: Vec<String>,
    pub perceptual: bool,
    pub perceptual_max_distance: u32,
    pub max_files: Option<usize>,
    pub only_exact: bool,
    pub top_clusters: Option<usize>,
}

impl Default for DuplicatesScanRequest {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            from_snapshots: false,
            include_snapshots: false,
            seqs: Vec::new(),
            min_jaccard: limnium_core::duplicates::DEFAULT_MIN_JACCARD,
            chunk_kb: None,
            min_file_size: 0,
            max_file_size: None,
            extensions: Vec::new(),
            perceptual: true,
            perceptual_max_distance: limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE,
            max_files: None,
            only_exact: false,
            top_clusters: None,
        }
    }
}

/// The client seam: live daemon IPC or the labelled offline sample.
pub trait VaultClient {
    fn status(&self) -> VaultStatus;
    fn snapshots(&self) -> Vec<SnapshotInfo>;
    fn file_versions(&self, path: &str) -> Vec<VersionPoint>;
    fn snapshot_tree(&self) -> TreeNode;
    fn review_summary(&self) -> ReviewSummary;
    fn review_clusters(&self) -> Vec<ReviewCluster>;
    fn costs(&self) -> Costs;
    fn restore_listing(&self, snapshot_id: u64) -> RestoreListing;
    /// Settings view-model: vault path, schedule/sources, retention,
    /// providers/costs. Live from the daemon when connected.
    fn settings(&self) -> Settings;
    /// Policy view-model: resolved policy, guardrail status, what-if
    /// projection, and maintenance status (`Request::Policy`, #114).
    fn policy(&self) -> PolicyInfo {
        PolicyInfo::default()
    }
    /// Apply the resolved policy through the daemon (`Request::PolicyApply`).
    fn apply_policy(&self) -> Option<Outcome> {
        None
    }
    /// Reload `<vault>/policy.json` in the daemon (`Request::PolicyReload`).
    fn reload_policy(&self) -> Option<Outcome> {
        None
    }
    /// Ask the daemon to snapshot now (`Request::Backup`); `None` when
    /// this client cannot trigger backups.
    fn trigger_backup(&self) -> Option<Outcome> {
        None
    }
    /// Change the daemon schedule's RPO through IPC.
    fn set_rpo(&self, rpo_secs: u64) -> Option<Outcome> {
        let _ = rpo_secs;
        None
    }
    /// Add/replace a protected source through IPC.
    fn add_source(&self, path: &str) -> Option<Outcome> {
        let _ = path;
        None
    }
    /// Remove a protected source through IPC.
    fn remove_source(&self, path: &str) -> Option<Outcome> {
        let _ = path;
        None
    }
    /// Trigger a restore through the daemon; `None` when this client
    /// cannot restore (mock-only backends).
    fn restore(&self, seq: u64, path: Option<&str>, to: &Path, overwrite: bool) -> Option<String> {
        let _ = (seq, path, to, overwrite);
        None
    }
    /// Apply Review decisions: merge into `to` under `policy` with a
    /// decision report; `None` when this client cannot apply.
    fn apply_merge(&self, policy: Policy, to: &Path) -> Option<String> {
        let _ = (policy, to);
        None
    }
    /// Cancel the daemon's in-flight snapshot (#57); `None` when this
    /// client cannot cancel (mock-only backends).
    fn cancel_backup(&self) -> Option<String> {
        None
    }
    /// Notification config + recent alert-center records (#91).
    fn notifications(&self) -> NotificationView {
        NotificationView::default()
    }
    /// Add or replace an alert webhook URL through the daemon.
    fn add_webhook(&self, url: &str) -> Option<Outcome> {
        let _ = url;
        None
    }
    /// Remove an alert webhook URL through the daemon.
    fn remove_webhook(&self, url: &str) -> Option<Outcome> {
        let _ = url;
        None
    }
    /// Send a test alert through the configured webhooks.
    fn test_notification(&self) -> Option<Outcome> {
        None
    }
    /// Snapshot-wide search (#113, IPC `Request::Search`). `None` when
    /// this client cannot search (offline sample data); `Some(Err)` is
    /// the daemon's error text, `Some(Ok)` the ranked report.
    fn search(&self, query: &SearchQuery) -> Option<Result<SearchReport, String>> {
        let _ = query;
        None
    }
    /// Content-aware version history of one path (#113, IPC
    /// `Request::PathHistory`). `source`/`tag` narrow the snapshot set.
    fn path_history(
        &self,
        path: &str,
        source: Option<&str>,
        tag: Option<&str>,
    ) -> Option<Result<PathHistoryReport, String>> {
        let _ = (path, source, tag);
        None
    }
    /// Manifest diff between two snapshots, optionally under `path`
    /// (#19/#113, IPC `Request::Diff`).
    fn diff(&self, from: u64, to: u64, path: Option<&str>) -> Option<Result<DiffReport, String>> {
        let _ = (from, to, path);
        None
    }
    /// Single-path restore that distinguishes success from failure, used
    /// for search preview copies (reveal/open) (#113, `Request::Restore`).
    fn restore_version(
        &self,
        seq: u64,
        path: &str,
        to: &Path,
        overwrite: bool,
    ) -> Option<Result<String, String>> {
        let _ = (seq, path, to, overwrite);
        None
    }
    /// Automated restore drill (#112, IPC `Request::Drill`). `None` when
    /// this client cannot run one (offline sample data); `Some(Err)` is
    /// the daemon's error text, `Some(Ok)` the core report.
    fn run_drill(&self, request: &DrillRequest) -> Option<Result<DrillReport, String>> {
        let _ = request;
        None
    }
    /// Live-directory space scan (#95/#110, IPC `Request::SpaceScan`).
    /// `None` when this client cannot scan; `Some(Err)` is the daemon's
    /// error text, `Some(Ok)` the core scan report.
    fn space_scan(&self, request: &SpaceScanRequest) -> Option<Result<SpaceScanReport, String>> {
        let _ = request;
        None
    }
    /// Snapshot history from the vault catalog (#95/#110, IPC
    /// `Request::SpaceHistory`).
    fn space_history(
        &self,
        source: Option<&str>,
        limit: Option<usize>,
    ) -> Option<Result<HistoryReport, String>> {
        let _ = (source, limit);
        None
    }
    /// Manifest-only time-travel diff between two snapshots (#110, IPC
    /// `Request::SpaceDiff`).
    fn space_diff(
        &self,
        from: u64,
        to: u64,
        path: Option<&str>,
        top: usize,
    ) -> Option<Result<TimeTravelReport, String>> {
        let _ = (from, to, path, top);
        None
    }
    /// Snapshot tree scan in the live-scan report shape (#95/#110, IPC
    /// `Request::SpaceSnapshot`).
    fn space_snapshot(
        &self,
        seq: Option<u64>,
        summary_depth: Option<usize>,
        top: usize,
    ) -> Option<Result<SpaceScanReport, String>> {
        let _ = (seq, summary_depth, top);
        None
    }
    /// Read-only reclaim simulation (#110, IPC `Request::SpaceReclaim`).
    /// Never mutates the vault; cleanup plan creation/execution stays on
    /// the CLI (`limnium reclaim cleanup` / `execute`).
    fn space_reclaim(&self, request: &ReclaimRequest) -> Option<Result<ReclaimReport, String>> {
        let _ = request;
        None
    }
    /// Live/snapshot duplicate and similarity scan (#96/#111, IPC
    /// `Request::DuplicatesScan`).
    fn duplicates_scan(
        &self,
        request: &DuplicatesScanRequest,
    ) -> Option<Result<DuplicateReport, String>> {
        let _ = request;
        None
    }
    /// True when this client serves sample data (daemon unreachable).
    fn offline(&self) -> bool {
        false
    }
}

/// Deterministic fixtures; every number is stable across runs so UI
/// work and tests are reproducible. Served only when `limniumd` is
/// unreachable, and labelled as sample data (`offline() == true`).
pub struct MockClient;

impl VaultClient for MockClient {
    fn status(&self) -> VaultStatus {
        VaultStatus {
            name: "Macintosh lake".into(),
            connection: Connection::Offline,
            protected: true,
            rpo_secs: 300,
            last_snapshot_secs_ago: 240,
            next_snapshot_secs: 60,
            logical_bytes: 5_200_000_000_000,
            stored_bytes: 1_800_000_000_000,
            scrub_coverage: 1.0,
            audit_hours_ago: 6,
            redundancy_ok: true,
            backup_in_progress: false,
            backup_progress: None,
        }
    }

    fn snapshots(&self) -> Vec<SnapshotInfo> {
        // Hourly-ish cadence over three days, plausible deltas.
        let base: u64 = 1_765_500_000_000; // fixed epoch ms for determinism
        let hour = 3_600_000u64;
        [
            (0u64, 12u64, 812u64, 41u64),
            (3, 96, 9, 9),
            (7, 1_402, 88, 88),
            (11, 22, 4, 4),
            (15, 210, 12, 12),
            (20, 3_901, 190, 190),
            (26, 41, 6, 6),
            (31, 733, 25, 25),
            (38, 88, 8, 8),
            (44, 11_203, 640, 640),
            (52, 30, 5, 5),
            (58, 244, 14, 14),
        ]
        .iter()
        .map(|(h, drops, files, dur)| SnapshotInfo {
            seq: 1 + *h,
            root: format!("mock{h:04}"),
            created_ms: base - h * hour,
            tag: "sample".to_string(),
            source: "~/Documents".to_string(),
            manifest: format!("{:08}-mock{h:04}.lim", 1 + h),
            new_slabs: drops / 8,
            new_drops: *drops,
            logical_bytes: 5_200_000_000_000 - h * 300_000_000,
            regular_files: *files,
            duration_ms: *dur * 1_000,
            signature: None,
        })
        .collect()
    }

    fn file_versions(&self, path: &str) -> Vec<VersionPoint> {
        let base: u64 = 1_765_500_000_000;
        let hour = 3_600_000u64;
        let _ = path;
        [
            (4_100_000_000u64, 0i64),
            (4_200_000_000, 100_000_000),
            (4_200_000_000, 0),
            (4_650_000_000, 450_000_000),
            (4_650_000_000, 0),
            (5_100_000_000, 450_000_000),
            (6_050_000_000, 950_000_000),
            (6_060_000_000, 10_000_000),
        ]
        .iter()
        .enumerate()
        .map(|(i, (size, delta))| VersionPoint {
            seq: 1 + i as u64,
            at_ms: base - (8 - i as u64) * hour * 6,
            size: *size,
            delta_bytes: *delta,
        })
        .collect()
    }

    fn snapshot_tree(&self) -> TreeNode {
        dir(
            "Macintosh HD",
            642_200,
            false,
            vec![
                dir(
                    "Documents",
                    412_000,
                    false,
                    vec![
                        dir(
                            "Work",
                            389_000,
                            false,
                            vec![
                                file("thesis.ch", 4_200_000_000, false),
                                file("spec.lim", 920_000_000, false),
                                file("review-notes.md", 12_000_000, true),
                            ],
                        ),
                        dir(
                            "Tax",
                            21_000,
                            true,
                            vec![
                                file("2022.pdf", 1_100_000, true),
                                file("2023.pdf", 1_400_000, true),
                            ],
                        ),
                        file("budget.numbers", 2_000_000, false),
                    ],
                ),
                dir(
                    "Photos",
                    188_000,
                    true,
                    vec![
                        file("img_0001.jpg", 3_400_000, true),
                        file("img_0002.jpg", 3_100_000, false),
                        dir(
                            "2026-03 Reykjavik",
                            184_000,
                            true,
                            vec![
                                file("dsc_0101.jpg", 5_200_000, true),
                                file("dsc_0102.jpg", 4_900_000, true),
                            ],
                        ),
                    ],
                ),
                dir(
                    "Music",
                    42_000,
                    true,
                    vec![file("space_oddity.flac", 41_000_000, true)],
                ),
            ],
        )
    }

    fn review_summary(&self) -> ReviewSummary {
        ReviewSummary {
            exact_groups: 412,
            exact_bytes: 18_400_000_000,
            similar_clusters: 38,
            similar_bytes: 6_100_000_000,
            unique_bytes: 912_000_000_000,
            recovered_files_with_path: 1_204,
        }
    }

    fn review_clusters(&self) -> Vec<ReviewCluster> {
        let tax = ReviewCluster {
            id: 1,
            variants: vec![
                var(
                    "macA",
                    "Documents/Tax/2022.pdf",
                    1_104_004,
                    "2022-11-04 09:12",
                    Provenance::Known,
                ),
                var(
                    "macB-recovered",
                    "recovered/f012345.pdf",
                    1_104_004,
                    "2023-01-07 (untrusted)",
                    Provenance::Untrusted,
                ),
            ],
            shared_chunk_ratio: 0.98,
            suggested: Policy::NewestWins,
            evidence: vec![
                ev("chunks", "98% shared"),
                ev("date", "embedded 2022-11-04 vs 2023-01-07 (untrusted)"),
                ev("path", "matched via tm-macA oracle"),
            ],
        };
        let budget = ReviewCluster {
            id: 2,
            variants: vec![
                var(
                    "macA",
                    "Documents/budget.numbers",
                    2_010_000,
                    "2026-12-01 18:40",
                    Provenance::Known,
                ),
                var(
                    "icloud-now",
                    "budget (1).numbers",
                    1_998_000,
                    "2026-12-01 18:44",
                    Provenance::Known,
                ),
                var(
                    "macB-recovered",
                    "recovered/f092112.numbers",
                    1_845_000,
                    "2025-06-02 (inferred)",
                    Provenance::Inferred,
                ),
            ],
            shared_chunk_ratio: 0.87,
            suggested: Policy::LargestWins,
            evidence: vec![
                ev("chunks", "87% shared"),
                ev("delta", "Δ 165 KB largest vs smallest"),
            ],
        };
        let flac = ReviewCluster {
            id: 3,
            variants: vec![
                var(
                    "tm-macA",
                    "2026-11-28-1304/Music/space_oddity.flac",
                    41_200_000,
                    "2026-11-28",
                    Provenance::Known,
                ),
                var(
                    "macB-recovered",
                    "recovered/f000914.flac",
                    39_900_000,
                    "2026-02-14 (untrusted)",
                    Provenance::Untrusted,
                ),
            ],
            shared_chunk_ratio: 0.93,
            suggested: Policy::KeepAll,
            evidence: vec![
                ev("chunks", "93% shared"),
                ev("tag", "ID3 tag differs (year 1972 vs 1972 remaster)"),
            ],
        };
        vec![tax, budget, flac]
    }

    fn costs(&self) -> Costs {
        Costs {
            month_to_date_usd: 4.12,
            projected_month_usd: 5.30,
            audit_coverage: 0.94,
            last_audit_hours_ago: 6,
            has_audit: true,
            cold_restore_per_tb_usd: 112.0,
            cold_restore_time: "12-48 h".into(),
            rows: vec![
                SpendRow {
                    provider: "Backblaze B2".into(),
                    tier: "hot".into(),
                    bytes: 640_000_000_000,
                    month_cost_usd: 2.10,
                },
                SpendRow {
                    provider: "AWS S3 Glacier Deep".into(),
                    tier: "archive".into(),
                    bytes: 1_160_000_000_000,
                    month_cost_usd: 1.45,
                },
                SpendRow {
                    provider: "Cloudflare R2".into(),
                    tier: "warm".into(),
                    bytes: 96_000_000_000,
                    month_cost_usd: 0.57,
                },
            ],
        }
    }

    fn restore_listing(&self, snapshot_id: u64) -> RestoreListing {
        let _ = snapshot_id;
        RestoreListing {
            snapshot_id,
            rows: vec![
                RestoreRow {
                    name: "Documents".into(),
                    kind: NodeKind::Dir,
                    size: 412_000_000_000,
                    versions: 312,
                    last_change: "2 m ago".into(),
                    cold_bytes: 12_000_000_000,
                },
                RestoreRow {
                    name: "Photos".into(),
                    kind: NodeKind::Dir,
                    size: 188_000_000_000,
                    versions: 201,
                    last_change: "1 h ago".into(),
                    cold_bytes: 0,
                },
                RestoreRow {
                    name: "thesis.ch".into(),
                    kind: NodeKind::File,
                    size: 4_200_000_000,
                    versions: 37,
                    last_change: "2 h ago".into(),
                    cold_bytes: 0,
                },
                RestoreRow {
                    name: "space_oddity.flac".into(),
                    kind: NodeKind::File,
                    size: 41_000_000,
                    versions: 2,
                    last_change: "3 d ago".into(),
                    cold_bytes: 41_000_000,
                },
            ],
        }
    }

    fn settings(&self) -> Settings {
        let costs = self.costs();
        Settings {
            vault_path: "/Sample/Macintosh lake.vault".into(),
            schedule: ScheduleInfo {
                rpo_secs: 300,
                sources: vec![
                    SourceConfig {
                        path: "~/Desktop".into(),
                        tag: "this-mac".into(),
                    },
                    SourceConfig {
                        path: "~/Documents".into(),
                        tag: "this-mac".into(),
                    },
                    SourceConfig {
                        path: "~/Photos".into(),
                        tag: "this-mac".into(),
                    },
                ],
                retention: Some("hourly 7 · daily 30 · weekly 52 · monthly 12".into()),
                power_policy: "ac-only".into(),
                signing_key: None,
            },
            encryption_profile: "none".into(),
            locator_class: "local".into(),
            providers: costs.rows.clone(),
            projected_month_usd: costs.projected_month_usd,
            cold_restore_per_tb_usd: costs.cold_restore_per_tb_usd,
        }
    }

    fn offline(&self) -> bool {
        true
    }

    fn policy(&self) -> PolicyInfo {
        PolicyInfo {
            source: "sample".to_string(),
            name: Some("sample-policy".to_string()),
            policy_file: true,
            guardrails_ok: true,
            violations: Vec::new(),
            peak_monthly_usd: 5.30,
            final_monthly_usd: 5.30,
            average_monthly_usd: 4.80,
            final_stored_bytes: 1_800_000_000_000,
            full_restore_usd: 112.0,
            rto_worst_case: "12-48 h".to_string(),
            retention_kept: Some(48),
            retention_pruned: Some(317),
            sections: vec![
                PolicySection {
                    section: "sources".to_string(),
                    summary: "3 source(s): ~/Desktop, ~/Documents, ~/Photos".to_string(),
                },
                PolicySection {
                    section: "schedule".to_string(),
                    summary: "rpo 300s · power ac-only · enabled".to_string(),
                },
                PolicySection {
                    section: "guardrails".to_string(),
                    summary: "monthly_cost_cap_usd=$25.0000 · dry_run_destructive=true".to_string(),
                },
            ],
            maintenance_last_ms: Some(1_765_500_000_000),
            maintenance_ok: Some(true),
            maintenance_actions: vec![
                PolicyMaintenanceAction {
                    action: "scrub".to_string(),
                    ok: true,
                    summary: "sample: 64 verified, 0 failed".to_string(),
                },
                PolicyMaintenanceAction {
                    action: "drill".to_string(),
                    ok: true,
                    summary: "restore drill PASS: 4/4 file(s) verified".to_string(),
                },
            ],
        }
    }
}

/// Convenience: ordered map type for decided clusters in UI state.
pub type Decisions = BTreeMap<u64, Policy>;

fn var(source: &str, path: &str, size: Bytes, modified: &str, provenance: Provenance) -> Variant {
    Variant {
        source: source.into(),
        path: path.into(),
        size,
        modified: modified.into(),
        provenance,
    }
}

fn ev(kind: &str, detail: &str) -> Evidence {
    Evidence {
        kind: kind.into(),
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_view_uses_redacted_labels_and_keeps_alert_history() {
        let reply = serde_json::json!({
            "config": {
                "webhooks": [
                    {
                        "url": "http://127.0.0.1:9000/hook?token=SECRET",
                        "events": ["snapshot_failure", "at_risk"],
                        "enabled": true
                    },
                    {
                        "url": "http://127.0.0.1:9001/all",
                        "events": [],
                        "enabled": false
                    }
                ]
            },
            "webhooks": [
                {"webhook": "http://127.0.0.1:9000/…", "events": ["snapshot_failure", "at_risk"], "all_events": false, "enabled": true},
                {"webhook": "http://127.0.0.1:9001/…", "events": [], "all_events": true, "enabled": false}
            ],
            "alerts": [
                {
                    "ts_ms": 1_700_000_000_000u64,
                    "kind": "snapshot_failure",
                    "title": "Snapshot failed",
                    "message": "Snapshot of docs failed: permission denied",
                    "details": {"tag": "docs"}
                }
            ]
        });
        let view = notification_view_from_value(&reply);
        assert_eq!(view.webhooks.len(), 2);
        assert_eq!(view.webhooks[0].label, "http://127.0.0.1:9000/…");
        assert!(!view.webhooks[0].label.contains("SECRET"));
        assert_eq!(
            view.webhooks[0].url,
            "http://127.0.0.1:9000/hook?token=SECRET"
        );
        assert!(!view.webhooks[0].all_events);
        assert_eq!(view.webhooks[0].events.len(), 2);
        assert!(view.webhooks[1].all_events);
        assert!(!view.webhooks[1].enabled);
        assert_eq!(view.alerts.len(), 1);
        assert_eq!(
            view.alerts[0].kind,
            limnium_core::notify::AlertKind::SnapshotFailure
        );
        assert_eq!(view.alerts[0].title, "Snapshot failed");
        // Empty reply degrades to an empty view.
        let empty = notification_view_from_value(&serde_json::json!({}));
        assert!(empty.webhooks.is_empty(), "expected empty");
        assert!(empty.alerts.is_empty(), "expected empty");
    }

    #[test]
    fn mock_client_is_labelled_offline_sample() {
        let client = MockClient;
        assert!(client.offline(), "sample fixtures must be labelled offline");
        assert!(!client.status().online());
        assert!(client.trigger_backup().is_none());
        assert!(client.set_rpo(900).is_none());
        assert!(client.add_source("/data").is_none());
        assert!(client.remove_source("/data").is_none());
        // The mock cannot restore; both conflict modes surface the same
        // `None` (offline) answer to the caller.
        let dest = Path::new("/tmp/limnium-restore-test");
        assert!(client
            .restore(1, Some("Documents/a.txt"), dest, false)
            .is_none());
        assert!(client
            .restore(1, Some("Documents/a.txt"), dest, true)
            .is_none());
        let settings = client.settings();
        assert_eq!(settings.schedule.rpo_secs, 300);
        assert_eq!(settings.schedule.sources.len(), 3);
        assert_eq!(settings.providers.len(), 3);
    }

    #[test]
    fn schedule_info_maps_daemon_config() {
        let cfg: DaemonConfig = serde_json::from_str(
            r#"{
                "sources": [
                    {"path": "/data/docs", "tag": "docs"},
                    {"path": "/data/photos"}
                ],
                "rpo_secs": 900,
                "retention": {"daily": 30, "weekly": 52, "keep_latest": 7},
                "power_policy": "always",
                "signing_key": "/keys/sign.pem"
            }"#,
        )
        .expect("config json");
        let info = schedule_info(&cfg);
        assert_eq!(info.rpo_secs, 900);
        assert_eq!(info.sources.len(), 2);
        assert_eq!(info.sources[0].path, "/data/docs");
        assert_eq!(info.sources[0].tag, "docs");
        assert_eq!(info.sources[1].tag, "auto", "missing tag defaults");
        assert_eq!(
            info.retention.as_deref(),
            Some("daily 30 · weekly 52 · keep latest 7")
        );
        assert_eq!(info.power_policy, "always");
        assert_eq!(info.signing_key.as_deref(), Some("/keys/sign.pem"));
        assert_eq!(
            schedule_info(&DaemonConfig::default()),
            ScheduleInfo {
                rpo_secs: 300,
                sources: Vec::new(),
                retention: None,
                power_policy: "ac-only".into(),
                signing_key: None,
            }
        );
    }

    #[test]
    fn retention_summary_is_plain_language() {
        let empty = RetentionPolicy::default();
        assert_eq!(
            retention_summary(&empty),
            "keep everything (no retention policy)"
        );
        let policy = RetentionPolicy {
            hourly: Some(7),
            daily: Some(30),
            weekly: Some(52),
            keep_latest: Some(3),
            hold: vec![1, 2],
            ..RetentionPolicy::default()
        };
        assert_eq!(
            retention_summary(&policy),
            "hourly 7 · daily 30 · weekly 52 · keep latest 3 · 2 held"
        );
    }

    #[test]
    fn rpo_literals_roundtrip_through_cli_parser() {
        for secs in [90, 300, 900, 3_600, 86_400, 9_000] {
            let literal = rpo_literal(secs);
            assert_eq!(
                limnium_cli::config::parse_rpo(&literal).expect("parse rpo literal"),
                secs,
                "literal {literal} must parse back to {secs}"
            );
        }
        assert_eq!(rpo_literal(300), "5m");
        assert_eq!(rpo_literal(3_600), "1h");
        assert_eq!(rpo_literal(86_400), "1d");
        assert_eq!(rpo_literal(90), "90s");
    }

    #[test]
    fn expand_home_handles_tilde_and_absolute_paths() {
        let home = Path::new("/Users/lake");
        assert_eq!(
            expand_home("~/Documents", Some(home)),
            "/Users/lake/Documents"
        );
        assert_eq!(expand_home("  /data/src ", Some(home)), "/data/src");
        assert_eq!(expand_home("~", Some(home)), "/Users/lake");
        assert_eq!(expand_home("~/Docs", None), "~/Docs");
        assert_eq!(expand_home("relative/dir", Some(home)), "relative/dir");
    }

    #[test]
    fn outcome_constructors() {
        assert_eq!(
            Outcome::done("ok"),
            Outcome {
                ok: true,
                message: "ok".into()
            }
        );
        assert!(!Outcome::failed("no").ok);
    }

    #[test]
    fn backup_sentence_uses_live_progress() {
        let mut status = MockClient.status();
        assert_eq!(
            status.backup_sentence(),
            "Backing up now · snapshot running"
        );
        status.backup_in_progress = true;
        status.backup_progress = Some(limnium_core::SnapshotProgress {
            files_done: 4_213,
            files_total: 18_002,
            bytes_done: 10,
            bytes_total: 100,
        });
        assert_eq!(
            status.backup_sentence(),
            "Backing up · 4,213 / 18,002 files"
        );
        status.backup_progress = Some(limnium_core::SnapshotProgress::default());
        assert_eq!(
            status.backup_sentence(),
            "Backing up now · snapshot running"
        );
    }

    #[test]
    fn policy_info_parses_daemon_reply() {
        let reply = serde_json::json!({
            "source": "file",
            "policy_file": true,
            "policy": { "name": "laptop-policy" },
            "sections": [
                { "section": "guardrails", "summary": "cap $25" }
            ],
            "projection": {
                "final_stored_bytes": 2048,
                "final_monthly_cost_usd": 1.25,
                "average_monthly_cost_usd": 1.1,
                "restore": {
                    "full_restore_usd": 3.5,
                    "rto_worst_case": "12-48 h"
                },
                "retention": { "snapshots_kept": 12, "snapshots_pruned": 31 }
            },
            "guardrails": {
                "ok": false,
                "projected_peak_monthly_cost_usd": 2.5,
                "violations": [
                    { "code": "monthly-cost-cap", "message": "exceeds cap" }
                ]
            },
            "maintenance": {
                "last_run_ms": 1000,
                "last_report": {
                    "ok": true,
                    "actions": [
                        { "action": "scrub", "due": true, "ok": true, "summary": "64 verified" },
                        { "action": "drill", "due": false, "ok": true, "summary": "not due" }
                    ]
                }
            }
        });
        let info = policy_info_from_value(&reply);
        assert_eq!(info.source, "file");
        assert!(info.policy_file);
        assert_eq!(info.name.as_deref(), Some("laptop-policy"));
        assert!(!info.guardrails_ok);
        assert_eq!(info.violations, vec!["monthly-cost-cap: exceeds cap"]);
        assert!((info.peak_monthly_usd - 2.5).abs() < 1e-12);
        assert!((info.final_monthly_usd - 1.25).abs() < 1e-12);
        assert_eq!(info.final_stored_bytes, 2048);
        assert!((info.full_restore_usd - 3.5).abs() < 1e-12);
        assert_eq!(info.rto_worst_case, "12-48 h");
        assert_eq!(info.retention_kept, Some(12));
        assert_eq!(info.retention_pruned, Some(31));
        assert_eq!(info.sections.len(), 1);
        assert_eq!(info.sections[0].section, "guardrails");
        assert_eq!(info.maintenance_last_ms, Some(1000));
        assert_eq!(info.maintenance_ok, Some(true));
        assert_eq!(info.maintenance_actions.len(), 1);
        assert_eq!(info.maintenance_actions[0].action, "scrub");
    }

    #[test]
    fn screen_mapping_includes_policy_in_all_metadata() {
        assert_eq!(Screen::ALL.len(), 8);
        assert_eq!(Screen::Policy.label(), "Policy");
        assert_eq!(Screen::from_key("policy"), Some(Screen::Policy));
        assert_eq!(Screen::from_key("  POLICY "), Some(Screen::Policy));
        assert!(!Screen::Policy.subtitle().is_empty(), "expected empty");
        let mut labels: Vec<&str> = Screen::ALL.iter().map(|screen| screen.label()).collect();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), Screen::ALL.len());
        for screen in Screen::ALL {
            let key = screen.label().to_ascii_lowercase();
            let expected = if key == "explore" {
                Some(Screen::Explorer)
            } else {
                Screen::from_key(&key)
            };
            assert_eq!(expected, Some(screen));
        }
    }

    #[test]
    fn mock_policy_view_is_labelled_sample() {
        let client = MockClient;
        let info = client.policy();
        assert_eq!(info.source, "sample");
        assert!(info.guardrails_ok);
        assert!(!info.sections.is_empty(), "expected empty");
        assert!(client.apply_policy().is_none());
        assert!(client.reload_policy().is_none());
    }

    #[test]
    fn drill_request_defaults_match_core_and_use_schedule_rpo() {
        let default = DrillRequest::default();
        assert_eq!(default.seq, None);
        assert_eq!(default.seed, limnium_core::DEFAULT_DRILL_SEED);
        assert_eq!(default.sample, limnium_core::DEFAULT_DRILL_SAMPLE);
        assert_eq!(default.rpo_target_ms, None);
        assert_eq!(default.rto_target_ms, None);
        let scheduled = DrillRequest::for_schedule(300);
        assert_eq!(scheduled.rpo_target_ms, Some(300_000));
        assert_eq!(scheduled.sample, limnium_core::DEFAULT_DRILL_SAMPLE);
        assert_eq!(DrillRequest::for_schedule(0).rpo_target_ms, None);
        assert_eq!(
            DrillRequest::for_schedule(86_400).rpo_target_ms,
            Some(86_400_000)
        );
    }

    #[test]
    fn mock_client_cannot_search_diff_or_drill_offline() {
        let client = MockClient;
        let query = SearchQuery {
            query: "thesis".to_string(),
            ..SearchQuery::default()
        };
        assert!(client.search(&query).is_none());
        assert!(client.path_history("docs/thesis.ch", None, None).is_none());
        assert!(client.diff(1, 2, Some("docs/thesis.ch")).is_none());
        assert!(client
            .restore_version(1, "docs/thesis.ch", Path::new("/tmp/preview"), true)
            .is_none());
        assert!(client.run_drill(&DrillRequest::default()).is_none());
    }

    #[test]
    fn space_and_duplicates_request_defaults_match_cli_and_core() {
        let scan = SpaceScanRequest::default();
        assert!(scan.path.is_empty());
        assert_eq!(scan.summary_depth, None);
        assert_eq!(scan.top, limnium_core::space::DEFAULT_TOP);
        assert_eq!(scan.max_depth, None);
        assert_eq!(scan.max_entries, None);

        let reclaim = ReclaimRequest::default();
        assert!(reclaim.retention.is_empty(), "empty policy keeps all");
        assert!(reclaim.source.is_none());
        assert!(reclaim.candidates.is_empty());
        assert!(reclaim.tier_policy.is_none());
        assert_eq!(reclaim.free_bytes, None);
        assert_eq!(reclaim.capacity_bytes, None);
        assert_eq!(reclaim.growth_window, None);

        let dups = DuplicatesScanRequest::default();
        assert!(dups.paths.is_empty());
        assert!(!dups.from_snapshots);
        assert!(!dups.include_snapshots);
        assert!(dups.seqs.is_empty());
        assert!((dups.min_jaccard - limnium_core::duplicates::DEFAULT_MIN_JACCARD).abs() < 1e-12);
        assert_eq!(dups.chunk_kb, None);
        assert_eq!(dups.min_file_size, 0);
        assert_eq!(dups.max_file_size, None);
        assert!(dups.extensions.is_empty());
        assert!(dups.perceptual);
        assert_eq!(
            dups.perceptual_max_distance,
            limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE
        );
        assert_eq!(dups.max_files, None);
        assert!(!dups.only_exact);
        assert_eq!(dups.top_clusters, None);
    }

    #[test]
    fn mock_client_cannot_scan_space_or_duplicates_offline() {
        let client = MockClient;
        assert!(client.space_scan(&SpaceScanRequest::default()).is_none());
        assert!(client.space_history(None, None).is_none());
        assert!(client.space_diff(1, 2, None, 20).is_none());
        assert!(client.space_snapshot(None, None, 20).is_none());
        assert!(client.space_reclaim(&ReclaimRequest::default()).is_none());
        assert!(client
            .duplicates_scan(&DuplicatesScanRequest::default())
            .is_none());
    }
}

#[cfg(test)]
mod i18n_integration_tests {
    use super::*;

    #[test]
    fn localized_screen_metadata_is_present_in_every_locale() {
        for locale in Locale::ALL {
            for screen in Screen::ALL {
                let label = screen.label_localized(locale);
                let subtitle = screen.subtitle_localized(locale);
                assert!(!label.is_empty(), "{screen:?} {locale:?}");
                assert!(!subtitle.is_empty(), "{screen:?} {locale:?}");
            }
        }
        assert_eq!(Screen::Policy.label_localized(Locale::En), "Policy");
        assert_eq!(Screen::Policy.label_localized(Locale::De), "Richtlinie");
        assert_eq!(Screen::Policy.label_localized(Locale::Ja), "ポリシー");
        assert_eq!(Screen::Restore.label_localized(Locale::ZhHant), "還原");
    }

    #[test]
    fn unknown_locale_keys_fall_back_deterministically() {
        assert_eq!(
            limnium_cli::i18n::tr(Locale::De, "not.a.real.key"),
            "not.a.real.key"
        );
        assert_eq!(
            limnium_cli::i18n::lookup_with_source(Locale::De, "not.a.real.key").1,
            limnium_cli::i18n::LookupSource::Missing
        );
    }

    #[test]
    fn backup_sentence_is_localized_and_matches_english() {
        let mut status = VaultStatus::offline();
        assert_eq!(
            status.backup_sentence_localized(Locale::En),
            "Backing up now · snapshot running"
        );
        status.backup_progress = Some(limnium_core::SnapshotProgress {
            files_done: 4_213,
            files_total: 18_002,
            bytes_done: 10,
            bytes_total: 100,
        });
        assert_eq!(
            status.backup_sentence_localized(Locale::En),
            "Backing up · 4,213 / 18,002 files"
        );
        let german = status.backup_sentence_localized(Locale::De);
        assert!(german.contains("4,213"), "{german}");
        assert!(german.contains("18,002"), "{german}");
        assert_ne!(german, status.backup_sentence_localized(Locale::En));
    }
}
