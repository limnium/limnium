//! View-model types and the client seam.
//!
//! IPC-first law: the GUI never implements vault logic. Every screen
//! consumes a [`VaultClient`]: [`crate::client::DaemonClient`] serves
//! live daemon IPC, and [`MockClient`] serves deterministic fixtures
//! only when the daemon is unreachable — labelled as sample data.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use limnium_cli::config::{CloudSyncSchedule, DaemonConfig};
use limnium_cli::i18n::{self, keys as i18n_keys, Locale};
use limnium_core::ai::{AiAskReport, AiDuplicateReviewReport, AiTestReport};
use limnium_core::azure::{
    AzureCredentialRef, AzureTransport, DEFAULT_MAX_ATTEMPTS as AZURE_DEFAULT_MAX_ATTEMPTS,
    DEFAULT_RETRY_DELAY_MS as AZURE_DEFAULT_RETRY_DELAY_MS,
};
use limnium_core::cost::StorageClass;
use limnium_core::dropbox::DropboxTransport;
use limnium_core::duplicates::{DuplicatePolicy, DuplicateReport, SelectedCleanup};
use limnium_core::gcs::{
    GcsCredentialRef, GcsTransport, DEFAULT_MAX_ATTEMPTS as GCS_DEFAULT_MAX_ATTEMPTS,
    DEFAULT_RETRY_DELAY_MS as GCS_DEFAULT_RETRY_DELAY_MS,
};
use limnium_core::gdrive::GoogleDriveTransport;
use limnium_core::onedrive::OneDriveTransport;
use limnium_core::organize::{
    OrganizeApplyReport, OrganizePlan, OrganizePlanReport, OrganizeUndoReport,
};
use limnium_core::provider_route::{ProviderEndpoint, ProviderTransport, ProviderUsage};
use limnium_core::s3::{
    S3CredentialRef, S3Transport, DEFAULT_MAX_ATTEMPTS as S3_DEFAULT_MAX_ATTEMPTS,
    DEFAULT_MULTIPART_THRESHOLD, DEFAULT_PART_SIZE, DEFAULT_REGION,
    DEFAULT_RETRY_DELAY_MS as S3_DEFAULT_RETRY_DELAY_MS,
};
use limnium_core::search::{PathHistoryReport, SearchQuery, SearchReport};
use limnium_core::sftp::{
    SftpTransport, DEFAULT_MAX_ATTEMPTS as SFTP_DEFAULT_MAX_ATTEMPTS,
    DEFAULT_PORT as SFTP_DEFAULT_PORT, DEFAULT_RETRY_DELAY_MS as SFTP_DEFAULT_RETRY_DELAY_MS,
};
use limnium_core::smb::{
    SmbTransport, DEFAULT_MAX_ATTEMPTS as SMB_DEFAULT_MAX_ATTEMPTS,
    DEFAULT_PORT as SMB_DEFAULT_PORT, DEFAULT_RETRY_DELAY_MS as SMB_DEFAULT_RETRY_DELAY_MS,
};
use limnium_core::space::{
    CleanupCandidate, CleanupExecuteReport, CleanupPlan, HistoryReport, ReclaimReport,
    SpaceScanReport, TimeTravelReport,
};
use limnium_core::webdav_client::{
    WebDavCredentialRef, WebDavTransport, DEFAULT_MAX_ATTEMPTS as DAV_DEFAULT_MAX_ATTEMPTS,
    DEFAULT_RETRY_DELAY_MS as DAV_DEFAULT_RETRY_DELAY_MS,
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
#[allow(clippy::struct_excessive_bools)]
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
    /// Scheduled snapshot cycles are paused by the user
    /// (`limnium schedule --pause` / menu-bar Pause). Manual backups
    /// still run.
    pub schedule_paused: bool,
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
            schedule_paused: false,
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
    /// Per-source exclusion rules (#157).
    pub exclusions: limnium_core::exclusions::ExclusionRules,
}

/// The daemon's schedule config as the Settings screen shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScheduleInfo {
    pub rpo_secs: u64,
    pub sources: Vec<SourceConfig>,
    pub retention: Option<String>,
    pub power_policy: String,
    pub signing_key: Option<String>,
    /// Global exclusion rules applied to every source (#157).
    pub exclusions: limnium_core::exclusions::ExclusionRules,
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

/// Provider backend kinds the Settings provider form can configure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    LocalDir,
    Http,
    S3,
    Gcs,
    Azure,
    WebDav,
    Dropbox,
    GoogleDrive,
    OneDrive,
    Sftp,
    Smb,
}

impl ProviderKind {
    pub const ALL: [ProviderKind; 11] = [
        ProviderKind::LocalDir,
        ProviderKind::Http,
        ProviderKind::S3,
        ProviderKind::Gcs,
        ProviderKind::Azure,
        ProviderKind::WebDav,
        ProviderKind::Dropbox,
        ProviderKind::GoogleDrive,
        ProviderKind::OneDrive,
        ProviderKind::Sftp,
        ProviderKind::Smb,
    ];

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            ProviderKind::LocalDir => "Local directory",
            ProviderKind::Http => "HTTP range (read-only)",
            ProviderKind::S3 => "S3-compatible",
            ProviderKind::Gcs => "Google Cloud Storage",
            ProviderKind::Azure => "Azure Blob Storage",
            ProviderKind::WebDav => "WebDAV",
            ProviderKind::Dropbox => "Dropbox",
            ProviderKind::GoogleDrive => "Google Drive",
            ProviderKind::OneDrive => "OneDrive",
            ProviderKind::Sftp => "SFTP",
            ProviderKind::Smb => "SMB",
        }
    }

    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            ProviderKind::LocalDir => "local-dir",
            ProviderKind::Http => "http",
            ProviderKind::S3 => "s3",
            ProviderKind::Gcs => "gcs",
            ProviderKind::Azure => "azure",
            ProviderKind::WebDav => "webdav",
            ProviderKind::Dropbox => "dropbox",
            ProviderKind::GoogleDrive => "google-drive",
            ProviderKind::OneDrive => "onedrive",
            ProviderKind::Sftp => "sftp",
            ProviderKind::Smb => "smb",
        }
    }
}

/// Every editable field of the provider form (one active text input at a
/// time in the Settings UI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderField {
    Id,
    Path,
    BaseUrl,
    Endpoint,
    Bucket,
    Prefix,
    Region,
    AccessKeyEnv,
    SecretKeyEnv,
    SessionTokenEnv,
    UsernameEnv,
    PasswordEnv,
    CredentialsFile,
    CredentialsProfile,
    TokenRef,
    ClientId,
    ClientSecretRef,
    SftpHost,
    SftpPort,
    SftpUsername,
    SftpPasswordRef,
    SftpKeyRef,
    SftpKeyPassphraseRef,
    SftpHostKeyFingerprint,
    SftpKnownHostsRef,
    SftpConfigRef,
    SftpHostAlias,
    SftpProxyJump,
    SmbHost,
    SmbPort,
    SmbShare,
    SmbUsername,
    SmbPasswordRef,
    SmbDomain,
    TlsCaFile,
    TlsClientCert,
    TlsClientKey,
    CredentialsRef,
    SubjectTokenRef,
    NativeStorageClass,
    AzureAccount,
    AzureAuthMode,
    AzureTenantId,
    AzureClientId,
    AzureClientSecretRef,
    AzureSasRef,
    LatencyMs,
}

/// Settings → Providers setup form. Credentials are credential references
/// (`env:VAR`, `file:PATH`, `keychain:SERVICE/ACCOUNT`), bare environment
/// variable names, a credentials-file path, or an OAuth token-file
/// reference (`file:PATH`) only — raw secrets are never fields of this
/// struct and never leave the app.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ProviderForm {
    pub id: String,
    pub kind: ProviderKind,
    pub path: String,
    pub base_url: String,
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub access_key_env: String,
    pub secret_key_env: String,
    pub session_token_env: String,
    pub username_env: String,
    pub password_env: String,
    pub credentials_file: String,
    pub credentials_profile: String,
    /// OAuth token-file reference (`file:PATH`), never a raw token.
    pub token_ref: String,
    /// OAuth client id (not a secret).
    pub client_id: String,
    /// OAuth client-secret reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`).
    pub client_secret_ref: String,
    /// SFTP host name or IP address.
    pub sftp_host: String,
    /// SFTP port (default 22).
    pub sftp_port: String,
    /// SFTP user name.
    pub sftp_username: String,
    /// SFTP password reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`), never a raw password. Also answers
    /// keyboard-interactive prompts when offered.
    pub sftp_password_ref: String,
    /// SFTP private key reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`): `ssh-ed25519`,
    /// `ecdsa-sha2-nistp256`/`nistp384`, or `ssh-rsa`.
    pub sftp_key_ref: String,
    /// SFTP private key passphrase reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`).
    pub sftp_key_passphrase_ref: String,
    /// Expected SFTP host key fingerprint (`SHA256:<base64>`, any key type).
    pub sftp_host_key_fingerprint: String,
    /// SFTP `known_hosts` reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`; plain or hashed `|1|...` entries,
    /// wildcards, negation, `@revoked`).
    pub sftp_known_hosts_ref: String,
    /// SFTP OpenSSH config reference (`env:VAR` or `file:PATH`).
    pub sftp_config_ref: String,
    /// SFTP SSH config host alias resolved through `sftp_config_ref`.
    pub sftp_host_alias: String,
    /// SFTP `ProxyJump` hop chain (`[user@]host[:port]`, comma-separated).
    pub sftp_proxy_jump: String,
    /// Optional PEM CA certificate file for `https://` HTTP range
    /// endpoints (private/enterprise CA).
    pub tls_ca_file: String,
    /// Optional PEM client certificate chain for `https://` HTTP range
    /// endpoints (mTLS; paired with `tls_client_key`).
    pub tls_client_cert: String,
    /// Optional PEM client private key path matching `tls_client_cert`
    /// (only the path is stored; never key contents).
    pub tls_client_key: String,
    /// Authenticate with keys from a local ssh-agent (`SSH_AUTH_SOCK`
    /// on Unix; `\\.\pipe\openssh-ssh-agent` on Windows).
    pub sftp_agent: bool,
    /// SMB host name or IP address.
    pub smb_host: String,
    /// SMB port (default 445).
    pub smb_port: String,
    /// SMB share name.
    pub smb_share: String,
    /// SMB account user name.
    pub smb_username: String,
    /// SMB password reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`), never a raw password.
    pub smb_password_ref: String,
    /// Optional NetBIOS/NT domain for NTLM authentication.
    pub smb_domain: String,
    /// Refuse a guest/anonymous (unsigned) session (default true).
    pub smb_require_signing: bool,
    /// Require SMB 3 encryption on the negotiated share/session.
    pub smb_require_encryption: bool,
    pub latency_ms: String,
    /// `default` (empty), `hot`, `warm`, or `cold`.
    pub storage_class: String,
    /// GCS credential reference (service-account/external-account JSON).
    pub credentials_ref: String,
    /// GCS external-account subject-token reference.
    pub subject_token_ref: String,
    /// Provider-native storage class (`STANDARD_IA`, `NEARLINE`, `Cool`, ...).
    pub native_storage_class: String,
    /// Azure storage account name.
    pub azure_account: String,
    /// Azure auth mode (`oauth2` or `sas`).
    pub azure_auth_mode: String,
    /// Azure Entra ID tenant id.
    pub azure_tenant_id: String,
    /// Azure Entra ID client id.
    pub azure_client_id: String,
    /// Azure client-secret credential reference.
    pub azure_client_secret_ref: String,
    /// Azure SAS credential reference.
    pub azure_sas_ref: String,
    pub allow_archive: bool,
}

impl Default for ProviderForm {
    fn default() -> Self {
        let s3 = S3CredentialRef::default();
        let dav = WebDavCredentialRef::default();
        let gcs = GcsCredentialRef::default();
        let azure = AzureCredentialRef::default();
        Self {
            id: String::new(),
            kind: ProviderKind::LocalDir,
            path: String::new(),
            base_url: String::new(),
            endpoint: String::new(),
            bucket: String::new(),
            prefix: String::new(),
            region: DEFAULT_REGION.to_string(),
            access_key_env: s3.access_key_env,
            secret_key_env: s3.secret_key_env,
            session_token_env: String::new(),
            username_env: dav.username_env,
            password_env: dav.password_env,
            credentials_file: String::new(),
            credentials_profile: String::new(),
            token_ref: String::new(),
            client_id: String::new(),
            client_secret_ref: String::new(),
            sftp_host: String::new(),
            sftp_port: SFTP_DEFAULT_PORT.to_string(),
            sftp_username: String::new(),
            sftp_password_ref: String::new(),
            sftp_key_ref: String::new(),
            sftp_key_passphrase_ref: String::new(),
            sftp_host_key_fingerprint: String::new(),
            sftp_known_hosts_ref: String::new(),
            sftp_config_ref: String::new(),
            sftp_host_alias: String::new(),
            sftp_proxy_jump: String::new(),
            tls_ca_file: String::new(),
            tls_client_cert: String::new(),
            tls_client_key: String::new(),
            sftp_agent: false,
            smb_host: String::new(),
            smb_port: SMB_DEFAULT_PORT.to_string(),
            smb_share: String::new(),
            smb_username: String::new(),
            smb_password_ref: String::new(),
            smb_domain: String::new(),
            smb_require_signing: true,
            smb_require_encryption: false,
            latency_ms: "0".to_string(),
            storage_class: String::new(),
            credentials_ref: gcs.credentials_ref,
            subject_token_ref: String::new(),
            native_storage_class: String::new(),
            azure_account: String::new(),
            azure_auth_mode: azure.mode,
            azure_tenant_id: String::new(),
            azure_client_id: String::new(),
            azure_client_secret_ref: String::new(),
            azure_sas_ref: String::new(),
            allow_archive: false,
        }
    }
}

impl ProviderForm {
    #[must_use]
    pub fn field(&self, field: ProviderField) -> &str {
        match field {
            ProviderField::Id => &self.id,
            ProviderField::Path => &self.path,
            ProviderField::BaseUrl => &self.base_url,
            ProviderField::Endpoint => &self.endpoint,
            ProviderField::Bucket => &self.bucket,
            ProviderField::Prefix => &self.prefix,
            ProviderField::Region => &self.region,
            ProviderField::AccessKeyEnv => &self.access_key_env,
            ProviderField::SecretKeyEnv => &self.secret_key_env,
            ProviderField::SessionTokenEnv => &self.session_token_env,
            ProviderField::UsernameEnv => &self.username_env,
            ProviderField::PasswordEnv => &self.password_env,
            ProviderField::CredentialsFile => &self.credentials_file,
            ProviderField::CredentialsProfile => &self.credentials_profile,
            ProviderField::TokenRef => &self.token_ref,
            ProviderField::ClientId => &self.client_id,
            ProviderField::ClientSecretRef => &self.client_secret_ref,
            ProviderField::SftpHost => &self.sftp_host,
            ProviderField::SftpPort => &self.sftp_port,
            ProviderField::SftpUsername => &self.sftp_username,
            ProviderField::SftpPasswordRef => &self.sftp_password_ref,
            ProviderField::SftpKeyRef => &self.sftp_key_ref,
            ProviderField::SftpKeyPassphraseRef => &self.sftp_key_passphrase_ref,
            ProviderField::SftpHostKeyFingerprint => &self.sftp_host_key_fingerprint,
            ProviderField::SftpKnownHostsRef => &self.sftp_known_hosts_ref,
            ProviderField::SftpConfigRef => &self.sftp_config_ref,
            ProviderField::SftpHostAlias => &self.sftp_host_alias,
            ProviderField::SftpProxyJump => &self.sftp_proxy_jump,
            ProviderField::SmbHost => &self.smb_host,
            ProviderField::SmbPort => &self.smb_port,
            ProviderField::SmbShare => &self.smb_share,
            ProviderField::SmbUsername => &self.smb_username,
            ProviderField::SmbPasswordRef => &self.smb_password_ref,
            ProviderField::SmbDomain => &self.smb_domain,
            ProviderField::TlsCaFile => &self.tls_ca_file,
            ProviderField::TlsClientCert => &self.tls_client_cert,
            ProviderField::TlsClientKey => &self.tls_client_key,
            ProviderField::CredentialsRef => &self.credentials_ref,
            ProviderField::SubjectTokenRef => &self.subject_token_ref,
            ProviderField::NativeStorageClass => &self.native_storage_class,
            ProviderField::AzureAccount => &self.azure_account,
            ProviderField::AzureAuthMode => &self.azure_auth_mode,
            ProviderField::AzureTenantId => &self.azure_tenant_id,
            ProviderField::AzureClientId => &self.azure_client_id,
            ProviderField::AzureClientSecretRef => &self.azure_client_secret_ref,
            ProviderField::AzureSasRef => &self.azure_sas_ref,
            ProviderField::LatencyMs => &self.latency_ms,
        }
    }

    pub fn field_mut(&mut self, field: ProviderField) -> &mut String {
        match field {
            ProviderField::Id => &mut self.id,
            ProviderField::Path => &mut self.path,
            ProviderField::BaseUrl => &mut self.base_url,
            ProviderField::Endpoint => &mut self.endpoint,
            ProviderField::Bucket => &mut self.bucket,
            ProviderField::Prefix => &mut self.prefix,
            ProviderField::Region => &mut self.region,
            ProviderField::AccessKeyEnv => &mut self.access_key_env,
            ProviderField::SecretKeyEnv => &mut self.secret_key_env,
            ProviderField::SessionTokenEnv => &mut self.session_token_env,
            ProviderField::UsernameEnv => &mut self.username_env,
            ProviderField::PasswordEnv => &mut self.password_env,
            ProviderField::CredentialsFile => &mut self.credentials_file,
            ProviderField::CredentialsProfile => &mut self.credentials_profile,
            ProviderField::TokenRef => &mut self.token_ref,
            ProviderField::ClientId => &mut self.client_id,
            ProviderField::ClientSecretRef => &mut self.client_secret_ref,
            ProviderField::SftpHost => &mut self.sftp_host,
            ProviderField::SftpPort => &mut self.sftp_port,
            ProviderField::SftpUsername => &mut self.sftp_username,
            ProviderField::SftpPasswordRef => &mut self.sftp_password_ref,
            ProviderField::SftpKeyRef => &mut self.sftp_key_ref,
            ProviderField::SftpKeyPassphraseRef => &mut self.sftp_key_passphrase_ref,
            ProviderField::SftpHostKeyFingerprint => &mut self.sftp_host_key_fingerprint,
            ProviderField::SftpKnownHostsRef => &mut self.sftp_known_hosts_ref,
            ProviderField::SftpConfigRef => &mut self.sftp_config_ref,
            ProviderField::SftpHostAlias => &mut self.sftp_host_alias,
            ProviderField::SftpProxyJump => &mut self.sftp_proxy_jump,
            ProviderField::SmbHost => &mut self.smb_host,
            ProviderField::SmbPort => &mut self.smb_port,
            ProviderField::SmbShare => &mut self.smb_share,
            ProviderField::SmbUsername => &mut self.smb_username,
            ProviderField::SmbPasswordRef => &mut self.smb_password_ref,
            ProviderField::SmbDomain => &mut self.smb_domain,
            ProviderField::TlsCaFile => &mut self.tls_ca_file,
            ProviderField::TlsClientCert => &mut self.tls_client_cert,
            ProviderField::TlsClientKey => &mut self.tls_client_key,
            ProviderField::CredentialsRef => &mut self.credentials_ref,
            ProviderField::SubjectTokenRef => &mut self.subject_token_ref,
            ProviderField::NativeStorageClass => &mut self.native_storage_class,
            ProviderField::AzureAccount => &mut self.azure_account,
            ProviderField::AzureAuthMode => &mut self.azure_auth_mode,
            ProviderField::AzureTenantId => &mut self.azure_tenant_id,
            ProviderField::AzureClientId => &mut self.azure_client_id,
            ProviderField::AzureClientSecretRef => &mut self.azure_client_secret_ref,
            ProviderField::AzureSasRef => &mut self.azure_sas_ref,
            ProviderField::LatencyMs => &mut self.latency_ms,
        }
    }

    /// Populate the form from an existing provider endpoint (Edit).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn from_endpoint(endpoint: &ProviderEndpoint) -> Self {
        let mut form = Self {
            id: endpoint.id.clone(),
            latency_ms: endpoint.latency_ms.to_string(),
            storage_class: endpoint
                .storage_class
                .map_or_else(String::new, |class| class.as_str().to_string()),
            ..Self::default()
        };
        match &endpoint.transport {
            ProviderTransport::LocalDir { root } => {
                form.kind = ProviderKind::LocalDir;
                form.path = root.display().to_string();
            }
            ProviderTransport::Http {
                base_url,
                ca_file,
                client_cert,
                client_key,
            } => {
                form.kind = ProviderKind::Http;
                form.base_url.clone_from(base_url);
                if let Some(path) = ca_file {
                    form.tls_ca_file = path.display().to_string();
                }
                if let Some(path) = client_cert {
                    form.tls_client_cert = path.display().to_string();
                }
                if let Some(path) = client_key {
                    form.tls_client_key = path.display().to_string();
                }
            }
            ProviderTransport::S3(s3) => {
                form.kind = ProviderKind::S3;
                form.endpoint.clone_from(&s3.endpoint);
                form.bucket.clone_from(&s3.bucket);
                form.prefix.clone_from(&s3.prefix);
                form.region.clone_from(&s3.region);
                form.access_key_env
                    .clone_from(&s3.credentials.access_key_env);
                form.secret_key_env
                    .clone_from(&s3.credentials.secret_key_env);
                if let Some(env) = &s3.credentials.session_token_env {
                    form.session_token_env.clone_from(env);
                }
                if let Some(path) = &s3.credentials.credentials_file {
                    form.credentials_file = path.display().to_string();
                }
                if let Some(profile) = &s3.credentials.profile {
                    form.credentials_profile.clone_from(profile);
                }
            }
            ProviderTransport::WebDav(dav) => {
                form.kind = ProviderKind::WebDav;
                form.endpoint.clone_from(&dav.endpoint);
                form.prefix.clone_from(&dav.prefix);
                form.username_env.clone_from(&dav.credentials.username_env);
                form.password_env.clone_from(&dav.credentials.password_env);
                if let Some(path) = &dav.credentials.credentials_file {
                    form.credentials_file = path.display().to_string();
                }
                if let Some(profile) = &dav.credentials.profile {
                    form.credentials_profile.clone_from(profile);
                }
            }
            ProviderTransport::Dropbox(dropbox) => {
                form.kind = ProviderKind::Dropbox;
                form.prefix.clone_from(&dropbox.prefix);
                form.token_ref.clone_from(&dropbox.token_ref);
                form.client_id.clone_from(&dropbox.client_id);
                if let Some(secret) = &dropbox.client_secret_ref {
                    form.client_secret_ref.clone_from(secret);
                }
            }
            ProviderTransport::GoogleDrive(drive) => {
                form.kind = ProviderKind::GoogleDrive;
                form.prefix.clone_from(&drive.prefix);
                form.token_ref.clone_from(&drive.token_ref);
                form.client_id.clone_from(&drive.client_id);
                if let Some(secret) = &drive.client_secret_ref {
                    form.client_secret_ref.clone_from(secret);
                }
            }
            ProviderTransport::OneDrive(onedrive) => {
                form.kind = ProviderKind::OneDrive;
                form.prefix.clone_from(&onedrive.prefix);
                form.token_ref.clone_from(&onedrive.token_ref);
                form.client_id.clone_from(&onedrive.client_id);
                if let Some(secret) = &onedrive.client_secret_ref {
                    form.client_secret_ref.clone_from(secret);
                }
            }
            ProviderTransport::Sftp(sftp) => {
                form.kind = ProviderKind::Sftp;
                form.sftp_host.clone_from(&sftp.host);
                form.sftp_port = sftp.port.to_string();
                form.sftp_username.clone_from(&sftp.username);
                form.prefix.clone_from(&sftp.prefix);
                if let Some(reference) = &sftp.password_ref {
                    form.sftp_password_ref.clone_from(reference);
                }
                if let Some(reference) = &sftp.key_ref {
                    form.sftp_key_ref.clone_from(reference);
                }
                if let Some(reference) = &sftp.key_passphrase_ref {
                    form.sftp_key_passphrase_ref.clone_from(reference);
                }
                if let Some(fingerprint) = &sftp.host_key_fingerprint {
                    form.sftp_host_key_fingerprint.clone_from(fingerprint);
                }
                if let Some(reference) = &sftp.known_hosts_ref {
                    form.sftp_known_hosts_ref.clone_from(reference);
                }
                if let Some(reference) = &sftp.config_ref {
                    form.sftp_config_ref.clone_from(reference);
                }
                if let Some(alias) = &sftp.host_alias {
                    form.sftp_host_alias.clone_from(alias);
                }
                if let Some(jump) = &sftp.proxy_jump {
                    form.sftp_proxy_jump.clone_from(jump);
                }
                form.sftp_agent = sftp.agent || sftp.agent_socket.is_some();
            }
            ProviderTransport::Smb(smb) => {
                form.kind = ProviderKind::Smb;
                form.smb_host.clone_from(&smb.host);
                form.smb_port = smb.port.to_string();
                form.smb_share.clone_from(&smb.share);
                form.smb_username.clone_from(&smb.username);
                form.smb_password_ref.clone_from(&smb.password_ref);
                if let Some(domain) = &smb.domain {
                    form.smb_domain.clone_from(domain);
                }
                form.prefix.clone_from(&smb.prefix);
                form.smb_require_signing = smb.require_signing;
                form.smb_require_encryption = smb.require_encryption;
            }
            ProviderTransport::Gcs(gcs) => {
                form.kind = ProviderKind::Gcs;
                form.endpoint.clone_from(&gcs.endpoint);
                form.bucket.clone_from(&gcs.bucket);
                form.prefix.clone_from(&gcs.prefix);
                form.credentials_ref
                    .clone_from(&gcs.credentials.credentials_ref);
                if let Some(subject) = &gcs.credentials.subject_token_ref {
                    form.subject_token_ref.clone_from(subject);
                }
                if let Some(class) = &gcs.storage_class {
                    form.native_storage_class.clone_from(class);
                }
            }
            ProviderTransport::Azure(azure) => {
                form.kind = ProviderKind::Azure;
                form.endpoint.clone_from(&azure.endpoint);
                form.azure_account.clone_from(&azure.account);
                form.bucket.clone_from(&azure.container);
                form.prefix.clone_from(&azure.prefix);
                form.native_storage_class = azure.storage_class.clone().unwrap_or_default();
                form.azure_auth_mode.clone_from(&azure.credentials.mode);
                if let Some(tenant) = &azure.credentials.tenant_id {
                    form.azure_tenant_id.clone_from(tenant);
                }
                if let Some(client) = &azure.credentials.client_id {
                    form.azure_client_id.clone_from(client);
                }
                if let Some(secret) = &azure.credentials.client_secret_ref {
                    form.azure_client_secret_ref.clone_from(secret);
                }
                if let Some(sas) = &azure.credentials.sas_ref {
                    form.azure_sas_ref.clone_from(sas);
                }
            }
        }
        form
    }

    /// Validate the form and construct the endpoint for `ProviderSet`.
    /// Credentials stay references (env names/file path) — never values.
    #[allow(clippy::too_many_lines)]
    pub fn build_endpoint(&self) -> Result<ProviderEndpoint, String> {
        let id = self.id.trim();
        if id.is_empty() {
            return Err("Provider id is required".to_string());
        }
        if id == "."
            || id == ".."
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(
                "Provider id may contain only letters, digits, '-', '_', and '.'".to_string(),
            );
        }
        let latency_ms = parse_latency(self.latency_ms.trim())?;
        let storage_class = match self.storage_class.trim().to_ascii_lowercase().as_str() {
            "" | "default" => None,
            text => Some(StorageClass::parse(text).ok_or_else(|| {
                format!("Unknown storage class `{text}` (use default, hot, warm, or cold)")
            })?),
        };
        let transport = match self.kind {
            ProviderKind::LocalDir => {
                let path = self.path.trim();
                if path.is_empty() {
                    return Err("Local directory path is required".to_string());
                }
                ProviderTransport::LocalDir {
                    root: std::path::PathBuf::from(path),
                }
            }
            ProviderKind::Http => {
                let url = self.base_url.trim();
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    return Err("HTTP base URL must start with http:// or https://".to_string());
                }
                let ca_file = optional_path(&self.tls_ca_file);
                let client_cert = optional_path(&self.tls_client_cert);
                let client_key = optional_path(&self.tls_client_key);
                if client_cert.is_some() != client_key.is_some() {
                    return Err(
                        "TLS client certificate and private key must be set together".to_string(),
                    );
                }
                if (ca_file.is_some() || client_cert.is_some()) && !url.starts_with("https://") {
                    return Err(
                        "HTTP provider TLS options require an https:// base URL".to_string()
                    );
                }
                ProviderTransport::Http {
                    base_url: url.to_string(),
                    ca_file,
                    client_cert,
                    client_key,
                }
            }
            ProviderKind::S3 => {
                let endpoint = self.endpoint.trim();
                if endpoint.is_empty() {
                    return Err("S3 endpoint URL is required".to_string());
                }
                let bucket = self.bucket.trim();
                if bucket.is_empty() {
                    return Err("S3 bucket name is required".to_string());
                }
                let credentials_file = optional_path(&self.credentials_file);
                let session_token_env = env_name(&self.session_token_env);
                let transport = S3Transport {
                    endpoint: endpoint.to_string(),
                    bucket: bucket.to_string(),
                    region: default_if_empty(&self.region, DEFAULT_REGION),
                    prefix: self.prefix.trim().to_string(),
                    path_style: true,
                    object_class: None,
                    credentials: S3CredentialRef {
                        access_key_env: default_if_empty(&self.access_key_env, "AWS_ACCESS_KEY_ID"),
                        secret_key_env: default_if_empty(
                            &self.secret_key_env,
                            "AWS_SECRET_ACCESS_KEY",
                        ),
                        session_token_env,
                        credentials_file,
                        profile: optional_trimmed(&self.credentials_profile),
                    },
                    max_attempts: S3_DEFAULT_MAX_ATTEMPTS,
                    retry_delay_ms: S3_DEFAULT_RETRY_DELAY_MS,
                    multipart_threshold: DEFAULT_MULTIPART_THRESHOLD,
                    part_size: DEFAULT_PART_SIZE,
                    restore: None,
                };
                transport.validate().map_err(|error| error.to_string())?;
                ProviderTransport::S3(transport)
            }
            ProviderKind::WebDav => {
                let endpoint = self.endpoint.trim();
                if endpoint.is_empty() {
                    return Err("WebDAV endpoint URL is required".to_string());
                }
                let transport = WebDavTransport {
                    endpoint: endpoint.to_string(),
                    prefix: self.prefix.trim().to_string(),
                    credentials: WebDavCredentialRef {
                        username_env: default_if_empty(&self.username_env, "WEBDAV_USERNAME"),
                        password_env: default_if_empty(&self.password_env, "WEBDAV_PASSWORD"),
                        credentials_file: optional_path(&self.credentials_file),
                        profile: optional_trimmed(&self.credentials_profile),
                    },
                    max_attempts: DAV_DEFAULT_MAX_ATTEMPTS,
                    retry_delay_ms: DAV_DEFAULT_RETRY_DELAY_MS,
                };
                transport.validate().map_err(|error| error.to_string())?;
                ProviderTransport::WebDav(transport)
            }
            ProviderKind::Dropbox => {
                let token_ref = self.token_ref.trim();
                if token_ref.is_empty() {
                    return Err("OAuth token reference (file:PATH) is required".to_string());
                }
                let client_id = self.client_id.trim();
                if client_id.is_empty() {
                    return Err("OAuth client id is required".to_string());
                }
                let mut transport = DropboxTransport::new(token_ref, client_id);
                transport.prefix = self.prefix.trim().to_string();
                transport.client_secret_ref = optional_trimmed(&self.client_secret_ref);
                transport.validate().map_err(|error| error.to_string())?;
                ProviderTransport::Dropbox(transport)
            }
            ProviderKind::GoogleDrive => {
                let token_ref = self.token_ref.trim();
                if token_ref.is_empty() {
                    return Err("OAuth token reference (file:PATH) is required".to_string());
                }
                let client_id = self.client_id.trim();
                if client_id.is_empty() {
                    return Err("OAuth client id is required".to_string());
                }
                let mut transport = GoogleDriveTransport::new(token_ref, client_id);
                transport.prefix = self.prefix.trim().to_string();
                transport.client_secret_ref = optional_trimmed(&self.client_secret_ref);
                transport.validate().map_err(|error| error.to_string())?;
                ProviderTransport::GoogleDrive(transport)
            }
            ProviderKind::OneDrive => {
                let token_ref = self.token_ref.trim();
                if token_ref.is_empty() {
                    return Err("OAuth token reference (file:PATH) is required".to_string());
                }
                let client_id = self.client_id.trim();
                if client_id.is_empty() {
                    return Err("OAuth client id is required".to_string());
                }
                let mut transport = OneDriveTransport::new(token_ref, client_id);
                transport.prefix = self.prefix.trim().to_string();
                transport.client_secret_ref = optional_trimmed(&self.client_secret_ref);
                transport.validate().map_err(|error| error.to_string())?;
                ProviderTransport::OneDrive(transport)
            }
            ProviderKind::Sftp => {
                let config_ref = optional_trimmed(&self.sftp_config_ref);
                let host_alias = optional_trimmed(&self.sftp_host_alias);
                if host_alias.is_some() && config_ref.is_none() {
                    return Err("SFTP host alias requires an SSH config reference".to_string());
                }
                let config = match &config_ref {
                    Some(reference) => Some(
                        limnium_core::ssh_config::load_config_ref(reference)
                            .map_err(|error| error.to_string())?,
                    ),
                    None => None,
                };
                let resolve_context = limnium_core::ssh_config::SshResolveContext {
                    user: optional_trimmed(&self.sftp_username),
                };
                let resolved = match (&config, &host_alias) {
                    (Some(config), Some(alias)) => Some(
                        config
                            .resolve_effective_with_context(alias, &resolve_context)
                            .map_err(|error| error.to_string())?,
                    ),
                    _ => None,
                };
                let host = if self.sftp_host.trim().is_empty() {
                    resolved
                        .as_ref()
                        .map(|resolved| resolved.hostname.clone())
                        .ok_or_else(|| "SFTP host is required".to_string())?
                } else {
                    self.sftp_host.trim().to_string()
                };
                let username = if self.sftp_username.trim().is_empty() {
                    resolved
                        .as_ref()
                        .and_then(|resolved| resolved.user.clone())
                        .ok_or_else(|| "SFTP username is required".to_string())?
                } else {
                    self.sftp_username.trim().to_string()
                };
                let port_text = self.sftp_port.trim();
                let port = if port_text.is_empty() {
                    resolved
                        .as_ref()
                        .map_or(SFTP_DEFAULT_PORT, |resolved| resolved.port)
                } else {
                    port_text
                        .parse::<u16>()
                        .map_err(|_| "SFTP port must be 1-65535".to_string())?
                };
                let mut transport = SftpTransport::new(host, username);
                transport.port = port;
                transport.prefix = self.prefix.trim().to_string();
                transport.password_ref = optional_trimmed(&self.sftp_password_ref);
                transport.key_ref = optional_trimmed(&self.sftp_key_ref);
                if transport.key_ref.is_none() {
                    if let Some(identity) = resolved
                        .as_ref()
                        .and_then(|resolved| resolved.identity_files.first())
                    {
                        transport.key_ref = Some(format!("file:{identity}"));
                    }
                }
                transport.key_passphrase_ref = optional_trimmed(&self.sftp_key_passphrase_ref);
                transport.host_key_fingerprint = optional_trimmed(&self.sftp_host_key_fingerprint);
                transport.known_hosts_ref = optional_trimmed(&self.sftp_known_hosts_ref);
                transport.config_ref = config_ref;
                transport.host_alias = host_alias;
                transport.proxy_jump = optional_trimmed(&self.sftp_proxy_jump).or_else(|| {
                    resolved.as_ref().and_then(|resolved| {
                        resolved.proxy_jump.as_deref().and_then(|value| {
                            let trimmed = value.trim();
                            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                                None
                            } else {
                                Some(trimmed.to_string())
                            }
                        })
                    })
                });
                transport.agent = self.sftp_agent;
                transport.max_attempts = SFTP_DEFAULT_MAX_ATTEMPTS;
                transport.retry_delay_ms = SFTP_DEFAULT_RETRY_DELAY_MS;
                transport.validate().map_err(|error| error.to_string())?;
                ProviderTransport::Sftp(transport)
            }
            ProviderKind::Smb => {
                let host = self.smb_host.trim();
                if host.is_empty() {
                    return Err("SMB host is required".to_string());
                }
                let share = self.smb_share.trim();
                if share.is_empty() {
                    return Err("SMB share is required".to_string());
                }
                let username = self.smb_username.trim();
                if username.is_empty() {
                    return Err("SMB username is required".to_string());
                }
                let password_ref = self.smb_password_ref.trim();
                if password_ref.is_empty() {
                    return Err("SMB password reference (env:VAR, file:PATH, or \
                         keychain:SERVICE/ACCOUNT) is required"
                        .to_string());
                }
                let port_text = self.smb_port.trim();
                let port = if port_text.is_empty() {
                    SMB_DEFAULT_PORT
                } else {
                    port_text
                        .parse::<u16>()
                        .map_err(|_| "SMB port must be 1-65535".to_string())?
                };
                let mut transport = SmbTransport::new(host, share, username, password_ref);
                transport.port = port;
                transport.domain = optional_trimmed(&self.smb_domain);
                transport.prefix = self.prefix.trim().to_string();
                transport.require_signing = self.smb_require_signing;
                transport.require_encryption = self.smb_require_encryption;
                transport.max_attempts = SMB_DEFAULT_MAX_ATTEMPTS;
                transport.retry_delay_ms = SMB_DEFAULT_RETRY_DELAY_MS;
                transport.validate().map_err(|error| error.to_string())?;
                ProviderTransport::Smb(transport)
            }
            ProviderKind::Gcs => {
                let bucket = self.bucket.trim();
                if bucket.is_empty() {
                    return Err("GCS bucket name is required".to_string());
                }
                let mut transport = GcsTransport::new(bucket);
                let endpoint = self.endpoint.trim();
                if !endpoint.is_empty() {
                    transport.endpoint = endpoint.to_string();
                }
                transport.prefix = self.prefix.trim().to_string();
                let storage_class = self.native_storage_class.trim();
                if !storage_class.is_empty() {
                    transport.storage_class = Some(storage_class.to_string());
                }
                transport.credentials = GcsCredentialRef {
                    credentials_ref: default_if_empty(
                        &self.credentials_ref,
                        "env:GOOGLE_APPLICATION_CREDENTIALS",
                    ),
                    subject_token_ref: optional_trimmed(&self.subject_token_ref),
                    ..GcsCredentialRef::default()
                };
                transport.max_attempts = GCS_DEFAULT_MAX_ATTEMPTS;
                transport.retry_delay_ms = GCS_DEFAULT_RETRY_DELAY_MS;
                transport.validate().map_err(|error| error.to_string())?;
                ProviderTransport::Gcs(transport)
            }
            ProviderKind::Azure => {
                let account = self.azure_account.trim();
                if account.is_empty() {
                    return Err("Azure storage account is required".to_string());
                }
                let container = self.bucket.trim();
                if container.is_empty() {
                    return Err("Azure container name is required".to_string());
                }
                let mut transport = AzureTransport::new(account, container);
                let endpoint = self.endpoint.trim();
                if !endpoint.is_empty() {
                    transport.endpoint = endpoint.to_string();
                }
                transport.prefix = self.prefix.trim().to_string();
                let storage_class = self.native_storage_class.trim();
                if !storage_class.is_empty() {
                    transport.storage_class = Some(storage_class.to_string());
                }
                transport.credentials = AzureCredentialRef {
                    mode: default_if_empty(&self.azure_auth_mode, "oauth2"),
                    tenant_id: optional_trimmed(&self.azure_tenant_id),
                    client_id: optional_trimmed(&self.azure_client_id),
                    client_secret_ref: optional_trimmed(&self.azure_client_secret_ref),
                    sas_ref: optional_trimmed(&self.azure_sas_ref),
                    ..AzureCredentialRef::default()
                };
                transport.max_attempts = AZURE_DEFAULT_MAX_ATTEMPTS;
                transport.retry_delay_ms = AZURE_DEFAULT_RETRY_DELAY_MS;
                transport.validate().map_err(|error| error.to_string())?;
                ProviderTransport::Azure(transport)
            }
        };
        Ok(ProviderEndpoint {
            id: id.to_string(),
            transport,
            latency_ms,
            storage_class,
        })
    }
}

fn parse_latency(text: &str) -> Result<u32, String> {
    if text.is_empty() {
        return Ok(0);
    }
    text.parse::<u32>()
        .map_err(|_| "Latency must be a whole number of milliseconds".to_string())
}

fn default_if_empty(value: &str, default: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        default.to_string()
    } else {
        trimmed.to_string()
    }
}

fn optional_trimmed(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn optional_path(value: &str) -> Option<std::path::PathBuf> {
    optional_trimmed(value).map(std::path::PathBuf::from)
}

fn env_name(value: &str) -> Option<String> {
    optional_trimmed(value)
}

/// One configured provider endpoint as the Settings screen shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderEntry {
    pub endpoint: ProviderEndpoint,
    /// `local-dir`, `http`, `s3`, or `webdav`.
    pub kind: String,
    /// Human location (root, URL, or endpoint).
    pub location: String,
    /// Extra detail such as bucket/region/prefix.
    pub detail: String,
    /// Credential reference summary — env variable names or file path
    /// only, never secret values.
    pub credential_summary: String,
}

impl ProviderEntry {
    #[must_use]
    pub fn id(&self) -> &str {
        &self.endpoint.id
    }
}

/// Cloud-sync schedule + provider view parsed from `Request::ProviderList`.
#[derive(Debug, Clone, Default)]
pub struct ProvidersView {
    pub providers: Vec<ProviderEntry>,
    pub allow_archive: bool,
    pub stats: BTreeMap<String, ProviderUsage>,
    pub cloud_sync: Option<CloudSyncSchedule>,
}

/// Update payload for `Request::CloudSyncSchedule` (Settings UI).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct CloudSyncScheduleUpdate {
    pub enabled: bool,
    pub providers: Vec<String>,
    pub max_objects_per_run: Option<usize>,
    pub bytes_per_second: Option<u64>,
    pub resume: bool,
    pub allow_archive: bool,
}

impl CloudSyncScheduleUpdate {
    /// Update from an existing schedule, preserving its bounds.
    #[must_use]
    pub fn from_schedule(schedule: &CloudSyncSchedule) -> Self {
        Self {
            enabled: schedule.enabled,
            providers: schedule.providers.clone(),
            max_objects_per_run: schedule.max_objects_per_run,
            bytes_per_second: schedule.bytes_per_second,
            resume: schedule.resume,
            allow_archive: schedule.allow_archive,
        }
    }
}

/// Parse one provider endpoint JSON object into a display entry.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn provider_entry_from_value(value: &serde_json::Value) -> Option<ProviderEntry> {
    let endpoint: ProviderEndpoint = serde_json::from_value(value.clone()).ok()?;
    let (kind, location, detail, credential_summary) = match &endpoint.transport {
        ProviderTransport::LocalDir { root } => (
            "local-dir".to_string(),
            root.display().to_string(),
            String::new(),
            String::new(),
        ),
        ProviderTransport::Http { base_url, .. } => (
            "http".to_string(),
            base_url.clone(),
            "read-only".to_string(),
            String::new(),
        ),
        ProviderTransport::S3(s3) => (
            "s3".to_string(),
            s3.endpoint.clone(),
            format!(
                "bucket {} · prefix {} · region {}",
                s3.bucket,
                if s3.prefix.is_empty() {
                    "—"
                } else {
                    &s3.prefix
                },
                s3.region
            ),
            s3_credential_summary(&s3.credentials),
        ),
        ProviderTransport::WebDav(dav) => (
            "webdav".to_string(),
            dav.endpoint.clone(),
            format!(
                "prefix {}",
                if dav.prefix.is_empty() {
                    "—"
                } else {
                    &dav.prefix
                }
            ),
            dav_credential_summary(&dav.credentials),
        ),
        ProviderTransport::Dropbox(dropbox) => (
            "dropbox".to_string(),
            dropbox.api_base.clone(),
            format!(
                "prefix {}",
                if dropbox.prefix.is_empty() {
                    "—"
                } else {
                    &dropbox.prefix
                }
            ),
            oauth_credential_summary(&dropbox.token_ref, dropbox.client_secret_ref.as_deref()),
        ),
        ProviderTransport::GoogleDrive(drive) => (
            "google-drive".to_string(),
            drive.drive_base.clone(),
            format!(
                "prefix {}",
                if drive.prefix.is_empty() {
                    "—"
                } else {
                    &drive.prefix
                }
            ),
            oauth_credential_summary(&drive.token_ref, drive.client_secret_ref.as_deref()),
        ),
        ProviderTransport::OneDrive(onedrive) => (
            "onedrive".to_string(),
            onedrive.graph_base.clone(),
            format!(
                "prefix {}",
                if onedrive.prefix.is_empty() {
                    "—"
                } else {
                    &onedrive.prefix
                }
            ),
            oauth_credential_summary(&onedrive.token_ref, onedrive.client_secret_ref.as_deref()),
        ),
        ProviderTransport::Sftp(sftp) => (
            "sftp".to_string(),
            format!("{}@{}:{}", sftp.username, sftp.host, sftp.port),
            format!(
                "prefix {}",
                if sftp.prefix.is_empty() {
                    "—"
                } else {
                    &sftp.prefix
                }
            ),
            sftp_credential_summary(sftp),
        ),
        ProviderTransport::Smb(smb) => (
            "smb".to_string(),
            format!(
                "{}@{}:{} (share {})",
                smb.username, smb.host, smb.port, smb.share
            ),
            format!(
                "prefix {}",
                if smb.prefix.is_empty() {
                    "—"
                } else {
                    &smb.prefix
                }
            ),
            smb_credential_summary(smb),
        ),
        ProviderTransport::Gcs(gcs) => (
            "gcs".to_string(),
            gcs.endpoint.clone(),
            format!(
                "bucket {} · prefix {}",
                gcs.bucket,
                if gcs.prefix.is_empty() {
                    "—"
                } else {
                    &gcs.prefix
                }
            ),
            format!("ref {}", gcs.credentials.credentials_ref),
        ),
        ProviderTransport::Azure(azure) => (
            "azure".to_string(),
            azure.endpoint.clone(),
            format!(
                "account {} · container {} · prefix {}",
                azure.account,
                azure.container,
                if azure.prefix.is_empty() {
                    "—"
                } else {
                    &azure.prefix
                }
            ),
            format!(
                "{} {}",
                azure.credentials.normalized_mode(),
                azure
                    .credentials
                    .client_secret_ref
                    .as_deref()
                    .or(azure.credentials.sas_ref.as_deref())
                    .unwrap_or("(no credential reference)")
            ),
        ),
    };
    Some(ProviderEntry {
        endpoint,
        kind,
        location,
        detail,
        credential_summary,
    })
}

fn s3_credential_summary(credentials: &S3CredentialRef) -> String {
    if let Some(path) = &credentials.credentials_file {
        let profile = credentials.profile.as_deref().unwrap_or("default");
        return format!("file {} [profile {profile}]", path.display());
    }
    let mut summary = format!(
        "env {} / {}",
        credentials.access_key_env, credentials.secret_key_env
    );
    if let Some(token) = &credentials.session_token_env {
        let _ = write!(summary, " / {token}");
    }
    summary
}

fn dav_credential_summary(credentials: &WebDavCredentialRef) -> String {
    if let Some(path) = &credentials.credentials_file {
        let profile = credentials.profile.as_deref().unwrap_or("default");
        return format!("file {} [profile {profile}]", path.display());
    }
    format!(
        "env {} / {}",
        credentials.username_env, credentials.password_env
    )
}

fn oauth_credential_summary(token_ref: &str, client_secret_ref: Option<&str>) -> String {
    match client_secret_ref {
        Some(secret) => format!("token {token_ref} · client secret {secret}"),
        None => format!("token {token_ref}"),
    }
}

fn sftp_credential_summary(sftp: &SftpTransport) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(reference) = &sftp.password_ref {
        parts.push(format!("password {reference}"));
    }
    if let Some(reference) = &sftp.key_ref {
        parts.push(format!("key {reference}"));
    }
    if let Some(reference) = &sftp.key_passphrase_ref {
        parts.push(format!("passphrase {reference}"));
    }
    if let Some(reference) = &sftp.known_hosts_ref {
        parts.push(format!("known_hosts {reference}"));
    }
    if let Some(fingerprint) = &sftp.host_key_fingerprint {
        parts.push(format!("host key {fingerprint}"));
    }
    if let Some(reference) = &sftp.config_ref {
        parts.push(format!("config {reference}"));
    }
    if let Some(alias) = &sftp.host_alias {
        parts.push(format!("alias {alias}"));
    }
    if let Some(jump) = &sftp.proxy_jump {
        parts.push(format!("proxy_jump {jump}"));
    }
    if sftp.agent || sftp.agent_socket.is_some() {
        parts.push("agent ssh-agent".to_string());
    }
    parts.join(" · ")
}

fn smb_credential_summary(smb: &SmbTransport) -> String {
    let mut parts = vec![format!("password {}", smb.password_ref)];
    if let Some(domain) = &smb.domain {
        parts.push(format!("domain {domain}"));
    }
    if smb.require_signing {
        parts.push("signing required".to_string());
    }
    if smb.require_encryption {
        parts.push("encryption required".to_string());
    }
    parts.join(" · ")
}

/// Parse a daemon `Request::ProviderList` reply into the Settings
/// provider view.
#[must_use]
pub fn providers_view_from_value(value: &serde_json::Value) -> ProvidersView {
    let mut view = ProvidersView {
        allow_archive: value["allow_archive"].as_bool().unwrap_or(false),
        ..ProvidersView::default()
    };
    if let Some(list) = value.get("providers").and_then(serde_json::Value::as_array) {
        for item in list {
            if let Some(entry) = provider_entry_from_value(item) {
                view.providers.push(entry);
            }
        }
    }
    if let Some(stats) = value.get("stats").and_then(serde_json::Value::as_object) {
        for (id, usage) in stats {
            if let Ok(parsed) = serde_json::from_value::<ProviderUsage>(usage.clone()) {
                view.stats.insert(id.clone(), parsed);
            }
        }
    }
    if let Some(cloud) = value.get("cloud_sync").filter(|cloud| !cloud.is_null()) {
        view.cloud_sync = serde_json::from_value::<CloudSyncSchedule>(cloud.clone()).ok();
    }
    view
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
                exclusions: s.exclusions.clone(),
            })
            .collect(),
        retention: cfg.retention.as_ref().map(retention_summary),
        power_policy: cfg.power_policy.clone(),
        signing_key: cfg.signing_key.as_ref().map(|p| p.display().to_string()),
        exclusions: cfg.exclusions.clone(),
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

/// One smart junk scan + safe cleanup plan request (`Request::SpaceJunk`,
/// #132/#158). Read-only: the daemon scans candidates and builds a
/// cleanup plan; nothing is moved until explicit confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JunkScanRequest {
    pub path: String,
    pub min_age_days: u64,
    pub large_file_bytes: u64,
    pub max_entries: Option<usize>,
    pub max_depth: Option<usize>,
    pub categories: Vec<limnium_core::junk::JunkCategory>,
    pub include_hidden: bool,
    pub backup: bool,
    pub tag: Option<String>,
}

/// Reply of `Request::SpaceJunk` with `plan: true`: the read-only junk
/// report plus the safe cleanup plan for its candidate files.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JunkOutcome {
    pub report: limnium_core::junk::JunkReport,
    pub plan: CleanupPlan,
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

/// One daemon-side safe cleanup plan request (`Request::SpaceCleanupPlan`,
/// #95/#110). Building a plan never moves files; with `backup` the daemon
/// snapshots `source` into the vault before fingerprinting candidates so
/// the plan stays restorable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceCleanupPlanRequest {
    pub source: String,
    pub candidates: Vec<CleanupCandidate>,
    /// Default reason applied to candidates that carry none.
    pub reason: Option<String>,
    pub selector: Option<String>,
    pub backup: bool,
    pub tag: Option<String>,
    pub dry_run: bool,
}

impl Default for SpaceCleanupPlanRequest {
    fn default() -> Self {
        Self {
            source: String::new(),
            candidates: Vec::new(),
            reason: None,
            selector: None,
            backup: true,
            tag: None,
            dry_run: false,
        }
    }
}

/// Exact-duplicate-only cleanup plan request
/// (`Request::DuplicatesCleanupPlan`, #96/#111). Near/perceptual clusters
/// and snapshot copies are never selected (Trust law).
#[derive(Debug, Clone, PartialEq)]
pub struct DuplicatesCleanupPlanRequest {
    pub scan: DuplicatesScanRequest,
    pub policy: DuplicatePolicy,
    pub backup: bool,
    pub tag: Option<String>,
    pub dry_run: bool,
}

/// Summary counters returned alongside a duplicates cleanup plan (mirrors
/// the CLI `limnium duplicates cleanup` JSON `summary` object).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
pub struct DuplicatesCleanupSummary {
    #[serde(default)]
    pub files_scanned: u64,
    #[serde(default)]
    pub bytes_scanned: u64,
    #[serde(default)]
    pub exact_clusters: u64,
    #[serde(default)]
    pub near_clusters: u64,
    #[serde(default)]
    pub perceptual_clusters: u64,
    #[serde(default)]
    pub exact_reclaimable_bytes: u64,
    #[serde(default)]
    pub similar_potential_bytes: u64,
}

/// Reply of `Request::DuplicatesCleanupPlan`: the reviewed plan, the
/// exact-only selection, and scan summary counters.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct DuplicatesCleanupOutcome {
    pub plan: CleanupPlan,
    pub selected: SelectedCleanup,
    #[serde(default)]
    pub summary: DuplicatesCleanupSummary,
}

/// Explicitly confirmed cleanup execution
/// (`Request::SpaceCleanupExecute`, #95/#110). `confirm` must equal the
/// plan id or the daemon refuses to move anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceCleanupExecuteRequest {
    pub plan: CleanupPlan,
    pub confirm: Option<String>,
    pub trash_dir: Option<String>,
    pub dry_run: bool,
}

/// Vault-backed cleanup undo (`Request::SpaceCleanupUndo`): restore the
/// plan's pre-cleanup backup snapshot into `to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceCleanupUndoRequest {
    pub plan: CleanupPlan,
    pub to: String,
    pub path: Option<String>,
    pub overwrite: bool,
}

/// Outcome of restoring a cleanup plan's vault backup snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
pub struct CleanupUndoReport {
    #[serde(default)]
    pub plan_id: String,
    #[serde(default)]
    pub backup_seq: u64,
    #[serde(default)]
    pub files: u64,
    #[serde(default)]
    pub directories: u64,
    #[serde(default)]
    pub symlinks: u64,
    #[serde(default)]
    pub hardlinks: u64,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub skipped: Vec<String>,
}

/// View state for one safe-cleanup flow (plan → confirm → execute →
/// undo). `confirmed_plan_id` is set only by an explicit user action and
/// must equal `plan.plan_id`; any new plan clears it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupFlow {
    /// Snapshot the source into the vault before building the next plan.
    pub backup: bool,
    pub plan: Option<CleanupPlan>,
    pub confirmed_plan_id: Option<String>,
    pub plan_error: Option<String>,
    pub execute_error: Option<String>,
    pub report: Option<CleanupExecuteReport>,
    pub undo_error: Option<String>,
    pub undo_report: Option<CleanupUndoReport>,
    pub undo_destination: Option<String>,
    /// Duplicates-only decision-report excerpt returned with the plan.
    pub duplicates_outcome: Option<DuplicatesCleanupOutcome>,
}

impl Default for CleanupFlow {
    fn default() -> Self {
        Self {
            backup: true,
            plan: None,
            confirmed_plan_id: None,
            plan_error: None,
            execute_error: None,
            report: None,
            undo_error: None,
            undo_report: None,
            undo_destination: None,
            duplicates_outcome: None,
        }
    }
}

impl CleanupFlow {
    /// True when any plan/error/report is displayed.
    #[must_use]
    pub fn has_state(&self) -> bool {
        self.plan.is_some()
            || self.confirmed_plan_id.is_some()
            || self.plan_error.is_some()
            || self.execute_error.is_some()
            || self.report.is_some()
            || self.undo_error.is_some()
            || self.undo_report.is_some()
            || self.undo_destination.is_some()
            || self.duplicates_outcome.is_some()
    }

    /// Clear the plan, confirmation, reports, and errors (keeps the
    /// snapshot-before-cleanup preference).
    pub fn reset_plan(&mut self) {
        self.plan = None;
        self.confirmed_plan_id = None;
        self.plan_error = None;
        self.execute_error = None;
        self.report = None;
        self.undo_error = None;
        self.undo_report = None;
        self.undo_destination = None;
        self.duplicates_outcome = None;
    }

    /// Install a freshly built plan. Any earlier confirmation/report is
    /// cleared so a new plan always needs its own confirmation.
    pub fn set_plan(&mut self, plan: CleanupPlan) {
        self.reset_plan();
        self.plan = Some(plan);
    }

    /// Install an exact-duplicate cleanup plan together with its decision
    /// report excerpt.
    pub fn set_duplicates_outcome(&mut self, outcome: DuplicatesCleanupOutcome) {
        self.reset_plan();
        self.plan = Some(outcome.plan.clone());
        self.duplicates_outcome = Some(outcome);
    }

    /// Clear any plan/report (and its confirmation) and show a
    /// plan-build error.
    pub fn set_plan_error(&mut self, error: impl Into<String>) {
        self.reset_plan();
        self.plan_error = Some(error.into());
    }

    /// Explicit confirmation of the currently displayed plan id.
    pub fn confirm_current_plan(&mut self) {
        if let Some(plan) = &self.plan {
            self.confirmed_plan_id = Some(plan.plan_id.clone());
        }
    }

    /// True only when the confirmed id equals the displayed plan id.
    #[must_use]
    pub fn is_confirmed(&self) -> bool {
        match (&self.plan, &self.confirmed_plan_id) {
            (Some(plan), Some(id)) => id == &plan.plan_id,
            _ => false,
        }
    }

    /// Withdraw confirmation (for example after execution).
    pub fn clear_confirmation(&mut self) {
        self.confirmed_plan_id = None;
    }

    /// Clear everything back to the default flow state.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

// ---------------------------------------------------------------------------
// AI assistant (opt-in, advisory) — daemon IPC request/reply types
// ---------------------------------------------------------------------------

/// Redacted AI provider configuration reply (`Request::AiConfigGet` /
/// `Request::AiConfigSet`). `endpoint` is redacted and `api_key_ref` is
/// the stored credential reference (`env:` / `file:`), never a secret.
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // mirrors the daemon reply fields
pub struct AiConfigView {
    pub endpoint: String,
    pub model: String,
    pub api_key_ref: Option<String>,
    pub max_output_tokens: u32,
    pub temperature: f64,
    pub timeout_secs: u64,
    pub json_mode: bool,
    pub input_cost_per_million_usd: Option<f64>,
    pub output_cost_per_million_usd: Option<f64>,
    pub max_requests_per_call: u32,
    pub allow_insecure_http: bool,
    pub configured: bool,
    pub valid: bool,
    pub validation_error: Option<String>,
    pub changed: bool,
    pub config_path: String,
}

/// Partial AI config patch (`Request::AiConfigSet`). Omitted fields stay
/// unchanged; `api_key_ref` accepts only `env:NAME` / `file:PATH`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AiConfigSetRequest {
    pub endpoint: Option<String>,
    pub model: Option<String>,
    pub api_key_ref: Option<String>,
    pub clear_api_key_ref: bool,
    pub max_output_tokens: Option<u32>,
    pub timeout_secs: Option<u64>,
    pub input_cost_per_million_usd: Option<f64>,
    pub output_cost_per_million_usd: Option<f64>,
    pub allow_insecure_http: Option<bool>,
    pub json_mode: Option<bool>,
    pub max_requests_per_call: Option<u32>,
    pub temperature: Option<f64>,
}

/// Advisory duplicate review over a live and/or vault snapshot scan
/// (`Request::AiDuplicates`). Snapshot flags mirror `duplicates scan`;
/// defaults mirror the CLI/core review defaults.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::struct_excessive_bools)] // independent request flags match the IPC shape
pub struct AiDuplicatesRequest {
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
    pub max_clusters: usize,
    pub max_members_per_cluster: usize,
    pub max_prompt_bytes: usize,
    pub dry_run: bool,
}

impl Default for AiDuplicatesRequest {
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
            max_clusters: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_CLUSTERS,
            max_members_per_cluster: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_MEMBERS,
            max_prompt_bytes: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES,
            dry_run: false,
        }
    }
}

/// Read-only Q&A request (`Request::AiAsk`). Context is deterministic
/// vault/space metadata only; file contents are never sent and nothing
/// is mutated. Prior conversation `history` is bounded by the core
/// limits; `tools` enables the bounded read-only metadata tool loop;
/// `stream` asks the daemon to stream the reply as delta frames.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct AiAskRequest {
    pub question: String,
    pub include_vault: bool,
    pub path: Option<String>,
    pub dry_run: bool,
    pub history: Vec<limnium_core::ai::AskHistoryTurn>,
    pub tools: bool,
    pub stream: bool,
}

/// One event from a streaming Q&A ask (background IPC thread → UI
/// task): partial answer deltas as they arrive, then exactly one
/// `Done` with the final report or a clear error.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum AiAskStreamEvent {
    /// One partial answer delta exactly as streamed by the daemon.
    Delta(String),
    /// Final report (or error) — always the last event.
    Done(Result<AiAskReport, String>),
}

/// Organize plan request (`Request::AiOrganizePlan`). Read-only: never
/// touches files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AiOrganizePlanRequest {
    pub root: String,
    pub max_files: Option<usize>,
    pub dry_run: bool,
}

/// Confirmed organize apply request (`Request::AiOrganizeApply`). The
/// exact plan id must be confirmed; the core revalidates the digest and
/// every file before moving anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiOrganizeApplyRequest {
    pub plan: OrganizePlan,
    pub confirm: Option<String>,
    pub no_backup: bool,
    pub tag: Option<String>,
    pub plan_file: Option<String>,
}

/// Read-only recovery-media plan request (`Request::RecoveryMediaPlan`).
/// Never writes anything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryMediaPlanRequest {
    pub image: String,
    pub device: String,
    pub kit_to: Option<String>,
}

/// Confirmed recovery-media write request
/// (`Request::RecoveryMediaWrite`). `confirm` must equal the plan id
/// from the matching plan reply; the daemon recomputes the plan, writes
/// the image to the target, and verifies the read-back digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryMediaWriteRequest {
    pub image: String,
    pub device: String,
    pub kit_to: Option<String>,
    pub confirm: String,
    pub verify: bool,
    pub bin_dir: Option<String>,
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
    /// Legal holds (`daemon.json` `retention.hold`) plus the latest
    /// anomaly scan summary (`Request::Holds` / `Request::Status`).
    /// `None` when this client cannot reach the daemon (offline sample
    /// data); the Policy screen never fabricates holds.
    fn holds(&self) -> Option<crate::holds_ui::HoldsView> {
        None
    }
    /// Add/remove legal holds through the daemon (`Request::HoldsSet`);
    /// `dry_run` previews the change without writing. `None` when this
    /// client cannot reach the daemon.
    fn holds_set(&self, add: &[u64], remove: &[u64], dry_run: bool) -> Option<Outcome> {
        let _ = (add, remove, dry_run);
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
    /// Pause or resume the daemon's scheduled snapshot cycles through
    /// IPC (`Request::PauseSchedule`). Manual backups still run while
    /// paused; `None` when this client cannot reach the daemon.
    fn set_schedule_paused(&self, paused: bool) -> Option<Outcome> {
        let _ = paused;
        None
    }
    /// Pause the daemon's scheduled snapshot cycles until `until_ms`
    /// (unix ms; resumes automatically; #159). `None` when unreachable.
    fn set_schedule_paused_until(&self, until_ms: u64) -> Option<Outcome> {
        let _ = until_ms;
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
    /// Replace backup-exclusion rules (#157): the global rules when
    /// `source` is `None`, that configured source's rules otherwise
    /// (`Request::ScheduleSet` with an `ExclusionUpdate`). `None` when
    /// this client cannot reach the daemon.
    fn set_exclusions(
        &self,
        source: Option<&str>,
        rules: &limnium_core::exclusions::ExclusionRules,
    ) -> Option<Outcome> {
        let _ = (source, rules);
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
    /// Never mutates the vault; the safe cleanup plan/execute/undo
    /// requests below drive any mutation.
    fn space_reclaim(&self, request: &ReclaimRequest) -> Option<Result<ReclaimReport, String>> {
        let _ = request;
        None
    }
    /// Smart junk scan + safe cleanup plan (#132/#158, IPC
    /// `Request::SpaceJunk` with `plan: true`). Read-only.
    fn space_junk(&self, request: &JunkScanRequest) -> Option<Result<JunkOutcome, String>> {
        let _ = request;
        None
    }
    /// Build a vault-backed safe cleanup plan from explicit candidates
    /// (#95/#110, IPC `Request::SpaceCleanupPlan`). Never moves files.
    fn space_cleanup_plan(
        &self,
        request: &SpaceCleanupPlanRequest,
    ) -> Option<Result<CleanupPlan, String>> {
        let _ = request;
        None
    }
    /// Build an exact-duplicate-only cleanup plan (#96/#111, IPC
    /// `Request::DuplicatesCleanupPlan`). Never moves files.
    fn duplicates_cleanup_plan(
        &self,
        request: &DuplicatesCleanupPlanRequest,
    ) -> Option<Result<DuplicatesCleanupOutcome, String>> {
        let _ = request;
        None
    }
    /// Execute a confirmed cleanup plan (IPC `Request::SpaceCleanupExecute`):
    /// revalidates the plan and files, then moves them to Trash.
    fn space_cleanup_execute(
        &self,
        request: &SpaceCleanupExecuteRequest,
    ) -> Option<Result<CleanupExecuteReport, String>> {
        let _ = request;
        None
    }
    /// Restore a plan's pre-cleanup vault backup snapshot (#95/#110, IPC
    /// `Request::SpaceCleanupUndo`).
    fn space_cleanup_undo(
        &self,
        request: &SpaceCleanupUndoRequest,
    ) -> Option<Result<CleanupUndoReport, String>> {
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
    /// Configured providers, counters, and cloud-sync schedule (#90,
    /// IPC `Request::ProviderList`).
    fn providers_view(&self) -> ProvidersView {
        ProvidersView::default()
    }
    /// Add or replace a provider endpoint over daemon IPC
    /// (`Request::ProviderSet`).
    fn save_provider(&self, endpoint: &ProviderEndpoint, allow_archive: bool) -> Option<Outcome> {
        let _ = (endpoint, allow_archive);
        None
    }
    /// Remove a provider endpoint over daemon IPC
    /// (`Request::ProviderRemove`).
    fn remove_provider(&self, id: &str) -> Option<Outcome> {
        let _ = id;
        None
    }
    /// Test connectivity/credentials for a provider (`Request::ProviderTest`).
    fn test_provider(&self, id: &str, write_probe: bool) -> Option<Outcome> {
        let _ = (id, write_probe);
        None
    }
    /// Validate/bootstrap a provider's bucket/collection layout
    /// (`Request::ProviderBootstrap`).
    fn bootstrap_provider(&self, id: &str, create_bucket: bool) -> Option<Outcome> {
        let _ = (id, create_bucket);
        None
    }
    /// Run a cloud sync through the daemon (`Request::CloudSync`).
    fn cloud_sync(
        &self,
        dry_run: bool,
        providers: &[String],
        resume: bool,
        allow_archive: bool,
        max_objects: Option<usize>,
    ) -> Option<Outcome> {
        let _ = (dry_run, providers, resume, allow_archive, max_objects);
        None
    }
    /// Persist the scheduled cloud-sync policy (`Request::CloudSyncSchedule`).
    fn set_cloud_sync_schedule(&self, update: &CloudSyncScheduleUpdate) -> Option<Outcome> {
        let _ = update;
        None
    }
    /// Redacted AI provider configuration (`Request::AiConfigGet`).
    /// `None` when this client cannot reach the daemon.
    fn ai_config(&self) -> Option<Result<AiConfigView, String>> {
        None
    }
    /// Save a partial AI config patch (`Request::AiConfigSet`).
    fn save_ai_config(&self, request: &AiConfigSetRequest) -> Option<Result<AiConfigView, String>> {
        let _ = request;
        None
    }
    /// Connectivity check against the configured model endpoint
    /// (`Request::AiTest`). `dry_run` previews without sending.
    fn test_ai(&self, dry_run: bool) -> Option<Result<AiTestReport, String>> {
        let _ = dry_run;
        None
    }
    /// Read-only Q&A over deterministic vault/space metadata context
    /// (`Request::AiAsk`). Never sends file contents and never mutates.
    fn ai_ask(&self, request: &AiAskRequest) -> Option<Result<AiAskReport, String>> {
        let _ = request;
        None
    }
    /// Streaming read-only Q&A over daemon IPC (`Request::AiAsk` with
    /// `stream: true`): the blocking IPC call runs on a background
    /// thread and sends `AiAskStreamEvent::Delta` events followed by
    /// one `AiAskStreamEvent::Done`. Returns `None` when this client
    /// cannot stream (offline/sample data never fabricates streamed
    /// output).
    fn ai_ask_streaming(
        &self,
        request: &AiAskRequest,
    ) -> Option<std::sync::mpsc::Receiver<AiAskStreamEvent>> {
        let _ = request;
        None
    }
    /// Advisory duplicate-cluster review over a live and/or vault
    /// snapshot scan (`Request::AiDuplicates`). Never deletes or moves
    /// files.
    fn ai_review_duplicates(
        &self,
        request: &AiDuplicatesRequest,
    ) -> Option<Result<AiDuplicateReviewReport, String>> {
        let _ = request;
        None
    }
    /// Inventory + model-proposed organize plan (`Request::AiOrganizePlan`).
    /// Never touches files.
    fn ai_organize_plan(
        &self,
        request: &AiOrganizePlanRequest,
    ) -> Option<Result<OrganizePlanReport, String>> {
        let _ = request;
        None
    }
    /// Apply a confirmed organize plan (`Request::AiOrganizeApply`).
    /// Requires the exact plan id; backup + journaled moves.
    fn ai_organize_apply(
        &self,
        request: &AiOrganizeApplyRequest,
    ) -> Option<Result<OrganizeApplyReport, String>> {
        let _ = request;
        None
    }
    /// Reverse an organize plan's journaled moves
    /// (`Request::AiOrganizeUndo`).
    fn ai_organize_undo(&self, plan: &OrganizePlan) -> Option<Result<OrganizeUndoReport, String>> {
        let _ = plan;
        None
    }
    /// Read-only recovery-media plan (`Request::RecoveryMediaPlan`):
    /// image hash, target classification/capacity, optional kit target,
    /// and the deterministic plan id. Never writes anything.
    fn recovery_media_plan(
        &self,
        request: &RecoveryMediaPlanRequest,
    ) -> Option<Result<limnium_core::recovery_media::RecoveryMediaPlan, String>> {
        let _ = request;
        None
    }
    /// Confirmed recovery-media write (`Request::RecoveryMediaWrite`):
    /// writes the image, verifies the read-back SHA-256, and optionally
    /// writes the recovery kit. Requires the exact plan id.
    fn recovery_media_write(
        &self,
        request: &RecoveryMediaWriteRequest,
    ) -> Option<Result<limnium_core::recovery_media::RecoveryMediaReport, String>> {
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
            schedule_paused: false,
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
            excluded_files: 0,
            excluded_bytes: 0,
            snapshot_session: None,
            device: None,
            recovered: false,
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
                        exclusions: limnium_core::exclusions::ExclusionRules::default(),
                    },
                    SourceConfig {
                        path: "~/Documents".into(),
                        tag: "this-mac".into(),
                        exclusions: limnium_core::exclusions::ExclusionRules::default(),
                    },
                    SourceConfig {
                        path: "~/Photos".into(),
                        tag: "this-mac".into(),
                        exclusions: limnium_core::exclusions::ExclusionRules::default(),
                    },
                ],
                retention: Some("hourly 7 · daily 30 · weekly 52 · monthly 12".into()),
                power_policy: "ac-only".into(),
                signing_key: None,
                exclusions: limnium_core::exclusions::ExclusionRules::default(),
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

    fn space_cleanup_plan(
        &self,
        request: &SpaceCleanupPlanRequest,
    ) -> Option<Result<CleanupPlan, String>> {
        let _ = request;
        None
    }

    fn duplicates_cleanup_plan(
        &self,
        request: &DuplicatesCleanupPlanRequest,
    ) -> Option<Result<DuplicatesCleanupOutcome, String>> {
        let _ = request;
        None
    }

    fn space_cleanup_execute(
        &self,
        request: &SpaceCleanupExecuteRequest,
    ) -> Option<Result<CleanupExecuteReport, String>> {
        let _ = request;
        None
    }

    fn space_cleanup_undo(
        &self,
        request: &SpaceCleanupUndoRequest,
    ) -> Option<Result<CleanupUndoReport, String>> {
        let _ = request;
        None
    }

    fn ai_config(&self) -> Option<Result<AiConfigView, String>> {
        None
    }

    fn save_ai_config(&self, request: &AiConfigSetRequest) -> Option<Result<AiConfigView, String>> {
        let _ = request;
        None
    }

    fn test_ai(&self, dry_run: bool) -> Option<Result<AiTestReport, String>> {
        let _ = dry_run;
        None
    }

    fn ai_ask(&self, request: &AiAskRequest) -> Option<Result<AiAskReport, String>> {
        let _ = request;
        None
    }

    fn ai_review_duplicates(
        &self,
        request: &AiDuplicatesRequest,
    ) -> Option<Result<AiDuplicateReviewReport, String>> {
        let _ = request;
        None
    }

    fn ai_organize_plan(
        &self,
        request: &AiOrganizePlanRequest,
    ) -> Option<Result<OrganizePlanReport, String>> {
        let _ = request;
        None
    }

    fn ai_organize_apply(
        &self,
        request: &AiOrganizeApplyRequest,
    ) -> Option<Result<OrganizeApplyReport, String>> {
        let _ = request;
        None
    }

    fn ai_organize_undo(&self, plan: &OrganizePlan) -> Option<Result<OrganizeUndoReport, String>> {
        let _ = plan;
        None
    }

    fn recovery_media_plan(
        &self,
        request: &RecoveryMediaPlanRequest,
    ) -> Option<Result<limnium_core::recovery_media::RecoveryMediaPlan, String>> {
        let _ = request;
        None
    }

    fn recovery_media_write(
        &self,
        request: &RecoveryMediaWriteRequest,
    ) -> Option<Result<limnium_core::recovery_media::RecoveryMediaReport, String>> {
        let _ = request;
        None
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
    fn snapshot_info_carries_recorded_source_from_daemon_reply() {
        let reply = serde_json::json!([{
            "seq": 7,
            "root": "abc",
            "created_ms": 1_765_500_000_000u64,
            "tag": "docs",
            "source": "/Users/lake/Documents",
            "manifest": "00000007-abc.lim",
            "new_slabs": 2,
            "new_drops": 3,
            "logical_bytes": 100,
            "regular_files": 4,
            "duration_ms": 5
        }]);
        let snapshots: Vec<SnapshotInfo> = serde_json::from_value(reply).expect("snapshots reply");
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].seq, 7);
        assert_eq!(snapshots[0].source, "/Users/lake/Documents");
        assert!(MockClient
            .snapshots()
            .iter()
            .all(|snapshot| !snapshot.source.is_empty()));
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
                exclusions: limnium_core::exclusions::ExclusionRules::default(),
            }
        );

        // #157: global and per-source exclusions map onto the view-model.
        let with_exclusions: DaemonConfig = serde_json::from_str(
            r#"{
                "sources": [{"path": "/data", "tag": "data", "exclusions": {"patterns": ["*.tmp"]}}],
                "exclusions": {"patterns": ["*.iso"], "min_size": 10, "max_size": 100}
            }"#,
        )
        .expect("config with exclusions");
        let info = schedule_info(&with_exclusions);
        assert_eq!(info.exclusions.patterns, vec!["*.iso"]);
        assert_eq!(info.exclusions.min_size, Some(10));
        assert_eq!(info.sources[0].exclusions.patterns, vec!["*.tmp"]);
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
            home.join("Documents").display().to_string()
        );
        assert_eq!(expand_home("  /data/src ", Some(home)), "/data/src");
        assert_eq!(expand_home("~", Some(home)), home.display().to_string());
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
        // Provider setup is daemon-only: the sample client exposes no
        // view and cannot mutate endpoints, test, bootstrap, sync, or
        // change the schedule.
        assert!(
            client.providers_view().providers.is_empty(),
            "empty providers list"
        );
        let endpoint = ProviderForm::default().build_endpoint().unwrap_err();
        assert!(!endpoint.is_empty(), "expected validation error");
        let sample = ProviderEndpoint {
            id: "b2".to_string(),
            transport: ProviderTransport::LocalDir {
                root: std::path::PathBuf::from("/tmp/prov"),
            },
            latency_ms: 0,
            storage_class: None,
        };
        assert!(client.save_provider(&sample, false).is_none());
        assert!(client.remove_provider("b2").is_none());
        assert!(client.test_provider("b2", false).is_none());
        assert!(client.bootstrap_provider("b2", true).is_none());
        assert!(client
            .cloud_sync(false, &["b2".to_string()], true, false, None)
            .is_none());
        assert!(client
            .set_cloud_sync_schedule(&CloudSyncScheduleUpdate::default())
            .is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn providers_view_parses_endpoints_stats_and_schedule_without_secrets() {
        let reply = serde_json::json!({
            "providers": [
                {
                    "id": "b2",
                    "transport": {
                        "s3": {
                            "endpoint": "http://127.0.0.1:9000",
                            "bucket": "limnium-backups",
                            "region": "us-east-1",
                            "prefix": "slabs/",
                            "credentials": {
                                "access_key_env": "B2_ACCESS_KEY_ID",
                                "secret_key_env": "B2_SECRET_ACCESS_KEY",
                                "session_token_env": null,
                                "credentials_file": null,
                                "profile": null
                            }
                        }
                    },
                    "latency_ms": 5,
                    "storage_class": null
                },
                {
                    "id": "nas",
                    "transport": {
                        "webdav": {
                            "endpoint": "http://127.0.0.1:8080/dav",
                            "prefix": "limnium/slabs/",
                            "credentials": {
                                "username_env": "NAS_USERNAME",
                                "password_env": "NAS_PASSWORD",
                                "credentials_file": null,
                                "profile": null
                            },
                            "max_attempts": 3,
                            "retry_delay_ms": 200
                        }
                    },
                    "latency_ms": 12,
                    "storage_class": "warm"
                },
                {
                    "id": "local",
                    "transport": {"local-dir": {"root": "/mnt/slabs"}},
                    "latency_ms": 0,
                    "storage_class": null
                }
            ],
            "allow_archive": true,
            "stats": {
                "nas": {
                    "requests": 3,
                    "bytes_fetched": 4096,
                    "failures": 1,
                    "objects_written": 7,
                    "bytes_written": 8192
                }
            },
            "cloud_sync": {
                "enabled": true,
                "providers": ["nas"],
                "after_snapshot": true,
                "max_objects_per_run": 64,
                "bytes_per_second": 52_428_800,
                "resume": true,
                "allow_archive": false
            }
        });
        let view = providers_view_from_value(&reply);
        assert!(view.allow_archive);
        assert_eq!(view.providers.len(), 3);
        let b2 = &view.providers[0];
        assert_eq!(b2.id(), "b2");
        assert_eq!(b2.kind, "s3");
        assert_eq!(b2.location, "http://127.0.0.1:9000");
        assert!(b2.detail.contains("limnium-backups"), "{}", b2.detail);
        assert!(b2.credential_summary.contains("B2_ACCESS_KEY_ID"));
        assert!(b2.credential_summary.contains("B2_SECRET_ACCESS_KEY"));
        let nas = &view.providers[1];
        assert_eq!(nas.kind, "webdav");
        assert_eq!(nas.endpoint.latency_ms, 12);
        assert_eq!(
            nas.endpoint.storage_class,
            Some(limnium_core::cost::StorageClass::Warm)
        );
        assert!(nas.credential_summary.contains("NAS_USERNAME"));
        assert!(nas.credential_summary.contains("NAS_PASSWORD"));
        assert_eq!(view.providers[2].kind, "local-dir");
        let stats = view.stats.get("nas").expect("nas stats");
        assert_eq!(stats.objects_written, 7);
        assert_eq!(stats.bytes_written, 8192);
        assert_eq!(stats.failures, 1);
        let schedule = view.cloud_sync.expect("schedule");
        assert!(schedule.enabled);
        assert_eq!(schedule.providers, vec!["nas".to_string()]);
        assert_eq!(schedule.max_objects_per_run, Some(64));
        assert_eq!(schedule.bytes_per_second, Some(52_428_800));

        let empty = providers_view_from_value(&serde_json::json!({}));
        assert!(empty.providers.is_empty(), "empty providers list");
        assert!(empty.cloud_sync.is_none());
        assert!(!empty.allow_archive);
    }

    #[test]
    fn provider_form_http_tls_options_roundtrip_and_validate() {
        let form = ProviderForm {
            id: "http".to_string(),
            kind: ProviderKind::Http,
            base_url: "https://127.0.0.1:7070/slabs".to_string(),
            tls_ca_file: "/etc/limnium/ca.pem".to_string(),
            tls_client_cert: "/etc/limnium/client.pem".to_string(),
            tls_client_key: "/etc/limnium/client.key".to_string(),
            ..ProviderForm::default()
        };
        let endpoint = form.build_endpoint().expect("http TLS endpoint");
        let ProviderTransport::Http {
            ca_file,
            client_cert,
            client_key,
            ..
        } = &endpoint.transport
        else {
            panic!("expected HTTP transport");
        };
        assert_eq!(ca_file.as_deref(), Some(Path::new("/etc/limnium/ca.pem")));
        assert_eq!(
            client_cert.as_deref(),
            Some(Path::new("/etc/limnium/client.pem"))
        );
        assert_eq!(
            client_key.as_deref(),
            Some(Path::new("/etc/limnium/client.key"))
        );
        assert_eq!(ProviderForm::from_endpoint(&endpoint), form);

        let unpaired = ProviderForm {
            tls_client_key: String::new(),
            ..form.clone()
        };
        let error = unpaired
            .build_endpoint()
            .expect_err("unpaired HTTP client cert");
        assert!(
            error.contains("must be set together"),
            "pairing error: {error}"
        );
        let plain = ProviderForm {
            base_url: "http://127.0.0.1:7070/slabs".to_string(),
            ..form
        };
        let error = plain
            .build_endpoint()
            .expect_err("HTTP TLS options with http:// URL");
        assert!(
            error.contains("require an https://"),
            "scheme error: {error}"
        );
    }

    #[test]
    fn provider_form_builds_and_roundtrips_every_transport() {
        // Local directory.
        let mut form = ProviderForm {
            id: "local".to_string(),
            kind: ProviderKind::LocalDir,
            path: "/mnt/slabs".to_string(),
            ..ProviderForm::default()
        };
        let endpoint = form.build_endpoint().expect("local endpoint");
        assert_eq!(endpoint.id, "local");
        assert!(matches!(
            endpoint.transport,
            ProviderTransport::LocalDir { .. }
        ));
        assert_eq!(ProviderForm::from_endpoint(&endpoint), form);

        // HTTP range.
        form = ProviderForm {
            id: "http".to_string(),
            kind: ProviderKind::Http,
            base_url: "http://127.0.0.1:7070/slabs".to_string(),
            ..ProviderForm::default()
        };
        let endpoint = form.build_endpoint().expect("http endpoint");
        assert!(matches!(endpoint.transport, ProviderTransport::Http { .. }));
        assert_eq!(ProviderForm::from_endpoint(&endpoint), form);

        // S3-compatible: credential references only, never values.
        form = ProviderForm {
            id: "b2".to_string(),
            kind: ProviderKind::S3,
            endpoint: "http://127.0.0.1:9000".to_string(),
            bucket: "limnium-backups".to_string(),
            prefix: "slabs/".to_string(),
            access_key_env: "B2_ACCESS_KEY_ID".to_string(),
            secret_key_env: "B2_SECRET_ACCESS_KEY".to_string(),
            session_token_env: "B2_SESSION_TOKEN".to_string(),
            credentials_profile: "backup".to_string(),
            latency_ms: "7".to_string(),
            storage_class: "warm".to_string(),
            allow_archive: true,
            ..ProviderForm::default()
        };
        let endpoint = form.build_endpoint().expect("s3 endpoint");
        assert_eq!(endpoint.latency_ms, 7);
        assert_eq!(
            endpoint.storage_class,
            Some(limnium_core::cost::StorageClass::Warm)
        );
        let ProviderTransport::S3(s3) = &endpoint.transport else {
            panic!("expected S3 transport");
        };
        assert_eq!(s3.bucket, "limnium-backups");
        assert_eq!(s3.region, DEFAULT_REGION);
        assert_eq!(s3.credentials.access_key_env, "B2_ACCESS_KEY_ID");
        assert_eq!(s3.credentials.secret_key_env, "B2_SECRET_ACCESS_KEY");
        assert_eq!(
            s3.credentials.session_token_env.as_deref(),
            Some("B2_SESSION_TOKEN")
        );
        assert_eq!(s3.credentials.profile.as_deref(), Some("backup"));
        assert!(s3.credentials.credentials_file.is_none());
        let roundtrip = ProviderForm::from_endpoint(&endpoint);
        assert_eq!(roundtrip.kind, ProviderKind::S3);
        assert_eq!(roundtrip.id, "b2");
        assert_eq!(roundtrip.bucket, "limnium-backups");
        assert_eq!(roundtrip.endpoint, "http://127.0.0.1:9000");
        assert_eq!(roundtrip.access_key_env, "B2_ACCESS_KEY_ID");
        assert_eq!(roundtrip.storage_class, "warm");

        // WebDAV: Basic credential refs (env names or file path).
        form = ProviderForm {
            id: "nas".to_string(),
            kind: ProviderKind::WebDav,
            endpoint: "http://127.0.0.1:8080/dav".to_string(),
            prefix: "limnium/slabs/".to_string(),
            username_env: "NAS_USERNAME".to_string(),
            password_env: "NAS_PASSWORD".to_string(),
            credentials_file: "/keys/webdav.credentials".to_string(),
            credentials_profile: "nas".to_string(),
            ..ProviderForm::default()
        };
        let endpoint = form.build_endpoint().expect("webdav endpoint");
        let ProviderTransport::WebDav(dav) = &endpoint.transport else {
            panic!("expected WebDAV transport");
        };
        assert_eq!(dav.endpoint, "http://127.0.0.1:8080/dav");
        assert_eq!(dav.prefix, "limnium/slabs/");
        assert_eq!(dav.credentials.username_env, "NAS_USERNAME");
        assert_eq!(dav.credentials.password_env, "NAS_PASSWORD");
        assert_eq!(
            dav.credentials
                .credentials_file
                .as_deref()
                .map(Path::to_path_buf),
            Some(std::path::PathBuf::from("/keys/webdav.credentials"))
        );
        assert_eq!(dav.credentials.profile.as_deref(), Some("nas"));
        assert_eq!(ProviderForm::from_endpoint(&endpoint), form);
    }

    #[test]
    fn provider_form_validation_errors_are_friendly_and_redacted() {
        // Missing / malformed id.
        let mut form = ProviderForm::default();
        assert!(form.build_endpoint().unwrap_err().contains("id"));
        form.id = "bad/id".to_string();
        assert!(form.build_endpoint().unwrap_err().contains("Provider id"));

        // Empty local dir.
        form = ProviderForm {
            id: "local".to_string(),
            ..ProviderForm::default()
        };
        assert!(form
            .build_endpoint()
            .unwrap_err()
            .contains("directory path"));

        // Bad HTTP scheme.
        form = ProviderForm {
            id: "http".to_string(),
            kind: ProviderKind::Http,
            base_url: "ftp://nope".to_string(),
            ..ProviderForm::default()
        };
        assert!(form.build_endpoint().unwrap_err().contains("http://"));

        // S3 requires bucket and accepts HTTPS endpoints.
        form = ProviderForm {
            id: "b2".to_string(),
            kind: ProviderKind::S3,
            endpoint: "https://s3.example.com".to_string(),
            ..ProviderForm::default()
        };
        let error = form.build_endpoint().unwrap_err();
        assert!(error.contains("bucket"), "{error}");
        form.bucket = "limnium".to_string();
        let s3 = form.build_endpoint().expect("https S3 endpoint accepted");
        assert!(
            matches!(
                s3.transport,
                ProviderTransport::S3(ref transport) if transport.endpoint == "https://s3.example.com"
            ),
            "https endpoint kept: {:?}",
            s3.transport
        );
        form.endpoint = "ftp://127.0.0.1:9000".to_string();
        assert!(form
            .build_endpoint()
            .unwrap_err()
            .contains("http:// or https://"));
        form.endpoint = "http://127.0.0.1:9000".to_string();
        form.latency_ms = "fast".to_string();
        assert!(form.build_endpoint().unwrap_err().contains("Latency"));
        form.latency_ms = "0".to_string();
        form.storage_class = "lukewarm".to_string();
        assert!(form.build_endpoint().unwrap_err().contains("storage class"));

        // WebDAV requires endpoint and accepts HTTPS endpoints.
        form = ProviderForm {
            id: "nas".to_string(),
            kind: ProviderKind::WebDav,
            ..ProviderForm::default()
        };
        assert!(form
            .build_endpoint()
            .unwrap_err()
            .contains("WebDAV endpoint"));
        form.endpoint = "https://nas.example.com/dav".to_string();
        let dav = form
            .build_endpoint()
            .expect("https WebDAV endpoint accepted");
        assert!(
            matches!(
                dav.transport,
                ProviderTransport::WebDav(ref transport) if transport.endpoint == "https://nas.example.com/dav"
            ),
            "https endpoint kept: {:?}",
            dav.transport
        );
        // The form has no raw password/secret field at all.
        let debug = format!("{form:?}");
        assert!(!debug.to_lowercase().contains("secret_value"));
        assert!(!debug.to_lowercase().contains("raw_password"));
    }

    #[test]
    fn space_and_duplicates_request_defaults_match_cli_and_core() {
        let scan = SpaceScanRequest::default();
        assert!(scan.path.is_empty(), "path defaults empty");
        assert_eq!(scan.summary_depth, None);
        assert_eq!(scan.top, limnium_core::space::DEFAULT_TOP);
        assert_eq!(scan.max_depth, None);
        assert_eq!(scan.max_entries, None);

        let reclaim = ReclaimRequest::default();
        assert!(reclaim.retention.is_empty(), "empty policy keeps all");
        assert!(reclaim.source.is_none());
        assert!(reclaim.candidates.is_empty(), "no candidates");
        assert!(reclaim.tier_policy.is_none());
        assert_eq!(reclaim.free_bytes, None);
        assert_eq!(reclaim.capacity_bytes, None);
        assert_eq!(reclaim.growth_window, None);

        let dups = DuplicatesScanRequest::default();
        assert!(dups.paths.is_empty(), "paths default empty");
        assert!(!dups.from_snapshots);
        assert!(!dups.include_snapshots);
        assert!(dups.seqs.is_empty(), "seqs default empty");
        assert!((dups.min_jaccard - limnium_core::duplicates::DEFAULT_MIN_JACCARD).abs() < 1e-12);
        assert_eq!(dups.chunk_kb, None);
        assert_eq!(dups.min_file_size, 0);
        assert_eq!(dups.max_file_size, None);
        assert!(dups.extensions.is_empty(), "extensions default empty");
        assert!(dups.perceptual);
        assert_eq!(
            dups.perceptual_max_distance,
            limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE
        );
        assert_eq!(dups.max_files, None);
        assert!(!dups.only_exact);
        assert_eq!(dups.top_clusters, None);

        let plan = SpaceCleanupPlanRequest::default();
        assert!(plan.source.is_empty(), "source defaults empty");
        assert!(plan.candidates.is_empty(), "candidates default empty");
        assert!(plan.selector.is_none());
        assert!(plan.backup, "backup-before-cleanup defaults on");
        assert!(plan.tag.is_none());
        assert!(!plan.dry_run);
    }

    fn flow_plan(plan_id: &str, backup_seq: Option<u64>) -> CleanupPlan {
        CleanupPlan {
            plan_id: plan_id.to_string(),
            source: "/tmp/src".to_string(),
            selector: "manual".to_string(),
            backup_seq,
            backup_tag: backup_seq.map(|_| "pre-cleanup".to_string()),
            files: vec![limnium_core::space::CleanupPlanFile {
                path: "victim.txt".to_string(),
                size: 5,
                mtime_ms: 1,
                fingerprint: "f".to_string(),
                reason: "candidate".to_string(),
            }],
            total_bytes: 5,
            notes: Vec::new(),
        }
    }

    #[test]
    fn cleanup_flow_requires_exact_plan_confirmation() {
        let mut flow = CleanupFlow::default();
        assert!(flow.backup, "snapshot-first preference defaults on");
        assert!(!flow.has_state(), "default flow is empty");
        assert!(!flow.is_confirmed(), "nothing confirmed");
        flow.confirm_current_plan();
        assert!(!flow.is_confirmed(), "no plan to confirm");

        flow.set_plan(flow_plan("plan-1", Some(3)));
        assert!(flow.has_state());
        assert!(!flow.is_confirmed());
        flow.confirm_current_plan();
        assert!(flow.is_confirmed());
        assert_eq!(flow.confirmed_plan_id.as_deref(), Some("plan-1"));

        // A different plan id never inherits the confirmation.
        flow.set_plan(flow_plan("plan-2", Some(4)));
        assert!(!flow.is_confirmed(), "new plan clears confirmation");
        assert_eq!(flow.confirmed_plan_id, None);
        flow.confirm_current_plan();
        assert!(flow.is_confirmed());
        flow.clear_confirmation();
        assert!(!flow.is_confirmed());

        flow.plan_error = Some("boom".to_string());
        flow.reset_plan();
        assert!(!flow.has_state(), "reset clears plan, errors, reports");
        assert!(flow.backup, "reset keeps the snapshot-first preference");
        flow.clear();
    }

    #[test]
    fn mock_client_cannot_plan_execute_or_undo_cleanup_offline() {
        let client = MockClient;
        assert!(client
            .space_cleanup_plan(&SpaceCleanupPlanRequest::default())
            .is_none());
        let duplicates = DuplicatesCleanupPlanRequest {
            scan: DuplicatesScanRequest::default(),
            policy: DuplicatePolicy::NewestWins,
            backup: true,
            tag: None,
            dry_run: false,
        };
        assert!(client.duplicates_cleanup_plan(&duplicates).is_none());
        let plan = flow_plan("plan-1", Some(1));
        assert!(client
            .space_cleanup_execute(&SpaceCleanupExecuteRequest {
                plan: plan.clone(),
                confirm: Some(plan.plan_id.clone()),
                trash_dir: None,
                dry_run: false,
            })
            .is_none());
        assert!(client
            .space_cleanup_undo(&SpaceCleanupUndoRequest {
                plan,
                to: "/tmp/restored".to_string(),
                path: None,
                overwrite: false,
            })
            .is_none());
    }

    #[test]
    fn cleanup_replies_parse_from_daemon_json() {
        let outcome: DuplicatesCleanupOutcome = serde_json::from_value(serde_json::json!({
            "plan": {
                "plan_id": "abc",
                "source": "/tmp/src",
                "selector": "duplicates:exact:newest-wins",
                "files": [],
                "total_bytes": 0,
                "notes": []
            },
            "selected": {
                "policy": "newest-wins",
                "clusters_selected": 0,
                "review_only_clusters": 1,
                "candidates": [],
                "kept": [],
                "bytes_selected": 0,
                "notes": ["near cluster untouched"]
            },
            "summary": {
                "files_scanned": 2,
                "bytes_scanned": 10,
                "exact_clusters": 0,
                "near_clusters": 1,
                "perceptual_clusters": 0,
                "exact_reclaimable_bytes": 0,
                "similar_potential_bytes": 5
            }
        }))
        .expect("parse duplicates cleanup outcome");
        assert_eq!(outcome.plan.plan_id, "abc");
        assert_eq!(outcome.selected.policy, DuplicatePolicy::NewestWins);
        assert_eq!(outcome.selected.review_only_clusters, 1);
        assert_eq!(outcome.summary.files_scanned, 2);
        assert_eq!(outcome.summary.near_clusters, 1);

        let undo: CleanupUndoReport = serde_json::from_value(serde_json::json!({
            "plan_id": "abc",
            "backup_seq": 3,
            "files": 4,
            "directories": 2,
            "symlinks": 0,
            "hardlinks": 0,
            "bytes": 4096,
            "skipped": ["existing.txt"]
        }))
        .expect("parse cleanup undo reply");
        assert_eq!(undo.plan_id, "abc");
        assert_eq!(undo.backup_seq, 3);
        assert_eq!(undo.files, 4);
        assert_eq!(undo.skipped, vec!["existing.txt".to_string()]);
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

#[cfg(test)]
mod consumer_provider_tests {
    use super::*;

    fn form_for(kind: ProviderKind) -> ProviderForm {
        ProviderForm {
            id: "r2".to_string(),
            kind,
            prefix: "limnium/slabs/".to_string(),
            token_ref: "file:/home/me/.config/limnium/oauth/token.json".to_string(),
            client_id: "app-client-id".to_string(),
            client_secret_ref: "env:LIMNIUM_OAUTH_CLIENT_SECRET".to_string(),
            latency_ms: "3".to_string(),
            ..ProviderForm::default()
        }
    }

    #[test]
    fn consumer_provider_kinds_are_listed_with_distinct_keys() {
        assert_eq!(ProviderKind::ALL.len(), 11);
        let mut keys: Vec<&str> = ProviderKind::ALL.iter().map(|kind| kind.key()).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), ProviderKind::ALL.len());
        assert_eq!(ProviderKind::Dropbox.key(), "dropbox");
        assert_eq!(ProviderKind::GoogleDrive.key(), "google-drive");
        assert_eq!(ProviderKind::OneDrive.key(), "onedrive");
        assert_eq!(ProviderKind::GoogleDrive.label(), "Google Drive");
        assert_eq!(ProviderKind::OneDrive.label(), "OneDrive");
    }

    #[test]
    fn oauth_provider_forms_build_and_roundtrip_every_consumer_transport() {
        for kind in [
            ProviderKind::Dropbox,
            ProviderKind::GoogleDrive,
            ProviderKind::OneDrive,
        ] {
            let form = form_for(kind);
            let endpoint = form.build_endpoint().expect("oauth endpoint");
            assert_eq!(endpoint.id, "r2");
            assert_eq!(endpoint.latency_ms, 3);
            match (&kind, &endpoint.transport) {
                (ProviderKind::Dropbox, ProviderTransport::Dropbox(dropbox)) => {
                    assert_eq!(dropbox.prefix, "limnium/slabs/");
                    assert_eq!(dropbox.token_ref, form.token_ref);
                    assert_eq!(dropbox.client_id, "app-client-id");
                    assert_eq!(
                        dropbox.client_secret_ref.as_deref(),
                        Some("env:LIMNIUM_OAUTH_CLIENT_SECRET")
                    );
                }
                (ProviderKind::GoogleDrive, ProviderTransport::GoogleDrive(drive)) => {
                    assert_eq!(drive.prefix, "limnium/slabs/");
                    assert_eq!(drive.token_ref, form.token_ref);
                    assert_eq!(drive.client_id, "app-client-id");
                }
                (ProviderKind::OneDrive, ProviderTransport::OneDrive(onedrive)) => {
                    assert_eq!(onedrive.prefix, "limnium/slabs/");
                    assert_eq!(onedrive.token_ref, form.token_ref);
                    assert_eq!(onedrive.client_id, "app-client-id");
                }
                other => panic!("unexpected transport for {kind:?}: {other:?}"),
            }
            assert_eq!(ProviderForm::from_endpoint(&endpoint), form);
            let entry = provider_entry_from_value(
                &serde_json::to_value(&endpoint).expect("serialize endpoint"),
            )
            .expect("provider entry");
            assert_eq!(entry.kind, kind.key());
            assert!(
                entry.credential_summary.contains("file:"),
                "{}",
                entry.credential_summary
            );
            assert!(entry.detail.contains("limnium/slabs/"), "{}", entry.detail);
        }
    }

    #[test]
    fn oauth_provider_form_rejects_raw_secrets_and_missing_fields() {
        let mut form = form_for(ProviderKind::Dropbox);
        form.token_ref = "sl.RAW-ACCESS-TOKEN".to_string();
        let error = form.build_endpoint().unwrap_err();
        assert!(error.contains("file:PATH"), "{error}");

        form = form_for(ProviderKind::Dropbox);
        form.token_ref.clear();
        assert!(form.build_endpoint().is_err(), "token ref required");

        form = form_for(ProviderKind::GoogleDrive);
        form.client_id.clear();
        assert!(form.build_endpoint().is_err(), "client id required");

        form = form_for(ProviderKind::OneDrive);
        form.client_secret_ref = "not-a-reference".to_string();
        let error = form.build_endpoint().unwrap_err();
        assert!(
            error.contains("reference") || error.contains("env:"),
            "{error}"
        );
        // The form has no raw secret fields; only references.
        let debug = format!("{:?}", form_for(ProviderKind::Dropbox));
        assert!(debug.contains("token_ref"), "{debug}");
        assert!(!debug.contains("access_token"), "{debug}");
    }

    #[test]
    fn consumer_provider_entries_parse_from_provider_list_reply() {
        let reply = serde_json::json!({
            "providers": [
                {
                    "id": "dbx",
                    "transport": {
                        "dropbox": {
                            "token_ref": "file:/home/me/dbx.token.json",
                            "client_id": "cli",
                            "prefix": "limnium/slabs/"
                        }
                    },
                    "latency_ms": 0,
                    "storage_class": null
                },
                {
                    "id": "gdr",
                    "transport": {
                        "google-drive": {
                            "token_ref": "file:/home/me/gdr.token.json",
                            "client_id": "cli",
                            "prefix": "limnium/slabs/",
                            "resumable_threshold": 5_242_880
                        }
                    },
                    "latency_ms": 0,
                    "storage_class": null
                },
                {
                    "id": "od",
                    "transport": {
                        "onedrive": {
                            "token_ref": "file:/home/me/od.token.json",
                            "client_id": "cli",
                            "prefix": "limnium/slabs/"
                        }
                    },
                    "latency_ms": 0,
                    "storage_class": null
                }
            ],
            "allow_archive": false
        });
        let view = providers_view_from_value(&reply);
        assert_eq!(view.providers.len(), 3);
        assert_eq!(view.providers[0].kind, "dropbox");
        assert_eq!(
            view.providers[0].location,
            limnium_core::dropbox::DEFAULT_API_BASE
        );
        assert!(view.providers[0].credential_summary.contains("file:"));
        assert_eq!(view.providers[1].kind, "google-drive");
        assert_eq!(
            view.providers[1].location,
            limnium_core::gdrive::DEFAULT_DRIVE_BASE
        );
        assert_eq!(view.providers[2].kind, "onedrive");
        assert_eq!(
            view.providers[2].location,
            limnium_core::onedrive::DEFAULT_GRAPH_BASE
        );
    }

    #[test]
    fn sftp_provider_form_builds_roundtrips_and_redacts() {
        let form = ProviderForm {
            id: "nas".to_string(),
            kind: ProviderKind::Sftp,
            sftp_host: "nas.lan".to_string(),
            sftp_port: "2222".to_string(),
            sftp_username: "backup".to_string(),
            prefix: "/srv/limnium/slabs".to_string(),
            sftp_password_ref: "env:LIMNIUM_SFTP_PASSWORD".to_string(),
            sftp_key_ref: "file:/keys/id_ed25519".to_string(),
            sftp_key_passphrase_ref: "env:LIMNIUM_SFTP_KEY_PASSPHRASE".to_string(),
            sftp_host_key_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                .to_string(),
            sftp_known_hosts_ref: "file:/keys/known_hosts".to_string(),
            latency_ms: "4".to_string(),
            ..ProviderForm::default()
        };
        let endpoint = form.build_endpoint().expect("sftp endpoint");
        assert_eq!(endpoint.id, "nas");
        assert_eq!(endpoint.latency_ms, 4);
        let ProviderTransport::Sftp(sftp) = &endpoint.transport else {
            panic!("expected SFTP transport");
        };
        assert_eq!(sftp.host, "nas.lan");
        assert_eq!(sftp.port, 2222);
        assert_eq!(sftp.username, "backup");
        assert_eq!(sftp.prefix, "/srv/limnium/slabs");
        assert_eq!(
            sftp.password_ref.as_deref(),
            Some("env:LIMNIUM_SFTP_PASSWORD")
        );
        assert_eq!(sftp.key_ref.as_deref(), Some("file:/keys/id_ed25519"));
        assert_eq!(
            sftp.key_passphrase_ref.as_deref(),
            Some("env:LIMNIUM_SFTP_KEY_PASSPHRASE")
        );
        assert!(sftp.host_key_fingerprint.is_some());
        assert_eq!(
            ProviderForm::from_endpoint(&endpoint).kind,
            ProviderKind::Sftp
        );
        assert_eq!(ProviderForm::from_endpoint(&endpoint), form);

        let entry = provider_entry_from_value(
            &serde_json::to_value(&endpoint).expect("serialize endpoint"),
        )
        .expect("provider entry");
        assert_eq!(entry.kind, "sftp");
        assert_eq!(entry.location, "backup@nas.lan:2222");
        assert!(entry
            .credential_summary
            .contains("password env:LIMNIUM_SFTP_PASSWORD"));
        assert!(entry.credential_summary.contains("file:/keys/id_ed25519"));
        assert!(entry
            .credential_summary
            .contains("known_hosts file:/keys/known_hosts"));
        assert!(entry.detail.contains("/srv/limnium/slabs"));

        // Raw secrets are rejected; host key policy and auth refs are required.
        let mut bad = form.clone();
        bad.sftp_password_ref = "raw-password-value".to_string();
        let error = bad.build_endpoint().unwrap_err();
        assert!(error.contains("env:VAR"), "{error}");
        assert!(!error.contains("raw-password-value"), "{error}");
        let mut bad = form;
        bad.sftp_host_key_fingerprint.clear();
        bad.sftp_known_hosts_ref.clear();
        assert!(bad.build_endpoint().is_err(), "host key policy required");
    }

    #[test]
    fn smb_provider_form_builds_roundtrips_and_redacts() {
        let form = ProviderForm {
            id: "nas-smb".to_string(),
            kind: ProviderKind::Smb,
            smb_host: "nas.lan".to_string(),
            smb_port: "8445".to_string(),
            smb_share: "backups".to_string(),
            smb_username: "backup".to_string(),
            smb_password_ref: "env:LIMNIUM_SMB_PASSWORD".to_string(),
            smb_domain: "CORP".to_string(),
            prefix: "limnium/slabs".to_string(),
            smb_require_encryption: true,
            latency_ms: "2".to_string(),
            ..ProviderForm::default()
        };
        let endpoint = form.build_endpoint().expect("smb endpoint");
        assert_eq!(endpoint.id, "nas-smb");
        assert_eq!(endpoint.latency_ms, 2);
        let ProviderTransport::Smb(smb) = &endpoint.transport else {
            panic!("expected SMB transport");
        };
        assert_eq!(smb.host, "nas.lan");
        assert_eq!(smb.port, 8445);
        assert_eq!(smb.share, "backups");
        assert_eq!(smb.username, "backup");
        assert_eq!(smb.password_ref, "env:LIMNIUM_SMB_PASSWORD");
        assert_eq!(smb.domain.as_deref(), Some("CORP"));
        assert_eq!(smb.prefix, "limnium/slabs");
        assert!(smb.require_signing);
        assert!(smb.require_encryption);
        assert_eq!(ProviderForm::from_endpoint(&endpoint), form);

        let entry = provider_entry_from_value(
            &serde_json::to_value(&endpoint).expect("serialize endpoint"),
        )
        .expect("provider entry");
        assert_eq!(entry.kind, "smb");
        assert!(
            entry.location.contains("backup@nas.lan:8445"),
            "{}",
            entry.location
        );
        assert!(
            entry.location.contains("share backups"),
            "{}",
            entry.location
        );
        assert!(entry
            .credential_summary
            .contains("password env:LIMNIUM_SMB_PASSWORD"));
        assert!(entry.credential_summary.contains("domain CORP"));
        assert!(entry.credential_summary.contains("encryption required"));
        assert!(entry.detail.contains("limnium/slabs"));

        // Raw secrets are rejected; required fields are validated.
        let mut bad = form.clone();
        bad.smb_password_ref = "raw-password-value".to_string();
        let error = bad.build_endpoint().unwrap_err();
        assert!(error.contains("env:VAR"), "{error}");
        assert!(!error.contains("raw-password-value"), "{error}");
        let mut bad = form;
        bad.smb_share.clear();
        assert!(bad.build_endpoint().is_err(), "share required");
    }

    #[test]
    fn smb_provider_fields_are_editable() {
        let mut form = ProviderForm::default();
        for (field, value) in [
            (ProviderField::SmbHost, "nas.lan"),
            (ProviderField::SmbPort, "445"),
            (ProviderField::SmbShare, "backups"),
            (ProviderField::SmbUsername, "backup"),
            (ProviderField::SmbPasswordRef, "env:LIMNIUM_SMB_PASSWORD"),
            (ProviderField::SmbDomain, "CORP"),
        ] {
            *form.field_mut(field) = value.to_string();
            assert_eq!(form.field(field), value);
        }
        assert!(form.smb_require_signing, "signing required by default");
        assert!(!form.smb_require_encryption, "encryption opt-in");
    }

    #[test]
    fn provider_form_accepts_keychain_references_without_touching_keychain() {
        let mut s3 = ProviderForm {
            id: "b2".to_string(),
            kind: ProviderKind::S3,
            endpoint: "http://127.0.0.1:9000".to_string(),
            bucket: "limnium-backups".to_string(),
            access_key_env: "keychain:limnium/app-s3-access".to_string(),
            secret_key_env: "keychain:limnium/app-s3-secret".to_string(),
            ..ProviderForm::default()
        };
        let endpoint = s3.build_endpoint().expect("s3 keychain refs");
        let ProviderTransport::S3(transport) = &endpoint.transport else {
            panic!("expected S3 transport");
        };
        assert_eq!(
            transport.credentials.access_key_env,
            "keychain:limnium/app-s3-access"
        );
        assert_eq!(
            transport.credentials.secret_key_env,
            "keychain:limnium/app-s3-secret"
        );
        s3.secret_key_env = "raw secret value".to_string();
        assert!(s3.build_endpoint().is_err(), "raw S3 secret refused");

        let dav = ProviderForm {
            id: "nas".to_string(),
            kind: ProviderKind::WebDav,
            endpoint: "http://127.0.0.1:8080/dav".to_string(),
            username_env: "keychain:limnium/app-dav-user".to_string(),
            password_env: "keychain:limnium/app-dav-password".to_string(),
            ..ProviderForm::default()
        };
        let endpoint = dav.build_endpoint().expect("webdav keychain refs");
        let ProviderTransport::WebDav(transport) = &endpoint.transport else {
            panic!("expected WebDAV transport");
        };
        assert_eq!(
            transport.credentials.password_env,
            "keychain:limnium/app-dav-password"
        );

        let sftp = ProviderForm {
            id: "nas-sftp".to_string(),
            kind: ProviderKind::Sftp,
            sftp_host: "nas.lan".to_string(),
            sftp_username: "backup".to_string(),
            sftp_password_ref: "keychain:limnium/app-sftp-password".to_string(),
            sftp_host_key_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                .to_string(),
            ..ProviderForm::default()
        };
        sftp.build_endpoint().expect("sftp keychain refs");

        let smb = ProviderForm {
            id: "nas-smb".to_string(),
            kind: ProviderKind::Smb,
            smb_host: "nas.lan".to_string(),
            smb_share: "backups".to_string(),
            smb_username: "backup".to_string(),
            smb_password_ref: "keychain:limnium/app-smb-password".to_string(),
            ..ProviderForm::default()
        };
        smb.build_endpoint().expect("smb keychain refs");

        let mut oauth = form_for(ProviderKind::Dropbox);
        oauth.client_secret_ref = "keychain:limnium/app-oauth-secret".to_string();
        let endpoint = oauth
            .build_endpoint()
            .expect("oauth keychain client secret");
        let ProviderTransport::Dropbox(transport) = &endpoint.transport else {
            panic!("expected Dropbox transport");
        };
        assert_eq!(
            transport.client_secret_ref.as_deref(),
            Some("keychain:limnium/app-oauth-secret")
        );
        // OAuth token files stay file:PATH only.
        oauth.token_ref = "keychain:limnium/app-oauth-token".to_string();
        let error = oauth.build_endpoint().unwrap_err();
        assert!(error.contains("file:PATH"), "{error}");
    }

    #[test]
    fn oauth_provider_fields_are_editable() {
        let mut form = ProviderForm::default();
        for (field, value) in [
            (ProviderField::TokenRef, "file:/tmp/t.json"),
            (ProviderField::ClientId, "client-id"),
            (ProviderField::ClientSecretRef, "env:SECRET"),
        ] {
            *form.field_mut(field) = value.to_string();
            assert_eq!(form.field(field), value);
        }
    }
}
