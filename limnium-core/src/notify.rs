//! Alerting and notifications (#91).
//!
//! The daemon raises an [`AlertEvent`] on the events an operator cares
//! about — snapshot success / failure, an at-risk RPO, low disk space,
//! audit anomalies, and new duplicate clusters found by the recurring
//! duplicates monitor — records it in the vault's alert history
//! (`alerts.json`), and delivers it to every configured webhook whose
//! event filter matches. Webhooks are opt-in: an air-gapped vault with
//! no configured webhooks sends nothing over the network.
//!
//! Transport is the existing HTTP/1.1 client in
//! [`crate::http`]: `http://` and `https://` webhook URLs are accepted;
//! HTTPS uses the in-process pure-Rust rustls client (OS native roots,
//! no insecure-skip-verify switch). Webhook URLs routinely embed bearer
//! tokens in their path, so every label, error, and payload path is
//! redacted through [`crate::diagnostics`] before it can reach a log, a
//! UI surface, or an alert record.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::diagnostics::redact_text;
use crate::error::{Result, VaultError};
use crate::http::{Endpoint, HttpClient};

/// Alert-history file inside the vault directory.
pub const ALERTS_FILE: &str = "alerts.json";
/// Alert-history schema version.
pub const ALERTS_SCHEMA: u32 = 1;
/// Maximum number of alert records kept in the alert center.
pub const MAX_ALERT_HISTORY: usize = 50;
/// Webhook payload schema version.
pub const WEBHOOK_SCHEMA: u32 = 1;
/// Maximum characters kept in one alert message.
const MAX_ALERT_CHARS: usize = 800;

/// One alertable event kind. Serialized as `snake_case`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    SnapshotSuccess,
    SnapshotFailure,
    AtRisk,
    LowSpace,
    AuditAnomaly,
    /// The recurring duplicates monitor found new duplicate clusters
    /// (#96, #111).
    DuplicatesFound,
    /// A ``verify``/``scrub`` run found corrupt or missing data (#211).
    VerifyFailure,
    /// A proof-of-retrievability challenge failed (#211).
    PorFailure,
    /// The signed catalog anchor detected a rollback or modification (#211).
    AnchorRollback,
    /// A legal hold was applied or released (#211).
    HoldChange,
    /// An air-gap export is waiting for its marked removable volume (#211).
    WaitingForMedia,
    /// A user-configured pre/post-snapshot command hook failed or timed
    /// out (#196).
    HookFailure,
    /// A scheduled or manual air-gap export onto detachable media
    /// failed (#209).
    ExportFailure,
    /// A network-first remote read failed, failed over between
    /// locators, or was refused by its budget / an unsupported scheme
    /// (#271); `details.class` carries the `RemoteErrorClass`.
    RemoteReadFailure,
    /// Canary/honeytoken or ransomware indicators were detected in a
    /// snapshot or restored tree (#297); `details.recommended_recovery_seq`
    /// names the clean recovery snapshot.
    RansomwareSuspected,
    /// Snapshot-delta anomaly detectors fired without ransomware
    /// indicators (#297).
    Anomaly,
    /// An attested restore drill breached its RTO/RPO target (#297).
    SlaBreach,
    /// The classification engine found sensitive data in a path the
    /// policy marks as unexpected (#299).
    SensitiveData,
    /// A classification policy blocked an export/share/portal/MCP
    /// transfer of sensitive data (#299).
    DataExfiltration,
    /// A governed agent/MCP action was refused by token scope or policy
    /// (#296).
    AgentBlocked,
    /// A destructive agent change was detected against a checkpoint
    /// (#296).
    AgentAnomaly,
    Test,
}

impl AlertKind {
    /// Every kind in display order.
    pub const ALL: [AlertKind; 22] = [
        AlertKind::SnapshotSuccess,
        AlertKind::SnapshotFailure,
        AlertKind::AtRisk,
        AlertKind::LowSpace,
        AlertKind::AuditAnomaly,
        AlertKind::DuplicatesFound,
        AlertKind::VerifyFailure,
        AlertKind::PorFailure,
        AlertKind::AnchorRollback,
        AlertKind::HoldChange,
        AlertKind::WaitingForMedia,
        AlertKind::HookFailure,
        AlertKind::ExportFailure,
        AlertKind::RemoteReadFailure,
        AlertKind::RansomwareSuspected,
        AlertKind::Anomaly,
        AlertKind::SlaBreach,
        AlertKind::SensitiveData,
        AlertKind::DataExfiltration,
        AlertKind::AgentBlocked,
        AlertKind::AgentAnomaly,
        AlertKind::Test,
    ];

    /// Canonical wire name (`snapshot_success`, …).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            AlertKind::SnapshotSuccess => "snapshot_success",
            AlertKind::SnapshotFailure => "snapshot_failure",
            AlertKind::AtRisk => "at_risk",
            AlertKind::LowSpace => "low_space",
            AlertKind::AuditAnomaly => "audit_anomaly",
            AlertKind::DuplicatesFound => "duplicates_found",
            AlertKind::VerifyFailure => "verify_failure",
            AlertKind::PorFailure => "por_failure",
            AlertKind::AnchorRollback => "anchor_rollback",
            AlertKind::HoldChange => "hold_change",
            AlertKind::WaitingForMedia => "waiting_for_media",
            AlertKind::HookFailure => "hook_failure",
            AlertKind::ExportFailure => "export_failure",
            AlertKind::RemoteReadFailure => "remote_read_failure",
            AlertKind::RansomwareSuspected => "ransomware_suspected",
            AlertKind::Anomaly => "anomaly",
            AlertKind::SlaBreach => "sla_breach",
            AlertKind::SensitiveData => "sensitive_data",
            AlertKind::DataExfiltration => "data_exfiltration",
            AlertKind::AgentBlocked => "agent_blocked",
            AlertKind::AgentAnomaly => "agent_anomaly",
            AlertKind::Test => "test",
        }
    }

    /// Human label for the alert center.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            AlertKind::SnapshotSuccess => "Snapshot succeeded",
            AlertKind::SnapshotFailure => "Snapshot failed",
            AlertKind::AtRisk => "Backup at risk",
            AlertKind::LowSpace => "Low disk space",
            AlertKind::AuditAnomaly => "Audit anomaly",
            AlertKind::DuplicatesFound => "New duplicates found",
            AlertKind::VerifyFailure => "Verification failed",
            AlertKind::PorFailure => "Proof-of-retrievability failed",
            AlertKind::AnchorRollback => "Catalog anchor rollback detected",
            AlertKind::HoldChange => "Legal hold changed",
            AlertKind::WaitingForMedia => "Waiting for media",
            AlertKind::HookFailure => "Snapshot hook failed",
            AlertKind::ExportFailure => "Export failed",
            AlertKind::RemoteReadFailure => "Remote read failed",
            AlertKind::RansomwareSuspected => "Ransomware suspected",
            AlertKind::Anomaly => "Backup anomaly detected",
            AlertKind::SlaBreach => "Recovery SLA breach",
            AlertKind::SensitiveData => "Sensitive data detected",
            AlertKind::DataExfiltration => "Data exfiltration blocked",
            AlertKind::AgentBlocked => "Agent action blocked",
            AlertKind::AgentAnomaly => "Destructive agent change detected",
            AlertKind::Test => "Test alert",
        }
    }

    /// Parse a wire name or friendly alias (case-insensitive; `-` and
    /// spaces are treated as `_`). `all` is accepted only by
    /// [`Self::parse_list`].
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let normalized = text.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match normalized.as_str() {
            "snapshot_success" | "success" | "snapshot_ok" => Some(AlertKind::SnapshotSuccess),
            "snapshot_failure" | "failure" | "failed" | "snapshot_failed" => {
                Some(AlertKind::SnapshotFailure)
            }
            "at_risk" | "atrisk" | "rpo" => Some(AlertKind::AtRisk),
            "low_space" | "lowspace" | "disk_full" => Some(AlertKind::LowSpace),
            "audit_anomaly" | "audit" => Some(AlertKind::AuditAnomaly),
            "anomaly" | "backup_anomaly" => Some(AlertKind::Anomaly),
            "duplicates_found" | "duplicates" | "duplicate" | "duplicates_monitor" => {
                Some(AlertKind::DuplicatesFound)
            }
            "verify_failure" | "verify" | "scrub_failure" => Some(AlertKind::VerifyFailure),
            "por_failure" | "por" | "por_failed" => Some(AlertKind::PorFailure),
            "anchor_rollback" | "anchor" | "rollback" => Some(AlertKind::AnchorRollback),
            "hold_change" | "hold" | "holds" => Some(AlertKind::HoldChange),
            "waiting_for_media" | "waiting" | "media" => Some(AlertKind::WaitingForMedia),
            "hook_failure" | "hook" | "hooks" | "hook_failed" => Some(AlertKind::HookFailure),
            "export_failure" | "export_failed" | "export" => Some(AlertKind::ExportFailure),
            "remote_read_failure" | "remote_read" | "remote" | "locator" | "failover" => {
                Some(AlertKind::RemoteReadFailure)
            }
            "ransomware_suspected" | "ransomware" | "canary" | "canary_violation" => {
                Some(AlertKind::RansomwareSuspected)
            }
            "sla_breach" | "sla" | "rto_breach" | "rpo_breach" => Some(AlertKind::SlaBreach),
            "sensitive_data" | "sensitive" | "classification" | "dlp_scan" => {
                Some(AlertKind::SensitiveData)
            }
            "data_exfiltration" | "exfiltration" | "exfil" | "dlp" | "dlp_block" => {
                Some(AlertKind::DataExfiltration)
            }
            "agent_blocked" | "agent" | "governance" | "blocked" => Some(AlertKind::AgentBlocked),
            "agent_anomaly" | "destructive" | "agent_change" | "rewind" => {
                Some(AlertKind::AgentAnomaly)
            }
            "test" => Some(AlertKind::Test),
            _ => None,
        }
    }

    /// Parse a comma/whitespace separated event list. An empty list or
    /// `all` / `*` means "all events" and yields an empty `Vec`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] naming the first unknown token.
    pub fn parse_list(text: &str) -> Result<Vec<AlertKind>> {
        let trimmed = text.trim();
        if trimmed.is_empty() || matches!(trimmed.to_ascii_lowercase().as_str(), "all" | "*") {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for token in trimmed.split([',', ' ', '\t', '\n']) {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let kind = Self::parse(token).ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "unknown alert event `{token}` (expected one of: {})",
                    Self::ALL
                        .iter()
                        .map(|kind| kind.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            })?;
            if kind != AlertKind::Test && !out.contains(&kind) {
                out.push(kind);
            }
        }
        Ok(out)
    }
}

/// Delivery payload shape for a webhook (#211): Limnium's own JSON
/// document, or a native Slack / Microsoft Teams / Discord message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookFormat {
    /// Limnium's own JSON payload ([`webhook_payload`]).
    #[default]
    Generic,
    /// Slack incoming webhook (Block Kit blocks plus a `text` fallback).
    Slack,
    /// Microsoft Teams incoming webhook (`MessageCard`).
    Teams,
    /// Discord webhook (rich embed).
    Discord,
}

impl WebhookFormat {
    /// Every format in display order.
    pub const ALL: [WebhookFormat; 4] = [
        WebhookFormat::Generic,
        WebhookFormat::Slack,
        WebhookFormat::Teams,
        WebhookFormat::Discord,
    ];

    /// Canonical wire name (`generic`, `slack`, `teams`, `discord`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            WebhookFormat::Generic => "generic",
            WebhookFormat::Slack => "slack",
            WebhookFormat::Teams => "teams",
            WebhookFormat::Discord => "discord",
        }
    }

    /// Parse a wire name (case-insensitive; `json` is an alias for
    /// `generic`, `msteams` for `teams`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "" | "generic" | "json" => Some(WebhookFormat::Generic),
            "slack" => Some(WebhookFormat::Slack),
            "teams" | "msteams" | "microsoft_teams" => Some(WebhookFormat::Teams),
            "discord" => Some(WebhookFormat::Discord),
            _ => None,
        }
    }
}

/// One configured webhook. `events` empty means "every alert event";
/// [`AlertKind::Test`] test deliveries always reach every enabled
/// webhook so the test button exercises the whole list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub url: String,
    #[serde(default)]
    pub events: Vec<AlertKind>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Payload shape; absent in older `daemon.json` files = `generic`.
    #[serde(default)]
    pub format: WebhookFormat,
}

fn default_enabled() -> bool {
    true
}

impl WebhookConfig {
    /// A new enabled webhook for `url` (validated by
    /// [`NotificationConfig::add_webhook`]).
    #[must_use]
    pub fn new(url: impl Into<String>, events: Vec<AlertKind>) -> Self {
        Self {
            url: url.into(),
            events,
            enabled: true,
            format: WebhookFormat::Generic,
        }
    }

    /// Set the delivery payload format (#211).
    #[must_use]
    pub fn with_format(mut self, format: WebhookFormat) -> Self {
        self.format = format;
        self
    }

    /// True when this webhook wants an alert of `kind`.
    #[must_use]
    pub fn matches(&self, kind: AlertKind) -> bool {
        self.enabled
            && (kind == AlertKind::Test || self.events.is_empty() || self.events.contains(&kind))
    }
}

/// The daemon's notification configuration (persisted in `daemon.json`
/// under `notifications`). Empty by default: nothing is sent anywhere
/// until the user configures a webhook.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationConfig {
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,
    /// Dead-man's-switch heartbeat (#211); absent = no heartbeat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<HeartbeatConfig>,
}

impl NotificationConfig {
    /// Add `webhook`, replacing any entry with the same URL. The URL
    /// must be an `http://` or `https://` endpoint ([`validate_webhook_url`]).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for an invalid webhook URL.
    pub fn add_webhook(&mut self, mut webhook: WebhookConfig) -> Result<()> {
        let url = webhook.url.trim().to_string();
        validate_webhook_url(&url)?;
        webhook.url = url;
        if let Some(existing) = self.webhooks.iter_mut().find(|w| w.url == webhook.url) {
            *existing = webhook;
        } else {
            self.webhooks.push(webhook);
        }
        Ok(())
    }

    /// Remove the webhook with exactly `url`; returns whether one was
    /// removed.
    pub fn remove_webhook(&mut self, url: &str) -> bool {
        let trimmed = url.trim();
        let before = self.webhooks.len();
        self.webhooks.retain(|webhook| webhook.url != trimmed);
        self.webhooks.len() != before
    }

    /// Remove every configured webhook.
    pub fn clear_webhooks(&mut self) {
        self.webhooks.clear();
    }

    /// Install or replace the dead-man's-switch heartbeat (#211). The URL
    /// must be `http://` or `https://`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for an invalid URL.
    pub fn set_heartbeat(&mut self, mut heartbeat: HeartbeatConfig) -> Result<()> {
        let url = heartbeat.url.trim().to_string();
        validate_webhook_url(&url)?;
        heartbeat.url = url;
        self.heartbeat = Some(heartbeat);
        Ok(())
    }

    /// Remove the configured heartbeat, if any.
    pub fn clear_heartbeat(&mut self) {
        self.heartbeat = None;
    }

    /// Enabled webhooks that want `kind`, in configuration order.
    #[must_use]
    pub fn matching(&self, kind: AlertKind) -> Vec<&WebhookConfig> {
        self.webhooks
            .iter()
            .filter(|webhook| webhook.matches(kind))
            .collect()
    }
}

/// Redacted webhook label safe for logs, diagnostics, and UI text:
/// scheme + host (and port) only, with userinfo, path, and query
/// stripped. Never returns the raw URL.
#[must_use]
pub fn redact_webhook_url(url: &str) -> String {
    let trimmed = url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "<redacted-webhook>".to_string();
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return "<redacted-webhook>".to_string();
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // Drop any userinfo (`user:pass@host`).
    let host = authority.rsplit('@').next().unwrap_or_default();
    if host.is_empty() {
        return "<redacted-webhook>".to_string();
    }
    format!("{scheme}://{host}/…")
}

/// Validate a webhook URL: `http://host[:port][/path[?query]]` or
/// `https://host[:port][/path[?query]]`. HTTPS is delivered in-process
/// by the pure-Rust TLS client in [`crate::http`] (certificate
/// verification against the OS trust store stays on).
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] with a message that never echoes
/// the URL (it may carry a secret token).
pub fn validate_webhook_url(url: &str) -> Result<()> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(VaultError::Corrupt("webhook URL is empty".to_string()));
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err(VaultError::Corrupt(
            "webhook URL must be an http:// or https://host[:port]/path URL (query strings allowed)"
                .to_string(),
        ));
    }
    Endpoint::parse(trimmed).map_err(|_| {
        VaultError::Corrupt(
            "webhook URL must be an http:// or https://host[:port]/path URL (query strings allowed)"
                .to_string(),
        )
    })?;
    Ok(())
}

/// Redacted summary of one configured webhook (the shape CLI/UI show).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookSummary {
    /// Redacted label (`http://host:port/…`), never the raw URL.
    pub webhook: String,
    /// Canonical event names; empty means all events.
    pub events: Vec<String>,
    pub all_events: bool,
    pub enabled: bool,
    /// Delivery payload format (`generic`, `slack`, `teams`, `discord`).
    pub format: String,
}

/// Summaries of every configured webhook, in configuration order.
#[must_use]
pub fn summarize_webhooks(config: &NotificationConfig) -> Vec<WebhookSummary> {
    config
        .webhooks
        .iter()
        .map(|webhook| WebhookSummary {
            webhook: redact_webhook_url(&webhook.url),
            events: webhook
                .events
                .iter()
                .map(|kind| kind.as_str().to_string())
                .collect(),
            all_events: webhook.events.is_empty(),
            enabled: webhook.enabled,
            format: webhook.format.as_str().to_string(),
        })
        .collect()
}

/// One alert event before it is timestamped and recorded.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AlertEvent {
    pub kind: AlertKind,
    /// Message with secrets and path tokens redacted.
    pub message: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub details: Map<String, Value>,
}

impl AlertEvent {
    /// Create an event; the message is redacted through
    /// [`crate::diagnostics::redact_text`] and length-capped.
    #[must_use]
    pub fn new(kind: AlertKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: sanitize_text(&message.into()),
            details: Map::new(),
        }
    }

    /// Attach one whitelisted detail value (string values are
    /// redacted before they are stored).
    #[must_use]
    pub fn with_detail(mut self, key: &str, value: impl Into<Value>) -> Self {
        let value = match value.into() {
            Value::String(text) => Value::String(sanitize_text(&text)),
            other => other,
        };
        self.details.insert(key.to_string(), value);
        self
    }

    /// Human title derived from the kind.
    #[must_use]
    pub fn title(&self) -> &'static str {
        self.kind.title()
    }

    /// Timestamp this event into an alert-center record.
    #[must_use]
    pub fn to_record(&self, ts_ms: u64) -> AlertRecord {
        AlertRecord {
            ts_ms,
            kind: self.kind,
            title: self.kind.title().to_string(),
            message: self.message.clone(),
            details: self.details.clone(),
        }
    }
}

/// One alert-center record (persisted in `alerts.json` and shown by
/// the app).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AlertRecord {
    pub ts_ms: u64,
    pub kind: AlertKind,
    pub title: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub details: Map<String, Value>,
}

/// Redact secrets/paths from alert text and cap its length.
fn sanitize_text(text: &str) -> String {
    let redacted = redact_text(text);
    if redacted.chars().count() <= MAX_ALERT_CHARS {
        return redacted;
    }
    let mut out: String = redacted.chars().take(MAX_ALERT_CHARS).collect();
    out.push('…');
    out
}

/// The JSON document `POSTed` to a webhook for `record`.
#[must_use]
pub fn webhook_payload(record: &AlertRecord) -> Value {
    serde_json::json!({
        "schema": WEBHOOK_SCHEMA,
        "event": record.kind.as_str(),
        "title": record.title,
        "message": record.message,
        "timestamp_ms": record.ts_ms,
        "source": "limnium",
        "app_version": env!("CARGO_PKG_VERSION"),
        "details": record.details,
    })
}

/// Compact JSON request body for a generic webhook delivery.
#[must_use]
pub fn webhook_body(record: &AlertRecord) -> Vec<u8> {
    serde_json::to_vec(&webhook_payload(record)).unwrap_or_default()
}

/// Request body for delivering `record` in `format` (#211).
#[must_use]
pub fn webhook_body_for(record: &AlertRecord, format: WebhookFormat) -> Vec<u8> {
    let payload = match format {
        WebhookFormat::Generic => webhook_payload(record),
        WebhookFormat::Slack => slack_payload(record),
        WebhookFormat::Teams => teams_payload(record),
        WebhookFormat::Discord => discord_payload(record),
    };
    serde_json::to_vec(&payload).unwrap_or_default()
}

/// True for kinds that report a failure (red on chat transports).
const fn is_failure_kind(kind: AlertKind) -> bool {
    matches!(
        kind,
        AlertKind::SnapshotFailure
            | AlertKind::LowSpace
            | AlertKind::AuditAnomaly
            | AlertKind::VerifyFailure
            | AlertKind::PorFailure
            | AlertKind::AnchorRollback
            | AlertKind::RemoteReadFailure
            | AlertKind::RansomwareSuspected
            | AlertKind::Anomaly
            | AlertKind::SlaBreach
            | AlertKind::SensitiveData
            | AlertKind::DataExfiltration
            | AlertKind::AgentBlocked
            | AlertKind::AgentAnomaly
    )
}

const fn is_success_kind(kind: AlertKind) -> bool {
    matches!(kind, AlertKind::SnapshotSuccess | AlertKind::Test)
}

/// Discord embed colour: green for success, red for failure, amber otherwise.
const fn alert_color(kind: AlertKind) -> u32 {
    if is_success_kind(kind) {
        0x002E_7D32
    } else if is_failure_kind(kind) {
        0x00C6_2828
    } else {
        0x00F9_A825
    }
}

/// Teams `MessageCard` theme colour.
const fn alert_theme_color(kind: AlertKind) -> &'static str {
    if is_success_kind(kind) {
        "2E7D32"
    } else if is_failure_kind(kind) {
        "C62828"
    } else {
        "F9A825"
    }
}

/// Format `ts_ms` as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn iso8601_utc(ts_ms: u64) -> String {
    let secs = ts_ms / 1_000;
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let (hour, minute, second) = (sod / 3_600, (sod % 3_600) / 60, sod % 60);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Slack incoming-webhook payload (Block Kit with a plain `text` fallback).
fn slack_payload(record: &AlertRecord) -> Value {
    let fallback = format!("{}: {}", record.title, record.message);
    let context = format!(
        "limnium · {} · {}",
        record.kind.as_str(),
        iso8601_utc(record.ts_ms)
    );
    serde_json::json!({
        "text": fallback,
        "blocks": [
            { "type": "header", "text": { "type": "plain_text", "text": record.title } },
            { "type": "section", "text": { "type": "mrkdwn", "text": record.message } },
            { "type": "context", "elements": [ { "type": "mrkdwn", "text": context } ] }
        ]
    })
}

/// Microsoft Teams incoming-webhook payload (`MessageCard`).
fn teams_payload(record: &AlertRecord) -> Value {
    serde_json::json!({
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "summary": record.title,
        "themeColor": alert_theme_color(record.kind),
        "title": record.title,
        "sections": [{
            "text": record.message,
            "facts": [
                { "name": "Event", "value": record.kind.as_str() },
                { "name": "Source", "value": "limnium" },
                { "name": "Time (UTC)", "value": iso8601_utc(record.ts_ms) }
            ]
        }]
    })
}

/// Discord webhook payload (one rich embed).
fn discord_payload(record: &AlertRecord) -> Value {
    serde_json::json!({
        "embeds": [{
            "title": record.title,
            "description": record.message,
            "color": alert_color(record.kind),
            "timestamp": iso8601_utc(record.ts_ms),
            "footer": { "text": format!("limnium {} · {}", record.kind.as_str(), env!("CARGO_PKG_VERSION")) }
        }]
    })
}

/// Transport seam for webhook delivery (tests inject a recording
/// transport; production uses [`HttpWebhookTransport`]).
pub trait WebhookTransport {
    /// POST `body` as JSON to `url`; returns the HTTP status on a
    /// 2xx response, or a human-readable error.
    fn post_json(&self, url: &str, body: &[u8]) -> std::result::Result<u16, String>;
}

/// Production transport over [`crate::http::HttpClient`] — `http://` and
/// `https://` webhook URLs are both supported (see [`validate_webhook_url`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct HttpWebhookTransport;

impl WebhookTransport for HttpWebhookTransport {
    fn post_json(&self, url: &str, body: &[u8]) -> std::result::Result<u16, String> {
        let client = HttpClient::new(url, None)
            .map_err(|error| sanitize_transport_error(&error.to_string(), url))?;
        let response = client
            .post_json_endpoint(body)
            .map_err(|error| sanitize_transport_error(&error.to_string(), url))?;
        if (200..300).contains(&response.status) {
            return Ok(response.status);
        }
        let snippet: String = redact_text(&response.body_text())
            .chars()
            .take(160)
            .collect();
        if snippet.is_empty() {
            Err(format!("HTTP {}", response.status))
        } else {
            Err(format!("HTTP {} ({snippet})", response.status))
        }
    }
}

/// Make sure a transport error can never echo the raw webhook URL.
fn sanitize_transport_error(error: &str, url: &str) -> String {
    let redacted = redact_text(error);
    redacted.replace(url.trim(), &redact_webhook_url(url))
}

/// Outcome of delivering one alert to one webhook. The `webhook`
/// field is always the redacted label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryOutcome {
    pub webhook: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Deliver `record` to every matching webhook in `config`, returning
/// one redacted outcome per configured webhook that matched.
pub fn deliver_record<T: WebhookTransport + ?Sized>(
    config: &NotificationConfig,
    record: &AlertRecord,
    transport: &T,
) -> Vec<DeliveryOutcome> {
    config
        .webhooks
        .iter()
        .filter(|webhook| webhook.matches(record.kind))
        .map(|webhook| {
            let body = webhook_body_for(record, webhook.format);
            match transport.post_json(&webhook.url, &body) {
                Ok(status) => DeliveryOutcome {
                    webhook: redact_webhook_url(&webhook.url),
                    ok: true,
                    status: Some(status),
                    error: None,
                },
                Err(error) => DeliveryOutcome {
                    webhook: redact_webhook_url(&webhook.url),
                    ok: false,
                    status: None,
                    error: Some(sanitize_transport_error(&error, &webhook.url)),
                },
            }
        })
        .collect()
}

/// Dead-man's-switch heartbeat protocol (#211).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeartbeatStyle {
    /// healthchecks.io-style ping URL: `/start` at the beginning of a
    /// snapshot cycle, the base URL on success, `/fail` on failure.
    #[default]
    Hc,
    /// Uptime Kuma push URL: `?status=up|down&msg=…&ping=0` (success or
    /// failure; the start phase sends nothing).
    Kuma,
    /// POST the JSON event document to the URL unchanged (any receiver).
    Json,
}

impl HeartbeatStyle {
    /// Every style in display order.
    pub const ALL: [HeartbeatStyle; 3] = [
        HeartbeatStyle::Hc,
        HeartbeatStyle::Kuma,
        HeartbeatStyle::Json,
    ];

    /// Canonical wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            HeartbeatStyle::Hc => "hc",
            HeartbeatStyle::Kuma => "kuma",
            HeartbeatStyle::Json => "json",
        }
    }

    /// Parse a wire name (`hc`/`healthchecks`, `kuma`/`uptime_kuma`, `json`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "hc" | "healthchecks" | "healthchecks.io" => Some(HeartbeatStyle::Hc),
            "kuma" | "uptime_kuma" | "uptime-kuma" => Some(HeartbeatStyle::Kuma),
            "json" => Some(HeartbeatStyle::Json),
            _ => None,
        }
    }
}

/// One phase of a snapshot cycle that the heartbeat reports (#211).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeartbeatPhase {
    Start,
    Success,
    Failure,
}

impl HeartbeatPhase {
    /// Canonical wire name (`start`, `success`, `failure`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            HeartbeatPhase::Start => "start",
            HeartbeatPhase::Success => "success",
            HeartbeatPhase::Failure => "failure",
        }
    }

    /// Parse `start`, `success`, or `failure` (case-insensitive).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "start" | "started" => Some(HeartbeatPhase::Start),
            "success" | "ok" | "up" => Some(HeartbeatPhase::Success),
            "failure" | "fail" | "failed" | "down" => Some(HeartbeatPhase::Failure),
            _ => None,
        }
    }
}

/// Dead-man's-switch heartbeat configuration (#211), persisted in
/// `daemon.json` under `notifications.heartbeat`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatConfig {
    pub url: String,
    #[serde(default)]
    pub style: HeartbeatStyle,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

impl HeartbeatConfig {
    /// A new enabled heartbeat for `url` in `style`.
    #[must_use]
    pub fn new(url: impl Into<String>, style: HeartbeatStyle) -> Self {
        Self {
            url: url.into(),
            style,
            enabled: true,
        }
    }
}

/// One heartbeat HTTP request (POST; delivered through the same
/// [`WebhookTransport`] seam as alerts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeartbeatRequest {
    pub url: String,
    pub body: Vec<u8>,
}

/// Percent-encode a query value (RFC 3986 unreserved characters kept).
fn urlencode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Build the heartbeat request for `phase`, or `None` when no heartbeat
/// is enabled or the style sends nothing for that phase (Kuma has no
/// start ping).
#[must_use]
pub fn heartbeat_request(
    config: &HeartbeatConfig,
    phase: HeartbeatPhase,
    message: Option<&str>,
    ts_ms: u64,
) -> Option<HeartbeatRequest> {
    if !config.enabled {
        return None;
    }
    let note = message.map(sanitize_text);
    let base = config.url.trim().trim_end_matches('/').to_string();
    match config.style {
        HeartbeatStyle::Hc => {
            let url = match phase {
                HeartbeatPhase::Start => format!("{base}/start"),
                HeartbeatPhase::Success => base,
                HeartbeatPhase::Failure => format!("{base}/fail"),
            };
            let text = match &note {
                Some(text) => format!("limnium {}: {text}", phase.as_str()),
                None => format!("limnium snapshot {}", phase.as_str()),
            };
            Some(HeartbeatRequest {
                url,
                body: text.into_bytes(),
            })
        }
        HeartbeatStyle::Kuma => {
            if phase == HeartbeatPhase::Start {
                return None;
            }
            let (status, default_message) = if phase == HeartbeatPhase::Success {
                ("up", "snapshot ok")
            } else {
                ("down", "snapshot failed")
            };
            let msg = note.as_deref().unwrap_or(default_message);
            let separator = if base.contains('?') { '&' } else { '?' };
            Some(HeartbeatRequest {
                url: format!(
                    "{base}{separator}status={status}&msg={}&ping=0",
                    urlencode(msg)
                ),
                body: Vec::new(),
            })
        }
        HeartbeatStyle::Json => {
            let body = serde_json::to_vec(&serde_json::json!({
                "schema": WEBHOOK_SCHEMA,
                "event": phase.as_str(),
                "phase": phase.as_str(),
                "message": note,
                "timestamp_ms": ts_ms,
                "source": "limnium",
                "app_version": env!("CARGO_PKG_VERSION"),
            }))
            .unwrap_or_default();
            Some(HeartbeatRequest { url: base, body })
        }
    }
}

/// Deliver the heartbeat for `phase` to the configured URL, if any.
/// Returns the redacted outcome, or `None` when no heartbeat applies.
pub fn deliver_heartbeat<T: WebhookTransport + ?Sized>(
    config: &NotificationConfig,
    phase: HeartbeatPhase,
    message: Option<&str>,
    ts_ms: u64,
    transport: &T,
) -> Option<DeliveryOutcome> {
    let heartbeat = config.heartbeat.as_ref()?;
    let request = heartbeat_request(heartbeat, phase, message, ts_ms)?;
    let label = redact_webhook_url(&heartbeat.url);
    Some(match transport.post_json(&request.url, &request.body) {
        Ok(status) => DeliveryOutcome {
            webhook: label,
            ok: true,
            status: Some(status),
            error: None,
        },
        Err(error) => DeliveryOutcome {
            webhook: label,
            ok: false,
            status: None,
            error: Some(sanitize_transport_error(&error, &heartbeat.url)),
        },
    })
}

/// True when a snapshot error message indicates the storage is full.
#[must_use]
pub fn is_low_space_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    [
        "no space left",
        "enospc",
        "disk full",
        "insufficient space",
        "not enough space",
        "out of space",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[derive(Serialize, Deserialize)]
struct AlertHistoryFile {
    schema: u32,
    #[serde(default)]
    alerts: Vec<AlertRecord>,
}

/// Load the alert center history for `vault_dir` (newest last). A
/// missing or malformed file is an empty history, never an error.
#[must_use]
pub fn load_alerts(vault_dir: &Path) -> Vec<AlertRecord> {
    let Ok(text) = fs::read_to_string(vault_dir.join(ALERTS_FILE)) else {
        return Vec::new();
    };
    match serde_json::from_str::<AlertHistoryFile>(&text) {
        Ok(file) => file.alerts,
        Err(_) => Vec::new(),
    }
}

/// Persist the alert center history (atomic temp + rename).
///
/// # Errors
///
/// Returns an error when the file cannot be serialized or written.
pub fn save_alerts(vault_dir: &Path, alerts: &[AlertRecord]) -> Result<()> {
    let file = AlertHistoryFile {
        schema: ALERTS_SCHEMA,
        alerts: alerts.to_vec(),
    };
    let text = serde_json::to_string_pretty(&file)?;
    let tmp = vault_dir.join("alerts.json.tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, vault_dir.join(ALERTS_FILE))?;
    Ok(())
}

/// Append one alert event to the vault's bounded alert center history
/// (`<vault>/alerts.json`), returning the saved file result.
///
/// # Errors
///
/// Returns I/O or JSON errors from [`save_alerts`].
pub fn record_alert_event(vault_dir: &Path, event: &AlertEvent, now_ms: u64) -> Result<()> {
    let mut alerts = load_alerts(vault_dir);
    push_alert(&mut alerts, event.to_record(now_ms));
    save_alerts(vault_dir, &alerts)
}

/// Append `record` to the bounded alert history, dropping the oldest
/// entries beyond [`MAX_ALERT_HISTORY`].
pub fn push_alert(alerts: &mut Vec<AlertRecord>, record: AlertRecord) {
    alerts.push(record);
    if alerts.len() > MAX_ALERT_HISTORY {
        let excess = alerts.len() - MAX_ALERT_HISTORY;
        alerts.drain(..excess);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct RecordingTransport {
        calls: RefCell<Vec<(String, Vec<u8>)>>,
        fail: bool,
    }

    impl WebhookTransport for RecordingTransport {
        fn post_json(&self, url: &str, body: &[u8]) -> std::result::Result<u16, String> {
            self.calls
                .borrow_mut()
                .push((url.to_string(), body.to_vec()));
            if self.fail {
                Err(format!("connect failed for {url} token=leakedsecret"))
            } else {
                Ok(204)
            }
        }
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "limnium-notify-{}-{name}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn alert_kinds_roundtrip_and_parse_aliases() {
        for kind in AlertKind::ALL {
            assert_eq!(AlertKind::parse(kind.as_str()), Some(kind));
            let json = serde_json::to_string(&kind).expect("serialize kind");
            assert_eq!(json, format!("\"{}\"", kind.as_str()));
            let back: AlertKind = serde_json::from_str(&json).expect("deserialize kind");
            assert_eq!(back, kind);
            assert!(!kind.title().is_empty(), "expected empty");
        }
        assert_eq!(
            AlertKind::parse("Snapshot-Failure"),
            Some(AlertKind::SnapshotFailure)
        );
        assert_eq!(AlertKind::parse("audit"), Some(AlertKind::AuditAnomaly));
        assert_eq!(AlertKind::parse("anomaly"), Some(AlertKind::Anomaly));
        assert_eq!(
            AlertKind::parse("ransomware"),
            Some(AlertKind::RansomwareSuspected)
        );
        assert_eq!(AlertKind::parse("sla"), Some(AlertKind::SlaBreach));
        assert_eq!(
            AlertKind::parse("duplicates_found"),
            Some(AlertKind::DuplicatesFound)
        );
        assert_eq!(
            AlertKind::parse("duplicates"),
            Some(AlertKind::DuplicatesFound)
        );
        assert_eq!(AlertKind::parse("nope"), None);
    }

    #[test]
    fn parse_list_accepts_all_and_rejects_unknown() {
        assert_eq!(AlertKind::parse_list("").expect("empty is all"), Vec::new());
        assert_eq!(AlertKind::parse_list("all").expect("all"), Vec::new());
        assert_eq!(
            AlertKind::parse_list("snapshot_failure, at_risk,low-space").expect("list"),
            vec![
                AlertKind::SnapshotFailure,
                AlertKind::AtRisk,
                AlertKind::LowSpace
            ]
        );
        // Deduplicates and ignores the test-only kind in webhook filters.
        assert_eq!(
            AlertKind::parse_list("at_risk,at-risk,test").expect("list"),
            vec![AlertKind::AtRisk]
        );
        let err = AlertKind::parse_list("at_risk,bogus").expect_err("unknown token");
        assert!(err.to_string().contains("bogus"), "{err}");
    }

    #[test]
    fn webhook_matching_honours_event_filters_and_test_override() {
        let mut config = NotificationConfig::default();
        config
            .add_webhook(WebhookConfig::new(
                "http://127.0.0.1:9000/hook",
                vec![AlertKind::SnapshotFailure, AlertKind::AtRisk],
            ))
            .expect("add filtered");
        config
            .add_webhook(WebhookConfig::new("http://127.0.0.1:9001/all", Vec::new()))
            .expect("add all");
        let mut disabled = WebhookConfig::new("http://127.0.0.1:9002/off", Vec::new());
        disabled.enabled = false;
        config.add_webhook(disabled).expect("add disabled");

        let matched = config.matching(AlertKind::SnapshotFailure);
        assert_eq!(matched.len(), 2);
        assert_eq!(config.matching(AlertKind::LowSpace).len(), 1);
        assert_eq!(
            config.matching(AlertKind::LowSpace)[0].url,
            "http://127.0.0.1:9001/all"
        );
        // The test alert reaches only enabled webhooks, ignoring filters.
        assert_eq!(config.matching(AlertKind::Test).len(), 2);
    }

    #[test]
    fn add_webhook_replaces_same_url_and_validates() {
        let mut config = NotificationConfig::default();
        config
            .add_webhook(WebhookConfig::new(
                "http://127.0.0.1:9000/hook",
                vec![AlertKind::AtRisk],
            ))
            .expect("add");
        config
            .add_webhook(WebhookConfig::new(
                "http://127.0.0.1:9000/hook",
                vec![AlertKind::LowSpace],
            ))
            .expect("replace");
        assert_eq!(config.webhooks.len(), 1, "same URL replaces the entry");
        assert_eq!(config.webhooks[0].events, vec![AlertKind::LowSpace]);
        assert!(config.remove_webhook("http://127.0.0.1:9000/hook"));
        assert!(!config.remove_webhook("http://127.0.0.1:9000/hook"));
        config
            .add_webhook(WebhookConfig::new("http://127.0.0.1:9000/a", Vec::new()))
            .expect("add a");
        config.clear_webhooks();
        assert!(config.webhooks.is_empty(), "expected empty");
    }

    #[test]
    fn webhook_url_validation_accepts_http_and_https_and_never_echoes_the_secret() {
        assert!(validate_webhook_url("https://hooks.example.com/secret-token-123").is_ok());
        assert!(validate_webhook_url("https://hooks.example.com:8443/services/T/B/X").is_ok());
        let err = validate_webhook_url("ftp://host/secret-token-123").expect_err("scheme");
        assert!(!err.to_string().contains("secret-token-123"), "{err}");
        assert!(err.to_string().contains("http:// or https://"), "{err}");
        let err = validate_webhook_url("https://-bad.example/secret-token-123")
            .expect_err("invalid TLS server name");
        assert!(!err.to_string().contains("secret-token-123"), "{err}");
        assert!(validate_webhook_url("").is_err());
        assert!(validate_webhook_url("http://127.0.0.1:8080/hook?token=abc").is_ok());
        assert!(validate_webhook_url("https://hooks.example.com/hook?token=abc").is_ok());
        assert!(validate_webhook_url("http://hooks.internal/notify").is_ok());
    }

    #[test]
    fn redact_webhook_url_strips_userinfo_path_and_query() {
        assert_eq!(
            redact_webhook_url("http://user:pass@hooks.example:8080/secret-token?k=v"),
            "http://hooks.example:8080/…"
        );
        assert_eq!(
            redact_webhook_url("https://hooks.example.com/services/T000/B000/XXXX"),
            "https://hooks.example.com/…"
        );
        assert_eq!(redact_webhook_url("not a url"), "<redacted-webhook>");
        assert_eq!(redact_webhook_url("file:///tmp/x"), "<redacted-webhook>");
        assert_eq!(redact_webhook_url("http:///"), "<redacted-webhook>");
        let label = redact_webhook_url("http://127.0.0.1:9/hook?token=SUPERSECRET");
        assert!(!label.contains("SUPERSECRET"), "{label}");
        assert!(!label.contains("hook"), "{label}");
    }

    #[test]
    fn alert_event_redacts_messages_and_details() {
        let event = AlertEvent::new(
            AlertKind::SnapshotFailure,
            "snapshot of docs failed: token=supersecret123 path=/Users/alice/private/file.txt url=http://host/hook?token=abc",
        )
        .with_detail("error", "Bearer secretBearer999")
        .with_detail("seq", 7u64);
        for secret in [
            "supersecret123",
            "/Users/alice/private/file.txt",
            "hook?token=abc",
            "secretBearer999",
        ] {
            assert!(
                !event.message.contains(secret),
                "{:?} leaked",
                event.message
            );
            let json = serde_json::to_string(&event).expect("serialize");
            assert!(!json.contains(secret), "{secret} leaked into {json}");
        }
        assert_eq!(event.details["seq"], serde_json::json!(7));
        assert!(!event.message.is_empty(), "expected empty");
        assert!(!event.title().is_empty(), "expected empty");
        let record = event.to_record(1234);
        assert_eq!(record.ts_ms, 1234);
        assert_eq!(record.kind, AlertKind::SnapshotFailure);
        assert_eq!(record.title, "Snapshot failed");
    }

    #[test]
    fn webhook_payload_is_deterministic_and_structured() {
        let event = AlertEvent::new(AlertKind::SnapshotSuccess, "Snapshot #3 completed")
            .with_detail("seq", 3u64)
            .with_detail("new_drops", 12u64);
        let record = event.to_record(1_765_500_000_000);
        let payload = webhook_payload(&record);
        assert_eq!(payload["schema"], WEBHOOK_SCHEMA);
        assert_eq!(payload["event"], "snapshot_success");
        assert_eq!(payload["title"], "Snapshot succeeded");
        assert_eq!(payload["message"], "Snapshot #3 completed");
        assert_eq!(payload["timestamp_ms"], 1_765_500_000_000u64);
        assert_eq!(payload["source"], "limnium");
        assert_eq!(payload["details"]["seq"], 3);
        let first = webhook_body(&record);
        let second = webhook_body(&record);
        assert_eq!(first, second, "payload bytes must be deterministic");
        let parsed: Value = serde_json::from_slice(&first).expect("body json");
        assert_eq!(parsed, payload);
    }

    #[test]
    fn deliver_record_posts_only_to_matching_webhooks() {
        let mut config = NotificationConfig::default();
        config
            .add_webhook(WebhookConfig::new(
                "http://127.0.0.1:9000/fail?token=SECRET1",
                vec![AlertKind::SnapshotFailure],
            ))
            .expect("add");
        config
            .add_webhook(WebhookConfig::new(
                "http://127.0.0.1:9001/success?token=SECRET2",
                vec![AlertKind::SnapshotSuccess],
            ))
            .expect("add");
        let record = AlertEvent::new(AlertKind::SnapshotFailure, "snapshot failed").to_record(42);
        let transport = RecordingTransport::default();
        let outcomes = deliver_record(&config, &record, &transport);
        assert_eq!(outcomes.len(), 1, "only the failure webhook matched");
        assert!(outcomes[0].ok);
        assert_eq!(outcomes[0].status, Some(204));
        assert!(
            !outcomes[0].webhook.contains("SECRET1"),
            "{:?}",
            outcomes[0]
        );
        let calls = transport.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert!(
            calls[0].0.contains("SECRET1"),
            "transport still receives the raw URL"
        );
        let body: Value = serde_json::from_slice(&calls[0].1).expect("body");
        assert_eq!(body["event"], "snapshot_failure");

        // Failure outcome carries a redacted error, never the URL secret.
        let failing = RecordingTransport {
            fail: true,
            ..RecordingTransport::default()
        };
        let outcomes = deliver_record(&config, &record, &failing);
        let error = outcomes[0].error.clone().expect("error text");
        assert!(!error.contains("SECRET1"), "{error}");
        assert!(!error.contains("leakedsecret"), "{error}");
        assert!(outcomes[0].status.is_none());
    }

    #[test]
    fn test_alert_reaches_every_enabled_webhook() {
        let mut config = NotificationConfig::default();
        config
            .add_webhook(WebhookConfig::new(
                "http://127.0.0.1:9000/only-risk",
                vec![AlertKind::AtRisk],
            ))
            .expect("add");
        let record = AlertEvent::new(AlertKind::Test, "test alert").to_record(1);
        let transport = RecordingTransport::default();
        let outcomes = deliver_record(&config, &record, &transport);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(transport.calls.borrow().len(), 1);
    }

    #[test]
    fn summaries_are_redacted_and_marked_all_events() {
        let mut config = NotificationConfig::default();
        config
            .add_webhook(WebhookConfig::new(
                "http://127.0.0.1:9999/hook?token=TOPSECRET",
                Vec::new(),
            ))
            .expect("add");
        config
            .add_webhook(WebhookConfig::new(
                "http://127.0.0.1:9998/other?token=TOPSECRET2",
                vec![AlertKind::AuditAnomaly],
            ))
            .expect("add");
        let summaries = summarize_webhooks(&config);
        assert_eq!(summaries.len(), 2);
        assert!(summaries[0].all_events);
        assert!(summaries[0].events.is_empty(), "expected empty");
        assert_eq!(summaries[1].events, vec!["audit_anomaly".to_string()]);
        assert!(!summaries[1].all_events);
        let json = serde_json::to_string(&summaries).expect("json");
        assert!(!json.contains("TOPSECRET"), "{json}");
        assert!(json.contains("http://127.0.0.1:9999/…"), "{json}");
    }

    #[test]
    fn alerts_history_roundtrips_and_is_bounded() {
        let dir = temp_dir("history");
        assert!(load_alerts(&dir).is_empty(), "expected empty");
        let mut alerts = Vec::new();
        for seq in 0..(MAX_ALERT_HISTORY + 5) {
            push_alert(
                &mut alerts,
                AlertEvent::new(AlertKind::SnapshotSuccess, format!("snapshot {seq}"))
                    .with_detail("seq", seq as u64)
                    .to_record(seq as u64),
            );
        }
        assert_eq!(alerts.len(), MAX_ALERT_HISTORY);
        assert_eq!(alerts[0].message, "snapshot 5");
        save_alerts(&dir, &alerts).expect("save");
        assert_eq!(load_alerts(&dir), alerts);
        // Corrupt file degrades to an empty history.
        fs::write(dir.join(ALERTS_FILE), "not json").expect("corrupt");
        assert!(load_alerts(&dir).is_empty(), "expected empty");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn low_space_detection_matches_common_errors() {
        assert!(is_low_space_error("No space left on device (os error 28)"));
        assert!(is_low_space_error("write failed: ENOSPC"));
        assert!(is_low_space_error("Disk full while writing slab"));
        assert!(!is_low_space_error("permission denied"));
        assert!(!is_low_space_error("snapshot cancelled"));
    }

    #[test]
    fn http_webhook_transport_posts_json_to_the_url_path() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let request = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&request);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .expect("timeout");
            let mut buf = [0u8; 4096];
            let mut data = Vec::new();
            loop {
                let n = stream.read(&mut buf).expect("read");
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
                if let Ok(text) = String::from_utf8(data.clone()) {
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len = head
                            .lines()
                            .find_map(|line| {
                                line.strip_prefix("Content-Length: ")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if body.len() >= len {
                            break;
                        }
                    }
                }
            }
            *sink.lock().expect("lock") = String::from_utf8_lossy(&data).to_string();
            let _ = stream.write_all(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        });

        let url = format!("http://127.0.0.1:{port}/hook/path?token=SECRET");
        let record = AlertEvent::new(AlertKind::Test, "hello webhook").to_record(7);
        let status = HttpWebhookTransport
            .post_json(&url, &webhook_body(&record))
            .expect("deliver");
        assert_eq!(status, 204);
        server.join().expect("server");
        let captured = request.lock().expect("lock").clone();
        let lower = captured.to_ascii_lowercase();
        assert!(
            lower.starts_with("post /hook/path?token=secret http/1.1"),
            "{captured}"
        );
        assert!(
            lower.contains("content-type: application/json"),
            "{captured}"
        );
        let (_, body) = captured.split_once("\r\n\r\n").expect("body split");
        let payload: Value = serde_json::from_str(body).expect("json body");
        assert_eq!(payload["event"], "test");
        assert_eq!(payload["message"], "hello webhook");
        // A BTreeMap keeps deterministic key order in the JSON body.
        let map: BTreeMap<String, Value> = serde_json::from_str(body).expect("map");
        assert!(map.contains_key("timestamp_ms"));
    }

    #[test]
    fn new_alert_kinds_parse_and_roundtrip() {
        for kind in [
            AlertKind::VerifyFailure,
            AlertKind::PorFailure,
            AlertKind::AnchorRollback,
            AlertKind::HoldChange,
            AlertKind::WaitingForMedia,
        ] {
            assert_eq!(AlertKind::parse(kind.as_str()), Some(kind));
            let json = serde_json::to_string(&kind).expect("serialize kind");
            assert_eq!(json, format!("\"{}\"", kind.as_str()));
            assert!(AlertKind::ALL.contains(&kind));
        }
        assert_eq!(AlertKind::parse("verify"), Some(AlertKind::VerifyFailure));
        assert_eq!(
            AlertKind::parse("rollback"),
            Some(AlertKind::AnchorRollback)
        );
        assert_eq!(AlertKind::parse("hold"), Some(AlertKind::HoldChange));
        assert_eq!(
            AlertKind::parse("waiting_for_media"),
            Some(AlertKind::WaitingForMedia)
        );
        let listed = AlertKind::parse_list("verify_failure,anchor_rollback").expect("list");
        assert_eq!(
            listed,
            vec![AlertKind::VerifyFailure, AlertKind::AnchorRollback]
        );
    }

    fn sample_record(kind: AlertKind) -> AlertRecord {
        AlertEvent::new(kind, "snapshot #7 failed: disk full")
            .with_detail("seq", 7_u64)
            .to_record(1_700_000_000_000)
    }

    #[test]
    fn webhook_formats_render_native_payloads() {
        let record = sample_record(AlertKind::SnapshotFailure);
        let slack: Value = serde_json::from_slice(&webhook_body_for(&record, WebhookFormat::Slack))
            .expect("slack");
        assert_eq!(slack["blocks"][0]["type"], "header");
        assert_eq!(slack["blocks"][0]["text"]["text"], "Snapshot failed");
        assert_eq!(slack["blocks"][1]["text"]["type"], "mrkdwn");
        assert!(slack["text"]
            .as_str()
            .expect("fallback")
            .contains("disk full"));

        let teams: Value = serde_json::from_slice(&webhook_body_for(&record, WebhookFormat::Teams))
            .expect("teams");
        assert_eq!(teams["@type"], "MessageCard");
        assert_eq!(teams["title"], "Snapshot failed");
        assert_eq!(teams["themeColor"], "C62828");
        assert_eq!(teams["sections"][0]["facts"][0]["name"], "Event");

        let discord: Value =
            serde_json::from_slice(&webhook_body_for(&record, WebhookFormat::Discord))
                .expect("discord");
        assert_eq!(discord["embeds"][0]["title"], "Snapshot failed");
        assert_eq!(discord["embeds"][0]["timestamp"], "2023-11-14T22:13:20Z");
        assert_eq!(discord["embeds"][0]["color"], 0x00C6_2828);

        let generic: Value =
            serde_json::from_slice(&webhook_body_for(&record, WebhookFormat::Generic))
                .expect("generic");
        assert_eq!(generic["event"], "snapshot_failure");
        assert_eq!(generic["schema"], WEBHOOK_SCHEMA);

        assert_eq!(WebhookFormat::parse("Slack"), Some(WebhookFormat::Slack));
        assert_eq!(WebhookFormat::parse("json"), Some(WebhookFormat::Generic));
        assert_eq!(WebhookFormat::parse("msteams"), Some(WebhookFormat::Teams));
        assert_eq!(WebhookFormat::parse("nope"), None);
    }

    #[test]
    fn iso8601_formats_known_instants() {
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(1_700_000_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso8601_utc(951_782_400_000), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn deliver_record_uses_the_configured_format() {
        let mut config = NotificationConfig::default();
        config
            .add_webhook(
                WebhookConfig::new("http://127.0.0.1:9/slack", Vec::new())
                    .with_format(WebhookFormat::Slack),
            )
            .expect("add slack");
        config
            .add_webhook(WebhookConfig::new("http://127.0.0.1:9/generic", Vec::new()))
            .expect("add generic");
        let transport = RecordingTransport::default();
        let record = sample_record(AlertKind::SnapshotFailure);
        let outcomes = deliver_record(&config, &record, &transport);
        assert_eq!(outcomes.len(), 2);
        let calls = transport.calls.borrow();
        let slack_body: Value = serde_json::from_slice(&calls[0].1).expect("slack body");
        assert!(slack_body["blocks"].is_array());
        let generic_body: Value = serde_json::from_slice(&calls[1].1).expect("generic body");
        assert_eq!(generic_body["event"], "snapshot_failure");
    }

    #[test]
    fn heartbeat_requests_follow_the_style() {
        let hc = HeartbeatConfig::new("https://hc-ping.com/uuid/", HeartbeatStyle::Hc);
        let start = heartbeat_request(&hc, HeartbeatPhase::Start, Some("go"), 0).expect("start");
        assert_eq!(start.url, "https://hc-ping.com/uuid/start");
        assert_eq!(
            String::from_utf8(start.body).expect("utf8"),
            "limnium start: go"
        );
        let success = heartbeat_request(&hc, HeartbeatPhase::Success, None, 0).expect("success");
        assert_eq!(success.url, "https://hc-ping.com/uuid");
        let failure = heartbeat_request(&hc, HeartbeatPhase::Failure, None, 0).expect("failure");
        assert_eq!(failure.url, "https://hc-ping.com/uuid/fail");

        let kuma =
            HeartbeatConfig::new("http://kuma.local/api/push/tok?foo=1", HeartbeatStyle::Kuma);
        assert!(heartbeat_request(&kuma, HeartbeatPhase::Start, None, 0).is_none());
        let up = heartbeat_request(&kuma, HeartbeatPhase::Success, Some("ok ok"), 0).expect("up");
        assert_eq!(
            up.url,
            "http://kuma.local/api/push/tok?foo=1&status=up&msg=ok%20ok&ping=0"
        );
        assert_eq!(up.body.len(), 0);
        let down = heartbeat_request(&kuma, HeartbeatPhase::Failure, None, 0).expect("down");
        assert!(down
            .url
            .ends_with("&status=down&msg=snapshot%20failed&ping=0"));

        let json = HeartbeatConfig::new("http://127.0.0.1:9/hb", HeartbeatStyle::Json);
        let req =
            heartbeat_request(&json, HeartbeatPhase::Failure, Some("boom"), 42).expect("json");
        assert_eq!(req.url, "http://127.0.0.1:9/hb");
        let body: Value = serde_json::from_slice(&req.body).expect("json body");
        assert_eq!(body["event"], "failure");
        assert_eq!(body["message"], "boom");
        assert_eq!(body["timestamp_ms"], 42);

        let mut disabled = HeartbeatConfig::new("http://127.0.0.1:9/hb", HeartbeatStyle::Json);
        disabled.enabled = false;
        assert!(heartbeat_request(&disabled, HeartbeatPhase::Success, None, 0).is_none());
        assert_eq!(HeartbeatStyle::parse("hc"), Some(HeartbeatStyle::Hc));
        assert_eq!(
            HeartbeatStyle::parse("uptime-kuma"),
            Some(HeartbeatStyle::Kuma)
        );
        assert_eq!(
            HeartbeatPhase::parse("FAILED"),
            Some(HeartbeatPhase::Failure)
        );
    }

    #[test]
    fn deliver_heartbeat_posts_to_the_configured_url() {
        let mut config = NotificationConfig::default();
        config
            .set_heartbeat(HeartbeatConfig::new(
                "https://hc-ping.com/token-value",
                HeartbeatStyle::Hc,
            ))
            .expect("set heartbeat");
        let transport = RecordingTransport::default();
        let outcome = deliver_heartbeat(
            &config,
            HeartbeatPhase::Success,
            Some("done"),
            1,
            &transport,
        )
        .expect("outcome");
        assert!(outcome.ok);
        assert_eq!(outcome.webhook, "https://hc-ping.com/…");
        let calls = transport.calls.borrow();
        assert_eq!(calls[0].0, "https://hc-ping.com/token-value");
        assert_eq!(
            String::from_utf8(calls[0].1.clone()).expect("utf8"),
            "limnium success: done"
        );
        assert!(NotificationConfig::default()
            .set_heartbeat(HeartbeatConfig::new("ftp://nope", HeartbeatStyle::Hc))
            .is_err());
    }
}
