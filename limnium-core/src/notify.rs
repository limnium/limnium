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
    Test,
}

impl AlertKind {
    /// Every kind in display order.
    pub const ALL: [AlertKind; 7] = [
        AlertKind::SnapshotSuccess,
        AlertKind::SnapshotFailure,
        AlertKind::AtRisk,
        AlertKind::LowSpace,
        AlertKind::AuditAnomaly,
        AlertKind::DuplicatesFound,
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
            "audit_anomaly" | "audit" | "anomaly" => Some(AlertKind::AuditAnomaly),
            "duplicates_found" | "duplicates" | "duplicate" | "duplicates_monitor" => {
                Some(AlertKind::DuplicatesFound)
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
        }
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

/// Compact JSON request body for a webhook delivery.
#[must_use]
pub fn webhook_body(record: &AlertRecord) -> Vec<u8> {
    serde_json::to_vec(&webhook_payload(record)).unwrap_or_default()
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
    let body = webhook_body(record);
    config
        .webhooks
        .iter()
        .filter(|webhook| webhook.matches(record.kind))
        .map(|webhook| match transport.post_json(&webhook.url, &body) {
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
        })
        .collect()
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
        assert_eq!(AlertKind::parse("anomaly"), Some(AlertKind::AuditAnomaly));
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
}
