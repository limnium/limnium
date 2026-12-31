//! SIEM / observability forwarding: syslog (RFC 5424), CEF, JSON
//! webhooks (with optional HMAC signing), OTLP/HTTP JSON logs, and
//! local JSONL log files (#303).
//!
//! Events are redacted before leaving the process (sensitive detail
//! keys and bearer tokens/PEM blocks are masked). Failed deliveries are
//! queued with exponential backoff in [`super::delivery`]; credentials
//! are resolved from `env:` / `file:` / `keychain:` references at send
//! time and never stored in the queue.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::net::{TcpStream, ToSocketAddrs as _, UdpSocket};
use std::path::Path;
use std::time::Duration;

use hmac::{Hmac, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::credentials::CredentialRef;
use crate::error::{Result, VaultError};
use crate::http::{Endpoint, HttpClient};

use super::delivery::{self, DeliveryItem, FlushReport, NewDelivery};
use super::{
    admin_dir, load_json_or, redact_detail_value, redact_details, save_json, SIEM_CONFIG_FILE,
};

type HmacSha256 = Hmac<Sha256>;

/// Minimum severity a target accepts (ordered informational < warning <
/// error < critical).
pub const SEVERITIES: [&str; 4] = ["informational", "warning", "error", "critical"];

/// One normalized security/audit event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminEvent {
    pub id: String,
    pub ts_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub actor: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub severity: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

impl AdminEvent {
    /// Return a copy with sensitive details and bearer tokens/PEM
    /// blocks redacted.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let mut event = self.clone();
        event.details = redact_details(&self.details);
        event.actor = crate::diagnostics::redact_text(&self.actor);
        event.resource = crate::diagnostics::redact_text(&self.resource);
        event.action = crate::diagnostics::redact_text(&self.action);
        event
    }
}

/// Target kind / wire format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SiemKind {
    /// RFC 5424 syslog over UDP or TCP.
    Syslog,
    /// `ArcSight` Common Event Format wrapped in a syslog header.
    Cef,
    /// JSON HTTP POST (optional bearer token + HMAC-SHA256 signature).
    Webhook,
    /// OTLP/HTTP JSON logs (`/v1/logs`).
    Otel,
    /// Append JSON Lines to a local file.
    File,
}

impl SiemKind {
    /// Parse a kind name (case-insensitive; `otlp` aliases `otel`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "syslog" | "rfc5424" => Some(Self::Syslog),
            "cef" => Some(Self::Cef),
            "webhook" | "http" => Some(Self::Webhook),
            "otel" | "otlp" => Some(Self::Otel),
            "file" | "jsonl" => Some(Self::File),
            _ => None,
        }
    }

    /// Canonical name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syslog => "syslog",
            Self::Cef => "cef",
            Self::Webhook => "webhook",
            Self::Otel => "otel",
            Self::File => "file",
        }
    }
}

/// One log-forwarding target (`<vault>/admin/siem.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiemTarget {
    pub name: String,
    pub kind: SiemKind,
    /// `udp://host:port` / `tcp://host:port` for syslog/cef; `http(s)://`
    /// URL for webhook/otel; file path for `file`.
    pub endpoint: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Minimum severity accepted (default `informational`).
    #[serde(default = "default_min_severity")]
    pub min_severity: String,
    /// Action filters (exact match or trailing `*` prefix); empty = all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<String>,
    /// Credential reference for a bearer token (webhook/otel).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_ref: Option<String>,
    /// Header name carrying the token (default `Authorization`; e.g.
    /// `DD-API-KEY` for Datadog).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_header: Option<String>,
    /// Prefix placed before the token value (default `Bearer `; Splunk
    /// HEC uses `Splunk `; Datadog uses an empty prefix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_prefix: Option<String>,
    /// Credential reference for the HMAC-SHA256 webhook signature key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_ref: Option<String>,
}

fn default_enabled() -> bool {
    true
}

fn default_min_severity() -> String {
    "informational".to_string()
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 3,
        "error" => 2,
        "warning" => 1,
        _ => 0,
    }
}

/// Validate severity name.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an unknown severity.
pub fn validate_severity(severity: &str) -> Result<()> {
    let normalized = severity.trim().to_ascii_lowercase();
    if SEVERITIES.contains(&normalized.as_str()) {
        Ok(())
    } else {
        Err(VaultError::InvalidInput(format!(
            "unknown severity `{severity}` (informational | warning | error | critical)"
        )))
    }
}

/// Validate a target definition.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for invalid names, endpoints,
/// severity names, event filters, or credential references.
pub fn validate_target(target: &SiemTarget) -> Result<()> {
    super::validate_id("SIEM target name", &target.name)?;
    validate_severity(&target.min_severity)?;
    match target.kind {
        SiemKind::Syslog | SiemKind::Cef => {
            let rest = target
                .endpoint
                .strip_prefix("udp://")
                .or_else(|| target.endpoint.strip_prefix("tcp://"))
                .ok_or_else(|| {
                    VaultError::InvalidInput(format!(
                        "{} endpoint must be udp://host:port or tcp://host:port: {}",
                        target.kind.as_str(),
                        target.endpoint
                    ))
                })?;
            parse_host_port(rest)?;
        }
        SiemKind::Webhook | SiemKind::Otel => {
            Endpoint::parse(&target.endpoint)?;
            if target.kind == SiemKind::Otel && target.hmac_ref.is_some() {
                return Err(VaultError::InvalidInput(
                    "hmac_ref applies to webhook targets only".to_string(),
                ));
            }
        }
        SiemKind::File => {
            if target.endpoint.trim().is_empty() {
                return Err(VaultError::InvalidInput(
                    "file target endpoint must not be empty".to_string(),
                ));
            }
        }
    }
    for reference in [&target.token_ref, &target.hmac_ref].into_iter().flatten() {
        CredentialRef::parse(reference).map_err(|error| {
            VaultError::InvalidInput(format!("invalid credential reference: {error}"))
        })?;
    }
    if let Some(header) = &target.token_header {
        let valid = !header.is_empty()
            && header
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !valid {
            return Err(VaultError::InvalidInput(format!(
                "token_header must be an ASCII header name: `{header}`"
            )));
        }
    }
    if let Some(prefix) = &target.token_prefix {
        if prefix.chars().any(char::is_control) {
            return Err(VaultError::InvalidInput(
                "token_prefix must not contain control characters".to_string(),
            ));
        }
    }
    for pattern in &target.events {
        if pattern.trim().is_empty() {
            return Err(VaultError::InvalidInput(
                "event filter must not be empty".to_string(),
            ));
        }
    }
    Ok(())
}

/// Persisted SIEM target list (`<vault>/admin/siem.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SiemConfig {
    pub version: u32,
    pub targets: Vec<SiemTarget>,
}

impl SiemConfig {
    /// Load the target list (empty defaults when absent).
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = admin_dir(vault_dir).join(SIEM_CONFIG_FILE);
        let mut config: Self = load_json_or(&path, Self::default())?;
        config.version = 1;
        Ok(config)
    }

    /// Persist the target list.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let path = admin_dir(vault_dir).join(SIEM_CONFIG_FILE);
        save_json(&path, self)
    }

    /// Add or replace a target (validated).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for an invalid target.
    pub fn upsert(&mut self, target: SiemTarget) -> Result<()> {
        validate_target(&target)?;
        if let Some(existing) = self.targets.iter_mut().find(|t| t.name == target.name) {
            *existing = target;
        } else {
            self.targets.push(target);
        }
        Ok(())
    }

    /// Remove a target by name; returns whether one was removed.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.targets.len();
        self.targets.retain(|target| target.name != name);
        self.targets.len() != before
    }

    /// Enabled targets matching an event's severity and action.
    #[must_use]
    pub fn matching(&self, event: &AdminEvent) -> Vec<&SiemTarget> {
        let event_rank = severity_rank(&event.severity);
        self.targets
            .iter()
            .filter(|target| target.enabled)
            .filter(|target| severity_rank(&target.min_severity) <= event_rank)
            .filter(|target| event_matches(&target.events, &event.action))
            .collect()
    }
}

/// Whether an action matches an event-filter list (empty = all).
#[must_use]
pub fn event_matches(patterns: &[String], action: &str) -> bool {
    if patterns.is_empty() {
        return true;
    }
    patterns.iter().any(|pattern| {
        if let Some(prefix) = pattern.strip_suffix('*') {
            action.starts_with(prefix)
        } else {
            action == pattern
        }
    })
}

fn parse_host_port(rest: &str) -> Result<String> {
    let (host, port) = rest
        .rsplit_once(':')
        .ok_or_else(|| VaultError::InvalidInput(format!("expected host:port, got `{rest}`")))?;
    if host.is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "empty host in endpoint `{rest}`"
        )));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| VaultError::InvalidInput(format!("invalid port in endpoint `{rest}`")))?;
    Ok(format!("{host}:{port}"))
}

fn iso_ms(ts_ms: u64) -> String {
    crate::civil_time::iso8601_utc(ts_ms)
}

fn syslog_pri(severity: &str) -> u8 {
    // Facility 10 = security/authorization messages.
    80 + match severity {
        "critical" => 2,
        "error" => 3,
        "warning" => 4,
        _ => 6,
    }
}

fn escape_sd_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' | '"' | ']' => {
                out.push('\\');
                out.push(ch);
            }
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_msgid(action: &str) -> String {
    let cleaned: String = action
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "event".to_string()
    } else {
        cleaned
    }
}

/// Render one event as an RFC 5424 syslog message.
#[must_use]
pub fn format_rfc5424(event: &AdminEvent) -> String {
    let event = event.redacted();
    let msg = serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_string());
    let sd = format!(
        "[limnium@32473 tenant=\"{}\" actor=\"{}\" action=\"{}\" resource=\"{}\" outcome=\"{}\"]",
        escape_sd_value(event.tenant.as_deref().unwrap_or("-")),
        escape_sd_value(&event.actor),
        escape_sd_value(&event.action),
        escape_sd_value(&event.resource),
        escape_sd_value(&event.outcome),
    );
    format!(
        "<{}>1 {} limnium limnium - {} {} {}",
        syslog_pri(&event.severity),
        iso_ms(event.ts_ms),
        sanitize_msgid(&event.action),
        sd,
        msg
    )
}

fn escape_cef_header(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn escape_cef_extension(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\n' | '\r' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Render one event as CEF 0 wrapped in an RFC 5424 syslog header.
#[must_use]
pub fn format_cef(event: &AdminEvent) -> String {
    let event = event.redacted();
    let cef_severity = match event.severity.as_str() {
        "critical" => 10,
        "error" => 8,
        "warning" => 5,
        _ => 2,
    };
    let extension = format!(
        "rt={} suser={} act={} outcome={} cs1Label=Tenant cs1={} cs2Label=Resource cs2={} cs3Label=EventId cs3={} msg={}",
        event.ts_ms,
        escape_cef_extension(&event.actor),
        escape_cef_extension(&event.action),
        escape_cef_extension(&event.outcome),
        escape_cef_extension(event.tenant.as_deref().unwrap_or("-")),
        escape_cef_extension(&event.resource),
        escape_cef_extension(&event.id),
        escape_cef_extension(
            &serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_string())
        ),
    );
    format!(
        "<{}>1 {} limnium limnium - {} - CEF:0|Limnium|Limnium|0.1.0|{}|{}|{}|{}",
        syslog_pri(&event.severity),
        iso_ms(event.ts_ms),
        sanitize_msgid(&event.action),
        escape_cef_header(&event.action),
        escape_cef_header(&event.action),
        cef_severity,
        extension
    )
}

/// Render one event as an OTLP/HTTP JSON `ExportLogsServiceRequest`.
#[must_use]
pub fn format_otlp(event: &AdminEvent) -> serde_json::Value {
    let event = event.redacted();
    let body = serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_string());
    let time_nanos = event.ts_ms.saturating_mul(1_000_000).to_string();
    let attr = |key: &str, value: &str| {
        serde_json::json!({
            "key": key,
            "value": { "stringValue": value },
        })
    };
    let mut attributes = vec![
        attr("limnium.event.id", &event.id),
        attr("limnium.event.action", &event.action),
        attr("limnium.event.outcome", &event.outcome),
        attr("limnium.event.resource", &event.resource),
        attr("enduser.id", &event.actor),
    ];
    if let Some(tenant) = &event.tenant {
        attributes.push(attr("limnium.tenant", tenant));
    }
    serde_json::json!({
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    attr("service.name", "limnium"),
                    attr("service.version", env!("CARGO_PKG_VERSION")),
                ]
            },
            "scopeLogs": [{
                "scope": { "name": "limnium.audit", "version": env!("CARGO_PKG_VERSION") },
                "logRecords": [{
                    "timeUnixNano": time_nanos,
                    "observedTimeUnixNano": time_nanos,
                    "severityText": event.severity,
                    "severityNumber": match event.severity.as_str() {
                        "critical" => 21,
                        "error" => 17,
                        "warning" => 13,
                        _ => 9,
                    },
                    "body": { "stringValue": body },
                    "attributes": attributes,
                }]
            }]
        }]
    })
}

fn redact_error(error: &str) -> String {
    crate::diagnostics::redact_text(error)
        .chars()
        .take(300)
        .collect()
}

fn resolve_ref(reference: &str) -> Result<String> {
    crate::credentials::resolve_reference(reference)
        .map(|secret| secret.expose().to_string())
        .map_err(|error| VaultError::Corrupt(format!("credential: {error}")))
}

/// HMAC-SHA256 signature header value (`sha256=<hex>`).
#[must_use]
pub fn hmac_signature(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .unwrap_or_else(|_| HmacSha256::new_from_slice(b"").expect("HMAC accepts any key length"));
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    format!("sha256={}", super::hex(&bytes))
}

fn send_syslog(endpoint: &str, message: &str) -> Result<()> {
    let (transport, rest) = if let Some(rest) = endpoint.strip_prefix("udp://") {
        ("udp", rest)
    } else if let Some(rest) = endpoint.strip_prefix("tcp://") {
        ("tcp", rest)
    } else {
        return Err(VaultError::InvalidInput(format!(
            "invalid syslog endpoint `{endpoint}`"
        )));
    };
    let target = parse_host_port(rest)?;
    let addr = target
        .to_socket_addrs()
        .map_err(|e| VaultError::Corrupt(format!("resolve {target}: {e}")))?
        .next()
        .ok_or_else(|| VaultError::Corrupt(format!("cannot resolve {target}")))?;
    if transport == "udp" {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.send_to(message.as_bytes(), addr)?;
        Ok(())
    } else {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(message.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn send_http(
    endpoint: &str,
    token: Option<&str>,
    token_header: &str,
    token_prefix: &str,
    hmac_secret: Option<&str>,
    event: &AdminEvent,
    body: &[u8],
    otel: bool,
) -> Result<()> {
    let client = HttpClient::new(endpoint, None)?;
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    if let Some(token) = token {
        headers.push((token_header.to_string(), format!("{token_prefix}{token}")));
    }
    if let Some(secret) = hmac_secret {
        headers.push((
            "X-Limnium-Signature".to_string(),
            hmac_signature(secret, body),
        ));
    }
    if !otel {
        headers.push(("X-Limnium-Event".to_string(), event.action.clone()));
        headers.push(("X-Limnium-Delivery".to_string(), event.id.clone()));
    }
    let response = if otel {
        let parsed = Endpoint::parse(endpoint)?;
        if parsed.base_path().ends_with("/v1/logs") {
            client.send("POST", "", &headers, Some(body))?
        } else {
            client.send("POST", "/v1/logs", &headers, Some(body))?
        }
    } else {
        client.send("POST", "", &headers, Some(body))?
    };
    response.error_for_status("SIEM delivery")
}

/// Serialize an event to the target's wire format (redacted).
///
/// # Errors
///
/// Propagates JSON serialization errors.
pub fn render_event(target: &SiemTarget, event: &AdminEvent) -> Result<(String, String)> {
    match target.kind {
        SiemKind::Syslog => Ok(("text/plain".to_string(), format_rfc5424(event))),
        SiemKind::Cef => Ok(("text/plain".to_string(), format_cef(event))),
        SiemKind::Webhook | SiemKind::File => Ok((
            "application/json".to_string(),
            serde_json::to_string(&event.redacted())?,
        )),
        SiemKind::Otel => Ok((
            "application/json".to_string(),
            serde_json::to_string(&format_otlp(event))?,
        )),
    }
}

fn send_event_to_target(target: &SiemTarget, event: &AdminEvent) -> Result<()> {
    let event = event.redacted();
    match target.kind {
        SiemKind::Syslog => send_syslog(&target.endpoint, &format_rfc5424(&event)),
        SiemKind::Cef => send_syslog(&target.endpoint, &format_cef(&event)),
        SiemKind::Webhook => {
            let token = target.token_ref.as_deref().map(resolve_ref).transpose()?;
            let hmac = target.hmac_ref.as_deref().map(resolve_ref).transpose()?;
            let body = serde_json::to_vec(&event)?;
            send_http(
                &target.endpoint,
                token.as_deref(),
                target.token_header.as_deref().unwrap_or("Authorization"),
                target.token_prefix.as_deref().unwrap_or("Bearer "),
                hmac.as_deref(),
                &event,
                &body,
                false,
            )
        }
        SiemKind::Otel => {
            let token = target.token_ref.as_deref().map(resolve_ref).transpose()?;
            let body = serde_json::to_vec(&format_otlp(&event))?;
            send_http(
                &target.endpoint,
                token.as_deref(),
                target.token_header.as_deref().unwrap_or("Authorization"),
                target.token_prefix.as_deref().unwrap_or("Bearer "),
                None,
                &event,
                &body,
                true,
            )
        }
        SiemKind::File => {
            let path = Path::new(&target.endpoint);
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            let mut line = serde_json::to_string(&event)?;
            line.push('\n');
            file.write_all(line.as_bytes())?;
            file.flush()?;
            Ok(())
        }
    }
}

/// Outcome of delivering one event to one target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryOutcome {
    pub target: String,
    pub kind: String,
    pub delivered: bool,
    pub queued: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Deliver `event` to every matching enabled target. Failed deliveries
/// are queued for retry instead of failing the caller.
///
/// # Errors
///
/// Propagates configuration load and queue errors.
pub fn dispatch_event(
    vault_dir: &Path,
    event: &AdminEvent,
    now_ms: u64,
) -> Result<Vec<DeliveryOutcome>> {
    let config = SiemConfig::load(vault_dir)?;
    let event = event.redacted();
    let mut outcomes = Vec::new();
    for target in config.matching(&event) {
        match send_event_to_target(target, &event) {
            Ok(()) => outcomes.push(DeliveryOutcome {
                target: target.name.clone(),
                kind: target.kind.as_str().to_string(),
                delivered: true,
                queued: false,
                error: None,
            }),
            Err(error) => {
                let message = redact_error(&error.to_string());
                let payload = serde_json::to_string(&event)?;
                let queued = delivery::enqueue(
                    vault_dir,
                    NewDelivery {
                        family: "siem".to_string(),
                        target: target.name.clone(),
                        payload,
                        content_type: "application/json".to_string(),
                        now_ms,
                    },
                )?;
                let _ = delivery::record_failure(vault_dir, &queued.id, now_ms, &message)?;
                outcomes.push(DeliveryOutcome {
                    target: target.name.clone(),
                    kind: target.kind.as_str().to_string(),
                    delivered: false,
                    queued: true,
                    error: Some(message),
                });
            }
        }
    }
    Ok(outcomes)
}

/// Forward an audit record to configured SIEM targets.
///
/// # Errors
///
/// Propagates configuration load errors; delivery failures are queued.
pub fn forward_audit_record(
    vault_dir: &Path,
    record: &super::AuditRecord,
    now_ms: u64,
) -> Result<Vec<DeliveryOutcome>> {
    dispatch_event(vault_dir, &record.to_event(), now_ms)
}

/// Send a synthetic `siem.test` event to one target directly (no
/// queueing) to verify connectivity.
///
/// # Errors
///
/// Returns the delivery error when the target is unreachable or the
/// target name is unknown.
pub fn test_target(vault_dir: &Path, name: &str, now_ms: u64) -> Result<DeliveryOutcome> {
    let config = SiemConfig::load(vault_dir)?;
    let target = config
        .targets
        .iter()
        .find(|target| target.name == name)
        .ok_or_else(|| VaultError::InvalidInput(format!("unknown SIEM target `{name}`")))?;
    let event = AdminEvent {
        id: format!("test-{now_ms}"),
        ts_ms: now_ms,
        tenant: None,
        actor: "cli".to_string(),
        action: "siem.test".to_string(),
        resource: format!("siem:{name}"),
        outcome: "success".to_string(),
        severity: "informational".to_string(),
        details: BTreeMap::new(),
    };
    send_event_to_target(target, &event)?;
    Ok(DeliveryOutcome {
        target: target.name.clone(),
        kind: target.kind.as_str().to_string(),
        delivered: true,
        queued: false,
        error: None,
    })
}

/// Retry one queued SIEM item (invoked by [`delivery::flush`]).
///
/// # Errors
///
/// Returns an error when the target is missing or delivery fails.
pub(crate) fn send_queue_item(vault_dir: &Path, item: &DeliveryItem) -> Result<()> {
    let config = SiemConfig::load(vault_dir)?;
    let target = config
        .targets
        .iter()
        .find(|target| target.name == item.target)
        .ok_or_else(|| {
            VaultError::InvalidInput(format!("SIEM target `{}` no longer exists", item.target))
        })?;
    let event: AdminEvent = serde_json::from_str(&item.payload)
        .map_err(|error| VaultError::Corrupt(format!("queued SIEM payload: {error}")))?;
    send_event_to_target(target, &event)
}

/// Flush due SIEM deliveries.
///
/// # Errors
///
/// Propagates queue bookkeeping errors.
pub fn flush_queue(vault_dir: &Path, now_ms: u64) -> Result<FlushReport> {
    delivery::flush(vault_dir, now_ms)
}

/// Redact one free-form value with a field name (re-export for tests).
#[must_use]
pub fn redact_value(key: &str, value: &str) -> String {
    redact_detail_value(key, value)
}
