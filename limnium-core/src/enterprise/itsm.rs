//! ITSM and chat integrations: `ServiceNow` and Jira ticket creation,
//! Slack/Teams/PagerDuty notifications, configurable templates, durable
//! retries via [`super::delivery`], and secret redaction (#303).

use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::credentials::CredentialRef;
use crate::error::{Result, VaultError};
use crate::http::{Endpoint, HttpClient};

use super::delivery::{self, DeliveryItem, FlushReport, NewDelivery};
use super::siem::AdminEvent;
use super::{admin_dir, load_json_or, redact_details, save_json, INTEGRATIONS_FILE};

/// Supported integration kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegrationKind {
    #[serde(rename = "servicenow")]
    ServiceNow,
    Jira,
    Slack,
    Teams,
    #[serde(rename = "pagerduty")]
    PagerDuty,
}

impl IntegrationKind {
    /// Parse a kind name (case-insensitive; `servicenow` aliases).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "servicenow" | "service-now" | "snow" => Some(Self::ServiceNow),
            "jira" => Some(Self::Jira),
            "slack" => Some(Self::Slack),
            "teams" | "msteams" => Some(Self::Teams),
            "pagerduty" | "pager-duty" => Some(Self::PagerDuty),
            _ => None,
        }
    }

    /// Canonical name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServiceNow => "servicenow",
            Self::Jira => "jira",
            Self::Slack => "slack",
            Self::Teams => "teams",
            Self::PagerDuty => "pagerduty",
        }
    }
}

/// One configured ITSM/chat target (`<vault>/admin/integrations.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrationTarget {
    pub name: String,
    pub kind: IntegrationKind,
    /// Base URL (ServiceNow/Jira) or full webhook URL (Slack/Teams/PagerDuty).
    #[serde(default)]
    pub endpoint: String,
    /// Credential reference resolving to the endpoint URL (`env:`/`file:`/
    /// `keychain:`), for webhook URLs that are themselves secrets. Wins
    /// over `endpoint` when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_ref: Option<String>,
    /// Credential reference resolving to `user:password` (`ServiceNow`,
    /// Jira basic auth) or a bearer token (`PagerDuty` is not needed when
    /// using a routing key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    /// Credential reference resolving to the `PagerDuty` Events API v2
    /// routing key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_key_ref: Option<String>,
    /// Jira project key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Jira issue type (default `Incident`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_type: Option<String>,
    /// `ServiceNow` table (default `incident`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    /// Slack channel override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Title template (`{{action}}`-style placeholders).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_template: Option<String>,
    /// Body template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_template: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

impl IntegrationTarget {
    /// A target with defaults for the given kind and endpoint.
    #[must_use]
    pub fn new(name: &str, kind: IntegrationKind, endpoint: &str) -> Self {
        Self {
            name: name.to_string(),
            kind,
            endpoint: endpoint.to_string(),
            endpoint_ref: None,
            credential_ref: None,
            routing_key_ref: None,
            project: None,
            issue_type: None,
            table: None,
            channel: None,
            title_template: None,
            body_template: None,
            enabled: true,
        }
    }

    /// Whether this target is a chat/paging target (not a ticket system).
    #[must_use]
    pub const fn is_chat(&self) -> bool {
        matches!(
            self.kind,
            IntegrationKind::Slack | IntegrationKind::Teams | IntegrationKind::PagerDuty
        )
    }
}

/// Ticket/notification payload sent to integrations.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRequest {
    /// `incident` | `drill` | `approval` | `test`.
    #[serde(default = "default_ticket_kind")]
    pub ticket_kind: String,
    pub title: String,
    pub body: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

fn default_ticket_kind() -> String {
    "incident".to_string()
}

fn default_severity() -> String {
    "warning".to_string()
}

impl TicketRequest {
    /// Build a request from an [`AdminEvent`] (incident ticket).
    #[must_use]
    pub fn from_event(event: &AdminEvent) -> Self {
        let event = event.redacted();
        Self {
            ticket_kind: "incident".to_string(),
            title: format!("[{}] {} ({})", event.severity, event.action, event.resource),
            body: render_body(&event),
            severity: event.severity.clone(),
            tenant: event.tenant.clone(),
            actor: Some(event.actor.clone()),
            resource: Some(event.resource.clone()),
            action: Some(event.action.clone()),
            outcome: Some(event.outcome.clone()),
            event_id: Some(event.id.clone()),
            dedup_key: Some(event.id.clone()),
            details: event.details,
        }
    }

    /// Sensitive details are masked; title/body pass through the
    /// workspace redactor.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let mut request = self.clone();
        request.details = redact_details(&self.details);
        request.title = crate::diagnostics::redact_text(&self.title);
        request.body = crate::diagnostics::redact_text(&self.body);
        if let Some(tenant) = &request.tenant {
            request.tenant = Some(crate::diagnostics::redact_text(tenant));
        }
        if let Some(actor) = &request.actor {
            request.actor = Some(crate::diagnostics::redact_text(actor));
        }
        if let Some(resource) = &request.resource {
            request.resource = Some(crate::diagnostics::redact_text(resource));
        }
        request
    }
}

#[allow(clippy::format_push_string)]
fn render_body(event: &AdminEvent) -> String {
    let mut out = format!(
        "{} {} on {} by {} at {} ms (event {})",
        event.outcome, event.action, event.resource, event.actor, event.ts_ms, event.id
    );
    for (key, value) in &event.details {
        out.push_str(&format!("\n{key}: {value}"));
    }
    out
}

/// Template context values from a request.
fn template_context(request: &TicketRequest) -> BTreeMap<&'static str, String> {
    let mut details = String::new();
    for (key, value) in &request.details {
        if !details.is_empty() {
            details.push_str(", ");
        }
        details.push_str(key);
        details.push_str(": ");
        details.push_str(value);
    }
    let mut map = BTreeMap::new();
    map.insert("ticket_kind", request.ticket_kind.clone());
    map.insert("title", request.title.clone());
    map.insert("body", request.body.clone());
    map.insert("severity", request.severity.clone());
    map.insert("tenant", request.tenant.clone().unwrap_or_default());
    map.insert("actor", request.actor.clone().unwrap_or_default());
    map.insert("resource", request.resource.clone().unwrap_or_default());
    map.insert("action", request.action.clone().unwrap_or_default());
    map.insert("outcome", request.outcome.clone().unwrap_or_default());
    map.insert("event_id", request.event_id.clone().unwrap_or_default());
    map.insert("dedup_key", request.dedup_key.clone().unwrap_or_default());
    map.insert("details", details);
    map
}

/// Expand `{{name}}` placeholders; unknown placeholders expand to the
/// empty string. No arbitrary code or environment access.
#[must_use]
pub fn render_template(template: &str, request: &TicketRequest) -> String {
    let context = template_context(request);
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let key = after[..end].trim();
        if let Some(value) = context.get(key) {
            out.push_str(value);
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    crate::diagnostics::redact_text(&out)
}

/// Render the title/body for a target using its configured templates.
#[must_use]
pub fn render_request_for_target(
    target: &IntegrationTarget,
    request: &TicketRequest,
) -> (String, String) {
    let request = request.redacted();
    let title = match &target.title_template {
        Some(template) => render_template(template, &request),
        None => request.title.clone(),
    };
    let body = match &target.body_template {
        Some(template) => render_template(template, &request),
        None => request.body.clone(),
    };
    (title, body)
}

/// Persisted integration list (`<vault>/admin/integrations.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntegrationConfig {
    pub version: u32,
    pub targets: Vec<IntegrationTarget>,
}

impl IntegrationConfig {
    /// Load the integration list.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = admin_dir(vault_dir).join(INTEGRATIONS_FILE);
        let mut config: Self = load_json_or(&path, Self::default())?;
        config.version = 1;
        Ok(config)
    }

    /// Persist the integration list.
    ///
    /// # Errors
    ///
    /// Propagates I/O and JSON errors.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let path = admin_dir(vault_dir).join(INTEGRATIONS_FILE);
        save_json(&path, self)
    }

    /// Add or replace an integration (validated).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for invalid configuration.
    pub fn upsert(&mut self, target: IntegrationTarget) -> Result<()> {
        validate_target(&target)?;
        if let Some(existing) = self.targets.iter_mut().find(|t| t.name == target.name) {
            *existing = target;
        } else {
            self.targets.push(target);
        }
        Ok(())
    }

    /// Remove a target by name.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.targets.len();
        self.targets.retain(|target| target.name != name);
        self.targets.len() != before
    }

    /// Find a target by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&IntegrationTarget> {
        self.targets.iter().find(|target| target.name == name)
    }
}

/// Validate an integration target.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for missing or malformed fields.
pub fn validate_target(target: &IntegrationTarget) -> Result<()> {
    super::validate_id("integration name", &target.name)?;
    if target.endpoint.trim().is_empty() && target.endpoint_ref.is_none() {
        return Err(VaultError::InvalidInput(format!(
            "integration `{}` needs an endpoint or endpoint_ref",
            target.name
        )));
    }
    if !target.endpoint.trim().is_empty() {
        Endpoint::parse(&target.endpoint)?;
    }
    for reference in [
        &target.endpoint_ref,
        &target.credential_ref,
        &target.routing_key_ref,
    ]
    .into_iter()
    .flatten()
    {
        CredentialRef::parse(reference).map_err(|error| {
            VaultError::InvalidInput(format!("invalid credential reference: {error}"))
        })?;
    }
    match target.kind {
        IntegrationKind::Jira => {
            if target
                .project
                .as_deref()
                .is_none_or(|value| value.trim().is_empty())
            {
                return Err(VaultError::InvalidInput(
                    "Jira integration requires `project`".to_string(),
                ));
            }
        }
        IntegrationKind::PagerDuty => {
            if target.routing_key_ref.is_none() {
                return Err(VaultError::InvalidInput(
                    "PagerDuty integration requires `routing_key_ref`".to_string(),
                ));
            }
        }
        IntegrationKind::ServiceNow | IntegrationKind::Slack | IntegrationKind::Teams => {}
    }
    Ok(())
}

/// A secret-safe target summary: credential references only, and the
/// endpoint URL's path/query are masked for webhook kinds.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntegrationSummary {
    pub name: String,
    pub kind: String,
    pub endpoint: String,
    pub credential_ref: Option<String>,
    pub routing_key_ref: Option<String>,
    pub project: Option<String>,
    pub enabled: bool,
}

/// Summarize targets without leaking webhook tokens embedded in URLs.
#[must_use]
pub fn summarize_targets(config: &IntegrationConfig) -> Vec<IntegrationSummary> {
    config
        .targets
        .iter()
        .map(|target| IntegrationSummary {
            name: target.name.clone(),
            kind: target.kind.as_str().to_string(),
            endpoint: if target.kind == IntegrationKind::Slack
                || target.kind == IntegrationKind::Teams
            {
                crate::notify::redact_webhook_url(&target.endpoint)
            } else {
                target.endpoint.clone()
            },
            credential_ref: target.credential_ref.clone(),
            routing_key_ref: target.routing_key_ref.clone(),
            project: target.project.clone(),
            enabled: target.enabled,
        })
        .collect()
}

fn resolve_secret(reference: &str) -> Result<String> {
    crate::credentials::resolve_reference(reference)
        .map(|secret| secret.expose().to_string())
        .map_err(|error| VaultError::Corrupt(format!("credential: {error}")))
}

fn resolve_endpoint(target: &IntegrationTarget) -> Result<String> {
    if let Some(reference) = &target.endpoint_ref {
        let resolved = resolve_secret(reference)?;
        Endpoint::parse(&resolved)?;
        Ok(resolved)
    } else {
        Ok(target.endpoint.clone())
    }
}

fn basic_auth_header(credentials: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes());
    format!("Basic {encoded}")
}

fn severity_to_urgency(severity: &str) -> (&'static str, &'static str) {
    match severity {
        "critical" => ("1", "1"),
        "error" => ("2", "2"),
        "warning" => ("2", "3"),
        _ => ("3", "3"),
    }
}

fn severity_to_pagerduty(severity: &str) -> &'static str {
    match severity {
        "critical" => "critical",
        "error" => "error",
        "warning" => "warning",
        _ => "info",
    }
}

fn parse_json_body(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap_or(Value::Null)
}

/// Resolved ticket creation result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketResult {
    pub integration: String,
    pub kind: String,
    pub delivered: bool,
    pub queued: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[allow(unused_assignments, clippy::too_many_lines)]
fn post_ticket(target: &IntegrationTarget, request: &TicketRequest) -> Result<TicketResult> {
    let (title, body) = render_request_for_target(target, request);
    let request = request.redacted();
    let endpoint = resolve_endpoint(target)?;
    let client = HttpClient::new(&endpoint, None)?;
    let mut ticket_id: Option<String> = None;
    let mut url: Option<String> = None;
    let mut status: Option<String> = None;
    match target.kind {
        IntegrationKind::ServiceNow => {
            let credentials = target
                .credential_ref
                .as_deref()
                .ok_or_else(|| {
                    VaultError::InvalidInput("ServiceNow requires credential_ref".to_string())
                })
                .and_then(resolve_secret)?;
            let table = target.table.as_deref().unwrap_or("incident");
            let (urgency, impact) = severity_to_urgency(&request.severity);
            let payload = json!({
                "short_description": title,
                "description": body,
                "urgency": urgency,
                "impact": impact,
                "category": request.ticket_kind,
                "correlation_id": request.dedup_key.clone().or(request.event_id.clone()),
                "u_tenant": request.tenant.clone(),
            });
            let headers = vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Accept".to_string(), "application/json".to_string()),
                ("Authorization".to_string(), basic_auth_header(&credentials)),
            ];
            let response = client.send(
                "POST",
                &format!("/api/now/table/{table}"),
                &headers,
                Some(&serde_json::to_vec(&payload)?),
            )?;
            response.error_for_status("ServiceNow ticket")?;
            let parsed = parse_json_body(&response.body);
            let result = parsed.get("result").unwrap_or(&parsed);
            ticket_id = result
                .get("number")
                .and_then(Value::as_str)
                .or_else(|| result.get("sys_id").and_then(Value::as_str))
                .map(str::to_string);
            url = result
                .get("sys_id")
                .and_then(Value::as_str)
                .map(|sys_id| format!("{endpoint}/{table}.do?sys_id={sys_id}"));
            status = Some("created".to_string());
        }
        IntegrationKind::Jira => {
            let credentials = target
                .credential_ref
                .as_deref()
                .ok_or_else(|| VaultError::InvalidInput("Jira requires credential_ref".to_string()))
                .and_then(resolve_secret)?;
            let project = target
                .project
                .as_deref()
                .ok_or_else(|| VaultError::InvalidInput("Jira requires project".to_string()))?;
            let issue_type = target.issue_type.as_deref().unwrap_or("Incident");
            let payload = json!({
                "fields": {
                    "project": { "key": project },
                    "summary": title,
                    "description": {
                        "type": "doc",
                        "version": 1,
                        "content": [{
                            "type": "paragraph",
                            "content": [{ "type": "text", "text": body }]
                        }]
                    },
                    "issuetype": { "name": issue_type }
                }
            });
            let headers = vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Accept".to_string(), "application/json".to_string()),
                ("Authorization".to_string(), basic_auth_header(&credentials)),
            ];
            let response = client.send(
                "POST",
                "/rest/api/3/issue",
                &headers,
                Some(&serde_json::to_vec(&payload)?),
            )?;
            response.error_for_status("Jira ticket")?;
            let parsed = parse_json_body(&response.body);
            ticket_id = parsed
                .get("key")
                .and_then(Value::as_str)
                .or_else(|| parsed.get("id").and_then(Value::as_str))
                .map(str::to_string);
            url = parsed
                .get("self")
                .and_then(Value::as_str)
                .map(str::to_string);
            status = Some("created".to_string());
        }
        IntegrationKind::Slack => {
            let text = format!("{title}\n{body}");
            let mut payload = json!({
                "text": text,
                "blocks": [{
                    "type": "section",
                    "text": { "type": "mrkdwn", "text": text }
                }]
            });
            if let Some(channel) = &target.channel {
                payload["channel"] = Value::String(channel.clone());
            }
            let response = client.post_json_endpoint(&serde_json::to_vec(&payload)?)?;
            response.error_for_status("Slack notification")?;
            status = Some("sent".to_string());
        }
        IntegrationKind::Teams => {
            let color = match request.severity.as_str() {
                "critical" | "error" => "FF0000",
                "warning" => "FFA500",
                _ => "0078D7",
            };
            let payload = json!({
                "@type": "MessageCard",
                "@context": "http://schema.org/extensions",
                "summary": title,
                "themeColor": color,
                "title": title,
                "text": body,
                "sections": [{
                    "facts": [
                        { "name": "Tenant", "value": request.tenant.clone().unwrap_or_default() },
                        { "name": "Severity", "value": request.severity },
                        { "name": "Kind", "value": request.ticket_kind }
                    ]
                }]
            });
            let response = client.post_json_endpoint(&serde_json::to_vec(&payload)?)?;
            response.error_for_status("Teams notification")?;
            status = Some("sent".to_string());
        }
        IntegrationKind::PagerDuty => {
            let routing_key = target
                .routing_key_ref
                .as_deref()
                .ok_or_else(|| {
                    VaultError::InvalidInput("PagerDuty requires routing_key_ref".to_string())
                })
                .and_then(resolve_secret)?;
            let dedup_key = request
                .dedup_key
                .clone()
                .or(request.event_id.clone())
                .unwrap_or_else(|| format!("limnium-{}", request.title));
            let payload = json!({
                "routing_key": routing_key,
                "event_action": "trigger",
                "dedup_key": dedup_key,
                "payload": {
                    "summary": title,
                    "source": "limnium",
                    "severity": severity_to_pagerduty(&request.severity),
                    "component": request.ticket_kind,
                    "custom_details": {
                        "body": body,
                        "tenant": request.tenant,
                        "resource": request.resource,
                        "actor": request.actor,
                        "details": request.details,
                    }
                }
            });
            let response = client.post_json_endpoint(&serde_json::to_vec(&payload)?)?;
            response.error_for_status("PagerDuty event")?;
            let parsed = parse_json_body(&response.body);
            ticket_id = parsed
                .get("dedup_key")
                .and_then(Value::as_str)
                .map(str::to_string);
            status = parsed
                .get("status")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
    }
    Ok(TicketResult {
        integration: target.name.clone(),
        kind: target.kind.as_str().to_string(),
        delivered: true,
        queued: false,
        ticket_id,
        url,
        status,
        error: None,
    })
}

/// Create a ticket / send a notification to the named integration, or to
/// every enabled integration when `selector` is `None`. Failed deliveries
/// are queued for retry.
///
/// # Errors
///
/// Propagates configuration load and queue errors; a missing named
/// integration is an invalid-input error.
pub fn create_ticket(
    vault_dir: &Path,
    selector: Option<&str>,
    request: &TicketRequest,
    now_ms: u64,
) -> Result<Vec<TicketResult>> {
    let config = IntegrationConfig::load(vault_dir)?;
    let request = request.redacted();
    let targets: Vec<&IntegrationTarget> = match selector {
        Some(name) => vec![config
            .get(name)
            .ok_or_else(|| VaultError::InvalidInput(format!("unknown integration `{name}`")))?],
        None => config
            .targets
            .iter()
            .filter(|target| target.enabled)
            .collect(),
    };
    if targets.is_empty() {
        return Err(VaultError::InvalidInput(
            "no enabled ITSM/chat integrations are configured".to_string(),
        ));
    }
    let mut results = Vec::new();
    for target in targets {
        match post_ticket(target, &request) {
            Ok(result) => results.push(result),
            Err(error) => {
                let message = crate::diagnostics::redact_text(&error.to_string());
                let queued = delivery::enqueue(
                    vault_dir,
                    NewDelivery {
                        family: "itsm".to_string(),
                        target: target.name.clone(),
                        payload: serde_json::to_string(&request)?,
                        content_type: "application/json".to_string(),
                        now_ms,
                    },
                )?;
                let _ = delivery::record_failure(vault_dir, &queued.id, now_ms, &message)?;
                results.push(TicketResult {
                    integration: target.name.clone(),
                    kind: target.kind.as_str().to_string(),
                    delivered: false,
                    queued: true,
                    ticket_id: None,
                    url: None,
                    status: None,
                    error: Some(message.chars().take(300).collect()),
                });
            }
        }
    }
    Ok(results)
}

/// Send an [`AdminEvent`] to every enabled integration as an incident.
///
/// # Errors
///
/// Propagates configuration, queue, and validation errors.
pub fn notify_event(
    vault_dir: &Path,
    event: &AdminEvent,
    now_ms: u64,
) -> Result<Vec<TicketResult>> {
    let config = IntegrationConfig::load(vault_dir)?;
    if config.targets.iter().all(|target| !target.enabled) {
        return Ok(Vec::new());
    }
    let request = TicketRequest::from_event(event);
    create_ticket(vault_dir, None, &request, now_ms)
}

/// Validate connectivity/basic configuration of one integration by
/// sending a `test` notification.
///
/// # Errors
///
/// Returns a delivery error on failure.
pub fn test_target(vault_dir: &Path, name: &str, now_ms: u64) -> Result<TicketResult> {
    let config = IntegrationConfig::load(vault_dir)?;
    let target = config
        .get(name)
        .ok_or_else(|| VaultError::InvalidInput(format!("unknown integration `{name}`")))?;
    let request = TicketRequest {
        ticket_kind: "test".to_string(),
        title: format!("Limnium integration test: {}", target.name),
        body: format!(
            "This is a connectivity test from Limnium ({}) at {} ms.",
            target.kind.as_str(),
            now_ms
        ),
        severity: "informational".to_string(),
        ..TicketRequest::default()
    };
    post_ticket(target, &request)
}

/// Retry one queued ITSM item (invoked by [`delivery::flush`]).
///
/// # Errors
///
/// Returns an error when the target is missing or delivery fails.
pub(crate) fn send_queue_item(vault_dir: &Path, item: &DeliveryItem) -> Result<()> {
    let config = IntegrationConfig::load(vault_dir)?;
    let target = config.get(&item.target).ok_or_else(|| {
        VaultError::InvalidInput(format!("integration `{}` no longer exists", item.target))
    })?;
    let request: TicketRequest = serde_json::from_str(&item.payload)
        .map_err(|error| VaultError::Corrupt(format!("queued ITSM payload: {error}")))?;
    post_ticket(target, &request).map(|_| ())
}

/// Flush due SIEM/ITSM deliveries.
///
/// # Errors
///
/// Propagates queue bookkeeping errors.
pub fn flush_queue(vault_dir: &Path, now_ms: u64) -> Result<FlushReport> {
    delivery::flush(vault_dir, now_ms)
}
