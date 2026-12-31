//! Mobile companion client API and installable PWA (#305).
//!
//! The companion is a mobile-first web app served by `limnium serve
//! --companion` at `/companion`, backed by the existing scoped-token
//! portal API (`/ui/api/*`) plus companion endpoints:
//!
//! * `GET /companion/api/alerts` — alert center records with ack state;
//! * `POST /companion/api/alerts/ack` — acknowledge an alert (`{ts_ms}`);
//! * `GET /companion/api/approvals` — pending MCP/agent action approvals;
//! * `POST /companion/api/approvals/{id}/decision` — approve or deny
//!   (`{decision, comment?}`) when the token has the `approve` scope.
//!
//! Security: every endpoint is behind the same bearer/Basic auth and
//! scoped share tokens as `limnium serve`; approvals carry optional
//! snapshot/path restrictions enforced against the token scope; tokens
//! are stored only as SHA-256 hashes server-side, and the browser app
//! keeps the token in memory only (never `localStorage`) and offers
//! device authentication through `navigator.credentials` when
//! available.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{Result, VaultError};
use crate::serve::TokenScope;

/// Companion approval/ack state file under the vault directory.
pub const COMPANION_STATE_FILE: &str = "companion-state.json";
/// Companion approval queue file.
pub const COMPANION_APPROVALS_FILE: &str = "companion-approvals.json";
/// Companion audit log (JSON Lines).
pub const COMPANION_AUDIT_FILE: &str = "companion-audit.jsonl";
/// Format tag for pairing reports.
pub const COMPANION_PAIR_FORMAT: &str = "limnium-companion-pair";

const APP_HTML: &str = include_str!("companion/app.html");
const APP_CSS: &str = include_str!("companion/app.css");
const APP_JS: &str = include_str!("companion/app.js");
const MANIFEST: &str = include_str!("companion/manifest.webmanifest");

/// A companion HTTP response.
pub struct CompanionResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: String,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl CompanionResponse {
    fn new(status: u16, reason: &'static str, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            content_type: content_type.to_string(),
            extra_headers: Vec::new(),
            body,
        }
    }

    fn json(status: u16, value: &Value) -> Self {
        Self::new(
            status,
            reason_text(status),
            "application/json",
            serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()),
        )
    }

    fn error(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self::json(
            status,
            &json!({"ok": false, "error": code, "message": message.into()}),
        )
    }

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.to_string(), value.into()));
        self
    }
}

fn reason_text(status: u16) -> &'static str {
    match status {
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

/// Static companion assets (public, carry no vault data).
#[must_use]
pub fn public_asset(path: &str) -> Option<CompanionResponse> {
    match path {
        "/companion" | "/companion/" => Some(
            CompanionResponse::new(200, "OK", "text/html; charset=utf-8", APP_HTML.as_bytes().to_vec())
                .header("Cache-Control", "no-store")
                .header("X-Content-Type-Options", "nosniff")
                .header("X-Frame-Options", "DENY")
                .header("Referrer-Policy", "no-referrer")
                .header(
                    "Content-Security-Policy",
                    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
                ),
        ),
        "/companion/app.js" => Some(
            CompanionResponse::new(
                200,
                "OK",
                "text/javascript; charset=utf-8",
                APP_JS.as_bytes().to_vec(),
            )
            .header("Cache-Control", "no-store")
            .header("X-Content-Type-Options", "nosniff"),
        ),
        "/companion/app.css" => Some(
            CompanionResponse::new(
                200,
                "OK",
                "text/css; charset=utf-8",
                APP_CSS.as_bytes().to_vec(),
            )
            .header("Cache-Control", "no-store")
            .header("X-Content-Type-Options", "nosniff"),
        ),
        "/companion/manifest.webmanifest" => Some(
            CompanionResponse::new(
                200,
                "OK",
                "application/manifest+json",
                MANIFEST.as_bytes().to_vec(),
            )
            .header("Cache-Control", "no-store")
            .header("X-Content-Type-Options", "nosniff"),
        ),
        _ => None,
    }
}

/// Pairing payload encoded in the QR code / deep link.
///
/// The token is shown once in the pairing URI; the server stores only
/// its SHA-256 hash.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an empty URL or label.
pub fn pairing_uri(base_url: &str, token: &str, label: &str, approve: bool) -> Result<String> {
    let url = base_url.trim();
    let label = label.trim();
    if url.is_empty() {
        return Err(VaultError::InvalidInput(
            "pairing URL must not be empty".to_string(),
        ));
    }
    if label.is_empty() {
        return Err(VaultError::InvalidInput(
            "pairing label must not be empty".to_string(),
        ));
    }
    Ok(format!(
        "limnium://pair?url={}&token={}&label={}&approve={}",
        crate::oauth::url_encode(url.trim_end_matches('/')),
        crate::oauth::url_encode(token),
        crate::oauth::url_encode(label),
        if approve { "1" } else { "0" }
    ))
}

/// One approval request shown in the companion's approval center.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanionApproval {
    pub id: String,
    /// Action label, e.g. `restore`, `mcp.tool`, `agent.action`.
    pub action: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    /// Optional snapshot restriction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<u64>,
    /// Optional snapshot-relative path restriction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub created_ms: u64,
    pub expires_ms: u64,
    /// `pending` | `approved` | `denied` | `expired`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Request to create a companion approval.
#[derive(Clone, Debug, Default)]
pub struct NewCompanionApproval {
    pub id: Option<String>,
    pub action: String,
    pub summary: String,
    pub requested_by: Option<String>,
    pub snapshot: Option<u64>,
    pub path: Option<String>,
    pub ttl_ms: Option<u64>,
}

/// Default approval lifetime (30 minutes).
pub const DEFAULT_APPROVAL_TTL_MS: u64 = 30 * 60 * 1000;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ApprovalFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    approvals: Vec<CompanionApproval>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StateFile {
    #[serde(default)]
    acked_ts_ms: Vec<u64>,
}

fn restrict_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn approvals_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(COMPANION_APPROVALS_FILE)
}

fn state_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(COMPANION_STATE_FILE)
}

fn append_audit_line(path: &Path, line: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    restrict_private(path);
    Ok(())
}

fn audit_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(COMPANION_AUDIT_FILE)
}

fn load_approvals(vault_dir: &Path, now_ms: u64) -> Result<Vec<CompanionApproval>> {
    let file: ApprovalFile = if approvals_path(vault_dir).exists() {
        let bytes = fs::read(approvals_path(vault_dir))?;
        serde_json::from_slice(&bytes)
            .map_err(|error| VaultError::Corrupt(format!("companion approvals: {error}")))?
    } else {
        ApprovalFile::default()
    };
    let mut approvals = file.approvals;
    for approval in &mut approvals {
        if approval.status == "pending" && approval.expires_ms <= now_ms {
            approval.status = "expired".to_string();
        }
    }
    Ok(approvals)
}

fn save_approvals(vault_dir: &Path, approvals: &[CompanionApproval]) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(&ApprovalFile {
        version: 1,
        approvals: approvals.to_vec(),
    })?;
    bytes.push(b'\n');
    crate::vault::atomic_write(&approvals_path(vault_dir), &bytes)?;
    restrict_private(&approvals_path(vault_dir));
    Ok(())
}

/// Create a pending approval request (used by agents/MCP and the CLI).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for empty action/summary or an
/// invalid path, or propagates storage errors.
pub fn request_approval(
    vault_dir: &Path,
    input: &NewCompanionApproval,
    now_ms: u64,
) -> Result<CompanionApproval> {
    let action = input.action.trim();
    let summary = input.summary.trim();
    if action.is_empty() {
        return Err(VaultError::InvalidInput(
            "approval action must not be empty".to_string(),
        ));
    }
    if summary.is_empty() {
        return Err(VaultError::InvalidInput(
            "approval summary must not be empty".to_string(),
        ));
    }
    if let Some(path) = &input.path {
        let normalized = path.replace('\\', "/");
        if normalized.split('/').any(|part| part == "..") {
            return Err(VaultError::InvalidInput(
                "approval path must not contain `..`".to_string(),
            ));
        }
    }
    let mut approvals = load_approvals(vault_dir, now_ms)?;
    let id = match &input.id {
        Some(id) if !id.trim().is_empty() => {
            if approvals.iter().any(|approval| approval.id == id.trim()) {
                return Err(VaultError::InvalidInput(format!(
                    "approval `{id}` already exists"
                )));
            }
            id.trim().to_string()
        }
        _ => format!("apr-{}", crate::now_ms()),
    };
    let ttl = input.ttl_ms.unwrap_or(DEFAULT_APPROVAL_TTL_MS);
    if ttl == 0 {
        return Err(VaultError::InvalidInput(
            "approval TTL must be positive".to_string(),
        ));
    }
    let approval = CompanionApproval {
        id,
        action: action.to_string(),
        summary: summary.to_string(),
        requested_by: input.requested_by.clone(),
        snapshot: input.snapshot,
        path: input
            .path
            .as_ref()
            .map(|value| value.replace('\\', "/").trim_matches('/').to_string()),
        created_ms: now_ms,
        expires_ms: now_ms.saturating_add(ttl),
        status: "pending".to_string(),
        decided_by: None,
        decided_ms: None,
        comment: None,
    };
    approvals.push(approval.clone());
    save_approvals(vault_dir, &approvals)?;
    Ok(approval)
}

/// List approvals (expiring stale pending entries).
///
/// # Errors
///
/// Propagates storage errors.
pub fn list_approvals(
    vault_dir: &Path,
    status: Option<&str>,
    now_ms: u64,
) -> Result<Vec<CompanionApproval>> {
    let approvals = load_approvals(vault_dir, now_ms)?;
    Ok(approvals
        .into_iter()
        .filter(|approval| status.is_none_or(|wanted| approval.status == wanted))
        .collect())
}

/// Fetch one approval by id (expiring it when due).
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] when absent.
pub fn get_approval(vault_dir: &Path, id: &str, now_ms: u64) -> Result<CompanionApproval> {
    load_approvals(vault_dir, now_ms)?
        .into_iter()
        .find(|approval| approval.id == id)
        .ok_or_else(|| VaultError::PathNotFound(format!("approval `{id}` not found")))
}

/// Decide a pending approval (`approve` or `deny`).
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] for an unknown id,
/// [`VaultError::PolicyRefused`] for a non-pending/expired request, or
/// [`VaultError::InvalidInput`] for an invalid decision.
pub fn decide_approval(
    vault_dir: &Path,
    id: &str,
    decision: &str,
    decider: &str,
    comment: Option<&str>,
    now_ms: u64,
) -> Result<CompanionApproval> {
    let normalized = decision.trim().to_ascii_lowercase();
    let status = match normalized.as_str() {
        "approve" | "approved" => "approved",
        "deny" | "denied" => "denied",
        other => {
            return Err(VaultError::InvalidInput(format!(
                "unknown decision `{other}` (approve | deny)"
            )));
        }
    };
    let mut approvals = load_approvals(vault_dir, now_ms)?;
    let Some(approval) = approvals.iter_mut().find(|approval| approval.id == id) else {
        return Err(VaultError::PathNotFound(format!(
            "approval `{id}` not found"
        )));
    };
    if approval.status != "pending" {
        return Err(VaultError::PolicyRefused(format!(
            "approval `{id}` is {} and cannot be decided",
            approval.status
        )));
    }
    approval.status = status.to_string();
    approval.decided_by = Some(decider.to_string());
    approval.decided_ms = Some(now_ms);
    approval.comment = comment.map(str::to_string);
    let updated = approval.clone();
    save_approvals(vault_dir, &approvals)?;
    let entry = json!({
        "ts_ms": now_ms,
        "host": decider,
        "approval_id": updated.id,
        "action": updated.action,
        "decision": status,
        "comment": updated.comment,
    });
    let mut line = serde_json::to_string(&entry)?;
    line.push('\n');
    append_audit_line(&audit_path(vault_dir), &line)?;
    Ok(updated)
}

fn load_state(vault_dir: &Path) -> Result<StateFile> {
    if state_path(vault_dir).exists() {
        let bytes = fs::read(state_path(vault_dir))?;
        serde_json::from_slice(&bytes)
            .map_err(|error| VaultError::Corrupt(format!("companion state: {error}")))
    } else {
        Ok(StateFile::default())
    }
}

fn save_state(vault_dir: &Path, state: &StateFile) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(state)?;
    bytes.push(b'\n');
    crate::vault::atomic_write(&state_path(vault_dir), &bytes)?;
    restrict_private(&state_path(vault_dir));
    Ok(())
}

fn parse_json_body(body: &[u8]) -> std::result::Result<Value, CompanionResponse> {
    if body.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(body).map_err(|error| {
        CompanionResponse::error(400, "invalid_json", format!("invalid JSON body: {error}"))
    })
}

fn approval_in_scope(scope: Option<&TokenScope>, approval: &CompanionApproval) -> bool {
    let Some(scope) = scope else {
        return true;
    };
    if let Some(snapshot) = approval.snapshot {
        if !scope.allows_snapshot(snapshot) {
            return false;
        }
    }
    if let Some(path) = &approval.path {
        if !scope.allows_path(path) {
            return false;
        }
    }
    true
}

/// Alert-center records with their acknowledged state.
///
/// # Errors
///
/// Propagates alert/state storage errors.
pub fn alert_center(vault_dir: &Path) -> Result<Vec<Value>> {
    let alerts = crate::notify::load_alerts(vault_dir);
    let state = load_state(vault_dir)?;
    let acked: BTreeSet<u64> = state.acked_ts_ms.into_iter().collect();
    Ok(alerts
        .into_iter()
        .map(|alert| {
            json!({
                "ts_ms": alert.ts_ms,
                "kind": alert.kind.as_str(),
                "title": alert.title,
                "message": alert.message,
                "details": alert.details,
                "acked": acked.contains(&alert.ts_ms),
            })
        })
        .collect())
}

/// Acknowledge one alert-center record by timestamp.
///
/// # Errors
///
/// Returns [`VaultError::PathNotFound`] when no alert has that
/// timestamp, or propagates state storage errors.
pub fn ack_alert(vault_dir: &Path, ts_ms: u64) -> Result<()> {
    let alerts = crate::notify::load_alerts(vault_dir);
    if !alerts.iter().any(|alert| alert.ts_ms == ts_ms) {
        return Err(VaultError::PathNotFound(format!(
            "no alert at ts_ms {ts_ms}"
        )));
    }
    let mut state = load_state(vault_dir)?;
    if !state.acked_ts_ms.contains(&ts_ms) {
        state.acked_ts_ms.push(ts_ms);
        state.acked_ts_ms.sort_unstable();
    }
    save_state(vault_dir, &state)
}

/// Handle an authenticated `/companion/api/*` request.
///
/// `scope` is the token's scope (`None` for unrestricted legacy host
/// tokens). `can_approve` is true for unscoped host tokens or scoped
/// tokens carrying the `approve` capability.
#[must_use]
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn handle_api(
    method: &str,
    path: &str,
    query: &[(String, String)],
    host: &str,
    vault_dir: &Path,
    scope: Option<&TokenScope>,
    can_approve: bool,
    now_ms: u64,
    body: &[u8],
) -> CompanionResponse {
    let result = (|| -> std::result::Result<CompanionResponse, CompanionResponse> {
        match (method, path) {
            ("GET", "/companion/api/capabilities") => Ok(CompanionResponse::json(
                200,
                &json!({
                    "ok": true,
                    "approve": can_approve,
                    "scoped": scope.is_some(),
                    "snapshots": scope.map_or_else(Vec::new, |scope| scope.snapshots.clone()),
                    "path_prefix": scope.map_or_else(String::new, super::serve::TokenScope::normalized_prefix),
                    "host": host,
                }),
            )),
            ("GET", "/companion/api/alerts") => {
                let records = alert_center(vault_dir).map_err(map_error)?;
                Ok(CompanionResponse::json(
                    200,
                    &json!({"ok": true, "alerts": records}),
                ))
            }
            ("POST", "/companion/api/alerts/ack") => {
                let value = parse_json_body(body)?;
                let Some(ts_ms) = value.get("ts_ms").and_then(Value::as_u64) else {
                    return Err(CompanionResponse::error(
                        400,
                        "invalid_input",
                        "ts_ms is required",
                    ));
                };
                ack_alert(vault_dir, ts_ms).map_err(map_error)?;
                Ok(CompanionResponse::json(
                    200,
                    &json!({"ok": true, "acked": ts_ms}),
                ))
            }
            ("GET", "/companion/api/approvals") => {
                let status = query
                    .iter()
                    .find(|(name, _)| name == "status")
                    .map(|(_, value)| value.as_str());
                let approvals = list_approvals(vault_dir, status, now_ms).map_err(|error| {
                    CompanionResponse::error(500, "state_error", error.to_string())
                })?;
                let visible: Vec<CompanionApproval> = approvals
                    .into_iter()
                    .filter(|approval| approval_in_scope(scope, approval))
                    .collect();
                Ok(CompanionResponse::json(
                    200,
                    &json!({"ok": true, "approvals": visible, "can_approve": can_approve}),
                ))
            }
            ("POST", path)
                if path.starts_with("/companion/api/approvals/") && path.ends_with("/decision") =>
            {
                if !can_approve {
                    return Err(CompanionResponse::error(
                        403,
                        "approval_not_allowed",
                        "this token does not carry the approve capability",
                    ));
                }
                let id = &path["/companion/api/approvals/".len()..path.len() - "/decision".len()];
                if id.is_empty() || id.contains('/') {
                    return Err(CompanionResponse::error(
                        404,
                        "not_found",
                        "no such approval",
                    ));
                }
                let value = parse_json_body(body)?;
                let decision = value.get("decision").and_then(Value::as_str).unwrap_or("");
                let comment = value.get("comment").and_then(Value::as_str);
                let existing = get_approval(vault_dir, id, now_ms).map_err(map_error)?;
                if !approval_in_scope(scope, &existing) {
                    return Err(CompanionResponse::error(
                        403,
                        "forbidden",
                        "approval is outside this token's scope",
                    ));
                }
                let updated = decide_approval(vault_dir, id, decision, host, comment, now_ms)
                    .map_err(map_error)?;
                Ok(CompanionResponse::json(
                    200,
                    &json!({"ok": true, "approval": updated}),
                ))
            }
            (_, "/companion/api/alerts" | "/companion/api/alerts/ack") => Err(
                CompanionResponse::error(405, "method_not_allowed", "method not allowed")
                    .header("Allow", "GET, POST"),
            ),
            (_, "/companion/api/approvals") => {
                Err(
                    CompanionResponse::error(405, "method_not_allowed", "method not allowed")
                        .header("Allow", "GET"),
                )
            }
            _ => Err(CompanionResponse::error(
                404,
                "not_found",
                "no such endpoint",
            )),
        }
    })();
    result.unwrap_or_else(|response| response)
}

#[allow(clippy::needless_pass_by_value)]
fn map_error(error: VaultError) -> CompanionResponse {
    match &error {
        VaultError::PathNotFound(_) => {
            CompanionResponse::error(404, "not_found", error.to_string())
        }
        VaultError::InvalidInput(_) => {
            CompanionResponse::error(400, "invalid_input", error.to_string())
        }
        VaultError::PolicyRefused(_) => {
            CompanionResponse::error(409, "conflict", error.to_string())
        }
        _ => CompanionResponse::error(500, "internal_error", error.to_string()),
    }
}

/// Append a companion access/decision audit line (helper for callers).
///
/// # Errors
///
/// Propagates serialization and I/O errors.
pub fn append_audit(vault_dir: &Path, entry: &Value) -> Result<()> {
    let mut line = serde_json::to_string(entry)?;
    line.push('\n');
    append_audit_line(&audit_path(vault_dir), &line)
}

/// Whether a scope may appear in a pairing payload (validate path
/// prefix early).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for unsafe path prefixes.
pub fn validate_pairing_scope(scope: &TokenScope) -> Result<()> {
    let prefix = scope.normalized_prefix();
    if prefix.split('/').any(|part| part == "..") {
        return Err(VaultError::InvalidInput(
            "path prefix must not contain `..`".to_string(),
        ));
    }
    Ok(())
}

/// Write a file line to the companion audit log (used by tests).
///
/// # Errors
///
/// Propagates I/O errors.
pub fn write_audit_line(vault_dir: &Path, line: &str) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_path(vault_dir))?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(())
}
