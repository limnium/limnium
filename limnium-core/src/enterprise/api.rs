//! Enterprise/MSP control-plane REST API server (#303).
//!
//! Pure-std HTTP/1.1 server (no new dependencies) exposing:
//!
//! * public SSO endpoints (`/api/v1/auth/...`), the white-label portal
//!   (`/portal/{tenant}`), `/health`, `/api/v1/openapi.json`, and the
//!   opt-in loopback-only Prometheus `/metrics`;
//! * authenticated admin endpoints for `/api/v1/me`, API keys, sessions,
//!   SCIM 2.0 (`/scim/v2/...`), RBAC checks, approvals/break-glass,
//!   audit, SIEM/ITSM configuration, and the MSP tenant control plane;
//! * tenant-scoped vault browsing/download with request metering,
//!   daily/monthly quota enforcement, and strict tenant isolation.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{Result, VaultError};
use crate::Vault;

use super::config::{Action, AdminConfig};
use super::identity::{self, CredentialIdentity};
use super::rbac::{self, AuthzRequest, Principal};
use super::tenant::{self, MeterMetric, Tenant};
use super::{approval, audit, delivery, itsm, openapi, scim, siem, sso};

/// Default bind address for the admin control plane.
pub const DEFAULT_ADMIN_BIND: &str = "127.0.0.1:7879";
const MAX_HEADER_LINE: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);
const SCIM_JSON: &str = "application/scim+json";

#[derive(Deserialize)]
struct CreateTenantBody {
    id: String,
    name: String,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    quotas: tenant::TenantQuota,
    #[serde(default)]
    billing: tenant::BillingConfig,
    #[serde(default)]
    branding: tenant::Branding,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// Server lifecycle
// ---------------------------------------------------------------------------

struct AdminCtx {
    vault_dir: PathBuf,
    requests_total: AtomicU64,
    auth_failures: AtomicU64,
    rate: Mutex<BTreeMap<String, RateWindow>>,
}

#[derive(Clone, Copy)]
struct RateWindow {
    minute: u64,
    count: u32,
}

/// A running admin control-plane server. Drop or [`AdminServer::stop`]
/// shuts it down.
pub struct AdminServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Whether a bind address host is loopback (`127.0.0.1`, `::1`,
/// `localhost`).
#[must_use]
pub fn is_loopback_bind(bind: &str) -> bool {
    let host = bind.trim().strip_prefix('[').map_or_else(
        || bind.rsplit_once(':').map_or(bind, |(host, _)| host),
        |rest| rest.split(']').next().unwrap_or(""),
    );
    matches!(host, "127.0.0.1" | "::1" | "localhost")
}

impl AdminServer {
    /// Bind and start the admin control-plane API for `vault_dir`.
    ///
    /// When `metrics.enabled` is set in the admin settings, the bind
    /// address must be loopback.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for a non-loopback bind with
    /// metrics enabled, or propagates bind errors.
    pub fn start(vault_dir: &Path, bind: &str) -> Result<Self> {
        super::ensure_admin_dir(vault_dir)?;
        let config = AdminConfig::load(vault_dir)?;
        if config.settings.metrics.enabled && !is_loopback_bind(bind) {
            return Err(VaultError::InvalidInput(format!(
                "metrics endpoint must bind loopback (got `{bind}`)"
            )));
        }
        let listener = TcpListener::bind(bind)
            .map_err(|error| VaultError::Corrupt(format!("cannot bind {bind}: {error}")))?;
        let addr = listener
            .local_addr()
            .map_err(|error| VaultError::Corrupt(format!("local_addr: {error}")))?;
        let ctx = Arc::new(AdminCtx {
            vault_dir: vault_dir.to_path_buf(),
            requests_total: AtomicU64::new(0),
            auth_failures: AtomicU64::new(0),
            rate: Mutex::new(BTreeMap::new()),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let ctx = Arc::clone(&ctx);
            let stop = Arc::clone(&stop);
            thread::spawn(move || accept_loop(&listener, &ctx, &stop))
        };
        Ok(Self {
            addr,
            stop,
            thread: Some(thread),
        })
    }

    /// Bound address (useful with port 0).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Endpoint URL.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Stop accepting and join the accept thread.
    pub fn stop(&mut self) {
        if self.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        let wake = wake_addr(self.addr);
        let _ = TcpStream::connect_timeout(&wake, Duration::from_millis(500));
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }

    /// Block until the server stops.
    pub fn wait(&mut self) {
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for AdminServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wake_addr(addr: SocketAddr) -> SocketAddr {
    let mut wake = addr;
    if wake.ip().is_unspecified() {
        wake.set_ip(if wake.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    wake
}

fn accept_loop(listener: &TcpListener, ctx: &Arc<AdminCtx>, stop: &Arc<AtomicBool>) {
    for stream in listener.incoming() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Ok(stream) = stream else {
            continue;
        };
        let ctx = Arc::clone(ctx);
        thread::spawn(move || {
            let _ = handle_connection(stream, &ctx);
        });
    }
}

// ---------------------------------------------------------------------------
// HTTP request/response types
// ---------------------------------------------------------------------------

struct ParsedRequest {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct Response {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn reason_for(status: u16) -> &'static str {
    match status {
        201 => "Created",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

impl Response {
    fn new(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason: reason_for(status),
            headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body,
        }
    }

    fn json<T: Serialize>(status: u16, value: &T) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self::new(status, "application/json", body)
    }

    fn scim_json<T: Serialize>(status: u16, value: &T) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self::new(status, SCIM_JSON, body)
    }

    fn html(status: u16, body: String) -> Self {
        Self::new(status, "text/html; charset=utf-8", body.into_bytes())
    }

    fn redirect(location: String) -> Self {
        Self {
            status: 302,
            reason: reason_for(302),
            headers: vec![
                ("Location".to_string(), location),
                (
                    "Content-Type".to_string(),
                    "text/plain; charset=utf-8".to_string(),
                ),
            ],
            body: b"redirecting".to_vec(),
        }
    }

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            reason: reason_for(status),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

fn api_error(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(
        status,
        &json!({"ok": false, "error": code, "message": message.into()}),
    )
}

fn handle_connection(stream: TcpStream, ctx: &Arc<AdminCtx>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(CONNECTION_TIMEOUT))?;
    stream.set_write_timeout(Some(CONNECTION_TIMEOUT))?;
    let mut reader = BufReader::new(stream);
    let response = match read_request(&mut reader) {
        Ok(request) => {
            ctx.requests_total.fetch_add(1, Ordering::Relaxed);
            process(&request, ctx)
        }
        Err(error) => api_error(400, "bad_request", format!("malformed request: {error}")),
    };
    let mut writer = reader.into_inner();
    write_response(&mut writer, &response)
}

fn read_request<S: Read>(reader: &mut BufReader<S>) -> std::io::Result<ParsedRequest> {
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "empty connection",
        ));
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("").to_string();
    if method.is_empty() || target.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "malformed request line",
        ));
    }
    let (raw_path, raw_query) = target
        .split_once('?')
        .map_or((target.as_str(), ""), |(p, q)| (p, q));
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "request truncated mid-headers",
            ));
        }
        if line.len() > MAX_HEADER_LINE || headers.len() > MAX_HEADERS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "headers too large",
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    if headers
        .get("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "chunked request bodies are not supported",
        ));
    }
    let body = if let Some(len_text) = headers.get("content-length") {
        let len = len_text.parse::<usize>().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid content-length")
        })?;
        if len > MAX_BODY_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request body too large",
            ));
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body)?;
        body
    } else {
        Vec::new()
    };
    Ok(ParsedRequest {
        method,
        path: percent_decode(raw_path),
        query: parse_query(raw_query),
        headers,
        body,
    })
}

fn parse_query(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        out.push((percent_decode(key), percent_decode(value)));
    }
    out
}

fn parse_form(raw: &str) -> Vec<(String, String)> {
    parse_query(raw)
}

/// Percent-decode a URL component (`+` is space in query strings).
///
/// # Errors
///
/// Invalid UTF-8 is replaced lossily, matching common HTTP servers.
#[must_use]
pub fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                    .ok()
                    .and_then(|text| u8::from_str_radix(text, 16).ok());
                if let Some(value) = hex {
                    out.push(value);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encode a path segment for URLs.
#[must_use]
pub fn percent_encode(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(HEX[usize::from(byte >> 4)] as char);
            out.push(HEX[usize::from(byte & 0x0f)] as char);
        }
    }
    out
}

fn write_response(stream: &mut TcpStream, response: &Response) -> std::io::Result<()> {
    let reason = response.reason;
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n",
        response.status,
        reason,
        response.body.len()
    );
    for (name, value) in &response.headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !response.body.is_empty() {
        stream.write_all(&response.body)?;
    }
    stream.flush()
}

fn query_get<'a>(query: &'a [(String, String)], key: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

fn header_bearer(req: &ParsedRequest) -> Option<&str> {
    let value = req.headers.get("authorization")?;
    let (scheme, token) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(token.trim())
    } else {
        None
    }
}

#[allow(clippy::needless_pass_by_value)]
fn map_vault_error(error: VaultError) -> Response {
    match &error {
        VaultError::PathNotFound(_)
        | VaultError::SnapshotNotFound(_)
        | VaultError::NotAVault(_) => api_error(404, "not_found", error.to_string()),
        VaultError::InvalidInput(_) | VaultError::InvalidSearch(_) => {
            api_error(400, "invalid_input", error.to_string())
        }
        VaultError::PolicyRefused(_) => api_error(403, "policy_refused", error.to_string()),
        VaultError::TierCeiling { .. } => api_error(403, "tier_ceiling", error.to_string()),
        _ => api_error(500, "internal_error", error.to_string()),
    }
}

fn parse_json_body(req: &ParsedRequest) -> std::result::Result<Value, Response> {
    if req.body.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&req.body)
        .map_err(|error| api_error(400, "invalid_json", format!("invalid JSON body: {error}")))
}

// ---------------------------------------------------------------------------
// Request processing / shared handler context
// ---------------------------------------------------------------------------

struct Handler<'a> {
    ctx: &'a Arc<AdminCtx>,
    req: &'a ParsedRequest,
    config: AdminConfig,
    identity: CredentialIdentity,
    now_ms: u64,
    segments: Vec<&'a str>,
}

impl Handler<'_> {
    fn principal(&self) -> &Principal {
        &self.identity.principal
    }

    fn actor(&self) -> String {
        let principal = self.principal();
        if principal.email.is_empty() {
            principal.id.clone()
        } else {
            principal.email.clone()
        }
    }

    fn audit(&self, action: &str, resource: &str, outcome: &str, details: &[(&str, &str)]) {
        self.audit_in_tenant(
            self.principal().tenant.as_deref(),
            action,
            resource,
            outcome,
            details,
        );
    }

    fn audit_in_tenant(
        &self,
        tenant: Option<&str>,
        action: &str,
        resource: &str,
        outcome: &str,
        details: &[(&str, &str)],
    ) {
        let mut record =
            audit::NewAuditRecord::new(self.now_ms, self.actor(), action, resource, outcome)
                .with_tenant(tenant.map(str::to_string));
        for (key, value) in details {
            record
                .details
                .insert((*key).to_string(), (*value).to_string());
        }
        let _ = audit::record(&self.ctx.vault_dir, record);
    }

    /// Enforce RBAC for one action, auditing denials.
    fn authorize(
        &self,
        action: Action,
        tenant: Option<&str>,
        path: Option<&str>,
        snapshot: Option<u64>,
        extra: &[(&str, &str)],
    ) -> std::result::Result<rbac::AuthzDecision, Response> {
        let request = AuthzRequest {
            action,
            tenant: tenant
                .or(self.principal().tenant.as_deref())
                .map(str::to_string),
            vault: None,
            path: path.map(str::to_string),
            snapshot,
            source: None,
            tier: None,
            mfa_verified: None,
        };
        let decision = rbac::authorize(&self.config, self.principal(), &request);
        if decision.allowed {
            return Ok(decision);
        }
        let mut details: BTreeMap<String, String> = BTreeMap::new();
        details.insert("action".to_string(), action.as_str().to_string());
        details.insert("reason".to_string(), decision.reason.clone());
        details.insert(
            "mfa_required".to_string(),
            decision.mfa_required.to_string(),
        );
        for (key, value) in extra {
            details.insert((*key).to_string(), (*value).to_string());
        }
        let resource = path
            .map(str::to_string)
            .or_else(|| request.tenant.clone())
            .unwrap_or_else(|| "msp".to_string());
        let _ = audit::record(
            &self.ctx.vault_dir,
            audit::NewAuditRecord {
                ts_ms: self.now_ms,
                tenant: request.tenant.clone(),
                actor: self.actor(),
                action: "authz.denied".to_string(),
                resource,
                outcome: "deny".to_string(),
                details,
            },
        );
        let code = if decision.mfa_required && !decision.mfa_satisfied {
            "mfa_required"
        } else {
            "forbidden"
        };
        Err(Response::json(
            403,
            &json!({
                "ok": false,
                "error": code,
                "message": decision.reason,
                "action": action.as_str(),
                "mfa_required": decision.mfa_required,
                "mfa_satisfied": decision.mfa_satisfied,
                "matched_role": decision.matched_role,
            }),
        ))
    }

    /// Require an MSP-root credential (no tenant scope).
    fn require_root(&self) -> std::result::Result<(), Response> {
        if self.principal().tenant.is_some() {
            self.audit(
                "authz.denied",
                "msp",
                "deny",
                &[("reason", "root required")],
            );
            return Err(api_error(
                403,
                "root_required",
                "this endpoint requires an MSP root operator credential",
            ));
        }
        Ok(())
    }

    /// Resolve the tenant for a request, enforcing cross-tenant isolation.
    fn scoped_tenant(
        &self,
        path_tenant: Option<&str>,
    ) -> std::result::Result<Option<String>, Response> {
        match (self.principal().tenant.as_deref(), path_tenant) {
            (Some(own), Some(requested)) if own != requested => {
                self.audit(
                    "authz.denied",
                    &format!("tenant:{requested}"),
                    "deny",
                    &[("reason", "cross-tenant access denied")],
                );
                Err(api_error(
                    403,
                    "cross_tenant",
                    format!("cross-tenant access denied: credential is scoped to `{own}`"),
                ))
            }
            (Some(own), _) => Ok(Some(own.to_string())),
            (None, Some(requested)) => Ok(Some(requested.to_string())),
            (None, None) => Ok(None),
        }
    }

    fn meter_and_check(&self, tenant: &Tenant) -> std::result::Result<(), Response> {
        let check = tenant::check_request_quota(&self.ctx.vault_dir, &tenant.id, self.now_ms)
            .map_err(map_vault_error)?;
        if !check.allowed {
            let quota = check.metric.is_some();
            let (status, code) = if quota {
                (429, "quota_exceeded")
            } else {
                (403, "tenant_inactive")
            };
            let mut record = audit::NewAuditRecord::new(
                self.now_ms,
                self.actor(),
                "tenant.quota_exceeded",
                format!("tenant:{}", tenant.id),
                "deny",
            )
            .with_tenant(Some(tenant.id.clone()));
            record.details.insert(
                "reason".to_string(),
                check.reason.clone().unwrap_or_default(),
            );
            if let Some(metric) = &check.metric {
                record.details.insert("metric".to_string(), metric.clone());
            }
            let _ = audit::record(&self.ctx.vault_dir, record);
            return Err(Response::json(
                status,
                &json!({
                    "ok": false,
                    "error": code,
                    "message": check.reason,
                    "metric": check.metric,
                    "used": check.used,
                    "limit": check.limit,
                }),
            ));
        }
        tenant::record_meter(
            &self.ctx.vault_dir,
            &tenant.id,
            MeterMetric::Requests,
            1,
            Some("api"),
            self.now_ms,
        )
        .map_err(map_vault_error)?;
        Ok(())
    }

    /// Resolve and require a tenant record, enforcing quota and metering
    /// one request.
    fn require_tenant(&self, path_tenant: Option<&str>) -> std::result::Result<Tenant, Response> {
        let Some(id) = self.scoped_tenant(path_tenant)? else {
            return Err(api_error(
                400,
                "tenant_required",
                "this endpoint requires a tenant scope",
            ));
        };
        let tenant = tenant::get_tenant(&self.ctx.vault_dir, &id).map_err(map_vault_error)?;
        self.meter_and_check(&tenant)?;
        Ok(tenant)
    }

    /// Meter a request when the principal's (or path's) tenant exists,
    /// without requiring a tenant record (used by `/me`).
    fn meter_optional(
        &self,
        path_tenant: Option<&str>,
    ) -> std::result::Result<Option<Tenant>, Response> {
        let Some(id) = self.scoped_tenant(path_tenant)? else {
            return Ok(None);
        };
        let Ok(tenant) = tenant::get_tenant(&self.ctx.vault_dir, &id) else {
            return Ok(None);
        };
        self.meter_and_check(&tenant)?;
        Ok(Some(tenant))
    }
}

fn process(req: &ParsedRequest, ctx: &Arc<AdminCtx>) -> Response {
    let now_ms = crate::now_ms();
    let trimmed = req.path.trim_start_matches('/');
    let segments: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').filter(|part| !part.is_empty()).collect()
    };
    let config = match AdminConfig::load(&ctx.vault_dir) {
        Ok(config) => config,
        Err(error) => return map_vault_error(error),
    };
    if let Some(response) = public_route(req, ctx, &config, &segments, now_ms) {
        return response;
    }
    let Some(token) = header_bearer(req) else {
        ctx.auth_failures.fetch_add(1, Ordering::Relaxed);
        return Response::json(
            401,
            &json!({"ok": false, "error": "unauthorized", "message": "authentication required"}),
        )
        .header("WWW-Authenticate", "Bearer realm=\"limnium-admin\"");
    };
    let Some(identity) = identity::authenticate_bearer(&ctx.vault_dir, token, now_ms)
        .ok()
        .flatten()
    else {
        ctx.auth_failures.fetch_add(1, Ordering::Relaxed);
        let _ = audit::record(
            &ctx.vault_dir,
            audit::NewAuditRecord::new(
                now_ms,
                "anonymous",
                "auth.unauthorized",
                format!("{} {}", req.method, req.path),
                "deny",
            ),
        );
        return Response::json(
            401,
            &json!({"ok": false, "error": "unauthorized", "message": "invalid or expired credential"}),
        )
        .header("WWW-Authenticate", "Bearer realm=\"limnium-admin\"");
    };
    if let Some(limit) = config.settings.request_rate_limit_per_minute {
        let minute = now_ms / 60_000;
        let exceeded = {
            let mut windows = ctx.rate.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = windows
                .entry(identity.id.clone())
                .or_insert(RateWindow { minute, count: 0 });
            if entry.minute != minute {
                entry.minute = minute;
                entry.count = 0;
            }
            entry.count = entry.count.saturating_add(1);
            entry.count > limit
        };
        if exceeded {
            let retry_after = 60u64.saturating_sub((now_ms / 1000) % 60).max(1);
            let actor = if identity.principal.email.is_empty() {
                identity.principal.id.clone()
            } else {
                identity.principal.email.clone()
            };
            let _ = audit::record(
                &ctx.vault_dir,
                audit::NewAuditRecord::new(
                    now_ms,
                    actor,
                    "auth.rate_limited",
                    format!("{} {}", req.method, req.path),
                    "deny",
                )
                .with_tenant(identity.principal.tenant.clone()),
            );
            return Response::json(
                429,
                &json!({"ok": false, "error": "rate_limited", "message": "request rate limit exceeded", "retry_after_secs": retry_after}),
            )
            .header("Retry-After", retry_after.to_string());
        }
    }
    let handler = Handler {
        ctx,
        req,
        config,
        identity,
        now_ms,
        segments,
    };
    dispatch(&handler)
}

// ---------------------------------------------------------------------------
// Public routes
// ---------------------------------------------------------------------------

fn public_route(
    req: &ParsedRequest,
    ctx: &Arc<AdminCtx>,
    config: &AdminConfig,
    segments: &[&str],
    now_ms: u64,
) -> Option<Response> {
    let method = req.method.as_str();
    let parts: Vec<&str> = segments.to_vec();
    match (method, parts.as_slice()) {
        ("GET", ["health"]) => Some(Response::json(
            200,
            &json!({"ok": true, "service": "limnium-admin"}),
        )),
        ("GET", ["api", "v1", "openapi.json"]) => Some(Response::json(200, &openapi::spec())),
        ("GET", ["metrics"]) => Some(metrics_response(ctx, config, req, now_ms)),
        ("GET", ["portal", tenant]) => {
            Some(match tenant::render_portal_page(&ctx.vault_dir, tenant) {
                Some(html) => Response::html(200, html),
                None => api_error(404, "not_found", format!("tenant `{tenant}` not found")),
            })
        }
        ("GET", ["api", "v1", "portal", tenant, "branding"]) => {
            Some(match tenant::get_tenant(&ctx.vault_dir, tenant) {
                Ok(record) => Response::json(
                    200,
                    &json!({
                        "tenant": record.id,
                        "slug": record.slug,
                        "branding": record.branding,
                    }),
                ),
                Err(_) => api_error(404, "not_found", format!("tenant `{tenant}` not found")),
            })
        }
        ("GET", ["api", "v1", "auth", "idps"]) => {
            Some(Response::json(200, &json!({"idps": idp_listing(config)})))
        }
        ("GET", ["api", "v1", "auth", "oidc", idp, "login"]) => {
            Some(oidc_login_route(req, ctx, idp, now_ms))
        }
        ("POST", ["api", "v1", "auth", "oidc", idp, "callback"]) => {
            Some(oidc_callback_route(req, ctx, idp, now_ms))
        }
        ("GET", ["api", "v1", "auth", "saml", idp, "login"]) => {
            Some(saml_login_route(req, ctx, idp, now_ms))
        }
        ("GET", ["api", "v1", "auth", "saml", idp, "metadata"]) => {
            Some(saml_metadata_route(req, ctx, idp))
        }
        ("POST", ["api", "v1", "auth", "saml", idp, "acs"]) => {
            Some(saml_acs_route(req, ctx, idp, now_ms))
        }
        _ => None,
    }
}

fn idp_listing(config: &AdminConfig) -> Vec<Value> {
    config
        .idps
        .iter()
        .map(|(name, idp)| {
            json!({
                "id": name,
                "kind": idp.kind(),
                "display_name": idp.display_name(),
                "tenant": idp.tenant(),
                "login_path": format!("/api/v1/auth/{}/{}/login", idp.kind(), percent_encode(name)),
                "mfa_required": idp.mfa_required(),
            })
        })
        .collect()
}

fn request_host(req: &ParsedRequest) -> String {
    req.headers
        .get("host")
        .cloned()
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

fn oidc_login_route(req: &ParsedRequest, ctx: &Arc<AdminCtx>, idp: &str, now_ms: u64) -> Response {
    let default_redirect = format!(
        "http://{}/api/v1/auth/oidc/{}/callback",
        request_host(req),
        percent_encode(idp)
    );
    let redirect_uri =
        query_get(&req.query, "redirect_uri").map_or(default_redirect, str::to_string);
    match sso::oidc_login_start(&ctx.vault_dir, idp, &redirect_uri, now_ms) {
        Ok(start) => {
            if query_get(&req.query, "format") == Some("json") {
                Response::json(200, &start)
            } else {
                Response::redirect(start.authorize_url)
            }
        }
        Err(error) => map_vault_error(error),
    }
}

fn oidc_callback_route(
    req: &ParsedRequest,
    ctx: &Arc<AdminCtx>,
    idp: &str,
    now_ms: u64,
) -> Response {
    let body = match parse_json_body(req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let code = body
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let state = body
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    match sso::oidc_complete_login(&ctx.vault_dir, idp, &code, &state, now_ms) {
        Ok(result) => Response::json(200, &result),
        Err(error) => map_vault_error(error),
    }
}

fn saml_login_route(req: &ParsedRequest, ctx: &Arc<AdminCtx>, idp: &str, now_ms: u64) -> Response {
    let default_acs = format!(
        "http://{}/api/v1/auth/saml/{}/acs",
        request_host(req),
        percent_encode(idp)
    );
    let acs_url = query_get(&req.query, "acs_url").map_or(default_acs, str::to_string);
    match sso::saml_login_start(&ctx.vault_dir, idp, &acs_url, now_ms) {
        Ok(start) => {
            if query_get(&req.query, "format") == Some("json") {
                Response::json(200, &start)
            } else {
                Response::redirect(start.authorize_url)
            }
        }
        Err(error) => map_vault_error(error),
    }
}

fn saml_metadata_route(req: &ParsedRequest, ctx: &Arc<AdminCtx>, idp: &str) -> Response {
    let default_acs = format!(
        "http://{}/api/v1/auth/saml/{}/acs",
        request_host(req),
        percent_encode(idp)
    );
    let acs_url = query_get(&req.query, "acs_url").map_or(default_acs, str::to_string);
    match sso::saml_metadata_xml(&ctx.vault_dir, idp, &acs_url) {
        Ok(xml) => Response::new(200, "application/xml", xml.into_bytes()),
        Err(error) => map_vault_error(error),
    }
}

fn saml_acs_route(req: &ParsedRequest, ctx: &Arc<AdminCtx>, idp: &str, now_ms: u64) -> Response {
    let content_type = req.headers.get("content-type").map_or("", String::as_str);
    let (response_b64, relay_state) = if content_type.starts_with("application/json") {
        let body = match parse_json_body(req) {
            Ok(value) => value,
            Err(response) => return response,
        };
        (
            body.get("SAMLResponse")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            body.get("RelayState")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        )
    } else {
        let text = String::from_utf8_lossy(&req.body);
        let form = parse_form(&text);
        (
            query_get(&form, "SAMLResponse").unwrap_or("").to_string(),
            query_get(&form, "RelayState").unwrap_or("").to_string(),
        )
    };
    match sso::saml_complete_login(&ctx.vault_dir, idp, &response_b64, &relay_state, now_ms) {
        Ok(result) => Response::json(200, &result),
        Err(error) => map_vault_error(error),
    }
}

fn metrics_token_ok(req: &ParsedRequest, config: &AdminConfig) -> bool {
    let Some(reference) = config.settings.metrics.token_ref.as_deref() else {
        return true;
    };
    let Ok(secret) = crate::credentials::resolve_reference(reference) else {
        return false;
    };
    header_bearer(req)
        .is_some_and(|token| super::constant_time_eq(token.as_bytes(), secret.expose().as_bytes()))
}

fn metrics_response(
    ctx: &Arc<AdminCtx>,
    config: &AdminConfig,
    req: &ParsedRequest,
    now_ms: u64,
) -> Response {
    if !config.settings.metrics.enabled {
        return api_error(404, "not_found", "metrics endpoint is disabled");
    }
    if !metrics_token_ok(req, config) {
        return api_error(401, "unauthorized", "metrics token required");
    }
    Response::new(
        200,
        "text/plain; version=0.0.4; charset=utf-8",
        render_metrics(&ctx.vault_dir, ctx, now_ms).into_bytes(),
    )
}

fn prometheus_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Render Prometheus metrics for the admin control plane (admin state,
/// audit chain, tenant usage, delivery queue).
fn render_metrics(vault_dir: &Path, ctx: &AdminCtx, now_ms: u64) -> String {
    let mut out = String::new();
    out.push_str("# HELP limnium_admin_up Control-plane admin server is up.\n");
    out.push_str("# TYPE limnium_admin_up gauge\nlimnium_admin_up 1\n");
    let _ = writeln!(
        out,
        "# HELP limnium_admin_requests_total HTTP requests handled by the admin server.\n# TYPE limnium_admin_requests_total counter\nlimnium_admin_requests_total {}",
        ctx.requests_total.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# HELP limnium_admin_auth_failures_total Authentication failures.\n# TYPE limnium_admin_auth_failures_total counter\nlimnium_admin_auth_failures_total {}",
        ctx.auth_failures.load(Ordering::Relaxed)
    );
    let verification = audit::verify_lenient(vault_dir).unwrap_or(audit::AuditVerification {
        valid: false,
        records: 0,
        head_hash: None,
        errors: Vec::new(),
    });
    let _ = writeln!(
        out,
        "# HELP limnium_admin_audit_records Audit records in the hash chain.\n# TYPE limnium_admin_audit_records gauge\nlimnium_admin_audit_records {}",
        verification.records
    );
    let _ = writeln!(
        out,
        "# HELP limnium_admin_audit_chain_valid Audit hash chain verification status (1 = valid).\n# TYPE limnium_admin_audit_chain_valid gauge\nlimnium_admin_audit_chain_valid {}",
        u8::from(verification.valid)
    );
    let tenants = tenant::list_tenants(vault_dir).unwrap_or_default();
    for status in ["active", "suspended", "offboarded"] {
        let count = tenants
            .iter()
            .filter(|tenant| tenant.status.as_str() == status)
            .count();
        let _ = writeln!(out, "limnium_admin_tenants{{status=\"{status}\"}} {count}");
    }
    let keys = identity::load_api_keys(vault_dir).unwrap_or_default();
    let active_keys = keys
        .iter()
        .filter(|key| !key.revoked && key.expires_ms.is_none_or(|expires| expires > now_ms))
        .count();
    let _ = writeln!(
        out,
        "# HELP limnium_admin_api_keys API keys by state.\n# TYPE limnium_admin_api_keys gauge\nlimnium_admin_api_keys{{state=\"active\"}} {active_keys}\nlimnium_admin_api_keys{{state=\"inactive\"}} {}",
        keys.len().saturating_sub(active_keys)
    );
    let sessions = identity::list_sessions(vault_dir, now_ms).unwrap_or_default();
    let active_sessions = sessions
        .iter()
        .filter(|session| !session.revoked && !session.expired)
        .count();
    let _ = writeln!(
        out,
        "# HELP limnium_admin_sessions Sessions by state.\n# TYPE limnium_admin_sessions gauge\nlimnium_admin_sessions{{state=\"active\"}} {active_sessions}\nlimnium_admin_sessions{{state=\"inactive\"}} {}",
        sessions.len().saturating_sub(active_sessions)
    );
    let pending = delivery::load_queue(vault_dir).map_or(0, |items| items.len());
    let dead = delivery::load_dead_letters(vault_dir).map_or(0, |items| items.len());
    let _ = writeln!(
        out,
        "# HELP limnium_admin_delivery_items Queued/dead-lettered deliveries.\n# TYPE limnium_admin_delivery_items gauge\nlimnium_admin_delivery_items{{state=\"pending\"}} {pending}\nlimnium_admin_delivery_items{{state=\"dead\"}} {dead}"
    );
    let period = tenant::current_period(now_ms);
    for record in tenants {
        if let Ok(usage) = tenant::usage_report(vault_dir, &record.id, Some(&period), now_ms) {
            let label = prometheus_escape(&record.id);
            let _ = writeln!(
                out,
                "limnium_admin_tenant_storage_bytes{{tenant=\"{label}\"}} {}",
                usage.storage_bytes
            );
            let _ = writeln!(
                out,
                "limnium_admin_tenant_egress_bytes_month{{tenant=\"{label}\"}} {}",
                usage.egress_bytes
            );
            let _ = writeln!(
                out,
                "limnium_admin_tenant_requests_month{{tenant=\"{label}\"}} {}",
                usage.requests
            );
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Authenticated dispatch
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn dispatch(handler: &Handler<'_>) -> Response {
    let method = handler.req.method.as_str();
    let segments = handler.segments.clone();
    match (method, segments.as_slice()) {
        // -- session lifecycle ------------------------------------------
        ("GET", ["api", "v1", "me"]) => route_me(handler),
        ("POST", ["api", "v1", "auth", "mfa", "verify"]) => route_mfa_verify(handler),
        ("POST", ["api", "v1", "auth", "logout"]) => route_logout(handler),
        // -- API keys / sessions ----------------------------------------
        ("GET", ["api", "v1", "api-keys"]) => route_api_keys_list(handler),
        ("POST", ["api", "v1", "api-keys"]) => route_api_keys_create(handler),
        ("DELETE", ["api", "v1", "api-keys", id]) => route_api_keys_revoke(handler, id),
        ("GET", ["api", "v1", "sessions"]) => route_sessions_list(handler),
        ("DELETE", ["api", "v1", "sessions", id]) => route_sessions_revoke(handler, id),
        // -- SCIM 2.0 ----------------------------------------------------
        (_, ["scim", "v2", rest @ ..]) if !rest.is_empty() => route_scim(handler, None, rest),
        (_, ["api", "v1", "tenants", tenant_id, "scim", "v2", rest @ ..]) if !rest.is_empty() => {
            route_scim(handler, Some(tenant_id), rest)
        }
        // -- RBAC --------------------------------------------------------
        ("GET", ["api", "v1", "roles"]) => route_roles(handler),
        ("POST", ["api", "v1", "authz", "check"]) => route_authz_check(handler),
        // -- approvals / break-glass ------------------------------------
        ("GET", ["api", "v1", "approvals"]) => route_approvals_list(handler),
        ("POST", ["api", "v1", "approvals"]) => route_approvals_request(handler),
        ("POST", ["api", "v1", "approvals", id, "approve"]) => {
            route_approvals_decide(handler, id, true)
        }
        ("POST", ["api", "v1", "approvals", id, "deny"]) => {
            route_approvals_decide(handler, id, false)
        }
        ("POST", ["api", "v1", "break-glass"]) => route_break_glass_request(handler),
        ("GET", ["api", "v1", "break-glass"]) => route_break_glass_list(handler),
        ("POST", ["api", "v1", "break-glass", "redeem"]) => route_break_glass_redeem(handler),
        ("POST", ["api", "v1", "break-glass", grant_id, "revoke"]) => {
            route_break_glass_revoke(handler, grant_id)
        }
        // -- audit -------------------------------------------------------
        ("GET", ["api", "v1", "audit"]) => route_audit_list(handler),
        ("GET", ["api", "v1", "audit", "verify"]) => route_audit_verify(handler),
        // -- SIEM --------------------------------------------------------
        ("GET", ["api", "v1", "siem"]) => route_siem_list(handler),
        ("POST", ["api", "v1", "siem"]) => route_siem_upsert(handler),
        ("POST", ["api", "v1", "siem" | "integrations", "flush"]) => route_delivery_flush(handler),
        ("POST", ["api", "v1", "siem", name, "test"]) => route_siem_test(handler, name),
        ("DELETE", ["api", "v1", "siem", name]) => route_siem_remove(handler, name),
        // -- ITSM / chat -------------------------------------------------
        ("GET", ["api", "v1", "integrations"]) => route_integrations_list(handler),
        ("POST", ["api", "v1", "integrations"]) => route_integrations_upsert(handler),
        ("POST", ["api", "v1", "integrations", name, "test"]) => {
            route_integrations_test(handler, name)
        }
        ("DELETE", ["api", "v1", "integrations", name]) => route_integrations_remove(handler, name),
        ("POST", ["api", "v1", "tickets"]) => route_tickets_create(handler),
        // -- tenants -----------------------------------------------------
        ("GET", ["api", "v1", "tenants"]) => route_tenants_list(handler),
        ("POST", ["api", "v1", "tenants"]) => route_tenants_create(handler),
        ("GET", ["api", "v1", "tenants", tenant_id]) => route_tenant_show(handler, tenant_id),
        ("PATCH", ["api", "v1", "tenants", tenant_id]) => route_tenant_update(handler, tenant_id),
        ("DELETE", ["api", "v1", "tenants", tenant_id]) => route_tenant_delete(handler, tenant_id),
        ("POST", ["api", "v1", "tenants", tenant_id, "suspend"]) => {
            route_tenant_lifecycle(handler, tenant_id, "suspend")
        }
        ("POST", ["api", "v1", "tenants", tenant_id, "resume"]) => {
            route_tenant_lifecycle(handler, tenant_id, "resume")
        }
        ("POST", ["api", "v1", "tenants", tenant_id, "offboard"]) => {
            route_tenant_lifecycle(handler, tenant_id, "offboard")
        }
        ("POST", ["api", "v1", "tenants", tenant_id, "hold"]) => {
            route_tenant_hold(handler, tenant_id)
        }
        ("POST", ["api", "v1", "tenants", tenant_id, "export"]) => {
            route_tenant_export(handler, tenant_id)
        }
        ("GET", ["api", "v1", "tenants", tenant_id, "usage"]) => {
            route_tenant_usage(handler, tenant_id)
        }
        ("POST", ["api", "v1", "tenants", tenant_id, "usage", "refresh"]) => {
            route_tenant_usage_refresh(handler, tenant_id)
        }
        ("GET", ["api", "v1", "tenants", tenant_id, "billing"]) => {
            route_tenant_billing(handler, tenant_id)
        }
        ("GET", ["api", "v1", "tenants", tenant_id, "quota"]) => {
            route_tenant_quota(handler, tenant_id)
        }
        ("POST", ["api", "v1", "tenants", tenant_id, "meter"]) => {
            route_tenant_meter(handler, tenant_id)
        }
        ("GET", ["api", "v1", "tenants", tenant_id, "branding"]) => {
            route_tenant_branding(handler, tenant_id)
        }
        ("GET", ["api", "v1", "tenants", tenant_id, "vault", "snapshots"]) => {
            route_tenant_vault_snapshots(handler, tenant_id)
        }
        ("GET", ["api", "v1", "tenants", tenant_id, "vault", "file"]) => {
            route_tenant_vault_file(handler, tenant_id)
        }
        _ => api_error(404, "not_found", "no such endpoint"),
    }
}

fn route_me(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.meter_optional(None) {
        return response;
    }
    let principal = handler.principal();
    let tenant = principal.tenant.as_deref();
    let matrix: Vec<Value> = rbac::action_matrix(&handler.config, principal, tenant)
        .into_iter()
        .map(|decision| {
            json!({
                "action": decision.action.as_str(),
                "allowed": decision.allowed,
                "mfa_required": decision.mfa_required,
                "mfa_satisfied": decision.mfa_satisfied,
                "matched_role": decision.matched_role,
                "reason": decision.reason,
            })
        })
        .collect();
    Response::json(
        200,
        &json!({
            "principal": {
                "id": principal.id,
                "email": principal.email,
                "name": principal.name,
                "tenant": principal.tenant,
                "roles": principal.roles,
                "groups": principal.groups,
                "mfa_verified": principal.mfa_verified,
                "break_glass": principal.break_glass,
                "kind": handler.identity.kind,
                "source": principal.source,
            },
            "permissions": matrix,
        }),
    )
}

fn route_mfa_verify(handler: &Handler<'_>) -> Response {
    if handler.identity.kind != "session" {
        return api_error(
            400,
            "session_required",
            "MFA verification requires an SSO session credential",
        );
    }
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let code = body.get("code").and_then(Value::as_str).unwrap_or("");
    let principal = handler.principal();
    match identity::verify_totp_for_principal(
        &handler.ctx.vault_dir,
        principal,
        code,
        handler.now_ms,
    ) {
        Ok(true) => match identity::set_session_mfa(
            &handler.ctx.vault_dir,
            &handler.identity.id,
            true,
            handler.now_ms,
        ) {
            Ok(summary) => {
                handler.audit(
                    "auth.mfa",
                    &format!("session:{}", summary.id),
                    "success",
                    &[],
                );
                Response::json(
                    200,
                    &json!({"ok": true, "mfa_verified": true, "session_id": summary.id}),
                )
            }
            Err(error) => map_vault_error(error),
        },
        Ok(false) => {
            handler.audit(
                "auth.mfa",
                &format!("session:{}", handler.identity.id),
                "failure",
                &[],
            );
            api_error(403, "invalid_mfa_code", "invalid TOTP code")
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_logout(handler: &Handler<'_>) -> Response {
    if handler.identity.kind != "session" {
        return Response::json(200, &json!({"ok": true, "revoked": false}));
    }
    match identity::revoke_session(&handler.ctx.vault_dir, &handler.identity.id, handler.now_ms) {
        Ok(_) => {
            handler.audit(
                "auth.logout",
                &format!("session:{}", handler.identity.id),
                "success",
                &[],
            );
            Response::json(200, &json!({"ok": true, "revoked": true}))
        }
        Err(error) => map_vault_error(error),
    }
}

// ---------------------------------------------------------------------------
// API keys / sessions
// ---------------------------------------------------------------------------

fn route_api_keys_list(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.authorize(Action::ApiKeyManage, None, None, None, &[]) {
        return response;
    }
    let keys = match identity::list_api_keys(&handler.ctx.vault_dir, handler.now_ms) {
        Ok(keys) => keys,
        Err(error) => return map_vault_error(error),
    };
    let visible: Vec<_> = keys
        .into_iter()
        .filter(|key| match handler.principal().tenant.as_deref() {
            Some(own) => key.tenant.as_deref() == Some(own),
            None => true,
        })
        .collect();
    Response::json(200, &json!({"api_keys": visible}))
}

fn route_api_keys_create(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.authorize(Action::ApiKeyManage, None, None, None, &[]) {
        return response;
    }
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(label) = body.get("label").and_then(Value::as_str) else {
        return api_error(400, "invalid_input", "label is required");
    };
    let roles: Vec<String> = body
        .get("roles")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let body_tenant = body.get("tenant").and_then(Value::as_str);
    let target_tenant = match handler.principal().tenant.as_deref() {
        Some(own) => {
            if body_tenant.is_some_and(|requested| requested != own) {
                return api_error(403, "cross_tenant", "cross-tenant access denied");
            }
            Some(own)
        }
        None => body_tenant,
    };
    let expires_in_ms = body.get("expires_in_ms").and_then(Value::as_u64);
    match identity::create_api_key(
        &handler.ctx.vault_dir,
        label,
        target_tenant,
        &roles,
        expires_in_ms,
        handler.now_ms,
    ) {
        Ok(created) => {
            handler.audit(
                "api_key.create",
                &format!("api-key:{}", created.id),
                "success",
                &[("tenant", target_tenant.unwrap_or("msp")), ("label", label)],
            );
            Response::json(201, &created)
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_api_keys_revoke(handler: &Handler<'_>, id: &str) -> Response {
    if let Err(response) = handler.authorize(Action::ApiKeyManage, None, None, None, &[]) {
        return response;
    }
    let keys = identity::load_api_keys(&handler.ctx.vault_dir).unwrap_or_default();
    let Some(existing) = keys.iter().find(|key| key.id == id) else {
        return api_error(404, "not_found", format!("API key `{id}` not found"));
    };
    if let Some(own) = handler.principal().tenant.as_deref() {
        if existing.tenant.as_deref() != Some(own) {
            return api_error(403, "cross_tenant", "cross-tenant access denied");
        }
    }
    match identity::revoke_api_key(&handler.ctx.vault_dir, id, handler.now_ms) {
        Ok(summary) => {
            handler.audit("api_key.revoke", &format!("api-key:{id}"), "success", &[]);
            Response::json(200, &summary)
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_sessions_list(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.authorize(Action::SessionRevoke, None, None, None, &[]) {
        return response;
    }
    let sessions = match identity::list_sessions(&handler.ctx.vault_dir, handler.now_ms) {
        Ok(sessions) => sessions,
        Err(error) => return map_vault_error(error),
    };
    let visible: Vec<_> = sessions
        .into_iter()
        .filter(|session| match handler.principal().tenant.as_deref() {
            Some(own) => session.tenant.as_deref() == Some(own),
            None => true,
        })
        .collect();
    Response::json(200, &json!({"sessions": visible}))
}

fn route_sessions_revoke(handler: &Handler<'_>, id: &str) -> Response {
    if let Err(response) = handler.authorize(Action::SessionRevoke, None, None, None, &[]) {
        return response;
    }
    let sessions =
        identity::list_sessions(&handler.ctx.vault_dir, handler.now_ms).unwrap_or_default();
    let Some(existing) = sessions.iter().find(|session| session.id == id) else {
        return api_error(404, "not_found", format!("session `{id}` not found"));
    };
    if let Some(own) = handler.principal().tenant.as_deref() {
        if existing.tenant.as_deref() != Some(own) {
            return api_error(403, "cross_tenant", "cross-tenant access denied");
        }
    }
    match identity::revoke_session(&handler.ctx.vault_dir, id, handler.now_ms) {
        Ok(summary) => {
            handler.audit("session.revoke", &format!("session:{id}"), "success", &[]);
            Response::json(200, &summary)
        }
        Err(error) => map_vault_error(error),
    }
}

// ---------------------------------------------------------------------------
// SCIM
// ---------------------------------------------------------------------------

#[allow(clippy::needless_pass_by_value)]
fn scim_error_response(error: scim::ScimError) -> Response {
    Response::scim_json(error.status, &error.to_json())
}

#[allow(clippy::too_many_lines, clippy::single_match_else)]
fn route_scim(handler: &Handler<'_>, path_tenant: Option<&str>, rest: &[&str]) -> Response {
    let tenant = match path_tenant {
        Some(tenant_id) => match handler.scoped_tenant(Some(tenant_id)) {
            Ok(Some(tenant)) => tenant,
            Ok(None) => unreachable!("path tenant is always Some"),
            Err(response) => return response,
        },
        None => {
            let from_query = query_get(&handler.req.query, "tenant")
                .or_else(|| query_get(&handler.req.query, "tenant_id"));
            let scoped = match handler.scoped_tenant(from_query) {
                Ok(value) => value,
                Err(response) => return response,
            };
            match scoped {
                Some(tenant) => tenant,
                None => {
                    return api_error(
                        400,
                        "tenant_required",
                        "SCIM requests need a tenant-scoped credential or `?tenant=`",
                    );
                }
            }
        }
    };
    if tenant != super::DEFAULT_TENANT
        && tenant::get_tenant(&handler.ctx.vault_dir, &tenant).is_err()
    {
        return api_error(404, "not_found", format!("tenant `{tenant}` not found"));
    }
    if tenant != super::DEFAULT_TENANT {
        if let Ok(record) = tenant::get_tenant(&handler.ctx.vault_dir, &tenant) {
            if let Err(response) = handler.meter_and_check(&record) {
                return response;
            }
        }
    }
    if let Err(response) = handler.authorize(
        Action::ScimManage,
        Some(&tenant),
        None,
        None,
        &[("tenant", &tenant)],
    ) {
        return response;
    }
    let method = handler.req.method.as_str();
    let resource = rest[0];
    let id = rest.get(1).copied();
    let query = &handler.req.query;
    let filter = query_get(query, "filter");
    let start_index = query_get(query, "startIndex").and_then(|value| value.parse::<usize>().ok());
    let count = query_get(query, "count").and_then(|value| value.parse::<usize>().ok());
    let tenant_scope = Some(tenant.as_str());
    match (method, resource) {
        ("GET", "Users") if id.is_none() => {
            match scim::list_users(
                &handler.ctx.vault_dir,
                tenant_scope,
                filter,
                start_index,
                count,
            ) {
                Ok(list) => Response::scim_json(200, &list),
                Err(error) => scim_error_response(error),
            }
        }
        ("POST", "Users") if id.is_none() => {
            let body = match parse_json_body(handler.req) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let input: scim::ScimUser = match serde_json::from_value(body) {
                Ok(user) => user,
                Err(error) => {
                    return scim_error_response(scim::ScimError::bad_request(format!(
                        "invalid User resource: {error}"
                    )));
                }
            };
            match scim::create_user(&handler.ctx.vault_dir, tenant_scope, &input, handler.now_ms) {
                Ok(user) => {
                    handler.audit(
                        "scim.user.create",
                        &format!("user:{}", user.id),
                        "success",
                        &[("tenant", &tenant)],
                    );
                    Response::scim_json(201, &user)
                        .header("Location", format!("/scim/v2/Users/{}", user.id))
                }
                Err(error) => scim_error_response(error),
            }
        }
        ("GET", "Users") if id.is_some() => {
            match scim::get_user(&handler.ctx.vault_dir, tenant_scope, id.unwrap_or("")) {
                Ok(user) => Response::scim_json(200, &user),
                Err(error) => scim_error_response(error),
            }
        }
        ("PUT", "Users") if id.is_some() => {
            let body = match parse_json_body(handler.req) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let input: scim::ScimUser = match serde_json::from_value(body) {
                Ok(user) => user,
                Err(error) => {
                    return scim_error_response(scim::ScimError::bad_request(format!(
                        "invalid User resource: {error}"
                    )));
                }
            };
            match scim::replace_user(
                &handler.ctx.vault_dir,
                tenant_scope,
                id.unwrap_or(""),
                &input,
                handler.now_ms,
            ) {
                Ok(user) => {
                    handler.audit(
                        "scim.user.update",
                        &format!("user:{}", user.id),
                        "success",
                        &[("tenant", &tenant)],
                    );
                    Response::scim_json(200, &user)
                }
                Err(error) => scim_error_response(error),
            }
        }
        ("PATCH", "Users") if id.is_some() => {
            let operations = match scim::parse_patch_body(&handler.req.body) {
                Ok(operations) => operations,
                Err(error) => return scim_error_response(error),
            };
            match scim::patch_user(
                &handler.ctx.vault_dir,
                tenant_scope,
                id.unwrap_or(""),
                &operations,
                handler.now_ms,
            ) {
                Ok(user) => {
                    handler.audit(
                        "scim.user.update",
                        &format!("user:{}", user.id),
                        "success",
                        &[("tenant", &tenant)],
                    );
                    Response::scim_json(200, &user)
                }
                Err(error) => scim_error_response(error),
            }
        }
        ("DELETE", "Users") if id.is_some() => {
            match scim::delete_user(&handler.ctx.vault_dir, tenant_scope, id.unwrap_or("")) {
                Ok(()) => {
                    handler.audit(
                        "scim.user.delete",
                        &format!("user:{}", id.unwrap_or("")),
                        "success",
                        &[("tenant", &tenant)],
                    );
                    Response::empty(204)
                }
                Err(error) => scim_error_response(error),
            }
        }
        ("GET", "Groups") if id.is_none() => {
            match scim::list_groups(
                &handler.ctx.vault_dir,
                tenant_scope,
                filter,
                start_index,
                count,
            ) {
                Ok(list) => Response::scim_json(200, &list),
                Err(error) => scim_error_response(error),
            }
        }
        ("POST", "Groups") if id.is_none() => {
            let body = match parse_json_body(handler.req) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let input: scim::ScimGroup = match serde_json::from_value(body) {
                Ok(group) => group,
                Err(error) => {
                    return scim_error_response(scim::ScimError::bad_request(format!(
                        "invalid Group resource: {error}"
                    )));
                }
            };
            match scim::create_group(&handler.ctx.vault_dir, tenant_scope, &input, handler.now_ms) {
                Ok(group) => {
                    handler.audit(
                        "scim.group.create",
                        &format!("group:{}", group.id),
                        "success",
                        &[("tenant", &tenant)],
                    );
                    Response::scim_json(201, &group)
                        .header("Location", format!("/scim/v2/Groups/{}", group.id))
                }
                Err(error) => scim_error_response(error),
            }
        }
        ("GET", "Groups") if id.is_some() => {
            match scim::get_group(&handler.ctx.vault_dir, tenant_scope, id.unwrap_or("")) {
                Ok(group) => Response::scim_json(200, &group),
                Err(error) => scim_error_response(error),
            }
        }
        ("PUT", "Groups") if id.is_some() => {
            let body = match parse_json_body(handler.req) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let input: scim::ScimGroup = match serde_json::from_value(body) {
                Ok(group) => group,
                Err(error) => {
                    return scim_error_response(scim::ScimError::bad_request(format!(
                        "invalid Group resource: {error}"
                    )));
                }
            };
            match scim::replace_group(
                &handler.ctx.vault_dir,
                tenant_scope,
                id.unwrap_or(""),
                &input,
                handler.now_ms,
            ) {
                Ok(group) => {
                    handler.audit(
                        "scim.group.update",
                        &format!("group:{}", group.id),
                        "success",
                        &[("tenant", &tenant)],
                    );
                    Response::scim_json(200, &group)
                }
                Err(error) => scim_error_response(error),
            }
        }
        ("PATCH", "Groups") if id.is_some() => {
            let operations = match scim::parse_patch_body(&handler.req.body) {
                Ok(operations) => operations,
                Err(error) => return scim_error_response(error),
            };
            match scim::patch_group(
                &handler.ctx.vault_dir,
                tenant_scope,
                id.unwrap_or(""),
                &operations,
                handler.now_ms,
            ) {
                Ok(group) => {
                    handler.audit(
                        "scim.group.update",
                        &format!("group:{}", group.id),
                        "success",
                        &[("tenant", &tenant)],
                    );
                    Response::scim_json(200, &group)
                }
                Err(error) => scim_error_response(error),
            }
        }
        ("DELETE", "Groups") if id.is_some() => {
            match scim::delete_group(&handler.ctx.vault_dir, tenant_scope, id.unwrap_or("")) {
                Ok(()) => {
                    handler.audit(
                        "scim.group.delete",
                        &format!("group:{}", id.unwrap_or("")),
                        "success",
                        &[("tenant", &tenant)],
                    );
                    Response::empty(204)
                }
                Err(error) => scim_error_response(error),
            }
        }
        (_, "Users" | "Groups") if id.is_none() => {
            api_error(405, "method_not_allowed", "method not allowed").header("Allow", "GET, POST")
        }
        (_, "Users" | "Groups") => api_error(405, "method_not_allowed", "method not allowed")
            .header("Allow", "GET, PUT, PATCH, DELETE"),
        _ => scim_error_response(scim::ScimError::not_found(format!(
            "unsupported SCIM resource `/{resource}`"
        ))),
    }
}

// ---------------------------------------------------------------------------
// RBAC check
// ---------------------------------------------------------------------------

fn route_roles(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.authorize(Action::AuthzCheck, None, None, None, &[]) {
        return response;
    }
    let roles: Vec<_> = handler.config.roles.values().cloned().collect();
    Response::json(200, &json!({"roles": roles}))
}

fn route_authz_check(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.authorize(Action::AuthzCheck, None, None, None, &[]) {
        return response;
    }
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(action_text) = body.get("action").and_then(Value::as_str) else {
        return api_error(400, "invalid_input", "action is required");
    };
    let Some(action) = Action::parse(action_text) else {
        return api_error(
            400,
            "invalid_input",
            format!("unknown action `{action_text}`"),
        );
    };
    let requested_tenant = body
        .get("tenant")
        .and_then(Value::as_str)
        .map(str::to_string);
    // Enforce tenant isolation for the caller; a root operator may
    // simulate any tenant.
    let effective_tenant = match handler.scoped_tenant(requested_tenant.as_deref()) {
        Ok(tenant) => tenant.or_else(|| handler.principal().tenant.clone()),
        Err(response) => return response,
    };
    let simulated = body.get("principal").and_then(Value::as_str);
    let principal = if let Some(name) = simulated {
        let tenant = effective_tenant.as_deref();
        match scim::find_user_by_name(&handler.ctx.vault_dir, tenant, name) {
            Ok(user) => {
                let groups = scim::user_group_names(&handler.ctx.vault_dir, tenant, &user)
                    .unwrap_or_default();
                Principal {
                    id: user.id,
                    email: user.user_name,
                    name: user.display_name.unwrap_or_default(),
                    tenant: effective_tenant.clone(),
                    roles: Vec::new(),
                    groups,
                    mfa_verified: false,
                    break_glass: false,
                    source: "simulation".to_string(),
                }
            }
            Err(error) => return scim_error_response(error),
        }
    } else {
        handler.principal().clone()
    };
    let tier = match body.get("tier").and_then(Value::as_str) {
        Some(text) => match text.parse::<crate::tier::RetrievalTier>() {
            Ok(tier) => Some(tier),
            Err(_) => return api_error(400, "invalid_input", format!("invalid tier `{text}`")),
        },
        None => None,
    };
    let request = AuthzRequest {
        action,
        tenant: effective_tenant.clone(),
        vault: body
            .get("vault")
            .and_then(Value::as_str)
            .map(str::to_string),
        path: body.get("path").and_then(Value::as_str).map(str::to_string),
        snapshot: body.get("snapshot").and_then(Value::as_u64),
        source: body
            .get("source")
            .and_then(Value::as_str)
            .map(str::to_string),
        tier,
        mfa_verified: body.get("mfa_verified").and_then(Value::as_bool),
    };
    let decision = rbac::authorize(&handler.config, &principal, &request);
    handler.audit(
        "authz.check",
        &format!("action:{}", action.as_str()),
        if decision.allowed { "allow" } else { "deny" },
        &[
            ("principal", &decision.principal),
            ("reason", &decision.reason),
        ],
    );
    Response::json(200, &decision)
}

// ---------------------------------------------------------------------------
// Approvals / break-glass
// ---------------------------------------------------------------------------

fn route_approvals_list(handler: &Handler<'_>) -> Response {
    let tenant = match handler.scoped_tenant(None) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) =
        handler.authorize(Action::ApprovalApprove, tenant.as_deref(), None, None, &[])
    {
        return response;
    }
    let status = query_get(&handler.req.query, "status");
    let mut approvals =
        match approval::list_approvals(&handler.ctx.vault_dir, status, handler.now_ms) {
            Ok(approvals) => approvals,
            Err(error) => return map_vault_error(error),
        };
    if let Some(own) = tenant.as_deref() {
        approvals.retain(|approval| approval.tenant.as_deref() == Some(own));
    }
    Response::json(200, &json!({"approvals": approvals}))
}

fn route_approvals_request(handler: &Handler<'_>) -> Response {
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(action) = body.get("action").and_then(Value::as_str) else {
        return api_error(400, "invalid_input", "action is required");
    };
    let Some(resource) = body.get("resource").and_then(Value::as_str) else {
        return api_error(400, "invalid_input", "resource is required");
    };
    let Some(reason) = body.get("reason").and_then(Value::as_str) else {
        return api_error(400, "invalid_input", "reason is required");
    };
    let body_tenant = body.get("tenant").and_then(Value::as_str);
    let tenant = match handler.scoped_tenant(body_tenant) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) =
        handler.authorize(Action::ApprovalApprove, tenant.as_deref(), None, None, &[])
    {
        return response;
    }
    let record = if action == "break-glass" {
        approval::request_break_glass(
            &handler.ctx.vault_dir,
            &handler.actor(),
            tenant.as_deref(),
            reason,
            handler.now_ms,
        )
    } else {
        approval::request_approval(
            &handler.ctx.vault_dir,
            &approval::RequestApproval {
                action: action.to_string(),
                resource: resource.to_string(),
                tenant: tenant.clone(),
                requested_by: handler.actor(),
                reason: reason.to_string(),
                required_approvals: body
                    .get("required_approvals")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok()),
                break_glass_ttl_ms: None,
            },
            handler.now_ms,
        )
    };
    match record {
        Ok(record) => {
            handler.audit(
                "approval.request",
                &format!("approval:{}", record.id),
                "success",
                &[
                    ("action", action),
                    ("tenant", tenant.as_deref().unwrap_or("msp")),
                ],
            );
            Response::json(201, &record)
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_approvals_decide(handler: &Handler<'_>, id: &str, approve: bool) -> Response {
    let body = parse_json_body(handler.req).unwrap_or(Value::Null);
    let comment = body.get("comment").and_then(Value::as_str);
    let existing = match approval::get_approval(&handler.ctx.vault_dir, id, handler.now_ms) {
        Ok(record) => record,
        Err(error) => return map_vault_error(error),
    };
    if let Some(own) = handler.principal().tenant.as_deref() {
        if existing.tenant.as_deref() != Some(own) {
            handler.audit(
                "authz.denied",
                &format!("approval:{id}"),
                "deny",
                &[("reason", "cross-tenant approval")],
            );
            return api_error(403, "cross_tenant", "cross-tenant access denied");
        }
    }
    let tenant = match handler.scoped_tenant(existing.tenant.as_deref()) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) =
        handler.authorize(Action::ApprovalApprove, tenant.as_deref(), None, None, &[])
    {
        return response;
    }
    let actor = handler.actor();
    let result = if approve {
        approval::approve(&handler.ctx.vault_dir, id, &actor, comment, handler.now_ms)
    } else {
        approval::deny(&handler.ctx.vault_dir, id, &actor, comment, handler.now_ms)
    };
    match result {
        Ok(record) => {
            handler.audit(
                if approve {
                    "approval.approve"
                } else {
                    "approval.deny"
                },
                &format!("approval:{}", record.id),
                "success",
                &[("status", record.status.as_str())],
            );
            Response::json(200, &record)
        }
        Err(VaultError::PolicyRefused(message)) => api_error(409, "policy_refused", message),
        Err(error) => map_vault_error(error),
    }
}

fn route_break_glass_request(handler: &Handler<'_>) -> Response {
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let reason = body.get("reason").and_then(Value::as_str).unwrap_or("");
    let body_tenant = body.get("tenant").and_then(Value::as_str);
    let tenant = match handler.scoped_tenant(body_tenant) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::BreakGlass, tenant.as_deref(), None, None, &[])
    {
        return response;
    }
    match approval::request_break_glass(
        &handler.ctx.vault_dir,
        &handler.actor(),
        tenant.as_deref(),
        reason,
        handler.now_ms,
    ) {
        Ok(record) => {
            handler.audit(
                "break_glass.request",
                &format!("approval:{}", record.id),
                "success",
                &[("tenant", tenant.as_deref().unwrap_or("msp"))],
            );
            Response::json(201, &record)
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_break_glass_list(handler: &Handler<'_>) -> Response {
    let tenant = match handler.scoped_tenant(None) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::BreakGlass, tenant.as_deref(), None, None, &[])
    {
        return response;
    }
    let grants =
        match approval::active_grants(&handler.ctx.vault_dir, &handler.actor(), handler.now_ms) {
            Ok(grants) => grants,
            Err(error) => return map_vault_error(error),
        };
    Response::json(200, &json!({"grants": grants}))
}

fn route_break_glass_redeem(handler: &Handler<'_>) -> Response {
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(approval_id) = body.get("approval_id").and_then(Value::as_str) else {
        return api_error(400, "invalid_input", "approval_id is required");
    };
    let tenant = match handler.scoped_tenant(None) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::BreakGlass, tenant.as_deref(), None, None, &[])
    {
        return response;
    }
    let grant =
        match approval::grant_for_approval(&handler.ctx.vault_dir, approval_id, handler.now_ms) {
            Ok(Some(grant)) => grant,
            Ok(None) => {
                return api_error(
                    403,
                    "not_approved",
                    "break-glass approval is not granted, revoked, or expired",
                );
            }
            Err(error) => return map_vault_error(error),
        };
    let actor = handler.actor();
    if !grant.principal.eq_ignore_ascii_case(&actor) {
        return api_error(
            403,
            "forbidden",
            "break-glass grant belongs to a different principal",
        );
    }
    let ttl = grant.expires_ms.saturating_sub(handler.now_ms);
    if ttl == 0 {
        return api_error(403, "not_approved", "break-glass grant has expired");
    }
    let principal = handler.principal();
    match identity::create_session(
        &handler.ctx.vault_dir,
        &identity::NewSession {
            principal: if principal.id.is_empty() {
                actor.clone()
            } else {
                principal.id.clone()
            },
            email: actor.clone(),
            name: principal.name.clone(),
            tenant: grant.tenant.clone(),
            roles: vec!["admin".to_string()],
            groups: principal.groups.clone(),
            idp: None,
            mfa_verified: true,
            ttl_ms: Some(ttl),
            break_glass_expires_ms: Some(grant.expires_ms),
            break_glass_approval: Some(approval_id.to_string()),
        },
        handler.now_ms,
    ) {
        Ok(session) => {
            handler.audit(
                "break_glass.redeem",
                &format!("grant:{}", grant.id),
                "success",
                &[("tenant", grant.tenant.as_deref().unwrap_or("msp"))],
            );
            Response::json(
                201,
                &json!({
                    "session_token": session.session_token,
                    "session_id": session.session_id,
                    "expires_ms": session.expires_ms,
                    "tenant": grant.tenant,
                    "break_glass": true,
                }),
            )
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_break_glass_revoke(handler: &Handler<'_>, grant_id: &str) -> Response {
    if let Err(response) = handler.authorize(Action::BreakGlass, None, None, None, &[]) {
        return response;
    }
    match approval::revoke_grant(&handler.ctx.vault_dir, grant_id, handler.now_ms) {
        Ok(grant) => {
            handler.audit(
                "break_glass.revoke",
                &format!("grant:{}", grant.id),
                "success",
                &[],
            );
            Response::json(200, &grant)
        }
        Err(error) => map_vault_error(error),
    }
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

fn route_audit_list(handler: &Handler<'_>) -> Response {
    let tenant = match handler.scoped_tenant(None) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::AuditRead, tenant.as_deref(), None, None, &[])
    {
        return response;
    }
    let query = &handler.req.query;
    let query_tenant = if tenant.is_some() {
        tenant.clone()
    } else {
        query_get(query, "tenant").map(str::to_string)
    };
    let filter = audit::AuditQuery {
        limit: query_get(query, "limit").and_then(|value| value.parse::<usize>().ok()),
        action: query_get(query, "action").map(str::to_string),
        tenant: query_tenant,
        actor: query_get(query, "actor").map(str::to_string),
        outcome: query_get(query, "outcome").map(str::to_string),
        since_ms: query_get(query, "since_ms").and_then(|value| value.parse::<u64>().ok()),
    };
    match audit::query(&handler.ctx.vault_dir, &filter) {
        Ok(records) => Response::json(200, &json!({"records": records})),
        Err(error) => map_vault_error(error),
    }
}

fn route_audit_verify(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::AuditRead, None, None, None, &[]) {
        return response;
    }
    match audit::verify_lenient(&handler.ctx.vault_dir) {
        Ok(verification) => Response::json(200, &verification),
        Err(error) => map_vault_error(error),
    }
}

// ---------------------------------------------------------------------------
// SIEM
// ---------------------------------------------------------------------------

fn route_siem_list(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::SiemManage, None, None, None, &[]) {
        return response;
    }
    match siem::SiemConfig::load(&handler.ctx.vault_dir) {
        Ok(config) => Response::json(200, &json!({"targets": config.targets})),
        Err(error) => map_vault_error(error),
    }
}

fn route_siem_upsert(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::SiemManage, None, None, None, &[]) {
        return response;
    }
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let target: siem::SiemTarget = match serde_json::from_value(body) {
        Ok(target) => target,
        Err(error) => {
            return api_error(
                400,
                "invalid_input",
                format!("invalid SIEM target: {error}"),
            );
        }
    };
    let mut config = match siem::SiemConfig::load(&handler.ctx.vault_dir) {
        Ok(config) => config,
        Err(error) => return map_vault_error(error),
    };
    let name = target.name.clone();
    if let Err(error) = config.upsert(target) {
        return map_vault_error(error);
    }
    if let Err(error) = config.save(&handler.ctx.vault_dir) {
        return map_vault_error(error);
    }
    handler.audit(
        "siem.target.upsert",
        &format!("siem:{name}"),
        "success",
        &[],
    );
    Response::json(201, &json!({"targets": config.targets}))
}

fn route_siem_remove(handler: &Handler<'_>, name: &str) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::SiemManage, None, None, None, &[]) {
        return response;
    }
    let mut config = match siem::SiemConfig::load(&handler.ctx.vault_dir) {
        Ok(config) => config,
        Err(error) => return map_vault_error(error),
    };
    if !config.remove(name) {
        return api_error(404, "not_found", format!("SIEM target `{name}` not found"));
    }
    if let Err(error) = config.save(&handler.ctx.vault_dir) {
        return map_vault_error(error);
    }
    handler.audit(
        "siem.target.remove",
        &format!("siem:{name}"),
        "success",
        &[],
    );
    Response::json(200, &json!({"removed": name}))
}

fn route_siem_test(handler: &Handler<'_>, name: &str) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::SiemManage, None, None, None, &[]) {
        return response;
    }
    match siem::test_target(&handler.ctx.vault_dir, name, handler.now_ms) {
        Ok(outcome) => {
            handler.audit("siem.target.test", &format!("siem:{name}"), "success", &[]);
            Response::json(200, &outcome)
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_delivery_flush(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::SiemManage, None, None, None, &[]) {
        return response;
    }
    match delivery::flush(&handler.ctx.vault_dir, handler.now_ms) {
        Ok(report) => {
            handler.audit(
                "delivery.flush",
                "queue",
                "success",
                &[
                    ("delivered", &report.delivered.to_string()),
                    ("requeued", &report.requeued.to_string()),
                ],
            );
            Response::json(200, &report)
        }
        Err(error) => map_vault_error(error),
    }
}

// ---------------------------------------------------------------------------
// ITSM / chat
// ---------------------------------------------------------------------------

fn route_integrations_list(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::ItsmManage, None, None, None, &[]) {
        return response;
    }
    match itsm::IntegrationConfig::load(&handler.ctx.vault_dir) {
        Ok(config) => Response::json(200, &json!({"targets": itsm::summarize_targets(&config)})),
        Err(error) => map_vault_error(error),
    }
}

fn route_integrations_upsert(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::ItsmManage, None, None, None, &[]) {
        return response;
    }
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let target: itsm::IntegrationTarget = match serde_json::from_value(body) {
        Ok(target) => target,
        Err(error) => {
            return api_error(
                400,
                "invalid_input",
                format!("invalid integration target: {error}"),
            );
        }
    };
    let name = target.name.clone();
    let mut config = match itsm::IntegrationConfig::load(&handler.ctx.vault_dir) {
        Ok(config) => config,
        Err(error) => return map_vault_error(error),
    };
    if let Err(error) = config.upsert(target) {
        return map_vault_error(error);
    }
    if let Err(error) = config.save(&handler.ctx.vault_dir) {
        return map_vault_error(error);
    }
    handler.audit(
        "integration.upsert",
        &format!("integration:{name}"),
        "success",
        &[],
    );
    Response::json(201, &json!({"targets": itsm::summarize_targets(&config)}))
}

fn route_integrations_remove(handler: &Handler<'_>, name: &str) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::ItsmManage, None, None, None, &[]) {
        return response;
    }
    let mut config = match itsm::IntegrationConfig::load(&handler.ctx.vault_dir) {
        Ok(config) => config,
        Err(error) => return map_vault_error(error),
    };
    if !config.remove(name) {
        return api_error(404, "not_found", format!("integration `{name}` not found"));
    }
    if let Err(error) = config.save(&handler.ctx.vault_dir) {
        return map_vault_error(error);
    }
    handler.audit(
        "integration.remove",
        &format!("integration:{name}"),
        "success",
        &[],
    );
    Response::json(200, &json!({"removed": name}))
}

fn route_integrations_test(handler: &Handler<'_>, name: &str) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::ItsmManage, None, None, None, &[]) {
        return response;
    }
    match itsm::test_target(&handler.ctx.vault_dir, name, handler.now_ms) {
        Ok(result) => {
            handler.audit(
                "integration.test",
                &format!("integration:{name}"),
                "success",
                &[],
            );
            Response::json(200, &result)
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_tickets_create(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::ItsmManage, None, None, None, &[]) {
        return response;
    }
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let request: itsm::TicketRequest = match serde_json::from_value(body) {
        Ok(request) => request,
        Err(error) => {
            return api_error(400, "invalid_input", format!("invalid ticket: {error}"));
        }
    };
    let selector = query_get(&handler.req.query, "integration");
    match itsm::create_ticket(&handler.ctx.vault_dir, selector, &request, handler.now_ms) {
        Ok(results) => {
            handler.audit(
                "ticket.create",
                selector.unwrap_or("integrations"),
                "success",
                &[("ticket_kind", &request.ticket_kind)],
            );
            Response::json(201, &json!({"tickets": results}))
        }
        Err(error) => map_vault_error(error),
    }
}

// ---------------------------------------------------------------------------
// Tenants
// ---------------------------------------------------------------------------

fn route_tenants_list(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::TenantManage, None, None, None, &[]) {
        return response;
    }
    match tenant::list_tenants(&handler.ctx.vault_dir) {
        Ok(tenants) => Response::json(200, &json!({"tenants": tenants})),
        Err(error) => map_vault_error(error),
    }
}

fn route_tenants_create(handler: &Handler<'_>) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::TenantManage, None, None, None, &[]) {
        return response;
    }
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let parsed: CreateTenantBody = match serde_json::from_value(body) {
        Ok(parsed) => parsed,
        Err(error) => {
            return api_error(400, "invalid_input", format!("invalid tenant: {error}"));
        }
    };
    let new_tenant = tenant::NewTenant {
        id: parsed.id.clone(),
        name: parsed.name,
        slug: parsed.slug,
        quotas: parsed.quotas,
        billing: parsed.billing,
        branding: parsed.branding,
        metadata: parsed.metadata,
    };
    match tenant::add_tenant(&handler.ctx.vault_dir, new_tenant, handler.now_ms) {
        Ok(tenant) => {
            handler.audit_in_tenant(
                Some(&tenant.id),
                "tenant.create",
                &format!("tenant:{}", tenant.id),
                "success",
                &[("name", &tenant.name)],
            );
            Response::json(201, &json!({"tenant": tenant}))
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_tenant_show(handler: &Handler<'_>, tenant_id: &str) -> Response {
    let tenant = match handler.require_tenant(Some(tenant_id)) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::UsageRead, Some(&tenant.id), None, None, &[]) {
        return response;
    }
    let quota = match tenant::quota_status(&handler.ctx.vault_dir, &tenant.id, handler.now_ms) {
        Ok(quota) => quota,
        Err(error) => return map_vault_error(error),
    };
    Response::json(200, &json!({"tenant": tenant, "quota": quota}))
}

fn route_tenant_update(handler: &Handler<'_>, tenant_id: &str) -> Response {
    let tenant = match handler.require_tenant(Some(tenant_id)) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) =
        handler.authorize(Action::TenantManage, Some(&tenant.id), None, None, &[])
    {
        return response;
    }
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let mut store = match tenant::TenantStore::load(&handler.ctx.vault_dir) {
        Ok(store) => store,
        Err(error) => return map_vault_error(error),
    };
    let Some(record) = store.tenants.get_mut(&tenant.id) else {
        return api_error(
            404,
            "not_found",
            format!("tenant `{}` not found", tenant.id),
        );
    };
    if let Some(name) = body.get("name").and_then(Value::as_str) {
        if name.trim().is_empty() {
            return api_error(400, "invalid_input", "tenant name must not be empty");
        }
        record.name = name.to_string();
    }
    if let Some(quotas) = body.get("quotas") {
        match serde_json::from_value::<tenant::TenantQuota>(quotas.clone()) {
            Ok(updated) => record.quotas = updated,
            Err(error) => {
                return api_error(400, "invalid_input", format!("invalid quotas: {error}"));
            }
        }
    }
    if let Some(billing) = body.get("billing") {
        match serde_json::from_value::<tenant::BillingConfig>(billing.clone()) {
            Ok(updated) => record.billing = updated,
            Err(error) => {
                return api_error(400, "invalid_input", format!("invalid billing: {error}"));
            }
        }
    }
    if let Some(branding) = body.get("branding") {
        match serde_json::from_value::<tenant::Branding>(branding.clone()) {
            Ok(updated) => {
                if !updated.accent_color.starts_with('#') || updated.accent_color.len() != 7 {
                    return api_error(400, "invalid_input", "accent_color must be #RRGGBB");
                }
                record.branding = updated;
            }
            Err(error) => {
                return api_error(400, "invalid_input", format!("invalid branding: {error}"));
            }
        }
    }
    record.updated_ms = handler.now_ms;
    let updated = record.clone();
    if let Err(error) = store.save(&handler.ctx.vault_dir) {
        return map_vault_error(error);
    }
    handler.audit(
        "tenant.update",
        &format!("tenant:{}", updated.id),
        "success",
        &[],
    );
    Response::json(200, &json!({"tenant": updated}))
}

fn route_tenant_lifecycle(handler: &Handler<'_>, tenant_id: &str, action: &str) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::TenantManage, Some(tenant_id), None, None, &[])
    {
        return response;
    }
    let result = match action {
        "suspend" => tenant::suspend_tenant(&handler.ctx.vault_dir, tenant_id, handler.now_ms),
        "resume" => tenant::resume_tenant(&handler.ctx.vault_dir, tenant_id, handler.now_ms),
        "offboard" => {
            let result = tenant::offboard_tenant(&handler.ctx.vault_dir, tenant_id, handler.now_ms);
            if result.is_ok() {
                if let Ok(sessions) =
                    identity::list_sessions(&handler.ctx.vault_dir, handler.now_ms)
                {
                    for session in sessions.into_iter().filter(|session| {
                        session.tenant.as_deref() == Some(tenant_id) && !session.revoked
                    }) {
                        let _ = identity::revoke_session(
                            &handler.ctx.vault_dir,
                            &session.id,
                            handler.now_ms,
                        );
                    }
                }
            }
            result
        }
        _ => Err(VaultError::InvalidInput(
            "unknown lifecycle action".to_string(),
        )),
    };
    match result {
        Ok(tenant) => {
            handler.audit(
                &format!("tenant.{action}"),
                &format!("tenant:{}", tenant.id),
                "success",
                &[("status", tenant.status.as_str())],
            );
            Response::json(200, &json!({"tenant": tenant}))
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_tenant_hold(handler: &Handler<'_>, tenant_id: &str) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::TenantManage, Some(tenant_id), None, None, &[])
    {
        return response;
    }
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let hold = body.get("hold").and_then(Value::as_bool).unwrap_or(false);
    let reason = body.get("reason").and_then(Value::as_str);
    match tenant::set_legal_hold(
        &handler.ctx.vault_dir,
        tenant_id,
        hold,
        reason,
        handler.now_ms,
    ) {
        Ok(tenant) => {
            handler.audit(
                if hold {
                    "tenant.hold"
                } else {
                    "tenant.release"
                },
                &format!("tenant:{}", tenant.id),
                "success",
                &[("hold", &hold.to_string())],
            );
            Response::json(200, &json!({"tenant": tenant}))
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_tenant_delete(handler: &Handler<'_>, tenant_id: &str) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::TenantManage, Some(tenant_id), None, None, &[])
    {
        return response;
    }
    match approval::require_dual_control(
        &handler.ctx.vault_dir,
        "tenant.delete",
        tenant_id,
        Some(tenant_id),
        handler.now_ms,
    ) {
        Ok(_) => {}
        Err(VaultError::PolicyRefused(message)) => {
            handler.audit(
                "tenant.delete",
                &format!("tenant:{tenant_id}"),
                "deny",
                &[("reason", &message)],
            );
            return api_error(403, "dual_control_required", message);
        }
        Err(error) => return map_vault_error(error),
    }
    let confirm = query_get(&handler.req.query, "confirm").unwrap_or("");
    match tenant::delete_tenant(&handler.ctx.vault_dir, tenant_id, confirm, handler.now_ms) {
        Ok(removed) => {
            handler.audit(
                "tenant.delete",
                &format!("tenant:{}", removed.id),
                "success",
                &[],
            );
            Response::json(200, &json!({"deleted": removed}))
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_tenant_export(handler: &Handler<'_>, tenant_id: &str) -> Response {
    if let Err(response) = handler.require_root() {
        return response;
    }
    if let Err(response) = handler.authorize(Action::TenantManage, Some(tenant_id), None, None, &[])
    {
        return response;
    }
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(out) = body.get("out").and_then(Value::as_str) else {
        return api_error(400, "invalid_input", "out path is required");
    };
    match tenant::export_tenant(
        &handler.ctx.vault_dir,
        tenant_id,
        Path::new(out),
        handler.now_ms,
    ) {
        Ok(report) => {
            handler.audit(
                "tenant.export",
                &format!("tenant:{tenant_id}"),
                "success",
                &[("sha256", &report.sha256)],
            );
            Response::json(200, &report)
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_tenant_usage(handler: &Handler<'_>, tenant_id: &str) -> Response {
    let tenant = match handler.require_tenant(Some(tenant_id)) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::UsageRead, Some(&tenant.id), None, None, &[]) {
        return response;
    }
    let period = query_get(&handler.req.query, "period");
    let report =
        match tenant::usage_report(&handler.ctx.vault_dir, &tenant.id, period, handler.now_ms) {
            Ok(report) => report,
            Err(error) => return map_vault_error(error),
        };
    if query_get(&handler.req.query, "format") == Some("csv") {
        Response::new(
            200,
            "text/csv; charset=utf-8",
            tenant::usage_csv(&report).into_bytes(),
        )
    } else {
        Response::json(200, &report)
    }
}

fn route_tenant_usage_refresh(handler: &Handler<'_>, tenant_id: &str) -> Response {
    let tenant = match handler.require_tenant(Some(tenant_id)) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::Write, Some(&tenant.id), None, None, &[]) {
        return response;
    }
    match tenant::refresh_storage_gauge(&handler.ctx.vault_dir, &tenant.id, handler.now_ms) {
        Ok(storage_bytes) => {
            handler.audit(
                "tenant.usage.refresh",
                &format!("tenant:{}", tenant.id),
                "success",
                &[("storage_bytes", &storage_bytes.to_string())],
            );
            Response::json(
                200,
                &json!({"tenant": tenant.id, "storage_bytes": storage_bytes}),
            )
        }
        Err(error) => map_vault_error(error),
    }
}

fn route_tenant_billing(handler: &Handler<'_>, tenant_id: &str) -> Response {
    let tenant = match handler.require_tenant(Some(tenant_id)) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::BillingRead, Some(&tenant.id), None, None, &[])
    {
        return response;
    }
    let period = query_get(&handler.req.query, "period");
    let report =
        match tenant::billing_report(&handler.ctx.vault_dir, &tenant.id, period, handler.now_ms) {
            Ok(report) => report,
            Err(error) => return map_vault_error(error),
        };
    if query_get(&handler.req.query, "format") == Some("csv") {
        Response::new(
            200,
            "text/csv; charset=utf-8",
            tenant::billing_csv(&report).into_bytes(),
        )
    } else {
        Response::json(200, &report)
    }
}

fn route_tenant_quota(handler: &Handler<'_>, tenant_id: &str) -> Response {
    let tenant = match handler.require_tenant(Some(tenant_id)) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::UsageRead, Some(&tenant.id), None, None, &[]) {
        return response;
    }
    match tenant::quota_status(&handler.ctx.vault_dir, &tenant.id, handler.now_ms) {
        Ok(status) => Response::json(200, &status),
        Err(error) => map_vault_error(error),
    }
}

fn route_tenant_meter(handler: &Handler<'_>, tenant_id: &str) -> Response {
    let tenant = match handler.require_tenant(Some(tenant_id)) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::MeterWrite, Some(&tenant.id), None, None, &[])
    {
        return response;
    }
    let body = match parse_json_body(handler.req) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let metric = body
        .get("metric")
        .and_then(Value::as_str)
        .and_then(MeterMetric::parse);
    let Some(metric) = metric else {
        return api_error(
            400,
            "invalid_input",
            "metric must be storage_bytes, egress_bytes, or requests",
        );
    };
    let Some(amount) = body.get("amount").and_then(Value::as_u64) else {
        return api_error(400, "invalid_input", "amount is required");
    };
    let resource = body.get("resource").and_then(Value::as_str);
    match tenant::record_meter(
        &handler.ctx.vault_dir,
        &tenant.id,
        metric,
        amount,
        resource,
        handler.now_ms,
    ) {
        Ok(record) => Response::json(201, &record),
        Err(error) => map_vault_error(error),
    }
}

fn route_tenant_branding(handler: &Handler<'_>, tenant_id: &str) -> Response {
    let tenant = match handler.require_tenant(Some(tenant_id)) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::PortalRead, Some(&tenant.id), None, None, &[])
    {
        return response;
    }
    Response::json(
        200,
        &json!({"tenant": tenant.id, "slug": tenant.slug, "branding": tenant.branding}),
    )
}

fn tenant_vault_path(vault_dir: &Path, tenant: &Tenant) -> Result<PathBuf> {
    let path = vault_dir.join(&tenant.vault_path);
    let base = vault_dir.join("tenants").join(&tenant.id);
    if !path.starts_with(&base) {
        return Err(VaultError::Corrupt(format!(
            "tenant `{}` vault path escapes its directory",
            tenant.id
        )));
    }
    Ok(path)
}

fn route_tenant_vault_snapshots(handler: &Handler<'_>, tenant_id: &str) -> Response {
    let tenant = match handler.require_tenant(Some(tenant_id)) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    if let Err(response) = handler.authorize(Action::Read, Some(&tenant.id), None, None, &[]) {
        return response;
    }
    let vault_dir = match tenant_vault_path(&handler.ctx.vault_dir, &tenant) {
        Ok(path) => path,
        Err(error) => return map_vault_error(error),
    };
    let vault = match Vault::open_shared(&vault_dir) {
        Ok(vault) => vault,
        Err(error) => return map_vault_error(error),
    };
    let snapshots: Vec<Value> = vault
        .snapshots()
        .iter()
        .map(|entry| {
            json!({
                "seq": entry.seq,
                "root": entry.root,
                "created_ms": entry.created_ms,
                "tag": entry.tag,
                "source": entry.source,
                "logical_bytes": entry.logical_bytes,
                "regular_files": entry.regular_files,
            })
        })
        .collect();
    Response::json(200, &json!({"tenant": tenant.id, "snapshots": snapshots}))
}

fn route_tenant_vault_file(handler: &Handler<'_>, tenant_id: &str) -> Response {
    let tenant = match handler.require_tenant(Some(tenant_id)) {
        Ok(tenant) => tenant,
        Err(response) => return response,
    };
    let Some(seq) =
        query_get(&handler.req.query, "seq").and_then(|value| value.parse::<u64>().ok())
    else {
        return api_error(400, "invalid_input", "seq query parameter is required");
    };
    let Some(path) = query_get(&handler.req.query, "path") else {
        return api_error(400, "invalid_input", "path query parameter is required");
    };
    let normalized = path.replace('\\', "/").trim_matches('/').to_string();
    if normalized.is_empty() || normalized.split('/').any(|part| part == "..") {
        return api_error(400, "invalid_input", "invalid snapshot path");
    }
    if let Err(response) = handler.authorize(
        Action::Read,
        Some(&tenant.id),
        Some(&normalized),
        Some(seq),
        &[],
    ) {
        return response;
    }
    let vault_dir = match tenant_vault_path(&handler.ctx.vault_dir, &tenant) {
        Ok(path) => path,
        Err(error) => return map_vault_error(error),
    };
    let mut vault = match Vault::open_shared(&vault_dir) {
        Ok(vault) => vault,
        Err(error) => return map_vault_error(error),
    };
    let mut bytes = Vec::new();
    if let Err(error) = vault.cat(seq, &normalized, &mut bytes) {
        return map_vault_error(error);
    }
    let check = match tenant::check_egress_quota(
        &handler.ctx.vault_dir,
        &tenant.id,
        bytes.len() as u64,
        handler.now_ms,
    ) {
        Ok(check) => check,
        Err(error) => return map_vault_error(error),
    };
    if !check.allowed {
        handler.audit(
            "tenant.quota_exceeded",
            &format!("tenant:{}", tenant.id),
            "deny",
            &[("metric", check.metric.as_deref().unwrap_or("egress_bytes"))],
        );
        return Response::json(
            429,
            &json!({
                "ok": false,
                "error": "quota_exceeded",
                "message": check.reason,
                "metric": check.metric,
                "used": check.used,
                "limit": check.limit,
            }),
        );
    }
    if let Err(error) = tenant::record_meter(
        &handler.ctx.vault_dir,
        &tenant.id,
        MeterMetric::EgressBytes,
        bytes.len() as u64,
        Some(&normalized),
        handler.now_ms,
    ) {
        return map_vault_error(error);
    }
    let filename = normalized.rsplit('/').next().unwrap_or("download");
    let safe_name: String = filename
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        .collect();
    Response::new(200, "application/octet-stream", bytes).header(
        "Content-Disposition",
        format!("attachment; filename=\"limnium-{seq}-{safe_name}\""),
    )
}

/// Resolve the bound socket address for a bind string (test helper).
///
/// # Errors
///
/// Propagates resolution errors.
pub fn resolve_bind(bind: &str) -> Result<SocketAddr> {
    bind.to_socket_addrs()?
        .next()
        .ok_or_else(|| VaultError::InvalidInput(format!("cannot resolve `{bind}`")))
}
