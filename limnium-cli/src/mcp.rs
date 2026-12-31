//! Governed Model Context Protocol server over daemon IPC (#203, #296).
//!
//! `limnium mcp` speaks newline-delimited JSON-RPC 2.0 (the MCP stdio
//! transport) on stdin/stdout, or JSON-RPC over HTTP (`--http
//! 127.0.0.1:PORT`, bearer-auth) and exposes vault tools backed by the
//! daemon's local IPC socket and the vault's governance state:
//!
//! * Read-only tools: `search`, `versions`, `list`, `read_text`,
//!   `restore_plan`, `snapshots`, `verify_status`, `anchor_status`,
//!   `health`, `verify`, `audit_log`, `agent_inventory`,
//!   `checkpoint_list`, `checkpoint_show`, `policy_status`.
//! * Write tool: `checkpoint` (non-destructive pre-action checkpoint).
//! * Destructive tools: `restore` and `rollback`. Both refuse to act
//!   without an explicit `confirm` bound to the exact tool, canonical
//!   argument digest, principal, and (for rollback) the exact rewind
//!   plan id; the first call is a dry run that returns the plan and an
//!   approval id.
//!
//! Scoped tokens (`limnium mcp token add`) restrict read/write/
//! destructive capability, tool allowlist, snapshot set, path prefix,
//! and workspace roots. Every call is appended to the hash-chained
//! governance audit trail (`limnium mcp audit --verify`); argument
//! values and file contents are never recorded. Classification policy
//! (`classification.mcp`) redacts or blocks sensitive content in
//! `read_text` and `search`. The server never exposes raw secrets.
//!
//! Every tool returns one JSON text content block carrying the result
//! (`structuredContent` mirrors it for protocol revisions that support
//! it). Tool failures are reported as MCP tool errors (`isError: true`);
//! protocol failures use JSON-RPC error codes.

use std::io::{BufRead, Read as _, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use limnium_core::agentgov::{
    args_digest, ApprovalStore, CheckpointKind, McpPrincipal, McpTokenScope, McpTokenStore,
    RewindOutcome, DEFAULT_APPROVAL_TTL_MS,
};
use limnium_core::classify;
use limnium_core::exclusions::ExclusionRules;
use limnium_core::policy::{DlpAction, Policy};
use limnium_core::search::{SearchKind, SearchQuery};
use limnium_core::VaultError;

use crate::ipc::{self, Request};

/// Server name reported in `initialize`.
pub const SERVER_NAME: &str = "limnium";

/// Protocol revisions this server speaks, newest last.
pub const SUPPORTED_PROTOCOLS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];

/// Protocol revision answered when the client asks for an unknown one.
pub const DEFAULT_PROTOCOL: &str = "2025-03-26";

/// Default `read_text` byte cap.
pub const READ_TEXT_DEFAULT_MAX_BYTES: usize = 64 * 1024;

/// Hard `read_text` byte cap; larger `max_bytes` arguments are clamped.
pub const READ_TEXT_MAX_BYTES: usize = 1024 * 1024;

/// Environment variable carrying the MCP bearer token.
pub const TOKEN_ENV: &str = "LIMNIUM_MCP_TOKEN";

/// Maximum number of governance audit entries returned by `audit_log`.
pub const AUDIT_LOG_MAX_ENTRIES: usize = 500;

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const UNAUTHORIZED: i64 = -32001;

/// Daemon access used by the tools; abstracted so tests can drive the
/// protocol in-process.
pub trait DaemonAccess {
    /// Send one daemon IPC request.
    fn call(&self, request: &Request) -> Result<Value, String>;

    /// Vault directory for governance state (tokens, approvals, audit,
    /// checkpoints). `None` in protocol-only tests: the server then runs
    /// with the local read-only principal and no audit/checkpoint
    /// persistence.
    fn vault_dir(&self) -> Option<&Path> {
        None
    }
}

/// Daemon IPC over the local socket (Unix socket / Windows named pipe).
pub struct SocketAccess<'a> {
    pub vault_dir: &'a Path,
}

impl DaemonAccess for SocketAccess<'_> {
    fn call(&self, request: &Request) -> Result<Value, String> {
        let reply = ipc::call(self.vault_dir, request)
            .map_err(|error| format!("cannot reach the limniumd daemon: {error}"))?;
        if reply.ok {
            Ok(reply.result.unwrap_or(Value::Null))
        } else {
            Err(reply
                .error
                .unwrap_or_else(|| "daemon request failed".to_string()))
        }
    }

    fn vault_dir(&self) -> Option<&Path> {
        Some(self.vault_dir)
    }
}

/// Server options: bearer token, approval lifetime, and an optional
/// injected clock.
#[derive(Clone, Debug)]
pub struct McpOptions {
    /// Scoped MCP bearer token (overrides `$LIMNIUM_MCP_TOKEN`).
    pub token: Option<String>,
    /// Approval lifetime in milliseconds (0 = default 15 minutes).
    pub approval_ttl_ms: u64,
    /// Fixed clock in unix ms (tests/scripts); `None` = wall clock.
    pub now_ms: Option<u64>,
}

impl Default for McpOptions {
    fn default() -> Self {
        Self {
            token: std::env::var(TOKEN_ENV)
                .ok()
                .filter(|value| !value.is_empty()),
            approval_ttl_ms: DEFAULT_APPROVAL_TTL_MS,
            now_ms: None,
        }
    }
}

impl McpOptions {
    fn now(&self) -> u64 {
        self.now_ms.unwrap_or_else(limnium_core::now_ms)
    }

    fn ttl(&self) -> u64 {
        if self.approval_ttl_ms == 0 {
            DEFAULT_APPROVAL_TTL_MS
        } else {
            self.approval_ttl_ms
        }
    }
}

/// Run the stdio MCP server until stdin reaches EOF.
///
/// # Errors
///
/// Returns an I/O error when reading stdin or writing stdout fails.
pub fn serve_stdio(vault_dir: &Path) -> std::io::Result<()> {
    serve_stdio_with(vault_dir, &McpOptions::default())
}

/// Run the stdio MCP server with explicit options.
///
/// # Errors
///
/// Returns an I/O error when reading stdin or writing stdout fails.
pub fn serve_stdio_with(vault_dir: &Path, options: &McpOptions) -> std::io::Result<()> {
    let access = SocketAccess { vault_dir };
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    serve_with(&access, stdin.lock(), &mut out, options)
}

/// Drive the server from `reader` to `writer`, one JSON-RPC message per
/// line, until `reader` reaches EOF.
///
/// # Errors
///
/// Returns an I/O error when reading or writing fails.
pub fn serve<R: BufRead, W: Write>(
    daemon: &dyn DaemonAccess,
    mut reader: R,
    writer: &mut W,
) -> std::io::Result<()> {
    serve_with(daemon, &mut reader, writer, &McpOptions::default())
}

/// [`serve`] with explicit options (token/clock/approval TTL).
///
/// # Errors
///
/// Returns an I/O error when reading or writing fails.
pub fn serve_with<R: BufRead, W: Write>(
    daemon: &dyn DaemonAccess,
    mut reader: R,
    writer: &mut W,
    options: &McpOptions,
) -> std::io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let Some(response) = handle_line_with(daemon, &line, options) else {
            continue;
        };
        let text = serde_json::to_string(&response)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        writer.write_all(text.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    Ok(())
}

/// Serve MCP over HTTP on `addr` (`POST /mcp`, bearer auth; `GET /health`).
/// Prints `listening on <addr>` to stdout once bound. Non-loopback
/// addresses are refused unless `allow_remote` is set (plain HTTP has no
/// transport encryption).
///
/// # Errors
///
/// Returns an I/O error on bind/accept failure or an unsafe address.
pub fn serve_http(
    vault_dir: &Path,
    addr: &str,
    options: &McpOptions,
    allow_remote: bool,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    if !allow_remote && !local.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to serve MCP over plain HTTP on non-loopback address {local}; \
                 bind 127.0.0.1/::1 or pass --allow-remote"
            ),
        ));
    }
    println!("listening on {local}");
    std::io::stdout().flush()?;
    let access = SocketAccess { vault_dir };
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        let _ = handle_http_connection(&access, &mut stream, options);
    }
    Ok(())
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

struct HttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> std::io::Result<Option<HttpRequest>> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed before HTTP headers",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP headers too large",
            ));
        }
    };
    let header_text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_ascii_uppercase();
    let path = parts.next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if name == "content-length" {
                content_length = value.parse().unwrap_or(0);
            }
            headers.push((name, value));
        }
    }
    if content_length > 8 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP body too large",
        ));
    }
    let mut body = buffer[header_end + 4..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn bearer_token(headers: &[(String, String)]) -> Option<String> {
    let value = header_value(headers, "authorization")?;
    let (scheme, token) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
        Some(token.trim().to_string())
    } else {
        None
    }
}

#[allow(clippy::too_many_lines)]
fn handle_http_connection(
    daemon: &dyn DaemonAccess,
    stream: &mut TcpStream,
    options: &McpOptions,
) -> std::io::Result<()> {
    let Some(request) = read_http_request(stream)? else {
        return Ok(());
    };
    let path = request.path.split('?').next().unwrap_or("/");
    if request.method == "GET" && path == "/health" {
        let body = serde_json::to_vec(&json!({
            "ok": true,
            "server": SERVER_NAME,
            "version": env!("CARGO_PKG_VERSION"),
        }))
        .unwrap_or_default();
        return write_http_response(stream, 200, "OK", "application/json", &body);
    }
    if request.method != "POST" || !(path == "/mcp" || path == "/") {
        let body = serde_json::to_vec(&json!({
            "ok": false,
            "error": "use POST /mcp for JSON-RPC or GET /health",
        }))
        .unwrap_or_default();
        return write_http_response(stream, 404, "Not Found", "application/json", &body);
    }
    let Some(token) = bearer_token(&request.headers) else {
        let body = serde_json::to_vec(&json!({
            "ok": false,
            "error": "missing Authorization: Bearer <scoped MCP token>",
        }))
        .unwrap_or_default();
        return write_http_response(stream, 401, "Unauthorized", "application/json", &body);
    };
    let now = options.now();
    let mut authenticated = false;
    if let Some(vault_dir) = daemon.vault_dir() {
        let store = McpTokenStore::load(vault_dir).unwrap_or_default();
        match store.authorize(&token, now) {
            Ok(principal) => {
                authenticated = true;
                let _ = limnium_core::agentgov::append_audit(
                    vault_dir,
                    &principal.label,
                    "http",
                    "mcp.http",
                    &args_digest(&json!({"method": request.method, "path": path})),
                    "allowed",
                    "ok",
                    Some("POST /mcp"),
                    now,
                );
            }
            Err(error) => {
                let _ = limnium_core::agentgov::append_audit(
                    vault_dir,
                    "anonymous",
                    "http",
                    "mcp.http",
                    &args_digest(&json!({"method": request.method, "path": path})),
                    "denied",
                    "unauthorized",
                    Some(&error.to_string()),
                    now,
                );
            }
        }
    }
    if !authenticated {
        let body = serde_json::to_vec(&json!({
            "ok": false,
            "error": "invalid or expired MCP token (HTTP requires a scoped token from `limnium mcp token add`)",
        }))
        .unwrap_or_default();
        return write_http_response(stream, 401, "Unauthorized", "application/json", &body);
    }
    let Ok(message) = serde_json::from_slice::<Value>(&request.body) else {
        let body = serde_json::to_vec(&json!({
            "ok": false,
            "error": "request body must be JSON-RPC 2.0",
        }))
        .unwrap_or_default();
        return write_http_response(stream, 400, "Bad Request", "application/json", &body);
    };
    let mut req_options = options.clone();
    req_options.token = Some(token);
    let response = if let Some(batch) = message.as_array() {
        let responses: Vec<Value> = batch
            .iter()
            .filter_map(|item| handle_message_with(daemon, item, &req_options))
            .collect();
        if responses.is_empty() {
            return write_http_response(stream, 202, "Accepted", "application/json", b"");
        }
        Value::Array(responses)
    } else {
        match handle_message_with(daemon, &message, &req_options) {
            Some(response) => response,
            None => return write_http_response(stream, 202, "Accepted", "application/json", b""),
        }
    };
    let body = serde_json::to_vec(&response).unwrap_or_default();
    write_http_response(stream, 200, "OK", "application/json", &body)
}

/// Parse one JSON-RPC line and answer it; `None` for notifications.
pub fn handle_line(daemon: &dyn DaemonAccess, line: &str) -> Option<Value> {
    handle_line_with(daemon, line, &McpOptions::default())
}

/// [`handle_line`] with explicit options.
pub fn handle_line_with(
    daemon: &dyn DaemonAccess,
    line: &str,
    options: &McpOptions,
) -> Option<Value> {
    let message: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(error) => {
            return Some(error_response(
                &Value::Null,
                PARSE_ERROR,
                &format!("parse error: {error}"),
            ))
        }
    };
    handle_message_with(daemon, &message, options)
}

/// Answer one decoded JSON-RPC message; `None` for notifications.
pub fn handle_message(daemon: &dyn DaemonAccess, message: &Value) -> Option<Value> {
    handle_message_with(daemon, message, &McpOptions::default())
}

/// [`handle_message`] with explicit options.
pub fn handle_message_with(
    daemon: &dyn DaemonAccess,
    message: &Value,
    options: &McpOptions,
) -> Option<Value> {
    let Some(object) = message.as_object() else {
        return Some(error_response(
            &Value::Null,
            INVALID_REQUEST,
            "a JSON-RPC message must be an object",
        ));
    };
    let id = object.get("id").cloned();
    let method = object.get("method").and_then(Value::as_str);
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    let Some(method) = method else {
        let id = id.unwrap_or(Value::Null);
        return Some(error_response(&id, INVALID_REQUEST, "missing `method`"));
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        let id = id.unwrap_or(Value::Null);
        return Some(error_response(
            &id,
            INVALID_REQUEST,
            "`jsonrpc` must be \"2.0\"",
        ));
    }
    // Notifications carry no id and never receive a reply.
    let id = id?;
    if method.starts_with("notifications/") {
        return None;
    }
    let ctx = build_context(daemon, options);
    match method {
        "initialize" => Some(ok_response(&id, &initialize_result(&params))),
        "ping" => Some(ok_response(&id, &json!({}))),
        "tools/list" => Some(ok_response(
            &id,
            &json!({ "tools": visible_tool_definitions(&ctx) }),
        )),
        "tools/call" => Some(match call_tool(&ctx, &params) {
            Ok(result) => ok_response(&id, &result),
            Err(ToolError::Protocol(message)) => error_response(&id, INVALID_PARAMS, &message),
            Err(ToolError::Denied(message, _, _) | ToolError::Tool(message)) => {
                ok_response(&id, &tool_error(&message))
            }
        }),
        "resources/list" => Some(if ctx.principal.can_read() {
            ok_response(&id, &json!({ "resources": resource_definitions() }))
        } else {
            error_response(&id, UNAUTHORIZED, &unauthorized_message(&ctx))
        }),
        "resources/read" => Some(match read_resource(&ctx, &params) {
            Ok(result) => ok_response(&id, &result),
            Err(ToolError::Protocol(message)) => error_response(&id, INVALID_PARAMS, &message),
            Err(ToolError::Denied(message, _, _) | ToolError::Tool(message)) => {
                ok_response(&id, &tool_error(&message))
            }
        }),
        "prompts/list" => Some(if ctx.principal.can_read() {
            ok_response(&id, &json!({ "prompts": prompt_definitions() }))
        } else {
            error_response(&id, UNAUTHORIZED, &unauthorized_message(&ctx))
        }),
        "prompts/get" => Some(match get_prompt(&ctx, &params) {
            Ok(result) => ok_response(&id, &result),
            Err(ToolError::Protocol(message)) => error_response(&id, INVALID_PARAMS, &message),
            Err(ToolError::Denied(message, _, _) | ToolError::Tool(message)) => {
                ok_response(&id, &tool_error(&message))
            }
        }),
        other => Some(error_response(
            &id,
            METHOD_NOT_FOUND,
            &format!("method not found: {other}"),
        )),
    }
}

fn initialize_result(params: &Value) -> Value {
    let requested = params.get("protocolVersion").and_then(Value::as_str);
    let protocol = requested
        .filter(|version| SUPPORTED_PROTOCOLS.contains(version))
        .unwrap_or(DEFAULT_PROTOCOL);
    json!({
        "protocolVersion": protocol,
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false },
            "prompts": { "listChanged": false }
        },
        "serverInfo": { "name": SERVER_NAME, "version": env!("CARGO_PKG_VERSION") },
        "instructions": "Governed access to a Limnium vault through the limniumd daemon IPC: read-only search, versions, listings, text reads, restore planning, verification, audit, agent inventory, checkpoints, and policy status; non-destructive checkpoints; and destructive restore/rollback tools that require an approval confirmation bound to the exact arguments and plan. Scoped tokens restrict snapshots, paths, workspaces, and tool capabilities. The server never exposes raw secrets and enforces classification redaction/block policy."
    })
}

fn ok_response(id: &Value, result: &Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_response(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

pub(crate) enum ToolError {
    /// Protocol-level failure (unknown tool, malformed arguments).
    Protocol(String),
    /// Policy/scope/permission refusal (reported as an MCP tool error).
    Denied(String, &'static str, &'static str),
    /// Tool-level failure reported inside the MCP result (`isError`).
    Tool(String),
}

fn protocol(message: impl Into<String>) -> ToolError {
    ToolError::Protocol(message.into())
}

fn denied(message: impl Into<String>) -> ToolError {
    ToolError::Denied(message.into(), "denied", "denied")
}

fn blocked(message: impl Into<String>) -> ToolError {
    ToolError::Denied(message.into(), "blocked", "blocked")
}

fn tool_error(message: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true
    })
}

fn tool_result(value: &Value) -> Value {
    let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": value,
        "isError": false
    })
}

// ---------------------------------------------------------------------------
// Server context and principals
// ---------------------------------------------------------------------------

struct Ctx<'a> {
    daemon: &'a dyn DaemonAccess,
    options: &'a McpOptions,
    vault_dir: Option<PathBuf>,
    now_ms: u64,
    principal: McpPrincipal,
    auth_error: Option<String>,
}

impl Ctx<'_> {
    fn vault(&self) -> Result<&Path, ToolError> {
        self.vault_dir
            .as_deref()
            .ok_or_else(|| ToolError::Tool("this operation needs a vault directory".to_string()))
    }
}

fn build_context<'a>(daemon: &'a dyn DaemonAccess, options: &'a McpOptions) -> Ctx<'a> {
    let now_ms = options.now();
    let vault_dir = daemon.vault_dir().map(Path::to_path_buf);
    let mut auth_error = None;
    let principal = if let Some(dir) = &vault_dir {
        match McpTokenStore::load(dir) {
            Ok(store) => match store.resolve(options.token.as_deref(), now_ms) {
                Ok(principal) => principal,
                Err(error) => {
                    auth_error = Some(error);
                    McpPrincipal::anonymous()
                }
            },
            Err(error) => {
                auth_error = Some(error.to_string());
                McpPrincipal::anonymous()
            }
        }
    } else {
        McpPrincipal::local_read_only()
    };
    Ctx {
        daemon,
        options,
        vault_dir,
        now_ms,
        principal,
        auth_error,
    }
}

fn unauthorized_message(ctx: &Ctx) -> String {
    if let Some(error) = &ctx.auth_error {
        format!("authentication failed: {error}")
    } else {
        "authentication required: pass a scoped MCP token (--token or LIMNIUM_MCP_TOKEN)"
            .to_string()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ToolKind {
    Read,
    Write,
    Destructive,
}

fn tool_kind(name: &str) -> Option<ToolKind> {
    match name {
        "search" | "versions" | "list" | "read_text" | "restore_plan" | "snapshots"
        | "verify_status" | "anchor_status" | "health" | "verify" | "audit_log"
        | "agent_inventory" | "checkpoint_list" | "checkpoint_show" | "policy_status" => {
            Some(ToolKind::Read)
        }
        "checkpoint" => Some(ToolKind::Write),
        "restore" | "rollback" => Some(ToolKind::Destructive),
        _ => None,
    }
}

fn principal_allows(principal: &McpPrincipal, name: &str) -> bool {
    if principal.anonymous {
        return false;
    }
    let Some(kind) = tool_kind(name) else {
        return false;
    };
    if !principal.scope.allows_tool(name) {
        return false;
    }
    match kind {
        ToolKind::Read => principal.can_read(),
        ToolKind::Write => principal.can_write(),
        ToolKind::Destructive => principal.can_destroy(),
    }
}

fn visible_tool_definitions(ctx: &Ctx) -> Value {
    let all = tool_definitions();
    let Some(items) = all.as_array() else {
        return all;
    };
    Value::Array(
        items
            .iter()
            .filter(|tool| {
                tool.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| principal_allows(&ctx.principal, name))
            })
            .cloned()
            .collect(),
    )
}

struct Audited {
    value: Value,
    decision: &'static str,
    outcome: &'static str,
    detail: Option<String>,
}

impl Audited {
    fn ok(value: Value) -> Self {
        Self {
            value,
            decision: "allowed",
            outcome: "ok",
            detail: None,
        }
    }

    fn with(
        mut self,
        decision: &'static str,
        outcome: &'static str,
        detail: Option<String>,
    ) -> Self {
        self.decision = decision;
        self.outcome = outcome;
        self.detail = detail;
        self
    }
}

fn approval_args_hash(tool: &str, args: &Value) -> String {
    let mut stripped = args.clone();
    if let Some(object) = stripped.as_object_mut() {
        object.remove("confirm");
    }
    args_digest(&json!({ "tool": tool, "args": stripped }))
}

fn truncate_detail(detail: &str) -> String {
    if detail.chars().count() <= 400 {
        detail.to_string()
    } else {
        let mut out: String = detail.chars().take(400).collect();
        out.push('…');
        out
    }
}

fn audit_call(
    ctx: &Ctx,
    tool: &str,
    args_hash: &str,
    decision: &str,
    outcome: &str,
    detail: Option<&str>,
) -> Result<(), ToolError> {
    if let Some(vault_dir) = &ctx.vault_dir {
        limnium_core::agentgov::append_audit(
            vault_dir,
            &ctx.principal.label,
            tool,
            "mcp.tools/call",
            args_hash,
            decision,
            outcome,
            detail.map(truncate_detail).as_deref(),
            ctx.now_ms,
        )
        .map_err(|error| ToolError::Tool(format!("audit trail write failed: {error}")))?;
    }
    Ok(())
}

fn call_tool(ctx: &Ctx, params: &Value) -> Result<Value, ToolError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| protocol("tools/call requires a string `name`"))?;
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(value) if value.is_object() => value.clone(),
        Some(_) => return Err(protocol("`arguments` must be an object")),
    };
    let Some(_kind) = tool_kind(name) else {
        return Err(protocol(format!("unknown tool: {name}")));
    };
    let args_hash = args_digest(&arguments);
    if let Some(error) = &ctx.auth_error {
        let _ = audit_call(ctx, name, &args_hash, "denied", "unauthorized", None);
        return Err(ToolError::Tool(format!("authentication failed: {error}")));
    }
    if ctx.principal.anonymous {
        let _ = audit_call(ctx, name, &args_hash, "denied", "unauthorized", None);
        return Err(ToolError::Tool(unauthorized_message(ctx)));
    }
    if !principal_allows(&ctx.principal, name) {
        let message = format!(
            "permission denied: token `{}` is not allowed to call `{name}`",
            ctx.principal.label
        );
        let _ = audit_call(
            ctx,
            name,
            &args_hash,
            "denied",
            "unauthorized",
            Some(&message),
        );
        if let Some(vault_dir) = &ctx.vault_dir {
            let _ = limnium_core::agentgov::record_governance_alert(
                vault_dir,
                limnium_core::notify::AlertKind::AgentBlocked,
                &format!(
                    "MCP tool `{name}` denied for token `{}`",
                    ctx.principal.label
                ),
                &[
                    ("tool".to_string(), Value::from(name)),
                    (
                        "principal".to_string(),
                        Value::from(ctx.principal.label.clone()),
                    ),
                    ("reason".to_string(), Value::from("scope")),
                ],
                ctx.now_ms,
            );
        }
        return Err(ToolError::Tool(message));
    }
    let result = dispatch_tool(ctx, name, &arguments);
    match result {
        Ok(audited) => {
            audit_call(
                ctx,
                name,
                &args_hash,
                audited.decision,
                audited.outcome,
                audited.detail.as_deref(),
            )?;
            Ok(tool_result(&audited.value))
        }
        Err(ToolError::Protocol(message)) => Err(ToolError::Protocol(message)),
        Err(ToolError::Denied(message, decision, outcome)) => {
            audit_call(ctx, name, &args_hash, decision, outcome, Some(&message))?;
            Err(ToolError::Tool(message))
        }
        Err(ToolError::Tool(message)) => {
            audit_call(ctx, name, &args_hash, "error", "failed", Some(&message))?;
            Err(ToolError::Tool(message))
        }
    }
}

fn dispatch_tool(ctx: &Ctx, name: &str, arguments: &Value) -> Result<Audited, ToolError> {
    match name {
        "search" => tool_search(ctx, arguments),
        "versions" => tool_versions(ctx, arguments).map(Audited::ok),
        "list" => tool_list(ctx, arguments).map(Audited::ok),
        "read_text" => tool_read_text(ctx, arguments),
        "restore_plan" => tool_restore_plan(ctx, arguments).map(Audited::ok),
        "snapshots" => tool_snapshots(ctx, arguments).map(Audited::ok),
        "verify_status" => tool_verify_status(ctx).map(Audited::ok),
        "anchor_status" => tool_anchor_status(ctx).map(Audited::ok),
        "health" => tool_health(ctx).map(Audited::ok),
        "verify" => tool_verify(ctx, arguments).map(Audited::ok),
        "audit_log" => tool_audit_log(ctx, arguments).map(Audited::ok),
        "agent_inventory" => tool_agent_inventory(ctx, arguments),
        "checkpoint_list" => tool_checkpoint_list(ctx, arguments).map(Audited::ok),
        "checkpoint_show" => tool_checkpoint_show(ctx, arguments).map(Audited::ok),
        "policy_status" => tool_policy_status(ctx).map(Audited::ok),
        "checkpoint" => tool_checkpoint(ctx, arguments),
        "restore" => tool_restore(ctx, arguments),
        "rollback" => tool_rollback(ctx, arguments),
        other => Err(protocol(format!("unknown tool: {other}"))),
    }
}

// ---------------------------------------------------------------------------
// Tool definitions
// ---------------------------------------------------------------------------

/// Tool descriptors (`tools/list`), with one JSON schema per tool.
#[allow(clippy::too_many_lines)]
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "search",
            "description": "Search snapshot trees across the vault (the `limnium find` semantics: names, paths, metadata, and opt-in file content). Honors the daemon's exclusion rules and classification policy. Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Query text (non-empty, case-insensitive)." },
                    "source": { "type": "string", "description": "Snapshot source path prefix or glob." },
                    "tag": { "type": "string", "description": "Exact snapshot tag." },
                    "seq_from": { "type": "integer", "description": "First snapshot sequence number (inclusive)." },
                    "seq_to": { "type": "integer", "description": "Last snapshot sequence number (inclusive)." },
                    "since_ms": { "type": "integer", "description": "Earliest snapshot creation time (unix ms, inclusive)." },
                    "until_ms": { "type": "integer", "description": "Latest snapshot creation time (unix ms, inclusive)." },
                    "min_size": { "type": "integer", "description": "Minimum entry size in bytes." },
                    "max_size": { "type": "integer", "description": "Maximum entry size in bytes." },
                    "kind": { "type": "string", "enum": ["file", "dir"], "description": "Entry kind filter." },
                    "extension": { "type": "string", "description": "Final extension filter (without the dot)." },
                    "path": { "type": "string", "description": "Snapshot path prefix or glob." },
                    "metadata": { "type": "boolean", "description": "Also match metadata (tag, source, kind, extension, mode, uid/gid, mtime, size)." },
                    "content": { "type": "boolean", "description": "Also match file content prefixes (literal, case-insensitive)." },
                    "include_secrets": { "type": "boolean", "description": "Disable the default secret-path content exclusion." },
                    "classification": { "type": "array", "items": { "type": "string" }, "description": "Classification tags filter (categories/rules)." },
                    "limit": { "type": "integer", "description": "Maximum results returned." },
                    "exclude": { "type": "array", "items": { "type": "string" }, "description": "Additional path patterns to exclude." }
                },
                "required": ["query"]
            }
        },
        {
            "name": "versions",
            "description": "Content-aware version history of one path: consecutive unchanged snapshots grouped into version runs with change info and size deltas. Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path inside the snapshot." },
                    "source": { "type": "string", "description": "Restrict to this snapshot source prefix or glob." },
                    "tag": { "type": "string", "description": "Restrict to snapshots with this exact tag." }
                },
                "required": ["path"]
            }
        },
        {
            "name": "list",
            "description": "List a snapshot's tree (nested) or one level of it (`path` given) via the daemon's `tree` / `ls` views; `seq` defaults to the latest snapshot. Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "seq": { "type": "integer", "description": "Snapshot sequence number (default: latest)." },
                    "path": { "type": "string", "description": "Subdirectory or file path inside the snapshot." }
                }
            }
        },
        {
            "name": "read_text",
            "description": "Read a text file from a snapshot. Size-capped (default 64 KiB, hard cap 1 MiB; `truncated` is set when the cap was hit) and text-only: files that are not valid UTF-8 or contain NUL bytes are refused. Applies classification redaction/block policy. Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "seq": { "type": "integer", "description": "Snapshot sequence number." },
                    "path": { "type": "string", "description": "File path inside the snapshot." },
                    "max_bytes": { "type": "integer", "description": "Byte cap for the returned text (default 65536, at most 1048576)." }
                },
                "required": ["seq", "path"]
            }
        },
        {
            "name": "restore_plan",
            "description": "Project the retrieval cost of restoring a snapshot (or a `path` subtree) before any bytes are fetched: slabs, drops, and the per-tier USD estimate. Never executes a restore. Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "seq": { "type": "integer", "description": "Snapshot sequence number." },
                    "path": { "type": "string", "description": "Subtree or file path inside the snapshot (default: whole snapshot)." }
                },
                "required": ["seq"]
            }
        },
        {
            "name": "snapshots",
            "description": "List snapshots in the vault, oldest first; optional `tag` filter and `limit` on the newest entries. Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tag": { "type": "string", "description": "Only snapshots with this exact tag." },
                    "limit": { "type": "integer", "description": "Keep only the newest N snapshots." }
                }
            }
        },
        {
            "name": "verify_status",
            "description": "Verification health recorded by the daemon: last verify record, accumulated coverage, and the snapshot RPO target. Read-only (does not run a verify).",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "anchor_status",
            "description": "Catalog anchor verification status: whether an anchor exists and whether it verifies against the live catalog. Read-only (never signs or alerts).",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "health",
            "description": "Compact daemon/vault health summary: snapshot and slab counts, latest snapshot, pause and in-progress state, verify health, coverage, and RPO. Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "verify",
            "description": "Run a verification projection or check via the daemon (`dry_run` defaults to true, which reads no slabs and mutates no state). `repair` is refused on this read-only tool. Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "seq": { "type": "integer", "description": "Optional snapshot sequence to scope-check." },
                    "sample": { "type": "integer", "description": "Sampled drop count (default 8; clamped to 256)." },
                    "seed": { "type": "integer", "description": "Deterministic sample seed (default 42)." },
                    "dry_run": { "type": "boolean", "description": "Projected only (default true)." }
                }
            }
        },
        {
            "name": "audit_log",
            "description": "Read the governance audit trail (digests and outcomes, never argument values or file contents) or verify its SHA-256 hash chain. Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "description": "Newest N entries (default 50, max 500)." },
                    "verify": { "type": "boolean", "description": "Verify the hash chain instead of listing entries." }
                }
            }
        },
        {
            "name": "agent_inventory",
            "description": "Discover local AI agent configs/prompt/permission files under `roots` and classify their risk and data access (never env values), or return the registered inventory. `register` stores the redacted inventory and needs write scope. Read-only by default.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "roots": { "type": "array", "items": { "type": "string" }, "description": "Directories to discover agent configs under." },
                    "workspaces": { "type": "array", "items": { "type": "string" }, "description": "Workspace paths to classify as accessible." },
                    "register": { "type": "boolean", "description": "Persist the inventory in the vault (requires write scope)." }
                }
            }
        },
        {
            "name": "checkpoint_list",
            "description": "List Agent Guard checkpoints (id, kind, agent, workspaces, file/byte counts, digest). Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "checkpoint_show",
            "description": "Show one checkpoint manifest (paths, sizes, SHA-256, modes; never file contents). Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Checkpoint id." }
                },
                "required": ["id"]
            }
        },
        {
            "name": "policy_status",
            "description": "Redacted governance policy status: guardrails, agent policy, classification policy, and legal holds (never secrets). Read-only.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "checkpoint",
            "description": "Write tool (non-destructive): create a pre-action checkpoint of one or more workspace directories in the vault before an agent changes them. Requires write scope.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string", "description": "Workspace directory to checkpoint." },
                    "workspaces": { "type": "array", "items": { "type": "string" }, "description": "Multiple workspace directories." },
                    "agent": { "type": "string", "description": "Agent label recorded with the checkpoint." },
                    "label": { "type": "string", "description": "Optional checkpoint label." }
                }
            }
        },
        {
            "name": "restore",
            "description": "Destructive write tool: restore a snapshot (or `path` subtree) to `to`. Requires destructive scope and explicit confirmation: call without `confirm` for a dry-run plan and approval id, then repeat the same arguments with `confirm=<approval_id>`. Automatically checkpoints the destination first. Refuses paths violating policy, legal holds, or WORM protection.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "seq": { "type": "integer", "description": "Snapshot sequence number." },
                    "path": { "type": "string", "description": "Subtree or file path inside the snapshot." },
                    "to": { "type": "string", "description": "Destination directory." },
                    "overwrite": { "type": "boolean", "description": "Replace existing files." },
                    "confirm": { "type": "string", "description": "Approval id from the dry run." }
                },
                "required": ["seq", "to"]
            }
        },
        {
            "name": "rollback",
            "description": "Destructive write tool (Agent Rewind): roll workspace(s) back to a checkpoint byte-exactly. Requires destructive scope and explicit confirmation: call without `confirm` for the diff/impact plan and approval id, then repeat with `confirm=<approval_id>`. Creates a vault-backed undo checkpoint before modifying anything.",
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "checkpoint": { "type": "string", "description": "Checkpoint id to rewind to." },
                    "confirm": { "type": "string", "description": "Approval id from the dry run." }
                },
                "required": ["checkpoint"]
            }
        }
    ])
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

fn get_str(args: &Value, key: &str) -> Result<Option<String>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(protocol(format!("argument `{key}` must be a string"))),
    }
}

fn require_str(args: &Value, key: &str) -> Result<String, ToolError> {
    get_str(args, key)?.ok_or_else(|| protocol(format!("missing required argument `{key}`")))
}

fn get_u64(args: &Value, key: &str) -> Result<Option<u64>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| protocol(format!("argument `{key}` must be a non-negative integer"))),
    }
}

fn require_u64(args: &Value, key: &str) -> Result<u64, ToolError> {
    get_u64(args, key)?.ok_or_else(|| protocol(format!("missing required argument `{key}`")))
}

fn get_bool(args: &Value, key: &str) -> Result<Option<bool>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(protocol(format!("argument `{key}` must be a boolean"))),
    }
}

fn get_str_array(args: &Value, key: &str) -> Result<Vec<String>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str().map(str::to_string).ok_or_else(|| {
                    protocol(format!("argument `{key}` must be an array of strings"))
                })
            })
            .collect(),
        Some(_) => Err(protocol(format!(
            "argument `{key}` must be an array of strings"
        ))),
    }
}

fn daemon_call(daemon: &dyn DaemonAccess, request: &Request) -> Result<Value, ToolError> {
    daemon.call(request).map_err(ToolError::Tool)
}

fn check_snapshot_scope(ctx: &Ctx, seq: u64) -> Result<(), ToolError> {
    if ctx.principal.scope.allows_snapshot(seq) {
        Ok(())
    } else {
        Err(denied(format!(
            "snapshot {seq} is outside this token's scope"
        )))
    }
}

fn check_path_scope(ctx: &Ctx, path: &str) -> Result<(), ToolError> {
    if ctx.principal.scope.allows_path(path) {
        Ok(())
    } else {
        Err(denied(format!(
            "path `{path}` is outside this token's scope"
        )))
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn workspace_allowed_by_scope(scope: &McpTokenScope, path: &Path) -> bool {
    if scope.workspaces.is_empty() {
        return true;
    }
    let target = normalize_lexical(path);
    scope.workspaces.iter().any(|root| {
        let root = normalize_lexical(Path::new(root));
        target == root || target.starts_with(&root)
    })
}

fn check_workspace_scope(ctx: &Ctx, path: &Path) -> Result<(), ToolError> {
    if workspace_allowed_by_scope(&ctx.principal.scope, path) {
        Ok(())
    } else {
        Err(denied(format!(
            "workspace {} is outside this token's allowed workspaces",
            path.display()
        )))
    }
}

// ---------------------------------------------------------------------------
// Classification policy helpers
// ---------------------------------------------------------------------------

fn load_classification_policy(
    ctx: &Ctx,
) -> Result<limnium_core::policy::ClassificationPolicy, ToolError> {
    match &ctx.vault_dir {
        Some(vault_dir) => {
            classify::load_policy(vault_dir).map_err(|e| ToolError::Tool(e.to_string()))
        }
        None => Ok(limnium_core::policy::ClassificationPolicy::default()),
    }
}

/// Enforce the MCP classification surface on text bytes. Returns the
/// (possibly redacted) bytes and whether findings were present.
fn enforce_mcp_text(ctx: &Ctx, bytes: &[u8], label: &str) -> Result<(Vec<u8>, bool), ToolError> {
    let policy = load_classification_policy(ctx)?;
    if !policy.enabled || policy.mcp == DlpAction::Allow {
        return Ok((bytes.to_vec(), false));
    }
    let Some(vault_dir) = &ctx.vault_dir else {
        return Ok((bytes.to_vec(), false));
    };
    let config =
        classify::ClassifyConfig::load(vault_dir).map_err(|e| ToolError::Tool(e.to_string()))?;
    match classify::enforce_bytes(bytes, policy.mcp, &config, &policy.categories, "mcp", label) {
        Ok((out, hits)) => Ok((out, !hits.is_empty())),
        Err(VaultError::PolicyRefused(message)) => {
            if policy.alert_on_exfiltration {
                let _ = classify::record_alert(
                    vault_dir,
                    limnium_core::notify::AlertKind::DataExfiltration,
                    &format!("MCP blocked by classification policy: {label}"),
                    &[("surface".to_string(), Value::from("mcp"))],
                    ctx.now_ms,
                );
            }
            Err(blocked(message))
        }
        Err(error) => Err(ToolError::Tool(error.to_string())),
    }
}

#[allow(clippy::too_many_lines)]
fn apply_mcp_search_policy(
    ctx: &Ctx,
    report: &mut Value,
) -> Result<(&'static str, &'static str, Option<String>), ToolError> {
    let policy = load_classification_policy(ctx)?;
    if !policy.enabled || policy.mcp == DlpAction::Allow {
        return Ok(("allowed", "ok", None));
    }
    let Some(vault_dir) = &ctx.vault_dir else {
        return Ok(("allowed", "ok", None));
    };
    let Some(hits) = report.get_mut("hits").and_then(Value::as_array_mut) else {
        return Ok(("allowed", "ok", None));
    };
    match policy.mcp {
        DlpAction::Allow => Ok(("allowed", "ok", None)),
        DlpAction::Redact => {
            let config = classify::ClassifyConfig::load(vault_dir)
                .map_err(|e| ToolError::Tool(e.to_string()))?;
            let mut redacted = 0u64;
            for hit in hits.iter_mut() {
                if let Some(snippet) = hit.get("snippet").and_then(Value::as_str) {
                    let result = classify::redact_text(snippet, &config)
                        .map_err(|e| ToolError::Tool(e.to_string()))?;
                    if result.redacted > 0 {
                        hit["snippet"] = Value::String(result.text);
                        redacted += 1;
                    }
                }
            }
            if let Some(object) = report.as_object_mut() {
                object.insert("mcp_redacted".to_string(), Value::from(redacted));
            }
            let outcome = if redacted > 0 { "redacted" } else { "ok" };
            Ok((
                "allowed",
                outcome,
                (redacted > 0).then(|| format!("redacted {redacted} snippet(s)")),
            ))
        }
        DlpAction::Block => {
            let config = classify::ClassifyConfig::load(vault_dir)
                .map_err(|e| ToolError::Tool(e.to_string()))?;
            let before = hits.len();
            hits.retain(|hit| {
                let tagged = hit
                    .get("classification")
                    .and_then(Value::as_array)
                    .is_some_and(|tags| {
                        tags.iter().any(|tag| {
                            tag.as_str().is_some_and(|tag| {
                                policy.categories.is_empty()
                                    || policy
                                        .categories
                                        .iter()
                                        .any(|wanted| wanted.trim().eq_ignore_ascii_case(tag))
                            })
                        })
                    });
                if tagged {
                    return false;
                }
                if let Some(snippet) = hit.get("snippet").and_then(Value::as_str) {
                    if let Ok(hits_found) =
                        classify::classify_bytes(snippet.as_bytes(), &config, &policy.categories)
                    {
                        if !hits_found.is_empty() {
                            return false;
                        }
                    }
                }
                true
            });
            let blocked = (before - hits.len()) as u64;
            if blocked > 0 {
                let remaining = hits.len() as u64;
                if let Some(object) = report.as_object_mut() {
                    object.insert("mcp_blocked".to_string(), Value::from(blocked));
                    object.insert("returned".to_string(), Value::from(remaining));
                    object.insert("total_hits".to_string(), Value::from(remaining));
                    object.insert("truncated".to_string(), Value::Bool(false));
                }
                if policy.alert_on_exfiltration {
                    let _ = classify::record_alert(
                        vault_dir,
                        limnium_core::notify::AlertKind::DataExfiltration,
                        &format!("MCP search blocked {blocked} classified hit(s)"),
                        &[("surface".to_string(), Value::from("mcp"))],
                        ctx.now_ms,
                    );
                }
                return Ok((
                    "blocked",
                    "blocked",
                    Some(format!("blocked {blocked} classified hit(s)")),
                ));
            }
            Ok(("allowed", "ok", None))
        }
    }
}

// ---------------------------------------------------------------------------
// Read-only tools
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn tool_search(ctx: &Ctx, args: &Value) -> Result<Audited, ToolError> {
    let kind = match get_str(args, "kind")?.as_deref() {
        None => None,
        Some("file") => Some(SearchKind::File),
        Some("dir") => Some(SearchKind::Dir),
        Some(other) => {
            return Err(protocol(format!(
                "argument `kind` must be \"file\" or \"dir\", got `{other}`"
            )));
        }
    };
    let mut query = SearchQuery {
        query: require_str(args, "query")?,
        source: get_str(args, "source")?,
        tag: get_str(args, "tag")?,
        seq_from: get_u64(args, "seq_from")?,
        seq_to: get_u64(args, "seq_to")?,
        since_ms: get_u64(args, "since_ms")?,
        until_ms: get_u64(args, "until_ms")?,
        min_size: get_u64(args, "min_size")?,
        max_size: get_u64(args, "max_size")?,
        kind,
        extension: get_str(args, "extension")?,
        path: get_str(args, "path")?,
        metadata: get_bool(args, "metadata")?.unwrap_or(false),
        content: get_bool(args, "content")?.unwrap_or(false),
        include_secrets: get_bool(args, "include_secrets")?.unwrap_or(false),
        classification: get_str_array(args, "classification")?,
        exclude: get_str_array(args, "exclude")?,
        limit: get_u64(args, "limit")?.map(|limit| limit as usize),
        ..SearchQuery::default()
    };
    let prefix = ctx.principal.scope.normalized_prefix();
    if !prefix.is_empty() {
        if let Some(path) = &query.path {
            if !ctx.principal.scope.allows_path(path) {
                return Err(denied(format!(
                    "path `{path}` is outside this token's scope"
                )));
            }
        }
        query.path = Some(prefix.clone());
    }
    // Honor the daemon's configured exclusions: global patterns and size
    // bounds ride the query itself (so excluded paths are never even
    // inspected for content); per-source rules filter the hits after.
    let schedule = daemon_call(ctx.daemon, &Request::Schedule)?;
    let source_rules = apply_daemon_exclusions(&mut query, &schedule);
    let report = daemon_call(
        ctx.daemon,
        &Request::Search {
            query: Box::new(query),
        },
    )?;
    let mut report = filter_hits_by_source_exclusions(report, &source_rules);
    // Token scope post-filters (path prefix and snapshot set).
    if let Some(hits) = report.get_mut("hits").and_then(Value::as_array_mut) {
        if !prefix.is_empty() {
            hits.retain(|hit| {
                hit.get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|path| ctx.principal.scope.allows_path(path))
            });
        }
        if !ctx.principal.scope.snapshots.is_empty() {
            hits.retain_mut(|hit| {
                let Some(snapshots) = hit.get_mut("snapshots").and_then(Value::as_array_mut) else {
                    return false;
                };
                snapshots.retain(|seq| {
                    seq.as_u64()
                        .is_some_and(|seq| ctx.principal.scope.allows_snapshot(seq))
                });
                if snapshots.is_empty() {
                    return false;
                }
                let count = snapshots.len() as u64;
                if let Some(object) = hit.as_object_mut() {
                    object.insert("snapshot_count".to_string(), Value::from(count));
                }
                true
            });
        }
        let returned = hits.len() as u64;
        if let Some(object) = report.as_object_mut() {
            object.insert("returned".to_string(), Value::from(returned));
            object.insert("total_hits".to_string(), Value::from(returned));
            object.insert("truncated".to_string(), Value::Bool(false));
        }
    }
    let mut audited = Audited::ok(report);
    let (decision, outcome, detail) = apply_mcp_search_policy(ctx, &mut audited.value)?;
    Ok(audited.with(decision, outcome, detail))
}

/// Merge the daemon's global exclusion rules into `query` and return the
/// per-source rules for post-filtering hits. `schedule` is the JSON from
/// `Request::Schedule` (the daemon config); malformed or missing rules
/// are ignored.
fn apply_daemon_exclusions(
    query: &mut SearchQuery,
    schedule: &Value,
) -> Vec<(String, ExclusionRules)> {
    let global = parse_rules(schedule.get("exclusions"));
    for pattern in &global.patterns {
        if !query.exclude.contains(pattern) {
            query.exclude.push(pattern.clone());
        }
    }
    if let Some(min) = global.min_size {
        query.min_size = Some(query.min_size.map_or(min, |current| current.max(min)));
    }
    if let Some(max) = global.max_size {
        query.max_size = Some(query.max_size.map_or(max, |current| current.min(max)));
    }
    let mut source_rules = Vec::new();
    let Some(sources) = schedule.get("sources").and_then(Value::as_array) else {
        return source_rules;
    };
    for source in sources {
        let Some(path) = source.get("path").and_then(Value::as_str) else {
            continue;
        };
        let rules = parse_rules(source.get("exclusions"));
        if !rules.is_empty() {
            source_rules.push((path.to_string(), rules));
        }
    }
    source_rules
}

fn parse_rules(value: Option<&Value>) -> ExclusionRules {
    value
        .and_then(|rules| serde_json::from_value::<ExclusionRules>(rules.clone()).ok())
        .unwrap_or_default()
}

fn filter_hits_by_source_exclusions(
    mut report: Value,
    source_rules: &[(String, ExclusionRules)],
) -> Value {
    if source_rules.is_empty() {
        return report;
    }
    let Some(hits) = report.get_mut("hits").and_then(Value::as_array_mut) else {
        return report;
    };
    let before = hits.len();
    hits.retain(|hit| {
        let source = hit.get("source").and_then(Value::as_str).unwrap_or("");
        let path = hit.get("path").and_then(Value::as_str).unwrap_or("");
        let size = hit.get("size").and_then(Value::as_u64).unwrap_or(0);
        !source_rules.iter().any(|(configured, rules)| {
            same_source(configured, source) && rules.excludes_file(path, size)
        })
    });
    let removed = before - hits.len();
    if removed > 0 {
        for key in ["total_hits", "returned"] {
            let current = report.get(key).and_then(Value::as_u64).unwrap_or(0);
            report[key] = json!(current.saturating_sub(removed as u64));
        }
    }
    report
}

fn same_source(configured: &str, source: &str) -> bool {
    let normalize = |text: &str| text.replace('\\', "/").trim_end_matches('/').to_string();
    normalize(configured) == normalize(source)
}

fn tool_versions(ctx: &Ctx, args: &Value) -> Result<Value, ToolError> {
    let path = require_str(args, "path")?;
    check_path_scope(ctx, &path)?;
    let request = Request::PathHistory {
        path,
        source: get_str(args, "source")?,
        tag: get_str(args, "tag")?,
    };
    daemon_call(ctx.daemon, &request)
}

fn latest_seq(ctx: &Ctx) -> Result<u64, ToolError> {
    let snapshots = daemon_call(ctx.daemon, &Request::Snapshots)?;
    let entries = snapshots.as_array().cloned().unwrap_or_default();
    entries
        .iter()
        .filter(|entry| {
            entry
                .get("seq")
                .and_then(Value::as_u64)
                .is_some_and(|seq| ctx.principal.scope.allows_snapshot(seq))
        })
        .filter_map(|entry| entry.get("seq").and_then(Value::as_u64))
        .max()
        .ok_or_else(|| ToolError::Tool("vault has no snapshots in this token's scope".to_string()))
}

fn tool_list(ctx: &Ctx, args: &Value) -> Result<Value, ToolError> {
    let seq = match get_u64(args, "seq")? {
        Some(seq) => {
            check_snapshot_scope(ctx, seq)?;
            seq
        }
        None => latest_seq(ctx)?,
    };
    let prefix = ctx.principal.scope.normalized_prefix();
    let path = get_str(args, "path")?;
    if !prefix.is_empty() {
        let scoped_path = match path {
            Some(path) if ctx.principal.scope.allows_path(&path) => path,
            Some(path) => {
                return Err(denied(format!(
                    "path `{path}` is outside this token's scope"
                )))
            }
            None => prefix,
        };
        return daemon_call(
            ctx.daemon,
            &Request::Ls {
                seq,
                path: Some(scoped_path),
            },
        );
    }
    let request = match path {
        Some(path) => Request::Ls {
            seq,
            path: Some(path),
        },
        None => Request::Tree { seq },
    };
    daemon_call(ctx.daemon, &request)
}

fn tool_read_text(ctx: &Ctx, args: &Value) -> Result<Audited, ToolError> {
    let seq = require_u64(args, "seq")?;
    check_snapshot_scope(ctx, seq)?;
    let path = require_str(args, "path")?;
    check_path_scope(ctx, &path)?;
    let requested_cap = get_u64(args, "max_bytes")?.unwrap_or(READ_TEXT_DEFAULT_MAX_BYTES as u64);
    let cap = usize::try_from(requested_cap)
        .unwrap_or(READ_TEXT_MAX_BYTES)
        .clamp(1, READ_TEXT_MAX_BYTES);
    let reply = daemon_call(
        ctx.daemon,
        &Request::Cat {
            seq,
            path: path.clone(),
        },
    )?;
    let size = reply.get("size").and_then(Value::as_u64).unwrap_or(0);
    let encoded = reply
        .get("data_b64")
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::Tool("daemon `cat` reply carried no data".to_string()))?;
    let bytes = ipc::base64_decode(encoded)
        .ok_or_else(|| ToolError::Tool("daemon `cat` reply carried invalid base64".to_string()))?;
    let prefix = &bytes[..bytes.len().min(cap)];
    if prefix.contains(&0) {
        return Err(ToolError::Tool(format!(
            "`{path}` is a binary file (contains NUL bytes); read_text returns text only"
        )));
    }
    let (text, consumed) = match std::str::from_utf8(prefix) {
        Ok(text) => (text, prefix.len()),
        Err(error) if error.error_len().is_none() => {
            // The byte cap cut a multi-byte character: keep the valid prefix.
            let valid = error.valid_up_to();
            let text = std::str::from_utf8(&prefix[..valid]).unwrap_or("");
            (text, valid)
        }
        Err(_) => {
            return Err(ToolError::Tool(format!(
                "`{path}` is not valid UTF-8 text (binary file); read_text refuses it"
            )));
        }
    };
    let (enforced, redacted) =
        enforce_mcp_text(ctx, text.as_bytes(), &format!("seq {seq} path {path}"))?;
    let text = String::from_utf8_lossy(&enforced).into_owned();
    let value = json!({
        "seq": seq,
        "path": path,
        "size": size,
        "returned_bytes": consumed,
        "truncated": (consumed as u64) < size,
        "classification_redacted": redacted,
        "text": text
    });
    let audited = Audited::ok(value);
    if redacted {
        Ok(audited.with(
            "allowed",
            "redacted",
            Some("redacted classified content".to_string()),
        ))
    } else {
        Ok(audited)
    }
}

fn tool_restore_plan(ctx: &Ctx, args: &Value) -> Result<Value, ToolError> {
    let seq = require_u64(args, "seq")?;
    check_snapshot_scope(ctx, seq)?;
    let path = get_str(args, "path")?;
    if let Some(path) = &path {
        check_path_scope(ctx, path)?;
    }
    let mut plan = daemon_call(ctx.daemon, &Request::RestoreEstimate { seq, path })?;
    if let Some(object) = plan.as_object_mut() {
        object.insert("executed".to_string(), json!(false));
        object.insert(
            "note".to_string(),
            json!("Projected retrieval cost only; nothing was retrieved or restored. Run `limnium restore --seq <seq> --to <dir>` or the MCP `restore` tool (with confirmation) to execute."),
        );
    }
    Ok(plan)
}

fn tool_snapshots(ctx: &Ctx, args: &Value) -> Result<Value, ToolError> {
    let mut entries = daemon_call(ctx.daemon, &Request::Snapshots)?
        .as_array()
        .cloned()
        .unwrap_or_default();
    if !ctx.principal.scope.snapshots.is_empty() {
        entries.retain(|entry| {
            entry
                .get("seq")
                .and_then(Value::as_u64)
                .is_some_and(|seq| ctx.principal.scope.allows_snapshot(seq))
        });
    }
    if let Some(tag) = get_str(args, "tag")? {
        entries.retain(|entry| entry.get("tag").and_then(Value::as_str) == Some(tag.as_str()));
    }
    if let Some(limit) = get_u64(args, "limit")? {
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        if entries.len() > limit {
            entries = entries.split_off(entries.len() - limit);
        }
    }
    Ok(json!({ "count": entries.len(), "snapshots": entries }))
}

fn tool_verify_status(ctx: &Ctx) -> Result<Value, ToolError> {
    let status = daemon_call(ctx.daemon, &Request::Status)?;
    Ok(json!({
        "health": status.get("health").cloned().unwrap_or(Value::Null),
        "coverage": status.get("coverage").cloned().unwrap_or(Value::Null),
        "rpo_secs": status.get("rpo_secs").cloned().unwrap_or(Value::Null)
    }))
}

fn tool_anchor_status(ctx: &Ctx) -> Result<Value, ToolError> {
    daemon_call(ctx.daemon, &Request::AnchorStatus)
}

fn tool_health(ctx: &Ctx) -> Result<Value, ToolError> {
    let status = daemon_call(ctx.daemon, &Request::Status)?;
    let pick = |key: &str| status.get(key).cloned().unwrap_or(Value::Null);
    Ok(json!({
        "dir": pick("dir"),
        "snapshots": pick("snapshots"),
        "slabs": pick("slabs"),
        "slab_bytes": pick("slab_bytes"),
        "latest": pick("latest"),
        "in_progress": pick("in_progress"),
        "schedule_paused": pick("schedule_paused"),
        "health": pick("health"),
        "coverage": pick("coverage"),
        "rpo_secs": pick("rpo_secs")
    }))
}

fn tool_verify(ctx: &Ctx, args: &Value) -> Result<Value, ToolError> {
    if let Some(seq) = get_u64(args, "seq")? {
        check_snapshot_scope(ctx, seq)?;
    }
    if get_bool(args, "repair")?.unwrap_or(false) {
        return Err(denied(
            "the `verify` tool is read-only; repair is not available over MCP",
        ));
    }
    let sample = get_u64(args, "sample")?.unwrap_or(8).clamp(1, 256) as usize;
    let seed = get_u64(args, "seed")?.unwrap_or(42);
    let dry_run = get_bool(args, "dry_run")?.unwrap_or(true);
    let mut report = daemon_call(
        ctx.daemon,
        &Request::Verify {
            sample: Some(sample),
            seed,
            frames: false,
            scrub: None,
            percent: None,
            max_retrieval_gb: None,
            dry_run,
            repair: false,
        },
    )?;
    if let Some(object) = report.as_object_mut() {
        object.insert("read_only".to_string(), json!(true));
        object.insert("sample".to_string(), json!(sample));
        object.insert("seed".to_string(), json!(seed));
        object.insert("dry_run".to_string(), json!(dry_run));
    }
    Ok(report)
}

fn tool_audit_log(ctx: &Ctx, args: &Value) -> Result<Value, ToolError> {
    let vault_dir = ctx.vault()?;
    if get_bool(args, "verify")?.unwrap_or(false) {
        let verification = limnium_core::agentgov::verify_audit(vault_dir)
            .map_err(|error| ToolError::Tool(error.to_string()))?;
        return serde_json::to_value(verification).map_err(|e| ToolError::Tool(e.to_string()));
    }
    let limit = get_u64(args, "limit")?
        .map_or(50usize, |limit| limit as usize)
        .clamp(1, AUDIT_LOG_MAX_ENTRIES);
    let entries = limnium_core::agentgov::load_audit(vault_dir, Some(limit))
        .map_err(|error| ToolError::Tool(error.to_string()))?;
    Ok(json!({ "count": entries.len(), "entries": entries }))
}

fn tool_agent_inventory(ctx: &Ctx, args: &Value) -> Result<Audited, ToolError> {
    let vault_dir = ctx.vault()?;
    let register = get_bool(args, "register")?.unwrap_or(false);
    if register && !ctx.principal.can_write() {
        return Err(denied(
            "registering an agent inventory requires a token with write scope",
        ));
    }
    let roots: Vec<PathBuf> = get_str_array(args, "roots")?
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let workspaces: Vec<PathBuf> = get_str_array(args, "workspaces")?
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let policy = Policy::load(vault_dir)
        .map_err(|error| ToolError::Tool(error.to_string()))?
        .map(|policy| policy.agents)
        .unwrap_or_default();
    if roots.is_empty() {
        if let Some(registry) = limnium_core::agentgov::load_registry(vault_dir)
            .map_err(|error| ToolError::Tool(error.to_string()))?
        {
            return Ok(Audited::ok(
                json!({ "registry": registry, "discovered": null }),
            ));
        }
        return Err(ToolError::Tool(
            "no discovery roots given and no registered agent inventory exists; pass `roots`"
                .to_string(),
        ));
    }
    let report = limnium_core::agentgov::discover_agents(&roots, &workspaces, &policy);
    if register {
        let registry = limnium_core::agentgov::register_inventory(vault_dir, &report, ctx.now_ms)
            .map_err(|error| ToolError::Tool(error.to_string()))?;
        Ok(
            Audited::ok(json!({ "report": report, "registry": registry })).with(
                "allowed",
                "ok",
                Some("registered agent inventory".to_string()),
            ),
        )
    } else {
        Ok(Audited::ok(json!({ "report": report })))
    }
}

fn checkpoint_visible(ctx: &Ctx, manifest: &limnium_core::agentgov::CheckpointManifest) -> bool {
    if ctx.principal.scope.workspaces.is_empty() {
        return true;
    }
    manifest.workspaces.iter().all(|workspace| {
        workspace_allowed_by_scope(&ctx.principal.scope, Path::new(&workspace.root))
    })
}

fn tool_checkpoint_list(ctx: &Ctx, _args: &Value) -> Result<Value, ToolError> {
    let vault_dir = ctx.vault()?;
    let mut summaries = limnium_core::agentgov::list_checkpoints(vault_dir)
        .map_err(|error| ToolError::Tool(error.to_string()))?;
    if !ctx.principal.scope.workspaces.is_empty() {
        summaries.retain(|summary| {
            summary
                .workspaces
                .iter()
                .all(|root| workspace_allowed_by_scope(&ctx.principal.scope, Path::new(root)))
        });
    }
    Ok(json!({ "count": summaries.len(), "checkpoints": summaries }))
}

fn tool_checkpoint_show(ctx: &Ctx, args: &Value) -> Result<Value, ToolError> {
    let vault_dir = ctx.vault()?;
    let id = require_str(args, "id")?;
    let manifest = limnium_core::agentgov::load_checkpoint(vault_dir, &id)
        .map_err(|error| ToolError::Tool(error.to_string()))?;
    if !checkpoint_visible(ctx, &manifest) {
        return Err(denied(format!(
            "checkpoint `{id}` is outside this token's allowed workspaces"
        )));
    }
    serde_json::to_value(manifest).map_err(|error| ToolError::Tool(error.to_string()))
}

fn tool_policy_status(ctx: &Ctx) -> Result<Value, ToolError> {
    let vault_dir = ctx.vault()?;
    let policy = Policy::load(vault_dir).map_err(|error| ToolError::Tool(error.to_string()))?;
    let holds = limnium_core::anomaly::list_holds(vault_dir).unwrap_or_default();
    let value = match policy {
        Some(policy) => json!({
            "policy_present": true,
            "policy": policy,
            "holds": holds,
        }),
        None => json!({
            "policy_present": false,
            "policy": Policy::default(),
            "holds": holds,
        }),
    };
    Ok(value)
}

// ---------------------------------------------------------------------------
// Governance write / destructive tools
// ---------------------------------------------------------------------------

fn tool_checkpoint(ctx: &Ctx, args: &Value) -> Result<Audited, ToolError> {
    let vault_dir = ctx.vault()?;
    let mut workspaces: Vec<PathBuf> = get_str_array(args, "workspaces")?
        .into_iter()
        .map(PathBuf::from)
        .collect();
    if let Some(workspace) = get_str(args, "workspace")? {
        workspaces.push(PathBuf::from(workspace));
    }
    if workspaces.is_empty() {
        return Err(protocol(
            "checkpoint requires `workspace` or a non-empty `workspaces` array",
        ));
    }
    for workspace in &workspaces {
        check_workspace_scope(ctx, workspace)?;
    }
    let agent = get_str(args, "agent")?.unwrap_or_else(|| ctx.principal.label.clone());
    let label = get_str(args, "label")?;
    let manifest = limnium_core::agentgov::create_checkpoint(
        vault_dir,
        &workspaces,
        Some(&agent),
        CheckpointKind::Auto,
        label.as_deref(),
        None,
        ctx.now_ms,
    )
    .map_err(|error| match error {
        VaultError::PolicyRefused(message) => blocked(message),
        other => ToolError::Tool(other.to_string()),
    })?;
    let value = serde_json::to_value(&manifest).map_err(|e| ToolError::Tool(e.to_string()))?;
    Ok(Audited::ok(value).with("allowed", "ok", Some(format!("checkpoint {}", manifest.id))))
}

#[allow(clippy::too_many_lines)]
fn tool_restore(ctx: &Ctx, args: &Value) -> Result<Audited, ToolError> {
    let vault_dir = ctx.vault()?;
    let seq = require_u64(args, "seq")?;
    check_snapshot_scope(ctx, seq)?;
    let to = require_str(args, "to")?;
    let path = get_str(args, "path")?;
    if let Some(path) = &path {
        check_path_scope(ctx, path)?;
    }
    let overwrite = get_bool(args, "overwrite")?.unwrap_or(false);
    let destination = Path::new(&to).to_path_buf();
    check_workspace_scope(ctx, &destination)?;
    let args_hash = approval_args_hash("restore", args);
    let confirm = get_str(args, "confirm")?;
    let Some(confirm) = confirm else {
        let estimate = daemon_call(
            ctx.daemon,
            &Request::RestoreEstimate {
                seq,
                path: path.clone(),
            },
        )?;
        let mut store =
            ApprovalStore::load(vault_dir).map_err(|e| ToolError::Tool(e.to_string()))?;
        let record = store
            .create(
                &ctx.principal.label,
                "restore",
                &args_hash,
                None,
                ctx.now_ms,
                ctx.options.ttl(),
            )
            .map_err(|e| ToolError::Tool(e.to_string()))?;
        store
            .save(vault_dir)
            .map_err(|e| ToolError::Tool(e.to_string()))?;
        let value = json!({
            "dry_run": true,
            "executed": false,
            "approval_required": true,
            "approval_id": record.id,
            "approval_expires_ms": record.expires_ms,
            "tool": "restore",
            "seq": seq,
            "path": path,
            "to": to,
            "overwrite": overwrite,
            "plan": estimate,
            "note": "Nothing was restored. Repeat the exact same arguments with `confirm` set to `approval_id` to execute."
        });
        return Ok(Audited::ok(value).with(
            "approval_required",
            "ok",
            Some(format!("approval {}", record.id)),
        ));
    };
    let mut store = ApprovalStore::load(vault_dir).map_err(|e| ToolError::Tool(e.to_string()))?;
    let consumed = store
        .consume(
            &confirm,
            &ctx.principal.label,
            "restore",
            &args_hash,
            None,
            ctx.now_ms,
        )
        .map_err(|error| denied(format!("confirmation rejected: {error}")))?;
    store
        .save(vault_dir)
        .map_err(|e| ToolError::Tool(e.to_string()))?;
    // Policy, legal-hold and vault-protection checks for the destination.
    limnium_core::agentgov::check_agent_action_policy(
        vault_dir,
        "restore",
        std::slice::from_ref(&destination),
        true,
        ctx.now_ms,
    )
    .map_err(|error| match error {
        VaultError::PolicyRefused(message) => blocked(message),
        other => ToolError::Tool(other.to_string()),
    })?;
    // Automatic pre-write checkpoint of the destination (default on).
    let agents_policy = Policy::load(vault_dir)
        .map_err(|e| ToolError::Tool(e.to_string()))?
        .map(|policy| policy.agents)
        .unwrap_or_default();
    let mut pre_checkpoint = None;
    if agents_policy.auto_checkpoint {
        if destination.exists() && !destination.is_dir() {
            return Err(ToolError::Tool(format!(
                "restore destination {to} exists and is not a directory"
            )));
        }
        let manifest = limnium_core::agentgov::create_checkpoint(
            vault_dir,
            std::slice::from_ref(&destination),
            Some(&ctx.principal.label),
            CheckpointKind::Auto,
            Some("pre-restore"),
            None,
            ctx.now_ms,
        )
        .map_err(|error| match error {
            VaultError::PolicyRefused(message) => blocked(message),
            other => ToolError::Tool(other.to_string()),
        })?;
        pre_checkpoint = Some(manifest.id);
    }
    let result = daemon_call(
        ctx.daemon,
        &Request::Restore {
            seq,
            path: path.clone(),
            to: to.clone(),
            overwrite,
            fidelity: None,
        },
    )?;
    let value = json!({
        "executed": true,
        "dry_run": false,
        "approval_id": consumed.id,
        "seq": seq,
        "path": path,
        "to": to,
        "overwrite": overwrite,
        "pre_checkpoint": pre_checkpoint,
        "result": result,
    });
    Ok(Audited::ok(value).with("executed", "ok", Some(format!("restore seq {seq} to {to}"))))
}

#[allow(clippy::too_many_lines)]
fn tool_rollback(ctx: &Ctx, args: &Value) -> Result<Audited, ToolError> {
    let vault_dir = ctx.vault()?;
    let checkpoint = require_str(args, "checkpoint")?;
    let manifest = limnium_core::agentgov::load_checkpoint(vault_dir, &checkpoint)
        .map_err(|error| ToolError::Tool(error.to_string()))?;
    if !checkpoint_visible(ctx, &manifest) {
        return Err(denied(format!(
            "checkpoint `{checkpoint}` is outside this token's allowed workspaces"
        )));
    }
    for workspace in &manifest.workspaces {
        check_workspace_scope(ctx, Path::new(&workspace.root))?;
    }
    let args_hash = approval_args_hash("rollback", args);
    let confirm = get_str(args, "confirm")?;
    let plan = limnium_core::agentgov::diff_checkpoint(vault_dir, &checkpoint, ctx.now_ms)
        .map_err(|error| ToolError::Tool(error.to_string()))?;
    let Some(confirm) = confirm else {
        let _ = limnium_core::agentgov::alert_destructive_change(vault_dir, &plan, ctx.now_ms);
        let mut store =
            ApprovalStore::load(vault_dir).map_err(|e| ToolError::Tool(e.to_string()))?;
        let record = store
            .create(
                &ctx.principal.label,
                "rollback",
                &args_hash,
                Some(&plan.plan_id),
                ctx.now_ms,
                ctx.options.ttl(),
            )
            .map_err(|e| ToolError::Tool(e.to_string()))?;
        store
            .save(vault_dir)
            .map_err(|e| ToolError::Tool(e.to_string()))?;
        let value = json!({
            "dry_run": true,
            "executed": false,
            "approval_required": true,
            "approval_id": record.id,
            "approval_expires_ms": record.expires_ms,
            "tool": "rollback",
            "checkpoint": checkpoint,
            "plan": plan,
            "note": "Nothing was modified. Repeat the exact same arguments with `confirm` set to `approval_id` to execute the rewind; an undo checkpoint is created before any change."
        });
        return Ok(Audited::ok(value).with(
            "approval_required",
            "ok",
            Some(format!("approval {}", record.id)),
        ));
    };
    let mut store = ApprovalStore::load(vault_dir).map_err(|e| ToolError::Tool(e.to_string()))?;
    let consumed = store
        .consume(
            &confirm,
            &ctx.principal.label,
            "rollback",
            &args_hash,
            Some(&plan.plan_id),
            ctx.now_ms,
        )
        .map_err(|error| denied(format!("confirmation rejected: {error}")))?;
    store
        .save(vault_dir)
        .map_err(|e| ToolError::Tool(e.to_string()))?;
    match limnium_core::agentgov::rewind(vault_dir, &checkpoint, Some(&plan.plan_id), ctx.now_ms)
        .map_err(|error| match error {
            VaultError::PolicyRefused(message) => blocked(message),
            VaultError::InvalidInput(message) => denied(message),
            other => ToolError::Tool(other.to_string()),
        })? {
        RewindOutcome::Executed(report) => {
            let value = json!({
                "executed": true,
                "dry_run": false,
                "approval_id": consumed.id,
                "checkpoint": checkpoint,
                "plan": plan,
                "report": report,
                "undo_checkpoint_id": report.undo_checkpoint_id,
                "verified": report.verified,
            });
            let outcome = if report.verified {
                "ok"
            } else {
                "verify_failed"
            };
            Ok(Audited::ok(value).with(
                "executed",
                outcome,
                Some(format!(
                    "rewind {} undo {} verified={}",
                    report.checkpoint_id, report.undo_checkpoint_id, report.verified
                )),
            ))
        }
        RewindOutcome::DryRun(_) => Err(ToolError::Tool(
            "rewind unexpectedly returned a plan instead of executing".to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Resources and prompts (snapshot summaries)
// ---------------------------------------------------------------------------

fn resource_definitions() -> Value {
    json!([
        {
            "uri": "limnium://snapshots",
            "name": "snapshots",
            "description": "Snapshot catalog summary (ids, tags, sources, sizes) within the token scope.",
            "mimeType": "application/json"
        },
        {
            "uri": "limnium://snapshot/latest/summary",
            "name": "snapshot-latest-summary",
            "description": "Summary of the latest snapshot visible to the token.",
            "mimeType": "application/json"
        },
        {
            "uri": "limnium://policy/status",
            "name": "policy-status",
            "description": "Redacted governance policy status: guardrails, agent policy, classification policy, and legal holds.",
            "mimeType": "application/json"
        },
        {
            "uri": "limnium://checkpoints",
            "name": "checkpoints",
            "description": "Agent Guard checkpoint summaries within the token's workspace scope.",
            "mimeType": "application/json"
        }
    ])
}

fn prompt_definitions() -> Value {
    json!([
        {
            "name": "snapshot_summary",
            "description": "Summarize a snapshot of this vault (metadata, integrity context, restore caveats) using only read-only information.",
            "arguments": [
                {
                    "name": "seq",
                    "description": "Snapshot sequence number (default: the latest snapshot in scope).",
                    "required": false
                }
            ]
        }
    ])
}

fn snapshot_summary_value(ctx: &Ctx, seq: Option<u64>) -> Result<Value, ToolError> {
    let snapshots = daemon_call(ctx.daemon, &Request::Snapshots)?;
    let mut entries = snapshots.as_array().cloned().unwrap_or_default();
    entries.retain(|entry| {
        entry
            .get("seq")
            .and_then(Value::as_u64)
            .is_some_and(|seq| ctx.principal.scope.allows_snapshot(seq))
    });
    let total = entries.len();
    if let Some(seq) = seq {
        check_snapshot_scope(ctx, seq)?;
        let entry = entries
            .iter()
            .find(|entry| entry.get("seq").and_then(Value::as_u64) == Some(seq))
            .cloned()
            .ok_or_else(|| ToolError::Tool(format!("snapshot {seq} not found")))?;
        return Ok(json!({
            "snapshot": entry,
            "snapshots_in_scope": total,
        }));
    }
    let latest = entries
        .iter()
        .max_by_key(|entry| entry.get("seq").and_then(Value::as_u64).unwrap_or(0))
        .cloned();
    Ok(json!({
        "latest": latest,
        "snapshots_in_scope": total,
        "tag_counts": tag_counts(&entries),
    }))
}

fn tag_counts(entries: &[Value]) -> Value {
    let mut counts: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for entry in entries {
        if let Some(tag) = entry.get("tag").and_then(Value::as_str) {
            *counts.entry(tag.to_string()).or_insert(0) += 1;
        }
    }
    serde_json::to_value(counts).unwrap_or(Value::Null)
}

fn checkpoints_summary_value(ctx: &Ctx) -> Result<Value, ToolError> {
    let vault_dir = ctx.vault()?;
    let mut summaries = limnium_core::agentgov::list_checkpoints(vault_dir)
        .map_err(|error| ToolError::Tool(error.to_string()))?;
    if !ctx.principal.scope.workspaces.is_empty() {
        summaries.retain(|summary| {
            summary
                .workspaces
                .iter()
                .all(|root| workspace_allowed_by_scope(&ctx.principal.scope, Path::new(root)))
        });
    }
    Ok(json!({ "count": summaries.len(), "checkpoints": summaries }))
}

fn read_resource(ctx: &Ctx, params: &Value) -> Result<Value, ToolError> {
    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| protocol("resources/read requires a string `uri`"))?;
    let value = if uri == "limnium://snapshots" {
        let snapshots = daemon_call(ctx.daemon, &Request::Snapshots)?;
        let mut entries = snapshots.as_array().cloned().unwrap_or_default();
        entries.retain(|entry| {
            entry
                .get("seq")
                .and_then(Value::as_u64)
                .is_some_and(|seq| ctx.principal.scope.allows_snapshot(seq))
        });
        json!({ "count": entries.len(), "snapshots": entries })
    } else if uri == "limnium://snapshot/latest/summary" {
        snapshot_summary_value(ctx, None)?
    } else if let Some(rest) = uri.strip_prefix("limnium://snapshot/") {
        let rest = rest.strip_suffix("/summary").unwrap_or(rest);
        if rest == "latest" {
            snapshot_summary_value(ctx, None)?
        } else {
            let seq: u64 = rest
                .parse()
                .map_err(|_| protocol(format!("invalid snapshot resource uri `{uri}`")))?;
            snapshot_summary_value(ctx, Some(seq))?
        }
    } else if uri == "limnium://policy/status" {
        tool_policy_status(ctx)?
    } else if uri == "limnium://checkpoints" {
        checkpoints_summary_value(ctx)?
    } else {
        return Err(protocol(format!("unknown resource uri `{uri}`")));
    };
    let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": text,
        }]
    }))
}

fn get_prompt(ctx: &Ctx, params: &Value) -> Result<Value, ToolError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| protocol("prompts/get requires a string `name`"))?;
    if name != "snapshot_summary" {
        return Err(protocol(format!("unknown prompt: {name}")));
    }
    let seq = params
        .get("arguments")
        .and_then(|arguments| arguments.get("seq"))
        .and_then(|value| match value {
            Value::Number(number) => number.as_u64(),
            Value::String(text) => text.parse().ok(),
            _ => None,
        });
    let summary = snapshot_summary_value(ctx, seq)?;
    let summary_text =
        serde_json::to_string_pretty(&summary).unwrap_or_else(|_| summary.to_string());
    Ok(json!({
        "description": "Summarize a Limnium snapshot using read-only information.",
        "messages": [{
            "role": "user",
            "content": {
                "type": "text",
                "text": format!(
                    "Summarize the following Limnium snapshot metadata for an operator: snapshot identifiers and tags, size, integrity/verification context, and recommended next read-only checks (`snapshots`, `versions`, `restore_plan`). Do not invent facts beyond the data below. Do not reveal secrets.\n\n{summary_text}"
                )
            }
        }]
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Protocol-level tests never reach the daemon; any call is a bug.
    struct NoDaemon;

    impl DaemonAccess for NoDaemon {
        fn call(&self, _request: &Request) -> Result<Value, String> {
            panic!("protocol test unexpectedly called the daemon");
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn request(method: &str, params: Value) -> Value {
        let message = json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": params });
        handle_message(&NoDaemon, &message).expect("request must get a response")
    }

    #[test]
    fn initialize_negotiates_protocol_and_advertises_capabilities() {
        let response = request(
            "initialize",
            json!({ "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "t", "version": "0" } }),
        );
        let result = &response["result"];
        assert_eq!(result["protocolVersion"], "2025-03-26");
        assert_eq!(result["serverInfo"]["name"], "limnium");
        assert!(result["capabilities"]["tools"].is_object());
        assert!(result["capabilities"]["resources"].is_object());
        assert!(result["capabilities"]["prompts"].is_object());
        // Unknown revisions fall back to the default revision.
        let fallback = request("initialize", json!({ "protocolVersion": "1999-01-01" }));
        assert_eq!(fallback["result"]["protocolVersion"], DEFAULT_PROTOCOL);
    }

    #[test]
    fn tools_list_exposes_read_tools_and_keeps_destructive_tools_out_of_scope() {
        // With no token store (NoDaemon has no vault), the local
        // principal is read-only: only read tools are visible.
        let response = request("tools/list", json!({}));
        let tools = response["result"]["tools"].as_array().expect("tools array");
        let mut names: Vec<&str> = tools
            .iter()
            .map(|tool| tool["name"].as_str().expect("tool name"))
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "agent_inventory",
                "anchor_status",
                "audit_log",
                "checkpoint_list",
                "checkpoint_show",
                "health",
                "list",
                "policy_status",
                "read_text",
                "restore_plan",
                "search",
                "snapshots",
                "verify",
                "verify_status",
                "versions"
            ]
        );
        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object", "{}", tool["name"]);
            assert!(
                tool["description"]
                    .as_str()
                    .is_some_and(|description| description.contains("Read-only")),
                "{} must be described as read-only",
                tool["name"]
            );
            assert_eq!(
                tool["annotations"]["readOnlyHint"], true,
                "{}",
                tool["name"]
            );
        }
        // Destructive/write tools are not visible to the read-only principal.
        for hidden in ["restore", "rollback", "checkpoint", "erase", "prune"] {
            assert!(
                !names.contains(&hidden),
                "unexpected read-only tool `{hidden}`"
            );
        }
        // The full definition list still carries all 18 governed tools.
        let all: Vec<String> = tool_definitions()
            .as_array()
            .expect("definitions")
            .iter()
            .map(|tool| tool["name"].as_str().expect("name").to_string())
            .collect();
        assert_eq!(all.len(), 18, "{all:?}");
        for expected in ["restore", "rollback", "checkpoint"] {
            assert!(all.contains(&expected.to_string()));
        }
    }

    #[test]
    fn read_only_principal_cannot_call_destructive_or_write_tools() {
        let restore = request(
            "tools/call",
            json!({ "name": "restore", "arguments": { "seq": 1, "to": "/tmp/x" } }),
        );
        let text = restore["result"]["content"][0]["text"]
            .as_str()
            .expect("text");
        assert_eq!(restore["result"]["isError"], true);
        assert!(text.contains("permission denied"), "{text}");
        let checkpoint = request(
            "tools/call",
            json!({ "name": "checkpoint", "arguments": { "workspace": "/tmp/x" } }),
        );
        assert_eq!(checkpoint["result"]["isError"], true);
    }

    #[test]
    fn unknown_methods_tools_and_bad_arguments_are_protocol_errors() {
        let unknown = request("does/not/exist", json!({}));
        assert_eq!(unknown["error"]["code"], METHOD_NOT_FOUND);

        let tool = request("tools/call", json!({ "name": "nope", "arguments": {} }));
        assert_eq!(tool["error"]["code"], INVALID_PARAMS);
        assert!(tool["error"]["message"]
            .as_str()
            .expect("message")
            .contains("unknown tool"));

        let missing = request("tools/call", json!({ "name": "search", "arguments": {} }));
        assert_eq!(missing["error"]["code"], INVALID_PARAMS);
        assert!(missing["error"]["message"]
            .as_str()
            .expect("message")
            .contains("missing required argument `query`"));

        let wrong_type = request(
            "tools/call",
            json!({ "name": "search", "arguments": { "query": 5 } }),
        );
        assert_eq!(wrong_type["error"]["code"], INVALID_PARAMS);

        let bad_kind = request(
            "tools/call",
            json!({ "name": "search", "arguments": { "query": "x", "kind": "symlink" } }),
        );
        assert_eq!(bad_kind["error"]["code"], INVALID_PARAMS);

        let bad_arguments = request(
            "tools/call",
            json!({ "name": "health", "arguments": [1, 2] }),
        );
        assert_eq!(bad_arguments["error"]["code"], INVALID_PARAMS);
    }

    #[test]
    fn malformed_lines_and_notifications() {
        let parse_error = handle_line(&NoDaemon, "{not json").expect("parse error reply");
        assert_eq!(parse_error["id"], Value::Null);
        assert_eq!(parse_error["error"]["code"], PARSE_ERROR);

        // Notifications never get a reply.
        assert!(handle_line(
            &NoDaemon,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .is_none());
        let pong = handle_line(&NoDaemon, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
            .expect("ping reply");
        assert_eq!(pong["result"], json!({}));

        // Blank lines are skipped by the stream loop and produce no reply.
        let input = "\n\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
        let mut output = Vec::new();
        serve(&NoDaemon, std::io::Cursor::new(input), &mut output).expect("serve");
        let text = String::from_utf8(output).expect("utf8");
        assert_eq!(text.lines().count(), 1, "one reply for one ping: {text}");
        assert_eq!(
            serde_json::from_str::<Value>(text.trim()).expect("json")["result"],
            json!({})
        );

        let bad_version = handle_line(&NoDaemon, r#"{"jsonrpc":"1.0","id":2,"method":"ping"}"#)
            .expect("invalid request reply");
        assert_eq!(bad_version["error"]["code"], INVALID_REQUEST);
    }

    #[test]
    fn exclusions_from_daemon_config_merge_into_the_search_query() {
        let schedule = json!({
            "exclusions": { "patterns": ["*.tmp", "cache/**"], "min_size": 10, "max_size": 1000 },
            "sources": [
                { "path": "/vault/src/a", "tag": "a", "exclusions": { "patterns": ["*.secret"] } },
                { "path": "/vault/src/b", "tag": "b", "exclusions": { "min_size": 10, "max_size": 1000 } }
            ]
        });
        let mut query = SearchQuery {
            query: "x".to_string(),
            exclude: vec!["*.tmp".to_string()],
            min_size: Some(50),
            ..SearchQuery::default()
        };
        let source_rules = apply_daemon_exclusions(&mut query, &schedule);
        assert_eq!(
            query.exclude,
            vec!["*.tmp".to_string(), "cache/**".to_string()]
        );
        assert_eq!(query.min_size, Some(50));
        assert_eq!(query.max_size, Some(1000));
        assert_eq!(source_rules.len(), 2);
        assert_eq!(source_rules[0].0, "/vault/src/a");
        assert!(source_rules[0].1.excludes_file("notes.secret", 5));
        assert!(!source_rules[0].1.excludes_file("notes.txt", 5));
        assert_eq!(source_rules[1].0, "/vault/src/b");
        assert!(source_rules[1].1.excludes_file("tiny.txt", 5));
        assert!(!source_rules[1].1.excludes_file("notes.txt", 50));

        // Hits excluded by their own source's rules are dropped; hits from
        // other sources stay.
        let report = json!({
            "total_hits": 2,
            "returned": 2,
            "hits": [
                { "path": "x/private.secret", "source": "/vault/src/a", "size": 5 },
                { "path": "x/private.secret", "source": "/vault/src/b", "size": 50 }
            ]
        });
        let filtered = filter_hits_by_source_exclusions(report, &source_rules);
        assert_eq!(filtered["returned"], 1);
        assert_eq!(filtered["total_hits"], 1);
        assert_eq!(filtered["hits"].as_array().expect("hits").len(), 1);
        assert_eq!(filtered["hits"][0]["source"], "/vault/src/b");
    }

    #[test]
    fn approval_arguments_hash_ignores_confirm_but_binds_the_rest() {
        let base = json!({ "seq": 3, "to": "/tmp/dest", "overwrite": false });
        let with_confirm =
            json!({ "seq": 3, "to": "/tmp/dest", "overwrite": false, "confirm": "apr_x" });
        let other = json!({ "seq": 3, "to": "/tmp/other", "overwrite": false });
        assert_eq!(
            approval_args_hash("restore", &base),
            approval_args_hash("restore", &with_confirm)
        );
        assert_ne!(
            approval_args_hash("restore", &base),
            approval_args_hash("restore", &other)
        );
        assert_ne!(
            approval_args_hash("restore", &base),
            approval_args_hash("rollback", &base)
        );
        assert_eq!(
            limnium_core::agentgov::canonical_json(&json!({"b": 1, "a": [2, {"d": 3, "c": 4}]})),
            r#"{"a":[2,{"c":4,"d":3}],"b":1}"#
        );
    }
}
