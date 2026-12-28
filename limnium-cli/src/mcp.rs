//! Read-only Model Context Protocol server over daemon IPC (#203).
//!
//! `limnium mcp` speaks newline-delimited JSON-RPC 2.0 (the MCP stdio
//! transport) on stdin/stdout and exposes nine read-only tools backed
//! by the daemon's local IPC socket: `search`, `versions`, `list`,
//! `read_text`, `restore_plan`, `snapshots`, `verify_status`,
//! `anchor_status`, and `health`. No tool maps to restore, erase,
//! prune, or any other write request, so the daemon's socket
//! permissions stay the single trust boundary: an MCP client can do
//! nothing the CLI could not already do, and cannot write anything.
//!
//! Every tool returns one JSON text content block carrying the daemon's
//! locale-independent JSON result (`structuredContent` mirrors it for
//! protocol revisions that support it). Tool failures are reported as
//! MCP tool errors (`isError: true`); protocol failures use JSON-RPC
//! error codes.

use std::io::{BufRead, Write};
use std::path::Path;

use serde_json::{json, Value};

use limnium_core::exclusions::ExclusionRules;
use limnium_core::search::{SearchKind, SearchQuery};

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

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

/// Daemon access used by the tools; abstracted so tests can drive the
/// protocol in-process.
pub trait DaemonAccess {
    /// Send one read-only request over daemon IPC.
    fn call(&self, request: &Request) -> Result<Value, String>;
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
}

/// Run the stdio MCP server until stdin reaches EOF.
///
/// # Errors
///
/// Returns an I/O error when reading stdin or writing stdout fails.
pub fn serve_stdio(vault_dir: &Path) -> std::io::Result<()> {
    let access = SocketAccess { vault_dir };
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    serve(&access, stdin.lock(), &mut out)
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
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let Some(response) = handle_line(daemon, &line) else {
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

/// Parse one JSON-RPC line and answer it; `None` for notifications.
pub fn handle_line(daemon: &dyn DaemonAccess, line: &str) -> Option<Value> {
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
    handle_message(daemon, &message)
}

/// Answer one decoded JSON-RPC message; `None` for notifications.
pub fn handle_message(daemon: &dyn DaemonAccess, message: &Value) -> Option<Value> {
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
    match method {
        "initialize" => Some(ok_response(&id, &initialize_result(&params))),
        "ping" => Some(ok_response(&id, &json!({}))),
        "tools/list" => Some(ok_response(&id, &json!({ "tools": tool_definitions() }))),
        "tools/call" => Some(match call_tool(daemon, &params) {
            Ok(result) => ok_response(&id, &result),
            Err(ToolError::Protocol(message)) => error_response(&id, INVALID_PARAMS, &message),
            Err(ToolError::Tool(message)) => ok_response(&id, &tool_error(&message)),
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
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": { "name": SERVER_NAME, "version": env!("CARGO_PKG_VERSION") },
        "instructions": "Read-only access to a Limnium vault through the limniumd daemon IPC: search snapshot trees, browse file versions, list snapshot contents, read text files, project restore cost, and check verify/anchor/daemon health. No tool restores, writes, prunes, or deletes anything."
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

enum ToolError {
    /// Protocol-level failure (unknown tool, malformed arguments).
    Protocol(String),
    /// Tool-level failure reported inside the MCP result (`isError`).
    Tool(String),
}

fn protocol(message: impl Into<String>) -> ToolError {
    ToolError::Protocol(message.into())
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

fn call_tool(daemon: &dyn DaemonAccess, params: &Value) -> Result<Value, ToolError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| protocol("tools/call requires a string `name`"))?;
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => Value::Null,
        Some(value) if value.is_object() => value.clone(),
        Some(_) => return Err(protocol("`arguments` must be an object")),
    };
    let result = match name {
        "search" => tool_search(daemon, &arguments)?,
        "versions" => tool_versions(daemon, &arguments)?,
        "list" => tool_list(daemon, &arguments)?,
        "read_text" => tool_read_text(daemon, &arguments)?,
        "restore_plan" => tool_restore_plan(daemon, &arguments)?,
        "snapshots" => tool_snapshots(daemon, &arguments)?,
        "verify_status" => tool_verify_status(daemon, &arguments)?,
        "anchor_status" => tool_anchor_status(daemon, &arguments)?,
        "health" => tool_health(daemon, &arguments)?,
        other => return Err(protocol(format!("unknown tool: {other}"))),
    };
    Ok(tool_result(&result))
}

/// Tool descriptors (`tools/list`), with one JSON schema per tool.
#[allow(clippy::too_many_lines)]
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "search",
            "description": "Search snapshot trees across the vault (the `limnium find` semantics: names, paths, metadata, and opt-in file content). Honors the daemon's configured exclusion rules. Read-only.",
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
                    "limit": { "type": "integer", "description": "Maximum results returned." },
                    "exclude": { "type": "array", "items": { "type": "string" }, "description": "Additional path patterns to exclude." }
                },
                "required": ["query"]
            }
        },
        {
            "name": "versions",
            "description": "Content-aware version history of one path: consecutive unchanged snapshots grouped into version runs with change info and size deltas. Read-only.",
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
            "description": "Read a text file from a snapshot. Size-capped (default 64 KiB, hard cap 1 MiB; `truncated` is set when the cap was hit) and text-only: files that are not valid UTF-8 or contain NUL bytes are refused. Read-only.",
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
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "anchor_status",
            "description": "Catalog anchor verification status: whether an anchor exists and whether it verifies against the live catalog. Read-only (never signs or alerts).",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "health",
            "description": "Compact daemon/vault health summary: snapshot and slab counts, latest snapshot, pause and in-progress state, verify health, coverage, and RPO. Read-only.",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}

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

#[allow(clippy::too_many_lines)]
fn tool_search(daemon: &dyn DaemonAccess, args: &Value) -> Result<Value, ToolError> {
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
        exclude: get_str_array(args, "exclude")?,
        limit: get_u64(args, "limit")?.map(|limit| limit as usize),
        ..SearchQuery::default()
    };
    // Honor the daemon's configured exclusions: global patterns and size
    // bounds ride the query itself (so excluded paths are never even
    // inspected for content); per-source rules filter the hits after.
    let schedule = daemon_call(daemon, &Request::Schedule)?;
    let source_rules = apply_daemon_exclusions(&mut query, &schedule);
    let report = daemon_call(
        daemon,
        &Request::Search {
            query: Box::new(query),
        },
    )?;
    Ok(filter_hits_by_source_exclusions(report, &source_rules))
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

fn tool_versions(daemon: &dyn DaemonAccess, args: &Value) -> Result<Value, ToolError> {
    let request = Request::PathHistory {
        path: require_str(args, "path")?,
        source: get_str(args, "source")?,
        tag: get_str(args, "tag")?,
    };
    daemon_call(daemon, &request)
}

fn tool_list(daemon: &dyn DaemonAccess, args: &Value) -> Result<Value, ToolError> {
    let seq = match get_u64(args, "seq")? {
        Some(seq) => seq,
        None => latest_seq(daemon)?,
    };
    let request = match get_str(args, "path")? {
        Some(path) => Request::Ls {
            seq,
            path: Some(path),
        },
        None => Request::Tree { seq },
    };
    daemon_call(daemon, &request)
}

fn latest_seq(daemon: &dyn DaemonAccess) -> Result<u64, ToolError> {
    let snapshots = daemon_call(daemon, &Request::Snapshots)?;
    snapshots
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("seq").and_then(Value::as_u64))
        .max()
        .ok_or_else(|| ToolError::Tool("vault has no snapshots yet".to_string()))
}

#[allow(clippy::too_many_lines)]
fn tool_read_text(daemon: &dyn DaemonAccess, args: &Value) -> Result<Value, ToolError> {
    let seq = require_u64(args, "seq")?;
    let path = require_str(args, "path")?;
    let requested_cap = get_u64(args, "max_bytes")?.unwrap_or(READ_TEXT_DEFAULT_MAX_BYTES as u64);
    let cap = usize::try_from(requested_cap)
        .unwrap_or(READ_TEXT_MAX_BYTES)
        .clamp(1, READ_TEXT_MAX_BYTES);
    let reply = daemon_call(
        daemon,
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
    Ok(json!({
        "seq": seq,
        "path": path,
        "size": size,
        "returned_bytes": consumed,
        "truncated": (consumed as u64) < size,
        "text": text
    }))
}

fn tool_restore_plan(daemon: &dyn DaemonAccess, args: &Value) -> Result<Value, ToolError> {
    let seq = require_u64(args, "seq")?;
    let path = get_str(args, "path")?;
    let mut plan = daemon_call(daemon, &Request::RestoreEstimate { seq, path })?;
    if let Some(object) = plan.as_object_mut() {
        object.insert("executed".to_string(), json!(false));
        object.insert(
            "note".to_string(),
            json!("Projected retrieval cost only; nothing was retrieved or restored. Run `limnium restore --seq <seq> --to <dir>` to execute."),
        );
    }
    Ok(plan)
}

fn tool_snapshots(daemon: &dyn DaemonAccess, args: &Value) -> Result<Value, ToolError> {
    let mut entries = daemon_call(daemon, &Request::Snapshots)?
        .as_array()
        .cloned()
        .unwrap_or_default();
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

fn tool_verify_status(daemon: &dyn DaemonAccess, _args: &Value) -> Result<Value, ToolError> {
    let status = daemon_call(daemon, &Request::Status)?;
    Ok(json!({
        "health": status.get("health").cloned().unwrap_or(Value::Null),
        "coverage": status.get("coverage").cloned().unwrap_or(Value::Null),
        "rpo_secs": status.get("rpo_secs").cloned().unwrap_or(Value::Null)
    }))
}

fn tool_anchor_status(daemon: &dyn DaemonAccess, _args: &Value) -> Result<Value, ToolError> {
    daemon_call(daemon, &Request::AnchorStatus)
}

fn tool_health(daemon: &dyn DaemonAccess, _args: &Value) -> Result<Value, ToolError> {
    let status = daemon_call(daemon, &Request::Status)?;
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

    /// In-process MCP client: drives `handle_line` and returns responses.
    struct Client;

    impl Client {
        #[allow(clippy::needless_pass_by_value)]
        fn request(method: &str, params: Value) -> Value {
            let message = json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": params });
            handle_message(&NoDaemon, &message).expect("request must get a response")
        }
    }

    #[test]
    fn initialize_negotiates_protocol_and_advertises_tools() {
        let response = Client::request(
            "initialize",
            json!({ "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "t", "version": "0" } }),
        );
        let result = &response["result"];
        assert_eq!(result["protocolVersion"], "2025-03-26");
        assert_eq!(result["serverInfo"]["name"], "limnium");
        assert!(result["capabilities"]["tools"].is_object());
        // Unknown revisions fall back to the default revision.
        let fallback = Client::request("initialize", json!({ "protocolVersion": "1999-01-01" }));
        assert_eq!(fallback["result"]["protocolVersion"], DEFAULT_PROTOCOL);
    }

    #[test]
    fn tools_list_has_exactly_the_nine_read_only_tools() {
        let response = Client::request("tools/list", json!({}));
        let tools = response["result"]["tools"].as_array().expect("tools array");
        let mut names: Vec<&str> = tools
            .iter()
            .map(|tool| tool["name"].as_str().expect("tool name"))
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "anchor_status",
                "health",
                "list",
                "read_text",
                "restore_plan",
                "search",
                "snapshots",
                "verify_status",
                "versions"
            ]
        );
        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object", "{}", tool["name"]);
            assert!(
                tool["description"]
                    .as_str()
                    .is_some_and(|d| d.contains("Read-only")),
                "{} must be described as read-only",
                tool["name"]
            );
        }
        // No write, restore, erase, or prune capability exists.
        for forbidden in [
            "restore", "erase", "prune", "write", "delete", "backup", "schedule",
        ] {
            assert!(
                !names.contains(&forbidden),
                "forbidden tool `{forbidden}` exposed"
            );
        }
    }

    #[test]
    fn unknown_methods_tools_and_bad_arguments_are_protocol_errors() {
        let unknown = Client::request("does/not/exist", json!({}));
        assert_eq!(unknown["error"]["code"], METHOD_NOT_FOUND);

        let tool = Client::request("tools/call", json!({ "name": "restore", "arguments": {} }));
        assert_eq!(tool["error"]["code"], INVALID_PARAMS);
        assert!(tool["error"]["message"]
            .as_str()
            .expect("message")
            .contains("unknown tool"));

        let missing = Client::request("tools/call", json!({ "name": "search", "arguments": {} }));
        assert_eq!(missing["error"]["code"], INVALID_PARAMS);
        assert!(missing["error"]["message"]
            .as_str()
            .expect("message")
            .contains("missing required argument `query`"));

        let wrong_type = Client::request(
            "tools/call",
            json!({ "name": "search", "arguments": { "query": 5 } }),
        );
        assert_eq!(wrong_type["error"]["code"], INVALID_PARAMS);

        let bad_kind = Client::request(
            "tools/call",
            json!({ "name": "search", "arguments": { "query": "x", "kind": "symlink" } }),
        );
        assert_eq!(bad_kind["error"]["code"], INVALID_PARAMS);

        let bad_arguments = Client::request(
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
}
