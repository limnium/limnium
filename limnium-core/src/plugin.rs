//! Plugin / hook SDK (#305): extensible sources, destinations, and
//! transforms speaking newline-delimited JSON-RPC 2.0 over stdio.
//!
//! A plugin directory contains `limnium-plugin.json`:
//!
//! ```json
//! {
//!   "name": "echo-transform",
//!   "version": "0.1.0",
//!   "api_version": 1,
//!   "kind": "transform",
//!   "description": "Example transform plugin",
//!   "entrypoint": ["python3", "plugin.py"],
//!   "capabilities": ["read"],
//!   "events": ["snapshot.completed"]
//! }
//! ```
//!
//! Protocol (`limnium-plugin/1`): one JSON object per line on stdin/stdout.
//! `limnium.hello` negotiates API version/kind; `limnium.invoke` takes
//! `{operation, context, input}` for source (`source.list`,
//! `source.read`), destination (`destination.put`), or transform
//! (`transform`) operations; `limnium.shutdown` exits cleanly.
//!
//! Running a plugin spawns the user-configured entrypoint (like command
//! hooks, this is an explicit opt-in exception to the no-subprocess
//! rule; entrypoints are argv arrays, never shell strings, and receive
//! no secrets beyond the explicitly supplied context). Public
//! conformance vectors live in `conformance/plugins/`.

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{Result, VaultError};

/// Plugin API version.
pub const PLUGIN_API_VERSION: u32 = 1;
/// Manifest file name inside a plugin directory.
pub const PLUGIN_MANIFEST_FILE: &str = "limnium-plugin.json";
/// JSON-RPC protocol identifier.
pub const PLUGIN_PROTOCOL: &str = "limnium-plugin/1";
/// Default per-call timeout.
pub const DEFAULT_PLUGIN_TIMEOUT_MS: u64 = 30_000;
/// JSON-RPC method for capability negotiation.
pub const METHOD_HELLO: &str = "limnium.hello";
/// JSON-RPC method for invoking an operation.
pub const METHOD_INVOKE: &str = "limnium.invoke";
/// JSON-RPC method for graceful shutdown.
pub const METHOD_SHUTDOWN: &str = "limnium.shutdown";

/// Plugin extension point kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginKind {
    Source,
    Destination,
    Transform,
}

impl PluginKind {
    /// Parse a kind name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "source" => Some(Self::Source),
            "destination" => Some(Self::Destination),
            "transform" => Some(Self::Transform),
            _ => None,
        }
    }

    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Destination => "destination",
            Self::Transform => "transform",
        }
    }

    /// Operations valid for this kind.
    #[must_use]
    pub const fn operations(self) -> &'static [&'static str] {
        match self {
            Self::Source => &["source.list", "source.read"],
            Self::Destination => &["destination.put"],
            Self::Transform => &["transform"],
        }
    }
}

/// Validated plugin manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    pub api_version: u32,
    pub kind: PluginKind,
    #[serde(default)]
    pub description: String,
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub events: Vec<String>,
}

impl PluginManifest {
    /// Load and validate `<dir>/limnium-plugin.json`.
    ///
    /// # Errors
    ///
    /// Propagates I/O/JSON errors and returns [`VaultError::InvalidInput`]
    /// for invalid manifests.
    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        let path = dir.join(PLUGIN_MANIFEST_FILE);
        let bytes = std::fs::read(&path).map_err(|error| {
            VaultError::Corrupt(format!("plugin manifest {}: {error}", path.display()))
        })?;
        let manifest: Self = serde_json::from_slice(&bytes).map_err(|error| {
            VaultError::InvalidInput(format!("plugin manifest {}: {error}", path.display()))
        })?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Parse and validate a manifest from JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for malformed or invalid
    /// manifests.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|error| VaultError::InvalidInput(format!("plugin manifest: {error}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate plugin name, version, API version, kind, entrypoint,
    /// capabilities, and event patterns.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for the first violation.
    pub fn validate(&self) -> Result<()> {
        let name_ok = (1..=64).contains(&self.name.len())
            && self
                .name
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && self.name.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.')
            });
        if !name_ok {
            return Err(VaultError::InvalidInput(format!(
                "plugin name must be 1-64 chars of [a-z0-9._-] starting with a letter/digit: `{}`",
                self.name
            )));
        }
        let version_ok = !self.version.trim().is_empty()
            && self
                .version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));
        if !version_ok {
            return Err(VaultError::InvalidInput(format!(
                "plugin version is invalid: `{}`",
                self.version
            )));
        }
        if self.api_version != PLUGIN_API_VERSION {
            return Err(VaultError::InvalidInput(format!(
                "unsupported plugin api_version {} (supported: {PLUGIN_API_VERSION})",
                self.api_version
            )));
        }
        if self.entrypoint.is_empty() || self.entrypoint[0].trim().is_empty() {
            return Err(VaultError::InvalidInput(
                "plugin entrypoint must have at least one argv element".to_string(),
            ));
        }
        if self.entrypoint.iter().any(|arg| arg.contains('\0')) {
            return Err(VaultError::InvalidInput(
                "plugin entrypoint must not contain NUL bytes".to_string(),
            ));
        }
        let mut seen = BTreeSet::new();
        for capability in &self.capabilities {
            let valid = !capability.is_empty()
                && capability.chars().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_')
                });
            if !valid {
                return Err(VaultError::InvalidInput(format!(
                    "invalid plugin capability `{capability}`"
                )));
            }
            if !seen.insert(capability) {
                return Err(VaultError::InvalidInput(format!(
                    "duplicate plugin capability `{capability}`"
                )));
            }
        }
        for pattern in &self.events {
            if !valid_event_pattern(pattern) {
                return Err(VaultError::InvalidInput(format!(
                    "invalid plugin event pattern `{pattern}`"
                )));
            }
            if !seen.insert(pattern) {
                return Err(VaultError::InvalidInput(format!(
                    "duplicate plugin event pattern `{pattern}`"
                )));
            }
        }
        Ok(())
    }

    /// Whether the manifest subscribes to `event` (exact or `prefix*`).
    #[must_use]
    pub fn subscribes_to(&self, event: &str) -> bool {
        self.events.iter().any(|pattern| {
            pattern
                .strip_suffix('*')
                .map_or(pattern == event, |prefix| event.starts_with(prefix))
        })
    }
}

fn valid_event_pattern(pattern: &str) -> bool {
    let trimmed = pattern.strip_suffix('*').unwrap_or(pattern);
    !trimmed.is_empty()
        && trimmed
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_'))
}

/// The embedded JSON Schema for plugin manifests.
///
/// # Panics
///
/// Panics only when the embedded compile-time schema is invalid JSON.
#[must_use]
pub fn manifest_schema() -> Value {
    serde_json::from_str(include_str!(
        "../../conformance/plugins/manifest.schema.json"
    ))
    .expect("embedded plugin manifest schema is valid JSON")
}

/// JSON-RPC 2.0 request sent to a plugin.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl JsonRpcRequest {
    /// Build a request with `jsonrpc: "2.0"`.
    #[must_use]
    pub fn new(id: u64, method: &str, params: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            method: method.to_string(),
            params,
        }
    }

    /// Encode as one newline-terminated JSON-RPC line.
    ///
    /// # Errors
    ///
    /// Propagates serialization errors.
    pub fn to_line(&self) -> Result<String> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    /// Parse one JSON-RPC request line (used by plugin implementations and
    /// conformance vectors).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for malformed requests.
    pub fn parse_line(line: &str) -> Result<Self> {
        let request: Self = serde_json::from_str(line.trim())
            .map_err(|error| VaultError::InvalidInput(format!("JSON-RPC request: {error}")))?;
        if request.jsonrpc != "2.0" {
            return Err(VaultError::InvalidInput(format!(
                "unsupported jsonrpc version `{}`",
                request.jsonrpc
            )));
        }
        Ok(request)
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// JSON-RPC 2.0 response returned by a plugin.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Successful response.
    #[must_use]
    pub fn ok(id: u64, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: json!(id),
            result: Some(result),
            error: None,
        }
    }

    /// Error response.
    #[must_use]
    pub fn error(id: u64, code: i64, message: &str) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id: json!(id),
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.to_string(),
                data: None,
            }),
        }
    }

    /// Encode as one newline-terminated JSON-RPC line.
    ///
    /// # Errors
    ///
    /// Propagates serialization errors.
    pub fn to_line(&self) -> Result<String> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    /// Parse one JSON-RPC response line.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for malformed responses.
    pub fn parse_line(line: &str) -> Result<Self> {
        let response: Self = serde_json::from_str(line.trim())
            .map_err(|error| VaultError::InvalidInput(format!("JSON-RPC response: {error}")))?;
        if response.jsonrpc != "2.0" {
            return Err(VaultError::InvalidInput(format!(
                "unsupported jsonrpc version `{}`",
                response.jsonrpc
            )));
        }
        Ok(response)
    }
}

/// Validate an invoke operation/context/input shape for a plugin kind.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for unknown operations or
/// non-object context/input.
pub fn validate_invoke(
    manifest: &PluginManifest,
    operation: &str,
    context: &Value,
    input: &Value,
) -> Result<()> {
    if !manifest.kind.operations().contains(&operation) {
        return Err(VaultError::InvalidInput(format!(
            "operation `{operation}` is not valid for a {} plugin (expected one of {:?})",
            manifest.kind.as_str(),
            manifest.kind.operations()
        )));
    }
    if !context.is_object() {
        return Err(VaultError::InvalidInput(
            "invoke context must be a JSON object".to_string(),
        ));
    }
    if !input.is_object() && !input.is_string() && !input.is_array() {
        return Err(VaultError::InvalidInput(
            "invoke input must be a JSON object, string, or array".to_string(),
        ));
    }
    Ok(())
}

/// Running plugin process connected over stdio JSON-RPC.
pub struct PluginHost {
    manifest: PluginManifest,
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    next_id: u64,
    timeout: Duration,
}

impl PluginHost {
    /// Spawn the plugin's configured entrypoint.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for invalid manifests, or
    /// [`VaultError::Corrupt`] when the process cannot be spawned or its
    /// pipes cannot be opened.
    pub fn spawn(manifest: &PluginManifest, timeout: Duration) -> Result<Self> {
        Self::spawn_in(None, manifest, timeout)
    }

    /// Spawn the plugin's configured entrypoint with `dir` as the
    /// process working directory (relative entrypoint scripts resolve
    /// against the plugin directory).
    ///
    /// # Errors
    ///
    /// Same as [`PluginHost::spawn`].
    pub fn spawn_in(
        dir: Option<&Path>,
        manifest: &PluginManifest,
        timeout: Duration,
    ) -> Result<Self> {
        manifest.validate()?;
        let mut command = Command::new(&manifest.entrypoint[0]);
        if let Some(dir) = dir {
            command.current_dir(dir);
        }
        command
            .args(&manifest.entrypoint[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command.spawn().map_err(|error| {
            VaultError::Corrupt(format!(
                "cannot spawn plugin `{}` ({}): {error}",
                manifest.name, manifest.entrypoint[0]
            ))
        })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| VaultError::Corrupt("plugin stdin unavailable".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| VaultError::Corrupt("plugin stdout unavailable".to_string()))?;
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(line) => {
                        if sender.send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            manifest: manifest.clone(),
            child,
            stdin,
            lines: receiver,
            next_id: 1,
            timeout,
        })
    }

    /// Send a JSON-RPC request and wait for the matching response.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] on transport/timeout/protocol
    /// errors or when the plugin returns a JSON-RPC error.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let request = JsonRpcRequest::new(id, method, params);
        self.stdin
            .write_all(request.to_line()?.as_bytes())
            .map_err(|error| VaultError::Corrupt(format!("plugin write: {error}")))?;
        self.stdin
            .flush()
            .map_err(|error| VaultError::Corrupt(format!("plugin flush: {error}")))?;
        loop {
            let line = self.lines.recv_timeout(self.timeout).map_err(|_| {
                VaultError::Corrupt(format!(
                    "plugin `{}` timed out after {} ms on {method}",
                    self.manifest.name,
                    self.timeout.as_millis()
                ))
            })?;
            if line.trim().is_empty() {
                continue;
            }
            let response = JsonRpcResponse::parse_line(&line)?;
            if response.id != json!(id) {
                continue;
            }
            if let Some(error) = response.error {
                return Err(VaultError::Corrupt(format!(
                    "plugin `{}` error {}: {}",
                    self.manifest.name, error.code, error.message
                )));
            }
            return Ok(response.result.unwrap_or(Value::Null));
        }
    }

    /// Negotiate capabilities with the plugin.
    ///
    /// # Errors
    ///
    /// Propagates transport and negotiation errors; fails when the
    /// plugin reports a different kind or API version.
    pub fn hello(&mut self) -> Result<Value> {
        let result = self.call(
            METHOD_HELLO,
            json!({
                "api_version": PLUGIN_API_VERSION,
                "protocol": PLUGIN_PROTOCOL,
            }),
        )?;
        if let Some(version) = result.get("api_version").and_then(Value::as_u64) {
            if version != u64::from(PLUGIN_API_VERSION) {
                return Err(VaultError::Corrupt(format!(
                    "plugin `{}` negotiated unsupported api_version {version}",
                    self.manifest.name
                )));
            }
        }
        if let Some(kind) = result.get("kind").and_then(Value::as_str) {
            if kind != self.manifest.kind.as_str() {
                return Err(VaultError::Corrupt(format!(
                    "plugin `{}` reports kind `{kind}` but manifest says `{}`",
                    self.manifest.name,
                    self.manifest.kind.as_str()
                )));
            }
        }
        Ok(result)
    }

    /// Invoke `operation` with a JSON context and input.
    ///
    /// # Errors
    ///
    /// Returns validation errors or propagates transport/plugin errors.
    pub fn invoke(&mut self, operation: &str, context: &Value, input: &Value) -> Result<Value> {
        validate_invoke(&self.manifest, operation, context, input)?;
        self.call(
            METHOD_INVOKE,
            json!({
                "operation": operation,
                "context": context,
                "input": input,
            }),
        )
    }

    /// Ask the plugin to shut down, then terminate it if it lingers.
    ///
    /// # Errors
    ///
    /// Propagates transport errors from the shutdown request.
    pub fn shutdown(mut self) -> Result<()> {
        let result = self.call(METHOD_SHUTDOWN, json!({}));
        let _ = self.child.kill();
        let _ = self.child.wait();
        result.map(|_| ())
    }
}

impl Drop for PluginHost {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Validate a plugin directory (manifest + optional example check).
///
/// # Errors
///
/// Propagates manifest validation errors and returns
/// [`VaultError::InvalidInput`] when a relative entrypoint script does
/// not exist in the directory.
pub fn validate_plugin_dir(dir: &Path) -> Result<PluginManifest> {
    let manifest = PluginManifest::load_from_dir(dir)?;
    // If the entrypoint is a relative path (contains a path separator or a
    // file with that name exists in the plugin dir), require the file.
    let first = &manifest.entrypoint[0];
    if first.contains('/') || first.contains('\\') || dir.join(first).is_file() {
        let candidate = dir.join(first);
        if !candidate.is_file() {
            return Err(VaultError::InvalidInput(format!(
                "plugin entrypoint `{first}` not found in {}",
                dir.display()
            )));
        }
    }
    Ok(manifest)
}

/// Discover plugin directories under `root` (each containing
/// `limnium-plugin.json`), sorted by path.
///
/// # Errors
///
/// Propagates I/O errors.
pub fn discover_plugins(root: &Path) -> Result<Vec<(PathBuf, PluginManifest)>> {
    let mut found = Vec::new();
    if !root.is_dir() {
        return Ok(found);
    }
    let mut entries: Vec<_> = std::fs::read_dir(root)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if path.join(PLUGIN_MANIFEST_FILE).is_file() {
            let manifest = PluginManifest::load_from_dir(&path)?;
            found.push((path, manifest));
        }
    }
    Ok(found)
}
