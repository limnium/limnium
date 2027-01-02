//! Opt-in AI assistance: an `OpenAI`-compatible chat-completions client
//! plus advisory duplicate review, read-only Q&A context, and request
//! previews.
//!
//! Air-gapped by default: nothing in this module touches the network
//! unless a caller explicitly configures an endpoint (`<vault>/ai.json`)
//! and invokes a completions call. The API key is stored only as a
//! credential reference (`env:VAR`, `file:PATH`, or
//! `keychain:SERVICE/ACCOUNT`) and resolved in memory at call time;
//! resolved secrets never appear in config JSON, `Debug` output,
//! previews, or errors.
//!
//! All outputs are deterministic and advisory: the Trust law still
//! applies (only exact duplicates are auto-selectable, and only through
//! the existing confirmed cleanup workflow; this module never deletes
//! or moves files).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::duplicates::{DuplicateCluster, DuplicateKind, DuplicateReport};
use crate::error::{Result, VaultError};
use crate::search::{HistoryOptions, MatchField, SearchChange, SearchKind, SearchQuery};
use crate::space::SpaceScanReport;
use crate::vault::{NodeKind, SnapshotEntry, Vault, VaultStatusReport};

/// AI provider configuration file inside the vault directory.
pub const AI_CONFIG_FILE: &str = "ai.json";
/// Schema version stamped on AI report JSON (duplicate review, Q&A, test).
pub const AI_REPORT_SCHEMA: u32 = 1;

/// Default output-token cap for one completion.
pub const DEFAULT_MAX_OUTPUT_TOKENS: u32 = 1024;
/// Hard upper bound accepted for `max_output_tokens`.
pub const MAX_OUTPUT_TOKENS_CAP: u32 = 32_768;
/// Default request timeout in seconds.
pub const DEFAULT_AI_TIMEOUT_SECS: u64 = 60;
/// Hard upper bound accepted for `timeout_secs`.
pub const MAX_AI_TIMEOUT_SECS: u64 = 600;
/// Maximum accepted sampling temperature (`0.0` is the default).
pub const MAX_AI_TEMPERATURE: f64 = 2.0;
/// Default cap on model requests issued by one command.
pub const DEFAULT_MAX_REQUESTS_PER_CALL: u32 = 1;
/// Hard upper bound accepted for `max_requests_per_call`.
pub const MAX_REQUESTS_PER_CALL_CAP: u32 = 8;

/// Purpose labels recorded in request previews.
pub const AI_PURPOSE_TEST: &str = "test";
pub const AI_PURPOSE_ASK: &str = "ask";
pub const AI_PURPOSE_DUPLICATES: &str = "duplicates";

// ---------------------------------------------------------------------------
// Small deterministic helpers
// ---------------------------------------------------------------------------

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// SHA-256 hex digest of `bytes` (lowercase, 64 chars).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_lower(&hasher.finalize())
}

/// Deterministic digest over the system and user prompt text.
#[must_use]
pub fn prompt_digest(system: &str, user: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"system\n");
    hasher.update(system.as_bytes());
    hasher.update(b"\nuser\n");
    hasher.update(user.as_bytes());
    hex_lower(&hasher.finalize())
}

/// Deterministic digest over the full Q&A message sequence: the system
/// message, each kept prior history turn (question + answer), and the
/// current user message. With an empty history this is byte-identical
/// to [`prompt_digest`].
#[must_use]
pub fn prompt_digest_with_history(system: &str, history: &[AskHistoryTurn], user: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"system\n");
    hasher.update(system.as_bytes());
    for turn in history {
        hasher.update(b"\nhistory-question\n");
        hasher.update(turn.question.as_bytes());
        hasher.update(b"\nhistory-answer\n");
        hasher.update(turn.answer.as_bytes());
    }
    hasher.update(b"\nuser\n");
    hasher.update(user.as_bytes());
    hex_lower(&hasher.finalize())
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// One prior question/answer pair in read-only Q&A conversation history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskHistoryTurn {
    pub question: String,
    pub answer: String,
}

/// Maximum number of prior turns kept in Q&A conversation history.
pub const ASK_MAX_HISTORY_TURNS: usize = 8;
/// Maximum total bytes of kept history (question + answer text),
/// measured per message text; oldest turns are dropped first.
pub const ASK_MAX_HISTORY_BYTES: usize = 16 * 1024;
/// Maximum characters of a prior answer kept in history; longer answers
/// are truncated with a trailing `…`.
pub const ASK_MAX_HISTORY_ANSWER_CHARS: usize = 4_000;

/// Maximum tool calls accepted from one model response when tools are
/// enabled; extra calls receive a deterministic error tool result and
/// are not executed.
pub const ASK_MAX_TOOL_CALLS_PER_RESPONSE: usize = 4;
/// Maximum tool calls executed across one Q&A call; extra calls receive
/// a deterministic error tool result and are not executed.
pub const ASK_MAX_TOOL_CALLS_TOTAL: usize = 8;

fn truncate_chars_with_ellipsis(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Validate and bound conversation history deterministically.
///
/// * A turn with an empty or over-long question (over
///   [`ASK_MAX_QUESTION_CHARS`] characters) is rejected with
///   [`VaultError::InvalidInput`].
/// * An answer longer than [`ASK_MAX_HISTORY_ANSWER_CHARS`] characters
///   is truncated and suffixed with `…`.
/// * The oldest turns are dropped until at most
///   [`ASK_MAX_HISTORY_TURNS`] turns and [`ASK_MAX_HISTORY_BYTES`] bytes
///   (question + answer text) remain. Trimming keeps the newest
///   contiguous suffix; a newest turn larger than the whole byte budget
///   is rejected with [`VaultError::InvalidInput`].
///
/// The function is idempotent: bounding an already-bounded history
/// returns it unchanged.
pub fn bound_ask_history(history: &[AskHistoryTurn]) -> Result<Vec<AskHistoryTurn>> {
    let mut normalized = Vec::with_capacity(history.len());
    for (index, turn) in history.iter().enumerate() {
        let question = turn.question.trim();
        if question.is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "AI ask history turn {} has an empty question",
                index + 1
            )));
        }
        let question_chars = question.chars().count();
        if question_chars > ASK_MAX_QUESTION_CHARS {
            return Err(VaultError::InvalidInput(format!(
                "AI ask history question {} is too long ({question_chars} characters; max {ASK_MAX_QUESTION_CHARS})",
                index + 1
            )));
        }
        let answer = truncate_chars_with_ellipsis(turn.answer.trim(), ASK_MAX_HISTORY_ANSWER_CHARS);
        normalized.push(AskHistoryTurn {
            question: question.to_string(),
            answer,
        });
    }
    let mut kept: Vec<AskHistoryTurn> = Vec::new();
    let mut bytes = 0usize;
    for turn in normalized.into_iter().rev() {
        if kept.len() >= ASK_MAX_HISTORY_TURNS {
            break;
        }
        let turn_bytes = turn.question.len() + turn.answer.len();
        if kept.is_empty() && turn_bytes > ASK_MAX_HISTORY_BYTES {
            return Err(VaultError::InvalidInput(format!(
                "AI ask history turn is too large ({turn_bytes} bytes; max {ASK_MAX_HISTORY_BYTES})"
            )));
        }
        if bytes + turn_bytes > ASK_MAX_HISTORY_BYTES {
            break;
        }
        bytes += turn_bytes;
        kept.push(turn);
    }
    kept.reverse();
    Ok(kept)
}

/// Redact URL userinfo (if any) from an endpoint for logs, previews,
/// and errors. Empty endpoints render as an empty string.
#[must_use]
pub fn redact_endpoint(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "<redacted-endpoint>".to_string();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    format!("{scheme}://{authority}{tail}")
}

fn redact_optional_secret(text: &str, secret: Option<&str>) -> String {
    match secret {
        Some(secret) if !secret.is_empty() => text.replace(secret, "<redacted>"),
        _ => text.to_string(),
    }
}

fn snippet(text: &str, limit: usize) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(limit)
        .collect();
    cleaned.trim().to_string()
}

// ---------------------------------------------------------------------------
// Endpoint validation and credential references
// ---------------------------------------------------------------------------

fn endpoint_host(authority: &str) -> Result<String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(VaultError::InvalidInput(format!(
                "malformed IPv6 endpoint authority: {authority}"
            )));
        };
        if host.is_empty() {
            return Err(VaultError::InvalidInput(
                "AI endpoint has an empty host".to_string(),
            ));
        }
        if let Some(port) = after.strip_prefix(':') {
            validate_port(port)?;
        } else if !after.is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "malformed endpoint authority: {authority}"
            )));
        }
        return Ok(format!("[{}]", host.to_ascii_lowercase()));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                return Err(VaultError::InvalidInput(
                    "AI endpoint has an empty host".to_string(),
                ));
            }
            validate_port(port)?;
            Ok(host.to_ascii_lowercase())
        }
        None => Ok(authority.to_ascii_lowercase()),
    }
}

fn validate_port(port: &str) -> Result<()> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VaultError::InvalidInput(format!(
            "AI endpoint has an invalid port: {port}"
        )));
    }
    match port.parse::<u16>() {
        Ok(value) if value > 0 => Ok(()),
        _ => Err(VaultError::InvalidInput(format!(
            "AI endpoint has an invalid port: {port}"
        ))),
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

/// Validate an `OpenAI`-compatible endpoint URL.
///
/// `https://` is accepted for any host and served by the in-process
/// pure-Rust TLS client. Plain `http://`
/// is accepted only for loopback hosts (`localhost`, `127.0.0.1`,
/// `[::1]`) unless `allow_insecure_http` is explicitly set for a
/// trusted LAN endpoint. URL userinfo is refused so credentials never
/// travel in the endpoint string.
pub fn validate_ai_endpoint(endpoint: &str, allow_insecure_http: bool) -> Result<()> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidInput(
            "AI endpoint is not configured: run `limnium ai config --endpoint <url> --model <name>`"
                .to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(VaultError::InvalidInput(
            "AI endpoint must not contain whitespace or control characters".to_string(),
        ));
    }
    let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(VaultError::InvalidInput(format!(
            "AI endpoint must start with http:// or https://: {}",
            redact_endpoint(trimmed)
        )));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(VaultError::InvalidInput(
            "AI endpoint has no host".to_string(),
        ));
    }
    if authority.contains('@') {
        return Err(VaultError::InvalidInput(
            "AI endpoint must not embed credentials: use api_key_ref (env:VAR, file:PATH, \
             or keychain:SERVICE/ACCOUNT) instead"
                .to_string(),
        ));
    }
    let host = endpoint_host(authority)?;
    if scheme == "http" && !is_loopback_host(&host) && !allow_insecure_http {
        return Err(VaultError::InvalidInput(format!(
            "plain http:// to non-loopback host `{host}` is refused: use https:// (or a loopback TLS proxy), or set allow_insecure_http for a trusted LAN model server"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// AiConfig (<vault>/ai.json)
// ---------------------------------------------------------------------------

/// Opt-in AI provider configuration persisted at `<vault>/ai.json`.
///
/// Every field is serde-defaulted so hand-edited or partial configs
/// load. `api_key_ref` is a credential *reference* (`env:VAR`,
/// `file:PATH`, or `keychain:SERVICE/ACCOUNT`), never the secret value;
/// the secret is resolved only at call time. `Debug` redacts the
/// reference and any endpoint userinfo.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AiConfig {
    /// Full `OpenAI`-compatible chat-completions URL (e.g.
    /// `http://127.0.0.1:11434/v1/chat/completions`).
    pub endpoint: String,
    /// Model name sent in the request body.
    pub model: String,
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`); resolved at call time.
    pub api_key_ref: Option<String>,
    /// Maximum output tokens requested per completion.
    pub max_output_tokens: u32,
    /// Sampling temperature (`0.0` default for deterministic answers).
    pub temperature: f64,
    /// Connect/read/write timeout in seconds.
    pub timeout_secs: u64,
    /// Ask `OpenAI`-compatible servers for JSON-object output on
    /// structured calls (`response_format: {"type":"json_object"}`).
    pub json_mode: bool,
    /// Optional input price per million prompt tokens (USD), for cost
    /// estimates from reported usage.
    pub input_cost_per_million_usd: Option<f64>,
    /// Optional output price per million completion tokens (USD).
    pub output_cost_per_million_usd: Option<f64>,
    /// Maximum model requests allowed in one command invocation.
    pub max_requests_per_call: u32,
    /// Explicit opt-in for plain `http://` to a non-loopback host.
    pub allow_insecure_http: bool,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            model: String::new(),
            api_key_ref: None,
            max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            temperature: 0.0,
            timeout_secs: DEFAULT_AI_TIMEOUT_SECS,
            json_mode: true,
            input_cost_per_million_usd: None,
            output_cost_per_million_usd: None,
            max_requests_per_call: DEFAULT_MAX_REQUESTS_PER_CALL,
            allow_insecure_http: false,
        }
    }
}

impl fmt::Debug for AiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiConfig")
            .field("endpoint", &redact_endpoint(&self.endpoint))
            .field("model", &self.model)
            .field(
                "api_key_ref",
                &self.api_key_ref.as_ref().map(|_| "<redacted-ref>"),
            )
            .field("max_output_tokens", &self.max_output_tokens)
            .field("temperature", &self.temperature)
            .field("timeout_secs", &self.timeout_secs)
            .field("json_mode", &self.json_mode)
            .field(
                "input_cost_per_million_usd",
                &self.input_cost_per_million_usd,
            )
            .field(
                "output_cost_per_million_usd",
                &self.output_cost_per_million_usd,
            )
            .field("max_requests_per_call", &self.max_requests_per_call)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

impl AiConfig {
    /// Load `<vault>/ai.json`, or defaults when the file is absent.
    ///
    /// Parsing does not validate; commands that contact a model call
    /// [`AiConfig::validate`] (or build an [`AiClient`]) first so a
    /// broken config is reported before any network activity.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = vault_dir.join(AI_CONFIG_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        serde_json::from_str(&text).map_err(|error| {
            VaultError::InvalidInput(format!(
                "AI config {} is not valid JSON: {error}",
                path.display()
            ))
        })
    }

    /// Validate and persist atomically (temp file + fsync + rename).
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        self.validate()?;
        std::fs::create_dir_all(vault_dir)?;
        let path = vault_dir.join(AI_CONFIG_FILE);
        let text = serde_json::to_string_pretty(self)?;
        crate::vault::atomic_write(&path, text.as_bytes())
    }

    /// Whether both endpoint and model are set.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        !self.endpoint.trim().is_empty() && !self.model.trim().is_empty()
    }

    /// Validate every field with clear, secret-free errors.
    pub fn validate(&self) -> Result<()> {
        if self.model.trim().is_empty() {
            return Err(VaultError::InvalidInput(
                "AI model is not configured: run `limnium ai config --model <name>`".to_string(),
            ));
        }
        validate_ai_endpoint(&self.endpoint, self.allow_insecure_http)?;
        if let Some(reference) = &self.api_key_ref {
            crate::target::validate_token_ref(reference).map_err(|error| match error {
                VaultError::InvalidInput(message) => {
                    VaultError::InvalidInput(format!("AI api_key_ref: {message}"))
                }
                other => other,
            })?;
        }
        if self.max_output_tokens == 0 || self.max_output_tokens > MAX_OUTPUT_TOKENS_CAP {
            return Err(VaultError::InvalidInput(format!(
                "AI max_output_tokens must be between 1 and {MAX_OUTPUT_TOKENS_CAP} (got {})",
                self.max_output_tokens
            )));
        }
        if !self.temperature.is_finite() || !(0.0..=MAX_AI_TEMPERATURE).contains(&self.temperature)
        {
            return Err(VaultError::InvalidInput(format!(
                "AI temperature must be between 0.0 and {MAX_AI_TEMPERATURE} (got {})",
                self.temperature
            )));
        }
        if self.timeout_secs == 0 || self.timeout_secs > MAX_AI_TIMEOUT_SECS {
            return Err(VaultError::InvalidInput(format!(
                "AI timeout_secs must be between 1 and {MAX_AI_TIMEOUT_SECS} (got {})",
                self.timeout_secs
            )));
        }
        for (name, price) in [
            (
                "input_cost_per_million_usd",
                self.input_cost_per_million_usd,
            ),
            (
                "output_cost_per_million_usd",
                self.output_cost_per_million_usd,
            ),
        ] {
            if let Some(price) = price {
                if !price.is_finite() || price < 0.0 {
                    return Err(VaultError::InvalidInput(format!(
                        "AI {name} must be a finite non-negative number (got {price})"
                    )));
                }
            }
        }
        if self.max_requests_per_call == 0 || self.max_requests_per_call > MAX_REQUESTS_PER_CALL_CAP
        {
            return Err(VaultError::InvalidInput(format!(
                "AI max_requests_per_call must be between 1 and {MAX_REQUESTS_PER_CALL_CAP} (got {})",
                self.max_requests_per_call
            )));
        }
        Ok(())
    }

    /// Resolve `api_key_ref` in memory (never persisted). Errors name
    /// the reference only, never a secret value.
    pub fn resolve_api_key(&self) -> Result<Option<String>> {
        match &self.api_key_ref {
            None => Ok(None),
            Some(reference) => crate::target::resolve_token_ref(reference)
                .map(Some)
                .map_err(|error| match error {
                    VaultError::InvalidInput(message) => {
                        VaultError::InvalidInput(format!("AI api_key_ref: {message}"))
                    }
                    other => other,
                }),
        }
    }
}

// ---------------------------------------------------------------------------
// Completions client
// ---------------------------------------------------------------------------

/// Token usage reported by the model endpoint (fields absent when the
/// response omitted them).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiUsage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
}

/// One successful chat-completions response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AiCompletion {
    /// Model named by the response (falls back to the configured model).
    pub model: String,
    /// Assistant message content exactly as returned.
    pub content: String,
    /// Parsed JSON payload from `content` (only for `complete_json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<serde_json::Value>,
    /// Token usage reported by the endpoint.
    pub usage: AiUsage,
    /// Estimated cost in USD from usage × configured per-million prices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost_usd: Option<f64>,
}

/// Redacted preview of a request that would be sent. Contains no
/// secret and is safe to print in `--dry-run` output.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AiRequestPreview {
    pub purpose: String,
    /// Redacted endpoint URL (no userinfo).
    pub endpoint: String,
    pub model: String,
    /// `"bearer"` when `api_key_ref` is configured, else `"none"`.
    pub authorization: String,
    /// The stored credential reference (`env:VAR` / `file:PATH` /
    /// `keychain:SERVICE/ACCOUNT`), never the resolved secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_ref: Option<String>,
    /// Effective JSON-mode hint for this request.
    pub json_mode: bool,
    pub temperature: f64,
    pub max_output_tokens: u32,
    pub system_chars: usize,
    pub user_chars: usize,
    pub total_prompt_chars: usize,
    /// Size of the canonical request body in bytes.
    pub request_bytes: usize,
    /// SHA-256 over the prompt message sequence (system, history, user).
    pub prompt_digest: String,
    /// Number of kept prior history turns included in the request body.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub history_turns: usize,
    /// Total characters across kept history questions and answers.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub history_chars: usize,
    /// Whether the request body asks for a streamed SSE response.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stream: bool,
    /// Whether the request body includes the read-only tool schema.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tools: bool,
}

#[derive(Clone, Debug, Serialize)]
struct WireToolFunction {
    name: String,
    arguments: String,
}

#[derive(Clone, Debug, Serialize)]
struct WireToolCall {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    function: WireToolFunction,
}

/// One outgoing chat message. `content` is always serialized so an
/// assistant tool-call message carries the protocol shape
/// `{"role":"assistant","content":null,"tool_calls":[...]}`.
#[derive(Clone, Debug, Serialize)]
struct WireMessage {
    role: &'static str,
    content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_calls: Option<Vec<WireToolCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<String>,
}

impl WireMessage {
    fn system(content: &str) -> Self {
        Self {
            role: "system",
            content: Some(content.to_string()),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user",
            content: Some(content.into()),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: "assistant",
            content: Some(content.into()),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    fn assistant_tool_calls(tool_calls: Vec<WireToolCall>) -> Self {
        Self {
            role: "assistant",
            content: None,
            tool_calls: Some(tool_calls),
            tool_call_id: None,
        }
    }

    fn tool_result(tool_call_id: String, content: String) -> Self {
        Self {
            role: "tool",
            content: Some(content),
            tool_calls: None,
            tool_call_id: Some(tool_call_id),
        }
    }
}

#[derive(Serialize)]
struct ResponseFormat {
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Clone, Serialize)]
struct ToolSpec {
    #[serde(rename = "type")]
    kind: &'static str,
    function: ToolSpecFunction,
}

#[derive(Clone, Serialize)]
struct ToolSpecFunction {
    name: &'static str,
    description: &'static str,
    parameters: serde_json::Value,
}

#[derive(Serialize)]
struct ChatRequest {
    model: String,
    messages: Vec<WireMessage>,
    temperature: f64,
    max_tokens: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<ResponseFormat>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<ToolSpec>>,
}

/// Message sequence for one Q&A call: system, then each kept prior
/// turn as a user `Question: ...` message and assistant answer message,
/// then the current user message.
fn build_messages(system: &str, history: &[AskHistoryTurn], user: &str) -> Vec<WireMessage> {
    let mut messages = Vec::with_capacity(history.len() * 2 + 2);
    messages.push(WireMessage::system(system));
    for turn in history {
        messages.push(WireMessage::user(format!("Question: {}", turn.question)));
        messages.push(WireMessage::assistant(turn.answer.clone()));
    }
    messages.push(WireMessage::user(user));
    messages
}

fn build_chat_body(
    config: &AiConfig,
    messages: Vec<WireMessage>,
    json_requested: bool,
    stream: bool,
    tools: Option<Vec<ToolSpec>>,
) -> Result<Vec<u8>> {
    let request = ChatRequest {
        model: config.model.clone(),
        messages,
        temperature: config.temperature,
        max_tokens: config.max_output_tokens,
        response_format: if json_requested && config.json_mode {
            Some(ResponseFormat {
                kind: "json_object",
            })
        } else {
            None
        },
        stream,
        tools,
    };
    serde_json::to_vec(&request)
        .map_err(|error| VaultError::Unavailable(format!("AI request encoding: {error}")))
}

/// Build the deterministic, secret-free preview of a request that
/// would be sent to `config.endpoint`. Makes zero network calls and
/// never resolves the credential reference.
pub fn preview_request(
    config: &AiConfig,
    purpose: &str,
    system: &str,
    user: &str,
    json_requested: bool,
) -> Result<AiRequestPreview> {
    preview_request_inner(
        config,
        purpose,
        system,
        user,
        json_requested,
        &[],
        false,
        false,
        false,
    )
}

/// Build a deterministic, secret-free preview including bounded
/// conversation history, stream mode, and/or the read-only tool schema.
/// `request_bytes` reflects the exact body (history messages, `stream`,
/// and the tool schema when enabled); `history_turns`/`history_chars`
/// reflect the kept history; `prompt_digest` covers the full message
/// sequence. Makes zero network calls and resolves no credential.
#[allow(clippy::too_many_arguments)]
pub fn preview_request_with_options(
    config: &AiConfig,
    purpose: &str,
    system: &str,
    user: &str,
    json_requested: bool,
    history: &[AskHistoryTurn],
    stream: bool,
    tools: bool,
) -> Result<AiRequestPreview> {
    preview_request_inner(
        config,
        purpose,
        system,
        user,
        json_requested,
        history,
        stream,
        tools,
        false,
    )
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn preview_request_inner(
    config: &AiConfig,
    purpose: &str,
    system: &str,
    user: &str,
    json_requested: bool,
    history: &[AskHistoryTurn],
    stream: bool,
    tools: bool,
    vault_tools: bool,
) -> Result<AiRequestPreview> {
    config.validate()?;
    let kept = bound_ask_history(history)?;
    let messages = build_messages(system, &kept, user);
    let tool_specs = if tools {
        Some(ask_tool_specs(vault_tools))
    } else {
        None
    };
    let body = build_chat_body(config, messages, json_requested, stream, tool_specs)?;
    let system_chars = system.chars().count();
    let user_chars = user.chars().count();
    let history_chars: usize = kept
        .iter()
        .map(|turn| turn.question.chars().count() + turn.answer.chars().count())
        .sum();
    Ok(AiRequestPreview {
        purpose: purpose.to_string(),
        endpoint: redact_endpoint(&config.endpoint),
        model: config.model.clone(),
        authorization: if config.api_key_ref.is_some() {
            "bearer".to_string()
        } else {
            "none".to_string()
        },
        api_key_ref: config.api_key_ref.clone(),
        json_mode: json_requested && config.json_mode,
        temperature: config.temperature,
        max_output_tokens: config.max_output_tokens,
        system_chars,
        user_chars,
        total_prompt_chars: system_chars + history_chars + user_chars,
        request_bytes: body.len(),
        prompt_digest: prompt_digest_with_history(system, &kept, user),
        history_turns: kept.len(),
        history_chars,
        stream,
        tools,
    })
}

/// Strip a single surrounding markdown code fence (` ```json ... ``` `)
/// from model content; returns the trimmed inner text.
fn strip_json_fence(text: &str) -> &str {
    let trimmed = text.trim();
    let Some(rest) = trimmed.strip_prefix("```") else {
        return trimmed;
    };
    let (first_line, after) = match rest.find('\n') {
        Some(pos) => (&rest[..pos], &rest[pos + 1..]),
        None => ("", rest),
    };
    let body = if first_line.trim().is_empty() || first_line.trim().eq_ignore_ascii_case("json") {
        after
    } else {
        rest
    };
    let body = body.trim();
    let body = body.strip_suffix("```").map_or(body, str::trim);
    body.trim()
}

/// Parse the assistant content of a JSON-mode completion: trims
/// surrounding whitespace and strips an optional ` ```json ` fence.
pub fn parse_json_content(content: &str) -> Result<serde_json::Value> {
    let unfenced = strip_json_fence(content);
    serde_json::from_str::<serde_json::Value>(unfenced).map_err(|error| {
        VaultError::Unavailable(format!(
            "AI response content is not valid JSON: {error} (content: {})",
            snippet(unfenced, 160)
        ))
    })
}

fn estimate_cost(config: &AiConfig, usage: &AiUsage) -> Option<f64> {
    let prompt = usage.prompt_tokens?;
    let completion = usage.completion_tokens?;
    let input_price = config.input_cost_per_million_usd;
    let output_price = config.output_cost_per_million_usd;
    if input_price.is_none() && output_price.is_none() {
        return None;
    }
    let input = input_price.unwrap_or(0.0) * (prompt as f64) / 1_000_000.0;
    let output = output_price.unwrap_or(0.0) * (completion as f64) / 1_000_000.0;
    Some(input + output)
}

fn parse_usage(root: &serde_json::Value) -> AiUsage {
    let usage_value = root.get("usage");
    let mut usage = AiUsage {
        prompt_tokens: usage_value
            .and_then(|u| u.get("prompt_tokens"))
            .and_then(serde_json::Value::as_u64),
        completion_tokens: usage_value
            .and_then(|u| u.get("completion_tokens"))
            .and_then(serde_json::Value::as_u64),
        total_tokens: usage_value
            .and_then(|u| u.get("total_tokens"))
            .and_then(serde_json::Value::as_u64),
    };
    if usage.total_tokens.is_none() {
        if let (Some(prompt), Some(completion)) = (usage.prompt_tokens, usage.completion_tokens) {
            usage.total_tokens = Some(prompt.saturating_add(completion));
        }
    }
    usage
}

fn join_text_parts(parts: &[serde_json::Value]) -> String {
    let mut out = String::new();
    for part in parts {
        if let Some(text) = part.get("text").and_then(serde_json::Value::as_str) {
            out.push_str(text);
        }
    }
    out
}

/// Extract text content from an `OpenAI` `content` value: a string or an
/// array of `{type, text}` parts.
fn extract_content(value: Option<&serde_json::Value>) -> Option<String> {
    match value? {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Array(parts) => Some(join_text_parts(parts)),
        _ => None,
    }
}

fn parse_completion(
    config: &AiConfig,
    body_text: &str,
    json_requested: bool,
    secret: Option<&str>,
) -> Result<AiCompletion> {
    let redact = |text: &str| redact_optional_secret(text, secret);
    let root: serde_json::Value = serde_json::from_str(body_text).map_err(|error| {
        VaultError::Unavailable(format!(
            "AI response is not valid JSON: {error} (body: {})",
            redact(&snippet(body_text, 160))
        ))
    })?;
    let choices = root
        .get("choices")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| VaultError::Unavailable("AI response has no `choices` array".to_string()))?;
    let first = choices.first().ok_or_else(|| {
        VaultError::Unavailable("AI response has an empty `choices` array".to_string())
    })?;
    let content = match first.pointer("/message/content") {
        Some(serde_json::Value::String(text)) => text.clone(),
        Some(serde_json::Value::Array(parts)) => join_text_parts(parts),
        _ => {
            return Err(VaultError::Unavailable(
                "AI response has no `choices[0].message.content` text".to_string(),
            ));
        }
    };
    let usage = parse_usage(&root);
    let model = root
        .get("model")
        .and_then(serde_json::Value::as_str)
        .filter(|name| !name.is_empty())
        .unwrap_or(&config.model)
        .to_string();
    let json = if json_requested {
        Some(
            parse_json_content(&content)
                .map_err(|error| VaultError::Unavailable(redact(&error.to_string())))?,
        )
    } else {
        None
    };
    let estimated_cost_usd = estimate_cost(config, &usage);
    Ok(AiCompletion {
        model,
        content,
        json,
        usage,
        estimated_cost_usd,
    })
}

/// Blocking `OpenAI`-compatible chat-completions client bound to one
/// validated [`AiConfig`]. Tracks requests against
/// `max_requests_per_call` so one command cannot exceed its budget.
pub struct AiClient {
    config: AiConfig,
    requests_made: u32,
}

impl AiClient {
    /// Create a client, validating the config first.
    pub fn new(config: &AiConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config: config.clone(),
            requests_made: 0,
        })
    }

    /// The validated configuration backing this client.
    #[must_use]
    pub fn config(&self) -> &AiConfig {
        &self.config
    }

    /// Number of HTTP requests issued so far by this client.
    #[must_use]
    pub fn requests_made(&self) -> u32 {
        self.requests_made
    }

    /// Redacted preview of a structured (JSON) request; no network.
    pub fn preview_json_request(
        &self,
        purpose: &str,
        system: &str,
        user: &str,
    ) -> Result<AiRequestPreview> {
        preview_request(&self.config, purpose, system, user, true)
    }

    /// Send one plain chat-completions request and return the assistant
    /// content without JSON parsing.
    pub fn complete(&mut self, system: &str, user: &str) -> Result<AiCompletion> {
        self.send(system, user, false)
    }

    /// Send one chat-completions request expecting JSON content, strip
    /// an optional code fence, and parse it into [`AiCompletion::json`].
    pub fn complete_json(&mut self, system: &str, user: &str) -> Result<AiCompletion> {
        self.send(system, user, true)
    }

    /// Send one plain chat-completions request with `"stream": true`
    /// (no `response_format`), forwarding each content delta to
    /// `on_delta` as it arrives and returning the accumulated
    /// completion. `model` is captured from the stream chunks (falling
    /// back to the configured model). Usage is captured only when a
    /// chunk carries a `usage` object; when the streaming endpoint
    /// omits usage, the usage fields stay `None` and
    /// `estimated_cost_usd` stays `None` (never guessed). Enforces
    /// `max_requests_per_call` identically to [`Self::complete`].
    pub fn stream_chat(
        &mut self,
        system: &str,
        user: &str,
        on_delta: &mut dyn FnMut(&str),
    ) -> Result<AiCompletion> {
        let messages = build_messages(system, &[], user);
        self.stream_messages(messages, on_delta)
    }

    fn ensure_budget(&self) -> Result<()> {
        if self.requests_made >= self.config.max_requests_per_call {
            return Err(VaultError::InvalidInput(format!(
                "AI request budget exceeded: max_requests_per_call is {} for this command",
                self.config.max_requests_per_call
            )));
        }
        Ok(())
    }

    /// POST a prepared body to the configured endpoint, enforcing the
    /// request budget, resolving the credential at call time, and
    /// redacting the secret from every error. Returns the response body
    /// text plus the resolved token (for caller-side redaction).
    fn post_body(&mut self, body: &[u8]) -> Result<(String, Option<String>)> {
        self.ensure_budget()?;
        let token = self.config.resolve_api_key()?;
        let endpoint_label = redact_endpoint(&self.config.endpoint);
        let client = crate::http::HttpClient::new(&self.config.endpoint, token.clone())
            .map_err(|error| {
                VaultError::Unavailable(format!("AI endpoint {endpoint_label}: {error}"))
            })?
            .with_timeout(std::time::Duration::from_secs(self.config.timeout_secs));
        self.requests_made += 1;
        let response = client.post_json_endpoint(body).map_err(|error| {
            let message = redact_optional_secret(&error.to_string(), token.as_deref());
            VaultError::Unavailable(format!("AI endpoint {endpoint_label}: {message}"))
        })?;
        if !(200..300).contains(&response.status) {
            let body_text = redact_optional_secret(&response.body_text(), token.as_deref());
            return Err(VaultError::Unavailable(format!(
                "AI endpoint {endpoint_label} returned HTTP {}: {}",
                response.status,
                snippet(&body_text, 240)
            )));
        }
        Ok((response.body_text(), token))
    }

    fn send_messages(
        &mut self,
        messages: Vec<WireMessage>,
        json_requested: bool,
    ) -> Result<AiCompletion> {
        self.ensure_budget()?;
        let body = build_chat_body(&self.config, messages, json_requested, false, None)?;
        let (body_text, token) = self.post_body(&body)?;
        parse_completion(&self.config, &body_text, json_requested, token.as_deref())
    }

    fn send(&mut self, system: &str, user: &str, json_requested: bool) -> Result<AiCompletion> {
        let messages = build_messages(system, &[], user);
        self.send_messages(messages, json_requested)
    }

    fn stream_messages(
        &mut self,
        messages: Vec<WireMessage>,
        on_delta: &mut dyn FnMut(&str),
    ) -> Result<AiCompletion> {
        let body = build_chat_body(&self.config, messages, false, true, None)?;
        let acc = self.post_stream_body(&body, on_delta)?;
        Ok(acc.finish(&self.config))
    }

    /// POST a prepared streaming body, enforcing the request budget,
    /// resolving the credential at call time, redacting the secret from
    /// every error, and returning the accumulated stream state.
    fn post_stream_body(
        &mut self,
        body: &[u8],
        on_delta: &mut dyn FnMut(&str),
    ) -> Result<StreamAccumulator> {
        self.ensure_budget()?;
        let token = self.config.resolve_api_key()?;
        let endpoint_label = redact_endpoint(&self.config.endpoint);
        let client = crate::http::HttpClient::new(&self.config.endpoint, token.clone())
            .map_err(|error| {
                VaultError::Unavailable(format!("AI endpoint {endpoint_label}: {error}"))
            })?
            .with_timeout(std::time::Duration::from_secs(self.config.timeout_secs));
        self.requests_made += 1;
        let mut acc = StreamAccumulator::default();
        let stream_result = client.post_json_sse("", body, &mut |payload| {
            if acc.error.is_some() {
                return;
            }
            if let Err(error) = acc.consume(payload, token.as_deref(), on_delta) {
                acc.error = Some(error);
            }
        });
        match stream_result {
            Ok(()) => {
                if let Some(error) = acc.error.take() {
                    return Err(error);
                }
                Ok(acc)
            }
            Err(error) => {
                let message = redact_optional_secret(&error.to_string(), token.as_deref());
                Err(VaultError::Unavailable(format!(
                    "AI endpoint {endpoint_label}: {message}"
                )))
            }
        }
    }

    /// One round of the read-only tool loop, streamed or not. Streaming
    /// forwards content deltas to `on_delta` and accumulates streamed
    /// `choices[0].delta.tool_calls` chunks per call `index`; the
    /// non-streaming path parses `choices[0].message.tool_calls`.
    fn tool_loop_round(
        &mut self,
        messages: Vec<WireMessage>,
        tools: Vec<ToolSpec>,
        stream: bool,
        on_delta: &mut dyn FnMut(&str),
    ) -> Result<ToolLoopResponse> {
        if stream {
            let body = build_chat_body(&self.config, messages, false, true, Some(tools))?;
            let acc = self.post_stream_body(&body, on_delta)?;
            acc.into_tool_loop_response()
        } else {
            let body = build_chat_body(&self.config, messages, false, false, Some(tools))?;
            let (body_text, token) = self.post_body(&body)?;
            parse_tool_loop_response(&body_text, token.as_deref())
        }
    }
}

#[derive(Clone, Debug, Default)]
struct StreamToolCallAcc {
    id: Option<String>,
    name: String,
    arguments: String,
}

#[derive(Default)]
struct StreamAccumulator {
    content: String,
    model: Option<String>,
    usage: AiUsage,
    error: Option<VaultError>,
    /// Streamed tool-call chunks accumulated per `index` (`BTreeMap` keeps
    /// the final order deterministic by call index).
    tool_calls: BTreeMap<u64, StreamToolCallAcc>,
}

fn finalize_usage(mut usage: AiUsage) -> AiUsage {
    if usage.total_tokens.is_none() {
        if let (Some(prompt), Some(completion)) = (usage.prompt_tokens, usage.completion_tokens) {
            usage.total_tokens = Some(prompt.saturating_add(completion));
        }
    }
    usage
}

impl StreamAccumulator {
    fn consume(
        &mut self,
        payload: &str,
        secret: Option<&str>,
        on_delta: &mut dyn FnMut(&str),
    ) -> Result<()> {
        let root: serde_json::Value = serde_json::from_str(payload).map_err(|error| {
            VaultError::Unavailable(format!(
                "AI streaming chunk is not valid JSON: {error} (chunk: {})",
                redact_optional_secret(&snippet(payload, 160), secret)
            ))
        })?;
        if !root.is_object() {
            return Err(VaultError::Unavailable(
                "AI streaming chunk is not a JSON object".to_string(),
            ));
        }
        if let Some(model) = root
            .get("model")
            .and_then(serde_json::Value::as_str)
            .filter(|name| !name.is_empty())
        {
            self.model = Some(model.to_string());
        }
        let has_usage = root.get("usage").is_some_and(serde_json::Value::is_object);
        if has_usage {
            let usage = parse_usage(&root);
            if usage.prompt_tokens.is_some() {
                self.usage.prompt_tokens = usage.prompt_tokens;
            }
            if usage.completion_tokens.is_some() {
                self.usage.completion_tokens = usage.completion_tokens;
            }
            if usage.total_tokens.is_some() {
                self.usage.total_tokens = usage.total_tokens;
            }
        }
        let choices = match root.get("choices") {
            None | Some(serde_json::Value::Null) => {
                if has_usage {
                    return Ok(());
                }
                return Err(VaultError::Unavailable(
                    "AI streaming chunk has no `choices` array".to_string(),
                ));
            }
            Some(serde_json::Value::Array(choices)) => choices,
            Some(_) => {
                return Err(VaultError::Unavailable(
                    "AI streaming chunk `choices` must be an array".to_string(),
                ));
            }
        };
        let Some(first) = choices.first() else {
            return Ok(());
        };
        let Some(delta) = first.get("delta") else {
            return Ok(());
        };
        if delta.is_null() {
            return Ok(());
        }
        let content = delta.get("content");
        let text = match content {
            None | Some(serde_json::Value::Null) => String::new(),
            Some(serde_json::Value::String(text)) => text.clone(),
            Some(serde_json::Value::Array(parts)) => join_text_parts(parts),
            Some(_) => {
                return Err(VaultError::Unavailable(
                    "AI streaming chunk has an invalid `choices[0].delta.content`".to_string(),
                ));
            }
        };
        if !text.is_empty() {
            self.content.push_str(&text);
            on_delta(&text);
        }
        self.consume_tool_calls(delta)?;
        Ok(())
    }

    /// Accumulate streamed `choices[0].delta.tool_calls` chunks: an
    /// array of `{index, id?, type?, function:{name?, arguments?}}`
    /// items. `id` is taken from the first non-empty value, `name` and
    /// `arguments` fragments are concatenated in arrival order, and
    /// chunks sharing an `index` merge into one call. Malformed shapes
    /// produce a clear error naming the field.
    fn consume_tool_calls(&mut self, delta: &serde_json::Value) -> Result<()> {
        let Some(value) = delta.get("tool_calls") else {
            return Ok(());
        };
        if value.is_null() {
            return Ok(());
        }
        let calls = value.as_array().ok_or_else(|| {
            VaultError::Unavailable(
                "AI streaming chunk `choices[0].delta.tool_calls` must be an array".to_string(),
            )
        })?;
        for (position, item) in calls.iter().enumerate() {
            let object = item.as_object().ok_or_else(|| {
                VaultError::Unavailable(format!(
                    "AI streaming tool_calls[{position}] must be an object"
                ))
            })?;
            let index = object
                .get("index")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| {
                    VaultError::Unavailable(format!(
                        "AI streaming tool_calls[{position}].index must be a non-negative integer"
                    ))
                })?;
            if let Some(id_value) = object.get("id") {
                if !id_value.is_null() {
                    let id = id_value.as_str().ok_or_else(|| {
                        VaultError::Unavailable(format!(
                            "AI streaming tool_calls[{position}].id must be a string"
                        ))
                    })?;
                    let entry = self.tool_calls.entry(index).or_default();
                    if entry.id.is_none() && !id.is_empty() {
                        entry.id = Some(id.to_string());
                    }
                }
            }
            if let Some(kind_value) = object.get("type") {
                if !kind_value.is_null() {
                    let kind = kind_value.as_str().ok_or_else(|| {
                        VaultError::Unavailable(format!(
                            "AI streaming tool_calls[{position}].type must be a string"
                        ))
                    })?;
                    if !kind.is_empty() && kind != "function" {
                        return Err(VaultError::Unavailable(format!(
                            "AI streaming tool_calls[{position}].type must be `function` (got `{}`)",
                            snippet(kind, 32)
                        )));
                    }
                }
            }
            if let Some(function_value) = object.get("function") {
                if !function_value.is_null() {
                    let function = function_value.as_object().ok_or_else(|| {
                        VaultError::Unavailable(format!(
                            "AI streaming tool_calls[{position}].function must be an object"
                        ))
                    })?;
                    let entry = self.tool_calls.entry(index).or_default();
                    if let Some(name_value) = function.get("name") {
                        if !name_value.is_null() {
                            let name = name_value.as_str().ok_or_else(|| {
                                VaultError::Unavailable(format!(
                                    "AI streaming tool_calls[{position}].function.name must be a string"
                                ))
                            })?;
                            entry.name.push_str(name);
                        }
                    }
                    if let Some(args_value) = function.get("arguments") {
                        if !args_value.is_null() {
                            match args_value {
                                serde_json::Value::String(text) => {
                                    entry.arguments.push_str(text);
                                }
                                value @ (serde_json::Value::Object(_)
                                | serde_json::Value::Array(_)) => {
                                    if let Ok(text) = serde_json::to_string(value) {
                                        entry.arguments.push_str(&text);
                                    }
                                }
                                _ => {
                                    return Err(VaultError::Unavailable(format!(
                                        "AI streaming tool_calls[{position}].function.arguments must be a string"
                                    )));
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn finish(self, config: &AiConfig) -> AiCompletion {
        let model = self.model.unwrap_or_else(|| config.model.clone());
        let usage = finalize_usage(self.usage);
        let estimated_cost_usd = estimate_cost(config, &usage);
        AiCompletion {
            model,
            content: self.content,
            json: None,
            usage,
            estimated_cost_usd,
        }
    }

    /// Convert a finished stream into a tool-loop round response. When
    /// the stream carried tool calls the round is a tool round: any
    /// accumulated content is cleared (matching the non-stream parser,
    /// which ignores assistant content on tool-call responses) and the
    /// calls are validated like the non-stream shape (non-empty `id`
    /// and `function.name`).
    fn into_tool_loop_response(self) -> Result<ToolLoopResponse> {
        let mut tool_calls = Vec::with_capacity(self.tool_calls.len());
        for (index, entry) in self.tool_calls {
            let id = match entry.id {
                Some(id) if !id.is_empty() => id,
                _ => {
                    return Err(VaultError::Unavailable(format!(
                        "AI streaming tool call {index} has no `id`"
                    )));
                }
            };
            if entry.name.is_empty() {
                return Err(VaultError::Unavailable(format!(
                    "AI streaming tool call {index} has no `function.name`"
                )));
            }
            tool_calls.push(ParsedModelToolCall {
                id,
                name: entry.name,
                arguments: entry.arguments,
            });
        }
        let content = if tool_calls.is_empty() {
            self.content
        } else {
            String::new()
        };
        Ok(ToolLoopResponse {
            model: self.model,
            content,
            tool_calls,
            usage: finalize_usage(self.usage),
        })
    }
}

/// Convenience wrapper: one JSON-mode completion from `config`.
pub fn complete_json(config: &AiConfig, system: &str, user: &str) -> Result<AiCompletion> {
    let mut client = AiClient::new(config)?;
    client.complete_json(system, user)
}

// ---------------------------------------------------------------------------
// Connectivity test
// ---------------------------------------------------------------------------

/// System prompt for the tiny deterministic connectivity check.
pub const AI_TEST_SYSTEM_PROMPT: &str =
    "You are a connectivity test endpoint for Limnium. Reply with exactly one JSON object: {\"ok\":true}";
/// User prompt for the tiny deterministic connectivity check.
pub const AI_TEST_USER_PROMPT: &str = "Confirm connectivity: reply with exactly {\"ok\":true}";

/// Result of `limnium ai test` (or its dry run).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AiTestReport {
    pub schema: u32,
    pub dry_run: bool,
    pub sent: bool,
    pub endpoint: String,
    pub model: String,
    pub prompt_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<AiRequestPreview>,
    /// `Some(true)` when the model replied with `{"ok": true}`; `None`
    /// on a dry run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    /// Parsed JSON reply from the model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<serde_json::Value>,
    pub usage: AiUsage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost_usd: Option<f64>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Send (or preview) the tiny deterministic connectivity JSON request.
pub fn test_connection(config: &AiConfig, dry_run: bool) -> Result<AiTestReport> {
    let preview = preview_request(
        config,
        AI_PURPOSE_TEST,
        AI_TEST_SYSTEM_PROMPT,
        AI_TEST_USER_PROMPT,
        true,
    )?;
    let digest = prompt_digest(AI_TEST_SYSTEM_PROMPT, AI_TEST_USER_PROMPT);
    let mut report = AiTestReport {
        schema: AI_REPORT_SCHEMA,
        dry_run,
        sent: false,
        endpoint: preview.endpoint.clone(),
        model: config.model.clone(),
        prompt_digest: digest,
        preview: None,
        ok: None,
        reply: None,
        usage: AiUsage::default(),
        estimated_cost_usd: None,
        notes: Vec::new(),
    };
    if dry_run {
        report.preview = Some(preview);
        report.notes.push(
            "dry run: no request was sent and the credential reference was not resolved"
                .to_string(),
        );
        return Ok(report);
    }
    let mut client = AiClient::new(config)?;
    let completion = client.complete_json(AI_TEST_SYSTEM_PROMPT, AI_TEST_USER_PROMPT)?;
    let reply = completion.json.clone().unwrap_or(serde_json::Value::Null);
    let ok = reply.get("ok").and_then(serde_json::Value::as_bool) == Some(true);
    if !ok {
        report.notes.push(
            "the model replied with JSON that did not include `\"ok\": true`; check the model and endpoint"
                .to_string(),
        );
    }
    report.sent = true;
    report.ok = Some(ok);
    report.reply = Some(reply);
    report.usage = completion.usage;
    report.estimated_cost_usd = completion.estimated_cost_usd;
    Ok(report)
}

// ---------------------------------------------------------------------------
// AI duplicate review (advisory; Trust law)
// ---------------------------------------------------------------------------

/// Default cap on clusters sent to the model per review.
pub const DEFAULT_DUPLICATE_REVIEW_CLUSTERS: usize = 25;
/// Default cap on member paths sent per cluster.
pub const DEFAULT_DUPLICATE_REVIEW_MEMBERS: usize = 8;
/// Default cap on the digest user-prompt size in bytes.
pub const DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES: usize = 64 * 1024;
/// Hard cap accepted for `max_clusters`.
pub const MAX_DUPLICATE_REVIEW_CLUSTERS: usize = 500;
/// Hard cap accepted for `max_members_per_cluster`.
pub const MAX_DUPLICATE_REVIEW_MEMBERS: usize = 100;
/// Lower bound accepted for `max_prompt_bytes`.
pub const MIN_DUPLICATE_REVIEW_PROMPT_BYTES: usize = 1024;
/// Upper bound accepted for `max_prompt_bytes`.
pub const MAX_DUPLICATE_REVIEW_PROMPT_BYTES: usize = 4 * 1024 * 1024;

/// Bounds for one duplicate-review prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiDuplicateReviewOptions {
    pub max_clusters: usize,
    pub max_members_per_cluster: usize,
    pub max_prompt_bytes: usize,
}

impl Default for AiDuplicateReviewOptions {
    fn default() -> Self {
        Self {
            max_clusters: DEFAULT_DUPLICATE_REVIEW_CLUSTERS,
            max_members_per_cluster: DEFAULT_DUPLICATE_REVIEW_MEMBERS,
            max_prompt_bytes: DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES,
        }
    }
}

fn validate_review_options(opts: &AiDuplicateReviewOptions) -> Result<()> {
    if opts.max_clusters == 0 || opts.max_clusters > MAX_DUPLICATE_REVIEW_CLUSTERS {
        return Err(VaultError::InvalidInput(format!(
            "max_clusters must be between 1 and {MAX_DUPLICATE_REVIEW_CLUSTERS} (got {})",
            opts.max_clusters
        )));
    }
    if opts.max_members_per_cluster == 0
        || opts.max_members_per_cluster > MAX_DUPLICATE_REVIEW_MEMBERS
    {
        return Err(VaultError::InvalidInput(format!(
            "max_members_per_cluster must be between 1 and {MAX_DUPLICATE_REVIEW_MEMBERS} (got {})",
            opts.max_members_per_cluster
        )));
    }
    if opts.max_prompt_bytes < MIN_DUPLICATE_REVIEW_PROMPT_BYTES
        || opts.max_prompt_bytes > MAX_DUPLICATE_REVIEW_PROMPT_BYTES
    {
        return Err(VaultError::InvalidInput(format!(
            "max_prompt_bytes must be between {MIN_DUPLICATE_REVIEW_PROMPT_BYTES} and {MAX_DUPLICATE_REVIEW_PROMPT_BYTES}"
        )));
    }
    Ok(())
}

/// System prompt for duplicate review: strict JSON, trust law labels.
pub const DUPLICATE_REVIEW_SYSTEM_PROMPT: &str = "\
You are Limnium's duplicate-review assistant. You receive metadata about duplicate or similar file clusters: cluster ids, kinds (exact, near, perceptual), evidence, policy suggestions, and member paths, sizes, timestamps, and origins. File contents are never sent and must not be assumed.

Trust law: only exact duplicates may be treated as byte-identical. Near and perceptual clusters are similar files that always require human review, so your answer is advisory.

Reply with strict JSON only, no prose and no markdown fences, matching exactly this shape:
{\"clusters\":[{\"id\":\"<cluster id>\",\"keep\":[\"<member path>\"],\"delete\":[\"<member path>\"],\"confidence\":0.0,\"reason\":\"<short reason>\"}]}

Rules:
- Include every provided cluster id exactly once; never invent or repeat a cluster id.
- keep and delete entries must be exact member path strings from that same cluster, copied verbatim; never invent paths.
- keep must be non-empty; keep and delete must be disjoint; do not list the same path twice.
- confidence is a number between 0.0 and 1.0.
- reason is a short non-empty explanation.
- Do not include any other keys.";

/// One member sent to the model inside a cluster digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentMember {
    pub path: String,
    pub size: u64,
}

/// One cluster selected and sent to the model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentCluster {
    pub id: String,
    pub kind: DuplicateKind,
    pub reclaimable_bytes: u64,
    pub members: Vec<SentMember>,
}

/// Deterministic review prompt plus the exact cluster/member universe
/// the response is validated against.
#[derive(Clone, Debug, PartialEq)]
pub struct DuplicateReviewPrompt {
    pub system: String,
    pub user: String,
    pub sent: Vec<SentCluster>,
    pub clusters_in_scan: usize,
    pub clusters_truncated: bool,
    pub members_truncated: bool,
}

#[derive(Clone, Serialize)]
struct DigestMember {
    path: String,
    size: u64,
    modified_ms: u64,
    origin: String,
}

#[derive(Clone, Serialize)]
struct DigestEvidence {
    kind: String,
    detail: String,
}

#[derive(Clone, Serialize)]
struct DigestCluster {
    id: String,
    kind: String,
    auto_selectable: bool,
    reclaimable_bytes: u64,
    suggested_policy: String,
    policy_reason: String,
    suggested_keep: Vec<String>,
    evidence: Vec<DigestEvidence>,
    member_count: usize,
    members_truncated: bool,
    members: Vec<DigestMember>,
}

#[derive(Clone, Serialize)]
struct DuplicateDigest {
    clusters: Vec<DigestCluster>,
}

fn digest_cluster(cluster: &DuplicateCluster, kind: DuplicateKind, limit: usize) -> DigestCluster {
    let members: Vec<DigestMember> = cluster
        .members
        .iter()
        .take(limit)
        .map(|member| DigestMember {
            path: member.path.clone(),
            size: member.size,
            modified_ms: member.modified_ms,
            origin: match &member.origin {
                crate::duplicates::MemberOrigin::Live { .. } => "live".to_string(),
                crate::duplicates::MemberOrigin::Snapshot { seq, .. } => format!("snapshot:{seq}"),
            },
        })
        .collect();
    DigestCluster {
        id: cluster.id.clone(),
        kind: kind.as_str().to_string(),
        auto_selectable: cluster.auto_selectable,
        reclaimable_bytes: cluster.reclaimable_bytes,
        suggested_policy: cluster.suggested_policy.as_str().to_string(),
        policy_reason: cluster.policy_reason.clone(),
        suggested_keep: cluster.suggested_keep.clone(),
        evidence: cluster
            .evidence
            .iter()
            .map(|evidence| DigestEvidence {
                kind: evidence.kind.clone(),
                detail: evidence.detail.clone(),
            })
            .collect(),
        member_count: cluster.members.len(),
        members_truncated: cluster.members.len() > limit,
        members,
    }
}

fn duplicate_user_prompt(entries: &[DigestCluster]) -> Result<String> {
    let digest = DuplicateDigest {
        clusters: entries.to_vec(),
    };
    let json = serde_json::to_string_pretty(&digest)
        .map_err(|error| VaultError::Unavailable(format!("duplicate digest encoding: {error}")))?;
    Ok(format!(
        "Review these duplicate clusters and return the strict JSON object described in the system message.\n\n{json}"
    ))
}

fn kind_rank(kind: DuplicateKind) -> u8 {
    match kind {
        DuplicateKind::Exact => 0,
        DuplicateKind::Near => 1,
        DuplicateKind::Perceptual => 2,
    }
}

/// Select and order bounded clusters deterministically (largest
/// reclaimable first, then kind order exact → near → perceptual, then
/// cluster id) and render the review prompt + validation universe.
pub fn build_duplicate_review_prompt(
    report: &DuplicateReport,
    opts: &AiDuplicateReviewOptions,
) -> Result<DuplicateReviewPrompt> {
    validate_review_options(opts)?;
    let clusters_in_scan =
        report.exact_clusters.len() + report.near_clusters.len() + report.perceptual_clusters.len();
    let mut ordered: Vec<(DuplicateKind, &DuplicateCluster)> = Vec::with_capacity(clusters_in_scan);
    for cluster in &report.exact_clusters {
        ordered.push((DuplicateKind::Exact, cluster));
    }
    for cluster in &report.near_clusters {
        ordered.push((DuplicateKind::Near, cluster));
    }
    for cluster in &report.perceptual_clusters {
        ordered.push((DuplicateKind::Perceptual, cluster));
    }
    ordered.sort_by(|(a_kind, a), (b_kind, b)| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| kind_rank(*a_kind).cmp(&kind_rank(*b_kind)))
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut selected: Vec<DigestCluster> = Vec::new();
    let mut sent: Vec<SentCluster> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut clusters_truncated = false;
    let mut members_truncated = false;
    for (kind, cluster) in ordered {
        if !seen_ids.insert(cluster.id.clone()) {
            continue;
        }
        if cluster.members.is_empty() {
            continue;
        }
        if sent.len() >= opts.max_clusters {
            clusters_truncated = true;
            break;
        }
        let limit = opts.max_members_per_cluster.min(cluster.members.len());
        let mut entry = digest_cluster(cluster, kind, limit);
        let mut entry_truncated = cluster.members.len() > limit;
        let mut chosen: Option<DigestCluster> = None;
        loop {
            let mut trial = selected.clone();
            trial.push(entry.clone());
            let user = duplicate_user_prompt(&trial)?;
            if user.len() <= opts.max_prompt_bytes {
                chosen = Some(entry);
                selected = trial;
                break;
            }
            if entry.members.len() > 1 {
                entry.members.pop();
                entry.members_truncated = true;
                entry_truncated = true;
                continue;
            }
            if selected.is_empty() {
                return Err(VaultError::InvalidInput(format!(
                    "duplicate review prompt budget ({} bytes) is too small for cluster {}",
                    opts.max_prompt_bytes, cluster.id
                )));
            }
            clusters_truncated = true;
            break;
        }
        let Some(chosen) = chosen else {
            break;
        };
        if entry_truncated {
            members_truncated = true;
        }
        sent.push(SentCluster {
            id: chosen.id.clone(),
            kind,
            reclaimable_bytes: chosen.reclaimable_bytes,
            members: chosen
                .members
                .iter()
                .map(|member| SentMember {
                    path: member.path.clone(),
                    size: member.size,
                })
                .collect(),
        });
    }
    let user = duplicate_user_prompt(&selected)?;
    Ok(DuplicateReviewPrompt {
        system: DUPLICATE_REVIEW_SYSTEM_PROMPT.to_string(),
        user,
        sent,
        clusters_in_scan,
        clusters_truncated,
        members_truncated,
    })
}

/// One validated advisory suggestion for a duplicate cluster.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AiDuplicateSuggestion {
    pub cluster_id: String,
    pub kind: DuplicateKind,
    /// `"exact"` for exact-content clusters; `"review_required"` for
    /// near/perceptual clusters (Trust law).
    pub trust: String,
    /// Always `true`: this command never deletes or moves files.
    pub advisory: bool,
    pub keep: Vec<String>,
    pub delete: Vec<String>,
    pub confidence: f64,
    pub reason: String,
    pub reclaimable_bytes: u64,
    /// Sum of the sizes of the cluster's deleted members.
    pub delete_bytes: u64,
}

fn review_error(message: impl Into<String>) -> VaultError {
    VaultError::Unavailable(format!("AI duplicate review: {}", message.into()))
}

fn string_array(value: Option<&serde_json::Value>, field: &str, id: &str) -> Result<Vec<String>> {
    let array = value.and_then(serde_json::Value::as_array).ok_or_else(|| {
        review_error(format!(
            "cluster `{id}` {field} must be an array of strings"
        ))
    })?;
    let mut out = Vec::with_capacity(array.len());
    for item in array {
        let path = item.as_str().ok_or_else(|| {
            review_error(format!("cluster `{id}` {field} entries must be strings"))
        })?;
        out.push(path.to_string());
    }
    Ok(out)
}

fn validate_member_list(
    raw: Vec<String>,
    allowed: &BTreeSet<&str>,
    field: &str,
    id: &str,
) -> Result<Vec<String>> {
    let mut seen = BTreeSet::new();
    for path in &raw {
        if !allowed.contains(path.as_str()) {
            return Err(review_error(format!(
                "cluster `{id}` {field} entry `{path}` is not a member path sent for that cluster"
            )));
        }
        if !seen.insert(path.as_str()) {
            return Err(review_error(format!(
                "cluster `{id}` {field} lists `{path}` more than once"
            )));
        }
    }
    Ok(raw)
}

/// Strictly validate a duplicate-review model response against the
/// exact prompt that was sent. Every sent cluster id must appear
/// exactly once, no unknown ids, keep/delete entries must be sent
/// member paths, keep must be non-empty, keep and delete must be
/// disjoint, and no entry may repeat. Returns suggestions in the sent
/// cluster order.
#[allow(clippy::too_many_lines)]
pub fn validate_duplicate_review_response(
    value: &serde_json::Value,
    prompt: &DuplicateReviewPrompt,
) -> Result<Vec<AiDuplicateSuggestion>> {
    const KEYS: [&str; 5] = ["id", "keep", "delete", "confidence", "reason"];
    let object = value
        .as_object()
        .ok_or_else(|| review_error("response must be a JSON object"))?;
    for key in object.keys() {
        if key != "clusters" {
            return Err(review_error(format!("unexpected top-level key `{key}`")));
        }
    }
    let clusters = object
        .get("clusters")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| review_error("response must carry a `clusters` array"))?;
    let sent_by_id: BTreeMap<&str, &SentCluster> =
        prompt.sent.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut checked: BTreeMap<String, (Vec<String>, Vec<String>, f64, String)> = BTreeMap::new();
    for (index, item) in clusters.iter().enumerate() {
        let entry = item
            .as_object()
            .ok_or_else(|| review_error(format!("clusters[{index}] must be an object")))?;
        for key in entry.keys() {
            if !KEYS.contains(&key.as_str()) {
                return Err(review_error(format!(
                    "clusters[{index}] has unexpected key `{key}`"
                )));
            }
        }
        for key in KEYS {
            if !entry.contains_key(key) {
                return Err(review_error(format!(
                    "clusters[{index}] is missing `{key}`"
                )));
            }
        }
        let id = entry
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| review_error(format!("clusters[{index}].id must be a string")))?
            .to_string();
        let sent = sent_by_id
            .get(id.as_str())
            .ok_or_else(|| review_error(format!("unknown cluster id `{id}`")))?;
        if checked.contains_key(&id) {
            return Err(review_error(format!(
                "cluster id `{id}` appears more than once"
            )));
        }
        let keep = string_array(entry.get("keep"), "keep", &id)?;
        let delete = string_array(entry.get("delete"), "delete", &id)?;
        let allowed: BTreeSet<&str> = sent.members.iter().map(|m| m.path.as_str()).collect();
        let keep = validate_member_list(keep, &allowed, "keep", &id)?;
        let delete = validate_member_list(delete, &allowed, "delete", &id)?;
        if keep.is_empty() {
            return Err(review_error(format!(
                "cluster `{id}` keep list must not be empty"
            )));
        }
        for path in &delete {
            if keep.iter().any(|kept| kept == path) {
                return Err(review_error(format!(
                    "cluster `{id}` lists `{path}` in both keep and delete"
                )));
            }
        }
        let confidence = entry
            .get("confidence")
            .and_then(serde_json::Value::as_f64)
            .ok_or_else(|| review_error(format!("cluster `{id}` confidence must be a number")))?;
        if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
            return Err(review_error(format!(
                "cluster `{id}` confidence {confidence} must be between 0.0 and 1.0"
            )));
        }
        let reason = entry
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| review_error(format!("cluster `{id}` reason must be a string")))?
            .trim()
            .to_string();
        if reason.is_empty() {
            return Err(review_error(format!(
                "cluster `{id}` reason must not be empty"
            )));
        }
        checked.insert(id, (keep, delete, confidence, reason));
    }
    let missing: Vec<&str> = prompt
        .sent
        .iter()
        .filter(|cluster| !checked.contains_key(&cluster.id))
        .map(|cluster| cluster.id.as_str())
        .collect();
    if !missing.is_empty() {
        return Err(review_error(format!(
            "response is missing cluster id(s): {}",
            missing.join(", ")
        )));
    }
    let mut suggestions = Vec::with_capacity(prompt.sent.len());
    for sent in &prompt.sent {
        let (keep, delete, confidence, reason) = checked
            .remove(&sent.id)
            .ok_or_else(|| review_error(format!("response is missing cluster id `{}`", sent.id)))?;
        let sizes: BTreeMap<&str, u64> = sent
            .members
            .iter()
            .map(|member| (member.path.as_str(), member.size))
            .collect();
        let delete_bytes = delete
            .iter()
            .filter_map(|path| sizes.get(path.as_str()).copied())
            .fold(0u64, u64::saturating_add);
        let trust = if sent.kind == DuplicateKind::Exact {
            "exact"
        } else {
            "review_required"
        };
        suggestions.push(AiDuplicateSuggestion {
            cluster_id: sent.id.clone(),
            kind: sent.kind,
            trust: trust.to_string(),
            advisory: true,
            keep,
            delete,
            confidence,
            reason,
            reclaimable_bytes: sent.reclaimable_bytes,
            delete_bytes,
        });
    }
    Ok(suggestions)
}

/// Full report of a duplicate review (or its `--dry-run` preview).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct AiDuplicateReviewReport {
    pub schema: u32,
    pub dry_run: bool,
    pub sent: bool,
    pub endpoint: String,
    pub model: String,
    pub prompt_digest: String,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub exact_clusters: usize,
    pub near_clusters: usize,
    pub perceptual_clusters: usize,
    pub clusters_in_scan: usize,
    pub clusters_sent: usize,
    pub clusters_truncated: bool,
    pub members_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<AiRequestPreview>,
    pub usage: AiUsage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost_usd: Option<f64>,
    #[serde(default)]
    pub suggestions: Vec<AiDuplicateSuggestion>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Review duplicate clusters with the configured model. The scan
/// itself is a pure read done by the caller; this function sends only
/// cluster metadata (paths, sizes, timestamps, evidence — never file
/// contents) and returns strictly validated advisory suggestions.
/// Nothing is deleted or moved.
pub fn review_duplicates(
    config: &AiConfig,
    report: &DuplicateReport,
    opts: &AiDuplicateReviewOptions,
    dry_run: bool,
) -> Result<AiDuplicateReviewReport> {
    let prompt = build_duplicate_review_prompt(report, opts)?;
    let digest = prompt_digest(&prompt.system, &prompt.user);
    let mut out = AiDuplicateReviewReport {
        schema: AI_REPORT_SCHEMA,
        dry_run,
        sent: false,
        endpoint: redact_endpoint(&config.endpoint),
        model: config.model.clone(),
        prompt_digest: digest,
        files_scanned: report.files_scanned,
        bytes_scanned: report.bytes_scanned,
        exact_clusters: report.exact_clusters.len(),
        near_clusters: report.near_clusters.len(),
        perceptual_clusters: report.perceptual_clusters.len(),
        clusters_in_scan: prompt.clusters_in_scan,
        clusters_sent: prompt.sent.len(),
        clusters_truncated: prompt.clusters_truncated,
        members_truncated: prompt.members_truncated,
        preview: None,
        usage: AiUsage::default(),
        estimated_cost_usd: None,
        suggestions: Vec::new(),
        notes: Vec::new(),
    };
    if prompt.sent.is_empty() {
        out.notes
            .push("no duplicate clusters to review; nothing was sent to the model".to_string());
        return Ok(out);
    }
    let preview = preview_request(
        config,
        AI_PURPOSE_DUPLICATES,
        &prompt.system,
        &prompt.user,
        true,
    )?;
    if dry_run {
        out.preview = Some(preview);
        out.notes.push(
            "dry run: no request was sent; file paths and metadata are the full prompt scope (file contents are never included)"
                .to_string(),
        );
        return Ok(out);
    }
    let mut client = AiClient::new(config)?;
    let completion = client.complete_json(&prompt.system, &prompt.user)?;
    let value = completion
        .json
        .as_ref()
        .ok_or_else(|| review_error("completion did not carry parsed JSON"))?;
    let suggestions = validate_duplicate_review_response(value, &prompt)?;
    out.sent = true;
    out.endpoint = preview.endpoint;
    out.usage = completion.usage;
    out.estimated_cost_usd = completion.estimated_cost_usd;
    out.suggestions = suggestions;
    out.notes.push(
        "advisory suggestions only: this command never deletes files; exact clusters feed the existing confirmed cleanup plan workflow and similar clusters require manual review (Trust law)"
            .to_string(),
    );
    if prompt.clusters_truncated {
        out.notes.push(format!(
            "only the {}/{} largest-reclaimable clusters were sent (max_clusters={})",
            prompt.sent.len(),
            prompt.clusters_in_scan,
            opts.max_clusters
        ));
    }
    if prompt.members_truncated {
        out.notes.push(format!(
            "at least one cluster was sent with fewer than all members (max_members_per_cluster={})",
            opts.max_members_per_cluster
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Read-only Q&A context and prompt
// ---------------------------------------------------------------------------

/// Maximum snapshot rows included in vault Q&A context.
pub const ASK_MAX_SNAPSHOT_ROWS: usize = 10;
/// Maximum top-directory rows included in space Q&A context.
pub const ASK_MAX_SPACE_DIRS: usize = 5;
/// Maximum largest-file rows included in space Q&A context.
pub const ASK_MAX_SPACE_FILES: usize = 5;
/// Maximum question length in characters.
pub const ASK_MAX_QUESTION_CHARS: usize = 8_000;
/// Maximum serialized context size in bytes after deterministic trimming.
pub const ASK_MAX_CONTEXT_BYTES: usize = 16 * 1024;

/// System prompt for read-only vault Q&A.
pub const ASK_SYSTEM_PROMPT: &str = "\
You are Limnium's read-only vault assistant. Answer the user's question using only the Limnium context provided in the user message (vault and space-scan summaries). File contents are never provided and must not be assumed; do not claim to have read any file. If the context is insufficient to answer, say so. Be concise. Do not recommend destructive actions without explicit review.";

/// One snapshot summary row in vault Q&A context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskSnapshotRow {
    pub seq: u64,
    pub tag: String,
    pub source: String,
    pub created_ms: u64,
    pub logical_bytes: u64,
    pub regular_files: u64,
}

/// Deterministic vault summary sent as Q&A context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskVaultContext {
    pub dir: String,
    pub snapshots: usize,
    pub slabs: usize,
    pub slab_bytes: u64,
    pub pending_reclaim_bytes: u64,
    pub tombstones: usize,
    pub hot_bytes: u64,
    pub warm_bytes: u64,
    pub cold_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<AskSnapshotRow>,
    #[serde(default)]
    pub snapshot_rows: Vec<AskSnapshotRow>,
}

/// One top-directory row in space Q&A context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskSpaceDirRow {
    pub path: String,
    pub logical_bytes: u64,
    pub files: u64,
}

/// One largest-file row in space Q&A context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskSpaceFileRow {
    pub path: String,
    pub size: u64,
}

/// Deterministic space-scan summary sent as Q&A context (metadata only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskSpaceContext {
    pub root: String,
    pub logical_bytes: u64,
    pub unique_bytes: u64,
    pub allocated_bytes: u64,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub hardlink_duplicates: u64,
    pub hardlink_saved_bytes: u64,
    pub truncated: bool,
    pub depth_limited: bool,
    #[serde(default)]
    pub top_directories: Vec<AskSpaceDirRow>,
    #[serde(default)]
    pub largest_files: Vec<AskSpaceFileRow>,
}

/// Context bundle for read-only Q&A.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<AskVaultContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<AskSpaceContext>,
}

impl AskContext {
    /// No context sources.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vault.is_none() && self.space.is_none()
    }

    /// Stable source labels for reports (`vault`, `space:<root>`).
    #[must_use]
    pub fn sources(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.vault.is_some() {
            out.push("vault".to_string());
        }
        if let Some(space) = &self.space {
            out.push(format!("space:{}", space.root));
        }
        out
    }
}

fn snapshot_row(entry: &SnapshotEntry) -> AskSnapshotRow {
    AskSnapshotRow {
        seq: entry.seq,
        tag: entry.tag.clone(),
        source: entry.source.clone(),
        created_ms: entry.created_ms,
        logical_bytes: entry.logical_bytes,
        regular_files: entry.regular_files,
    }
}

/// Build vault Q&A context from a status report and snapshot list
/// (bounded to the latest [`ASK_MAX_SNAPSHOT_ROWS`] snapshots).
#[must_use]
pub fn ask_vault_context(
    status: &VaultStatusReport,
    snapshots: &[SnapshotEntry],
) -> AskVaultContext {
    let mut ordered: Vec<&SnapshotEntry> = snapshots.iter().collect();
    ordered.sort_by_key(|entry| entry.seq);
    let start = ordered.len().saturating_sub(ASK_MAX_SNAPSHOT_ROWS);
    let snapshot_rows = ordered[start..]
        .iter()
        .map(|entry| snapshot_row(entry))
        .collect();
    AskVaultContext {
        dir: status.dir.clone(),
        snapshots: status.snapshots,
        slabs: status.slabs,
        slab_bytes: status.slab_bytes,
        pending_reclaim_bytes: status.pending_reclaim_bytes,
        tombstones: status.tombstones,
        hot_bytes: status.hot_bytes,
        warm_bytes: status.warm_bytes,
        cold_bytes: status.cold_bytes,
        latest: status.latest.as_ref().map(snapshot_row),
        snapshot_rows,
    }
}

/// Build space-scan Q&A context (bounded top-directory and largest-file rows).
#[must_use]
pub fn ask_space_context(report: &SpaceScanReport) -> AskSpaceContext {
    AskSpaceContext {
        root: report.root.clone(),
        logical_bytes: report.logical_bytes,
        unique_bytes: report.unique_bytes,
        allocated_bytes: report.allocated_bytes,
        files: report.files,
        dirs: report.dirs,
        symlinks: report.symlinks,
        hardlink_duplicates: report.hardlink_duplicates,
        hardlink_saved_bytes: report.hardlink_saved_bytes,
        truncated: report.truncated,
        depth_limited: report.depth_limited,
        top_directories: report
            .top_directories
            .iter()
            .take(ASK_MAX_SPACE_DIRS)
            .map(|node| AskSpaceDirRow {
                path: node.path.clone(),
                logical_bytes: node.logical_bytes,
                files: node.files,
            })
            .collect(),
        largest_files: report
            .largest_files
            .iter()
            .take(ASK_MAX_SPACE_FILES)
            .map(|file| AskSpaceFileRow {
                path: file.path.clone(),
                size: file.size,
            })
            .collect(),
    }
}

/// Deterministic Q&A prompt plus context metadata. `history_turns` is
/// the number of kept prior history turns that bracket the system and
/// current user messages in the message sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskPrompt {
    pub system: String,
    pub user: String,
    pub context_included: bool,
    pub context_bytes: usize,
    pub context_digest: Option<String>,
    pub context_sources: Vec<String>,
    pub history_turns: usize,
}

fn serialize_context(context: &AskContext) -> Result<String> {
    serde_json::to_string_pretty(context)
        .map_err(|error| VaultError::Unavailable(format!("AI ask context encoding: {error}")))
}

fn bounded_context(context: &AskContext) -> Result<(AskContext, String)> {
    let mut trimmed = context.clone();
    loop {
        let json = serialize_context(&trimmed)?;
        if json.len() <= ASK_MAX_CONTEXT_BYTES {
            return Ok((trimmed, json));
        }
        if let Some(vault) = trimmed.vault.as_mut() {
            if !vault.snapshot_rows.is_empty() {
                vault.snapshot_rows.remove(0);
                continue;
            }
        }
        if let Some(space) = trimmed.space.as_mut() {
            if !space.top_directories.is_empty() {
                space.top_directories.pop();
                continue;
            }
            if !space.largest_files.is_empty() {
                space.largest_files.pop();
                continue;
            }
        }
        return Err(VaultError::InvalidInput(format!(
            "AI ask context is too large (over {ASK_MAX_CONTEXT_BYTES} bytes) even after deterministic trimming"
        )));
    }
}

/// Build the deterministic read-only Q&A prompt for `question` plus
/// the bounded context (never file contents). The context is trimmed
/// deterministically when it exceeds [`ASK_MAX_CONTEXT_BYTES`].
pub fn build_ask_prompt(question: &str, context: &AskContext) -> Result<AskPrompt> {
    Ok(build_ask_prompt_inner(question, context, &[])?.0)
}

/// Same as [`build_ask_prompt`] with bounded prior conversation
/// history: the message sequence becomes system, then for each kept
/// turn a user message (`Question: <question>`) and an assistant
/// message (the answer), then the current user message (unchanged
/// format including context). History is validated and bounded by
/// [`bound_ask_history`].
pub fn build_ask_prompt_with_history(
    question: &str,
    context: &AskContext,
    history: &[AskHistoryTurn],
) -> Result<AskPrompt> {
    Ok(build_ask_prompt_inner(question, context, history)?.0)
}

fn build_ask_prompt_inner(
    question: &str,
    context: &AskContext,
    history: &[AskHistoryTurn],
) -> Result<(AskPrompt, Vec<AskHistoryTurn>)> {
    let question = question.trim();
    if question.is_empty() {
        return Err(VaultError::InvalidInput(
            "AI ask needs a question".to_string(),
        ));
    }
    if question.chars().count() > ASK_MAX_QUESTION_CHARS {
        return Err(VaultError::InvalidInput(format!(
            "AI ask question is too long ({} characters; max {ASK_MAX_QUESTION_CHARS})",
            question.chars().count()
        )));
    }
    let kept_history = bound_ask_history(history)?;
    let sources = context.sources();
    if context.is_empty() {
        return Ok((
            AskPrompt {
                system: ASK_SYSTEM_PROMPT.to_string(),
                user: format!("Question: {question}"),
                context_included: false,
                context_bytes: 0,
                context_digest: None,
                context_sources: sources,
                history_turns: kept_history.len(),
            },
            kept_history,
        ));
    }
    let (_, json) = bounded_context(context)?;
    let user = format!(
        "Question: {question}\n\nLimnium context (JSON, deterministic summary; file contents are never included):\n{json}\n\nAnswer the question using only this context."
    );
    Ok((
        AskPrompt {
            system: ASK_SYSTEM_PROMPT.to_string(),
            user,
            context_included: true,
            context_bytes: json.len(),
            context_digest: Some(sha256_hex(json.as_bytes())),
            context_sources: sources,
            history_turns: kept_history.len(),
        },
        kept_history,
    ))
}

/// One bounded metadata record of a read-only tool call requested by
/// the model (name, canonical-arguments digest, result byte size, and
/// an optional bounded error). Never carries secrets or file contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiToolCallRecord {
    pub name: String,
    pub arguments_digest: String,
    pub result_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Options for a read-only Q&A call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AskOptions {
    /// Prior turns (validated and bounded by [`bound_ask_history`]).
    pub history: Vec<AskHistoryTurn>,
    /// Enable the bounded read-only metadata tool loop. A live call
    /// requires `max_requests_per_call >= 2`.
    pub tools: bool,
    /// Request a streamed SSE response and forward deltas to the
    /// callback. Combines with `tools`: each tool-loop round is streamed
    /// and streamed `tool_calls` chunks are accumulated into the shared
    /// bounded read-only tool loop.
    pub stream: bool,
}

/// Result of `limnium ai ask` (or its dry run).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct AiAskReport {
    pub schema: u32,
    pub dry_run: bool,
    pub sent: bool,
    pub endpoint: String,
    pub model: String,
    pub prompt_digest: String,
    pub question: String,
    pub context_included: bool,
    pub context_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_digest: Option<String>,
    #[serde(default)]
    pub context_sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<AiRequestPreview>,
    pub usage: AiUsage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost_usd: Option<f64>,
    pub answer: String,
    #[serde(default)]
    pub notes: Vec<String>,
    /// Number of kept prior history turns included in the prompt
    /// (omitted from JSON when zero).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub history_turns: usize,
    /// Bounded metadata trace of read-only tool calls made during the
    /// call (omitted from JSON when empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<AiToolCallRecord>,
    /// Whether the response was consumed as a streamed SSE reply.
    #[serde(default)]
    pub streamed: bool,
}

// ---------------------------------------------------------------------------
// Bounded read-only metadata tools
// ---------------------------------------------------------------------------

const ASK_TOOL_DEFAULT_LIMIT: usize = 20;
const ASK_TOOL_MAX_LIMIT: usize = 50;

fn ask_tool_specs(vault_tools: bool) -> Vec<ToolSpec> {
    let mut specs = vec![
        ToolSpec {
            kind: "function",
            function: ToolSpecFunction {
                name: "find_snapshots",
                description: "Filter the bounded vault snapshot summary rows already present in the Q&A context. Returns deterministic JSON {rows:[{seq,tag,source,created_ms,logical_bytes,regular_files}],total,truncated} with rows ordered by seq ascending. Reads only the bounded metadata context; never file contents.",
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "case-insensitive substring matched against snapshot tag or source"},
                        "tag": {"type": "string", "description": "exact snapshot tag"},
                        "source": {"type": "string", "description": "exact snapshot source"},
                        "from_seq": {"type": "integer", "minimum": 0, "description": "inclusive minimum snapshot seq"},
                        "to_seq": {"type": "integer", "minimum": 0, "description": "inclusive maximum snapshot seq"},
                        "min_bytes": {"type": "integer", "minimum": 0, "description": "inclusive minimum logical_bytes"},
                        "max_bytes": {"type": "integer", "minimum": 0, "description": "inclusive maximum logical_bytes"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20}
                    },
                    "additionalProperties": false
                }),
            },
        },
        ToolSpec {
            kind: "function",
            function: ToolSpecFunction {
                name: "list_space_directories",
                description: "Filter the bounded top-directory rows of the space-scan context by optional path substring and minimum logical bytes, preserving the deterministic context order. Returns JSON {rows:[{path,logical_bytes,files}],total,truncated}.",
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "case-insensitive substring matched against the directory path"},
                        "min_bytes": {"type": "integer", "minimum": 0, "description": "inclusive minimum logical_bytes"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20}
                    },
                    "additionalProperties": false
                }),
            },
        },
        ToolSpec {
            kind: "function",
            function: ToolSpecFunction {
                name: "list_largest_files",
                description: "Filter the bounded largest-file rows of the space-scan context by optional path substring and minimum size, preserving the deterministic context order. Returns JSON {rows:[{path,size}],total,truncated}.",
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "case-insensitive substring matched against the file path"},
                        "min_bytes": {"type": "integer", "minimum": 0, "description": "inclusive minimum size in bytes"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20}
                    },
                    "additionalProperties": false
                }),
            },
        },
        ToolSpec {
            kind: "function",
            function: ToolSpecFunction {
                name: "context_overview",
                description: "Summarize the bounded vault and space metadata context (counts and byte totals only). Takes no arguments; returns JSON {vault,space} with null for a missing source.",
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
        },
    ];
    if vault_tools {
        specs.extend(ask_vault_tool_specs());
    }
    specs
}

fn ask_vault_tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            kind: "function",
            function: ToolSpecFunction {
                name: "search_files",
                description: "Read-only filename/path/metadata search across vault snapshots (`limnium find` semantics; never reads file contents). Honors configured exclusions and classification policy. Returns deterministic JSON {query,snapshots_scanned,total_hits,returned,truncated,rows:[{path,name,kind,size,source,first_seq,first_seen_ms,last_seq,last_seen_ms,snapshot_count,change,previous_size,delta_bytes,matched}]} ordered by score then path, capped by limit (default 10, max 25).",
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "case-insensitive filename/path/metadata query; `*`/`?` globs apply to filename/path matching"},
                        "source": {"type": "string", "description": "snapshot source path prefix or glob"},
                        "tag": {"type": "string", "description": "exact snapshot tag"},
                        "path": {"type": "string", "description": "snapshot path prefix or glob matched against the relative path"},
                        "extension": {"type": "string", "description": "final extension filter without the dot"},
                        "from_seq": {"type": "integer", "minimum": 0, "description": "inclusive minimum snapshot seq"},
                        "to_seq": {"type": "integer", "minimum": 0, "description": "inclusive maximum snapshot seq"},
                        "min_bytes": {"type": "integer", "minimum": 0, "description": "inclusive minimum entry size in bytes"},
                        "max_bytes": {"type": "integer", "minimum": 0, "description": "inclusive maximum entry size in bytes"},
                        "kind": {"type": "string", "enum": ["file", "dir"], "description": "entry kind filter"},
                        "classification": {"type": "array", "items": {"type": "string"}, "maxItems": 8, "description": "optional classification category/rule filter"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 25, "default": 10}
                    },
                    "required": ["query"],
                    "additionalProperties": false
                }),
            },
        },
        ToolSpec {
            kind: "function",
            function: ToolSpecFunction {
                name: "file_versions",
                description: "Read-only version runs for one snapshot-relative path across snapshots (`limnium versions` semantics; metadata only, never reads file contents). Returns the most recent `limit` runs in deterministic report order as JSON {path,snapshots_scanned,total_versions,returned,truncated,versions:[{source,kind,size,first_seq,first_seen_ms,last_seq,last_seen_ms,snapshot_count,change,previous_size,delta_bytes}]}. Unknown paths return a deterministic tool error.",
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "snapshot-relative path (for example `docs/report.pdf`)"},
                        "source": {"type": "string", "description": "snapshot source path prefix or glob"},
                        "tag": {"type": "string", "description": "exact snapshot tag"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 25, "default": 10}
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }),
            },
        },
        ToolSpec {
            kind: "function",
            function: ToolSpecFunction {
                name: "snapshot_diff",
                description: "Read-only manifest-only diff between two distinct snapshots (`limnium diff` semantics; zero slab reads). Returns deterministic JSON {from_seq,to_seq,path,added,removed,changed,delta_bytes,total_entries,returned,truncated,entries:[{path,change,kind,old_size,new_size,delta_bytes,content_changed,metadata_changed}]} with at most `limit` entries (first in path order); summary counts cover the full diff.",
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "from_seq": {"type": "integer", "minimum": 1, "description": "base snapshot seq"},
                        "to_seq": {"type": "integer", "minimum": 1, "description": "target snapshot seq (must differ from from_seq)"},
                        "path": {"type": "string", "description": "optional snapshot-relative subtree path"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 25, "default": 10}
                    },
                    "required": ["from_seq", "to_seq"],
                    "additionalProperties": false
                }),
            },
        },
        ToolSpec {
            kind: "function",
            function: ToolSpecFunction {
                name: "restore_preview",
                description: "Read-only restore preview for a snapshot seq and optional path: computes the projected retrieval-cost estimate without retrieving, restoring, or writing anything (`executed` is always false). Returns deterministic JSON {executed:false,snapshot,path,slabs,drops,estimate:{bytes,requests,total_usd,lines:[{tier,slabs,bytes,requests,usd}]},planned_command,note}. Never executes a restore.",
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "seq": {"type": "integer", "minimum": 1, "description": "snapshot sequence number"},
                        "path": {"type": "string", "description": "optional snapshot-relative file or subtree path"}
                    },
                    "required": ["seq"],
                    "additionalProperties": false
                }),
            },
        },
    ]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindSnapshotsArgs {
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    from_seq: Option<u64>,
    #[serde(default)]
    to_seq: Option<u64>,
    #[serde(default)]
    min_bytes: Option<u64>,
    #[serde(default)]
    max_bytes: Option<u64>,
    #[serde(default)]
    limit: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListSpaceArgs {
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    min_bytes: Option<u64>,
    #[serde(default)]
    limit: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyToolArgs {}

fn parse_tool_args<T: serde::de::DeserializeOwned>(
    name: &str,
    raw: &str,
) -> std::result::Result<T, String> {
    let text = if raw.trim().is_empty() { "{}" } else { raw };
    serde_json::from_str::<T>(text)
        .map_err(|error| format!("invalid arguments for {name}: {error}"))
}

fn resolve_tool_limit(name: &str, limit: Option<u64>) -> std::result::Result<usize, String> {
    let value = limit.unwrap_or(ASK_TOOL_DEFAULT_LIMIT as u64);
    if !(1..=ASK_TOOL_MAX_LIMIT as u64).contains(&value) {
        return Err(format!(
            "invalid arguments for {name}: limit must be between 1 and {ASK_TOOL_MAX_LIMIT} (got {value})"
        ));
    }
    Ok(value as usize)
}

// ---------------------------------------------------------------------------
// Vault-backed read-only version-aware tools (#330)
// ---------------------------------------------------------------------------

/// Names of the vault-backed, read-only, version-aware assistant tools.
pub const ASK_VAULT_TOOL_NAMES: [&str; 4] = [
    "search_files",
    "file_versions",
    "snapshot_diff",
    "restore_preview",
];

/// Default row cap for a vault-backed tool result.
const ASK_VAULT_TOOL_DEFAULT_LIMIT: usize = 10;
/// Hard row cap accepted for a vault-backed tool result.
const ASK_VAULT_TOOL_MAX_LIMIT: usize = 25;
/// Hard byte cap for one vault-backed tool JSON payload. Oversized results
/// drop trailing rows deterministically and set `truncated`.
pub const ASK_VAULT_TOOL_MAX_RESULT_BYTES: usize = 32 * 1024;
const ASK_VAULT_TOOL_MAX_QUERY_CHARS: usize = 256;
const ASK_VAULT_TOOL_MAX_FILTER_CHARS: usize = 256;
const ASK_VAULT_TOOL_MAX_PATH_CHARS: usize = 1024;
const ASK_VAULT_TOOL_MAX_CLASSIFICATION: usize = 8;
const ASK_VAULT_TOOL_MAX_CLASSIFICATION_CHARS: usize = 64;

/// True when `name` is one of the vault-backed assistant tools.
#[must_use]
pub fn is_ask_vault_tool(name: &str) -> bool {
    ASK_VAULT_TOOL_NAMES.contains(&name)
}

/// Optional read-only policy applied to the vault-backed assistant tools:
/// the daemon's configured exclusions are merged into `search_files`
/// exactly like the governed MCP server does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AskVaultToolPolicy {
    /// Path patterns (prefix or glob) excluded from `search_files`.
    pub exclude: Vec<String>,
    /// Inclusive minimum entry size applied to `search_files`.
    pub min_size: Option<u64>,
    /// Inclusive maximum entry size applied to `search_files`.
    pub max_size: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchFilesArgs {
    query: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    extension: Option<String>,
    #[serde(default)]
    from_seq: Option<u64>,
    #[serde(default)]
    to_seq: Option<u64>,
    #[serde(default)]
    min_bytes: Option<u64>,
    #[serde(default)]
    max_bytes: Option<u64>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    classification: Vec<String>,
    #[serde(default)]
    limit: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileVersionsArgs {
    path: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotDiffArgs {
    from_seq: u64,
    to_seq: u64,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestorePreviewArgs {
    seq: u64,
    #[serde(default)]
    path: Option<String>,
}

fn resolve_vault_tool_limit(name: &str, limit: Option<u64>) -> std::result::Result<usize, String> {
    let value = limit.unwrap_or(ASK_VAULT_TOOL_DEFAULT_LIMIT as u64);
    if !(1..=ASK_VAULT_TOOL_MAX_LIMIT as u64).contains(&value) {
        return Err(format!(
            "invalid arguments for {name}: limit must be between 1 and {ASK_VAULT_TOOL_MAX_LIMIT} (got {value})"
        ));
    }
    Ok(value as usize)
}

fn validate_ask_tool_string(
    name: &str,
    field: &str,
    value: &str,
    max_chars: usize,
) -> std::result::Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "invalid arguments for {name}: {field} must not be empty"
        ));
    }
    if trimmed.chars().count() > max_chars {
        return Err(format!(
            "invalid arguments for {name}: {field} is too long (max {max_chars} characters)"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_optional_ask_tool_string(
    name: &str,
    field: &str,
    value: Option<String>,
    max_chars: usize,
) -> std::result::Result<Option<String>, String> {
    value
        .map(|text| validate_ask_tool_string(name, field, &text, max_chars))
        .transpose()
}

fn ask_tool_kind_label(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Dir => "dir",
        NodeKind::File => "file",
        NodeKind::Group => "group",
    }
}

fn shell_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

#[derive(Serialize)]
struct AskSearchFileRow {
    path: String,
    name: String,
    kind: &'static str,
    size: u64,
    source: String,
    first_seq: u64,
    first_seen_ms: u64,
    last_seq: u64,
    last_seen_ms: u64,
    snapshot_count: u64,
    change: SearchChange,
    previous_size: Option<u64>,
    delta_bytes: i64,
    matched: Vec<MatchField>,
}

#[derive(Serialize)]
struct AskSearchFilesPayload<'a> {
    query: &'a str,
    snapshots_scanned: usize,
    total_hits: usize,
    returned: usize,
    truncated: bool,
    rows: &'a [AskSearchFileRow],
}

#[allow(clippy::too_many_lines)]
fn tool_search_files(
    vault: &mut Vault,
    raw: &str,
    policy: &AskVaultToolPolicy,
) -> std::result::Result<String, String> {
    let args: SearchFilesArgs = parse_tool_args("search_files", raw)?;
    let limit = resolve_vault_tool_limit("search_files", args.limit)?;
    let query_text = validate_ask_tool_string(
        "search_files",
        "query",
        &args.query,
        ASK_VAULT_TOOL_MAX_QUERY_CHARS,
    )?;
    let source = validate_optional_ask_tool_string(
        "search_files",
        "source",
        args.source,
        ASK_VAULT_TOOL_MAX_FILTER_CHARS,
    )?;
    let tag = validate_optional_ask_tool_string(
        "search_files",
        "tag",
        args.tag,
        ASK_VAULT_TOOL_MAX_FILTER_CHARS,
    )?;
    let path = validate_optional_ask_tool_string(
        "search_files",
        "path",
        args.path,
        ASK_VAULT_TOOL_MAX_PATH_CHARS,
    )?;
    let extension = validate_optional_ask_tool_string(
        "search_files",
        "extension",
        args.extension,
        ASK_VAULT_TOOL_MAX_FILTER_CHARS,
    )?;
    let kind = match args.kind.as_deref() {
        None => None,
        Some("file") => Some(SearchKind::File),
        Some("dir") => Some(SearchKind::Dir),
        Some(other) => {
            return Err(format!(
                "invalid arguments for search_files: kind must be \"file\" or \"dir\" (got `{}`)",
                snippet(other, 32)
            ));
        }
    };
    if args.classification.len() > ASK_VAULT_TOOL_MAX_CLASSIFICATION {
        return Err(format!(
            "invalid arguments for search_files: classification accepts at most {ASK_VAULT_TOOL_MAX_CLASSIFICATION} entries"
        ));
    }
    let mut classification = Vec::with_capacity(args.classification.len());
    for entry in &args.classification {
        classification.push(validate_ask_tool_string(
            "search_files",
            "classification",
            entry,
            ASK_VAULT_TOOL_MAX_CLASSIFICATION_CHARS,
        )?);
    }
    let min_size = match (args.min_bytes, policy.min_size) {
        (Some(requested), Some(configured)) => Some(requested.max(configured)),
        (Some(requested), None) => Some(requested),
        (None, configured) => configured,
    };
    let max_size = match (args.max_bytes, policy.max_size) {
        (Some(requested), Some(configured)) => Some(requested.min(configured)),
        (Some(requested), None) => Some(requested),
        (None, configured) => configured,
    };
    let query = SearchQuery {
        query: query_text,
        source,
        tag,
        seq_from: args.from_seq,
        seq_to: args.to_seq,
        min_size,
        max_size,
        kind,
        extension,
        path,
        metadata: false,
        content: false,
        semantic: false,
        include_secrets: false,
        classification,
        exclude: policy.exclude.clone(),
        limit: Some(limit),
        ..SearchQuery::default()
    };
    let report = vault.search(&query).map_err(|error| format!("{error}"))?;
    let mut rows: Vec<AskSearchFileRow> = report
        .hits
        .iter()
        .map(|hit| AskSearchFileRow {
            path: hit.path.clone(),
            name: hit.name.clone(),
            kind: ask_tool_kind_label(hit.kind),
            size: hit.size,
            source: hit.source.clone(),
            first_seq: hit.first_seq,
            first_seen_ms: hit.first_seen_ms,
            last_seq: hit.last_seq,
            last_seen_ms: hit.last_seen_ms,
            snapshot_count: hit.snapshot_count,
            change: hit.change,
            previous_size: hit.previous_size,
            delta_bytes: hit.delta_bytes,
            matched: hit.matched.clone(),
        })
        .collect();
    let total_hits = report.total_hits.max(rows.len());
    loop {
        let encoded = {
            let payload = AskSearchFilesPayload {
                query: &report.query,
                snapshots_scanned: report.snapshots_scanned,
                total_hits,
                returned: rows.len(),
                truncated: report.truncated || rows.len() < total_hits,
                rows: &rows,
            };
            encode_tool_payload(&payload)?
        };
        if encoded.len() <= ASK_VAULT_TOOL_MAX_RESULT_BYTES || rows.is_empty() {
            return Ok(encoded);
        }
        rows.pop();
    }
}

#[derive(Serialize)]
struct AskFileVersionRow {
    source: String,
    kind: &'static str,
    size: u64,
    first_seq: u64,
    first_seen_ms: u64,
    last_seq: u64,
    last_seen_ms: u64,
    snapshot_count: u64,
    change: SearchChange,
    previous_size: Option<u64>,
    delta_bytes: i64,
}

#[derive(Serialize)]
struct AskFileVersionsPayload<'a> {
    path: &'a str,
    snapshots_scanned: usize,
    total_versions: usize,
    returned: usize,
    truncated: bool,
    versions: &'a [AskFileVersionRow],
}

fn tool_file_versions(vault: &mut Vault, raw: &str) -> std::result::Result<String, String> {
    let args: FileVersionsArgs = parse_tool_args("file_versions", raw)?;
    let limit = resolve_vault_tool_limit("file_versions", args.limit)?;
    let path = validate_ask_tool_string(
        "file_versions",
        "path",
        &args.path,
        ASK_VAULT_TOOL_MAX_PATH_CHARS,
    )?;
    let source = validate_optional_ask_tool_string(
        "file_versions",
        "source",
        args.source,
        ASK_VAULT_TOOL_MAX_FILTER_CHARS,
    )?;
    let tag = validate_optional_ask_tool_string(
        "file_versions",
        "tag",
        args.tag,
        ASK_VAULT_TOOL_MAX_FILTER_CHARS,
    )?;
    let options = HistoryOptions { source, tag };
    let report = vault
        .path_history_with(&path, &options)
        .map_err(|error| format!("{error}"))?;
    if report.versions.is_empty() {
        return Err(format!(
            "path `{}` not found in any selected snapshot",
            report.path
        ));
    }
    let total = report.versions.len();
    let start = total.saturating_sub(limit);
    let mut rows: Vec<AskFileVersionRow> = report.versions[start..]
        .iter()
        .map(|version| AskFileVersionRow {
            source: version.source.clone(),
            kind: ask_tool_kind_label(version.kind),
            size: version.size,
            first_seq: version.first_seq,
            first_seen_ms: version.first_seen_ms,
            last_seq: version.last_seq,
            last_seen_ms: version.last_seen_ms,
            snapshot_count: version.snapshot_count,
            change: version.change,
            previous_size: version.previous_size,
            delta_bytes: version.delta_bytes,
        })
        .collect();
    loop {
        let encoded = {
            let payload = AskFileVersionsPayload {
                path: &report.path,
                snapshots_scanned: report.snapshots_scanned,
                total_versions: total,
                returned: rows.len(),
                truncated: rows.len() < total,
                versions: &rows,
            };
            encode_tool_payload(&payload)?
        };
        if encoded.len() <= ASK_VAULT_TOOL_MAX_RESULT_BYTES || rows.is_empty() {
            return Ok(encoded);
        }
        rows.pop();
    }
}

#[derive(Serialize)]
struct AskDiffEntryRow {
    path: String,
    change: crate::pit::DiffChange,
    kind: &'static str,
    old_size: Option<u64>,
    new_size: Option<u64>,
    delta_bytes: i64,
    content_changed: bool,
    metadata_changed: bool,
}

#[derive(Serialize)]
struct AskSnapshotDiffPayload<'a> {
    from_seq: u64,
    to_seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    added: usize,
    removed: usize,
    changed: usize,
    delta_bytes: i64,
    total_entries: usize,
    returned: usize,
    truncated: bool,
    entries: &'a [AskDiffEntryRow],
}

fn tool_snapshot_diff(vault: &mut Vault, raw: &str) -> std::result::Result<String, String> {
    let args: SnapshotDiffArgs = parse_tool_args("snapshot_diff", raw)?;
    let limit = resolve_vault_tool_limit("snapshot_diff", args.limit)?;
    if args.from_seq == 0 || args.to_seq == 0 {
        return Err(
            "invalid arguments for snapshot_diff: snapshot seq must be at least 1".to_string(),
        );
    }
    if args.from_seq == args.to_seq {
        return Err(
            "invalid arguments for snapshot_diff: from_seq and to_seq must be different snapshots"
                .to_string(),
        );
    }
    let path = validate_optional_ask_tool_string(
        "snapshot_diff",
        "path",
        args.path,
        ASK_VAULT_TOOL_MAX_PATH_CHARS,
    )?;
    let report = vault
        .diff(args.from_seq, args.to_seq, path.as_deref())
        .map_err(|error| format!("{error}"))?;
    let total_entries = report.entries.len();
    let mut rows: Vec<AskDiffEntryRow> = report
        .entries
        .iter()
        .take(limit)
        .map(|entry| AskDiffEntryRow {
            path: entry.path.clone(),
            change: entry.change,
            kind: ask_tool_kind_label(entry.kind),
            old_size: entry.old_size,
            new_size: entry.new_size,
            delta_bytes: entry.delta_bytes,
            content_changed: entry.content_changed,
            metadata_changed: entry.metadata_changed,
        })
        .collect();
    loop {
        let encoded = {
            let payload = AskSnapshotDiffPayload {
                from_seq: report.from,
                to_seq: report.to,
                path: report.path.as_deref(),
                added: report.added,
                removed: report.removed,
                changed: report.changed,
                delta_bytes: report.delta_bytes,
                total_entries,
                returned: rows.len(),
                truncated: rows.len() < total_entries,
                entries: &rows,
            };
            encode_tool_payload(&payload)?
        };
        if encoded.len() <= ASK_VAULT_TOOL_MAX_RESULT_BYTES || rows.is_empty() {
            return Ok(encoded);
        }
        rows.pop();
    }
}

#[derive(Serialize)]
struct AskEstimateLineRow {
    tier: &'static str,
    slabs: u64,
    bytes: u64,
    requests: u64,
    usd: f64,
}

#[derive(Serialize)]
struct AskRestoreEstimateRow {
    bytes: u64,
    requests: u64,
    total_usd: f64,
    lines: Vec<AskEstimateLineRow>,
}

#[derive(Serialize)]
struct AskRestorePreviewPayload<'a> {
    executed: bool,
    snapshot: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    slabs: u64,
    drops: u64,
    estimate: AskRestoreEstimateRow,
    planned_command: String,
    note: &'static str,
}

fn tool_restore_preview(vault: &mut Vault, raw: &str) -> std::result::Result<String, String> {
    let args: RestorePreviewArgs = parse_tool_args("restore_preview", raw)?;
    if args.seq == 0 {
        return Err(
            "invalid arguments for restore_preview: snapshot seq must be at least 1".to_string(),
        );
    }
    let path = match args.path {
        Some(raw_path) => {
            let trimmed = validate_ask_tool_string(
                "restore_preview",
                "path",
                &raw_path,
                ASK_VAULT_TOOL_MAX_PATH_CHARS,
            )?;
            let normalized = crate::pit::normalize_snapshot_path(&trimmed);
            if normalized.is_empty() {
                return Err(
                    "invalid arguments for restore_preview: path must not be empty".to_string(),
                );
            }
            Some(normalized)
        }
        None => None,
    };
    let plan = vault
        .restore_estimate(args.seq, path.as_deref())
        .map_err(|error| format!("{error}"))?;
    let mut planned_command = format!(
        "limnium --vault {} restore {}",
        shell_quote(&vault.dir().display().to_string()),
        plan.snapshot
    );
    if let Some(path) = &path {
        use std::fmt::Write as _;
        let _ = write!(planned_command, " --path {}", shell_quote(path));
    }
    planned_command.push_str(" --to <DEST>");
    let payload = AskRestorePreviewPayload {
        executed: false,
        snapshot: plan.snapshot,
        path: path.as_deref(),
        slabs: plan.slabs,
        drops: plan.drops,
        estimate: AskRestoreEstimateRow {
            bytes: plan.estimate.bytes,
            requests: plan.estimate.requests,
            total_usd: plan.estimate.total_usd,
            lines: plan
                .estimate
                .lines
                .iter()
                .map(|line| AskEstimateLineRow {
                    tier: line.tier.as_str(),
                    slabs: line.slabs,
                    bytes: line.bytes,
                    requests: line.requests,
                    usd: line.usd,
                })
                .collect(),
        },
        planned_command,
        note: "Projected retrieval cost only; nothing was retrieved or restored. Run the planned command with a destination directory to execute.",
    };
    encode_tool_payload(&payload)
}

/// Execute one vault-backed, read-only version-aware assistant tool
/// (`search_files`, `file_versions`, `snapshot_diff`, `restore_preview`)
/// against `vault` with no exclusions. Never mutates the vault, reads
/// file contents, or executes a restore.
///
/// # Errors
///
/// Deterministic bounded error strings for invalid arguments, unknown
/// tool names, missing snapshots/paths, and vault read errors.
pub fn execute_ask_vault_tool(
    vault: &mut Vault,
    name: &str,
    raw_args: &str,
) -> std::result::Result<String, String> {
    execute_ask_vault_tool_with_policy(vault, name, raw_args, &AskVaultToolPolicy::default())
}

/// [`execute_ask_vault_tool`] with daemon-configured exclusions merged
/// into `search_files` (and size bounds applied).
///
/// # Errors
///
/// Same as [`execute_ask_vault_tool`].
pub fn execute_ask_vault_tool_with_policy(
    vault: &mut Vault,
    name: &str,
    raw_args: &str,
    policy: &AskVaultToolPolicy,
) -> std::result::Result<String, String> {
    match name {
        "search_files" => tool_search_files(vault, raw_args, policy),
        "file_versions" => tool_file_versions(vault, raw_args),
        "snapshot_diff" => tool_snapshot_diff(vault, raw_args),
        "restore_preview" => tool_restore_preview(vault, raw_args),
        _ => Err(format!("unknown vault tool `{}`", snippet(name, 64))),
    }
}

#[derive(Serialize)]
struct FindSnapshotsPayload {
    rows: Vec<AskSnapshotRow>,
    total: usize,
    truncated: bool,
}

#[derive(Serialize)]
struct SpaceDirectoriesPayload {
    rows: Vec<AskSpaceDirRow>,
    total: usize,
    truncated: bool,
}

#[derive(Serialize)]
struct SpaceFilesPayload {
    rows: Vec<AskSpaceFileRow>,
    total: usize,
    truncated: bool,
}

#[derive(Serialize)]
struct OverviewVault {
    dir: String,
    snapshots: usize,
    slabs: usize,
    slab_bytes: u64,
    pending_reclaim_bytes: u64,
    tombstones: usize,
    hot_bytes: u64,
    warm_bytes: u64,
    cold_bytes: u64,
    snapshot_rows: usize,
    latest_seq: Option<u64>,
}

#[derive(Serialize)]
struct OverviewSpace {
    root: String,
    logical_bytes: u64,
    unique_bytes: u64,
    allocated_bytes: u64,
    files: u64,
    dirs: u64,
    symlinks: u64,
    hardlink_duplicates: u64,
    hardlink_saved_bytes: u64,
    truncated: bool,
    depth_limited: bool,
    top_directories: usize,
    largest_files: usize,
}

#[derive(Serialize)]
struct OverviewPayload {
    vault: Option<OverviewVault>,
    space: Option<OverviewSpace>,
}

#[derive(Serialize)]
struct ToolErrorPayload<'a> {
    error: &'a str,
}

fn tool_error_payload(message: &str) -> String {
    serde_json::to_string(&ToolErrorPayload { error: message })
        .unwrap_or_else(|_| "{\"error\":\"tool error encoding failed\"}".to_string())
}

fn encode_tool_payload<T: Serialize>(value: &T) -> std::result::Result<String, String> {
    serde_json::to_string(value).map_err(|error| format!("tool result encoding failed: {error}"))
}

fn tool_find_snapshots(context: &AskContext, raw: &str) -> std::result::Result<String, String> {
    let args: FindSnapshotsArgs = parse_tool_args("find_snapshots", raw)?;
    let limit = resolve_tool_limit("find_snapshots", args.limit)?;
    let mut rows: Vec<AskSnapshotRow> = context
        .vault
        .as_ref()
        .map(|vault| vault.snapshot_rows.clone())
        .unwrap_or_default();
    rows.sort_by_key(|row| row.seq);
    let query = args.query.map(|value| value.to_lowercase());
    let mut total = 0usize;
    let mut selected: Vec<AskSnapshotRow> = Vec::new();
    for row in rows {
        if let Some(query) = &query {
            if !row.tag.to_lowercase().contains(query) && !row.source.to_lowercase().contains(query)
            {
                continue;
            }
        }
        if args
            .tag
            .as_deref()
            .is_some_and(|tag| row.tag.as_str() != tag)
        {
            continue;
        }
        if args
            .source
            .as_deref()
            .is_some_and(|source| row.source.as_str() != source)
        {
            continue;
        }
        if args.from_seq.is_some_and(|from| row.seq < from) {
            continue;
        }
        if args.to_seq.is_some_and(|to| row.seq > to) {
            continue;
        }
        if args.min_bytes.is_some_and(|min| row.logical_bytes < min) {
            continue;
        }
        if args.max_bytes.is_some_and(|max| row.logical_bytes > max) {
            continue;
        }
        total += 1;
        if selected.len() < limit {
            selected.push(row);
        }
    }
    let truncated = total > selected.len();
    encode_tool_payload(&FindSnapshotsPayload {
        rows: selected,
        total,
        truncated,
    })
}

fn tool_list_space_directories(
    context: &AskContext,
    raw: &str,
) -> std::result::Result<String, String> {
    let args: ListSpaceArgs = parse_tool_args("list_space_directories", raw)?;
    let limit = resolve_tool_limit("list_space_directories", args.limit)?;
    let query = args.query.map(|value| value.to_lowercase());
    let rows = context
        .space
        .as_ref()
        .map(|space| space.top_directories.clone())
        .unwrap_or_default();
    let mut total = 0usize;
    let mut selected: Vec<AskSpaceDirRow> = Vec::new();
    for row in rows {
        if let Some(query) = &query {
            if !row.path.to_lowercase().contains(query) {
                continue;
            }
        }
        if args.min_bytes.is_some_and(|min| row.logical_bytes < min) {
            continue;
        }
        total += 1;
        if selected.len() < limit {
            selected.push(row);
        }
    }
    let truncated = total > selected.len();
    encode_tool_payload(&SpaceDirectoriesPayload {
        rows: selected,
        total,
        truncated,
    })
}

fn tool_list_largest_files(context: &AskContext, raw: &str) -> std::result::Result<String, String> {
    let args: ListSpaceArgs = parse_tool_args("list_largest_files", raw)?;
    let limit = resolve_tool_limit("list_largest_files", args.limit)?;
    let query = args.query.map(|value| value.to_lowercase());
    let rows = context
        .space
        .as_ref()
        .map(|space| space.largest_files.clone())
        .unwrap_or_default();
    let mut total = 0usize;
    let mut selected: Vec<AskSpaceFileRow> = Vec::new();
    for row in rows {
        if let Some(query) = &query {
            if !row.path.to_lowercase().contains(query) {
                continue;
            }
        }
        if args.min_bytes.is_some_and(|min| row.size < min) {
            continue;
        }
        total += 1;
        if selected.len() < limit {
            selected.push(row);
        }
    }
    let truncated = total > selected.len();
    encode_tool_payload(&SpaceFilesPayload {
        rows: selected,
        total,
        truncated,
    })
}

fn tool_context_overview(context: &AskContext, raw: &str) -> std::result::Result<String, String> {
    let _: EmptyToolArgs = parse_tool_args("context_overview", raw)?;
    let vault = context.vault.as_ref().map(|vault| OverviewVault {
        dir: vault.dir.clone(),
        snapshots: vault.snapshots,
        slabs: vault.slabs,
        slab_bytes: vault.slab_bytes,
        pending_reclaim_bytes: vault.pending_reclaim_bytes,
        tombstones: vault.tombstones,
        hot_bytes: vault.hot_bytes,
        warm_bytes: vault.warm_bytes,
        cold_bytes: vault.cold_bytes,
        snapshot_rows: vault.snapshot_rows.len(),
        latest_seq: vault.latest.as_ref().map(|row| row.seq),
    });
    let space = context.space.as_ref().map(|space| OverviewSpace {
        root: space.root.clone(),
        logical_bytes: space.logical_bytes,
        unique_bytes: space.unique_bytes,
        allocated_bytes: space.allocated_bytes,
        files: space.files,
        dirs: space.dirs,
        symlinks: space.symlinks,
        hardlink_duplicates: space.hardlink_duplicates,
        hardlink_saved_bytes: space.hardlink_saved_bytes,
        truncated: space.truncated,
        depth_limited: space.depth_limited,
        top_directories: space.top_directories.len(),
        largest_files: space.largest_files.len(),
    });
    encode_tool_payload(&OverviewPayload { vault, space })
}

/// Backend for vault-backed read-only assistant tools (#330). Receives
/// the tool name and raw JSON arguments, and returns a bounded JSON
/// payload or a deterministic error string.
pub type AskVaultToolBackend<'a> =
    &'a mut dyn FnMut(&str, &str) -> std::result::Result<String, String>;

/// Execute one strictly-local read-only tool against the bounded
/// metadata context (or, for the vault-backed tools, through the
/// supplied read-only backend). Unknown names and invalid arguments do
/// not execute anything; they produce a deterministic bounded JSON error
/// payload and a bounded error string for the trace.
fn run_ask_tool(
    context: &AskContext,
    name: &str,
    raw_args: &str,
    backend: &mut Option<AskVaultToolBackend<'_>>,
) -> (String, Option<String>) {
    let outcome: std::result::Result<String, String> = match name {
        "find_snapshots" => tool_find_snapshots(context, raw_args),
        "list_space_directories" => tool_list_space_directories(context, raw_args),
        "list_largest_files" => tool_list_largest_files(context, raw_args),
        "context_overview" => tool_context_overview(context, raw_args),
        _ if is_ask_vault_tool(name) && backend.is_some() => match backend.as_mut() {
            Some(call) => match call(name, raw_args) {
                Ok(payload) if payload.len() <= ASK_VAULT_TOOL_MAX_RESULT_BYTES => Ok(payload),
                Ok(_) => Err(format!(
                    "tool `{}` result exceeded the {ASK_VAULT_TOOL_MAX_RESULT_BYTES}-byte cap",
                    snippet(name, 64)
                )),
                Err(message) => Err(message),
            },
            None => Err(format!("unknown tool `{}`", snippet(name, 64))),
        },
        _ => Err(format!("unknown tool `{}`", snippet(name, 64))),
    };
    match outcome {
        Ok(payload) => (payload, None),
        Err(message) => {
            let message = snippet(&message, 240);
            (tool_error_payload(&message), Some(message))
        }
    }
}

fn canonical_tool_args(raw: &str) -> String {
    serde_json::from_str::<serde_json::Value>(raw).map_or_else(
        |_| raw.to_string(),
        |value| serde_json::to_string(&value).unwrap_or_else(|_| raw.to_string()),
    )
}

struct ParsedModelToolCall {
    id: String,
    name: String,
    arguments: String,
}

struct ToolLoopResponse {
    model: Option<String>,
    content: String,
    tool_calls: Vec<ParsedModelToolCall>,
    usage: AiUsage,
}

#[allow(clippy::too_many_lines)]
fn parse_tool_loop_response(body_text: &str, secret: Option<&str>) -> Result<ToolLoopResponse> {
    let redact = |text: &str| redact_optional_secret(text, secret);
    let root: serde_json::Value = serde_json::from_str(body_text).map_err(|error| {
        VaultError::Unavailable(format!(
            "AI response is not valid JSON: {error} (body: {})",
            redact(&snippet(body_text, 160))
        ))
    })?;
    let choices = root
        .get("choices")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| VaultError::Unavailable("AI response has no `choices` array".to_string()))?;
    let first = choices.first().ok_or_else(|| {
        VaultError::Unavailable("AI response has an empty `choices` array".to_string())
    })?;
    let message = first
        .get("message")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            VaultError::Unavailable("AI response has no `choices[0].message` object".to_string())
        })?;
    let mut tool_calls: Vec<ParsedModelToolCall> = Vec::new();
    if let Some(value) = message.get("tool_calls") {
        if !value.is_null() {
            let calls = value.as_array().ok_or_else(|| {
                VaultError::Unavailable(
                    "AI response `choices[0].message.tool_calls` must be an array".to_string(),
                )
            })?;
            for (index, item) in calls.iter().enumerate() {
                let object = item.as_object().ok_or_else(|| {
                    VaultError::Unavailable(format!(
                        "AI response tool_calls[{index}] must be an object"
                    ))
                })?;
                let id = object
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        VaultError::Unavailable(format!(
                            "AI response tool_calls[{index}].id must be a non-empty string"
                        ))
                    })?;
                if let Some(kind) = object.get("type") {
                    let kind = kind.as_str().ok_or_else(|| {
                        VaultError::Unavailable(format!(
                            "AI response tool_calls[{index}].type must be a string"
                        ))
                    })?;
                    if kind != "function" {
                        return Err(VaultError::Unavailable(format!(
                            "AI response tool_calls[{index}].type must be `function` (got `{}`)",
                            snippet(kind, 32)
                        )));
                    }
                }
                let function = object
                    .get("function")
                    .and_then(serde_json::Value::as_object)
                    .ok_or_else(|| {
                        VaultError::Unavailable(format!(
                            "AI response tool_calls[{index}].function must be an object"
                        ))
                    })?;
                let name = function
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        VaultError::Unavailable(format!(
                            "AI response tool_calls[{index}].function.name must be a non-empty string"
                        ))
                    })?;
                let arguments = match function.get("arguments") {
                    Some(serde_json::Value::String(text)) => text.clone(),
                    Some(value @ (serde_json::Value::Object(_) | serde_json::Value::Array(_))) => {
                        serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string())
                    }
                    Some(serde_json::Value::Null) | None => "{}".to_string(),
                    Some(_) => {
                        return Err(VaultError::Unavailable(format!(
                            "AI response tool_calls[{index}].function.arguments must be a string"
                        )));
                    }
                };
                tool_calls.push(ParsedModelToolCall {
                    id: id.to_string(),
                    name: name.to_string(),
                    arguments,
                });
            }
        }
    }
    let content = if tool_calls.is_empty() {
        let Some(content) = extract_content(message.get("content")) else {
            return Err(VaultError::Unavailable(
                "AI response has no `choices[0].message.content` text".to_string(),
            ));
        };
        content
    } else {
        String::new()
    };
    let usage = parse_usage(&root);
    let model = root
        .get("model")
        .and_then(serde_json::Value::as_str)
        .filter(|name| !name.is_empty())
        .map(ToString::to_string);
    Ok(ToolLoopResponse {
        model,
        content,
        tool_calls,
        usage,
    })
}

fn add_usage_field(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(a), Some(b)) => Some(a.saturating_add(b)),
        _ => None,
    }
}

fn sum_usage(left: &AiUsage, right: &AiUsage) -> AiUsage {
    AiUsage {
        prompt_tokens: add_usage_field(left.prompt_tokens, right.prompt_tokens),
        completion_tokens: add_usage_field(left.completion_tokens, right.completion_tokens),
        total_tokens: add_usage_field(left.total_tokens, right.total_tokens),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_ask_tool_loop(
    client: &mut AiClient,
    config: &AiConfig,
    system: &str,
    history: &[AskHistoryTurn],
    user: &str,
    context: &AskContext,
    stream: bool,
    vault_tools: bool,
    backend: &mut Option<AskVaultToolBackend<'_>>,
    on_delta: &mut dyn FnMut(&str),
) -> Result<(AiCompletion, Vec<AiToolCallRecord>)> {
    let mut messages = build_messages(system, history, user);
    let tools = ask_tool_specs(vault_tools);
    let mut records: Vec<AiToolCallRecord> = Vec::new();
    let mut total_calls = 0usize;
    let mut usage_acc = AiUsage::default();
    let mut usage_seen = false;
    let mut model: Option<String> = None;
    loop {
        if client.requests_made() >= config.max_requests_per_call {
            return Err(VaultError::InvalidInput(format!(
                "AI request budget exceeded during the read-only tool loop: max_requests_per_call is {} for this command; raise it with `limnium ai config --max-requests-per-call <N>`",
                config.max_requests_per_call
            )));
        }
        let response = client.tool_loop_round(messages.clone(), tools.clone(), stream, on_delta)?;
        if let Some(name) = response.model {
            model = Some(name);
        }
        if usage_seen {
            usage_acc = sum_usage(&usage_acc, &response.usage);
        } else {
            usage_acc = response.usage.clone();
            usage_seen = true;
        }
        if response.tool_calls.is_empty() {
            let completion = AiCompletion {
                model: model.unwrap_or_else(|| config.model.clone()),
                content: response.content,
                json: None,
                usage: usage_acc.clone(),
                estimated_cost_usd: estimate_cost(config, &usage_acc),
            };
            return Ok((completion, records));
        }
        let echo_calls: Vec<WireToolCall> = response
            .tool_calls
            .iter()
            .map(|call| WireToolCall {
                id: call.id.clone(),
                kind: "function".to_string(),
                function: WireToolFunction {
                    name: call.name.clone(),
                    arguments: call.arguments.clone(),
                },
            })
            .collect();
        messages.push(WireMessage::assistant_tool_calls(echo_calls));
        for (index, call) in response.tool_calls.iter().enumerate() {
            let arguments_digest = sha256_hex(canonical_tool_args(&call.arguments).as_bytes());
            let (payload, error) = if index >= ASK_MAX_TOOL_CALLS_PER_RESPONSE {
                let message = format!(
                    "tool-call limit per response exceeded (max {ASK_MAX_TOOL_CALLS_PER_RESPONSE}); not executed"
                );
                (tool_error_payload(&message), Some(message))
            } else if total_calls >= ASK_MAX_TOOL_CALLS_TOTAL {
                let message = format!(
                    "tool-call limit exceeded (max {ASK_MAX_TOOL_CALLS_TOTAL}); not executed"
                );
                (tool_error_payload(&message), Some(message))
            } else {
                total_calls += 1;
                run_ask_tool(context, &call.name, &call.arguments, backend)
            };
            records.push(AiToolCallRecord {
                name: snippet(&call.name, 64),
                arguments_digest,
                result_bytes: payload.len(),
                error: error.map(|message| snippet(&message, 240)),
            });
            messages.push(WireMessage::tool_result(call.id.clone(), payload));
        }
    }
}

/// Answer a read-only question with the configured model. Context is
/// deterministic metadata only; file contents are never included.
pub fn answer_question(
    config: &AiConfig,
    question: &str,
    context: &AskContext,
    dry_run: bool,
) -> Result<AiAskReport> {
    answer_question_with_options(
        config,
        question,
        context,
        &AskOptions::default(),
        dry_run,
        &mut |_| {},
    )
}

/// Answer a read-only question with optional bounded conversation
/// history, a streamed SSE reply (deltas forwarded to `on_delta`), or
/// the bounded read-only metadata tool loop. `stream` and `tools`
/// combine: every tool-loop round is requested with `"stream": true`,
/// content deltas are forwarded as they arrive, and streamed
/// `choices[0].delta.tool_calls` chunks are accumulated per call
/// `index` into the same shared loop (identical validation, per-response
/// and total caps, error payloads, trace records, and request budget).
/// A streamed round that ends with both content and tool calls is
/// treated as a tool round: its deltas were already forwarded, but its
/// content is not the answer. Context is deterministic metadata only;
/// file contents are never included. The Trust law still applies: the
/// tool loop is strictly local and read-only and never mutates anything.
///
/// # Errors
///
/// Invalid question/history, invalid config, a missing request budget
/// for live tools, HTTP/streaming failures, malformed streaming
/// tool-call chunks, or empty model answers.
#[allow(clippy::too_many_lines)]
pub fn answer_question_with_options(
    config: &AiConfig,
    question: &str,
    context: &AskContext,
    options: &AskOptions,
    dry_run: bool,
    on_delta: &mut dyn FnMut(&str),
) -> Result<AiAskReport> {
    answer_question_with_options_and_backend(
        config, question, context, options, dry_run, None, on_delta,
    )
}

/// [`answer_question_with_options`] with an optional read-only
/// vault-backed tool backend (#330). When `backend` is `Some` and
/// `options.tools` is enabled, the tool schema also advertises
/// `search_files`, `file_versions`, `snapshot_diff`, and
/// `restore_preview`; tool calls for those names are dispatched to the
/// backend with `(name, raw_arguments)` and must return a bounded JSON
/// payload (or a deterministic error string). The backend is invoked
/// only for model-requested tool calls; it is never called during a dry
/// run. Existing bounded metadata tools, caps, streaming, request
/// budget, and trace records are unchanged. The Trust law still
/// applies: vault tools are strictly read-only and never restore or
/// mutate anything.
///
/// # Errors
///
/// Same as [`answer_question_with_options`].
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn answer_question_with_options_and_backend(
    config: &AiConfig,
    question: &str,
    context: &AskContext,
    options: &AskOptions,
    dry_run: bool,
    backend: Option<AskVaultToolBackend<'_>>,
    on_delta: &mut dyn FnMut(&str),
) -> Result<AiAskReport> {
    let vault_tools = options.tools && backend.is_some();
    let (prompt, kept_history) = build_ask_prompt_inner(question, context, &options.history)?;
    let preview = preview_request_inner(
        config,
        AI_PURPOSE_ASK,
        &prompt.system,
        &prompt.user,
        false,
        &kept_history,
        options.stream,
        options.tools,
        vault_tools,
    )?;
    let mut report = AiAskReport {
        schema: AI_REPORT_SCHEMA,
        dry_run,
        sent: false,
        endpoint: preview.endpoint.clone(),
        model: config.model.clone(),
        prompt_digest: preview.prompt_digest.clone(),
        question: question.trim().to_string(),
        context_included: prompt.context_included,
        context_bytes: prompt.context_bytes,
        context_digest: prompt.context_digest.clone(),
        context_sources: prompt.context_sources.clone(),
        preview: None,
        usage: AiUsage::default(),
        estimated_cost_usd: None,
        answer: String::new(),
        notes: Vec::new(),
        history_turns: kept_history.len(),
        tool_calls: Vec::new(),
        streamed: false,
    };
    if dry_run {
        report.preview = Some(preview);
        let mut note =
            "dry run: no request was sent; context is bounded metadata only (never file contents)"
                .to_string();
        if options.tools {
            if vault_tools {
                note.push_str(
                    "; the preview body includes the read-only metadata and vault tool schema (vault tools are bounded, read-only, and never execute a restore)",
                );
            } else {
                note.push_str(
                    "; the preview body includes the read-only tool schema (tools run only against the bounded metadata context)",
                );
            }
        }
        report.notes.push(note);
        return Ok(report);
    }
    if options.tools && config.max_requests_per_call < 2 {
        return Err(VaultError::InvalidInput(format!(
            "AI tools need a request budget of at least 2: max_requests_per_call is {}; raise it with `limnium ai config --max-requests-per-call 2`",
            config.max_requests_per_call
        )));
    }
    let mut client = AiClient::new(config)?;
    let completion = if options.tools {
        let mut backend_slot = backend;
        let (completion, tool_calls) = run_ask_tool_loop(
            &mut client,
            config,
            &prompt.system,
            &kept_history,
            &prompt.user,
            context,
            options.stream,
            vault_tools,
            &mut backend_slot,
            on_delta,
        )?;
        report.tool_calls = tool_calls;
        completion
    } else if options.stream {
        let messages = build_messages(&prompt.system, &kept_history, &prompt.user);
        client.stream_messages(messages, on_delta)?
    } else {
        let messages = build_messages(&prompt.system, &kept_history, &prompt.user);
        client.send_messages(messages, false)?
    };
    let answer = completion.content.trim().to_string();
    if answer.is_empty() {
        return Err(VaultError::Unavailable(
            "AI ask: the model returned an empty answer".to_string(),
        ));
    }
    report.sent = true;
    report.streamed = options.stream;
    report.answer = answer;
    report.usage = completion.usage;
    report.estimated_cost_usd = completion.estimated_cost_usd;
    Ok(report)
}
