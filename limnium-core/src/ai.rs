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
use crate::space::SpaceScanReport;
use crate::vault::{SnapshotEntry, VaultStatusReport};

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
    /// SHA-256 over the system and user prompt text.
    pub prompt_digest: String,
}

#[derive(Serialize)]
struct ChatMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Serialize)]
struct ResponseFormat {
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: Vec<ChatMessage<'a>>,
    temperature: f64,
    max_tokens: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<ResponseFormat>,
}

fn build_chat_request(
    config: &AiConfig,
    system: &str,
    user: &str,
    json_requested: bool,
) -> Result<Vec<u8>> {
    let request = ChatRequest {
        model: config.model.as_str(),
        messages: vec![
            ChatMessage {
                role: "system",
                content: system,
            },
            ChatMessage {
                role: "user",
                content: user,
            },
        ],
        temperature: config.temperature,
        max_tokens: config.max_output_tokens,
        response_format: if json_requested && config.json_mode {
            Some(ResponseFormat {
                kind: "json_object",
            })
        } else {
            None
        },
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
    config.validate()?;
    let body = build_chat_request(config, system, user, json_requested)?;
    let system_chars = system.chars().count();
    let user_chars = user.chars().count();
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
        total_prompt_chars: system_chars + user_chars,
        request_bytes: body.len(),
        prompt_digest: prompt_digest(system, user),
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
        Some(serde_json::Value::Array(parts)) => {
            let mut out = String::new();
            for part in parts {
                if let Some(text) = part.get("text").and_then(serde_json::Value::as_str) {
                    out.push_str(text);
                }
            }
            out
        }
        _ => {
            return Err(VaultError::Unavailable(
                "AI response has no `choices[0].message.content` text".to_string(),
            ));
        }
    };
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

    fn send(&mut self, system: &str, user: &str, json_requested: bool) -> Result<AiCompletion> {
        if self.requests_made >= self.config.max_requests_per_call {
            return Err(VaultError::InvalidInput(format!(
                "AI request budget exceeded: max_requests_per_call is {} for this command",
                self.config.max_requests_per_call
            )));
        }
        let body = build_chat_request(&self.config, system, user, json_requested)?;
        let token = self.config.resolve_api_key()?;
        let endpoint_label = redact_endpoint(&self.config.endpoint);
        let client = crate::http::HttpClient::new(&self.config.endpoint, token.clone())
            .map_err(|error| {
                VaultError::Unavailable(format!("AI endpoint {endpoint_label}: {error}"))
            })?
            .with_timeout(std::time::Duration::from_secs(self.config.timeout_secs));
        self.requests_made += 1;
        let response = client.post_json_endpoint(&body).map_err(|error| {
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
        let body_text = response.body_text();
        parse_completion(&self.config, &body_text, json_requested, token.as_deref())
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

/// Deterministic Q&A prompt plus context metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskPrompt {
    pub system: String,
    pub user: String,
    pub context_included: bool,
    pub context_bytes: usize,
    pub context_digest: Option<String>,
    pub context_sources: Vec<String>,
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
    let sources = context.sources();
    if context.is_empty() {
        return Ok(AskPrompt {
            system: ASK_SYSTEM_PROMPT.to_string(),
            user: format!("Question: {question}"),
            context_included: false,
            context_bytes: 0,
            context_digest: None,
            context_sources: sources,
        });
    }
    let (_, json) = bounded_context(context)?;
    let user = format!(
        "Question: {question}\n\nLimnium context (JSON, deterministic summary; file contents are never included):\n{json}\n\nAnswer the question using only this context."
    );
    Ok(AskPrompt {
        system: ASK_SYSTEM_PROMPT.to_string(),
        user,
        context_included: true,
        context_bytes: json.len(),
        context_digest: Some(sha256_hex(json.as_bytes())),
        context_sources: sources,
    })
}

/// Result of `limnium ai ask` (or its dry run).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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
}

/// Answer a read-only question with the configured model. Context is
/// deterministic metadata only; file contents are never included.
pub fn answer_question(
    config: &AiConfig,
    question: &str,
    context: &AskContext,
    dry_run: bool,
) -> Result<AiAskReport> {
    let prompt = build_ask_prompt(question, context)?;
    let preview = preview_request(config, AI_PURPOSE_ASK, &prompt.system, &prompt.user, false)?;
    let digest = prompt_digest(&prompt.system, &prompt.user);
    let mut report = AiAskReport {
        schema: AI_REPORT_SCHEMA,
        dry_run,
        sent: false,
        endpoint: preview.endpoint.clone(),
        model: config.model.clone(),
        prompt_digest: digest,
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
    };
    if dry_run {
        report.preview = Some(preview);
        report.notes.push(
            "dry run: no request was sent; context is bounded metadata only (never file contents)"
                .to_string(),
        );
        return Ok(report);
    }
    let mut client = AiClient::new(config)?;
    let completion = client.complete(&prompt.system, &prompt.user)?;
    let answer = completion.content.trim().to_string();
    if answer.is_empty() {
        return Err(VaultError::Unavailable(
            "AI ask: the model returned an empty answer".to_string(),
        ));
    }
    report.sent = true;
    report.answer = answer;
    report.usage = completion.usage;
    report.estimated_cost_usd = completion.estimated_cost_usd;
    Ok(report)
}
