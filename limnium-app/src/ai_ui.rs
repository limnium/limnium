//! Pure AI-assistant UI helpers (Settings → AI assistant, read-only Q&A,
//! duplicate review, folder organizer) — no GPUI types, so everything
//! here is unit-testable without a window.
//!
//! The GUI never implements AI logic or filesystem mutations: it only
//! assembles the same daemon IPC requests the CLI builds
//! (`Request::AiConfigGet` / `AiConfigSet` / `AiTest` / `AiAsk` /
//! `AiDuplicates` / `AiOrganizePlan` / `AiOrganizeApply` /
//! `AiOrganizeUndo`) and formats their replies. Everything the assistant
//! proposes is advisory: only exact content-hash duplicates are
//! auto-selectable (and only through the confirmed cleanup flow),
//! organize plans require the exact plan id to be typed before apply,
//! and undo relies on the core journal.

use std::fmt::Write as _;

use limnium_core::ai::{
    AiAskReport, AiDuplicateReviewReport, AiDuplicateSuggestion, AiRequestPreview, AiTestReport,
    AiUsage,
};
use limnium_core::organize::{
    OrganizeApplyReport, OrganizeApplyStatus, OrganizePlan, OrganizePlanReport, OrganizeUndoReport,
    OrganizeUndoStatus,
};

use crate::geometry::fmt_bytes;
use crate::model::{
    AiAskRequest, AiConfigSetRequest, AiConfigView, AiDuplicatesRequest, AiOrganizeApplyRequest,
    AiOrganizePlanRequest, DuplicatesScanRequest,
};

/// Maximum move rows rendered for an organize plan before the tail is
/// summarized as a count (the full plan stays in memory / the reply).
pub const MAX_MOVE_LINES: usize = 20;
/// Maximum paths rendered per keep/delete list before summarizing.
pub const MAX_PATH_LINES: usize = 8;
/// Maximum answer characters rendered in the GUI Q&A panel.
pub const MAX_ANSWER_CHARS: usize = 4_000;

/// Honest offline/unavailable sentence.
#[must_use]
pub fn unavailable_message(offline: bool, what: &str) -> String {
    crate::search_ui::unavailable_message(offline, what)
}

// ---------------------------------------------------------------------------
// AI config form + status
// ---------------------------------------------------------------------------

/// Raw inputs of the Settings → AI assistant card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiConfigForm {
    pub endpoint: String,
    pub model: String,
    /// Credential reference only (`env:NAME` or `file:PATH`).
    pub api_key_ref: String,
    pub max_output_tokens: String,
    pub json_mode: bool,
}

impl Default for AiConfigForm {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            model: String::new(),
            api_key_ref: String::new(),
            max_output_tokens: limnium_core::ai::DEFAULT_MAX_OUTPUT_TOKENS.to_string(),
            json_mode: true,
        }
    }
}

impl AiConfigForm {
    /// Seed the form from a redacted config reply.
    #[must_use]
    pub fn from_view(view: &AiConfigView) -> Self {
        Self {
            endpoint: view.endpoint.clone(),
            model: view.model.clone(),
            api_key_ref: view.api_key_ref.clone().unwrap_or_default(),
            max_output_tokens: if view.max_output_tokens == 0 {
                limnium_core::ai::DEFAULT_MAX_OUTPUT_TOKENS.to_string()
            } else {
                view.max_output_tokens.to_string()
            },
            json_mode: view.json_mode,
        }
    }

    /// Build a `Request::AiConfigSet` patch from the card fields.
    ///
    /// # Errors
    ///
    /// Missing endpoint/model, a non-numeric or out-of-range max output
    /// token value, or a credential string that is not an `env:` /
    /// `file:` reference (raw secrets are refused before any IPC call).
    pub fn build_request(&self) -> Result<AiConfigSetRequest, String> {
        let endpoint = self.endpoint.trim();
        if endpoint.is_empty() {
            return Err("endpoint is required to configure the AI assistant".to_string());
        }
        let model = self.model.trim();
        if model.is_empty() {
            return Err("model is required to configure the AI assistant".to_string());
        }
        let max_output_tokens = if self.max_output_tokens.trim().is_empty() {
            limnium_core::ai::DEFAULT_MAX_OUTPUT_TOKENS
        } else {
            self.max_output_tokens
                .trim()
                .parse::<u32>()
                .map_err(|_| "max output tokens must be a whole number".to_string())?
        };
        if max_output_tokens == 0 || max_output_tokens > limnium_core::ai::MAX_OUTPUT_TOKENS_CAP {
            return Err(format!(
                "max output tokens must be between 1 and {}",
                limnium_core::ai::MAX_OUTPUT_TOKENS_CAP
            ));
        }
        let reference = self.api_key_ref.trim();
        let (api_key_ref, clear_api_key_ref) = if reference.is_empty() {
            (None, true)
        } else {
            limnium_core::target::validate_token_ref(reference)
                .map_err(|error| error.to_string())?;
            (Some(reference.to_string()), false)
        };
        Ok(AiConfigSetRequest {
            endpoint: Some(endpoint.to_string()),
            model: Some(model.to_string()),
            api_key_ref,
            clear_api_key_ref,
            max_output_tokens: Some(max_output_tokens),
            timeout_secs: None,
            input_cost_per_million_usd: None,
            output_cost_per_million_usd: None,
            allow_insecure_http: None,
            json_mode: Some(self.json_mode),
            max_requests_per_call: None,
            temperature: None,
        })
    }
}

/// One text input in the AI assistant card (fixed order matches the
/// focus-handle array).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiConfigField {
    Endpoint,
    Model,
    KeyRef,
    MaxOutputTokens,
}

impl AiConfigField {
    /// Every field in display order.
    pub const ALL: [AiConfigField; 4] = [
        AiConfigField::Endpoint,
        AiConfigField::Model,
        AiConfigField::KeyRef,
        AiConfigField::MaxOutputTokens,
    ];

    /// Index into the app's per-field focus handles.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            AiConfigField::Endpoint => 0,
            AiConfigField::Model => 1,
            AiConfigField::KeyRef => 2,
            AiConfigField::MaxOutputTokens => 3,
        }
    }

    /// Short label above the input.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            AiConfigField::Endpoint => "ENDPOINT",
            AiConfigField::Model => "MODEL",
            AiConfigField::KeyRef => "API KEY REFERENCE",
            AiConfigField::MaxOutputTokens => "MAX OUTPUT TOKENS",
        }
    }

    /// Placeholder shown when the input is empty.
    #[must_use]
    pub const fn placeholder(self) -> &'static str {
        match self {
            AiConfigField::Endpoint => "http://127.0.0.1:11434/v1/chat/completions",
            AiConfigField::Model => "llama3.1",
            AiConfigField::KeyRef => "env:OPENAI_API_KEY or file:/path/to/key",
            AiConfigField::MaxOutputTokens => "1024",
        }
    }

    /// Read the field from the form.
    #[must_use]
    pub fn get(self, form: &AiConfigForm) -> &str {
        match self {
            AiConfigField::Endpoint => &form.endpoint,
            AiConfigField::Model => &form.model,
            AiConfigField::KeyRef => &form.api_key_ref,
            AiConfigField::MaxOutputTokens => &form.max_output_tokens,
        }
    }

    /// Mutable access for the key handler.
    pub fn get_mut(self, form: &mut AiConfigForm) -> &mut String {
        match self {
            AiConfigField::Endpoint => &mut form.endpoint,
            AiConfigField::Model => &mut form.model,
            AiConfigField::KeyRef => &mut form.api_key_ref,
            AiConfigField::MaxOutputTokens => &mut form.max_output_tokens,
        }
    }
}

/// Status of the AI assistant config card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiConfigStatus {
    Offline,
    Unavailable,
    NotConfigured,
    Invalid,
    Configured,
}

impl AiConfigStatus {
    /// Derive the status from the client/daemon state.
    #[must_use]
    pub fn from_view(view: Option<&AiConfigView>, offline: bool) -> Self {
        if offline {
            return Self::Offline;
        }
        match view {
            None => Self::Unavailable,
            Some(view) if view.valid => Self::Configured,
            Some(view) if view.configured => Self::Invalid,
            Some(_) => Self::NotConfigured,
        }
    }

    /// Plain-language status label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Offline => "offline — connect limniumd",
            Self::Unavailable => "unavailable — the daemon did not answer",
            Self::NotConfigured => "not configured — opt-in required",
            Self::Invalid => "configured but invalid — fix the fields and save",
            Self::Configured => "configured",
        }
    }

    /// True when a live model call can be attempted.
    #[must_use]
    pub const fn is_usable(self) -> bool {
        matches!(self, Self::Configured)
    }
}

/// Detail lines for a config reply (`endpoint` is the daemon's redacted
/// value; `api_key_ref` is a reference, never a resolved secret).
#[must_use]
pub fn config_detail_lines(view: &AiConfigView) -> Vec<String> {
    let endpoint = if view.endpoint.trim().is_empty() {
        "(none)".to_string()
    } else {
        view.endpoint.clone()
    };
    let model = if view.model.trim().is_empty() {
        "(none)".to_string()
    } else {
        view.model.clone()
    };
    let key = match view.api_key_ref.as_deref() {
        Some(reference) if !reference.is_empty() => reference.to_string(),
        _ => "(none — no Authorization header is sent)".to_string(),
    };
    let mut lines = vec![
        format!("endpoint: {endpoint}"),
        format!("model: {model}"),
        format!("credential reference: {key}"),
        format!(
            "max output tokens: {} · json mode: {} · timeout: {}s",
            view.max_output_tokens, view.json_mode, view.timeout_secs
        ),
    ];
    if let Some(cost_in) = view.input_cost_per_million_usd {
        let cost_out = view.output_cost_per_million_usd.unwrap_or(0.0);
        lines.push(format!(
            "cost table: ${cost_in}/M prompt · ${cost_out}/M completion"
        ));
    }
    lines
}

/// Validation sentence when the stored config is invalid.
#[must_use]
pub fn config_validation_line(view: &AiConfigView) -> Option<String> {
    if view.valid {
        return None;
    }
    Some(
        view.validation_error
            .clone()
            .unwrap_or_else(|| "configuration is invalid".to_string()),
    )
}

fn preview_line(preview: &AiRequestPreview) -> String {
    format!(
        "preview: {} · endpoint {} · model {} · authorization {} · json_mode {} · {} prompt chars · digest {}",
        preview.purpose,
        preview.endpoint,
        preview.model,
        preview.authorization,
        preview.json_mode,
        preview.total_prompt_chars,
        preview.prompt_digest
    )
}

/// Token usage + optional cost sentence. Never guesses when the endpoint
/// omitted usage.
#[must_use]
pub fn usage_line(usage: &AiUsage, estimated_cost_usd: Option<f64>) -> String {
    let mut line = if usage.prompt_tokens.is_none()
        && usage.completion_tokens.is_none()
        && usage.total_tokens.is_none()
    {
        "usage: not reported by the model endpoint".to_string()
    } else {
        let prompt = usage
            .prompt_tokens
            .map_or_else(|| "?".to_string(), |value| value.to_string());
        let completion = usage
            .completion_tokens
            .map_or_else(|| "?".to_string(), |value| value.to_string());
        let total = usage
            .total_tokens
            .map_or_else(|| "?".to_string(), |value| value.to_string());
        format!("usage: prompt {prompt} · completion {completion} · total {total}")
    };
    match estimated_cost_usd {
        Some(cost) => {
            let _ = write!(line, " · estimated cost ${cost:.4}");
        }
        None => {
            let _ = write!(line, " · estimated cost: not configured");
        }
    }
    line
}

/// Lines for an `AiTest` reply (dry-run preview or connectivity result).
#[must_use]
pub fn test_report_lines(report: &AiTestReport) -> Vec<String> {
    let mut lines = Vec::new();
    if report.dry_run {
        lines.push(
            "dry run — no request was sent and the credential reference was not resolved"
                .to_string(),
        );
        if let Some(preview) = &report.preview {
            lines.push(preview_line(preview));
        }
    } else {
        let ok = report.ok.unwrap_or(false);
        lines.push(format!(
            "connection test {} · endpoint {} · model {}",
            if ok { "OK" } else { "FAILED" },
            report.endpoint,
            report.model
        ));
        if let Some(reply) = &report.reply {
            lines.push(format!("reply: {reply}"));
        }
        lines.push(usage_line(&report.usage, report.estimated_cost_usd));
    }
    lines.extend(report.notes.iter().cloned());
    lines
}

// ---------------------------------------------------------------------------
// Advisory duplicate review
// ---------------------------------------------------------------------------

/// Trust-law badge for an AI duplicate suggestion (`exact` clusters are
/// advisory-only exact duplicates; anything else requires manual review).
#[must_use]
pub fn trust_badge_label(trust: &str) -> &'static str {
    if trust == "exact" {
        "EXACT · advisory"
    } else {
        "REVIEW REQUIRED · advisory"
    }
}

/// True for near/perceptual suggestions (never auto-selectable).
#[must_use]
pub fn trust_requires_review(trust: &str) -> bool {
    trust != "exact"
}

/// Join paths into one bounded line (`… +N more` when truncated).
#[must_use]
pub fn bounded_paths(paths: &[String], max: usize) -> String {
    if paths.is_empty() {
        return "(none)".to_string();
    }
    let shown: Vec<&str> = paths.iter().take(max).map(String::as_str).collect();
    let mut line = shown.join(" · ");
    if paths.len() > max {
        let _ = write!(line, " · … +{} more", paths.len() - max);
    }
    line
}

// ---------------------------------------------------------------------------
// Read-only Q&A (Ask) form + report formatting
// ---------------------------------------------------------------------------

/// Raw inputs of the Settings → AI assistant read-only Q&A panel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AiAskForm {
    pub question: String,
    /// Include the deterministic vault status/latest-snapshot summary
    /// (metadata only — never file contents).
    pub include_vault: bool,
    /// Optional live folder whose bounded space-scan summary is included.
    pub path: String,
    /// Allow the bounded read-only metadata tools (no vault access, no
    /// file contents, no mutation).
    pub tools: bool,
}

impl AiAskForm {
    /// Build a `Request::AiAsk` from the form fields (no prior history).
    ///
    /// # Errors
    ///
    /// Empty question, a question over `ASK_MAX_QUESTION_CHARS`, or
    /// invalid history.
    pub fn build_request(&self, dry_run: bool) -> Result<AiAskRequest, String> {
        self.build_request_with_history(dry_run, &[])
    }

    /// Build a `Request::AiAsk` from the form fields plus bounded prior
    /// conversation history (validated and bounded by
    /// [`limnium_core::ai::bound_ask_history`]).
    ///
    /// # Errors
    ///
    /// Empty question, a question over `ASK_MAX_QUESTION_CHARS`, or
    /// invalid history.
    pub fn build_request_with_history(
        &self,
        dry_run: bool,
        history: &[limnium_core::ai::AskHistoryTurn],
    ) -> Result<AiAskRequest, String> {
        let question = self.question.trim();
        if question.is_empty() {
            return Err("enter a question to ask the AI assistant".to_string());
        }
        let chars = question.chars().count();
        if chars > limnium_core::ai::ASK_MAX_QUESTION_CHARS {
            return Err(format!(
                "question is too long ({chars} characters; max {})",
                limnium_core::ai::ASK_MAX_QUESTION_CHARS
            ));
        }
        let path = self.path.trim();
        let path = if path.is_empty() {
            None
        } else {
            Some(path.to_string())
        };
        let bounded =
            limnium_core::ai::bound_ask_history(history).map_err(|error| error.to_string())?;
        Ok(AiAskRequest {
            question: question.to_string(),
            include_vault: self.include_vault,
            path,
            dry_run,
            history: bounded,
            tools: self.tools,
            stream: !dry_run,
        })
    }
}

/// Bounded in-memory conversation transcript for the Q&A panel: the
/// newest kept prior turns, bounded by the same core limits as
/// `ai ask --history-file` (at most `ASK_MAX_HISTORY_TURNS` turns and
/// `ASK_MAX_HISTORY_BYTES` bytes, long answers truncated).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AiConversation {
    history: Vec<limnium_core::ai::AskHistoryTurn>,
}

impl AiConversation {
    /// The bounded prior turns (oldest first).
    #[must_use]
    pub fn turns(&self) -> &[limnium_core::ai::AskHistoryTurn] {
        &self.history
    }

    /// Whether no turns are recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.history.is_empty()
    }

    /// Append one completed live Q/A turn and re-bound the transcript
    /// deterministically (oldest turns dropped first; overlong answers
    /// truncated by the core helper).
    ///
    /// # Errors
    ///
    /// Returns the core validation error when the turn cannot be bounded
    /// (for example an over-long question).
    pub fn record(&mut self, question: &str, answer: &str) -> Result<(), String> {
        let mut next = self.history.clone();
        next.push(limnium_core::ai::AskHistoryTurn {
            question: question.trim().to_string(),
            answer: answer.to_string(),
        });
        self.history =
            limnium_core::ai::bound_ask_history(&next).map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Forget all prior turns.
    pub fn clear(&mut self) {
        self.history.clear();
    }
}

/// Display lines for the prior Q/A turns (newest last, each bounded).
#[must_use]
pub fn conversation_lines(conversation: &AiConversation) -> Vec<String> {
    let mut lines = Vec::new();
    for (index, turn) in conversation.turns().iter().enumerate() {
        lines.push(format!(
            "Q{}: {}",
            index + 1,
            bounded_answer(turn.question.trim(), MAX_ANSWER_CHARS)
        ));
        lines.push(format!(
            "A{}: {}",
            index + 1,
            bounded_answer(&turn.answer, MAX_ANSWER_CHARS)
        ));
    }
    lines
}

/// One text input in the Q&A panel (fixed order matches the focus-handle
/// array).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiAskField {
    Question,
    Path,
}

impl AiAskField {
    /// Every field in display order.
    pub const ALL: [AiAskField; 2] = [AiAskField::Question, AiAskField::Path];

    /// Index into the app's per-field focus handles.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            AiAskField::Question => 0,
            AiAskField::Path => 1,
        }
    }

    /// Short label above the input.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            AiAskField::Question => "QUESTION",
            AiAskField::Path => "LIVE PATH (OPTIONAL)",
        }
    }

    /// Placeholder shown when the input is empty.
    #[must_use]
    pub const fn placeholder(self) -> &'static str {
        match self {
            AiAskField::Question => "Ask about vault snapshots, sizes, or a folder's scan summary",
            AiAskField::Path => "e.g. ~/Downloads (metadata summary only)",
        }
    }

    /// Read the field from the form.
    #[must_use]
    pub fn get(self, form: &AiAskForm) -> &str {
        match self {
            AiAskField::Question => &form.question,
            AiAskField::Path => &form.path,
        }
    }

    /// Mutable access for the key handler.
    pub fn get_mut(self, form: &mut AiAskForm) -> &mut String {
        match self {
            AiAskField::Question => &mut form.question,
            AiAskField::Path => &mut form.path,
        }
    }
}

/// Bound an answer for display (`… (truncated, N chars total)` suffix
/// when the answer exceeds `max` characters).
#[must_use]
pub fn bounded_answer(answer: &str, max: usize) -> String {
    let total = answer.chars().count();
    if total <= max {
        return answer.to_string();
    }
    let mut out: String = answer.chars().take(max).collect();
    let _ = write!(out, "… (truncated, {total} chars total)");
    out
}

/// Maximum partial-answer characters kept while a live Q&A reply is
/// streaming (same screen bound as the final answer rendering).
pub const MAX_STREAM_CHARS: usize = MAX_ANSWER_CHARS;

/// Pure streaming state for the Q&A panel's live asks: a monotonic
/// generation counter that gates stale deltas/results from superseded
/// asks, plus the partial answer accumulated for display — bounded to
/// [`MAX_STREAM_CHARS`] characters on screen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AiStreamBuffer {
    generation: u64,
    question: String,
    text: String,
    truncated: bool,
    active: bool,
}

impl AiStreamBuffer {
    /// Monotonic generation id of the current (or last) stream.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether a stream is currently in flight.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Whether `generation` is this buffer's current generation id
    /// (in-flight or finished; stale generations from a superseded ask
    /// return false).
    #[must_use]
    pub fn owns_generation(&self, generation: u64) -> bool {
        generation == self.generation
    }

    /// Question belonging to the current (or last) stream.
    #[must_use]
    pub fn question(&self) -> &str {
        &self.question
    }

    /// Accumulated partial answer (at most [`MAX_STREAM_CHARS`] chars).
    #[must_use]
    pub fn partial(&self) -> &str {
        &self.text
    }

    /// Begin a new stream generation (supersedes any in-flight stream;
    /// stale events from the old one are ignored), clearing the partial
    /// answer. Returns the new generation id.
    pub fn begin(&mut self, question: &str) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.question = question.to_string();
        self.text.clear();
        self.truncated = false;
        self.active = true;
        self.generation
    }

    /// Apply one delta for `generation`. Stale generations are ignored
    /// (returns false). Text past [`MAX_STREAM_CHARS`] is dropped and
    /// flagged for the display ellipsis. Returns true when the delta
    /// was applied.
    pub fn apply_delta(&mut self, generation: u64, delta: &str) -> bool {
        if !self.active || generation != self.generation {
            return false;
        }
        let room = MAX_STREAM_CHARS.saturating_sub(self.text.chars().count());
        if delta.chars().count() > room {
            self.truncated = true;
            if room > 0 {
                let piece: String = delta.chars().take(room).collect();
                self.text.push_str(&piece);
            }
        } else {
            self.text.push_str(delta);
        }
        true
    }

    /// Finish the stream for `generation` (ignored when stale).
    /// Returns true when the generation was the current active stream.
    pub fn finish(&mut self, generation: u64) -> bool {
        if !self.active || generation != self.generation {
            return false;
        }
        self.active = false;
        true
    }

    /// Invalidate any in-flight stream (its events are ignored) and
    /// clear the buffer (Clear conversation / vault switch).
    pub fn reset(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.question.clear();
        self.text.clear();
        self.truncated = false;
        self.active = false;
    }

    /// Partial answer text for display, bounded to
    /// [`MAX_STREAM_CHARS`] (with a trailing ellipsis when further
    /// streamed text was not kept).
    #[must_use]
    pub fn display_text(&self) -> String {
        if self.truncated {
            let mut out = self.text.clone();
            out.push('…');
            out
        } else {
            self.text.clone()
        }
    }
}

/// Lines for an in-flight streaming Q&A answer: a "Streaming…" status
/// line plus the bounded partial answer once any text has arrived.
#[must_use]
pub fn stream_lines(buffer: &AiStreamBuffer) -> Vec<String> {
    let mut lines = vec!["Streaming…".to_string()];
    let text = buffer.display_text();
    if !text.is_empty() {
        lines.push(format!("answer: {text}"));
    }
    lines
}

/// Honest state sentence for a Q&A reply.
#[must_use]
pub fn ask_state_line(report: &AiAskReport) -> String {
    if report.dry_run {
        "dry run — no request was sent; nothing was changed".to_string()
    } else if !report.sent {
        "no answer was requested; nothing was changed".to_string()
    } else {
        "read-only answer — advisory only; nothing was changed".to_string()
    }
}

/// Context provenance sentence (metadata only, never file contents).
#[must_use]
pub fn ask_context_line(report: &AiAskReport) -> String {
    if !report.context_included {
        return "context: none — the question alone was sent (no vault or folder metadata)"
            .to_string();
    }
    let sources = if report.context_sources.is_empty() {
        "(none)".to_string()
    } else {
        report.context_sources.join(", ")
    };
    let digest = report.context_digest.as_deref().unwrap_or("none");
    format!(
        "context: {} bytes from {sources} · digest {digest} (metadata only — file contents are never sent)",
        report.context_bytes
    )
}

/// Preview sentence for a dry-run Q&A reply.
#[must_use]
pub fn ask_preview_line(report: &AiAskReport) -> Option<String> {
    report
        .preview
        .as_ref()
        .map(|preview| format!("would send: {}", preview_line(preview)))
}

/// Headline for a Q&A reply.
#[must_use]
pub fn ask_headline(report: &AiAskReport) -> String {
    let state = if report.dry_run {
        "dry run — no request sent"
    } else if report.sent {
        "answered (read-only)"
    } else {
        "nothing sent"
    };
    format!(
        "AI ask ({state}) · model {} · context {} bytes",
        report.model, report.context_bytes
    )
}

/// Compact deterministic trace lines for read-only tool calls in a Q&A
/// report (`tool: <name> -> <bytes> bytes` or `-> error: <message>`).
#[must_use]
pub fn ask_tool_lines(report: &AiAskReport) -> Vec<String> {
    report
        .tool_calls
        .iter()
        .map(|call| {
            if let Some(error) = &call.error {
                format!("tool: {} -> error: {error}", call.name)
            } else {
                format!("tool: {} -> {} bytes", call.name, call.result_bytes)
            }
        })
        .collect()
}

/// Full Q&A report as plain lines (headline, state, context, preview or
/// bounded answer, usage/cost, notes).
#[must_use]
pub fn ask_report_lines(report: &AiAskReport) -> Vec<String> {
    let mut lines = vec![
        ask_headline(report),
        ask_state_line(report),
        ask_context_line(report),
    ];
    if !report.question.trim().is_empty() {
        lines.push(format!("question: {}", report.question));
    }
    if report.history_turns > 0 {
        lines.push(format!(
            "history: {} prior turn(s) included",
            report.history_turns
        ));
    }
    lines.extend(ask_tool_lines(report));
    if let Some(preview) = ask_preview_line(report) {
        lines.push(preview);
    }
    if !report.dry_run && report.sent {
        lines.push(format!(
            "answer: {}",
            bounded_answer(&report.answer, MAX_ANSWER_CHARS)
        ));
        lines.push(usage_line(&report.usage, report.estimated_cost_usd));
    }
    lines.extend(report.notes.iter().cloned());
    lines
}

/// Build a duplicate review request from the existing scan form request
/// (live folders, vault snapshots, or both — mirrors `duplicates scan`).
/// Only metadata is sent; snapshot members stay immutable and
/// suggestions are advisory.
///
/// # Errors
///
/// When the scan request has neither live paths nor snapshot settings,
/// or when snapshot-only mode conflicts with live paths.
pub fn build_ai_review_request(
    scan: &DuplicatesScanRequest,
    dry_run: bool,
) -> Result<AiDuplicatesRequest, String> {
    let scan_vault = scan.from_snapshots || scan.include_snapshots || !scan.seqs.is_empty();
    if scan.from_snapshots && !scan.include_snapshots && !scan.paths.is_empty() {
        return Err(
            "--from-snapshots scans snapshots instead of live paths; drop --path or add --include-snapshots"
                .to_string(),
        );
    }
    if scan.paths.is_empty() && !scan_vault {
        return Err(
            "AI duplicate review needs at least one live folder path or snapshot scan settings (--from-snapshots)"
                .to_string(),
        );
    }
    Ok(AiDuplicatesRequest {
        paths: scan.paths.clone(),
        from_snapshots: scan.from_snapshots,
        include_snapshots: scan.include_snapshots,
        seqs: scan.seqs.clone(),
        min_jaccard: scan.min_jaccard,
        chunk_kb: scan.chunk_kb,
        min_file_size: scan.min_file_size,
        max_file_size: scan.max_file_size,
        extensions: scan.extensions.clone(),
        perceptual: scan.perceptual,
        perceptual_max_distance: scan.perceptual_max_distance,
        max_files: scan.max_files,
        dry_run,
        ..AiDuplicatesRequest::default()
    })
}

/// Headline for a duplicate review report.
#[must_use]
pub fn review_headline(report: &AiDuplicateReviewReport) -> String {
    let state = if report.dry_run {
        "dry run — no request sent"
    } else if !report.sent {
        "nothing sent"
    } else {
        "advisory"
    };
    format!(
        "AI duplicate review ({state}) · {} suggestion(s) · {} cluster(s) sent of {} scanned · model {}",
        report.suggestions.len(),
        report.clusters_sent,
        report.clusters_in_scan,
        report.model
    )
}

/// Honest state sentence (dry run, nothing sent, or advisory-only).
#[must_use]
pub fn review_state_line(report: &AiDuplicateReviewReport) -> String {
    if report.dry_run {
        "dry run — no request was sent; nothing was deleted or moved".to_string()
    } else if !report.sent {
        "no duplicate clusters were sent to the model — nothing was deleted or moved".to_string()
    } else {
        "advisory only — nothing was deleted or moved (Trust law: exact clusters feed the confirmed cleanup flow; similar clusters need manual review)"
            .to_string()
    }
}

/// Preview sentence for a dry-run review report.
#[must_use]
pub fn review_preview_line(report: &AiDuplicateReviewReport) -> Option<String> {
    report.preview.as_ref().map(|preview| {
        format!(
            "would send {} cluster(s) · {} prompt chars to {} · model {} · json_mode {} · digest {}",
            report.clusters_sent,
            preview.total_prompt_chars,
            preview.endpoint,
            preview.model,
            preview.json_mode,
            report.prompt_digest
        )
    })
}

/// Headline for one suggestion (badge rendered separately).
#[must_use]
pub fn review_suggestion_headline(suggestion: &AiDuplicateSuggestion) -> String {
    format!(
        "cluster {} · {} · confidence {:.2} · reclaimable {} · advisory delete {}",
        suggestion.cluster_id,
        suggestion.kind.as_str(),
        suggestion.confidence,
        fmt_bytes(suggestion.reclaimable_bytes),
        fmt_bytes(suggestion.delete_bytes)
    )
}

/// Detail lines for one suggestion: keep/delete lists (bounded) + reason.
#[must_use]
pub fn review_suggestion_lines(
    suggestion: &AiDuplicateSuggestion,
    max_paths: usize,
) -> Vec<String> {
    vec![
        format!("keep: {}", bounded_paths(&suggestion.keep, max_paths)),
        format!(
            "delete (advisory): {}",
            bounded_paths(&suggestion.delete, max_paths)
        ),
        format!("reason: {}", suggestion.reason),
    ]
}

/// Full review report as plain lines (headline, state, usage, each
/// suggestion with its trust badge, notes).
#[must_use]
pub fn review_lines(report: &AiDuplicateReviewReport) -> Vec<String> {
    let mut lines = vec![review_headline(report), review_state_line(report)];
    if let Some(preview) = review_preview_line(report) {
        lines.push(preview);
    }
    if report.sent {
        lines.push(usage_line(&report.usage, report.estimated_cost_usd));
    }
    for suggestion in &report.suggestions {
        lines.push(format!("[{}]", trust_badge_label(&suggestion.trust)));
        lines.extend(review_suggestion_lines(suggestion, MAX_PATH_LINES));
    }
    lines.extend(report.notes.iter().cloned());
    lines
}

// ---------------------------------------------------------------------------
// AI folder organizer (plan → exact-id confirm → apply → undo)
// ---------------------------------------------------------------------------

/// Raw inputs and result state for the AI organizer panel.
#[derive(Debug, Clone, PartialEq)]
pub struct AiOrganizeFlow {
    /// Optional inventory cap (`--max-files`); empty = core default.
    pub max_files: String,
    /// Latest plan reply (plan + usage/cost/preview/notes).
    pub plan_report: Option<OrganizePlanReport>,
    /// Typed confirmation: must equal the exact `plan_id` before apply.
    pub confirm_input: String,
    /// Take a pre-organize vault snapshot before apply (default on).
    pub backup: bool,
    pub plan_error: Option<String>,
    pub apply_error: Option<String>,
    pub apply_report: Option<OrganizeApplyReport>,
    pub undo_error: Option<String>,
    pub undo_report: Option<OrganizeUndoReport>,
}

impl Default for AiOrganizeFlow {
    fn default() -> Self {
        Self {
            max_files: String::new(),
            plan_report: None,
            confirm_input: String::new(),
            backup: true,
            plan_error: None,
            apply_error: None,
            apply_report: None,
            undo_error: None,
            undo_report: None,
        }
    }
}

impl AiOrganizeFlow {
    /// The validated plan from the latest reply, if any.
    #[must_use]
    pub fn plan(&self) -> Option<&OrganizePlan> {
        self.plan_report
            .as_ref()
            .and_then(|report| report.plan.as_ref())
    }

    /// True when any plan, report, or error is displayed.
    #[must_use]
    pub fn has_state(&self) -> bool {
        self.plan_report.is_some()
            || self.plan_error.is_some()
            || self.apply_report.is_some()
            || self.apply_error.is_some()
            || self.undo_report.is_some()
            || self.undo_error.is_some()
    }

    /// Clear plan, confirmation, reports, and errors (keeps the
    /// snapshot-before-apply preference).
    pub fn reset_plan_state(&mut self) {
        self.plan_report = None;
        self.confirm_input.clear();
        self.plan_error = None;
        self.apply_error = None;
        self.apply_report = None;
        self.undo_error = None;
        self.undo_report = None;
    }

    /// Install a fresh plan reply; any earlier confirmation/report is
    /// cleared so a new plan always needs its own confirmation.
    pub fn set_plan_report(&mut self, report: OrganizePlanReport) {
        self.reset_plan_state();
        self.plan_report = Some(report);
    }

    /// Clear any plan/report and show a plan-generation error.
    pub fn set_plan_error(&mut self, error: impl Into<String>) {
        self.reset_plan_state();
        self.plan_error = Some(error.into());
    }

    /// True only when the typed confirmation equals the displayed plan id.
    #[must_use]
    pub fn confirm_matches(&self) -> bool {
        self.plan()
            .is_some_and(|plan| organize_confirm_matches(plan, &self.confirm_input))
    }

    /// Record an apply report (clears the typed confirmation and any
    /// earlier undo state; re-applying needs a fresh exact-id confirm).
    pub fn set_apply_report(&mut self, report: OrganizeApplyReport) {
        self.apply_report = Some(report);
        self.apply_error = None;
        self.confirm_input.clear();
        self.undo_error = None;
        self.undo_report = None;
    }

    /// Record an apply error.
    pub fn set_apply_error(&mut self, error: impl Into<String>) {
        self.apply_error = Some(error.into());
        self.apply_report = None;
    }

    /// Record an undo report.
    pub fn set_undo_report(&mut self, report: OrganizeUndoReport) {
        self.undo_report = Some(report);
        self.undo_error = None;
    }

    /// Record an undo error.
    pub fn set_undo_error(&mut self, error: impl Into<String>) {
        self.undo_error = Some(error.into());
        self.undo_report = None;
    }
}

/// One text input in the AI organizer panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiOrganizeField {
    MaxFiles,
    Confirm,
}

impl AiOrganizeField {
    /// Every field in display order.
    pub const ALL: [AiOrganizeField; 2] = [AiOrganizeField::MaxFiles, AiOrganizeField::Confirm];

    /// Index into the app's per-field focus handles.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            AiOrganizeField::MaxFiles => 0,
            AiOrganizeField::Confirm => 1,
        }
    }

    /// Short label above the input.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            AiOrganizeField::MaxFiles => "MAX FILES (OPTIONAL)",
            AiOrganizeField::Confirm => "TYPE THE EXACT PLAN ID TO CONFIRM",
        }
    }

    /// Placeholder shown when the input is empty.
    #[must_use]
    pub const fn placeholder(self) -> &'static str {
        match self {
            AiOrganizeField::MaxFiles => "500",
            AiOrganizeField::Confirm => "16-hex plan id shown above",
        }
    }

    /// Read the field from the flow state.
    #[must_use]
    pub fn get(self, flow: &AiOrganizeFlow) -> &str {
        match self {
            AiOrganizeField::MaxFiles => &flow.max_files,
            AiOrganizeField::Confirm => &flow.confirm_input,
        }
    }

    /// Mutable access for the key handler.
    pub fn get_mut(self, flow: &mut AiOrganizeFlow) -> &mut String {
        match self {
            AiOrganizeField::MaxFiles => &mut flow.max_files,
            AiOrganizeField::Confirm => &mut flow.confirm_input,
        }
    }
}

/// Build an organize plan request for `root`.
///
/// # Errors
///
/// Missing root, non-numeric max-files, or a max-files value outside
/// `1..=MAX_ORGANIZE_MAX_FILES`.
pub fn organize_plan_request(
    root: &str,
    max_files_text: &str,
    dry_run: bool,
) -> Result<AiOrganizePlanRequest, String> {
    let root = root.trim();
    if root.is_empty() {
        return Err(
            "enter a folder path in the live disk scan field to organize with AI".to_string(),
        );
    }
    let max_files_text = max_files_text.trim();
    let max_files = if max_files_text.is_empty() {
        None
    } else {
        let value = max_files_text
            .parse::<usize>()
            .map_err(|_| "max files must be a whole number".to_string())?;
        if value == 0 || value > limnium_core::organize::MAX_ORGANIZE_MAX_FILES {
            return Err(format!(
                "max files must be between 1 and {}",
                limnium_core::organize::MAX_ORGANIZE_MAX_FILES
            ));
        }
        Some(value)
    };
    Ok(AiOrganizePlanRequest {
        root: root.to_string(),
        max_files,
        dry_run,
    })
}

/// Exact plan-id confirmation check (leading/trailing whitespace ignored).
#[must_use]
pub fn organize_confirm_matches(plan: &OrganizePlan, typed: &str) -> bool {
    !plan.plan_id.is_empty() && typed.trim() == plan.plan_id
}

/// Build a confirmed organize apply request. One click is never enough:
/// the exact plan id must be typed first.
///
/// # Errors
///
/// Empty or non-matching confirmation text.
pub fn organize_apply_request(
    plan: &OrganizePlan,
    typed_confirm: &str,
    no_backup: bool,
) -> Result<AiOrganizeApplyRequest, String> {
    let typed = typed_confirm.trim();
    if typed.is_empty() {
        return Err("type the exact plan id to confirm this plan before applying".to_string());
    }
    if typed != plan.plan_id {
        return Err(
            "confirmation does not match this plan id — clear the plan and type the exact plan id shown above"
                .to_string(),
        );
    }
    Ok(AiOrganizeApplyRequest {
        plan: plan.clone(),
        confirm: Some(plan.plan_id.clone()),
        no_backup,
        tag: None,
        plan_file: None,
    })
}

/// Headline for an organize plan (advisory, nothing moved).
#[must_use]
pub fn organize_plan_headline(plan: &OrganizePlan) -> String {
    format!(
        "organize plan {} · {} move(s) · {} inventoried file(s) · root {} · plan only — no files moved",
        plan.plan_id,
        plan.moves.len(),
        plan.total_files,
        plan.root
    )
}

/// Bounded plan summary: headline, up to [`MAX_MOVE_LINES`] `from → to`
/// rows, a tail count when truncated, and core notes.
#[must_use]
pub fn organize_plan_summary_lines(plan: &OrganizePlan) -> Vec<String> {
    let mut lines = vec![organize_plan_headline(plan)];
    for item in plan.moves.iter().take(MAX_MOVE_LINES) {
        let reason = item.reason.trim();
        if reason.is_empty() {
            lines.push(format!("{} → {}", item.from, item.to));
        } else {
            lines.push(format!("{} → {} · {reason}", item.from, item.to));
        }
    }
    if plan.moves.len() > MAX_MOVE_LINES {
        lines.push(format!(
            "… {} more move(s) not shown",
            plan.moves.len() - MAX_MOVE_LINES
        ));
    }
    lines.extend(plan.notes.iter().cloned());
    lines
}

/// Lines for an organize plan reply (dry run, empty inventory, or plan).
#[must_use]
pub fn organize_plan_report_lines(report: &OrganizePlanReport) -> Vec<String> {
    let mut lines = Vec::new();
    let truncated = if report.inventory_truncated {
        " (truncated)"
    } else {
        ""
    };
    if report.dry_run {
        lines.push(format!(
            "organize plan dry run — no request sent, nothing moved · {} file(s) inventoried{truncated} · digest {}",
            report.files_in_inventory, report.prompt_digest
        ));
        if let Some(preview) = &report.preview {
            lines.push(preview_line(preview));
        }
    } else if !report.sent {
        lines.push(format!(
            "organize plan — nothing was sent to the model · {} file(s) inventoried{truncated}",
            report.files_in_inventory
        ));
    } else if let Some(plan) = &report.plan {
        lines.extend(organize_plan_summary_lines(plan));
        lines.push(usage_line(&report.usage, report.estimated_cost_usd));
    } else {
        lines.push(format!(
            "organize plan — no plan was built · {} file(s) inventoried{truncated}",
            report.files_in_inventory
        ));
    }
    lines.extend(report.notes.iter().cloned());
    lines
}

/// Lines for an organize apply report.
#[must_use]
pub fn organize_apply_report_lines(report: &OrganizeApplyReport) -> Vec<String> {
    let status = match report.status {
        OrganizeApplyStatus::Applied => "applied",
        OrganizeApplyStatus::Failed => "failed (stopped mid-flight)",
    };
    let mut lines = vec![format!(
        "organize apply {status} · plan {} · root {}",
        report.plan_id, report.root
    )];
    for item in &report.applied {
        lines.push(format!("moved {} → {}", item.from, item.to));
    }
    if !report.created_dirs.is_empty() {
        lines.push(format!(
            "created directories: {}",
            report.created_dirs.join(" · ")
        ));
    }
    let snapshot_line = match (report.backup_seq, report.backup_tag.as_deref()) {
        (Some(seq), Some(tag)) if !tag.is_empty() => {
            format!("pre-organize vault snapshot #{seq} ({tag})")
        }
        (Some(seq), _) => format!("pre-organize vault snapshot #{seq}"),
        (None, _) => "no pre-organize vault snapshot — undo relies on the journal".to_string(),
    };
    lines.push(snapshot_line);
    lines.push(format!("journal: {}", report.journal_path));
    lines.push(format!("undo: {}", report.undo_command));
    if let Some(error) = &report.error {
        lines.push(format!("error: {error}"));
    }
    lines.extend(report.notes.iter().cloned());
    lines
}

/// Lines for an organize undo report.
#[must_use]
pub fn organize_undo_report_lines(report: &OrganizeUndoReport) -> Vec<String> {
    let status = match report.status {
        OrganizeUndoStatus::Undone => "undone",
        OrganizeUndoStatus::Conflict => "conflict",
    };
    let mut lines = vec![format!(
        "organize undo {status} · plan {} · root {}",
        report.plan_id, report.root
    )];
    for item in &report.reversed {
        lines.push(format!("reversed {} → {}", item.to, item.from));
    }
    if !report.removed_dirs.is_empty() {
        lines.push(format!(
            "removed empty directories: {}",
            report.removed_dirs.join(" · ")
        ));
    }
    if !report.remaining.is_empty() {
        lines.push(format!(
            "remaining applied moves: {}",
            report.remaining.len()
        ));
    }
    lines.push(format!("journal: {}", report.journal_path));
    if let Some(error) = &report.error {
        lines.push(format!("error: {error}"));
    }
    lines.extend(report.notes.iter().cloned());
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnium_core::ai::{
        AiDuplicateSuggestion, AiTestReport, AiUsage, DEFAULT_DUPLICATE_REVIEW_CLUSTERS,
    };
    use limnium_core::duplicates::DuplicateKind;
    use limnium_core::organize::{OrganizeAppliedMove, OrganizeMove};

    fn sample_config_view() -> AiConfigView {
        AiConfigView {
            endpoint: "http://127.0.0.1:11434/v1/chat/completions".to_string(),
            model: "llama3".to_string(),
            api_key_ref: Some("env:OPENAI_API_KEY".to_string()),
            max_output_tokens: 512,
            timeout_secs: 30,
            json_mode: true,
            configured: true,
            valid: true,
            input_cost_per_million_usd: Some(0.5),
            output_cost_per_million_usd: Some(1.5),
            ..AiConfigView::default()
        }
    }

    fn sample_plan() -> OrganizePlan {
        let mut plan = OrganizePlan {
            schema: limnium_core::organize::ORGANIZE_PLAN_SCHEMA,
            plan_id: "0123456789abcdef".to_string(),
            root: "/tmp/root".to_string(),
            moves: vec![
                OrganizeMove {
                    from: "a.txt".to_string(),
                    to: "docs/a.txt".to_string(),
                    reason: "document".to_string(),
                    source_sha256: None,
                },
                OrganizeMove {
                    from: "b.txt".to_string(),
                    to: "docs/b.txt".to_string(),
                    reason: "document".to_string(),
                    source_sha256: None,
                },
            ],
            total_files: 2,
            notes: vec!["plan only".to_string()],
        };
        plan.plan_id = limnium_core::organize::organize_plan_digest(&plan).expect("digest");
        plan
    }

    #[test]
    fn config_form_builds_valid_patch_and_rejects_raw_secrets() {
        let form = AiConfigForm {
            endpoint: " http://127.0.0.1:11434/v1/chat/completions ".to_string(),
            model: " llama3 ".to_string(),
            api_key_ref: "env:OPENAI_API_KEY".to_string(),
            max_output_tokens: "512".to_string(),
            json_mode: false,
        };
        let request = form.build_request().expect("valid form");
        assert_eq!(
            request.endpoint.as_deref(),
            Some("http://127.0.0.1:11434/v1/chat/completions")
        );
        assert_eq!(request.model.as_deref(), Some("llama3"));
        assert_eq!(request.api_key_ref.as_deref(), Some("env:OPENAI_API_KEY"));
        assert!(!request.clear_api_key_ref);
        assert_eq!(request.max_output_tokens, Some(512));
        assert_eq!(request.json_mode, Some(false));

        let blank_ref = AiConfigForm {
            api_key_ref: String::new(),
            ..form.clone()
        }
        .build_request()
        .expect("blank ref clears");
        assert!(blank_ref.api_key_ref.is_none());
        assert!(blank_ref.clear_api_key_ref);

        let raw_secret = AiConfigForm {
            api_key_ref: "sk-raw-secret-value".to_string(),
            ..form.clone()
        }
        .build_request()
        .expect_err("raw secret must be rejected");
        assert!(
            raw_secret.contains("env:NAME") && raw_secret.contains("file:PATH"),
            "{raw_secret}"
        );
        assert!(
            !raw_secret.contains("sk-raw-secret-value"),
            "raw secret must not be echoed: {raw_secret}"
        );

        let file_ref = AiConfigForm {
            api_key_ref: "file:/tmp/key".to_string(),
            ..form.clone()
        }
        .build_request()
        .expect("file ref accepted");
        assert_eq!(file_ref.api_key_ref.as_deref(), Some("file:/tmp/key"));

        let missing_model = AiConfigForm {
            model: "  ".to_string(),
            ..form.clone()
        }
        .build_request()
        .expect_err("model required");
        assert!(missing_model.contains("model"), "{missing_model}");

        let bad_tokens = AiConfigForm {
            max_output_tokens: "0".to_string(),
            ..form.clone()
        }
        .build_request()
        .expect_err("zero tokens rejected");
        assert!(bad_tokens.contains("max output tokens"), "{bad_tokens}");
    }

    #[test]
    fn config_form_roundtrips_view_and_reports_status() {
        let view = sample_config_view();
        let form = AiConfigForm::from_view(&view);
        assert_eq!(form.model, "llama3");
        assert_eq!(form.api_key_ref, "env:OPENAI_API_KEY");
        assert_eq!(form.max_output_tokens, "512");
        assert!(form.json_mode);

        assert_eq!(
            AiConfigStatus::from_view(Some(&view), false),
            AiConfigStatus::Configured
        );
        assert_eq!(
            AiConfigStatus::from_view(None, true),
            AiConfigStatus::Offline
        );
        assert_eq!(
            AiConfigStatus::from_view(None, false),
            AiConfigStatus::Unavailable
        );
        let invalid = AiConfigView {
            valid: false,
            configured: true,
            validation_error: Some("bad".to_string()),
            ..view.clone()
        };
        assert_eq!(
            AiConfigStatus::from_view(Some(&invalid), false),
            AiConfigStatus::Invalid
        );
        assert!(config_validation_line(&invalid).is_some());
        assert!(config_validation_line(&view).is_none());

        let lines = config_detail_lines(&view);
        assert!(lines.iter().any(|line| line.contains("env:OPENAI_API_KEY")));
        assert!(lines
            .iter()
            .any(|line| line.contains("max output tokens: 512")));
    }

    #[test]
    fn test_report_lines_cover_dry_run_and_live_states() {
        let dry = AiTestReport {
            schema: 1,
            dry_run: true,
            sent: false,
            endpoint: "http://127.0.0.1:1/v1".to_string(),
            model: "m".to_string(),
            prompt_digest: "digest".to_string(),
            preview: None,
            ok: None,
            reply: None,
            usage: AiUsage::default(),
            estimated_cost_usd: None,
            notes: vec!["dry".to_string()],
        };
        let lines = test_report_lines(&dry);
        assert!(lines.iter().any(|line| line.contains("dry run")));
        assert!(lines.iter().any(|line| line.contains("not resolved")));

        let live = AiTestReport {
            dry_run: false,
            sent: true,
            ok: Some(true),
            reply: Some(serde_json::json!({"ok": true})),
            usage: AiUsage {
                prompt_tokens: Some(11),
                completion_tokens: Some(7),
                total_tokens: Some(18),
            },
            estimated_cost_usd: Some(0.0012),
            ..dry
        };
        let lines = test_report_lines(&live);
        let joined = lines.join("\n");
        assert!(joined.contains("connection test OK"), "{joined}");
        assert!(joined.contains("total 18"), "{joined}");
        assert!(joined.contains("estimated cost $0.0012"), "{joined}");
        assert!(usage_line(&AiUsage::default(), None).contains("not reported"));
    }

    #[test]
    fn ai_review_request_copies_live_and_snapshot_scan_settings() {
        let empty = DuplicatesScanRequest::default();
        let error =
            build_ai_review_request(&empty, true).expect_err("empty scan cannot be AI-reviewed");
        assert!(
            error.contains("at least one live folder path or snapshot"),
            "{error}"
        );

        let conflicting = DuplicatesScanRequest {
            paths: vec!["/tmp/live".to_string()],
            from_snapshots: true,
            ..DuplicatesScanRequest::default()
        };
        let conflict = build_ai_review_request(&conflicting, true)
            .expect_err("from_snapshots with live paths is rejected");
        assert!(conflict.contains("--from-snapshots"), "{conflict}");

        let snapshot_only = DuplicatesScanRequest {
            from_snapshots: true,
            seqs: vec![2, 3],
            ..DuplicatesScanRequest::default()
        };
        let snapshot_request = build_ai_review_request(&snapshot_only, true)
            .expect("snapshot-only scan can be AI-reviewed");
        assert!(
            snapshot_request.paths.is_empty(),
            "snapshot-only scan carries no live paths"
        );
        assert!(snapshot_request.from_snapshots);
        assert!(!snapshot_request.include_snapshots);
        assert_eq!(snapshot_request.seqs, vec![2, 3]);
        assert!(snapshot_request.dry_run);

        let scan = DuplicatesScanRequest {
            paths: vec!["/tmp/live".to_string()],
            include_snapshots: true,
            seqs: vec![7],
            min_jaccard: 0.4,
            chunk_kb: Some(16),
            min_file_size: 1000,
            max_file_size: Some(2000),
            extensions: vec!["jpg".to_string()],
            perceptual: false,
            perceptual_max_distance: 12,
            max_files: Some(50),
            ..DuplicatesScanRequest::default()
        };
        let request = build_ai_review_request(&scan, true).expect("live scan");
        assert_eq!(request.paths, vec!["/tmp/live".to_string()]);
        assert!(!request.from_snapshots);
        assert!(request.include_snapshots);
        assert_eq!(request.seqs, vec![7]);
        assert!(
            (request.min_jaccard - 0.4).abs() < f64::EPSILON,
            "min_jaccard copied: {}",
            request.min_jaccard
        );
        assert_eq!(request.chunk_kb, Some(16));
        assert_eq!(request.min_file_size, 1000);
        assert_eq!(request.max_file_size, Some(2000));
        assert_eq!(request.extensions, vec!["jpg".to_string()]);
        assert!(!request.perceptual);
        assert_eq!(request.perceptual_max_distance, 12);
        assert_eq!(request.max_files, Some(50));
        assert_eq!(request.max_clusters, DEFAULT_DUPLICATE_REVIEW_CLUSTERS);
        assert!(request.dry_run);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ask_form_builds_request_and_formats_bounded_read_only_report() {
        let mut form = AiAskForm::default();
        assert!(!form.include_vault, "vault context is opt-in");
        let empty = form
            .build_request(true)
            .expect_err("empty question is refused");
        assert!(empty.contains("enter a question"), "{empty}");

        form.question = "  how many snapshots?  ".to_string();
        form.include_vault = true;
        form.path = "  /tmp/space  ".to_string();
        let request = form.build_request(true).expect("valid ask");
        assert_eq!(request.question, "how many snapshots?");
        assert!(request.include_vault);
        assert_eq!(request.path.as_deref(), Some("/tmp/space"));
        assert!(request.dry_run);
        assert!(!request.stream, "dry run previews without streaming");

        form.path = "   ".to_string();
        let no_path = form.build_request(false).expect("blank path omitted");
        assert!(no_path.path.is_none(), "blank path is omitted");
        assert!(!no_path.dry_run);
        assert!(no_path.stream, "live asks stream the answer");

        form.question = "x".repeat(limnium_core::ai::ASK_MAX_QUESTION_CHARS + 1);
        let too_long = form
            .build_request(true)
            .expect_err("over-long question refused");
        assert!(too_long.contains("too long"), "{too_long}");

        let dry = AiAskReport {
            schema: 1,
            dry_run: true,
            sent: false,
            endpoint: "http://127.0.0.1:1/v1".to_string(),
            model: "mock".to_string(),
            prompt_digest: "digest".to_string(),
            question: "how many snapshots?".to_string(),
            context_included: true,
            context_bytes: 128,
            context_digest: Some("ctxdigest".to_string()),
            context_sources: vec!["vault".to_string()],
            preview: Some(AiRequestPreview {
                purpose: "ask".to_string(),
                endpoint: "http://127.0.0.1:1/v1".to_string(),
                model: "mock".to_string(),
                authorization: "none".to_string(),
                api_key_ref: None,
                json_mode: false,
                temperature: 0.0,
                max_output_tokens: 1024,
                system_chars: 10,
                user_chars: 20,
                total_prompt_chars: 30,
                request_bytes: 100,
                prompt_digest: "digest".to_string(),
                history_turns: 0,
                history_chars: 0,
                stream: false,
                tools: false,
            }),
            usage: AiUsage::default(),
            estimated_cost_usd: None,
            answer: String::new(),
            notes: vec!["dry run: no request sent".to_string()],
            history_turns: 0,
            tool_calls: Vec::new(),
            streamed: false,
        };
        let dry_lines = ask_report_lines(&dry).join("\n");
        assert!(dry_lines.contains("AI ask (dry run"), "{dry_lines}");
        assert!(dry_lines.contains("no request was sent"), "{dry_lines}");
        assert!(dry_lines.contains("would send:"), "{dry_lines}");
        assert!(dry_lines.contains("vault"), "{dry_lines}");
        assert!(dry_lines.contains("metadata only"), "{dry_lines}");

        let long_answer = "a".repeat(MAX_ANSWER_CHARS + 100);
        let live = AiAskReport {
            dry_run: false,
            sent: true,
            context_included: false,
            context_bytes: 0,
            context_digest: None,
            context_sources: Vec::new(),
            preview: None,
            usage: AiUsage {
                prompt_tokens: Some(5),
                completion_tokens: Some(7),
                total_tokens: Some(12),
            },
            estimated_cost_usd: Some(0.0025),
            answer: long_answer,
            notes: vec!["advisory only".to_string()],
            ..dry
        };
        let live_lines = ask_report_lines(&live);
        let joined = live_lines.join("\n");
        assert!(joined.contains("read-only answer"), "{joined}");
        assert!(joined.contains("nothing was changed"), "{joined}");
        assert!(joined.contains("context: none"), "{joined}");
        assert!(
            joined.contains("truncated, 4100 chars total"),
            "answer preview bounded: {joined}"
        );
        assert!(joined.contains("total 12"), "{joined}");
        assert!(joined.contains("estimated cost $0.0025"), "{joined}");
        assert!(joined.contains("advisory only"), "{joined}");
        assert!(
            bounded_answer("short", 10) == "short",
            "short answers unchanged"
        );
    }

    #[test]
    fn ask_conversation_is_bounded_records_live_turns_and_clears() {
        let mut conversation = AiConversation::default();
        assert!(conversation.is_empty());
        assert!(
            conversation_lines(&conversation).is_empty(),
            "empty conversation has no lines"
        );
        assert!(conversation.record("first q", "first a").is_ok());
        assert!(conversation.record("second q", "second a").is_ok());
        assert_eq!(conversation.turns().len(), 2);
        assert_eq!(
            conversation_lines(&conversation),
            vec![
                "Q1: first q".to_string(),
                "A1: first a".to_string(),
                "Q2: second q".to_string(),
                "A2: second a".to_string(),
            ]
        );
        // Recording more than the cap keeps the newest turns only.
        for index in 0..10 {
            conversation
                .record(&format!("q{index}"), &format!("a{index}"))
                .expect("record");
        }
        assert_eq!(
            conversation.turns().len(),
            limnium_core::ai::ASK_MAX_HISTORY_TURNS
        );
        assert_eq!(conversation.turns().last().expect("last").question, "q9");
        assert!(conversation
            .turns()
            .iter()
            .all(|turn| !turn.question.starts_with("first")));
        // Overlong answers are truncated with an ellipsis by the shared helper.
        let long = "x".repeat(limnium_core::ai::ASK_MAX_HISTORY_ANSWER_CHARS + 30);
        let mut single = AiConversation::default();
        single.record("long q", &long).expect("record long");
        assert_eq!(
            single.turns()[0].answer.chars().count(),
            limnium_core::ai::ASK_MAX_HISTORY_ANSWER_CHARS + 1
        );
        assert!(single.turns()[0].answer.ends_with('…'));
        // An unbounded question is rejected and leaves the transcript intact.
        let huge = "q".repeat(limnium_core::ai::ASK_MAX_QUESTION_CHARS + 1);
        let err = single.record(&huge, "a").expect_err("huge question");
        assert!(err.contains("too long"), "{err}");
        assert_eq!(single.turns().len(), 1);
        single.clear();
        assert!(single.is_empty());
    }

    #[test]
    fn stream_buffer_accumulates_caps_and_gates_stale_generations() {
        let mut buffer = AiStreamBuffer::default();
        assert!(!buffer.is_active());
        assert_eq!(buffer.generation(), 0);
        assert!(!buffer.owns_generation(5));
        assert!(!buffer.apply_delta(0, "ignored when idle"));
        assert_eq!(buffer.partial(), "");

        let first = buffer.begin("first question");
        assert_eq!(first, 1);
        assert!(buffer.is_active());
        assert_eq!(buffer.question(), "first question");
        assert!(buffer.owns_generation(first));
        assert!(buffer.apply_delta(first, "Hel"));
        assert!(buffer.apply_delta(first, "lo"));
        assert_eq!(buffer.partial(), "Hello");
        assert_eq!(
            stream_lines(&buffer),
            vec!["Streaming…".to_string(), "answer: Hello".to_string()]
        );
        assert!(buffer.finish(first));
        assert!(!buffer.is_active(), "finish ends the stream");
        assert!(
            !buffer.apply_delta(first, "late"),
            "finished rejects deltas"
        );
        assert!(!buffer.finish(first), "second finish is ignored");

        // A new ask supersedes the previous generation; stale deltas and
        // stale finishes are ignored.
        let second = buffer.begin("second question");
        assert_eq!(second, 2);
        assert!(buffer.partial().is_empty(), "begin clears the buffer");
        assert!(buffer.is_active());
        assert!(!buffer.apply_delta(first, "stale"));
        assert!(!buffer.finish(first), "stale finish ignored");
        assert!(
            buffer.is_active(),
            "stale finish does not end the new stream"
        );
        assert!(!buffer.owns_generation(first));
        assert!(buffer.apply_delta(second, "fresh"));
        assert_eq!(buffer.partial(), "fresh");
        assert!(stream_lines(&buffer).join("\n").contains("fresh"));

        // Reset invalidates the in-flight generation and clears state.
        buffer.reset();
        assert!(!buffer.is_active());
        assert_eq!(buffer.partial(), "");
        assert_eq!(buffer.question(), "");
        assert!(!buffer.owns_generation(second));
        assert!(!buffer.apply_delta(second, "after reset"));

        // The partial answer is capped at MAX_STREAM_CHARS on screen.
        let third = buffer.begin("long");
        let chunk = "x".repeat(MAX_STREAM_CHARS / 2 + 10);
        assert!(buffer.apply_delta(third, &chunk));
        assert!(buffer.apply_delta(third, &chunk));
        assert_eq!(buffer.partial().chars().count(), MAX_STREAM_CHARS);
        assert!(
            buffer.display_text().ends_with('…'),
            "overflow is flagged with an ellipsis"
        );
        assert_eq!(buffer.display_text().chars().count(), MAX_STREAM_CHARS + 1);
        // A multi-byte delta is truncated on a character boundary.
        let fourth = buffer.begin("unicode");
        let wide = "é".repeat(MAX_STREAM_CHARS + 5);
        assert!(buffer.apply_delta(fourth, &wide));
        assert_eq!(buffer.partial().chars().count(), MAX_STREAM_CHARS);
        assert!(buffer.display_text().ends_with('…'));
        let lines = stream_lines(&buffer);
        assert_eq!(lines[0], "Streaming…");
        assert!(lines[1].starts_with("answer: é"));
    }

    #[test]
    fn ask_form_carries_bounded_history_and_tools_toggle_into_request() {
        let mut form = AiAskForm {
            question: "follow up?".to_string(),
            include_vault: false,
            path: String::new(),
            tools: true,
        };
        let history = vec![limnium_core::ai::AskHistoryTurn {
            question: "first".to_string(),
            answer: "answer".to_string(),
        }];
        let request = form
            .build_request_with_history(false, &history)
            .expect("ask with history");
        assert!(request.tools, "tools toggle carried into the request");
        assert_eq!(request.history, history);
        assert_eq!(request.history.len(), 1);
        assert!(
            form.build_request(true).expect("plain").history.is_empty(),
            "plain request carries no history"
        );
        assert!(form.build_request(true).expect("plain").tools);
        form.tools = false;
        assert!(!form.build_request(true).expect("plain").tools);
        // Invalid history fails clearly.
        let invalid = vec![limnium_core::ai::AskHistoryTurn {
            question: "  ".to_string(),
            answer: "a".to_string(),
        }];
        let err = form
            .build_request_with_history(false, &invalid)
            .expect_err("empty history question");
        assert!(err.contains("empty question"), "{err}");

        // Tool trace and history count appear in the report lines.
        let report = AiAskReport {
            schema: 1,
            dry_run: false,
            sent: true,
            endpoint: "http://127.0.0.1:1/v1".to_string(),
            model: "mock".to_string(),
            prompt_digest: "digest".to_string(),
            question: "follow up?".to_string(),
            context_included: false,
            context_bytes: 0,
            context_digest: None,
            context_sources: Vec::new(),
            preview: None,
            usage: AiUsage::default(),
            estimated_cost_usd: None,
            answer: "tool answer".to_string(),
            notes: Vec::new(),
            history_turns: 1,
            tool_calls: vec![
                limnium_core::ai::AiToolCallRecord {
                    name: "find_snapshots".to_string(),
                    arguments_digest: "a".repeat(64),
                    result_bytes: 128,
                    error: None,
                },
                limnium_core::ai::AiToolCallRecord {
                    name: "context_overview".to_string(),
                    arguments_digest: "b".repeat(64),
                    result_bytes: 40,
                    error: Some("unknown tool".to_string()),
                },
            ],
            streamed: false,
        };
        let lines = ask_report_lines(&report).join("\n");
        assert!(
            lines.contains("history: 1 prior turn(s) included"),
            "{lines}"
        );
        assert!(
            lines.contains("tool: find_snapshots -> 128 bytes"),
            "{lines}"
        );
        assert!(
            lines.contains("tool: context_overview -> error: unknown tool"),
            "{lines}"
        );
        assert!(lines.contains("answer: tool answer"), "{lines}");
    }

    #[test]
    fn review_badges_and_lines_distinguish_exact_from_review_required() {
        assert_eq!(trust_badge_label("exact"), "EXACT · advisory");
        assert_eq!(
            trust_badge_label("review_required"),
            "REVIEW REQUIRED · advisory"
        );
        assert!(!trust_requires_review("exact"));
        assert!(trust_requires_review("review_required"));

        let exact = AiDuplicateSuggestion {
            cluster_id: "exact-1".to_string(),
            kind: DuplicateKind::Exact,
            trust: "exact".to_string(),
            advisory: true,
            keep: vec!["/tmp/a".to_string()],
            delete: vec!["/tmp/b".to_string()],
            confidence: 0.9,
            reason: "identical".to_string(),
            reclaimable_bytes: 1000,
            delete_bytes: 1000,
        };
        let similar = AiDuplicateSuggestion {
            cluster_id: "near-1".to_string(),
            kind: DuplicateKind::Near,
            trust: "review_required".to_string(),
            advisory: true,
            keep: vec!["/tmp/a".to_string()],
            delete: vec!["/tmp/b".to_string()],
            confidence: 0.5,
            reason: "similar".to_string(),
            reclaimable_bytes: 500,
            delete_bytes: 0,
        };
        let report = AiDuplicateReviewReport {
            schema: 1,
            dry_run: false,
            sent: true,
            endpoint: "http://127.0.0.1:1/v1".to_string(),
            model: "mock".to_string(),
            prompt_digest: "digest".to_string(),
            files_scanned: 2,
            bytes_scanned: 2000,
            exact_clusters: 1,
            near_clusters: 1,
            perceptual_clusters: 0,
            clusters_in_scan: 2,
            clusters_sent: 2,
            clusters_truncated: false,
            members_truncated: false,
            preview: None,
            usage: AiUsage::default(),
            estimated_cost_usd: None,
            suggestions: vec![exact, similar],
            notes: vec!["advisory only".to_string()],
        };
        let lines = review_lines(&report);
        let joined = lines.join("\n");
        assert!(
            joined.contains("EXACT · advisory") && joined.contains("REVIEW REQUIRED · advisory"),
            "{joined}"
        );
        assert!(joined.contains("nothing was deleted or moved"), "{joined}");
        assert!(joined.contains("keep: /tmp/a"), "{joined}");
        assert!(joined.contains("delete (advisory): /tmp/b"), "{joined}");

        let dry_report = AiDuplicateReviewReport {
            dry_run: true,
            sent: false,
            suggestions: Vec::new(),
            ..report.clone()
        };
        let dry_lines = review_lines(&dry_report);
        assert!(dry_lines.iter().any(|line| line.contains("dry run")));
        assert!(dry_lines.iter().any(|line| line.contains("nothing")));

        let many: Vec<String> = (0..12).map(|i| format!("p{i}")).collect();
        let bounded = bounded_paths(&many, 3);
        assert!(bounded.contains("p0 · p1 · p2"), "{bounded}");
        assert!(bounded.contains("+9 more"), "{bounded}");
    }

    #[test]
    fn organize_flow_gates_apply_on_exact_plan_id_and_formats_bounded_summary() {
        let plan = sample_plan();
        let mut flow = AiOrganizeFlow::default();
        assert!(flow.backup, "backup defaults on");
        assert!(!flow.confirm_matches());

        let report = OrganizePlanReport {
            schema: limnium_core::organize::ORGANIZE_REPORT_SCHEMA,
            dry_run: false,
            sent: true,
            endpoint: "http://127.0.0.1:1/v1".to_string(),
            model: "mock".to_string(),
            prompt_digest: "digest".to_string(),
            root: plan.root.clone(),
            files_in_inventory: plan.total_files,
            inventory_truncated: false,
            skipped_symlinks: 0,
            preview: None,
            usage: AiUsage::default(),
            estimated_cost_usd: None,
            plan: Some(plan.clone()),
            moves_proposed: plan.moves.len(),
            notes: Vec::new(),
        };
        flow.set_plan_report(report.clone());
        assert!(!flow.confirm_matches());
        let empty = organize_apply_request(&plan, "", false).expect_err("empty confirm refused");
        assert!(empty.contains("type the exact plan id"), "{empty}");
        let wrong = organize_apply_request(&plan, "ffffffffffffffff", false)
            .expect_err("wrong confirm refused");
        assert!(wrong.contains("does not match"), "{wrong}");
        assert!(
            organize_confirm_matches(&plan, &format!("  {}  ", plan.plan_id)),
            "surrounding whitespace ignored"
        );
        let request = organize_apply_request(&plan, &plan.plan_id, false).expect("exact confirm");
        assert_eq!(request.confirm.as_deref(), Some(plan.plan_id.as_str()));
        assert!(!request.no_backup);
        assert_eq!(request.plan.plan_id, plan.plan_id);

        flow.confirm_input = plan.plan_id.clone();
        assert!(flow.confirm_matches());
        flow.set_plan_error("boom");
        assert!(flow.has_state(), "error counts as state");
        assert!(flow.plan().is_none());
        assert!(
            flow.confirm_input.is_empty(),
            "new plan clears confirmation"
        );

        let lines = organize_plan_summary_lines(&plan);
        let joined = lines.join("\n");
        assert!(joined.contains("no files moved"), "{joined}");
        assert!(joined.contains("a.txt → docs/a.txt"), "{joined}");

        // Bounded moves: 25 moves render 20 rows plus a tail count.
        let many_plan = OrganizePlan {
            moves: (0..25)
                .map(|i| OrganizeMove {
                    from: format!("f{i:02}.txt"),
                    to: format!("docs/f{i:02}.txt"),
                    reason: "collect".to_string(),
                    source_sha256: None,
                })
                .collect(),
            total_files: 25,
            ..plan.clone()
        };
        let bounded = organize_plan_summary_lines(&many_plan);
        assert!(
            bounded.iter().any(|line| line.contains("5 more move(s)")),
            "{bounded:?}"
        );
        assert_eq!(
            bounded.iter().filter(|line| line.contains(" → ")).count(),
            MAX_MOVE_LINES
        );

        // Dry-run and empty-inventory states are honest.
        let dry = OrganizePlanReport {
            dry_run: true,
            sent: false,
            plan: None,
            preview: None,
            ..report.clone()
        };
        let dry_lines = organize_plan_report_lines(&dry).join("\n");
        assert!(
            dry_lines.contains("no request sent, nothing moved"),
            "{dry_lines}"
        );
        let empty = OrganizePlanReport {
            dry_run: false,
            sent: false,
            plan: None,
            ..report
        };
        let empty_lines = organize_plan_report_lines(&empty).join("\n");
        assert!(empty_lines.contains("nothing was sent"), "{empty_lines}");
    }

    #[test]
    fn organize_plan_request_validates_root_and_max_files() {
        let error = organize_plan_request("  ", "", false).expect_err("root required");
        assert!(error.contains("folder path"), "{error}");
        let request = organize_plan_request("/tmp/root", "", true).expect("default max files");
        assert_eq!(request.root, "/tmp/root");
        assert!(request.max_files.is_none());
        assert!(request.dry_run);
        let request = organize_plan_request("/tmp/root", "250", false).expect("custom max files");
        assert_eq!(request.max_files, Some(250));
        let bad = organize_plan_request("/tmp/root", "abc", false).expect_err("non-numeric");
        assert!(bad.contains("whole number"), "{bad}");
        let zero = organize_plan_request("/tmp/root", "0", false).expect_err("zero rejected");
        assert!(zero.contains("between 1 and"), "{zero}");
        let over = organize_plan_request("/tmp/root", "999999", false).expect_err("over cap");
        assert!(over.contains("between 1 and"), "{over}");
    }

    #[test]
    fn organize_apply_and_undo_report_lines_are_explicit() {
        let apply = OrganizeApplyReport {
            schema: limnium_core::organize::ORGANIZE_REPORT_SCHEMA,
            plan_id: "0123456789abcdef".to_string(),
            root: "/tmp/root".to_string(),
            status: OrganizeApplyStatus::Applied,
            applied: vec![OrganizeAppliedMove {
                from: "a.txt".to_string(),
                to: "docs/a.txt".to_string(),
            }],
            created_dirs: vec!["docs".to_string()],
            journal_path: "/tmp/vault/organize-0123456789abcdef.json".to_string(),
            backup_seq: Some(7),
            backup_tag: Some("pre-organize".to_string()),
            error: None,
            undo_command: "limnium ai organize undo --plan <plan-file>".to_string(),
            notes: Vec::new(),
        };
        let lines = organize_apply_report_lines(&apply).join("\n");
        assert!(lines.contains("organize apply applied"), "{lines}");
        assert!(lines.contains("moved a.txt → docs/a.txt"), "{lines}");
        assert!(lines.contains("pre-organize vault snapshot #7"), "{lines}");
        assert!(lines.contains("undo: limnium ai organize undo"), "{lines}");

        let no_backup = OrganizeApplyReport {
            backup_seq: None,
            backup_tag: None,
            ..apply
        };
        let lines = organize_apply_report_lines(&no_backup).join("\n");
        assert!(
            lines.contains("no pre-organize vault snapshot — undo relies on the journal"),
            "{lines}"
        );

        let undo = OrganizeUndoReport {
            schema: limnium_core::organize::ORGANIZE_REPORT_SCHEMA,
            plan_id: "0123456789abcdef".to_string(),
            root: "/tmp/root".to_string(),
            status: OrganizeUndoStatus::Conflict,
            reversed: Vec::new(),
            removed_dirs: Vec::new(),
            remaining: vec![OrganizeAppliedMove {
                from: "a.txt".to_string(),
                to: "docs/a.txt".to_string(),
            }],
            journal_path: "/tmp/vault/organize-0123456789abcdef.json".to_string(),
            error: Some("original path occupied".to_string()),
            notes: Vec::new(),
        };
        let lines = organize_undo_report_lines(&undo).join("\n");
        assert!(lines.contains("organize undo conflict"), "{lines}");
        assert!(lines.contains("remaining applied moves: 1"), "{lines}");
        assert!(lines.contains("error: original path occupied"), "{lines}");
    }
}
