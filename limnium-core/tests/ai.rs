//! AI provider layer, AI duplicate review, and read-only Q&A tests.
//! Every test uses its own unique temp directory and a local mock
//! chat-completions server; no real network is ever touched.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::MockAi;
use limnium_core::ai::{
    answer_question, answer_question_with_options, answer_question_with_options_and_backend,
    ask_space_context, ask_vault_context, bound_ask_history, build_ask_prompt,
    build_ask_prompt_with_history, build_duplicate_review_prompt, complete_json,
    parse_json_content, preview_request, preview_request_with_options, prompt_digest,
    prompt_digest_with_history, redact_endpoint, review_duplicates, test_connection,
    validate_ai_endpoint, validate_duplicate_review_response, AiAskReport, AiClient, AiConfig,
    AiDuplicateReviewOptions, AiDuplicateSuggestion, AskContext, AskHistoryTurn, AskOptions,
    AskSnapshotRow, AskSpaceContext, AskSpaceDirRow, AskSpaceFileRow, AskVaultContext,
    DuplicateReviewPrompt, ASK_MAX_CONTEXT_BYTES, ASK_MAX_HISTORY_ANSWER_CHARS,
    ASK_MAX_HISTORY_BYTES, ASK_MAX_HISTORY_TURNS, ASK_MAX_QUESTION_CHARS,
    ASK_MAX_TOOL_CALLS_PER_RESPONSE, ASK_MAX_TOOL_CALLS_TOTAL, ASK_VAULT_TOOL_MAX_RESULT_BYTES,
    MAX_OUTPUT_TOKENS_CAP,
};
use limnium_core::duplicates::{
    ChunkSizes, ClusterEvidence, DuplicateCluster, DuplicateKind, DuplicateMember,
    DuplicateOptions, DuplicatePolicy, DuplicateReport, MemberOrigin,
};
use limnium_core::space::{scan_directory, ScanOptions};
use limnium_core::{SnapshotOptions, Vault};

struct Work {
    path: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("limnium-ai-test-{}-{name}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("workdir");
        Self { path }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn doc_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, bytes).expect("write");
}

fn env_name(tag: &str) -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tag: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("LIMNIUM_TEST_AI_KEY_{}_{}_{}", std::process::id(), tag, n)
}

fn base_config(endpoint: &str) -> AiConfig {
    AiConfig {
        endpoint: endpoint.to_string(),
        model: "test-model".to_string(),
        ..AiConfig::default()
    }
}

fn synthetic_cluster(
    id: &str,
    kind: DuplicateKind,
    reclaimable_bytes: u64,
    members: &[(&str, u64)],
) -> DuplicateCluster {
    DuplicateCluster {
        id: id.to_string(),
        kind,
        members: members
            .iter()
            .enumerate()
            .map(|(index, (path, size))| DuplicateMember {
                origin: MemberOrigin::Live {
                    root: "/live".to_string(),
                },
                source: "/live".to_string(),
                path: (*path).to_string(),
                size: *size,
                modified_ms: 1_000 + index as u64,
                chunks: 1,
                fingerprint: format!("fp-{id}-{index}"),
            })
            .collect(),
        reclaimable_bytes,
        auto_selectable: kind == DuplicateKind::Exact,
        evidence: vec![ClusterEvidence {
            kind: "test".to_string(),
            detail: format!("evidence for {id}"),
        }],
        suggested_policy: DuplicatePolicy::NewestWins,
        policy_reason: "synthetic".to_string(),
        suggested_keep: vec![members[0].0.to_string()],
        min_jaccard: None,
        max_jaccard: None,
        shared_chunks: None,
        max_hamming: None,
    }
}

fn synthetic_report(clusters: Vec<DuplicateCluster>) -> DuplicateReport {
    let mut report = DuplicateReport::default();
    for cluster in clusters {
        match cluster.kind {
            DuplicateKind::Exact => report.exact_clusters.push(cluster),
            DuplicateKind::Near => report.near_clusters.push(cluster),
            DuplicateKind::Perceptual => report.perceptual_clusters.push(cluster),
        }
    }
    report
}

// ---------------------------------------------------------------------------
// Config and endpoint validation
// ---------------------------------------------------------------------------

#[test]
fn config_validation_endpoint_rules_and_credential_refs() {
    let mut config = AiConfig::default();
    assert!(
        config.validate().is_err(),
        "unconfigured default is invalid"
    );
    assert!(!config.is_configured(), "default is not configured");

    config.endpoint = "http://127.0.0.1:11434/v1/chat/completions".to_string();
    config.model = "llama3".to_string();
    config.validate().expect("loopback http is allowed");
    assert!(config.is_configured(), "configured");

    // https is accepted for any host even though the HTTP client lacks TLS.
    let https = "https://api.example.com/v1/chat/completions";
    validate_ai_endpoint(https, false).expect("https accepted");
    validate_ai_endpoint("http://localhost:8080/v1/chat/completions", false)
        .expect("localhost loopback accepted");
    validate_ai_endpoint("http://[::1]:8080/v1/chat/completions", false)
        .expect("ipv6 loopback accepted");

    // Non-loopback plain http is refused unless explicitly allowed.
    let err = validate_ai_endpoint("http://192.168.1.10:8080/v1/chat/completions", false)
        .expect_err("LAN http refused by default");
    assert!(err.to_string().contains("non-loopback"), "{err}");
    validate_ai_endpoint("http://192.168.1.10:8080/v1/chat/completions", true)
        .expect("explicit allow flag accepts LAN http");

    for bad in [
        "",
        "ftp://host/x",
        "http:///nohost",
        "http://user:pass@127.0.0.1:8080/v1",
        "https://user@example.com/v1",
        "http://127.0.0.1:0/v1",
        "http://127.0.0.1:notaport/v1",
        "http://127.0.0.1/v1 with space",
    ] {
        assert!(
            validate_ai_endpoint(bad, true).is_err(),
            "endpoint should be rejected: {bad:?}"
        );
    }

    // Credential references: env:VAR, file:PATH, and
    // keychain:SERVICE/ACCOUNT survive validation.
    config.api_key_ref = Some("env:OPENAI_API_KEY".to_string());
    config.validate().expect("env ref validated");
    config.api_key_ref = Some("file:/tmp/key.txt".to_string());
    config.validate().expect("file ref validated");
    config.api_key_ref = Some("keychain:limnium/ai-api-key".to_string());
    config.validate().expect("keychain ref validated");
    for raw in [
        "sk-raw-secret",
        "env:",
        "file:",
        "keychain:",
        "keychain:limnium",
        "env:1BAD",
        "bearer xyz",
    ] {
        config.api_key_ref = Some(raw.to_string());
        let err = config.validate().expect_err("raw/refused key ref");
        assert!(
            err.to_string().contains("api_key_ref"),
            "key ref error names the field: {err}"
        );
    }
    config.api_key_ref = None;

    // Numeric bounds.
    config.temperature = 3.0;
    assert!(config.validate().is_err(), "temperature bound");
    config.temperature = 0.0;
    config.max_output_tokens = 0;
    assert!(config.validate().is_err(), "zero tokens rejected");
    config.max_output_tokens = MAX_OUTPUT_TOKENS_CAP + 1;
    assert!(config.validate().is_err(), "token cap enforced");
    config.max_output_tokens = 16;
    config.timeout_secs = 0;
    assert!(config.validate().is_err(), "timeout bound");
    config.timeout_secs = 30;
    config.input_cost_per_million_usd = Some(-1.0);
    assert!(config.validate().is_err(), "negative cost rejected");
    config.input_cost_per_million_usd = None;
    config.max_requests_per_call = 0;
    assert!(config.validate().is_err(), "zero request budget rejected");
    config.max_requests_per_call = 1;

    let debug = format!("{config:?}");
    assert!(!debug.contains("api_key_ref: Some(\"env:"), "{debug}");
}

#[test]
fn config_saves_atomically_reloads_and_debug_redacts() {
    let work = Work::new("config-save");
    let vault = work.join("vault");
    let mut config = base_config("http://127.0.0.1:11434/v1/chat/completions");
    config.api_key_ref = Some("env:OPENAI_API_KEY".to_string());
    config.input_cost_per_million_usd = Some(0.5);
    config.max_output_tokens = 256;
    config.save(&vault).expect("save");
    let path = vault.join("ai.json");
    assert!(path.is_file(), "ai.json written");
    let text = fs::read_to_string(&path).expect("read");
    assert!(
        text.contains("\"api_key_ref\": \"env:OPENAI_API_KEY\""),
        "{text}"
    );
    assert!(text.contains("\"max_output_tokens\": 256"), "{text}");
    let loaded = AiConfig::load(&vault).expect("load");
    assert_eq!(loaded, config, "roundtrip equality");
    // Absent config yields defaults.
    let other = work.join("no-vault");
    assert_eq!(
        AiConfig::load(&other).expect("default"),
        AiConfig::default()
    );
    // Debug redacts the credential reference.
    let debug = format!("{loaded:?}");
    assert!(!debug.contains("env:OPENAI_API_KEY"), "{debug}");
    assert!(debug.contains("<redacted-ref>"), "{debug}");
    // Saving an invalid config fails and does not create the file.
    let bad_dir = work.join("bad");
    let bad = AiConfig {
        model: "m".to_string(),
        ..AiConfig::default()
    };
    assert!(bad.save(&bad_dir).is_err(), "unconfigured endpoint refused");
    assert!(
        !bad_dir.join("ai.json").exists(),
        "no file written on failure"
    );
}

#[test]
fn endpoint_redaction_and_prompt_digest_are_deterministic() {
    assert_eq!(
        redact_endpoint("https://user:secret@example.com/v1/chat?x=1"),
        "https://example.com/v1/chat?x=1"
    );
    assert_eq!(redact_endpoint(""), "");
    assert_eq!(redact_endpoint("not a url"), "<redacted-endpoint>");
    assert_eq!(prompt_digest("s", "u"), prompt_digest("s", "u"));
    assert_ne!(prompt_digest("s", "u"), prompt_digest("s", "v"));
    assert_eq!(prompt_digest("s", "u").len(), 64);
}

// ---------------------------------------------------------------------------
// Client + mock server
// ---------------------------------------------------------------------------

#[test]
fn dry_run_preview_makes_no_network_call_and_never_contains_the_secret() {
    let secret = "sk-dry-run-secret-value-1234567890";
    let var = env_name("dry");
    std::env::set_var(&var, secret);
    let mut config = base_config("http://127.0.0.1:9/v1/chat/completions");
    config.api_key_ref = Some(format!("env:{var}"));
    let preview = preview_request(&config, "test", "SYSTEM", "USER", true).expect("preview");
    assert_eq!(preview.authorization, "bearer");
    assert_eq!(
        preview.api_key_ref.as_deref(),
        Some(format!("env:{var}").as_str())
    );
    assert!(preview.json_mode, "json mode requested and enabled");
    assert_eq!(preview.total_prompt_chars, "SYSTEM".len() + "USER".len());
    assert_eq!(preview.prompt_digest, prompt_digest("SYSTEM", "USER"));
    let text = serde_json::to_string(&preview).expect("serialize");
    assert!(!text.contains(secret), "preview must not leak the secret");
    let client = AiClient::new(&config).expect("client");
    let again = client
        .preview_json_request("test", "SYSTEM", "USER")
        .expect("client preview");
    assert_eq!(preview, again, "free and client previews agree");
    assert_eq!(client.requests_made(), 0, "preview sends nothing");
}

#[test]
fn complete_json_sends_openai_request_parses_fence_usage_and_cost() {
    let mock = MockAi::start();
    let secret = "sk-live-secret-value-abcdef";
    let var = env_name("live");
    std::env::set_var(&var, secret);
    let mut config = base_config(mock.endpoint());
    config.api_key_ref = Some(format!("env:{var}"));
    config.input_cost_per_million_usd = Some(1.0);
    config.output_cost_per_million_usd = Some(2.0);
    mock.set_content("```json\n{\"ok\":true,\"n\":1}\n```");
    let mut client = AiClient::new(&config).expect("client");
    let completion = client
        .complete_json("system text", "user text")
        .expect("completion");
    assert_eq!(
        completion.json,
        Some(serde_json::json!({"ok": true, "n": 1}))
    );
    assert_eq!(completion.content, "```json\n{\"ok\":true,\"n\":1}\n```");
    assert_eq!(completion.model, "mock-model");
    assert_eq!(completion.usage.prompt_tokens, Some(11));
    assert_eq!(completion.usage.completion_tokens, Some(7));
    assert_eq!(completion.usage.total_tokens, Some(18));
    let expected_cost = 11.0 / 1_000_000.0 * 1.0 + 7.0 / 1_000_000.0 * 2.0;
    let cost = completion.estimated_cost_usd.expect("cost configured");
    assert!(
        (cost - expected_cost).abs() < 1e-15,
        "cost {cost} vs {expected_cost}"
    );
    assert_eq!(client.requests_made(), 1);

    let requests = mock.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/v1/chat/completions");
    assert_eq!(
        request.authorization.as_deref(),
        Some(format!("Bearer {secret}").as_str())
    );
    assert_eq!(request.body["model"], "test-model");
    assert_eq!(request.body["temperature"], 0.0);
    assert_eq!(request.body["max_tokens"], 1024);
    assert_eq!(request.body["response_format"]["type"], "json_object");
    assert_eq!(request.body["messages"][0]["role"], "system");
    assert_eq!(request.body["messages"][0]["content"], "system text");
    assert_eq!(request.body["messages"][1]["role"], "user");
    assert_eq!(request.body["messages"][1]["content"], "user text");
}

#[test]
fn complete_plain_omits_response_format_and_tolerates_missing_usage() {
    let mock = MockAi::start();
    let config = base_config(mock.endpoint());
    mock.set_content_with_usage("plain answer", None);
    let mut client = AiClient::new(&config).expect("client");
    let completion = client.complete("sys", "usr").expect("completion");
    assert_eq!(completion.content, "plain answer");
    assert!(
        completion.json.is_none(),
        "plain completion is not JSON-parsed"
    );
    assert!(completion.usage.prompt_tokens.is_none(), "usage absent");
    assert!(
        completion.estimated_cost_usd.is_none(),
        "no usage -> no cost"
    );
    let request = mock.requests().remove(0);
    assert!(
        request.authorization.is_none(),
        "no key ref -> no Authorization header"
    );
    assert!(
        request.body.get("response_format").is_none(),
        "plain call omits response_format"
    );
}

#[test]
fn json_mode_disabled_omits_response_format_and_array_content_is_joined() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.json_mode = false;
    mock.set_content("{\"ok\":true}");
    let mut client = AiClient::new(&config).expect("client");
    client.complete_json("s", "u").expect("completion");
    let request = mock.requests().remove(0);
    assert!(
        request.body.get("response_format").is_none(),
        "json_mode=false omits it"
    );

    let mock2 = MockAi::start();
    let config2 = base_config(mock2.endpoint());
    mock2.set_raw(
        200,
        "{\"choices\":[{\"message\":{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"ok\\\":\"},{\"type\":\"text\",\"text\":\"true}\"}]}}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}",
    );
    let mut client2 = AiClient::new(&config2).expect("client2");
    let completion = client2.complete_json("s", "u").expect("joined content");
    assert_eq!(completion.json, Some(serde_json::json!({"ok": true})));
    assert_eq!(
        completion.usage.total_tokens,
        Some(5),
        "total derived from parts"
    );
}

#[test]
fn file_key_ref_is_resolved_only_at_call_time() {
    let work = Work::new("file-key");
    let mock = MockAi::start();
    let key_file = work.join("key.txt");
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 8;
    config.api_key_ref = Some(format!("file:{}", key_file.display()));
    // The file does not exist yet: config validation only checks the reference.
    config
        .validate()
        .expect("reference validates without reading the file");
    config.save(&work.join("vault")).expect("save");
    let mut client = AiClient::new(&config).expect("client");
    let err = client
        .complete_json("s", "u")
        .expect_err("unreadable key file");
    assert!(err.to_string().contains("api_key_ref"), "{err}");
    assert_eq!(mock.request_count(), 0, "no request sent without the key");
    write(&key_file, b"file-secret-one\n");
    mock.set_content("{\"ok\":true}");
    client.complete_json("s", "u").expect("first call");
    write(&key_file, b"file-secret-two\n");
    client.complete_json("s", "u").expect("second call");
    let requests = mock.requests();
    assert_eq!(
        requests[0].authorization.as_deref(),
        Some("Bearer file-secret-one")
    );
    assert_eq!(
        requests[1].authorization.as_deref(),
        Some("Bearer file-secret-two")
    );
}

#[test]
fn missing_env_key_reports_the_reference_without_a_value() {
    let var = env_name("unset");
    std::env::remove_var(&var);
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.api_key_ref = Some(format!("env:{var}"));
    let mut client = AiClient::new(&config).expect("client");
    let err = client.complete_json("s", "u").expect_err("missing env key");
    let text = err.to_string();
    assert!(text.contains(&var), "error names the variable: {text}");
    assert!(text.contains("not set"), "error says it is unset: {text}");
    assert_eq!(mock.request_count(), 0, "no request sent");
}

#[test]
fn http_errors_redact_the_secret_and_truncate_long_bodies() {
    let mock = MockAi::start();
    let secret = "sk-secret-echoed-by-server";
    let var = env_name("http-error");
    std::env::set_var(&var, secret);
    let mut config = base_config(mock.endpoint());
    config.api_key_ref = Some(format!("env:{var}"));
    mock.set_raw(
        401,
        &format!("invalid api key {secret}: {}", "x".repeat(2000)),
    );
    let mut client = AiClient::new(&config).expect("client");
    let err = client.complete_json("s", "u").expect_err("HTTP 401");
    let text = err.to_string();
    assert!(text.contains("HTTP 401"), "{text}");
    assert!(!text.contains(secret), "secret leaked in error: {text}");
    assert!(
        text.contains("<redacted>"),
        "redaction marker present: {text}"
    );
    assert!(
        text.len() < 600,
        "error snippet is bounded: {} chars",
        text.len()
    );
}

#[test]
fn malformed_responses_produce_deterministic_errors() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 8;

    mock.set_content("not json at all");
    let mut client = AiClient::new(&config).expect("client");
    let err = client
        .complete_json("s", "u")
        .expect_err("invalid content json");
    assert!(err.to_string().contains("not valid JSON"), "{err}");

    mock.set_raw(200, "this is not a response body");
    let err = client
        .complete_json("s", "u")
        .expect_err("invalid response body");
    assert!(err.to_string().contains("not valid JSON"), "{err}");

    mock.set_raw(200, "{\"choices\":[]}");
    let err = client.complete_json("s", "u").expect_err("empty choices");
    assert!(err.to_string().contains("empty `choices`"), "{err}");

    mock.set_raw(200, "{\"choices\":[{\"message\":{}}]}");
    let err = client.complete_json("s", "u").expect_err("missing content");
    assert!(err.to_string().contains("message.content"), "{err}");

    mock.set_raw(200, "{\"not_choices\":true}");
    let err = client.complete_json("s", "u").expect_err("missing choices");
    assert!(err.to_string().contains("`choices` array"), "{err}");
}

#[test]
fn request_budget_and_free_wrapper_are_enforced() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 1;
    mock.set_content("{\"ok\":true}");
    let mut client = AiClient::new(&config).expect("client");
    client.complete_json("s", "u").expect("first request");
    let err = client
        .complete_json("s", "u")
        .expect_err("second request over budget");
    assert!(err.to_string().contains("budget"), "{err}");
    assert_eq!(mock.request_count(), 1, "budget capped the HTTP call");

    let completion = complete_json(&config, "s", "u").expect("wrapper");
    assert_eq!(completion.json, Some(serde_json::json!({"ok": true})));
}

#[test]
fn https_endpoint_is_stored_validated_and_uses_the_tls_http_layer() {
    let config = base_config("https://api.example.invalid/v1/chat/completions");
    config.validate().expect("https validates");
    preview_request(&config, "test", "s", "u", true).expect("preview works without network");
    let mut client = AiClient::new(&config).expect("client");
    let err = client
        .complete_json("s", "u")
        .expect_err("unresolvable https host fails at the HTTP layer");
    let text = err.to_string();
    assert!(text.contains("api.example.invalid"), "{text}");
    assert!(!text.to_lowercase().contains("unsupported"), "{text}");
}

#[test]
fn test_connection_dry_run_and_real() {
    let mock = MockAi::start();
    let config = base_config(mock.endpoint());
    let dry = test_connection(&config, true).expect("dry run");
    assert!(dry.dry_run && !dry.sent, "dry run sends nothing");
    assert!(dry.preview.is_some(), "preview present");
    assert!(dry.ok.is_none(), "no ok on dry run");
    assert_eq!(mock.request_count(), 0, "dry run makes zero network calls");

    mock.set_content("{\"ok\":true}");
    let live = test_connection(&config, false).expect("test connection");
    assert!(live.sent && !live.dry_run, "sent");
    assert_eq!(live.ok, Some(true));
    assert_eq!(live.usage.total_tokens, Some(18));
    assert_eq!(mock.request_count(), 1);
    mock.set_content("{\"fine\":1}");
    let odd = test_connection(&config, false).expect("non-ok reply still returns a report");
    assert_eq!(odd.ok, Some(false));
    assert!(
        odd.notes.iter().any(|note| note.contains("ok")),
        "note explains the unexpected reply: {:?}",
        odd.notes
    );
}

#[test]
fn parse_json_content_strips_common_fences() {
    assert_eq!(
        parse_json_content(" {\"a\":1} ").expect("plain"),
        serde_json::json!({"a":1})
    );
    assert_eq!(
        parse_json_content("```json\n{\"a\":2}\n```").expect("json fence"),
        serde_json::json!({"a":2})
    );
    assert_eq!(
        parse_json_content("```\n{\"a\":3}\n```").expect("bare fence"),
        serde_json::json!({"a":3})
    );
    assert_eq!(
        parse_json_content("```{\"a\":4}```").expect("inline fence"),
        serde_json::json!({"a":4})
    );
    assert!(
        parse_json_content("```json\nnot json\n```").is_err(),
        "bad fence content"
    );
}

// ---------------------------------------------------------------------------
// AI duplicate review
// ---------------------------------------------------------------------------

fn review_fixture(name: &str) -> (Work, PathBuf, DuplicateReport) {
    let work = Work::new(name);
    let root = work.join("live");
    let content = b"SECRET-FILE-CONTENT-MARKER-LIMNIUM-0123456789".repeat(4_000);
    write(&root.join("a.bin"), &content);
    write(&root.join("sub/b.bin"), &content);
    write(&root.join("unique.bin"), &doc_bytes(7, 90_000));
    let opts = DuplicateOptions {
        min_jaccard: 0.25,
        chunk_sizes: ChunkSizes::from_avg(16_384).expect("chunk sizes"),
        perceptual: false,
        ..DuplicateOptions::default()
    };
    let report = limnium_core::duplicates::scan_live_duplicates(std::slice::from_ref(&root), &opts)
        .expect("scan");
    assert_eq!(report.exact_clusters.len(), 1, "one exact cluster expected");
    (work, root, report)
}

#[test]
fn duplicate_review_prompt_includes_metadata_but_never_file_contents() {
    let (_work, root, report) = review_fixture("prompt-scope");
    let prompt = build_duplicate_review_prompt(&report, &AiDuplicateReviewOptions::default())
        .expect("prompt");
    assert_eq!(prompt.sent.len(), 1, "one cluster selected");
    assert_eq!(prompt.clusters_in_scan, 1);
    assert!(!prompt.clusters_truncated);
    assert!(!prompt.members_truncated);
    assert!(prompt.user.contains("exact"), "kind in prompt");
    assert!(
        prompt.user.contains("evidence for") || prompt.user.contains("content"),
        "evidence in prompt"
    );
    let cluster = &report.exact_clusters[0];
    for member in &cluster.members {
        let path_json = serde_json::to_string(&member.path).expect("path json");
        assert!(
            prompt.user.contains(path_json.trim_matches('"')),
            "member path present in prompt: {}",
            member.path
        );
    }
    assert!(
        prompt.user.contains(&cluster.members[0].size.to_string()),
        "size present"
    );
    assert!(
        !prompt.user.contains("SECRET-FILE-CONTENT-MARKER"),
        "file contents must never enter the prompt"
    );
    assert!(!prompt.system.contains("SECRET-FILE-CONTENT-MARKER"));
    let prompt_again = build_duplicate_review_prompt(&report, &AiDuplicateReviewOptions::default())
        .expect("again");
    assert_eq!(prompt, prompt_again, "prompt construction is deterministic");
    let _ = root;
}

#[test]
fn duplicate_review_dry_run_then_validated_suggestions_with_trust_labels() {
    let (_work, _root, report) = review_fixture("review-roundtrip");
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.input_cost_per_million_usd = Some(1.0);
    config.output_cost_per_million_usd = Some(2.0);
    let opts = AiDuplicateReviewOptions::default();

    let dry = review_duplicates(&config, &report, &opts, true).expect("dry run");
    assert!(dry.dry_run && !dry.sent, "dry run");
    assert!(dry.preview.is_some(), "dry run preview present");
    assert_eq!(dry.clusters_sent, 1);
    assert!(dry.suggestions.is_empty(), "dry run suggests nothing");
    assert_eq!(mock.request_count(), 0, "dry run makes zero network calls");

    let cluster = &report.exact_clusters[0];
    let paths: Vec<String> = cluster.members.iter().map(|m| m.path.clone()).collect();
    assert_eq!(paths.len(), 2, "two exact copies");
    let response = serde_json::json!({
        "clusters": [{
            "id": cluster.id,
            "keep": [paths[0]],
            "delete": [paths[1]],
            "confidence": 0.93,
            "reason": "byte-identical content; keep the first path"
        }]
    });
    mock.set_content(&response.to_string());
    let live = review_duplicates(&config, &report, &opts, false).expect("review");
    assert!(live.sent && !live.dry_run, "sent");
    assert_eq!(live.clusters_sent, 1);
    assert_eq!(live.usage.prompt_tokens, Some(11));
    assert_eq!(live.usage.completion_tokens, Some(7));
    assert!(live.estimated_cost_usd.is_some(), "cost reported");
    assert_eq!(live.suggestions.len(), 1);
    let suggestion = &live.suggestions[0];
    assert_eq!(suggestion.cluster_id, cluster.id);
    assert_eq!(suggestion.kind, DuplicateKind::Exact);
    assert_eq!(suggestion.trust, "exact");
    assert!(suggestion.advisory, "always advisory");
    assert_eq!(suggestion.keep, vec![paths[0].clone()]);
    assert_eq!(suggestion.delete, vec![paths[1].clone()]);
    assert_eq!(suggestion.delete_bytes, cluster.members[1].size);
    assert!(
        (suggestion.confidence - 0.93).abs() < 1e-12,
        "confidence {}",
        suggestion.confidence
    );
    assert!(!suggestion.reason.is_empty(), "reason must be present");
    assert_eq!(mock.request_count(), 1);
    let request = mock.requests().remove(0);
    let prompt_text = request.body["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .filter_map(|message| message["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let path_json = serde_json::to_string(&paths[0]).expect("path json");
    assert!(
        prompt_text.contains(path_json.trim_matches('"')),
        "paths are in the prompt sent to the model"
    );
    assert!(
        !prompt_text.contains("SECRET-FILE-CONTENT-MARKER"),
        "file contents never reach the model"
    );
    assert_eq!(request.body["response_format"]["type"], "json_object");
}

#[test]
fn duplicate_review_rejects_invalid_model_responses() {
    let report = synthetic_report(vec![synthetic_cluster(
        "exact-aaaa",
        DuplicateKind::Exact,
        100,
        &[("/live/a", 100), ("/live/b", 100)],
    )]);
    let prompt = build_duplicate_review_prompt(&report, &AiDuplicateReviewOptions::default())
        .expect("prompt");
    let good = serde_json::json!({
        "clusters": [{
            "id": "exact-aaaa",
            "keep": ["/live/a"],
            "delete": ["/live/b"],
            "confidence": 0.5,
            "reason": "same bytes"
        }]
    });
    validate_duplicate_review_response(&good, &prompt).expect("baseline response is valid");

    let reject = |value: serde_json::Value, expected: &str| {
        let err = validate_duplicate_review_response(&value, &prompt)
            .expect_err("response should be rejected");
        let text = err.to_string();
        assert!(
            text.contains(expected),
            "error for {expected:?} was: {text}"
        );
    };

    let mut unknown = good.clone();
    unknown["clusters"][0]["id"] = serde_json::json!("near-unknown");
    reject(unknown, "unknown cluster id");

    reject(serde_json::json!({"clusters": []}), "missing cluster id");

    let mut duplicate_id = good.clone();
    duplicate_id["clusters"]
        .as_array_mut()
        .expect("array")
        .push(good["clusters"][0].clone());
    reject(duplicate_id, "appears more than once");

    let mut unknown_path = good.clone();
    unknown_path["clusters"][0]["delete"] = serde_json::json!(["/live/invented"]);
    reject(unknown_path, "not a member path sent for that cluster");

    let mut repeated_path = good.clone();
    repeated_path["clusters"][0]["delete"] = serde_json::json!(["/live/b", "/live/b"]);
    reject(repeated_path, "more than once");

    let mut empty_keep = good.clone();
    empty_keep["clusters"][0]["keep"] = serde_json::json!([]);
    empty_keep["clusters"][0]["delete"] = serde_json::json!([]);
    reject(empty_keep, "keep list must not be empty");

    let mut overlap = good.clone();
    overlap["clusters"][0]["delete"] = serde_json::json!(["/live/a"]);
    reject(overlap, "both keep and delete");

    let mut bad_confidence = good.clone();
    bad_confidence["clusters"][0]["confidence"] = serde_json::json!(1.5);
    reject(bad_confidence, "between 0.0 and 1.0");

    let mut string_confidence = good.clone();
    string_confidence["clusters"][0]["confidence"] = serde_json::json!("high");
    reject(string_confidence, "confidence must be a number");

    let mut empty_reason = good.clone();
    empty_reason["clusters"][0]["reason"] = serde_json::json!("   ");
    reject(empty_reason, "reason must not be empty");

    let mut missing_key = good.clone();
    missing_key["clusters"][0]
        .as_object_mut()
        .expect("object")
        .remove("reason");
    reject(missing_key, "missing `reason`");

    let mut extra_key = good.clone();
    extra_key["clusters"][0]["extra"] = serde_json::json!(true);
    reject(extra_key, "unexpected key `extra`");

    let mut top_extra = good.clone();
    top_extra["note"] = serde_json::json!("hi");
    reject(top_extra, "unexpected top-level key");

    reject(serde_json::json!({"clusters": {}}), "`clusters` array");
    reject(
        serde_json::json!(["not", "an", "object"]),
        "must be a JSON object",
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn duplicate_review_orders_clusters_truncates_members_and_labels_similar_trust() {
    let report = synthetic_report(vec![
        synthetic_cluster(
            "near-1",
            DuplicateKind::Near,
            500,
            &[("/n/a", 500), ("/n/b", 500)],
        ),
        synthetic_cluster(
            "exact-b",
            DuplicateKind::Exact,
            1000,
            &[("/e/b1", 1000), ("/e/b2", 1000)],
        ),
        synthetic_cluster(
            "perceptual-1",
            DuplicateKind::Perceptual,
            500,
            &[("/p/a", 500), ("/p/b", 500)],
        ),
        synthetic_cluster(
            "exact-a",
            DuplicateKind::Exact,
            1000,
            &[("/e/a1", 1000), ("/e/a2", 1000)],
        ),
    ]);
    let opts = AiDuplicateReviewOptions {
        max_clusters: 2,
        ..AiDuplicateReviewOptions::default()
    };
    let prompt = build_duplicate_review_prompt(&report, &opts).expect("prompt");
    let ids: Vec<&str> = prompt.sent.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["exact-a", "exact-b"],
        "largest reclaimable first, tie by kind then id"
    );
    assert!(prompt.clusters_truncated, "two of four clusters dropped");
    assert_eq!(prompt.clusters_in_scan, 4);

    // Members are bounded and flagged.
    let many = synthetic_report(vec![synthetic_cluster(
        "near-many",
        DuplicateKind::Near,
        900,
        &[
            ("/n/1", 10),
            ("/n/2", 10),
            ("/n/3", 10),
            ("/n/4", 10),
            ("/n/5", 10),
        ],
    )]);
    let member_opts = AiDuplicateReviewOptions {
        max_members_per_cluster: 2,
        ..AiDuplicateReviewOptions::default()
    };
    let member_prompt = build_duplicate_review_prompt(&many, &member_opts).expect("prompt");
    assert_eq!(member_prompt.sent[0].members.len(), 2, "member cap applied");
    assert!(member_prompt.members_truncated, "truncation flagged");
    assert!(
        member_prompt.user.contains("\"members_truncated\": true"),
        "{}",
        member_prompt.user
    );
    assert!(
        member_prompt.user.contains("\"member_count\": 5"),
        "{}",
        member_prompt.user
    );

    // Near/perceptual suggestions are labeled review_required.
    let trust_report = synthetic_report(vec![
        synthetic_cluster(
            "exact-x",
            DuplicateKind::Exact,
            100,
            &[("/x/a", 100), ("/x/b", 100)],
        ),
        synthetic_cluster(
            "near-x",
            DuplicateKind::Near,
            50,
            &[("/y/a", 50), ("/y/b", 50)],
        ),
        synthetic_cluster(
            "perceptual-x",
            DuplicateKind::Perceptual,
            40,
            &[("/z/a", 40), ("/z/b", 40)],
        ),
    ]);
    let trust_prompt =
        build_duplicate_review_prompt(&trust_report, &AiDuplicateReviewOptions::default())
            .expect("prompt");
    let response = serde_json::json!({
        "clusters": trust_prompt.sent.iter().map(|cluster| {
            serde_json::json!({
                "id": cluster.id,
                "keep": [cluster.members[0].path],
                "delete": [cluster.members[1].path],
                "confidence": 0.8,
                "reason": "looks similar"
            })
        }).collect::<Vec<_>>()
    });
    let suggestions =
        validate_duplicate_review_response(&response, &trust_prompt).expect("valid response");
    let trust_by_kind: Vec<(DuplicateKind, &str)> = suggestions
        .iter()
        .map(|s| (s.kind, s.trust.as_str()))
        .collect();
    assert!(
        trust_by_kind.contains(&(DuplicateKind::Exact, "exact")),
        "{trust_by_kind:?}"
    );
    assert!(
        trust_by_kind.contains(&(DuplicateKind::Near, "review_required")),
        "{trust_by_kind:?}"
    );
    assert!(
        trust_by_kind.contains(&(DuplicateKind::Perceptual, "review_required")),
        "{trust_by_kind:?}"
    );
    assert!(
        suggestions.iter().all(|s| s.advisory),
        "every suggestion is advisory"
    );

    // A delete-empty response (keep everything) is valid.
    let keep_all = serde_json::json!({
        "clusters": trust_prompt.sent.iter().map(|cluster| {
            serde_json::json!({
                "id": cluster.id,
                "keep": cluster.members.iter().map(|m| m.path.clone()).collect::<Vec<_>>(),
                "delete": [],
                "confidence": 0.1,
                "reason": "not sure"
            })
        }).collect::<Vec<_>>()
    });
    let kept =
        validate_duplicate_review_response(&keep_all, &trust_prompt).expect("keep-all valid");
    assert!(
        kept.iter().all(|s| s.delete.is_empty()),
        "empty delete accepted"
    );
}

#[test]
fn duplicate_review_prompt_budget_drops_clusters_deterministically() {
    let long = |prefix: &str, index: usize| format!("/live/{prefix}/{}-{index}", "x".repeat(300));
    let mut clusters = Vec::new();
    for index in 0..4 {
        let a = long("a", index);
        let b = long("b", index);
        clusters.push(synthetic_cluster(
            &format!("exact-{index}"),
            DuplicateKind::Exact,
            100 - index as u64,
            &[(a.as_str(), 10), (b.as_str(), 10)],
        ));
    }
    let report = synthetic_report(clusters);
    let opts = AiDuplicateReviewOptions {
        max_prompt_bytes: 2048,
        ..AiDuplicateReviewOptions::default()
    };
    let prompt = build_duplicate_review_prompt(&report, &opts).expect("bounded prompt");
    assert!(
        prompt.user.len() <= 2048,
        "prompt within budget: {} bytes",
        prompt.user.len()
    );
    assert!(!prompt.sent.is_empty(), "at least the largest cluster fits");
    assert!(prompt.clusters_truncated, "remaining clusters dropped");
    let again = build_duplicate_review_prompt(&report, &opts).expect("deterministic");
    assert_eq!(prompt, again, "budget trimming is deterministic");
    // Options are validated.
    let bad = AiDuplicateReviewOptions {
        max_clusters: 0,
        ..AiDuplicateReviewOptions::default()
    };
    assert!(
        build_duplicate_review_prompt(&report, &bad).is_err(),
        "zero clusters rejected"
    );
}

#[test]
fn duplicate_review_with_no_clusters_sends_nothing() {
    let mock = MockAi::start();
    let config = base_config(mock.endpoint());
    let report = DuplicateReport::default();
    let live = review_duplicates(
        &config,
        &report,
        &AiDuplicateReviewOptions::default(),
        false,
    )
    .expect("empty report");
    assert!(!live.sent, "nothing sent");
    assert_eq!(live.clusters_sent, 0);
    assert_eq!(mock.request_count(), 0);
    assert!(
        live.notes
            .iter()
            .any(|note| note.contains("no duplicate clusters")),
        "note explains the empty scan: {:?}",
        live.notes
    );
}

// ---------------------------------------------------------------------------
// Read-only Q&A
// ---------------------------------------------------------------------------

fn build_vault_with_snapshot(work: &Work) -> (Vault, PathBuf) {
    let vault_dir = work.join("vault");
    let src = work.join("src");
    write(
        &src.join("docs/readme.md"),
        b"SECRET-FILE-CONTENT-MARKER ask",
    );
    write(&src.join("notes/todo.txt"), doc_bytes(3, 1_000).as_slice());
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .snapshot(&src, "t1", &SnapshotOptions::default())
        .expect("snapshot");
    (vault, src)
}

#[test]
fn ask_prompt_is_deterministic_bounded_and_metadata_only() {
    let work = Work::new("ask-context");
    let (vault, src) = build_vault_with_snapshot(&work);
    let status = vault.status().expect("status");
    let snapshots = vault.snapshots().to_vec();
    let vault_context = ask_vault_context(&status, &snapshots);
    assert_eq!(vault_context.snapshots, 1, "vault snapshot count");
    assert_eq!(vault_context.latest.as_ref().map(|row| row.seq), Some(1));
    assert_eq!(vault_context.snapshot_rows.len(), 1);
    assert_eq!(vault_context.snapshot_rows[0].tag, "t1");

    let scan = scan_directory(
        &src,
        &ScanOptions {
            max_entries: Some(1_000),
            summary_depth: 1,
            top: 5,
            ..ScanOptions::default()
        },
    )
    .expect("scan");
    let space_context = ask_space_context(&scan);
    assert_eq!(space_context.files, 2);
    assert!(space_context.top_directories.len() <= 5);
    assert!(space_context.largest_files.len() <= 5);

    let context = AskContext {
        vault: Some(vault_context),
        space: Some(space_context),
    };
    let prompt = build_ask_prompt("How many snapshots do I have?", &context).expect("prompt");
    assert!(prompt.context_included, "context included");
    assert!(
        prompt.user.contains("How many snapshots do I have?"),
        "question present"
    );
    assert!(
        prompt.user.contains("snapshot_rows"),
        "vault summary present"
    );
    assert!(prompt.context_digest.is_some(), "context digest present");
    assert_eq!(prompt.context_sources.len(), 2);
    assert_eq!(prompt.context_sources[0], "vault");
    assert!(
        prompt.context_sources[1].starts_with("space:"),
        "{:?}",
        prompt.context_sources
    );
    assert!(
        !prompt.user.contains("SECRET-FILE-CONTENT-MARKER"),
        "file contents must never enter the ask prompt"
    );
    let again = build_ask_prompt("How many snapshots do I have?", &context).expect("again");
    assert_eq!(prompt, again, "ask prompt is deterministic");

    // Empty context: question only.
    let bare = build_ask_prompt("What is a vault?", &AskContext::default()).expect("bare");
    assert!(!bare.context_included);
    assert!(bare.context_digest.is_none(), "no context digest");
    assert_eq!(bare.user, "Question: What is a vault?");

    // Question validation.
    assert!(
        build_ask_prompt("   ", &AskContext::default()).is_err(),
        "empty question"
    );
    let long = "x".repeat(8_001);
    assert!(
        build_ask_prompt(&long, &AskContext::default()).is_err(),
        "question too long"
    );
}

#[test]
fn ask_context_is_trimmed_to_the_byte_budget() {
    let long_path = "p".repeat(3_000);
    let mut rows: Vec<limnium_core::ai::AskSnapshotRow> = Vec::new();
    for seq in 1..=10u64 {
        rows.push(limnium_core::ai::AskSnapshotRow {
            seq,
            tag: "tag".to_string(),
            source: format!("{long_path}{seq}"),
            created_ms: seq,
            logical_bytes: 1,
            regular_files: 1,
        });
    }
    let context = AskContext {
        vault: Some(AskVaultContext {
            dir: "/vault".to_string(),
            snapshots: 10,
            slabs: 1,
            slab_bytes: 1,
            pending_reclaim_bytes: 0,
            tombstones: 0,
            hot_bytes: 1,
            warm_bytes: 0,
            cold_bytes: 0,
            latest: None,
            snapshot_rows: rows,
        }),
        space: None,
    };
    let prompt = build_ask_prompt("Summarize my vault", &context).expect("trimmed prompt");
    assert!(prompt.context_included, "context still included");
    assert!(
        prompt.context_bytes <= ASK_MAX_CONTEXT_BYTES,
        "context trimmed under budget: {} bytes",
        prompt.context_bytes
    );
    assert!(
        prompt.context_bytes < 30_000,
        "trimming actually removed rows"
    );
}

#[test]
fn answer_question_dry_run_and_real_call() {
    let work = Work::new("ask-answer");
    let (vault, src) = build_vault_with_snapshot(&work);
    let status = vault.status().expect("status");
    let context = AskContext {
        vault: Some(ask_vault_context(&status, vault.snapshots())),
        space: Some(ask_space_context(
            &scan_directory(
                &src,
                &ScanOptions {
                    max_entries: Some(500),
                    summary_depth: 1,
                    top: 5,
                    ..ScanOptions::default()
                },
            )
            .expect("scan"),
        )),
    };
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.input_cost_per_million_usd = Some(0.5);
    config.output_cost_per_million_usd = Some(1.0);

    let dry = answer_question(&config, "How many snapshots?", &context, true).expect("dry ask");
    assert!(dry.dry_run && !dry.sent, "dry run");
    let preview = dry.preview.as_ref().expect("preview");
    assert!(!preview.json_mode, "ask does not request JSON mode");
    assert_eq!(dry.context_sources.len(), 2);
    assert!(dry.context_digest.is_some());
    assert!(dry.answer.is_empty(), "dry run has no answer");
    assert_eq!(mock.request_count(), 0, "dry run makes zero network calls");

    mock.set_content("You have one snapshot.");
    let live = answer_question(&config, "How many snapshots?", &context, false).expect("ask");
    assert!(live.sent && !live.dry_run, "sent");
    assert_eq!(live.answer, "You have one snapshot.");
    assert_eq!(live.usage.total_tokens, Some(18));
    assert!(live.estimated_cost_usd.is_some(), "cost estimated");
    assert_eq!(mock.request_count(), 1);
    let request = mock.requests().remove(0);
    assert!(
        request.body.get("response_format").is_none(),
        "plain ask omits json mode"
    );
    assert!(request.body["messages"][1]["content"]
        .as_str()
        .unwrap_or("")
        .contains("How many snapshots?"));
    assert!(!request.body_text.contains("SECRET-FILE-CONTENT-MARKER"));
    assert!(request.body_text.contains("snapshot_rows"));

    // Empty answer is an error.
    mock.set_content("   ");
    let err = answer_question(&config, "Hi", &AskContext::default(), false)
        .expect_err("empty answer rejected");
    assert!(err.to_string().contains("empty answer"), "{err}");
}

#[test]
fn ask_space_context_is_metadata_only() {
    let work = Work::new("ask-space");
    let dir = work.join("scan");
    write(&dir.join("big.bin"), &doc_bytes(1, 20_000));
    write(&dir.join("sub/small.txt"), b"hello");
    let report = scan_directory(
        &dir,
        &ScanOptions {
            max_entries: Some(500),
            summary_depth: 1,
            top: 5,
            ..ScanOptions::default()
        },
    )
    .expect("scan");
    let context = ask_space_context(&report);
    assert_eq!(context.files, 2);
    assert_eq!(context.logical_bytes, 20_005);
    let serialized = serde_json::to_string(&context).expect("serialize");
    assert!(
        !serialized.contains("hello"),
        "no file contents in space context"
    );
}

#[test]
fn ask_prompt_digest_matches_preview_digest() {
    let mock = MockAi::start();
    let config = base_config(mock.endpoint());
    let context = AskContext::default();
    let report = answer_question(&config, "Hello", &context, true).expect("dry ask");
    let preview = report.preview.as_ref().expect("preview");
    assert_eq!(report.prompt_digest, preview.prompt_digest);
    assert_eq!(report.prompt_digest.len(), 64);
}

#[test]
fn empty_ask_space_context_can_be_constructed() {
    // Guard the public AskSpaceContext shape used by CLI/tests.
    let context = AskSpaceContext {
        root: "/root".to_string(),
        logical_bytes: 0,
        unique_bytes: 0,
        allocated_bytes: 0,
        files: 0,
        dirs: 0,
        symlinks: 0,
        hardlink_duplicates: 0,
        hardlink_saved_bytes: 0,
        truncated: false,
        depth_limited: false,
        top_directories: Vec::new(),
        largest_files: Vec::new(),
    };
    let ask = AskContext {
        vault: None,
        space: Some(context),
    };
    assert_eq!(ask.sources(), vec!["space:/root".to_string()]);
}

// Keep the unused-import guard for DuplicateReviewPrompt / AiDuplicateSuggestion.
#[test]
fn public_review_types_are_constructible() {
    let prompt: DuplicateReviewPrompt = build_duplicate_review_prompt(
        &DuplicateReport::default(),
        &AiDuplicateReviewOptions::default(),
    )
    .expect("prompt");
    assert!(prompt.sent.is_empty(), "no sent clusters");
    let suggestion = AiDuplicateSuggestion {
        cluster_id: "x".to_string(),
        kind: DuplicateKind::Exact,
        trust: "exact".to_string(),
        advisory: true,
        keep: vec!["a".to_string()],
        delete: Vec::new(),
        confidence: 1.0,
        reason: "r".to_string(),
        reclaimable_bytes: 0,
        delete_bytes: 0,
    };
    assert!(suggestion.advisory);
    let _ = AskVaultContext {
        dir: String::new(),
        snapshots: 0,
        slabs: 0,
        slab_bytes: 0,
        pending_reclaim_bytes: 0,
        tombstones: 0,
        hot_bytes: 0,
        warm_bytes: 0,
        cold_bytes: 0,
        latest: None,
        snapshot_rows: Vec::new(),
    };
}

// ---------------------------------------------------------------------------
// Streaming, conversation history, and bounded read-only tools
// ---------------------------------------------------------------------------

#[test]
fn stream_chat_streams_deltas_captures_model_usage_and_honors_cost_honesty() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.input_cost_per_million_usd = Some(1.0);
    config.output_cost_per_million_usd = Some(2.0);
    let events = [
        serde_json::json!({
            "model": "stream-model",
            "choices": [{"index": 0, "delta": {"role": "assistant"}}]
        })
        .to_string(),
        serde_json::json!({
            "model": "stream-model",
            "choices": [{"index": 0, "delta": {"content": "Hello "}}]
        })
        .to_string(),
        serde_json::json!({
            "choices": [{"index": 0, "delta": {"content": [{"type": "text", "text": "world"}]}}]
        })
        .to_string(),
        serde_json::json!({
            "choices": [{"index": 0, "delta": {"content": "!"}}],
            "usage": {"prompt_tokens": 4, "completion_tokens": 3, "total_tokens": 7}
        })
        .to_string(),
        "[DONE]".to_string(),
    ];
    let refs: Vec<&str> = events.iter().map(String::as_str).collect();
    mock.queue_sse_events(&refs);
    let mut client = AiClient::new(&config).expect("client");
    let mut deltas: Vec<String> = Vec::new();
    let completion = client
        .stream_chat("sys", "usr", &mut |delta| deltas.push(delta.to_string()))
        .expect("stream");
    assert_eq!(deltas, vec!["Hello ", "world", "!"]);
    assert_eq!(completion.content, "Hello world!");
    assert_eq!(completion.model, "stream-model");
    assert!(completion.json.is_none());
    assert_eq!(completion.usage.prompt_tokens, Some(4));
    assert_eq!(completion.usage.completion_tokens, Some(3));
    assert_eq!(completion.usage.total_tokens, Some(7));
    let expected_cost = 4.0 / 1_000_000.0 + 3.0 * 2.0 / 1_000_000.0;
    let cost = completion
        .estimated_cost_usd
        .expect("cost from chunk usage");
    assert!(
        (cost - expected_cost).abs() < 1e-15,
        "cost {cost} vs {expected_cost}"
    );
    assert_eq!(client.requests_made(), 1);
    let request = mock.requests().remove(0);
    assert_eq!(request.body["stream"], true);
    assert!(
        request.body.get("response_format").is_none(),
        "plain stream omits response_format"
    );
    assert_eq!(request.body["messages"][0]["role"], "system");
    assert_eq!(request.body["messages"][1]["content"], "usr");
    assert!(request
        .accept
        .as_deref()
        .unwrap_or("")
        .contains("text/event-stream"));

    // Missing usage in the stream is never guessed.
    let mock2 = MockAi::start();
    let mut config2 = base_config(mock2.endpoint());
    config2.input_cost_per_million_usd = Some(1.0);
    config2.output_cost_per_million_usd = Some(1.0);
    let events2 = [
        serde_json::json!({"choices": [{"index": 0, "delta": {"content": "plain"}}]}).to_string(),
        "[DONE]".to_string(),
    ];
    let refs2: Vec<&str> = events2.iter().map(String::as_str).collect();
    mock2.queue_sse_events(&refs2);
    let mut client2 = AiClient::new(&config2).expect("client2");
    let mut deltas2 = Vec::new();
    let completion2 = client2
        .stream_chat("sys", "usr", &mut |delta| deltas2.push(delta.to_string()))
        .expect("stream2");
    assert_eq!(
        completion2.model, "test-model",
        "fallback to configured model when chunks omit it"
    );
    assert_eq!(completion2.usage, limnium_core::ai::AiUsage::default());
    assert!(
        completion2.estimated_cost_usd.is_none(),
        "no usage -> no cost"
    );
    assert_eq!(deltas2, vec!["plain"]);
}

#[test]
fn stream_chat_enforces_budget_redacts_secret_and_errors_on_malformed_chunk() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 1;
    let event =
        serde_json::json!({"choices": [{"index": 0, "delta": {"content": "ok"}}]}).to_string();
    mock.queue_sse_events(&[&event, "[DONE]"]);
    let mut client = AiClient::new(&config).expect("client");
    let mut deltas = Vec::new();
    client
        .stream_chat("s", "u", &mut |delta| deltas.push(delta.to_string()))
        .expect("first stream within budget");
    assert_eq!(deltas, vec!["ok"]);
    let err = client
        .stream_chat("s", "u", &mut |_| {})
        .expect_err("second stream over budget");
    assert!(err.to_string().contains("budget"), "{err}");
    assert_eq!(mock.request_count(), 1, "budget blocks the HTTP call");

    let secret = "sk-stream-secret-value";
    let var = env_name("stream");
    std::env::set_var(&var, secret);
    let mock2 = MockAi::start();
    let mut config2 = base_config(mock2.endpoint());
    config2.api_key_ref = Some(format!("env:{var}"));
    let bad = format!("not json at all {secret}");
    mock2.queue_sse_events(&[&bad, "[DONE]"]);
    let mut client2 = AiClient::new(&config2).expect("client2");
    let err = client2
        .stream_chat("s", "u", &mut |_| {})
        .expect_err("malformed chunk JSON");
    let text = err.to_string();
    assert!(text.contains("not valid JSON"), "{text}");
    assert!(!text.contains(secret), "secret leaked: {text}");
    assert!(text.contains("<redacted>"), "{text}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn answer_question_streaming_with_history_and_dry_run_preview() {
    let mock = MockAi::start();
    let config = base_config(mock.endpoint());
    let history = vec![
        AskHistoryTurn {
            question: "first?".to_string(),
            answer: "first answer".to_string(),
        },
        AskHistoryTurn {
            question: "second?".to_string(),
            answer: "second answer".to_string(),
        },
    ];
    let options = AskOptions {
        history: history.clone(),
        tools: false,
        stream: true,
    };
    let mut no_deltas = Vec::new();
    let dry = answer_question_with_options(
        &config,
        "third?",
        &AskContext::default(),
        &options,
        true,
        &mut |delta| no_deltas.push(delta.to_string()),
    )
    .expect("dry ask");
    assert!(dry.dry_run && !dry.sent && !dry.streamed);
    assert_eq!(dry.history_turns, 2);
    let preview = dry.preview.as_ref().expect("preview");
    assert!(preview.stream);
    assert!(!preview.tools);
    assert_eq!(preview.history_turns, 2);
    assert!(preview.history_chars > 0);
    assert_eq!(preview.prompt_digest, dry.prompt_digest);
    let baseline = preview_request_with_options(
        &config,
        "ask",
        limnium_core::ai::ASK_SYSTEM_PROMPT,
        "Question: third?",
        false,
        &[],
        false,
        false,
    )
    .expect("baseline");
    assert!(
        preview.request_bytes > baseline.request_bytes,
        "history + stream reflected in the preview body size"
    );
    assert_eq!(mock.request_count(), 0, "dry run sends nothing");
    assert!(no_deltas.is_empty(), "dry run delivers no deltas");

    let events = [
        serde_json::json!({
            "model": "stream-model",
            "choices": [{"index": 0, "delta": {"content": "third "}}]
        })
        .to_string(),
        serde_json::json!({
            "choices": [{"index": 0, "delta": {"content": "answer"}}]
        })
        .to_string(),
        "[DONE]".to_string(),
    ];
    let refs: Vec<&str> = events.iter().map(String::as_str).collect();
    mock.queue_sse_events(&refs);
    let mut deltas = Vec::new();
    let live = answer_question_with_options(
        &config,
        "third?",
        &AskContext::default(),
        &options,
        false,
        &mut |delta| deltas.push(delta.to_string()),
    )
    .expect("streaming ask");
    assert!(live.sent && live.streamed);
    assert_eq!(live.answer, "third answer");
    assert_eq!(live.history_turns, 2);
    assert_eq!(live.prompt_digest, preview.prompt_digest);
    assert!(
        live.tool_calls.is_empty(),
        "no tool calls on a streamed ask"
    );
    assert_eq!(deltas, vec!["third ", "answer"]);
    let request = mock.requests().remove(0);
    assert_eq!(request.body["stream"], true);
    let messages = request.body["messages"].as_array().expect("messages");
    assert_eq!(messages.len(), 6);
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[1]["role"], "user");
    assert_eq!(messages[1]["content"], "Question: first?");
    assert_eq!(messages[2]["role"], "assistant");
    assert_eq!(messages[2]["content"], "first answer");
    assert_eq!(messages[3]["role"], "user");
    assert_eq!(messages[3]["content"], "Question: second?");
    assert_eq!(messages[4]["role"], "assistant");
    assert_eq!(messages[4]["content"], "second answer");
    assert_eq!(messages[5]["role"], "user");
    assert_eq!(messages[5]["content"], "Question: third?");

    let combo = AskOptions {
        history: Vec::new(),
        tools: true,
        stream: true,
    };
    let before_combo = mock.request_count();
    let combo_dry = answer_question_with_options(
        &config,
        "q",
        &AskContext::default(),
        &combo,
        true,
        &mut |_| {},
    )
    .expect("stream + tools dry run previews both options");
    let combo_preview = combo_dry.preview.as_ref().expect("combo preview");
    assert!(combo_preview.stream, "preview reflects stream");
    assert!(combo_preview.tools, "preview reflects tools");
    assert_eq!(mock.request_count(), before_combo, "dry run sends nothing");
}

#[test]
fn ask_history_bounds_trim_and_prompt_digest_compatibility() {
    assert_eq!(
        prompt_digest_with_history("sys", &[], "user"),
        prompt_digest("sys", "user")
    );
    let history = vec![AskHistoryTurn {
        question: "q1".to_string(),
        answer: "a1".to_string(),
    }];
    assert_ne!(
        prompt_digest_with_history("sys", &history, "user"),
        prompt_digest("sys", "user")
    );
    let plain = build_ask_prompt("Q?", &AskContext::default()).expect("plain");
    let with_empty =
        build_ask_prompt_with_history("Q?", &AskContext::default(), &[]).expect("empty history");
    assert_eq!(plain, with_empty, "empty history keeps today's prompt");
    assert_eq!(with_empty.history_turns, 0);
    let prompt =
        build_ask_prompt_with_history("Q?", &AskContext::default(), &history).expect("history");
    assert_eq!(prompt.history_turns, 1);
    assert_eq!(prompt.user, plain.user);
    assert_eq!(prompt.system, plain.system);

    // Turn cap: 10 turns keep the newest 8 in chronological order.
    let turns: Vec<AskHistoryTurn> = (0..10)
        .map(|i| AskHistoryTurn {
            question: format!("q{i}"),
            answer: format!("a{i}"),
        })
        .collect();
    let bounded = bound_ask_history(&turns).expect("bounded");
    assert_eq!(bounded.len(), ASK_MAX_HISTORY_TURNS);
    assert_eq!(bounded[0].question, "q2");
    assert_eq!(bounded[7].question, "q9");

    // Overlong answers truncate with an ellipsis.
    let long_answer = "a".repeat(ASK_MAX_HISTORY_ANSWER_CHARS + 50);
    let bounded = bound_ask_history(&[AskHistoryTurn {
        question: "q".to_string(),
        answer: long_answer,
    }])
    .expect("truncated");
    assert_eq!(
        bounded[0].answer.chars().count(),
        ASK_MAX_HISTORY_ANSWER_CHARS + 1
    );
    assert!(bounded[0].answer.ends_with('…'));

    // Empty and overlong questions are rejected.
    let empty_err = bound_ask_history(&[AskHistoryTurn {
        question: "  ".to_string(),
        answer: "a".to_string(),
    }])
    .expect_err("empty question");
    assert!(
        empty_err.to_string().contains("empty question"),
        "{empty_err}"
    );
    let huge_question = "q".repeat(ASK_MAX_QUESTION_CHARS + 1);
    let too_long = bound_ask_history(&[AskHistoryTurn {
        question: huge_question,
        answer: "a".to_string(),
    }])
    .expect_err("overlong question");
    assert!(too_long.to_string().contains("too long"), "{too_long}");

    // Byte cap: oldest turns are dropped deterministically.
    let big_answer = "b".repeat(4000);
    let mut many = Vec::new();
    for i in 0..8 {
        many.push(AskHistoryTurn {
            question: format!("question-{i}"),
            answer: big_answer.clone(),
        });
    }
    let bounded = bound_ask_history(&many).expect("byte capped");
    let total: usize = bounded
        .iter()
        .map(|turn| turn.question.len() + turn.answer.len())
        .sum();
    assert!(total <= ASK_MAX_HISTORY_BYTES, "total {total}");
    assert!(bounded.len() < 8, "dropped oldest turns");
    assert_eq!(
        bounded.last().map(|turn| turn.question.as_str()),
        Some("question-7")
    );
    let again = bound_ask_history(&bounded).expect("idempotent");
    assert_eq!(again, bounded, "bounding is idempotent");

    // A single turn larger than the whole budget is rejected.
    let giant_question = "€".repeat(ASK_MAX_QUESTION_CHARS);
    let err = bound_ask_history(&[AskHistoryTurn {
        question: giant_question,
        answer: "a".to_string(),
    }])
    .expect_err("giant turn");
    assert!(err.to_string().contains("too large"), "{err}");
}

#[test]
fn answer_question_with_history_sends_messages_in_order_and_keeps_digest() {
    let mock = MockAi::start();
    let config = base_config(mock.endpoint());
    let history = vec![AskHistoryTurn {
        question: "old question".to_string(),
        answer: "old answer".to_string(),
    }];
    let options = AskOptions {
        history: history.clone(),
        tools: false,
        stream: false,
    };
    mock.set_content("new answer");
    let report = answer_question_with_options(
        &config,
        "new question",
        &AskContext::default(),
        &options,
        false,
        &mut |_| {},
    )
    .expect("ask");
    assert_eq!(report.answer, "new answer");
    assert_eq!(report.history_turns, 1);
    assert!(!report.streamed);
    assert!(report.tool_calls.is_empty(), "no tool calls when tools off");
    let expected_digest = prompt_digest_with_history(
        limnium_core::ai::ASK_SYSTEM_PROMPT,
        &history,
        "Question: new question",
    );
    assert_eq!(report.prompt_digest, expected_digest);
    let request = mock.requests().remove(0);
    let messages = request.body["messages"].as_array().expect("messages");
    assert_eq!(messages.len(), 4);
    assert_eq!(messages[1]["content"], "Question: old question");
    assert_eq!(messages[2]["role"], "assistant");
    assert_eq!(messages[2]["content"], "old answer");
    assert_eq!(messages[3]["content"], "Question: new question");

    // Empty history keeps today's digest exactly.
    let plain = answer_question(&config, "x", &AskContext::default(), true).expect("dry");
    assert_eq!(
        plain.prompt_digest,
        prompt_digest(limnium_core::ai::ASK_SYSTEM_PROMPT, "Question: x")
    );
    assert_eq!(plain.history_turns, 0);
    let value = serde_json::to_value(&plain).expect("json");
    assert!(value.get("history_turns").is_none(), "zero omitted");
    assert!(value.get("tool_calls").is_none(), "empty omitted");
    assert_eq!(value["streamed"], false);

    // Old JSON without the new fields still deserializes; new JSON round-trips.
    let mut old = value.clone();
    old.as_object_mut().expect("object").remove("streamed");
    let parsed: AiAskReport = serde_json::from_value(old).expect("old json");
    assert!(!parsed.streamed);
    assert_eq!(parsed.history_turns, 0);
    assert!(parsed.tool_calls.is_empty(), "default empty tool trace");
    let report_value = serde_json::to_value(&report).expect("report json");
    let reparsed: AiAskReport = serde_json::from_value(report_value).expect("roundtrip");
    assert_eq!(reparsed, report);

    // Preview with history: deterministic, bigger body, counts reflect history.
    let base_preview = preview_request(&config, "ask", "sys", "user", false).expect("base");
    let empty_again =
        preview_request_with_options(&config, "ask", "sys", "user", false, &[], false, false)
            .expect("empty options");
    assert_eq!(base_preview.request_bytes, empty_again.request_bytes);
    let hist_preview =
        preview_request_with_options(&config, "ask", "sys", "user", false, &history, true, true)
            .expect("hist preview");
    assert!(hist_preview.request_bytes > base_preview.request_bytes);
    assert_eq!(hist_preview.history_turns, 1);
    assert!(hist_preview.history_chars > 0);
    assert_eq!(
        hist_preview.total_prompt_chars,
        base_preview.total_prompt_chars + hist_preview.history_chars
    );
    assert!(hist_preview.stream && hist_preview.tools);
    assert_eq!(
        hist_preview,
        preview_request_with_options(&config, "ask", "sys", "user", false, &history, true, true,)
            .expect("deterministic")
    );
}

fn tool_ctx() -> AskContext {
    AskContext {
        vault: Some(AskVaultContext {
            dir: "/vault".to_string(),
            snapshots: 3,
            slabs: 4,
            slab_bytes: 1000,
            pending_reclaim_bytes: 10,
            tombstones: 1,
            hot_bytes: 500,
            warm_bytes: 300,
            cold_bytes: 200,
            latest: Some(AskSnapshotRow {
                seq: 3,
                tag: "alpha".to_string(),
                source: "/src/c".to_string(),
                created_ms: 300,
                logical_bytes: 3000,
                regular_files: 3,
            }),
            snapshot_rows: vec![
                AskSnapshotRow {
                    seq: 3,
                    tag: "alpha".to_string(),
                    source: "/src/c".to_string(),
                    created_ms: 300,
                    logical_bytes: 3000,
                    regular_files: 3,
                },
                AskSnapshotRow {
                    seq: 1,
                    tag: "alpha".to_string(),
                    source: "/src/a".to_string(),
                    created_ms: 100,
                    logical_bytes: 10,
                    regular_files: 1,
                },
                AskSnapshotRow {
                    seq: 2,
                    tag: "beta".to_string(),
                    source: "/src/b".to_string(),
                    created_ms: 200,
                    logical_bytes: 200,
                    regular_files: 2,
                },
            ],
        }),
        space: Some(AskSpaceContext {
            root: "/space".to_string(),
            logical_bytes: 5000,
            unique_bytes: 4000,
            allocated_bytes: 4500,
            files: 10,
            dirs: 3,
            symlinks: 0,
            hardlink_duplicates: 1,
            hardlink_saved_bytes: 50,
            truncated: false,
            depth_limited: false,
            top_directories: vec![
                AskSpaceDirRow {
                    path: "/space/docs".to_string(),
                    logical_bytes: 1000,
                    files: 4,
                },
                AskSpaceDirRow {
                    path: "/space/media".to_string(),
                    logical_bytes: 3000,
                    files: 2,
                },
            ],
            largest_files: vec![
                AskSpaceFileRow {
                    path: "/space/media/big.bin".to_string(),
                    size: 2500,
                },
                AskSpaceFileRow {
                    path: "/space/docs/readme.md".to_string(),
                    size: 100,
                },
            ],
        }),
    }
}

fn tool_call(id: &str, name: &str, arguments: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "type": "function",
        "function": {"name": name, "arguments": arguments}
    })
}

fn tool_completion(calls: &[serde_json::Value], usage: Option<(u64, u64, u64)>) -> String {
    let mut value = serde_json::json!({
        "id": "chatcmpl-tool",
        "object": "chat.completion",
        "model": "tool-model",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": null, "tool_calls": calls},
            "finish_reason": "tool_calls"
        }]
    });
    if let Some((prompt, completion, total)) = usage {
        value["usage"] = serde_json::json!({
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": total
        });
    }
    value.to_string()
}

fn tool_results(request: &common::MockAiRequest) -> Vec<(String, String)> {
    request.body["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .filter(|message| message["role"] == "tool")
        .map(|message| {
            (
                message["tool_call_id"].as_str().unwrap_or("").to_string(),
                message["content"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect()
}

fn four_tool_calls(prefix: &str) -> Vec<serde_json::Value> {
    (0..4)
        .map(|index| tool_call(&format!("{prefix}{index}"), "context_overview", "{}"))
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn tool_loop_executes_read_only_metadata_tools_then_final_answer() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    config.input_cost_per_million_usd = Some(1.0);
    config.output_cost_per_million_usd = Some(2.0);
    let calls = [
        tool_call("call_1", "find_snapshots", r#"{"query":"alpha","limit":1}"#),
        tool_call("call_2", "list_space_directories", r#"{"min_bytes":1500}"#),
        tool_call("call_3", "list_largest_files", r#"{"query":"big"}"#),
        tool_call("call_4", "context_overview", "{}"),
    ];
    mock.queue_raw(200, &tool_completion(&calls, Some((5, 2, 7))));
    mock.queue_content("final answer");
    let options = AskOptions {
        history: Vec::new(),
        tools: true,
        stream: false,
    };
    let report = answer_question_with_options(
        &config,
        "what is large?",
        &tool_ctx(),
        &options,
        false,
        &mut |_| {},
    )
    .expect("tool ask");
    assert_eq!(report.answer, "final answer");
    assert!(report.sent && !report.streamed);
    assert_eq!(report.tool_calls.len(), 4);
    for call in &report.tool_calls {
        assert!(call.error.is_none(), "{call:?}");
        assert_eq!(call.arguments_digest.len(), 64);
        assert!(call.result_bytes > 0);
    }
    assert_eq!(report.tool_calls[0].name, "find_snapshots");
    assert_eq!(report.usage.prompt_tokens, Some(16));
    assert_eq!(report.usage.completion_tokens, Some(9));
    assert_eq!(report.usage.total_tokens, Some(25));
    assert!(report.estimated_cost_usd.is_some());

    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    let first = &requests[0];
    let tools = first.body["tools"].as_array().expect("tools");
    let names: Vec<&str> = tools
        .iter()
        .map(|spec| spec["function"]["name"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(
        names,
        vec![
            "find_snapshots",
            "list_space_directories",
            "list_largest_files",
            "context_overview"
        ]
    );
    assert_eq!(tools[0]["type"], "function");
    assert_eq!(
        tools[0]["function"]["parameters"]["additionalProperties"],
        false
    );
    assert_eq!(
        tools[3]["function"]["parameters"]["properties"]
            .as_object()
            .expect("properties")
            .len(),
        0
    );

    let second = &requests[1];
    let messages = second.body["messages"].as_array().expect("messages");
    assert_eq!(
        messages.len(),
        7,
        "system + user + assistant + 4 tool results"
    );
    let assistant = messages[2].as_object().expect("assistant message");
    assert_eq!(messages[2]["role"], "assistant");
    assert!(assistant.contains_key("content"), "content key present");
    assert!(messages[2]["content"].is_null(), "content is null");
    assert_eq!(messages[2]["tool_calls"][0]["id"], "call_1");
    assert_eq!(
        messages[2]["tool_calls"][0]["function"]["name"],
        "find_snapshots"
    );
    let results = tool_results(second);
    assert_eq!(results.len(), 4);
    assert_eq!(results[0].0, "call_1");
    let snapshots: serde_json::Value = serde_json::from_str(&results[0].1).expect("snapshot json");
    assert_eq!(snapshots["total"], 2);
    assert_eq!(snapshots["truncated"], true);
    assert_eq!(snapshots["rows"].as_array().expect("rows").len(), 1);
    assert_eq!(
        snapshots["rows"][0]["seq"], 1,
        "rows ordered by seq ascending"
    );
    let dirs: serde_json::Value = serde_json::from_str(&results[1].1).expect("dirs json");
    assert_eq!(dirs["total"], 1);
    assert_eq!(dirs["rows"][0]["path"], "/space/media");
    let files: serde_json::Value = serde_json::from_str(&results[2].1).expect("files json");
    assert_eq!(files["rows"][0]["path"], "/space/media/big.bin");
    let overview: serde_json::Value = serde_json::from_str(&results[3].1).expect("overview json");
    assert_eq!(overview["vault"]["snapshots"], 3);
    assert_eq!(overview["vault"]["snapshot_rows"], 3);
    assert_eq!(overview["vault"]["latest_seq"], 3);
    assert_eq!(overview["space"]["logical_bytes"], 5000);
    assert_eq!(overview["space"]["top_directories"], 2);

    let value = serde_json::to_value(&report).expect("json");
    assert_eq!(value["tool_calls"].as_array().expect("trace").len(), 4);
}

#[test]
fn tool_loop_rejects_unknown_tools_and_invalid_arguments_without_execution() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    let calls = [
        tool_call("c1", "delete_everything", r#"{"path":"/"}"#),
        tool_call("c2", "find_snapshots", r#"{"bogus":true}"#),
        tool_call("c3", "find_snapshots", r#"{"limit":0}"#),
        tool_call("c4", "find_snapshots", r#"{"from_seq":"one"}"#),
    ];
    mock.queue_raw(200, &tool_completion(&calls, None));
    mock.queue_content("recovered");
    let options = AskOptions {
        tools: true,
        ..AskOptions::default()
    };
    let report =
        answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect("ask");
    assert_eq!(report.answer, "recovered");
    assert_eq!(report.tool_calls.len(), 4);
    for record in &report.tool_calls {
        assert!(record.error.is_some(), "error recorded: {record:?}");
    }
    assert!(report.tool_calls[0]
        .error
        .as_deref()
        .unwrap_or("")
        .contains("unknown tool"));
    assert!(report.tool_calls[1]
        .error
        .as_deref()
        .unwrap_or("")
        .contains("invalid arguments"));
    assert!(report.tool_calls[2]
        .error
        .as_deref()
        .unwrap_or("")
        .contains("limit"));
    assert!(report.tool_calls[3]
        .error
        .as_deref()
        .unwrap_or("")
        .contains("invalid arguments"));
    assert!(
        report.usage.prompt_tokens.is_none(),
        "a response that omitted usage makes the total unknown (never guessed)"
    );
    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    let results = tool_results(&requests[1]);
    assert_eq!(results.len(), 4);
    for (_, content) in &results {
        let value: serde_json::Value = serde_json::from_str(content).expect("error json");
        assert!(
            value["error"].as_str().is_some_and(|text| !text.is_empty()),
            "{content}"
        );
    }
}

#[test]
fn tool_argument_validation_is_strict_about_fields_types_and_ranges() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    let calls = [
        tool_call("c1", "context_overview", r#"{"extra":1}"#),
        tool_call("c2", "list_space_directories", r#"{"min_bytes":"big"}"#),
        tool_call("c3", "list_largest_files", r#"{"limit":51}"#),
        tool_call("c4", "find_snapshots", "not json"),
    ];
    mock.queue_raw(200, &tool_completion(&calls, None));
    mock.queue_content("ok");
    let options = AskOptions {
        tools: true,
        ..AskOptions::default()
    };
    let report =
        answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect("ask");
    assert_eq!(report.answer, "ok");
    for record in &report.tool_calls {
        assert!(
            record
                .error
                .as_deref()
                .is_some_and(|error| error.contains("invalid arguments")),
            "{record:?}"
        );
    }
    let errors: Vec<String> = tool_results(&mock.requests()[1])
        .into_iter()
        .map(|(_, content)| {
            serde_json::from_str::<serde_json::Value>(&content).expect("json")["error"]
                .as_str()
                .unwrap_or("")
                .to_string()
        })
        .collect();
    assert!(errors[0].contains("extra"), "{}", errors[0]);
    assert!(errors[1].contains("invalid arguments"), "{}", errors[1]);
    assert!(errors[2].contains("limit must be between"), "{}", errors[2]);
    assert!(errors[3].contains("invalid arguments"), "{}", errors[3]);
}

#[test]
fn tool_loop_rejects_structurally_malformed_tool_calls() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    let bad = serde_json::json!({
        "id": "",
        "type": "function",
        "function": {"name": "context_overview", "arguments": "{}"}
    });
    mock.queue_raw(200, &tool_completion(&[bad], None));
    let options = AskOptions {
        tools: true,
        ..AskOptions::default()
    };
    let err = answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
        .expect_err("empty tool call id");
    assert!(err.to_string().contains("tool_calls[0].id"), "{err}");
    assert_eq!(mock.request_count(), 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn tool_loop_caps_per_response_and_total_calls() {
    let options = AskOptions {
        tools: true,
        ..AskOptions::default()
    };
    // Per-response cap: 6 calls in one response -> last 2 rejected, still answered.
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    let calls: Vec<serde_json::Value> = (0..6)
        .map(|index| tool_call(&format!("c{index}"), "context_overview", "{}"))
        .collect();
    mock.queue_raw(200, &tool_completion(&calls, None));
    mock.queue_content("ok");
    let report =
        answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect("per-response capped ask");
    assert_eq!(report.answer, "ok");
    assert_eq!(report.tool_calls.len(), 6);
    for record in &report.tool_calls[..ASK_MAX_TOOL_CALLS_PER_RESPONSE] {
        assert!(record.error.is_none(), "{record:?}");
    }
    for record in &report.tool_calls[ASK_MAX_TOOL_CALLS_PER_RESPONSE..] {
        assert!(
            record
                .error
                .as_deref()
                .unwrap_or("")
                .contains("per response"),
            "{record:?}"
        );
    }
    assert_eq!(tool_results(&mock.requests()[1]).len(), 6);

    // Total cap: 4 + 4 executed, next 2 rejected, final answer still arrives.
    let mock2 = MockAi::start();
    let mut config2 = base_config(mock2.endpoint());
    config2.max_requests_per_call = 4;
    mock2.queue_raw(200, &tool_completion(&four_tool_calls("a"), None));
    mock2.queue_raw(200, &tool_completion(&four_tool_calls("b"), None));
    let two = vec![
        tool_call("c0", "context_overview", "{}"),
        tool_call("c1", "context_overview", "{}"),
    ];
    mock2.queue_raw(200, &tool_completion(&two, None));
    mock2.queue_content("done");
    let report2 =
        answer_question_with_options(&config2, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect("total capped ask");
    assert_eq!(mock2.request_count(), 4);
    assert_eq!(report2.answer, "done");
    assert_eq!(report2.tool_calls.len(), 10);
    let executed = report2
        .tool_calls
        .iter()
        .filter(|record| record.error.is_none())
        .count();
    assert_eq!(executed, ASK_MAX_TOOL_CALLS_TOTAL);
    let limited = report2
        .tool_calls
        .iter()
        .filter(|record| {
            record
                .error
                .as_deref()
                .is_some_and(|error| error.contains("tool-call limit"))
        })
        .count();
    assert_eq!(limited, 2);
}

#[test]
fn tool_loop_budget_requires_two_requests_and_errors_when_exhausted() {
    let options = AskOptions {
        tools: true,
        ..AskOptions::default()
    };
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 1;
    let err = answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
        .expect_err("budget below 2 refused for live tools");
    let text = err.to_string();
    assert!(text.contains("max-requests-per-call"), "{text}");
    assert_eq!(mock.request_count(), 0, "no request sent");
    // Dry-run preview still works with tools and a budget of 1.
    let dry = answer_question_with_options(&config, "q", &tool_ctx(), &options, true, &mut |_| {})
        .expect("dry run with tools");
    assert!(dry.preview.as_ref().expect("preview").tools);
    assert_eq!(mock.request_count(), 0);

    let mock2 = MockAi::start();
    let mut config2 = base_config(mock2.endpoint());
    config2.max_requests_per_call = 2;
    let calls = [tool_call("c1", "context_overview", "{}")];
    mock2.queue_raw(200, &tool_completion(&calls, None));
    mock2.queue_raw(200, &tool_completion(&calls, None));
    let err =
        answer_question_with_options(&config2, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect_err("budget exhausted mid-loop");
    let text = err.to_string();
    assert!(text.contains("budget"), "{text}");
    assert!(text.contains("max_requests_per_call is 2"), "{text}");
    assert_eq!(mock2.request_count(), 2);
}

#[test]
fn tools_combine_with_history_messages_and_preview_has_schema() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    let history = vec![AskHistoryTurn {
        question: "prior q".to_string(),
        answer: "prior a".to_string(),
    }];
    let options = AskOptions {
        history: history.clone(),
        tools: true,
        stream: false,
    };
    let dry = answer_question_with_options(
        &config,
        "q",
        &AskContext::default(),
        &options,
        true,
        &mut |_| {},
    )
    .expect("dry");
    let preview = dry.preview.as_ref().expect("preview");
    assert!(preview.tools && !preview.stream);
    assert_eq!(preview.history_turns, 1);
    let base_preview = preview_request(
        &config,
        "ask",
        limnium_core::ai::ASK_SYSTEM_PROMPT,
        "Question: q",
        false,
    )
    .expect("base");
    assert!(preview.request_bytes > base_preview.request_bytes);
    let bare_tools = preview_request_with_options(
        &config,
        "ask",
        limnium_core::ai::ASK_SYSTEM_PROMPT,
        "Question: q",
        false,
        &[],
        false,
        true,
    )
    .expect("tools only");
    assert!(
        preview.request_bytes > bare_tools.request_bytes,
        "history adds bytes on top of the tool schema"
    );
    assert!(bare_tools.request_bytes > base_preview.request_bytes);

    mock.queue_raw(
        200,
        &tool_completion(&[tool_call("t1", "context_overview", "{}")], None),
    );
    mock.queue_content("answer with tools and history");
    let report = answer_question_with_options(
        &config,
        "q",
        &AskContext::default(),
        &options,
        false,
        &mut |_| {},
    )
    .expect("live");
    assert_eq!(report.answer, "answer with tools and history");
    assert_eq!(report.history_turns, 1);
    assert_eq!(report.tool_calls.len(), 1);
    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    let messages = requests[0].body["messages"].as_array().expect("messages");
    assert_eq!(messages.len(), 4);
    assert_eq!(messages[1]["content"], "Question: prior q");
    assert_eq!(messages[2]["content"], "prior a");
    assert_eq!(messages[3]["content"], "Question: q");
    assert!(requests[0].body["tools"].is_array());
    let second_messages = requests[1].body["messages"].as_array().expect("messages");
    assert_eq!(second_messages.len(), 6);
    assert_eq!(second_messages[4]["role"], "assistant");
    assert_eq!(second_messages[5]["role"], "tool");
}

fn streamed_tool_delta(
    index: u64,
    id: Option<&str>,
    name: Option<&str>,
    arguments: Option<&str>,
) -> String {
    let mut call = serde_json::json!({"index": index});
    if let Some(id) = id {
        call["id"] = serde_json::json!(id);
        call["type"] = serde_json::json!("function");
    }
    let mut function = serde_json::Map::new();
    if let Some(name) = name {
        function.insert("name".to_string(), serde_json::json!(name));
    }
    if let Some(arguments) = arguments {
        function.insert("arguments".to_string(), serde_json::json!(arguments));
    }
    call["function"] = serde_json::Value::Object(function);
    serde_json::json!({"choices": [{"index": 0, "delta": {"tool_calls": [call]}}]}).to_string()
}

fn streamed_content_event(content: &str) -> String {
    serde_json::json!({"choices": [{"index": 0, "delta": {"content": content}}]}).to_string()
}

#[test]
#[allow(clippy::too_many_lines)]
fn streamed_tool_loop_executes_split_tool_call_then_final_streamed_answer() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    config.input_cost_per_million_usd = Some(1.0);
    config.output_cost_per_million_usd = Some(2.0);
    let round_one = [
        serde_json::json!({
            "model": "stream-tool-model",
            "choices": [{"index": 0, "delta": {
                "role": "assistant",
                "content": "thinking ",
                "tool_calls": [{
                    "index": 0,
                    "id": "call_a",
                    "type": "function",
                    "function": {"name": "find_snapshots", "arguments": ""}
                }]
            }}]
        })
        .to_string(),
        streamed_tool_delta(
            0,
            None,
            None,
            Some("{\"query\":\"al"),
        ),
        serde_json::json!({
            "choices": [{
                "index": 0,
                "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "pha\",\"limit\":1}"}}]},
                "finish_reason": "tool_calls"
            }],
            "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
        })
        .to_string(),
        "[DONE]".to_string(),
    ];
    let round_two = [
        serde_json::json!({
            "model": "stream-tool-model",
            "choices": [{"index": 0, "delta": {"content": "The "}}]
        })
        .to_string(),
        streamed_content_event("answer"),
        serde_json::json!({
            "choices": [{"index": 0, "delta": {}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14}
        })
        .to_string(),
        "[DONE]".to_string(),
    ];
    let refs_one: Vec<&str> = round_one.iter().map(String::as_str).collect();
    let refs_two: Vec<&str> = round_two.iter().map(String::as_str).collect();
    mock.queue_sse_events(&refs_one);
    mock.queue_sse_events(&refs_two);
    let options = AskOptions {
        history: Vec::new(),
        tools: true,
        stream: true,
    };
    let mut deltas: Vec<String> = Vec::new();
    let report = answer_question_with_options(
        &config,
        "what is large?",
        &tool_ctx(),
        &options,
        false,
        &mut |delta| deltas.push(delta.to_string()),
    )
    .expect("streamed tool ask");
    assert_eq!(report.answer, "The answer");
    assert!(report.sent && report.streamed);
    assert_eq!(
        deltas,
        vec!["thinking ", "The ", "answer"],
        "deltas from the tool round and the final round are forwarded"
    );
    assert_eq!(report.tool_calls.len(), 1);
    assert_eq!(report.tool_calls[0].name, "find_snapshots");
    assert!(
        report.tool_calls[0].error.is_none(),
        "{:?}",
        report.tool_calls[0]
    );
    assert_eq!(report.tool_calls[0].arguments_digest.len(), 64);
    assert!(report.tool_calls[0].result_bytes > 0);
    assert_eq!(report.usage.prompt_tokens, Some(15));
    assert_eq!(report.usage.completion_tokens, Some(6));
    assert_eq!(report.usage.total_tokens, Some(21));
    let expected_cost = 15.0 / 1_000_000.0 + 6.0 * 2.0 / 1_000_000.0;
    let cost = report.estimated_cost_usd.expect("cost from summed usage");
    assert!(
        (cost - expected_cost).abs() < 1e-15,
        "cost {cost} vs {expected_cost}"
    );

    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(request.body["stream"], true);
        assert_eq!(request.body["tools"].as_array().map(Vec::len), Some(4));
        assert!(request
            .accept
            .as_deref()
            .unwrap_or("")
            .contains("text/event-stream"));
    }
    let second = &requests[1];
    let messages = second.body["messages"].as_array().expect("messages");
    assert_eq!(messages.len(), 4, "system + user + assistant + tool result");
    assert_eq!(messages[2]["role"], "assistant");
    assert!(messages[2]["content"].is_null());
    assert_eq!(messages[2]["tool_calls"][0]["id"], "call_a");
    assert_eq!(
        messages[2]["tool_calls"][0]["function"]["name"],
        "find_snapshots"
    );
    assert_eq!(
        messages[2]["tool_calls"][0]["function"]["arguments"],
        r#"{"query":"alpha","limit":1}"#
    );
    let results = tool_results(second);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].0, "call_a");
    let snapshots: serde_json::Value = serde_json::from_str(&results[0].1).expect("snapshot json");
    assert_eq!(snapshots["total"], 2);
    assert_eq!(snapshots["truncated"], true);
}

#[test]
fn streamed_tool_loop_accumulates_multiple_interleaved_tool_calls() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    let round_one = [
        streamed_tool_delta(0, Some("c0"), Some("find_snapshots"), Some("{\"tag\":")),
        streamed_tool_delta(1, Some("c1"), Some("context_overview"), Some("{")),
        streamed_tool_delta(0, None, None, Some("\"alpha\"}")),
        streamed_tool_delta(1, None, None, Some("}")),
        "[DONE]".to_string(),
    ];
    let round_two = [
        streamed_content_event("both tools done"),
        "[DONE]".to_string(),
    ];
    let refs_one: Vec<&str> = round_one.iter().map(String::as_str).collect();
    let refs_two: Vec<&str> = round_two.iter().map(String::as_str).collect();
    mock.queue_sse_events(&refs_one);
    mock.queue_sse_events(&refs_two);
    let options = AskOptions {
        history: Vec::new(),
        tools: true,
        stream: true,
    };
    let report =
        answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect("streamed multi-tool ask");
    assert_eq!(report.answer, "both tools done");
    assert!(report.streamed);
    assert_eq!(report.tool_calls.len(), 2);
    assert_eq!(report.tool_calls[0].name, "find_snapshots");
    assert_eq!(report.tool_calls[1].name, "context_overview");
    for record in &report.tool_calls {
        assert!(record.error.is_none(), "{record:?}");
    }
    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    let results = tool_results(&requests[1]);
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].0, "c0");
    assert_eq!(results[1].0, "c1");
    let snapshots: serde_json::Value = serde_json::from_str(&results[0].1).expect("snapshot json");
    assert_eq!(snapshots["total"], 2);
    let overview: serde_json::Value = serde_json::from_str(&results[1].1).expect("overview json");
    assert_eq!(overview["vault"]["snapshots"], 3);
}

#[test]
#[allow(clippy::too_many_lines)]
fn streamed_tool_loop_enforces_caps_and_request_budget() {
    let options = AskOptions {
        history: Vec::new(),
        tools: true,
        stream: true,
    };
    // Per-response cap: 6 streamed calls in one response -> last 2 rejected.
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    let mut events: Vec<String> = (0..6)
        .map(|index| {
            streamed_tool_delta(
                index,
                Some(&format!("c{index}")),
                Some("context_overview"),
                Some("{}"),
            )
        })
        .collect();
    events.push("[DONE]".to_string());
    let refs: Vec<&str> = events.iter().map(String::as_str).collect();
    mock.queue_sse_events(&refs);
    let final_round = [streamed_content_event("capped ok"), "[DONE]".to_string()];
    let final_refs: Vec<&str> = final_round.iter().map(String::as_str).collect();
    mock.queue_sse_events(&final_refs);
    let report =
        answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect("per-response capped streamed ask");
    assert_eq!(report.answer, "capped ok");
    assert_eq!(report.tool_calls.len(), 6);
    for record in &report.tool_calls[..ASK_MAX_TOOL_CALLS_PER_RESPONSE] {
        assert!(record.error.is_none(), "{record:?}");
    }
    for record in &report.tool_calls[ASK_MAX_TOOL_CALLS_PER_RESPONSE..] {
        assert!(
            record
                .error
                .as_deref()
                .unwrap_or("")
                .contains("per response"),
            "{record:?}"
        );
    }
    assert_eq!(tool_results(&mock.requests()[1]).len(), 6);

    // Total cap across streamed rounds: 4 + 4 executed, next 2 rejected,
    // final streamed answer still arrives.
    let mock_total = MockAi::start();
    let mut config_total = base_config(mock_total.endpoint());
    config_total.max_requests_per_call = 4;
    let four = |prefix: &str| -> Vec<String> {
        let mut out: Vec<String> = (0..4)
            .map(|index| {
                streamed_tool_delta(
                    index,
                    Some(&format!("{prefix}{index}")),
                    Some("context_overview"),
                    Some("{}"),
                )
            })
            .collect();
        out.push("[DONE]".to_string());
        out
    };
    let total_round_one = four("a");
    let total_round_two = four("b");
    let total_round_three = vec![
        streamed_tool_delta(0, Some("c0"), Some("context_overview"), Some("{}")),
        streamed_tool_delta(1, Some("c1"), Some("context_overview"), Some("{}")),
        "[DONE]".to_string(),
    ];
    let total_round_final = vec![streamed_content_event("total capped"), "[DONE]".to_string()];
    for round in [
        &total_round_one,
        &total_round_two,
        &total_round_three,
        &total_round_final,
    ] {
        let refs: Vec<&str> = round.iter().map(String::as_str).collect();
        mock_total.queue_sse_events(&refs);
    }
    let report_total = answer_question_with_options(
        &config_total,
        "q",
        &tool_ctx(),
        &options,
        false,
        &mut |_| {},
    )
    .expect("total capped streamed ask");
    assert_eq!(report_total.answer, "total capped");
    assert_eq!(report_total.tool_calls.len(), 10);
    let executed = report_total
        .tool_calls
        .iter()
        .filter(|record| record.error.is_none())
        .count();
    assert_eq!(executed, ASK_MAX_TOOL_CALLS_TOTAL);
    let limited = report_total
        .tool_calls
        .iter()
        .filter(|record| {
            record
                .error
                .as_deref()
                .is_some_and(|error| error.contains("tool-call limit"))
        })
        .count();
    assert_eq!(limited, 2);
    assert_eq!(mock_total.request_count(), 4);

    // Budget exhausted mid-loop (2 requests max, both streamed tool rounds).
    let mock2 = MockAi::start();
    let mut config2 = base_config(mock2.endpoint());
    config2.max_requests_per_call = 2;
    let tool_round = [
        streamed_tool_delta(0, Some("c1"), Some("context_overview"), Some("{}")),
        "[DONE]".to_string(),
    ];
    let tool_refs: Vec<&str> = tool_round.iter().map(String::as_str).collect();
    mock2.queue_sse_events(&tool_refs);
    mock2.queue_sse_events(&tool_refs);
    let err =
        answer_question_with_options(&config2, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect_err("budget exhausted mid-loop");
    let text = err.to_string();
    assert!(text.contains("budget"), "{text}");
    assert!(text.contains("max_requests_per_call is 2"), "{text}");
    assert_eq!(mock2.request_count(), 2);

    // Live streamed tools still need a budget of at least 2.
    let mut config3 = base_config("http://127.0.0.1:1/v1/chat/completions");
    config3.max_requests_per_call = 1;
    let err =
        answer_question_with_options(&config3, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect_err("budget below 2 refused for live streamed tools");
    assert!(err.to_string().contains("max-requests-per-call"), "{err}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn streamed_tool_loop_rejects_malformed_tool_call_deltas_with_clear_errors() {
    let options = AskOptions {
        history: Vec::new(),
        tools: true,
        stream: true,
    };
    let cases: [(&str, &str); 7] = [
        (
            r#"{"choices":[{"index":0,"delta":{"tool_calls":"nope"}}]}"#,
            "tool_calls` must be an array",
        ),
        (
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"id":"c","function":{"name":"x","arguments":"{}"}}]}}]}"#,
            "index must be a non-negative integer",
        ),
        (
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":5}]}}]}"#,
            "id must be a string",
        ),
        (
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"type":"other"}]}}]}"#,
            "type must be `function`",
        ),
        (
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":"nope"}]}}]}"#,
            "function must be an object",
        ),
        (
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":7}}]}}]}"#,
            "function.name must be a string",
        ),
        (
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"x","arguments":7}}]}}]}"#,
            "function.arguments must be a string",
        ),
    ];
    for (event, expected) in cases {
        let mock = MockAi::start();
        let mut config = base_config(mock.endpoint());
        config.max_requests_per_call = 2;
        mock.queue_sse_events(&[event, "[DONE]"]);
        let err =
            answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
                .expect_err("malformed streamed tool-call delta");
        let text = err.to_string();
        assert!(text.contains(expected), "expected `{expected}` in: {text}");
        assert_eq!(mock.request_count(), 1);
    }

    // A well-formed chunk sequence that never supplies an id or name
    // still fails clearly after the stream finishes.
    let missing_id = serde_json::json!({
        "choices": [{"index": 0, "delta": {"tool_calls": [{
            "index": 0,
            "type": "function",
            "function": {"name": "context_overview", "arguments": "{}"}
        }]}}]
    })
    .to_string();
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    mock.queue_sse_events(&[&missing_id, "[DONE]"]);
    let err = answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
        .expect_err("missing streamed tool call id");
    assert!(err.to_string().contains("has no `id`"), "{err}");

    let missing_name = serde_json::json!({
        "choices": [{"index": 0, "delta": {"tool_calls": [{
            "index": 0,
            "id": "c1",
            "type": "function",
            "function": {"arguments": "{}"}
        }]}}]
    })
    .to_string();
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    mock.queue_sse_events(&[&missing_name, "[DONE]"]);
    let err = answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
        .expect_err("missing streamed tool call name");
    assert!(err.to_string().contains("has no `function.name`"), "{err}");
}

#[test]
fn streamed_tool_loop_usage_is_honest_when_omitted() {
    let options = AskOptions {
        history: Vec::new(),
        tools: true,
        stream: true,
    };
    let call = serde_json::json!({
        "choices": [{"index": 0, "delta": {"tool_calls": [{
            "index": 0,
            "id": "c1",
            "type": "function",
            "function": {"name": "context_overview", "arguments": "{}"}
        }]}}]
    })
    .to_string();
    let answer = streamed_content_event("done");

    // Both rounds omit usage -> usage stays unset and cost stays None.
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    config.input_cost_per_million_usd = Some(1.0);
    config.output_cost_per_million_usd = Some(2.0);
    mock.queue_sse_events(&[&call, "[DONE]"]);
    mock.queue_sse_events(&[&answer, "[DONE]"]);
    let report =
        answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect("streamed ask without usage");
    assert_eq!(report.answer, "done");
    assert!(report.streamed);
    assert_eq!(report.usage, limnium_core::ai::AiUsage::default());
    assert!(
        report.estimated_cost_usd.is_none(),
        "no usage -> no cost (never guessed)"
    );

    // Usage on one round but omitted on the other -> summed usage and
    // cost stay unset (never guessed).
    let mock2 = MockAi::start();
    let mut config2 = base_config(mock2.endpoint());
    config2.max_requests_per_call = 2;
    config2.input_cost_per_million_usd = Some(1.0);
    config2.output_cost_per_million_usd = Some(2.0);
    let call_with_usage = serde_json::json!({
        "choices": [{"index": 0, "delta": {"tool_calls": [{
            "index": 0,
            "id": "c1",
            "type": "function",
            "function": {"name": "context_overview", "arguments": "{}"}
        }]}}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
    })
    .to_string();
    mock2.queue_sse_events(&[&call_with_usage, "[DONE]"]);
    mock2.queue_sse_events(&[&answer, "[DONE]"]);
    let report2 =
        answer_question_with_options(&config2, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect("streamed ask with partial usage");
    assert_eq!(report2.answer, "done");
    assert!(
        report2.usage.prompt_tokens.is_none(),
        "partial usage is never summed: {:?}",
        report2.usage
    );
    assert!(
        report2.estimated_cost_usd.is_none(),
        "partial usage -> no cost"
    );
}

#[test]
fn vault_tools_are_advertised_and_dispatched_only_with_a_backend() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    let calls = [
        tool_call("v1", "search_files", r#"{"query":"plan","limit":3}"#),
        tool_call(
            "v2",
            "restore_preview",
            r#"{"seq":1,"path":"docs/plan.txt"}"#,
        ),
    ];
    mock.queue_raw(200, &tool_completion(&calls, Some((10, 5, 15))));
    mock.queue_content("plan changed in snapshot 2");
    let options = AskOptions {
        tools: true,
        ..AskOptions::default()
    };
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut backend = |name: &str, raw: &str| -> Result<String, String> {
        seen.push((name.to_string(), raw.to_string()));
        Ok(format!("{{\"tool\":\"{name}\"}}"))
    };
    let report = answer_question_with_options_and_backend(
        &config,
        "when did plan change",
        &tool_ctx(),
        &options,
        false,
        Some(&mut backend),
        &mut |_| {},
    )
    .expect("ask with vault backend");
    assert_eq!(report.answer, "plan changed in snapshot 2");
    assert_eq!(seen.len(), 2, "backend called once per vault tool call");
    assert_eq!(seen[0].0, "search_files");
    assert!(seen[0].1.contains("plan"), "{}", seen[0].1);
    assert_eq!(seen[1].0, "restore_preview");
    assert!(seen[1].1.contains("docs/plan.txt"), "{}", seen[1].1);
    assert_eq!(report.tool_calls.len(), 2);
    assert_eq!(report.tool_calls[0].name, "search_files");
    assert_eq!(report.tool_calls[1].name, "restore_preview");
    assert!(report
        .tool_calls
        .iter()
        .all(|record| record.error.is_none()));

    let requests = mock.requests();
    let tools = requests[0].body["tools"].as_array().expect("tools");
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool["function"]["name"].as_str())
        .collect();
    assert_eq!(names.len(), 8, "4 metadata + 4 vault tools: {names:?}");
    for expected in [
        "find_snapshots",
        "search_files",
        "file_versions",
        "snapshot_diff",
        "restore_preview",
    ] {
        assert!(
            names.contains(&expected),
            "{expected} missing from {names:?}"
        );
    }
    let results = tool_results(&requests[1]);
    assert_eq!(results.len(), 2);
    assert!(results[0].1.contains("search_files"));
    assert!(results[1].1.contains("restore_preview"));

    // Dry run previews the vault tool schema without invoking the backend.
    let dry_mock = MockAi::start();
    let dry_config = base_config(dry_mock.endpoint());
    let mut called = false;
    let mut dry_backend = |_name: &str, _raw: &str| -> Result<String, String> {
        called = true;
        Ok("{}".to_string())
    };
    let dry = answer_question_with_options_and_backend(
        &dry_config,
        "q",
        &tool_ctx(),
        &options,
        true,
        Some(&mut dry_backend),
        &mut |_| {},
    )
    .expect("dry run with vault backend");
    assert!(!called, "dry run never invokes the backend");
    assert!(dry.preview.as_ref().expect("preview").tools);
    assert!(dry
        .notes
        .iter()
        .any(|note| note.contains("vault tool schema")));
    assert!(dry_mock.requests().is_empty(), "dry run sends nothing");
}

#[test]
fn vault_tool_backend_errors_and_oversized_payloads_become_bounded_tool_errors() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    let calls = [
        tool_call("e1", "file_versions", r#"{"path":"docs/a.txt"}"#),
        tool_call("e2", "snapshot_diff", r#"{"from_seq":1,"to_seq":2}"#),
        tool_call("e3", "unknown_tool", "{}"),
    ];
    mock.queue_raw(200, &tool_completion(&calls, None));
    mock.queue_content("recovered");
    let options = AskOptions {
        tools: true,
        ..AskOptions::default()
    };
    let mut backend = |name: &str, _raw: &str| -> Result<String, String> {
        match name {
            "file_versions" => {
                Err("path `docs/a.txt` not found in any selected snapshot".to_string())
            }
            "snapshot_diff" => Ok("x".repeat(ASK_VAULT_TOOL_MAX_RESULT_BYTES + 1)),
            _ => Ok("{}".to_string()),
        }
    };
    let report = answer_question_with_options_and_backend(
        &config,
        "q",
        &tool_ctx(),
        &options,
        false,
        Some(&mut backend),
        &mut |_| {},
    )
    .expect("ask");
    assert_eq!(report.answer, "recovered");
    assert_eq!(report.tool_calls.len(), 3);
    let first = report.tool_calls[0].error.as_deref().expect("error");
    assert!(first.contains("not found"), "{first}");
    let second = report.tool_calls[1].error.as_deref().expect("error");
    assert!(second.contains("cap"), "{second}");
    let third = report.tool_calls[2].error.as_deref().expect("error");
    assert!(third.contains("unknown tool"), "{third}");
    for (_, content) in tool_results(&mock.requests()[1]) {
        let value: serde_json::Value = serde_json::from_str(&content).expect("error json");
        assert!(
            value["error"].as_str().is_some_and(|text| !text.is_empty()),
            "{content}"
        );
    }
    assert!(
        report.tool_calls[0].result_bytes < 300,
        "error payload is bounded"
    );
}

#[test]
fn vault_tools_are_unknown_without_a_backend() {
    let mock = MockAi::start();
    let mut config = base_config(mock.endpoint());
    config.max_requests_per_call = 2;
    let calls = [tool_call("n1", "search_files", r#"{"query":"plan"}"#)];
    mock.queue_raw(200, &tool_completion(&calls, None));
    mock.queue_content("no vault tools here");
    let options = AskOptions {
        tools: true,
        ..AskOptions::default()
    };
    let report =
        answer_question_with_options(&config, "q", &tool_ctx(), &options, false, &mut |_| {})
            .expect("ask");
    assert_eq!(report.answer, "no vault tools here");
    let error = report.tool_calls[0].error.as_deref().expect("error");
    assert!(error.contains("unknown tool"), "{error}");
    let requests = mock.requests();
    let tools = requests[0].body["tools"].as_array().expect("tools");
    assert_eq!(
        tools.len(),
        4,
        "no vault tools advertised without a backend"
    );
}
