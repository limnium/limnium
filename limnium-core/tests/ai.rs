//! AI provider layer, AI duplicate review, and read-only Q&A tests.
//! Every test uses its own unique temp directory and a local mock
//! chat-completions server; no real network is ever touched.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::MockAi;
use limnium_core::ai::{
    answer_question, ask_space_context, ask_vault_context, build_ask_prompt,
    build_duplicate_review_prompt, complete_json, parse_json_content, preview_request,
    prompt_digest, redact_endpoint, review_duplicates, test_connection, validate_ai_endpoint,
    validate_duplicate_review_response, AiClient, AiConfig, AiDuplicateReviewOptions,
    AiDuplicateSuggestion, AskContext, AskSpaceContext, AskVaultContext, DuplicateReviewPrompt,
    ASK_MAX_CONTEXT_BYTES, MAX_OUTPUT_TOKENS_CAP,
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
