//! End-to-end CLI coverage for `limnium ai ...` against a local mock
//! chat-completions server. Every test uses its own unique temp
//! directory (removed on drop) and only touches files it creates there.

#![allow(clippy::too_many_lines)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::thread;

struct Work {
    path: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("limnium-cli-ai-{}-{name}-{n}", std::process::id()));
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

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, bytes).expect("write");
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

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.env_remove("LIMNIUM_LOCALE");
    cmd.env_remove("LIMNIUM_VAULT");
    cmd.env_remove("LIMNIUM_IDENTITY");
    cmd
}

fn run_in(vault: &Path, args: &[&str]) -> Output {
    bin()
        .arg("--vault")
        .arg(vault)
        .args(args)
        .output()
        .expect("spawn limnium")
}

fn run_env(vault: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = bin();
    cmd.arg("--vault").arg(vault).args(args);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().expect("spawn limnium")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed ({}): stderr: {}\nstdout: {}",
        output.status,
        stderr(output),
        stdout(output)
    );
}

fn ok_json(vault: &Path, args: &[&str], what: &str) -> serde_json::Value {
    let out = run_in(vault, args);
    assert_ok(&out, what);
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|error| panic!("{what}: invalid JSON: {error}\nstdout: {}", stdout(&out)))
}

fn error_json(vault: &Path, args: &[&str], what: &str) -> (String, serde_json::Value) {
    let out = run_in(vault, args);
    assert!(!out.status.success(), "{what} unexpectedly succeeded");
    let text = stdout(&out);
    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|error| {
        panic!(
            "{what}: error output was not JSON: {error}\nstdout: {text}\nstderr: {}",
            stderr(&out)
        )
    });
    (stderr(&out), value)
}

// ---------------------------------------------------------------------------
// Local mock chat-completions server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Mock {
    endpoint: String,
    state: Arc<Mutex<MockState>>,
}

struct MockState {
    requests: Vec<MockRequest>,
    status: u16,
    content: String,
    raw_body: Option<String>,
    queue: std::collections::VecDeque<MockQueued>,
}

enum MockQueued {
    Raw { status: u16, body: String },
    Sse { chunks: Vec<String> },
}

struct MockRequest {
    authorization: Option<String>,
    accept: Option<String>,
    body: serde_json::Value,
    body_text: String,
}

fn mock_completion(content: &str) -> String {
    serde_json::json!({
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "model": "mock-model",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": content},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
    })
    .to_string()
}

impl Mock {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        let state = Arc::new(Mutex::new(MockState {
            requests: Vec::new(),
            status: 200,
            content: "{\"ok\":true}".to_string(),
            raw_body: None,
            queue: std::collections::VecDeque::new(),
        }));
        let thread_state = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = Arc::clone(&thread_state);
                thread::spawn(move || {
                    let _ = handle_mock(stream, &state);
                });
            }
        });
        Self {
            endpoint: format!("http://{addr}/v1/chat/completions"),
            state,
        }
    }

    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn set_content(&self, content: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.status = 200;
        state.content = content.to_string();
        state.raw_body = None;
    }

    fn set_raw(&self, status: u16, body: &str) {
        let mut state = self.state.lock().expect("mock state");
        state.status = status;
        state.raw_body = Some(body.to_string());
    }

    fn queue_raw(&self, status: u16, body: &str) {
        self.state
            .lock()
            .expect("mock state")
            .queue
            .push_back(MockQueued::Raw {
                status,
                body: body.to_string(),
            });
    }

    fn queue_content(&self, content: &str) {
        self.queue_raw(200, &mock_completion(content));
    }

    /// Queue a chunked SSE reply built from payload events (each becomes
    /// `data: <payload>\n\n`; pass `"[DONE]"` for the sentinel).
    fn queue_sse_events(&self, events: &[&str]) {
        let chunks: Vec<String> = events
            .iter()
            .map(|event| format!("data: {event}\n\n"))
            .collect();
        self.state
            .lock()
            .expect("mock state")
            .queue
            .push_back(MockQueued::Sse { chunks });
    }

    fn requests(&self) -> Vec<MockRequest> {
        let state = self.state.lock().expect("mock state");
        state
            .requests
            .iter()
            .map(|req| MockRequest {
                authorization: req.authorization.clone(),
                accept: req.accept.clone(),
                body: req.body.clone(),
                body_text: req.body_text.clone(),
            })
            .collect()
    }

    fn count(&self) -> usize {
        self.state.lock().expect("mock state").requests.len()
    }
}

fn handle_mock(stream: TcpStream, state: &Arc<Mutex<MockState>>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut content_length = 0usize;
    let mut authorization = None;
    let mut accept = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
            if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(value.trim().to_string());
            }
            if name.eq_ignore_ascii_case("accept") {
                accept = Some(value.trim().to_string());
            }
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }
    let body_text = String::from_utf8_lossy(&body).into_owned();
    let body_json = serde_json::from_str(&body_text).unwrap_or(serde_json::Value::Null);
    let queued: Option<MockQueued> = {
        let mut guard = state.lock().expect("mock state");
        guard.requests.push(MockRequest {
            authorization,
            accept,
            body: body_json,
            body_text,
        });
        guard.queue.pop_front()
    };
    let stream = reader.get_mut();
    if let Some(MockQueued::Sse { chunks }) = queued {
        stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )?;
        stream.flush()?;
        for text in chunks {
            stream.write_all(format!("{:x}\r\n{}\r\n", text.len(), text).as_bytes())?;
            stream.flush()?;
        }
        stream.write_all(b"0\r\n\r\n")?;
        return stream.flush();
    }
    let (status, response_body) = match queued {
        Some(MockQueued::Raw { status, body }) => (status, body),
        Some(MockQueued::Sse { .. }) => unreachable!("handled above"),
        None => {
            let guard = state.lock().expect("mock state");
            if let Some(raw) = &guard.raw_body {
                (guard.status, raw.clone())
            } else {
                (200, mock_completion(&guard.content))
            }
        }
    };
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response_body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(response_body.as_bytes())?;
    stream.flush()
}

fn configure_ai(vault: &Path, mock: &Mock, with_costs: bool) {
    let mut args = vec![
        "--json",
        "ai",
        "config",
        "--endpoint",
        mock.endpoint(),
        "--model",
        "mock-model",
    ];
    let input_cost;
    let output_cost;
    if with_costs {
        input_cost = "1.0".to_string();
        output_cost = "2.0".to_string();
        args.extend(["--input-cost-per-million", &input_cost]);
        args.extend(["--output-cost-per-million", &output_cost]);
    }
    let out = run_in(vault, &args);
    assert_ok(&out, "configure ai");
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

#[test]
fn ai_config_shows_sets_validates_and_redacts() {
    let work = Work::new("config");
    let vault = work.join("vault");
    let endpoint = "http://127.0.0.1:11434/v1/chat/completions";
    let out = run_in(&vault, &["--json", "ai", "config"]);
    assert_ok(&out, "show default config");
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(value["configured"], false);
    assert_eq!(value["changed"], false);
    assert_eq!(value["valid"], false);
    assert!(value["validation_error"].is_string(), "{value}");
    assert!(value["config_path"]
        .as_str()
        .unwrap_or("")
        .ends_with("ai.json"));

    let set = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "config",
            "--endpoint",
            endpoint,
            "--model",
            "llama3",
            "--key-env",
            "LIMNIUM_TEST_CLI_AI_KEY",
            "--max-output-tokens",
            "512",
            "--timeout-secs",
            "30",
            "--input-cost-per-million",
            "0.5",
            "--output-cost-per-million",
            "1.5",
        ],
        "set ai config",
    );
    assert_eq!(set["configured"], true);
    assert_eq!(set["changed"], true);
    assert_eq!(set["valid"], true);
    assert_eq!(set["endpoint"], endpoint);
    assert_eq!(set["model"], "llama3");
    assert_eq!(set["api_key_ref"], "env:LIMNIUM_TEST_CLI_AI_KEY");
    assert_eq!(set["max_output_tokens"], 512);
    assert_eq!(set["timeout_secs"], 30);
    assert_eq!(set["input_cost_per_million_usd"], 0.5);
    assert_eq!(set["output_cost_per_million_usd"], 1.5);

    let stored = fs::read_to_string(vault.join("ai.json")).expect("ai.json");
    assert!(stored.contains("\"model\": \"llama3\""), "{stored}");
    assert!(
        stored.contains("\"api_key_ref\": \"env:LIMNIUM_TEST_CLI_AI_KEY\""),
        "{stored}"
    );
    let show = ok_json(&vault, &["--json", "ai", "config"], "show ai config");
    assert_eq!(show["configured"], true);
    assert_eq!(show["changed"], false);
    assert_eq!(show["endpoint"], endpoint);

    // Non-loopback plain http is refused and the stored config is unchanged.
    let (_err, rejected) = error_json(
        &vault,
        &[
            "--json",
            "ai",
            "config",
            "--endpoint",
            "http://192.168.1.50:8080/v1/chat/completions",
            "--model",
            "m",
        ],
        "non-loopback http",
    );
    assert!(
        rejected["error"]
            .as_str()
            .unwrap_or("")
            .contains("non-loopback"),
        "{rejected}"
    );
    let unchanged = ok_json(&vault, &["--json", "ai", "config"], "unchanged config");
    assert_eq!(unchanged["endpoint"], endpoint, "rejected config not saved");

    // Explicit opt-in accepts a trusted LAN endpoint.
    let lan = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "config",
            "--endpoint",
            "http://192.168.1.50:8080/v1/chat/completions",
            "--model",
            "m",
            "--allow-insecure-http",
        ],
        "LAN http with opt-in",
    );
    assert_eq!(lan["allow_insecure_http"], true);
    assert_eq!(lan["valid"], true);

    // Conflicting key flags are rejected.
    let key_file = work.join("key.txt");
    write(&key_file, b"secret-value-not-shown");
    let (_err, conflict) = error_json(
        &vault,
        &[
            "--json",
            "ai",
            "config",
            "--key-env",
            "SOME_VAR",
            "--key-file",
            path_str(&key_file),
        ],
        "key flag conflict",
    );
    assert!(
        conflict["error"]
            .as_str()
            .unwrap_or("")
            .contains("only one of"),
        "{conflict}"
    );

    // key-file stores only a reference, never the secret value.
    let file_ref = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "config",
            "--endpoint",
            endpoint,
            "--model",
            "llama3",
            "--key-file",
            path_str(&key_file),
        ],
        "key-file ref",
    );
    let expected_ref = format!("file:{}", key_file.display());
    assert_eq!(file_ref["api_key_ref"], expected_ref.as_str());
    let stored = fs::read_to_string(vault.join("ai.json")).expect("ai.json");
    assert!(
        !stored.contains("secret-value-not-shown"),
        "secret never persisted"
    );

    // A raw key passed to --key-env is refused (not a valid env var name).
    let (_err, raw) = error_json(
        &vault,
        &["--json", "ai", "config", "--key-env", "sk-raw-secret"],
        "raw key refused",
    );
    assert!(
        raw["error"]
            .as_str()
            .unwrap_or("")
            .contains("environment variable"),
        "{raw}"
    );

    let cleared = ok_json(
        &vault,
        &["--json", "ai", "config", "--clear-key"],
        "clear key",
    );
    assert!(cleared["api_key_ref"].is_null(), "{cleared}");

    // Human output smoke.
    let out = run_in(&vault, &["ai", "config"]);
    assert_ok(&out, "human config");
    let text = stdout(&out);
    assert!(text.contains("ai config: configured"), "{text}");
    assert!(text.contains("llama3"), "{text}");
}

#[test]
fn ai_help_is_localized() {
    let out = bin().args(["--help"]).output().expect("help");
    assert_ok(&out, "help");
    assert!(
        stdout(&out).contains("Opt-in AI assistant"),
        "{}",
        stdout(&out)
    );
    let out = bin()
        .args(["--locale", "de", "--help"])
        .output()
        .expect("help de");
    assert_ok(&out, "help de");
    assert!(
        stdout(&out).contains("Opt-in-KI-Assistent"),
        "{}",
        stdout(&out)
    );
}

// ---------------------------------------------------------------------------
// Connectivity test
// ---------------------------------------------------------------------------

#[test]
fn ai_test_dry_run_real_call_and_errors() {
    let work = Work::new("test");
    let vault = work.join("vault");
    let mock = Mock::start();
    let secret = "sk-cli-test-secret-xyz";
    let var = format!("LIMNIUM_TEST_CLI_TEST_KEY_{}", std::process::id());
    let run_with_key = |args: &[&str]| {
        run_env(
            &vault,
            args,
            &[(var.as_str(), secret), ("LIMNIUM_LOCALE", "en")],
        )
    };
    let out = run_in(
        &vault,
        &[
            "--json",
            "ai",
            "config",
            "--endpoint",
            mock.endpoint(),
            "--model",
            "mock-model",
            "--key-env",
            &var,
            "--input-cost-per-million",
            "1.0",
            "--output-cost-per-million",
            "2.0",
        ],
    );
    assert_ok(&out, "configure");

    // Dry run: preview only, zero requests, secret never printed.
    let out = run_with_key(&["--json", "ai", "test", "--dry-run"]);
    assert_ok(&out, "test dry run");
    let text = stdout(&out);
    assert!(
        !text.contains(secret),
        "secret leaked in dry-run output: {text}"
    );
    let value: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["sent"], false);
    assert_eq!(value["preview"]["model"], "mock-model");
    assert_eq!(value["preview"]["authorization"], "bearer");
    assert_eq!(value["preview"]["endpoint"], mock.endpoint());
    assert!(value["preview"]["prompt_digest"]
        .as_str()
        .is_some_and(|d| d.len() == 64));
    assert_eq!(mock.count(), 0, "dry run sent nothing");

    // Real call: JSON reply, usage and cost reported, bearer header sent.
    mock.set_content("{\"ok\":true}");
    let out = run_with_key(&["--json", "ai", "test"]);
    assert_ok(&out, "test live");
    let text = stdout(&out);
    assert!(!text.contains(secret), "secret leaked in output: {text}");
    let live: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(live["sent"], true);
    assert_eq!(live["ok"], true);
    assert_eq!(live["endpoint"], mock.endpoint());
    assert_eq!(live["model"], "mock-model");
    assert_eq!(live["usage"]["prompt_tokens"], 11);
    assert_eq!(live["usage"]["completion_tokens"], 7);
    assert_eq!(live["usage"]["total_tokens"], 18);
    let cost = live["estimated_cost_usd"].as_f64().expect("cost");
    assert!(cost > 0.0, "cost reported: {cost}");
    assert_eq!(mock.count(), 1);
    let requests = mock.requests();
    let request = &requests[0];
    assert_eq!(
        request.authorization.as_deref(),
        Some(format!("Bearer {secret}").as_str())
    );
    assert_eq!(request.body["model"], "mock-model");
    assert_eq!(request.body["messages"][0]["role"], "system");
    assert_eq!(request.body["response_format"]["type"], "json_object");

    // A model reply without {"ok": true} fails the command.
    mock.set_content("{\"fine\":1}");
    let out = run_with_key(&["--json", "ai", "test"]);
    assert!(!out.status.success(), "ok:false should fail the exit code");
    let odd: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(odd["ok"], false);
    assert_eq!(odd["sent"], true);

    // HTTP error: clear message, secret redacted.
    mock.set_raw(401, &format!("invalid api key {secret}"));
    let out = run_with_key(&["--json", "ai", "test"]);
    assert!(!out.status.success(), "HTTP 401 fails");
    let text = stdout(&out);
    assert!(
        !text.contains(secret),
        "secret leaked in HTTP error: {text}"
    );
    let error: serde_json::Value = serde_json::from_str(&text).expect("json");
    let message = error["error"].as_str().unwrap_or("");
    assert!(message.contains("HTTP 401"), "{message}");
    assert!(message.contains("<redacted>"), "{message}");

    // Human output smoke.
    mock.set_content("{\"ok\":true}");
    let out = run_with_key(&["ai", "test"]);
    assert_ok(&out, "human test");
    assert!(stdout(&out).contains("ai test: OK"), "{}", stdout(&out));

    // Unconfigured vault fails clearly before network.
    let empty_vault = work.join("empty-vault");
    let out = run_in(&empty_vault, &["--json", "ai", "test", "--dry-run"]);
    assert!(!out.status.success(), "unconfigured test fails");
    let error: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert!(
        error["error"].as_str().unwrap_or("").contains("model"),
        "{error}"
    );
}

// ---------------------------------------------------------------------------
// Read-only Q&A
// ---------------------------------------------------------------------------

#[test]
fn ai_ask_dry_run_context_determinism_and_real_answer() {
    let work = Work::new("ask");
    let vault = work.join("vault");
    let src = work.join("src");
    write(
        &src.join("docs/readme.md"),
        b"SECRET-FILE-CONTENT-MARKER-ask",
    );
    write(&src.join("big.bin"), &doc_bytes(1, 20_000));
    let out = run_in(&vault, &["--json", "init"]);
    assert_ok(&out, "init");
    let out = run_in(&vault, &["--json", "backup", path_str(&src)]);
    assert_ok(&out, "backup");
    let mock = Mock::start();
    configure_ai(&vault, &mock, true);

    let dry = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "ask",
            "how",
            "many",
            "snapshots?",
            "--dry-run",
            "--context",
        ],
        "ask dry run",
    );
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["sent"], false);
    assert_eq!(dry["context_included"], true);
    assert_eq!(dry["context_sources"], serde_json::json!(["vault"]));
    assert_eq!(dry["context_digest"].as_str().map(str::len), Some(64));
    assert!(dry["context_bytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(dry["preview"]["json_mode"], false);
    assert_eq!(dry["preview"]["model"], "mock-model");
    assert_eq!(dry["question"], "how many snapshots?");
    assert_eq!(mock.count(), 0, "dry run sends nothing");

    // Deterministic context + prompt digests across runs.
    let dry_again = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "ask",
            "how",
            "many",
            "snapshots?",
            "--dry-run",
            "--context",
        ],
        "ask dry run again",
    );
    assert_eq!(dry["context_digest"], dry_again["context_digest"]);
    assert_eq!(dry["prompt_digest"], dry_again["prompt_digest"]);

    // Space-scan context only.
    let space = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "ask",
            "what",
            "is",
            "big?",
            "--dry-run",
            "--path",
            path_str(&src),
        ],
        "ask space context",
    );
    let sources = space["context_sources"].as_array().expect("sources");
    assert_eq!(sources.len(), 1);
    assert!(
        sources[0].as_str().unwrap_or("").starts_with("space:"),
        "{sources:?}"
    );

    // Combined context + path.
    let both = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "ask",
            "summarize",
            "--dry-run",
            "--context",
            "--path",
            path_str(&src),
        ],
        "ask combined context",
    );
    assert_eq!(both["context_sources"].as_array().map(Vec::len), Some(2));

    // Real answer against the mock (no key configured).
    mock.set_content("You have one snapshot.");
    let live = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "ask",
            "how",
            "many",
            "snapshots",
            "--context",
        ],
        "ask live",
    );
    assert_eq!(live["sent"], true);
    assert_eq!(live["answer"], "You have one snapshot.");
    assert_eq!(live["usage"]["total_tokens"], 18);
    assert!(
        live["estimated_cost_usd"].as_f64().is_some(),
        "cost reported"
    );
    assert_eq!(mock.count(), 1);
    let request = &mock.requests()[0];
    let sent = request.body["messages"][1]["content"]
        .as_str()
        .unwrap_or("");
    assert!(sent.contains("how many snapshots"), "question sent: {sent}");
    assert!(sent.contains("snapshot_rows"), "vault context sent");
    assert!(
        !request.body_text.contains("SECRET-FILE-CONTENT-MARKER"),
        "no file contents sent"
    );
    assert!(
        request.body.get("response_format").is_none(),
        "plain ask omits json mode"
    );

    // Human dry-run output smoke.
    let out = run_in(&vault, &["ai", "ask", "hello", "--dry-run", "--context"]);
    assert_ok(&out, "human ask dry run");
    assert!(
        stdout(&out).contains("ai ask (dry run)"),
        "{}",
        stdout(&out)
    );

    // Missing vault with --context is an error, not a silent fallback.
    let missing = work.join("no-vault");
    let out = run_in(
        &missing,
        &["--json", "ai", "ask", "hi", "--dry-run", "--context"],
    );
    assert!(!out.status.success(), "missing vault fails");
    let error: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert!(
        error["error"].as_str().unwrap_or("").contains("vault"),
        "{error}"
    );
}

// ---------------------------------------------------------------------------
// Duplicate review
// ---------------------------------------------------------------------------

#[test]
fn ai_duplicates_dry_run_review_and_review_out() {
    let work = Work::new("duplicates");
    let vault = work.join("vault");
    let live = work.join("live");
    let content = b"CLI-SECRET-FILE-CONTENT-MARKER-0123456789".repeat(4_000);
    write(&live.join("one.bin"), &content);
    write(&live.join("nested/two.bin"), &content);
    write(&live.join("unique.bin"), &doc_bytes(5, 40_000));
    let mock = Mock::start();
    configure_ai(&vault, &mock, true);

    let dry = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "duplicates",
            "--path",
            path_str(&live),
            "--dry-run",
        ],
        "duplicates dry run",
    );
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["sent"], false);
    assert_eq!(dry["clusters_in_scan"], 1);
    assert_eq!(dry["clusters_sent"], 1);
    assert_eq!(dry["preview"]["json_mode"], true);
    assert_eq!(dry["preview"]["model"], "mock-model");
    assert!(
        dry["suggestions"].as_array().is_some_and(Vec::is_empty),
        "{dry}"
    );
    assert_eq!(mock.count(), 0, "dry run sends nothing");

    // Discover the exact cluster id + members via the existing scan command.
    let scan = ok_json(
        &vault,
        &[
            "--json",
            "duplicates",
            "scan",
            "--path",
            path_str(&live),
            "--no-perceptual",
        ],
        "duplicates scan",
    );
    let cluster = &scan["exact_clusters"][0];
    let cluster_id = cluster["id"].as_str().expect("cluster id").to_string();
    let members: Vec<String> = cluster["members"]
        .as_array()
        .expect("members")
        .iter()
        .map(|member| member["path"].as_str().expect("path").to_string())
        .collect();
    assert_eq!(members.len(), 2, "two exact copies");

    // Invalid model reply: missing cluster id -> command fails with clear error.
    mock.set_content("{\"clusters\":[]}");
    let (_err, invalid) = error_json(
        &vault,
        &["--json", "ai", "duplicates", "--path", path_str(&live)],
        "invalid model reply",
    );
    assert!(
        invalid["error"]
            .as_str()
            .unwrap_or("")
            .contains("missing cluster id"),
        "{invalid}"
    );

    // Valid reply: trust label, advisory flag, usage, cost, digest, review file.
    let response = serde_json::json!({
        "clusters": [{
            "id": cluster_id,
            "keep": [members[0]],
            "delete": [members[1]],
            "confidence": 0.91,
            "reason": "byte-identical copies"
        }]
    });
    mock.set_content(&response.to_string());
    let review_out = work.join("review.json");
    let out = run_in(
        &vault,
        &[
            "--json",
            "ai",
            "duplicates",
            "--path",
            path_str(&live),
            "--review-out",
            path_str(&review_out),
        ],
    );
    assert_ok(&out, "duplicates live");
    let review: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(review["sent"], true);
    assert_eq!(review["model"], "mock-model");
    assert_eq!(review["clusters_sent"], 1);
    assert_eq!(review["usage"]["prompt_tokens"], 11);
    assert!(
        review["estimated_cost_usd"].as_f64().is_some(),
        "cost reported"
    );
    assert_eq!(review["prompt_digest"].as_str().map(str::len), Some(64));
    assert_eq!(review["file_contents_sent"], serde_json::Value::Null);
    let suggestions = review["suggestions"].as_array().expect("suggestions");
    assert_eq!(suggestions.len(), 1);
    assert_eq!(suggestions[0]["cluster_id"], cluster_id.as_str());
    assert_eq!(suggestions[0]["kind"], "exact");
    assert_eq!(suggestions[0]["trust"], "exact");
    assert_eq!(suggestions[0]["advisory"], true);
    assert_eq!(suggestions[0]["keep"], serde_json::json!([members[0]]));
    assert_eq!(suggestions[0]["delete"], serde_json::json!([members[1]]));
    assert_eq!(suggestions[0]["confidence"], 0.91);
    assert!(suggestions[0]["delete_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(review_out.is_file(), "--review-out written");
    let written: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&review_out).expect("review file")).expect("json");
    assert_eq!(written["suggestions"], review["suggestions"]);
    assert_eq!(written["clusters_sent"], review["clusters_sent"]);

    // The prompt carried paths and metadata but never file contents.
    let requests = mock.requests();
    let last = requests.last().expect("request");
    let body: serde_json::Value = serde_json::from_str(&last.body_text).expect("request json");
    let prompt_text = body["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .filter_map(|message| message["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let member_json = serde_json::to_string(&members[0]).expect("member json");
    assert!(
        prompt_text.contains(member_json.trim_matches('"')),
        "path sent to model"
    );
    assert!(
        !prompt_text.contains("CLI-SECRET-FILE-CONTENT-MARKER"),
        "file contents never sent"
    );

    // Human dry-run output smoke.
    let out = run_in(
        &vault,
        &["ai", "duplicates", "--path", path_str(&live), "--dry-run"],
    );
    assert_ok(&out, "human duplicates dry run");
    assert!(
        stdout(&out).contains("ai duplicates (dry run)"),
        "{}",
        stdout(&out)
    );

    // Invalid --max-clusters.
    let (_err, bad) = error_json(
        &vault,
        &[
            "--json",
            "ai",
            "duplicates",
            "--path",
            path_str(&live),
            "--max-clusters",
            "0",
        ],
        "zero max clusters",
    );
    assert!(
        bad["error"].as_str().unwrap_or("").contains("max_clusters"),
        "{bad}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn ai_duplicates_snapshot_scan_review_and_flag_validation() {
    let work = Work::new("duplicates-snapshots");
    let vault = work.join("vault");
    let src = work.join("src");
    let content = b"SNAP-AI-DUPLICATE-CONTENT-MARKER-0123456789".repeat(4_000);
    write(&src.join("one.bin"), &content);
    write(&src.join("nested/two.bin"), &content);
    write(&src.join("unique.bin"), &doc_bytes(9, 40_000));
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    assert_ok(
        &run_in(&vault, &["--json", "backup", path_str(&src)]),
        "backup",
    );
    let mock = Mock::start();
    configure_ai(&vault, &mock, true);

    // Missing both --path and snapshot flags is a clear error, no network.
    let (_err, missing) = error_json(
        &vault,
        &["--json", "ai", "duplicates"],
        "no path or snapshot flags",
    );
    let missing_text = missing["error"].as_str().unwrap_or("");
    assert!(
        missing_text.contains("--path") && missing_text.contains("--from-snapshots"),
        "{missing}"
    );

    // Snapshot-only flag combined with a live --path is refused.
    let live = work.join("live");
    write(&live.join("copy.bin"), &content);
    let (_err, conflict) = error_json(
        &vault,
        &[
            "--json",
            "ai",
            "duplicates",
            "--path",
            path_str(&live),
            "--from-snapshots",
        ],
        "conflicting snapshot flag and path",
    );
    assert!(
        conflict["error"]
            .as_str()
            .unwrap_or("")
            .contains("--from-snapshots"),
        "{conflict}"
    );

    // Discover the snapshot-only cluster with the existing scan command.
    let scan = ok_json(
        &vault,
        &[
            "--json",
            "duplicates",
            "scan",
            "--from-snapshots",
            "--seq",
            "1",
            "--no-perceptual",
        ],
        "snapshot duplicates scan",
    );
    assert_eq!(scan["snapshots_scanned"], serde_json::json!([1]));
    let cluster = &scan["exact_clusters"][0];
    let cluster_id = cluster["id"].as_str().expect("cluster id").to_string();
    let members: Vec<String> = cluster["members"]
        .as_array()
        .expect("members")
        .iter()
        .map(|member| member["path"].as_str().expect("path").to_string())
        .collect();
    assert_eq!(members.len(), 2, "two exact snapshot copies");
    for member in cluster["members"].as_array().expect("members") {
        assert_eq!(member["origin"]["kind"].as_str(), Some("snapshot"));
        assert_eq!(member["origin"]["seq"].as_u64(), Some(1));
    }

    // Dry run previews the snapshot cluster and sends nothing.
    let dry = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "duplicates",
            "--from-snapshots",
            "--seq",
            "1",
            "--no-perceptual",
            "--dry-run",
        ],
        "snapshot review dry run",
    );
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["sent"], false);
    assert_eq!(dry["clusters_in_scan"], 1, "{dry}");
    assert_eq!(dry["clusters_sent"], 1, "{dry}");
    assert!(dry["preview"].is_object(), "{dry}");
    assert_eq!(mock.count(), 0, "dry run sends nothing");

    // Live folders plus --include-snapshots also previews (no network).
    let combined = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "duplicates",
            "--path",
            path_str(&live),
            "--include-snapshots",
            "--seq",
            "1",
            "--no-perceptual",
            "--dry-run",
        ],
        "combined live+snapshot review dry run",
    );
    assert_eq!(combined["dry_run"], true);
    assert_eq!(combined["sent"], false);
    assert!(combined["preview"].is_object(), "{combined}");
    assert!(
        combined["clusters_in_scan"].as_u64().unwrap_or(0) >= 1,
        "combined scan sees at least one cluster: {combined}"
    );
    assert_eq!(mock.count(), 0, "dry run sends nothing");

    // Valid reply: snapshot review stays advisory and writes --review-out.
    let response = serde_json::json!({
        "clusters": [{
            "id": cluster_id,
            "keep": [members[0]],
            "delete": [members[1]],
            "confidence": 0.9,
            "reason": "byte-identical snapshot copies"
        }]
    });
    mock.set_content(&response.to_string());
    let review_out = work.join("snapshot-review.json");
    let review = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "duplicates",
            "--from-snapshots",
            "--seq",
            "1",
            "--no-perceptual",
            "--review-out",
            path_str(&review_out),
        ],
        "snapshot review live",
    );
    assert_eq!(review["sent"], true, "{review}");
    assert_eq!(review["clusters_sent"], 1, "{review}");
    let suggestions = review["suggestions"].as_array().expect("suggestions");
    assert_eq!(suggestions.len(), 1);
    assert_eq!(suggestions[0]["cluster_id"], cluster_id.as_str());
    assert_eq!(suggestions[0]["trust"], "exact");
    assert_eq!(suggestions[0]["advisory"], true);
    assert_eq!(mock.count(), 1);
    assert!(review_out.is_file(), "--review-out written");
    let request = mock.requests().pop().expect("request");
    assert!(
        request.body_text.contains("snapshot:1"),
        "snapshot origin in prompt"
    );
    assert!(
        !request
            .body_text
            .contains("SNAP-AI-DUPLICATE-CONTENT-MARKER"),
        "file contents never sent"
    );
    // Snapshot members are immutable; live files and the snapshot stay.
    assert!(
        src.join("one.bin").exists() && live.join("copy.bin").exists(),
        "snapshot review never deletes or moves files"
    );
    let snapshots = ok_json(&vault, &["--json", "snapshots"], "snapshots after review");
    assert_eq!(snapshots.as_array().map(Vec::len), Some(1));
}

// ---------------------------------------------------------------------------
// Organizer
// ---------------------------------------------------------------------------

#[test]
fn ai_organize_plan_apply_undo_roundtrip_cli() {
    let work = Work::new("organize");
    let vault = work.join("vault");
    let root = work.join("root");
    write(&root.join("a.txt"), b"alpha");
    write(&root.join("notes/b.md"), b"beta notes");
    write(&root.join("keep.txt"), b"keep me");
    let out = run_in(&vault, &["--json", "init"]);
    assert_ok(&out, "init");
    let mock = Mock::start();
    configure_ai(&vault, &mock, true);

    // Dry run: inventory summary + preview, zero network.
    let dry = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "plan",
            path_str(&root),
            "--dry-run",
        ],
        "organize plan dry run",
    );
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["sent"], false);
    assert_eq!(dry["files_in_inventory"], 3);
    assert!(dry["preview"].is_object(), "{dry}");
    assert!(dry["plan"].is_null(), "dry run builds no plan");
    assert_eq!(mock.count(), 0, "dry run sends nothing");

    // Real plan with mock response.
    let response = serde_json::json!({
        "moves": [
            {"from": "notes/b.md", "to": "docs/notes/b.md", "reason": "collect notes"},
            {"from": "a.txt", "to": "docs/a.txt", "reason": "collect documents"}
        ]
    });
    mock.set_content(&response.to_string());
    let plan_path = work.join("plan.json");
    let planned = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "plan",
            path_str(&root),
            "--plan-out",
            path_str(&plan_path),
        ],
        "organize plan",
    );
    assert_eq!(planned["sent"], true);
    assert_eq!(planned["moves_proposed"], 2);
    assert_eq!(planned["usage"]["total_tokens"], 18);
    assert!(
        planned["estimated_cost_usd"].as_f64().is_some(),
        "cost reported"
    );
    let plan = &planned["plan"];
    let plan_id = plan["plan_id"].as_str().expect("plan_id").to_string();
    assert_eq!(plan_id.len(), 16, "16-hex plan id: {plan_id}");
    assert_eq!(plan["schema"], 1);
    assert_eq!(plan["moves"][0]["from"], "a.txt", "moves sorted by from");
    assert_eq!(
        plan["moves"][0]["source_sha256"].as_str().map(str::len),
        Some(64),
        "plan records source content fingerprint: {plan}"
    );
    assert!(plan_path.is_file(), "plan file written");
    let written_plan: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&plan_path).expect("plan file")).expect("json");
    assert_eq!(written_plan["plan_id"], plan_id.as_str());
    let requests = mock.requests();
    let plan_request = requests.last().expect("request");
    assert!(
        plan_request.body_text.contains("a.txt"),
        "inventory paths sent"
    );
    assert_eq!(mock.count(), 1);
    assert!(root.join("a.txt").is_file(), "planning never moves files");

    // Wrong confirmation is refused before anything moves or snapshots.
    let (_err, wrong) = error_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "apply",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            "0000000000000000",
        ],
        "wrong confirm",
    );
    assert!(
        wrong["error"]
            .as_str()
            .unwrap_or("")
            .contains("confirmation does not match"),
        "{wrong}"
    );
    assert!(root.join("a.txt").is_file(), "wrong confirm moved nothing");
    assert!(
        !vault.join(format!("organize-{plan_id}.json")).exists(),
        "no journal written"
    );

    // Tampered plan is refused.
    let mut tampered = written_plan.clone();
    tampered["moves"][0]["to"] = serde_json::json!("docs/evil.txt");
    let tampered_path = work.join("tampered.json");
    write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered)
            .expect("ser")
            .as_bytes(),
    );
    let (_err, tamper_error) = error_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "apply",
            "--plan",
            path_str(&tampered_path),
            "--confirm",
            &plan_id,
        ],
        "tampered plan",
    );
    assert!(
        tamper_error["error"]
            .as_str()
            .unwrap_or("")
            .contains("integrity check failed"),
        "{tamper_error}"
    );
    assert!(root.join("a.txt").is_file(), "tampered plan moved nothing");

    // Source content changed after the plan was built is refused.
    write(&root.join("a.txt"), b"alpha modified after plan");
    let (_err, changed) = error_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "apply",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            &plan_id,
        ],
        "changed source content",
    );
    assert!(
        changed["error"]
            .as_str()
            .unwrap_or("")
            .contains("content changed"),
        "{changed}"
    );
    assert!(root.join("a.txt").is_file(), "changed source moved nothing");
    write(&root.join("a.txt"), b"alpha");

    // Confirmed apply: backup snapshot + journal + moves.
    let applied = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "apply",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            &plan_id,
        ],
        "organize apply",
    );
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["applied"].as_array().map(Vec::len), Some(2));
    assert_eq!(applied["backup_seq"], 1);
    assert_eq!(applied["backup_tag"], "pre-organize");
    let journal_path = applied["journal_path"]
        .as_str()
        .expect("journal path")
        .to_string();
    let expected_journal = vault.join(format!("organize-{plan_id}.json"));
    assert_eq!(journal_path, expected_journal.display().to_string());
    assert!(Path::new(&journal_path).is_file(), "journal exists");
    assert!(
        applied["undo_command"]
            .as_str()
            .unwrap_or("")
            .contains("plan.json"),
        "undo command names the plan file: {applied}"
    );
    assert_eq!(
        fs::read(root.join("docs/a.txt")).expect("moved a"),
        b"alpha"
    );
    assert_eq!(
        fs::read(root.join("docs/notes/b.md")).expect("moved b"),
        b"beta notes"
    );
    assert!(!root.join("a.txt").exists(), "source moved");
    let snapshots = ok_json(&vault, &["--json", "snapshots"], "snapshots after apply");
    let snapshots = snapshots.as_array().expect("snapshots array");
    assert_eq!(snapshots.len(), 1, "pre-organize backup snapshot created");
    assert_eq!(snapshots[0]["tag"], "pre-organize");
    assert_eq!(snapshots[0]["seq"], 1);

    // Undo: files back, created dirs removed.
    let undo = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "undo",
            "--plan",
            path_str(&plan_path),
        ],
        "organize undo",
    );
    assert_eq!(undo["status"], "undone");
    assert_eq!(undo["reversed"].as_array().map(Vec::len), Some(2));
    let removed: Vec<&str> = undo["removed_dirs"]
        .as_array()
        .expect("removed_dirs")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(removed.contains(&"docs/notes"), "{removed:?}");
    assert!(removed.contains(&"docs"), "{removed:?}");
    assert_eq!(fs::read(root.join("a.txt")).expect("restored a"), b"alpha");
    assert_eq!(
        fs::read(root.join("notes/b.md")).expect("restored b"),
        b"beta notes"
    );
    assert!(!root.join("docs").exists(), "created directories removed");
    let journal: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&journal_path).expect("journal")).expect("json");
    assert_eq!(journal["status"], "undone");
    assert!(
        journal["applied"].as_array().is_some_and(Vec::is_empty),
        "{journal}"
    );

    // Re-apply after undo, then trigger an undo conflict without overwriting.
    let reapplied = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "apply",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            &plan_id,
        ],
        "organize re-apply",
    );
    assert_eq!(reapplied["status"], "applied");
    assert_eq!(reapplied["backup_seq"], 2, "fresh backup snapshot");
    write(&root.join("a.txt"), b"user data at original path");
    let out = run_in(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "undo",
            "--plan",
            path_str(&plan_path),
        ],
    );
    assert!(!out.status.success(), "conflict fails the exit code");
    let conflict: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(conflict["status"], "conflict");
    assert!(
        conflict["error"]
            .as_str()
            .unwrap_or("")
            .contains("occupied"),
        "{conflict}"
    );
    assert_eq!(
        fs::read(root.join("a.txt")).expect("occupied path"),
        b"user data at original path"
    );
    assert_eq!(
        fs::read(root.join("docs/a.txt")).expect("moved file"),
        b"alpha"
    );
    // Resolve the conflict and retry: undo succeeds.
    fs::remove_file(root.join("a.txt")).expect("remove conflict file");
    let undone = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "undo",
            "--plan",
            path_str(&plan_path),
        ],
        "undo after conflict",
    );
    assert_eq!(undone["status"], "undone");
    assert_eq!(fs::read(root.join("a.txt")).expect("restored"), b"alpha");

    // --no-backup path on a fresh root.
    let root2 = work.join("root2");
    write(&root2.join("x.txt"), b"x marks the spot");
    mock.set_content(
        &serde_json::json!({"moves": [{"from": "x.txt", "to": "folder/x.txt", "reason": "tidy"}]})
            .to_string(),
    );
    let plan2_path = work.join("plan2.json");
    let planned2 = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "plan",
            path_str(&root2),
            "--plan-out",
            path_str(&plan2_path),
        ],
        "plan2",
    );
    let second_plan_token = planned2["plan"]["plan_id"]
        .as_str()
        .expect("plan2 id")
        .to_string();
    let no_backup = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "apply",
            "--plan",
            path_str(&plan2_path),
            "--confirm",
            &second_plan_token,
            "--no-backup",
        ],
        "no-backup apply",
    );
    assert_eq!(no_backup["status"], "applied");
    assert!(
        no_backup["backup_seq"].is_null(),
        "no backup snapshot: {no_backup}"
    );
    assert!(
        no_backup["notes"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|note| note.as_str().unwrap_or("").contains("--no-backup")),
        "warning note recorded: {no_backup}"
    );
    assert!(root2.join("folder/x.txt").is_file(), "file moved");
    let undo2 = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "undo",
            "--plan",
            path_str(&plan2_path),
        ],
        "undo no-backup",
    );
    assert_eq!(undo2["status"], "undone");
    assert!(root2.join("x.txt").is_file(), "file restored from journal");

    // Human output smoke.
    let out = run_in(
        &vault,
        &["ai", "organize", "plan", path_str(&root2), "--dry-run"],
    );
    assert_ok(&out, "human organize dry run");
    assert!(
        stdout(&out).contains("ai organize plan (dry run)"),
        "{}",
        stdout(&out)
    );

    // Missing plan file is a clear error.
    let (_err, missing) = error_json(
        &vault,
        &[
            "--json",
            "ai",
            "organize",
            "undo",
            "--plan",
            path_str(&work.join("nope.json")),
        ],
        "missing plan file",
    );
    assert!(
        missing["error"]
            .as_str()
            .unwrap_or("")
            .contains("organize plan"),
        "{missing}"
    );
}

// ---------------------------------------------------------------------------
// Daemon IPC parity (`--daemon ai ...` against a running limniumd)
// ---------------------------------------------------------------------------

#[cfg(unix)]
struct DaemonGuard(std::process::Child);

#[cfg(unix)]
impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
fn start_ai_daemon(vault: &Path, src: &Path) -> DaemonGuard {
    use std::time::{Duration, Instant};
    let child = DaemonGuard(
        Command::new(env!("CARGO_BIN_EXE_limniumd"))
            .args([
                "--vault",
                path_str(vault),
                "--source",
                path_str(src),
                "--rpo",
                "3600",
            ])
            .env("LIMNIUM_DAEMON_PARITY_KEY", "daemon-parity-secret")
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn limniumd"),
    );
    let socket = limnium_cli::ipc::socket_path(vault);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(100));
    }
    // The socket file exists from bind time; wait until the daemon
    // actually accepts connections before driving it over IPC.
    while limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Ping).is_err() {
        assert!(Instant::now() < deadline, "daemon never answered Ping");
        std::thread::sleep(Duration::from_millis(100));
    }
    child
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn ai_daemon_cli_parity_config_test_ask_duplicates_and_organize() {
    // Keep the vault path short: the Unix socket path must fit SUN_LEN.
    let short = std::path::PathBuf::from("/tmp").join(format!("limai-{}", std::process::id()));
    let _ = fs::remove_dir_all(&short);
    fs::create_dir_all(&short).expect("short workdir");
    let work = Work { path: short };
    let vault = work.join("vault");
    let src = work.join("src");
    write(&src.join("keep.txt"), b"keep me");
    let snap_content = b"DAEMON-AI-SNAPSHOT-MARKER".repeat(4_000);
    write(&src.join("snap_one.bin"), &snap_content);
    write(&src.join("snap_two.bin"), &snap_content);
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    assert_ok(
        &run_in(&vault, &["--json", "backup", path_str(&src)]),
        "backup",
    );
    let _daemon = start_ai_daemon(&vault, &src);
    let mock = Mock::start();

    // Config set + get over daemon IPC (redacted reply, refs only).
    let configured = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "config",
            "--endpoint",
            mock.endpoint(),
            "--model",
            "mock-model",
            "--key-env",
            "LIMNIUM_DAEMON_PARITY_KEY",
            "--max-output-tokens",
            "256",
        ],
        "daemon ai config set",
    );
    assert_eq!(configured["changed"], true);
    assert_eq!(configured["configured"], true);
    assert_eq!(configured["valid"], true);
    assert_eq!(configured["model"], "mock-model");
    assert_eq!(configured["api_key_ref"], "env:LIMNIUM_DAEMON_PARITY_KEY");
    assert!(
        !configured.to_string().contains("daemon-parity-secret"),
        "resolved secret must never appear in replies: {configured}"
    );
    assert_eq!(configured["max_output_tokens"], 256);

    let got = ok_json(
        &vault,
        &["--daemon", "--json", "ai", "config"],
        "daemon ai config get",
    );
    assert_eq!(got["changed"], false);
    assert_eq!(got["configured"], true);
    assert_eq!(got["endpoint"], configured["endpoint"]);

    // Test dry run sends nothing; live test hits the local mock once.
    let dry = ok_json(
        &vault,
        &["--daemon", "--json", "ai", "test", "--dry-run"],
        "daemon ai test dry run",
    );
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["sent"], false);
    assert!(dry["preview"].is_object(), "{dry}");
    assert_eq!(mock.count(), 0, "dry run sends nothing");

    mock.set_content("{\"ok\":true}");
    let live = ok_json(
        &vault,
        &["--daemon", "--json", "ai", "test"],
        "daemon ai test live",
    );
    assert_eq!(live["ok"], true, "{live}");
    assert_eq!(live["sent"], true);
    assert_eq!(mock.count(), 1);

    // Ask dry run with vault context over IPC.
    let ask = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "ask",
            "how",
            "many",
            "snapshots?",
            "--context",
            "--dry-run",
        ],
        "daemon ai ask dry run",
    );
    assert_eq!(ask["dry_run"], true);
    assert_eq!(ask["sent"], false);
    assert_eq!(ask["context_sources"], serde_json::json!(["vault"]));
    assert_eq!(mock.count(), 1, "dry ask sends nothing");

    // Duplicate review over IPC: scan metadata only, advisory report,
    // review-out written CLI-side.
    let live_dir = work.join("live");
    let content = b"DAEMON-AI-DUPLICATE-CONTENT-MARKER".repeat(4_000);
    write(&live_dir.join("one.bin"), &content);
    write(&live_dir.join("nested/two.bin"), &content);
    let scan = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "duplicates",
            "scan",
            "--path",
            path_str(&live_dir),
            "--no-perceptual",
        ],
        "daemon duplicates scan",
    );
    let cluster = &scan["exact_clusters"][0];
    let cluster_id = cluster["id"].as_str().expect("cluster id").to_string();
    let members: Vec<String> = cluster["members"]
        .as_array()
        .expect("members")
        .iter()
        .map(|member| member["path"].as_str().expect("path").to_string())
        .collect();
    assert_eq!(members.len(), 2, "two exact copies");
    let response = serde_json::json!({
        "clusters": [{
            "id": cluster_id,
            "keep": [members[0]],
            "delete": [members[1]],
            "confidence": 0.92,
            "reason": "byte-identical copies"
        }]
    });
    mock.set_content(&response.to_string());
    let review_out = work.join("daemon-review.json");
    let review = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "duplicates",
            "--path",
            path_str(&live_dir),
            "--no-perceptual",
            "--review-out",
            path_str(&review_out),
        ],
        "daemon ai duplicates",
    );
    assert_eq!(review["sent"], true, "{review}");
    let suggestions = review["suggestions"].as_array().expect("suggestions");
    assert_eq!(suggestions.len(), 1);
    assert_eq!(suggestions[0]["trust"], "exact");
    assert_eq!(suggestions[0]["advisory"], true);
    assert!(
        review_out.is_file(),
        "--review-out written from daemon reply"
    );
    let written: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&review_out).expect("review file")).expect("json");
    assert_eq!(written["suggestions"], review["suggestions"]);
    assert!(
        live_dir.join("one.bin").exists() && live_dir.join("nested/two.bin").exists(),
        "advisory review never deletes or moves files"
    );

    // Snapshot-only duplicate review over IPC (mirrors duplicates scan flags).
    let snapshot_scan = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "duplicates",
            "scan",
            "--from-snapshots",
            "--seq",
            "1",
            "--no-perceptual",
        ],
        "daemon snapshot duplicates scan",
    );
    let snap_cluster = &snapshot_scan["exact_clusters"][0];
    let snap_cluster_id = snap_cluster["id"].as_str().expect("cluster id").to_string();
    let snap_members: Vec<String> = snap_cluster["members"]
        .as_array()
        .expect("members")
        .iter()
        .map(|member| member["path"].as_str().expect("path").to_string())
        .collect();
    assert_eq!(snap_members.len(), 2, "two exact snapshot copies");
    mock.set_content(
        &serde_json::json!({
            "clusters": [{
                "id": snap_cluster_id,
                "keep": [snap_members[0]],
                "delete": [snap_members[1]],
                "confidence": 0.93,
                "reason": "byte-identical snapshot copies"
            }]
        })
        .to_string(),
    );
    let snap_review_out = work.join("daemon-snapshot-review.json");
    let snap_review = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "duplicates",
            "--from-snapshots",
            "--seq",
            "1",
            "--no-perceptual",
            "--review-out",
            path_str(&snap_review_out),
        ],
        "daemon ai duplicates snapshots",
    );
    assert_eq!(snap_review["sent"], true, "{snap_review}");
    let snap_suggestions = snap_review["suggestions"].as_array().expect("suggestions");
    assert_eq!(snap_suggestions.len(), 1);
    assert_eq!(snap_suggestions[0]["cluster_id"], snap_cluster_id.as_str());
    assert_eq!(snap_suggestions[0]["trust"], "exact");
    assert_eq!(snap_suggestions[0]["advisory"], true);
    assert!(
        snap_review_out.is_file(),
        "--review-out written from daemon snapshot review reply"
    );
    assert!(
        src.join("snap_one.bin").exists() && src.join("snap_two.bin").exists(),
        "snapshot review never deletes or moves files"
    );

    // Organize plan dry run with --plan-out: note parity, no file written.
    let root = work.join("root");
    write(&root.join("note.txt"), b"notes");
    let dry_plan_path = work.join("dry-plan.json");
    let dry_plan = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "organize",
            "plan",
            path_str(&root),
            "--dry-run",
            "--plan-out",
            path_str(&dry_plan_path),
        ],
        "daemon ai organize plan dry run",
    );
    assert_eq!(dry_plan["dry_run"], true);
    assert_eq!(dry_plan["sent"], false);
    assert!(
        dry_plan["notes"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|note| note
                .as_str()
                .unwrap_or("")
                .contains("--plan-out was not written")),
        "{dry_plan}"
    );
    assert!(!dry_plan_path.exists(), "dry run writes no plan file");
    let count_before = mock.count();

    // Live plan → wrong confirm refusal → confirmed apply → undo over IPC.
    mock.set_content(
        &serde_json::json!({
            "moves": [{
                "from": "note.txt",
                "to": "docs/note.txt",
                "reason": "text document"
            }]
        })
        .to_string(),
    );
    let plan_path = work.join("plan.json");
    let planned = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "organize",
            "plan",
            path_str(&root),
            "--plan-out",
            path_str(&plan_path),
        ],
        "daemon ai organize plan",
    );
    assert_eq!(planned["sent"], true, "{planned}");
    assert_eq!(planned["moves_proposed"], 1);
    assert_eq!(mock.count(), count_before + 1);
    assert!(plan_path.is_file(), "plan file written from daemon reply");
    let plan_id = planned["plan"]["plan_id"]
        .as_str()
        .expect("plan id")
        .to_string();
    assert!(
        root.join("note.txt").is_file() && !root.join("docs/note.txt").exists(),
        "planning never moves files"
    );

    let wrong = run_in(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "organize",
            "apply",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            "0000000000000000",
        ],
    );
    assert!(!wrong.status.success(), "wrong confirm must fail");
    assert!(
        stderr(&wrong).contains("confirmation does not match"),
        "stderr: {}",
        stderr(&wrong)
    );
    assert!(
        root.join("note.txt").is_file(),
        "refusal leaves files untouched"
    );

    let applied = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "organize",
            "apply",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            &plan_id,
        ],
        "daemon ai organize apply",
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    assert!(applied["backup_seq"].as_u64().is_some(), "{applied}");
    assert!(
        root.join("docs/note.txt").is_file() && !root.join("note.txt").exists(),
        "apply performs the same-root move"
    );

    let undone = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "organize",
            "undo",
            "--plan",
            path_str(&plan_path),
        ],
        "daemon ai organize undo",
    );
    assert_eq!(undone["status"], "undone", "{undone}");
    assert!(
        root.join("note.txt").is_file() && !root.join("docs/note.txt").exists(),
        "undo reverses the journaled move"
    );
}

// ---------------------------------------------------------------------------
// Streaming, conversation history, chat REPL, and read-only tools (CLI)
// ---------------------------------------------------------------------------

fn run_in_with_stdin(vault: &Path, args: &[&str], input: &str) -> Output {
    use std::process::Stdio;
    let mut cmd = bin();
    cmd.arg("--vault").arg(vault).args(args);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn limnium");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(input.as_bytes())
        .expect("write stdin");
    drop(child.stdin.take());
    child.wait_with_output().expect("wait limnium")
}

#[test]
fn ai_ask_stream_json_and_human_output_contract() {
    let work = Work::new("ask-stream");
    let vault = work.join("vault");
    let mock = Mock::start();
    configure_ai(&vault, &mock, true);

    let chunk_one = serde_json::json!({
        "model": "mock-model",
        "choices": [{"index": 0, "delta": {"content": "Streamed "}}]
    })
    .to_string();
    let chunk_two = serde_json::json!({
        "choices": [{"index": 0, "delta": {"content": "answer"}}]
    })
    .to_string();
    mock.queue_sse_events(&[&chunk_one, &chunk_two, "[DONE]"]);
    let out = run_in(&vault, &["--json", "ai", "ask", "stream?", "--stream"]);
    assert_ok(&out, "json stream ask");
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout stays one valid JSON report");
    assert_eq!(value["answer"], "Streamed answer");
    assert_eq!(value["sent"], true);
    assert_eq!(value["streamed"], true);
    assert!(stderr(&out).contains("Streamed "), "{}", stderr(&out));
    assert!(stderr(&out).contains("answer"), "{}", stderr(&out));
    let request = mock.requests().remove(0);
    assert_eq!(request.body["stream"], true);
    assert!(request
        .accept
        .as_deref()
        .unwrap_or("")
        .contains("text/event-stream"));

    // Human output: deltas stream to stdout and the final report lines
    // follow without duplicating the full answer text.
    mock.queue_sse_events(&[&chunk_one, &chunk_two, "[DONE]"]);
    let out = run_in(&vault, &["ai", "ask", "stream?", "--stream"]);
    assert_ok(&out, "human stream ask");
    let text = stdout(&out);
    assert_eq!(
        text.matches("Streamed answer").count(),
        1,
        "answer text is not duplicated: {text}"
    );
    assert!(text.contains("ai ask · model mock-model"), "{text}");
    assert!(
        text.contains("total 18") || text.contains("tokens"),
        "{text}"
    );

    // Dry run with --stream sends nothing and prints the preview.
    let before = mock.count();
    let dry = ok_json(
        &vault,
        &["--json", "ai", "ask", "q", "--dry-run", "--stream"],
        "dry stream ask",
    );
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["sent"], false);
    assert_eq!(dry["streamed"], false);
    assert_eq!(dry["preview"]["stream"], true);
    assert_eq!(mock.count(), before, "dry run sends nothing");
}

#[test]
fn ai_ask_history_file_sends_turns_and_validates_malformed_files() {
    let work = Work::new("ask-history");
    let vault = work.join("vault");
    let mock = Mock::start();
    configure_ai(&vault, &mock, true);
    let history_path = work.join("history.json");
    fs::write(
        &history_path,
        r#"[{"question":"first q","answer":"first a"},{"question":"second q","answer":"second a"}]"#,
    )
    .expect("write history");
    mock.set_content("third answer");
    let live = ok_json(
        &vault,
        &[
            "--json",
            "ai",
            "ask",
            "third question",
            "--history-file",
            path_str(&history_path),
        ],
        "ask with history file",
    );
    assert_eq!(live["answer"], "third answer");
    assert_eq!(live["history_turns"], 2);
    assert_eq!(live["streamed"], false);
    assert_eq!(live["prompt_digest"].as_str().map(str::len), Some(64));
    let request = mock.requests().remove(0);
    let messages = request.body["messages"].as_array().expect("messages");
    assert_eq!(messages.len(), 6);
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[1]["content"], "Question: first q");
    assert_eq!(messages[2]["role"], "assistant");
    assert_eq!(messages[2]["content"], "first a");
    assert_eq!(messages[3]["content"], "Question: second q");
    assert_eq!(messages[4]["content"], "second a");
    assert_eq!(messages[5]["role"], "user");
    assert!(messages[5]["content"]
        .as_str()
        .unwrap_or("")
        .contains("third question"));

    // Malformed files fail clearly before any request.
    let before = mock.count();
    let cases: [(&str, &str); 5] = [
        ("not json", "not valid JSON"),
        (r#"{"question":"q"}"#, "JSON array"),
        (
            r#"[{"question":"q","answer":"a","extra":1}]"#,
            "unexpected key",
        ),
        (r#"[{"question":"  ","answer":"a"}]"#, "empty question"),
        (r#"[{"question":"q"}]"#, "string `answer`"),
    ];
    for (index, (content, expected)) in cases.iter().enumerate() {
        let name = format!("bad-history-{index}.json");
        let path = work.join(&name);
        fs::write(&path, content).expect("write bad history");
        let (_, error) = error_json(
            &vault,
            &[
                "--json",
                "ai",
                "ask",
                "q",
                "--history-file",
                path_str(&path),
            ],
            "bad history file",
        );
        let message = error["error"].as_str().unwrap_or("");
        assert!(
            message.contains(expected) && message.contains("--history-file"),
            "case {content}: {message}"
        );
    }
    let missing = work.join("missing-history.json");
    let (_, error) = error_json(
        &vault,
        &[
            "--json",
            "ai",
            "ask",
            "q",
            "--history-file",
            path_str(&missing),
        ],
        "missing history file",
    );
    assert!(
        error["error"]
            .as_str()
            .unwrap_or("")
            .contains("cannot read --history-file"),
        "{error}"
    );
    assert_eq!(mock.count(), before, "invalid history sends nothing");
}

#[test]
fn ai_ask_tools_require_budget_prints_trace_and_previews() {
    let work = Work::new("ask-tools");
    let vault = work.join("vault");
    let mock = Mock::start();
    configure_ai(&vault, &mock, true);

    // Default budget is 1: live tools are refused with guidance.
    let (_, error) = error_json(
        &vault,
        &["--json", "ai", "ask", "q", "--tools"],
        "tools below budget",
    );
    assert!(
        error["error"]
            .as_str()
            .unwrap_or("")
            .contains("max-requests-per-call"),
        "{error}"
    );
    assert_eq!(mock.count(), 0, "no request sent");

    // Raise the budget with the existing config flag.
    assert_ok(
        &run_in(
            &vault,
            &["--json", "ai", "config", "--max-requests-per-call", "2"],
        ),
        "raise max requests",
    );
    let tool_completion = serde_json::json!({
        "id": "chatcmpl-tool",
        "object": "chat.completion",
        "model": "mock-model",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "context_overview", "arguments": "{}"}
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
    })
    .to_string();
    mock.queue_raw(200, &tool_completion);
    mock.queue_content("tool final answer");
    let live = ok_json(
        &vault,
        &["--json", "ai", "ask", "what is here?", "--tools"],
        "tools ask",
    );
    assert_eq!(live["answer"], "tool final answer");
    assert_eq!(live["tool_calls"][0]["name"], "context_overview");
    assert!(live["tool_calls"][0].get("error").is_none());
    assert_eq!(
        live["tool_calls"][0]["arguments_digest"]
            .as_str()
            .map(str::len),
        Some(64)
    );
    assert_eq!(live["usage"]["total_tokens"], 25);
    assert_eq!(mock.count(), 2);
    let requests = mock.requests();
    let tool_names: Vec<&str> = requests[0].body["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["function"]["name"].as_str())
        .collect();
    assert_eq!(tool_names.len(), 8, "{tool_names:?}");
    for expected in [
        "search_files",
        "file_versions",
        "snapshot_diff",
        "restore_preview",
    ] {
        assert!(
            tool_names.contains(&expected),
            "{expected} in {tool_names:?}"
        );
    }
    assert_eq!(requests[1].body["messages"][2]["role"], "assistant");
    assert!(requests[1].body["messages"][2]["content"].is_null());
    assert_eq!(requests[1].body["messages"][3]["role"], "tool");

    // Human trace output.
    mock.queue_raw(200, &tool_completion);
    mock.queue_content("tool final answer");
    let out = run_in(&vault, &["ai", "ask", "what is here?", "--tools"]);
    assert_ok(&out, "human tools ask");
    let text = stdout(&out);
    assert!(
        text.contains("tool: context_overview -> "),
        "trace line printed: {text}"
    );
    assert!(text.contains("tool final answer"), "{text}");

    // Dry run with tools includes the schema in the preview and sends nothing.
    let before = mock.count();
    let dry = ok_json(
        &vault,
        &["--json", "ai", "ask", "q", "--tools", "--dry-run"],
        "tools dry run",
    );
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["sent"], false);
    assert_eq!(dry["preview"]["tools"], true);
    assert_eq!(mock.count(), before);
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn ai_stream_over_daemon_ask_chat_and_tools() {
    let short =
        std::path::PathBuf::from("/tmp").join(format!("limai-stream-{}", std::process::id()));
    let _ = fs::remove_dir_all(&short);
    fs::create_dir_all(&short).expect("short workdir");
    let work = Work { path: short };
    let vault = work.join("vault");
    let src = work.join("src");
    write(&src.join("keep.txt"), b"keep me");
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    assert_ok(
        &run_in(&vault, &["--json", "backup", path_str(&src)]),
        "backup",
    );
    let _daemon = start_ai_daemon(&vault, &src);
    let mock = Mock::start();
    let configured = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "config",
            "--endpoint",
            mock.endpoint(),
            "--model",
            "mock-model",
        ],
        "daemon ai config",
    );
    assert_eq!(configured["valid"], true, "{configured}");

    let chunk_one = serde_json::json!({
        "model": "mock-model",
        "choices": [{"index": 0, "delta": {"content": "daemon "}}]
    })
    .to_string();
    let chunk_two = serde_json::json!({
        "choices": [{"index": 0, "delta": {"content": "stream"}}]
    })
    .to_string();

    // Ask --stream over daemon IPC: deltas on stderr under --json, one
    // valid JSON report on stdout, request carries "stream": true.
    mock.queue_sse_events(&[&chunk_one, &chunk_two, "[DONE]"]);
    let out = run_in(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "ask",
            "stream over ipc?",
            "--stream",
        ],
    );
    assert_ok(&out, "daemon stream ask json");
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout stays one valid JSON report");
    assert_eq!(value["answer"], "daemon stream");
    assert_eq!(value["sent"], true);
    assert_eq!(value["streamed"], true);
    assert!(stderr(&out).contains("daemon "), "{}", stderr(&out));
    assert!(stderr(&out).contains("stream"), "{}", stderr(&out));
    let request = mock.requests().remove(0);
    assert_eq!(request.body["stream"], true);

    // Dry run with --stream over daemon IPC sends nothing and returns the
    // preview (no delta frames, `streamed: false`).
    let before = mock.count();
    let dry = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "ask",
            "q",
            "--stream",
            "--dry-run",
        ],
        "daemon stream dry run",
    );
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["sent"], false);
    assert_eq!(dry["streamed"], false);
    assert_eq!(dry["preview"]["stream"], true);
    assert_eq!(mock.count(), before, "dry run sends nothing");

    // Human output: deltas stream to stdout, final report lines follow
    // without duplicating the full answer text.
    mock.queue_sse_events(&[&chunk_one, &chunk_two, "[DONE]"]);
    let out = run_in(&vault, &["--daemon", "ai", "ask", "human?", "--stream"]);
    assert_ok(&out, "daemon stream ask human");
    let text = stdout(&out);
    assert_eq!(
        text.matches("daemon stream").count(),
        1,
        "answer text is not duplicated: {text}"
    );
    assert!(text.contains("ai ask · model mock-model"), "{text}");

    // Chat --stream over daemon IPC: deltas on stderr, NDJSON on stdout.
    mock.queue_sse_events(&[&chunk_one, &chunk_two, "[DONE]"]);
    let out = run_in_with_stdin(
        &vault,
        &["--daemon", "--json", "ai", "chat", "--stream"],
        "chat q\n",
    );
    assert_ok(&out, "daemon stream chat");
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one json report");
    assert_eq!(value["answer"], "daemon stream");
    assert_eq!(value["streamed"], true);
    assert!(stderr(&out).contains("daemon "), "{}", stderr(&out));

    // Streaming works with --tools over daemon IPC too (streamed tool
    // call round then a streamed final answer).
    let raised = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "config",
            "--max-requests-per-call",
            "2",
        ],
        "raise max requests",
    );
    assert_eq!(raised["valid"], true, "{raised}");
    let tool_chunk = serde_json::json!({
        "model": "mock-model",
        "choices": [{"index": 0, "delta": {"tool_calls": [{
            "index": 0,
            "id": "call_cli",
            "type": "function",
            "function": {"name": "context_overview", "arguments": "{}"}
        }]}}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
    })
    .to_string();
    let answer_chunk = serde_json::json!({
        "choices": [{"index": 0, "delta": {"content": "tool streamed"}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14}
    })
    .to_string();
    mock.queue_sse_events(&[&tool_chunk, "[DONE]"]);
    mock.queue_sse_events(&[&answer_chunk, "[DONE]"]);
    let out = run_in(
        &vault,
        &[
            "--daemon", "--json", "ai", "ask", "tool q", "--stream", "--tools",
        ],
    );
    assert_ok(&out, "daemon stream tools ask");
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json report");
    assert_eq!(value["answer"], "tool streamed");
    assert_eq!(value["streamed"], true);
    assert_eq!(value["tool_calls"][0]["name"], "context_overview");
    assert_eq!(value["usage"]["total_tokens"], 21);
    assert!(stderr(&out).contains("tool streamed"), "{}", stderr(&out));
}

#[test]
#[allow(clippy::too_many_lines)]
fn ai_chat_repl_ndjson_history_clear_dry_run_and_stream() {
    let work = Work::new("chat");
    let vault = work.join("vault");
    let mock = Mock::start();
    configure_ai(&vault, &mock, true);

    // Multi-turn NDJSON: history accumulates, /clear resets it, /quit ends.
    mock.queue_content("answer one");
    mock.queue_content("answer two");
    mock.queue_content("answer three");
    let out = run_in_with_stdin(
        &vault,
        &["--json", "ai", "chat"],
        "first question\n\nsecond question\n/clear\nthird question\n/quit\nnot asked\n",
    );
    assert_ok(&out, "json chat");
    let chat_text = stdout(&out);
    let lines: Vec<&str> = chat_text.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 3, "one NDJSON report per turn: {lines:?}");
    let reports: Vec<serde_json::Value> = lines
        .iter()
        .map(|line| serde_json::from_str(line).expect("ndjson report"))
        .collect();
    assert_eq!(reports[0]["answer"], "answer one");
    assert!(reports[0].get("history_turns").is_none());
    assert_eq!(reports[1]["answer"], "answer two");
    assert_eq!(reports[1]["history_turns"], 1);
    assert_eq!(reports[2]["answer"], "answer three");
    assert!(reports[2].get("history_turns").is_none());
    assert_eq!(mock.count(), 3);
    let requests = mock.requests();
    let first_messages = requests[0].body["messages"].as_array().expect("messages");
    assert_eq!(first_messages.len(), 2);
    assert!(first_messages[1]["content"]
        .as_str()
        .unwrap_or("")
        .contains("first question"));
    let second_messages = requests[1].body["messages"].as_array().expect("messages");
    assert_eq!(second_messages.len(), 4);
    assert_eq!(second_messages[1]["content"], "Question: first question");
    assert_eq!(second_messages[2]["role"], "assistant");
    assert_eq!(second_messages[2]["content"], "answer one");
    assert!(second_messages[3]["content"]
        .as_str()
        .unwrap_or("")
        .contains("second question"));
    let third_messages = requests[2].body["messages"].as_array().expect("messages");
    assert_eq!(third_messages.len(), 2, "/clear resets history");
    assert!(third_messages[1]["content"]
        .as_str()
        .unwrap_or("")
        .contains("third question"));
    assert!(
        requests
            .iter()
            .all(|request| !request.body_text.contains("not asked")),
        "lines after /quit are not sent"
    );

    // Dry-run previews each turn and sends nothing; history is not appended.
    let before = mock.count();
    let out = run_in_with_stdin(
        &vault,
        &["--json", "ai", "chat", "--dry-run"],
        "dry one\ndry two\n",
    );
    assert_ok(&out, "dry chat");
    let dry_text = stdout(&out);
    let lines: Vec<&str> = dry_text.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 2);
    for line in lines {
        let report: serde_json::Value = serde_json::from_str(line).expect("dry report");
        assert_eq!(report["dry_run"], true);
        assert_eq!(report["sent"], false);
        assert!(report["preview"].is_object());
        assert!(report.get("history_turns").is_none());
    }
    assert_eq!(mock.count(), before, "dry-run chat sends nothing");

    // Human chat output smoke.
    mock.set_content("hello back");
    let out = run_in_with_stdin(&vault, &["ai", "chat"], "hello\n");
    assert_ok(&out, "human chat");
    assert!(stdout(&out).contains("hello back"), "{}", stdout(&out));

    // Streaming chat: NDJSON on stdout, deltas as progress on stderr.
    let record_one = serde_json::json!({
        "model": "mock-model",
        "choices": [{"index": 0, "delta": {"content": "chat "}}]
    })
    .to_string();
    let record_two = serde_json::json!({
        "choices": [{"index": 0, "delta": {"content": "delta"}}]
    })
    .to_string();
    mock.queue_sse_events(&[&record_one, &record_two, "[DONE]"]);
    let out = run_in_with_stdin(&vault, &["--json", "ai", "chat", "--stream"], "stream q\n");
    assert_ok(&out, "stream chat");
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("one json report line");
    assert_eq!(value["answer"], "chat delta");
    assert_eq!(value["streamed"], true);
    assert!(stderr(&out).contains("chat "), "{}", stderr(&out));
}

#[cfg(unix)]
#[test]
fn ai_chat_over_daemon_carries_history_turns() {
    let short = std::path::PathBuf::from("/tmp").join(format!("limai-chat-{}", std::process::id()));
    let _ = fs::remove_dir_all(&short);
    fs::create_dir_all(&short).expect("short workdir");
    let work = Work { path: short };
    let vault = work.join("vault");
    let src = work.join("src");
    write(&src.join("keep.txt"), b"keep me");
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    assert_ok(
        &run_in(&vault, &["--json", "backup", path_str(&src)]),
        "backup",
    );
    let _daemon = start_ai_daemon(&vault, &src);
    let mock = Mock::start();
    let configured = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "config",
            "--endpoint",
            mock.endpoint(),
            "--model",
            "mock-model",
        ],
        "daemon ai config",
    );
    assert_eq!(configured["valid"], true, "{configured}");

    mock.queue_content("first daemon answer");
    mock.queue_content("second daemon answer");
    let out = run_in_with_stdin(
        &vault,
        &["--daemon", "--json", "ai", "chat"],
        "first daemon question\nsecond daemon question\n",
    );
    assert_ok(&out, "daemon chat");
    let chat_text = stdout(&out);
    let lines: Vec<&str> = chat_text.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    let first: serde_json::Value = serde_json::from_str(lines[0]).expect("first report");
    let second: serde_json::Value = serde_json::from_str(lines[1]).expect("second report");
    assert_eq!(first["answer"], "first daemon answer");
    assert_eq!(second["answer"], "second daemon answer");
    assert_eq!(second["history_turns"], 1);
    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    let second_messages = requests[1].body["messages"].as_array().expect("messages");
    assert_eq!(second_messages.len(), 4);
    assert_eq!(
        second_messages[1]["content"],
        "Question: first daemon question"
    );
    assert_eq!(second_messages[2]["content"], "first daemon answer");
    assert!(second_messages[3]["content"]
        .as_str()
        .unwrap_or("")
        .contains("second daemon question"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn ai_ask_vault_tools_execute_read_only_over_direct_cli() {
    let work = Work::new("ask-vault-tools");
    let vault = work.join("vault");
    let src = work.join("src");
    write(&src.join("docs/plan.txt"), b"alpha");
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    assert_ok(
        &run_in(&vault, &["--json", "backup", path_str(&src), "--tag", "v1"]),
        "backup v1",
    );
    write(&src.join("docs/plan.txt"), b"beta with more bytes");
    assert_ok(
        &run_in(&vault, &["--json", "backup", path_str(&src), "--tag", "v2"]),
        "backup v2",
    );
    let mock = Mock::start();
    configure_ai(&vault, &mock, false);
    assert_ok(
        &run_in(
            &vault,
            &["--json", "ai", "config", "--max-requests-per-call", "2"],
        ),
        "raise max requests",
    );
    let tool_completion = serde_json::json!({
        "id": "chatcmpl-tool",
        "object": "chat.completion",
        "model": "mock-model",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {
                        "id": "call_search",
                        "type": "function",
                        "function": {"name": "search_files", "arguments": "{\"query\":\"plan\"}"}
                    },
                    {
                        "id": "call_restore",
                        "type": "function",
                        "function": {"name": "restore_preview", "arguments": "{\"seq\":1,\"path\":\"docs/plan.txt\"}"}
                    }
                ]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
    })
    .to_string();
    mock.queue_raw(200, &tool_completion);
    mock.queue_content("plan changed once");
    let live = ok_json(
        &vault,
        &["--json", "ai", "ask", "when did plan change?", "--tools"],
        "vault tools ask",
    );
    assert_eq!(live["answer"], "plan changed once");
    assert_eq!(live["tool_calls"].as_array().expect("trace").len(), 2);
    assert_eq!(live["tool_calls"][0]["name"], "search_files");
    assert_eq!(live["tool_calls"][1]["name"], "restore_preview");
    assert!(
        live["tool_calls"][0].get("error").is_none(),
        "{}",
        live["tool_calls"][0]
    );
    assert!(
        live["tool_calls"][1].get("error").is_none(),
        "{}",
        live["tool_calls"][1]
    );
    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    let tools = requests[0].body["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 8);
    let messages = requests[1].body["messages"].as_array().expect("messages");
    let tool_messages: Vec<&str> = messages
        .iter()
        .filter(|message| message["role"] == "tool")
        .filter_map(|message| message["content"].as_str())
        .collect();
    assert_eq!(tool_messages.len(), 2);
    let search: serde_json::Value = serde_json::from_str(tool_messages[0]).expect("search payload");
    assert!(search["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .any(|row| row["path"] == "docs/plan.txt"));
    for row in search["rows"].as_array().expect("rows") {
        assert!(row.get("snippet").is_none(), "no content in search rows");
    }
    let restore: serde_json::Value =
        serde_json::from_str(tool_messages[1]).expect("restore preview payload");
    assert_eq!(restore["executed"], false);
    assert_eq!(restore["snapshot"], 1);
    assert!(
        restore["planned_command"].as_str().is_some_and(
            |command| command.contains(" restore 1 --path \"docs/plan.txt\" --to <DEST>")
        )
    );

    // Dry run advertises the full schema without contacting the model.
    let before = mock.count();
    let dry = ok_json(
        &vault,
        &["--json", "ai", "ask", "q", "--tools", "--dry-run"],
        "vault tools dry run",
    );
    assert_eq!(dry["preview"]["tools"], true);
    assert!(dry["notes"]
        .as_array()
        .expect("notes")
        .iter()
        .any(|note| note
            .as_str()
            .is_some_and(|text| text.contains("vault tool schema"))));
    assert_eq!(mock.count(), before, "dry run sends nothing");
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn ai_vault_tools_work_over_daemon_ipc_and_streaming() {
    let short = std::path::PathBuf::from("/tmp").join(format!("limai-vt-{}", std::process::id()));
    let _ = fs::remove_dir_all(&short);
    fs::create_dir_all(&short).expect("short workdir");
    let work = Work { path: short };
    let vault = work.join("vault");
    let src = work.join("src");
    write(&src.join("keep.txt"), b"keep me");
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    assert_ok(
        &run_in(&vault, &["--json", "backup", path_str(&src), "--tag", "v1"]),
        "backup",
    );
    let _daemon = start_ai_daemon(&vault, &src);
    let mock = Mock::start();
    let configured = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "config",
            "--endpoint",
            mock.endpoint(),
            "--model",
            "mock-model",
            "--max-requests-per-call",
            "2",
        ],
        "configure ai over daemon",
    );
    assert_eq!(configured["valid"], true, "{configured}");

    let tool_completion = serde_json::json!({
        "id": "chatcmpl-tool",
        "object": "chat.completion",
        "model": "mock-model",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_versions",
                    "type": "function",
                    "function": {"name": "file_versions", "arguments": "{\"path\":\"keep.txt\"}"}
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
    })
    .to_string();
    mock.queue_raw(200, &tool_completion);
    mock.queue_content("keep.txt has one version");
    let live = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "ask",
            "versions of keep?",
            "--tools",
        ],
        "daemon vault tools ask",
    );
    assert_eq!(live["answer"], "keep.txt has one version");
    assert_eq!(live["tool_calls"][0]["name"], "file_versions");
    assert!(
        live["tool_calls"][0].get("error").is_none(),
        "{}",
        live["tool_calls"][0]
    );
    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    let tools = requests[0].body["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 8);
    let tool_messages: Vec<&str> = requests[1].body["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .filter(|message| message["role"] == "tool")
        .filter_map(|message| message["content"].as_str())
        .collect();
    assert_eq!(tool_messages.len(), 1);
    let versions: serde_json::Value =
        serde_json::from_str(tool_messages[0]).expect("versions payload");
    assert_eq!(versions["path"], "keep.txt");
    assert_eq!(versions["total_versions"], 1);
    assert_eq!(versions["versions"][0]["size"], 7);

    // Streaming over daemon IPC dispatches vault tools through the same
    // read-only backend.
    let tool_chunk = serde_json::json!({
        "model": "mock-model",
        "choices": [{"index": 0, "delta": {"tool_calls": [{
            "index": 0,
            "id": "call_stream_versions",
            "type": "function",
            "function": {"name": "file_versions", "arguments": "{\"path\":\"keep.txt\"}"}
        }]}}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
    })
    .to_string();
    let answer_chunk = serde_json::json!({
        "choices": [{"index": 0, "delta": {"content": "streamed versions answer"}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14}
    })
    .to_string();
    mock.queue_sse_events(&[&tool_chunk, "[DONE]"]);
    mock.queue_sse_events(&[&answer_chunk, "[DONE]"]);
    let out = run_in(
        &vault,
        &[
            "--daemon",
            "--json",
            "ai",
            "ask",
            "versions streamed?",
            "--stream",
            "--tools",
        ],
    );
    assert_ok(&out, "daemon stream vault tools ask");
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json report");
    assert_eq!(value["answer"], "streamed versions answer");
    assert_eq!(value["streamed"], true);
    assert_eq!(value["tool_calls"][0]["name"], "file_versions");
    assert!(
        value["tool_calls"][0].get("error").is_none(),
        "{}",
        value["tool_calls"][0]
    );
    assert_eq!(value["usage"]["total_tokens"], 21);
}
