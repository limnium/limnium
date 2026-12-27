//! `limnium alerts` CLI (#211): dead-man's-switch heartbeats, webhook
//! payload formats, and test delivery over the pure-Rust HTTP transport.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::mpsc;
use std::time::Duration;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-alerts-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct BinGuard(PathBuf);

impl Drop for BinGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_bin_raw(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
    let out = run_bin_raw(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}): {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim()).expect("json")
}

/// Minimal local receiver: captures each raw HTTP request and answers
/// with a fixed 204 response.
struct HookServer {
    port: u16,
    requests: mpsc::Receiver<String>,
}

const NO_CONTENT: &str =
    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

impl HookServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind hook listener");
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            let text = String::from_utf8_lossy(&data);
                            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                                let len = head
                                    .lines()
                                    .find_map(|line| {
                                        line.strip_prefix("Content-Length: ")
                                            .and_then(|value| value.trim().parse::<usize>().ok())
                                    })
                                    .unwrap_or(0);
                                if body.len() >= len {
                                    break;
                                }
                            }
                        }
                    }
                }
                if tx.send(String::from_utf8_lossy(&data).to_string()).is_err() {
                    break;
                }
                let _ = stream.write_all(NO_CONTENT.as_bytes());
                let _ = stream.flush();
            }
        });
        Self { port, requests: rx }
    }

    fn recv(&self) -> String {
        self.requests
            .recv_timeout(Duration::from_secs(10))
            .expect("expected an HTTP request")
    }

    fn url(&self, path_and_query: &str) -> String {
        format!("http://127.0.0.1:{}{path_and_query}", self.port)
    }
}

fn request_line(request: &str) -> &str {
    request.lines().next().unwrap_or_default()
}

fn body_of(request: &str) -> &str {
    request
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or_default()
}

#[test]
fn hc_heartbeat_sends_start_success_and_failure_pings() {
    let vault = workdir("hc");
    let _guard = BinGuard(vault.clone());
    let server = HookServer::start();
    let url = server.url("/ping-token-123");

    let out = run_bin(
        &[
            "alerts",
            "heartbeat",
            "--url",
            &url,
            "--style",
            "hc",
            "--json",
        ],
        &vault,
    );
    let stdout = String::from_utf8_lossy(out.stdout.as_slice()).to_string();
    assert!(
        !stdout.contains("ping-token-123"),
        "secret leaked: {stdout}"
    );
    let value = json(&out);
    assert_eq!(
        value["heartbeat"]["webhook"],
        format!("http://127.0.0.1:{}/…", server.port)
    );
    assert_eq!(value["heartbeat"]["style"], "hc");

    for (phase, path) in [
        ("start", "/ping-token-123/start"),
        ("success", "/ping-token-123"),
        ("failure", "/ping-token-123/fail"),
    ] {
        let out = run_bin(
            &["alerts", "heartbeat", "--test", "--on", phase, "--json"],
            &vault,
        );
        let request = server.recv();
        assert!(
            request_line(&request).starts_with(&format!("POST {path} ")),
            "unexpected request for {phase}: {request}"
        );
        let outcome = json(&out);
        assert_eq!(outcome["delivered"], 1, "{outcome}");
        assert_eq!(outcome["phase"], phase);
    }

    // `alerts list` (human and JSON) shows the configured heartbeat.
    let listed = run_bin(&["alerts", "list", "--json"], &vault);
    let listed_value = json(&listed);
    assert_eq!(listed_value["heartbeat"]["style"], "hc");
    let human = run_bin(&["alerts", "list"], &vault);
    let human_text = String::from_utf8_lossy(human.stdout.as_slice()).to_string();
    assert!(
        human_text.contains("heartbeat http://127.0.0.1:"),
        "{human_text}"
    );
    assert!(!human_text.contains("ping-token-123"), "{human_text}");

    // Clearing removes the heartbeat.
    let cleared = run_bin(&["alerts", "heartbeat", "--clear", "--json"], &vault);
    assert!(json(&cleared)["heartbeat"].is_null());
}

#[test]
fn kuma_heartbeat_sends_up_and_down_status() {
    let vault = workdir("kuma");
    let _guard = BinGuard(vault.clone());
    let server = HookServer::start();
    let url = server.url("/api/push/token?foo=1");

    run_bin(
        &[
            "alerts",
            "heartbeat",
            "--url",
            &url,
            "--style",
            "kuma",
            "--json",
        ],
        &vault,
    );
    let out = run_bin(
        &["alerts", "heartbeat", "--test", "--on", "success", "--json"],
        &vault,
    );
    assert_eq!(json(&out)["delivered"], 1);
    let up = server.recv();
    assert!(
        request_line(&up).contains("status=up"),
        "expected up status: {up}"
    );

    let out = run_bin(
        &["alerts", "heartbeat", "--test", "--on", "failure", "--json"],
        &vault,
    );
    assert_eq!(json(&out)["delivered"], 1);
    let down = server.recv();
    assert!(
        request_line(&down).contains("status=down"),
        "expected down status: {down}"
    );

    // Kuma has no start ping.
    let start = run_bin_raw(&["alerts", "heartbeat", "--test", "--on", "start"], &vault);
    assert!(!start.status.success());
    let err = String::from_utf8_lossy(start.stderr.as_slice()).to_string();
    assert!(err.contains("start"), "{err}");
}

#[test]
fn json_heartbeat_posts_the_event_document() {
    let vault = workdir("json");
    let _guard = BinGuard(vault.clone());
    let server = HookServer::start();
    let url = server.url("/hook/heartbeat");

    run_bin(
        &[
            "alerts",
            "heartbeat",
            "--url",
            &url,
            "--style",
            "json",
            "--json",
        ],
        &vault,
    );
    let out = run_bin(
        &[
            "alerts",
            "heartbeat",
            "--test",
            "--on",
            "failure",
            "--message",
            "disk full token=leakedsecret",
            "--json",
        ],
        &vault,
    );
    assert_eq!(json(&out)["delivered"], 1);
    let request = server.recv();
    assert!(request_line(&request).starts_with("POST /hook/heartbeat "));
    let body: serde_json::Value = serde_json::from_str(body_of(&request)).expect("json body");
    assert_eq!(body["event"], "failure");
    assert!(body["message"]
        .as_str()
        .expect("message")
        .contains("disk full"));
    assert!(
        !body["message"]
            .as_str()
            .expect("message")
            .contains("leakedsecret"),
        "message not redacted: {body}"
    );
    assert_eq!(body["source"], "limnium");
}

#[test]
fn webhook_format_templates_reach_the_server() {
    let vault = workdir("format");
    let _guard = BinGuard(vault.clone());
    let server = HookServer::start();

    let mut webhooks_before = 0_usize;
    for format in ["slack", "teams", "discord"] {
        let url = server.url(&format!("/hooks/{format}"));
        let out = run_bin(
            &["notify", "--webhook", &url, "--format", format, "--json"],
            &vault,
        );
        let value = json(&out);
        // Every label is the same redacted host, so assert on the set.
        let formats: Vec<String> = value["webhooks"]
            .as_array()
            .expect("webhooks")
            .iter()
            .map(|webhook| webhook["format"].as_str().unwrap_or("").to_string())
            .collect();
        assert!(formats.contains(&format.to_string()), "{value}");
        assert!(value["webhooks"].as_array().expect("webhooks").len() > webhooks_before);
        webhooks_before = value["webhooks"].as_array().expect("webhooks").len();
    }

    // One test alert fans out to all three webhooks in their formats.
    let out = run_bin(&["alerts", "test", "--json"], &vault);
    let outcome = json(&out);
    assert_eq!(outcome["matched"], 3, "{outcome}");
    assert_eq!(outcome["delivered"], 3, "{outcome}");
    for _ in 0..3 {
        let request = server.recv();
        let body: serde_json::Value = serde_json::from_str(body_of(&request)).expect("json body");
        if body.get("blocks").is_some() {
            assert_eq!(body["blocks"][0]["type"], "header");
            assert_eq!(body["blocks"][0]["text"]["text"], "Test alert");
        } else if body.get("@type").is_some() {
            assert_eq!(body["@type"], "MessageCard");
            assert_eq!(body["title"], "Test alert");
        } else {
            assert_eq!(body["embeds"][0]["title"], "Test alert");
            assert!(body["embeds"][0]["timestamp"]
                .as_str()
                .expect("timestamp")
                .ends_with('Z'));
        }
    }
}

#[test]
fn unknown_format_and_stray_flags_fail_cleanly() {
    let vault = workdir("invalid");
    let _guard = BinGuard(vault.clone());
    let bad = run_bin_raw(
        &[
            "notify",
            "--webhook",
            "http://127.0.0.1:9/hook",
            "--format",
            "telegram",
        ],
        &vault,
    );
    assert!(!bad.status.success());
    let err = String::from_utf8_lossy(bad.stderr.as_slice()).to_string();
    assert!(err.contains("telegram"), "{err}");

    let stray = run_bin_raw(
        &[
            "alerts",
            "heartbeat",
            "--clear",
            "--url",
            "http://127.0.0.1:9/x",
        ],
        &vault,
    );
    assert!(!stray.status.success());

    let no_saved = run_bin_raw(&["alerts", "heartbeat", "--test"], &vault);
    assert!(!no_saved.status.success());
    let err = String::from_utf8_lossy(no_saved.stderr.as_slice()).to_string();
    assert!(err.contains("no heartbeat configured"), "{err}");
}
