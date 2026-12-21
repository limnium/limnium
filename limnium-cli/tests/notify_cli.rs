//! `limnium notify` CLI (#91): webhook configuration, secret
//! redaction, test delivery over the pure-Rust HTTP transport, daemon
//! IPC parity, and diagnostics redaction.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::mpsc;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-notify-{}-{name}-{n}",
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

#[cfg(unix)]
fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + seed as usize * 7 + 3) % 251) as u8)
        .collect()
}

/// Minimal local webhook receiver: captures the raw HTTP request text
/// and answers with a fixed response.
struct HookServer {
    port: u16,
    requests: mpsc::Receiver<String>,
}

impl HookServer {
    fn start(response: &'static str) -> Self {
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
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        Self { port, requests: rx }
    }

    fn recv(&self) -> String {
        self.requests
            .recv_timeout(Duration::from_secs(10))
            .expect("webhook request")
    }

    fn url(&self, path_and_query: &str) -> String {
        format!("http://127.0.0.1:{}{path_and_query}", self.port)
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn notify_cli_manages_webhooks_and_redacts_secrets() {
    let work = workdir("manage");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    run_bin(&["init"], &vault);
    let secret = "SECRET-TOKEN-abc123";
    let raw_url = format!("http://127.0.0.1:45678/hook?token={secret}");

    let out = run_bin(
        &[
            "notify",
            "--webhook",
            &raw_url,
            "--events",
            "snapshot_failure, at_risk",
            "--json",
        ],
        &vault,
    );
    let stdout = String::from_utf8_lossy(out.stdout.as_slice()).to_string();
    assert!(!stdout.contains(secret), "secret leaked: {stdout}");
    let value = json(&out);
    assert_eq!(
        value["webhooks"].as_array().map(Vec::len),
        Some(1),
        "{value}"
    );
    assert_eq!(value["webhooks"][0]["webhook"], "http://127.0.0.1:45678/…");
    assert_eq!(value["webhooks"][0]["all_events"], false);
    let events: Vec<&str> = value["webhooks"][0]["events"]
        .as_array()
        .expect("events")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(events, vec!["snapshot_failure", "at_risk"]);

    // The raw URL (with its token) is stored in daemon.json only.
    let stored: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon config json");
    assert_eq!(stored["notifications"]["webhooks"][0]["url"], raw_url);

    // List (JSON and human) never echoes the URL secret.
    let listed = run_bin(&["notify", "--list", "--json"], &vault);
    let listed_text = String::from_utf8_lossy(listed.stdout.as_slice()).to_string();
    assert!(!listed_text.contains(secret), "{listed_text}");
    assert!(
        listed_text.contains("http://127.0.0.1:45678/…"),
        "{listed_text}"
    );
    let human = run_bin(&["notify", "--list"], &vault);
    let human_text = String::from_utf8_lossy(human.stdout.as_slice()).to_string();
    assert!(!human_text.contains(secret), "{human_text}");
    assert!(
        human_text.contains("http://127.0.0.1:45678/…"),
        "{human_text}"
    );
    assert!(human_text.contains("snapshot_failure"), "{human_text}");

    // Invalid inputs fail cleanly and never echo a secret URL.
    let bad_events = run_bin_raw(
        &[
            "notify",
            "--webhook",
            "http://127.0.0.1:9/x",
            "--events",
            "bogus",
        ],
        &vault,
    );
    assert!(!bad_events.status.success());
    let err = String::from_utf8_lossy(bad_events.stderr.as_slice()).to_string();
    assert!(err.contains("bogus"), "{err}");
    let https_url = "https://hooks.example.com/secret-token-xyz";
    let out = run_bin(&["notify", "--webhook", https_url, "--json"], &vault);
    let https_text = String::from_utf8_lossy(out.stdout.as_slice()).to_string();
    assert!(!https_text.contains("secret-token-xyz"), "{https_text}");
    let value = json(&out);
    assert_eq!(
        value["webhooks"].as_array().map(Vec::len),
        Some(2),
        "{value}"
    );
    assert_eq!(
        value["webhooks"][1]["webhook"],
        "https://hooks.example.com/…"
    );
    run_bin(&["notify", "--remove-webhook", https_url], &vault);
    let bad_scheme = run_bin_raw(
        &[
            "notify",
            "--webhook",
            "ftp://hooks.example.com/secret-token-xyz",
        ],
        &vault,
    );
    assert!(!bad_scheme.status.success());
    let err = String::from_utf8_lossy(bad_scheme.stderr.as_slice()).to_string();
    assert!(err.contains("http:// or https://"), "{err}");
    assert!(!err.contains("secret-token-xyz"), "{err}");
    let events_alone = run_bin_raw(&["notify", "--events", "at_risk"], &vault);
    assert!(!events_alone.status.success());
    let combined = run_bin_raw(
        &[
            "notify",
            "--webhook",
            "http://127.0.0.1:9/x",
            "--remove-webhook",
            "http://127.0.0.1:9/y",
        ],
        &vault,
    );
    assert!(!combined.status.success());

    // Second webhook with the default (all events) filter, then remove
    // and clear.
    let other = "http://127.0.0.1:45679/all?key=OTHER-SECRET";
    let out = run_bin(&["notify", "--webhook", other, "--json"], &vault);
    let value = json(&out);
    assert_eq!(value["webhooks"].as_array().map(Vec::len), Some(2));
    assert_eq!(value["webhooks"][1]["all_events"], true);
    let out = run_bin(&["notify", "--remove-webhook", &raw_url, "--json"], &vault);
    let value = json(&out);
    assert_eq!(
        value["webhooks"].as_array().map(Vec::len),
        Some(1),
        "{value}"
    );
    let missing = run_bin_raw(&["notify", "--remove-webhook", &raw_url], &vault);
    assert!(!missing.status.success());
    let err = String::from_utf8_lossy(missing.stderr.as_slice()).to_string();
    assert!(!err.contains(secret), "{err}");
    let out = run_bin(&["notify", "--clear", "--json"], &vault);
    let value = json(&out);
    assert_eq!(value["webhooks"].as_array().map(Vec::len), Some(0));

    // Diagnostics reports the webhook count (never the URL) and never
    // leaks the secret into stdout or the written bundle.
    let out = run_bin(&["notify", "--webhook", other, "--json"], &vault);
    assert!(out.status.success());
    let diag = run_bin(&["diagnostics", "--json"], &vault);
    let diag_text = String::from_utf8_lossy(diag.stdout.as_slice()).to_string();
    assert!(!diag_text.contains(secret), "{diag_text}");
    assert!(!diag_text.contains("OTHER-SECRET"), "{diag_text}");
    let bundle = json(&diag);
    assert_eq!(bundle["config"]["webhooks_configured"], 1, "{bundle}");
    let out_file = work.join("export").join("bundle.json");
    let diag = run_bin(
        &["diagnostics", "--out", out_file.to_str().expect("utf8")],
        &vault,
    );
    assert!(diag.status.success());
    let written = std::fs::read_to_string(&out_file).expect("written bundle");
    assert!(!written.contains("OTHER-SECRET"), "{written}");
    assert!(written.contains("\"webhooks_configured\": 1"), "{written}");
}

#[test]
fn notify_test_delivers_webhook_and_reports_redacted_failures() {
    let work = workdir("test");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    run_bin(&["init"], &vault);

    // No webhooks yet: honest zero-result test outcome.
    let out = run_bin(&["notify", "--test", "--json"], &vault);
    let value = json(&out);
    assert_eq!(value["matched"], 0, "{value}");
    assert_eq!(value["delivered"], 0, "{value}");
    assert_eq!(value["failed"], 0, "{value}");
    assert_eq!(value["event"], "test", "{value}");

    let server = HookServer::start(
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let secret = "HOOK-SECRET-987";
    let url = server.url(&format!("/hook/path?token={secret}"));
    run_bin(&["notify", "--webhook", &url, "--json"], &vault);

    let out = run_bin(&["notify", "--test", "--json"], &vault);
    let stdout = String::from_utf8_lossy(out.stdout.as_slice()).to_string();
    assert!(!stdout.contains(secret), "secret leaked: {stdout}");
    let value = json(&out);
    assert_eq!(value["event"], "test", "{value}");
    assert_eq!(value["matched"], 1, "{value}");
    assert_eq!(value["delivered"], 1, "{value}");
    assert_eq!(value["failed"], 0, "{value}");
    assert_eq!(value["results"][0]["ok"], true, "{value}");
    assert_eq!(value["results"][0]["status"], 204, "{value}");
    assert!(!value["results"][0]["webhook"]
        .as_str()
        .unwrap_or("")
        .contains(secret));
    let request = server.recv();
    let lower = request.to_ascii_lowercase();
    assert!(
        lower.starts_with(&format!(
            "post /hook/path?token={} http/1.1",
            secret.to_lowercase()
        )),
        "{request}"
    );
    let (_, body) = request.split_once("\r\n\r\n").expect("body");
    let payload: serde_json::Value = serde_json::from_str(body).expect("json payload");
    assert_eq!(payload["schema"], 1);
    assert_eq!(payload["event"], "test");
    assert_eq!(payload["title"], "Test alert");
    assert!(payload["message"].as_str().is_some_and(|m| !m.is_empty()));
    assert_eq!(payload["source"], "limnium");
    assert!(!body.contains(secret), "secret leaked into payload: {body}");

    // Simulating a real event kind formats the same payload shape.
    let out = run_bin(
        &["notify", "--test", "--event", "snapshot_failure", "--json"],
        &vault,
    );
    let value = json(&out);
    assert_eq!(value["event"], "snapshot_failure", "{value}");
    assert_eq!(value["delivered"], 1, "{value}");
    let request = server.recv();
    let (_, body) = request.split_once("\r\n\r\n").expect("body");
    let payload: serde_json::Value = serde_json::from_str(body).expect("json payload");
    assert_eq!(payload["event"], "snapshot_failure");
    assert_eq!(payload["title"], "Snapshot failed");

    // A dead endpoint is reported as a failed, redacted outcome.
    let dead_secret = "DEAD-SECRET-555";
    let dead_url = format!("http://127.0.0.1:1/dead?token={dead_secret}");
    run_bin(&["notify", "--webhook", &dead_url, "--json"], &vault);
    let out = run_bin(&["notify", "--test", "--json"], &vault);
    let stdout = String::from_utf8_lossy(out.stdout.as_slice()).to_string();
    assert!(!stdout.contains(dead_secret), "secret leaked: {stdout}");
    let value = json(&out);
    assert_eq!(value["matched"], 2, "{value}");
    assert_eq!(value["delivered"], 1, "{value}");
    assert_eq!(value["failed"], 1, "{value}");
    let failed: Vec<&serde_json::Value> = value["results"]
        .as_array()
        .expect("results")
        .iter()
        .filter(|result| result["ok"] == false)
        .collect();
    assert_eq!(failed.len(), 1, "{value}");
    assert_eq!(failed[0]["webhook"], "http://127.0.0.1:1/…");
    let error = failed[0]["error"].as_str().unwrap_or("");
    assert!(!error.contains(dead_secret), "{error}");
    let _ = server.recv();

    // Invalid --event and misplaced --event fail clearly.
    let bad = run_bin_raw(&["notify", "--test", "--event", "nope"], &vault);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(bad.stderr.as_slice()).contains("nope"));
    let bad = run_bin_raw(&["notify", "--event", "at_risk"], &vault);
    assert!(!bad.status.success());
}

#[cfg(unix)]
fn snapshot_count(vault: &Path) -> u64 {
    limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Snapshots)
        .ok()
        .and_then(|reply| reply.result)
        .and_then(|value| value.as_array().map(|list| list.len() as u64))
        .unwrap_or(0)
}

#[cfg(unix)]
fn spawn_daemon(vault: &Path, src: &Path) -> (std::process::Child, PathBuf) {
    let child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args([
            "--vault",
            vault.to_str().expect("utf8"),
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let socket = limnium_cli::ipc::socket_path(vault);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    while snapshot_count(vault) < 1 {
        assert!(Instant::now() < deadline, "daemon never snapshotted");
        std::thread::sleep(Duration::from_millis(100));
    }
    (child, socket)
}

#[cfg(unix)]
fn shutdown_daemon(vault: &Path, socket: &Path, mut child: std::process::Child) {
    let _ = limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(30);
    while socket.exists() {
        assert!(Instant::now() < deadline, "daemon never removed its socket");
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.wait();
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn daemon_notifications_ipc_roundtrip_alerts_and_redaction() {
    use limnium_cli::ipc::{self, Request};
    use limnium_core::notify::{AlertKind, WebhookConfig};

    let work = workdir("daemon");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), payload(60_000, 5)).expect("write");
    let (child, socket) = spawn_daemon(&vault, &src);

    // The startup snapshot produced a snapshot_success alert in the
    // alert center (wait for the daemon's alert record).
    let deadline = Instant::now() + Duration::from_secs(15);
    let initial_alerts = loop {
        let reply = ipc::call(&vault, &Request::Notifications).expect("notifications");
        assert!(reply.ok, "{reply:?}");
        let result = reply.result.expect("result");
        assert_eq!(
            result["config"]["webhooks"].as_array().map(Vec::len),
            Some(0),
            "default config is empty (air-gapped)"
        );
        let alerts = result["alerts"].as_array().cloned().unwrap_or_default();
        if alerts
            .iter()
            .any(|alert| alert["kind"] == "snapshot_success")
        {
            break alerts.len();
        }
        assert!(Instant::now() < deadline, "no snapshot_success alert seen");
        std::thread::sleep(Duration::from_millis(100));
    };

    let server =
        HookServer::start("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    let secret = "IPC-WEBHOOK-SECRET";
    let raw_url = server.url(&format!("/hook?token={secret}"));

    // Add a webhook over IPC; the reply summary is redacted.
    let reply = ipc::call(
        &vault,
        &Request::NotificationsSet {
            add_webhook: Some(WebhookConfig::new(
                raw_url.clone(),
                vec![AlertKind::SnapshotFailure],
            )),
            remove_webhook: None,
            clear_webhooks: None,
        },
    )
    .expect("add webhook");
    assert!(reply.ok, "{reply:?}");
    let value = reply.result.expect("result");
    assert_eq!(
        value["config"]["webhooks"].as_array().map(Vec::len),
        Some(1),
        "{value}"
    );
    let summary = serde_json::to_string(&value["webhooks"]).expect("summary");
    assert!(!summary.contains(secret), "{summary}");
    assert!(summary.contains("http://127.0.0.1:"), "{summary}");

    // Persisted to daemon.json (the daemon's own config save).
    let persisted: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("json");
    assert_eq!(
        persisted["notifications"]["webhooks"][0]["url"], raw_url,
        "{persisted}"
    );

    // Test alert over IPC reaches the webhook (test alerts ignore
    // event filters) and returns redacted outcomes.
    let reply = ipc::call(&vault, &Request::NotifyTest { kind: None }).expect("notify test");
    assert!(reply.ok, "{reply:?}");
    let value = reply.result.expect("result");
    assert_eq!(value["matched"], 1, "{value}");
    assert_eq!(value["delivered"], 1, "{value}");
    assert_eq!(value["failed"], 0, "{value}");
    let results = serde_json::to_string(&value["results"]).expect("results");
    assert!(!results.contains(secret), "{results}");
    let _ = server.recv();

    // CLI --daemon twins: list/test output is redacted and matches
    // the daemon reply.
    let listed = run_bin(&["--daemon", "notify", "--list", "--json"], &vault);
    let listed_text = String::from_utf8_lossy(listed.stdout.as_slice()).to_string();
    assert!(!listed_text.contains(secret), "{listed_text}");
    let listed_value: serde_json::Value = serde_json::from_str(listed_text.trim()).expect("json");
    assert_eq!(
        listed_value["webhooks"].as_array().map(Vec::len),
        Some(1),
        "{listed_value}"
    );
    assert!(listed_value["config"].is_null(), "{listed_value}");
    assert!(
        listed_value["alerts"]
            .as_array()
            .is_some_and(|alerts| alerts.len() >= initial_alerts),
        "{listed_value}"
    );
    let human = run_bin(&["--daemon", "notify", "--list"], &vault);
    let human_text = String::from_utf8_lossy(human.stdout.as_slice()).to_string();
    assert!(!human_text.contains(secret), "{human_text}");
    assert!(human_text.contains("snapshot_failure"), "{human_text}");
    let tested = run_bin(
        &[
            "--daemon",
            "notify",
            "--test",
            "--event",
            "snapshot_failure",
            "--json",
        ],
        &vault,
    );
    let tested_text = String::from_utf8_lossy(tested.stdout.as_slice()).to_string();
    assert!(!tested_text.contains(secret), "{tested_text}");
    let tested_value: serde_json::Value = serde_json::from_str(tested_text.trim()).expect("json");
    assert_eq!(tested_value["event"], "snapshot_failure", "{tested_value}");
    assert_eq!(tested_value["delivered"], 1, "{tested_value}");
    let request = server.recv();
    let (_, body) = request.split_once("\r\n\r\n").expect("body");
    let payload: serde_json::Value = serde_json::from_str(body).expect("json payload");
    assert_eq!(payload["event"], "snapshot_failure");

    // Another manual backup records a fresh snapshot_success alert.
    let reply = ipc::call(&vault, &Request::Backup { exclusions: None }).expect("backup");
    assert!(reply.ok);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let reply = ipc::call(&vault, &Request::Notifications).expect("notifications");
        let result = reply.result.expect("result");
        let alerts = result["alerts"].as_array().cloned().unwrap_or_default();
        if alerts.len() > initial_alerts {
            break;
        }
        assert!(Instant::now() < deadline, "snapshot alert never landed");
        std::thread::sleep(Duration::from_millis(100));
    }

    // Remove via IPC; a missing URL errors without echoing secrets.
    let reply = ipc::call(
        &vault,
        &Request::NotificationsSet {
            add_webhook: None,
            remove_webhook: Some(raw_url.clone()),
            clear_webhooks: None,
        },
    )
    .expect("remove webhook");
    assert!(reply.ok, "{reply:?}");
    assert_eq!(
        reply.result.expect("result")["config"]["webhooks"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );
    let reply = ipc::call(
        &vault,
        &Request::NotificationsSet {
            add_webhook: None,
            remove_webhook: Some(raw_url),
            clear_webhooks: None,
        },
    )
    .expect("remove missing");
    assert!(!reply.ok, "{reply:?}");
    let error = reply.error.unwrap_or_default();
    assert!(!error.contains(secret), "{error}");
    assert!(error.contains("webhook not configured"), "{error}");

    shutdown_daemon(&vault, &socket, child);
}
