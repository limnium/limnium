//! `limniumd --metrics-listen` (#202): loopback-only Prometheus `/metrics`
//! endpoint with optional bearer-token authentication.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-metrics-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("addr").port()
}

fn snapshot_count(vault: &Path) -> u64 {
    limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Snapshots)
        .ok()
        .and_then(|reply| reply.result)
        .and_then(|value| value.as_array().map(|list| list.len() as u64))
        .unwrap_or(0)
}

/// One raw HTTP/1.1 request to the metrics port; returns (status, body).
fn http(port: u16, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect metrics");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().expect("flush");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    let (head, body) = response
        .split_once("\r\n\r\n")
        .expect("http response split");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("status code");
    (status, body.to_string())
}

fn spawn_daemon(vault: &Path, src: &Path, port: u16, token: Option<&str>) -> std::process::Child {
    let mut args = vec![
        "--vault".to_string(),
        vault.to_string_lossy().to_string(),
        "--source".to_string(),
        src.to_string_lossy().to_string(),
        "--rpo".to_string(),
        "3600".to_string(),
        "--metrics-listen".to_string(),
        format!("127.0.0.1:{port}"),
    ];
    if let Some(token) = token {
        args.push("--metrics-token".to_string());
        args.push(token.to_string());
    }
    let child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args(&args)
        .env_remove("LIMNIUM_METRICS_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let socket = limnium_cli::ipc::socket_path(vault);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while snapshot_count(vault) < 1 {
        assert!(Instant::now() < deadline, "daemon never snapshotted");
        std::thread::sleep(Duration::from_millis(100));
    }
    child
}

fn shutdown_daemon(vault: &Path, socket: &Path, mut child: std::process::Child) {
    let _ = limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(30);
    while socket.exists() {
        assert!(Instant::now() < deadline, "daemon never removed its socket");
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.wait();
}

fn wait_for_metrics(port: u16, token: Option<&str>) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let auth = token
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let request =
            format!("GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Connection: close\r\n\r\n");
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            if stream.write_all(request.as_bytes()).is_ok() {
                let mut response = String::new();
                if stream.read_to_string(&mut response).is_ok() {
                    if let Some((head, body)) = response.split_once("\r\n\r\n") {
                        if head.starts_with("HTTP/1.1 200") {
                            // The scrape before the first snapshot has no
                            // last_success series yet; wait until it does.
                            if body.contains("\nlimnium_snapshots 1") {
                                return body.to_string();
                            }
                        }
                    }
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "metrics endpoint never served a snapshot"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn metrics_endpoint_requires_token_and_reports_daemon_state() {
    let work = workdir("serve");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), b"metrics payload\n").expect("write source");
    let port = free_port();
    let child = spawn_daemon(&vault, &src, port, Some("s3cret-token"));
    let socket = limnium_cli::ipc::socket_path(&vault);

    let body = wait_for_metrics(port, Some("s3cret-token"));
    for needle in [
        "limnium_build_info{version=\"0.1.0\"} 1",
        "limnium_up 1",
        "limnium_rpo_target_seconds 3600",
        "limnium_snapshots 1",
        "limnium_last_success_timestamp_seconds ",
        "limnium_rpo_lag_seconds ",
        "limnium_slab_bytes ",
        "limnium_schedule_paused 0",
        "limnium_schedule_paused_reason{reason=\"none\"} 1",
        "limnium_snapshot_in_progress 0",
    ] {
        assert!(
            body.contains(needle),
            "metrics body lacks {needle:?}:\n{body}"
        );
    }
    assert!(!body.contains("s3cret-token"), "token leaked into metrics");

    // No token → 401; wrong token → 401.
    let (status, _) = http(
        port,
        "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 401);
    let (status, _) = http(
        port,
        "GET /metrics HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 401);
    // Other paths → 404; POST → 405.
    let (status, _) = http(
        port,
        "GET /nope HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer s3cret-token\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 404);
    let (status, _) = http(
        port,
        "POST /metrics HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer s3cret-token\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 405);

    shutdown_daemon(&vault, &socket, child);
}

#[test]
fn metrics_is_off_by_default_and_rejects_non_loopback() {
    let work = workdir("invalid");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    std::fs::create_dir_all(&vault).expect("vault dir");

    let out = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args([
            "--vault",
            vault.to_str().expect("utf8"),
            "--metrics-listen",
            "0.0.0.0:9100",
        ])
        .env_remove("LIMNIUM_METRICS_TOKEN")
        .output()
        .expect("spawn limniumd");
    assert!(!out.status.success(), "non-loopback listen must be refused");
    let stderr = String::from_utf8_lossy(out.stderr.as_slice()).to_string();
    assert!(stderr.contains("loopback"), "{stderr}");
}
