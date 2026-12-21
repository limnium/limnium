//! Daemon-side automatic ransomware / anomaly detection (#115): a new
//! anomalous snapshot triggers an `audit_anomaly` alert (persisted in
//! `alerts.json` and delivered to configured webhooks), pins the
//! pre-incident recovery point via `daemon.json` retention.hold, and
//! exposes quarantine/recovery status over IPC.

#[cfg(unix)]
mod daemon_tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use limnium_cli::ipc::{self, Request};

    fn workdir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Keep the path short enough for the 104-byte Unix socket limit.
        let dir = PathBuf::from("/tmp").join(format!("lm-anom-{}-{name}-{n}", std::process::id()));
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

    fn run_bin(args: &[&str], vault: &Path) -> std::process::Output {
        let out = Command::new(env!("CARGO_BIN_EXE_limnium"))
            .args(args)
            .env("LIMNIUM_VAULT", vault)
            .output()
            .expect("spawn limnium");
        assert!(
            out.status.success(),
            "`limnium {}` failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn plaintext(index: usize, len: usize) -> Vec<u8> {
        format!("document {index}: the lake remembers\n")
            .bytes()
            .cycle()
            .take(len)
            .collect()
    }

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            for byte in z.to_le_bytes() {
                if out.len() == len {
                    break;
                }
                out.push(byte);
            }
        }
        out
    }

    struct HookServer {
        port: u16,
        requests: mpsc::Receiver<String>,
    }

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
                                            line.strip_prefix("Content-Length: ").and_then(
                                                |value| value.trim().parse::<usize>().ok(),
                                            )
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
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    let _ = stream.flush();
                }
            });
            Self { port, requests: rx }
        }

        fn url(&self) -> String {
            format!("http://127.0.0.1:{}/alert?token=SECRET", self.port)
        }

        fn recv(&self) -> String {
            self.requests
                .recv_timeout(Duration::from_secs(15))
                .expect("webhook request")
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn daemon_detects_ransomware_snapshot_pins_holds_and_alerts_webhook() {
        let work = workdir("daemon-anomaly");
        let _guard = BinGuard(work.clone());
        let vault = work.join("vault");
        let src = work.join("src");
        std::fs::create_dir_all(&src).expect("src");
        for index in 0..12 {
            std::fs::write(
                src.join(format!("doc{index:02}.txt")),
                plaintext(index, 2048),
            )
            .expect("baseline file");
        }

        // Baseline snapshot through the offline CLI.
        run_bin(&["init"], &vault);
        run_bin(
            &["backup", src.to_str().expect("utf8"), "--tag", "baseline"],
            &vault,
        );

        let hook = HookServer::start();
        std::fs::write(
            vault.join("daemon.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "rpo_secs": 3600,
                "power_policy": "always",
                "notifications": {
                    "webhooks": [{
                        "url": hook.url(),
                        "events": ["audit_anomaly"],
                        "enabled": true
                    }]
                }
            }))
            .expect("daemon json"),
        )
        .expect("write daemon.json");

        let mut child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
            .args([
                "--vault",
                vault.to_str().expect("utf8"),
                "--source",
                src.to_str().expect("utf8"),
                "--rpo",
                "3600",
            ])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn limniumd");

        let deadline = Instant::now() + Duration::from_secs(30);
        let socket = ipc::socket_path(&vault);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "daemon never opened its socket");
            std::thread::sleep(Duration::from_millis(100));
        }
        // Wait for the daemon's startup snapshot (clean, seq 2).
        loop {
            let snapshots = ipc::call(&vault, &Request::Snapshots).expect("snapshots");
            let count = snapshots
                .result
                .as_ref()
                .and_then(|value| value.as_array())
                .map_or(0, Vec::len);
            if count >= 2 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "daemon never snapshotted on start"
            );
            std::thread::sleep(Duration::from_millis(100));
        }

        // Simulate ransomware: encrypt every file in place.
        for index in 0..12 {
            std::fs::write(
                src.join(format!("doc{index:02}.txt")),
                noise(2304, index as u64 + 1),
            )
            .expect("encrypt in place");
        }
        let backup =
            ipc::call(&vault, &Request::Backup { exclusions: None }).expect("request backup");
        assert!(backup.ok);

        // Wait for the anomalous snapshot (seq 3) to be analyzed.
        let snapshot_seqs: Vec<u64> = loop {
            let snapshots = ipc::call(&vault, &Request::Snapshots).expect("snapshots poll");
            let seqs: Vec<u64> = snapshots
                .result
                .as_ref()
                .and_then(|value| value.as_array())
                .map(|entries| {
                    entries
                        .iter()
                        .filter_map(|entry| entry["seq"].as_u64())
                        .collect()
                })
                .unwrap_or_default();
            if seqs.iter().any(|seq| *seq >= 3) {
                let status = ipc::call(&vault, &Request::Status).expect("status");
                if status
                    .result
                    .as_ref()
                    .and_then(|value| value.get("anomaly"))
                    .is_some()
                {
                    break seqs;
                }
            }
            assert!(
                Instant::now() < deadline,
                "anomalous snapshot never detected; seqs={seqs:?}"
            );
            std::thread::sleep(Duration::from_millis(150));
        };
        let anomalous_seq = *snapshot_seqs.iter().max().expect("seq");

        // 1. Audit anomaly alert recorded in alerts.json with evidence.
        let mut alert = None;
        while Instant::now() < deadline {
            let alerts = limnium_core::notify::load_alerts(&vault);
            alert = alerts
                .into_iter()
                .find(|record| record.kind == limnium_core::notify::AlertKind::AuditAnomaly);
            if alert.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let alert = alert.expect("audit_anomaly alert recorded");
        assert_eq!(alert.details["phase"], "anomaly", "{alert:?}");
        assert_eq!(alert.details["pre_incident_seq"], 2, "{alert:?}");
        assert_eq!(alert.details["last_seq"], anomalous_seq, "{alert:?}");
        assert_eq!(alert.details["severity"], "critical", "{alert:?}");
        let quarantined = alert.details["quarantined_snapshots"]
            .as_array()
            .expect("quarantined snapshots");
        assert!(
            quarantined
                .iter()
                .any(|seq| seq.as_u64() == Some(anomalous_seq)),
            "{alert:?}"
        );
        let signals = alert.details["signals"].as_array().expect("signals");
        assert!(signals
            .iter()
            .any(|kind| kind.as_str() == Some("mass-modification")));
        assert!(signals
            .iter()
            .any(|kind| kind.as_str() == Some("entropy-spike")));
        assert!(
            alert.message.contains("Anomaly incident"),
            "{}",
            alert.message
        );
        assert!(
            !alert.message.contains('/'),
            "paths must be redacted: {}",
            alert.message
        );

        // 2. Pre-incident snapshot pinned via daemon.json retention.hold.
        let daemon: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
        )
        .expect("daemon json");
        let holds = daemon["retention"]["hold"]
            .as_array()
            .expect("retention.hold");
        assert!(
            holds.iter().any(|seq| seq.as_u64() == Some(2)),
            "pre-incident snapshot pinned: {daemon}"
        );

        // 3. Status exposes the anomaly summary + holds for GUI visibility.
        let status = ipc::call(&vault, &Request::Status).expect("status");
        let value = status.result.expect("status result");
        assert_eq!(value["anomaly"]["anomalous"], true, "{value}");
        assert_eq!(value["anomaly"]["recommended_seq"], 2, "{value}");
        assert_eq!(
            value["anomaly"]["quarantined_snapshots"],
            serde_json::json!([3]),
            "{value}"
        );
        assert!(
            value["holds"]
                .as_array()
                .is_some_and(|holds| holds.iter().any(|seq| seq.as_u64() == Some(2))),
            "{value}"
        );

        // 4. Webhook received the audit_anomaly payload (secret URL redacted
        //    in alert history and diagnostics).
        let request = hook.recv();
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.starts_with("post /alert?token=secret http/1.1"),
            "{request}"
        );
        let (_, body) = request.split_once("\r\n\r\n").expect("body split");
        let payload: serde_json::Value = serde_json::from_str(body).expect("webhook json");
        assert_eq!(payload["event"], "audit_anomaly");
        assert_eq!(payload["details"]["phase"], "anomaly");
        assert_eq!(payload["details"]["pre_incident_seq"], 2);
        assert_eq!(
            payload["details"]["incident_id"],
            alert.details["incident_id"]
        );
        // The alert history never stores the raw webhook URL token.
        let alerts_text = std::fs::read_to_string(vault.join("alerts.json")).expect("alerts");
        assert!(!alerts_text.contains("SECRET"), "{alerts_text}");

        // 5. Hold IPC: list + dry-run add/remove do not persist; real add persists.
        let holds_reply = ipc::call(&vault, &Request::Holds).expect("holds");
        assert!(holds_reply.ok);
        assert!(holds_reply
            .result
            .as_ref()
            .and_then(|value| value["holds"].as_array())
            .is_some_and(|holds| holds.iter().any(|seq| seq.as_u64() == Some(2))));
        let dry = ipc::call(
            &vault,
            &Request::HoldsSet {
                add: vec![77],
                remove: Vec::new(),
                dry_run: true,
            },
        )
        .expect("holds dry-run");
        assert!(dry.ok);
        assert_eq!(dry.result.as_ref().expect("dry result")["written"], false);
        assert_eq!(
            dry.result.as_ref().expect("dry result")["added"],
            serde_json::json!([77])
        );
        let after_dry = limnium_core::anomaly::list_holds(&vault).expect("holds");
        assert!(!after_dry.contains(&77));
        let add = ipc::call(
            &vault,
            &Request::HoldsSet {
                add: vec![77],
                remove: Vec::new(),
                dry_run: false,
            },
        )
        .expect("holds add");
        assert!(add.ok);
        assert_eq!(add.result.as_ref().expect("add result")["written"], true);
        assert!(limnium_core::anomaly::list_holds(&vault)
            .expect("holds")
            .contains(&77));
        let remove = ipc::call(
            &vault,
            &Request::HoldsSet {
                add: Vec::new(),
                remove: vec![77],
                dry_run: false,
            },
        )
        .expect("holds remove");
        assert!(remove.ok);
        assert!(!limnium_core::anomaly::list_holds(&vault)
            .expect("holds")
            .contains(&77));

        let _ = ipc::call(&vault, &Request::Shutdown);
        while socket.exists() {
            assert!(Instant::now() < deadline, "daemon never removed its socket");
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.wait();
    }
}
