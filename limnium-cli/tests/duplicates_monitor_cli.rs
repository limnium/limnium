//! End-to-end CLI / IPC / daemon coverage for the recurring duplicates
//! monitor (#96, #111). Every test uses its own unique temp directory
//! (removed on drop) and only touches files it creates there.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Work {
    path: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "limnium-cli-monitor-{}-{name}-{n}",
            std::process::id()
        ));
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

fn run_bin(vault: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn assert_ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed ({}): stderr: {}\nstdout: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
}

fn ok_json(vault: &Path, args: &[&str], what: &str) -> serde_json::Value {
    let out = run_bin(vault, args);
    assert_ok(&out, what);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "{what}: invalid JSON: {error}\nstdout: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn ok_text(vault: &Path, args: &[&str], what: &str) -> String {
    let out = run_bin(vault, args);
    assert_ok(&out, what);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_schedule_duplicates_monitor_roundtrip_and_validation() {
    let work = Work::new("schedule");
    let vault = work.join("vault");
    let root = work.join("live");
    fs::create_dir_all(&root).expect("root");
    assert_ok(&run_bin(&vault, &["init"]), "init");

    let updated = ok_json(
        &vault,
        &[
            "--json",
            "schedule",
            "--duplicates-monitor",
            "1h",
            "--duplicates-path",
            path_str(&root),
            "--duplicates-min-size",
            "1KB",
            "--duplicates-max-files",
            "250",
        ],
        "schedule duplicates monitor",
    );
    let monitor = &updated["duplicates_monitor"];
    assert_eq!(monitor["enabled"], true, "{updated}");
    assert_eq!(monitor["interval_secs"], 3_600, "{updated}");
    assert_eq!(monitor["min_file_size"], 1_000, "{updated}");
    assert_eq!(monitor["max_files"], 250, "{updated}");
    assert_eq!(monitor["include_perceptual"], true, "{updated}");
    let expected_root = fs::canonicalize(&root).expect("canonical root");
    assert_eq!(
        monitor["paths"][0].as_str(),
        Some(expected_root.to_string_lossy().as_ref()),
        "{updated}"
    );

    // Persisted to daemon.json and reported by `schedule --list`.
    let on_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"))
            .expect("daemon json");
    assert_eq!(on_disk["duplicates_monitor"], *monitor, "{on_disk}");
    let listed = ok_json(&vault, &["--json", "schedule", "--list"], "schedule list");
    assert_eq!(listed["duplicates_monitor"], *monitor, "{listed}");
    let text = ok_text(&vault, &["schedule", "--list"], "schedule list text");
    assert!(
        text.contains("duplicates monitor: enabled · every 3600 s · 1 path(s)"),
        "human schedule output: {text}"
    );

    // A partial update keeps the configured paths/limits.
    let changed = ok_json(
        &vault,
        &["--json", "schedule", "--duplicates-monitor", "30m"],
        "schedule interval update",
    );
    assert_eq!(changed["duplicates_monitor"]["interval_secs"], 1_800);
    assert_eq!(
        changed["duplicates_monitor"]["paths"][0],
        monitor["paths"][0]
    );
    assert_eq!(changed["duplicates_monitor"]["max_files"], 250);

    // `off` disables and persists.
    let off = ok_json(
        &vault,
        &["--json", "schedule", "--duplicates-monitor", "off"],
        "schedule disable",
    );
    assert_eq!(off["duplicates_monitor"]["enabled"], false, "{off}");
    let loaded = limnium_cli::config::DaemonConfig::load(&vault).expect("load config");
    assert!(!loaded.duplicates_monitor.enabled);

    // Validation: enabling without any path, too-small interval, zero cap.
    let empty_vault = work.join("vault-empty");
    assert_ok(&run_bin(&empty_vault, &["init"]), "init empty");
    let bad = run_bin(
        &empty_vault,
        &["--json", "schedule", "--duplicates-monitor", "1h"],
    );
    assert!(!bad.status.success(), "enabling without paths must fail");
    let text = String::from_utf8_lossy(&bad.stdout);
    assert!(text.contains("at least one path"), "stdout: {text}");
    let bad = run_bin(
        &empty_vault,
        &[
            "--json",
            "schedule",
            "--duplicates-monitor",
            "10",
            "--duplicates-path",
            path_str(&root),
        ],
    );
    assert!(!bad.status.success(), "interval below minimum must fail");
    assert!(
        String::from_utf8_lossy(&bad.stdout).contains("at least 60"),
        "stdout: {}",
        String::from_utf8_lossy(&bad.stdout)
    );
    let bad = run_bin(
        &empty_vault,
        &[
            "--json",
            "schedule",
            "--duplicates-monitor",
            "1h",
            "--duplicates-path",
            path_str(&root),
            "--duplicates-max-files",
            "0",
        ],
    );
    assert!(!bad.status.success(), "zero max-files must fail");
    assert!(
        String::from_utf8_lossy(&bad.stdout).contains("greater than zero"),
        "stdout: {}",
        String::from_utf8_lossy(&bad.stdout)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_duplicates_monitor_one_shot_baseline_new_cluster_and_alerts() {
    let work = Work::new("oneshot");
    let vault = work.join("vault");
    let root = work.join("live");
    let first = doc_bytes(1, 120_000);
    write(&root.join("a.bin"), &first);
    write(&root.join("sub/b.bin"), &first);
    assert_ok(&run_bin(&vault, &["init"]), "init");

    // Disabled by default: one-shot refuses honestly.
    let out = run_bin(&vault, &["--json", "duplicates", "monitor"]);
    assert!(!out.status.success(), "disabled monitor must fail");
    let err: serde_json::Value = serde_json::from_slice(&out.stdout).expect("error json");
    assert_eq!(err["ok"], false);
    assert!(
        err["error"]
            .as_str()
            .unwrap_or("")
            .contains("duplicates monitor is disabled"),
        "{err}"
    );

    let configured = ok_json(
        &vault,
        &[
            "--json",
            "schedule",
            "--duplicates-monitor",
            "60",
            "--duplicates-path",
            path_str(&root),
            "--duplicates-max-files",
            "1000",
        ],
        "configure monitor",
    );
    assert_eq!(configured["duplicates_monitor"]["enabled"], true);

    // First one-shot run: baseline, no alert.
    let baseline = ok_json(
        &vault,
        &["--json", "duplicates", "monitor"],
        "monitor baseline",
    );
    assert_eq!(baseline["enabled"], true, "{baseline}");
    assert_eq!(baseline["due"], true, "{baseline}");
    assert_eq!(baseline["ran"], true, "{baseline}");
    assert_eq!(baseline["first_run"], true, "{baseline}");
    assert_eq!(baseline["scanned_files"], 2, "{baseline}");
    assert_eq!(baseline["clusters"], 1, "{baseline}");
    assert_eq!(baseline["new_clusters"], 0, "{baseline}");
    assert_eq!(baseline["bytes_reclaimable"], 120_000, "{baseline}");
    assert_eq!(baseline["errors"].as_array().map(Vec::len), Some(0));
    let state_file = vault.join("duplicates-monitor.json");
    assert!(state_file.exists(), "state file written");
    let state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state_file).expect("state")).expect("state json");
    assert_eq!(state["version"], 1, "{state}");
    assert_eq!(state["known_clusters"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        limnium_core::notify::load_alerts(&vault).len(),
        0,
        "baseline raises no alert"
    );

    // Immediate repeat without --force is idle.
    let idle = ok_json(&vault, &["--json", "duplicates", "monitor"], "monitor idle");
    assert_eq!(idle["due"], false, "{idle}");
    assert_eq!(idle["ran"], false, "{idle}");
    assert_eq!(idle["new_clusters"], 0, "{idle}");

    // New duplicate pair appears: --force scans now and raises an alert.
    let second = doc_bytes(2, 150_000);
    write(&root.join("new_a.bin"), &second);
    write(&root.join("new_b.bin"), &second);
    let found = ok_json(
        &vault,
        &[
            "--json",
            "duplicates",
            "monitor",
            "--force",
            "--now-ms",
            "2000000",
        ],
        "monitor new cluster",
    );
    assert_eq!(found["due"], true, "{found}");
    assert_eq!(found["ran"], true, "{found}");
    assert_eq!(found["first_run"], false, "{found}");
    assert_eq!(found["clusters"], 2, "{found}");
    assert_eq!(found["new_clusters"], 1, "{found}");
    assert_eq!(found["new_cluster_keys"].as_array().map(Vec::len), Some(1));
    assert_eq!(found["bytes_reclaimable"], 270_000, "{found}");
    assert_eq!(found["now_ms"], 2_000_000, "{found}");
    let alerts = limnium_core::notify::load_alerts(&vault);
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(
        alerts[0].kind,
        limnium_core::notify::AlertKind::DuplicatesFound
    );
    assert_eq!(alerts[0].ts_ms, 2_000_000);
    assert_eq!(alerts[0].details["new_clusters"], 1);
    assert_eq!(alerts[0].details["bytes_reclaimable"], 270_000);
    assert!(
        alerts[0].message.contains("1 new duplicate cluster"),
        "{}",
        alerts[0].message
    );
    assert!(
        !alerts[0].message.contains(&root.display().to_string()),
        "paths must not leak: {}",
        alerts[0].message
    );
    let state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state_file).expect("state")).expect("state json");
    assert_eq!(state["known_clusters"].as_array().map(Vec::len), Some(2));
    assert_eq!(state["last_run_ms"], 2_000_000, "{state}");

    // Text output is deterministic and contains the summary fields.
    let text = ok_text(
        &vault,
        &["duplicates", "monitor", "--force", "--now-ms", "2060000"],
        "monitor text",
    );
    assert!(text.contains("duplicates monitor: scanned"), "text: {text}");
    assert!(text.contains("2 cluster(s)"), "text: {text}");
    assert!(text.contains("0 new"), "text: {text}");
    // Forced steady run sees no new cluster and raises no second alert.
    assert_eq!(limnium_core::notify::load_alerts(&vault).len(), 1);

    // Never deletes: every file still exists with its bytes.
    assert_eq!(fs::read(root.join("a.bin")).expect("a"), first);
    assert_eq!(fs::read(root.join("sub/b.bin")).expect("b"), first);
    assert_eq!(fs::read(root.join("new_a.bin")).expect("new a"), second);
    assert_eq!(fs::read(root.join("new_b.bin")).expect("new b"), second);
}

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
#[test]
#[allow(clippy::too_many_lines)]
fn cli_daemon_schedule_and_monitor_ipc_parity() {
    use std::time::{Duration, Instant};

    let work = Work::new("daemon");
    let vault = work.join("vault");
    let src = work.join("src");
    let mon = work.join("mon");
    let bytes = doc_bytes(7, 80_000);
    write(&src.join("data.bin"), &doc_bytes(8, 20_000));
    write(&mon.join("a.bin"), &bytes);
    assert_ok(&run_bin(&vault, &["init"]), "init");

    let mut daemon = DaemonGuard(
        Command::new(env!("CARGO_BIN_EXE_limniumd"))
            .args([
                "--vault",
                path_str(&vault),
                "--source",
                path_str(&src),
                "--rpo",
                "3600",
            ])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn limniumd"),
    );
    let socket = limnium_cli::ipc::socket_path(&vault);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(100));
    }

    // CLI schedule flags over daemon IPC configure the monitor and
    // persist to daemon.json.
    let configured = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "schedule",
            "--duplicates-monitor",
            "24h",
            "--duplicates-path",
            path_str(&mon),
            "--duplicates-min-size",
            "1KB",
            "--duplicates-max-files",
            "100",
        ],
        "daemon schedule monitor",
    );
    let monitor = &configured["duplicates_monitor"];
    assert_eq!(monitor["enabled"], true, "{configured}");
    assert_eq!(monitor["interval_secs"], 86_400, "{configured}");
    assert_eq!(monitor["min_file_size"], 1_000, "{configured}");
    assert_eq!(monitor["max_files"], 100, "{configured}");
    let expected_mon = fs::canonicalize(&mon).expect("canonical mon");
    assert_eq!(
        monitor["paths"][0].as_str(),
        Some(expected_mon.to_string_lossy().as_ref()),
        "{configured}"
    );
    let listed = ok_json(
        &vault,
        &["--daemon", "--json", "schedule", "--list"],
        "daemon schedule list",
    );
    assert_eq!(listed["duplicates_monitor"], *monitor, "{listed}");
    let on_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"))
            .expect("daemon json");
    assert_eq!(on_disk["duplicates_monitor"], *monitor, "{on_disk}");

    // The daemon schedule loop records the silent baseline on its own
    // (injectable-free wall clock; the monitor was just enabled so the
    // first tick is due immediately).
    let state_path = vault.join("duplicates-monitor.json");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(text) = fs::read_to_string(&state_path) {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                if value["last_run_ms"].is_u64() {
                    assert_eq!(value["last_summary"]["clusters"], 0, "{value}");
                    break;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "daemon schedule loop never ran the monitor baseline"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // Status exposes the monitor config + last state.
    let status = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Status)
        .expect("status")
        .result
        .expect("status result");
    assert_eq!(status["duplicates_monitor"]["enabled"], true, "{status}");
    assert_eq!(status["duplicates_monitor"]["interval_secs"], 86_400);
    assert!(
        status["duplicates_monitor"]["last_summary"]["clusters"].is_u64(),
        "{status}"
    );

    // A new duplicate file appears; the --daemon one-shot --force tick
    // scans now and raises a duplicates_found alert.
    write(&mon.join("b.bin"), &bytes);
    let found = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "duplicates",
            "monitor",
            "--force",
            "--now-ms",
            "5000000",
        ],
        "daemon monitor forced",
    );
    assert_eq!(found["due"], true, "{found}");
    assert_eq!(found["ran"], true, "{found}");
    assert_eq!(found["first_run"], false, "{found}");
    assert_eq!(found["clusters"], 1, "{found}");
    assert_eq!(found["new_clusters"], 1, "{found}");
    assert_eq!(found["bytes_reclaimable"], 80_000, "{found}");
    let alerts = limnium_core::notify::load_alerts(&vault);
    let alert = alerts
        .iter()
        .find(|record| record.kind == limnium_core::notify::AlertKind::DuplicatesFound)
        .expect("duplicates_found alert recorded");
    assert_eq!(alert.details["new_clusters"], 1, "{alert:?}");
    assert_eq!(alert.details["new_exact_clusters"], 1, "{alert:?}");
    assert_eq!(alert.details["scanned_files"], 2, "{alert:?}");
    assert!(
        alert.message.contains("1 new duplicate cluster"),
        "{}",
        alert.message
    );
    assert!(
        !alert.message.contains('/'),
        "paths must be redacted in alerts: {}",
        alert.message
    );
    // IPC due/idle parity: with last_run at 5_000_000 the next tick a
    // second later is not due; the direct request shape is serde-defaulted.
    let idle = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::DuplicatesMonitorRun {
            force: false,
            now_ms: Some(5_000_001),
        },
    )
    .expect("due request");
    assert!(idle.ok, "{idle:?}");
    let idle = idle.result.expect("idle result");
    assert_eq!(idle["due"], false, "{idle}");
    assert_eq!(idle["ran"], false, "{idle}");

    // The daemon never deleted anything.
    assert_eq!(fs::read(mon.join("a.bin")).expect("a"), bytes);
    assert_eq!(fs::read(mon.join("b.bin")).expect("b"), bytes);

    // CLI --daemon disable round-trips and is reflected by Schedule.
    let off = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "schedule",
            "--duplicates-monitor",
            "off",
        ],
        "daemon schedule disable",
    );
    assert_eq!(off["duplicates_monitor"]["enabled"], false, "{off}");
    let schedule = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Schedule)
        .expect("schedule")
        .result
        .expect("schedule result");
    assert_eq!(schedule["duplicates_monitor"]["enabled"], false);
    let refused = run_bin(
        &vault,
        &["--daemon", "--json", "duplicates", "monitor", "--force"],
    );
    assert!(!refused.status.success(), "disabled monitor must fail");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("duplicates monitor is disabled"),
        "stderr: {}",
        String::from_utf8_lossy(&refused.stderr)
    );

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = daemon.0.wait();
}
