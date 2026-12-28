//! Continuous encrypted sync configuration and daemon trigger wiring
//! (#94): `limnium schedule --continuous` config round-trip (direct and
//! over daemon IPC), plus the `--features watch` journal-driven
//! debounce snapshot end-to-end.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limn-cc-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_raw(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
    let out = run_raw(args, vault);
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

#[test]
fn schedule_continuous_cli_roundtrip() {
    let work = workdir("config");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    run_bin(&["init"], &vault);
    run_bin(
        &["schedule", "--source", src.to_str().expect("utf8")],
        &vault,
    );

    // Off by default.
    let show = json(&run_bin(&["schedule", "--list", "--json"], &vault));
    assert_eq!(show["continuous"]["enabled"], false);

    // Enable with a 30 s debounce window.
    let out = run_bin(&["schedule", "--continuous", "30", "--json"], &vault);
    let value = json(&out);
    assert_eq!(value["continuous"]["enabled"], true);
    assert_eq!(value["continuous"]["debounce_secs"], 30);
    assert_eq!(value["continuous"]["max_delay_secs"], 120);
    assert_eq!(value["continuous"]["min_interval_secs"], 30);
    let on_disk: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(on_disk["continuous"]["debounce_secs"], 30);

    // Persisted and shown in human output.
    let show = json(&run_bin(&["schedule", "--list", "--json"], &vault));
    assert_eq!(show["continuous"], value["continuous"]);
    let human = run_bin(&["schedule", "--list"], &vault);
    let text = String::from_utf8_lossy(human.stdout.as_slice());
    assert!(text.contains("continuous sync: enabled"), "{text}");
    assert!(text.contains("debounce 30 s"), "{text}");

    // RPO literals work too; `off` disables.
    let out = run_bin(&["schedule", "--continuous", "1m", "--json"], &vault);
    assert_eq!(json(&out)["continuous"]["debounce_secs"], 60);
    let out = run_bin(&["schedule", "--continuous", "off", "--json"], &vault);
    assert_eq!(json(&out)["continuous"]["enabled"], false);

    // Invalid values fail without touching the config.
    let bad = run_raw(&["schedule", "--continuous", "soon"], &vault);
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(bad.stderr.as_slice());
    assert!(stderr.contains("invalid"), "{stderr}");
}

#[cfg(unix)]
mod unix_daemon {
    use super::*;
    use std::time::{Duration, Instant};

    fn spawn_daemon(vault: &Path) -> (std::process::Child, PathBuf) {
        let child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
            .args(["--vault", vault.to_str().expect("utf8")])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn limniumd");
        let socket = limnium_cli::ipc::socket_path(vault);
        let deadline = Instant::now() + Duration::from_secs(20);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "daemon never opened its socket");
            std::thread::sleep(Duration::from_millis(100));
        }
        (child, socket)
    }

    fn shutdown(vault: &Path, socket: &Path, mut child: std::process::Child) {
        let _ = limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Shutdown);
        let deadline = Instant::now() + Duration::from_secs(30);
        while socket.exists() {
            assert!(Instant::now() < deadline, "daemon never removed its socket");
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.wait();
    }

    fn snapshot_count(vault: &Path) -> usize {
        limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Snapshots)
            .ok()
            .and_then(|reply| reply.result)
            .and_then(|value| value.as_array().map(Vec::len))
            .unwrap_or(0)
    }

    #[test]
    fn schedule_continuous_roundtrips_over_daemon_ipc() {
        let work = workdir("ipc");
        let _guard = DirGuard(work.clone());
        let vault = work.join("vault");
        let src = work.join("src");
        std::fs::create_dir_all(&src).expect("src");
        run_bin(&["init"], &vault);
        run_bin(
            &[
                "schedule",
                "--source",
                src.to_str().expect("utf8"),
                "--rpo",
                "3600",
            ],
            &vault,
        );
        let (child, socket) = spawn_daemon(&vault);
        let ping = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Ping).expect("ping");
        assert!(ping.ok, "{ping:?}");

        // Raw ScheduleSet request with continuous config.
        let enabled = limnium_core::continuous::ContinuousSyncConfig::from_secs(15);
        let reply = limnium_cli::ipc::call(
            &vault,
            &limnium_cli::ipc::Request::ScheduleSet {
                rpo_secs: None,
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: Some(enabled.clone()),
                duplicates_monitor: None,
                exclusions: None,
                hooks: None,
                export: None,
            },
        )
        .expect("schedule set");
        assert!(reply.ok, "{reply:?}");
        let result = reply.result.expect("result");
        assert_eq!(result["continuous"]["enabled"], true);
        assert_eq!(result["continuous"]["debounce_secs"], 15);

        // CLI twin through daemon IPC disables it, and the config persists.
        let out = run_bin(
            &["--daemon", "schedule", "--continuous", "off", "--json"],
            &vault,
        );
        let value = json(&out);
        assert_eq!(value["continuous"]["enabled"], false);
        let schedule =
            limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Schedule).expect("schedule");
        assert_eq!(
            schedule.result.expect("schedule result")["continuous"]["enabled"],
            false
        );
        shutdown(&vault, &socket, child);
    }

    #[cfg(feature = "watch")]
    #[test]
    fn continuous_sync_snapshots_after_watched_change() {
        let work = workdir("watch");
        let _guard = DirGuard(work.clone());
        let vault = work.join("vault");
        let src = work.join("src");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("initial.txt"), b"initial").expect("initial");
        run_bin(&["init"], &vault);
        run_bin(
            &[
                "schedule",
                "--source",
                src.to_str().expect("utf8"),
                "--rpo",
                "3600",
                "--continuous",
                "1",
            ],
            &vault,
        );
        // Keep the schedule running regardless of host power state so
        // the test exercises the debounce trigger on battery too.
        let config_path = vault.join("daemon.json");
        let mut config: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&config_path).expect("daemon.json"))
                .expect("daemon json");
        config["power_policy"] = serde_json::Value::String("always".to_string());
        std::fs::write(
            &config_path,
            serde_json::to_string_pretty(&config).expect("json"),
        )
        .expect("write daemon.json");
        // Continuous sync starts the watchers automatically on a
        // `watch`-feature build; no `--watch` flag is needed.
        let (child, socket) = spawn_daemon(&vault);

        let deadline = Instant::now() + Duration::from_secs(120);
        while snapshot_count(&vault) < 1 {
            assert!(Instant::now() < deadline, "initial snapshot never landed");
            std::thread::sleep(Duration::from_millis(100));
        }

        let base = snapshot_count(&vault);

        // Write a file: the watcher records it in the journal and the
        // debounce window triggers a snapshot without the RPO timer.
        let body: Vec<u8> = (0..40_000).map(|i| ((i * 29 + 11) % 251) as u8).collect();
        std::fs::write(src.join("watched.bin"), &body).expect("write watched");
        while snapshot_count(&vault) <= base {
            assert!(
                Instant::now() < deadline,
                "continuous sync never snapshotted the watched change"
            );
            std::thread::sleep(Duration::from_millis(100));
        }

        // The debounce-triggered snapshot captured the new file.
        let snapshots = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Snapshots)
            .expect("snapshots")
            .result
            .expect("snapshot list");
        let latest = snapshots
            .as_array()
            .and_then(|list| list.last())
            .and_then(|entry| entry["seq"].as_u64())
            .expect("latest snapshot seq");
        assert!(latest >= 2, "{snapshots}");
        let restored = work.join("restored");
        let reply = limnium_cli::ipc::call(
            &vault,
            &limnium_cli::ipc::Request::Restore {
                seq: latest,
                path: None,
                to: restored.to_string_lossy().to_string(),
                overwrite: true,
                fidelity: None,
            },
        )
        .expect("restore request");
        assert!(reply.ok, "{reply:?}");
        assert_eq!(
            std::fs::read(restored.join("watched.bin")).expect("restored watched file"),
            body
        );
        shutdown(&vault, &socket, child);
    }
}
