//! CLI acceptance for `limnium copy` (#245): direct and `--daemon`
//! cross-vault snapshot copy with dry-run, JSON, selectors, and
//! byte-identical restore.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limn-cp-{}-{name}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn run(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .env_remove("LIMNIUM_LOCALE")
        .output()
        .expect("spawn limnium")
}

fn assert_ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "did not print JSON ({error}): {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn build_source(work: &Path) -> (PathBuf, PathBuf) {
    let src = work.join("src");
    let source = work.join("source-vault");
    fs::create_dir_all(&src).expect("src dir");
    fs::write(src.join("shared.bin"), pattern(180_000, 31)).expect("shared");
    fs::write(src.join("edit.bin"), pattern(140_000, 37)).expect("edit");
    let opts = SnapshotOptions {
        avg_chunk_size: Some(64_000),
        ..SnapshotOptions::default()
    };
    let mut vault = Vault::open(&source).expect("open source");
    vault.snapshot(&src, "day1", &opts).expect("snapshot 1");
    let mut edited = fs::read(src.join("edit.bin")).expect("edit read");
    let tail = edited.len() - 4096;
    edited[tail..].copy_from_slice(&pattern(4096, 41));
    fs::write(src.join("edit.bin"), &edited).expect("edit write");
    fs::write(src.join("extra.bin"), pattern(120_000, 43)).expect("extra");
    vault.snapshot(&src, "day2", &opts).expect("snapshot 2");
    vault.checkpoint().expect("checkpoint");
    (source, src)
}

fn empty_vault(dir: &Path) {
    let vault = Vault::open(dir).expect("init empty vault");
    drop(vault);
}

fn restore_files(vault_dir: &Path, seq: u64, dest: &Path) -> Vec<(String, Vec<u8>)> {
    let mut vault = Vault::open(vault_dir).expect("open vault for restore");
    vault.restore(seq, None, dest, false).expect("restore");
    let mut out = Vec::new();
    for entry in fs::read_dir(dest).expect("restore dir") {
        let entry = entry.expect("entry");
        out.push((
            entry.file_name().to_string_lossy().to_string(),
            fs::read(entry.path()).expect("restored file"),
        ));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn original_files(src: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(src).expect("src dir") {
        let entry = entry.expect("entry");
        out.push((
            entry.file_name().to_string_lossy().to_string(),
            fs::read(entry.path()).expect("source file"),
        ));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn copy_cli_dry_run_json_repeat_selector_and_restore() {
    let work = workdir("direct");
    let _guard = Guard(work.clone());
    let (source, src) = build_source(&work);
    let source_text = source.to_str().expect("utf8");

    // Dry-run: reports projected bytes/cost and leaves the target untouched.
    let target = work.join("target");
    empty_vault(&target);
    let target_text = target.to_str().expect("utf8");
    let dry = json(&run(
        &[
            "copy",
            "--from-vault",
            source_text,
            "--to",
            target_text,
            "--dry-run",
            "--json",
        ],
        &target,
    ));
    assert_eq!(dry["dry_run"], true, "{dry}");
    assert_eq!(dry["snapshots_total"], 2);
    assert_eq!(dry["snapshots_copied"], 2);
    assert_eq!(dry["snapshots_skipped"], 0);
    assert!(dry["bytes_transferred"].as_u64().expect("bytes") > 0);
    assert!(dry["target_monthly_usd"].as_f64().expect("cost") > 0.0);
    assert_eq!(dry["snapshots"][0]["action"], "would-copy");
    assert_eq!(dry["snapshots"][1]["action"], "would-copy");
    assert!(Vault::open(&target).expect("target").snapshots().is_empty());

    // Apply: both snapshots land with target sequence numbers 1 and 2.
    let applied = json(&run(
        &[
            "copy",
            "--from-vault",
            source_text,
            "--to",
            target_text,
            "--json",
        ],
        &target,
    ));
    assert_eq!(applied["dry_run"], false, "{applied}");
    assert_eq!(applied["snapshots_copied"], 2);
    assert_eq!(applied["snapshots"][0]["action"], "copied");
    assert_eq!(applied["snapshots"][0]["target_seq"], 1);
    assert_eq!(applied["snapshots"][1]["target_seq"], 2);
    assert_eq!(applied["bytes_transferred"], dry["bytes_transferred"]);
    assert_eq!(applied["target_monthly_usd"], dry["target_monthly_usd"]);

    let target_vault = Vault::open(&target).expect("open target");
    assert_eq!(target_vault.snapshots().len(), 2);
    assert_eq!(
        target_vault.manifest_bytes(2).expect("verified manifest"),
        source_vault_manifest(&source, 2)
    );
    drop(target_vault);
    let restored = restore_files(&target, 2, &work.join("restore-target"));
    assert_eq!(restored, original_files(&src));

    // Repeat is idempotent: zero bytes, no duplicate snapshot.
    let repeat = json(&run(
        &[
            "copy",
            "--from-vault",
            source_text,
            "--to",
            target_text,
            "--json",
        ],
        &target,
    ));
    assert_eq!(repeat["snapshots_copied"], 0, "{repeat}");
    assert_eq!(repeat["snapshots_skipped"], 2);
    assert_eq!(repeat["bytes_transferred"], 0);
    assert_eq!(repeat["snapshots"][0]["action"], "already-present");
    assert_eq!(
        Vault::open(&target)
            .expect("reopen target")
            .snapshots()
            .len(),
        2
    );

    // `--snapshot latest` copies only the latest source snapshot.
    let latest_target = work.join("latest-target");
    empty_vault(&latest_target);
    let latest = json(&run(
        &[
            "copy",
            "--from-vault",
            source_text,
            "--to",
            latest_target.to_str().expect("utf8"),
            "--snapshot",
            "latest",
            "--json",
        ],
        &latest_target,
    ));
    assert_eq!(latest["snapshots_total"], 1, "{latest}");
    assert_eq!(latest["snapshots"][0]["source_seq"], 2);
    assert_eq!(latest["snapshots"][0]["target_seq"], 1);
    assert_eq!(latest["snapshots"][0]["action"], "copied");

    // Human output (no --json).
    let human_target = work.join("human-target");
    empty_vault(&human_target);
    let out = run(
        &[
            "copy",
            "--from-vault",
            source_text,
            "--to",
            human_target.to_str().expect("utf8"),
            "--snapshot",
            "1",
        ],
        &human_target,
    );
    assert_ok(&out, "human copy");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("copy:"), "{text}");
    assert!(text.contains("copied"), "{text}");
    assert!(text.contains("#1 → #1"), "{text}");

    // Clear failures: same vault, and a non-vault target.
    let same = run(
        &[
            "copy",
            "--from-vault",
            source_text,
            "--to",
            source_text,
            "--json",
        ],
        &source,
    );
    assert!(!same.status.success());
    let same_text = format!(
        "{}{}",
        String::from_utf8_lossy(&same.stdout),
        String::from_utf8_lossy(&same.stderr)
    );
    assert!(same_text.contains("same directory"), "{same_text}");

    let missing = work.join("missing-vault");
    let not_vault = run(
        &[
            "copy",
            "--from-vault",
            source_text,
            "--to",
            missing.to_str().expect("utf8"),
            "--json",
        ],
        &target,
    );
    assert!(!not_vault.status.success());
    let not_vault_text = format!(
        "{}{}",
        String::from_utf8_lossy(&not_vault.stdout),
        String::from_utf8_lossy(&not_vault.stderr)
    );
    assert!(
        not_vault_text.contains("not a Limnium vault"),
        "{not_vault_text}"
    );
}

fn source_vault_manifest(source: &Path, seq: u64) -> Vec<u8> {
    let vault = Vault::open(source).expect("open source");
    vault.manifest_bytes(seq).expect("source manifest")
}

#[cfg(unix)]
struct ChildGuard(std::process::Child);

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn copy_cli_daemon_ipc_replicates_into_daemon_and_other_vaults() {
    use std::time::{Duration, Instant};

    let work = workdir("daemon");
    let _guard = Guard(work.clone());
    let (source, src) = build_source(&work);
    let source_text = source.to_str().expect("utf8");
    let daemon_vault = work.join("dv");
    empty_vault(&daemon_vault);
    let tiny_src = work.join("tiny-src");
    fs::create_dir_all(&tiny_src).expect("tiny src");
    fs::write(tiny_src.join("hello.txt"), b"daemon startup snapshot").expect("tiny file");
    // Pause the scheduled cycle (manual IPC requests such as Copy still
    // run) so the daemon's own startup snapshot cannot race the copy.
    fs::write(
        daemon_vault.join("daemon.json"),
        serde_json::to_vec(&serde_json::json!({"paused": true})).expect("daemon config"),
    )
    .expect("daemon.json");

    let daemon_log = work.join("daemon.log");
    let daemon_log_file = fs::File::create(&daemon_log).expect("daemon log file");
    let child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args([
            "--vault",
            daemon_vault.to_str().expect("utf8"),
            "--source",
            tiny_src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(daemon_log_file))
        .spawn()
        .expect("spawn limniumd");
    let mut daemon = ChildGuard(child);
    let deadline = Instant::now() + Duration::from_secs(30);
    let socket = limnium_cli::ipc::socket_path(&daemon_vault);
    while !socket.exists() {
        assert!(
            Instant::now() < deadline,
            "daemon never opened its socket; log: {}",
            fs::read_to_string(&daemon_log).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    loop {
        if limnium_cli::ipc::call(&daemon_vault, &limnium_cli::ipc::Request::Ping)
            .is_ok_and(|reply| reply.ok)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon never answered IPC; log: {}",
            fs::read_to_string(&daemon_log).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let snapshot_count = || -> usize {
        let reply = limnium_cli::ipc::call(&daemon_vault, &limnium_cli::ipc::Request::Snapshots)
            .unwrap_or_else(|error| {
                panic!(
                    "daemon snapshots: {error}; log: {}",
                    fs::read_to_string(&daemon_log).unwrap_or_default()
                )
            });
        assert!(reply.ok, "snapshots reply: {:?}", reply.error);
        reply
            .result
            .as_ref()
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len)
    };
    assert_eq!(
        snapshot_count(),
        0,
        "paused schedule must not take a startup snapshot"
    );

    // Target == daemon vault: the daemon applies through its resident
    // vault handle (it owns the exclusive vault lock).
    let daemon_report = json(&run(
        &[
            "--daemon",
            "copy",
            "--from-vault",
            source_text,
            "--to",
            daemon_vault.to_str().expect("utf8"),
            "--json",
        ],
        &daemon_vault,
    ));
    assert_eq!(daemon_report["snapshots_copied"], 2, "{daemon_report}");
    assert_eq!(daemon_report["snapshots_skipped"], 0, "{daemon_report}");
    assert_eq!(snapshot_count(), 2, "2 copied snapshots");

    // Target != daemon vault: the daemon opens that vault exclusively.
    let other_target = work.join("other-target");
    empty_vault(&other_target);
    let report = json(&run(
        &[
            "--daemon",
            "copy",
            "--from-vault",
            source_text,
            "--to",
            other_target.to_str().expect("utf8"),
            "--snapshot",
            "latest",
            "--json",
        ],
        &daemon_vault,
    ));
    assert_eq!(report["snapshots_total"], 1, "{report}");
    assert_eq!(report["snapshots_copied"], 1);
    let other = Vault::open(&other_target).expect("open other target");
    assert_eq!(other.snapshots().len(), 1);
    drop(other);
    let restored = restore_files(&other_target, 1, &work.join("daemon-restore"));
    assert_eq!(restored, original_files(&src));

    let _ = limnium_cli::ipc::call(&daemon_vault, &limnium_cli::ipc::Request::Shutdown);
    while socket.exists() {
        assert!(Instant::now() < deadline, "daemon never removed its socket");
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = daemon.0.wait();

    // The daemon-owned vault is usable offline with both copied rows.
    let daemon_vault_entries = Vault::open(&daemon_vault)
        .expect("open daemon vault offline")
        .snapshots()
        .to_vec();
    assert_eq!(daemon_vault_entries.len(), 2);
    for copied in daemon_report["snapshots"].as_array().into_iter().flatten() {
        let root = copied["root"].as_str().expect("copied root");
        assert!(
            daemon_vault_entries.iter().any(|entry| entry.root == root),
            "copied root {root} missing from daemon vault catalog"
        );
    }
}
