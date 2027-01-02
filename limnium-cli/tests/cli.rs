//! End-to-end CLI and daemon behavior — the whole product journey:
//! init → backup → incremental backup → snapshots → restore → verify
//! → prune, and a live `limniumd` driven over its IPC socket.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-test-{}-{name}-{n}",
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

fn run_bin(args: &[&str], vault: &Path, cwd: Option<&Path>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.args(args).env("LIMNIUM_VAULT", vault);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out = cmd.output().expect("spawn limnium");
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}): {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + seed as usize * 7 + 3) % 251) as u8)
        .collect()
}

#[test]
fn cli_full_journey() {
    let work = workdir("journey");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");

    let big = payload(400_000, 1);
    std::fs::write(src.join("photo.bin"), &big).expect("write");

    // init (idempotent — open creates the layout).
    run_bin(&["init"], &vault, None);

    // First backup.
    run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "day1",
            "--chunk-kb",
            "64",
        ],
        &vault,
        None,
    );

    // Unchanged second backup — the incremental engine at work.
    run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "day2",
            "--chunk-kb",
            "64",
        ],
        &vault,
        None,
    );

    // Change + add, third backup.
    let mut big2 = big.clone();
    let edit_at = big2.len() - 4_096;
    big2[edit_at..].copy_from_slice(&[0xCD; 4_096]);
    std::fs::write(src.join("photo.bin"), &big2).expect("write");
    std::fs::write(src.join("notes.md"), b"hello notes").expect("write");
    run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "day3",
            "--chunk-kb",
            "64",
        ],
        &vault,
        None,
    );

    // snapshots lists all three.
    let out = run_bin(&["snapshots"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains("day1"), "snapshots must list day1: {text}");
    assert!(text.contains("day3"), "snapshots must list day3: {text}");

    // status prints the reduction figure.
    let out = run_bin(&["status"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains("×"), "status must show a reduction: {text}");

    restore_verify_prune(&work, &vault, &big, &big2);
}

fn restore_verify_prune(work: &Path, vault: &Path, big: &[u8], big2: &[u8]) {
    // restore snapshot 1 and compare byte-for-byte.
    let restore_dir = work.join("restored");
    std::fs::create_dir_all(&restore_dir).expect("dest");
    run_bin(
        &["restore", "1", "--to", restore_dir.to_str().expect("utf8")],
        vault,
        None,
    );
    assert_eq!(
        std::fs::read(restore_dir.join("photo.bin")).expect("restored"),
        big
    );

    // restore snapshot 3.
    let restore3 = work.join("restored3");
    std::fs::create_dir_all(&restore3).expect("dest");
    run_bin(
        &["restore", "3", "--to", restore3.to_str().expect("utf8")],
        vault,
        None,
    );
    assert_eq!(
        std::fs::read(restore3.join("photo.bin")).expect("restored3"),
        big2
    );
    assert_eq!(
        std::fs::read(restore3.join("notes.md")).expect("restored3 notes"),
        b"hello notes"
    );

    // verify is clean.
    let out = run_bin(&["verify"], vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains("0 failed"), "verify must be clean: {text}");

    // Frame-level audit: explicit about non-seekable drops (never silent).
    let out = run_bin(&["verify", "--frames", "--json"], vault, None);
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("frame verify json");
    assert!(
        value["failed_frames"].as_array().is_some_and(Vec::is_empty),
        "frame verify failed: {value}"
    );
    assert!(
        value["drops_audited"].as_u64().unwrap_or(0) + value["not_auditable"].as_u64().unwrap_or(0)
            >= 1,
        "frame audit must account for sampled drops: {value}"
    );

    // prune keeps 1, reclaiming the older snapshots' data.
    let out = run_bin(&["prune", "--keep-latest", "1"], vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains("pruned 2"), "prune report: {text}");

    // after prune, restoring a dead snapshot fails loudly.
    let mut dead = Command::new(env!("CARGO_BIN_EXE_limnium"));
    dead.args(["restore", "1", "--to"])
        .arg(work.join("dead"))
        .env("LIMNIUM_VAULT", vault);
    let out = dead.output().expect("spawn");
    assert!(
        !out.status.success(),
        "restoring a pruned snapshot must fail"
    );

    // JSON output mode.
    let mut json_cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    json_cmd
        .args(["status", "--json"])
        .env("LIMNIUM_VAULT", vault);
    let out = json_cmd.output().expect("spawn");
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    let value: serde_json::Value = serde_json::from_str(text.trim()).expect("json status");
    assert_eq!(value["snapshots"], 1);
}

#[cfg(unix)]
#[test]
fn daemon_serves_ipc_and_schedules() {
    let work = workdir("daemon");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("data.bin"), payload(120_000, 6)).expect("write");

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_limniumd"));
    let mut child = daemon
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

    // Wait for the socket, then drive the daemon over IPC.
    let deadline = Instant::now() + Duration::from_secs(15);
    let socket = limnium_cli::ipc::socket_path(&vault);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(100));
    }
    // IPC access control is filesystem-based: the socket must be
    // owner-only regardless of the process umask.
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&socket)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "daemon IPC socket must be owner-only: {mode:o}"
        );
    }

    let ping = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Ping).expect("ping");
    assert!(ping.ok);

    // The daemon snapshots each source immediately on start. Status
    // stays responsive while that snapshot runs (cached counts plus
    // `in_progress`), so wait for the snapshot to land.
    let initial = loop {
        let status =
            limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Status).expect("status");
        assert!(status.ok);
        let count = status
            .result
            .as_ref()
            .and_then(|v| v["snapshots"].as_u64())
            .expect("snapshot count");
        if count >= 1 {
            break count;
        }
        assert!(
            Instant::now() < deadline,
            "daemon must snapshot on start, saw {count}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };

    // Request another backup, wait for it to land.
    let backup = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::Backup { exclusions: None },
    )
    .expect("backup request");
    assert!(backup.ok);
    let count = |reply: &limnium_cli::ipc::Reply| -> u64 {
        reply
            .result
            .as_ref()
            .and_then(|v| v.as_array())
            .map_or(0, Vec::len) as u64
    };
    while Instant::now() < deadline {
        let snapshots = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Snapshots)
            .expect("snapshots");
        if count(&snapshots) > initial {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let snapshots = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Snapshots)
        .expect("snapshots final");
    assert_eq!(
        count(&snapshots),
        initial + 1,
        "the requested backup must land"
    );

    assert_gui_ipc_screens(&work, &vault, &src, initial + 1);

    // Shutdown closes cleanly and removes the socket.
    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    while socket.exists() {
        assert!(Instant::now() < deadline, "daemon never removed its socket");
        std::thread::sleep(Duration::from_millis(100));
    }

    let _ = child.wait();
    // The vault the daemon built is directly usable offline.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.args(["snapshots"]).env("LIMNIUM_VAULT", vault);
    let out = cmd.output().expect("spawn");
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    // The daemon tags snapshots after the source directory name.
    assert!(text.contains("src"), "offline snapshots: {text}");
    assert!(text.lines().count() >= 3, "two snapshots listed: {text}");
}

/// The GUI's screens over IPC: tree, file versions, byte-exact restore.
#[cfg(unix)]
fn assert_gui_ipc_screens(work: &Path, vault: &Path, src: &Path, latest: u64) {
    assert_gui_tree(vault, latest);
    assert_gui_versions(vault);
    assert_gui_restore(work, vault, src, latest);
    assert_gui_consolidate(vault, latest);
    assert_gui_merge(work, vault);
    assert_gui_verify(vault);
    assert_gui_costs(vault);
    assert_gui_point_in_time_ipc(work, vault, src, latest);
}

/// The Costs backend (#59): daemon IPC serves per-tier bytes × price.
#[cfg(unix)]
fn assert_gui_costs(vault: &Path) {
    let costs =
        limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Costs).expect("costs over IPC");
    assert!(costs.ok, "costs over IPC: {costs:?}");
    let costs = costs.result.expect("costs result");
    assert!(
        costs["snapshot"].as_u64().is_some(),
        "costs report: {costs}"
    );
    let stored = costs["stored_bytes"].as_u64().unwrap_or(0);
    assert!(stored > 0, "stored bytes measured: {costs}");
    let tiers = costs["tiers"].as_array().expect("tiers");
    assert!(!tiers.is_empty(), "per-tier spend rows: {costs}");
    let tier_bytes: u64 = tiers.iter().map(|t| t["bytes"].as_u64().unwrap_or(0)).sum();
    assert_eq!(tier_bytes, stored, "tier bytes sum to stored bytes");
    assert_eq!(tiers[0]["provider"], "local", "default price config: local");
    assert!(
        costs["cold_restore_per_tb_usd"].as_f64().is_some(),
        "cold restore price present: {costs}"
    );
}

/// Point-in-time endpoints over IPC: ls, cat, diff, sync (#19).
#[cfg(unix)]
fn assert_gui_point_in_time_ipc(work: &Path, vault: &Path, src: &Path, latest: u64) {
    let ls = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::Ls {
            seq: latest,
            path: None,
        },
    )
    .expect("ls over IPC");
    assert!(ls.ok, "ls over IPC: {ls:?}");
    let ls = ls.result.expect("ls result");
    assert!(
        ls["entries"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["path"] == "data.bin")),
        "ls must list data.bin: {ls}"
    );

    let cat = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::Cat {
            seq: latest,
            path: "data.bin".to_string(),
        },
    )
    .expect("cat over IPC");
    assert!(cat.ok, "cat over IPC: {cat:?}");
    let cat = cat.result.expect("cat result");
    let decoded = limnium_cli::ipc::base64_decode(cat["data_b64"].as_str().expect("data_b64"))
        .expect("base64 decode");
    assert_eq!(
        decoded,
        std::fs::read(src.join("data.bin")).expect("source data"),
        "cat over IPC must be byte-exact"
    );

    let diff = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::Diff {
            from: latest - 1,
            to: latest,
            path: None,
        },
    )
    .expect("diff over IPC");
    assert!(diff.ok, "diff over IPC: {diff:?}");
    let diff = diff.result.expect("diff result");
    assert!(diff["entries"].is_array(), "{diff}");

    let sync_dest = work.join("ipc-sync");
    let restore = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::Restore {
            seq: latest - 1,
            path: None,
            to: sync_dest.to_string_lossy().to_string(),
            overwrite: true,
            fidelity: None,
        },
    )
    .expect("restore for sync");
    assert!(restore.ok, "restore for sync: {restore:?}");
    let sync = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::Sync {
            from: latest - 1,
            to: latest,
            dest: sync_dest.to_string_lossy().to_string(),
            delete: false,
        },
    )
    .expect("sync over IPC");
    assert!(sync.ok, "sync over IPC: {sync:?}");
    assert_eq!(
        std::fs::read(sync_dest.join("data.bin")).expect("synced data"),
        std::fs::read(src.join("data.bin")).expect("source data"),
        "sync must bring the destination to the target snapshot"
    );
}

#[cfg(unix)]
fn assert_gui_tree(vault: &Path, latest: u64) {
    let tree = limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Tree { seq: latest })
        .expect("tree");
    assert!(tree.ok);
    let tree = tree.result.expect("tree result");
    assert!(
        tree["children"].as_array().is_some_and(|c| !c.is_empty()),
        "tree must have children: {tree}"
    );
}

#[cfg(unix)]
fn assert_gui_versions(vault: &Path) {
    let versions = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::FileVersions {
            path: "data.bin".to_string(),
        },
    )
    .expect("versions");
    assert!(versions.ok);
    let versions = versions.result.expect("versions result");
    assert!(
        versions.as_array().is_some_and(|a| a.len() >= 2),
        "data.bin has been snapshotted at least twice: {versions}"
    );
}

#[cfg(unix)]
fn assert_gui_restore(work: &Path, vault: &Path, src: &Path, latest: u64) {
    let restore_dir = work.join("ipc-restored");
    std::fs::create_dir_all(&restore_dir).expect("dest");
    let restore = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::Restore {
            seq: latest,
            path: None,
            to: restore_dir.to_string_lossy().to_string(),
            overwrite: true,
            fidelity: None,
        },
    )
    .expect("restore");
    assert!(restore.ok, "restore over IPC: {restore:?}");
    assert_eq!(
        std::fs::read(restore_dir.join("data.bin")).expect("restored bytes"),
        std::fs::read(src.join("data.bin")).expect("source bytes"),
        "IPC restore must be byte-exact"
    );
}

#[cfg(unix)]
fn assert_gui_consolidate(vault: &Path, latest: u64) {
    let analyze = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::Analyze {
            seqs: Vec::new(),
            min_jaccard: 0.25,
            min_containment: 0.80,
            paths: Vec::new(),
            memory_budget_bytes: None,
        },
    )
    .expect("analyze");
    assert!(analyze.ok, "analyze over IPC: {analyze:?}");
    let analyze = analyze.result.expect("analyze result");
    assert_eq!(analyze["snapshots_scanned"], 2);
    assert_eq!(analyze["files_scanned"], 2);
    assert_eq!(analyze["near_clusters"].as_array().map_or(0, Vec::len), 0);

    let reconstruct = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::Reconstruct {
            recovered: latest,
            recovered_seqs: Vec::new(),
            oracles: vec![latest - 1],
            min_jaccard: 0.25,
            min_containment: 0.80,
            embedded_dates: true,
            paths: Vec::new(),
            memory_budget_bytes: None,
        },
    )
    .expect("reconstruct");
    assert!(reconstruct.ok, "reconstruct over IPC: {reconstruct:?}");
    let reconstruct = reconstruct.result.expect("reconstruct result");
    assert_eq!(reconstruct["recovered_seq"], latest);
    assert_eq!(
        reconstruct["matched_exact"].as_u64().unwrap_or(0),
        1,
        "data.bin matches across snapshots"
    );
    assert_eq!(
        reconstruct["entries"][0]["provenance"], "known",
        "provenance serializes kebab-case"
    );

    let listing = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::RestoreListing { seq: latest },
    )
    .expect("listing");
    assert!(listing.ok, "restore listing over IPC: {listing:?}");
    let listing = listing.result.expect("listing result");
    assert_eq!(listing["seq"], latest);
    let rows = listing["rows"].as_array().expect("rows");
    assert!(
        rows.iter().any(|r| r["path"] == "data.bin"),
        "listing must contain data.bin: {listing}"
    );
    let data_row = rows.iter().find(|r| r["path"] == "data.bin").expect("row");
    assert!(data_row["versions"].as_u64().unwrap_or(0) >= 2);
    assert_eq!(
        data_row["cold_bytes"].as_u64(),
        Some(0),
        "hot slabs carry no cold bytes: {data_row}"
    );
}

#[cfg(unix)]
fn assert_gui_merge(work: &Path, vault: &Path) {
    let merge_dir = work.join("ipc-merged");
    let merged = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::ConsolidateMerge {
            seqs: Vec::new(),
            policy: "newest-wins".to_string(),
            to: merge_dir.to_string_lossy().to_string(),
            min_jaccard: 0.25,
            min_containment: 0.80,
            reconstruct: None,
            reconstruct_seqs: Vec::new(),
            oracles: Vec::new(),
            embedded_dates: true,
            paths: Vec::new(),
            memory_budget_bytes: None,
            force: false,
        },
    )
    .expect("consolidate merge");
    assert!(merged.ok, "merge over IPC: {merged:?}");
    let merged = merged.result.expect("merge result");
    assert_eq!(merged["materialized_files"], 1);
    assert!(merge_dir.join(".limnium-merge-report.json").is_file());
    assert!(merge_dir.join("data.bin").is_file());
}

#[cfg(unix)]
fn assert_gui_verify(vault: &Path) {
    let verify = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::Verify {
            sample: Some(16),
            seed: 42,
            frames: false,
            scrub: None,
            percent: None,
            max_retrieval_gb: None,
            dry_run: false,
            repair: false,
        },
    )
    .expect("verify over IPC");
    assert!(verify.ok, "verify over IPC: {verify:?}");
    let verify = verify.result.expect("verify result");
    assert_eq!(verify["failed"], 0);
    assert!(verify["verified"].as_u64().unwrap_or(0) >= 1);

    let frames = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::Verify {
            sample: Some(16),
            seed: 42,
            frames: true,
            scrub: None,
            percent: None,
            max_retrieval_gb: None,
            dry_run: false,
            repair: false,
        },
    )
    .expect("frame verify over IPC");
    assert!(frames.ok, "frame verify over IPC: {frames:?}");
    let frames = frames.result.expect("frame verify result");
    assert_eq!(frames["failed_frames"].as_array().map(Vec::len), Some(0));
    assert!(
        frames["drops_audited"].as_u64().unwrap_or(0)
            + frames["not_auditable"].as_u64().unwrap_or(0)
            >= 1,
        "frame audit must account for the sampled drop: {frames:?}"
    );

    let status = limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Status)
        .expect("status after verify");
    let status = status.result.expect("status");
    assert_eq!(status["health"]["failed"], 0);
    assert!(status["health"]["last_verify_ms"].as_u64().unwrap_or(0) > 0);
    let coverage = status["coverage"].as_f64();
    assert!(
        coverage.is_some_and(|c| (0.0..=1.0).contains(&c)),
        "Status must carry accumulated coverage: {coverage:?}"
    );
}

/// The CLI as a daemon client: `--daemon` must drive the running daemon,
/// never fall through to a silent Ping.
#[cfg(unix)]
#[test]
fn cli_daemon_mode_maps_commands_to_ipc() {
    // Short name: the Unix socket path must stay under SUN_LEN on macOS.
    let work = workdir("dcli");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), payload(64_000, 4)).expect("write");

    run_bin(&["init"], &vault, None);
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--json"],
        &vault,
        None,
    );

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_limniumd"));
    let mut child = daemon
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
    let deadline = Instant::now() + Duration::from_secs(15);
    let socket = limnium_cli::ipc::socket_path(&vault);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(100));
    }

    // --daemon verify must hit the daemon's Verify endpoint.
    let out = run_bin(
        &["--daemon", "verify", "--sample", "8", "--json"],
        &vault,
        None,
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("daemon verify json");
    assert!(value["verified"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(value["failed"], 0);

    // --daemon verify --frames routes to the frame-audit path.
    let out = run_bin(
        &["--daemon", "verify", "--frames", "--sample", "8", "--json"],
        &vault,
        None,
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("daemon frame verify json");
    assert!(
        value["failed_frames"].as_array().is_some_and(Vec::is_empty),
        "daemon frame verify failed: {value}"
    );
    assert!(
        value["drops_audited"].as_u64().unwrap_or(0) + value["not_auditable"].as_u64().unwrap_or(0)
            >= 1,
        "frame audit must account for sampled drops: {value}"
    );

    // --daemon consolidate analyze must hit the daemon's Analyze endpoint.
    let out = run_bin(
        &["--daemon", "consolidate", "analyze", "--json"],
        &vault,
        None,
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("daemon analyze json");
    assert_eq!(value["snapshots_scanned"], 2);

    // --daemon costs must hit the daemon's Costs endpoint.
    let out = run_bin(&["--daemon", "costs", "--json"], &vault, None);
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("daemon costs json");
    assert!(value["stored_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(
        value["tiers"].as_array().is_some_and(|t| !t.is_empty()),
        "daemon costs rows: {value}"
    );

    // An unsupported command with --daemon fails loudly, never Pings.
    let bad = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(["--daemon", "prune", "--keep-latest", "1"])
        .env("LIMNIUM_VAULT", &vault)
        .output()
        .expect("spawn");
    assert!(!bad.status.success(), "--daemon prune must fail loudly");
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("no daemon endpoint"),
        "error must explain the fallback: {}",
        String::from_utf8_lossy(&bad.stderr)
    );

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = child.wait();
}

/// Windows: the daemon serves its named pipe and the CLI's `--daemon`
/// mode drives it (#55). Mirror of the Unix socket smoke tests — the
/// windows-latest CI leg is the authority for this path.
#[cfg(windows)]
#[test]
fn daemon_serves_named_pipe_and_cli_daemon_mode() {
    let work = workdir("windcli");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), payload(64_000, 4)).expect("write");

    run_bin(&["init"], &vault, None);
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--json"],
        &vault,
        None,
    );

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

    // Poll the pipe: there is no on-disk socket to wait for, so a
    // Ping is the readiness probe (EXE-slow CI gets 30 s).
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(reply) = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Ping) {
            assert!(reply.ok, "ping must succeed: {reply:?}");
            break;
        }
        assert!(Instant::now() < deadline, "daemon never opened its pipe");
        std::thread::sleep(Duration::from_millis(200));
    }

    // The daemon snapshots on start; wait for the snapshot to appear.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut latest = 0usize;
    while latest < 1 {
        assert!(Instant::now() < deadline, "daemon never snapshotted");
        let snapshots = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Snapshots)
            .expect("snapshots");
        latest = snapshots
            .result
            .and_then(|v| v.as_array().map(std::vec::Vec::len))
            .unwrap_or(0);
        if latest < 1 {
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    // The client binary drives the daemon over the pipe.
    let out = run_bin(&["--daemon", "status", "--json"], &vault, None);
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("daemon status json");
    assert_eq!(value["rpo_secs"], 3600);

    let out = run_bin(
        &["--daemon", "verify", "--sample", "8", "--json"],
        &vault,
        None,
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("daemon verify json");
    assert_eq!(value["failed"], 0);

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = child.wait();
}

/// SIGKILL the daemon mid-snapshot, repeatedly; the vault must stay
/// perfectly usable every time (crash-safe by construction, #25).
#[cfg(unix)]
#[test]
fn daemon_sigkill_mid_snapshot_leaves_usable_vault() {
    let work = workdir("sigkill");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    // Enough chunking work that a snapshot takes well over a second
    // in a debug build, so the kill lands mid-write.
    for (i, seed) in (0u8..8).enumerate() {
        std::fs::write(src.join(format!("data{i}.bin")), payload(5_000_000, seed)).expect("write");
    }

    // Baseline: a completed backup exists.
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--chunk-kb", "64"],
        &vault,
        None,
    );

    for round in 0u8..3 {
        // New work for this round's snapshot.
        std::fs::write(
            src.join(format!("data{round}.bin")),
            payload(5_000_000, 100 + round),
        )
        .expect("write");

        let mut child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
            .args([
                "--vault",
                vault.to_str().expect("utf8"),
                "--source",
                src.to_str().expect("utf8"),
                "--once",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn limniumd");
        std::thread::sleep(Duration::from_millis(300));
        child.kill().expect("SIGKILL the daemon");
        let _ = child.wait();

        // The vault opens, verifies clean, and completes the backup.
        run_bin(&["status"], &vault, None);
        run_bin(&["verify"], &vault, None);
        let out = run_bin(&["snapshots", "--json"], &vault, None);
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
                .expect("snapshot json");
        let count = value.as_array().map_or(0, Vec::len);
        // On fast runners the kill can land after the snapshot has
        // already committed; the invariant is the upper bound — at
        // most one daemon snapshot plus one recovery backup per round
        // — never the exact count.
        assert!(
            count <= 1 + (round as usize + 1) * 2,
            "round {round}: unexpected snapshot count {count}"
        );
        run_bin(
            &["backup", src.to_str().expect("utf8"), "--chunk-kb", "64"],
            &vault,
            None,
        );
        let out = run_bin(&["verify"], &vault, None);
        assert!(
            String::from_utf8_lossy(out.stdout.as_slice()).contains("0 failed"),
            "verify after recovery"
        );
    }

    assert_every_snapshot_restores(&work, &vault, &src);
}
/// Every committed snapshot restores; the latest matches the live tree.
#[cfg(unix)]
fn assert_every_snapshot_restores(work: &Path, vault: &Path, src: &Path) {
    // Every committed snapshot still restores byte-exact; the latest
    // matches the live tree.
    let snapshots: serde_json::Value = {
        let out = run_bin(&["snapshots", "--json"], vault, None);
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("snapshot json")
    };
    for (index, entry) in snapshots.as_array().expect("array").iter().enumerate() {
        let seq = entry["seq"].as_u64().expect("seq");
        let dest = work.join(format!("killr{index}"));
        run_bin(
            &[
                "restore",
                &seq.to_string(),
                "--to",
                dest.to_str().expect("utf8"),
            ],
            vault,
            None,
        );
        assert!(
            dest.join("data0.bin").is_file(),
            "snapshot {seq} must restore"
        );
    }
    let latest = work.join("latest");
    let last_seq = snapshots
        .as_array()
        .expect("array")
        .last()
        .and_then(|e| e["seq"].as_u64())
        .expect("last");
    run_bin(
        &[
            "restore",
            &last_seq.to_string(),
            "--to",
            latest.to_str().expect("utf8"),
        ],
        vault,
        None,
    );
    for i in 0..8 {
        assert_eq!(
            std::fs::read(latest.join(format!("data{i}.bin"))).expect("latest file"),
            std::fs::read(src.join(format!("data{i}.bin"))).expect("source file"),
            "latest snapshot must match the live tree"
        );
    }
}

#[test]
fn retention_policy_dry_run_and_apply() {
    let work = workdir("retention");
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");

    run_bin(&["init"], &vault, None);
    for round in 1..=4_u8 {
        std::fs::write(src.join("f.bin"), vec![round; 32 * 1024]).expect("write");
        run_bin(
            &["backup", src.to_str().expect("utf8"), "--chunk-kb", "64"],
            &vault,
            None,
        );
    }

    // Dry-run with keep-latest 1 + hold 2: preview reports #1,#3 to delete
    // and leaves the vault untouched.
    let out = run_bin(
        &[
            "prune",
            "--dry-run",
            "--keep-latest",
            "1",
            "--hold",
            "2",
            "--json",
        ],
        &vault,
        None,
    );
    let preview: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("preview json");
    let del: Vec<u64> = preview["delete"]
        .as_array()
        .expect("delete")
        .iter()
        .filter_map(|e| e["seq"].as_u64())
        .collect();
    assert_eq!(del, vec![1, 3]);

    // Persist policy via `limnium retention` and apply via `limnium prune`.
    run_bin(
        &["retention", "--keep-latest", "1", "--hold", "2"],
        &vault,
        None,
    );
    let out = run_bin(&["prune", "--json"], &vault, None);
    let report: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("prune json");
    assert_eq!(report["pruned_snapshots"], 2);

    let out = run_bin(&["snapshots", "--json"], &vault, None);
    let snaps: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("snaps json");
    let kept: Vec<u64> = snaps
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|e| e["seq"].as_u64())
        .collect();
    assert_eq!(kept, vec![2, 4]);
}

#[test]
fn consolidate_analyze_cli_reports_exact_and_near_dups() {
    let work = workdir("consolidate-cli");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let a = work.join("a");
    let b = work.join("b");
    std::fs::create_dir_all(&a).expect("a");
    std::fs::create_dir_all(&b).expect("b");

    let exact = payload(300_000, 3);
    std::fs::write(a.join("orig.bin"), &exact).expect("write");
    std::fs::write(b.join("recovered.bin"), &exact).expect("write");

    let base = payload(300_000, 9);
    let mut edited = base.clone();
    let tail = edited.len() - 4_096;
    edited[tail..].fill(0xFE);
    std::fs::write(a.join("doc.bin"), &base).expect("write");
    std::fs::write(b.join("doc_copy.bin"), &edited).expect("write");

    run_bin(&["init"], &vault, None);
    run_bin(
        &[
            "backup",
            a.to_str().expect("utf8"),
            "--tag",
            "macA",
            "--chunk-kb",
            "64",
        ],
        &vault,
        None,
    );
    run_bin(
        &[
            "backup",
            b.to_str().expect("utf8"),
            "--tag",
            "macB",
            "--chunk-kb",
            "64",
        ],
        &vault,
        None,
    );

    let out = run_bin(&["consolidate", "analyze", "--json"], &vault, None);
    let report: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("analyze json");
    assert_eq!(report["snapshots_scanned"], 2);
    assert_eq!(report["files_scanned"], 4);
    assert_eq!(report["exact_groups"].as_array().map_or(0, Vec::len), 1);
    assert_eq!(report["near_clusters"].as_array().map_or(0, Vec::len), 1);
}

/// Two-snapshot vault for the point-in-time CLI tests: snapshot 2 edits
/// `alpha.txt` and adds `sub/new.txt`, while `sub/big.bin` is unchanged.
fn build_pit_cli_vault(work: &Path) -> (PathBuf, PathBuf, Vec<u8>) {
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("sub")).expect("tree");
    std::fs::write(src.join("alpha.txt"), b"hello").expect("alpha");
    let big = payload(200_000, 2);
    std::fs::write(src.join("sub/big.bin"), &big).expect("big");
    run_bin(&["init"], &vault, None);
    run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "one",
            "--chunk-kb",
            "64",
        ],
        &vault,
        None,
    );
    std::fs::write(src.join("alpha.txt"), b"hello world").expect("alpha 2");
    std::fs::write(src.join("sub/new.txt"), b"new").expect("new");
    run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "two",
            "--chunk-kb",
            "64",
        ],
        &vault,
        None,
    );
    (vault, src, big)
}

#[test]
fn point_in_time_cli_ls_cat_and_diff() {
    let work = workdir("pit-cli");
    let _guard = BinGuard(work.clone());
    let (vault, _src, big) = build_pit_cli_vault(&work);

    // ls: root and subpath, JSON shape.
    let out = run_bin(&["ls", "1", "--json"], &vault, None);
    let listing: serde_json::Value = serde_json::from_slice(&out.stdout).expect("ls json");
    let paths: Vec<&str> = listing["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    assert_eq!(paths, vec!["alpha.txt", "sub"]);
    let out = run_bin(&["ls", "1", "--path", "sub", "--json"], &vault, None);
    let sub_listing: serde_json::Value = serde_json::from_slice(&out.stdout).expect("ls sub json");
    let sub_paths: Vec<&str> = sub_listing["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    assert_eq!(sub_paths, vec!["sub/big.bin"]);

    // cat: raw binary stdout, byte-exact.
    let cat = run_bin(&["cat", "1", "sub/big.bin"], &vault, None);
    assert_eq!(cat.stdout, big, "cat must emit the file's raw bytes");

    let out = run_bin(&["diff", "1", "2", "--json"], &vault, None);
    let diff: serde_json::Value = serde_json::from_slice(&out.stdout).expect("diff json");
    assert_eq!(diff["added"], 1, "{diff}");
    assert_eq!(diff["removed"], 0, "{diff}");
    assert_eq!(diff["changed"], 1, "{diff}");
    let entries = diff["entries"].as_array().expect("entries");
    assert!(
        entries
            .iter()
            .any(|entry| entry["path"] == "sub/new.txt" && entry["change"] == "added"),
        "{diff}"
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry["path"] == "alpha.txt" && entry["content_changed"] == true),
        "{diff}"
    );

    // versions: both revisions of alpha.txt in order, with size delta.
    let out = run_bin(&["versions", "alpha.txt", "--json"], &vault, None);
    let versions: serde_json::Value = serde_json::from_slice(&out.stdout).expect("versions json");
    let list = versions.as_array().expect("versions array");
    assert_eq!(list.len(), 2, "{versions}");
    assert_eq!(list[0]["seq"], 1);
    assert_eq!(list[1]["seq"], 2);
    assert_eq!(
        list[1]["delta_bytes"], 6,
        "hello (5 B) -> hello world (11 B): {versions}"
    );
    let out = run_bin(&["versions", "sub/big.bin"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains('#') && text.contains("recorded"), "{text}");
}

#[test]
fn point_in_time_cli_restore_fidelity_and_sync() {
    let work = workdir("pit-cli-sync");
    let _guard = BinGuard(work.clone());
    let (vault, _src, big) = build_pit_cli_vault(&work);

    // Restore old snapshot with a fidelity report, then delta-sync.
    let dest = work.join("sync-dest");
    let out = run_bin(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--fidelity",
            "report",
            "--json",
        ],
        &vault,
        None,
    );
    let restored: serde_json::Value = serde_json::from_slice(&out.stdout).expect("restore json");
    assert!(
        restored["fidelity"].is_object(),
        "fidelity report must be present: {restored}"
    );
    let expected_target = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "windows"
    };
    assert_eq!(restored["fidelity"]["target"], expected_target);

    let out = run_bin(
        &[
            "sync",
            "--from",
            "1",
            "--to",
            "2",
            dest.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        None,
    );
    let sync: serde_json::Value = serde_json::from_slice(&out.stdout).expect("sync json");
    assert_eq!(sync["files_written"], 2, "{sync}");
    assert_eq!(sync["bytes_written"], 14, "{sync}");
    assert_eq!(sync["files_skipped"], 1, "{sync}");
    assert_eq!(
        std::fs::read(dest.join("alpha.txt")).expect("alpha"),
        b"hello world"
    );
    assert_eq!(
        std::fs::read(dest.join("sub/new.txt")).expect("new"),
        b"new"
    );
    assert_eq!(std::fs::read(dest.join("sub/big.bin")).expect("big"), big);
}

#[test]
fn init_writes_vault_toml_idempotently_and_export_writes_bundle() {
    let work = workdir("sparse");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), payload(160_000, 5)).expect("write");

    run_bin(&["init"], &vault, None);
    let toml_path = vault.join("vault.toml");
    let text = std::fs::read_to_string(&toml_path).expect("vault.toml written");
    assert!(text.contains("band_target_bytes = 62914560"), "{text}");
    assert!(text.contains("locator_class = \"local\""), "{text}");
    assert!(text.contains("encryption_profile = \"none\""), "{text}");
    assert!(text.contains("hot_days = 7"), "{text}");

    run_bin(&["backup", src.to_str().expect("utf8")], &vault, None);
    // Idempotent: re-running init keeps an existing vault.toml untouched.
    run_bin(&["init"], &vault, None);
    assert_eq!(
        std::fs::read_to_string(&toml_path).expect("vault.toml"),
        text,
        "init must not rewrite an existing vault.toml"
    );

    // Existing vault without vault.toml: init writes the default and
    // preserves committed snapshots.
    std::fs::remove_file(&toml_path).expect("remove vault.toml");
    run_bin(&["init"], &vault, None);
    assert!(toml_path.is_file(), "init recreates a missing vault.toml");
    let out = run_bin(&["snapshots", "--json"], &vault, None);
    let snapshots: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("snapshots json");
    assert_eq!(snapshots.as_array().map_or(0, Vec::len), 1);

    // Export the vault as a sparsebundle-shaped bundle.
    let bundle = work.join("lake.sparsebundle");
    let out = run_bin(
        &[
            "export",
            "sparsebundle",
            "--out",
            bundle.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        None,
    );
    let report: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("export json");
    assert_eq!(report["slabs"].as_u64().unwrap_or(0), 1, "{report}");
    assert!(report["bands"].as_u64().unwrap_or(0) >= 1, "{report}");
    assert!(bundle.join("Info.plist").is_file());
    assert!(bundle.join("bands.json").is_file());
    assert!(bundle.join("token").is_file());
    assert!(bundle.join("bands").is_dir());
    // Exporting into a non-empty directory fails cleanly.
    let mut again = Command::new(env!("CARGO_BIN_EXE_limnium"));
    again
        .args([
            "export",
            "sparsebundle",
            "--out",
            bundle.to_str().expect("utf8"),
        ])
        .env("LIMNIUM_VAULT", &vault);
    let out = again.output().expect("spawn");
    assert!(!out.status.success(), "non-empty export target must fail");
}

#[test]
fn retention_per_path_rule_configured_and_applied_by_prune() {
    let work = workdir("pathrule");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let db = work.join("databases");
    let media = work.join("media");
    std::fs::create_dir_all(&db).expect("db");
    std::fs::create_dir_all(&media).expect("media");

    run_bin(&["init"], &vault, None);
    let turns: [(&Path, &[u8]); 5] = [
        (&db, b"db one"),
        (&media, b"media one"),
        (&db, b"db two"),
        (&media, b"media two"),
        (&db, b"db three"),
    ];
    for (src, content) in turns {
        std::fs::write(src.join("data.bin"), content).expect("write");
        run_bin(&["backup", src.to_str().expect("utf8")], &vault, None);
    }

    // Global keep-latest 1, plus a per-path rule for `databases` keeping 2.
    run_bin(&["retention", "--keep-latest", "1"], &vault, None);
    let out = run_bin(
        &[
            "retention",
            "--path",
            "databases",
            "--keep-latest",
            "2",
            "--json",
        ],
        &vault,
        None,
    );
    let policy: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("retention json");
    assert_eq!(
        policy["keep_latest"], 1,
        "global kept alongside rule: {policy}"
    );
    assert_eq!(policy["paths"][0]["path"], "databases", "{policy}");
    assert_eq!(policy["paths"][0]["policy"]["keep_latest"], 2, "{policy}");

    let out = run_bin(&["prune", "--dry-run", "--json"], &vault, None);
    let preview: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("preview json");
    let delete: Vec<u64> = preview["delete"]
        .as_array()
        .expect("delete")
        .iter()
        .filter_map(|e| e["seq"].as_u64())
        .collect();
    assert_eq!(delete, vec![1, 2], "old db + old media pruned: {preview}");

    run_bin(&["prune", "--json"], &vault, None);
    let out = run_bin(&["snapshots", "--json"], &vault, None);
    let snaps: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("snaps json");
    let kept: Vec<u64> = snaps
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|e| e["seq"].as_u64())
        .collect();
    assert_eq!(kept, vec![3, 4, 5]);

    // `--clear-paths` removes only the rules; the global policy stays.
    let out = run_bin(&["retention", "--clear-paths", "--json"], &vault, None);
    let policy: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("retention json");
    assert_eq!(policy["keep_latest"], 1, "{policy}");
    assert!(
        policy["paths"].is_null() || policy["paths"].as_array().is_some_and(Vec::is_empty),
        "paths cleared: {policy}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn tier_plan_apply_and_warm_back_cli_round_trip() {
    let work = workdir("tiers");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    let hot_root = work.join("provider-hot");
    let cold_root = work.join("provider-cold");
    std::fs::create_dir_all(&src).expect("src");
    let contents = payload(200_000, 8);
    std::fs::write(src.join("data.bin"), &contents).expect("write");

    run_bin(&["init"], &vault, None);
    run_bin(&["backup", src.to_str().expect("utf8")], &vault, None);

    // Make every slab age-eligible immediately so the schedule is
    // deterministic regardless of wall-clock time.
    std::fs::write(
        vault.join("vault.toml"),
        "[vault]\nband_target_bytes = 62914560\nlocator_class = \"local\"\n\
         encryption_profile = \"none\"\n\n[tiers]\nhot_days = 0\nwarm_days = 0\n",
    )
    .expect("write vault.toml");

    // Two local-dir providers: a hot endpoint and a cold (archive) endpoint.
    // `allow_archive` lets restores read the cold provider replica.
    let providers = serde_json::json!({
        "allow_archive": true,
        "providers": [
            { "id": "b2", "transport": { "local-dir": { "root": hot_root.to_string_lossy() } } },
            { "id": "glacier-deep", "transport": { "local-dir": { "root": cold_root.to_string_lossy() } } }
        ]
    });
    std::fs::write(
        vault.join("providers.json"),
        serde_json::to_string_pretty(&providers).expect("providers json"),
    )
    .expect("write providers.json");

    let out = run_bin(&["tier", "plan", "--json"], &vault, None);
    let plan: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("tier plan json");
    let transitions = plan["transitions"].as_array().expect("transitions");
    assert!(
        !transitions.is_empty(),
        "fresh slabs are cold-eligible under zero-day horizons: {plan}"
    );
    assert!(transitions[0]["from"] == "hot" && transitions[0]["to"] == "cold");
    assert_eq!(plan["horizons"].as_array().map(Vec::len), Some(3));
    assert!(
        plan["projected"]["after_monthly_usd"]
            .as_f64()
            .unwrap_or(1.0)
            < plan["projected"]["before_monthly_usd"]
                .as_f64()
                .unwrap_or(0.0),
        "projection shows cost drop: {plan}"
    );

    // Human output shows the schedule and cost projection.
    let out = run_bin(&["tier", "plan"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains("tier schedule:"), "{text}");
    assert!(text.contains("projected monthly storage:"), "{text}");

    // Default `tier apply` is a dry-run: projected transfer/storage costs,
    // no transfer, no placement change, no tier state written.
    let out = run_bin(&["tier", "apply", "--json"], &vault, None);
    let dry: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("tier apply dry-run json");
    assert_eq!(dry["dry_run"], true, "{dry}");
    assert_eq!(dry["applied"], 0, "{dry}");
    assert_eq!(
        dry["planned"].as_u64().unwrap_or(0),
        transitions.len() as u64,
        "{dry}"
    );
    assert!(dry["complete"].as_bool().unwrap_or(false), "{dry}");
    assert_eq!(dry["failures"].as_array().map(Vec::len), Some(0), "{dry}");
    assert!(
        dry["projected"]["transfer_usd"].as_f64().unwrap_or(0.0) > 0.0,
        "projected transfer cost: {dry}"
    );
    assert!(
        dry["projected"]["target_storage_usd"]
            .as_f64()
            .unwrap_or(0.0)
            > 0.0,
        "projected target storage cost: {dry}"
    );
    assert_eq!(
        dry["transfers"][0]["provider"].as_str(),
        Some("glacier-deep"),
        "{dry}"
    );
    assert!(
        !vault.join("tiers.json").exists(),
        "dry-run wrote tiers.json"
    );
    assert!(
        !cold_root.exists()
            || std::fs::read_dir(&cold_root)
                .expect("cold root")
                .next()
                .is_none(),
        "dry-run uploaded objects"
    );
    let out = run_bin(&["status", "--json"], &vault, None);
    let status: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("status json");
    assert_eq!(
        status["tiers"]["totals"]["cold_slabs"].as_u64(),
        Some(0),
        "dry-run changed effective classes: {status}"
    );

    let out = run_bin(&["tier", "apply", "--dry-run"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains("mode: dry-run"), "{text}");
    assert!(text.contains("projected transfer:"), "{text}");

    // Execute: bytes move to the cold provider, verified read-back,
    // cold placement only, local hot copies removed.
    let out = run_bin(&["tier", "apply", "--execute", "--json"], &vault, None);
    let applied: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("tier apply execute json");
    assert_eq!(applied["dry_run"], false, "{applied}");
    assert_eq!(
        applied["applied"].as_u64().unwrap_or(0),
        transitions.len() as u64,
        "{applied}"
    );
    assert!(applied["complete"].as_bool().unwrap_or(false), "{applied}");
    assert_eq!(
        applied["failures"].as_array().map(Vec::len),
        Some(0),
        "{applied}"
    );
    let cold_objects: Vec<String> = std::fs::read_dir(&cold_root)
        .expect("cold root")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(cold_objects.len(), transitions.len(), "{cold_objects:?}");
    let hot_slab_files: Vec<String> = std::fs::read_dir(&vault)
        .expect("vault dir")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| {
            name.starts_with("slab-")
                && std::path::Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
        })
        .collect();
    assert!(
        hot_slab_files.is_empty(),
        "hot copies removed after durable transfer: {hot_slab_files:?}"
    );
    assert!(vault.join("tiers.json").is_file(), "tier state written");

    // Status exposes the tier schedule and effective class totals.
    let out = run_bin(&["status", "--json"], &vault, None);
    let status: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("status json");
    assert_eq!(
        status["tiers"]["totals"]["cold_slabs"]
            .as_u64()
            .unwrap_or(0),
        status["slabs"].as_u64().unwrap_or(0),
        "{status}"
    );
    assert_eq!(status["tiers"]["totals"]["hot_slabs"].as_u64(), Some(0));
    let out = run_bin(&["status"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains("tiers:"), "{text}");

    // Restores are byte-identical from cold placement only.
    let restored = work.join("restored-cold");
    run_bin(
        &["restore", "1", "--to", restored.to_str().expect("utf8")],
        &vault,
        None,
    );
    assert_eq!(
        std::fs::read(restored.join("data.bin")).expect("restored"),
        contents
    );

    // Warm-back defaults to a dry-run retrieval-cost estimate.
    let out = run_bin(&["warm-back", "--all", "--json"], &vault, None);
    let warm_dry: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("warm-back dry json");
    assert_eq!(warm_dry["dry_run"], true, "{warm_dry}");
    assert_eq!(warm_dry["restored"], 0, "{warm_dry}");
    assert_eq!(
        warm_dry["planned"].as_u64().unwrap_or(0),
        transitions.len() as u64,
        "{warm_dry}"
    );
    assert!(
        warm_dry["estimated_retrieval_cost_usd"]
            .as_f64()
            .unwrap_or(0.0)
            > 0.0,
        "{warm_dry}"
    );
    let out = run_bin(&["status", "--json"], &vault, None);
    let status: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("status json");
    assert_eq!(
        status["tiers"]["totals"]["cold_slabs"]
            .as_u64()
            .unwrap_or(0),
        status["slabs"].as_u64().unwrap_or(0),
        "warm-back dry-run changed placement: {status}"
    );

    // Warm-back execute performs the inverse fetch and prints the estimate.
    let out = run_bin(&["warm-back", "--all"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains("estimated retrieval cost $"), "{text}");
    assert!(text.contains("planned"), "{text}");
    let out = run_bin(&["warm-back", "--all", "--execute", "--json"], &vault, None);
    let warm: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("warm-back execute json");
    assert_eq!(warm["dry_run"], false, "{warm}");
    assert_eq!(
        warm["restored"].as_u64().unwrap_or(0),
        transitions.len() as u64,
        "{warm}"
    );
    assert!(warm["complete"].as_bool().unwrap_or(false), "{warm}");
    assert_eq!(warm["failures"].as_array().map(Vec::len), Some(0), "{warm}");
    assert!(warm["estimated_retrieval_cost_usd"].as_f64().unwrap_or(0.0) > 0.0);
    let out = run_bin(&["status", "--json"], &vault, None);
    let status: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("status json");
    assert_eq!(
        status["tiers"]["totals"]["hot_slabs"].as_u64(),
        status["slabs"].as_u64(),
        "warm-back restores hot: {status}"
    );
    assert!(
        !cold_root.exists()
            || std::fs::read_dir(&cold_root)
                .expect("cold root")
                .next()
                .is_none(),
        "warm-back removed remote cold copies"
    );

    // A second warm-back finds no tiered slabs.
    let out = run_bin(&["warm-back", "--all", "--json"], &vault, None);
    let warm: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("warm-back json");
    assert_eq!(warm["planned"], 0, "already warmed back: {warm}");
    assert_eq!(warm["restored"], 0, "already warmed back: {warm}");

    // Reversible: the plan is available again after warm-back.
    let out = run_bin(&["tier", "plan", "--json"], &vault, None);
    let again: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("plan again json");
    assert_eq!(
        again["transitions"].as_array().map(Vec::len),
        Some(transitions.len())
    );

    // Warm-back requires a selection; flags validate their pairing.
    let bad = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(["warm-back"])
        .env("LIMNIUM_VAULT", &vault)
        .output()
        .expect("spawn");
    assert!(!bad.status.success(), "warm-back without selection fails");
    let bad = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(["warm-back", "--all", "--keep-remote-copy"])
        .env("LIMNIUM_VAULT", &vault)
        .output()
        .expect("spawn");
    assert!(
        !bad.status.success(),
        "--keep-remote-copy requires --execute"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn tier_apply_execute_failure_reports_transition_and_keeps_original_placement() {
    let work = workdir("tier-fail");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    let hot_root = work.join("provider-hot");
    let blocked_root = work.join("provider-cold-blocked");
    std::fs::create_dir_all(&src).expect("src");
    let contents = payload(120_000, 5);
    std::fs::write(src.join("data.bin"), &contents).expect("write");
    std::fs::write(&blocked_root, b"not a directory").expect("blocked root");

    run_bin(&["init"], &vault, None);
    run_bin(&["backup", src.to_str().expect("utf8")], &vault, None);
    std::fs::write(
        vault.join("vault.toml"),
        "[vault]\nband_target_bytes = 62914560\nlocator_class = \"local\"\n\
         encryption_profile = \"none\"\n\n[tiers]\nhot_days = 0\nwarm_days = 0\n",
    )
    .expect("write vault.toml");
    let providers = serde_json::json!({
        "allow_archive": true,
        "providers": [
            { "id": "b2", "transport": { "local-dir": { "root": hot_root.to_string_lossy() } } },
            { "id": "glacier-deep", "transport": { "local-dir": { "root": blocked_root.to_string_lossy() } } }
        ]
    });
    std::fs::write(
        vault.join("providers.json"),
        serde_json::to_string_pretty(&providers).expect("providers json"),
    )
    .expect("write providers.json");

    let hot_before: Vec<(String, Vec<u8>)> = std::fs::read_dir(&vault)
        .expect("vault dir")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| {
            name.starts_with("slab-")
                && std::path::Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
        })
        .map(|name| {
            let bytes = std::fs::read(vault.join(&name)).expect("hot slab");
            (name, bytes)
        })
        .collect();
    assert_ne!(hot_before.len(), 0);

    let out = run_bin(&["tier", "apply", "--execute", "--json"], &vault, None);
    let report: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("tier apply failure json");
    assert_eq!(report["dry_run"], false, "{report}");
    assert_eq!(report["applied"], 0, "{report}");
    assert_eq!(report["complete"], false, "{report}");
    let failures = report["failures"].as_array().expect("failures");
    assert!(!failures.is_empty(), "{report}");
    assert!(
        failures
            .iter()
            .all(|failure| failure["provider"] == "glacier-deep"),
        "{report}"
    );
    assert!(
        failures.iter().all(|failure| failure["error"]
            .as_str()
            .unwrap_or("")
            .contains("glacier-deep")),
        "{report}"
    );
    assert!(!vault.join("tiers.json").exists());

    // Original local placement and bytes remain intact.
    for (name, bytes) in &hot_before {
        assert_eq!(
            std::fs::read(vault.join(name)).expect("hot slab intact"),
            *bytes
        );
    }
    let out = run_bin(&["status", "--json"], &vault, None);
    let status: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("status json");
    assert_eq!(
        status["tiers"]["totals"]["hot_slabs"].as_u64(),
        status["slabs"].as_u64(),
        "failed target leaves hot placement: {status}"
    );
    let restored = work.join("restored");
    run_bin(
        &["restore", "1", "--to", restored.to_str().expect("utf8")],
        &vault,
        None,
    );
    assert_eq!(
        std::fs::read(restored.join("data.bin")).expect("restored"),
        contents
    );
}

#[test]
fn backup_accepts_engine_profile_and_rejects_unknown() {
    let work = workdir("profile");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("notes.txt"), "hello ratio ladder\n".repeat(400)).expect("write");

    run_bin(&["init"], &vault, None);
    run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--profile",
            "max-ratio-fast",
        ],
        &vault,
        None,
    );

    let bad = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args([
            "backup",
            src.to_str().expect("utf8"),
            "--profile",
            "not-a-profile",
        ])
        .env("LIMNIUM_VAULT", &vault)
        .output()
        .expect("spawn");
    assert!(!bad.status.success(), "unknown profile must fail cleanly");
}

/// Snapshot count from the daemon's `Snapshots` reply.
#[cfg(unix)]
fn snapshot_count(vault: &Path) -> u64 {
    let reply =
        limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Snapshots).expect("snapshots");
    reply
        .result
        .and_then(|v| v.as_array().map(|a| a.len() as u64))
        .unwrap_or(0)
}

/// Wait until the daemon socket exists and answers an IPC request. The
/// socket file can appear between `bind(2)` and `listen(2)` inside
/// `UnixListener::bind`, so an immediate connect may be refused under load.
#[cfg(unix)]
fn wait_for_daemon_ipc(vault: &Path, deadline: Instant) {
    let socket = limnium_cli::ipc::socket_path(vault);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    loop {
        if limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Snapshots).is_ok() {
            return;
        }
        assert!(Instant::now() < deadline, "daemon never answered IPC");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Poll `Status` until a snapshot reports non-zero total files;
/// returns the observed `progress` object.
#[cfg(unix)]
fn wait_for_progress(vault: &Path, deadline: Instant, min_files: u64) -> serde_json::Value {
    while Instant::now() < deadline {
        let status =
            limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Status).expect("status");
        assert!(status.ok, "{status:?}");
        let value = status.result.expect("status result");
        let in_progress = &value["in_progress"];
        if in_progress.is_object() {
            let progress = &in_progress["progress"];
            assert!(
                progress.is_object(),
                "in_progress must carry progress: {in_progress}"
            );
            if progress["files_total"].as_u64().unwrap_or(0) >= min_files {
                assert!(progress["files_done"].is_u64(), "{progress}");
                assert!(progress["bytes_done"].is_u64(), "{progress}");
                assert!(progress["bytes_total"].is_u64(), "{progress}");
                return progress.clone();
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("Status must carry live snapshot progress");
}

/// Wait until Status reports no in-flight snapshot.
#[cfg(unix)]
fn wait_for_idle(vault: &Path, deadline: Instant) {
    loop {
        let status =
            limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Status).expect("status");
        let value = status.result.expect("status result");
        if !value["in_progress"].is_object() {
            return;
        }
        assert!(Instant::now() < deadline, "in-flight state never cleared");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Live progress in Status while a snapshot runs, plus a cancel that
/// stops the run without committing a snapshot and leaves the vault
/// usable (#57).
#[cfg(unix)]
#[test]
fn daemon_reports_progress_and_cancels_snapshot() {
    let work = workdir("dprog");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    let hold = work.join("hold-progress");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("seed.bin"), payload(200_000, 1)).expect("seed");

    let mut child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args([
            "--vault",
            vault.to_str().expect("utf8"),
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ])
        .env("LIMNIUM_TEST_PROGRESS_HOLD_FILE", &hold)
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let deadline = Instant::now() + Duration::from_secs(60);
    wait_for_daemon_ipc(&vault, deadline);
    // Wait for the daemon's startup snapshot.
    while snapshot_count(&vault) < 1 {
        assert!(Instant::now() < deadline, "daemon never snapshotted");
        std::thread::sleep(Duration::from_millis(100));
    }
    let base = snapshot_count(&vault);

    // Fresh work; the test hold file makes the engine progress
    // callback wait for the cancel so the integration test is
    // deterministic under any scheduler load.
    for i in 0..128u16 {
        std::fs::write(
            src.join(format!("batch{i}.bin")),
            payload(32_000, (i % 200) as u8 + 2),
        )
        .expect("write batch");
    }
    std::fs::write(&hold, b"hold").expect("hold file");
    let backup = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::Backup { exclusions: None },
    )
    .expect("backup request");
    assert!(backup.ok);

    let observed = wait_for_progress(&vault, deadline, 128);
    assert!(
        observed["files_total"].as_u64().unwrap_or(0) >= 128,
        "{observed}"
    );

    // Cancel the in-flight snapshot.
    let cancel =
        limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::CancelBackup).expect("cancel");
    assert!(cancel.ok, "{cancel:?}");
    assert_eq!(cancel.result.expect("cancel result")["cancelled"], true);

    // The daemon clears in-flight state; the cancelled run committed
    // nothing.
    let deadline = Instant::now() + Duration::from_secs(30);
    wait_for_idle(&vault, deadline);
    assert_eq!(
        snapshot_count(&vault),
        base,
        "cancelled snapshot must not commit"
    );
    std::fs::remove_file(&hold).expect("release hold");

    // Nothing in flight: cancel is honest, and the vault still backs up.
    let cancel = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::CancelBackup)
        .expect("cancel idle");
    assert_eq!(cancel.result.expect("cancel result")["cancelled"], false);

    let backup = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::Backup { exclusions: None },
    )
    .expect("backup after cancel");
    assert!(backup.ok);
    let deadline = Instant::now() + Duration::from_secs(60);
    while snapshot_count(&vault) <= base {
        assert!(Instant::now() < deadline, "vault unusable after cancel");
        std::thread::sleep(Duration::from_millis(100));
    }
    wait_for_idle(&vault, deadline);

    // The CLI client can drive cancel too.
    let out = run_bin(&["--daemon", "cancel", "--json"], &vault, None);
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("cli cancel json");
    assert_eq!(value["cancelled"], false);

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = child.wait();
}

/// Spawn `limniumd` with one source, wait for its socket and the
/// initial startup snapshot.
#[cfg(unix)]
fn spawn_daemon_with_source(vault: &Path, src: &Path, rpo: &str) -> (std::process::Child, PathBuf) {
    let child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args([
            "--vault",
            vault.to_str().expect("utf8"),
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            rpo,
        ])
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let socket = limnium_cli::ipc::socket_path(vault);
    let deadline = Instant::now() + Duration::from_secs(30);
    wait_for_daemon_ipc(vault, deadline);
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

/// Invalid schedule edits are refused with clear daemon errors.
#[cfg(unix)]
fn assert_schedule_validation_errors(vault: &Path, last_source: &Path) {
    let bad = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args([
            "--daemon",
            "schedule",
            "--remove-source",
            last_source.to_str().expect("utf8"),
        ])
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium");
    assert!(!bad.status.success(), "removing the last source must fail");
    assert!(
        String::from_utf8_lossy(bad.stderr.as_slice()).contains("last configured source"),
        "stderr: {}",
        String::from_utf8_lossy(bad.stderr.as_slice())
    );
    let zero = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::ScheduleSet {
            rpo_secs: Some(0),
            add_source: None,
            remove_source: None,
            limits: None,
            continuous: None,
            duplicates_monitor: None,
            exclusions: None,
            hooks: None,
            export: None,
        },
    )
    .expect("zero rpo request");
    assert!(!zero.ok, "{zero:?}");
    let missing = limnium_cli::ipc::call(
        vault,
        &limnium_cli::ipc::Request::ScheduleSet {
            rpo_secs: None,
            add_source: None,
            remove_source: Some("/no/such/source".to_string()),
            limits: None,
            continuous: None,
            duplicates_monitor: None,
            exclusions: None,
            hooks: None,
            export: None,
        },
    )
    .expect("missing source request");
    assert!(!missing.ok, "{missing:?}");
}

/// Schedule/config over daemon IPC: the Settings screen's schedule,
/// RPO, and source edits (and their CLI twins) round-trip through the
/// daemon, persist to `daemon.json`, and drive the scheduler (#26).
#[cfg(unix)]
#[test]
fn daemon_schedule_config_roundtrip_over_ipc() {
    let work = workdir("dsched");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src_a = work.join("src-a");
    let src_b = work.join("src-b");
    std::fs::create_dir_all(&src_a).expect("src-a");
    std::fs::create_dir_all(&src_b).expect("src-b");
    std::fs::write(src_a.join("a.bin"), payload(50_000, 3)).expect("write a");
    std::fs::write(src_b.join("b.bin"), payload(50_000, 4)).expect("write b");
    let (child, socket) = spawn_daemon_with_source(&vault, &src_a, "3600");

    // Request::Schedule returns the live config; the CLI --daemon
    // --list twin prints the same JSON.
    let schedule = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Schedule)
        .expect("schedule request");
    assert!(schedule.ok, "{schedule:?}");
    let cfg = schedule.result.expect("schedule result");
    assert_eq!(cfg["rpo_secs"], 3600, "{cfg}");
    assert_eq!(cfg["sources"].as_array().map(Vec::len), Some(1), "{cfg}");
    let out = run_bin(&["--daemon", "schedule", "--list", "--json"], &vault, None);
    let listed = json_output(&out);
    assert_eq!(listed["rpo_secs"], 3600, "{listed}");
    assert_eq!(
        listed["sources"].as_array().map(Vec::len),
        Some(1),
        "{listed}"
    );
    // CLI twin of the timeline's per-file view rides Request::FileVersions.
    let versions = run_bin(&["--daemon", "versions", "a.bin", "--json"], &vault, None);
    let versions = json_output(&versions);
    assert_eq!(versions.as_array().map(Vec::len), Some(1), "{versions}");

    // RPO + add-source apply through the CLI daemon path, persist to
    // daemon.json, and show up live in Status.
    let out = run_bin(
        &[
            "--daemon",
            "schedule",
            "--rpo",
            "15m",
            "--source",
            src_b.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        None,
    );
    let updated = json_output(&out);
    assert_eq!(updated["rpo_secs"], 900, "{updated}");
    assert_eq!(
        updated["sources"].as_array().map(Vec::len),
        Some(2),
        "{updated}"
    );
    let status =
        limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Status).expect("status request");
    assert_eq!(
        status.result.expect("status result")["rpo_secs"],
        900,
        "Status must report the updated RPO"
    );
    let persisted: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon config json");
    assert_eq!(persisted["rpo_secs"], 900, "{persisted}");
    let out = run_bin(&["--daemon", "schedule", "--list"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(
        text.contains("schedule: every 900 s, 2 source(s)"),
        "human schedule output: {text}"
    );

    // Remove one source via the CLI twin; invalid edits error.
    let out = run_bin(
        &[
            "--daemon",
            "schedule",
            "--remove-source",
            src_a.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        None,
    );
    let after = json_output(&out);
    assert_eq!(
        after["sources"].as_array().map(Vec::len),
        Some(1),
        "{after}"
    );
    assert_schedule_validation_errors(&vault, &src_b);
    shutdown_daemon(&vault, &socket, child);
}

/// `limnium schedule --pause/--resume` works directly on `daemon.json`,
/// shows in `limnium status`, and pairs with the `--daemon` IPC twin.
#[test]
fn schedule_pause_and_resume_direct_cli_roundtrip() {
    let work = workdir("pausedirect");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    run_bin(&["init"], &vault, None);
    run_bin(
        &[
            "schedule",
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            "10m",
        ],
        &vault,
        None,
    );

    let out = run_bin(&["schedule", "--pause", "--json"], &vault, None);
    let paused = json_output(&out);
    assert_eq!(paused["paused"], true, "{paused}");
    let persisted: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon config json");
    assert_eq!(persisted["paused"], true, "{persisted}");
    assert_eq!(persisted["rpo_secs"], 600, "{persisted}");
    let out = run_bin(&["status"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(
        text.contains("scheduled snapshots: paused"),
        "human status output: {text}"
    );
    let out = run_bin(&["status", "--json"], &vault, None);
    assert_eq!(json_output(&out)["schedule_paused"], true);
    let out = run_bin(&["schedule", "--list"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(
        text.contains("scheduled snapshots: paused"),
        "human schedule output: {text}"
    );

    let out = run_bin(&["schedule", "--resume"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(
        text.contains("schedule: every 600 s"),
        "resume summary: {text}"
    );
    assert!(
        !text.contains("scheduled snapshots: paused"),
        "resumed summary is not paused: {text}"
    );
    let out = run_bin(&["status", "--json"], &vault, None);
    assert_eq!(json_output(&out)["schedule_paused"], false);
    let both = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(["schedule", "--pause", "--resume"])
        .env("LIMNIUM_VAULT", &vault)
        .output()
        .expect("spawn limnium");
    assert!(
        !both.status.success(),
        "--pause --resume must be mutually exclusive"
    );
    let error = String::from_utf8_lossy(both.stderr.as_slice());
    assert!(
        error.contains("mutually exclusive"),
        "unexpected error: {error}"
    );
}

/// Pause/Resume over daemon IPC: the CLI twin persists `paused`, Status
/// reflects it, manual Backup still runs while paused, and Resume clears
/// the paused reason everywhere.
#[cfg(unix)]
#[test]
fn daemon_schedule_pause_resume_cli_and_manual_backup() {
    let work = workdir("dpause");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.bin"), payload(30_000, 9)).expect("write");
    let (child, socket) = spawn_daemon_with_source(&vault, &src, "3600");
    let base = snapshot_count(&vault);

    let out = run_bin(&["--daemon", "schedule", "--pause", "--json"], &vault, None);
    let paused = json_output(&out);
    assert_eq!(paused["paused"], true, "{paused}");
    assert_eq!(paused["rpo_secs"], 3600, "{paused}");
    let persisted: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon config json");
    assert_eq!(persisted["paused"], true, "{persisted}");
    let status =
        limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Status).expect("status request");
    let value = status.result.expect("status result");
    assert_eq!(value["schedule_paused"], true, "{value}");
    assert_eq!(value["paused"]["reason"], "user", "{value}");
    let out = run_bin(&["--daemon", "status", "--json"], &vault, None);
    assert_eq!(
        json_output(&out)["schedule_paused"],
        true,
        "daemon Status carries schedule_paused"
    );
    let out = run_bin(&["--daemon", "status"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(
        text.contains("scheduled snapshots: paused"),
        "human daemon status output: {text}"
    );
    let out = run_bin(&["--daemon", "schedule", "--list"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(
        text.contains("scheduled snapshots: paused"),
        "human daemon schedule output: {text}"
    );

    // Manual Backup still works while the schedule is paused.
    let backup = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::Backup { exclusions: None },
    )
    .expect("backup");
    assert!(backup.ok, "{backup:?}");
    let deadline = Instant::now() + Duration::from_secs(60);
    while snapshot_count(&vault) < base + 1 {
        assert!(
            Instant::now() < deadline,
            "manual backup must run while the schedule is paused"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    let out = run_bin(
        &["--daemon", "schedule", "--resume", "--json"],
        &vault,
        None,
    );
    let resumed = json_output(&out);
    assert_eq!(resumed["paused"], false, "{resumed}");
    let status =
        limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Status).expect("status request");
    let value = status.result.expect("status result");
    assert_eq!(value["schedule_paused"], false, "{value}");
    assert!(value.get("paused").is_none(), "{value}");

    // Mutually exclusive flags and mixed edit flags are refused over IPC.
    let both = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(["--daemon", "schedule", "--pause", "--resume"])
        .env("LIMNIUM_VAULT", &vault)
        .output()
        .expect("spawn limnium");
    assert!(!both.status.success(), "--pause --resume must fail");
    let mixed = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(["--daemon", "schedule", "--pause", "--rpo", "15m"])
        .env("LIMNIUM_VAULT", &vault)
        .output()
        .expect("spawn limnium");
    assert!(
        !mixed.status.success(),
        "--pause with --rpo must fail over daemon IPC"
    );

    shutdown_daemon(&vault, &socket, child);
}

/// Adding a source through the raw `ScheduleSet` request (what the GUI
/// sends) updates the scheduler: a requested backup covers both sources.
#[cfg(unix)]
#[test]
fn daemon_schedule_add_source_drives_scheduler() {
    let work = workdir("sadd");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src_a = work.join("src-a");
    let src_b = work.join("src-b");
    std::fs::create_dir_all(&src_a).expect("src-a");
    std::fs::create_dir_all(&src_b).expect("src-b");
    std::fs::write(src_a.join("a.bin"), payload(40_000, 5)).expect("write a");
    std::fs::write(src_b.join("b.bin"), payload(40_000, 6)).expect("write b");
    let (child, socket) = spawn_daemon_with_source(&vault, &src_a, "3600");
    let base = snapshot_count(&vault);

    let add = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::ScheduleSet {
            rpo_secs: None,
            add_source: Some(src_b.to_str().expect("utf8").to_string()),
            remove_source: None,
            limits: None,
            continuous: None,
            duplicates_monitor: None,
            exclusions: None,
            hooks: None,
            export: None,
        },
    )
    .expect("add source request");
    assert!(add.ok, "{add:?}");
    assert_eq!(
        add.result.expect("add result")["sources"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    let backup = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::Backup { exclusions: None },
    )
    .expect("backup");
    assert!(backup.ok);
    let deadline = Instant::now() + Duration::from_secs(60);
    while snapshot_count(&vault) < base + 2 {
        assert!(
            Instant::now() < deadline,
            "requested backup must snapshot both configured sources"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    shutdown_daemon(&vault, &socket, child);
}

/// Transfer bandwidth limits + pause windows (#97) round-trip over
/// daemon IPC (`ScheduleSet`), persist to daemon.json, and the CLI twin
/// (`--daemon schedule --upload-bps ...`) drives the same path.
#[cfg(unix)]
#[test]
fn daemon_limits_roundtrip_over_ipc() {
    let work = workdir("dlimits");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.bin"), payload(20_000, 3)).expect("write");
    let (child, socket) = spawn_daemon_with_source(&vault, &src, "3600");

    let limits = limnium_core::RateLimitConfig {
        upload_bps: Some(524_288),
        download_bps: Some(131_072),
        burst_bytes: Some(32_768),
        pause_windows: vec![limnium_core::parse_pause_window("22:00-06:00").unwrap()],
    };
    let reply = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::ScheduleSet {
            rpo_secs: None,
            add_source: None,
            remove_source: None,
            limits: Some(limits),
            continuous: None,
            duplicates_monitor: None,
            exclusions: None,
            hooks: None,
            export: None,
        },
    )
    .expect("set limits");
    assert!(reply.ok, "{reply:?}");
    let result = reply.result.expect("limits result");
    assert_eq!(result["limits"]["upload_bps"], 524_288);
    assert_eq!(result["limits"]["download_bps"], 131_072);
    assert_eq!(
        result["limits"]["pause_windows"][0]["start_minute"],
        22 * 60
    );
    let on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vault.join("daemon.json")).unwrap())
            .expect("daemon.json json");
    assert_eq!(on_disk["limits"]["download_bps"], 131_072);
    let schedule = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Schedule)
        .expect("schedule request");
    assert!(schedule.ok, "{schedule:?}");
    assert_eq!(
        schedule.result.expect("schedule")["limits"]["upload_bps"],
        524_288
    );

    // Invalid limits (zero rate) are refused and leave the config as-is.
    let bad = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::ScheduleSet {
            rpo_secs: None,
            add_source: None,
            remove_source: None,
            limits: Some(limnium_core::RateLimitConfig {
                upload_bps: Some(0),
                ..limnium_core::RateLimitConfig::default()
            }),
            continuous: None,
            duplicates_monitor: None,
            exclusions: None,
            hooks: None,
            export: None,
        },
    )
    .expect("bad limits request");
    assert!(!bad.ok, "{bad:?}");
    assert!(
        bad.error.unwrap_or_default().contains("upload_bps"),
        "limit error"
    );

    // CLI twin through the daemon IPC path.
    let out = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args([
            "--daemon",
            "schedule",
            "--upload-bps",
            "1000000",
            "--download-bps",
            "2000000",
            "--burst-bytes",
            "65536",
            "--pause-window",
            "01:00-02:00",
            "--json",
        ])
        .env("LIMNIUM_VAULT", &vault)
        .output()
        .expect("spawn limnium");
    assert!(
        out.status.success(),
        "schedule limits failed: {}",
        String::from_utf8_lossy(out.stderr.as_slice())
    );
    let updated = json_output(&out);
    assert_eq!(updated["limits"]["upload_bps"], 1_000_000);
    assert_eq!(updated["limits"]["download_bps"], 2_000_000);
    assert_eq!(updated["limits"]["burst_bytes"], 65_536);
    assert_eq!(updated["limits"]["pause_windows"][0]["start_minute"], 60);

    shutdown_daemon(&vault, &socket, child);
}

fn json_output(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim()).expect("json")
}

#[test]
fn redundancy_policy_audit_restore_plan_and_status() {
    let work = workdir("redundancy");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.bin"), payload(300_000, 2)).expect("write");

    run_bin(&["init"], &vault, None);
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "s1"],
        &vault,
        None,
    );

    // 3-2-1 topology with object-lock immutability for snapshot manifests.
    let out = run_bin(
        &[
            "redundancy",
            "set",
            "--topology",
            "3-2-1",
            "--providers",
            "local:local:nvme:local,b2:b2-acct:object:object-lock,r2:r2-acct:object",
            "--object-lock",
            "compliance",
            "--lock-days",
            "30",
            "--json",
        ],
        &vault,
        None,
    );
    let value = json_output(&out);
    assert_eq!(value["topology"]["kind"], "three-two-one");
    assert_eq!(value["object_lock"]["mode"], "compliance");
    assert_eq!(value["object_lock"]["retention_days"], 30);
    assert!(
        vault.join("redundancy.json").exists(),
        "policy file written"
    );
    let slabs = value["audit"]["slabs"].as_u64().expect("slab count");
    assert!(slabs >= 1);
    assert_eq!(value["audit"]["compliant"], slabs);
    assert_eq!(
        value["placements"][0]["placements"]
            .as_array()
            .map_or(0, Vec::len),
        3
    );

    // Audit lists zero non-compliant slabs for the planned layout.
    let out = run_bin(&["redundancy", "audit", "--json"], &vault, None);
    let audit = json_output(&out);
    assert_eq!(audit["compliant"], slabs);
    assert!(
        audit["non_compliant"].as_array().is_some_and(Vec::is_empty),
        "{audit:?}"
    );

    // Status carries the compliance summary (JSON + human).
    let out = run_bin(&["status", "--json"], &vault, None);
    let status = json_output(&out);
    assert_eq!(status["redundancy"]["topology"], "three-two-one");
    assert_eq!(status["redundancy"]["non_compliant"], 0);
    assert_eq!(status["redundancy"]["object_lock"], "compliance");
    let out = run_bin(&["status"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(
        text.contains("redundancy three-two-one") && text.contains("object lock: compliance"),
        "status summary: {text}"
    );

    // Killing one provider leaves every slab restorable.
    let out = run_bin(
        &["redundancy", "restore-plan", "--failed", "b2", "--json"],
        &vault,
        None,
    );
    let plan = json_output(&out);
    assert_eq!(plan["restorable"], slabs);
    assert!(plan["unrecoverable"].as_array().is_some_and(Vec::is_empty));
}

#[test]
fn redundancy_stripe_parity_survives_provider_loss() {
    let work = workdir("stripe-parity");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.bin"), payload(200_000, 4)).expect("write");
    run_bin(&["init"], &vault, None);
    run_bin(&["backup", src.to_str().expect("utf8")], &vault, None);

    let out = run_bin(
        &[
            "redundancy",
            "set",
            "--topology",
            "stripe-parity",
            "--k",
            "4",
            "--m",
            "2",
            "--providers",
            "a:domain-a:object,b:domain-b:object,c:domain-c:object",
            "--json",
        ],
        &vault,
        None,
    );
    let value = json_output(&out);
    assert_eq!(value["topology"]["kind"], "stripe-parity");
    assert_eq!(
        value["audit"]["non_compliant"]
            .as_array()
            .map_or(0, Vec::len),
        0
    );
    for failed in ["a", "b", "c"] {
        let out = run_bin(
            &["redundancy", "restore-plan", "--failed", failed, "--json"],
            &vault,
            None,
        );
        let plan = json_output(&out);
        assert_eq!(plan["unrecoverable"].as_array().map_or(0, Vec::len), 0);
        assert!(plan["restorable"].as_u64().unwrap_or(0) >= 1);
        for slab in plan["slabs"].as_array().into_iter().flatten() {
            assert_eq!(slab["action"], "reconstruct", "{plan:?}");
        }
    }
}

#[test]
fn parity_regenerate_from_data_and_from_parity() {
    let work = workdir("parity-regen");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.bin"), payload(400_000, 3)).expect("write");
    run_bin(&["init"], &vault, None);
    run_bin(&["backup", src.to_str().expect("utf8")], &vault, None);

    let out = run_bin(
        &["parity", "create", "--k", "2", "--m", "2", "--json"],
        &vault,
        None,
    );
    let created = json_output(&out);
    assert!(created["created"].as_u64().unwrap_or(0) >= 1, "{created}");

    let ecs: Vec<PathBuf> = std::fs::read_dir(&vault)
        .expect("vault dir")
        .filter_map(std::result::Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "ec"))
        .collect();
    assert!(!ecs.is_empty(), "parity sidecars must exist");
    let saved = std::fs::read(&ecs[0]).expect("sidecar bytes");

    // parity-from-data: delete every sidecar, regenerate from the slabs.
    for ec in &ecs {
        std::fs::remove_file(ec).expect("remove sidecar");
    }
    let out = run_bin(
        &[
            "parity",
            "regenerate",
            "--from",
            "data",
            "--k",
            "2",
            "--m",
            "2",
            "--json",
        ],
        &vault,
        None,
    );
    let report = json_output(&out);
    assert_eq!(report["created"].as_u64().unwrap_or(0) as usize, ecs.len());
    assert_eq!(std::fs::read(&ecs[0]).expect("regenerated"), saved);

    // parity-from-parity: delete a whole slab file (k=2, m=2 → the
    // sidecar's two parity shards reconstruct it without re-reading
    // any data slab).
    let slab_path = ecs[0].with_extension("");
    let slab_bytes = std::fs::read(&slab_path).expect("slab");
    std::fs::remove_file(&slab_path).expect("remove slab");
    let out = run_bin(
        &["parity", "regenerate", "--from", "parity", "--json"],
        &vault,
        None,
    );
    let report = json_output(&out);
    assert!(
        report["repaired"].as_u64().unwrap_or(0) >= 1,
        "regenerate from parity: {report}"
    );
    assert!(
        report["failed"].as_array().is_some_and(Vec::is_empty),
        "{report}"
    );
    assert_eq!(std::fs::read(&slab_path).expect("rebuilt slab"), slab_bytes);

    // Vault still verifies clean after regeneration.
    let out = run_bin(&["verify", "--json"], &vault, None);
    let verify = json_output(&out);
    assert!(
        verify["failed"].as_array().is_some_and(Vec::is_empty),
        "{verify}"
    );
}

fn por_fixture(work: &Path) -> (PathBuf, PathBuf) {
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let line = b"line the quick brown limnium fox jumps over the lazy lake 0123456789\n";
    let text: Vec<u8> = line.iter().copied().cycle().take(3_000_000).collect();
    std::fs::write(src.join("big.txt"), &text).expect("write");
    run_bin(&["init"], &vault, None);
    run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--profile",
            "max-speed",
            "--chunk-kb",
            "4096",
        ],
        &vault,
        None,
    );
    let manifest = work.join("commitments.json");
    run_bin(
        &[
            "audit",
            "--export",
            manifest.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        None,
    );
    (vault, manifest)
}

fn assert_hash_only_manifest(manifest: &Path) -> serde_json::Value {
    let manifest_text = std::fs::read_to_string(manifest).expect("manifest file");
    let lower = manifest_text.to_lowercase();
    for needle in ["\"key\"", "secret", "passphrase"] {
        assert!(
            !lower.contains(needle),
            "hash-only manifest must not carry key material ({needle})"
        );
    }
    let manifest_json: serde_json::Value =
        serde_json::from_str(&manifest_text).expect("manifest json");
    assert!(manifest_json["root"].as_str().is_some());
    assert!(manifest_json["total_bytes"].as_u64().unwrap_or(0) > 0);
    manifest_json
}

#[test]
fn audit_cli_ranged_por_audit_and_manifest() {
    let work = workdir("por-audit");
    let _guard = BinGuard(work.clone());
    let (vault, manifest) = por_fixture(&work);
    let _manifest_json = assert_hash_only_manifest(&manifest);

    // Vault-mode audit: 100% of slabs, 2 frames each, deterministic seed.
    let out = run_bin(
        &[
            "audit",
            "--percent",
            "100",
            "--frames-per-slab",
            "2",
            "--seed",
            "5",
            "--json",
        ],
        &vault,
        None,
    );
    let report = json_output(&out);
    assert!(
        report["frames_sampled"].as_u64().unwrap_or(0) >= 2,
        "{report}"
    );
    assert_eq!(report["frames_verified"], report["frames_sampled"]);
    assert_eq!(report["merkle_verified"], report["frames_sampled"]);
    assert!(report["root_ok"].as_bool().unwrap_or(false), "{report}");
    assert!(report["failed"].as_array().is_some_and(Vec::is_empty));
    assert!(report["bytes_fetched"].as_u64().unwrap_or(0) > 0);
    assert_eq!(report["gets"], report["frames_sampled"]);
    assert!(
        report["estimated_cost_usd"].as_f64().unwrap_or(1.0) < 0.50,
        "{report}"
    );
    assert!(vault.join("audit-history.json").exists());
    let history: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("audit-history.json")).expect("history"),
    )
    .expect("history json");
    assert_eq!(history["runs"], 1);
}

#[test]
fn audit_cli_third_party_auditor_and_markdown() {
    let work = workdir("por-third-party");
    let _guard = BinGuard(work.clone());
    let (vault, manifest) = por_fixture(&work);
    let _ = assert_hash_only_manifest(&manifest);

    // Third-party auditor mode: manifest + raw slab directory only,
    // no vault opened, explicit history file.
    let third_party_history = work.join("auditor-history.json");
    let out = run_bin(
        &[
            "audit",
            "--manifest",
            manifest.to_str().expect("utf8"),
            "--root",
            vault.to_str().expect("utf8"),
            "--percent",
            "100",
            "--frames-per-slab",
            "2",
            "--seed",
            "5",
            "--history",
            third_party_history.to_str().expect("utf8"),
            "--json",
        ],
        &work,
        None,
    );
    let third = json_output(&out);
    assert!(third["failed"].as_array().is_some_and(Vec::is_empty));
    assert_eq!(third["frames_verified"], third["frames_sampled"]);
    assert!(third["frames_sampled"].as_u64().unwrap_or(0) >= 2);
    assert!(third_party_history.exists());

    // Markdown report.
    let out = run_bin(
        &[
            "audit",
            "--percent",
            "100",
            "--frames-per-slab",
            "1",
            "--markdown",
        ],
        &vault,
        None,
    );
    let markdown = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(
        markdown.contains("# Limnium PoR-lite audit report"),
        "{markdown}"
    );
    assert!(markdown.contains("Root consistent: true"), "{markdown}");
}

fn run_providers_json(vault: &Path, args: &[&str]) -> serde_json::Value {
    let out = run_bin(args, vault, None);
    serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
        .expect("providers json")
}

#[test]
fn providers_estimator_matches_hand_computed_2026_prices() {
    let work = workdir("providers");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault"); // never opened: the estimator is vault-free

    // Active 2 TB: B2 $6/TB = $12, Wasabi $7.99/TB = $15.98, R2 $15/TB = $30.
    let report = run_providers_json(
        &vault,
        &[
            "providers",
            "--size",
            "2TB",
            "--profile",
            "active",
            "--json",
        ],
    );
    assert_eq!(report["size_bytes"].as_u64(), Some(2_000_000_000_000));
    assert_eq!(report["billable_bytes"].as_u64(), Some(2_000_000_000_000));
    let estimates = report["estimates"].as_array().expect("estimates");
    let ids: Vec<&str> = estimates
        .iter()
        .map(|e| e["id"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(ids, ["b2", "wasabi", "r2", "gcs-standard", "azure-hot"]);
    let b2_storage = estimates[0]["storage_usd"].as_f64().unwrap_or(0.0);
    let b2 = estimates[0]["monthly_usd"].as_f64().unwrap_or(0.0);
    let wasabi_storage = estimates[1]["storage_usd"].as_f64().unwrap_or(0.0);
    let wasabi = estimates[1]["monthly_usd"].as_f64().unwrap_or(0.0);
    let r2 = estimates[2]["monthly_usd"].as_f64().unwrap_or(0.0);
    assert!(
        (b2_storage - 12.0).abs() < 0.05,
        "B2 2 TB storage: {b2_storage}"
    );
    assert!(
        (wasabi_storage - 15.98).abs() < 0.05,
        "Wasabi storage: {wasabi_storage}"
    );
    // 32 MiB slabs: 2 TB ≈ 59.6k PUTs → ≈ $0.30 request fees on B2/Wasabi.
    let b2_requests = estimates[0]["request_usd"].as_f64().unwrap_or(0.0);
    assert!(
        (0.2..=0.4).contains(&b2_requests),
        "B2 requests: {b2_requests}"
    );
    assert!(
        (b2 - (b2_storage + b2_requests)).abs() < 1e-6,
        "B2 total: {b2}"
    );
    assert!((wasabi - (wasabi_storage + b2_requests)).abs() < 1e-6);
    // R2's 1M free Class A ops/month cover 59.6k PUTs — zero request fees.
    assert!((r2 - 30.0).abs() < 0.05, "R2 2 TB: {r2}");
    assert!(estimates[2]["request_usd"].as_f64().unwrap_or(1.0) < 1e-9);
    // Warnings cover the traps: Wasabi minimums, R2 2027 rise.
    let wasabi_warnings = estimates[1]["warnings"].to_string();
    assert!(
        wasabi_warnings.contains("1 TB minimum"),
        "{wasabi_warnings}"
    );
    assert!(wasabi_warnings.contains("90-day"), "{wasabi_warnings}");
    let r2_warnings = estimates[2]["warnings"].to_string();
    assert!(r2_warnings.contains("2027"), "{r2_warnings}");

    // Archive 1 TB with EC 4+2 (1.5×): Deep = 1.5 TB × $1.01 = $1.515.
    let report = run_providers_json(
        &vault,
        &[
            "providers",
            "--size",
            "1TB",
            "--profile",
            "archive",
            "--redundancy",
            "ec",
            "--json",
        ],
    );
    assert_eq!(report["billable_bytes"].as_u64(), Some(1_500_000_000_000));
    let deep = report["estimates"]
        .as_array()
        .and_then(|e| e.iter().find(|e| e["id"] == "glacier-deep"))
        .expect("glacier-deep row");
    let storage = deep["storage_usd"].as_f64().unwrap_or(0.0);
    assert!((storage - 1.515).abs() < 0.01, "Deep EC storage: {storage}");
    let deep_warnings = deep["warnings"].to_string();
    assert!(deep_warnings.contains("$92.00/TB"), "{deep_warnings}");
    assert!(deep_warnings.contains("180-day"), "{deep_warnings}");

    // Human output names providers and prints the projected monthly cost.
    let out = run_bin(
        &["providers", "--size", "500GB", "--profile", "mixed"],
        &vault,
        None,
    );
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains("b2+glacier-deep"), "{text}");
    assert!(text.contains("$3.00/mo") || text.contains("/mo"), "{text}");
    assert!(text.contains("notes:"), "{text}");

    // Bad inputs fail loudly.
    let bad = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(["providers", "--size", "2TB", "--profile", "nope"])
        .env("LIMNIUM_VAULT", &vault)
        .output()
        .expect("spawn");
    assert!(!bad.status.success(), "unknown profile must fail");
}

#[test]
fn costs_cli_projects_vault_bill_from_config_price() {
    let work = workdir("costs-cli");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("photo.bin"), payload(300_000, 3)).expect("write");

    run_bin(&["init"], &vault, None);
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
        None,
    );
    // Price the hot tier at B2 ($6/TB-month) via the vault config.
    std::fs::write(
        vault.join("cost.json"),
        r#"{"tier_providers":{"hot":"b2"}}"#,
    )
    .expect("cost config");

    let out = run_bin(&["costs", "--json"], &vault, None);
    let report: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("costs json");
    let stored = report["stored_bytes"].as_u64().expect("stored bytes");
    assert!(stored > 0, "stored bytes: {report}");
    let tiers = report["tiers"].as_array().expect("tiers");
    assert_eq!(tiers.len(), 1);
    assert_eq!(tiers[0]["provider"], "b2");
    assert_eq!(tiers[0]["tier"], "hot");
    assert_eq!(tiers[0]["bytes"].as_u64(), Some(stored));
    let slabs = tiers[0]["slabs"].as_u64().unwrap_or(0);
    let hand_storage = stored as f64 / 1e12 * 6.0;
    let hand = hand_storage + slabs as f64 / 1_000.0 * 0.005;
    let storage = tiers[0]["storage_usd"].as_f64().unwrap_or(0.0);
    assert!(
        (storage - hand_storage).abs() <= hand_storage.max(1e-12) * 0.05,
        "storage ${storage} vs hand-computed ${hand_storage}"
    );
    let monthly = report["monthly_usd"].as_f64().unwrap_or(0.0);
    assert!(
        (monthly - hand).abs() <= hand.max(1e-9) * 0.05,
        "monthly ${monthly} vs hand-computed ${hand}"
    );
    assert!(
        report["month_to_date_usd"].as_f64().unwrap_or(0.0) <= monthly + 1e-9,
        "month-to-date cannot exceed the full-month projection"
    );

    // `limnium cost` is the same surface (alias).
    let out = run_bin(&["cost", "--json"], &vault, None);
    let alias: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
            .expect("cost alias json");
    assert_eq!(alias["stored_bytes"], report["stored_bytes"]);

    // Human output shows the provider row and the projection.
    let out = run_bin(&["costs"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains("Backblaze B2"), "{text}");
    assert!(text.contains("projected $"), "{text}");
}

fn write_two_provider_cost_config(vault: &Path) {
    std::fs::write(
        vault.join("cost.json"),
        r#"{
  "providers": [
    {"id": "prov-a", "name": "Provider A", "tier": "hot", "storage_per_tb_month": 4.0, "egress_per_tb": 100.0, "put_per_1k_usd": 0.01},
    {"id": "prov-b", "name": "Provider B", "tier": "hot", "storage_per_tb_month": 8.0, "egress_per_tb": 0.0, "put_per_1k_usd": 0.02}
  ]
}"#,
    )
    .expect("cost config");
}

fn add_local_provider(vault: &Path, id: &str, root: &Path, latency_ms: &str) {
    run_bin(
        &[
            "provider",
            "add",
            "--id",
            id,
            "--dir",
            root.to_str().expect("utf8"),
            "--latency-ms",
            latency_ms,
        ],
        vault,
        None,
    );
}

#[test]
fn provider_cli_configures_two_providers_places_replicas_and_routes() {
    let work = workdir("provider-cli");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    let root_a = work.join("providers/a/slabs");
    let root_b = work.join("providers/b/slabs");
    std::fs::create_dir_all(&src).expect("src");
    let original = payload(400_000, 9);
    std::fs::write(src.join("data.bin"), &original).expect("write");

    run_bin(&["init"], &vault, None);
    write_two_provider_cost_config(&vault);
    add_local_provider(&vault, "prov-a", &root_a, "5");
    add_local_provider(&vault, "prov-b", &root_b, "10");
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
        None,
    );
    let placed = json_output(&run_bin(
        &[
            "provider",
            "place",
            "--providers",
            "prov-a,prov-b",
            "--json",
        ],
        &vault,
        None,
    ));
    let slabs = placed["slabs"].as_u64().expect("slabs");
    assert!(slabs >= 1, "placed slabs: {placed}");
    assert_eq!(placed["replicas_written"].as_u64(), Some(slabs * 2));

    // Restore routes to prov-b (zero egress; prov-a pays $100/TB).
    let dest = work.join("restored");
    run_bin(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--overwrite",
        ],
        &vault,
        None,
    );
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored data.bin"),
        original
    );
    let listed = json_output(&run_bin(&["provider", "list", "--json"], &vault, None));
    assert_eq!(listed["providers"].as_array().map(Vec::len), Some(2));
    assert!(
        listed["stats"]["prov-b"]["requests"].as_u64().unwrap_or(0) > 0,
        "prov-b served the restore: {listed}"
    );
    assert_eq!(
        listed["stats"]["prov-a"]["requests"].as_u64().unwrap_or(0),
        0,
        "prov-a was not read: {listed}"
    );

    // The bill shows one row per provider replica.
    let costs = json_output(&run_bin(&["cost", "--json"], &vault, None));
    let tiers = costs["tiers"].as_array().expect("tiers");
    assert_eq!(tiers.len(), 2, "two provider rows: {costs}");
    let providers: Vec<&str> = tiers
        .iter()
        .filter_map(|tier| tier["provider"].as_str())
        .collect();
    assert!(providers.contains(&"prov-a"), "{providers:?}");
    assert!(providers.contains(&"prov-b"), "{providers:?}");
    assert!(
        costs["monthly_usd"].as_f64().unwrap_or(0.0) > 0.0,
        "priced bill: {costs}"
    );

    // Human output names the configured providers.
    let out = run_bin(&["provider", "list"], &vault, None);
    let text = String::from_utf8_lossy(out.stdout.as_slice());
    assert!(text.contains("prov-b"), "{text}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_backup_and_schedule_exclusions() {
    let work = workdir("exclusions");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("node_modules/pkg")).expect("tree");
    std::fs::write(src.join("keep.bin"), payload(16_000, 1)).expect("keep");
    std::fs::write(src.join("disk.iso"), payload(90_000, 2)).expect("iso");
    std::fs::write(src.join("node_modules/pkg/index.js"), payload(20_000, 3)).expect("node");
    std::fs::write(src.join("tiny.txt"), b"tiny").expect("tiny");
    run_bin(&["init"], &vault, None);

    // One-shot offline backup exclusions: patterns from --exclude and
    // --exclude-file, plus a minimum size bound.
    let exclude_file = work.join("excludes.txt");
    std::fs::write(&exclude_file, "# junk\n\nnode_modules/\n").expect("excludes file");
    let out = run_bin(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--json",
            "--exclude",
            "*.iso",
            "--exclude-file",
            exclude_file.to_str().expect("utf8"),
            "--exclude-min-size",
            "10",
        ],
        &vault,
        None,
    );
    let entry: serde_json::Value = serde_json::from_slice(&out.stdout).expect("backup json");
    assert_eq!(
        entry["regular_files"], 1,
        "only keep.bin is captured: {entry}"
    );
    assert_eq!(entry["excluded_files"], 3, "{entry}");
    assert_eq!(entry["excluded_bytes"], 90_000 + 20_000 + 4, "{entry}");
    let out = run_bin(&["ls", "1", "--json"], &vault, None);
    let listing: serde_json::Value = serde_json::from_slice(&out.stdout).expect("ls json");
    let paths: Vec<&str> = listing["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    assert_eq!(paths, vec!["keep.bin"]);

    // Direct schedule: global rules, per-source rules, and clearing.
    let src_arg = src.to_str().expect("utf8");
    run_bin(
        &[
            "schedule",
            "--source",
            src_arg,
            "--exclude",
            "*.iso",
            "--exclude-max-size",
            "1GB",
        ],
        &vault,
        None,
    );
    let cfg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("config json");
    assert_eq!(cfg["exclusions"]["patterns"][0], "*.iso");
    assert_eq!(cfg["exclusions"]["max_size"], 1_000_000_000);

    run_bin(
        &[
            "schedule",
            "--exclude-source",
            src_arg,
            "--exclude",
            "*.tmp",
        ],
        &vault,
        None,
    );
    let cfg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("config json");
    assert_eq!(cfg["sources"][0]["exclusions"]["patterns"][0], "*.tmp");
    assert_eq!(cfg["exclusions"]["patterns"][0], "*.iso");

    run_bin(&["schedule", "--clear-exclusions"], &vault, None);
    let cfg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("config json");
    assert!(
        cfg.get("exclusions").is_none(),
        "cleared global rules serialize away: {cfg}"
    );
    assert_eq!(cfg["sources"][0]["exclusions"]["patterns"][0], "*.tmp");

    // --clear-exclusions is mutually exclusive with --exclude.
    let bad = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(["schedule", "--clear-exclusions", "--exclude", "*.iso"])
        .env("LIMNIUM_VAULT", &vault)
        .output()
        .expect("spawn limnium");
    assert!(!bad.status.success(), "conflicting flags must fail");
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("--clear-exclusions"),
        "stderr: {}",
        String::from_utf8_lossy(&bad.stderr)
    );
}
