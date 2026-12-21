//! End-to-end CLI coverage for `limnium space`, `limnium reclaim`, and
//! `limnium duplicates` (#95, #96, #110, #111). Every test uses its own
//! unique temp directory (removed on drop) and only touches files it
//! creates there.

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
            "limnium-cli-space-{}-{name}-{n}",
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

const JUNK_NOW_MS: u64 = 2_000_000_000_000;
const JUNK_OLD_MS: u64 = JUNK_NOW_MS - 40 * 86_400_000;
const JUNK_FRESH_MS: u64 = JUNK_NOW_MS - 86_400_000;

fn set_mtime(path: &Path, ms: u64) {
    let file = fs::File::options()
        .write(true)
        .open(path)
        .expect("open for mtime");
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_millis(ms);
    file.set_times(fs::FileTimes::new().set_modified(time))
        .expect("set mtime");
}

fn canonical_path_str(path: &Path) -> String {
    fs::canonicalize(path)
        .expect("canonicalize")
        .display()
        .to_string()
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
fn start_daemon(vault: &Path, src: &Path) -> (DaemonGuard, PathBuf) {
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
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn limniumd"),
    );
    let socket = limnium_cli::ipc::socket_path(vault);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(100));
    }
    (child, socket)
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_space_scan_and_duplicates_scan_json_and_text() {
    let work = Work::new("scan");
    let vault = work.join("vault");
    let root = work.join("live");
    let big = doc_bytes(1, 120_000);
    write(&root.join("big.bin"), &big);
    write(&root.join("dir/copy.bin"), &big);
    write(&root.join("unique.bin"), &doc_bytes(2, 50_000));
    write(&root.join("docs/a.txt"), b"same txt");
    write(&root.join("docs/b.txt"), b"same txt");
    write(&work.join("outside.bin"), &doc_bytes(3, 200_000));
    #[cfg(unix)]
    {
        fs::hard_link(root.join("big.bin"), root.join("hard.bin")).expect("hardlink");
        std::os::unix::fs::symlink(work.join("outside.bin"), root.join("link.out"))
            .expect("symlink");
    }

    let root_s = path_str(&root);
    let scan = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "scan",
            root_s,
            "--summary-depth",
            "2",
            "--top",
            "5",
        ],
        "space scan",
    );
    assert_eq!(scan["root"].as_str(), Some(root_s));
    let expected_files = if cfg!(unix) { 6 } else { 5 };
    assert_eq!(scan["files"].as_u64(), Some(expected_files));
    assert_eq!(scan["dirs"].as_u64(), Some(2));
    let big_links = if cfg!(unix) { 3 } else { 2 };
    let expected_logical = 120_000 * big_links + 50_000 + 8 * 2;
    assert_eq!(scan["logical_bytes"].as_u64(), Some(expected_logical));
    let hardlink_saved = if cfg!(unix) { 120_000 } else { 0 };
    assert_eq!(
        scan["unique_bytes"].as_u64(),
        Some(expected_logical - hardlink_saved)
    );
    if cfg!(unix) {
        assert_eq!(scan["symlinks"].as_u64(), Some(1));
        assert_eq!(scan["hardlink_duplicates"].as_u64(), Some(1));
        assert_eq!(scan["hardlink_saved_bytes"].as_u64(), Some(120_000));
    }
    assert_eq!(scan["errors"].as_array().map(Vec::len), Some(0));
    assert_eq!(scan["largest_files"][0]["path"].as_str(), Some("big.bin"));
    assert_eq!(scan["largest_files"][0]["size"].as_u64(), Some(120_000));
    let hard = scan["largest_files"]
        .as_array()
        .expect("largest")
        .iter()
        .find(|file| file["path"] == "hard.bin");
    if cfg!(unix) {
        assert_eq!(
            hard.and_then(|file| file["hardlink_duplicate"].as_bool()),
            Some(true)
        );
    }
    assert!(scan["largest_files"]
        .as_array()
        .expect("largest")
        .iter()
        .all(|file| file["path"] != "link.out"));
    let top_dirs: Vec<&str> = scan["top_directories"]
        .as_array()
        .expect("top dirs")
        .iter()
        .filter_map(|dir| dir["path"].as_str())
        .collect();
    assert_eq!(top_dirs, vec!["dir", "docs"]);

    let scan_text = ok_text(&vault, &["space", "scan", root_s], "space scan text");
    assert!(scan_text.contains("space scan"), "text: {scan_text}");
    assert!(scan_text.contains("largest files:"), "text: {scan_text}");
    assert!(scan_text.contains("big.bin"), "text: {scan_text}");

    let scan_again = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "scan",
            root_s,
            "--summary-depth",
            "2",
            "--top",
            "5",
        ],
        "space scan again",
    );
    assert_eq!(scan, scan_again, "deterministic JSON output");

    let json_out = work.join("scan-report.json");
    let scan_with_out = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "scan",
            root_s,
            "--summary-depth",
            "2",
            "--top",
            "5",
            "--json-out",
            path_str(&json_out),
        ],
        "space scan --json-out",
    );
    assert_eq!(scan, scan_with_out, "--json-out keeps stdout unchanged");
    let written: serde_json::Value =
        serde_json::from_slice(&fs::read(&json_out).expect("read --json-out report"))
            .expect("--json-out report is JSON");
    assert_eq!(written, scan, "--json-out writes the same report as stdout");

    // Text output still works with --json-out, and the elevated-scan argv
    // layout (`space scan --json-out FILE ... -- <path>`) parses the same.
    let layout_out = work.join("scan-layout-report.json");
    let layout_scan = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "scan",
            "--json-out",
            path_str(&layout_out),
            "--",
            root_s,
        ],
        "space scan --json-out before -- path",
    );
    assert_eq!(layout_scan["root"].as_str(), Some(root_s));
    let layout_written: serde_json::Value =
        serde_json::from_slice(&fs::read(&layout_out).expect("read layout report"))
            .expect("layout --json-out report is JSON");
    assert_eq!(layout_written, layout_scan);
    let text_out = work.join("scan-text-report.json");
    let scan_text_with_out = ok_text(
        &vault,
        &["space", "scan", root_s, "--json-out", path_str(&text_out)],
        "space scan text --json-out",
    );
    assert!(scan_text_with_out.contains("space scan"));
    let text_written: serde_json::Value =
        serde_json::from_slice(&fs::read(&text_out).expect("read text --json-out report"))
            .expect("text --json-out report is JSON");
    assert_eq!(text_written["root"].as_str(), Some(root_s));

    let dups = ok_json(
        &vault,
        &[
            "--json",
            "duplicates",
            "scan",
            "--path",
            root_s,
            "--chunk-kb",
            "16",
            "--no-perceptual",
        ],
        "duplicates scan",
    );
    assert_eq!(dups["files_scanned"].as_u64(), Some(5));
    assert_eq!(
        dups["skipped_symlinks"].as_u64(),
        Some(u64::from(cfg!(unix)))
    );
    assert_eq!(
        dups["skipped_hardlinks"].as_u64(),
        Some(u64::from(cfg!(unix)))
    );
    assert_eq!(dups["roots"].as_array().map(Vec::len), Some(1));
    let exact = dups["exact_clusters"].as_array().expect("exact clusters");
    assert_eq!(exact.len(), 2, "big copy pair + txt pair: {dups}");
    let big_cluster = exact
        .iter()
        .find(|cluster| cluster["reclaimable_bytes"] == 120_000)
        .expect("big exact cluster");
    assert_eq!(big_cluster["kind"].as_str(), Some("exact"));
    assert_eq!(big_cluster["auto_selectable"].as_bool(), Some(true));
    assert_eq!(
        big_cluster["suggested_policy"].as_str(),
        Some("newest-wins")
    );
    assert!(big_cluster["evidence"][0]["detail"]
        .as_str()
        .unwrap_or("")
        .contains("byte-identical"));
    let member_paths: Vec<&str> = big_cluster["members"]
        .as_array()
        .expect("members")
        .iter()
        .filter_map(|member| member["path"].as_str())
        .collect();
    assert_eq!(member_paths.len(), 2);
    assert!(member_paths.iter().any(|path| path.ends_with("big.bin")));
    assert!(member_paths
        .iter()
        .any(|path| path.replace('\\', "/").ends_with("dir/copy.bin")));
    assert_eq!(dups["near_clusters"].as_array().map(Vec::len), Some(0));
    assert_eq!(
        dups["perceptual_clusters"].as_array().map(Vec::len),
        Some(0)
    );

    let dups_text = ok_text(
        &vault,
        &[
            "duplicates",
            "scan",
            "--path",
            root_s,
            "--chunk-kb",
            "16",
            "--no-perceptual",
        ],
        "duplicates scan text",
    );
    assert!(dups_text.contains("duplicates:"), "text: {dups_text}");
    assert!(
        dups_text.contains("exact duplicates (auto-selectable)"),
        "text: {dups_text}"
    );
    assert!(
        dups_text.contains("suggested newest-wins"),
        "text: {dups_text}"
    );

    let dups_again = ok_json(
        &vault,
        &[
            "--json",
            "duplicates",
            "scan",
            "--path",
            root_s,
            "--chunk-kb",
            "16",
            "--no-perceptual",
        ],
        "duplicates scan again",
    );
    assert_eq!(dups, dups_again, "deterministic duplicate scan");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_space_history_diff_snapshot_and_overview() {
    let work = Work::new("history");
    let vault = work.join("vault");
    let src = work.join("src");
    write(&src.join("docs/keep.txt"), b"keep me");
    write(&src.join("docs/grow.bin"), &doc_bytes(5, 30_000));
    write(&src.join("gone.txt"), b"temporary file");
    let src_s = path_str(&src);

    assert_ok(&run_bin(&vault, &["init"]), "init");
    assert_ok(
        &run_bin(
            &vault,
            &["backup", src_s, "--tag", "t1", "--chunk-kb", "16"],
        ),
        "backup t1",
    );
    let mut grown = doc_bytes(5, 30_000);
    grown.extend_from_slice(&doc_bytes(6, 10_000));
    write(&src.join("docs/grow.bin"), &grown);
    fs::remove_file(src.join("gone.txt")).expect("remove gone");
    write(&src.join("new/added.txt"), b"a brand new file");
    write(&src.join("docs/sub/nested.bin"), &doc_bytes(7, 20_000));
    assert_ok(
        &run_bin(
            &vault,
            &["backup", src_s, "--tag", "t2", "--chunk-kb", "16"],
        ),
        "backup t2",
    );

    let history = ok_json(&vault, &["--json", "space", "history"], "space history");
    assert!(history["snapshots"].as_array().map_or(0, Vec::len) >= 2);
    assert_eq!(history["snapshots"][0]["seq"].as_u64(), Some(1));
    assert_eq!(
        history["snapshots"][0]["logical_bytes"].as_u64(),
        Some(30_021)
    );
    assert_eq!(
        history["snapshots"][0]["delta_logical_bytes"].as_i64(),
        Some(30_021)
    );
    assert_eq!(history["snapshots"][0]["delta_files"].as_i64(), Some(3));
    assert_eq!(history["snapshots"][1]["seq"].as_u64(), Some(2));
    assert_eq!(
        history["snapshots"][1]["logical_bytes"].as_u64(),
        Some(60_023)
    );
    assert_eq!(
        history["snapshots"][1]["delta_logical_bytes"].as_i64(),
        Some(30_002)
    );
    assert_eq!(history["snapshots"][1]["delta_files"].as_i64(), Some(1));
    assert_eq!(history["sources"].as_array().map(Vec::len), Some(1));
    assert_eq!(history["sources"][0]["snapshots"].as_u64(), Some(2));
    assert_eq!(history["sources"][0]["growth_bytes"].as_i64(), Some(30_002));

    let limited = ok_json(
        &vault,
        &["--json", "space", "history", "--limit", "1"],
        "space history limited",
    );
    assert_eq!(limited["snapshots"].as_array().map(Vec::len), Some(1));
    assert_eq!(limited["snapshots"][0]["seq"].as_u64(), Some(2));
    let filtered = ok_json(
        &vault,
        &["--json", "space", "history", "--source", "no-match"],
        "space history filtered",
    );
    assert_eq!(filtered["snapshots"].as_array().map(Vec::len), Some(0));

    let snapshot = ok_json(
        &vault,
        &["--json", "space", "snapshot", "--seq", "1"],
        "space snapshot",
    );
    assert_eq!(snapshot["snapshot_seq"].as_u64(), Some(1));
    assert_eq!(snapshot["logical_bytes"].as_u64(), Some(30_021));
    assert_eq!(snapshot["files"].as_u64(), Some(3));
    assert_eq!(snapshot["allocated_bytes"].as_u64(), Some(0));
    let latest = ok_json(
        &vault,
        &["--json", "space", "snapshot"],
        "space snapshot latest",
    );
    assert_eq!(latest["snapshot_seq"].as_u64(), Some(2));
    assert_eq!(latest["logical_bytes"].as_u64(), Some(60_023));

    let diff = ok_json(&vault, &["--json", "space", "diff", "1", "2"], "space diff");
    assert_eq!(diff["from"].as_u64(), Some(1));
    assert_eq!(diff["to"].as_u64(), Some(2));
    assert_eq!(diff["removed"].as_u64(), Some(1));
    assert_eq!(diff["top_removed"][0]["path"].as_str(), Some("gone.txt"));
    assert_eq!(diff["top_removed"][0]["old_size"].as_u64(), Some(14));
    let grow = diff["top_growth"]
        .as_array()
        .expect("top growth")
        .iter()
        .find(|entry| entry["path"] == "docs/grow.bin")
        .expect("grow bin delta");
    assert_eq!(grow["delta_bytes"].as_i64(), Some(10_000));
    let nested = diff["top_growth"]
        .as_array()
        .expect("top growth")
        .iter()
        .find(|entry| entry["path"] == "docs/sub/nested.bin")
        .expect("nested added");
    assert_eq!(nested["delta_bytes"].as_i64(), Some(20_000));
    let docs = diff["top_folders"]
        .as_array()
        .expect("top folders")
        .iter()
        .find(|folder| folder["path"] == "docs")
        .expect("docs folder");
    assert_eq!(docs["delta_bytes"].as_i64(), Some(30_000));
    assert_eq!(
        diff["largest_files"][0]["path"].as_str(),
        Some("docs/grow.bin")
    );
    assert_eq!(diff["largest_files"][0]["size"].as_u64(), Some(40_000));

    let overview = ok_json(
        &vault,
        &["--json", "space", "overview", "--path", src_s],
        "space overview",
    );
    assert_eq!(overview["vault"]["snapshots"].as_u64(), Some(2));
    assert_eq!(overview["vault"]["logical_bytes"].as_u64(), Some(60_023));
    assert_eq!(overview["live"]["files"].as_u64(), Some(4));
    assert_eq!(overview["snapshot"]["snapshot_seq"].as_u64(), Some(2));
    assert_eq!(
        overview["history"]["snapshots"].as_array().map(Vec::len),
        Some(2)
    );
    assert!(overview["vault"]["dedup_savings_bytes"].is_u64());

    let history_text = ok_text(&vault, &["space", "history"], "history text");
    assert!(
        history_text.contains("snapshot history"),
        "text: {history_text}"
    );
    assert!(history_text.contains("sources:"), "text: {history_text}");
    let diff_text = ok_text(&vault, &["space", "diff", "1", "2"], "diff text");
    assert!(diff_text.contains("time travel:"), "text: {diff_text}");
    assert!(diff_text.contains("top removed:"), "text: {diff_text}");
    let snapshot_text = ok_text(
        &vault,
        &["space", "snapshot", "--seq", "2"],
        "snapshot text",
    );
    assert!(
        snapshot_text.contains("snapshot #2 tree"),
        "text: {snapshot_text}"
    );
    let overview_text = ok_text(
        &vault,
        &["space", "overview", "--path", src_s],
        "overview text",
    );
    assert!(
        overview_text.contains("dedup+compression savings:"),
        "text: {overview_text}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_reclaim_simulate_safe_cleanup_execute_and_undo() {
    let work = Work::new("reclaim");
    let vault = work.join("vault");
    let src = work.join("src");
    let src_s = path_str(&src);
    write(&src.join("data.bin"), &doc_bytes(30, 60_000));
    assert_ok(&run_bin(&vault, &["init"]), "init");
    assert_ok(
        &run_bin(
            &vault,
            &["backup", src_s, "--tag", "t1", "--chunk-kb", "16"],
        ),
        "backup t1",
    );
    write(&src.join("data.bin"), &doc_bytes(31, 120_000));
    assert_ok(
        &run_bin(
            &vault,
            &["backup", src_s, "--tag", "t2", "--chunk-kb", "16"],
        ),
        "backup t2",
    );
    write(&src.join("victim.txt"), b"victim bytes");
    write(&src.join("sub/nested.txt"), b"nested victim bytes");
    let victim_path = work.join("src/victim.txt");
    let nested_path = work.join("src/sub/nested.txt");
    let plan_path = work.join("plan.json");
    let trash = work.join("trash");
    let restored = work.join("restored");

    let simulated = ok_json(
        &vault,
        &[
            "--json",
            "reclaim",
            "simulate",
            "--keep-latest",
            "1",
            "--free",
            "1GB",
            "--capacity",
            "10GB",
            "--source",
            src_s,
            "--candidate",
            "victim.txt",
            "--candidate",
            "sub/nested.txt",
            "--dry-run",
        ],
        "reclaim simulate",
    );
    assert_eq!(
        simulated["retention"]["policy_applied"].as_bool(),
        Some(true)
    );
    assert_eq!(simulated["retention"]["snapshots_kept"].as_u64(), Some(1));
    assert_eq!(
        simulated["retention"]["snapshots_deleted"].as_u64(),
        Some(1)
    );
    assert_eq!(
        simulated["retention"]["deleted_seqs"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(simulated["restore_epochs_affected"].as_u64(), Some(1));
    assert_eq!(simulated["restore_epochs_remaining"].as_u64(), Some(1));
    assert_eq!(simulated["cleanup"]["eligible_count"].as_u64(), Some(2));
    assert_eq!(simulated["cleanup"]["eligible_bytes"].as_u64(), Some(31));
    assert_eq!(simulated["live_bytes_reclaimable_now"].as_u64(), Some(31));
    assert!(simulated["tier"].is_object());
    assert!(simulated["costs"]["current_monthly_usd"].is_number());
    assert_eq!(
        simulated["fill"]["free_bytes"].as_u64(),
        Some(1_000_000_000)
    );
    assert_eq!(
        simulated["fill"]["capacity_bytes"].as_u64(),
        Some(10_000_000_000)
    );
    assert!(simulated["fill"]["observed_bytes_per_day"].is_number());
    assert_eq!(simulated["growth"].as_array().map(Vec::len), Some(1));
    assert_eq!(simulated["growth"][0]["bytes_grown"].as_i64(), Some(60_000));
    assert!(simulated["notes"]
        .as_array()
        .expect("notes")
        .iter()
        .any(|note| note.as_str().unwrap_or("").contains("simulation only")));
    // Simulation never mutates: files and snapshots unchanged.
    assert!(victim_path.is_file());
    assert!(nested_path.is_file());
    let snaps_after_sim = ok_json(&vault, &["--json", "snapshots"], "snapshots after sim");
    assert_eq!(snaps_after_sim.as_array().map(Vec::len), Some(2));

    let sim_text = ok_text(
        &vault,
        &[
            "reclaim",
            "simulate",
            "--keep-latest",
            "1",
            "--source",
            src_s,
            "--candidate",
            "victim.txt",
        ],
        "simulate text",
    );
    assert!(
        sim_text.contains("reclaim simulation (read-only)"),
        "text: {sim_text}"
    );
    assert!(sim_text.contains("cleanup candidates:"), "text: {sim_text}");

    let cleanup = ok_json(
        &vault,
        &[
            "--json",
            "reclaim",
            "cleanup",
            "--source",
            src_s,
            "--candidate",
            "victim.txt",
            "--candidate",
            "sub/nested.txt",
            "--backup",
            "--tag",
            "pre-cleanup",
            "--out",
            path_str(&plan_path),
        ],
        "reclaim cleanup",
    );
    let plan_id = cleanup["plan_id"].as_str().expect("plan id").to_string();
    assert_eq!(cleanup["backup_seq"].as_u64(), Some(3));
    assert_eq!(cleanup["backup_tag"].as_str(), Some("pre-cleanup"));
    assert_eq!(cleanup["total_bytes"].as_u64(), Some(31));
    let plan_files: Vec<&str> = cleanup["files"]
        .as_array()
        .expect("plan files")
        .iter()
        .filter_map(|file| file["path"].as_str())
        .collect();
    assert_eq!(plan_files, vec!["sub/nested.txt", "victim.txt"]);
    assert!(victim_path.is_file(), "building the plan touches nothing");
    assert!(nested_path.is_file());
    let snaps_after_backup = ok_json(&vault, &["--json", "snapshots"], "snapshots after backup");
    assert_eq!(snaps_after_backup.as_array().map(Vec::len), Some(3));
    let on_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&plan_path).expect("read plan"))
            .expect("plan json");
    assert_eq!(on_disk, cleanup, "written plan matches printed plan");

    // Execute without confirmation is refused; files stay put.
    let no_confirm = run_bin(
        &vault,
        &[
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--trash-dir",
            path_str(&trash),
        ],
    );
    assert!(!no_confirm.status.success(), "missing confirm must fail");
    let error_json: serde_json::Value =
        serde_json::from_slice(&no_confirm.stdout).expect("error json");
    assert_eq!(error_json["ok"].as_bool(), Some(false));
    assert!(error_json["error"]
        .as_str()
        .unwrap_or("")
        .contains("confirmation"));
    assert!(victim_path.is_file());
    assert!(!trash.exists());
    // Wrong confirmation is also refused.
    let wrong_confirm = run_bin(
        &vault,
        &[
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            "not-the-plan-id",
            "--trash-dir",
            path_str(&trash),
        ],
    );
    assert!(!wrong_confirm.status.success());
    assert!(victim_path.is_file());

    let dry = ok_json(
        &vault,
        &[
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--trash-dir",
            path_str(&trash),
            "--dry-run",
        ],
        "execute dry run",
    );
    assert_eq!(dry["dry_run"].as_bool(), Some(true));
    assert_eq!(dry["executed"].as_bool(), Some(false));
    assert_eq!(dry["moved"].as_array().map(Vec::len), Some(2));
    assert!(victim_path.is_file());
    assert!(nested_path.is_file());
    assert!(!trash.exists());
    let dry_text = ok_text(
        &vault,
        &[
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--trash-dir",
            path_str(&trash),
            "--dry-run",
        ],
        "execute dry run text",
    );
    assert!(
        dry_text.contains("cleanup execute (dry run)"),
        "text: {dry_text}"
    );

    let executed = ok_json(
        &vault,
        &[
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            &plan_id,
            "--trash-dir",
            path_str(&trash),
        ],
        "execute confirmed",
    );
    assert_eq!(executed["executed"].as_bool(), Some(true));
    assert_eq!(executed["dry_run"].as_bool(), Some(false));
    assert_eq!(executed["moved"].as_array().map(Vec::len), Some(2));
    assert_eq!(executed["total_bytes"].as_u64(), Some(31));
    assert_eq!(executed["backup_seq"].as_u64(), Some(3));
    assert!(!victim_path.exists());
    assert!(!nested_path.exists());
    assert_eq!(
        fs::read(trash.join("victim.txt")).expect("trashed victim"),
        b"victim bytes"
    );
    assert_eq!(
        fs::read(trash.join("nested.txt")).expect("trashed nested"),
        b"nested victim bytes"
    );
    assert!(
        src.join("data.bin").is_file(),
        "non-candidate file untouched"
    );

    let undo = ok_json(
        &vault,
        &[
            "--json",
            "reclaim",
            "undo",
            "--plan",
            path_str(&plan_path),
            "--to",
            path_str(&restored),
        ],
        "reclaim undo",
    );
    assert_eq!(undo["plan_id"].as_str(), Some(plan_id.as_str()));
    assert_eq!(undo["backup_seq"].as_u64(), Some(3));
    assert_eq!(
        fs::read(restored.join("victim.txt")).expect("restored victim"),
        b"victim bytes"
    );
    assert_eq!(
        fs::read(restored.join("sub/nested.txt")).expect("restored nested"),
        b"nested victim bytes"
    );
    assert_eq!(
        fs::read(restored.join("data.bin")).expect("restored data"),
        doc_bytes(31, 120_000)
    );
    let undo_text = ok_text(
        &vault,
        &[
            "reclaim",
            "undo",
            "--plan",
            path_str(&plan_path),
            "--to",
            path_str(&work.join("restored2")),
        ],
        "undo text",
    );
    assert!(undo_text.contains("cleanup undo"), "text: {undo_text}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_duplicates_cleanup_trust_law_and_cross_snapshot() {
    let work = Work::new("dups-cleanup");
    let vault = work.join("vault");
    let src = work.join("src");
    let src_s = path_str(&src);
    let exact = doc_bytes(1, 40_000);
    write(&src.join("exact_a.bin"), &exact);
    write(&src.join("dir/exact_b.bin"), &exact);
    let base = doc_bytes(2, 200_000);
    write(&src.join("near_orig.bin"), &base);
    let mut variant = Vec::with_capacity(196_000);
    variant.extend_from_slice(&base[..98_000]);
    variant.extend_from_slice(&base[102_000..]);
    write(&src.join("near_edit.bin"), &variant);

    assert_ok(&run_bin(&vault, &["init"]), "init");
    assert_ok(
        &run_bin(
            &vault,
            &["backup", src_s, "--tag", "base", "--chunk-kb", "4"],
        ),
        "base backup",
    );

    let scan = ok_json(
        &vault,
        &[
            "--json",
            "duplicates",
            "scan",
            "--path",
            src_s,
            "--chunk-kb",
            "4",
            "--min-jaccard",
            "0.2",
        ],
        "duplicates scan",
    );
    let exact_clusters = scan["exact_clusters"].as_array().expect("exact");
    assert_eq!(exact_clusters.len(), 1, "exact pair: {scan}");
    assert_eq!(
        exact_clusters[0]["reclaimable_bytes"].as_u64(),
        Some(40_000)
    );
    assert_eq!(exact_clusters[0]["auto_selectable"].as_bool(), Some(true));
    let near_clusters = scan["near_clusters"].as_array().expect("near");
    assert_eq!(near_clusters.len(), 1, "near pair: {scan}");
    assert_eq!(near_clusters[0]["kind"].as_str(), Some("near"));
    assert_eq!(near_clusters[0]["auto_selectable"].as_bool(), Some(false));
    assert_eq!(
        near_clusters[0]["suggested_policy"].as_str(),
        Some("largest-wins")
    );
    assert!(near_clusters[0]["suggested_keep"][0]
        .as_str()
        .unwrap_or("")
        .ends_with("near_orig.bin"));
    assert!(near_clusters[0]["evidence"][0]["detail"]
        .as_str()
        .unwrap_or("")
        .contains("shared content-defined chunks"));
    assert!(scan["similar_potential_bytes"].as_u64().unwrap_or(0) > 0);

    let only_exact = ok_json(
        &vault,
        &[
            "--json",
            "duplicates",
            "scan",
            "--path",
            src_s,
            "--chunk-kb",
            "4",
            "--min-jaccard",
            "0.2",
            "--only-exact",
        ],
        "duplicates only-exact",
    );
    assert_eq!(
        only_exact["exact_clusters"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        only_exact["near_clusters"].as_array().map(Vec::len),
        Some(0)
    );
    assert_eq!(
        only_exact["perceptual_clusters"].as_array().map(Vec::len),
        Some(0)
    );

    let scan_text = ok_text(
        &vault,
        &[
            "duplicates",
            "scan",
            "--path",
            src_s,
            "--chunk-kb",
            "4",
            "--min-jaccard",
            "0.2",
        ],
        "duplicates scan text",
    );
    assert!(
        scan_text.contains("exact duplicates (auto-selectable)"),
        "text: {scan_text}"
    );
    assert!(
        scan_text.contains("near duplicates (review required)"),
        "text: {scan_text}"
    );

    let plan_path = work.join("dplan.json");
    let cleanup = ok_json(
        &vault,
        &[
            "--json",
            "duplicates",
            "cleanup",
            "--path",
            src_s,
            "--policy",
            "newest-wins",
            "--chunk-kb",
            "4",
            "--min-jaccard",
            "0.2",
            "--backup",
            "--tag",
            "pre-cleanup",
            "--out",
            path_str(&plan_path),
        ],
        "duplicates cleanup",
    );
    assert_eq!(cleanup["selected"]["policy"].as_str(), Some("newest-wins"));
    assert_eq!(cleanup["selected"]["clusters_selected"].as_u64(), Some(1));
    assert_eq!(
        cleanup["selected"]["review_only_clusters"].as_u64(),
        Some(1),
        "near cluster is never auto-selected"
    );
    assert_eq!(
        cleanup["selected"]["candidates"].as_array().map(Vec::len),
        Some(1)
    );
    let candidate = cleanup["selected"]["candidates"][0]["path"]
        .as_str()
        .expect("candidate path");
    assert!(candidate.ends_with("exact_a.bin") || candidate.ends_with("exact_b.bin"));
    let plan_id = cleanup["plan"]["plan_id"]
        .as_str()
        .expect("plan id")
        .to_string();
    assert_eq!(cleanup["plan"]["backup_seq"].as_u64(), Some(2));
    let plan_files: Vec<&str> = cleanup["plan"]["files"]
        .as_array()
        .expect("plan files")
        .iter()
        .filter_map(|file| file["path"].as_str())
        .collect();
    assert_eq!(plan_files.len(), 1);
    assert!(
        !plan_files[0].contains("near_"),
        "similar files not selected"
    );
    // Both exact copies and both near files still exist after planning.
    assert!(src.join("exact_a.bin").is_file());
    assert!(src.join("dir/exact_b.bin").is_file());
    assert!(src.join("near_orig.bin").is_file());
    assert!(src.join("near_edit.bin").is_file());

    let cleanup_text = ok_text(
        &vault,
        &[
            "duplicates",
            "cleanup",
            "--path",
            src_s,
            "--policy",
            "keep-all",
            "--chunk-kb",
            "4",
            "--min-jaccard",
            "0.2",
        ],
        "duplicates cleanup keep-all text",
    );
    assert!(
        cleanup_text.contains("duplicates cleanup"),
        "text: {cleanup_text}"
    );
    assert!(
        cleanup_text.contains("cleanup plan"),
        "text: {cleanup_text}"
    );

    let trash = work.join("trash");
    let executed = ok_json(
        &vault,
        &[
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            &plan_id,
            "--trash-dir",
            path_str(&trash),
        ],
        "execute duplicate cleanup",
    );
    assert_eq!(executed["executed"].as_bool(), Some(true));
    assert_eq!(executed["moved"].as_array().map(Vec::len), Some(1));
    // Exactly one of the exact copies moved to trash; similar remain.
    let remaining_exact = usize::from(src.join("exact_a.bin").exists())
        + usize::from(src.join("dir/exact_b.bin").exists());
    assert_eq!(remaining_exact, 1, "one exact copy kept");
    assert!(src.join("near_orig.bin").is_file());
    assert!(src.join("near_edit.bin").is_file());
    assert_eq!(fs::read_dir(&trash).expect("trash").count(), 1);
    let trashed = fs::read_dir(&trash)
        .expect("trash")
        .next()
        .expect("one entry")
        .expect("entry")
        .path();
    assert_eq!(fs::read(&trashed).expect("trashed bytes"), exact);

    // Cross-snapshot scan: both snapshots (base + pre-cleanup backup) hold
    // the same exact and near content; members are snapshot members only.
    let cross = ok_json(
        &vault,
        &[
            "--json",
            "duplicates",
            "scan",
            "--from-snapshots",
            "--chunk-kb",
            "4",
            "--min-jaccard",
            "0.2",
        ],
        "duplicates from snapshots",
    );
    assert_eq!(
        cross["snapshots_scanned"].as_array().map(Vec::len),
        Some(2),
        "two snapshots: {cross}"
    );
    assert_eq!(cross["roots"].as_array().map(Vec::len), Some(0));
    let cross_exact = cross["exact_clusters"].as_array().expect("exact");
    assert!(
        cross_exact.iter().any(|cluster| cluster["members"]
            .as_array()
            .is_some_and(|members| members.len() == 4)),
        "exact pair in both snapshots: {cross_exact:?}"
    );
    for cluster in cross_exact {
        for member in cluster["members"].as_array().expect("members") {
            assert_eq!(member["origin"]["kind"].as_str(), Some("snapshot"));
            assert!(member["origin"]["seq"].as_u64().is_some());
        }
    }
    let cross_near = cross["near_clusters"].as_array().expect("near");
    assert!(!cross_near.is_empty(), "near cluster across snapshots");
    for cluster in cross_near {
        for member in cluster["members"].as_array().expect("members") {
            assert_eq!(member["origin"]["kind"].as_str(), Some("snapshot"));
        }
    }

    // Filtering works end to end.
    let txt_only = ok_json(
        &vault,
        &[
            "--json",
            "duplicates",
            "scan",
            "--path",
            src_s,
            "--extension",
            "txt",
        ],
        "extension filter",
    );
    assert_eq!(txt_only["files_scanned"].as_u64(), Some(0));
    assert!(txt_only["skipped_filtered"].as_u64().unwrap_or(0) > 0);
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn cli_daemon_space_and_duplicates_ipc() {
    use std::time::{Duration, Instant};

    let work = Work::new("ipc");
    let vault = work.join("vault");
    let src = work.join("src");
    let src_s = path_str(&src);
    write(&src.join("data.bin"), &doc_bytes(1, 80_000));
    assert_ok(&run_bin(&vault, &["init"]), "init");
    assert_ok(
        &run_bin(
            &vault,
            &["backup", src_s, "--tag", "t1", "--chunk-kb", "16"],
        ),
        "backup t1",
    );
    let mut grown = doc_bytes(1, 80_000);
    grown.extend_from_slice(&doc_bytes(2, 4_000));
    write(&src.join("data.bin"), &grown);
    assert_ok(
        &run_bin(
            &vault,
            &["backup", src_s, "--tag", "t2", "--chunk-kb", "16"],
        ),
        "backup t2",
    );

    let mut child = DaemonGuard(
        Command::new(env!("CARGO_BIN_EXE_limniumd"))
            .args([
                "--vault",
                path_str(&vault),
                "--source",
                src_s,
                "--rpo",
                "3600",
            ])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn limniumd"),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let socket = limnium_cli::ipc::socket_path(&vault);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(100));
    }

    let scan = ok_json(
        &vault,
        &["--daemon", "--json", "space", "scan", src_s],
        "daemon space scan",
    );
    assert_eq!(scan["files"].as_u64(), Some(1));
    assert!(scan["logical_bytes"].as_u64().unwrap_or(0) > 0);

    let daemon_out = work.join("daemon-scan-report.json");
    let scan_with_out = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "space",
            "scan",
            src_s,
            "--json-out",
            path_str(&daemon_out),
        ],
        "daemon space scan --json-out",
    );
    assert_eq!(scan_with_out, scan);
    let daemon_written: serde_json::Value =
        serde_json::from_slice(&fs::read(&daemon_out).expect("read daemon --json-out report"))
            .expect("daemon --json-out report is JSON");
    assert_eq!(daemon_written, scan_with_out);

    let history = ok_json(
        &vault,
        &["--daemon", "--json", "space", "history"],
        "daemon space history",
    );
    assert!(history["snapshots"].as_array().map_or(0, Vec::len) >= 2);

    let diff = ok_json(
        &vault,
        &["--daemon", "--json", "space", "diff", "1", "2"],
        "daemon space diff",
    );
    assert_eq!(diff["from"].as_u64(), Some(1));
    assert!(diff["top_growth"]
        .as_array()
        .is_some_and(|entries| entries.iter().any(|entry| entry["path"] == "data.bin")));

    let snapshot = ok_json(
        &vault,
        &["--daemon", "--json", "space", "snapshot", "--seq", "1"],
        "daemon space snapshot",
    );
    assert_eq!(snapshot["snapshot_seq"].as_u64(), Some(1));

    let libraries_home = work.join("libraries-home");
    fs::create_dir_all(libraries_home.join("Music")).expect("libraries home");
    let libraries = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "space",
            "libraries",
            "--home",
            path_str(&libraries_home),
        ],
        "daemon space libraries",
    );
    assert_eq!(libraries["home"].as_str(), Some(path_str(&libraries_home)));
    let found = libraries["libraries"].as_array().expect("libraries array");
    assert_eq!(found.len(), 1, "{libraries}");
    assert_eq!(found[0]["kind"].as_str(), Some("music"));
    assert_eq!(found[0]["label"].as_str(), Some("Music"));
    assert_eq!(
        found[0]["path"].as_str(),
        Some(path_str(&libraries_home.join("Music")))
    );

    let snap_dups = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "duplicates",
            "scan",
            "--from-snapshots",
            "--chunk-kb",
            "16",
        ],
        "daemon duplicates snapshots",
    );
    assert!(
        snap_dups["snapshots_scanned"]
            .as_array()
            .map_or(0, Vec::len)
            >= 2
    );
    let live_dups = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "duplicates",
            "scan",
            "--path",
            src_s,
            "--chunk-kb",
            "16",
            "--only-exact",
        ],
        "daemon duplicates live",
    );
    assert_eq!(live_dups["files_scanned"].as_u64(), Some(1));
    assert!(live_dups["near_clusters"]
        .as_array()
        .is_some_and(Vec::is_empty));

    // Reclaim simulate is read-only and available over daemon IPC.
    let simulate = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "simulate",
            "--keep-latest",
            "1",
        ],
        "daemon reclaim simulate",
    );
    let total = simulate["retention"]["snapshots_total"]
        .as_u64()
        .expect("snapshots_total");
    assert!(total >= 2, "daemon vault has at least the two backups");
    assert_eq!(simulate["retention"]["snapshots_kept"].as_u64(), Some(1));
    assert_eq!(
        simulate["retention"]["snapshots_deleted"].as_u64(),
        Some(total - 1)
    );

    // Safe cleanup is available over daemon IPC: build a plan without
    // touching files (dry run: no vault snapshot is taken).
    let plan_path = work.join("daemon-plan.json");
    let cleanup = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "cleanup",
            "--source",
            src_s,
            "--candidate",
            "data.bin",
            "--backup",
            "--dry-run",
            "--out",
            path_str(&plan_path),
        ],
        "daemon reclaim cleanup",
    );
    assert_eq!(cleanup["files"].as_array().map(Vec::len), Some(1));
    assert!(
        cleanup["backup_seq"].is_null(),
        "dry run skips the snapshot: {cleanup}"
    );
    assert!(src.join("data.bin").is_file(), "plan build touches nothing");
    let on_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&plan_path).expect("read daemon plan"))
            .expect("daemon plan json");
    assert_eq!(on_disk, cleanup, "daemon written plan matches reply");

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = child.0.wait();
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn cli_daemon_safe_cleanup_plan_execute_undo_ipc() {
    let work = Work::new("c1");
    let vault = work.join("vault");
    let src = work.join("src");
    let src_s = path_str(&src);
    write(&src.join("keep.txt"), b"keep me");
    write(&src.join("victim.txt"), b"victim bytes");
    write(&src.join("sub/nested.txt"), b"nested victim bytes");
    assert_ok(&run_bin(&vault, &["init"]), "init");
    let (mut daemon, _socket) = start_daemon(&vault, &src);

    let plan_path = work.join("plan.json");
    let trash = work.join("trash");
    let cleanup = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "cleanup",
            "--source",
            src_s,
            "--candidate",
            "victim.txt",
            "--candidate",
            "sub/nested.txt",
            "--backup",
            "--tag",
            "pre-cleanup",
            "--out",
            path_str(&plan_path),
        ],
        "daemon reclaim cleanup",
    );
    let plan_id = cleanup["plan_id"].as_str().expect("plan id").to_string();
    let backup_seq = cleanup["backup_seq"]
        .as_u64()
        .expect("pre-cleanup backup snapshot");
    assert!(backup_seq >= 1, "backup snapshot recorded: {cleanup}");
    assert_eq!(cleanup["backup_tag"].as_str(), Some("pre-cleanup"));
    assert_eq!(cleanup["total_bytes"].as_u64(), Some(12 + 19));
    let plan_files: Vec<&str> = cleanup["files"]
        .as_array()
        .expect("plan files")
        .iter()
        .filter_map(|file| file["path"].as_str())
        .collect();
    assert_eq!(plan_files, vec!["sub/nested.txt", "victim.txt"]);
    assert!(src.join("victim.txt").is_file(), "plan build moves nothing");
    assert!(
        src.join("sub/nested.txt").is_file(),
        "plan build moves nothing"
    );
    assert!(src.join("keep.txt").is_file());
    let on_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&plan_path).expect("read plan"))
            .expect("plan json");
    assert_eq!(on_disk, cleanup);

    // Missing confirmation is refused; files stay put.
    let no_confirm = run_bin(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--trash-dir",
            path_str(&trash),
        ],
    );
    assert!(!no_confirm.status.success(), "missing confirm must fail");
    let error = String::from_utf8_lossy(&no_confirm.stderr).into_owned();
    assert!(
        error.contains("confirmation"),
        "missing-confirm error must be explained: {error}"
    );
    assert!(src.join("victim.txt").is_file());
    assert!(!trash.exists(), "no trash directory without confirmation");

    // Wrong confirmation token is refused too.
    let wrong = run_bin(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            "not-the-plan-id",
            "--trash-dir",
            path_str(&trash),
        ],
    );
    assert!(!wrong.status.success(), "wrong confirm must fail");
    assert!(
        String::from_utf8_lossy(&wrong.stderr).contains("confirmation"),
        "wrong-confirm error must be explained: {}",
        String::from_utf8_lossy(&wrong.stderr)
    );
    assert!(src.join("victim.txt").is_file());

    // Dry run validates and reports without touching files or trash.
    let dry = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--trash-dir",
            path_str(&trash),
            "--dry-run",
        ],
        "daemon execute dry run",
    );
    assert_eq!(dry["dry_run"].as_bool(), Some(true));
    assert_eq!(dry["executed"].as_bool(), Some(false));
    assert_eq!(dry["moved"].as_array().map(Vec::len), Some(2));
    assert!(src.join("victim.txt").is_file());
    assert!(!trash.exists());

    // A tampered plan (contents changed while keeping the old plan id)
    // is refused before anything moves.
    let mut tampered = cleanup.clone();
    tampered["total_bytes"] = serde_json::json!(1);
    let tampered_path = work.join("tampered.json");
    fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered).expect("tampered json"),
    )
    .expect("write tampered");
    let refused = run_bin(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&tampered_path),
            "--confirm",
            &plan_id,
            "--trash-dir",
            path_str(&trash),
        ],
    );
    assert!(!refused.status.success(), "tampered plan must fail");
    let error = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(
        error.contains("integrity"),
        "tampered-plan error must be explained: {error}"
    );
    assert!(src.join("victim.txt").is_file());
    assert!(src.join("sub/nested.txt").is_file());

    // Confirmed execution moves only the listed files to Trash.
    let executed = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            &plan_id,
            "--trash-dir",
            path_str(&trash),
        ],
        "daemon execute confirmed",
    );
    assert_eq!(executed["executed"].as_bool(), Some(true));
    assert_eq!(executed["moved"].as_array().map(Vec::len), Some(2));
    assert_eq!(executed["backup_seq"].as_u64(), Some(backup_seq));
    assert!(!src.join("victim.txt").exists());
    assert!(!src.join("sub/nested.txt").exists());
    assert!(src.join("keep.txt").is_file(), "non-candidate untouched");
    assert_eq!(
        fs::read(trash.join("victim.txt")).expect("trashed victim"),
        b"victim bytes"
    );
    assert_eq!(
        fs::read(trash.join("nested.txt")).expect("trashed nested"),
        b"nested victim bytes"
    );

    // Vault-backed undo restores the pre-cleanup snapshot into `--to`.
    let restored = work.join("restored");
    let undo = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "undo",
            "--plan",
            path_str(&plan_path),
            "--to",
            path_str(&restored),
        ],
        "daemon reclaim undo",
    );
    assert_eq!(undo["plan_id"].as_str(), Some(plan_id.as_str()));
    assert_eq!(undo["backup_seq"].as_u64(), Some(backup_seq));
    assert_eq!(
        fs::read(restored.join("victim.txt")).expect("restored victim"),
        b"victim bytes"
    );
    assert_eq!(
        fs::read(restored.join("sub/nested.txt")).expect("restored nested"),
        b"nested victim bytes"
    );
    assert_eq!(
        fs::read(restored.join("keep.txt")).expect("restored keep"),
        b"keep me"
    );
    let undo_text = ok_text(
        &vault,
        &[
            "--daemon",
            "reclaim",
            "undo",
            "--plan",
            path_str(&plan_path),
            "--to",
            path_str(&work.join("restored2")),
        ],
        "daemon undo text",
    );
    assert!(undo_text.contains("cleanup undo"), "text: {undo_text}");

    // Direct IPC callers can supply a default candidate reason.
    let direct = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::SpaceCleanupPlan {
            source: src_s.to_string(),
            candidates: vec![limnium_core::space::CleanupCandidate::new("keep.txt", "")],
            reason: Some("scratch".to_string()),
            selector: None,
            backup: false,
            tag: None,
            dry_run: false,
        },
    )
    .expect("direct cleanup plan ipc");
    assert!(direct.ok, "direct plan request: {:?}", direct.error);
    let plan = direct.result.expect("plan result");
    assert_eq!(plan["files"][0]["reason"].as_str(), Some("scratch"));

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = daemon.0.wait();
}

#[cfg(unix)]
#[test]
fn cli_daemon_cleanup_rejects_changed_file_ipc() {
    let work = Work::new("c2");
    let vault = work.join("vault");
    let src = work.join("src");
    let src_s = path_str(&src);
    write(&src.join("changed.txt"), b"original content");
    write(&src.join("steady.txt"), b"steady");
    assert_ok(&run_bin(&vault, &["init"]), "init");
    let (mut daemon, _socket) = start_daemon(&vault, &src);
    let plan_path = work.join("plan.json");
    let trash = work.join("trash");
    let cleanup = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "cleanup",
            "--source",
            src_s,
            "--candidate",
            "changed.txt",
            "--candidate",
            "steady.txt",
            "--out",
            path_str(&plan_path),
        ],
        "daemon plan without backup",
    );
    assert!(
        cleanup["backup_seq"].is_null(),
        "no backup snapshot without --backup"
    );
    let plan_id = cleanup["plan_id"].as_str().expect("plan id").to_string();
    // Change one listed file after the plan was built.
    write(&src.join("changed.txt"), b"tampered content!");
    let refused = run_bin(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            &plan_id,
            "--trash-dir",
            path_str(&trash),
        ],
    );
    assert!(!refused.status.success(), "changed file must be refused");
    let error = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(
        error.contains("changed"),
        "error must explain the change: {error}"
    );
    assert!(src.join("changed.txt").is_file(), "changed file not moved");
    assert!(
        src.join("steady.txt").is_file(),
        "no partial batch move before validation"
    );
    assert!(!trash.exists(), "nothing moved before validation");

    // Without a pre-cleanup snapshot, vault undo is refused too.
    let undo = run_bin(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "undo",
            "--plan",
            path_str(&plan_path),
            "--to",
            path_str(&work.join("restored")),
        ],
    );
    assert!(!undo.status.success(), "undo without backup must fail");
    let error = String::from_utf8_lossy(&undo.stderr).into_owned();
    assert!(
        error.contains("no vault backup snapshot"),
        "undo error must be explained: {error}"
    );
    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = daemon.0.wait();
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn cli_daemon_duplicates_cleanup_plan_ipc() {
    let work = Work::new("c3");
    let vault = work.join("vault");
    let src = work.join("src");
    let src_s = path_str(&src);
    let exact = doc_bytes(1, 40_000);
    write(&src.join("exact_a.bin"), &exact);
    write(&src.join("dir/exact_b.bin"), &exact);
    let base = doc_bytes(2, 200_000);
    write(&src.join("near_orig.bin"), &base);
    let mut variant = Vec::with_capacity(196_000);
    variant.extend_from_slice(&base[..98_000]);
    variant.extend_from_slice(&base[102_000..]);
    write(&src.join("near_edit.bin"), &variant);
    assert_ok(&run_bin(&vault, &["init"]), "init");
    let (mut daemon, _socket) = start_daemon(&vault, &src);

    // Snapshot flags and multiple paths are rejected before hitting the
    // daemon (same messages as the direct CLI).
    let bad = run_bin(
        &vault,
        &[
            "--daemon",
            "duplicates",
            "cleanup",
            "--path",
            src_s,
            "--from-snapshots",
        ],
    );
    assert!(!bad.status.success(), "snapshot flags must be rejected");
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("snapshot flags are not supported"),
        "stderr: {}",
        String::from_utf8_lossy(&bad.stderr)
    );
    let two = run_bin(
        &vault,
        &[
            "--daemon",
            "duplicates",
            "cleanup",
            "--path",
            src_s,
            "--path",
            src_s,
        ],
    );
    assert!(!two.status.success(), "two paths must be rejected");
    assert!(
        String::from_utf8_lossy(&two.stderr).contains("exactly one --path"),
        "stderr: {}",
        String::from_utf8_lossy(&two.stderr)
    );

    let plan_path = work.join("dplan.json");
    let cleanup = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "duplicates",
            "cleanup",
            "--path",
            src_s,
            "--policy",
            "newest-wins",
            "--chunk-kb",
            "4",
            "--min-jaccard",
            "0.2",
            "--backup",
            "--tag",
            "pre-cleanup",
            "--out",
            path_str(&plan_path),
        ],
        "daemon duplicates cleanup",
    );
    assert_eq!(cleanup["selected"]["policy"].as_str(), Some("newest-wins"));
    assert_eq!(cleanup["selected"]["clusters_selected"].as_u64(), Some(1));
    assert_eq!(
        cleanup["selected"]["review_only_clusters"].as_u64(),
        Some(1),
        "near cluster stays review-only"
    );
    assert_eq!(
        cleanup["selected"]["candidates"].as_array().map(Vec::len),
        Some(1)
    );
    let candidate = cleanup["selected"]["candidates"][0]["path"]
        .as_str()
        .expect("candidate path");
    assert!(
        candidate.ends_with("exact_a.bin") || candidate.ends_with("exact_b.bin"),
        "unexpected candidate {candidate}"
    );
    assert!(!candidate.contains("near_"), "near files never selected");
    let plan_id = cleanup["plan"]["plan_id"]
        .as_str()
        .expect("plan id")
        .to_string();
    let backup_seq = cleanup["plan"]["backup_seq"]
        .as_u64()
        .expect("pre-cleanup backup snapshot");
    assert!(backup_seq >= 1, "backup snapshot recorded: {cleanup}");
    let plan_files: Vec<&str> = cleanup["plan"]["files"]
        .as_array()
        .expect("plan files")
        .iter()
        .filter_map(|file| file["path"].as_str())
        .collect();
    assert_eq!(plan_files.len(), 1);
    assert!(
        !plan_files[0].contains("near_"),
        "similar files not selected"
    );
    // Planning touches nothing.
    assert!(src.join("exact_a.bin").is_file());
    assert!(src.join("dir/exact_b.bin").is_file());
    assert!(src.join("near_orig.bin").is_file());
    assert!(src.join("near_edit.bin").is_file());
    let on_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&plan_path).expect("read dplan"))
            .expect("dplan json");
    assert_eq!(
        on_disk, cleanup["plan"],
        "written plan file matches the reply plan"
    );

    let trash = work.join("trash");
    let executed = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            &plan_id,
            "--trash-dir",
            path_str(&trash),
        ],
        "daemon execute duplicates plan",
    );
    assert_eq!(executed["executed"].as_bool(), Some(true));
    assert_eq!(executed["moved"].as_array().map(Vec::len), Some(1));
    let remaining_exact = usize::from(src.join("exact_a.bin").exists())
        + usize::from(src.join("dir/exact_b.bin").exists());
    assert_eq!(remaining_exact, 1, "one exact copy kept");
    assert!(src.join("near_orig.bin").is_file());
    assert!(src.join("near_edit.bin").is_file());
    assert_eq!(fs::read_dir(&trash).expect("trash").count(), 1);

    let restored = work.join("restored");
    let undo = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "undo",
            "--plan",
            path_str(&plan_path),
            "--to",
            path_str(&restored),
        ],
        "daemon undo duplicates plan",
    );
    assert_eq!(undo["backup_seq"].as_u64(), Some(backup_seq));
    assert_eq!(
        fs::read(restored.join("exact_a.bin")).expect("restored exact a"),
        exact
    );
    assert_eq!(
        fs::read(restored.join("dir/exact_b.bin")).expect("restored exact b"),
        exact
    );
    assert_eq!(
        fs::read(restored.join("near_orig.bin")).expect("restored near orig"),
        base
    );

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = daemon.0.wait();
}

#[test]
fn cli_space_libraries_discovers_media_libraries_json_and_text() {
    let work = Work::new("libraries");
    let vault = work.join("vault");
    let home = work.join("home");
    fs::create_dir_all(home.join("Pictures/Photos Library.photoslibrary")).expect("photos");
    fs::create_dir_all(home.join("Music/Music/Media")).expect("media");
    fs::create_dir_all(home.join("Music")).expect("music");
    let home_s = path_str(&home);

    let json = ok_json(
        &vault,
        &["--json", "space", "libraries", "--home", home_s],
        "space libraries json",
    );
    assert_eq!(json["home"].as_str(), Some(home_s));
    let libraries = json["libraries"].as_array().expect("libraries array");
    assert_eq!(libraries.len(), 4, "{json}");
    let expected_music = home.join("Music");
    let expected_media = home.join("Music/Music/Media");
    let expected_pictures = home.join("Pictures");
    let expected_photos = home.join("Pictures/Photos Library.photoslibrary");
    let paths: Vec<&str> = libraries
        .iter()
        .map(|library| library["path"].as_str().expect("path"))
        .collect();
    assert_eq!(
        paths,
        vec![
            path_str(&expected_music),
            path_str(&expected_media),
            path_str(&expected_pictures),
            path_str(&expected_photos),
        ],
        "{json}"
    );
    assert_eq!(libraries[0]["kind"].as_str(), Some("music"));
    assert_eq!(libraries[0]["label"].as_str(), Some("Music"));
    assert_eq!(libraries[1]["kind"].as_str(), Some("music"));
    assert_eq!(libraries[1]["label"].as_str(), Some("Music app media"));
    assert_eq!(libraries[2]["kind"].as_str(), Some("photos"));
    assert_eq!(libraries[2]["label"].as_str(), Some("Pictures"));
    assert_eq!(libraries[3]["kind"].as_str(), Some("photos"));
    assert_eq!(libraries[3]["label"].as_str(), Some("Photos Library"));
    assert!(
        libraries
            .iter()
            .all(|library| library["exists"].as_bool() == Some(true)),
        "{json}"
    );

    // Deterministic ordering across invocations.
    let again = ok_json(
        &vault,
        &["--json", "space", "libraries", "--home", home_s],
        "space libraries json again",
    );
    assert_eq!(again, json);

    let text = ok_text(
        &vault,
        &["space", "libraries", "--home", home_s],
        "space libraries text",
    );
    assert!(
        text.contains(&format!("media libraries under {home_s}:")),
        "{text}"
    );
    assert!(text.contains("  photos  Photos Library · "), "{text}");
    assert!(text.contains("  music  Music app media · "), "{text}");
    assert!(text.contains(path_str(&expected_photos)), "{text}");

    // An empty synthetic home lists nothing and says so in text mode.
    let empty_home = work.join("empty-home");
    fs::create_dir_all(&empty_home).expect("empty home");
    let empty = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "libraries",
            "--home",
            path_str(&empty_home),
        ],
        "space libraries empty json",
    );
    assert_eq!(empty["home"].as_str(), Some(path_str(&empty_home)));
    assert_eq!(
        empty["libraries"].as_array().map(Vec::len),
        Some(0),
        "{empty}"
    );
    let empty_text = ok_text(
        &vault,
        &["space", "libraries", "--home", path_str(&empty_home)],
        "space libraries empty text",
    );
    assert!(
        empty_text.contains(&format!(
            "no media libraries found under {}",
            path_str(&empty_home)
        )),
        "{empty_text}"
    );
}

#[test]
fn cli_space_libraries_defaults_to_home_env() {
    let work = Work::new("libraries-home");
    let vault = work.join("vault");
    let home = work.join("synthetic-home");
    let media = home.join("Music/Music/Media");
    fs::create_dir_all(&media).expect("media");
    let out = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(["--json", "space", "libraries"])
        .env("LIMNIUM_VAULT", &vault)
        .env("HOME", &home)
        .env_remove("USERPROFILE")
        .output()
        .expect("spawn limnium");
    assert_ok(&out, "space libraries default home");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(json["home"].as_str(), Some(path_str(&home)));
    let libraries = json["libraries"].as_array().expect("libraries");
    // Creating the nested media directory also creates `Music`.
    assert_eq!(libraries.len(), 2, "{json}");
    let music = home.join("Music");
    assert_eq!(libraries[0]["kind"].as_str(), Some("music"));
    assert_eq!(libraries[0]["path"].as_str(), Some(path_str(&music)));
    assert_eq!(libraries[0]["exists"].as_bool(), Some(true));
    assert_eq!(libraries[1]["kind"].as_str(), Some("music"));
    assert_eq!(libraries[1]["path"].as_str(), Some(path_str(&media)));
    assert_eq!(libraries[1]["exists"].as_bool(), Some(true));
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_space_junk_scan_categories_bounds_filters_and_text() {
    let work = Work::new("junk-scan");
    let vault = work.join("vault");
    let root = work.join("root");
    let root_s = path_str(&root);
    write(&root.join(".cache/item.bin"), &[b'c'; 100]);
    write(&root.join("logs/app.log"), &[b'l'; 25]);
    write(&root.join("scratch.tmp"), &[b't'; 10]);
    write(&root.join("old.dmg"), &[b'd'; 50]);
    set_mtime(&root.join("old.dmg"), JUNK_OLD_MS);
    write(&root.join("fresh.pkg"), &[b'p'; 20]);
    set_mtime(&root.join("fresh.pkg"), JUNK_FRESH_MS);
    write(&root.join("big-old.bin"), &doc_bytes(5, 2_000));
    set_mtime(&root.join("big-old.bin"), JUNK_OLD_MS);
    write(&root.join("big-fresh.bin"), &doc_bytes(6, 2_000));
    set_mtime(&root.join("big-fresh.bin"), JUNK_FRESH_MS);
    write(&root.join("zero.dat"), b"");
    fs::create_dir_all(root.join("blank-dir")).expect("blank dir");
    write(&root.join("keep.txt"), b"keep");
    #[cfg(unix)]
    {
        let outside = work.join("outside.log");
        write(&outside, b"outside bytes");
        std::os::unix::fs::symlink(&outside, root.join("link.log")).expect("symlink");
    }
    let now = JUNK_NOW_MS.to_string();
    let base_args = [
        "--json",
        "space",
        "junk",
        "--path",
        root_s,
        "--min-age-days",
        "30",
        "--large-bytes",
        "1000",
        "--now-ms",
        &now,
    ];

    let json = ok_json(&vault, &base_args, "space junk json");
    assert_eq!(json["roots"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        json["roots"][0].as_str(),
        Some(canonical_path_str(&root).as_str())
    );
    assert_eq!(json["now_ms"].as_u64(), Some(JUNK_NOW_MS));
    assert_eq!(json["min_age_days"].as_u64(), Some(30));
    assert_eq!(json["large_file_bytes"].as_u64(), Some(1000));
    assert_eq!(json["truncated"].as_bool(), Some(false));
    assert_eq!(json["depth_limited"].as_bool(), Some(false));
    let entries = json["entries"].as_array().expect("entries");
    let listed: Vec<(&str, &str)> = entries
        .iter()
        .map(|entry| {
            (
                entry["path"].as_str().unwrap_or("?"),
                entry["category"].as_str().unwrap_or("?"),
            )
        })
        .collect();
    assert_eq!(
        listed,
        vec![
            (".cache", "cache"),
            ("scratch.tmp", "temp"),
            ("logs", "logs"),
            ("old.dmg", "installer"),
            ("big-old.bin", "old_large"),
            ("blank-dir", "empty"),
            ("zero.dat", "empty"),
        ],
        "{json}"
    );
    assert_eq!(json["total_entries"].as_u64(), Some(7));
    let expected_total = 100 + 10 + 25 + 50 + 2_000;
    assert_eq!(
        json["total_reclaimable_bytes"].as_u64(),
        Some(expected_total)
    );
    for entry in entries {
        assert!(
            entry["reason"].as_str().is_some_and(|r| !r.is_empty()),
            "{entry}"
        );
    }
    let cache_entry = &entries[0];
    assert_eq!(cache_entry["size_bytes"].as_u64(), Some(100));
    assert_eq!(cache_entry["is_dir"].as_bool(), Some(true));
    assert_eq!(
        cache_entry["root"].as_str(),
        Some(canonical_path_str(&root).as_str())
    );
    // Fresh installer, fresh large file, and ordinary file are excluded.
    assert!(
        entries.iter().all(|entry| !matches!(
            entry["path"].as_str(),
            Some("fresh.pkg" | "big-fresh.bin" | "keep.txt" | "link.log")
        )),
        "unexpected entries: {json}"
    );
    // Per-category aggregates in fixed order.
    let categories = json["categories"].as_array().expect("categories");
    assert_eq!(categories.len(), 6, "{json}");
    let category_names: Vec<&str> = categories
        .iter()
        .map(|row| row["category"].as_str().unwrap_or("?"))
        .collect();
    assert_eq!(
        category_names,
        vec!["cache", "temp", "logs", "installer", "old_large", "empty"]
    );
    assert_eq!(
        (
            categories[0]["count"].as_u64(),
            categories[0]["bytes"].as_u64()
        ),
        (Some(1), Some(100))
    );
    assert_eq!(
        (
            categories[3]["count"].as_u64(),
            categories[3]["bytes"].as_u64()
        ),
        (Some(1), Some(50))
    );
    assert_eq!(
        (
            categories[5]["count"].as_u64(),
            categories[5]["bytes"].as_u64()
        ),
        (Some(2), Some(0))
    );
    if cfg!(unix) {
        assert_eq!(json["skipped_symlinks"].as_u64(), Some(1), "{json}");
        let issues = json["issues"].as_array().expect("issues");
        assert_eq!(issues.len(), 1, "{json}");
        assert_eq!(issues[0]["path"].as_str(), Some("link.log"));
        assert_eq!(issues[0]["kind"].as_str(), Some("symlink_skipped"));
    } else {
        assert_eq!(json["issues"].as_array().map(Vec::len), Some(0), "{json}");
    }

    // Deterministic across invocations.
    let again = ok_json(&vault, &base_args, "space junk json again");
    assert_eq!(again, json);

    // Text mode.
    let text = ok_text(
        &vault,
        &[
            "space",
            "junk",
            "--path",
            root_s,
            "--min-age-days",
            "30",
            "--large-bytes",
            "1000",
            "--now-ms",
            &now,
        ],
        "space junk text",
    );
    assert!(text.contains("space junk (read-only)"), "{text}");
    assert!(text.contains(".cache"), "{text}");
    assert!(text.contains("scratch.tmp"), "{text}");
    assert!(text.contains("reclaimable"), "{text}");

    // Category filter limits entries and aggregates.
    let filtered = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "junk",
            "--path",
            root_s,
            "--now-ms",
            &now,
            "--category",
            "logs,empty",
        ],
        "space junk filtered",
    );
    let filtered_paths: Vec<&str> = filtered["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    assert_eq!(filtered_paths, vec!["logs", "blank-dir", "zero.dat"]);
    assert_eq!(filtered["total_reclaimable_bytes"].as_u64(), Some(25));
    assert_eq!(
        filtered["categories"][0]["count"].as_u64(),
        Some(0),
        "filtered-out category is reported as a zero row"
    );

    // Hidden entries are skipped with --no-hidden.
    let no_hidden = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "junk",
            "--path",
            root_s,
            "--large-bytes",
            "1000",
            "--now-ms",
            &now,
            "--no-hidden",
        ],
        "space junk no hidden",
    );
    assert!(
        no_hidden["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .all(|entry| entry["path"].as_str() != Some(".cache")),
        "{no_hidden}"
    );
    assert_eq!(
        no_hidden["total_reclaimable_bytes"].as_u64(),
        Some(expected_total - 100)
    );

    // Bounded walk sets truncated and stops adding entries.
    let bounded = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "junk",
            "--path",
            root_s,
            "--min-age-days",
            "30",
            "--large-bytes",
            "1000",
            "--now-ms",
            &now,
            "--max-entries",
            "3",
        ],
        "space junk bounded",
    );
    assert_eq!(bounded["truncated"].as_bool(), Some(true), "{bounded}");
    assert!(
        bounded["entries"].as_array().map_or(0, Vec::len) <= 2,
        "{bounded}"
    );

    // max_depth stops descent into deeper directories.
    let deep = work.join("deep");
    write(&deep.join("level/two/three.log"), b"deep log");
    let shallow = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "junk",
            "--path",
            path_str(&deep),
            "--max-depth",
            "1",
            "--now-ms",
            &now,
        ],
        "space junk max depth",
    );
    assert_eq!(shallow["depth_limited"].as_bool(), Some(true), "{shallow}");
    assert_eq!(
        shallow["entries"].as_array().map(Vec::len),
        Some(0),
        "{shallow}"
    );
    let full = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "junk",
            "--path",
            path_str(&deep),
            "--now-ms",
            &now,
        ],
        "space junk deep",
    );
    assert_eq!(
        full["entries"][0]["path"].as_str(),
        Some("level/two/three.log"),
        "{full}"
    );

    // Argument validation.
    let missing = run_bin(&vault, &["--json", "space", "junk"]);
    assert!(!missing.status.success(), "missing --path must fail");
    let missing_json: serde_json::Value =
        serde_json::from_slice(&missing.stdout).expect("error json");
    assert!(missing_json["error"]
        .as_str()
        .unwrap_or("")
        .contains("at least one --path"));
    let unknown = run_bin(
        &vault,
        &[
            "--json",
            "space",
            "junk",
            "--path",
            root_s,
            "--category",
            "bogus",
        ],
    );
    assert!(!unknown.status.success(), "unknown category must fail");
    assert!(String::from_utf8_lossy(&unknown.stdout).contains("unknown junk category"));
    let bad_backup = run_bin(
        &vault,
        &["--json", "space", "junk", "--path", root_s, "--backup"],
    );
    assert!(!bad_backup.status.success(), "--backup needs --plan-out");
    assert!(String::from_utf8_lossy(&bad_backup.stdout).contains("--backup requires --plan-out"));
    let multi = run_bin(
        &vault,
        &[
            "--json",
            "space",
            "junk",
            "--path",
            root_s,
            "--path",
            path_str(&deep),
            "--plan-out",
            path_str(&work.join("multi.json")),
        ],
    );
    assert!(!multi.status.success(), "multi-root plan must fail");
    assert!(String::from_utf8_lossy(&multi.stdout).contains("exactly one --path"));
    #[cfg(unix)]
    {
        let link_root = work.join("rootlink");
        std::os::unix::fs::symlink(&root, &link_root).expect("symlink root");
        let refused = run_bin(
            &vault,
            &["--json", "space", "junk", "--path", path_str(&link_root)],
        );
        assert!(!refused.status.success(), "symlink root must be refused");
        assert!(String::from_utf8_lossy(&refused.stdout).contains("symlink scan root"));
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_space_junk_plan_out_execute_and_undo() {
    let work = Work::new("junk-plan");
    let vault = work.join("vault");
    let root = work.join("root");
    let root_s = path_str(&root);
    write(&root.join("keep.txt"), b"keep me");
    write(&root.join("zero.dat"), b"");
    write(&root.join("old.dmg"), b"old installer");
    set_mtime(&root.join("old.dmg"), JUNK_OLD_MS);
    write(&root.join("scratch.tmp"), b"scratch");
    write(&root.join("app.log"), b"log line");
    write(&root.join("big-old.bin"), &doc_bytes(7, 2_000));
    set_mtime(&root.join("big-old.bin"), JUNK_OLD_MS);
    write(&root.join(".cache/item.bin"), &doc_bytes(8, 300));
    write(&root.join("tmp/scratch.dat"), &doc_bytes(9, 100));
    assert_ok(&run_bin(&vault, &["init"]), "init");
    let now = JUNK_NOW_MS.to_string();
    let plan_path = work.join("junk-plan.json");
    let trash = work.join("trash");
    let restored = work.join("restored");

    let cleanup = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "junk",
            "--path",
            root_s,
            "--min-age-days",
            "30",
            "--large-bytes",
            "1000",
            "--now-ms",
            &now,
            "--plan-out",
            path_str(&plan_path),
            "--backup",
            "--tag",
            "junk-backup",
        ],
        "space junk plan",
    );
    let report = &cleanup["report"];
    assert_eq!(
        report["entries"].as_array().map(Vec::len),
        Some(7),
        "{cleanup}"
    );
    let plan = &cleanup["plan"];
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    assert_eq!(plan["selector"].as_str(), Some("junk"));
    assert_eq!(
        plan["source"].as_str(),
        Some(canonical_path_str(&root).as_str())
    );
    assert_eq!(plan["backup_seq"].as_u64(), Some(1));
    assert_eq!(plan["backup_tag"].as_str(), Some("junk-backup"));
    let plan_files: Vec<&str> = plan["files"]
        .as_array()
        .expect("files")
        .iter()
        .filter_map(|file| file["path"].as_str())
        .collect();
    assert_eq!(
        plan_files,
        vec![
            "app.log",
            "big-old.bin",
            "old.dmg",
            "scratch.tmp",
            "zero.dat"
        ]
    );
    let expected_total = 8 + 2_000 + 13 + 7;
    assert_eq!(plan["total_bytes"].as_u64(), Some(expected_total));
    let on_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&plan_path).expect("read plan"))
            .expect("plan json");
    assert_eq!(&on_disk, plan, "written plan matches reply plan");
    assert!(root.join("old.dmg").is_file(), "planning touches nothing");
    assert!(root.join(".cache/item.bin").is_file());

    // Text mode prints the report and the plan guidance.
    let text = ok_text(
        &vault,
        &[
            "space",
            "junk",
            "--path",
            root_s,
            "--min-age-days",
            "30",
            "--large-bytes",
            "1000",
            "--now-ms",
            &now,
        ],
        "space junk report text",
    );
    assert!(text.contains("space junk (read-only)"), "{text}");
    assert!(text.contains(".cache"), "{text}");
    assert!(text.contains("old.dmg"), "{text}");

    // Missing confirmation is refused; files stay put.
    let no_confirm = run_bin(
        &vault,
        &[
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--trash-dir",
            path_str(&trash),
        ],
    );
    assert!(!no_confirm.status.success(), "missing confirm must fail");
    assert!(root.join("old.dmg").is_file());
    assert!(!trash.exists());

    // Dry run validates the plan and reports moves without touching files.
    let dry = ok_json(
        &vault,
        &[
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--trash-dir",
            path_str(&trash),
            "--dry-run",
        ],
        "junk execute dry run",
    );
    assert_eq!(dry["dry_run"].as_bool(), Some(true));
    assert_eq!(dry["moved"].as_array().map(Vec::len), Some(5));
    assert!(root.join("old.dmg").is_file());

    // Explicit confirmation moves only the planned files to Trash.
    let executed = ok_json(
        &vault,
        &[
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            &plan_id,
            "--trash-dir",
            path_str(&trash),
        ],
        "junk execute confirmed",
    );
    assert_eq!(executed["executed"].as_bool(), Some(true));
    assert_eq!(executed["total_bytes"].as_u64(), Some(expected_total));
    for moved in [
        "app.log",
        "big-old.bin",
        "old.dmg",
        "scratch.tmp",
        "zero.dat",
    ] {
        assert!(!root.join(moved).exists(), "moved to Trash: {moved}");
    }
    assert!(root.join("keep.txt").is_file(), "non-candidate untouched");
    assert!(
        root.join(".cache/item.bin").is_file(),
        "directory entries are reported but not planned"
    );
    assert!(
        root.join("tmp/scratch.dat").is_file(),
        "directory entries are reported but not planned"
    );
    assert!(trash.join("old.dmg").is_file());

    // Vault-backed undo restores the pre-cleanup snapshot.
    let undo = ok_json(
        &vault,
        &[
            "--json",
            "reclaim",
            "undo",
            "--plan",
            path_str(&plan_path),
            "--to",
            path_str(&restored),
        ],
        "junk undo",
    );
    assert_eq!(undo["plan_id"].as_str(), Some(plan_id.as_str()));
    assert_eq!(undo["backup_seq"].as_u64(), Some(1));
    assert_eq!(
        fs::read(restored.join("old.dmg")).expect("restored dmg"),
        b"old installer"
    );
    assert!(
        restored.join(".cache/item.bin").is_file(),
        "backup snapshot covers the whole root"
    );
    assert!(restored.join("keep.txt").is_file());

    // Planning without --backup yields a plan with no vault backup.
    let root2 = work.join("root2");
    write(&root2.join("extra.log"), b"extra");
    let plain_plan = work.join("plain-plan.json");
    let no_backup = ok_json(
        &vault,
        &[
            "--json",
            "space",
            "junk",
            "--path",
            path_str(&root2),
            "--plan-out",
            path_str(&plain_plan),
        ],
        "junk plan without backup",
    );
    assert!(no_backup["plan"].get("backup_seq").is_none(), "{no_backup}");
    assert_eq!(
        no_backup["plan"]["files"].as_array().map(Vec::len),
        Some(1),
        "{no_backup}"
    );
    assert_eq!(
        no_backup["plan"]["files"][0]["path"].as_str(),
        Some("extra.log")
    );
    let plan_text = ok_text(
        &vault,
        &[
            "space",
            "junk",
            "--path",
            path_str(&root2),
            "--plan-out",
            path_str(&work.join("plain-plan-text.json")),
        ],
        "junk plan text",
    );
    assert!(plan_text.contains("space junk (read-only)"), "{plan_text}");
    assert!(plan_text.contains("cleanup plan"), "{plan_text}");
    assert!(plan_text.contains("limnium reclaim execute"), "{plan_text}");
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn cli_daemon_space_junk_ipc() {
    let work = Work::new("dj");
    let vault = work.join("vault");
    let root = work.join("root");
    let root_s = path_str(&root);
    write(&root.join("keep.txt"), b"keep");
    write(&root.join("logs/app.log"), b"log bytes");
    write(&root.join("old.dmg"), b"old installer");
    set_mtime(&root.join("old.dmg"), JUNK_OLD_MS);
    write(&root.join("big-old.bin"), &doc_bytes(11, 2_000));
    set_mtime(&root.join("big-old.bin"), JUNK_OLD_MS);
    write(&root.join("zero.dat"), b"");
    assert_ok(&run_bin(&vault, &["init"]), "init");
    let (mut daemon, _socket) = start_daemon(&vault, &root);
    let now = JUNK_NOW_MS.to_string();

    let report = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "space",
            "junk",
            "--path",
            root_s,
            "--min-age-days",
            "30",
            "--large-bytes",
            "1000",
            "--now-ms",
            &now,
        ],
        "daemon space junk",
    );
    let listed: Vec<(&str, &str)> = report["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|entry| {
            (
                entry["path"].as_str().unwrap_or("?"),
                entry["category"].as_str().unwrap_or("?"),
            )
        })
        .collect();
    assert_eq!(
        listed,
        vec![
            ("logs", "logs"),
            ("old.dmg", "installer"),
            ("big-old.bin", "old_large"),
            ("zero.dat", "empty"),
        ],
        "{report}"
    );
    assert_eq!(report["now_ms"].as_u64(), Some(JUNK_NOW_MS));
    assert_eq!(
        report["total_reclaimable_bytes"].as_u64(),
        Some(9 + 13 + 2_000)
    );

    let filtered = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "space",
            "junk",
            "--path",
            root_s,
            "--category",
            "logs",
            "--now-ms",
            &now,
        ],
        "daemon space junk filtered",
    );
    assert_eq!(filtered["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(filtered["entries"][0]["path"].as_str(), Some("logs"));
    assert_eq!(filtered["entries"][0]["category"].as_str(), Some("logs"));

    let plan_path = work.join("daemon-junk-plan.json");
    let trash = work.join("trash");
    let restored = work.join("restored");
    let cleanup = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "space",
            "junk",
            "--path",
            root_s,
            "--min-age-days",
            "30",
            "--large-bytes",
            "1000",
            "--now-ms",
            &now,
            "--plan-out",
            path_str(&plan_path),
            "--backup",
            "--tag",
            "daemon-junk",
        ],
        "daemon space junk plan",
    );
    let plan = &cleanup["plan"];
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    assert_eq!(plan["selector"].as_str(), Some("junk"));
    assert_eq!(plan["backup_tag"].as_str(), Some("daemon-junk"));
    let backup_seq = plan["backup_seq"].as_u64().expect("backup seq");
    assert!(backup_seq >= 1, "backup snapshot recorded: {cleanup}");
    let plan_files: Vec<&str> = plan["files"]
        .as_array()
        .expect("files")
        .iter()
        .filter_map(|file| file["path"].as_str())
        .collect();
    assert_eq!(plan_files, vec!["big-old.bin", "old.dmg", "zero.dat"]);
    let on_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&plan_path).expect("read plan"))
            .expect("plan json");
    assert_eq!(&on_disk, plan);
    assert!(root.join("old.dmg").is_file(), "planning moves nothing");

    // Client-side validation mirrors the direct path.
    let other = work.join("other");
    fs::create_dir_all(&other).expect("other root");
    let multi = run_bin(
        &vault,
        &[
            "--daemon",
            "--json",
            "space",
            "junk",
            "--path",
            root_s,
            "--path",
            path_str(&other),
            "--plan-out",
            path_str(&work.join("multi.json")),
        ],
    );
    assert!(!multi.status.success(), "multi-root plan must fail");
    assert!(
        String::from_utf8_lossy(&multi.stderr).contains("exactly one --path"),
        "stderr: {}",
        String::from_utf8_lossy(&multi.stderr)
    );
    let bad_backup = run_bin(
        &vault,
        &[
            "--daemon", "--json", "space", "junk", "--path", root_s, "--backup",
        ],
    );
    assert!(!bad_backup.status.success(), "--backup needs --plan-out");
    assert!(
        String::from_utf8_lossy(&bad_backup.stderr).contains("--backup requires --plan-out"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_backup.stderr)
    );

    let executed = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "execute",
            "--plan",
            path_str(&plan_path),
            "--confirm",
            &plan_id,
            "--trash-dir",
            path_str(&trash),
        ],
        "daemon junk execute",
    );
    assert_eq!(executed["executed"].as_bool(), Some(true));
    assert_eq!(executed["moved"].as_array().map(Vec::len), Some(3));
    assert!(!root.join("old.dmg").exists());
    assert!(
        root.join("logs/app.log").is_file(),
        "directory entry not planned"
    );
    assert!(root.join("keep.txt").is_file());

    let undo = ok_json(
        &vault,
        &[
            "--daemon",
            "--json",
            "reclaim",
            "undo",
            "--plan",
            path_str(&plan_path),
            "--to",
            path_str(&restored),
        ],
        "daemon junk undo",
    );
    assert_eq!(undo["plan_id"].as_str(), Some(plan_id.as_str()));
    assert_eq!(undo["backup_seq"].as_u64(), Some(backup_seq));
    assert_eq!(
        fs::read(restored.join("old.dmg")).expect("restored dmg"),
        b"old installer"
    );
    assert!(restored.join("logs/app.log").is_file());

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = daemon.0.wait();
}
