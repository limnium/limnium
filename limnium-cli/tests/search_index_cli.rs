//! CLI acceptance tests for the optional persistent search index (#255):
//! `limnium index build|status|clear`, `find` / `versions --history`
//! fast-path parity with streaming, incremental snapshot/prune updates,
//! and stale/unreadable fallback notices on stderr.

#![allow(clippy::too_many_lines)] // one fixture-driven scenario per test

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const THESIS_V1: &str = "thesis draft one needle\n";
const THESIS_V2: &str = "thesis draft two needle, longer\n";
const NOTES_V1: &str = "meeting notes alpha\n";
const NOTES_V2: &str = "meeting notes beta, expanded\n";
const PLAN: &str = "plan needle appears\n";
const SECRET: &str = "APP_PASSWORD=needle-in-secret\n";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // A short base keeps the daemon's Unix socket path below SUN_LEN on
    // macOS, whose default temporary directory is long.
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("limnium-sidx-{}-{name}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct CliFixture {
    work: PathBuf,
    vault: PathBuf,
    src: PathBuf,
}

impl Drop for CliFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work);
    }
}

impl CliFixture {
    fn index_file(&self) -> PathBuf {
        self.vault.join("search-index").join("index.json")
    }

    fn backup(&self, tag: &str) {
        run_bin(
            &[
                "backup",
                self.src.to_str().expect("utf8"),
                "--tag",
                tag,
                "--chunk-kb",
                "64",
            ],
            &self.vault,
        );
    }
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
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

fn json_output(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim())
        .expect("json output")
}

fn text_output(out: &Output) -> String {
    String::from_utf8_lossy(out.stdout.as_slice()).to_string()
}

fn stderr_output(out: &Output) -> String {
    String::from_utf8_lossy(out.stderr.as_slice()).to_string()
}

fn large_text() -> Vec<u8> {
    let mut text = String::from("large content header bigfileword\n");
    for i in 0..400 {
        let _ = writeln!(text, "filler line {i:04} abcdefghijklmnopqrstuvwxyz");
    }
    text.into_bytes()
}

fn build_cli_fixture(name: &str) -> CliFixture {
    let work = workdir(name);
    let vault = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(src.join("docs")).expect("docs");
    fs::create_dir_all(src.join("secrets")).expect("secrets");
    fs::write(src.join("docs/thesis.ch"), THESIS_V1).expect("thesis");
    fs::write(src.join("docs/notes.md"), NOTES_V1).expect("notes");
    fs::write(src.join("docs/large.txt"), large_text()).expect("large");
    fs::write(src.join("secrets/.env"), SECRET).expect("secret");

    run_bin(&["init"], &vault);
    let fixture = CliFixture { work, vault, src };
    fixture.backup("day1");
    fs::write(fixture.src.join("docs/thesis.ch"), THESIS_V2).expect("thesis v2");
    fs::write(fixture.src.join("docs/plan.txt"), PLAN).expect("plan");
    fixture.backup("day2");
    fs::write(fixture.src.join("docs/notes.md"), NOTES_V2).expect("notes v2");
    fixture.backup("day3");
    fixture
}

#[test]
fn index_cli_build_status_clear_and_fast_path_parity() {
    let fixture = build_cli_fixture("parity");
    let vault = &fixture.vault;

    // Streaming baseline (no index yet): the query succeeds and prints a
    // missing-index fallback notice on stderr.
    let find_before = run_bin(&["find", "thesis", "--json"], vault);
    assert!(stderr_output(&find_before).contains("search index missing"));
    let history_before = run_bin(
        &["versions", "docs/thesis.ch", "--history", "--json"],
        vault,
    );
    assert!(stderr_output(&history_before).contains("search index missing"));
    let content_before = run_bin(&["find", "needle", "--content", "--json"], vault);
    let streamed_find = json_output(&find_before);
    assert_eq!(streamed_find["total_hits"], 2, "{streamed_find}");

    let status = json_output(&run_bin(&["index", "status", "--json"], vault));
    assert_eq!(status["state"], "missing", "{status}");
    assert_eq!(status["snapshots"], 3, "{status}");
    assert_eq!(status["indexed_snapshots"], 0, "{status}");
    assert_eq!(status["expected_version"], 1, "{status}");
    assert!(status["index_dir"]
        .as_str()
        .is_some_and(|dir| dir.ends_with("search-index")));

    let built = json_output(&run_bin(&["index", "build", "--json"], vault));
    assert_eq!(built["state"], "fresh", "{built}");
    assert_eq!(built["version"], 1, "{built}");
    assert_eq!(built["expected_version"], 1, "{built}");
    assert_eq!(built["snapshots"], 3, "{built}");
    assert_eq!(built["indexed_snapshots"], 3, "{built}");
    assert_eq!(built["roots"], 3, "{built}");
    assert!(built["paths"].as_u64().unwrap_or(0) > 0, "{built}");
    assert!(built["bytes"].as_u64().unwrap_or(0) > 0, "{built}");
    assert!(built.get("notice").is_none(), "{built}");

    let status = json_output(&run_bin(&["index", "status", "--json"], vault));
    assert_eq!(status["state"], "fresh", "{status}");
    assert_eq!(status["snapshots"], 3, "{status}");

    // The fresh fast path returns byte-identical machine-readable output
    // to the streaming baseline and emits no fallback notice.
    let find_after = run_bin(&["find", "thesis", "--json"], vault);
    assert_eq!(find_before.stdout, find_after.stdout);
    assert!(
        !stderr_output(&find_after).contains("notice:"),
        "unexpected notice: {}",
        stderr_output(&find_after)
    );
    let history_after = run_bin(
        &["versions", "docs/thesis.ch", "--history", "--json"],
        vault,
    );
    assert_eq!(history_before.stdout, history_after.stdout);
    assert!(!stderr_output(&history_after).contains("notice:"));
    // Content search always streams; its output is unchanged too.
    let content_after = run_bin(&["find", "needle", "--content", "--json"], vault);
    assert_eq!(content_before.stdout, content_after.stdout);
    assert_eq!(
        json_output(&content_after)["content_redacted_files"],
        1,
        "secret exclusion still applies"
    );

    // Human index output is readable and deterministic.
    let human = text_output(&run_bin(&["index", "status"], vault));
    assert!(human.contains("search index: fresh"), "{human}");
    assert!(human.contains("3 snapshot(s)"), "{human}");

    // The index file holds paths/metadata only: no content bytes or terms.
    let index_text =
        String::from_utf8(fs::read(fixture.index_file()).expect("read index")).expect("utf8 index");
    for leaked in ["needle", "APP_PASSWORD", "bigfileword", "needle-in-secret"] {
        assert!(
            !index_text.contains(leaked),
            "index leaked content term {leaked:?}"
        );
    }
    assert!(index_text.contains("docs/thesis.ch"));

    // Clearing the index directory leaves the vault fully functional:
    // output matches streaming again and the missing-index notice returns.
    let cleared = json_output(&run_bin(&["index", "clear", "--json"], vault));
    assert_eq!(cleared["cleared"], true, "{cleared}");
    assert_eq!(cleared["state"], "missing", "{cleared}");
    assert!(!fixture.vault.join("search-index").exists());
    let cleared_again = json_output(&run_bin(&["index", "clear", "--json"], vault));
    assert_eq!(cleared_again["cleared"], false, "{cleared_again}");
    assert_eq!(cleared_again["state"], "missing", "{cleared_again}");
    let find_cleared = run_bin(&["find", "thesis", "--json"], vault);
    assert_eq!(find_before.stdout, find_cleared.stdout);
    assert!(stderr_output(&find_cleared).contains("search index missing"));
    // Snapshot creation after clearing still works and re-building works.
    fs::write(fixture.src.join("docs/after-clear.md"), "after clear\n").expect("write");
    fixture.backup("day4");
    let status = json_output(&run_bin(&["index", "status", "--json"], vault));
    assert_eq!(status["state"], "missing", "{status}");
    assert_eq!(status["snapshots"], 4, "{status}");
    let rebuilt = json_output(&run_bin(&["index", "build", "--json"], vault));
    assert_eq!(rebuilt["state"], "fresh", "{rebuilt}");
    assert_eq!(rebuilt["indexed_snapshots"], 4, "{rebuilt}");
    let after_clear_find = json_output(&run_bin(&["find", "after-clear", "--json"], vault));
    assert_eq!(after_clear_find["total_hits"], 1, "{after_clear_find}");
}

#[test]
fn index_cli_updates_incrementally_and_stale_fallbacks_notice() {
    let fixture = build_cli_fixture("incremental");
    let vault = &fixture.vault;
    let built = json_output(&run_bin(&["index", "build", "--json"], vault));
    assert_eq!(built["state"], "fresh", "{built}");
    assert_eq!(built["snapshots"], 3, "{built}");

    // Snapshot creation updates the existing index incrementally.
    fs::write(fixture.src.join("docs/new.md"), "brand new file\n").expect("new");
    fixture.backup("day4");
    let status = json_output(&run_bin(&["index", "status", "--json"], vault));
    assert_eq!(status["state"], "fresh", "{status}");
    assert_eq!(status["snapshots"], 4, "{status}");
    assert_eq!(status["indexed_snapshots"], 4, "{status}");
    let find_new = run_bin(&["find", "new.md", "--json"], vault);
    assert_eq!(json_output(&find_new)["total_hits"], 1, "{find_new:?}");
    assert!(!stderr_output(&find_new).contains("notice:"));

    // Prune updates the index incrementally too.
    let pruned = json_output(&run_bin(&["prune", "--keep-latest", "1", "--json"], vault));
    assert_eq!(pruned["pruned_snapshots"], 3, "{pruned}");
    let status = json_output(&run_bin(&["index", "status", "--json"], vault));
    assert_eq!(status["state"], "fresh", "{status}");
    assert_eq!(status["snapshots"], 1, "{status}");
    assert_eq!(status["indexed_snapshots"], 1, "{status}");
    assert_eq!(status["roots"], 1, "{status}");
    let fresh_find = run_bin(&["find", "thesis", "--json"], vault);
    assert_eq!(json_output(&fresh_find)["total_hits"], 1, "{fresh_find:?}");
    assert!(!stderr_output(&fresh_find).contains("notice:"));

    // Stale index (a snapshot reference removed by hand): identical
    // results, streaming fallback, notice on stderr.
    let mut stored: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.index_file()).expect("read index"))
            .expect("parse index");
    stored["snapshots"]
        .as_array_mut()
        .expect("snapshots array")
        .pop();
    fs::write(
        fixture.index_file(),
        serde_json::to_vec(&stored).expect("serialize"),
    )
    .expect("write stale index");
    let stale_status = json_output(&run_bin(&["index", "status", "--json"], vault));
    assert_eq!(stale_status["state"], "stale", "{stale_status}");
    let stale_find = run_bin(&["find", "thesis", "--json"], vault);
    assert_eq!(fresh_find.stdout, stale_find.stdout);
    let notice = stderr_output(&stale_find);
    assert!(
        notice.contains("search index stale") && notice.contains("limnium index build"),
        "{notice}"
    );
    let stale_history = run_bin(
        &["versions", "docs/thesis.ch", "--history", "--json"],
        vault,
    );
    assert!(stderr_output(&stale_history).contains("search index stale"));

    // Unreadable index: still works, notice says so.
    let rebuild = json_output(&run_bin(&["index", "build", "--json"], vault));
    assert_eq!(rebuild["state"], "fresh", "{rebuild}");
    fs::write(fixture.index_file(), b"{ not json").expect("corrupt index");
    let unreadable_status = json_output(&run_bin(&["index", "status", "--json"], vault));
    assert_eq!(
        unreadable_status["state"], "unreadable",
        "{unreadable_status}"
    );
    let unreadable_find = run_bin(&["find", "thesis", "--json"], vault);
    assert_eq!(fresh_find.stdout, unreadable_find.stdout);
    let notice = stderr_output(&unreadable_find);
    assert!(
        notice.contains("search index unreadable") && notice.contains("limnium index build"),
        "{notice}"
    );

    // Removing the index directory by hand is harmless.
    fs::remove_dir_all(fixture.vault.join("search-index")).expect("remove index dir");
    let missing_find = run_bin(&["find", "thesis", "--json"], vault);
    assert_eq!(fresh_find.stdout, missing_find.stdout);
    assert!(stderr_output(&missing_find).contains("search index missing"));
}

#[cfg(unix)]
#[test]
fn daemon_serves_index_commands_and_search_fast_path() {
    use std::time::{Duration, Instant};

    let fixture = build_cli_fixture("daemon");
    let socket = limnium_cli::ipc::socket_path(&fixture.vault);
    let mut child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args([
            "--vault",
            fixture.vault.to_str().expect("utf8"),
            "--source",
            fixture.src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ])
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }

    let status = json_output(&run_bin(
        &["--daemon", "index", "status", "--json"],
        &fixture.vault,
    ));
    assert_eq!(status["state"], "missing", "{status}");
    let built = json_output(&run_bin(
        &["--daemon", "index", "build", "--json"],
        &fixture.vault,
    ));
    assert_eq!(built["state"], "fresh", "{built}");
    assert_eq!(built["indexed_snapshots"], built["snapshots"], "{built}");
    assert!(built["snapshots"].as_u64().unwrap_or(0) >= 3, "{built}");
    let found = json_output(&run_bin(
        &["--daemon", "find", "thesis", "--json"],
        &fixture.vault,
    ));
    assert_eq!(found["total_hits"], 2, "{found}");
    let cleared = json_output(&run_bin(
        &["--daemon", "index", "clear", "--json"],
        &fixture.vault,
    ));
    assert_eq!(cleared["cleared"], true, "{cleared}");
    assert_eq!(cleared["state"], "missing", "{cleared}");

    let _ = limnium_cli::ipc::call(&fixture.vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(30);
    while socket.exists() {
        assert!(Instant::now() < deadline, "daemon never removed its socket");
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.wait();
}
