//! `limnium find` / `limnium search` and `limnium versions --history`
//! CLI acceptance tests (#113): multi-snapshot fixture, filters, content
//! search opt-in/bounds, deterministic JSON/text output, error handling,
//! and time-travel restore/diff interplay.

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
const LARGE_HEADER: &str = "large content header bigfileword\n";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-search-cli-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct CliFixture {
    work: PathBuf,
    vault: PathBuf,
    #[allow(dead_code)]
    src: PathBuf,
    src_canon: String,
}

impl Drop for CliFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work);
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

fn run_bin_fail(args: &[&str], vault: &Path) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium");
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout)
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

fn large_text() -> Vec<u8> {
    let mut text = String::from(LARGE_HEADER);
    for i in 0..400 {
        let _ = writeln!(text, "filler line {i:04} abcdefghijklmnopqrstuvwxyz");
    }
    text.into_bytes()
}

fn photo_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8, b'P', 0u8, b'N'];
    bytes.extend_from_slice(b"needle binary payload");
    bytes.resize(1024, 0u8);
    bytes
}

fn build_cli_fixture(name: &str) -> CliFixture {
    let work = workdir(name);
    let vault = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(src.join("docs")).expect("docs");
    fs::create_dir_all(src.join("photos")).expect("photos");
    fs::create_dir_all(src.join("secrets")).expect("secrets");
    fs::write(src.join("docs/thesis.ch"), THESIS_V1).expect("thesis");
    fs::write(src.join("docs/notes.md"), NOTES_V1).expect("notes");
    fs::write(src.join("docs/large.txt"), large_text()).expect("large");
    fs::write(src.join("photos/photo.bin"), photo_bytes()).expect("photo");
    fs::write(src.join("secrets/.env"), SECRET).expect("secret");

    run_bin(&["init"], &vault);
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
    );
    fs::write(src.join("docs/thesis.ch"), THESIS_V2).expect("thesis v2");
    fs::write(src.join("docs/plan.txt"), PLAN).expect("plan");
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
    );
    fs::write(src.join("docs/notes.md"), NOTES_V2).expect("notes v2");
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
    );
    let src_canon = fs::canonicalize(&src)
        .expect("canonical src")
        .to_string_lossy()
        .to_string();
    CliFixture {
        work,
        vault,
        src,
        src_canon,
    }
}

#[test]
fn find_cli_json_filters_and_text_output() {
    let fixture = build_cli_fixture("find");
    let vault = &fixture.vault;

    let out = run_bin(&["find", "thesis", "--json"], vault);
    let found = json_output(&out);
    assert_eq!(found["query"], "thesis", "{found}");
    assert_eq!(found["total_hits"], 2, "{found}");
    assert_eq!(found["returned"], 2, "{found}");
    assert_eq!(found["truncated"], false, "{found}");
    assert_eq!(found["snapshots_scanned"], 3, "{found}");
    let hits = found["hits"].as_array().expect("hits");
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0]["path"], "docs/thesis.ch");
    assert_eq!(hits[0]["change"], "added");
    assert_eq!(hits[0]["first_seq"], 1);
    assert_eq!(hits[0]["last_seq"], 1);
    assert_eq!(hits[0]["snapshots"], serde_json::json!([1]));
    assert_eq!(hits[1]["change"], "changed");
    assert_eq!(hits[1]["first_seq"], 2);
    assert_eq!(hits[1]["last_seq"], 3);
    assert_eq!(hits[1]["snapshots"], serde_json::json!([2, 3]));
    assert_eq!(hits[1]["previous_size"], THESIS_V1.len() as u64);
    assert_eq!(hits[1]["size"], THESIS_V2.len() as u64);
    assert_eq!(
        hits[1]["delta_bytes"],
        (THESIS_V2.len() - THESIS_V1.len()) as i64
    );
    assert_eq!(hits[0]["source"], fixture.src_canon.as_str());
    assert_eq!(
        hits[0]["matched"],
        serde_json::json!(["filename", "path"]),
        "{found}"
    );

    // Deterministic: the same command produces byte-identical output.
    let again = run_bin(&["find", "thesis", "--json"], vault);
    assert_eq!(out.stdout, again.stdout);

    // `search` is an alias with identical output.
    let alias = run_bin(&["search", "thesis", "--json"], vault);
    assert_eq!(out.stdout, alias.stdout);

    // --limit applies after ranking and reports truncation.
    let limited = json_output(&run_bin(
        &["find", "thesis", "--limit", "1", "--json"],
        vault,
    ));
    assert_eq!(limited["total_hits"], 2);
    assert_eq!(limited["returned"], 1);
    assert_eq!(limited["limit"], 1);
    assert_eq!(limited["truncated"], true);
    assert_eq!(limited["hits"].as_array().map(Vec::len), Some(1));

    // Filters: snapshot range + tag.
    let ranged = json_output(&run_bin(
        &["find", "thesis", "--from", "2", "--to", "2", "--json"],
        vault,
    ));
    assert_eq!(ranged["snapshots_scanned"], 1, "{ranged}");
    assert_eq!(ranged["total_hits"], 1, "{ranged}");
    assert_eq!(ranged["hits"][0]["first_seq"], 2);
    assert_eq!(ranged["hits"][0]["change"], "added");
    let tagged = json_output(&run_bin(
        &["find", "plan", "--tag", "day2", "--json"],
        vault,
    ));
    assert_eq!(tagged["total_hits"], 1, "{tagged}");
    assert_eq!(tagged["snapshots_scanned"], 1, "{tagged}");
    assert_eq!(tagged["hits"][0]["path"], "docs/plan.txt");

    // Filters: path, extension, kind, size, source, exclude.
    let path_filter = json_output(&run_bin(
        &[
            "find",
            "notes",
            "--path",
            "docs/*.md",
            "--extension",
            ".MD",
            "--kind",
            "file",
            "--json",
        ],
        vault,
    ));
    assert_eq!(path_filter["total_hits"], 2, "{path_filter}");
    let other_path = json_output(&run_bin(
        &["find", "notes", "--path", "photos", "--json"],
        vault,
    ));
    assert_eq!(other_path["total_hits"], 0, "{other_path}");
    let dirs = json_output(&run_bin(
        &["find", "docs", "--kind", "dir", "--json"],
        vault,
    ));
    assert!(dirs["hits"]
        .as_array()
        .is_some_and(|hits| { !hits.is_empty() && hits.iter().all(|hit| hit["kind"] == "Dir") }));
    let sized = json_output(&run_bin(
        &["find", "thesis", "--min-size", "1KB", "--json"],
        vault,
    ));
    assert_eq!(
        sized["total_hits"], 0,
        "thesis files are under 1KB: {sized}"
    );
    let sized_small = json_output(&run_bin(
        &["find", "thesis", "--max-size", "1KB", "--json"],
        vault,
    ));
    assert_eq!(sized_small["total_hits"], 2, "{sized_small}");
    let by_source = json_output(&run_bin(
        &[
            "find",
            "thesis",
            "--source",
            fixture.src_canon.as_str(),
            "--json",
        ],
        vault,
    ));
    assert_eq!(by_source["total_hits"], 2, "{by_source}");
    let excluded = json_output(&run_bin(
        &["find", "thesis", "--exclude", "*.ch", "--json"],
        vault,
    ));
    assert_eq!(excluded["total_hits"], 0, "{excluded}");

    // Date range (UTC dates): broad range hits, past range misses.
    let broad = json_output(&run_bin(
        &[
            "find",
            "thesis",
            "--since",
            "2000-01-01",
            "--until",
            "2100-01-01",
            "--json",
        ],
        vault,
    ));
    assert_eq!(broad["total_hits"], 2, "{broad}");
    let past = json_output(&run_bin(
        &["find", "thesis", "--until", "2000-01-01", "--json"],
        vault,
    ));
    assert_eq!(past["total_hits"], 0, "{past}");

    // Human text output is deterministic and names the hits.
    let text = text_output(&run_bin(&["find", "thesis"], vault));
    assert!(text.contains("docs/thesis.ch"), "{text}");
    assert!(text.contains("changed"), "{text}");
    assert!(text.contains("search \"thesis\""), "{text}");
    let text_again = text_output(&run_bin(&["find", "thesis"], vault));
    assert_eq!(text, text_again);

    // A no-match text search succeeds with an explicit empty line.
    let empty = text_output(&run_bin(&["find", "zzz-nothing"], vault));
    assert!(empty.contains("no matches"), "{empty}");
}

#[test]
fn find_cli_content_metadata_and_errors() {
    let fixture = build_cli_fixture("content");
    let vault = &fixture.vault;

    // Content is opt-in: without --content the payload word is a miss.
    let off = json_output(&run_bin(&["find", "needle", "--json"], vault));
    assert_eq!(off["total_hits"], 0, "{off}");
    assert_eq!(off["content_enabled"], false);
    let on = json_output(&run_bin(&["find", "needle", "--content", "--json"], vault));
    assert_eq!(on["content_enabled"], true);
    assert_eq!(on["total_hits"], 3, "{on}");
    let paths: Vec<&str> = on["hits"]
        .as_array()
        .expect("hits")
        .iter()
        .map(|hit| hit["path"].as_str().expect("path"))
        .collect();
    assert_eq!(
        paths,
        vec!["docs/plan.txt", "docs/thesis.ch", "docs/thesis.ch"],
        "{on}"
    );
    assert_eq!(on["hits"][1]["first_seq"], 1);
    assert_eq!(on["hits"][2]["first_seq"], 2);
    assert_eq!(on["hits"][2]["last_seq"], 3);
    for hit in on["hits"].as_array().expect("hits") {
        assert_eq!(hit["matched"], serde_json::json!(["content"]));
        let snippet = hit["snippet"].as_str().expect("snippet");
        assert!(snippet.to_lowercase().contains("needle"), "{snippet}");
        assert_eq!(hit["content_truncated"], false);
    }
    assert_eq!(on["content_skipped_binary"], 1, "{on}");
    assert_eq!(on["content_redacted_files"], 1, "{on}");
    assert!(paths.iter().all(|path| *path != "secrets/.env"));

    // Slice-backed large file content is searchable through --content.
    let large = json_output(&run_bin(
        &["find", "bigfileword", "--content", "--json"],
        vault,
    ));
    assert_eq!(large["total_hits"], 1, "{large}");
    assert_eq!(large["hits"][0]["path"], "docs/large.txt");

    // Opting into secrets finds the redacted secret file.
    let secret = json_output(&run_bin(
        &[
            "find",
            "needle-in-secret",
            "--content",
            "--include-secrets",
            "--json",
        ],
        vault,
    ));
    assert_eq!(secret["total_hits"], 1, "{secret}");
    assert_eq!(secret["hits"][0]["path"], "secrets/.env");
    let redacted = json_output(&run_bin(
        &["find", "needle-in-secret", "--content", "--json"],
        vault,
    ));
    assert_eq!(redacted["total_hits"], 0, "{redacted}");
    assert_eq!(redacted["content_redacted_files"], 1, "{redacted}");

    // Bounded content: tiny budget skips reads and says so.
    let budget = json_output(&run_bin(
        &[
            "find",
            "needle",
            "--content",
            "--content-budget",
            "8B",
            "--json",
        ],
        vault,
    ));
    assert_eq!(budget["content_truncated"], true, "{budget}");
    assert_eq!(budget["total_hits"], 0, "{budget}");
    assert!(budget["content_scanned_bytes"].as_u64().unwrap_or(99) <= 8);

    // Per-file prefix bound.
    let short = json_output(&run_bin(
        &[
            "find",
            "bigfileword",
            "--content",
            "--content-max-file-bytes",
            "4B",
            "--json",
        ],
        vault,
    ));
    assert_eq!(short["total_hits"], 0, "{short}");

    // Metadata search is opt-in.
    let no_meta = json_output(&run_bin(&["find", "day2", "--json"], vault));
    assert_eq!(no_meta["total_hits"], 0, "{no_meta}");
    let meta = json_output(&run_bin(&["find", "day2", "--metadata", "--json"], vault));
    assert!(meta["total_hits"].as_u64().unwrap_or(0) > 0, "{meta}");
    let hits = meta["hits"].as_array().expect("hits");
    assert!(hits.iter().all(|hit| {
        hit["matched"]
            .as_array()
            .is_some_and(|list| list.iter().any(|field| field == "metadata"))
    }));
    assert!(
        hits.iter().any(|hit| hit["path"] == "docs/plan.txt"),
        "{meta}"
    );

    // Invalid arguments fail loudly and deterministically.
    let missing_query = run_bin_fail(&["find"], vault);
    assert!(!missing_query.status.success());
    let empty_query = run_bin_fail(&["find", "", "--json"], vault);
    let error_json = json_output(&empty_query);
    assert_eq!(error_json["ok"], false, "{error_json}");
    assert!(
        error_json["error"]
            .as_str()
            .is_some_and(|text| text.contains("invalid search")),
        "{error_json}"
    );
    let inverted = run_bin_fail(&["find", "thesis", "--from", "3", "--to", "1"], vault);
    assert!(
        String::from_utf8_lossy(&inverted.stderr).contains("invalid search"),
        "{}",
        String::from_utf8_lossy(&inverted.stderr)
    );
    for args in [
        vec!["find", "thesis", "--limit", "0"],
        vec!["find", "thesis", "--min-size", "bogus"],
        vec!["find", "thesis", "--extension", "."],
        vec!["find", "thesis", "--since", "not-a-date"],
        vec!["find", "thesis", "--path", ""],
    ] {
        let out = run_bin_fail(&args, vault);
        assert!(!out.stderr.is_empty(), "expected a diagnostic for {args:?}");
    }
    // A rejected query leaves the vault usable.
    assert_eq!(
        json_output(&run_bin(&["find", "thesis", "--json"], vault))["total_hits"],
        2
    );
}

#[test]
fn versions_history_and_time_travel_cli() {
    let fixture = build_cli_fixture("history");
    let vault = &fixture.vault;

    // Existing `versions` JSON shape is unchanged (array of revisions).
    let plain = json_output(&run_bin(&["versions", "docs/thesis.ch", "--json"], vault));
    let revisions = plain.as_array().expect("versions array");
    assert_eq!(revisions.len(), 3, "{plain}");
    assert_eq!(revisions[0]["seq"], 1);
    assert_eq!(
        revisions[1]["delta_bytes"],
        (THESIS_V2.len() - THESIS_V1.len()) as i64
    );

    // `--history` groups unchanged snapshots into content versions.
    let history = json_output(&run_bin(
        &["versions", "docs/thesis.ch", "--history", "--json"],
        vault,
    ));
    assert_eq!(history["path"], "docs/thesis.ch", "{history}");
    assert_eq!(history["snapshots_scanned"], 3, "{history}");
    let versions = history["versions"].as_array().expect("versions");
    assert_eq!(versions.len(), 2, "{history}");
    assert_eq!(versions[0]["snapshots"], serde_json::json!([1]));
    assert_eq!(versions[0]["change"], "added");
    assert_eq!(versions[1]["snapshots"], serde_json::json!([2, 3]));
    assert_eq!(versions[1]["snapshot_count"], 2);
    assert_eq!(versions[1]["change"], "changed");
    assert_eq!(versions[1]["previous_size"], THESIS_V1.len() as u64);
    assert_eq!(
        versions[1]["delta_bytes"],
        (THESIS_V2.len() - THESIS_V1.len()) as i64
    );

    // History filters.
    let tagged = json_output(&run_bin(
        &[
            "versions",
            "docs/thesis.ch",
            "--history",
            "--tag",
            "day2",
            "--json",
        ],
        vault,
    ));
    assert_eq!(tagged["snapshots_scanned"], 1, "{tagged}");
    assert_eq!(tagged["versions"].as_array().map(Vec::len), Some(1));
    assert_eq!(tagged["versions"][0]["first_seq"], 2);
    let sourced = json_output(&run_bin(
        &[
            "versions",
            "docs/thesis.ch",
            "--history",
            "--source",
            fixture.src_canon.as_str(),
            "--json",
        ],
        vault,
    ));
    assert_eq!(sourced["versions"].as_array().map(Vec::len), Some(2));

    // Filters require --history.
    let bad = run_bin_fail(&["versions", "docs/thesis.ch", "--tag", "day2"], vault);
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("require --history"),
        "{}",
        String::from_utf8_lossy(&bad.stderr)
    );

    // Human history output is readable and deterministic.
    let text = text_output(&run_bin(
        &["versions", "docs/thesis.ch", "--history"],
        vault,
    ));
    assert!(text.contains("version(s)"), "{text}");
    assert!(text.contains("changed"), "{text}");
    assert!(text.contains("docs/thesis.ch"), "{text}");
    assert_eq!(
        text,
        text_output(&run_bin(
            &["versions", "docs/thesis.ch", "--history"],
            vault
        ))
    );

    // Time travel: compare two versions and restore just the selected
    // path from a chosen snapshot (no full restore).
    let diff = json_output(&run_bin(
        &["diff", "1", "3", "--path", "docs", "--json"],
        vault,
    ));
    let entries = diff["entries"].as_array().expect("diff entries");
    assert!(
        entries
            .iter()
            .any(|entry| entry["path"] == "docs/thesis.ch" && entry["change"] == "changed"),
        "{diff}"
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry["path"] == "docs/plan.txt" && entry["change"] == "added"),
        "{diff}"
    );
    let copy_v1 = fixture.work.join("copy-v1");
    run_bin(
        &[
            "restore",
            "1",
            "--path",
            "docs/thesis.ch",
            "--to",
            copy_v1.to_str().expect("utf8"),
        ],
        vault,
    );
    assert_eq!(
        fs::read(copy_v1.join("thesis.ch")).expect("restored v1"),
        THESIS_V1.as_bytes()
    );
    let copy_v3 = fixture.work.join("copy-v3");
    run_bin(
        &[
            "restore",
            "3",
            "--path",
            "docs/thesis.ch",
            "--to",
            copy_v3.to_str().expect("utf8"),
        ],
        vault,
    );
    assert_eq!(
        fs::read(copy_v3.join("thesis.ch")).expect("restored v3"),
        THESIS_V2.as_bytes()
    );

    // The find hit's snapshot ids are valid inputs to ls/cat/diff.
    let found = json_output(&run_bin(&["find", "notes", "--json"], vault));
    let first_snapshot = found["hits"][0]["snapshots"][0]
        .as_u64()
        .expect("snapshot id");
    let ls = json_output(&run_bin(
        &[
            "ls",
            &first_snapshot.to_string(),
            "--path",
            "docs",
            "--json",
        ],
        vault,
    ));
    assert!(
        ls["entries"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["path"] == "docs/notes.md")),
        "{ls}"
    );
}

#[cfg(unix)]
#[test]
fn daemon_serves_search_and_path_history_over_ipc() {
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

    let out = run_bin(&["--daemon", "find", "thesis", "--json"], &fixture.vault);
    let found = json_output(&out);
    assert!(found["total_hits"].as_u64().unwrap_or(0) >= 2, "{found}");
    let out = run_bin(
        &["--daemon", "find", "needle", "--content", "--json"],
        &fixture.vault,
    );
    let content = json_output(&out);
    assert!(
        content["total_hits"].as_u64().unwrap_or(0) >= 3,
        "{content}"
    );
    let out = run_bin(
        &[
            "--daemon",
            "versions",
            "docs/thesis.ch",
            "--history",
            "--json",
        ],
        &fixture.vault,
    );
    let history = json_output(&out);
    assert!(
        history["versions"].as_array().map(Vec::len) == Some(2),
        "{history}"
    );

    let _ = limnium_cli::ipc::call(&fixture.vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(30);
    while socket.exists() {
        assert!(Instant::now() < deadline, "daemon never removed its socket");
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.wait();
}
