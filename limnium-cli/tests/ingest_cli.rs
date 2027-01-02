//! End-to-end CLI coverage for `limnium ingest` (#331).

#![allow(clippy::too_many_lines)]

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
            "limnium-cli-ingest-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("workdir");
        Self { path }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.env_remove("LIMNIUM_LOCALE");
    cmd.env_remove("LIMNIUM_VAULT");
    cmd.env_remove("LIMNIUM_IDENTITY");
    cmd
}

fn run_in(vault: &Path, args: &[&str]) -> Output {
    bin()
        .arg("--vault")
        .arg(vault)
        .args(args)
        .output()
        .expect("spawn limnium")
}

fn run_no_vault(args: &[&str]) -> Output {
    bin().args(args).output().expect("spawn limnium")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed: stdout={} stderr={}",
        stdout(output),
        stderr(output)
    );
}

fn json_stdout(output: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(output))
        .unwrap_or_else(|error| panic!("invalid JSON ({error}): {}", stdout(output)))
}

#[test]
fn ingest_cli_copies_dedupes_reports_and_snapshots_only_when_vault_given() {
    let work = Work::new("flow");
    let vault = work.path.join("vault");
    let source = work.path.join("card");
    let library = work.path.join("library");
    write(&source.join("DCIM/100CANON/IMG_0001.JPG"), b"photo one");
    write(&source.join("DCIM/100CANON/IMG_0002.JPG"), b"photo two");
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");

    // Explicit `--vault` implies a snapshot of the destination library.
    let out = run_in(
        &vault,
        &[
            "--json",
            "ingest",
            "--source",
            path_str(&source),
            "--to",
            path_str(&library),
            "--date",
            "2027-01-02",
        ],
    );
    assert_ok(&out, "ingest with vault");
    let report = json_stdout(&out);
    assert_eq!(report["version"], 1);
    assert_eq!(report["date"], "2027-01-02");
    assert_eq!(report["files_scanned"], 2);
    assert_eq!(report["files_copied"], 2);
    assert_eq!(report["files_duplicate"], 0);
    assert_eq!(report["files_failed"], 0);
    assert_eq!(report["bytes_copied"], 18);
    assert_eq!(report["bytes_verified"], 18);
    let entries = report["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["status"], "copied");
    assert_eq!(entries[0]["verified"], true);
    assert_eq!(
        entries[0]["destination"],
        "2027-01-02/DCIM/100CANON/IMG_0001.JPG"
    );
    assert_eq!(entries[0]["sha256"].as_str().map(str::len), Some(64));
    let snapshot = &report["snapshot"];
    assert_eq!(snapshot["seq"], 1);
    assert_eq!(snapshot["tag"], "ingest");
    assert_eq!(snapshot["regular_files"], 2);
    assert_eq!(snapshot["logical_bytes"], 18);
    assert_eq!(snapshot["root"].as_str().map(str::len), Some(64));
    assert_eq!(
        fs::read(library.join("2027-01-02/DCIM/100CANON/IMG_0001.JPG")).expect("copied"),
        b"photo one"
    );
    let snapshots = json_stdout(&run_in(&vault, &["--json", "snapshots"]));
    let snapshots = snapshots.as_array().expect("snapshots array");
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0]["tag"], "ingest");
    assert_eq!(snapshots[0]["regular_files"], 2);

    // Re-running with the same explicit vault is a duplicate-only pass and
    // still snapshots the library deterministically.
    let again = json_stdout(&run_in(
        &vault,
        &[
            "--json",
            "ingest",
            "--source",
            path_str(&source),
            "--to",
            path_str(&library),
            "--date",
            "2027-01-02",
        ],
    ));
    assert_eq!(again["files_copied"], 0);
    assert_eq!(again["files_duplicate"], 2);
    assert_eq!(again["bytes_copied"], 0);
    for entry in again["entries"].as_array().expect("entries") {
        assert_eq!(entry["status"], "duplicate");
        assert_eq!(entry["verified"], true);
        assert_eq!(entry["duplicate_of"], entry["destination"]);
    }
    assert_eq!(again["snapshot"]["seq"], 2);

    // `--no-snapshot` suppresses the snapshot even with an explicit vault.
    write(&source.join("DCIM/100CANON/IMG_0003.JPG"), b"photo three");
    let no_snap = json_stdout(&run_in(
        &vault,
        &[
            "--json",
            "ingest",
            "--source",
            path_str(&source),
            "--to",
            path_str(&library),
            "--date",
            "2027-01-02",
            "--no-snapshot",
            "--near-duplicates",
        ],
    ));
    assert_eq!(no_snap["files_copied"], 1);
    assert!(no_snap.get("snapshot").is_none(), "{no_snap}");
    assert!(no_snap["near_duplicates"].is_object(), "{no_snap}");
    let snapshots = json_stdout(&run_in(&vault, &["--json", "snapshots"]));
    assert_eq!(snapshots.as_array().expect("array").len(), 2);

    // Without `--vault` and without `--snapshot`, ingest is a pure library
    // copy and never opens a vault.
    let no_vault_lib = work.path.join("library2");
    let out = run_no_vault(&[
        "--json",
        "ingest",
        "--source",
        path_str(&source),
        "--to",
        path_str(&no_vault_lib),
    ]);
    assert_ok(&out, "ingest without vault");
    let report = json_stdout(&out);
    assert_eq!(report["files_copied"], 3);
    assert!(report.get("snapshot").is_none(), "{report}");
    let destination = report["entries"][0]["destination"]
        .as_str()
        .expect("destination");
    assert!(
        destination.ends_with("/DCIM/100CANON/IMG_0001.JPG"),
        "{destination}"
    );
    assert!(no_vault_lib.join(destination).exists(), "{destination}");
}

#[test]
fn ingest_cli_reports_partial_failure_with_exit_code_and_human_output() {
    let work = Work::new("partial");
    let source = work.path.join("card");
    let library = work.path.join("library");
    write(&source.join("a/ok.txt"), b"ok bytes");
    write(&source.join("blocked/photo.jpg"), b"blocked bytes");
    write(&library.join("2027-01-02/blocked"), b"not a directory");

    let out = run_no_vault(&[
        "--json",
        "ingest",
        "--source",
        path_str(&source),
        "--to",
        path_str(&library),
        "--date",
        "2027-01-02",
    ]);
    assert!(
        !out.status.success(),
        "partial failure exits non-zero: {}",
        stdout(&out)
    );
    let report = json_stdout(&out);
    assert_eq!(report["files_copied"], 1);
    assert_eq!(report["files_failed"], 1);
    let failed = report["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["source"] == "blocked/photo.jpg")
        .expect("failed entry");
    assert_eq!(failed["status"], "failed");
    assert_eq!(failed["verified"], false);
    assert!(failed["reason"]
        .as_str()
        .is_some_and(|reason| reason.contains("cannot create destination directory")));

    let human = run_no_vault(&[
        "ingest",
        "--source",
        path_str(&source),
        "--to",
        path_str(&library),
        "--date",
        "2027-01-02",
    ]);
    assert!(!human.status.success());
    let text = stdout(&human);
    assert!(text.contains("ingest "), "{text}");
    assert!(text.contains("1 failed"), "{text}");
    assert!(text.contains("failed: blocked/photo.jpg"), "{text}");
    assert!(text.contains("keep the card unchanged"), "{text}");
    assert!(stderr(&human).is_empty(), "{}", stderr(&human));
}

#[test]
fn ingest_cli_rejects_invalid_date_and_reports_json_error() {
    let work = Work::new("invalid");
    let source = work.path.join("card");
    let library = work.path.join("library");
    write(&source.join("a.txt"), b"a");
    let out = run_no_vault(&[
        "--json",
        "ingest",
        "--source",
        path_str(&source),
        "--to",
        path_str(&library),
        "--date",
        "2027-02-30",
    ]);
    assert!(!out.status.success());
    let value = json_stdout(&out);
    assert_eq!(value["ok"], false);
    assert!(value["error"]
        .as_str()
        .is_some_and(|error| error.contains("--date")));
    assert!(
        !library.exists(),
        "destination untouched on validation failure"
    );
}
