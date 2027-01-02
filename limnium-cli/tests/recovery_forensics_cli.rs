#![allow(clippy::too_many_lines)]

//! End-to-end CLI coverage for the recovery-forensics wave (#335–#338):
//! `backup --recovered`, fragment containment flags, embedded-date
//! reconstruct control, and reconstruction-aware merge safety.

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
            "limnium-cli-recovery-{}-{name}-{n}",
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

fn pdf_with_dates(created: &str, modified: &str) -> Vec<u8> {
    format!(
        "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /CreationDate ({created}) /ModDate ({modified}) >>\nendobj\n%%EOF\n"
    )
    .into_bytes()
}

#[test]
fn recovered_backup_reconstruct_and_merge_cli_flow() {
    let work = Work::new("flow");
    let vault = work.path.join("vault");
    let oracle_src = work.path.join("oracle");
    let recovered_src = work.path.join("recovered");
    let dated = pdf_with_dates("D:20200102123456Z", "D:20200103123456Z");
    let orphan = pdf_with_dates("D:20180506070809Z", "D:20180506070809Z");
    write(&oracle_src.join("Documents/plan.pdf"), &dated);
    write(&recovered_src.join("f000001.pdf"), &dated);
    write(&recovered_src.join("f999999.pdf"), &orphan);

    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    let trusted = run_in(
        &vault,
        &[
            "--json",
            "backup",
            oracle_src.to_str().expect("utf8"),
            "--tag",
            "macA",
        ],
    );
    assert_ok(&trusted, "trusted backup");
    let trusted_json = json_stdout(&trusted);
    assert_eq!(trusted_json["seq"], 1);
    assert!(!trusted_json["recovered"].as_bool().unwrap_or(false));

    let recovered = run_in(
        &vault,
        &[
            "--json",
            "backup",
            recovered_src.to_str().expect("utf8"),
            "--tag",
            "macB-recovered",
            "--recovered",
        ],
    );
    assert_ok(&recovered, "recovered backup");
    let recovered_json = json_stdout(&recovered);
    assert_eq!(recovered_json["seq"], 2);
    assert_eq!(recovered_json["recovered"], true);

    // Analyze flags and recovered provenance in members.
    let analyze = run_in(
        &vault,
        &[
            "--json",
            "consolidate",
            "analyze",
            "--min-jaccard",
            "0.25",
            "--min-containment",
            "0.8",
        ],
    );
    assert_ok(&analyze, "analyze");
    let analyze_json = json_stdout(&analyze);
    assert_eq!(analyze_json["snapshots_scanned"], 2);
    let exact_members = analyze_json["exact_groups"][0]["members"]
        .as_array()
        .expect("exact members");
    let recovered_member = exact_members
        .iter()
        .find(|member| member["path"] == "f000001.pdf")
        .expect("recovered member");
    assert_eq!(recovered_member["recovered"], true);
    let trusted_member = exact_members
        .iter()
        .find(|member| member["path"] == "Documents/plan.pdf")
        .expect("trusted member");
    assert_eq!(trusted_member["recovered"], false);

    // Reconstruct with embedded dates (default).
    let reconstruct = run_in(
        &vault,
        &[
            "--json",
            "consolidate",
            "reconstruct",
            "2",
            "--oracle",
            "1",
            "--min-containment",
            "0.8",
        ],
    );
    assert_ok(&reconstruct, "reconstruct");
    let plan = json_stdout(&reconstruct);
    assert_eq!(plan["matched_exact"], 1);
    assert_eq!(plan["unmatched"], 1);
    assert!(plan["embedded_metadata_scanned"].as_u64().unwrap_or(0) >= 1);
    let entries = plan["entries"].as_array().expect("entries");
    let exact = entries
        .iter()
        .find(|entry| entry["recovered_path"] == "f000001.pdf")
        .expect("exact entry");
    assert_eq!(exact["target_path"], "Documents/plan.pdf");
    assert_eq!(exact["timeline_ms"], 1_577_968_496_000_u64);
    assert!(exact["timeline_stamps"]
        .as_array()
        .expect("stamps")
        .iter()
        .any(|stamp| stamp["kind"] == "embedded-created" && stamp["confidence"] == "known"));
    let orphan_entry = entries
        .iter()
        .find(|entry| entry["recovered_path"] == "f999999.pdf")
        .expect("orphan entry");
    assert_eq!(orphan_entry["provenance"], "untrusted");
    assert_eq!(orphan_entry["target_path"], "_unmatched/f999999.pdf");
    assert_eq!(orphan_entry["timeline_ms"], 1_525_590_489_000_u64);

    // --no-embedded-dates turns off metadata reads and falls back to mtimes.
    let undated = run_in(
        &vault,
        &[
            "--json",
            "consolidate",
            "reconstruct",
            "2",
            "--oracle",
            "1",
            "--no-embedded-dates",
        ],
    );
    assert_ok(&undated, "reconstruct without metadata");
    let undated_json = json_stdout(&undated);
    assert_eq!(undated_json["embedded_metadata_scanned"], 0);
    let undated_exact = undated_json["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["recovered_path"] == "f000001.pdf")
        .expect("undated exact");
    assert_ne!(undated_exact["timeline_ms"], 1_577_968_496_000_u64);
    assert!(undated_exact["timeline_stamps"]
        .as_array()
        .expect("stamps")
        .iter()
        .all(|stamp| stamp["kind"] != "embedded-created"));

    // Reconstruction-aware merge: recovered files land at reconstructed
    // paths, unmatched under `_unmatched/`, with a full audit report.
    let merged_dest = work.path.join("clean");
    let merge = run_in(
        &vault,
        &[
            "--json",
            "consolidate",
            "merge",
            "--policy",
            "newest-wins",
            "--to",
            merged_dest.to_str().expect("utf8"),
            "--seq",
            "2",
            "--reconstruct",
            "2",
            "--oracle",
            "1",
        ],
    );
    assert_ok(&merge, "merge reconstruct");
    let report = json_stdout(&merge);
    assert_eq!(report["materialized_files"], 2);
    assert_eq!(report["reconstruction"]["recovered_seq"], 2);
    assert!(
        report["reconstruction"]["embedded_metadata_hits"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    let audit = report["materialized"].as_array().expect("audit");
    assert!(audit.iter().any(|entry| {
        entry["source_path"] == "f000001.pdf"
            && entry["target_path"] == "Documents/plan.pdf"
            && entry["provenance"] == "known"
    }));
    assert!(audit.iter().any(|entry| {
        entry["source_path"] == "f999999.pdf"
            && entry["target_path"] == "_unmatched/f999999.pdf"
            && entry["provenance"] == "untrusted"
    }));
    assert!(merged_dest.join("Documents/plan.pdf").is_file());
    assert!(merged_dest.join("_unmatched/f999999.pdf").is_file());
    assert!(!merged_dest.join("f000001.pdf").exists());
    assert!(merged_dest.join(".limnium-merge-report.json").is_file());

    // Non-empty destination is refused unless --force; unrelated files survive.
    let occupied = work.path.join("occupied");
    write(&occupied.join("unrelated.txt"), b"keep me");
    let merge_args = [
        "--json",
        "consolidate",
        "merge",
        "--policy",
        "newest-wins",
        "--to",
        occupied.to_str().expect("utf8"),
        "--seq",
        "2",
        "--reconstruct",
        "2",
        "--oracle",
        "1",
        "--no-embedded-dates",
    ];
    let refused = run_in(&vault, &merge_args);
    assert!(!refused.status.success(), "non-empty dest must be refused");
    let refusal_text = format!("{}{}", stdout(&refused), stderr(&refused));
    assert!(
        refusal_text.contains("not empty"),
        "refusal explains --force: {refusal_text}"
    );
    assert_eq!(
        fs::read(occupied.join("unrelated.txt")).expect("unrelated kept"),
        b"keep me"
    );
    let mut forced_args = merge_args.to_vec();
    forced_args.push("--force");
    let forced = run_in(&vault, &forced_args);
    assert_ok(&forced, "forced merge");
    assert_eq!(
        fs::read(occupied.join("unrelated.txt")).expect("unrelated kept"),
        b"keep me"
    );
    assert!(occupied.join("Documents/plan.pdf").is_file());
}

#[test]
fn scoped_and_multi_recovered_consolidate_cli_flow() {
    let work = Work::new("scoped-multi");
    let vault = work.path.join("vault");
    let oracle_src = work.path.join("oracle");
    let recovered_a = work.path.join("recovered-a");
    let recovered_b = work.path.join("recovered-b");
    let doc = vec![4u8; 40_000];
    let photo = vec![7u8; 30_000];
    write(&oracle_src.join("Documents/a.bin"), &doc);
    write(&oracle_src.join("Pictures/p.bin"), &photo);
    write(&recovered_a.join("Documents/f1.bin"), &doc);
    write(&recovered_b.join("Documents/f2.bin"), &doc);
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    for (src, tag) in [
        (&oracle_src, "macA"),
        (&recovered_a, "recov-a"),
        (&recovered_b, "recov-b"),
    ] {
        let args = if tag == "macA" {
            vec![
                "--json",
                "backup",
                src.to_str().expect("utf8"),
                "--tag",
                tag,
            ]
        } else {
            vec![
                "--json",
                "backup",
                src.to_str().expect("utf8"),
                "--tag",
                tag,
                "--recovered",
            ]
        };
        let output = run_in(&vault, &args);
        assert_ok(&output, tag);
    }

    let analyze = run_in(
        &vault,
        &[
            "--json",
            "consolidate",
            "analyze",
            "--path",
            "Documents",
            "--json",
        ],
    );
    assert_ok(&analyze, "scoped analyze");
    let report = json_stdout(&analyze);
    assert_eq!(report["path_prefixes"], serde_json::json!(["Documents"]));
    assert_eq!(report["files_scanned"], 3);
    assert!(report["estimated_memory_bytes"].as_u64().unwrap_or(0) > 0);

    let single = run_in(
        &vault,
        &[
            "--json",
            "consolidate",
            "reconstruct",
            "2",
            "--oracle",
            "1",
            "--path",
            "Documents",
            "--json",
        ],
    );
    assert_ok(&single, "single reconstruct");
    let plan = json_stdout(&single);
    assert_eq!(plan["recovered_seq"], 2);
    assert_eq!(plan["entries"].as_array().map_or(0, Vec::len), 1);
    assert_eq!(plan["entries"][0]["target_path"], "Documents/a.bin");

    let batch = run_in(
        &vault,
        &[
            "--json",
            "consolidate",
            "reconstruct",
            "2",
            "3",
            "--oracle",
            "1",
            "--path",
            "Documents",
            "--json",
        ],
    );
    assert_ok(&batch, "batch reconstruct");
    let batch_value = json_stdout(&batch);
    assert_eq!(batch_value["recovered_seqs"], serde_json::json!([2, 3]));
    assert_eq!(batch_value["plans"].as_array().map_or(0, Vec::len), 2);
    assert_eq!(
        batch_value["plans"][0]["entries"][0]["target_path"],
        "Documents/a.bin"
    );
    assert_eq!(
        batch_value["plans"][1]["entries"][0]["target_path"],
        "Documents/a.bin"
    );

    let refused = run_in(
        &vault,
        &[
            "--json",
            "consolidate",
            "reconstruct",
            "2",
            "3",
            "--oracle",
            "1",
            "--memory-budget",
            "1KB",
        ],
    );
    assert!(!refused.status.success(), "tiny budget must refuse");
    let message = format!("{}{}", stdout(&refused), stderr(&refused));
    assert!(
        message.contains("consolidation memory budget exceeded") && message.contains("--path"),
        "refusal guidance: {message}"
    );

    let dest = work.path.join("merged");
    let merge = run_in(
        &vault,
        &[
            "--json",
            "consolidate",
            "merge",
            "--reconstruct",
            "2",
            "--reconstruct",
            "3",
            "--oracle",
            "1",
            "--policy",
            "keep-all",
            "--path",
            "Documents",
            "--no-embedded-dates",
            "--to",
            dest.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert_ok(&merge, "scoped multi-recovered merge");
    let merged = json_stdout(&merge);
    assert_eq!(merged["path_prefixes"], serde_json::json!(["Documents"]));
    assert_eq!(merged["materialized_files"], 1);
    assert_eq!(merged["reconstructions"].as_array().map_or(0, Vec::len), 2);
    assert!(dest.join("Documents/a.bin").is_file());
    assert!(!dest.join("Pictures/p.bin").exists());
}
