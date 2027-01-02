//! End-to-end CLI coverage for recovery-readiness preflight (#340):
//! `backup --plan`, iCloud placeholder detection, vault containment
//! guard, and batch suggestions.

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
            "limnium-cli-recovery-readiness-{}-{name}-{n}",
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

fn run_in(vault: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .env_remove("LIMNIUM_LOCALE")
        .env_remove("LIMNIUM_VAULT")
        .env_remove("LIMNIUM_IDENTITY")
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

#[test]
fn backup_plan_reports_sizes_placeholders_and_batches_without_snapshotting() {
    let work = Work::new("plan");
    let vault = work.path.join("vault");
    let source = work.path.join("source");
    write(&source.join("Documents/a.txt"), b"hello");
    write(&source.join("Documents/empty.txt"), b"");
    write(&source.join("Documents/scan.pdf.icloud"), b"placeholder");
    write(&source.join("Pictures/photo.bin"), &vec![7u8; 4096]);
    write(&source.join("Music/song.bin"), &vec![8u8; 2048]);

    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    let plan = run_in(
        &vault,
        &["--json", "backup", source.to_str().expect("utf8"), "--plan"],
    );
    assert_ok(&plan, "backup plan");
    let report = json_stdout(&plan);
    assert_eq!(report["files"], 4);
    assert_eq!(report["empty_files"], 1);
    assert_eq!(report["icloud_placeholders"], 1);
    assert_eq!(report["logical_bytes"], 5 + 4096 + 2048);
    assert_eq!(report["memory_risk"], "low");
    assert_eq!(report["vault_inside_source"], false);
    let batches = report["suggested_batches"].as_array().expect("batches");
    assert_eq!(batches.len(), 3);
    assert_eq!(batches[0]["path"], "Pictures");
    assert_eq!(batches[0]["logical_bytes"], 4096);
    assert!(report["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .any(|warning| warning
            .as_str()
            .is_some_and(|text| text.contains("placeholder"))));

    // Plan is read-only: no snapshot was created.
    let snapshots = run_in(&vault, &["--json", "snapshots"]);
    assert_ok(&snapshots, "snapshots");
    let listed = json_stdout(&snapshots);
    assert_eq!(
        listed.as_array().map_or(0, Vec::len),
        0,
        "backup --plan must not create snapshots: {listed}"
    );

    // Human output is parseable guidance, not a fake snapshot line.
    let human = run_in(
        &vault,
        &["backup", source.to_str().expect("utf8"), "--plan"],
    );
    assert_ok(&human, "human plan");
    let text = stdout(&human);
    assert!(text.contains("backup preflight:"), "human output: {text}");
    assert!(
        text.contains("iCloud placeholders 1"),
        "human output: {text}"
    );
}

#[test]
fn backup_refuses_vault_inside_source_and_plan_flags_it() {
    let work = Work::new("vault-inside");
    let source = work.path.join("source");
    write(&source.join("Documents/file.txt"), b"data");
    let vault = source.join("vault");
    assert_ok(&run_in(&vault, &["--json", "init"]), "init inside source");

    let plan = run_in(
        &vault,
        &["--json", "backup", source.to_str().expect("utf8"), "--plan"],
    );
    assert_ok(&plan, "plan inside source");
    let report = json_stdout(&plan);
    assert_eq!(report["vault_inside_source"], true);
    assert!(report["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .any(|warning| warning
            .as_str()
            .is_some_and(|text| text.contains("inside the backup source"))));

    let backup = run_in(
        &vault,
        &[
            "--json",
            "backup",
            source.to_str().expect("utf8"),
            "--tag",
            "must-fail",
        ],
    );
    assert!(!backup.status.success(), "self-including backup must fail");
    let refusal = format!("{}{}", stdout(&backup), stderr(&backup));
    assert!(
        refusal.contains("inside backup source"),
        "refusal names the hazard: {refusal}"
    );
}

#[test]
fn backup_plan_rejects_daemon_and_non_directory_sources() {
    let work = Work::new("errors");
    let vault = work.path.join("vault");
    let file = work.path.join("file.txt");
    write(&file, b"x");
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    let bad = run_in(
        &vault,
        &["--json", "backup", file.to_str().expect("utf8"), "--plan"],
    );
    assert!(!bad.status.success());
    assert!(format!("{}{}", stdout(&bad), stderr(&bad)).contains("not a directory"));
    let daemon = run_in(
        &vault,
        &[
            "--daemon",
            "--json",
            "backup",
            work.path.to_str().expect("utf8"),
            "--plan",
        ],
    );
    assert!(!daemon.status.success());
    assert!(format!("{}{}", stdout(&daemon), stderr(&daemon)).contains("local read-only"));
}

#[test]
fn backup_refuses_over_memory_budget_and_plan_reports_it() {
    let work = Work::new("memory-budget");
    let vault = work.path.join("vault");
    let source = work.path.join("source");
    write(&source.join("Movies/reel.bin"), &vec![9u8; 8192]);
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");

    let plan = run_in(
        &vault,
        &[
            "--json",
            "backup",
            source.to_str().expect("utf8"),
            "--plan",
            "--memory-budget",
            "1KB",
        ],
    );
    assert_ok(&plan, "plan with tiny budget");
    let report = json_stdout(&plan);
    assert_eq!(report["memory_budget_exceeded"], true);
    assert!(report["memory_budget_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(report["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .any(|warning| warning
            .as_str()
            .is_some_and(|text| text.contains("memory budget"))));
    let human = run_in(
        &vault,
        &[
            "backup",
            source.to_str().expect("utf8"),
            "--plan",
            "--memory-budget",
            "1KB",
        ],
    );
    assert_ok(&human, "human plan with tiny budget");
    assert!(
        stdout(&human).contains("EXCEEDS BUDGET"),
        "human plan: {}",
        stdout(&human)
    );

    let refused = run_in(
        &vault,
        &[
            "--json",
            "backup",
            source.to_str().expect("utf8"),
            "--memory-budget",
            "1KB",
        ],
    );
    assert!(!refused.status.success(), "over-budget backup must fail");
    let message = format!("{}{}", stdout(&refused), stderr(&refused));
    assert!(
        message.contains("memory budget")
            && (message.contains("too small")
                || message.contains("snapshot memory budget exceeded")),
        "refusal names memory budget: {message}"
    );
    let listed = run_in(&vault, &["--json", "snapshots"]);
    assert_ok(&listed, "snapshots after refusal");
    assert_eq!(
        json_stdout(&listed).as_array().map_or(0, Vec::len),
        0,
        "refused backup wrote no snapshot"
    );

    let allowed = run_in(
        &vault,
        &[
            "--json",
            "backup",
            source.to_str().expect("utf8"),
            "--memory-budget",
            "1GB",
        ],
    );
    assert_ok(&allowed, "explicit 1GB budget allows snapshot");
    let listed = run_in(&vault, &["--json", "snapshots"]);
    assert_ok(&listed, "snapshots after override");
    assert_eq!(json_stdout(&listed).as_array().map_or(0, Vec::len), 1);
}

#[test]
fn gc_orphans_reclaims_interrupted_slab_and_temp_files() {
    let work = Work::new("orphans");
    let vault = work.path.join("vault");
    let source = work.path.join("source");
    let payload: Vec<u8> = (0..8192u32)
        .map(|i| u8::try_from(i % 251).expect("byte"))
        .collect();
    write(&source.join("data.bin"), &payload);
    assert_ok(&run_in(&vault, &["--json", "init"]), "init");
    let backup = run_in(
        &vault,
        &[
            "--json",
            "backup",
            source.to_str().expect("utf8"),
            "--memory-budget",
            "1GB",
        ],
    );
    assert_ok(&backup, "backup");
    let live_slabs: Vec<String> = fs::read_dir(&vault)
        .expect("read vault")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| {
            name.starts_with("slab-")
                && Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
        })
        .collect();
    assert!(!live_slabs.is_empty(), "snapshot wrote a live slab");
    let orphan = vault.join("slab-9999-deadbeef.bin");
    let parity = vault.join("slab-9999-deadbeef.bin.ec");
    let temp = vault.join(".slab-9999-deadbeef.bin.4242-0-1.tmp");
    write(&orphan, b"orphan slab");
    write(&parity, b"orphan parity");
    write(&temp, b"partial temp");

    let preview = run_in(&vault, &["--json", "gc", "--orphans"]);
    assert_ok(&preview, "gc orphans preview");
    let report = json_stdout(&preview);
    assert_eq!(report["executed"], false);
    assert_eq!(report["orphan_slabs"], 1);
    assert_eq!(report["orphan_parity_files"], 1);
    assert_eq!(report["temp_files"], 1);
    assert_eq!(report["reclaimed_files"], 0);
    assert!(orphan.exists() && parity.exists() && temp.exists());

    let human = run_in(&vault, &["gc", "--orphans"]);
    assert_ok(&human, "human gc orphans preview");
    assert!(
        stdout(&human).contains("gc orphans dry-run:"),
        "{}",
        stdout(&human)
    );

    let sweep = run_in(&vault, &["--json", "gc", "--orphans", "--execute"]);
    assert_ok(&sweep, "gc orphans execute");
    let report = json_stdout(&sweep);
    assert_eq!(report["executed"], true);
    assert_eq!(report["reclaimed_files"], 3);
    assert!(!orphan.exists() && !parity.exists() && !temp.exists());
    for slab in &live_slabs {
        assert!(vault.join(slab).exists(), "live slab kept: {slab}");
    }
    let listed = run_in(&vault, &["--json", "snapshots"]);
    assert_ok(&listed, "snapshots after sweep");
    assert_eq!(json_stdout(&listed).as_array().map_or(0, Vec::len), 1);
}
