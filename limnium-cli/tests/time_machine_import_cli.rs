//! Time Machine attach/import CLI (#205 phase 3) against a generated tiny
//! `Backups.backupdb` directory layout (pure Rust, every platform).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const HELLO: &[u8] = b"hello from time machine fixture\n";
const NOTES_V1: &[u8] = b"limnium migration notes\nline two\n";
const NOTES_V2: &[u8] = b"limnium migration notes\nline two\nappended line\n";
const HARD_LINK: &[u8] = b"hardlink content\n";

const HOST_INFO_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>BackupHostName</key><string>FixtureHost</string>
<key>BackupHostUUID</key><string>11111111-2222-3333-4444-555555555555</string>
<key>BackupHostOSVersion</key><string>14.1</string>
</dict></plist>
"#;

const DIRECTORY_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>BackupItemCount</key><integer>7</integer>
</dict></plist>
"#;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-tm-cli-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_json(args: &[&str], vault: &Path) -> serde_json::Value {
    let out = run(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed:\nstdout: {}\nstderr: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "`limnium {}` did not print JSON ({error}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn run_fail(args: &[&str], vault: &Path) -> String {
    let out = run(args, vault);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn init_vault(work: &Path) -> PathBuf {
    let vault = work.join("vault");
    let _ = run_json(&["init", "--json"], &vault);
    vault
}

fn data_bin() -> Vec<u8> {
    (0..4096usize)
        .map(|index| u8::try_from((index * 73 + 19) & 0xFF).expect("byte"))
        .collect()
}

fn timemachine_fixture(root: &Path) -> PathBuf {
    let volume = root.join("tm");
    let host = volume.join("Backups.backupdb/FixtureHost");

    let snap1 = host.join("2026-12-29-120000");
    let data1 = snap1.join("Data");
    std::fs::create_dir_all(data1.join("docs")).expect("snap1 docs");
    std::fs::create_dir_all(data1.join("dir")).expect("snap1 dir");
    std::fs::create_dir_all(data1.join("empty")).expect("snap1 empty");
    std::fs::write(snap1.join("BackupHostInfo.plist"), HOST_INFO_PLIST).expect("plist");
    std::fs::write(data1.join("hello.txt"), HELLO).expect("hello");
    std::fs::write(data1.join("docs/notes.md"), NOTES_V1).expect("notes v1");
    std::fs::write(data1.join("docs/data.bin"), data_bin()).expect("data.bin");
    std::fs::write(data1.join("dir/a-link.txt"), HARD_LINK).expect("hardlink master");
    if std::fs::hard_link(data1.join("dir/a-link.txt"), data1.join("dir/a.txt")).is_err() {
        std::fs::write(data1.join("dir/a.txt"), HARD_LINK).expect("hardlink copy");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink("../hello.txt", data1.join("dir/sym")).expect("symlink");

    let snap2 = host.join("2026-12-29-130000.backup");
    let data2 = snap2.join("Data");
    std::fs::create_dir_all(data2.join("docs")).expect("snap2 docs");
    std::fs::create_dir_all(data2.join("dir")).expect("snap2 dir");
    std::fs::create_dir_all(data2.join("empty")).expect("snap2 empty");
    std::fs::write(snap2.join("BackupHostInfo.plist"), HOST_INFO_PLIST).expect("plist");
    std::fs::write(snap2.join("Directory.xml"), DIRECTORY_XML).expect("directory.xml");
    std::fs::write(data2.join("hello.txt"), HELLO).expect("hello");
    std::fs::write(data2.join("docs/notes.md"), NOTES_V2).expect("notes v2");
    std::fs::write(data2.join("docs/data.bin"), data_bin()).expect("data.bin");
    std::fs::write(data2.join("dir/a-link.txt"), HARD_LINK).expect("hardlink master");
    if std::fs::hard_link(data2.join("dir/a-link.txt"), data2.join("dir/a.txt")).is_err() {
        std::fs::write(data2.join("dir/a.txt"), HARD_LINK).expect("hardlink copy");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink("../hello.txt", data2.join("dir/sym")).expect("symlink");

    let snap3 = host.join("2026-12-29-140000.inProgress");
    std::fs::create_dir_all(snap3.join("Data")).expect("inprogress");
    std::fs::write(snap3.join("Data/partial.txt"), b"partial").expect("partial");

    volume
}

fn snapshot_id(snapshot: &serde_json::Value) -> String {
    snapshot["id"].as_str().expect("id").to_string()
}

#[test]
#[allow(clippy::too_many_lines)]
fn time_machine_attach_exposes_ls_cat_find_restore() {
    let work = workdir("attach");
    let _guard = Guard(work.clone());
    let vault = init_vault(&work);
    let repo = timemachine_fixture(&work);
    let repo_text = repo.to_str().expect("utf8");

    let attached = run_json(
        &[
            "import",
            "time-machine",
            "--repo",
            repo_text,
            "--attach",
            "--json",
        ],
        &vault,
    );
    assert_eq!(attached["kind"], "time-machine", "{attached}");
    assert_eq!(attached["layout"], "backupdb", "{attached}");
    let snapshots = attached["snapshots"].as_array().expect("snapshots");
    assert_eq!(snapshots.len(), 3, "{attached}");
    let snap1_id = snapshot_id(&snapshots[0]);
    let snap2_id = snapshot_id(&snapshots[1]);
    let snap3_id = snapshot_id(&snapshots[2]);
    assert_eq!(snapshots[1]["time"], "2026-12-29T13:00:00Z");
    assert_eq!(snapshots[1]["hostname"], "FixtureHost");
    assert_eq!(snapshots[1]["in_progress"], serde_json::Value::Null);
    assert_eq!(snapshots[2]["in_progress"], true, "{attached}");
    assert_eq!(attached["attachment"]["kind"], "time-machine");
    assert_eq!(attached["attachment"]["name"], "time-machine-tm");
    assert!(
        attached["attachment"].get("password_ref").is_none(),
        "{attached}"
    );
    // No secret material is written to the attachment registry.
    let registry = std::fs::read_to_string(vault.join("attachments.json")).expect("registry");
    assert!(!registry.contains("password_ref"), "{registry}");

    let listed = run_json(&["import", "list", "--json"], &vault);
    assert_eq!(listed["attachments"].as_array().map(Vec::len), Some(1));

    // ls root (by snapshot name selector), directory, and single file.
    let root = run_json(
        &["ls", "time-machine:2026-12-29-130000.backup", "--json"],
        &vault,
    );
    let names: Vec<&str> = root["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert_eq!(names, vec!["dir", "docs", "empty", "hello.txt"], "{root}");
    assert_eq!(root["snapshot"], format!("time-machine:{snap2_id}"));
    let by_prefix = run_json(
        &["ls", &format!("time-machine:{}", &snap1_id[..8]), "--json"],
        &vault,
    );
    assert_eq!(
        by_prefix["entries"].as_array().map(Vec::len),
        Some(4),
        "{by_prefix}"
    );
    let docs = run_json(
        &[
            "ls",
            "time-machine:2026-12-29-130000.backup",
            "--path",
            "docs",
            "--json",
        ],
        &vault,
    );
    let doc_names: Vec<&str> = docs["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert_eq!(doc_names, vec!["data.bin", "notes.md"], "{docs}");

    // In-progress snapshots are browsable when selected explicitly.
    let partial = run(
        &[
            "cat",
            "time-machine:2026-12-29-140000.inProgress",
            "partial.txt",
        ],
        &vault,
    );
    assert!(
        partial.status.success(),
        "{}",
        String::from_utf8_lossy(&partial.stderr)
    );
    assert_eq!(partial.stdout, b"partial");

    // cat prints raw bytes; v1/v2 differ; hardlink slave resolves master.
    for (selector, path, expected) in [
        ("time-machine:2026-12-29-120000", "hello.txt", HELLO),
        ("time-machine:2026-12-29-120000", "docs/notes.md", NOTES_V1),
        (
            "time-machine:2026-12-29-130000.backup",
            "docs/notes.md",
            NOTES_V2,
        ),
        (
            "time-machine:2026-12-29-130000.backup",
            "dir/a.txt",
            HARD_LINK,
        ),
    ] {
        let out = run(&["cat", selector, path], &vault);
        assert!(
            out.status.success(),
            "cat {selector} {path}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, expected, "cat {selector} {path}");
    }
    // A bare hex prefix (not a decimal vault sequence number) resolves
    // across attached repositories.
    let bare = run(&["cat", &snap2_id[..13], "hello.txt"], &vault);
    assert!(
        bare.status.success(),
        "{}",
        String::from_utf8_lossy(&bare.stderr)
    );
    assert_eq!(bare.stdout, HELLO);
    let snap3_cat = run(&["cat", &snap3_id, "partial.txt"], &vault);
    assert!(snap3_cat.status.success());
    assert_eq!(snap3_cat.stdout, b"partial");

    // find searches the selected attached snapshot.
    let found = run_json(
        &[
            "find",
            "appended",
            "--content",
            "--snapshot",
            "time-machine:2026-12-29-130000.backup",
            "--json",
        ],
        &vault,
    );
    assert_eq!(found["snapshots_scanned"], 1, "{found}");
    let hits = found["hits"].as_array().expect("hits");
    assert!(
        hits.iter()
            .any(|hit| hit["path"] == "docs/notes.md" && hit["time_machine_snapshot"] == snap2_id),
        "{found}"
    );

    // Whole-snapshot restore preserves directories, modes, symlink, hardlink.
    let restored = work.join("restored");
    let report = run_json(
        &[
            "restore",
            "time-machine:2026-12-29-130000.backup",
            "--to",
            restored.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(report["files"], 5, "{report}");
    assert_eq!(report["directories"], 3, "{report}");
    let hardlink_extra = if report["hardlinks"].as_u64() == Some(1) {
        0
    } else {
        HARD_LINK.len()
    };
    assert_eq!(
        report["bytes"],
        32 + 47 + 4096 + HARD_LINK.len() + hardlink_extra,
        "{report}"
    );
    #[cfg(unix)]
    {
        assert_eq!(report["symlinks"], 1, "{report}");
        assert_eq!(report["hardlinks"], 1, "{report}");
        assert_eq!(
            report["skipped"].as_array().map(Vec::len),
            Some(0),
            "{report}"
        );
    }
    assert_eq!(report["time-machine"], true, "{report}");
    assert_eq!(report["projected_cost"]["total_usd"], 0.0, "{report}");
    assert_eq!(
        std::fs::read(restored.join("hello.txt")).expect("hello"),
        HELLO
    );
    assert_eq!(
        std::fs::read(restored.join("docs/notes.md")).expect("notes"),
        NOTES_V2
    );
    assert_eq!(
        std::fs::read(restored.join("docs/data.bin")).expect("data"),
        data_bin()
    );
    #[cfg(unix)]
    assert_eq!(
        std::fs::read_link(restored.join("dir/sym")).expect("symlink"),
        Path::new("../hello.txt")
    );
    assert!(restored.join("empty").is_dir());

    // Subtree restore uses the v1 snapshot and strips `docs`.
    let docs_dest = work.join("docs-only");
    let docs_report = run_json(
        &[
            "restore",
            "time-machine:2026-12-29-120000",
            "--path",
            "docs",
            "--to",
            docs_dest.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(docs_report["files"], 2, "{docs_report}");
    assert_eq!(
        std::fs::read(docs_dest.join("notes.md")).expect("notes"),
        NOTES_V1
    );
    assert_eq!(
        std::fs::read(docs_dest.join("data.bin")).expect("data.bin"),
        data_bin()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn time_machine_import_into_vault_dedups_and_skips_in_progress() {
    let work = workdir("import");
    let _guard = Guard(work.clone());
    let vault = init_vault(&work);
    let existing = work.join("existing");
    std::fs::create_dir_all(existing.join("docs")).expect("dirs");
    std::fs::create_dir_all(existing.join("dir")).expect("dirs");
    std::fs::create_dir_all(existing.join("empty")).expect("dirs");
    std::fs::write(existing.join("hello.txt"), HELLO).expect("hello");
    std::fs::write(existing.join("docs/notes.md"), NOTES_V2).expect("notes");
    std::fs::write(existing.join("docs/data.bin"), data_bin()).expect("data");
    std::fs::write(existing.join("dir/a-link.txt"), HARD_LINK).expect("master");
    std::fs::write(existing.join("dir/a.txt"), HARD_LINK).expect("slave");
    let initial = run_json(
        &[
            "backup",
            existing.to_str().expect("utf8"),
            "--tag",
            "existing",
            "--json",
        ],
        &vault,
    );
    assert_eq!(initial["seq"], 1, "{initial}");
    assert_eq!(initial["regular_files"], 5, "{initial}");

    let repo = timemachine_fixture(&work);
    let repo_text = repo.to_str().expect("utf8");
    let imported = run_json(
        &[
            "import",
            "time-machine",
            "--repo",
            repo_text,
            "--into-vault",
            "--tag",
            "migrated",
            "--json",
        ],
        &vault,
    );
    let entry = &imported["imported"];
    assert_eq!(entry["seq"], 2, "{imported}");
    assert_eq!(entry["tag"], "migrated", "{imported}");
    assert_eq!(entry["regular_files"], 5, "{imported}");
    assert_eq!(
        entry["new_drops"], 0,
        "dedup must reuse existing drops: {imported}"
    );
    assert_eq!(
        entry["time_machine_snapshot"].as_str().map(str::len),
        Some(64),
        "{imported}"
    );
    assert_eq!(entry["projected_cost"]["total_usd"], 0.0, "{imported}");

    let listed = run_json(&["ls", "2", "--json"], &vault);
    let paths: Vec<&str> = listed["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    assert!(paths.contains(&"hello.txt"), "{listed}");
    let cat = run(&["cat", "2", "docs/notes.md"], &vault);
    assert!(
        cat.status.success(),
        "{}",
        String::from_utf8_lossy(&cat.stderr)
    );
    assert_eq!(cat.stdout, NOTES_V2);

    // Default picks the latest complete snapshot (skipping `.inProgress`).
    let again = run_json(
        &[
            "import",
            "time-machine",
            "--repo",
            repo_text,
            "--into-vault",
            "--json",
        ],
        &vault,
    );
    assert_eq!(again["imported"]["seq"], 3, "{again}");
    assert_eq!(again["imported"]["new_drops"], 0, "{again}");
    assert!(
        again["snapshots"][1]["name"]
            .as_str()
            .is_some_and(|name| name.ends_with(".backup")),
        "{again}"
    );

    // Explicit `.inProgress` snapshot import is allowed when named.
    let in_progress = run_json(
        &[
            "import",
            "time-machine",
            "--repo",
            repo_text,
            "--into-vault",
            "--snapshot",
            "2026-12-29-140000.inProgress",
            "--json",
        ],
        &vault,
    );
    assert_eq!(in_progress["imported"]["seq"], 4, "{in_progress}");
    assert_eq!(in_progress["imported"]["regular_files"], 1, "{in_progress}");

    // Human-readable output path does not panic.
    let human = run(
        &["import", "time-machine", "--repo", repo_text, "--attach"],
        &vault,
    );
    assert!(
        human.status.success(),
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("time-machine repository"), "{text}");
    assert!(text.contains("attached as time-machine-tm"), "{text}");
    let human_import = run(
        &[
            "import",
            "time-machine",
            "--repo",
            repo_text,
            "--into-vault",
            "--snapshot",
            "2026-12-29-120000",
        ],
        &vault,
    );
    assert!(
        human_import.status.success(),
        "{}",
        String::from_utf8_lossy(&human_import.stderr)
    );
    let text = String::from_utf8_lossy(&human_import.stdout);
    assert!(text.contains("imported time-machine snapshot"), "{text}");

    // A repository holding only `.inProgress` backups refuses a default
    // import and names the explicit option.
    let only_in_progress = work.join("only-progress");
    let snap = only_in_progress.join("Backups.backupdb/Host/2026-12-30-010000.inProgress/Data");
    std::fs::create_dir_all(&snap).expect("in-progress dir");
    std::fs::write(snap.join("partial.txt"), b"partial").expect("partial");
    let refused = run_fail(
        &[
            "import",
            "time-machine",
            "--repo",
            only_in_progress.to_str().expect("utf8"),
            "--into-vault",
        ],
        &vault,
    );
    assert!(
        refused.contains("no complete snapshots") && refused.contains(".inProgress"),
        "{refused}"
    );
}

#[test]
fn time_machine_attach_errors_detach_and_custom_name() {
    let work = workdir("errors");
    let _guard = Guard(work.clone());
    let vault = init_vault(&work);
    let repo = timemachine_fixture(&work);
    let repo_text = repo.to_str().expect("utf8");

    let missing = run_fail(&["ls", "time-machine:2026-12-29-120000", "--json"], &vault);
    assert!(
        missing.contains("no attached time-machine repository"),
        "{missing}"
    );

    let not_backup = work.join("plain");
    std::fs::create_dir_all(&not_backup).expect("plain dir");
    let bad = run_fail(
        &[
            "import",
            "time-machine",
            "--repo",
            not_backup.to_str().expect("utf8"),
            "--attach",
        ],
        &vault,
    );
    assert!(bad.contains("not a Time Machine backup"), "{bad}");

    let attached = run_json(
        &[
            "import",
            "time-machine",
            "--repo",
            repo_text,
            "--attach",
            "--name",
            "old-tm",
            "--json",
        ],
        &vault,
    );
    assert_eq!(attached["attachment"]["name"], "old-tm");
    let unknown = run_fail(&["ls", "time-machine:deadbeef", "--json"], &vault);
    assert!(unknown.contains("not found"), "{unknown}");
    let missing_snapshot = run_fail(
        &[
            "restore",
            "time-machine:no-such-snapshot",
            "--to",
            work.join("out").to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(missing_snapshot.contains("not found"), "{missing_snapshot}");
    let invalid_selector = run_fail(&["find", "hello", "--snapshot", "plain-selector"], &vault);
    assert!(
        invalid_selector.contains("attached restic, borg, or time-machine"),
        "{invalid_selector}"
    );

    let detached = run_json(&["import", "detach", "old-tm", "--json"], &vault);
    assert_eq!(detached["detached"]["name"], "old-tm");
    assert_eq!(detached["attachments"].as_array().map(Vec::len), Some(0));
    let after = run_fail(&["ls", "time-machine:2026-12-29-120000", "--json"], &vault);
    assert!(
        after.contains("no attached time-machine repository"),
        "{after}"
    );
}
