//! `limnium export` air-gap export sets (#209): marking a detachable
//! volume, exporting a checksummed vault copy with restore verification,
//! listing and verifying sets, rotating old sets, refusing unmarked
//! volumes, and the daemon schedule / IPC path.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
#[cfg(unix)]
use std::time::{Duration, Instant};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-airgap-{}-{name}-{n}",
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

fn run_bin_raw(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
    let out = run_bin_raw(args, vault);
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

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn export_init_run_verify_list_and_rotate() {
    let work = workdir("direct");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), b"air gap one").expect("file");
    run_bin(&["init"], &vault);
    let signer = work.join("signer.pem");
    run_bin(
        &[
            "key",
            "generate-signing",
            "--out",
            signer.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    run_bin(
        &[
            "backup",
            src.to_str().unwrap(),
            "--tag",
            "docs",
            "--signing-key",
            signer.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    std::fs::write(src.join("a.txt"), b"air gap two").expect("file");
    run_bin(
        &[
            "backup",
            src.to_str().unwrap(),
            "--tag",
            "docs",
            "--signing-key",
            signer.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    // A credential-bearing file must never leave the host.
    std::fs::write(
        vault.join("daemon.json"),
        format!(r#"{{"signing_key":"{}"}}"#, signer.display()),
    )
    .expect("daemon.json");

    let media = work.join("offsite");
    std::fs::create_dir_all(&media).expect("media");

    // Unmarked volumes are refused by every export command.
    for args in [
        vec!["export", "run", "--to", media.to_str().unwrap(), "--json"],
        vec!["export", "list", "--to", media.to_str().unwrap(), "--json"],
        vec![
            "export",
            "verify",
            "--to",
            media.to_str().unwrap(),
            "--json",
        ],
    ] {
        let out = run_bin_raw(&args, &vault);
        assert!(!out.status.success(), "`{}` should fail", args.join(" "));
        let combined = text(&out);
        assert!(
            combined.contains("not a Limnium export volume"),
            "{combined}"
        );
    }
    // Marking writes a stable id.
    let marked = json(&run_bin(
        &["export", "init", "--to", media.to_str().unwrap(), "--json"],
        &vault,
    ));
    let media_id = marked["media"]["id"].as_str().expect("id").to_string();
    assert_eq!(media_id.len(), 32);
    assert!(media.join("limnium-export-id").is_file());
    let again = json(&run_bin(
        &["export", "init", "--to", media.to_str().unwrap(), "--json"],
        &vault,
    ));
    assert_eq!(again["media"]["id"], media_id, "id is stable");
    let listed = json(&run_bin(
        &["export", "list", "--to", media.to_str().unwrap(), "--json"],
        &vault,
    ));
    assert_eq!(listed["media"]["id"], media_id);
    assert_eq!(listed["sets"].as_array().map(Vec::len), Some(0));

    // Export: checksums + a sampled restore verification of the copy.
    let run = json(&run_bin(
        &["export", "run", "--to", media.to_str().unwrap(), "--json"],
        &vault,
    ));
    let manifest = &run["manifest"];
    let set_name = manifest["set"].as_str().expect("set").to_string();
    assert!(set_name.starts_with("Limnium-Export-"), "{set_name}");
    assert_eq!(manifest["media_id"], media_id);
    assert_eq!(manifest["snapshots"], 2);
    assert_eq!(manifest["max_seq"], 2);
    assert_eq!(manifest["verify"], "sample");
    assert_eq!(manifest["verify_ok"], true, "{manifest}");
    assert_eq!(manifest["encrypted"], false);
    assert!(manifest["files"].as_u64().unwrap_or(0) >= 3, "{manifest}");
    let set_dir = media.join(&set_name);
    for file in ["export.json", "SHA256SUMS", "README.md"] {
        assert!(set_dir.join(file).is_file(), "{file} missing");
    }
    assert!(set_dir.join("vault").join("catalog.json").is_file());
    assert!(
        !set_dir.join("vault").join("daemon.json").exists(),
        "daemon.json leaked into the export"
    );
    let readme = std::fs::read_to_string(set_dir.join("README.md")).unwrap();
    assert!(readme.contains("NOT sealed"), "{readme}");
    assert!(readme.contains(&media_id));

    // The exported vault copy restores on its own.
    let dest = work.join("restored");
    run_bin(
        &[
            "restore",
            "2",
            "--to",
            dest.to_str().unwrap(),
            "--vault",
            set_dir.join("vault").to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    assert_eq!(std::fs::read(dest.join("a.txt")).unwrap(), b"air gap two");

    // Verify: checksums plus the restore sample.
    let verified = json(&run_bin(
        &[
            "export",
            "verify",
            "--to",
            media.to_str().unwrap(),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["set"], set_name);
    assert_eq!(verified["sample"]["snapshot"], 2);
    assert_eq!(verified["sample"]["failed"], 0);
    assert_eq!(verified["mismatched"].as_array().map(Vec::len), Some(0));

    // Tampering is detected.
    std::fs::write(set_dir.join("vault").join("catalog.json"), b"{}").unwrap();
    let tampered = json(&run_bin(
        &[
            "export",
            "verify",
            "--to",
            media.to_str().unwrap(),
            "--verify",
            "none",
            "--json",
        ],
        &vault,
    ));
    assert_eq!(tampered["ok"], false, "{tampered}");
    assert_eq!(tampered["mismatched"][0], "vault/catalog.json");
    // The set stays listed (nothing is deleted by verification).
    let listed = json(&run_bin(
        &["export", "list", "--to", media.to_str().unwrap(), "--json"],
        &vault,
    ));
    assert_eq!(listed["sets"].as_array().map(Vec::len), Some(1));
    assert_eq!(listed["sets"][0]["complete"], true);

    // Rotation keeps only the newest complete sets.
    for _ in 0..2 {
        run_bin(
            &[
                "export",
                "run",
                "--to",
                media.to_str().unwrap(),
                "--rotate",
                "2",
                "--json",
            ],
            &vault,
        );
    }
    let listed = json(&run_bin(
        &["export", "list", "--to", media.to_str().unwrap(), "--json"],
        &vault,
    ));
    let names: Vec<String> = listed["sets"]
        .as_array()
        .expect("sets")
        .iter()
        .map(|set| set["name"].as_str().unwrap_or("").to_string())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(
        !names.contains(&set_name),
        "oldest set rotated out: {names:?}"
    );

    // Bad flags are refused.
    let bad = run_bin_raw(
        &[
            "export",
            "run",
            "--to",
            media.to_str().unwrap(),
            "--rotate",
            "0",
            "--json",
        ],
        &vault,
    );
    assert!(!bad.status.success());
    assert!(text(&bad).contains("--rotate"));
    let bad = run_bin_raw(
        &[
            "export",
            "verify",
            "--to",
            media.to_str().unwrap(),
            "--verify",
            "maybe",
            "--json",
        ],
        &vault,
    );
    assert!(!bad.status.success());
    assert!(text(&bad).contains("invalid --verify"));

    // Human output.
    let out = run_bin(&["export", "list", "--to", media.to_str().unwrap()], &vault);
    let listed_text = text(&out);
    assert!(listed_text.contains("export volume"), "{listed_text}");
    assert!(listed_text.contains("complete"), "{listed_text}");
}

#[test]
fn schedule_flags_configure_and_clear_the_export() {
    let work = workdir("schedule");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    run_bin(&["init"], &vault);
    let media = work.join("offsite");
    std::fs::create_dir_all(&media).expect("media");

    let out = json(&run_bin(
        &[
            "schedule",
            "--export-to",
            media.to_str().unwrap(),
            "--export-every",
            "6h",
            "--export-rotate",
            "3",
            "--export-verify",
            "full",
            "--json",
        ],
        &vault,
    ));
    let export = &out["export"];
    assert_eq!(export["to"].as_str(), Some(media.to_str().unwrap()));
    assert_eq!(export["every_secs"], 21_600);
    assert_eq!(export["rotate"], 3);
    assert_eq!(export["verify"], "full");
    let stored: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vault.join("daemon.json")).unwrap())
            .expect("daemon.json");
    assert_eq!(stored["export"]["every_secs"], 21_600);
    let listed = text(&run_bin(&["schedule", "--list"], &vault));
    assert!(listed.contains("air-gap export:"), "{listed}");

    for (args, expected) in [
        (vec!["--export-verify", "maybe"], "invalid export verify"),
        (vec!["--export-every", "soon"], "invalid --export-every"),
    ] {
        let mut full = vec!["schedule"];
        full.extend(args);
        let out = run_bin_raw(&full, &vault);
        assert!(!out.status.success(), "`{}` should fail", full.join(" "));
        assert!(text(&out).contains(expected), "{out:?}");
    }
    // `--export-rotate 0` clears rotation.
    let no_rotation = json(&run_bin(
        &["schedule", "--export-rotate", "0", "--json"],
        &vault,
    ));
    assert!(no_rotation["export"]["rotate"].is_null(), "{no_rotation}");
    assert_eq!(
        no_rotation["export"]["to"].as_str(),
        Some(media.to_str().unwrap())
    );
    let cleared = json(&run_bin(&["schedule", "--clear-export", "--json"], &vault));
    assert!(cleared["export"].is_null(), "{cleared}");
    let both = run_bin_raw(
        &[
            "schedule",
            "--clear-export",
            "--export-to",
            media.to_str().unwrap(),
        ],
        &vault,
    );
    assert!(!both.status.success());
    assert!(text(&both).contains("cannot be combined"));
}

#[test]
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn daemon_runs_exports_over_ipc_and_schedules_them() {
    let work = workdir("daemon");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), b"daemon export").expect("file");
    run_bin(&["init"], &vault);
    run_bin(
        &["backup", src.to_str().unwrap(), "--tag", "docs", "--json"],
        &vault,
    );
    let media = work.join("offsite");
    std::fs::create_dir_all(&media).expect("media");
    run_bin(
        &["export", "init", "--to", media.to_str().unwrap(), "--json"],
        &vault,
    );
    run_bin(
        &[
            "schedule",
            "--source",
            src.to_str().unwrap(),
            "--rpo",
            "3600",
            "--json",
        ],
        &vault,
    );

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args(["--vault", vault.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let socket = limnium_cli::ipc::socket_path(&vault);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Ping).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "daemon never answered Ping");
        std::thread::sleep(Duration::from_millis(100));
    }
    // Let the daemon's initial cycle finish (its startup snapshot) before
    // scheduling exports. Otherwise the startup cycle can run a scheduled
    // export concurrently with the manual ExportRun below and overwrite
    // `last_export` under the race, making `status.export.last.set` flaky.
    // The test took one snapshot before spawning the daemon (seq 1); the
    // daemon's startup snapshot is seq 2.
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let snapshots = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Snapshots)
            .ok()
            .and_then(|reply| reply.result)
            .and_then(|value| value.as_array().map(Vec::len))
            .unwrap_or(0);
        if snapshots >= 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon startup snapshot never landed"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // No schedule and no --to: the request explains what is missing.
    let reply = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::ExportRun {
            to: None,
            rotate: None,
            verify: None,
        },
    )
    .expect("ipc");
    assert!(!reply.ok, "{reply:?}");
    assert!(reply.error.unwrap_or_default().contains("no export volume"));

    // Bad verify mode.
    let reply = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::ExportRun {
            to: Some(media.to_string_lossy().to_string()),
            rotate: None,
            verify: Some("maybe".to_string()),
        },
    )
    .expect("ipc");
    assert!(!reply.ok);
    assert!(reply
        .error
        .unwrap_or_default()
        .contains("invalid export verify"));

    // Configure the schedule over IPC, then run an export now.
    let reply = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::ScheduleSet {
            rpo_secs: None,
            add_source: None,
            remove_source: None,
            limits: None,
            continuous: None,
            duplicates_monitor: None,
            exclusions: None,
            hooks: None,
            export: Some(limnium_cli::ipc::ExportSchedulePatch {
                clear: false,
                to: Some(media.to_string_lossy().to_string()),
                rotate: Some(2),
                verify: Some("sample".to_string()),
                every_secs: Some(3_600),
            }),
        },
    )
    .expect("ipc");
    assert!(reply.ok, "{reply:?}");
    let export = &reply.result.expect("result")["export"];
    assert_eq!(export["every_secs"], 3_600);
    let reply = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::ExportRun {
            to: None,
            rotate: None,
            verify: None,
        },
    )
    .expect("ipc");
    assert!(reply.ok, "{reply:?}");
    let result = reply.result.expect("result");
    let set_name = result["manifest"]["set"].as_str().expect("set").to_string();
    assert_eq!(result["manifest"]["verify_ok"], true, "{result}");
    assert!(media.join(&set_name).join("export.json").is_file());

    // Status carries the schedule and the last export.
    let status = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Status)
        .expect("status")
        .result
        .expect("status result");
    assert_eq!(
        status["export"]["schedule"]["every_secs"], 3_600,
        "{status}"
    );
    assert_eq!(status["export"]["last"]["set"], set_name);
    assert_eq!(status["export"]["waiting_for_media"], false);

    // The schedule remembers the run time.
    let stored: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vault.join("daemon.json")).unwrap())
            .expect("daemon.json");
    assert!(
        stored["export"]["last_run_ms"].as_u64().is_some(),
        "{stored}"
    );

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = daemon.wait();
}
