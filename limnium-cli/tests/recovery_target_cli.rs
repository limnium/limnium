//! CLI coverage for issue #93: bootable recovery orchestration
//! (`recovery plan/bundle/verify`), guided local/serve target pairing
//! (`target add/list/test/remove`), the opt-in APFS hook surface, and
//! the local-only `setup` preset.

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("limnium-r93-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn take(&mut self) -> Option<Child> {
        self.0.take()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run_raw(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_ok(args: &[&str], vault: &Path) -> Output {
    let out = run_raw(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}):\nstdout: {}\nstderr: {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("json output")
}

fn fake_bin_dir(root: &Path) -> PathBuf {
    let bin = root.join("fake-bin");
    std::fs::create_dir_all(&bin).expect("bin dir");
    let names = if cfg!(windows) {
        ["limnium.exe", "limniumd.exe"]
    } else {
        ["limnium", "limniumd"]
    };
    for name in names {
        std::fs::write(bin.join(name), format!("#!/bin/sh\necho {name}\n")).expect("binary");
    }
    bin
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_recovery_plan_bundle_verify_and_tamper() {
    let work = workdir("recovery");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(
        src.join("thesis.ch"),
        b"recovery plan fixture\n".repeat(200),
    )
    .expect("file");
    run_ok(&["init"], &vault);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
    );

    // Pair a local target first so the plan lists it as a configured
    // provider target.
    let mounted = work.join("timecapsule");
    run_ok(
        &[
            "target",
            "add",
            "timecapsule",
            "--path",
            mounted.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );

    let plan = json(&run_ok(&["recovery", "plan", "--json"], &vault));
    assert_eq!(plan["schema"], 1);
    assert_eq!(plan["vault_path"], vault.to_string_lossy().as_ref());
    assert_eq!(plan["catalog"]["snapshots"], 1);
    assert_eq!(plan["catalog"]["latest_seq"], 1);
    assert_eq!(plan["catalog"]["latest_tag"], "day1");
    assert_eq!(plan["keys"]["encrypted"], false);
    let restore = plan["commands"]["restore_latest"]
        .as_str()
        .expect("restore command");
    assert!(restore.contains("restore 1"), "{restore}");
    assert!(restore.contains("--to"), "{restore}");
    let verify_cmd = plan["commands"]["verify_latest"]
        .as_str()
        .expect("verify command");
    assert!(verify_cmd.contains("verify --seq 1"), "{verify_cmd}");
    let drill = plan["commands"]["drill_latest"]
        .as_str()
        .expect("drill command");
    assert!(drill.contains("drill 1"), "{drill}");
    let targets = plan["targets"].as_array().expect("targets");
    assert_eq!(targets.len(), 1, "{plan}");
    assert_eq!(targets[0]["id"], "timecapsule");
    assert_eq!(targets[0]["kind"], "local-dir");

    // Human plan output is readable.
    let human = String::from_utf8_lossy(&run_ok(&["recovery", "plan"], &vault).stdout).into_owned();
    assert!(human.contains("recovery plan"), "{human}");
    assert!(human.contains("restore"), "{human}");

    let bin = fake_bin_dir(&work);
    let bundle = work.join("kit");
    let report = json(&run_ok(
        &[
            "recovery",
            "bundle",
            "--to",
            bundle.to_str().expect("utf8"),
            "--bin-dir",
            bin.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(report["latest_seq"], 1);
    let files: Vec<&str> = report["files"]
        .as_array()
        .expect("files")
        .iter()
        .map(|file| file["name"].as_str().expect("name"))
        .collect();
    assert!(files.contains(&"RECOVERY.md"), "{files:?}");
    assert!(files.contains(&"recovery.json"), "{files:?}");
    assert!(files.contains(&"restore.sh"), "{files:?}");
    assert!(files.contains(&"restore.ps1"), "{files:?}");
    let [limnium_bin, daemon_bin] = limnium_core::recovery::bundle_binary_names();
    for name in [
        "RECOVERY.md",
        "recovery.json",
        "restore.sh",
        "restore.ps1",
        "SHA256SUMS",
        limnium_bin,
        daemon_bin,
    ] {
        assert!(bundle.join(name).is_file(), "missing {name}");
    }
    let runbook = std::fs::read_to_string(bundle.join("RECOVERY.md")).expect("runbook");
    assert!(
        runbook.contains(vault.to_string_lossy().as_ref()),
        "{runbook}"
    );
    assert!(runbook.contains("restore 1"), "{runbook}");
    let script = std::fs::read_to_string(bundle.join("restore.sh")).expect("script");
    assert!(script.starts_with("#!/bin/sh\n"), "{script}");
    assert!(script.contains("SHA256SUMS"), "{script}");
    assert!(script.contains("restore"), "{script}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(bundle.join("restore.sh"))
            .expect("meta")
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0, "restore.sh must be executable");
    }

    let verified = json(&run_ok(
        &[
            "recovery",
            "verify",
            bundle.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["files_checked"], 6);
    assert_eq!(verified["files_ok"], 6);
    let human = String::from_utf8_lossy(
        &run_ok(
            &["recovery", "verify", bundle.to_str().expect("utf8")],
            &vault,
        )
        .stdout,
    )
    .into_owned();
    assert!(human.contains("OK"), "{human}");

    // Tampering a kit file fails verification with a non-zero exit.
    let mut tampered = std::fs::read(bundle.join("restore.sh")).expect("read script");
    tampered.extend_from_slice(b"\n# tampered\n");
    std::fs::write(bundle.join("restore.sh"), tampered).expect("tamper");
    let bad = run_raw(
        &[
            "recovery",
            "verify",
            bundle.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(!bad.status.success(), "tampered kit must exit non-zero");
    let bad_json = json(&bad);
    assert_eq!(bad_json["ok"], false, "{bad_json}");
    assert_eq!(
        bad_json["mismatches"]
            .as_array()
            .expect("mismatches")
            .iter()
            .map(|v| v.as_str().expect("name"))
            .collect::<Vec<_>>(),
        vec!["restore.sh"]
    );

    // Refreshing a previous recovery kit is allowed; an unrelated
    // non-empty destination is refused unless --force is explicit.
    let occupied = work.join("occupied");
    std::fs::create_dir_all(&occupied).expect("occupied");
    std::fs::write(occupied.join("keep.txt"), b"keep").expect("keep");
    let refused = run_raw(
        &[
            "recovery",
            "bundle",
            "--to",
            occupied.to_str().expect("utf8"),
            "--bin-dir",
            bin.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(
        !refused.status.success(),
        "non-empty destination must refuse"
    );
    assert!(occupied.join("keep.txt").is_file());
    let forced = run_ok(
        &[
            "recovery",
            "bundle",
            "--to",
            occupied.to_str().expect("utf8"),
            "--bin-dir",
            bin.to_str().expect("utf8"),
            "--force",
            "--json",
        ],
        &vault,
    );
    assert_eq!(json(&forced)["latest_seq"], 1);
    assert!(
        occupied.join("keep.txt").is_file(),
        "--force must not delete unrelated files"
    );

    // `recovery apfs` without a mode never invokes tmutil.
    let err = run_raw(&["recovery", "apfs"], &vault);
    assert!(!err.status.success());
    assert!(
        String::from_utf8_lossy(&err.stderr).contains("--create")
            || String::from_utf8_lossy(&err.stdout).contains("--create"),
        "{}",
        String::from_utf8_lossy(&err.stderr)
    );
}

#[test]
fn cli_apfs_backup_flag_is_a_safe_no_op_or_records_outcome() {
    // Only exercises the CLI plumbing (flag parsing + report shape);
    // on macOS this would invoke tmutil, so gate the invocation test
    // to non-macOS hosts where the hook is a documented no-op warning.
    if cfg!(target_os = "macos") {
        return;
    }
    let work = workdir("apfs");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), b"apfs hook").expect("file");
    run_ok(&["init"], &vault);
    let out = run_raw(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "apfs",
            "--apfs-snapshot",
            "--json",
        ],
        &vault,
    );
    assert!(
        out.status.success(),
        "backup must succeed even when the APFS hook is unsupported: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value = json(&out);
    assert_eq!(value["apfs_snapshot"]["status"], "unsupported", "{value}");
    assert!(value["apfs_snapshot"]["warning"].is_string(), "{value}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("warning:"), "{stderr}");
    // The schedule option is stored with serde default off.
    let scheduled = json(&run_ok(&["schedule", "--apfs-snapshot", "--json"], &vault));
    assert_eq!(scheduled["apfs_snapshot"], true);
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon["apfs_snapshot"], true);
    let disabled = json(&run_ok(
        &["schedule", "--no-apfs-snapshot", "--json"],
        &vault,
    ));
    assert_eq!(disabled["apfs_snapshot"], false);
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_target_local_and_serve_pairing_and_setup_preset() {
    let work = workdir("targets");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init"], &vault);

    // Local/mounted-volume target: writability probe, provider endpoint,
    // zero-cost price row, target record, and scheduled cloud sync.
    let mounted = work.join("mounted-volume");
    let added = json(&run_ok(
        &[
            "target",
            "add",
            "timecapsule",
            "--path",
            mounted.to_str().expect("utf8"),
            "--schedule",
            "--json",
        ],
        &vault,
    ));
    assert_eq!(added["target"]["id"], "timecapsule");
    assert_eq!(added["target"]["kind"], "local-volume");
    assert_eq!(added["probe"]["writable"], true, "{added}");
    assert_eq!(added["pricing_added"], true, "{added}");
    assert_eq!(added["scheduled"], true, "{added}");
    assert_eq!(added["test"]["ok"], true, "{added}");
    assert!(mounted.is_dir());
    let leftovers: Vec<_> = std::fs::read_dir(&mounted)
        .expect("dir")
        .filter_map(Result::ok)
        .collect();
    assert!(leftovers.is_empty(), "probe left files: {leftovers:?}");

    let providers: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("providers.json")).expect("providers.json"),
    )
    .expect("providers json");
    assert_eq!(providers["providers"][0]["id"], "timecapsule");
    assert!(providers["providers"][0]["transport"]["local-dir"]["root"].is_string());
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon["cloud_sync"]["enabled"], true);
    assert_eq!(daemon["cloud_sync"]["providers"][0], "timecapsule");

    let listed = json(&run_ok(&["target", "list", "--json"], &vault));
    assert_eq!(listed["targets"][0]["id"], "timecapsule");
    assert_eq!(listed["targets"][0]["scheduled"], true);
    assert_eq!(
        listed["targets"][0]["endpoint_redacted"],
        std::fs::canonicalize(&mounted)
            .expect("canon")
            .to_string_lossy()
            .as_ref()
    );
    let tested = json(&run_ok(
        &["target", "test", "timecapsule", "--json"],
        &vault,
    ));
    assert_eq!(tested["ok"], true, "{tested}");
    assert_eq!(tested["kind"], "local-volume");

    let removed = json(&run_ok(
        &["target", "remove", "timecapsule", "--json"],
        &vault,
    ));
    assert_eq!(removed["removed"]["id"], "timecapsule");
    assert_eq!(removed["provider_removed"], true);
    assert_eq!(removed["schedule_updated"], true);
    let providers: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("providers.json")).expect("providers.json"),
    )
    .expect("providers json");
    assert!(
        providers["providers"].as_array().is_some_and(Vec::is_empty),
        "{providers}"
    );
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert!(daemon["cloud_sync"].is_null(), "{daemon}");

    // Serve endpoint pairing against a live `limnium serve` instance.
    let serve_vault = work.join("serve-vault");
    std::fs::create_dir_all(&serve_vault).expect("serve vault");
    let secret = "pairing-secret-value-93";
    let mut child = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(["--json", "--vault"])
        .arg(&serve_vault)
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--token",
            &format!("laptop={secret}"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("serve stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read serve line");
    let served: serde_json::Value = serde_json::from_str(line.trim()).expect("serve json");
    let url = served["url"].as_str().expect("url").to_string();
    let mut guard = ChildGuard(Some(child));

    let token_file = work.join("serve-token.txt");
    std::fs::write(&token_file, format!("{secret}\n")).expect("token file");
    let added = json(&run_ok(
        &[
            "target",
            "add",
            "nas",
            "--serve-url",
            &url,
            "--token-file",
            token_file.to_str().expect("utf8"),
            "--schedule",
            "--json",
        ],
        &vault,
    ));
    assert_eq!(added["target"]["id"], "nas");
    assert_eq!(added["target"]["kind"], "serve");
    assert_eq!(added["probe"]["ok"], true, "{added}");
    assert_eq!(added["probe"]["authenticated"], true, "{added}");
    assert_eq!(added["scheduled"], true);
    let targets_text = std::fs::read_to_string(vault.join("targets.json")).expect("targets.json");
    assert!(targets_text.contains("file:"), "{targets_text}");
    assert!(
        !targets_text.contains(secret),
        "targets.json must store only a credential reference: {targets_text}"
    );
    let listed = json(&run_ok(&["target", "list", "--json"], &vault));
    let nas_listed = listed["targets"]
        .as_array()
        .expect("targets")
        .iter()
        .find(|target| target["id"] == "nas")
        .expect("nas listed");
    assert_eq!(nas_listed["scheduled"], true, "{nas_listed}");

    let tested = json(&run_ok(&["target", "test", "nas", "--json"], &vault));
    assert_eq!(tested["ok"], true, "{tested}");
    assert_eq!(tested["kind"], "serve");
    assert_eq!(tested["serve"]["authenticated"], true, "{tested}");

    // A wrong token reference fails the test with ok=false (exit non-zero).
    let bad_token = work.join("bad-token.txt");
    std::fs::write(&bad_token, "wrong-secret\n").expect("bad token");
    let bad_ref = limnium_core::target::file_token_ref(&bad_token).expect("ref");
    let mut targets = limnium_core::target::TargetConfig::load(&vault).expect("targets");
    targets.upsert(limnium_core::target::TargetEntry::serve(
        "nas",
        url.clone(),
        Some(bad_ref),
    ));
    targets.save(&vault).expect("save targets");
    let failed = run_raw(&["target", "test", "nas", "--json"], &vault);
    assert!(!failed.status.success(), "bad token must fail target test");
    let failed_json = json(&failed);
    assert_eq!(failed_json["ok"], false, "{failed_json}");
    assert!(
        failed_json["message"]
            .as_str()
            .is_some_and(|message| message.contains("401")),
        "{failed_json}"
    );

    // Env-style token references are stored as `env:NAME` without values.
    run_ok(
        &[
            "target",
            "add",
            "nas-env",
            "--serve-url",
            &url,
            "--token-env",
            "LIMNIUM_TEST_SERVE_TOKEN",
            "--no-test",
            "--json",
        ],
        &vault,
    );
    let targets_text = std::fs::read_to_string(vault.join("targets.json")).expect("targets.json");
    assert!(
        targets_text.contains("env:LIMNIUM_TEST_SERVE_TOKEN"),
        "{targets_text}"
    );
    let removed = json(&run_ok(&["target", "remove", "nas", "--json"], &vault));
    assert_eq!(removed["provider_removed"], false);
    if let Some(mut process) = guard.take() {
        let _ = process.kill();
        let _ = process.wait();
    }

    // Local-only setup preset: sources, RPO/retention defaults, and
    // health notifications — using a temp home, never the real one.
    let preset_vault = work.join("preset-vault");
    let home = work.join("home");
    std::fs::create_dir_all(home.join("Documents")).expect("documents");
    std::fs::create_dir_all(home.join("Desktop")).expect("desktop");
    let report = json(&run_ok(
        &[
            "--vault",
            preset_vault.to_str().expect("utf8"),
            "setup",
            "--local",
            "--home",
            home.to_str().expect("utf8"),
            "--webhook",
            "http://alerts.local:9000/health",
            "--json",
        ],
        &preset_vault,
    ));
    assert_eq!(report["preset"], "local");
    assert_eq!(report["vault_created"], true);
    assert_eq!(report["rpo_secs"], 3600);
    assert_eq!(report["sources"].as_array().map(Vec::len), Some(2));
    assert_eq!(report["retention"]["daily"], 7);
    assert_eq!(report["notifications"]["webhooks"], 1);
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(preset_vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon["rpo_secs"], 3600);
    assert_eq!(daemon["sources"].as_array().map(Vec::len), Some(2));
    assert_eq!(daemon["retention"]["keep_latest"], 3);
    // The preset vault is immediately usable for a backup.
    let first_source = daemon["sources"][0]["path"].as_str().expect("source");
    run_ok(&["backup", first_source, "--tag", "preset"], &preset_vault);
    let snaps = json(&run_ok(&["snapshots", "--json"], &preset_vault));
    assert_eq!(snaps.as_array().map(Vec::len), Some(1));
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_recovery_media_plans_confirms_writes_and_verifies_synthetic_files() {
    let work = workdir("media");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), b"recovery media CLI fixture").expect("source file");
    run_ok(&["init"], &vault);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
    );

    // Synthetic image and regular-file target only (never a real device).
    let image = work.join("installer.img");
    let image_bytes: Vec<u8> = (0..6000_u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&image, &image_bytes).expect("image");
    let target = work.join("target.img");
    let kit = work.join("kit-volume");
    std::fs::create_dir_all(&kit).expect("kit volume");
    let bin = fake_bin_dir(&work);

    // Plan only (no --confirm): nothing is written; output is deterministic.
    let plan_args = [
        "recovery",
        "media",
        "--image",
        image.to_str().expect("utf8"),
        "--device",
        target.to_str().expect("utf8"),
        "--kit-to",
        kit.to_str().expect("utf8"),
        "--json",
    ];
    let plan = json(&run_ok(&plan_args, &vault));
    let repeat = json(&run_ok(&plan_args, &vault));
    assert_eq!(plan, repeat, "plan output is deterministic");
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    assert_eq!(plan_id.len(), 64, "full SHA-256 hex plan id");
    assert_eq!(plan["image_bytes"], image_bytes.len() as u64);
    assert_eq!(plan["image_sha256"].as_str().map(str::len), Some(64));
    assert_eq!(plan["target_kind"], "file");
    assert!(plan["target_capacity_bytes"].is_null());
    assert!(plan["kit_to"].as_str().unwrap_or("").contains("kit-volume"));
    assert!(
        !target.exists(),
        "planning must never create or touch the target"
    );
    let human = String::from_utf8_lossy(
        &run_ok(
            &[
                "recovery",
                "media",
                "--image",
                image.to_str().expect("utf8"),
                "--device",
                target.to_str().expect("utf8"),
                "--kit-to",
                kit.to_str().expect("utf8"),
            ],
            &vault,
        )
        .stdout,
    )
    .into_owned();
    assert!(human.contains("recovery media plan"), "{human}");
    assert!(human.contains(&plan_id), "{human}");
    assert!(human.contains(&format!("--confirm {plan_id}")), "{human}");
    assert!(human.contains("warning:"), "{human}");

    // A wrong plan id is refused and never touches the target.
    let refused = run_raw(
        &[
            "recovery",
            "media",
            "--image",
            image.to_str().expect("utf8"),
            "--device",
            target.to_str().expect("utf8"),
            "--confirm",
            "0000000000000000",
            "--json",
        ],
        &vault,
    );
    assert!(!refused.status.success(), "wrong confirmation must fail");
    assert!(
        !target.exists(),
        "a refused confirmation must never create the target"
    );

    // The exact plan id writes, verifies, and writes the recovery kit.
    let report = json(&run_ok(
        &[
            "recovery",
            "media",
            "--image",
            image.to_str().expect("utf8"),
            "--device",
            target.to_str().expect("utf8"),
            "--kit-to",
            kit.to_str().expect("utf8"),
            "--confirm",
            &plan_id,
            "--bin-dir",
            bin.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["verified"], true, "{report}");
    assert_eq!(report["bytes_written"], image_bytes.len() as u64);
    assert_eq!(report["sha256"], plan["image_sha256"]);
    assert_eq!(report["verified_sha256"], plan["image_sha256"]);
    assert_eq!(report["plan"]["plan_id"], plan_id.as_str());
    assert_eq!(report["kit"]["latest_seq"], 1, "{report}");
    assert_eq!(std::fs::read(&target).expect("target"), image_bytes);
    let kit_dir = std::fs::canonicalize(&kit)
        .expect("canonical kit")
        .join("limnium-recovery");
    assert!(kit_dir.join("SHA256SUMS").is_file());
    let verified = json(&run_ok(
        &[
            "recovery",
            "verify",
            kit_dir.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(verified["ok"], true, "{verified}");
    let human = String::from_utf8_lossy(
        &run_ok(
            &[
                "recovery",
                "media",
                "--image",
                image.to_str().expect("utf8"),
                "--device",
                target.to_str().expect("utf8"),
                "--kit-to",
                kit.to_str().expect("utf8"),
                "--confirm",
                &plan_id,
            ],
            &vault,
        )
        .stdout,
    )
    .into_owned();
    assert!(human.contains("recovery media write: OK"), "{human}");
    assert!(human.contains("verified: yes"), "{human}");

    // Overwriting an existing larger target truncates it to the image.
    let second = work.join("second.img");
    std::fs::write(&second, vec![0xAA_u8; image_bytes.len() * 2]).expect("existing target");
    let plan = json(&run_ok(
        &[
            "recovery",
            "media",
            "--image",
            image.to_str().expect("utf8"),
            "--device",
            second.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(
        plan["target_capacity_bytes"],
        (image_bytes.len() * 2) as u64
    );
    let plan_id = plan["plan_id"].as_str().expect("plan id");
    let report = json(&run_ok(
        &[
            "recovery",
            "media",
            "--image",
            image.to_str().expect("utf8"),
            "--device",
            second.to_str().expect("utf8"),
            "--confirm",
            plan_id,
            "--no-verify",
            "--json",
        ],
        &vault,
    ));
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["verified"], false, "{report}");
    assert!(report["verified_sha256"].is_null(), "{report}");
    assert_eq!(std::fs::read(&second).expect("target"), image_bytes);
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn cli_recovery_media_over_daemon_ipc_plan_and_write() {
    use limnium_cli::ipc::{self, Request};

    let work = workdir("media-daemon");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), b"daemon recovery media fixture").expect("source");
    run_ok(&["init"], &vault);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
    );
    let child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args([
            "--vault",
            vault.to_str().expect("utf8"),
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let mut daemon = ChildGuard(Some(child));
    let socket = limnium_cli::ipc::socket_path(&vault);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "daemon never accepted IPC"
        );
        if ipc::call(&vault, &Request::Ping).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let image = work.join("installer.img");
    let image_bytes: Vec<u8> = (0..3000_u32).map(|i| (i % 233) as u8).collect();
    std::fs::write(&image, &image_bytes).expect("image");
    let target = work.join("target.img");
    let kit = work.join("kit-volume");
    std::fs::create_dir_all(&kit).expect("kit volume");
    let bin = fake_bin_dir(&work);

    // Daemon and direct plans agree byte-for-byte (deterministic plan id).
    let direct_plan = json(&run_ok(
        &[
            "recovery",
            "media",
            "--image",
            image.to_str().expect("utf8"),
            "--device",
            target.to_str().expect("utf8"),
            "--kit-to",
            kit.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));
    let daemon_plan = json(&run_ok(
        &[
            "--daemon",
            "recovery",
            "media",
            "--image",
            image.to_str().expect("utf8"),
            "--device",
            target.to_str().expect("utf8"),
            "--kit-to",
            kit.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(direct_plan, daemon_plan);
    let plan_id = daemon_plan["plan_id"].as_str().expect("plan id");

    let refused = run_raw(
        &[
            "--daemon",
            "recovery",
            "media",
            "--image",
            image.to_str().expect("utf8"),
            "--device",
            target.to_str().expect("utf8"),
            "--confirm",
            "deadbeef",
            "--json",
        ],
        &vault,
    );
    assert!(!refused.status.success(), "wrong confirmation must fail");
    assert!(!target.exists());

    let report = json(&run_ok(
        &[
            "--daemon",
            "recovery",
            "media",
            "--image",
            image.to_str().expect("utf8"),
            "--device",
            target.to_str().expect("utf8"),
            "--kit-to",
            kit.to_str().expect("utf8"),
            "--confirm",
            plan_id,
            "--bin-dir",
            bin.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["verified"], true, "{report}");
    assert_eq!(report["bytes_written"], image_bytes.len() as u64);
    assert!(
        report["kit"]["latest_seq"]
            .as_u64()
            .is_some_and(|seq| seq >= 1),
        "{report}"
    );
    assert_eq!(std::fs::read(&target).expect("target"), image_bytes);
    let kit_dir = std::fs::canonicalize(&kit)
        .expect("canonical kit")
        .join("limnium-recovery");
    assert!(kit_dir.join("SHA256SUMS").is_file());

    let _ = ipc::call(&vault, &Request::Shutdown);
    if let Some(mut child) = daemon.take() {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while socket.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = child.wait();
    }
}
