//! `limnium diagnostics` CLI (#107): redacted JSON bundle structure,
//! `--out` file/directory output, and daemon-backed collection.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-diag-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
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

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim()).expect("json")
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + seed as usize * 7 + 3) % 251) as u8)
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_diagnostics_writes_redacted_bundle() {
    let work = workdir("bundle");
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("photo.bin"), payload(48_000, 3)).expect("write");
    run_bin(&["init"], &vault);
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "s1"],
        &vault,
    );
    run_bin(&["verify"], &vault);

    // Sensitive sidecars and logs that must be redacted.
    let secret_hex = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let secret_source = "/Users/alice/PrivateVaultSource/secret-doc.txt";
    std::fs::write(
        vault.join("daemon.json"),
        serde_json::json!({
            "sources": [{"path": secret_source, "tag": "alice-private-tag"}],
            "rpo_secs": 1200,
            "power_policy": "ac-only",
            "signing_key": "/Users/alice/.keys/signing-private.pem",
            "identity_key": "/Users/alice/.keys/identity-private.json",
        })
        .to_string(),
    )
    .expect("daemon config");
    std::fs::write(
        vault.join("journal.log"),
        format!("1700000000000\t{secret_source}\n"),
    )
    .expect("journal");
    std::fs::write(
        vault.join("limniumd.log"),
        format!(
            "{{\"event\":\"daemon-start\"}}\n\
             {{\"event\":\"error\",\"message\":\"failed to read {secret_source}\"}}\n\
             token=cliSecretToken123 secret_key={secret_hex}\n\
             Authorization: Bearer cliBearerSecret456\n\
             -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
        ),
    )
    .expect("log");

    let out = run_bin(&["diagnostics", "--json"], &vault);
    let stdout = String::from_utf8_lossy(out.stdout.as_slice()).to_string();
    let bundle: serde_json::Value = serde_json::from_str(stdout.trim()).expect("json bundle");
    assert_eq!(bundle["schema"], 1, "{bundle}");
    assert!(bundle["versions"]["app"]
        .as_str()
        .is_some_and(|v| !v.is_empty()));
    assert!(bundle["versions"]["engine"]
        .as_str()
        .is_some_and(|v| !v.is_empty()));
    assert_eq!(bundle["versions"]["os"], std::env::consts::OS);
    assert_eq!(bundle["vault"]["snapshots"], 1);
    assert!(bundle["vault"]["slabs"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(bundle["schedule"]["sources"], 1);
    assert_eq!(bundle["schedule"]["rpo_secs"], 1200);
    assert_eq!(bundle["schedule"]["signing_key_configured"], true);
    assert_eq!(bundle["schedule"]["identity_key_configured"], true);
    assert_eq!(bundle["journal"]["pending_entries"], 1);
    assert!(bundle["vault"]["health"]["verified"].as_u64().unwrap_or(0) >= 1);
    assert!(bundle["vault"]["coverage"].is_object(), "{bundle}");
    assert!(bundle["cost"].is_object(), "cost summary: {bundle}");
    assert!(bundle["daemon"].is_object(), "{bundle}");
    assert!(
        !bundle["recent_logs"].as_array().is_none_or(Vec::is_empty),
        "log lines captured: {bundle}"
    );
    let errors = bundle["recent_errors"].as_array().expect("recent errors");
    assert!(
        errors.iter().any(|line| line
            .as_str()
            .is_some_and(|text| text.contains("failed to read"))),
        "error line captured: {bundle}"
    );
    for leaked in [
        "alice-private-tag",
        "PrivateVaultSource",
        "secret-doc.txt",
        "signing-private.pem",
        "identity-private.json",
        "cliSecretToken123",
        "cliBearerSecret456",
        secret_hex,
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
        vault.to_string_lossy().as_ref(),
    ] {
        assert!(!stdout.contains(leaked), "`{leaked}` leaked: {stdout}");
    }
    assert!(
        stdout.contains("\"path_redacted\":\"<redacted-path>\""),
        "{stdout}"
    );
    assert!(stdout.contains("[REDACTED]"), "{stdout}");
    assert!(stdout.contains("[REDACTED-PRIVATE-KEY]"), "{stdout}");

    // --out file
    let bundle_file = work.join("support/bundle.json");
    let out = run_bin(
        &[
            "diagnostics",
            "--out",
            bundle_file.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let summary = json(&out);
    assert_eq!(
        summary["out_path"].as_str(),
        Some(bundle_file.to_string_lossy().as_ref())
    );
    let text = std::fs::read_to_string(&bundle_file).expect("read bundle file");
    let on_disk: serde_json::Value = serde_json::from_str(&text).expect("valid bundle json");
    assert_eq!(on_disk["schema"], 1);
    assert_eq!(on_disk["vault"]["snapshots"], 1);
    assert!(!text.contains("cliSecretToken123"), "{text}");
    assert!(!text.contains("PrivateVaultSource"), "{text}");
    assert!(!text.contains("libsecret"), "{text}");

    // --out directory writes diagnostics.json inside it.
    let out_dir = work.join("bundle-dir");
    std::fs::create_dir_all(&out_dir).expect("out dir");
    let out = run_bin(
        &[
            "diagnostics",
            "--out",
            out_dir.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let summary = json(&out);
    assert_eq!(
        summary["out_path"].as_str(),
        Some(out_dir.join("diagnostics.json").to_string_lossy().as_ref())
    );
    assert!(out_dir.join("diagnostics.json").is_file());

    // Human output reports the bundle highlights.
    let human = run_bin(&["diagnostics"], &vault);
    let text = String::from_utf8_lossy(human.stdout.as_slice());
    assert!(text.contains("diagnostics bundle (schema 1)"), "{text}");
    assert!(text.contains("vault: 1 snapshot(s)"), "{text}");
    assert!(!text.contains("cliSecretToken123"), "{text}");

    let _ = std::fs::remove_dir_all(&work);
}

#[cfg(unix)]
#[test]
fn cli_diagnostics_works_against_running_daemon() {
    use std::time::{Duration, Instant};

    let work = workdir("daemon");
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("data.bin"), payload(64_000, 4)).expect("write");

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

    let deadline = Instant::now() + Duration::from_secs(20);
    let socket = limnium_cli::ipc::socket_path(&vault);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(100));
    }
    // Wait for the daemon's initial snapshot to land.
    loop {
        let status = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Status)
            .expect("daemon status");
        if status
            .result
            .as_ref()
            .and_then(|value| value["snapshots"].as_u64())
            .unwrap_or(0)
            >= 1
        {
            break;
        }
        assert!(Instant::now() < deadline, "daemon never snapshotted");
        std::thread::sleep(Duration::from_millis(100));
    }

    let out = run_bin(&["diagnostics", "--json"], &vault);
    let bundle = json(&out);
    assert_eq!(bundle["daemon"]["reachable"], true, "{bundle}");
    assert!(
        bundle["daemon"]["version"]
            .as_str()
            .is_some_and(|v| !v.is_empty()),
        "daemon version discoverable: {bundle}"
    );
    assert!(
        bundle["vault"]["snapshots"].as_u64().unwrap_or(0) >= 1,
        "{bundle}"
    );
    assert!(bundle["cost"].is_object(), "{bundle}");
    assert_eq!(bundle["schedule"]["sources"], 1, "{bundle}");

    // Drill can also be driven through the daemon IPC.
    let out = run_bin(
        &[
            "--daemon", "drill", "--sample", "1", "--seed", "5", "--json",
        ],
        &vault,
    );
    let report = json(&out);
    assert_eq!(report["passed"], true, "{report}");
    assert!(
        report["files_selected"].as_u64().unwrap_or(0) >= 1,
        "{report}"
    );

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&work);
}
