//! End-to-end CLI/daemon cloud provider onboarding, S3 sync, restore,
//! and scheduled sync (#89, #90) against the local mock S3 server.

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
#[cfg(unix)]
use std::time::{Duration, Instant};

use common::MockS3;

const ACCESS_ENV: &str = "LIMNIUM_CLI_TEST_S3_ACCESS";
const SECRET_ENV: &str = "LIMNIUM_CLI_TEST_S3_SECRET";
const SECRET_VALUE: &str = "cli-test-secret-value";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-cloud-{}-{name}-{n}",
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

fn run_cli(args: &[&str], vault: &Path, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.args(args).env("LIMNIUM_VAULT", vault);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().expect("spawn limnium")
}

fn run_ok(args: &[&str], vault: &Path, envs: &[(&str, &str)]) -> Output {
    let out = run_cli(args, vault, envs);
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

fn json_output(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("json output")
}

fn has_extension(name: &str, ext: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|found| found.eq_ignore_ascii_case(ext))
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + seed as usize * 7 + 3) % 251) as u8)
        .collect()
}

fn creds_env() -> [(&'static str, &'static str); 2] {
    [
        (ACCESS_ENV, "AKIACLITESTKEY000000"),
        (SECRET_ENV, SECRET_VALUE),
    ]
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_provider_setup_syncs_restores_and_schedules() {
    let work = workdir("setup");
    let _guard = BinGuard(work.clone());
    let mock = MockS3::start(); // bucket does not exist yet
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = payload(400_000, 5);
    std::fs::write(src.join("data.bin"), &original).expect("write");

    run_ok(&["init"], &vault, &[]);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
        &[],
    );

    let envs = creds_env();
    let out = run_ok(
        &[
            "provider",
            "setup",
            "--id",
            "b2",
            "--s3-endpoint",
            mock.endpoint(),
            "--bucket",
            "limnium-test",
            "--prefix",
            "slabs/",
            "--region",
            "us-east-1",
            "--access-key-env",
            ACCESS_ENV,
            "--secret-key-env",
            SECRET_ENV,
            "--create-bucket",
            "--write-probe",
            "--schedule",
            "--max-attempts",
            "2",
            "--retry-delay-ms",
            "0",
            "--json",
        ],
        &vault,
        &envs,
    );
    let value = json_output(&out);
    assert_eq!(
        value["provider"]["transport"]["s3"]["bucket"],
        "limnium-test"
    );
    assert_eq!(
        value["provider"]["transport"]["s3"]["credentials"]["access_key_env"],
        ACCESS_ENV
    );
    assert_eq!(value["bootstrap"]["bucket_created"], true, "{value}");
    assert_eq!(value["bootstrap"]["layout_ok"], true, "{value}");
    assert_eq!(value["test"]["ok"], true, "{value}");
    assert_eq!(value["sync"]["complete"], true, "{value}");
    let written = value["sync"]["replicas_written"].as_u64().expect("written");
    assert!(written >= 1, "{value}");
    assert_eq!(value["scheduled"], true, "{value}");

    // Output/config redaction: secret value never appears in JSON,
    // providers.json, or daemon.json.
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(!stdout.contains(SECRET_VALUE), "{stdout}");
    for file in ["providers.json", "daemon.json", "provider-usage.json"] {
        let path = vault.join(file);
        if path.exists() {
            let text = std::fs::read_to_string(&path).expect("read config");
            assert!(
                !text.contains(SECRET_VALUE),
                "{file} leaked the secret: {text}"
            );
        }
    }
    let providers_text =
        std::fs::read_to_string(vault.join("providers.json")).expect("providers.json");
    assert!(providers_text.contains(ACCESS_ENV), "{providers_text}");
    assert!(providers_text.contains("\"s3\""), "{providers_text}");
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon["cloud_sync"]["enabled"], true, "{daemon}");
    assert_eq!(daemon["cloud_sync"]["providers"][0], "b2", "{daemon}");
    assert_eq!(daemon["cloud_sync"]["resume"], true, "{daemon}");

    // Only slab objects landed in the bucket, all under the prefix.
    let keys = mock.object_keys("limnium-test");
    assert_eq!(keys.len() as u64, written);
    for key in &keys {
        assert!(
            key.starts_with("slabs/") && has_extension(key, "bin"),
            "{key}"
        );
    }

    // Provider list shows the S3 endpoint and upload counters, redacted.
    let listed = json_output(&run_ok(&["provider", "list", "--json"], &vault, &envs));
    let list_text = listed.to_string();
    assert!(!list_text.contains(SECRET_VALUE), "{list_text}");
    assert_eq!(
        listed["providers"][0]["transport"]["s3"]["endpoint"],
        mock.endpoint()
    );
    assert_eq!(
        listed["stats"]["b2"]["objects_written"], written,
        "{listed}"
    );
    let human =
        String::from_utf8_lossy(&run_ok(&["provider", "list"], &vault, &envs).stdout).into_owned();
    assert!(human.contains("s3 "), "{human}");
    assert!(human.contains("limnium-test"), "{human}");

    // Restore is served by the S3 provider replica and is byte-exact.
    mock.reset_requests();
    let dest = work.join("restored");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--overwrite",
        ],
        &vault,
        &envs,
    );
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored data.bin"),
        original
    );
    assert!(
        mock.request_count("GET") > 0,
        "restore read slab bytes from S3"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_s3_add_test_bootstrap_dry_run_failure_and_resume() {
    let work = workdir("flow");
    let _guard = BinGuard(work.clone());
    let mock = MockS3::start();
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = payload(350_000, 9);
    std::fs::write(src.join("data.bin"), &original).expect("write");
    run_ok(&["init"], &vault, &[]);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
        &[],
    );
    let envs = creds_env();

    // `provider add` records the S3 endpoint + credential reference and
    // performs zero network calls (air-gapped until an operation runs).
    let added = json_output(&run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--s3-endpoint",
            mock.endpoint(),
            "--bucket",
            "limnium-test",
            "--prefix",
            "slabs/",
            "--access-key-env",
            ACCESS_ENV,
            "--secret-key-env",
            SECRET_ENV,
            "--max-attempts",
            "3",
            "--retry-delay-ms",
            "0",
            "--json",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(added["providers"][0]["id"], "b2");
    assert!(
        mock.requests().is_empty(),
        "add must not contact the network"
    );

    // Bootstrap validates/creates the bucket.
    let boot = json_output(&run_ok(
        &[
            "provider",
            "bootstrap",
            "--id",
            "b2",
            "--create-bucket",
            "--json",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(boot["bucket_created"], true, "{boot}");
    assert_eq!(boot["layout_ok"], true, "{boot}");

    // Connection test (read-only list + optional probe).
    let test = json_output(&run_ok(
        &["provider", "test", "--id", "b2", "--write-probe", "--json"],
        &vault,
        &envs,
    ));
    assert_eq!(test["ok"], true, "{test}");
    assert_eq!(test["transport"], "s3", "{test}");

    // Dry-run preview: cost + plan, zero network, zero uploads.
    mock.reset_requests();
    let dry = json_output(&run_ok(
        &[
            "provider",
            "sync",
            "--providers",
            "b2",
            "--dry-run",
            "--json",
        ],
        &vault,
        &envs,
    ));
    assert!(
        mock.requests().is_empty(),
        "dry-run must not touch the network"
    );
    let slabs = dry["replicas_planned"].as_u64().expect("planned");
    assert!(slabs >= 1, "{dry}");
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["replicas_written"], 0);
    assert!(dry["bytes_planned"].as_u64().unwrap_or(0) > 0);
    assert_eq!(dry["cost_preview"][0]["provider"], "b2", "{dry}");
    assert!(dry["cost_preview_total_usd"].as_f64().unwrap_or(0.0) > 0.0);
    assert_eq!(dry["metadata_policy"], "slabs-only");
    assert_eq!(dry["complete"], true);

    // Failure injection: three 503s make the first PUT exhaust its
    // attempts; the report is incomplete with one failure and the rest
    // still upload.
    mock.fail_next(503, 3);
    let failed = json_output(&run_ok(
        &[
            "provider",
            "sync",
            "--providers",
            "b2",
            "--no-resume",
            "--json",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(failed["complete"], false, "{failed}");
    assert_eq!(
        failed["failures"].as_array().map(Vec::len),
        Some(1),
        "{failed}"
    );
    assert_eq!(
        failed["replicas_written"].as_u64(),
        Some(slabs - 1),
        "{failed}"
    );
    assert_eq!(failed["replicas_planned"].as_u64(), Some(slabs));

    // Resume: lists remote objects, uploads only the missing slab, and
    // completes.
    let resumed = json_output(&run_ok(
        &["provider", "sync", "--providers", "b2", "--json"],
        &vault,
        &envs,
    ));
    assert_eq!(resumed["complete"], true, "{resumed}");
    assert_eq!(resumed["failures"].as_array().map(Vec::len), Some(0));
    assert_eq!(resumed["replicas_written"], 1, "{resumed}");
    assert_eq!(
        mock.object_keys("limnium-test").len() as u64,
        slabs,
        "all slab objects present after resume"
    );

    // Human output prints the cost preview first, then the summary.
    let human = String::from_utf8_lossy(
        &run_ok(&["provider", "sync", "--providers", "b2"], &vault, &envs).stdout,
    )
    .into_owned();
    let preview_at = human.find("cost preview").expect("cost preview line");
    let summary_at = human.find("cloud sync").expect("sync summary line");
    assert!(preview_at < summary_at, "{human}");
    assert!(human.contains("metadata policy: slabs-only"), "{human}");
    assert!(human.contains("complete"), "{human}");

    // A provider router restore reads from the S3 replica.
    mock.reset_requests();
    let dest = work.join("restore");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--overwrite",
        ],
        &vault,
        &envs,
    );
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored"),
        original
    );
    assert!(mock.request_count("GET") > 0);
}

#[test]
fn cli_https_endpoint_and_missing_credentials_are_honest_and_redacted() {
    let work = workdir("errors");
    let _guard = BinGuard(work.clone());
    let mock = MockS3::start();
    let vault = work.join("vault");
    run_ok(&["init"], &vault, &[]);

    // HTTPS S3 endpoints are accepted; TLS runs in-process.
    let out = run_ok(
        &[
            "provider",
            "add",
            "--id",
            "r2",
            "--s3-endpoint",
            "https://s3.us-east-1.amazonaws.com",
            "--bucket",
            "limnium-test",
        ],
        &vault,
        &[],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("https://s3.us-east-1.amazonaws.com"),
        "{stdout}"
    );
    let providers = std::fs::read_to_string(vault.join("providers.json")).expect("providers.json");
    assert!(
        providers.contains("https://s3.us-east-1.amazonaws.com"),
        "{providers}"
    );

    // Configure with env-var names that only partially exist: access
    // key is missing, secret is set to a sensitive value. The error
    // names the variable and never echoes the secret.
    let partial_secret_env = "LIMNIUM_CLI_TEST_PARTIAL_SECRET";
    let missing_access_env = "LIMNIUM_CLI_TEST_PARTIAL_ACCESS";
    run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--s3-endpoint",
            mock.endpoint(),
            "--bucket",
            "limnium-test",
            "--access-key-env",
            missing_access_env,
            "--secret-key-env",
            partial_secret_env,
        ],
        &vault,
        &[],
    );
    let out = run_cli(
        &["provider", "test", "--id", "b2"],
        &vault,
        &[(partial_secret_env, "SUPER-SENSITIVE-VALUE")],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(missing_access_env), "{stderr}");
    assert!(
        !stderr.contains("SUPER-SENSITIVE-VALUE"),
        "secret leaked: {stderr}"
    );
    let providers = std::fs::read_to_string(vault.join("providers.json")).expect("providers.json");
    assert!(!providers.contains("SUPER-SENSITIVE-VALUE"), "{providers}");
    assert!(providers.contains(missing_access_env), "{providers}");
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn daemon_runs_scheduled_cloud_sync_after_snapshot() {
    let work = workdir("daemon");
    let _guard = BinGuard(work.clone());
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = payload(300_000, 3);
    std::fs::write(src.join("data.bin"), &original).expect("write");
    run_ok(&["init"], &vault, &[]);
    let envs = creds_env();

    run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--s3-endpoint",
            mock.endpoint(),
            "--bucket",
            "limnium-test",
            "--prefix",
            "slabs/",
            "--access-key-env",
            ACCESS_ENV,
            "--secret-key-env",
            SECRET_ENV,
            "--max-attempts",
            "2",
            "--retry-delay-ms",
            "0",
        ],
        &vault,
        &envs,
    );
    // Schedule source + scheduled cloud sync via the CLI (writes daemon.json).
    let scheduled = json_output(&run_ok(
        &[
            "schedule",
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            "3600",
            "--cloud-sync-providers",
            "b2",
            "--json",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(scheduled["cloud_sync"]["providers"][0], "b2", "{scheduled}");
    let listed = json_output(&run_ok(&["schedule", "--list", "--json"], &vault, &[]));
    assert_eq!(listed["cloud_sync"]["enabled"], true, "{listed}");

    // Start the daemon: its startup snapshot is followed by the
    // scheduled cloud sync (bindings + credentials from the env).
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_limniumd"));
    daemon
        .args([
            "--vault",
            vault.to_str().expect("utf8"),
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ])
        .env(ACCESS_ENV, "AKIACLITESTKEY000000")
        .env(SECRET_ENV, SECRET_VALUE)
        .stdout(std::process::Stdio::null());
    let mut child = daemon.spawn().expect("spawn limniumd");
    let socket = limnium_cli::ipc::socket_path(&vault);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    while mock.object_keys("limnium-test").is_empty() {
        assert!(
            Instant::now() < deadline,
            "scheduled cloud sync never uploaded slabs"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let keys = mock.object_keys("limnium-test");
    assert!(keys.iter().all(|key| key.starts_with("slabs/")), "{keys:?}");

    // On-demand cloud sync through the daemon IPC: dry-run reports the
    // already-synced state without uploading.
    mock.reset_requests();
    let reply = limnium_cli::ipc::call(
        &vault,
        &limnium_cli::ipc::Request::CloudSync {
            providers: vec!["b2".to_string()],
            dry_run: true,
            resume: Some(true),
            allow_archive: false,
            max_objects: None,
        },
    )
    .expect("ipc cloud-sync");
    assert!(reply.ok, "{reply:?}");
    let report = reply.result.expect("report");
    assert_eq!(report["dry_run"], true, "{report}");
    assert_eq!(report["replicas_planned"], 0, "{report}");
    assert_eq!(report["complete"], true, "{report}");
    assert_eq!(mock.request_count("PUT"), 0);

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(30);
    while socket.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.wait();
}
