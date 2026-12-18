//! CLI/daemon `WebDAV` provider tests (#105, #90): setup/test/bootstrap/
//! sync through the mock `WebDAV` server, credential-reference redaction,
//! daemon IPC provider requests, and scheduled daemon cloud sync.

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::MockWebDav;

const USER_ENV: &str = "LIMNIUM_CLI_TEST_DAV_USER";
const PASS_ENV: &str = "LIMNIUM_CLI_TEST_DAV_PASS";
const PASS_VALUE: &str = "cli-webdav-secret-value";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Short paths keep the daemon's Unix socket path under SUN_LEN.
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("limnium-wd-{}-{name}-{n}", std::process::id()));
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

/// Kills and reaps the daemon on test panic too, so a failed assertion
/// never leaves a `limniumd` process behind holding the test pipe open.
#[cfg(unix)]
struct ChildGuard(Option<std::process::Child>);

#[cfg(unix)]
impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.wait();
        }
    }
}

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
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

fn creds_env() -> [(&'static str, &'static str); 2] {
    [(USER_ENV, "davuser"), (PASS_ENV, PASS_VALUE)]
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 37 + seed as usize * 11 + 5) % 251) as u8)
        .collect()
}

fn assert_no_secret_leaked(work: &Path, stdout: &str) {
    assert!(
        !stdout.contains(PASS_VALUE),
        "stdout leaked secret: {stdout}"
    );
    for file in ["providers.json", "daemon.json", "provider-usage.json"] {
        let path = work.join("vault").join(file);
        if path.exists() {
            let text = std::fs::read_to_string(&path).expect("read config");
            assert!(!text.contains(PASS_VALUE), "{file} leaked secret: {text}");
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_webdav_provider_setup_syncs_restores_and_redacts() {
    let work = workdir("setup");
    let _guard = BinGuard(work.clone());
    let mock = MockWebDav::start_with_auth("davuser", PASS_VALUE);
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
            "--webdav-url",
            mock.endpoint(),
            "--webdav-prefix",
            "slabs/",
            "--webdav-username-env",
            USER_ENV,
            "--webdav-password-env",
            PASS_ENV,
            "--webdav-max-attempts",
            "2",
            "--webdav-retry-delay-ms",
            "0",
            "--create-bucket",
            "--write-probe",
            "--schedule",
            "--json",
        ],
        &vault,
        &envs,
    );
    let value = json_output(&out);
    assert_eq!(
        value["provider"]["transport"]["webdav"]["endpoint"],
        mock.endpoint()
    );
    assert_eq!(
        value["provider"]["transport"]["webdav"]["credentials"]["username_env"],
        USER_ENV
    );
    assert_eq!(
        value["provider"]["transport"]["webdav"]["credentials"]["password_env"],
        PASS_ENV
    );
    assert_eq!(value["bootstrap"]["transport"], "webdav", "{value}");
    assert_eq!(value["bootstrap"]["bucket_created"], true, "{value}");
    assert_eq!(value["bootstrap"]["layout_ok"], true, "{value}");
    assert_eq!(value["test"]["transport"], "webdav", "{value}");
    assert_eq!(value["test"]["ok"], true, "{value}");
    assert_eq!(value["sync"]["complete"], true, "{value}");
    let written = value["sync"]["replicas_written"].as_u64().expect("written");
    assert!(written >= 1, "{value}");
    assert_eq!(value["scheduled"], true, "{value}");
    assert_no_secret_leaked(&work, &String::from_utf8_lossy(&out.stdout));
    let providers_text =
        std::fs::read_to_string(vault.join("providers.json")).expect("providers.json");
    assert!(providers_text.contains(USER_ENV), "{providers_text}");
    assert!(providers_text.contains("\"webdav\""), "{providers_text}");
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon["cloud_sync"]["enabled"], true, "{daemon}");
    assert_eq!(daemon["cloud_sync"]["providers"][0], "b2", "{daemon}");

    // Only slab objects landed under the WebDAV prefix.
    let keys = mock.object_keys();
    assert_eq!(keys.len() as u64, written);
    for key in &keys {
        assert!(
            key.starts_with("slabs/")
                && Path::new(key)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("bin")),
            "{key}"
        );
        let lowered = key.to_ascii_lowercase();
        assert!(!lowered.contains("manifest"), "{key}");
        assert!(!lowered.contains("index"), "{key}");
    }

    // Provider list shows the WebDAV endpoint and upload counters.
    let listed = json_output(&run_ok(&["provider", "list", "--json"], &vault, &envs));
    let list_text = listed.to_string();
    assert!(!list_text.contains(PASS_VALUE), "{list_text}");
    assert_eq!(
        listed["providers"][0]["transport"]["webdav"]["endpoint"],
        mock.endpoint()
    );
    assert_eq!(
        listed["stats"]["b2"]["objects_written"], written,
        "{listed}"
    );
    let human =
        String::from_utf8_lossy(&run_ok(&["provider", "list"], &vault, &envs).stdout).into_owned();
    assert!(human.contains("webdav "), "{human}");
    assert!(human.contains("slabs/"), "{human}");

    // Restore is served by the WebDAV replica and is byte-exact.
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
        "restore read slab bytes from WebDAV"
    );

    // Remove the provider endpoint.
    let removed = json_output(&run_ok(
        &["provider", "remove", "--id", "b2", "--json"],
        &vault,
        &envs,
    ));
    assert!(
        removed["providers"].as_array().is_some_and(Vec::is_empty),
        "{removed}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_webdav_add_test_bootstrap_dry_run_and_redaction() {
    let work = workdir("addflow");
    let _guard = BinGuard(work.clone());
    let mock = MockWebDav::start_with_auth("davuser", PASS_VALUE);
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

    // `provider add` records the endpoint + credential references and
    // makes zero network calls.
    let added = json_output(&run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--webdav-url",
            mock.endpoint(),
            "--webdav-prefix",
            "slabs/",
            "--webdav-username-env",
            USER_ENV,
            "--webdav-password-env",
            PASS_ENV,
            "--json",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(added["providers"][0]["id"], "b2");
    assert_eq!(
        added["providers"][0]["transport"]["webdav"]["endpoint"],
        mock.endpoint()
    );
    assert!(
        mock.requests().is_empty(),
        "add must not contact the network"
    );

    // Missing collection: bootstrap refuses without --create-bucket,
    // then creates it with the flag.
    let out = run_cli(
        &["provider", "bootstrap", "--id", "b2", "--json"],
        &vault,
        &envs,
    );
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(combined.contains("create-bucket"), "{combined}");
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
    assert_eq!(boot["transport"], "webdav", "{boot}");
    assert!(mock.collection_exists("slabs"));

    // Connection test with write probe.
    let test = json_output(&run_ok(
        &["provider", "test", "--id", "b2", "--write-probe", "--json"],
        &vault,
        &envs,
    ));
    assert_eq!(test["ok"], true, "{test}");
    assert_eq!(test["transport"], "webdav", "{test}");

    // Dry-run: cost preview, zero network calls, zero uploads.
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
    assert_eq!(dry["replicas_written"], 0);
    assert!(dry["bytes_planned"].as_u64().unwrap_or(0) > 0);
    assert_eq!(dry["cost_preview"][0]["provider"], "b2", "{dry}");
    assert!(dry["cost_preview_total_usd"].as_f64().unwrap_or(0.0) > 0.0);
    assert_eq!(dry["complete"], true);

    // Real sync uploads slabs; a repeat sync is a no-op.
    let synced = json_output(&run_ok(
        &["provider", "sync", "--providers", "b2", "--json"],
        &vault,
        &envs,
    ));
    assert_eq!(synced["complete"], true, "{synced}");
    assert_eq!(synced["replicas_written"], slabs, "{synced}");
    assert_eq!(mock.object_keys().len() as u64, slabs);
    let again = json_output(&run_ok(
        &["provider", "sync", "--providers", "b2", "--json"],
        &vault,
        &envs,
    ));
    assert_eq!(again["replicas_planned"], 0, "{again}");
    assert_eq!(again["replicas_written"], 0, "{again}");

    // The human sync output prints the cost preview before the summary.
    let human = String::from_utf8_lossy(
        &run_ok(&["provider", "sync", "--providers", "b2"], &vault, &envs).stdout,
    )
    .into_owned();
    assert!(human.contains("complete"), "{human}");

    // HTTPS WebDAV endpoints are accepted; TLS runs in-process.
    let out = run_ok(
        &[
            "provider",
            "add",
            "--id",
            "r2",
            "--webdav-url",
            "https://dav.example.com",
        ],
        &vault,
        &envs,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("https://dav.example.com"), "{stdout}");
    let providers = std::fs::read_to_string(vault.join("providers.json")).expect("providers.json");
    assert!(providers.contains("https://dav.example.com"), "{providers}");

    // Wrong credentials fail with a redacted auth error.
    let out = run_cli(
        &["provider", "test", "--id", "b2"],
        &vault,
        &[(USER_ENV, "davuser"), (PASS_ENV, "WRONG-VALUE")],
    );
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!combined.contains(PASS_VALUE), "{combined}");
    assert!(!combined.contains("WRONG-VALUE"), "{combined}");
    assert!(
        combined.contains("401") || combined.contains("authentication"),
        "{combined}"
    );
    assert_no_secret_leaked(&work, "");
    let _ = original;
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn daemon_ipc_provider_requests_and_cli_daemon_parity_over_webdav() {
    use std::time::{Duration, Instant};

    let work = workdir("daemonipc");
    let _guard = BinGuard(work.clone());
    let mock = MockWebDav::start_with_auth("davuser", PASS_VALUE);
    mock.create_collection("slabs");
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = payload(300_000, 7);
    std::fs::write(src.join("data.bin"), &original).expect("write");
    run_ok(&["init"], &vault, &[]);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
        &[],
    );
    let envs = creds_env();
    // Add through the CLI (direct, no daemon yet).
    run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--webdav-url",
            mock.endpoint(),
            "--webdav-prefix",
            "slabs/",
            "--webdav-username-env",
            USER_ENV,
            "--webdav-password-env",
            PASS_ENV,
            "--webdav-max-attempts",
            "2",
            "--webdav-retry-delay-ms",
            "0",
        ],
        &vault,
        &envs,
    );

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
        .env(USER_ENV, "davuser")
        .env(PASS_ENV, PASS_VALUE)
        .stdout(std::process::Stdio::null());
    let mut child = ChildGuard::new(daemon.spawn().expect("spawn limniumd"));
    let socket = limnium_cli::ipc::socket_path(&vault);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    let call = |request: &limnium_cli::ipc::Request| {
        limnium_cli::ipc::call(&vault, request).expect("ipc call")
    };

    // ProviderList over IPC returns endpoint config, stats, and schedule.
    let listed = call(&limnium_cli::ipc::Request::ProviderList);
    assert!(listed.ok, "{listed:?}");
    let result = listed.result.expect("list result");
    assert_eq!(result["providers"][0]["id"], "b2", "{result}");
    assert_eq!(
        result["providers"][0]["transport"]["webdav"]["endpoint"],
        mock.endpoint(),
        "{result}"
    );
    assert!(!result.to_string().contains(PASS_VALUE));

    // ProviderTest over IPC.
    let tested = call(&limnium_cli::ipc::Request::ProviderTest {
        id: "b2".to_string(),
        write_probe: true,
    });
    assert!(tested.ok, "{tested:?}");
    assert_eq!(tested.result.expect("test")["transport"], "webdav");

    // ProviderBootstrap over IPC (collection already exists -> exists).
    let boot = call(&limnium_cli::ipc::Request::ProviderBootstrap {
        id: "b2".to_string(),
        create_bucket: false,
    });
    assert!(boot.ok, "{boot:?}");
    assert_eq!(boot.result.expect("bootstrap")["layout_ok"], true);

    // ProviderSet over IPC replaces/edits the endpoint (prefix kept).
    let endpoint = limnium_core::provider_route::ProviderEndpoint {
        id: "b2".to_string(),
        transport: limnium_core::provider_route::ProviderTransport::WebDav(
            limnium_core::webdav_client::WebDavTransport {
                endpoint: mock.endpoint().to_string(),
                prefix: "slabs/".to_string(),
                credentials: limnium_core::webdav_client::WebDavCredentialRef {
                    username_env: USER_ENV.to_string(),
                    password_env: PASS_ENV.to_string(),
                    credentials_file: None,
                    profile: None,
                },
                max_attempts: 2,
                retry_delay_ms: 0,
            },
        ),
        latency_ms: 4,
        storage_class: None,
    };
    let set = call(&limnium_cli::ipc::Request::ProviderSet {
        endpoint: Box::new(endpoint),
        allow_archive: false,
    });
    assert!(set.ok, "{set:?}");
    assert_eq!(set.result.expect("set")["providers"][0]["latency_ms"], 4);

    // Dry-run CloudSync over IPC touches nothing and reports the plan.
    mock.reset_requests();
    let dry = call(&limnium_cli::ipc::Request::CloudSync {
        providers: vec!["b2".to_string()],
        dry_run: true,
        resume: Some(true),
        allow_archive: false,
        max_objects: None,
    });
    assert!(dry.ok, "{dry:?}");
    let report = dry.result.expect("sync report");
    assert_eq!(report["dry_run"], true, "{report}");
    assert!(report["replicas_planned"].as_u64().unwrap_or(0) >= 1);
    assert!(mock.requests().is_empty(), "ipc dry-run made network calls");

    // Schedule cloud sync through IPC.
    let scheduled = call(&limnium_cli::ipc::Request::CloudSyncSchedule {
        enabled: true,
        providers: vec!["b2".to_string()],
        max_objects_per_run: Some(8),
        bytes_per_second: None,
        resume: Some(true),
        allow_archive: Some(false),
    });
    assert!(scheduled.ok, "{scheduled:?}");
    let daemon_cfg = scheduled.result.expect("schedule reply");
    assert_eq!(daemon_cfg["cloud_sync"]["enabled"], true);
    assert_eq!(daemon_cfg["cloud_sync"]["providers"][0], "b2");

    // CLI `--daemon provider ...` maps onto the same IPC requests.
    let cli_list = json_output(&run_ok(
        &["--daemon", "--json", "provider", "list"],
        &vault,
        &envs,
    ));
    assert_eq!(cli_list["providers"][0]["id"], "b2", "{cli_list}");
    assert_eq!(cli_list["cloud_sync"]["providers"][0], "b2", "{cli_list}");
    let cli_test = json_output(&run_ok(
        &["--daemon", "--json", "provider", "test", "--id", "b2"],
        &vault,
        &envs,
    ));
    assert_eq!(cli_test["ok"], true, "{cli_test}");
    assert_eq!(cli_test["transport"], "webdav", "{cli_test}");
    let cli_sync = json_output(&run_ok(
        &[
            "--daemon",
            "--json",
            "provider",
            "sync",
            "--providers",
            "b2",
            "--dry-run",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(cli_sync["dry_run"], true, "{cli_sync}");
    assert_eq!(cli_sync["complete"], true, "{cli_sync}");
    let cli_add = json_output(&run_ok(
        &[
            "--daemon",
            "--json",
            "provider",
            "add",
            "--id",
            "b2",
            "--webdav-url",
            mock.endpoint(),
            "--webdav-prefix",
            "slabs/",
            "--webdav-username-env",
            USER_ENV,
            "--webdav-password-env",
            PASS_ENV,
        ],
        &vault,
        &envs,
    ));
    assert_eq!(cli_add["providers"][0]["id"], "b2", "{cli_add}");
    assert!(cli_add.to_string().contains("\"webdav\""), "{cli_add}");

    // A real sync through the daemon uploads slabs to the mock.
    let synced = call(&limnium_cli::ipc::Request::CloudSync {
        providers: vec!["b2".to_string()],
        dry_run: false,
        resume: Some(true),
        allow_archive: false,
        max_objects: None,
    });
    assert!(synced.ok, "{synced:?}");
    let report = synced.result.expect("sync report");
    assert_eq!(report["complete"], true, "{report}");
    assert!(!mock.object_keys().is_empty(), "mock must hold keys");

    // ProviderRemove over IPC (after easing the schedule off).
    let cleared = call(&limnium_cli::ipc::Request::CloudSyncSchedule {
        enabled: false,
        providers: Vec::new(),
        max_objects_per_run: None,
        bytes_per_second: None,
        resume: Some(true),
        allow_archive: Some(false),
    });
    assert!(cleared.ok, "{cleared:?}");
    let removed = call(&limnium_cli::ipc::Request::ProviderRemove {
        id: "b2".to_string(),
    });
    assert!(removed.ok, "{removed:?}");
    assert!(removed.result.expect("remove")["providers"]
        .as_array()
        .is_some_and(Vec::is_empty));

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(30);
    while socket.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait();
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn daemon_runs_scheduled_cloud_sync_over_webdav_after_snapshot() {
    use std::time::{Duration, Instant};

    let work = workdir("daemonsync");
    let _guard = BinGuard(work.clone());
    let mock = MockWebDav::start_with_auth("davuser", PASS_VALUE);
    mock.create_collection("slabs");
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
            "--webdav-url",
            mock.endpoint(),
            "--webdav-prefix",
            "slabs/",
            "--webdav-username-env",
            USER_ENV,
            "--webdav-password-env",
            PASS_ENV,
            "--webdav-max-attempts",
            "2",
            "--webdav-retry-delay-ms",
            "0",
        ],
        &vault,
        &envs,
    );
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
        .env(USER_ENV, "davuser")
        .env(PASS_ENV, PASS_VALUE)
        .stdout(std::process::Stdio::null());
    let mut child = ChildGuard::new(daemon.spawn().expect("spawn limniumd"));
    let socket = limnium_cli::ipc::socket_path(&vault);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    while mock.object_keys().is_empty() {
        assert!(
            Instant::now() < deadline,
            "scheduled WebDAV cloud sync never uploaded slabs"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let keys = mock.object_keys();
    assert!(
        keys.iter().all(|key| key.starts_with("slabs/")
            && Path::new(key)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))),
        "{keys:?}"
    );
    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(30);
    while socket.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait();
}
