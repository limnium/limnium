//! CLI/daemon SFTP provider tests (#105, #90): add/setup/test/bootstrap/
//! sync/list/restore through the loopback mock SSH/SFTP server,
//! credential-reference and host-key redaction, daemon IPC provider
//! requests, and CLI `--daemon` parity.

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::{MockSftp, MockSftpConfig};

const PASS_ENV: &str = "LIMNIUM_CLI_TEST_SFTP_PASS";
const PASS_VALUE: &str = "cli-sftp-secret-value";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Short paths keep the daemon's Unix socket path under SUN_LEN.
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("limnium-sf-{}-{name}-{n}", std::process::id()));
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

#[cfg(unix)]
struct ChildGuard(Option<std::process::Child>);

#[cfg(unix)]
impl ChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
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

fn sftp_mock_env(work: &Path) -> (MockSftp, PathBuf, PathBuf) {
    let root = work.join("remote");
    std::fs::create_dir_all(&root).expect("mock root");
    std::env::set_var(PASS_ENV, PASS_VALUE);
    let mock = MockSftp::start_with_password(root.clone(), PASS_VALUE);
    (mock, root, work.join("vault"))
}

fn remote_slab_files(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root.join("slabs"))
        .expect("read remote slabs")
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    names
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_sftp_provider_setup_syncs_restores_and_redacts() {
    let work = workdir("setup");
    let _guard = BinGuard(work.clone());
    let (mock, root, vault) = sftp_mock_env(&work);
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
    let port = mock.port().to_string();
    let fingerprint = mock.host_key_fingerprint().to_string();
    let envs = [(PASS_ENV, PASS_VALUE)];
    let out = run_ok(
        &[
            "provider",
            "setup",
            "--id",
            "b2",
            "--sftp-host",
            "127.0.0.1",
            "--sftp-port",
            &port,
            "--sftp-username",
            "backup",
            "--sftp-prefix",
            "slabs/",
            "--sftp-password-ref",
            &format!("env:{PASS_ENV}"),
            "--sftp-host-key-fingerprint",
            &fingerprint,
            "--sftp-max-attempts",
            "2",
            "--sftp-retry-delay-ms",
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
    assert_eq!(value["provider"]["transport"]["sftp"]["host"], "127.0.0.1");
    assert_eq!(
        value["provider"]["transport"]["sftp"]["port"].as_u64(),
        Some(mock.port() as u64)
    );
    assert_eq!(value["provider"]["transport"]["sftp"]["username"], "backup");
    assert_eq!(value["provider"]["transport"]["sftp"]["prefix"], "slabs/");
    assert_eq!(
        value["provider"]["transport"]["sftp"]["password_ref"],
        format!("env:{PASS_ENV}")
    );
    assert_eq!(
        value["provider"]["transport"]["sftp"]["host_key_fingerprint"],
        fingerprint
    );
    assert_eq!(value["bootstrap"]["transport"], "sftp", "{value}");
    assert_eq!(value["bootstrap"]["bucket_created"], true, "{value}");
    assert_eq!(value["bootstrap"]["layout_ok"], true, "{value}");
    assert_eq!(value["test"]["transport"], "sftp", "{value}");
    assert_eq!(value["test"]["ok"], true, "{value}");
    assert_eq!(value["sync"]["complete"], true, "{value}");
    let written = value["sync"]["replicas_written"].as_u64().expect("written");
    assert!(written >= 1, "{value}");
    assert_eq!(value["scheduled"], true, "{value}");
    assert_no_secret_leaked(&work, &String::from_utf8_lossy(&out.stdout));
    let providers_text =
        std::fs::read_to_string(vault.join("providers.json")).expect("providers.json");
    assert!(providers_text.contains(PASS_ENV), "{providers_text}");
    assert!(providers_text.contains("\"sftp\""), "{providers_text}");
    assert!(!providers_text.contains(PASS_VALUE), "{providers_text}");
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon["cloud_sync"]["enabled"], true, "{daemon}");
    assert_eq!(daemon["cloud_sync"]["providers"][0], "b2", "{daemon}");

    // Only slab objects landed under the SFTP prefix.
    let files = remote_slab_files(&root);
    assert_eq!(files.len() as u64, written, "{files:?}");
    for name in &files {
        assert!(
            Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("bin")),
            "{name}"
        );
        let lowered = name.to_ascii_lowercase();
        assert!(!lowered.contains("manifest"), "{name}");
        assert!(!lowered.contains("index"), "{name}");
    }

    // Provider list shows the SFTP endpoint and upload counters.
    let listed = json_output(&run_ok(&["provider", "list", "--json"], &vault, &envs));
    let list_text = listed.to_string();
    assert!(!list_text.contains(PASS_VALUE), "{list_text}");
    assert_eq!(
        listed["providers"][0]["transport"]["sftp"]["host"],
        "127.0.0.1"
    );
    assert_eq!(
        listed["stats"]["b2"]["objects_written"], written,
        "{listed}"
    );
    let human =
        String::from_utf8_lossy(&run_ok(&["provider", "list"], &vault, &envs).stdout).into_owned();
    assert!(human.contains("sftp "), "{human}");
    assert!(human.contains("slabs/"), "{human}");

    // Restore is served by the SFTP replica and is byte-exact.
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
        mock.operation_count("READ") > 0,
        "restore read slab bytes from SFTP"
    );

    // Wrong credentials fail with a redacted auth error.
    let out = run_cli(
        &["provider", "test", "--id", "b2"],
        &vault,
        &[(PASS_ENV, "WRONG-SECRET-VALUE")],
    );
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!combined.contains(PASS_VALUE), "{combined}");
    assert!(!combined.contains("WRONG-SECRET-VALUE"), "{combined}");
    assert!(combined.contains("authentication"), "{combined}");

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
fn cli_sftp_add_test_bootstrap_dry_run_and_host_key_failure() {
    let work = workdir("addflow");
    let _guard = BinGuard(work.clone());
    let (mock, root, vault) = sftp_mock_env(&work);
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
    let port = mock.port().to_string();
    let fingerprint = mock.host_key_fingerprint().to_string();
    let envs = [(PASS_ENV, PASS_VALUE)];

    // `provider add` records the endpoint + credential/key references and
    // makes zero network calls.
    let added = json_output(&run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--sftp-host",
            "127.0.0.1",
            "--sftp-port",
            &port,
            "--sftp-username",
            "backup",
            "--sftp-prefix",
            "slabs/",
            "--sftp-password-ref",
            &format!("env:{PASS_ENV}"),
            "--sftp-host-key-fingerprint",
            &fingerprint,
            "--json",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(added["providers"][0]["id"], "b2");
    assert_eq!(
        added["providers"][0]["transport"]["sftp"]["username"],
        "backup"
    );
    assert_eq!(mock.connections(), 0, "add must not contact the network");

    // Missing root: bootstrap refuses without --create-bucket, then
    // creates it with the flag.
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
    assert_eq!(boot["transport"], "sftp", "{boot}");
    assert!(root.join("slabs").is_dir(), "bootstrap created remote root");

    // Connection test with write probe.
    let test = json_output(&run_ok(
        &["provider", "test", "--id", "b2", "--write-probe", "--json"],
        &vault,
        &envs,
    ));
    assert_eq!(test["ok"], true, "{test}");
    assert_eq!(test["transport"], "sftp", "{test}");
    assert!(remote_slab_files(&root).is_empty(), "probe cleaned up");

    // Dry-run: cost preview, zero connections, zero uploads.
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
    assert_eq!(mock.connections(), 0, "dry-run must not touch the network");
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
    assert_eq!(remote_slab_files(&root).len() as u64, slabs);
    let again = json_output(&run_ok(
        &["provider", "sync", "--providers", "b2", "--json"],
        &vault,
        &envs,
    ));
    assert_eq!(again["replicas_planned"], 0, "{again}");
    assert_eq!(again["replicas_written"], 0, "{again}");

    let human = String::from_utf8_lossy(
        &run_ok(&["provider", "sync", "--providers", "b2"], &vault, &envs).stdout,
    )
    .into_owned();
    assert!(human.contains("complete"), "{human}");

    // Key-reference flags are recorded as references (no network contact).
    let key_added = json_output(&run_ok(
        &[
            "provider",
            "add",
            "--id",
            "r2",
            "--sftp-host",
            "127.0.0.1",
            "--sftp-port",
            &port,
            "--sftp-username",
            "backup",
            "--sftp-prefix",
            "slabs/",
            "--sftp-key-ref",
            "file:/keys/id_ed25519",
            "--sftp-key-passphrase-ref",
            "env:LIMNIUM_SFTP_KEY_PASSPHRASE",
            "--sftp-known-hosts-ref",
            "file:/keys/known_hosts",
            "--json",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(
        key_added["providers"][1]["transport"]["sftp"]["key_ref"],
        "file:/keys/id_ed25519"
    );
    assert_eq!(
        key_added["providers"][1]["transport"]["sftp"]["known_hosts_ref"],
        "file:/keys/known_hosts"
    );

    // Wrong fingerprint fails closed with a host key error (no secret).
    let wrong = json_output(&run_ok(
        &[
            "provider",
            "add",
            "--id",
            "wasabi",
            "--sftp-host",
            "127.0.0.1",
            "--sftp-port",
            &port,
            "--sftp-username",
            "backup",
            "--sftp-prefix",
            "slabs/",
            "--sftp-password-ref",
            &format!("env:{PASS_ENV}"),
            "--sftp-host-key-fingerprint",
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "--json",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(wrong["providers"][2]["id"], "wasabi");
    let out = run_cli(
        &["provider", "test", "--id", "wasabi", "--json"],
        &vault,
        &envs,
    );
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!combined.contains(PASS_VALUE), "{combined}");
    assert!(
        combined.contains("host key") || combined.contains("fingerprint"),
        "{combined}"
    );
    assert_no_secret_leaked(&work, "");
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn daemon_ipc_provider_requests_and_cli_daemon_parity_over_sftp() {
    use std::time::{Duration, Instant};

    let work = workdir("daemonipc");
    let _guard = BinGuard(work.clone());
    let (mock, root, vault) = sftp_mock_env(&work);
    std::fs::create_dir_all(root.join("slabs")).expect("remote root");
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
    let port = mock.port().to_string();
    let fingerprint = mock.host_key_fingerprint().to_string();
    let envs = [(PASS_ENV, PASS_VALUE)];
    run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--sftp-host",
            "127.0.0.1",
            "--sftp-port",
            &port,
            "--sftp-username",
            "backup",
            "--sftp-prefix",
            "slabs/",
            "--sftp-password-ref",
            &format!("env:{PASS_ENV}"),
            "--sftp-host-key-fingerprint",
            &fingerprint,
            "--sftp-max-attempts",
            "2",
            "--sftp-retry-delay-ms",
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
        .env(PASS_ENV, PASS_VALUE)
        .stdout(std::process::Stdio::null());
    let child = ChildGuard::new(daemon.spawn().expect("spawn limniumd"));
    let socket = limnium_cli::ipc::socket_path(&vault);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    let call = |request: &limnium_cli::ipc::Request| {
        limnium_cli::ipc::call(&vault, request).expect("ipc call")
    };

    let listed = call(&limnium_cli::ipc::Request::ProviderList);
    assert!(listed.ok, "{listed:?}");
    let result = listed.result.expect("list result");
    assert_eq!(result["providers"][0]["id"], "b2", "{result}");
    assert_eq!(
        result["providers"][0]["transport"]["sftp"]["username"], "backup",
        "{result}"
    );
    assert!(!result.to_string().contains(PASS_VALUE));

    let tested = call(&limnium_cli::ipc::Request::ProviderTest {
        id: "b2".to_string(),
        write_probe: true,
    });
    assert!(tested.ok, "{tested:?}");
    assert_eq!(tested.result.expect("test")["transport"], "sftp");

    let boot = call(&limnium_cli::ipc::Request::ProviderBootstrap {
        id: "b2".to_string(),
        create_bucket: false,
    });
    assert!(boot.ok, "{boot:?}");
    assert_eq!(boot.result.expect("bootstrap")["layout_ok"], true);

    let mut transport = limnium_core::sftp::SftpTransport::new("127.0.0.1", "backup");
    transport.port = mock.port();
    transport.prefix = "slabs/".to_string();
    transport.password_ref = Some(format!("env:{PASS_ENV}"));
    transport.host_key_fingerprint = Some(fingerprint.clone());
    transport.max_attempts = 2;
    transport.retry_delay_ms = 0;
    let endpoint = limnium_core::provider_route::ProviderEndpoint {
        id: "b2".to_string(),
        transport: limnium_core::provider_route::ProviderTransport::Sftp(transport),
        latency_ms: 4,
        storage_class: None,
    };
    let set = call(&limnium_cli::ipc::Request::ProviderSet {
        endpoint: Box::new(endpoint),
        allow_archive: false,
    });
    assert!(set.ok, "{set:?}");
    assert_eq!(set.result.expect("set")["providers"][0]["latency_ms"], 4);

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
    assert_eq!(
        mock.connections(),
        0,
        "ipc dry-run must not touch the network"
    );

    let cli_list = json_output(&run_ok(
        &["--daemon", "--json", "provider", "list"],
        &vault,
        &envs,
    ));
    assert_eq!(cli_list["providers"][0]["id"], "b2", "{cli_list}");
    let cli_test = json_output(&run_ok(
        &["--daemon", "--json", "provider", "test", "--id", "b2"],
        &vault,
        &envs,
    ));
    assert_eq!(cli_test["ok"], true, "{cli_test}");
    assert_eq!(cli_test["transport"], "sftp", "{cli_test}");
    let cli_sync = json_output(&run_ok(
        &[
            "--daemon",
            "--json",
            "provider",
            "sync",
            "--providers",
            "b2",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(cli_sync["complete"], true, "{cli_sync}");
    assert!(cli_sync["replicas_written"].as_u64().unwrap_or(0) >= 1);
    assert!(
        !remote_slab_files(&root).is_empty(),
        "slabs uploaded over IPC"
    );
    drop(child);
    assert_no_secret_leaked(&work, "");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_sftp_ssh_config_alias_and_proxy_jump() {
    let work = workdir("cfg-jump");
    let _guard = BinGuard(work.clone());
    std::env::set_var(PASS_ENV, PASS_VALUE);
    let target_root = work.join("remote");
    std::fs::create_dir_all(&target_root).expect("target root");
    let target = MockSftp::start_with_password(target_root, PASS_VALUE);
    let jump_root = work.join("jump-remote");
    std::fs::create_dir_all(&jump_root).expect("jump root");
    let jump = MockSftp::start_with_config(
        jump_root,
        MockSftpConfig {
            password: Some(PASS_VALUE.to_string()),
            direct_tcpip_allowed: true,
            ..MockSftpConfig::default()
        },
    );
    let vault = work.join("vault");
    run_ok(&["init"], &vault, &[]);
    let config_path = work.join("ssh_config");
    std::fs::write(
        &config_path,
        format!(
            "Host nas\n  HostName 127.0.0.1\n  Port {}\n  User backup\n  ProxyJump bastion\n\
             Host bastion\n  HostName 127.0.0.1\n  Port {}\n  User jumpuser\n",
            target.port(),
            jump.port()
        ),
    )
    .expect("write ssh config");
    let out = run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--sftp-config",
            config_path.to_str().expect("utf8"),
            "--sftp-host-alias",
            "nas",
            "--sftp-prefix",
            "slabs/",
            "--sftp-password-ref",
            &format!("env:{PASS_ENV}"),
            "--sftp-host-key-fingerprint",
            target.host_key_fingerprint(),
            "--sftp-retry-delay-ms",
            "0",
            "--json",
        ],
        &vault,
        &[(PASS_ENV, PASS_VALUE)],
    );
    let value = json_output(&out);
    let sftp = &value["providers"][0]["transport"]["sftp"];
    assert_eq!(sftp["host"], "127.0.0.1", "{value}");
    assert_eq!(sftp["port"].as_u64(), Some(target.port() as u64), "{value}");
    assert_eq!(sftp["username"], "backup", "{value}");
    assert_eq!(sftp["host_alias"], "nas", "{value}");
    assert!(
        sftp["config_ref"]
            .as_str()
            .unwrap_or("")
            .starts_with("file:"),
        "{value}"
    );
    assert_eq!(sftp["proxy_jump"], "bastion", "{value}");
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
        &[(PASS_ENV, PASS_VALUE)],
    ));
    assert_eq!(boot["bucket_created"], true, "{boot}");
    let tested = json_output(&run_ok(
        &["provider", "test", "--id", "b2", "--write-probe", "--json"],
        &vault,
        &[(PASS_ENV, PASS_VALUE)],
    ));
    assert_eq!(tested["ok"], true, "{tested}");
    assert!(
        jump.operation_count("DIRECT_TCPIP") >= 1,
        "config ProxyJump hop opened a direct-tcpip channel"
    );
    assert!(
        target.operation_count("OPEN") >= 1,
        "target handled the SFTP write probe"
    );
    assert_no_secret_leaked(&work, &String::from_utf8_lossy(&out.stdout));
}

#[test]
#[cfg(unix)]
fn cli_sftp_agent_flags_plumb_through() {
    use common::ssh_agent::ed25519_blob;
    use common::MockSshAgent;
    use ed25519_dalek::SigningKey;

    let work = workdir("agent");
    let _guard = BinGuard(work.clone());
    let root = work.join("remote");
    std::fs::create_dir_all(root.join("slabs")).expect("remote root");
    let signing = SigningKey::from_bytes(&[0x24; 32]);
    let config = MockSftpConfig {
        authorized_blobs: vec![ed25519_blob(&signing)],
        password_auth_enabled: false,
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root, config);
    let agent = MockSshAgent::start(signing, Vec::new());
    let vault = work.join("vault");
    run_ok(&["init"], &vault, &[]);
    let out = run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--sftp-host",
            "127.0.0.1",
            "--sftp-port",
            &mock.port().to_string(),
            "--sftp-username",
            "backup",
            "--sftp-prefix",
            "slabs/",
            "--sftp-agent",
            "--sftp-agent-socket",
            &agent.socket_path(),
            "--sftp-host-key-fingerprint",
            mock.host_key_fingerprint(),
            "--sftp-retry-delay-ms",
            "0",
            "--json",
        ],
        &vault,
        &[],
    );
    let value = json_output(&out);
    assert_eq!(
        value["providers"][0]["transport"]["sftp"]["agent"], true,
        "{value}"
    );
    assert_eq!(
        value["providers"][0]["transport"]["sftp"]["agent_socket"],
        agent.socket_path(),
        "{value}"
    );
    let tested = json_output(&run_ok(
        &["provider", "test", "--id", "b2", "--json"],
        &vault,
        &[],
    ));
    assert_eq!(tested["ok"], true, "{tested}");
    assert!(mock.auth_method_count("publickey") >= 1, "agent authed");
    assert!(agent.sign_count() >= 1, "agent signed");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_sftp_key_cert_ref_flag_and_config_certificate_file() {
    use base64::Engine as _;

    let work = workdir("keycert");
    let _guard = BinGuard(work.clone());
    let root = work.join("remote");
    std::fs::create_dir_all(root.join("slabs")).expect("remote root");
    let key_pem = include_str!("../../limnium-core/tests/fixtures/ssh/id_ed25519_test");
    let key_pub = include_str!("../../limnium-core/tests/fixtures/ssh/id_ed25519_test.pub");
    let encoded = key_pub.split_whitespace().nth(1).expect("pub blob");
    let pub_blob = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("pub blob base64");
    let public: [u8; 32] = pub_blob[pub_blob.len() - 32..]
        .try_into()
        .expect("ed25519 public key");
    let cert_blob = common::mock_user_certificate_blob(&public, "backup", 0, u64::MAX);
    let config = MockSftpConfig {
        authorized_blobs: vec![cert_blob.clone()],
        password_auth_enabled: false,
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root, config);
    let key_path = work.join("id_ed25519_test");
    std::fs::write(&key_path, key_pem).expect("write key");
    let cert_path = work.join("id_ed25519_test-cert.pub");
    std::fs::write(
        &cert_path,
        format!(
            "ssh-ed25519-cert-v01@openssh.com {}\n",
            base64::engine::general_purpose::STANDARD.encode(&cert_blob)
        ),
    )
    .expect("write cert");
    let vault = work.join("vault");
    run_ok(&["init"], &vault, &[]);

    let key_ref = format!("file:{}", key_path.display());
    let cert_ref = format!("file:{}", cert_path.display());
    let out = run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--sftp-host",
            "127.0.0.1",
            "--sftp-port",
            &mock.port().to_string(),
            "--sftp-username",
            "backup",
            "--sftp-prefix",
            "slabs/",
            "--sftp-key-ref",
            &key_ref,
            "--sftp-key-cert-ref",
            &cert_ref,
            "--sftp-host-key-fingerprint",
            mock.host_key_fingerprint(),
            "--sftp-retry-delay-ms",
            "0",
            "--json",
        ],
        &vault,
        &[],
    );
    let value = json_output(&out);
    assert_eq!(
        value["providers"][0]["transport"]["sftp"]["key_cert_ref"].as_str(),
        Some(cert_ref.as_str()),
        "{value}"
    );
    let tested = json_output(&run_ok(
        &["provider", "test", "--id", "b2", "--write-probe", "--json"],
        &vault,
        &[],
    ));
    assert_eq!(tested["ok"], true, "{tested}");
    assert!(
        mock.auth_algorithm_count("ssh-ed25519-cert-v01@openssh.com") >= 1,
        "CLI presented the user certificate"
    );

    // CertificateFile from an ssh_config alias plumbs into key_cert_ref.
    let ssh_config = work.join("ssh_config");
    std::fs::write(
        &ssh_config,
        format!(
            "Host nas\n  HostName 127.0.0.1\n  Port {}\n  User backup\n  IdentityFile {}\n  CertificateFile {}\n",
            mock.port(),
            key_path.display(),
            cert_path.display()
        ),
    )
    .expect("write ssh config");
    let cfg_out = run_ok(
        &[
            "provider",
            "add",
            "--id",
            "r2",
            "--sftp-config",
            ssh_config.to_str().expect("utf8"),
            "--sftp-host-alias",
            "nas",
            "--sftp-prefix",
            "slabs/",
            "--sftp-host-key-fingerprint",
            mock.host_key_fingerprint(),
            "--sftp-retry-delay-ms",
            "0",
            "--json",
        ],
        &vault,
        &[],
    );
    let cfg_value = json_output(&cfg_out);
    let sftp = &cfg_value["providers"][1]["transport"]["sftp"];
    assert_eq!(sftp["username"], "backup", "{cfg_value}");
    assert_eq!(
        sftp["key_ref"].as_str(),
        Some(key_ref.as_str()),
        "{cfg_value}"
    );
    assert_eq!(
        sftp["key_cert_ref"].as_str(),
        Some(cert_ref.as_str()),
        "{cfg_value}"
    );
    let tested_cfg = json_output(&run_ok(
        &["provider", "test", "--id", "r2", "--json"],
        &vault,
        &[],
    ));
    assert_eq!(tested_cfg["ok"], true, "{tested_cfg}");
    assert!(
        mock.auth_algorithm_count("ssh-ed25519-cert-v01@openssh.com") >= 2,
        "config CertificateFile authenticated with the certificate"
    );
}
