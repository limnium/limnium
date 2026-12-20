//! CLI/daemon SMB provider tests (wave 19): add/setup/test/bootstrap/
//! sync/list/restore through the loopback mock SMB2 server,
//! credential-reference redaction, daemon IPC provider requests, and
//! CLI `--daemon` parity.

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::{MockSmb, MockSmbConfig};

const PASS_ENV: &str = "LIMNIUM_CLI_TEST_SMB_PASS";
const PASS_VALUE: &str = "cli-smb-secret-value";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Short paths keep the daemon's Unix socket path under SUN_LEN.
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("limnium-smbc-{}-{name}-{n}", std::process::id()));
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

fn smb_mock(domain: &str) -> MockSmb {
    std::env::set_var(PASS_ENV, PASS_VALUE);
    MockSmb::start_with(MockSmbConfig {
        password: PASS_VALUE.to_string(),
        domain: domain.to_string(),
        ..MockSmbConfig::default()
    })
}

fn remote_slab_files(mock: &MockSmb, dir: &str) -> Vec<String> {
    mock.file_names(dir)
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_smb_provider_setup_syncs_restores_and_redacts() {
    let work = workdir("setup");
    let _guard = BinGuard(work.clone());
    let mock = smb_mock("CORP");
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
    let port = mock.port().to_string();
    let envs = [(PASS_ENV, PASS_VALUE)];
    let out = run_ok(
        &[
            "provider",
            "setup",
            "--id",
            "b2",
            "--smb-host",
            "127.0.0.1",
            "--smb-port",
            &port,
            "--smb-share",
            "backups",
            "--smb-username",
            "backup",
            "--smb-domain",
            "CORP",
            "--smb-prefix",
            "limnium/slabs",
            "--smb-password-ref",
            &format!("env:{PASS_ENV}"),
            "--smb-max-attempts",
            "2",
            "--smb-retry-delay-ms",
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
    let smb = &value["provider"]["transport"]["smb"];
    assert_eq!(smb["host"], "127.0.0.1", "{value}");
    assert_eq!(smb["port"].as_u64(), Some(mock.port() as u64), "{value}");
    assert_eq!(smb["share"], "backups", "{value}");
    assert_eq!(smb["username"], "backup", "{value}");
    assert_eq!(smb["domain"], "CORP", "{value}");
    assert_eq!(smb["prefix"], "limnium/slabs", "{value}");
    assert_eq!(smb["password_ref"], format!("env:{PASS_ENV}"), "{value}");
    assert_eq!(smb["require_signing"], true, "{value}");
    assert_eq!(smb["require_encryption"], false, "{value}");
    assert_eq!(value["bootstrap"]["transport"], "smb", "{value}");
    assert_eq!(value["bootstrap"]["bucket_created"], true, "{value}");
    assert_eq!(value["bootstrap"]["layout_ok"], true, "{value}");
    assert_eq!(value["test"]["transport"], "smb", "{value}");
    assert_eq!(value["test"]["ok"], true, "{value}");
    assert_eq!(value["sync"]["complete"], true, "{value}");
    let written = value["sync"]["replicas_written"].as_u64().expect("written");
    assert!(written >= 1, "{value}");
    assert_eq!(value["scheduled"], true, "{value}");
    assert_no_secret_leaked(&work, &String::from_utf8_lossy(&out.stdout));
    let providers_text =
        std::fs::read_to_string(vault.join("providers.json")).expect("providers.json");
    assert!(providers_text.contains(PASS_ENV), "{providers_text}");
    assert!(providers_text.contains("\"smb\""), "{providers_text}");
    assert!(!providers_text.contains(PASS_VALUE), "{providers_text}");
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon["cloud_sync"]["enabled"], true, "{daemon}");
    assert_eq!(daemon["cloud_sync"]["providers"][0], "b2", "{daemon}");

    // Only slab objects landed under the SMB prefix.
    let files = remote_slab_files(&mock, "limnium/slabs");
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

    // Provider list shows the SMB endpoint and upload counters.
    let listed = json_output(&run_ok(&["provider", "list", "--json"], &vault, &envs));
    let list_text = listed.to_string();
    assert!(!list_text.contains(PASS_VALUE), "{list_text}");
    assert_eq!(
        listed["providers"][0]["transport"]["smb"]["host"],
        "127.0.0.1"
    );
    assert_eq!(
        listed["providers"][0]["transport"]["smb"]["share"],
        "backups"
    );
    assert_eq!(
        listed["stats"]["b2"]["objects_written"], written,
        "{listed}"
    );
    let human =
        String::from_utf8_lossy(&run_ok(&["provider", "list"], &vault, &envs).stdout).into_owned();
    assert!(human.contains("smb "), "{human}");
    assert!(human.contains("share backups"), "{human}");
    assert!(human.contains("limnium/slabs"), "{human}");

    // Restore is served by the SMB replica and is byte-exact.
    let before_reads = mock
        .requests()
        .iter()
        .filter(|request| request.as_str() == "Read")
        .count();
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
    let after_reads = mock
        .requests()
        .iter()
        .filter(|request| request.as_str() == "Read")
        .count();
    assert!(
        after_reads > before_reads,
        "restore read slab bytes over SMB"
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
fn cli_smb_add_bootstrap_dry_run_and_sync() {
    let work = workdir("addflow");
    let _guard = BinGuard(work.clone());
    let mock = smb_mock("");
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
    let port = mock.port().to_string();
    let envs = [(PASS_ENV, PASS_VALUE)];

    // `provider add` records the endpoint + credential reference and makes
    // zero network calls.
    let added = json_output(&run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--smb-host",
            "127.0.0.1",
            "--smb-port",
            &port,
            "--smb-share",
            "backups",
            "--smb-username",
            "backup",
            "--smb-prefix",
            "limnium/slabs",
            "--smb-password-ref",
            &format!("env:{PASS_ENV}"),
            "--json",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(added["providers"][0]["id"], "b2");
    assert_eq!(
        added["providers"][0]["transport"]["smb"]["username"],
        "backup"
    );
    assert_eq!(
        added["providers"][0]["transport"]["smb"]["require_signing"],
        true
    );
    assert!(
        mock.requests().is_empty(),
        "add must not contact the network"
    );

    // Missing prefix: bootstrap refuses without --create-bucket, then
    // creates the directory tree with the flag.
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
    assert_eq!(boot["transport"], "smb", "{boot}");
    assert!(
        mock.has_dir("limnium/slabs"),
        "bootstrap created remote dir"
    );

    // Connection test with write probe; probe cleaned up.
    let test = json_output(&run_ok(
        &["provider", "test", "--id", "b2", "--write-probe", "--json"],
        &vault,
        &envs,
    ));
    assert_eq!(test["ok"], true, "{test}");
    assert_eq!(test["transport"], "smb", "{test}");
    assert!(
        remote_slab_files(&mock, "limnium/slabs").is_empty(),
        "probe cleaned up"
    );

    // Dry-run: cost preview, zero new requests, zero uploads.
    let before = mock.requests().len();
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
    assert_eq!(
        mock.requests().len(),
        before,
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
    assert_eq!(
        remote_slab_files(&mock, "limnium/slabs").len() as u64,
        slabs
    );
    let again = json_output(&run_ok(
        &["provider", "sync", "--providers", "b2", "--json"],
        &vault,
        &envs,
    ));
    assert_eq!(again["replicas_planned"], 0, "{again}");
    assert_eq!(again["replicas_written"], 0, "{again}");

    // Require-encryption / signing toggles are stored as configured (no
    // network contact on add).
    let flagged = json_output(&run_ok(
        &[
            "provider",
            "add",
            "--id",
            "r2",
            "--smb-host",
            "127.0.0.1",
            "--smb-port",
            &port,
            "--smb-share",
            "backups",
            "--smb-username",
            "backup",
            "--smb-prefix",
            "limnium/slabs",
            "--smb-password-ref",
            &format!("env:{PASS_ENV}"),
            "--smb-require-signing",
            "false",
            "--smb-require-encryption",
            "--json",
        ],
        &vault,
        &envs,
    ));
    let r2 = &flagged["providers"][1]["transport"]["smb"];
    assert_eq!(r2["require_signing"], false, "{flagged}");
    assert_eq!(r2["require_encryption"], true, "{flagged}");
    assert_no_secret_leaked(&work, "");
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn daemon_ipc_provider_requests_and_cli_daemon_parity_over_smb() {
    use std::time::{Duration, Instant};

    let work = workdir("daemonipc");
    let _guard = BinGuard(work.clone());
    let mock = smb_mock("");
    mock.seed_dir("limnium/slabs");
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
    let port = mock.port().to_string();
    let envs = [(PASS_ENV, PASS_VALUE)];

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

    // `limnium --daemon provider add` sends the SMB fields over IPC.
    let added = json_output(&run_ok(
        &[
            "--daemon",
            "--json",
            "provider",
            "add",
            "--id",
            "b2",
            "--smb-host",
            "127.0.0.1",
            "--smb-port",
            &port,
            "--smb-share",
            "backups",
            "--smb-username",
            "backup",
            "--smb-prefix",
            "limnium/slabs",
            "--smb-password-ref",
            &format!("env:{PASS_ENV}"),
            "--smb-max-attempts",
            "2",
            "--smb-retry-delay-ms",
            "0",
        ],
        &vault,
        &envs,
    ));
    assert_eq!(
        added["providers"][0]["transport"]["smb"]["share"], "backups",
        "{added}"
    );
    assert_eq!(
        added["providers"][0]["transport"]["smb"]["password_ref"],
        format!("env:{PASS_ENV}"),
        "{added}"
    );

    let listed =
        limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::ProviderList).expect("ipc call");
    assert!(listed.ok, "{listed:?}");
    let result = listed.result.expect("list result");
    assert_eq!(result["providers"][0]["id"], "b2", "{result}");
    assert_eq!(
        result["providers"][0]["transport"]["smb"]["username"], "backup",
        "{result}"
    );
    assert!(!result.to_string().contains(PASS_VALUE));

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
    assert_eq!(cli_test["transport"], "smb", "{cli_test}");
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
        !remote_slab_files(&mock, "limnium/slabs").is_empty(),
        "slabs uploaded over IPC"
    );
    drop(child);
    assert_no_secret_leaked(&work, "");
}
