//! CLI/daemon consumer OAuth provider tests (#105): OAuth helper token
//! file handling, Dropbox/Google Drive/OneDrive add + test + bootstrap +
//! sync + restore, credential redaction, and daemon IPC parity.

#![allow(clippy::too_many_lines)]

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[cfg(unix)]
use common::MockOneDrive;
use common::{MockDropbox, MockGdrive, MockOAuth};
use limnium_core::oauth::{save_token_file, OAuthToken};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("limnium-cp-{}-{name}-{n}", std::process::id()));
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

fn run_cli(args: &[&str], vault: &Path) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.args(args).env("LIMNIUM_VAULT", vault);
    cmd.output().expect("spawn limnium")
}

fn run_ok(args: &[&str], vault: &Path) -> Output {
    let out = run_cli(args, vault);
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

fn write_token(path: &Path, access: &str, refresh: &str) {
    let token = OAuthToken {
        access_token: access.to_string(),
        refresh_token: Some(refresh.to_string()),
        expires_at_ms: limnium_core::now_ms() + 3_600_000,
        token_type: Some("Bearer".to_string()),
    };
    save_token_file(path, &token).expect("save token file");
}

fn assert_no_secret_leaked(work: &Path, stdout: &str, secrets: &[&str]) {
    for secret in secrets {
        assert!(!stdout.contains(secret), "stdout leaked {secret}: {stdout}");
        for file in ["providers.json", "daemon.json", "provider-usage.json"] {
            let path = work.join("vault").join(file);
            if path.exists() {
                let text = std::fs::read_to_string(&path).expect("read config");
                assert!(!text.contains(secret), "{file} leaked {secret}: {text}");
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_oauth_device_flow_and_google_drive_add_test() {
    let work = workdir("gdrive");
    let _guard = BinGuard(work.clone());
    let oauth = MockOAuth::start();
    let drive = MockGdrive::start();
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), payload(200_000, 3)).expect("write");
    run_ok(&["init"], &vault);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
    );

    // Device-code flow prints URL/code on stderr, writes a 0600 token
    // file, and prints only non-secret metadata.
    let token_path = work.join("gdrive.token.json");
    let token_ref = format!("file:{}", token_path.display());
    let out = run_ok(
        &[
            "--json",
            "provider",
            "oauth",
            "google-drive",
            "--client-id",
            "cli-client",
            "--token-file",
            token_path.to_str().expect("utf8"),
            "--flow",
            "device-code",
            "--token-url",
            &oauth.token_url(),
            "--device-url",
            &oauth.device_url(),
            "--max-wait-secs",
            "5",
        ],
        &vault,
    );
    let report = json_output(&out);
    assert_eq!(report["provider"], "google-drive", "{report}");
    assert_eq!(report["flow"], "device-code", "{report}");
    assert_eq!(report["token_ref"], token_ref, "{report}");
    assert_eq!(report["has_refresh_token"], true, "{report}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("access-1"), "{stdout}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ABCD-1234"), "{stderr}");
    assert!(!stderr.contains("access-1"), "{stderr}");
    assert!(token_path.is_file(), "token file written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&token_path)
            .expect("token meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "token file is 0600");
    }
    // The token file holds the issued token and is not in providers.json.
    let stored = limnium_core::oauth::load_token_file(&token_path).expect("token file");
    assert_eq!(stored.access_token, "access-1");
    assert_eq!(stored.refresh_token.as_deref(), Some("refresh-1"));

    // Mock Drive accepts the issued token.
    drive.require_token("access-1");
    let added = json_output(&run_ok(
        &[
            "--json",
            "provider",
            "add",
            "--id",
            "r2",
            "--google-drive-token-ref",
            &token_ref,
            "--oauth-client-id",
            "cli-client",
            "--oauth-prefix",
            "limnium/slabs/",
            "--google-drive-base",
            &drive.drive_base(),
            "--google-drive-upload-base",
            &drive.upload_base(),
            "--oauth-token-url",
            &oauth.token_url(),
        ],
        &vault,
    ));
    assert_eq!(added["providers"][0]["id"], "r2", "{added}");
    assert_eq!(
        added["providers"][0]["transport"]["google-drive"]["prefix"], "limnium/slabs/",
        "{added}"
    );
    let providers_text =
        std::fs::read_to_string(vault.join("providers.json")).expect("providers.json");
    assert!(
        providers_text.contains("\"google-drive\""),
        "{providers_text}"
    );
    assert!(!providers_text.contains("access-1"), "{providers_text}");
    assert!(!providers_text.contains("refresh-1"), "{providers_text}");

    let tested = json_output(&run_ok(
        &["--json", "provider", "test", "--id", "r2", "--write-probe"],
        &vault,
    ));
    assert_eq!(tested["ok"], true, "{tested}");
    assert_eq!(tested["transport"], "google-drive", "{tested}");
    assert!(
        !drive
            .object_names()
            .iter()
            .any(|name| name.contains(".limnium-probe-")),
        "probe cleaned up"
    );

    let synced = json_output(&run_ok(
        &["--json", "provider", "sync", "--providers", "r2"],
        &vault,
    ));
    assert_eq!(synced["complete"], true, "{synced}");
    assert!(synced["replicas_written"].as_u64().unwrap_or(0) >= 1);
    assert!(
        drive
            .object_names()
            .iter()
            .any(|name| name.starts_with("limnium/slabs/")),
        "{:?}",
        drive.object_names()
    );

    let listed = json_output(&run_ok(&["--json", "provider", "list"], &vault));
    assert_eq!(
        listed["providers"][0]["transport"]["google-drive"]["drive_base"],
        drive.drive_base(),
        "{listed}"
    );
    let human = String::from_utf8_lossy(&run_ok(&["provider", "list"], &vault).stdout).into_owned();
    assert!(human.contains("google-drive "), "{human}");
    assert_no_secret_leaked(
        &work,
        &format!("{stdout}{stderr}{human}"),
        &["access-1", "refresh-1"],
    );

    // Dropbox rejects device-code flows with an actionable error.
    let out = run_cli(
        &[
            "provider",
            "oauth",
            "dropbox",
            "--client-id",
            "cli-client",
            "--token-file",
            work.join("dbx.token.json").to_str().expect("utf8"),
            "--flow",
            "device-code",
        ],
        &vault,
    );
    assert!(!out.status.success(), "dropbox device flow refused");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(combined.contains("loopback"), "{combined}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_dropbox_add_bootstrap_sync_restore_and_redacts() {
    let work = workdir("dropbox");
    let _guard = BinGuard(work.clone());
    let oauth = MockOAuth::start();
    let mock = MockDropbox::start();
    mock.require_token("dropbox-access-1");
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = payload(400_000, 5);
    std::fs::write(src.join("data.bin"), &original).expect("write");
    run_ok(&["init"], &vault);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
    );

    let token_path = work.join("dbx.token.json");
    write_token(&token_path, "dropbox-access-1", "dropbox-refresh-1");
    let token_ref = format!("file:{}", token_path.display());
    let added = json_output(&run_ok(
        &[
            "--json",
            "provider",
            "add",
            "--id",
            "b2",
            "--dropbox-token-ref",
            &token_ref,
            "--oauth-client-id",
            "cli-client",
            "--oauth-prefix",
            "limnium/slabs/",
            "--dropbox-api-base",
            mock.endpoint(),
            "--dropbox-content-base",
            mock.endpoint(),
            "--oauth-token-url",
            &oauth.token_url(),
        ],
        &vault,
    ));
    assert_eq!(added["providers"][0]["id"], "b2", "{added}");
    assert_eq!(
        added["providers"][0]["transport"]["dropbox"]["token_ref"], token_ref,
        "{added}"
    );

    // Bootstrap without --create-bucket reports the missing folder; with
    // it the folder is created.
    let out = run_cli(&["provider", "bootstrap", "--id", "b2"], &vault);
    assert!(!out.status.success(), "missing folder must fail bootstrap");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(combined.contains("does not exist"), "{combined}");
    let boot = json_output(&run_ok(
        &[
            "--json",
            "provider",
            "bootstrap",
            "--id",
            "b2",
            "--create-bucket",
        ],
        &vault,
    ));
    assert_eq!(boot["bucket_created"], true, "{boot}");

    let tested = json_output(&run_ok(
        &["--json", "provider", "test", "--id", "b2", "--write-probe"],
        &vault,
    ));
    assert_eq!(tested["ok"], true, "{tested}");
    assert_eq!(tested["transport"], "dropbox", "{tested}");
    assert!(
        !mock
            .object_paths()
            .iter()
            .any(|path| path.contains(".limnium-probe-")),
        "probe cleaned up"
    );

    // Dry-run performs zero network requests.
    mock.reset_requests();
    let dry = json_output(&run_ok(
        &[
            "--json",
            "provider",
            "sync",
            "--providers",
            "b2",
            "--dry-run",
        ],
        &vault,
    ));
    assert_eq!(dry["dry_run"], true, "{dry}");
    assert!(dry["replicas_planned"].as_u64().unwrap_or(0) >= 1);
    assert!(mock.requests().is_empty(), "dry-run made network calls");

    let synced = json_output(&run_ok(
        &["--json", "provider", "sync", "--providers", "b2"],
        &vault,
    ));
    assert_eq!(synced["complete"], true, "{synced}");
    assert!(synced["replicas_written"].as_u64().unwrap_or(0) >= 1);
    assert!(
        mock.object_paths()
            .iter()
            .any(|path| path.starts_with("/limnium/slabs/")),
        "{:?}",
        mock.object_paths()
    );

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
    );
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored data.bin"),
        original
    );
    assert!(
        mock.requests()
            .iter()
            .any(|request| request.path == "/2/files/download"),
        "restore read slab bytes from Dropbox"
    );

    let listed = json_output(&run_ok(&["--json", "provider", "list"], &vault));
    assert_eq!(
        listed["providers"][0]["transport"]["dropbox"]["prefix"], "limnium/slabs/",
        "{listed}"
    );
    let human = String::from_utf8_lossy(&run_ok(&["provider", "list"], &vault).stdout).into_owned();
    assert!(human.contains("dropbox "), "{human}");
    assert_no_secret_leaked(
        &work,
        &format!("{combined}{human}"),
        &["dropbox-access-1", "dropbox-refresh-1"],
    );
    let removed = json_output(&run_ok(
        &["--json", "provider", "remove", "--id", "b2"],
        &vault,
    ));
    assert!(
        removed["providers"].as_array().is_some_and(Vec::is_empty),
        "{removed}"
    );
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn daemon_ipc_supports_onedrive_provider() {
    use std::time::{Duration, Instant};

    let work = workdir("onedrive");
    let _guard = BinGuard(work.clone());
    let oauth = MockOAuth::start();
    let mock = MockOneDrive::start();
    mock.require_token("graph-access-1");
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = payload(300_000, 7);
    std::fs::write(src.join("data.bin"), &original).expect("write");
    run_ok(&["init"], &vault);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
    );

    let token_path = work.join("od.token.json");
    write_token(&token_path, "graph-access-1", "graph-refresh-1");
    let token_ref = format!("file:{}", token_path.display());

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

    // ProviderSet over IPC with a OneDrive transport (request shape
    // carries the OAuth token reference only).
    let mut transport = limnium_core::onedrive::OneDriveTransport::new(&token_ref, "cli-client");
    transport.prefix = "limnium/slabs/".to_string();
    transport.graph_base = mock.graph_base();
    transport.token_url = oauth.token_url();
    transport.retry_delay_ms = 0;
    let endpoint = limnium_core::provider_route::ProviderEndpoint {
        id: "wasabi".to_string(),
        transport: limnium_core::provider_route::ProviderTransport::OneDrive(transport),
        latency_ms: 0,
        storage_class: None,
    };
    let set = call(&limnium_cli::ipc::Request::ProviderSet {
        endpoint: Box::new(endpoint),
        allow_archive: false,
    });
    assert!(set.ok, "{set:?}");
    assert!(set.result.expect("set")["providers"][0]["transport"]
        .get("onedrive")
        .is_some());

    // ProviderBootstrap with create_bucket creates the prefix folder.
    let boot = call(&limnium_cli::ipc::Request::ProviderBootstrap {
        id: "wasabi".to_string(),
        create_bucket: true,
    });
    assert!(boot.ok, "{boot:?}");
    assert_eq!(boot.result.expect("bootstrap")["bucket_created"], true);

    let tested = call(&limnium_cli::ipc::Request::ProviderTest {
        id: "wasabi".to_string(),
        write_probe: true,
    });
    assert!(tested.ok, "{tested:?}");
    assert_eq!(tested.result.expect("test")["transport"], "onedrive");

    // Dry-run CloudSync over IPC touches nothing.
    mock.reset_requests();
    let dry = call(&limnium_cli::ipc::Request::CloudSync {
        providers: vec!["wasabi".to_string()],
        dry_run: true,
        resume: Some(true),
        allow_archive: false,
        max_objects: None,
    });
    assert!(dry.ok, "{dry:?}");
    assert_eq!(dry.result.expect("dry")["dry_run"], true);
    assert!(mock.requests().is_empty(), "ipc dry-run made network calls");

    // Real sync through the daemon uploads the slabs.
    let synced = call(&limnium_cli::ipc::Request::CloudSync {
        providers: vec!["wasabi".to_string()],
        dry_run: false,
        resume: Some(true),
        allow_archive: false,
        max_objects: None,
    });
    assert!(synced.ok, "{synced:?}");
    let report = synced.result.expect("sync");
    assert_eq!(report["complete"], true, "{report}");
    assert!(
        mock.object_paths()
            .iter()
            .any(|path| path.starts_with("limnium/slabs/")),
        "{:?}",
        mock.object_paths()
    );

    // CLI `--daemon provider ...` parity.
    let cli_test = json_output(&run_ok(
        &["--daemon", "--json", "provider", "test", "--id", "wasabi"],
        &vault,
    ));
    assert_eq!(cli_test["ok"], true, "{cli_test}");
    assert_eq!(cli_test["transport"], "onedrive", "{cli_test}");
    let cli_list = json_output(&run_ok(&["--daemon", "--json", "provider", "list"], &vault));
    assert_eq!(
        cli_list["providers"][0]["transport"]["onedrive"]["prefix"], "limnium/slabs/",
        "{cli_list}"
    );
    let cli_add = json_output(&run_ok(
        &[
            "--daemon",
            "--json",
            "provider",
            "add",
            "--id",
            "b2",
            "--onedrive-token-ref",
            &token_ref,
            "--oauth-client-id",
            "cli-client",
            "--oauth-prefix",
            "other/",
            "--onedrive-graph-base",
            &mock.graph_base(),
            "--oauth-token-url",
            &oauth.token_url(),
        ],
        &vault,
    ));
    assert!(
        cli_add["providers"]
            .as_array()
            .is_some_and(|providers| providers.iter().any(|row| row["id"] == "b2")),
        "{cli_add}"
    );

    // `--daemon provider oauth` has no daemon endpoint.
    let out = run_cli(
        &[
            "--daemon",
            "provider",
            "oauth",
            "onedrive",
            "--client-id",
            "cli-client",
        ],
        &vault,
    );
    assert!(!out.status.success(), "oauth over daemon refused");

    let listed = call(&limnium_cli::ipc::Request::ProviderList);
    assert!(listed.ok, "{listed:?}");
    assert!(!listed
        .result
        .expect("list")
        .to_string()
        .contains("graph-access-1"));

    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(30);
    while socket.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait();

    // Restore is served through the OneDrive replica after the daemon
    // releases the vault lock.
    mock.reset_requests();
    let restored = json_output(&run_ok(
        &[
            "--json",
            "restore",
            "1",
            "--to",
            work.join("restored").to_str().expect("utf8"),
            "--overwrite",
        ],
        &vault,
    ));
    assert!(restored.is_object(), "{restored}");
    assert_eq!(
        std::fs::read(work.join("restored").join("data.bin")).expect("restored data"),
        original
    );
    assert!(
        mock.requests()
            .iter()
            .any(|request| request.method == "GET" && request.path.ends_with(":/content")),
        "restore read slab bytes from OneDrive"
    );
    assert_no_secret_leaked(
        &work,
        &format!("{cli_test}{cli_list}{cli_add}"),
        &["graph-access-1", "graph-refresh-1"],
    );
}
