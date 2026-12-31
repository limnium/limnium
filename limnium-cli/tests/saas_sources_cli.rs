//! CLI tests for `SaaS` backup sources (#219): `limnium source
//! add/list/status/sync/remove` against local Google Workspace and
//! Microsoft 365 mock servers, restore of synced files, delta sync with
//! tombstones, and credential-reference validation.

#![allow(clippy::too_many_lines)]

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::{MockGoogleWorkspace, MockMicrosoft365, MockOAuth, MockSalesforce};
use limnium_core::oauth::{save_token_file, token_file_ref, OAuthToken};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = if cfg!(unix) {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!(
        "limnium-saas-cli-{}-{name}-{n}",
        std::process::id()
    ));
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

fn write_token(path: &Path, access: &str, refresh: &str) -> String {
    let token = OAuthToken {
        access_token: access.to_string(),
        refresh_token: Some(refresh.to_string()),
        expires_at_ms: limnium_core::now_ms() + 3_600_000,
        token_type: Some("Bearer".to_string()),
    };
    save_token_file(path, &token).expect("save token file");
    token_file_ref(path).expect("token ref")
}

#[test]
fn cli_source_google_sync_delta_restore_and_remove() {
    let work = workdir("google");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init"], &vault);

    let mock = MockGoogleWorkspace::start();
    mock.require_token("drive-token");
    let token_ref = write_token(
        &work.join("google.token.json"),
        "drive-token",
        "refresh-cli",
    );

    let added = json_output(&run_ok(
        &[
            "--json",
            "source",
            "add",
            "--id",
            "g",
            "--kind",
            "google-workspace",
            "--services",
            "drive",
            "--token-ref",
            &token_ref,
            "--client-id",
            "cli-client",
            "--drive-base",
            &mock.drive_base(),
            "--gmail-base",
            &mock.gmail_base(),
            "--calendar-base",
            &mock.calendar_base(),
            "--retry-delay-ms",
            "0",
            "--timeout-secs",
            "5",
        ],
        &vault,
    ));
    assert_eq!(added["sources"][0]["id"], "g", "{added}");
    assert_eq!(added["sources"][0]["kind"], "google-workspace", "{added}");
    assert_eq!(
        added["sources"][0]["services"],
        serde_json::json!(["drive"])
    );
    let config_text = std::fs::read_to_string(vault.join("sources.json")).expect("sources.json");
    assert!(
        !config_text.contains("drive-token"),
        "raw token not persisted"
    );
    assert!(config_text.contains("file:"), "token reference persisted");

    let listed = json_output(&run_ok(&["--json", "source", "list"], &vault));
    assert_eq!(listed["sources"].as_array().expect("sources").len(), 1);
    assert_eq!(listed["sources"][0]["id"], "g");

    let notes_id = mock.put_drive_file("notes.txt", b"cli drive bytes");
    let doc_id = mock.put_drive_document("Doc", b"PK-cli-docx");

    let first = json_output(&run_ok(&["--json", "source", "sync", "--id", "g"], &vault));
    assert_eq!(first["source"], "g", "{first}");
    assert_eq!(first["snapshot"]["seq"], 1, "{first}");
    assert_eq!(first["tag"], "source:g", "{first}");
    let restored = work.join("restored-1");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            restored.to_str().expect("utf8"),
            "--overwrite",
        ],
        &vault,
    );
    assert_eq!(
        std::fs::read(restored.join("drive/notes.txt")).expect("restored notes"),
        b"cli drive bytes"
    );
    assert_eq!(
        std::fs::read(restored.join("drive/Doc.docx")).expect("restored doc"),
        b"PK-cli-docx"
    );

    // Delta: update, delete, add; tombstone reported and restored tree
    // reflects the deletion.
    mock.update_drive_file(&notes_id, b"cli drive bytes v2");
    mock.delete_drive_file(&doc_id);
    mock.put_drive_file("fresh.txt", b"fresh");
    let second = json_output(&run_ok(&["--json", "source", "sync", "--id", "g"], &vault));
    assert_eq!(second["snapshot"]["seq"], 2, "{second}");
    assert!(
        second["tombstones"]
            .as_array()
            .expect("tombstones")
            .iter()
            .any(|t| t["path"] == "drive/Doc.docx"),
        "{second}"
    );
    let restored2 = work.join("restored-2");
    run_ok(
        &[
            "restore",
            "2",
            "--to",
            restored2.to_str().expect("utf8"),
            "--overwrite",
        ],
        &vault,
    );
    assert_eq!(
        std::fs::read(restored2.join("drive/notes.txt")).expect("updated notes"),
        b"cli drive bytes v2"
    );
    assert!(!restored2.join("drive/Doc.docx").exists());
    assert_eq!(
        std::fs::read(restored2.join("drive/fresh.txt")).expect("fresh"),
        b"fresh"
    );

    let status = json_output(&run_ok(
        &["--json", "source", "status", "--id", "g"],
        &vault,
    ));
    assert_eq!(status.as_array().expect("status array").len(), 1);
    assert!(status[0]["state"]["last_sync_ms"].as_u64().is_some());

    let removed = json_output(&run_ok(
        &["--json", "source", "remove", "--id", "g"],
        &vault,
    ));
    assert_eq!(removed["sources"], serde_json::json!([]));
}

#[test]
fn cli_source_microsoft_sync_and_nextcloud_credential_validation() {
    let work = workdir("microsoft");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init"], &vault);

    let mock = MockMicrosoft365::start();
    mock.require_token("graph-token");
    let token_ref = write_token(&work.join("ms.token.json"), "graph-token", "refresh-ms-cli");
    mock.put_onedrive_file("slides.pptx", "Deck", b"PK-pptx");
    mock.put_outlook_message("msg-1", "inbox", b"Subject: Hi\r\n\r\nhi\r\n", "Hi");

    run_ok(
        &[
            "--json",
            "source",
            "add",
            "--id",
            "m",
            "--kind",
            "microsoft-365",
            "--token-ref",
            &token_ref,
            "--client-id",
            "ms-cli",
            "--graph-base",
            &mock.graph_base(),
            "--retry-delay-ms",
            "0",
            "--timeout-secs",
            "5",
        ],
        &vault,
    );
    let synced = json_output(&run_ok(&["--json", "source", "sync", "--id", "m"], &vault));
    assert_eq!(synced["source"], "m", "{synced}");
    assert_eq!(synced["snapshot"]["seq"], 1, "{synced}");
    let restored = work.join("restored");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            restored.to_str().expect("utf8"),
            "--overwrite",
        ],
        &vault,
    );
    assert_eq!(
        std::fs::read(restored.join("onedrive/Deck/slides.pptx")).expect("slides"),
        b"PK-pptx"
    );
    assert_eq!(
        std::fs::read(restored.join("outlook/inbox/msg-1.eml")).expect("eml"),
        b"Subject: Hi\r\n\r\nhi\r\n"
    );

    // Nextcloud app passwords must be keychain references.
    let out = run_cli(
        &[
            "source",
            "add",
            "--id",
            "nc",
            "--kind",
            "nextcloud",
            "--endpoint",
            "https://cloud.example.com",
            "--username",
            "alice",
            "--app-password-ref",
            "env:NEXTCLOUD_PASSWORD",
        ],
        &vault,
    );
    assert!(!out.status.success(), "env app password refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("keychain:SERVICE/ACCOUNT"), "{stderr}");

    // Raw OAuth tokens are refused without echoing the value.
    let out = run_cli(
        &[
            "source",
            "add",
            "--id",
            "bad",
            "--kind",
            "google-workspace",
            "--token-ref",
            "ya29.super-secret-raw-token",
            "--client-id",
            "c",
        ],
        &vault,
    );
    assert!(!out.status.success(), "raw token refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("file:PATH"), "{stderr}");
    assert!(!stderr.contains("super-secret-raw-token"), "{stderr}");

    // Valid keychain reference is accepted (not resolved until sync).
    let added = json_output(&run_ok(
        &[
            "--json",
            "source",
            "add",
            "--id",
            "nc",
            "--kind",
            "nextcloud",
            "--endpoint",
            "https://cloud.example.com",
            "--username",
            "alice",
            "--app-password-ref",
            "keychain:limnium-source/nextcloud",
            "--remote-path",
            "Photos",
            "--chunk-bytes",
            "4096",
        ],
        &vault,
    ));
    let nc = added["sources"]
        .as_array()
        .expect("sources array")
        .iter()
        .find(|source| source["id"] == "nc")
        .unwrap_or_else(|| panic!("nc source missing: {added}"));
    assert_eq!(nc["kind"], "nextcloud", "{added}");
    assert_eq!(nc["app_password_ref"], "keychain:limnium-source/nextcloud");
    assert_eq!(nc["chunk_bytes"], 4096);
}

#[test]
fn cli_source_enterprise_sync_verify_export_and_cost() {
    let work = workdir("enterprise");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init"], &vault);

    let oauth = MockOAuth::start();
    let mock = MockSalesforce::start();
    mock.require_token("access-1");
    mock.put_record("Account", "001A", serde_json::json!({"Name": "Acme"}));
    let token_path = work.join("sf.token.json");
    let token = OAuthToken {
        access_token: "expired-access".to_string(),
        refresh_token: Some("refresh-cli-sf".to_string()),
        expires_at_ms: 1,
        token_type: Some("Bearer".to_string()),
    };
    save_token_file(&token_path, &token).expect("save token");
    let token_ref = token_file_ref(&token_path).expect("token ref");

    let added = json_output(&run_ok(
        &[
            "--json",
            "source",
            "add",
            "--id",
            "sf",
            "--kind",
            "salesforce",
            "--token-ref",
            &token_ref,
            "--client-id",
            "cli-sf",
            "--token-url",
            &oauth.token_url(),
            "--api-base",
            &mock.api_base(),
            "--retry-delay-ms",
            "0",
            "--timeout-secs",
            "5",
            "--sync-every-secs",
            "3600",
        ],
        &vault,
    ));
    assert_eq!(added["sources"][0]["kind"], "salesforce", "{added}");
    assert_eq!(added["sources"][0]["sync_every_secs"], 3600);
    let config_text = std::fs::read_to_string(vault.join("sources.json")).expect("sources.json");
    assert!(
        !config_text.contains("expired-access"),
        "raw token not persisted"
    );

    let synced = json_output(&run_ok(&["--json", "source", "sync", "--id", "sf"], &vault));
    assert_eq!(synced["snapshot"]["seq"], 1, "{synced}");
    assert!(
        synced["cursors"]["salesforce:object:Account"].is_string(),
        "{synced}"
    );

    let verified = json_output(&run_ok(
        &["--json", "source", "verify", "--id", "sf"],
        &vault,
    ));
    assert_eq!(verified["ok"], true, "{verified}");
    assert!(
        verified["mirror_files"].as_u64().unwrap_or(0) >= 3,
        "{verified}"
    );

    let cost = json_output(&run_ok(&["--json", "source", "cost", "--id", "sf"], &vault));
    assert!(cost["bytes"].as_u64().unwrap_or(0) > 0, "{cost}");
    assert!(cost["hot_monthly_usd"].as_f64().is_some(), "{cost}");

    let export_dir = work.join("export");
    let exported = json_output(&run_ok(
        &[
            "--json",
            "source",
            "export",
            "--id",
            "sf",
            "--to",
            export_dir.to_str().expect("utf8"),
            "--format",
            "json",
        ],
        &vault,
    ));
    assert!(
        exported["files_exported"].as_u64().unwrap_or(0) >= 1,
        "{exported}"
    );
    let exported_account =
        std::fs::read(export_dir.join("salesforce/Account/001A.json")).expect("exported account");
    assert_ne!(
        exported_account,
        Vec::<u8>::new(),
        "exported account is empty"
    );
    let dry = json_output(&run_ok(
        &[
            "--json",
            "source",
            "export",
            "--id",
            "sf",
            "--to",
            export_dir.to_str().expect("utf8"),
            "--dry-run",
        ],
        &vault,
    ));
    assert_eq!(dry["dry_run"], true, "{dry}");
    assert!(
        dry["conflicts"].is_null() || dry["conflicts"] == serde_json::json!([]),
        "{dry}"
    );

    // GitHub and GitLab require keychain-only credential references;
    // raw/env references are refused without echoing secrets.
    let out = run_cli(
        &[
            "source",
            "add",
            "--id",
            "gh",
            "--kind",
            "github",
            "--credential-ref",
            "env:GITHUB_TOKEN",
        ],
        &vault,
    );
    assert!(!out.status.success(), "env credential refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("keychain:SERVICE/ACCOUNT"), "{stderr}");
    let out = run_cli(
        &[
            "source",
            "add",
            "--id",
            "gh2",
            "--kind",
            "github",
            "--credential-ref",
            "ghp_super_secret_token",
        ],
        &vault,
    );
    assert!(!out.status.success(), "raw credential refused");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("ghp_super_secret_token"), "{stderr}");
    let _ = std::fs::remove_dir_all(&work);
}
