//! Mobile companion API tests (#305): pairing URI, scoped-token portal
//! browsing, alert center acknowledgement, approval decisions with the
//! `approve` capability, scope enforcement, and audit logging.
#![allow(clippy::similar_names, clippy::assert_is_empty)]

use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::companion::{
    alert_center, pairing_uri, request_approval, NewCompanionApproval, COMPANION_AUDIT_FILE,
};
use limnium_core::http::HttpClient;
use limnium_core::notify::{save_alerts, AlertEvent, AlertKind};
use limnium_core::serve::{HostConfig, ServeConfig, Server, TokenScope};
use limnium_core::{SnapshotOptions, Vault};
use serde_json::{json, Value};

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-companion-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn fixture(work: &Path) -> PathBuf {
    let vault_dir = work.join("vault");
    let source = work.join("src");
    fs::create_dir_all(source.join("docs")).expect("src");
    fs::write(source.join("docs/note.txt"), b"companion note\n").expect("note");
    fs::write(source.join("secret.txt"), b"top secret\n").expect("secret");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .snapshot(&source, "one", &SnapshotOptions::default())
        .expect("snapshot 1");
    fs::write(source.join("docs/note.txt"), b"companion note v2\n").expect("note v2");
    vault
        .snapshot(&source, "two", &SnapshotOptions::default())
        .expect("snapshot 2");
    drop(vault);
    vault_dir
}

fn json_body(response: &limnium_core::http::HttpResponse) -> Value {
    serde_json::from_slice(&response.body).unwrap_or_else(|error| {
        panic!(
            "not JSON ({error}): {}",
            String::from_utf8_lossy(&response.body)
        )
    })
}

fn scoped_config(now: u64) -> (ServeConfig, String, String, String, String) {
    let mut config = ServeConfig {
        ui: true,
        companion: true,
        ..ServeConfig::default()
    };
    let phone = config
        .add_token(
            "phone",
            TokenScope {
                write: false,
                approve: true,
                snapshots: vec![1],
                path_prefix: "docs".to_string(),
            },
            None,
            now,
        )
        .expect("phone token");
    let viewer = config
        .add_token(
            "viewer",
            TokenScope {
                write: false,
                approve: false,
                snapshots: vec![1],
                path_prefix: "docs".to_string(),
            },
            None,
            now,
        )
        .expect("viewer token");
    let approver_two = config
        .add_token(
            "approver-two",
            TokenScope {
                write: false,
                approve: true,
                snapshots: vec![2],
                path_prefix: String::new(),
            },
            None,
            now,
        )
        .expect("approver two token");
    config.hosts.insert(
        "admin".to_string(),
        HostConfig {
            token: "legacy-admin-token".to_string(),
            quota_bytes: None,
        },
    );
    (
        config,
        phone,
        viewer,
        approver_two,
        "legacy-admin-token".to_string(),
    )
}

#[test]
fn pairing_uri_encodes_token_and_url_once() {
    let uri = pairing_uri(
        "https://vault.example:7878/",
        "lms_secret token",
        "alice phone",
        true,
    )
    .expect("pairing uri");
    assert!(uri.starts_with("limnium://pair?url="), "{uri}");
    assert!(
        uri.contains("url=https%3A%2F%2Fvault.example%3A7878"),
        "{uri}"
    );
    assert!(uri.contains("token=lms_secret%20token"), "{uri}");
    assert!(uri.contains("label=alice%20phone"), "{uri}");
    assert!(uri.ends_with("approve=1"), "{uri}");
    let plain = pairing_uri("http://127.0.0.1:7878", "tok", "phone", false).expect("plain");
    assert!(plain.ends_with("approve=0"), "{plain}");
    assert!(pairing_uri("", "tok", "phone", false).is_err());
    assert!(pairing_uri("http://x", "tok", "", false).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn companion_serves_pwa_scoped_browse_alerts_approvals_and_audit() {
    let work = workdir("api");
    let _guard = Guard(work.clone());
    let vault_dir = fixture(&work);
    let now = limnium_core::now_ms();
    let (config, phone, viewer, approver_two, legacy) = scoped_config(now);

    // Alerts in the alert center (newest last).
    let alert_one = AlertEvent::new(AlertKind::SnapshotFailure, "snapshot failed: token=abc")
        .with_detail("source", "/home/alice")
        .to_record(now - 10_000);
    let alert_two =
        AlertEvent::new(AlertKind::LowSpace, "vault running low").to_record(now - 5_000);
    save_alerts(&vault_dir, &[alert_one.clone(), alert_two.clone()]).expect("save alerts");

    // Pending approvals with different scopes.
    let first = request_approval(
        &vault_dir,
        &NewCompanionApproval {
            id: Some("apr-one".to_string()),
            action: "restore".to_string(),
            summary: "Restore docs/note.txt to device".to_string(),
            requested_by: Some("mcp-agent".to_string()),
            snapshot: Some(1),
            path: Some("docs".to_string()),
            ttl_ms: Some(600_000),
        },
        now,
    )
    .expect("approval 1");
    assert_eq!(first.status, "pending");
    let second = request_approval(
        &vault_dir,
        &NewCompanionApproval {
            id: Some("apr-two".to_string()),
            action: "restore".to_string(),
            summary: "Restore snapshot 2".to_string(),
            requested_by: Some("mcp-agent".to_string()),
            snapshot: Some(2),
            path: None,
            ttl_ms: Some(600_000),
        },
        now,
    )
    .expect("approval 2");
    assert_eq!(second.status, "pending");
    let third = request_approval(
        &vault_dir,
        &NewCompanionApproval {
            id: Some("apr-three".to_string()),
            action: "mcp.tool".to_string(),
            summary: "Run a sensitive tool".to_string(),
            requested_by: Some("agent".to_string()),
            snapshot: Some(1),
            path: Some("docs".to_string()),
            ttl_ms: Some(600_000),
        },
        now,
    )
    .expect("approval 3");
    assert_eq!(third.status, "pending");
    let expired = request_approval(
        &vault_dir,
        &NewCompanionApproval {
            id: Some("apr-expired".to_string()),
            action: "restore".to_string(),
            summary: "Old request".to_string(),
            requested_by: Some("agent".to_string()),
            snapshot: Some(1),
            path: Some("docs".to_string()),
            ttl_ms: Some(1_000),
        },
        now - 10_000,
    )
    .expect("expired approval");
    assert_eq!(expired.status, "pending");
    assert!(request_approval(
        &vault_dir,
        &NewCompanionApproval {
            action: String::new(),
            summary: "x".to_string(),
            ..NewCompanionApproval::default()
        },
        now
    )
    .is_err());
    assert!(request_approval(
        &vault_dir,
        &NewCompanionApproval {
            action: "restore".to_string(),
            summary: "bad path".to_string(),
            path: Some("../etc".to_string()),
            ..NewCompanionApproval::default()
        },
        now
    )
    .is_err());

    let mut server = Server::start(&vault_dir, "127.0.0.1:0", config).expect("serve");
    let base = server.url();
    let anonymous = HttpClient::new(&base, None).expect("client");

    // Public PWA assets.
    let page = anonymous.get("/companion").expect("companion page");
    assert_eq!(page.status, 200);
    let html = page.body_text();
    assert!(html.contains("Limnium Companion"), "{html}");
    assert!(html.contains("/companion/app.js"), "{html}");
    assert!(
        page.header("content-security-policy")
            .unwrap_or("")
            .contains("default-src 'none'"),
        "{:?}",
        page.headers
    );
    assert_eq!(page.header("x-frame-options"), Some("DENY"));
    let app = anonymous.get("/companion/app.js").expect("app js");
    assert_eq!(app.status, 200);
    let js = app.body_text();
    assert!(js.contains("navigator.share"), "share support");
    assert!(js.contains("navigator.credentials"), "biometric hooks");
    assert!(js.contains("limnium://pair"), "pairing link parsing");
    assert!(js.contains("/companion/api/approvals"), "approvals API");
    assert!(!js.contains("localStorage"), "no localStorage");
    assert!(!js.contains("sessionStorage"), "no sessionStorage");
    assert!(!js.contains("Bearer lmk_"), "no embedded secrets");
    let manifest = anonymous
        .get("/companion/manifest.webmanifest")
        .expect("manifest");
    assert_eq!(manifest.status, 200);
    let manifest_json = json_body(&manifest);
    assert_eq!(manifest_json["name"], "Limnium Companion");
    assert_eq!(manifest_json["display"], "standalone");
    assert_eq!(manifest_json["start_url"], "/companion");
    let css = anonymous.get("/companion/app.css").expect("css");
    assert_eq!(css.status, 200);
    assert!(css.body_text().contains("--accent"));
    assert_eq!(
        anonymous.get("/companion/missing").expect("missing").status,
        404
    );
    // Unauthenticated companion API is refused.
    assert_eq!(
        anonymous
            .get("/companion/api/alerts")
            .expect("unauth")
            .status,
        401
    );

    // Scoped phone token: capabilities, scoped portal browsing, download.
    let phone_client = HttpClient::new(&base, Some(phone.clone())).expect("phone client");
    let caps = json_body(
        &phone_client
            .get("/companion/api/capabilities")
            .expect("caps"),
    );
    assert_eq!(caps["approve"], true);
    assert_eq!(caps["scoped"], true);
    assert_eq!(caps["snapshots"], json!([1]));
    assert_eq!(caps["path_prefix"], "docs");
    assert_eq!(caps["host"], "phone");
    let snapshots = json_body(&phone_client.get("/ui/api/snapshots").expect("snapshots"));
    assert_eq!(snapshots["snapshots"].as_array().expect("list").len(), 1);
    assert_eq!(snapshots["snapshots"][0]["seq"], 1);
    let tree = json_body(
        &phone_client
            .get("/ui/api/tree?seq=1&path=docs")
            .expect("tree"),
    );
    assert!(tree["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .any(|entry| entry["path"] == "docs/note.txt"));
    let file = phone_client
        .get("/ui/api/file?seq=1&path=docs/note.txt")
        .expect("file");
    assert_eq!(file.status, 200);
    assert_eq!(file.body, b"companion note\n");
    assert_eq!(
        phone_client
            .get("/ui/api/file?seq=1&path=secret.txt")
            .expect("outside path")
            .status,
        403
    );
    assert_eq!(
        phone_client
            .get("/ui/api/file?seq=2&path=docs/note.txt")
            .expect("outside snapshot")
            .status,
        403
    );
    let share = phone_client
        .get("/ui/api/download?seq=1&path=docs/note.txt&format=tar")
        .expect("download tar");
    assert_eq!(share.status, 200);
    assert!(share.body.len() > 512);

    // Alert center: list, acknowledge, unknown/missing.
    let alerts = json_body(&phone_client.get("/companion/api/alerts").expect("alerts"));
    let list = alerts["alerts"].as_array().expect("alerts array");
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["acked"], false);
    assert_eq!(list[0]["kind"], "snapshot_failure");
    assert!(
        !alerts.to_string().contains("token=abc"),
        "alert message redacted"
    );
    let ack = phone_client
        .post_json(
            "/companion/api/alerts/ack",
            &serde_json::to_vec(&json!({"ts_ms": alert_one.ts_ms})).expect("json"),
        )
        .expect("ack");
    assert_eq!(ack.status, 200);
    assert_eq!(json_body(&ack)["acked"], alert_one.ts_ms);
    let alerts = json_body(&phone_client.get("/companion/api/alerts").expect("alerts"));
    assert_eq!(alerts["alerts"][0]["acked"], true);
    assert_eq!(alerts["alerts"][1]["acked"], false);
    let unknown_ack = phone_client
        .post_json(
            "/companion/api/alerts/ack",
            &serde_json::to_vec(&json!({"ts_ms": 123_456})).expect("json"),
        )
        .expect("ack unknown");
    assert_eq!(unknown_ack.status, 404);
    let missing_ack = phone_client
        .post_json("/companion/api/alerts/ack", b"{}")
        .expect("ack missing");
    assert_eq!(missing_ack.status, 400);
    // CLI/core accessors match the API.
    let core_alerts = alert_center(&vault_dir).expect("core alerts");
    assert_eq!(core_alerts.len(), 2);
    assert_eq!(core_alerts[0]["acked"], true);
    assert_eq!(
        phone_client
            .get("/companion/api/alerts")
            .expect("get")
            .status,
        200
    );
    assert_eq!(
        phone_client
            .post_json("/companion/api/alerts", b"{}")
            .expect("post alerts")
            .status,
        405
    );

    // Approvals: scope filtering, decision, audit, double-decision conflict.
    let approvals = json_body(
        &phone_client
            .get("/companion/api/approvals")
            .expect("approvals"),
    );
    assert_eq!(approvals["can_approve"], true);
    let ids: Vec<&str> = approvals["approvals"]
        .as_array()
        .expect("approvals")
        .iter()
        .filter_map(|approval| approval["id"].as_str())
        .collect();
    assert!(ids.contains(&"apr-one"), "{ids:?}");
    assert!(ids.contains(&"apr-three"), "{ids:?}");
    assert!(
        !ids.contains(&"apr-two"),
        "snapshot 2 is outside scope: {ids:?}"
    );
    let decided = phone_client
        .post_json(
            "/companion/api/approvals/apr-one/decision",
            &serde_json::to_vec(&json!({"decision": "approve", "comment": "ok on phone"}))
                .expect("json"),
        )
        .expect("decide");
    assert_eq!(decided.status, 200, "{}", decided.body_text());
    let decided_json = json_body(&decided);
    assert_eq!(decided_json["approval"]["status"], "approved");
    assert_eq!(decided_json["approval"]["decided_by"], "phone");
    assert_eq!(decided_json["approval"]["comment"], "ok on phone");
    // Double decision is a conflict.
    let again = phone_client
        .post_json(
            "/companion/api/approvals/apr-one/decision",
            &serde_json::to_vec(&json!({"decision": "deny"})).expect("json"),
        )
        .expect("decide again");
    assert_eq!(again.status, 409);
    // Out-of-scope approval cannot be decided even with approve capability.
    let out_of_scope = phone_client
        .post_json(
            "/companion/api/approvals/apr-two/decision",
            &serde_json::to_vec(&json!({"decision": "approve"})).expect("json"),
        )
        .expect("out of scope");
    assert_eq!(out_of_scope.status, 403);
    assert_eq!(json_body(&out_of_scope)["error"], "forbidden");
    // Audit line written.
    let audit_text = fs::read_to_string(vault_dir.join(COMPANION_AUDIT_FILE)).expect("audit");
    assert!(
        audit_text.contains("\"approval_id\":\"apr-one\""),
        "{audit_text}"
    );
    assert!(
        audit_text.contains("\"decision\":\"approved\""),
        "{audit_text}"
    );
    assert!(audit_text.contains("\"host\":\"phone\""), "{audit_text}");

    // Viewer token (no approve capability) can list but not decide.
    let viewer_client = HttpClient::new(&base, Some(viewer.clone())).expect("viewer client");
    let viewer_caps = json_body(
        &viewer_client
            .get("/companion/api/capabilities")
            .expect("caps"),
    );
    assert_eq!(viewer_caps["approve"], false);
    let viewer_list = json_body(&viewer_client.get("/companion/api/approvals").expect("list"));
    assert_eq!(viewer_list["can_approve"], false);
    let viewer_decision = viewer_client
        .post_json(
            "/companion/api/approvals/apr-three/decision",
            &serde_json::to_vec(&json!({"decision": "deny"})).expect("json"),
        )
        .expect("viewer decide");
    assert_eq!(viewer_decision.status, 403);
    assert_eq!(json_body(&viewer_decision)["error"], "approval_not_allowed");

    // Snapshot-2 approver cannot decide snapshot-1 approvals.
    let two_client = HttpClient::new(&base, Some(approver_two.clone())).expect("two client");
    let two_list = json_body(&two_client.get("/companion/api/approvals").expect("list"));
    let two_ids: Vec<&str> = two_list["approvals"]
        .as_array()
        .expect("approvals")
        .iter()
        .filter_map(|approval| approval["id"].as_str())
        .collect();
    assert!(two_ids.contains(&"apr-two"));
    assert!(
        !two_ids.contains(&"apr-three"),
        "snapshot 1 hidden: {two_ids:?}"
    );
    // apr-three was requested with no snapshot restriction? it has snapshot 1.
    let two_decision = two_client
        .post_json(
            "/companion/api/approvals/apr-three/decision",
            &serde_json::to_vec(&json!({"decision": "approve"})).expect("json"),
        )
        .expect("two decide");
    assert_eq!(two_decision.status, 403);
    let two_ok = two_client
        .post_json(
            "/companion/api/approvals/apr-two/decision",
            &serde_json::to_vec(&json!({"decision": "deny"})).expect("json"),
        )
        .expect("two deny");
    assert_eq!(two_ok.status, 200);
    assert_eq!(json_body(&two_ok)["approval"]["status"], "denied");

    // Legacy host token (unscoped) can approve everything.
    let legacy_client = HttpClient::new(&base, Some(legacy)).expect("legacy client");
    let legacy_caps = json_body(
        &legacy_client
            .get("/companion/api/capabilities")
            .expect("caps"),
    );
    assert_eq!(legacy_caps["approve"], true);
    assert_eq!(legacy_caps["scoped"], false);
    let legacy_decision = legacy_client
        .post_json(
            "/companion/api/approvals/apr-three/decision",
            &serde_json::to_vec(&json!({"decision": "approve"})).expect("json"),
        )
        .expect("legacy decide");
    assert_eq!(legacy_decision.status, 200);
    assert_eq!(
        json_body(&legacy_decision)["approval"]["decided_by"],
        "admin"
    );

    // Expired requests are reported expired and cannot be decided.
    let list = json_body(&legacy_client.get("/companion/api/approvals").expect("list"));
    let expired_entry = list["approvals"]
        .as_array()
        .expect("approvals")
        .iter()
        .find(|approval| approval["id"] == "apr-expired")
        .expect("expired approval listed");
    assert_eq!(expired_entry["status"], "expired");
    let expired_decision = legacy_client
        .post_json(
            "/companion/api/approvals/apr-expired/decision",
            &serde_json::to_vec(&json!({"decision": "approve"})).expect("json"),
        )
        .expect("expired decide");
    assert_eq!(expired_decision.status, 409);

    // Wrong methods and unknown endpoints.
    assert_eq!(
        phone_client
            .post_json("/companion/api/approvals", b"{}")
            .expect("post approvals")
            .status,
        405
    );
    assert_eq!(
        phone_client
            .get("/companion/api/nope")
            .expect("nope")
            .status,
        404
    );
    server.stop();

    // Companion disabled => assets and API are 404.
    let mut disabled = ServeConfig::default();
    disabled.hosts.insert(
        "admin".to_string(),
        HostConfig {
            token: "legacy-admin-token".to_string(),
            quota_bytes: None,
        },
    );
    let mut server = Server::start(&vault_dir, "127.0.0.1:0", disabled).expect("serve disabled");
    let base = server.url();
    let anonymous = HttpClient::new(&base, None).expect("client");
    assert_eq!(anonymous.get("/companion").expect("page").status, 404);
    let admin = HttpClient::new(&base, Some("legacy-admin-token".to_string())).expect("client");
    assert_eq!(
        admin.get("/companion/api/alerts").expect("alerts").status,
        404
    );
    server.stop();
}
