//! CLI acceptance tests for issue #303: enterprise admin and MSP
//! multi-tenant control plane (`limnium admin ...`, `limnium authz ...`).
#![allow(clippy::similar_names, clippy::assert_is_empty)]

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-admin-cli-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_ok(args: &[&str], vault: &Path) -> Output {
    let out = run(args, vault);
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

fn run_json(args: &[&str], vault: &Path) -> serde_json::Value {
    let out = run_ok(args, vault);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "`limnium {}` did not print JSON ({error}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn run_fail(args: &[&str], vault: &Path) -> String {
    let out = run(args, vault);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_admin_sso_scim_rbac_audit_approvals_and_integrations() {
    let work = workdir("admin");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");

    // init + idp
    let init = run_json(
        &[
            "admin",
            "init",
            "--name",
            "CLI MSP",
            "--rate-limit",
            "120",
            "--json",
        ],
        &vault,
    );
    assert_eq!(init["msp_name"], "CLI MSP");
    assert_eq!(init["request_rate_limit_per_minute"], 120);
    assert!(init["roles"]
        .as_array()
        .expect("roles")
        .iter()
        .any(|r| r == "operator"));

    let oidc = run_json(
        &[
            "admin",
            "idp",
            "add-oidc",
            "corp",
            "--issuer",
            "http://127.0.0.1:1/corp",
            "--client-id",
            "limnium-client",
            "--client-secret-ref",
            "env:LIMNIUM_TEST_OIDC_SECRET",
            "--scope",
            "openid",
            "--scope",
            "email",
            "--role-map",
            "engineers=operator",
            "--default-role",
            "auditor",
            "--tenant",
            "acme",
            "--mfa-required",
            "--json",
        ],
        &vault,
    );
    assert_eq!(oidc["kind"], "oidc");
    assert_eq!(oidc["config"]["tenant"], "acme");
    assert_eq!(oidc["config"]["role_map"]["engineers"], "operator");
    let cert = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../limnium-core/tests/fixtures/saml/test-idp-cert.pem");
    let saml = run_json(
        &[
            "admin",
            "idp",
            "add-saml",
            "corp-saml",
            "--entity-id",
            "https://idp.example/metadata",
            "--sso-url",
            "https://idp.example/sso",
            "--cert-file",
            cert.to_str().expect("cert path"),
            "--tenant",
            "acme",
            "--json",
        ],
        &vault,
    );
    assert_eq!(saml["kind"], "saml");
    let idps = run_json(&["admin", "idp", "list", "--json"], &vault);
    assert_eq!(idps["idps"].as_array().expect("idps").len(), 2);
    run_json(&["admin", "idp", "remove", "corp-saml", "--json"], &vault);
    assert_eq!(
        run_json(&["admin", "idp", "list", "--json"], &vault)["idps"]
            .as_array()
            .expect("idps")
            .len(),
        1
    );
    // Invalid credential reference is refused.
    let error = run_fail(
        &[
            "admin",
            "idp",
            "add-oidc",
            "bad",
            "--issuer",
            "https://idp.example",
            "--client-id",
            "c",
            "--client-secret-ref",
            "raw-secret",
        ],
        &vault,
    );
    assert!(error.contains("credential reference"), "{error}");

    // SCIM lifecycle
    let alice = run_json(
        &[
            "admin",
            "scim",
            "user",
            "create",
            "--user-name",
            "alice@example.com",
            "--display-name",
            "Alice",
            "--email",
            "alice@example.com",
            "--external-id",
            "ext-1",
            "--tenant",
            "acme",
            "--json",
        ],
        &vault,
    );
    let alice_id = alice["id"].as_str().expect("id").to_string();
    assert_eq!(alice["userName"], "alice@example.com");
    let bob = run_json(
        &[
            "admin",
            "scim",
            "user",
            "create",
            "--user-name",
            "bob@example.com",
            "--tenant",
            "acme",
            "--json",
        ],
        &vault,
    );
    let bob_id = bob["id"].as_str().expect("id").to_string();
    let filtered = run_json(
        &[
            "admin",
            "scim",
            "user",
            "list",
            "--filter",
            "userName eq \"alice@example.com\"",
            "--tenant",
            "acme",
            "--json",
        ],
        &vault,
    );
    assert_eq!(filtered["totalResults"], 1);
    let patched = run_json(
        &[
            "admin",
            "scim",
            "user",
            "patch",
            &alice_id,
            "--active",
            "false",
            "--display-name",
            "Alice Renamed",
            "--tenant",
            "acme",
            "--json",
        ],
        &vault,
    );
    assert_eq!(patched["active"], false);
    assert_eq!(patched["displayName"], "Alice Renamed");
    let got = run_json(
        &[
            "admin", "scim", "user", "get", &alice_id, "--tenant", "acme", "--json",
        ],
        &vault,
    );
    assert_eq!(got["id"], alice_id);
    let group = run_json(
        &[
            "admin",
            "scim",
            "group",
            "create",
            "--display-name",
            "Engineers",
            "--member",
            &alice_id,
            "--tenant",
            "acme",
            "--json",
        ],
        &vault,
    );
    let group_id = group["id"].as_str().expect("group id").to_string();
    let group = run_json(
        &[
            "admin",
            "scim",
            "group",
            "patch",
            &group_id,
            "--add-member",
            &bob_id,
            "--remove-member",
            &alice_id,
            "--tenant",
            "acme",
            "--json",
        ],
        &vault,
    );
    assert_eq!(group["members"].as_array().expect("members").len(), 1);
    assert_eq!(group["members"][0]["value"], bob_id);
    let groups = run_json(
        &[
            "admin",
            "scim",
            "group",
            "list",
            "--filter",
            "displayName eq \"Engineers\"",
            "--tenant",
            "acme",
            "--json",
        ],
        &vault,
    );
    assert_eq!(groups["totalResults"], 1);
    // Duplicate userName exits non-zero.
    let error = run_fail(
        &[
            "admin",
            "scim",
            "user",
            "create",
            "--user-name",
            "alice@example.com",
            "--tenant",
            "acme",
        ],
        &vault,
    );
    assert!(error.contains("conflict"), "{error}");
    run_json(
        &[
            "admin", "scim", "group", "delete", &group_id, "--tenant", "acme", "--json",
        ],
        &vault,
    );
    run_json(
        &[
            "admin", "scim", "user", "delete", &bob_id, "--tenant", "acme", "--json",
        ],
        &vault,
    );

    // Roles, bindings, authz check/simulate
    let role = run_json(
        &[
            "admin",
            "role",
            "define",
            "docs-reader",
            "--permission",
            "read;path=docs;snapshot=1",
            "--permission",
            "export;deny",
            "--description",
            "docs only",
            "--json",
        ],
        &vault,
    );
    assert_eq!(role["name"], "docs-reader");
    assert_eq!(role["permissions"].as_array().expect("rules").len(), 2);
    let binding = run_json(
        &[
            "admin",
            "binding",
            "add",
            "--principal",
            "alice@example.com",
            "--role",
            "docs-reader",
            "--tenant",
            "acme",
            "--json",
        ],
        &vault,
    );
    let binding_id = binding["id"].as_str().expect("binding id").to_string();
    let bindings = run_json(&["admin", "binding", "list", "--json"], &vault);
    assert_eq!(bindings["bindings"].as_array().expect("bindings").len(), 1);
    let allowed = run_json(
        &[
            "authz",
            "check",
            "--principal",
            "alice@example.com",
            "--action",
            "read",
            "--tenant",
            "acme",
            "--path",
            "docs/note.txt",
            "--snapshot",
            "1",
            "--json",
        ],
        &vault,
    );
    assert_eq!(allowed["allowed"], true, "{allowed}");
    assert_eq!(allowed["matched_role"], "docs-reader");
    let wrong_snapshot = run_json(
        &[
            "authz",
            "check",
            "--principal",
            "alice@example.com",
            "--action",
            "read",
            "--tenant",
            "acme",
            "--path",
            "docs/note.txt",
            "--snapshot",
            "2",
            "--json",
        ],
        &vault,
    );
    assert_eq!(wrong_snapshot["allowed"], false);
    let denied_by = run_json(
        &[
            "authz",
            "check",
            "--principal",
            "alice@example.com",
            "--action",
            "export",
            "--tenant",
            "acme",
            "--json",
        ],
        &vault,
    );
    assert_eq!(denied_by["allowed"], false);
    assert_eq!(denied_by["denied_by_role"], "docs-reader");
    // Operator role via --role; default deny without roles.
    let operator = run_json(
        &[
            "authz",
            "check",
            "--principal",
            "bob@example.com",
            "--role",
            "operator",
            "--action",
            "backup",
            "--json",
        ],
        &vault,
    );
    assert_eq!(operator["allowed"], true);
    let default_deny = run_json(&["authz", "check", "--action", "read", "--json"], &vault);
    assert_eq!(default_deny["allowed"], false);
    assert!(default_deny["reason"]
        .as_str()
        .expect("reason")
        .contains("default deny"));
    // MFA requirement via a custom role.
    run_json(
        &[
            "admin",
            "role",
            "define",
            "mfa-destroyer",
            "--permission",
            "delete",
            "--mfa-required",
            "--json",
        ],
        &vault,
    );
    let mfa = run_json(
        &[
            "authz",
            "check",
            "--principal",
            "bob@example.com",
            "--role",
            "mfa-destroyer",
            "--action",
            "delete",
            "--json",
        ],
        &vault,
    );
    assert_eq!(mfa["allowed"], false);
    assert_eq!(mfa["mfa_required"], true);
    assert_eq!(mfa["would_allow_with_mfa"], true);
    let mfa_ok = run_json(
        &[
            "authz",
            "check",
            "--principal",
            "bob@example.com",
            "--role",
            "mfa-destroyer",
            "--action",
            "delete",
            "--mfa-verified",
            "--json",
        ],
        &vault,
    );
    assert_eq!(mfa_ok["allowed"], true);
    let simulated = run_json(
        &[
            "authz",
            "simulate",
            "--principal",
            "alice@example.com",
            "--tenant",
            "acme",
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        simulated["permissions"].as_array().expect("matrix").len(),
        21
    );
    assert_eq!(simulated["roles"], serde_json::json!(["docs-reader"]));
    run_json(
        &["admin", "binding", "remove", &binding_id, "--json"],
        &vault,
    );

    // API keys: secret shown once, hashed on disk.
    let key = run_json(
        &[
            "admin", "api-key", "create", "--label", "cli-key", "--role", "admin", "--json",
        ],
        &vault,
    );
    let token = key["token"].as_str().expect("token").to_string();
    let key_id = key["id"].as_str().expect("key id").to_string();
    assert!(token.starts_with("lmk_"));
    let key_file = std::fs::read_to_string(vault.join("admin/api_keys.json")).expect("keys file");
    assert!(!key_file.contains(&token), "raw key persisted");
    assert!(key_file.contains("sha256:"));
    let listed = run_json(&["admin", "api-key", "list", "--json"], &vault);
    assert!(!listed.to_string().contains(&token));
    assert_eq!(listed["api_keys"][0]["id"], key_id);
    let revoked = run_json(&["admin", "api-key", "revoke", &key_id, "--json"], &vault);
    assert_eq!(revoked["revoked"], true);

    // Approvals (dual control, no self-approval) + break-glass grant.
    let approval = run_json(
        &[
            "admin",
            "approval",
            "request",
            "--action",
            "tenant.delete",
            "--resource",
            "t1",
            "--reason",
            "cleanup",
            "--json",
        ],
        &vault,
    );
    let approval_id = approval["id"].as_str().expect("approval id").to_string();
    assert_eq!(approval["status"], "pending");
    let self_error = run_fail(
        &[
            "admin",
            "approval",
            "approve",
            &approval_id,
            "--approver",
            "cli",
        ],
        &vault,
    );
    assert!(self_error.contains("cannot approve"), "{self_error}");
    let first = run_json(
        &[
            "admin",
            "approval",
            "approve",
            &approval_id,
            "--approver",
            "approver-1",
            "--comment",
            "ok",
            "--json",
        ],
        &vault,
    );
    assert_eq!(first["status"], "pending");
    let second = run_json(
        &[
            "admin",
            "approval",
            "approve",
            &approval_id,
            "--approver",
            "approver-2",
            "--json",
        ],
        &vault,
    );
    assert_eq!(second["status"], "approved");
    assert_eq!(second["decisions"].as_array().expect("decisions").len(), 2);
    let listed = run_json(
        &[
            "admin", "approval", "list", "--status", "approved", "--json",
        ],
        &vault,
    );
    assert_eq!(listed["approvals"].as_array().expect("list").len(), 1);
    let denied_req = run_json(
        &[
            "admin",
            "approval",
            "request",
            "--action",
            "tenant.delete",
            "--resource",
            "t2",
            "--reason",
            "deny me",
            "--json",
        ],
        &vault,
    );
    let denied_id = denied_req["id"].as_str().expect("id").to_string();
    let denied = run_json(
        &[
            "admin",
            "approval",
            "deny",
            &denied_id,
            "--approver",
            "approver-1",
            "--json",
        ],
        &vault,
    );
    assert_eq!(denied["status"], "denied");

    let bg = run_json(
        &[
            "admin",
            "break-glass",
            "request",
            "--reason",
            "incident 7",
            "--requested-by",
            "alice@example.com",
            "--json",
        ],
        &vault,
    );
    let bg_id = bg["id"].as_str().expect("bg id").to_string();
    run_json(
        &[
            "admin",
            "break-glass",
            "approve",
            &bg_id,
            "--approver",
            "approver-1",
            "--json",
        ],
        &vault,
    );
    let bg_done = run_json(
        &[
            "admin",
            "break-glass",
            "approve",
            &bg_id,
            "--approver",
            "approver-2",
            "--json",
        ],
        &vault,
    );
    assert_eq!(bg_done["status"], "approved");
    assert!(bg_done["grant_id"].as_str().is_some());
    let grants = run_json(
        &[
            "admin",
            "break-glass",
            "list",
            "--principal",
            "alice@example.com",
            "--json",
        ],
        &vault,
    );
    assert_eq!(grants["grants"].as_array().expect("grants").len(), 1);

    // SIEM file target: emit redacts secrets, test and flush work.
    let siem_path = work.join("siem/events.jsonl");
    let target = run_json(
        &[
            "admin",
            "siem",
            "add",
            "local",
            "--kind",
            "file",
            "--endpoint",
            siem_path.to_str().expect("path"),
            "--event",
            "auth.*",
            "--json",
        ],
        &vault,
    );
    assert_eq!(target["targets"][0]["name"], "local");
    assert_eq!(target["targets"][0]["kind"], "file");
    let emitted = run_json(
        &[
            "admin",
            "siem",
            "emit",
            "--action",
            "auth.login",
            "--tenant",
            "acme",
            "--detail",
            "password=hunter2",
            "--detail",
            "note=hello",
            "--json",
        ],
        &vault,
    );
    assert_eq!(emitted["outcomes"][0]["delivered"], true);
    let line = std::fs::read_to_string(&siem_path)
        .expect("siem file")
        .lines()
        .next()
        .expect("line")
        .to_string();
    assert!(!line.contains("hunter2"), "{line}");
    assert!(line.contains("[REDACTED]"));
    assert!(line.contains("\"note\":\"hello\""));
    let tested = run_json(&["admin", "siem", "test", "local", "--json"], &vault);
    assert_eq!(tested["delivered"], true);
    let flushed = run_json(&["admin", "siem", "flush", "--json"], &vault);
    assert_eq!(flushed["pending"], 0);
    // Non-matching action is filtered out.
    let before_lines = std::fs::read_to_string(&siem_path)
        .expect("siem")
        .lines()
        .count();
    let filtered = run_json(
        &["admin", "siem", "emit", "--action", "drill.run", "--json"],
        &vault,
    );
    assert_eq!(filtered["outcomes"].as_array().expect("outcomes").len(), 0);
    assert_eq!(
        std::fs::read_to_string(&siem_path)
            .expect("siem")
            .lines()
            .count(),
        before_lines
    );
    let siem_list = run_json(&["admin", "siem", "list", "--json"], &vault);
    assert_eq!(siem_list["targets"].as_array().expect("targets").len(), 1);
    run_json(&["admin", "siem", "remove", "local", "--json"], &vault);
    assert!(run_fail(&["admin", "siem", "test", "missing"], &vault).contains("unknown"));

    // ITSM integrations: validation, redacted summary, test via mock server.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
    let addr = listener.local_addr().expect("addr");
    thread_spawn_mock(listener);
    let mock = format!("http://{addr}");
    let added = run_json(
        &[
            "admin",
            "integration",
            "add",
            "snow",
            "--kind",
            "servicenow",
            "--endpoint",
            &mock,
            "--credential-ref",
            "env:LIMNIUM_SNOW_CRED",
            "--title-template",
            "[{{severity}}] {{action}}",
            "--body-template",
            "tenant={{tenant}} {{body}}",
            "--json",
        ],
        &vault,
    );
    assert_eq!(added["targets"][0]["name"], "snow");
    assert_eq!(added["targets"][0]["kind"], "servicenow");
    let slack = run_json(
        &[
            "admin",
            "integration",
            "add",
            "slack",
            "--kind",
            "slack",
            "--endpoint",
            "https://hooks.slack.com/services/T000/B000/super-secret-hook",
            "--channel",
            "#ops",
            "--json",
        ],
        &vault,
    );
    let slack_text = slack.to_string();
    assert!(!slack_text.contains("super-secret-hook"), "{slack_text}");
    assert!(
        slack_text.contains("hooks.slack.com/\u{2026}"),
        "{slack_text}"
    );
    let missing_project = run_fail(
        &[
            "admin",
            "integration",
            "add",
            "jira",
            "--kind",
            "jira",
            "--endpoint",
            &mock,
        ],
        &vault,
    );
    assert!(missing_project.contains("project"), "{missing_project}");
    let integrations = run_json(&["admin", "integration", "list", "--json"], &vault);
    assert_eq!(
        integrations["targets"].as_array().expect("targets").len(),
        2
    );
    // ServiceNow ticket test requires a resolvable credential; env is unset
    // here, so it fails cleanly with a credential error.
    let credential_error = run_fail(&["admin", "integration", "test", "snow"], &vault);
    assert!(
        credential_error.contains("credential"),
        "{credential_error}"
    );
    run_json(
        &["admin", "integration", "remove", "slack", "--json"],
        &vault,
    );
    run_json(
        &["admin", "integration", "remove", "snow", "--json"],
        &vault,
    );

    // Audit list/verify and tamper detection.
    let audit = run_json(
        &["admin", "audit", "list", "--json", "--limit", "500"],
        &vault,
    );
    let records = audit["records"].as_array().expect("records");
    assert!(records.len() >= 15, "{}", records.len());
    assert!(records
        .iter()
        .any(|record| record["action"] == "scim.user.create"));
    assert!(records
        .iter()
        .any(|record| record["action"] == "approval.approve"));
    assert!(!audit.to_string().contains(&token));
    let verify = run_json(&["admin", "audit", "verify", "--json"], &vault);
    assert_eq!(verify["valid"], true, "{verify}");
    let audit_path = vault.join("admin/audit.jsonl");
    let original = std::fs::read_to_string(&audit_path).expect("audit");
    let tampered = original.replacen("\"outcome\":\"success\"", "\"outcome\":\"deny\"", 1);
    std::fs::write(&audit_path, tampered).expect("tamper");
    let verify = run_json(&["admin", "audit", "verify", "--json"], &vault);
    assert_eq!(verify["valid"], false, "{verify}");
    std::fs::write(&audit_path, original).expect("restore");
}

fn thread_spawn_mock(listener: std::net::TcpListener) {
    use std::io::{Read as _, Write as _};
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            );
        }
    });
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_admin_tenants_metering_billing_portal_and_openapi() {
    let work = workdir("tenants");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    run_json(&["admin", "init", "--name", "MSP", "--json"], &vault);

    let acme = run_json(
        &[
            "admin",
            "tenant",
            "add",
            "acme",
            "--name",
            "Acme Corp",
            "--quota-storage",
            "100000000",
            "--quota-egress",
            "1000",
            "--quota-requests",
            "2",
            "--brand-name",
            "Acme Cloud",
            "--brand-accent",
            "#00aa88",
            "--brand-support",
            "support@acme.example",
            "--brand-footer",
            "Acme footer",
            "--storage-rate-cents",
            "10",
            "--egress-rate-cents",
            "5",
            "--request-rate-cents",
            "1",
            "--json",
        ],
        &vault,
    );
    assert_eq!(acme["id"], "acme");
    assert_eq!(acme["branding"]["display_name"], "Acme Cloud");
    assert_eq!(acme["quotas"]["max_requests_day"], 2);
    assert_eq!(acme["billing"]["egress_cents_per_gb"], 5);
    run_json(
        &[
            "admin", "tenant", "add", "beta", "--name", "Beta LLC", "--json",
        ],
        &vault,
    );
    let tenants = run_json(&["admin", "tenant", "list", "--json"], &vault);
    assert_eq!(tenants["tenants"].as_array().expect("tenants").len(), 2);
    let show = run_json(&["admin", "tenant", "show", "acme", "--json"], &vault);
    assert_eq!(show["tenant"]["name"], "Acme Corp");
    assert_eq!(show["quota"]["max_requests_day"], 2);

    // Metering and usage/billing reports.
    run_json(
        &[
            "admin",
            "tenant",
            "meter",
            "acme",
            "--metric",
            "egress_bytes",
            "--amount",
            "100",
            "--json",
        ],
        &vault,
    );
    run_json(
        &[
            "admin", "tenant", "meter", "acme", "--metric", "requests", "--amount", "3", "--json",
        ],
        &vault,
    );
    // A tiny storage gauge via the refresh command (vault has no snapshots yet).
    let refresh = run_json(
        &["admin", "tenant", "usage-refresh", "acme", "--json"],
        &vault,
    );
    let stored = refresh["storage_bytes"].as_u64().expect("storage_bytes");
    let usage = run_json(&["admin", "tenant", "usage", "acme", "--json"], &vault);
    assert_eq!(usage["egress_bytes"], 100);
    assert_eq!(usage["requests"], 3);
    assert_eq!(usage["storage_bytes"], stored);
    assert_eq!(usage["quota"]["egress_exceeded"], false);
    let csv = run_json(
        &[
            "admin", "tenant", "usage", "acme", "--format", "csv", "--json",
        ],
        &vault,
    );
    assert!(csv["csv"]
        .as_str()
        .expect("csv")
        .starts_with("tenant,period,"));
    let csv_out = work.join("usage.csv");
    run_json(
        &[
            "admin",
            "tenant",
            "usage",
            "acme",
            "--format",
            "csv",
            "--out",
            csv_out.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert!(std::fs::read_to_string(&csv_out)
        .expect("csv")
        .contains("acme,"));
    let billing = run_json(&["admin", "tenant", "billing", "acme", "--json"], &vault);
    assert_eq!(billing["line_items"].as_array().expect("items").len(), 3);
    assert_eq!(billing["usage"]["egress_bytes"], 100);
    // 100 bytes at 5 cents/GiB rounds up to 1 cent; 3 requests at 1 cent/1000 = 1 cent.
    let egress_line = billing["line_items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["metric"] == "egress_bytes")
        .expect("egress line");
    assert_eq!(egress_line["amount_cents"], 1);
    let billing_csv = run_json(
        &[
            "admin", "tenant", "billing", "acme", "--format", "csv", "--json",
        ],
        &vault,
    );
    assert!(billing_csv["csv"]
        .as_str()
        .expect("csv")
        .contains("egress_bytes"));
    let quota = run_json(&["admin", "tenant", "quota", "acme", "--json"], &vault);
    assert_eq!(quota["requests_today"], 3);
    assert_eq!(quota["requests_exceeded"], true);

    // Portal HTML and branding.
    let portal = run_json(&["admin", "tenant", "portal", "acme", "--json"], &vault);
    let html = portal["html"].as_str().expect("html");
    assert!(html.contains("Acme Cloud"), "{html}");
    assert!(html.contains("#00aa88"));
    assert!(html.contains("support@acme.example"));
    let portal_out = work.join("portal.html");
    run_json(
        &[
            "admin",
            "tenant",
            "portal",
            "acme",
            "--out",
            portal_out.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert!(portal_out.exists());

    // Lifecycle: hold, suspend/resume, offboard, export, dual-controlled delete.
    let held = run_json(
        &[
            "admin", "tenant", "hold", "beta", "--reason", "audit", "--json",
        ],
        &vault,
    );
    assert_eq!(held["legal_hold"], true);
    let suspended = run_json(&["admin", "tenant", "suspend", "beta", "--json"], &vault);
    assert_eq!(suspended["status"], "suspended");
    let resumed = run_json(&["admin", "tenant", "resume", "beta", "--json"], &vault);
    assert_eq!(resumed["status"], "active");
    let export_path = work.join("beta-export.tar");
    let export = run_json(
        &[
            "admin",
            "tenant",
            "export",
            "beta",
            "--out",
            export_path.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert!(export["files"].as_u64().unwrap_or(0) >= 5);
    assert_eq!(export["sha256"].as_str().map(str::len), Some(64));
    assert!(export_path.exists());
    let offboarded = run_json(&["admin", "tenant", "offboard", "beta", "--json"], &vault);
    assert_eq!(offboarded["status"], "offboarded");
    let blocked = run_fail(
        &["admin", "tenant", "delete", "beta", "--confirm", "beta"],
        &vault,
    );
    assert!(blocked.contains("dual-control"), "{blocked}");
    let approval = run_json(
        &[
            "admin",
            "approval",
            "request",
            "--action",
            "tenant.delete",
            "--resource",
            "beta",
            "--tenant",
            "beta",
            "--reason",
            "offboarding complete",
            "--json",
        ],
        &vault,
    );
    let approval_id = approval["id"].as_str().expect("id").to_string();
    run_json(
        &[
            "admin",
            "approval",
            "approve",
            &approval_id,
            "--approver",
            "a1",
            "--json",
        ],
        &vault,
    );
    run_json(
        &[
            "admin",
            "approval",
            "approve",
            &approval_id,
            "--approver",
            "a2",
            "--json",
        ],
        &vault,
    );
    let hold_error = run_fail(
        &["admin", "tenant", "delete", "beta", "--confirm", "beta"],
        &vault,
    );
    assert!(hold_error.contains("legal hold"), "{hold_error}");
    run_json(
        &["admin", "tenant", "hold", "beta", "--off", "--json"],
        &vault,
    );
    let deleted = run_json(
        &[
            "admin",
            "tenant",
            "delete",
            "beta",
            "--confirm",
            "beta",
            "--json",
        ],
        &vault,
    );
    assert_eq!(deleted["id"], "beta");
    assert!(!vault.join("tenants/beta").exists());
    assert_eq!(
        run_json(&["admin", "tenant", "list", "--json"], &vault)["tenants"]
            .as_array()
            .expect("tenants")
            .len(),
        1
    );

    // OpenAPI command: stdout JSON and file output.
    let spec = run_json(&["admin", "openapi", "--json"], &vault);
    assert_eq!(spec["openapi"], "3.1.0");
    assert!(spec["paths"].as_object().expect("paths").len() > 40);
    let out = work.join("openapi.json");
    let written = run_json(
        &[
            "admin",
            "openapi",
            "--out",
            out.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert!(written["paths"].as_u64().unwrap_or(0) > 40);
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("read")).expect("json");
    assert_eq!(parsed["info"]["title"], spec["info"]["title"]);
}

#[test]
fn cli_admin_serve_exposes_health_and_openapi() {
    let work = workdir("serve");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    run_json(&["admin", "init", "--name", "Serve MSP", "--json"], &vault);
    let mut child = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(["admin", "serve", "--bind", "127.0.0.1:0"])
        .env("LIMNIUM_VAULT", &vault)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn admin serve");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read line");
    let url = line
        .trim()
        .strip_prefix("limnium admin API listening on ")
        .unwrap_or_else(|| panic!("unexpected serve line: {line:?}"))
        .to_string();
    let guard = ChildGuard(Some(child));
    assert!(url.starts_with("http://127.0.0.1:"));
    let response = limnium_core::http::HttpClient::new(&url, None)
        .expect("client")
        .get("/health")
        .expect("health");
    assert_eq!(response.status, 200);
    assert!(response.body_text().contains("limnium-admin"));
    let openapi = limnium_core::http::HttpClient::new(&url, None)
        .expect("client")
        .get("/api/v1/openapi.json")
        .expect("openapi");
    assert_eq!(openapi.status, 200);
    drop(guard);
}

#[test]
fn cli_admin_completions_and_man_pages_include_admin_authz() {
    let work = workdir("man");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let completions = run(&["completions", "--shell", "bash"], &vault);
    assert!(completions.status.success());
    let text = String::from_utf8_lossy(&completions.stdout);
    for command in ["admin", "authz"] {
        assert!(text.contains(command), "bash completions lack {command}");
    }
    let man_dir = work.join("man");
    let man = run(&["man", "--out", man_dir.to_str().expect("path")], &vault);
    assert!(
        man.status.success(),
        "{}",
        String::from_utf8_lossy(&man.stderr)
    );
    for page in [
        "limnium-admin.1",
        "limnium-authz.1",
        "limnium-admin-tenant.1",
    ] {
        assert!(man_dir.join(page).is_file(), "missing man page {page}");
    }
    assert!(std::fs::read_to_string(man_dir.join("limnium-admin.1"))
        .expect("admin man")
        .contains("admin"));
}
