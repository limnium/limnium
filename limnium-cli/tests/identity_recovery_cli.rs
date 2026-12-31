//! CLI acceptance tests for #298 identity & configuration recovery:
//! `limnium identity` and `limnium config` against in-process mock
//! Graph, Okta, and LDAP servers.

#![allow(
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::field_reassign_with_default,
    clippy::uninlined_format_args,
    clippy::bool_assert_comparison,
    clippy::assert_is_empty
)]

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::{MockGraph, MockLdap, MockOkta};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-recovery-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_cli(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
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

fn run_fail(args: &[&str], vault: &Path) -> Output {
    let out = run_cli(args, vault);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded:\nstdout: {}\nstderr: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap_or_else(|error| {
        panic!(
            "invalid json ({error}): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write file");
}

fn same_tree(left: &Path, right: &Path) -> bool {
    let left_files = limnium_core::identity::redact::list_files(left).expect("left files");
    let right_files = limnium_core::identity::redact::list_files(right).expect("right files");
    if left_files.len() != right_files.len() {
        return false;
    }
    left_files.iter().all(|file| {
        let rel = file.strip_prefix(left).expect("rel");
        fs::read(file).expect("left") == fs::read(right.join(rel)).unwrap_or_default()
    })
}

fn tree_text(root: &Path) -> String {
    let mut out = String::new();
    for path in limnium_core::identity::redact::list_files(root).expect("files") {
        out.push_str(&String::from_utf8_lossy(&fs::read(path).expect("read")));
        out.push('\n');
    }
    out
}

#[test]
fn cli_identity_entra_okta_plan_restore_and_guarded_apply() {
    let work = workdir("identity");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init"], &vault);
    let mock = MockGraph::start();
    mock.require_token("graph-token");
    let token_path = work.join("graph.token");
    fs::write(&token_path, "graph-token").expect("token file");
    let token_ref = format!("file:{}", token_path.display());
    let added = json(&run_ok(
        &[
            "--json",
            "identity",
            "add",
            "--id",
            "entra",
            "--kind",
            "entra",
            "--base-url",
            mock.base(),
            "--token-ref",
            &token_ref,
        ],
        &vault,
    ));
    assert_eq!(added["sources"][0]["id"], "entra", "{added}");
    assert_eq!(added["sources"][0]["kind"], "entra-id");
    let config_text = fs::read_to_string(vault.join("identity.json")).expect("identity.json");
    assert!(
        !config_text.contains("graph-token"),
        "raw token must not be persisted"
    );

    // Invalid raw credential reference refused.
    let bad = run_fail(
        &[
            "--json",
            "identity",
            "add",
            "--id",
            "bad",
            "--kind",
            "entra",
            "--base-url",
            "https://graph.microsoft.com",
            "--token-ref",
            "raw-secret",
        ],
        &vault,
    );
    let bad_value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&bad.stdout).trim()).expect("json");
    assert!(
        bad_value["error"]
            .as_str()
            .unwrap_or("")
            .contains("credential reference"),
        "{bad_value}"
    );

    mock.put_user("u1", "Alice");
    mock.put_user("u2", "Bob");
    mock.put_group("g1", "Admins");
    mock.put_application("app1", "Payroll");
    mock.put_policy("pol1", "Auth Policy");
    let first = json(&run_ok(
        &["--json", "identity", "backup", "--id", "entra"],
        &vault,
    ));
    assert_eq!(first["backups"][0]["snapshot"], 1, "{first}");
    assert_eq!(first["backups"][0]["objects_total"], 5);
    assert_eq!(first["backups"][0]["added"], 5);
    assert_eq!(first["backups"][0]["redaction_verified"], true);
    let mirror = vault.join("identity/entra/mirror");
    let mirror_text = tree_text(&mirror);
    assert!(
        !mirror_text.contains("Graph-Password-Not-Leaked"),
        "password leaked"
    );
    assert!(
        !mirror_text.contains("Graph-App-Secret-Not-Leaked"),
        "app secret leaked"
    );
    assert!(mirror_text.contains("[REDACTED]"));
    assert!(mirror.join("users.json").is_file());

    mock.update_user("u1", "Alice Updated");
    mock.delete_user("u2");
    mock.put_user("u3", "Carol");
    mock.put_group("g2", "Ops");
    let second = json(&run_ok(
        &["--json", "identity", "backup", "--id", "entra"],
        &vault,
    ));
    assert_eq!(second["backups"][0]["delta_seq"], 2, "{second}");
    assert_eq!(second["backups"][0]["added"], 2, "{second}");
    assert_eq!(second["backups"][0]["updated"], 1, "{second}");
    assert_eq!(second["backups"][0]["removed"], 1, "{second}");
    assert_eq!(
        second["backups"][0]["tombstones"][0]["id"], "u2",
        "{second}"
    );

    let inventory = json(&run_ok(
        &["--json", "identity", "inventory", "--id", "entra"],
        &vault,
    ));
    assert_eq!(
        inventory["sources"][0]["deltas"].as_array().map(Vec::len),
        Some(2),
        "{inventory}"
    );
    assert_eq!(inventory["sources"][0]["tombstones_total"], 1);
    assert_eq!(inventory["sources"][0]["objects_total"], 6);

    // Plan (snapshot 2) → plan JSON + Markdown.
    let export = work.join("export");
    let plan_path = work.join("plan.json");
    let plan_md = work.join("plan.md");
    let plan = json(&run_ok(
        &[
            "--json",
            "identity",
            "plan",
            "--id",
            "entra",
            "--snapshot",
            "2",
            "--to",
            export.to_str().expect("utf8"),
            "--out",
            plan_path.to_str().expect("utf8"),
            "--markdown",
            plan_md.to_str().expect("utf8"),
        ],
        &vault,
    ));
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    assert_eq!(plan_id.len(), 64, "{plan}");
    assert_eq!(plan["impact"]["creates"], 6, "{plan}");
    assert_eq!(plan["impact"]["updates"], 0);
    assert_eq!(plan["impact"]["deletes"], 0);
    assert!(plan["preflight"]
        .as_array()
        .expect("preflight")
        .iter()
        .all(|check| check["ok"] == true));
    assert!(plan_path.is_file());
    assert!(fs::read_to_string(&plan_md)
        .expect("plan md")
        .contains("# Limnium identity restore plan"));
    let on_disk: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&plan_path).expect("plan file")).expect("json");
    assert_eq!(on_disk["plan_id"], plan_id);

    // Dry-run validates the plan without writing the export.
    let dry = json(&run_ok(
        &[
            "--json",
            "identity",
            "restore",
            "--id",
            "entra",
            "--plan",
            plan_path.to_str().expect("utf8"),
            "--dry-run",
        ],
        &vault,
    ));
    assert_eq!(dry["dry_run"], true, "{dry}");
    assert_eq!(dry["plan_id_valid"], true);
    assert!(!export.exists());

    // Missing confirmation fails.
    let missing = run_fail(
        &[
            "--json",
            "identity",
            "restore",
            "--id",
            "entra",
            "--plan",
            plan_path.to_str().expect("utf8"),
        ],
        &vault,
    );
    let missing_value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&missing.stdout).trim()).expect("json");
    assert!(
        missing_value["error"]
            .as_str()
            .unwrap_or("")
            .contains("--confirm"),
        "{missing_value}"
    );

    // Confirmed export restore is byte-identical and redacted.
    let applied = json(&run_ok(
        &[
            "--json",
            "identity",
            "restore",
            "--id",
            "entra",
            "--plan",
            plan_path.to_str().expect("utf8"),
            "--confirm",
            &plan_id,
        ],
        &vault,
    ));
    assert_eq!(applied["ok"], true, "{applied}");
    assert_eq!(applied["mode"], "export");
    assert_eq!(applied["tree_digest_matches"], true);
    assert!(export.join("users.json").is_file());
    assert!(!export.join("directory-free-format.json").exists());
    let export_text = tree_text(&export);
    assert!(!export_text.contains("Graph-Password-Not-Leaked"));
    assert!(!export_text.contains("graph-token"));
    assert!(export_text.contains("Alice Updated"));

    let audit = json(&run_ok(
        &["--json", "identity", "verify-audit", "--id", "entra"],
        &vault,
    ));
    assert_eq!(audit["ok"], true, "{audit}");
    assert!(audit["entries"].as_u64().unwrap_or(0) >= 3);

    // Okta source: add, backup, inventory, remove.
    let okta = MockOkta::start();
    okta.require_token("okta-token");
    let okta_token = work.join("okta.token");
    fs::write(&okta_token, "okta-token").expect("okta token");
    let okta_ref = format!("file:{}", okta_token.display());
    run_ok(
        &[
            "--json",
            "identity",
            "add",
            "--id",
            "okta",
            "--kind",
            "okta",
            "--base-url",
            okta.base(),
            "--token-ref",
            &okta_ref,
        ],
        &vault,
    );
    okta.put_user("ou1", "alice@example.test", "Okta-Secret-Password");
    okta.put_group("og1", "Everyone");
    let okta_backup = json(&run_ok(
        &["--json", "identity", "backup", "--id", "okta"],
        &vault,
    ));
    assert_eq!(okta_backup["backups"][0]["provider"], "okta");
    assert_eq!(okta_backup["backups"][0]["objects_total"], 2);
    let okta_mirror_text = tree_text(&vault.join("identity/okta/mirror"));
    assert!(!okta_mirror_text.contains("Okta-Secret-Password"));
    let both = json(&run_ok(&["--json", "identity", "inventory"], &vault));
    assert_eq!(both["sources"].as_array().map(Vec::len), Some(2));
    let removed = json(&run_ok(
        &["--json", "identity", "remove", "--id", "okta"],
        &vault,
    ));
    assert_eq!(removed["sources"].as_array().map(Vec::len), Some(1));

    // Guarded live Graph apply: disabled by default, then enabled behind
    // confirmation.
    run_ok(
        &[
            "--json",
            "identity",
            "add",
            "--id",
            "entra-live",
            "--kind",
            "entra",
            "--base-url",
            mock.base(),
            "--token-ref",
            &token_ref,
            "--apply-enabled",
        ],
        &vault,
    );
    let live_backup = json(&run_ok(
        &["--json", "identity", "backup", "--id", "entra-live"],
        &vault,
    ));
    assert_eq!(live_backup["backups"][0]["snapshot"], 4, "{live_backup}");
    // Restore snapshot 1 over the snapshot-2 export: creates, updates,
    // deletes.
    let live_plan_path = work.join("live-plan.json");
    let live_plan = json(&run_ok(
        &[
            "--json",
            "identity",
            "plan",
            "--id",
            "entra-live",
            "--snapshot",
            "1",
            "--to",
            export.to_str().expect("utf8"),
            "--out",
            live_plan_path.to_str().expect("utf8"),
        ],
        &vault,
    ));
    let live_plan_id = live_plan["plan_id"].as_str().expect("plan id").to_string();
    assert!(
        live_plan["impact"]["creates"].as_u64().unwrap_or(0) > 0,
        "{live_plan}"
    );
    assert!(
        live_plan["impact"]["updates"].as_u64().unwrap_or(0) > 0,
        "{live_plan}"
    );
    assert!(
        live_plan["impact"]["deletes"].as_u64().unwrap_or(0) > 0,
        "{live_plan}"
    );
    // Non-apply-enabled source refuses live apply.
    let disabled_plan_path = work.join("disabled-plan.json");
    let disabled_plan = json(&run_ok(
        &[
            "--json",
            "identity",
            "plan",
            "--id",
            "entra",
            "--snapshot",
            "1",
            "--to",
            export.to_str().expect("utf8"),
            "--out",
            disabled_plan_path.to_str().expect("utf8"),
        ],
        &vault,
    ));
    let disabled_id = disabled_plan["plan_id"].as_str().expect("id").to_string();
    let disabled = run_fail(
        &[
            "--json",
            "identity",
            "restore",
            "--id",
            "entra",
            "--plan",
            disabled_plan_path.to_str().expect("utf8"),
            "--confirm",
            &disabled_id,
            "--apply",
        ],
        &vault,
    );
    let disabled_value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&disabled.stdout).trim()).expect("json");
    assert!(
        disabled_value["error"]
            .as_str()
            .unwrap_or("")
            .contains("disabled"),
        "{disabled_value}"
    );

    mock.reset_requests();
    let live = json(&run_ok(
        &[
            "--json",
            "identity",
            "restore",
            "--id",
            "entra-live",
            "--plan",
            live_plan_path.to_str().expect("utf8"),
            "--confirm",
            &live_plan_id,
            "--apply",
        ],
        &vault,
    ));
    assert_eq!(live["ok"], true, "{live}");
    assert_eq!(live["mode"], "graph-apply");
    assert_eq!(live["graph_actions_failed"], 0);
    let actions = live["graph_actions"].as_array().expect("actions");
    assert!(actions
        .iter()
        .any(|a| a["method"] == "POST" && a["kind"] == "user"));
    assert!(actions.iter().any(|a| a["method"] == "PATCH"));
    assert!(actions.iter().any(|a| a["method"] == "DELETE"));
    let requests = mock.requests();
    let post_user = requests
        .iter()
        .find(|request| request.method == "POST" && request.path == "/v1.0/users")
        .expect("POST /v1.0/users");
    let body = String::from_utf8_lossy(&post_user.body);
    assert!(body.contains("Bob"), "{body}");
    assert!(!body.contains("Graph-Password-Not-Leaked"), "{body}");
    assert!(!live.to_string().contains("graph-token"));
}

#[test]
fn cli_config_git_secrets_iac_graph_plan_and_partial_restore() {
    let work = workdir("config");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init"], &vault);
    // Data snapshot #1.
    let data_src = work.join("data");
    write_file(&data_src, "data.txt", b"data payload\n");
    run_ok(
        &[
            "backup",
            data_src.to_str().expect("utf8"),
            "--tag",
            "data",
            "--json",
        ],
        &vault,
    );
    // Identity snapshot #2.
    let ldap = MockLdap::start("DC=example,DC=test");
    ldap.put_user("Alice", "alice", "Alice Example", None);
    let pass_file = work.join("ldap.pass");
    fs::write(&pass_file, "bind-secret").expect("pass");
    run_ok(
        &[
            "--json",
            "identity",
            "add",
            "--id",
            "corp-ad",
            "--kind",
            "ad",
            "--base-url",
            ldap.base_url(),
            "--bind-dn",
            "CN=svc,DC=example,DC=test",
            "--password-ref",
            &format!("file:{}", pass_file.display()),
            "--base-dn",
            "DC=example,DC=test",
        ],
        &vault,
    );
    let id_backup = json(&run_ok(
        &["--json", "identity", "backup", "--id", "corp-ad"],
        &vault,
    ));
    assert_eq!(id_backup["backups"][0]["snapshot"], 2, "{id_backup}");

    // Git repo source.
    let repo = work.join("repo");
    write_file(&repo, ".git/HEAD", b"ref: refs/heads/main\n");
    write_file(
        &repo,
        ".git/refs/heads/main",
        format!("{}\n", "a".repeat(40)).as_bytes(),
    );
    write_file(
        &repo,
        ".git/config",
        b"[core]\n\trepositoryformatversion = 0\n",
    );
    write_file(&repo, "README.md", b"# Payments\n");
    write_file(&repo, "src/main.rs", b"fn main() {}\n");
    // Secrets source.
    let secrets = work.join("secrets");
    write_file(&secrets, "db-password.txt", b"db-secret-value");
    write_file(
        &secrets,
        "ssh/id_ed25519",
        b"-----BEGIN OPENSSH PRIVATE KEY-----\ncli-secret\n",
    );
    // PKI source.
    let pki = work.join("pki");
    write_file(
        &pki,
        "api-tls.pem",
        include_bytes!("../../limnium-core/tests/fixtures/tls/client.pem"),
    );
    // IaC source referencing identity, secret, and certificate.
    let iac = work.join("iac");
    write_file(
        &iac,
        "k8s/payments.yaml",
        b"apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - env:\n    - valueFrom:\n        secretKeyRef:\n          name: db-password\n          key: password\n  volumes:\n  - secretName: api-tls\n",
    );
    write_file(
        &iac,
        "runbooks/restore.md",
        b"# Runbook\n\nContact identity://corp-ad before restore.\n",
    );
    let adds = [
        vec![
            "--json",
            "config",
            "add",
            "--id",
            "repo",
            "--kind",
            "git",
            "--path",
            repo.to_str().unwrap(),
            "--service",
            "payments",
        ],
        vec![
            "--json",
            "config",
            "add",
            "--id",
            "app-secrets",
            "--kind",
            "secrets",
            "--path",
            secrets.to_str().unwrap(),
        ],
        vec![
            "--json",
            "config",
            "add",
            "--id",
            "pki",
            "--kind",
            "certificates",
            "--path",
            pki.to_str().unwrap(),
        ],
        vec![
            "--json",
            "config",
            "add",
            "--id",
            "iac",
            "--kind",
            "iac",
            "--path",
            iac.to_str().unwrap(),
            "--service",
            "payments",
            "--identity-source",
            "corp-ad",
        ],
    ];
    for args in &adds {
        run_ok(args, &vault);
    }
    let listed = json(&run_ok(&["--json", "config", "list"], &vault));
    assert_eq!(
        listed["sources"].as_array().map(Vec::len),
        Some(4),
        "{listed}"
    );

    let backups = json(&run_ok(&["--json", "config", "backup"], &vault));
    let reports = backups["backups"].as_array().expect("backups");
    assert_eq!(reports.len(), 4, "{backups}");
    let repo_report = reports
        .iter()
        .find(|report| report["source_id"] == "repo")
        .expect("repo report");
    assert_eq!(repo_report["sealed"], false);
    assert_eq!(repo_report["git"]["head_ref"], "refs/heads/main");
    assert_eq!(repo_report["snapshot"], 6, "repo snapshot: {repo_report}");
    let secrets_report = reports
        .iter()
        .find(|report| report["source_id"] == "app-secrets")
        .expect("secrets report");
    assert_eq!(secrets_report["sealed"], true);
    assert_eq!(secrets_report["plaintext_leak_scan_ok"], true);
    let iac_report = reports
        .iter()
        .find(|report| report["source_id"] == "iac")
        .expect("iac report");
    assert!(
        iac_report["references"].as_u64().unwrap_or(0) >= 2,
        "{iac_report}"
    );
    let secrets_mirror = vault.join("config/app-secrets/mirror");
    let secrets_text = tree_text(&secrets_mirror);
    assert!(
        !secrets_text.contains("db-secret-value"),
        "sealed secret leaked"
    );
    assert!(
        !secrets_text.contains("cli-secret"),
        "sealed ssh key leaked"
    );
    assert!(secrets_mirror
        .join("sealed/db-password.txt.sealed")
        .is_file());

    let inventory = json(&run_ok(&["--json", "config", "inventory"], &vault));
    let pki_inv = inventory["sources"]
        .as_array()
        .expect("sources")
        .iter()
        .find(|source| source["id"] == "pki")
        .expect("pki inventory");
    assert_eq!(
        pki_inv["certificates"].as_array().map(Vec::len),
        Some(1),
        "{pki_inv}"
    );
    assert!(pki_inv["external_key_custody"]["note"]
        .as_str()
        .unwrap_or("")
        .contains("KMS"));
    assert_eq!(inventory["expired_total"], 0);

    let graph = json(&run_ok(&["--json", "config", "graph"], &vault));
    let edges = graph["edges"].as_array().expect("edges");
    let has_edge = |from: &str, to: &str| {
        edges
            .iter()
            .any(|edge| edge["from"] == from && edge["to"] == to)
    };
    assert!(has_edge("identity:corp-ad", "config:iac"), "{graph}");
    assert!(has_edge("secrets:app-secrets", "config:iac"), "{graph}");
    assert!(has_edge("certificates:pki", "config:iac"), "{graph}");
    let iac_service = graph["services"]
        .as_array()
        .expect("services")
        .iter()
        .find(|service| service["config_source"] == "iac")
        .expect("iac service");
    assert_eq!(iac_service["service"], "payments");
    assert_eq!(iac_service["identity"], serde_json::json!(["corp-ad"]));
    assert_eq!(iac_service["secrets"], serde_json::json!(["app-secrets"]));
    assert_eq!(iac_service["certificates"], serde_json::json!(["pki"]));

    // Full dependency-ordered plan.
    let out = work.join("restored");
    let plan_path = work.join("plan.json");
    let plan_md = work.join("plan.md");
    let plan = json(&run_ok(
        &[
            "--json",
            "config",
            "plan",
            "--to",
            out.to_str().expect("utf8"),
            "--snapshot",
            "1",
            "--out",
            plan_path.to_str().expect("utf8"),
            "--markdown",
            plan_md.to_str().expect("utf8"),
        ],
        &vault,
    ));
    let plan_id = plan["plan_id"].as_str().expect("plan id").to_string();
    let stages: Vec<&str> = plan["stages"]
        .as_array()
        .expect("stages")
        .iter()
        .map(|stage| stage["stage"].as_str().expect("stage"))
        .collect();
    assert_eq!(
        stages,
        vec!["identity", "secrets", "certificates", "config", "data"],
        "{plan}"
    );
    assert_eq!(plan["impact"]["items"], 6, "{plan}");
    assert_eq!(plan["impact"]["partial"], false);
    let config_item = plan["stages"]
        .as_array()
        .expect("stages")
        .iter()
        .flat_map(|stage| stage["items"].as_array().into_iter().flatten())
        .find(|item| item["id"] == "config:iac")
        .expect("iac item");
    let deps: Vec<&str> = config_item["depends_on"]
        .as_array()
        .expect("depends")
        .iter()
        .map(|dep| dep.as_str().expect("dep"))
        .collect();
    for expected in [
        "identity:corp-ad",
        "secrets:app-secrets",
        "certificates:pki",
    ] {
        assert!(deps.contains(&expected), "{deps:?}");
    }
    assert!(plan_md.is_file());
    assert!(fs::read_to_string(&plan_md)
        .expect("md")
        .contains("# Limnium config restore plan"));

    let dry = json(&run_ok(
        &[
            "--json",
            "config",
            "restore",
            "--plan",
            plan_path.to_str().expect("utf8"),
            "--dry-run",
        ],
        &vault,
    ));
    assert_eq!(dry["dry_run"], true, "{dry}");
    assert_eq!(dry["plan_id_valid"], true);
    assert!(!out.exists());
    let missing = run_fail(
        &[
            "--json",
            "config",
            "restore",
            "--plan",
            plan_path.to_str().expect("utf8"),
        ],
        &vault,
    );
    let missing_value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&missing.stdout).trim()).expect("json");
    assert!(
        missing_value["error"]
            .as_str()
            .unwrap_or("")
            .contains("--confirm"),
        "{missing_value}"
    );

    let applied = json(&run_ok(
        &[
            "--json",
            "config",
            "restore",
            "--plan",
            plan_path.to_str().expect("utf8"),
            "--confirm",
            &plan_id,
        ],
        &vault,
    ));
    assert_eq!(applied["ok"], true, "{applied}");
    assert_eq!(
        applied["stages_applied"],
        serde_json::json!(["identity", "secrets", "certificates", "config", "data"]),
        "{applied}"
    );
    assert!(out.join("identity/corp-ad/directory.ldif").is_file());
    assert_eq!(
        fs::read_to_string(out.join("secrets/app-secrets/db-password.txt")).expect("secret"),
        "db-secret-value"
    );
    assert!(out.join("secrets/app-secrets/ssh/id_ed25519").is_file());
    assert_eq!(
        fs::read(out.join("certificates/pki/api-tls.pem")).expect("cert"),
        include_bytes!("../../limnium-core/tests/fixtures/tls/client.pem")
    );
    assert!(
        same_tree(&iac, &out.join("config/iac")),
        "IaC tree must restore identically"
    );
    assert_eq!(
        fs::read_to_string(out.join("data/data.txt")).expect("data"),
        "data payload\n"
    );
    assert!(
        same_tree(&repo, &out.join("config/repo")),
        "Git repo must restore identically"
    );

    let audit = json(&run_ok(&["--json", "config", "verify-audit"], &vault));
    assert_eq!(audit["ok"], true, "{audit}");
    assert_eq!(audit["entries"], 5, "4 config backups + 1 restore");

    // Partial restore: secrets stage only.
    let partial_out = work.join("partial");
    let partial_plan_path = work.join("partial-plan.json");
    let partial_plan = json(&run_ok(
        &[
            "--json",
            "config",
            "plan",
            "--to",
            partial_out.to_str().expect("utf8"),
            "--stage",
            "secrets",
            "--out",
            partial_plan_path.to_str().expect("utf8"),
        ],
        &vault,
    ));
    let partial_id = partial_plan["plan_id"].as_str().expect("id").to_string();
    assert_eq!(partial_plan["impact"]["partial"], true);
    assert_eq!(
        partial_plan["stages"].as_array().map(Vec::len),
        Some(1),
        "{partial_plan}"
    );
    assert_eq!(
        partial_plan["stages"][0]["items"][0]["id"],
        "secrets:app-secrets"
    );
    let partial_report = json(&run_ok(
        &[
            "--json",
            "config",
            "restore",
            "--plan",
            partial_plan_path.to_str().expect("utf8"),
            "--confirm",
            &partial_id,
        ],
        &vault,
    ));
    assert_eq!(partial_report["ok"], true, "{partial_report}");
    assert_eq!(
        partial_report["stages_applied"],
        serde_json::json!(["secrets"])
    );
    assert!(partial_out
        .join("secrets/app-secrets/db-password.txt")
        .is_file());
    assert!(!partial_out.join("identity").exists());
    assert!(!partial_out.join("config").exists());

    // Partial restore selected by source id.
    let one_out = work.join("one");
    let one_plan_path = work.join("one-plan.json");
    let one_plan = json(&run_ok(
        &[
            "--json",
            "config",
            "plan",
            "--to",
            one_out.to_str().expect("utf8"),
            "--source",
            "repo",
            "--out",
            one_plan_path.to_str().expect("utf8"),
        ],
        &vault,
    ));
    let one_id = one_plan["plan_id"].as_str().expect("id").to_string();
    assert_eq!(one_plan["stages"][0]["items"][0]["id"], "config:repo");
    let one_report = json(&run_ok(
        &[
            "--json",
            "config",
            "restore",
            "--plan",
            one_plan_path.to_str().expect("utf8"),
            "--confirm",
            &one_id,
        ],
        &vault,
    ));
    assert_eq!(one_report["ok"], true, "{one_report}");
    assert!(same_tree(&repo, &one_out.join("config/repo")));
    assert!(!one_out.join("identity").exists());

    // Service-scoped plan keeps the identity dependency ahead of config.
    let service_plan = json(&run_ok(
        &[
            "--json",
            "config",
            "plan",
            "--to",
            work.join("service-out").to_str().expect("utf8"),
            "--service",
            "payments",
        ],
        &vault,
    ));
    let service_stages: Vec<&str> = service_plan["stages"]
        .as_array()
        .expect("stages")
        .iter()
        .map(|stage| stage["stage"].as_str().expect("stage"))
        .collect();
    assert_eq!(service_stages, vec!["identity", "config"], "{service_plan}");

    // Errors and removal.
    let bad = run_fail(
        &[
            "--json",
            "config",
            "add",
            "--id",
            "bad",
            "--kind",
            "bogus",
            "--path",
            repo.to_str().expect("utf8"),
        ],
        &vault,
    );
    let bad_value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&bad.stdout).trim()).expect("json");
    assert!(bad_value["error"]
        .as_str()
        .unwrap_or("")
        .contains("unknown config kind"));
    let removed = json(&run_ok(
        &["--json", "config", "remove", "--id", "repo"],
        &vault,
    ));
    assert_eq!(removed["sources"].as_array().map(Vec::len), Some(3));
}
