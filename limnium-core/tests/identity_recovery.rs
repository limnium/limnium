//! Acceptance tests for #298 identity recovery: mock Entra ID / Graph,
//! Okta, Google Workspace Directory, and LDAP/AD servers, double backup
//! with deltas/tombstones and secret redaction, byte-identical snapshot
//! restore/export, deterministic restore plans, confirmation guards,
//! guarded Graph apply, and the hash-chained audit log.

#![allow(
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::field_reassign_with_default,
    clippy::uninlined_format_args,
    clippy::bool_assert_comparison,
    clippy::assert_is_empty
)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use common::{MockGoogleDirectory, MockGraph, MockLdap, MockOkta};
use limnium_core::identity::{
    add_identity_source, apply_identity_restore, backup_identity, identity_inventory,
    load_identity_config, plan_identity_restore, verify_identity_audit, verify_identity_plan_id,
    IdentityBackupOptions, IdentityKind, IdentityPlanOptions, IdentitySource,
};
use limnium_core::resilience::immutable::tree_digest;
use limnium_core::Vault;

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-identity-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn write_secret_file(dir: &Path, name: &str, secret: &str) -> String {
    let path = dir.join(name);
    fs::write(&path, secret).expect("secret file");
    format!("file:{}", path.display())
}

fn all_mirror_text(root: &Path) -> String {
    let mut out = String::new();
    for path in limnium_core::identity::redact::list_files(root).expect("list") {
        out.push_str(&String::from_utf8_lossy(&fs::read(path).expect("read")));
        out.push('\n');
    }
    out
}

fn same_tree(left: &Path, right: &Path) -> bool {
    let left_files = limnium_core::identity::redact::list_files(left).expect("left files");
    let right_files = limnium_core::identity::redact::list_files(right).expect("right files");
    if left_files.len() != right_files.len() {
        return false;
    }
    for file in &left_files {
        let rel = file.strip_prefix(left).expect("rel");
        let other = right.join(rel);
        if fs::read(file).expect("left bytes") != fs::read(&other).unwrap_or_default() {
            return false;
        }
    }
    true
}

#[test]
fn entra_backup_delta_restore_export_redaction_and_guarded_graph_apply() {
    let work = workdir("entra");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let mock = MockGraph::start();
    mock.require_token("graph-token");
    let token_ref = write_secret_file(&work, "graph.token", "graph-token");
    mock.put_user("u1", "Alice");
    mock.put_user("u2", "Bob");
    mock.put_group("g1", "Admins");
    mock.put_group("g2", "Developers");
    mock.put_application("app1", "Payroll");
    mock.put_service_principal("sp1", "Payroll SP");
    mock.put_role("role1", "User Administrator");
    mock.put_role_assignment("ra1", "role1", "u1");
    mock.put_app_assignment("aa1", "u1", "app1");
    mock.put_policy("pol1", "Auth Policy");

    let mut source = IdentitySource::new("entra", IdentityKind::EntraId);
    source.base_url = mock.base().to_string();
    source.token_ref = Some(token_ref.clone());
    add_identity_source(&vault_dir, source.clone()).expect("add source");
    let loaded = load_identity_config(&vault_dir).expect("config");
    assert_eq!(loaded.sources.len(), 1);
    assert_eq!(loaded.sources[0].id, "entra");

    let opts = IdentityBackupOptions {
        snapshot: true,
        now_ms: 1_000,
        tag: None,
    };
    let first = backup_identity(&mut vault, &source, &opts).expect("backup 1");
    assert_eq!(first.delta_seq, 1);
    assert_eq!(first.objects_total, 10, "{first:?}");
    assert_eq!(first.added, 10);
    assert_eq!(first.updated, 0);
    assert_eq!(first.removed, 0);
    assert_eq!(first.counts.get("user"), Some(&2));
    assert_eq!(first.counts.get("group"), Some(&2));
    assert_eq!(first.counts.get("application"), Some(&1));
    assert_eq!(first.counts.get("policy"), Some(&1));
    assert_eq!(first.snapshot, Some(1));
    assert!(first.redacted_fields >= 3, "{first:?}");
    assert!(first.redaction_verified);

    let mirror = limnium_core::identity::SourcePaths::new(&vault_dir, "entra").mirror;
    let mirror_text = all_mirror_text(&mirror);
    assert!(!mirror_text.contains("Graph-Password-Not-Leaked"));
    assert!(!mirror_text.contains("Graph-App-Secret-Not-Leaked"));
    assert!(mirror_text.contains("[REDACTED]"));
    assert!(
        !mirror_text.contains("@odata.etag"),
        "volatile etag stripped"
    );
    assert!(mirror.join("users.json").is_file());
    assert!(mirror.join("objects/users/u1.json").is_file());
    let u1_text = fs::read_to_string(mirror.join("objects/users/u1.json")).expect("u1");
    assert!(u1_text.contains("\"displayName\": \"Alice\""), "{u1_text}");

    // Restore snapshot 1 and compare byte-for-byte with the mirror at
    // snapshot time.
    let restored_first = work.join("restored-1");
    vault
        .restore(1, None, &restored_first, true)
        .expect("restore 1");
    assert_eq!(
        tree_digest(&restored_first)
            .expect("digest restored")
            .blake3,
        tree_digest(&mirror).expect("digest mirror").blake3
    );
    assert!(same_tree(&restored_first, &mirror));

    // Second backup: update user, delete user/group, add user/policy,
    // update application; Graph delta + local diff produce tombstones.
    mock.reset_requests();
    mock.update_user("u1", "Alice Updated");
    mock.delete_user("u2");
    mock.put_user("u3", "Carol");
    mock.delete_group("g2");
    mock.put_application("app1", "Payroll v2");
    mock.put_policy("pol2", "New Policy");
    let second = backup_identity(&mut vault, &source, &opts).expect("backup 2");
    assert_eq!(second.delta_seq, 2);
    assert_eq!(second.added, 2, "{second:?}");
    assert_eq!(second.updated, 2, "{second:?}");
    assert_eq!(second.removed, 2, "{second:?}");
    assert_eq!(second.unchanged, 6, "{second:?}");
    assert_eq!(second.objects_total, 10);
    assert_eq!(second.snapshot, Some(2));
    assert_eq!(
        second.tombstones,
        vec![
            limnium_core::identity::ObjectRef {
                kind: "group".to_string(),
                id: "g2".to_string(),
            },
            limnium_core::identity::ObjectRef {
                kind: "user".to_string(),
                id: "u2".to_string(),
            },
        ],
        "{second:?}"
    );
    let delta_text = fs::read_to_string(mirror.join("deltas/000002.json")).expect("delta 2 file");
    assert!(delta_text.contains("\"added\""), "{delta_text}");
    assert!(delta_text.contains("\"removed\""), "{delta_text}");
    assert!(delta_text.contains("u2") && delta_text.contains("g2"));
    let requests = mock.requests();
    assert!(
        requests.iter().any(|request| {
            request.path == "/v1.0/users/delta" && request.query("token").is_some()
        }),
        "second backup must follow the stored deltaLink: {requests:?}"
    );
    assert!(requests
        .iter()
        .all(|request| request.authorization.as_deref() == Some("Bearer graph-token")));

    // Plan from snapshot 2: deterministic, dependency ordered, preflight
    // clean, impact counts.
    let export = work.join("export");
    let plan_opts = IdentityPlanOptions {
        snapshot: Some(2),
        target: export.clone(),
        now_ms: 5_000,
    };
    let plan = plan_identity_restore(&mut vault, &source, &plan_opts).expect("plan");
    assert!(verify_identity_plan_id(&plan));
    assert_eq!(plan.plan_id.len(), 64);
    assert_eq!(plan.impact.creates, 10);
    assert_eq!(plan.impact.updates, 0);
    assert_eq!(plan.impact.deletes, 0);
    assert!(plan.preflight.iter().all(|check| check.ok), "{plan:?}");
    assert!(plan.redacted);
    let kinds: Vec<&str> = plan
        .stages
        .iter()
        .map(|stage| stage.kind.as_str())
        .collect();
    let mut ranks: Vec<usize> = kinds
        .iter()
        .map(|kind| {
            limnium_core::identity::IDENTITY_KIND_ORDER
                .iter()
                .position(|item| item == kind)
                .expect("known kind")
        })
        .collect();
    let sorted = {
        let mut copy = ranks.clone();
        copy.sort_unstable();
        copy
    };
    assert_eq!(
        ranks, sorted,
        "stages must be dependency ordered: {kinds:?}"
    );
    assert_eq!(kinds.first(), Some(&"role"));
    ranks.clear();
    let plan_again = plan_identity_restore(&mut vault, &source, &plan_opts).expect("plan again");
    assert_eq!(plan.plan_id, plan_again.plan_id, "deterministic plan id");

    // Restore requires confirmation; wrong confirm refused; tampered plan
    // refused.
    let error = apply_identity_restore(&mut vault, &source, &plan, None, false, 6_000)
        .expect_err("missing confirmation");
    assert!(error.to_string().contains("--confirm"), "{error}");
    let error = apply_identity_restore(&mut vault, &source, &plan, Some("bogus"), false, 6_000)
        .expect_err("wrong confirmation");
    assert!(error.to_string().contains("--confirm"), "{error}");
    let mut tampered = plan.clone();
    tampered.impact.creates = 99;
    let error = apply_identity_restore(
        &mut vault,
        &source,
        &tampered,
        Some(&plan.plan_id),
        false,
        6_000,
    )
    .expect_err("tampered plan");
    assert!(error.to_string().contains("modified"), "{error}");

    let report = apply_identity_restore(
        &mut vault,
        &source,
        &plan,
        Some(&plan.plan_id),
        false,
        6_000,
    )
    .expect("apply export");
    assert!(report.ok, "{report:?}");
    assert_eq!(report.mode, "export");
    assert!(report.tree_digest_matches);
    assert!(report.files_restored > 0);
    let restored_snapshot = work.join("restored-2");
    vault
        .restore(2, None, &restored_snapshot, true)
        .expect("restore 2");
    assert!(same_tree(&export, &restored_snapshot));
    let export_text = all_mirror_text(&export);
    assert!(!export_text.contains("Graph-Password-Not-Leaked"));
    assert!(!export_text.contains("graph-token"));
    assert!(export_text.contains("[REDACTED]"));

    // Restore plan from the live mirror (not a snapshot) exports the
    // same tree.
    let export_mirror = work.join("export-mirror");
    let plan_mirror = plan_identity_restore(
        &mut vault,
        &source,
        &IdentityPlanOptions {
            snapshot: None,
            target: export_mirror.clone(),
            now_ms: 7_000,
        },
    )
    .expect("plan mirror");
    let report_mirror = apply_identity_restore(
        &mut vault,
        &source,
        &plan_mirror,
        Some(&plan_mirror.plan_id),
        false,
        7_000,
    )
    .expect("apply mirror export");
    assert!(report_mirror.ok);
    assert!(same_tree(&export_mirror, &mirror));

    // Inventory and audit chain.
    let inventory = identity_inventory(&vault_dir, Some("entra")).expect("inventory");
    assert_eq!(inventory.sources.len(), 1);
    assert_eq!(inventory.sources[0].deltas.len(), 2);
    assert_eq!(inventory.sources[0].tombstones_total, 2);
    assert!(inventory.sources[0].credential_refs_configured);
    let audit = verify_identity_audit(&vault_dir, "entra").expect("verify audit");
    assert!(audit.ok, "{audit:?}");
    assert!(audit.entries >= 4, "{audit:?}");
    let audit_path = limnium_core::identity::SourcePaths::new(&vault_dir, "entra").audit;
    let original_audit = fs::read_to_string(&audit_path).expect("audit file");
    let tampered_audit = original_audit.replacen("\"create(s)\"", "\"tampered\"", 1);
    // Replace a detail string deterministically if the marker did not match.
    let tampered_audit = if tampered_audit == original_audit {
        original_audit.replacen("\"action\": \"export\"", "\"action\": \"forged\"", 1)
    } else {
        tampered_audit
    };
    fs::write(&audit_path, &tampered_audit).expect("write tampered audit");
    assert!(
        !verify_identity_audit(&vault_dir, "entra")
            .expect("verify")
            .ok
    );

    // Guarded live Graph apply: refused unless apply_enabled + confirm;
    // when enabled sends the planned actions and leaks no secrets.
    let live_target = work.join("live-target");
    let live_upload = work.join("live-upload");
    let _ = fs::create_dir_all(&live_upload);
    let plan_live = plan_identity_restore(
        &mut vault,
        &source,
        &IdentityPlanOptions {
            snapshot: Some(1),
            target: live_target.clone(),
            now_ms: 8_000,
        },
    )
    .expect("plan live");
    let error = apply_identity_restore(
        &mut vault,
        &source,
        &plan_live,
        Some(&plan_live.plan_id),
        true,
        8_000,
    )
    .expect_err("apply disabled");
    assert!(error.to_string().contains("disabled"), "{error}");

    let mut live = source.clone();
    live.id = "entra-live".to_string();
    live.apply_enabled = true;
    add_identity_source(&vault_dir, live.clone()).expect("add live");
    let live_backup = backup_identity(&mut vault, &live, &opts).expect("live backup");
    assert_eq!(live_backup.snapshot, Some(3));
    // Target holds snapshot 2's export, so restoring snapshot 1 plans
    // creates, updates, and deletes.
    let live_plan = plan_identity_restore(
        &mut vault,
        &live,
        &IdentityPlanOptions {
            snapshot: Some(1),
            target: export.clone(),
            now_ms: 9_000,
        },
    )
    .expect("live plan");
    assert!(live_plan.impact.creates > 0, "{:?}", live_plan.impact);
    assert!(live_plan.impact.updates > 0, "{:?}", live_plan.impact);
    assert!(live_plan.impact.deletes > 0, "{:?}", live_plan.impact);
    mock.reset_requests();
    let applied = apply_identity_restore(
        &mut vault,
        &live,
        &live_plan,
        Some(&live_plan.plan_id),
        true,
        9_000,
    )
    .expect("graph apply");
    assert!(applied.ok, "{applied:?}");
    assert_eq!(applied.mode, "graph-apply");
    assert_eq!(applied.graph_actions_failed, 0);
    let actions = applied.graph_actions.clone().expect("graph actions");
    assert!(actions
        .iter()
        .any(|a| a.action == "update" && a.method == "PATCH" && a.kind == "user"));
    assert!(actions
        .iter()
        .any(|a| a.action == "delete" && a.method == "DELETE" && a.kind == "user"));
    assert!(actions
        .iter()
        .any(|a| a.action == "create" && a.method == "POST" && a.kind == "user"));
    let recorded = mock.requests();
    let post_user = recorded
        .iter()
        .find(|request| request.method == "POST" && request.path == "/v1.0/users")
        .expect("POST /v1.0/users");
    let post_body = String::from_utf8_lossy(&post_user.body);
    assert!(post_body.contains("Bob"), "{post_body}");
    assert!(
        !post_body.contains("Graph-Password-Not-Leaked"),
        "{post_body}"
    );
    assert!(
        recorded
            .iter()
            .any(|request| request.method == "PATCH" && request.path.starts_with("/v1.0/users/")),
        "{recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|request| request.method == "DELETE" && request.path.starts_with("/v1.0/users/")),
        "{recorded:?}"
    );
    let applied_text = serde_json::to_string(&applied).expect("json");
    assert!(!applied_text.contains("graph-token"));
    assert!(!applied_text.contains("Graph-Password-Not-Leaked"));
    let _ = live_upload;
}

#[test]
fn okta_google_and_ldap_backup_delta_tombstones_restore_and_inventory() {
    let work = workdir("multi");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");

    // ---- Okta ----
    let okta = MockOkta::start();
    okta.require_token("okta-token");
    let okta_ref = write_secret_file(&work, "okta.token", "okta-token");
    okta.put_user("ou1", "alice@example.test", "Okta-Secret-Password");
    okta.put_user("ou2", "bob@example.test", "Okta-Second-Password");
    okta.put_group("og1", "Everyone");
    okta.put_group("og2", "Contractors");
    okta.put_app("oa1", "Payroll", "okta-client-secret");
    okta.put_policy("op1", "Access Policy");
    okta.put_role("or1", "Help Desk");
    let mut okta_source = IdentitySource::new("okta", IdentityKind::Okta);
    okta_source.base_url = okta.base().to_string();
    okta_source.token_ref = Some(okta_ref.clone());
    add_identity_source(&vault_dir, okta_source.clone()).expect("add okta");
    let opts = IdentityBackupOptions {
        snapshot: true,
        now_ms: 10_000,
        tag: None,
    };
    let okta_first = backup_identity(&mut vault, &okta_source, &opts).expect("okta backup 1");
    assert_eq!(okta_first.counts.get("user"), Some(&2));
    assert_eq!(okta_first.counts.get("group"), Some(&2));
    assert_eq!(okta_first.counts.get("application"), Some(&1));
    assert_eq!(okta_first.counts.get("policy"), Some(&1));
    assert_eq!(okta_first.counts.get("role"), Some(&1));
    let okta_requests = okta.requests();
    assert_eq!(okta_requests.len(), 5, "one request per collection");
    assert!(okta_requests
        .iter()
        .all(|request| request.authorization.as_deref() == Some("SSWS okta-token")));
    let okta_mirror = limnium_core::identity::SourcePaths::new(&vault_dir, "okta").mirror;
    let okta_text = all_mirror_text(&okta_mirror);
    assert!(!okta_text.contains("Okta-Secret-Password"));
    assert!(!okta_text.contains("okta-client-secret"));
    assert!(okta_text.contains("[REDACTED]"));
    assert!(!okta_text.contains("\"_links\""));

    okta.update_user_for_test("ou1", "alice2@example.test");
    okta.delete_user("ou2");
    okta.delete_group("og2");
    okta.put_user("ou3", "carol@example.test", "Okta-Third-Password");
    okta.put_app("oa1", "Payroll v2", "okta-client-secret-v2");
    let okta_second = backup_identity(&mut vault, &okta_source, &opts).expect("okta backup 2");
    assert_eq!(okta_second.delta_seq, 2);
    assert_eq!(okta_second.added, 1, "{okta_second:?}");
    assert_eq!(okta_second.updated, 2, "{okta_second:?}");
    assert_eq!(okta_second.removed, 2, "{okta_second:?}");
    let okta_restored = work.join("okta-restored");
    vault
        .restore(
            okta_second.snapshot.expect("snapshot"),
            None,
            &okta_restored,
            true,
        )
        .expect("restore okta");
    assert!(same_tree(&okta_restored, &okta_mirror));

    // ---- Google Workspace Directory ----
    let google = MockGoogleDirectory::start();
    google.require_token("google-token");
    let google_ref = write_secret_file(&work, "google.token", "google-token");
    google.put_user("gu1", "alice@example.test");
    google.put_user("gu2", "bob@example.test");
    google.put_group("gg1", "engineering@example.test");
    google.put_member("engineering@example.test", "gu1", "alice@example.test");
    google.put_role("gr1", "Super Admin");
    google.put_role_assignment("gra1", "gr1", "gu1");
    google.put_domain("example.test");
    let mut google_source = IdentitySource::new("google", IdentityKind::GoogleDirectory);
    google_source.base_url = google.base().to_string();
    google_source.token_ref = Some(google_ref.clone());
    google_source.tenant = Some("my_customer".to_string());
    add_identity_source(&vault_dir, google_source.clone()).expect("add google");
    let google_first = backup_identity(&mut vault, &google_source, &opts).expect("google backup 1");
    assert_eq!(google_first.counts.get("user"), Some(&2));
    assert_eq!(google_first.counts.get("group"), Some(&1));
    assert_eq!(google_first.counts.get("group_member"), Some(&1));
    assert_eq!(google_first.counts.get("role"), Some(&1));
    assert_eq!(google_first.counts.get("role_assignment"), Some(&1));
    assert_eq!(google_first.counts.get("domain"), Some(&1));
    let google_requests = google.requests();
    assert_eq!(
        google_requests
            .iter()
            .filter(|request| request.path == "/admin/directory/v1/users")
            .count(),
        2,
        "users listing must follow nextPageToken"
    );
    assert!(google_requests
        .iter()
        .all(|request| request.authorization.as_deref() == Some("Bearer google-token")));
    let google_mirror = limnium_core::identity::SourcePaths::new(&vault_dir, "google").mirror;
    let google_text = all_mirror_text(&google_mirror);
    assert!(!google_text.contains("Google-Password-Not-Leaked"));
    assert!(google_text.contains("[REDACTED]"));
    google.delete_user("gu2");
    google.put_user("gu3", "carol@example.test");
    let google_second =
        backup_identity(&mut vault, &google_source, &opts).expect("google backup 2");
    assert_eq!(google_second.delta_seq, 2);
    assert_eq!(google_second.added, 1, "{google_second:?}");
    assert_eq!(google_second.removed, 1, "{google_second:?}");
    assert_eq!(google_second.updated, 0, "{google_second:?}");
    let google_restored = work.join("google-restored");
    vault
        .restore(
            google_second.snapshot.expect("snapshot"),
            None,
            &google_restored,
            true,
        )
        .expect("restore google");
    assert!(same_tree(&google_restored, &google_mirror));

    // ---- Active Directory / LDAP ----
    let ldap = MockLdap::start("DC=example,DC=test");
    ldap.require_bind("CN=svc,DC=example,DC=test", "ldap-bind-secret");
    let password_ref = write_secret_file(&work, "ldap.pass", "ldap-bind-secret");
    ldap.put_user(
        "Alice",
        "alice",
        "Alice Example",
        Some(&[0xde, 0xad, 0xbe, 0xef]),
    );
    ldap.put_user("Bob", "bob", "Bob Example", None);
    ldap.put_group("Admins", "Alice");
    let mut ad_source = IdentitySource::new("corp-ad", IdentityKind::ActiveDirectory);
    ad_source.base_url = ldap.base_url().to_string();
    ad_source.bind_dn = Some("CN=svc,DC=example,DC=test".to_string());
    ad_source.password_ref = Some(password_ref);
    ad_source.base_dn = Some("DC=example,DC=test".to_string());
    add_identity_source(&vault_dir, ad_source.clone()).expect("add ad");
    let ad_first = backup_identity(&mut vault, &ad_source, &opts).expect("ad backup 1");
    assert_eq!(ad_first.counts.get("user"), Some(&2), "{ad_first:?}");
    assert_eq!(ad_first.counts.get("group"), Some(&1), "{ad_first:?}");
    assert_eq!(ldap.bind_count(), 1);
    assert_eq!(ldap.search_sinces(), vec![None]);
    let ad_mirror = limnium_core::identity::SourcePaths::new(&vault_dir, "corp-ad").mirror;
    let ldif = fs::read_to_string(ad_mirror.join("directory.ldif")).expect("ldif");
    assert!(ldif.starts_with("version: 1\n"), "{ldif}");
    assert!(
        ldif.contains("dn: CN=Alice,OU=People,DC=example,DC=test"),
        "{ldif}"
    );
    assert!(ldif.contains("samaccountname: alice"), "{ldif}");
    assert!(ldif.contains("userpassword: [REDACTED]"), "{ldif}");
    assert!(ldif.contains("objectguid:: 3q2+7w=="), "{ldif}");
    assert!(ldif.contains("usnchanged: "), "{ldif}");
    assert!(!ldif.contains("Ldap-Password-Not-Leaked"));
    let ad_text = all_mirror_text(&ad_mirror);
    assert!(!ad_text.contains("Ldap-Password-Not-Leaked"));
    assert!(!ad_text.contains("ldap-bind-secret"));
    assert!(!ad_text.contains("Alice Example") || ad_text.contains("\"displayname\""));

    // Incremental second backup: modified user, deleted user (isDeleted
    // tombstone), new user.
    ldap.update_user_display("Alice", "Alice Updated");
    ldap.delete_user("Bob");
    ldap.put_user("Carol", "carol", "Carol Example", None);
    let ad_second = backup_identity(&mut vault, &ad_source, &opts).expect("ad backup 2");
    assert_eq!(ad_second.delta_seq, 2);
    let sinces = ldap.search_sinces();
    assert_eq!(sinces.len(), 2);
    assert!(
        sinces[1].is_some_and(|usn| usn > 0),
        "second AD search must be incremental: {sinces:?}"
    );
    assert_eq!(ad_second.added, 1, "{ad_second:?}");
    assert_eq!(ad_second.updated, 1, "{ad_second:?}");
    assert_eq!(ad_second.removed, 1, "{ad_second:?}");
    assert!(ad_second
        .tombstones
        .iter()
        .any(|tombstone| tombstone.kind == "user" && tombstone.id == "bob"));
    let ad_restored = work.join("ad-restored");
    vault
        .restore(
            ad_second.snapshot.expect("snapshot"),
            None,
            &ad_restored,
            true,
        )
        .expect("restore ad");
    assert!(same_tree(&ad_restored, &ad_mirror));

    // Inventory reports AD recovery metadata and the expiry inventory.
    let ad_inventory = identity_inventory(&vault_dir, Some("corp-ad")).expect("ad inventory");
    assert!(
        ad_inventory.sources[0].recovery_metadata_objects >= 2,
        "{ad_inventory:?}"
    );
    let all = identity_inventory(&vault_dir, None).expect("all inventory");
    assert_eq!(all.sources.len(), 3);

    // Restore plan + export for the LDAP source: LDIF round-trips
    // byte-identically from snapshot 2.
    let ad_export = work.join("ad-export");
    let ad_snapshot = ad_second.snapshot.expect("snapshot");
    let ad_plan = plan_identity_restore(
        &mut vault,
        &ad_source,
        &IdentityPlanOptions {
            snapshot: Some(ad_snapshot),
            target: ad_export.clone(),
            now_ms: 11_000,
        },
    )
    .expect("ad plan");
    assert!(ad_plan.stages.iter().any(|stage| stage.kind == "user"));
    let ad_report = apply_identity_restore(
        &mut vault,
        &ad_source,
        &ad_plan,
        Some(&ad_plan.plan_id),
        false,
        11_000,
    )
    .expect("ad export");
    assert!(ad_report.ok, "{ad_report:?}");
    let exported_ldif = fs::read_to_string(ad_export.join("directory.ldif")).expect("export ldif");
    let mirror_ldif = fs::read_to_string(ad_mirror.join("directory.ldif")).expect("mirror ldif");
    assert_eq!(exported_ldif, mirror_ldif);
    assert!(ad_export.join("users.json").is_file());
    assert!(ad_export.join("groups.json").is_file());

    // Invalid credential references are refused at config time.
    let mut bad = IdentitySource::new("bad", IdentityKind::EntraId);
    bad.base_url = "https://graph.microsoft.com".to_string();
    bad.token_ref = Some("raw-secret-value".to_string());
    assert!(add_identity_source(&vault_dir, bad).is_err());
}

#[test]
fn identity_snapshot_plan_uses_snapshot_objects_and_validation() {
    let work = workdir("plan");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    let mock = MockGraph::start();
    mock.require_token("tok");
    let token_ref = write_secret_file(&work, "tok", "tok");
    let mut source = IdentitySource::new("entra", IdentityKind::EntraId);
    source.base_url = mock.base().to_string();
    source.token_ref = Some(token_ref);
    add_identity_source(&vault_dir, source.clone()).expect("add");
    // Backup without snapshot: plan from mirror works.
    mock.put_user("u1", "Alice");
    let report = backup_identity(
        &mut vault,
        &source,
        &IdentityBackupOptions {
            snapshot: false,
            now_ms: 2_000,
            tag: None,
        },
    )
    .expect("backup");
    assert_eq!(report.snapshot, None);
    let mirror_plan = plan_identity_restore(
        &mut vault,
        &source,
        &IdentityPlanOptions {
            snapshot: None,
            target: work.join("out"),
            now_ms: 3_000,
        },
    )
    .expect("plan mirror");
    assert_eq!(mirror_plan.impact.creates, 1);
    // Missing snapshot is an error.
    assert!(plan_identity_restore(
        &mut vault,
        &source,
        &IdentityPlanOptions {
            snapshot: Some(99),
            target: work.join("out"),
            now_ms: 3_000,
        },
    )
    .is_err());
}
