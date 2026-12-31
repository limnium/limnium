//! Acceptance tests for #298 configuration recovery: Git/IaC snapshot
//! and byte-identical restore, sealed secrets/PKI/KMS backup + expiry
//! inventory + restore, dependency graph and dependency-ordered restore
//! plans (identity → secrets → certificates → config → data), partial
//! restore, and the hash-chained audit log.

#![allow(
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::field_reassign_with_default,
    clippy::uninlined_format_args,
    clippy::bool_assert_comparison,
    clippy::assert_is_empty
)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use common::MockLdap;
use limnium_core::config_backup::{
    add_config_source, apply_config_restore, backup_config_source, config_graph, config_inventory,
    load_config_sources, plan_config_restore, verify_config_audit, verify_config_plan_id,
    ConfigBackupOptions, ConfigKind, ConfigPlanOptions, ConfigSource,
};
use limnium_core::identity::{
    add_identity_source, backup_identity, IdentityBackupOptions, IdentityKind, IdentitySource,
};
use limnium_core::resilience::immutable::tree_digest;
use limnium_core::Vault;

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-config-{}-{name}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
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

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write file");
}

fn make_git_repo(root: &Path) {
    fs::create_dir_all(root.join(".git/refs/heads")).expect("git refs");
    fs::create_dir_all(root.join(".git/objects/ab")).expect("git objects");
    fs::create_dir_all(root.join(".git/lfs/objects/11/22")).expect("lfs objects");
    let main_sha = "a".repeat(40);
    let tag_sha = "b".repeat(40);
    let packed_sha = "c".repeat(40);
    write_file(root, ".git/HEAD", b"ref: refs/heads/main\n");
    write_file(
        root,
        ".git/refs/heads/main",
        format!("{main_sha}\n").as_bytes(),
    );
    write_file(
        root,
        ".git/packed-refs",
        format!(
            "# pack-refs with: peeled fully-peeled sorted \n{tag_sha} refs/tags/v1.0\n{packed_sha} refs/remotes/origin/main\n"
        )
        .as_bytes(),
    );
    write_file(root, ".git/objects/ab/cdef0123", b"loose-object-bytes");
    write_file(root, ".git/lfs/objects/11/22/3344", b"lfs-object-payload");
    write_file(
        root,
        ".git/config",
        b"[core]\n\trepositoryformatversion = 0\n",
    );
    write_file(root, "README.md", b"# Payments service\n");
    write_file(
        root,
        "src/main.rs",
        b"fn main() { println!(\"payments\"); }\n",
    );
    let oid = "d".repeat(64);
    write_file(
        root,
        "assets/model.bin",
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 12345\n")
            .as_bytes(),
    );
}

#[test]
fn git_repo_snapshot_and_restore_are_byte_identical() {
    let work = workdir("git");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("vault");
    let repo = work.join("repo");
    fs::create_dir_all(&repo).expect("repo dir");
    make_git_repo(&repo);
    let source = ConfigSource {
        id: "repo".to_string(),
        kind: ConfigKind::Git,
        path: repo.clone(),
        sealed: None,
        service: Some("payments".to_string()),
        identity_source: None,
        depends_on: Vec::new(),
    };
    add_config_source(&vault_dir, source.clone()).expect("add source");
    assert_eq!(
        load_config_sources(&vault_dir)
            .expect("config")
            .sources
            .len(),
        1
    );
    let opts = ConfigBackupOptions {
        snapshot: true,
        now_ms: 1_000,
        identity: None,
        tag: None,
    };
    let backup = backup_config_source(&mut vault, &source, &opts).expect("git backup");
    assert!(!backup.sealed);
    assert_eq!(backup.snapshot, Some(1));
    assert!(backup.plaintext_leak_scan_ok);
    let git = backup.git.clone().expect("git manifest");
    assert!(!git.bare);
    assert_eq!(git.head_ref.as_deref(), Some("refs/heads/main"));
    assert_eq!(git.head_sha.as_deref(), Some("a".repeat(40).as_str()));
    assert_eq!(
        git.refs.get("refs/heads/main"),
        Some(&"a".repeat(40)),
        "{:?}",
        git.refs
    );
    assert_eq!(
        git.refs.get("refs/remotes/origin/main"),
        Some(&"c".repeat(40))
    );
    assert_eq!(git.tags.get("refs/tags/v1.0"), Some(&"b".repeat(40)));
    assert_eq!(git.lfs_pointers.len(), 1);
    assert_eq!(git.lfs_pointers[0].path, "assets/model.bin");
    assert_eq!(git.lfs_pointers[0].size, 12_345);
    assert_eq!(git.lfs_objects, 1);
    assert_eq!(git.loose_objects, 1);
    let repo_files = limnium_core::identity::redact::list_files(&repo).expect("repo files");
    assert_eq!(backup.files, repo_files.len());
    let mirror = limnium_core::config_backup::ConfigSourcePaths::new(&vault_dir, "repo")
        .mirror
        .join("files");
    assert!(
        same_tree(&repo, &mirror),
        "mirror/files must equal the repo tree"
    );
    let restored_snapshot = work.join("snapshot-restore");
    vault
        .restore(1, None, &restored_snapshot, true)
        .expect("restore");
    let restored_files = restored_snapshot.join("files");
    assert!(same_tree(&repo, &restored_files));
    assert_eq!(
        tree_digest(&repo).expect("repo digest").blake3,
        tree_digest(&restored_files)
            .expect("snapshot digest")
            .blake3
    );

    // Plan and apply a restore: byte-identical tree back to disk.
    let out = work.join("restored");
    let plan = plan_config_restore(
        &mut vault,
        &ConfigPlanOptions {
            to: out.clone(),
            now_ms: 2_000,
            ..ConfigPlanOptions::default()
        },
    )
    .expect("plan");
    assert!(verify_config_plan_id(&plan));
    assert_eq!(plan.impact.items, 1);
    assert_eq!(plan.impact.files, backup.files);
    assert!(plan.preflight.iter().all(|check| check.ok), "{plan:?}");
    let error =
        apply_config_restore(&mut vault, &plan, None, None, 2_000).expect_err("missing confirm");
    assert!(error.to_string().contains("--confirm"), "{error}");
    let report =
        apply_config_restore(&mut vault, &plan, Some(&plan.plan_id), None, 2_000).expect("apply");
    assert!(report.ok, "{report:?}");
    assert_eq!(report.stages_applied, vec!["config".to_string()]);
    let target = out.join("config/repo");
    assert!(
        same_tree(&repo, &target),
        "restored Git repo tree must be identical"
    );
    assert_eq!(
        tree_digest(&repo).expect("repo digest").blake3,
        tree_digest(&target).expect("target digest").blake3
    );
    assert!(target.join(".git/objects/ab/cdef0123").is_file());
    assert!(target.join(".git/lfs/objects/11/22/3344").is_file());

    // Audit chain verifies and detects tampering.
    let audit = verify_config_audit(&vault_dir).expect("audit");
    assert!(audit.ok, "{audit:?}");
    assert_eq!(audit.entries, 2);
    let audit_path = vault_dir
        .join(limnium_core::config_backup::CONFIG_DIR)
        .join(limnium_core::config_backup::CONFIG_AUDIT_FILE);
    let original = fs::read_to_string(&audit_path).expect("audit file");
    let tampered = original.replacen("\"action\": \"restore\"", "\"action\": \"forged\"", 1);
    assert_ne!(original, tampered);
    fs::write(&audit_path, tampered).expect("write tampered");
    assert!(!verify_config_audit(&vault_dir).expect("verify").ok);
}

#[test]
fn sealed_secrets_pki_kms_backup_inventory_and_restore() {
    let work = workdir("secrets");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("vault");
    let secrets = work.join("secrets");
    fs::create_dir_all(&secrets).expect("secrets dir");
    let leaf_der = include_bytes!("fixtures/tls/leaf.der");
    let client_pem = include_bytes!("fixtures/tls/client.pem");
    write_file(&secrets, "tls/leaf.der", leaf_der);
    write_file(&secrets, "tls/client.pem", client_pem);
    write_file(
        &secrets,
        "acme/acme.json",
        br#"{"acme":{"email":"ops@example.test"},"certificates":[]}"#,
    );
    write_file(
        &secrets,
        "ssh/id_ed25519",
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nmock-private-material-do-not-leak\n-----END OPENSSH PRIVATE KEY-----\n",
    );
    write_file(
        &secrets,
        "ssh/id_ed25519.pub",
        b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA alice@example\n",
    );
    write_file(&secrets, "gpg/pubring.gpg", b"mock gpg keyring binary");
    write_file(
        &secrets,
        "kms/key.json",
        br#"{"keyId":"arn:aws:kms:us-east-1:111122223333:key/abc","provider":"aws","rotationPeriod":"90d","nextRotationTime":"2027-01-01T00:00:00Z","keySpec":"SYMMETRIC_DEFAULT","keyState":"ENABLED"}"#,
    );
    let source = ConfigSource {
        id: "pki".to_string(),
        kind: ConfigKind::Certificates,
        path: secrets.clone(),
        sealed: None,
        service: None,
        identity_source: None,
        depends_on: Vec::new(),
    };
    add_config_source(&vault_dir, source.clone()).expect("add pki");
    let opts = ConfigBackupOptions {
        snapshot: true,
        now_ms: 3_000,
        identity: None,
        tag: None,
    };
    let backup = backup_config_source(&mut vault, &source, &opts).expect("sealed backup");
    assert!(backup.sealed);
    assert!(backup.plaintext_leak_scan_ok);
    assert_eq!(backup.snapshot, Some(1));
    let inventory = backup.secrets.clone().expect("secret inventory");
    assert_eq!(
        inventory.counts.get("certificate"),
        Some(&2),
        "{:?}",
        inventory.counts
    );
    assert_eq!(inventory.counts.get("acme-config"), Some(&1));
    assert_eq!(inventory.counts.get("ssh-private-key"), Some(&1));
    assert_eq!(inventory.counts.get("ssh-public-key"), Some(&1));
    assert_eq!(inventory.counts.get("gpg-key"), Some(&1));
    assert_eq!(inventory.counts.get("kms-metadata"), Some(&1));
    assert_eq!(inventory.expired.len(), 0);
    assert!(
        inventory.rotation_runbook.len() >= 2,
        "{:?}",
        inventory.rotation_runbook
    );
    assert!(inventory.external_key_custody.note.contains("KMS"));
    let ssh_pub = inventory
        .entries
        .iter()
        .find(|entry| entry.path == "ssh/id_ed25519.pub")
        .expect("ssh pub");
    assert!(ssh_pub
        .ssh_fingerprint
        .as_deref()
        .is_some_and(|fp| fp.starts_with("SHA256:")));
    let kms = inventory
        .entries
        .iter()
        .find(|entry| entry.path == "kms/key.json")
        .expect("kms entry")
        .kms
        .clone()
        .expect("kms metadata");
    assert_eq!(
        kms.key_id.as_deref(),
        Some("arn:aws:kms:us-east-1:111122223333:key/abc")
    );
    assert_eq!(kms.rotation_period.as_deref(), Some("90d"));
    assert!(kms.next_rotation_ms.is_some());
    let cert = inventory
        .entries
        .iter()
        .find(|entry| entry.path == "tls/leaf.der")
        .expect("cert entry")
        .cert
        .clone()
        .expect("cert info");
    assert_eq!(cert.subject, "CN=localhost");
    assert_eq!(cert.issuer, "CN=Limnium Test CA");

    // Mirror never contains plaintext secret material.
    let mirror = limnium_core::config_backup::ConfigSourcePaths::new(&vault_dir, "pki")
        .mirror
        .clone();
    let mirror_files = limnium_core::identity::redact::list_files(&mirror).expect("mirror files");
    for path in &mirror_files {
        let bytes = fs::read(path).expect("mirror bytes");
        let rel = path
            .strip_prefix(&mirror)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string();
        let private_marker = b"mock-private-material-do-not";
        let leaked_private = bytes
            .windows(private_marker.len())
            .any(|window| window == private_marker);
        assert!(
            !leaked_private || rel.starts_with("sealed/"),
            "plaintext leaked in {rel}"
        );
        let header_marker = b"-----BEGIN OPENSSH P";
        let leaked_header = bytes
            .windows(header_marker.len())
            .any(|window| window == header_marker);
        assert!(!leaked_header, "plaintext leaked in {rel}");
    }
    assert!(mirror.join("sealed/tls/leaf.der.sealed").is_file());
    assert!(mirror.join("sealed/ssh/id_ed25519.sealed").is_file());
    let sealed_before: BTreeMap<String, Vec<u8>> = mirror_files
        .iter()
        .filter(|path| {
            path.extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sealed"))
        })
        .map(|path| {
            (
                path.strip_prefix(&mirror)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .to_string(),
                fs::read(path).expect("sealed bytes"),
            )
        })
        .collect();
    assert!(!sealed_before.is_empty());

    // Deterministic sealing: a second backup of unchanged bytes produces
    // byte-identical sealed payloads.
    let second = backup_config_source(&mut vault, &source, &opts).expect("second backup");
    assert_eq!(second.snapshot, Some(2));
    for (rel, before) in &sealed_before {
        let after = fs::read(mirror.join(rel)).expect("sealed bytes after");
        assert_eq!(*before, after, "sealed payload {rel} must be deterministic");
    }

    // Expiry inventory API.
    let inv = config_inventory(&vault_dir, Some("pki")).expect("config inventory");
    assert_eq!(inv.sources.len(), 1);
    assert_eq!(inv.sources[0].certificates.len(), 2);
    assert_eq!(inv.sources[0].kms_keys.len(), 1);
    assert_eq!(inv.sources[0].ssh_keys.len(), 2);
    assert_eq!(inv.expired_total, 0);
    assert_eq!(inv.expiring_soon_total, 0);

    // Restore unseals byte-identically.
    let out = work.join("restored");
    let plan = plan_config_restore(
        &mut vault,
        &ConfigPlanOptions {
            to: out.clone(),
            now_ms: 4_000,
            ..ConfigPlanOptions::default()
        },
    )
    .expect("plan");
    assert_eq!(plan.stages.len(), 1);
    assert_eq!(plan.stages[0].stage, "certificates");
    assert!(plan.preflight.iter().all(|check| check.ok), "{plan:?}");
    let report =
        apply_config_restore(&mut vault, &plan, Some(&plan.plan_id), None, 4_000).expect("apply");
    assert!(report.ok, "{report:?}");
    let restored = out.join("certificates/pki");
    assert!(
        same_tree(&secrets, &restored),
        "restored secret tree must be byte-identical (unsealed)"
    );
    assert_eq!(
        tree_digest(&secrets).expect("source digest").blake3,
        tree_digest(&restored).expect("restored digest").blake3
    );
    assert_eq!(
        fs::read(restored.join("tls/leaf.der")).expect("der"),
        leaf_der
    );

    // Tampering with a sealed payload fails authentication (not silent).
    let sealed_path = mirror.join("sealed/tls/leaf.der.sealed");
    let mut tampered = fs::read(&sealed_path).expect("sealed");
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    fs::write(&sealed_path, &tampered).expect("write tampered");
    let out_tampered = work.join("restored-tampered");
    let plan_t = plan_config_restore(
        &mut vault,
        &ConfigPlanOptions {
            to: out_tampered,
            now_ms: 5_000,
            ..ConfigPlanOptions::default()
        },
    )
    .expect("tampered plan");
    let report_t = apply_config_restore(&mut vault, &plan_t, Some(&plan_t.plan_id), None, 5_000)
        .expect("apply returns report");
    assert!(!report_t.ok, "{report_t:?}");
    assert!(
        report_t
            .errors
            .iter()
            .any(|error| error.contains("authentication")),
        "{:?}",
        report_t.errors
    );
}

#[test]
fn dependency_graph_and_dependency_ordered_restore_plan() {
    let work = workdir("plan");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("vault");
    // Data snapshot #1.
    let data_src = work.join("data");
    write_file(&data_src, "data.txt", b"data payload\n");
    vault
        .snapshot(
            &data_src,
            "data",
            &limnium_core::vault::SnapshotOptions::default(),
        )
        .expect("data snapshot");

    // Identity snapshot #2.
    let ldap = MockLdap::start("DC=example,DC=test");
    ldap.put_user("Alice", "alice", "Alice Example", None);
    let password_path = work.join("ldap.pass");
    fs::write(&password_path, "bind-secret").expect("pass file");
    let mut identity = IdentitySource::new("corp-ad", IdentityKind::ActiveDirectory);
    identity.base_url = ldap.base_url().to_string();
    identity.bind_dn = Some("CN=svc,DC=example,DC=test".to_string());
    identity.password_ref = Some(format!("file:{}", password_path.display()));
    identity.base_dn = Some("DC=example,DC=test".to_string());
    add_identity_source(&vault_dir, identity.clone()).expect("add identity");
    let id_backup = backup_identity(
        &mut vault,
        &identity,
        &IdentityBackupOptions {
            snapshot: true,
            now_ms: 2_000,
            tag: None,
        },
    )
    .expect("identity backup");
    assert_eq!(id_backup.snapshot, Some(2));

    // Secrets source snapshot #3.
    let secrets = work.join("app-secrets");
    write_file(&secrets, "db-password.txt", b"db-secret-value");
    let secret_source = ConfigSource {
        id: "app-secrets".to_string(),
        kind: ConfigKind::Secrets,
        path: secrets.clone(),
        sealed: None,
        service: None,
        identity_source: None,
        depends_on: Vec::new(),
    };
    add_config_source(&vault_dir, secret_source.clone()).expect("add secrets");
    let backup_opts = ConfigBackupOptions {
        snapshot: true,
        now_ms: 3_000,
        identity: None,
        tag: None,
    };
    let secrets_backup =
        backup_config_source(&mut vault, &secret_source, &backup_opts).expect("secrets backup");
    assert_eq!(secrets_backup.snapshot, Some(3));

    // Certificates source snapshot #4.
    let pki = work.join("pki");
    write_file(
        &pki,
        "api-tls.pem",
        include_bytes!("fixtures/tls/client.pem"),
    );
    let pki_source = ConfigSource {
        id: "pki".to_string(),
        kind: ConfigKind::Certificates,
        path: pki.clone(),
        sealed: None,
        service: None,
        identity_source: None,
        depends_on: Vec::new(),
    };
    add_config_source(&vault_dir, pki_source.clone()).expect("add pki");
    let pki_backup =
        backup_config_source(&mut vault, &pki_source, &backup_opts).expect("pki backup");
    assert_eq!(pki_backup.snapshot, Some(4));

    // IaC source snapshot #5.
    let iac = work.join("payments-iac");
    write_file(
        &iac,
        "k8s/payments.yaml",
        r"
apiVersion: v1
kind: Pod
spec:
  serviceAccountName: payments-sa
  containers:
  - name: app
    env:
    - name: DB_PASSWORD
      valueFrom:
        secretKeyRef:
          name: db-password
          key: password
  volumes:
  - name: tls
    secretName: api-tls
"
        .as_bytes(),
    );
    write_file(
        &iac,
        ".github/workflows/deploy.yml",
        b"jobs:\n  deploy:\n    steps:\n      - run: deploy --token ${{ secrets.REGISTRY_TOKEN }}\n",
    );
    write_file(
        &iac,
        "dns/example.com.zone",
        b"$ORIGIN example.com.\n@ IN A 192.0.2.1\n",
    );
    write_file(
        &iac,
        "docs/runbooks/restore.md",
        b"# Restore runbook\n\nContact identity://corp-ad before restoring.\n",
    );
    let iac_source = ConfigSource {
        id: "payments-iac".to_string(),
        kind: ConfigKind::Iac,
        path: iac.clone(),
        sealed: None,
        service: Some("payments".to_string()),
        identity_source: Some("corp-ad".to_string()),
        depends_on: Vec::new(),
    };
    add_config_source(&vault_dir, iac_source.clone()).expect("add iac");
    let iac_backup =
        backup_config_source(&mut vault, &iac_source, &backup_opts).expect("iac backup");
    assert_eq!(iac_backup.snapshot, Some(5));
    assert!(iac_backup.references >= 3, "{iac_backup:?}");
    let iac_mirror =
        limnium_core::config_backup::ConfigSourcePaths::new(&vault_dir, "payments-iac")
            .mirror
            .join("files");
    assert!(same_tree(&iac, &iac_mirror));

    // Dependency graph: identity and secret/certificate edges into config.
    let graph = config_graph(&vault_dir, None).expect("graph");
    let has_edge = |from: &str, to: &str| {
        graph
            .edges
            .iter()
            .any(|edge| edge.from == from && edge.to == to)
    };
    assert!(
        has_edge("identity:corp-ad", "config:payments-iac"),
        "{graph:?}"
    );
    assert!(
        has_edge("secrets:app-secrets", "config:payments-iac"),
        "{graph:?}"
    );
    assert!(
        has_edge("certificates:pki", "config:payments-iac"),
        "{graph:?}"
    );
    let service = graph
        .services
        .iter()
        .find(|service| service.config_source == "payments-iac")
        .expect("service needs");
    assert_eq!(service.service, "payments");
    assert!(service.identity.contains(&"corp-ad".to_string()));
    assert!(service.secrets.contains(&"app-secrets".to_string()));
    assert!(service.certificates.contains(&"pki".to_string()));
    assert!(
        graph
            .unknown_references
            .iter()
            .any(|reference| reference.name == "REGISTRY_TOKEN"),
        "{:?}",
        graph.unknown_references
    );

    // Inventory.
    let inventory = config_inventory(&vault_dir, None).expect("inventory");
    assert_eq!(inventory.sources.len(), 3);
    assert!(inventory
        .references
        .iter()
        .any(|reference| reference.kind == "secret" && reference.name == "db-password"));

    // Plan with all stages and a data snapshot: identity → secrets →
    // certificates → config → data.
    let out = work.join("restored");
    let plan_opts = ConfigPlanOptions {
        to: out.clone(),
        snapshot: Some(1),
        now_ms: 6_000,
        ..ConfigPlanOptions::default()
    };
    let plan = plan_config_restore(&mut vault, &plan_opts).expect("plan");
    assert!(verify_config_plan_id(&plan));
    let stages: Vec<&str> = plan
        .stages
        .iter()
        .map(|stage| stage.stage.as_str())
        .collect();
    assert_eq!(
        stages,
        vec!["identity", "secrets", "certificates", "config", "data"],
        "{plan:?}"
    );
    assert!(plan.preflight.iter().all(|check| check.ok), "{plan:?}");
    let config_item = plan
        .stages
        .iter()
        .flat_map(|stage| stage.items.iter())
        .find(|item| item.id == "config:payments-iac")
        .expect("config item");
    assert!(config_item
        .depends_on
        .contains(&"identity:corp-ad".to_string()));
    assert!(config_item
        .depends_on
        .contains(&"secrets:app-secrets".to_string()));
    assert!(config_item
        .depends_on
        .contains(&"certificates:pki".to_string()));
    let data_item = plan
        .stages
        .iter()
        .flat_map(|stage| stage.items.iter())
        .find(|item| item.stage == "data")
        .expect("data item");
    assert_eq!(data_item.snapshot, Some(1));
    assert!(data_item
        .depends_on
        .contains(&"identity:corp-ad".to_string()));
    assert_eq!(plan.impact.items, 5);
    assert!(!plan.impact.partial);
    let plan_again = plan_config_restore(&mut vault, &plan_opts).expect("plan again");
    assert_eq!(plan.plan_id, plan_again.plan_id, "deterministic plan id");

    // Apply behind confirmation; verify each stage's output.
    let error =
        apply_config_restore(&mut vault, &plan, None, None, 6_000).expect_err("missing confirm");
    assert!(error.to_string().contains("--confirm"), "{error}");
    let report =
        apply_config_restore(&mut vault, &plan, Some(&plan.plan_id), None, 6_000).expect("apply");
    assert!(report.ok, "{report:?}");
    assert_eq!(
        report.stages_applied,
        vec![
            "identity".to_string(),
            "secrets".to_string(),
            "certificates".to_string(),
            "config".to_string(),
            "data".to_string()
        ]
    );
    assert!(out.join("identity/corp-ad/directory.ldif").is_file());
    assert_eq!(
        fs::read_to_string(out.join("secrets/app-secrets/db-password.txt")).expect("secret"),
        "db-secret-value"
    );
    assert_eq!(
        fs::read(out.join("certificates/pki/api-tls.pem")).expect("cert"),
        include_bytes!("fixtures/tls/client.pem")
    );
    assert_eq!(
        tree_digest(&iac).expect("iac digest").blake3,
        tree_digest(&out.join("config/payments-iac"))
            .expect("restored iac digest")
            .blake3
    );
    assert!(same_tree(&iac, &out.join("config/payments-iac")));
    assert_eq!(
        fs::read_to_string(out.join("data/data.txt")).expect("data"),
        "data payload\n"
    );
    let audit = verify_config_audit(&vault_dir).expect("audit");
    assert!(audit.ok, "{audit:?}");
    assert_eq!(audit.entries, 4, "3 config backups + 1 restore");

    // Partial restore: only the config stage.
    let partial_out = work.join("partial");
    let partial_plan = plan_config_restore(
        &mut vault,
        &ConfigPlanOptions {
            to: partial_out.clone(),
            stages: vec!["config".to_string()],
            service: Some("payments".to_string()),
            now_ms: 7_000,
            ..ConfigPlanOptions::default()
        },
    )
    .expect("partial plan");
    assert!(partial_plan.impact.partial);
    let partial_items: Vec<&str> = partial_plan
        .stages
        .iter()
        .flat_map(|stage| stage.items.iter())
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(partial_items, vec!["config:payments-iac"]);
    let config_only = partial_plan
        .stages
        .iter()
        .flat_map(|stage| stage.items.iter())
        .find(|item| item.id == "config:payments-iac")
        .expect("config item");
    assert!(
        config_only.depends_on.is_empty(),
        "dependencies outside the selection are filtered: {:?}",
        config_only.depends_on
    );
    let partial_report = apply_config_restore(
        &mut vault,
        &partial_plan,
        Some(&partial_plan.plan_id),
        None,
        7_000,
    )
    .expect("partial apply");
    assert!(partial_report.ok, "{partial_report:?}");
    assert_eq!(partial_report.stages_applied, vec!["config".to_string()]);
    assert!(partial_out
        .join("config/payments-iac/k8s/payments.yaml")
        .is_file());
    assert!(!partial_out.join("identity").exists());
    assert!(!partial_out.join("secrets").exists());

    // Partial restore selected by source id only.
    let source_plan = plan_config_restore(
        &mut vault,
        &ConfigPlanOptions {
            to: work.join("source-only"),
            sources: vec!["app-secrets".to_string()],
            now_ms: 8_000,
            ..ConfigPlanOptions::default()
        },
    )
    .expect("source plan");
    let source_items: Vec<&str> = source_plan
        .stages
        .iter()
        .flat_map(|stage| stage.items.iter())
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(source_items, vec!["secrets:app-secrets"]);

    // Identity stage only (explicit stage with no filters).
    let identity_plan = plan_config_restore(
        &mut vault,
        &ConfigPlanOptions {
            to: work.join("identity-only"),
            stages: vec!["identity".to_string()],
            now_ms: 9_000,
            ..ConfigPlanOptions::default()
        },
    )
    .expect("identity plan");
    let identity_items: Vec<&str> = identity_plan
        .stages
        .iter()
        .flat_map(|stage| stage.items.iter())
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(identity_items, vec!["identity:corp-ad"]);
}
