//! Provider-side manifest sync (`limnium worm sync-manifests`) and
//! provider-side legal-hold reconciliation (`limnium hold
//! sync-providers`) against the local mock S3 server (#115).

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use common::MockS3;
use limnium_core::anomaly::{pin_snapshots, unpin_snapshots};
use limnium_core::cloud::{cloud_sync, CloudSyncOptions};
use limnium_core::cost::StorageClass;
use limnium_core::provider_route::{
    parse_provider_locator, ProviderConfig, ProviderEndpoint, ProviderTransport,
};
use limnium_core::redundancy::ObjectLockMode;
use limnium_core::s3::{
    S3CredentialRef, S3Transport, DEFAULT_MULTIPART_THRESHOLD, DEFAULT_PART_SIZE,
};
use limnium_core::worm::{
    sync_manifests, sync_provider_holds, ManifestSyncOptions, ProviderHoldSyncOptions,
    ProviderHoldsState, WormLedger, WormObjectKind, PROVIDER_HOLDS_FILE,
};
use limnium_core::{SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-worm-sync-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn set_credentials(tag: &str) -> (String, String) {
    let access = format!("LIMNIUM_WORMSYNC_{tag}_ACCESS");
    let secret = format!("LIMNIUM_WORMSYNC_{tag}_SECRET");
    std::env::set_var(&access, "AKIAWORMSYNCEXAMPLE00");
    std::env::set_var(&secret, format!("worm-sync-secret-{tag}"));
    (access, secret)
}

fn credential_ref(access_env: &str, secret_env: &str) -> S3CredentialRef {
    S3CredentialRef {
        access_key_env: access_env.to_string(),
        secret_key_env: secret_env.to_string(),
        session_token_env: None,
        credentials_file: None,
        profile: None,
    }
}

fn transport(
    mock: &MockS3,
    bucket: &str,
    prefix: &str,
    access_env: &str,
    secret_env: &str,
) -> S3Transport {
    S3Transport {
        endpoint: mock.endpoint().to_string(),
        bucket: bucket.to_string(),
        region: "us-east-1".to_string(),
        prefix: prefix.to_string(),
        path_style: true,
        object_class: None,
        credentials: credential_ref(access_env, secret_env),
        max_attempts: 1,
        retry_delay_ms: 0,
        multipart_threshold: DEFAULT_MULTIPART_THRESHOLD,
        part_size: DEFAULT_PART_SIZE,
        restore: None,
    }
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        for byte in z.to_le_bytes() {
            if out.len() == len {
                break;
            }
            out.push(byte);
        }
    }
    out
}

fn placement_provider(name: &str, object_lock: bool) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "failure_domain": name,
        "media": "object",
        "local": false,
        "object_lock": object_lock
    })
}

#[allow(clippy::needless_pass_by_value)]
fn write_policy(vault_dir: &Path, placement: serde_json::Value, worm: serde_json::Value) {
    std::fs::write(
        vault_dir.join("policy.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "placement": { "providers": placement },
            "worm": worm
        }))
        .expect("policy json"),
    )
    .expect("write policy");
}

fn compliance_worm() -> serde_json::Value {
    serde_json::json!({ "mode": "compliance", "retention_days": 30 })
}

fn make_provider_config(mock: &MockS3, bucket: &str, access: &str, secret: &str) -> ProviderConfig {
    ProviderConfig {
        providers: vec![ProviderEndpoint {
            id: "b2".to_string(),
            transport: ProviderTransport::S3(transport(mock, bucket, "slabs/", access, secret)),
            latency_ms: 0,
            storage_class: None,
        }],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    }
}

fn seed_single_snapshot(work: &Path, name: &str) -> (Vault, PathBuf) {
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join(format!("{name}.bin")), noise(200_000, 7)).expect("write");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, name, &SnapshotOptions::default())
        .expect("snapshot");
    (vault, src)
}

fn seed_two_snapshots(work: &Path) -> Vault {
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(400_000, 1)).expect("write baseline");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "baseline", &SnapshotOptions::default())
        .expect("baseline");
    std::fs::write(src.join("data.bin"), noise(400_000, 2)).expect("write second");
    vault
        .snapshot(&src, "second", &SnapshotOptions::default())
        .expect("second");
    vault
}

/// Remote object names (relative to the provider prefix) the mock holds
/// for a synced vault: every slab object + `snapshots/<manifest>`.
fn mock_bare_names(mock: &MockS3, bucket: &str) -> Vec<String> {
    mock.object_keys(bucket)
        .into_iter()
        .filter_map(|key| key.strip_prefix("slabs/").map(str::to_string))
        .collect()
}

fn slab_names_by_id(vault: &Vault) -> BTreeMap<limnifs_format::SlabId, String> {
    vault
        .slab_locators()
        .into_iter()
        .filter_map(|(slab_id, locators, _)| {
            let name = locators
                .iter()
                .find_map(|uri| parse_provider_locator(uri).map(|(_, name)| name.to_string()))?;
            Some((slab_id, name))
        })
        .collect()
}

/// Bare object names a held snapshot set requires (manifests + slabs).
fn desired_names(vault: &mut Vault, holds: &[u64]) -> BTreeSet<String> {
    let slabs = slab_names_by_id(vault);
    let mut names = BTreeSet::new();
    for &seq in holds {
        let manifest = vault
            .snapshots()
            .iter()
            .find(|entry| entry.seq == seq)
            .map(|entry| entry.manifest.clone())
            .expect("snapshot in catalog");
        names.insert(format!("snapshots/{manifest}"));
        for slab_id in vault.snapshot_slab_ids(seq).expect("snapshot slab ids") {
            names.insert(slabs[&slab_id].clone());
        }
    }
    names
}

// ---------------------------------------------------------------------------
// Feature 1: `limnium worm sync-manifests`
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn manifest_sync_uploads_and_locks_manifests() {
    let work = workdir("manifest-success");
    let (mut vault, _src) = seed_single_snapshot(&work, "only");
    let vault_dir = work.join("vault");
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("MANIFEST");
    let config = make_provider_config(&mock, "limnium-test", &access, &secret);
    config.save(&vault_dir).expect("save providers");
    vault
        .set_provider_config(&config)
        .expect("apply provider config");
    write_policy(
        &vault_dir,
        serde_json::json!([placement_provider("b2", true)]),
        compliance_worm(),
    );

    // General cloud_sync stays slabs-only: no manifest is uploaded by it.
    let sync_report = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("cloud sync");
    assert!(sync_report.complete, "{sync_report:?}");
    let keys_after_slabs = mock.object_keys("limnium-test");
    assert!(
        keys_after_slabs
            .iter()
            .all(|key| !key.contains("snapshots/")),
        "cloud_sync must not upload manifests: {keys_after_slabs:?}"
    );
    mock.reset_requests();

    let now = limnium_core::now_ms();
    let report = sync_manifests(
        &vault,
        &ManifestSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: false,
        },
        now,
    )
    .expect("manifest sync");
    assert!(report.complete, "{report:?}");
    assert!(report.failures.is_empty(), "{report:?}");
    let manifests: Vec<String> = vault
        .snapshots()
        .iter()
        .map(|entry| entry.manifest.clone())
        .collect();
    assert_eq!(report.manifests_total, manifests.len());
    assert_eq!(report.uploaded, manifests.len() as u64);
    assert_eq!(report.planned_uploads, manifests.len() as u64);
    assert_eq!(report.skipped, 0);
    assert!(report.bytes_uploaded > 0);
    assert_eq!(report.bytes_uploaded, report.bytes_planned);
    assert_eq!(report.providers, vec!["b2".to_string()]);
    assert_eq!(report.cost_preview.len(), 1);
    assert_eq!(report.cost_preview[0].objects, manifests.len() as u64);

    // Bucket Object Lock enabled; each manifest object has COMPLIANCE retention.
    assert!(mock.object_lock_enabled("limnium-test"));
    for manifest in &manifests {
        let key = format!("slabs/snapshots/{manifest}");
        assert!(mock.get_object("limnium-test", &key).is_some(), "{key}");
        let (mode, until) = mock
            .object_retention("limnium-test", &key)
            .unwrap_or_else(|| panic!("missing retention for {key}"));
        assert_eq!(mode, "COMPLIANCE");
        assert!(
            until >= now + 29 * 86_400_000,
            "retention {until} too short at {now}"
        );
    }

    // Ledger mirrors each manifest lock under `manifest:<file>`.
    let ledger = WormLedger::load(&vault_dir).expect("ledger");
    for manifest in &manifests {
        let key = format!("manifest:{manifest}");
        let record = ledger
            .objects
            .get(&key)
            .unwrap_or_else(|| panic!("missing {key}"));
        assert_eq!(record.kind, WormObjectKind::Manifest);
        assert_eq!(record.provider, "b2");
        assert_eq!(record.mode, ObjectLockMode::Compliance);
    }
    assert!(ledger.verify_chain().valid, "{:?}", ledger.verify_chain());

    // Rerun: every manifest/provider pair is skipped, no PUTs, same ledger.
    let audit_before = ledger.audit.len();
    mock.reset_requests();
    let again = sync_manifests(
        &vault,
        &ManifestSyncOptions {
            providers: Vec::new(),
            dry_run: false,
        },
        now + 1_000,
    )
    .expect("manifest sync rerun");
    assert!(again.complete, "{again:?}");
    assert_eq!(again.uploaded, 0);
    assert_eq!(again.skipped, manifests.len() as u64);
    assert_eq!(again.planned_uploads, 0);
    assert!(again.failures.is_empty(), "{again:?}");
    let requests = mock.requests();
    assert!(
        requests.iter().all(|request| request.method != "PUT"),
        "rerun must not PUT locked manifests"
    );
    let ledger_after = WormLedger::load(&vault_dir).expect("ledger");
    assert_eq!(ledger_after.audit.len(), audit_before);
}

#[test]
fn manifest_sync_dry_run_makes_zero_requests() {
    let work = workdir("manifest-dry");
    let (vault, _src) = seed_single_snapshot(&work, "dry");
    let vault_dir = work.join("vault");
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("DRY");
    let config = make_provider_config(&mock, "limnium-test", &access, &secret);
    config.save(&vault_dir).expect("save providers");
    write_policy(
        &vault_dir,
        serde_json::json!([placement_provider("b2", true)]),
        compliance_worm(),
    );

    let report = sync_manifests(
        &vault,
        &ManifestSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: true,
        },
        limnium_core::now_ms(),
    )
    .expect("dry-run manifest sync");
    assert!(report.dry_run);
    assert!(report.complete, "{report:?}");
    assert_eq!(report.manifests_total, 1);
    assert_eq!(report.planned_uploads, 1);
    assert_eq!(report.uploaded, 0);
    assert_eq!(report.skipped, 0);
    assert!(report.bytes_planned > 0);
    assert_eq!(report.bytes_uploaded, 0);
    assert!(
        mock.requests().is_empty(),
        "dry-run must make zero requests"
    );
    assert!(!mock.object_lock_enabled("limnium-test"));
    assert_eq!(mock.object_keys("limnium-test").len(), 0);
    assert!(
        !vault_dir.join("worm-lock.json").exists(),
        "dry-run must not write the ledger"
    );
}

#[test]
fn manifest_sync_refuses_without_active_policy_lock_manifests_or_eligible_provider() {
    let work = workdir("manifest-refuse");
    let (mut vault, _src) = seed_single_snapshot(&work, "refuse");
    let vault_dir = work.join("vault");
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("REFUSE");
    let config = make_provider_config(&mock, "limnium-test", &access, &secret);
    config.save(&vault_dir).expect("save providers");
    let options = ManifestSyncOptions {
        providers: vec!["b2".to_string()],
        dry_run: false,
    };

    // No policy at all: WORM is inactive.
    let error = sync_manifests(&vault, &options, limnium_core::now_ms())
        .expect_err("inactive worm policy must refuse");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(error.to_string().contains("WORM Object Lock"), "{error}");

    // Active policy, but lock_manifests is false.
    write_policy(
        &vault_dir,
        serde_json::json!([placement_provider("b2", true)]),
        serde_json::json!({
            "mode": "compliance",
            "retention_days": 30,
            "lock_manifests": false,
            "lock_slabs": true
        }),
    );
    let error = sync_manifests(&vault, &options, limnium_core::now_ms())
        .expect_err("lock_manifests=false must refuse");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(error.to_string().contains("lock_manifests"), "{error}");

    // Active policy with no placement providers (local ledger guard only).
    write_policy(&vault_dir, serde_json::json!([]), compliance_worm());
    let error = sync_manifests(&vault, &options, limnium_core::now_ms())
        .expect_err("no eligible provider must refuse");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");

    // Sanity: the vault itself is untouched by the refusals.
    assert!(mock.requests().is_empty());
    let _ = &mut vault;
}

#[test]
fn manifest_sync_refuses_retrieval_class_and_ineligible_providers() {
    let work = workdir("manifest-targets");
    let (vault, _src) = seed_single_snapshot(&work, "targets");
    let vault_dir = work.join("vault");
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("TARGETS");
    let mut config = make_provider_config(&mock, "limnium-test", &access, &secret);
    // Add a second configured S3 provider that is NOT object_lock-eligible.
    config.providers.push(ProviderEndpoint {
        id: "r2".to_string(),
        transport: ProviderTransport::S3(transport(&mock, "limnium-test", "r2/", &access, &secret)),
        latency_ms: 0,
        storage_class: None,
    });
    config.providers.sort_by(|a, b| a.id.cmp(&b.id));
    config.save(&vault_dir).expect("save providers");
    write_policy(
        &vault_dir,
        serde_json::json!([placement_provider("b2", true)]),
        compliance_worm(),
    );

    // Explicit ineligible provider is refused.
    let error = sync_manifests(
        &vault,
        &ManifestSyncOptions {
            providers: vec!["r2".to_string()],
            dry_run: true,
        },
        limnium_core::now_ms(),
    )
    .expect_err("ineligible explicit provider");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(error.to_string().contains("r2"), "{error}");

    // Explicit unconfigured provider is refused.
    let error = sync_manifests(
        &vault,
        &ManifestSyncOptions {
            providers: vec!["nope".to_string()],
            dry_run: true,
        },
        limnium_core::now_ms(),
    )
    .expect_err("unconfigured provider");
    assert!(matches!(error, VaultError::Corrupt(_)), "{error}");

    // Default targets skip the non-eligible provider with a warning.
    let report = sync_manifests(
        &vault,
        &ManifestSyncOptions {
            providers: Vec::new(),
            dry_run: true,
        },
        limnium_core::now_ms(),
    )
    .expect("default targets");
    assert_eq!(report.providers, vec!["b2".to_string()]);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("r2") && warning.contains("not eligible")),
        "{:?}",
        report.warnings
    );

    // Retrieval-class provider (cold storage class) is refused.
    let mut cold = config.clone();
    cold.providers[0].storage_class = Some(StorageClass::Cold);
    cold.save(&vault_dir).expect("save cold providers");
    let error = sync_manifests(
        &vault,
        &ManifestSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: true,
        },
        limnium_core::now_ms(),
    )
    .expect_err("retrieval-class provider");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(error.to_string().contains("retrieval-class"), "{error}");

    // A GLACIER object-class S3 transport is retrieval-class too.
    cold.providers[0].storage_class = None;
    if let ProviderTransport::S3(ref mut s3) = cold.providers[0].transport {
        s3.object_class = Some("GLACIER".to_string());
    }
    cold.save(&vault_dir).expect("save glacier providers");
    let error = sync_manifests(
        &vault,
        &ManifestSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: true,
        },
        limnium_core::now_ms(),
    )
    .expect_err("glacier provider");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(error.to_string().contains("retrieval-class"), "{error}");
}

#[test]
fn manifest_sync_reports_missing_local_manifest_as_failure() {
    let work = workdir("manifest-missing");
    let (vault, _src) = seed_single_snapshot(&work, "missing");
    let vault_dir = work.join("vault");
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("MISSING");
    let config = make_provider_config(&mock, "limnium-test", &access, &secret);
    config.save(&vault_dir).expect("save providers");
    write_policy(
        &vault_dir,
        serde_json::json!([placement_provider("b2", true)]),
        compliance_worm(),
    );
    let manifest = vault.snapshots()[0].manifest.clone();
    std::fs::remove_file(vault_dir.join("snapshots").join(&manifest)).expect("remove manifest");

    let report = sync_manifests(
        &vault,
        &ManifestSyncOptions::default(),
        limnium_core::now_ms(),
    )
    .expect("manifest sync with missing local manifest");
    assert!(!report.complete);
    assert_eq!(report.uploaded, 0);
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].manifest, manifest);
    assert_eq!(report.failures[0].provider, "local");
    assert_eq!(mock.object_keys("limnium-test").len(), 0);
    assert!(
        mock.requests()
            .iter()
            .all(|request| request.query("retention").is_none()),
        "no manifest upload or retention call for an unreadable manifest"
    );
}

// ---------------------------------------------------------------------------
// Feature 2: `limnium hold sync-providers`
// ---------------------------------------------------------------------------

fn sync_vault_to_mock(
    vault: &mut Vault,
    vault_dir: &Path,
    mock: &MockS3,
    access: &str,
    secret: &str,
) {
    let config = make_provider_config(mock, "limnium-test", access, secret);
    config.save(vault_dir).expect("save providers");
    vault
        .set_provider_config(&config)
        .expect("apply provider config");
    write_policy(
        vault_dir,
        serde_json::json!([placement_provider("b2", true)]),
        compliance_worm(),
    );
    let report = cloud_sync(
        vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("cloud sync");
    assert!(report.complete, "{report:?}");
    let now = limnium_core::now_ms();
    let report = sync_manifests(
        vault,
        &ManifestSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: false,
        },
        now,
    )
    .expect("manifest sync");
    assert!(report.complete, "{report:?}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn provider_hold_sync_adds_clears_and_is_idempotent() {
    let work = workdir("holds-lifecycle");
    let mut vault = seed_two_snapshots(&work);
    let vault_dir = work.join("vault");
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("HOLDS");
    sync_vault_to_mock(&mut vault, &vault_dir, &mock, &access, &secret);

    // An unrelated object that belongs to no held snapshot.
    mock.put_object("limnium-test", "slabs/unrelated.bin", b"not managed");
    let all_keys = mock_bare_names(&mock, "limnium-test");

    // Hold both snapshots.
    pin_snapshots(&vault_dir, &[1, 2], false).expect("pin holds");
    let expected_both = desired_names(&mut vault, &[1, 2]);
    assert_eq!(
        expected_both,
        all_keys
            .iter()
            .filter(|name| name.as_str() != "unrelated.bin")
            .cloned()
            .collect::<BTreeSet<_>>(),
        "held union covers every synced manifest/slab object"
    );
    // snapshot_slab_ids is deterministic (ascending, unique).
    let slab_ids = vault.snapshot_slab_ids(1).expect("slab ids");
    let mut sorted = slab_ids.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(slab_ids, sorted);

    mock.reset_requests();
    let now = limnium_core::now_ms();
    let report = sync_provider_holds(&mut vault, &ProviderHoldSyncOptions::default(), now)
        .expect("provider hold sync");
    assert!(report.complete, "{report:?}");
    assert!(report.failures.is_empty(), "{report:?}");
    assert_eq!(report.missing, 0);
    assert_eq!(report.holds, vec![1, 2]);
    assert_eq!(report.providers, vec!["b2".to_string()]);
    assert_eq!(report.objects_desired, expected_both.len() as u64);
    assert_eq!(report.adds, expected_both.len() as u64);
    assert_eq!(report.removes, 0);
    assert_eq!(report.unchanged, 0);
    assert!(report.written);
    for name in &expected_both {
        assert!(
            mock.object_legal_hold("limnium-test", &format!("slabs/{name}")),
            "expected legal hold ON for {name}"
        );
    }
    assert!(
        !mock.object_legal_hold("limnium-test", "slabs/unrelated.bin"),
        "objects outside the mapped set must not be touched"
    );

    // State file records provider -> object -> owning snapshot seqs.
    let state_path = vault_dir.join(PROVIDER_HOLDS_FILE);
    let state = ProviderHoldsState::load(&vault_dir).expect("state");
    assert_eq!(state.version, limnium_core::worm::PROVIDER_HOLDS_VERSION);
    let recorded = state.providers.get("b2").expect("b2 state");
    assert_eq!(
        recorded.keys().cloned().collect::<BTreeSet<_>>(),
        expected_both
    );
    for record in recorded.values() {
        assert_ne!(record.snapshots.len(), 0);
    }

    // Rerun is idempotent: zero legal-hold API calls, all unchanged.
    mock.reset_requests();
    let again = sync_provider_holds(&mut vault, &ProviderHoldSyncOptions::default(), now + 1)
        .expect("provider hold sync rerun");
    assert!(again.complete, "{again:?}");
    assert_eq!(again.adds, 0);
    assert_eq!(again.removes, 0);
    assert_eq!(again.unchanged, expected_both.len() as u64);
    assert!(
        mock.requests()
            .iter()
            .all(|request| request.query("legal-hold").is_none()),
        "unchanged objects must not call the legal-hold API"
    );

    // Release snapshot 2: only snapshot-1 objects stay held.
    unpin_snapshots(&vault_dir, &[2], false).expect("unpin snapshot 2");
    let expected_one = desired_names(&mut vault, &[1]);
    let released: BTreeSet<String> = expected_both.difference(&expected_one).cloned().collect();
    assert!(!released.is_empty(), "snapshot 2 must own some objects");
    let partial = sync_provider_holds(&mut vault, &ProviderHoldSyncOptions::default(), now + 2)
        .expect("provider hold sync after release");
    assert!(partial.complete, "{partial:?}");
    assert_eq!(partial.holds, vec![1]);
    assert_eq!(partial.objects_desired, expected_one.len() as u64);
    assert_eq!(partial.adds, 0);
    assert_eq!(partial.removes, released.len() as u64);
    assert_eq!(partial.unchanged, expected_one.len() as u64);
    for name in &released {
        assert!(
            !mock.object_legal_hold("limnium-test", &format!("slabs/{name}")),
            "expected legal hold OFF for {name}"
        );
    }
    for name in &expected_one {
        assert!(
            mock.object_legal_hold("limnium-test", &format!("slabs/{name}")),
            "expected legal hold still ON for {name}"
        );
    }

    // Release the last hold: everything is cleared and state is empty.
    unpin_snapshots(&vault_dir, &[1], false).expect("unpin snapshot 1");
    let cleared = sync_provider_holds(&mut vault, &ProviderHoldSyncOptions::default(), now + 3)
        .expect("provider hold sync zero holds");
    assert!(cleared.complete, "{cleared:?}");
    assert_eq!(cleared.holds.len(), 0);
    assert_eq!(cleared.objects_desired, 0);
    assert_eq!(cleared.adds, 0);
    assert_eq!(cleared.removes, expected_one.len() as u64);
    assert_eq!(cleared.unchanged, 0);
    for name in &all_keys {
        assert!(
            !mock.object_legal_hold("limnium-test", &format!("slabs/{name}")),
            "expected every legal hold OFF for {name}"
        );
    }
    let state = ProviderHoldsState::load(&vault_dir).expect("state");
    assert!(state.providers.is_empty(), "{state:?}");
    assert!(state_path.exists());

    // With zero holds and empty state the command is a clean no-op.
    mock.reset_requests();
    let noop = sync_provider_holds(&mut vault, &ProviderHoldSyncOptions::default(), now + 4)
        .expect("provider hold sync noop");
    assert!(noop.complete, "{noop:?}");
    assert_eq!(noop.adds, 0);
    assert_eq!(noop.removes, 0);
    assert!(mock
        .requests()
        .iter()
        .all(|request| request.query("legal-hold").is_none()));
}

#[test]
fn provider_hold_sync_dry_run_makes_zero_requests_and_writes_no_state() {
    let work = workdir("holds-dry");
    let mut vault = seed_two_snapshots(&work);
    let vault_dir = work.join("vault");
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("HOLDSDRY");
    sync_vault_to_mock(&mut vault, &vault_dir, &mock, &access, &secret);
    pin_snapshots(&vault_dir, &[1], false).expect("pin hold");
    let expected = desired_names(&mut vault, &[1]);

    mock.reset_requests();
    let report = sync_provider_holds(
        &mut vault,
        &ProviderHoldSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: true,
        },
        limnium_core::now_ms(),
    )
    .expect("dry-run provider hold sync");
    assert!(report.dry_run);
    assert!(report.complete, "{report:?}");
    assert_eq!(report.holds, vec![1]);
    assert_eq!(report.objects_desired, expected.len() as u64);
    assert_eq!(report.adds, expected.len() as u64);
    assert_eq!(report.removes, 0);
    assert_eq!(report.unchanged, 0);
    assert!(!report.written);
    assert_eq!(report.add_objects.len(), expected.len());
    assert!(
        mock.requests().is_empty(),
        "dry-run must make zero requests"
    );
    assert!(!vault_dir.join(PROVIDER_HOLDS_FILE).exists());
    for name in &expected {
        assert!(!mock.object_legal_hold("limnium-test", &format!("slabs/{name}")));
    }
}

#[test]
fn provider_hold_sync_skips_missing_remote_objects_and_retries() {
    let work = workdir("holds-missing");
    let mut vault = seed_two_snapshots(&work);
    let vault_dir = work.join("vault");
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("HOLDSMISS");
    let config = make_provider_config(&mock, "limnium-test", &access, &secret);
    config.save(&vault_dir).expect("save providers");
    vault
        .set_provider_config(&config)
        .expect("apply provider config");
    write_policy(
        &vault_dir,
        serde_json::json!([placement_provider("b2", true)]),
        compliance_worm(),
    );
    // Sync slabs only: manifests are absent on the provider.
    let sync_report = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("cloud sync");
    assert!(sync_report.complete, "{sync_report:?}");
    pin_snapshots(&vault_dir, &[1], false).expect("pin hold");

    let expected = desired_names(&mut vault, &[1]);
    let manifest_name = format!(
        "snapshots/{}",
        vault
            .snapshots()
            .iter()
            .find(|entry| entry.seq == 1)
            .map(|entry| entry.manifest.clone())
            .expect("snapshot 1")
    );
    let slab_count = expected.len() - 1;

    let now = limnium_core::now_ms();
    let report = sync_provider_holds(&mut vault, &ProviderHoldSyncOptions::default(), now)
        .expect("provider hold sync with missing manifest");
    assert!(!report.complete, "missing objects leave the run incomplete");
    assert!(report.failures.is_empty(), "{report:?}");
    assert_eq!(report.missing, 1);
    assert_eq!(report.adds, slab_count as u64);
    assert_eq!(report.unchanged, 0);
    assert_eq!(report.missing_objects.len(), 1);
    assert_eq!(report.missing_objects[0].provider, "b2");
    assert_eq!(report.missing_objects[0].object, manifest_name);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains(&manifest_name) && warning.contains("missing")),
        "{:?}",
        report.warnings
    );
    for name in &expected {
        let held = mock.object_legal_hold("limnium-test", &format!("slabs/{name}"));
        assert_eq!(held, name != &manifest_name, "{name}");
    }

    // Once the manifest is synced, the next run adds only the manifest.
    let manifest_sync = sync_manifests(
        &vault,
        &ManifestSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: false,
        },
        now + 1,
    )
    .expect("manifest sync");
    assert!(manifest_sync.complete, "{manifest_sync:?}");
    let retried = sync_provider_holds(&mut vault, &ProviderHoldSyncOptions::default(), now + 2)
        .expect("provider hold sync retry");
    assert!(retried.complete, "{retried:?}");
    assert_eq!(retried.missing, 0);
    assert_eq!(retried.adds, 1);
    assert_eq!(retried.unchanged, slab_count as u64);
    assert!(mock.object_legal_hold("limnium-test", &format!("slabs/{manifest_name}")));
}

#[test]
fn provider_hold_sync_requires_active_policy_and_s3_object_lock_provider() {
    let work = workdir("holds-refuse");
    let mut vault = seed_two_snapshots(&work);
    let vault_dir = work.join("vault");
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("HOLDSREFUSE");
    let config = make_provider_config(&mock, "limnium-test", &access, &secret);
    config.save(&vault_dir).expect("save providers");

    // Inactive policy.
    let error = sync_provider_holds(&mut vault, &ProviderHoldSyncOptions::default(), 1)
        .expect_err("inactive policy must refuse");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(error.to_string().contains("WORM Object Lock"), "{error}");

    // Active policy but no object-lock-eligible provider (local guard only).
    write_policy(&vault_dir, serde_json::json!([]), compliance_worm());
    let error = sync_provider_holds(&mut vault, &ProviderHoldSyncOptions::default(), 1)
        .expect_err("no eligible provider must refuse");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");

    // Retrieval-class provider is refused.
    write_policy(
        &vault_dir,
        serde_json::json!([placement_provider("b2", true)]),
        compliance_worm(),
    );
    let mut cold = config.clone();
    cold.providers[0].storage_class = Some(StorageClass::Cold);
    cold.save(&vault_dir).expect("save cold providers");
    let error = sync_provider_holds(&mut vault, &ProviderHoldSyncOptions::default(), 1)
        .expect_err("retrieval-class provider must refuse");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(error.to_string().contains("retrieval-class"), "{error}");

    // Explicit ineligible provider is refused.
    config.save(&vault_dir).expect("restore providers");
    let mut config_two = config.clone();
    config_two.providers.push(ProviderEndpoint {
        id: "nas".to_string(),
        transport: ProviderTransport::S3(transport(
            &mock,
            "limnium-test",
            "nas/",
            &access,
            &secret,
        )),
        latency_ms: 0,
        storage_class: None,
    });
    config_two.save(&vault_dir).expect("save two providers");
    let error = sync_provider_holds(
        &mut vault,
        &ProviderHoldSyncOptions {
            providers: vec!["nas".to_string()],
            dry_run: true,
        },
        1,
    )
    .expect_err("ineligible explicit provider must refuse");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(error.to_string().contains("nas"), "{error}");
    assert!(mock.requests().is_empty());
}
