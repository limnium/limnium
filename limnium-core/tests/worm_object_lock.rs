//! Real S3 Object Lock / WORM enforcement against the local mock S3
//! server (#115): bucket configuration, per-object retention/legal
//! hold, the `S3WormStore` adapter, ledger mirroring, upload path
//! mapping, and provider refusal handling.

mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use common::MockS3;
use limnium_core::cloud::{cloud_sync, CloudSyncOptions};
use limnium_core::provider_route::{ProviderConfig, ProviderEndpoint, ProviderTransport};
use limnium_core::redundancy::ObjectLockMode;
use limnium_core::s3::{
    S3Client, S3CredentialRef, S3ObjectLockConfiguration, S3Transport, DEFAULT_MULTIPART_THRESHOLD,
    DEFAULT_PART_SIZE,
};
use limnium_core::vaultkeys::SigningIdentity;
use limnium_core::worm::{self, S3WormStore, WormLedger, WormObjectKind, WormPolicy, WormStore};
use limnium_core::{RetentionPolicy, SnapshotOptions, Vault, VaultError};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-worm-lock-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn set_credentials(tag: &str) -> (String, String) {
    let access = format!("LIMNIUM_WORM_{tag}_ACCESS");
    let secret = format!("LIMNIUM_WORM_{tag}_SECRET");
    std::env::set_var(&access, "AKIAWORMEXAMPLE00000");
    std::env::set_var(&secret, format!("worm-secret-{tag}"));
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

fn compliance_policy() -> WormPolicy {
    WormPolicy {
        mode: ObjectLockMode::Compliance,
        retention_days: 30,
        ..WormPolicy::default()
    }
}

#[test]
fn bucket_object_lock_configuration_roundtrips_over_sigv4() {
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("CONFIG");
    let transport = transport(&mock, "limnium-test", "slabs/", &access, &secret);
    let client = S3Client::from_transport(&transport).expect("client");

    // A plain bucket reports Object Lock disabled.
    let initial = client
        .get_object_lock_configuration()
        .expect("get initial config");
    assert!(!initial.enabled);
    assert_eq!(initial.default_mode, None);

    let config = S3ObjectLockConfiguration {
        enabled: true,
        default_mode: Some(ObjectLockMode::Compliance),
        default_retention_days: Some(30),
    };
    client
        .put_object_lock_configuration(&config)
        .expect("put config");
    assert!(mock.object_lock_enabled("limnium-test"));
    let loaded = client
        .get_object_lock_configuration()
        .expect("get configured");
    assert_eq!(loaded, config);

    let requests = mock.requests();
    let put = requests
        .iter()
        .find(|request| request.method == "PUT" && request.query("object-lock").is_some())
        .expect("PutObjectLockConfiguration recorded");
    assert_eq!(put.path, "/limnium-test");
    assert!(
        put.authorization
            .as_deref()
            .is_some_and(|header| header.starts_with("AWS4-HMAC-SHA256 ")),
        "Object Lock calls must be SigV4 signed"
    );
    let body = String::from_utf8_lossy(&put.body);
    assert!(
        body.contains("<ObjectLockEnabled>Enabled</ObjectLockEnabled>"),
        "{body}"
    );
    assert!(body.contains("<Mode>COMPLIANCE</Mode>"), "{body}");
    assert!(body.contains("<Days>30</Days>"), "{body}");
    let get = requests
        .iter()
        .find(|request| request.method == "GET" && request.query("object-lock").is_some())
        .expect("GetObjectLockConfiguration recorded");
    assert_eq!(get.path, "/limnium-test");
}

#[test]
#[allow(clippy::too_many_lines)]
fn s3_worm_store_applies_retention_legal_hold_and_refuses_locked_deletes() {
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("STORE");
    let transport = transport(&mock, "limnium-test", "slabs/", &access, &secret);
    let mut store = S3WormStore::from_transport(&transport).expect("store");
    let policy = compliance_policy();

    // ensure_bucket_lock reads the configuration and sets it when absent.
    assert!(!store.get_bucket_lock().expect("get bucket lock").enabled);
    let ensured = store
        .ensure_bucket_lock(&policy)
        .expect("ensure bucket lock");
    assert!(ensured.enabled);
    assert_eq!(ensured.default_mode, Some(ObjectLockMode::Compliance));
    assert_eq!(ensured.default_retention_days, Some(30));
    assert!(mock.object_lock_enabled("limnium-test"));

    let now = limnium_core::now_ms();
    let mut ledger = WormLedger::default();
    let slab = worm::worm_store_put(
        &mut store,
        &mut ledger,
        &policy,
        WormObjectKind::Slab,
        "slab-1.bin",
        b"slab-bytes",
        "b2",
        now,
        None,
    )
    .expect("put slab")
    .expect("locked slab");
    let manifest = worm::worm_store_put(
        &mut store,
        &mut ledger,
        &policy,
        WormObjectKind::Manifest,
        "000001-a.lim",
        b"manifest-bytes",
        "b2",
        now,
        None,
    )
    .expect("put manifest")
    .expect("locked manifest");
    assert_eq!(slab.locked_until_ms, now + 30 * 86_400_000);
    assert_eq!(manifest.kind, WormObjectKind::Manifest);
    assert!(ledger.verify_chain().valid, "{:?}", ledger.verify_chain());

    // Provider retention matches the ledger record (both kinds).
    let (mode, until) = mock
        .object_retention("limnium-test", "slabs/slab-1.bin")
        .expect("slab retention");
    assert_eq!(mode, "COMPLIANCE");
    assert_eq!(until, slab.locked_until_ms);
    let (mode, until) = mock
        .object_retention("limnium-test", "slabs/000001-a.lim")
        .expect("manifest retention");
    assert_eq!(mode, "COMPLIANCE");
    assert_eq!(until, manifest.locked_until_ms);

    let retention = store
        .get_retention("slab-1.bin")
        .expect("get retention")
        .expect("retention present");
    assert_eq!(retention.mode, ObjectLockMode::Compliance);
    assert_eq!(retention.retain_until_ms, slab.locked_until_ms);

    // Legal hold ON blocks delete until released; the S3 AccessDenied is
    // mapped to PolicyRefused.
    store
        .set_legal_hold("slab-1.bin", true)
        .expect("legal hold on");
    assert_eq!(
        store.get_legal_hold("slab-1.bin").expect("get legal hold"),
        Some(true)
    );
    let refused = store
        .delete_object("slab-1.bin", now)
        .expect_err("legal hold refuses delete");
    assert!(matches!(refused, VaultError::PolicyRefused(_)), "{refused}");
    assert!(mock
        .get_object("limnium-test", "slabs/slab-1.bin")
        .is_some());

    store
        .set_legal_hold("slab-1.bin", false)
        .expect("legal hold off");
    mock.set_clock_ms(now + 1_000);
    let refused = store
        .delete_object("slab-1.bin", now + 1_000)
        .expect_err("retention refuses delete");
    assert!(matches!(refused, VaultError::PolicyRefused(_)), "{refused}");
    assert!(refused.to_string().contains("AccessDenied"), "{refused}");
    assert!(mock
        .get_object("limnium-test", "slabs/slab-1.bin")
        .is_some());

    // Past the retention window the provider allows the delete.
    mock.set_clock_ms(slab.locked_until_ms);
    store
        .delete_object("slab-1.bin", slab.locked_until_ms)
        .expect("expired retention delete");
    assert!(mock
        .get_object("limnium-test", "slabs/slab-1.bin")
        .is_none());

    let requests = mock.requests();
    assert!(requests
        .iter()
        .any(|request| request.method == "PUT" && request.query("retention").is_some()));
    assert!(requests
        .iter()
        .any(|request| request.method == "GET" && request.query("retention").is_some()));
    assert!(requests
        .iter()
        .any(|request| request.method == "PUT" && request.query("legal-hold").is_some()));
    assert!(requests
        .iter()
        .any(|request| request.method == "GET" && request.query("legal-hold").is_some()));
    assert!(requests.iter().any(|request| request.method == "DELETE"));
}

#[test]
fn put_object_locked_sends_lock_headers_and_persists_retention() {
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    mock.enable_object_lock("limnium-test");
    let (access, secret) = set_credentials("HEADERS");
    let transport = transport(&mock, "limnium-test", "slabs/", &access, &secret);
    let client = S3Client::from_transport(&transport).expect("client");
    let until = 2_000_000_000_000u64;
    client
        .put_object_locked(
            "locked.bin",
            b"locked-bytes",
            ObjectLockMode::Governance,
            until,
        )
        .expect("put locked");
    let put = mock
        .requests()
        .into_iter()
        .rev()
        .find(|request| request.method == "PUT" && request.path.ends_with("/slabs/locked.bin"))
        .expect("locked PUT");
    assert_eq!(put.header("x-amz-object-lock-mode"), Some("GOVERNANCE"));
    assert_eq!(
        put.header("x-amz-object-lock-retain-until-date"),
        Some("2033-05-18T03:33:20Z")
    );
    let retention = client
        .get_object_retention("locked.bin")
        .expect("get retention")
        .expect("retention present");
    assert_eq!(retention.mode, ObjectLockMode::Governance);
    assert_eq!(retention.retain_until_ms, until);
    // Overwrite of a locked object is refused by the mock provider.
    let overwrite = client
        .put_object("locked.bin", b"replacement")
        .expect_err("locked overwrite refused");
    assert!(overwrite.is_access_denied(), "{overwrite}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cloud_sync_upload_enforces_worm_and_mirrors_signed_ledger() {
    let work = workdir("sync");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(400_000, 1)).expect("write baseline");

    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("SYNC");

    let signer = SigningIdentity::generate().expect("signer");
    let signer_path = work.join("signing.pem");
    signer.save_pem(&signer_path).expect("save signer");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "baseline", &SnapshotOptions::default())
        .expect("baseline");
    std::fs::write(src.join("data.bin"), noise(400_000, 2)).expect("write second");
    vault
        .snapshot(&src, "second", &SnapshotOptions::default())
        .expect("second");
    let slab_count = vault.slab_ids().len();
    assert!(slab_count >= 1, "expected slabs in the vault");

    let provider_transport =
        ProviderTransport::S3(transport(&mock, "limnium-test", "slabs/", &access, &secret));
    let provider_config = ProviderConfig {
        providers: vec![ProviderEndpoint {
            id: "b2".to_string(),
            transport: provider_transport,
            latency_ms: 0,
            storage_class: None,
        }],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    };
    provider_config.save(&vault_dir).expect("save providers");
    vault
        .set_provider_config(&provider_config)
        .expect("apply provider config");

    std::fs::write(
        vault_dir.join("policy.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "encryption": { "signing_key": signer_path.to_string_lossy() },
            "placement": {
                "providers": [{
                    "name": "b2",
                    "failure_domain": "b2",
                    "media": "object",
                    "local": false,
                    "object_lock": true
                }]
            },
            "worm": { "mode": "compliance", "retention_days": 30 }
        }))
        .expect("policy json"),
    )
    .expect("write policy");

    let options = CloudSyncOptions {
        providers: vec!["b2".to_string()],
        resume: false,
        ..CloudSyncOptions::default()
    };
    let report = cloud_sync(&mut vault, &options, &mut |_| {}).expect("cloud sync");
    assert!(report.complete, "{report:?}");
    assert!(report.failures.is_empty(), "{report:?}");
    assert_eq!(report.replicas_written, slab_count as u64);

    // Bucket Object Lock was configured and every uploaded slab got a
    // PutObjectRetention call matching the policy window.
    assert!(mock.object_lock_enabled("limnium-test"));
    let requests = mock.requests();
    let retention_calls = requests
        .iter()
        .filter(|request| request.method == "PUT" && request.query("retention").is_some())
        .count();
    assert_eq!(retention_calls, slab_count);
    let keys = mock.object_keys("limnium-test");
    assert_eq!(keys.len(), slab_count);
    let now = limnium_core::now_ms();
    for key in &keys {
        let (mode, until) = mock
            .object_retention("limnium-test", key)
            .unwrap_or_else(|| panic!("missing retention for {key}"));
        assert_eq!(mode, "COMPLIANCE");
        assert!(
            until >= now + 29 * 86_400_000,
            "retention {until} too short at {now}"
        );
    }

    // Ledger mirrors every lock; the audit chain is signed and valid.
    let ledger = WormLedger::load(&vault_dir).expect("load ledger");
    assert_eq!(ledger.objects.len(), slab_count);
    for record in ledger.objects.values() {
        assert_eq!(record.kind, WormObjectKind::Slab);
        assert_eq!(record.provider, "b2");
        assert_eq!(record.mode, ObjectLockMode::Compliance);
    }
    let verification = ledger.verify_chain_with(&worm::ChainVerifyOptions {
        trusted_signer: Some(signer.public_key_hex()),
        require_signature: true,
    });
    assert!(verification.valid, "{:?}", verification.errors);
    assert_eq!(verification.signed_entries, verification.entries);
    assert!(verification.entries >= slab_count);

    // Prune refuses while the ledger/provider locks are active.
    let retention = RetentionPolicy {
        keep_latest: Some(1),
        ..RetentionPolicy::default()
    };
    let error = vault
        .prune_with_policy(&retention)
        .expect_err("locked slabs refuse prune");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");

    // Provider-side delete is refused by the mock Object Lock too.
    let client = S3Client::from_transport(&transport(
        &mock,
        "limnium-test",
        "slabs/",
        &access,
        &secret,
    ))
    .expect("client");
    let key_name = keys[0].strip_prefix("slabs/").expect("prefix");
    let error = client.delete_object(key_name).expect_err("locked delete");
    assert!(error.is_access_denied(), "{error}");
}

#[test]
fn place_replicas_upload_enforces_worm_and_mirrors_ledger() {
    let work = workdir("place");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(400_000, 3)).expect("write");

    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("PLACE");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "baseline", &SnapshotOptions::default())
        .expect("baseline");
    let slab_count = vault.slab_ids().len();
    assert!(slab_count >= 1);

    let provider_config = ProviderConfig {
        providers: vec![ProviderEndpoint {
            id: "b2".to_string(),
            transport: ProviderTransport::S3(transport(
                &mock,
                "limnium-test",
                "slabs/",
                &access,
                &secret,
            )),
            latency_ms: 0,
            storage_class: None,
        }],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    };
    provider_config.save(&vault_dir).expect("save providers");
    vault
        .set_provider_config(&provider_config)
        .expect("apply provider config");
    std::fs::write(
        vault_dir.join("policy.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "placement": {
                "providers": [{
                    "name": "b2",
                    "failure_domain": "b2",
                    "media": "object",
                    "local": false,
                    "object_lock": true
                }]
            },
            "worm": { "mode": "governance", "retention_days": 14 }
        }))
        .expect("policy json"),
    )
    .expect("write policy");

    let report = vault
        .place_provider_replicas(&["b2".to_string()])
        .expect("place replicas");
    assert_eq!(report.replicas_written, slab_count as u64);
    let keys = mock.object_keys("limnium-test");
    assert_eq!(keys.len(), slab_count);
    for key in &keys {
        let (mode, _) = mock
            .object_retention("limnium-test", key)
            .unwrap_or_else(|| panic!("missing retention for {key}"));
        assert_eq!(mode, "GOVERNANCE");
    }
    let ledger = WormLedger::load(&vault_dir).expect("ledger");
    assert_eq!(ledger.objects.len(), slab_count);
    for record in ledger.objects.values() {
        assert_eq!(record.kind, WormObjectKind::Slab);
        assert_eq!(record.provider, "b2");
        assert_eq!(record.mode, ObjectLockMode::Governance);
    }
    assert!(ledger.verify_chain().valid);
}
