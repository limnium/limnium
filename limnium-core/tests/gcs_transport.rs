//! Native Google Cloud Storage JSON API transport tests (#206):
//! service-account RS256 JWT credential exchange, external-account
//! workload identity exchange, resumable uploads (including 308 resume),
//! holds/retention, soft-delete awareness/restore, range reads, error
//! classes, keychain credential refs, and provider routing/ledger.

#![allow(clippy::too_many_lines)]

mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use common::MockGcs;
use limnium_core::cost::{PriceBook, StorageClass};
use limnium_core::credentials::MemoryKeychain;
use limnium_core::gcs::{GcsClient, GcsCredentialRef, GcsError, GcsPutOptions, GcsTransport};
use limnium_core::policy::Policy;
use limnium_core::provider_route::{
    ProviderConfig, ProviderEndpoint, ProviderRouter, ProviderTransport,
};
use limnium_core::tierpolicy::{TierPolicy, TierStorageClasses};
use limnium_core::{SnapshotOptions, Vault, VaultConfig};

const TEST_KEY: &str = include_str!("fixtures/gcs/test-service-account.pem");
const TEST_PUB: &str = include_str!("fixtures/gcs/test-service-account.pub.pem");
const CLIENT_EMAIL: &str = "limnium-test@example.iam.gserviceaccount.com";

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-gcs-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn service_account_json(token_url: &str) -> String {
    serde_json::json!({
        "type": "service_account",
        "project_id": "limnium-test",
        "private_key_id": "test-key-id",
        "private_key": TEST_KEY,
        "client_email": CLIENT_EMAIL,
        "client_id": "1234567890",
        "token_uri": token_url,
    })
    .to_string()
}

fn write_credential(dir: &std::path::Path, name: &str, json: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, json).expect("write credentials");
    format!("file:{}", path.display())
}

fn transport(mock: &MockGcs, credentials_ref: String, bucket: &str) -> GcsTransport {
    let mut transport = GcsTransport::new(bucket);
    transport.endpoint = mock.endpoint().to_string();
    transport.prefix = "slabs/".to_string();
    transport.credentials = GcsCredentialRef {
        credentials_ref,
        token_url: Some(mock.token_url()),
        ..GcsCredentialRef::default()
    };
    transport.retry_delay_ms = 0;
    transport.max_attempts = 3;
    transport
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

#[test]
fn service_account_jwt_crud_range_and_error_classes() {
    let work = workdir("sa-crud");
    let mock = MockGcs::start();
    mock.create_bucket("limnium-test");
    mock.require_service_account(CLIENT_EMAIL, Some(TEST_PUB));
    let cred = write_credential(&work, "sa.json", &service_account_json(&mock.token_url()));
    let transport = transport(&mock, cred, "limnium-test");
    let client = GcsClient::from_transport(&transport).expect("client");

    // Resumable upload (single chunk), storage class applied.
    let payload = noise(50_000, 7);
    client.put_object("slab-1.bin", &payload).expect("put");
    assert_eq!(
        mock.object("limnium-test", "slabs/slab-1.bin").as_deref(),
        Some(payload.as_slice())
    );
    assert_eq!(
        mock.object_storage_class("limnium-test", "slabs/slab-1.bin")
            .as_deref(),
        Some("STANDARD")
    );

    // Token exchange happened once and was cached; every API request
    // carries the bearer token.
    assert_eq!(mock.token_requests(), 1);
    let requests = mock.requests();
    for request in &requests {
        if request.path == "/token" {
            continue;
        }
        assert_eq!(
            request.authorization.as_deref(),
            Some(format!("Bearer {}", mock.access_token()).as_str())
        );
    }
    // Resumable initiate + chunk PUT with Content-Range.
    let upload_put = requests
        .iter()
        .find(|request| request.method == "PUT" && request.path.starts_with("/upload/resumable/"))
        .expect("resumable PUT");
    assert_eq!(
        upload_put.header("content-range"),
        Some(format!("bytes 0-49999/{}", payload.len()).as_str())
    );

    // List, stat, head.
    let listed = client.list_objects("").expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "slab-1.bin");
    assert_eq!(listed[0].size, payload.len() as u64);
    let metadata = client
        .stat_object("slab-1.bin")
        .expect("stat")
        .expect("present");
    assert_eq!(metadata.size, payload.len() as u64);
    assert!(!metadata.soft_deleted);
    assert_eq!(
        client.head_object("slab-1.bin").expect("head"),
        Some(payload.len() as u64)
    );
    assert!(client
        .stat_object("missing.bin")
        .expect("stat missing")
        .is_none());
    assert!(matches!(
        client.get_object("missing.bin"),
        Err(GcsError::NotFound)
    ));

    // Whole and ranged reads.
    assert_eq!(client.get_object("slab-1.bin").expect("get"), payload);
    let range = client
        .get_object_range("slab-1.bin", 100, 250)
        .expect("range");
    assert_eq!(range, payload[100..350]);
    assert_eq!(
        client
            .get_object_range("slab-1.bin", 0, 0)
            .expect("empty range"),
        Vec::<u8>::new()
    );

    // Empty object upload (bytes */0 finalize).
    client.put_object("empty.bin", &[]).expect("put empty");
    assert_eq!(client.get_object("empty.bin").expect("get empty"), b"");

    // Delete is idempotent and removes the object.
    client.delete_object("slab-1.bin").expect("delete");
    client.delete_object("slab-1.bin").expect("delete again");
    assert!(mock
        .object_keys("limnium-test")
        .contains(&"slabs/empty.bin".to_string()));
    assert!(!mock
        .object_keys("limnium-test")
        .contains(&"slabs/slab-1.bin".to_string()));

    // Auth failures and retryable statuses are classified.
    mock.fail_next(503, 1);
    let listed = client.list_objects("").expect("retried list");
    assert_eq!(listed.len(), 1);
    mock.fail_next(401, 2);
    let error = client.list_objects("").expect_err("auth error");
    assert!(error.is_access_denied(), "{error:?}");
    mock.fail_next(403, 1);
    let error = client.list_objects("").expect_err("forbidden");
    assert!(error.is_access_denied(), "{error:?}");

    // Debug output never leaks credential material.
    let debug = format!("{client:?}");
    assert!(!debug.contains("BEGIN PRIVATE KEY"), "{debug}");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn resumable_upload_resumes_multi_chunk() {
    let work = workdir("resume");
    let mock = MockGcs::start();
    mock.create_bucket("limnium-test");
    mock.disable_auth();
    let cred = write_credential(&work, "sa.json", &service_account_json(&mock.token_url()));
    let mut transport = transport(&mock, cred, "limnium-test");
    transport.chunk_size = 4_000;
    transport.resumable_threshold = 1;
    let client = GcsClient::from_transport(&transport).expect("client");
    let payload = noise(10_000, 11);
    client.put_object("chunked.bin", &payload).expect("put");
    assert_eq!(
        mock.object("limnium-test", "slabs/chunked.bin").as_deref(),
        Some(payload.as_slice())
    );
    let chunk_puts = mock
        .requests()
        .into_iter()
        .filter(|request| request.method == "PUT" && request.path.starts_with("/upload/resumable/"))
        .count();
    assert_eq!(chunk_puts, 3, "three chunks");
}

#[test]
fn holds_retention_and_soft_delete_awareness() {
    let work = workdir("holds");
    let mock = MockGcs::start();
    mock.create_bucket("limnium-test");
    mock.disable_auth();
    let cred = write_credential(&work, "sa.json", &service_account_json(&mock.token_url()));
    let transport = transport(&mock, cred, "limnium-test");
    let client = GcsClient::from_transport(&transport).expect("client");

    // Object holds: delete is refused while held; releasing allows it.
    let options = GcsPutOptions {
        storage_class: Some("NEARLINE".to_string()),
        temporary_hold: true,
        event_based_hold: false,
    };
    client
        .put_object_with_options("held.bin", b"held-bytes", &options)
        .expect("put held");
    assert_eq!(
        mock.object_storage_class("limnium-test", "slabs/held.bin")
            .as_deref(),
        Some("NEARLINE")
    );
    assert_eq!(
        client.get_holds("held.bin").expect("holds"),
        Some((true, false))
    );
    let error = client.delete_object("held.bin").expect_err("held delete");
    assert!(error.is_held(), "{error:?}");
    client
        .set_holds("held.bin", Some(false), Some(true))
        .expect("set holds");
    assert_eq!(
        client.get_holds("held.bin").expect("holds"),
        Some((false, true))
    );
    client
        .set_holds("held.bin", Some(false), Some(false))
        .expect("clear holds");
    // Event-based hold was also enforced by the mock.
    assert!(mock
        .object_keys("limnium-test")
        .contains(&"slabs/held.bin".to_string()));

    // Soft delete awareness: delete moves to soft-deleted, list omits it,
    // list_soft_deleted reports it, restore brings it back.
    let mut soft = transport.clone();
    soft.storage_class = None;
    let soft_client = GcsClient::from_transport(&soft).expect("client");
    mock.set_soft_delete("limnium-test", 604_800);
    let bucket = soft_client.get_bucket().expect("bucket");
    assert_eq!(bucket.soft_delete_retention_secs, Some(604_800));
    soft_client
        .put_object("soft.bin", b"soft-bytes")
        .expect("put soft");
    soft_client.delete_object("soft.bin").expect("delete soft");
    let live = soft_client.list_objects("").expect("list");
    assert!(
        live.iter().all(|object| object.name != "soft.bin"),
        "{live:?}"
    );
    assert!(matches!(
        soft_client.get_object("soft.bin"),
        Err(GcsError::NotFound)
    ));
    let deleted = soft_client.list_soft_deleted("").expect("soft list");
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].name, "soft.bin");
    assert!(deleted[0].soft_deleted);
    assert!(deleted[0].soft_delete_time.is_some());
    soft_client.restore_object("soft.bin").expect("restore");
    assert_eq!(
        soft_client.get_object("soft.bin").expect("get restored"),
        b"soft-bytes"
    );
    let soft_remaining = soft_client.list_soft_deleted("").expect("soft list empty");
    assert_eq!(soft_remaining, Vec::new());

    // Bucket retention policy is readable and blocks deletion.
    client.put_bucket_retention(3_600).expect("retention");
    let bucket = client.get_bucket().expect("bucket");
    assert_eq!(bucket.retention_period_secs, Some(3_600));
    assert!(!bucket.retention_locked);
    client
        .put_object("retained.bin", b"retained")
        .expect("put retained");
    let error = client
        .delete_object("retained.bin")
        .expect_err("retention delete");
    assert!(error.is_held(), "{error:?}");

    // Create bucket idempotently through the client.
    let mut fresh = transport.clone();
    fresh.bucket = "brand-new".to_string();
    fresh.project = Some("limnium-test".to_string());
    let fresh_client = GcsClient::from_transport(&fresh).expect("client");
    assert!(matches!(
        fresh_client.list_objects(""),
        Err(GcsError::NotFound)
    ));
    fresh_client.create_bucket().expect("create bucket");
    fresh_client.create_bucket().expect("idempotent create");
    fresh_client.list_objects("").expect("list new bucket");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn external_account_workload_identity_and_impersonation() {
    let work = workdir("wi");
    let mock = MockGcs::start();
    mock.create_bucket("limnium-test");
    mock.require_external_subject("subject-token-value");
    let config = serde_json::json!({
        "type": "external_account",
        "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x",
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "token_url": mock.sts_url(),
        "service_account_impersonation_url": mock.impersonation_url(),
        "credential_source": {"file": "/nonexistent/because/ref/overrides"},
    });
    let subject_path = work.join("subject.token");
    std::fs::write(&subject_path, "subject-token-value\n").expect("subject token");
    let config_ref = write_credential(&work, "external.json", &config.to_string());
    let mut transport = transport(&mock, config_ref, "limnium-test");
    transport.credentials.subject_token_ref = Some(format!("file:{}", subject_path.display()));
    let client = GcsClient::from_transport(&transport).expect("client");
    client
        .put_object("wi.bin", b"workload-identity")
        .expect("put");
    assert_eq!(mock.sts_requests(), 1);
    assert_eq!(mock.token_requests(), 0, "no service-account JWT grant");
    let requests = mock.requests();
    let impersonation = requests
        .iter()
        .find(|request| request.path == "/v1/impersonate")
        .expect("impersonation request");
    assert_eq!(
        impersonation.authorization.as_deref(),
        Some(format!("Bearer {}", mock.access_token()).as_str())
    );
    // Impersonated token is served by the mock and used for API calls.
    let sts_request = requests
        .iter()
        .find(|request| request.path == "/v1/token")
        .expect("sts request");
    let body: serde_json::Value = serde_json::from_slice(&sts_request.body).expect("sts json");
    assert_eq!(body["subjectToken"], "subject-token-value");
    assert_eq!(
        body["grantType"],
        "urn:ietf:params:oauth:grant-type:token-exchange"
    );
    client.list_objects("").expect("list");
    assert_eq!(mock.token_requests(), 0);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn keychain_credentials_and_validation() {
    let work = workdir("keychain");
    let mock = MockGcs::start();
    mock.create_bucket("limnium-test");
    mock.disable_auth();
    let backend = MemoryKeychain::with_entry(
        "limnium-gcs-test",
        "service-account",
        &service_account_json(&mock.token_url()),
    );
    let keychain_transport = transport(
        &mock,
        "keychain:limnium-gcs-test/service-account".to_string(),
        "limnium-test",
    );
    keychain_transport
        .validate()
        .expect("keychain reference validates");
    let client =
        GcsClient::from_transport_with_backend(&keychain_transport, &backend).expect("client");
    client.put_object("k.bin", b"keychain").expect("put");
    let listed = client.list_objects("").expect("list");
    assert_eq!(listed.len(), 1);

    // Missing keychain entry names the reference only.
    let missing = GcsTransport {
        credentials: GcsCredentialRef {
            credentials_ref: "keychain:limnium-gcs-test/missing".to_string(),
            ..GcsCredentialRef::default()
        },
        ..keychain_transport.clone()
    };
    let error = GcsClient::from_transport_with_backend(&missing, &backend)
        .expect_err("missing keychain")
        .to_string();
    assert!(
        error.contains("keychain:limnium-gcs-test/missing"),
        "{error}"
    );
    assert!(!error.contains("BEGIN PRIVATE KEY"), "{error}");

    // Raw secrets in credential slots are refused by validation.
    let mut bad = keychain_transport.clone();
    bad.credentials.credentials_ref = "raw-secret-value".to_string();
    assert!(bad.validate().is_err());

    // Env credential ref pointing at a file path (ADC convention).
    let path = work.join("adc.json");
    std::fs::write(&path, service_account_json(&mock.token_url())).expect("adc");
    let env_name = "LIMNIUM_TEST_GCS_ADC_PATH";
    std::env::set_var(env_name, &path);
    let mut env_transport = transport(&mock, format!("env:{env_name}"), "limnium-test");
    env_transport.credentials.token_url = Some(mock.token_url());
    let env_client = GcsClient::from_transport(&env_transport).expect("env client");
    env_client.list_objects("").expect("env list");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn provider_router_routes_reads_and_charges_egress_ledger() {
    let work = workdir("router");
    let mock = MockGcs::start();
    mock.create_bucket("limnium-test");
    mock.disable_auth();
    let cred = write_credential(&work, "sa.json", &service_account_json(&mock.token_url()));
    let transport = transport(&mock, cred, "limnium-test");
    let config = ProviderConfig {
        providers: vec![ProviderEndpoint {
            id: "gcs-coldline".to_string(),
            transport: ProviderTransport::Gcs(transport),
            latency_ms: 0,
            storage_class: Some(StorageClass::Cold),
        }],
        allow_archive: true,
        ..ProviderConfig::default()
    };
    config.validate().expect("config validates");
    let book = PriceBook::default_2026();
    let router = ProviderRouter::from_config(&work, &config, &book).expect("router");
    let payload = noise(30_000, 3);
    router
        .write_object("gcs-coldline", "slab-0.bin", &payload)
        .expect("write");
    let listed = router.list_objects("gcs-coldline", "").expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "slab-0.bin");
    assert_eq!(
        router.length("gcs-coldline", "slab-0.bin").expect("length"),
        Some(payload.len() as u64)
    );
    let fetched = router
        .fetch(
            &["provider:gcs-coldline/slab-0.bin".to_string()],
            None,
            None,
            true,
        )
        .expect("fetch")
        .expect("candidate");
    assert_eq!(fetched.provider, "gcs-coldline");
    assert_eq!(fetched.bytes, payload);
    let ranged = router
        .read_object_range("gcs-coldline", "slab-0.bin", 10, 20)
        .expect("range");
    assert_eq!(ranged, payload[10..30]);
    let ledger = router.ledger();
    assert_eq!(
        ledger.egressed_bytes.get("gcs-coldline").copied(),
        Some(payload.len() as u64 + 20)
    );
    let stats = router.stats();
    let usage = stats.get("gcs-coldline").expect("usage");
    assert_eq!(usage.objects_written, 1);
    assert_eq!(usage.requests, 2);
    router
        .delete_object("gcs-coldline", "slab-0.bin")
        .expect("delete");
    let remaining = router.list_objects("gcs-coldline", "").expect("list empty");
    assert_eq!(remaining, Vec::new());
    // The price row exists and prices the cold tier honestly.
    let pricing = book.provider("gcs-coldline").expect("gcs-coldline row");
    assert!((pricing.restore_charge(1_000_000_000_000, 1_000_000_000_000) - 130.0).abs() < 1e-9);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn tier_plan_resolves_provider_storage_class_and_discloses_restore_cost() {
    let work = workdir("tier-plan");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(120_000, 13)).expect("write");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    VaultConfig {
        tiers: TierPolicy {
            hot_days: 0,
            warm_days: 0,
        },
        ..VaultConfig::default()
    }
    .save(&vault_dir)
    .expect("vault.toml");
    let transport = GcsTransport::new("limnium-test"); // no network in planning
    vault
        .set_provider_config(&ProviderConfig {
            providers: vec![ProviderEndpoint {
                id: "gcs-coldline".to_string(),
                transport: ProviderTransport::Gcs(transport),
                latency_ms: 0,
                storage_class: None,
            }],
            allow_archive: true,
            ..ProviderConfig::default()
        })
        .expect("provider config");
    let now = limnium_core::now_ms() + 60_000;

    // Default mapping: GCS cold tier maps to COLDLINE.
    let plan = vault.tier_apply_plan_at(now).expect("plan");
    assert!(!plan.transfers.is_empty(), "{plan:?}");
    assert!(plan.complete, "{plan:?}");
    for transfer in &plan.transfers {
        assert_eq!(transfer.provider.as_deref(), Some("gcs-coldline"));
        assert_eq!(transfer.storage_class.as_deref(), Some("COLDLINE"));
        assert!(transfer.error.is_none(), "{transfer:?}");
    }
    assert!(
        plan.warnings
            .iter()
            .any(|warning| warning.contains("cold-tier restore")
                && warning.contains("retrieval + egress")),
        "{:?}",
        plan.warnings
    );

    // policy.json tiers.storage_class.cold overrides the native class.
    let policy = Policy {
        tiers: limnium_core::policy::TierHorizonPolicy {
            hot_days: 0,
            warm_days: 0,
            storage_class: TierStorageClasses {
                cold: Some("ARCHIVE".to_string()),
                ..TierStorageClasses::default()
            },
            ..limnium_core::policy::TierHorizonPolicy::default()
        },
        ..Policy::default()
    };
    policy.save(&vault_dir).expect("save policy");
    let plan = vault.tier_apply_plan_at(now).expect("plan override");
    assert!(plan.complete, "{plan:?}");
    assert!(plan
        .transfers
        .iter()
        .all(|transfer| transfer.storage_class.as_deref() == Some("ARCHIVE")));

    // An override that does not belong to the provider family is a
    // transition error and blocks the transfer.
    let mut invalid = policy.clone();
    invalid.tiers.storage_class.cold = Some("STANDARD_IA".to_string());
    invalid.save(&vault_dir).expect("save invalid policy");
    let plan = vault.tier_apply_plan_at(now).expect("plan invalid");
    assert!(!plan.complete, "{plan:?}");
    for transfer in &plan.transfers {
        assert!(transfer.storage_class.is_none(), "{transfer:?}");
        let error = transfer.error.as_deref().expect("override error");
        assert!(error.contains("tiers.storage_class.cold"), "{error}");
        assert!(error.contains("gcs-coldline"), "{error}");
    }
    let _ = std::fs::remove_dir_all(&work);
}
