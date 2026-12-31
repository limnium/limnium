//! Native Azure Blob Storage transport tests (#206): `OAuth2` client
//! credentials, SAS auth, block blob staging, range reads, legal holds
//! and immutability policies, archive-tier awareness, error classes,
//! keychain credential refs, and provider routing/ledger.

#![allow(clippy::too_many_lines)]

mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use common::MockAzure;
use limnium_core::azure::{
    AzureClient, AzureCredentialRef, AzureError, AzurePutOptions, AzureTransport,
};
use limnium_core::cost::PriceBook;
use limnium_core::credentials::MemoryKeychain;
use limnium_core::provider_route::{
    ProviderConfig, ProviderEndpoint, ProviderRouter, ProviderTransport,
};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-azure-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn write_secret(dir: &std::path::Path, name: &str, value: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, value).expect("write secret");
    format!("file:{}", path.display())
}

fn oauth_transport(mock: &MockAzure, secret_ref: String) -> AzureTransport {
    let mut transport = AzureTransport::new("devstoreaccount1", "limnium-test");
    transport.endpoint = mock.endpoint().to_string();
    transport.prefix = "slabs/".to_string();
    transport.credentials = AzureCredentialRef {
        mode: "oauth2".to_string(),
        tenant_id: Some("test-tenant".to_string()),
        client_id: Some("test-client".to_string()),
        client_secret_ref: Some(secret_ref),
        sas_ref: None,
        token_url: Some(mock.token_url()),
        scope: None,
    };
    transport.retry_delay_ms = 0;
    transport.max_attempts = 3;
    transport
}

fn sas_transport(mock: &MockAzure, sas_ref: String) -> AzureTransport {
    let mut transport = AzureTransport::new("devstoreaccount1", "limnium-test");
    transport.endpoint = mock.endpoint().to_string();
    transport.prefix = "slabs/".to_string();
    transport.credentials = AzureCredentialRef {
        mode: "sas".to_string(),
        sas_ref: Some(sas_ref),
        ..AzureCredentialRef::default()
    };
    transport.retry_delay_ms = 0;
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
fn oauth_client_credentials_crud_block_staging_and_archive() {
    let work = workdir("oauth");
    let mock = MockAzure::start();
    mock.require_oauth("test-client", "client-secret-value");
    let secret_ref = write_secret(&work, "secret", "client-secret-value\n");
    let mut transport = oauth_transport(&mock, secret_ref);
    transport.storage_class = Some("Cool".to_string());
    let client = AzureClient::from_transport(&transport).expect("client");

    // Container creation is idempotent.
    client.create_container().expect("create container");
    client.create_container().expect("existing container ok");

    // Single Put Blob with the configured access tier.
    let payload = noise(20_000, 5);
    client.put_object("slab-1.bin", &payload).expect("put");
    assert_eq!(
        mock.object("limnium-test", "slabs/slab-1.bin").as_deref(),
        Some(payload.as_slice())
    );
    assert_eq!(
        mock.blob_tier("limnium-test", "slabs/slab-1.bin")
            .as_deref(),
        Some("Cool")
    );

    // OAuth token was exchanged once and cached; every blob request
    // carries the bearer token and x-ms-version header.
    assert_eq!(mock.token_requests(), 1);
    let requests = mock.requests();
    for request in &requests {
        if request.path == "/oauth2/token" {
            continue;
        }
        assert_eq!(
            request.authorization.as_deref(),
            Some(format!("Bearer {}", mock.access_token()).as_str())
        );
        assert_eq!(request.header("x-ms-version"), Some("2023-11-03"));
    }
    let token_request = requests
        .iter()
        .find(|request| request.path == "/oauth2/token")
        .expect("token request");
    let form = String::from_utf8_lossy(&token_request.body);
    assert!(form.contains("grant_type=client_credentials"), "{form}");
    assert!(form.contains("client_id=test-client"), "{form}");
    assert!(
        form.contains("scope=https%3A%2F%2Fstorage.azure.com%2F.default"),
        "{form}"
    );

    // List, stat, head.
    let listed = client.list_blobs("").expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "slab-1.bin");
    assert_eq!(listed[0].size, payload.len() as u64);
    let properties = client
        .stat_blob("slab-1.bin")
        .expect("stat")
        .expect("present");
    assert_eq!(properties.size, payload.len() as u64);
    assert_eq!(properties.access_tier.as_deref(), Some("Cool"));
    assert_eq!(properties.blob_type.as_deref(), Some("BlockBlob"));
    assert_eq!(properties.legal_hold, Some(false));
    assert_eq!(
        client.head_object("slab-1.bin").expect("head"),
        Some(payload.len() as u64)
    );
    assert!(client
        .stat_blob("missing.bin")
        .expect("stat missing")
        .is_none());
    assert!(matches!(
        client.get_object("missing.bin"),
        Err(AzureError::NotFound)
    ));

    // Whole and ranged reads.
    assert_eq!(client.get_object("slab-1.bin").expect("get"), payload);
    assert_eq!(
        client
            .get_object_range("slab-1.bin", 100, 250)
            .expect("range"),
        payload[100..350]
    );
    assert_eq!(
        client
            .get_object_range("slab-1.bin", 0, 0)
            .expect("empty range"),
        Vec::<u8>::new()
    );

    // Block staging: Put Block per chunk + Put Block List.
    let mut staged_transport = transport.clone();
    staged_transport.block_threshold = 1;
    staged_transport.block_size = 64;
    let staged_client = AzureClient::from_transport(&staged_transport).expect("client");
    let staged_payload = noise(200, 9);
    staged_client
        .put_object("staged.bin", &staged_payload)
        .expect("staged put");
    assert_eq!(
        mock.object("limnium-test", "slabs/staged.bin").as_deref(),
        Some(staged_payload.as_slice())
    );
    let requests = mock.requests();
    let block_puts = requests
        .iter()
        .filter(|request| request.method == "PUT" && request.query("comp") == Some("block"))
        .count();
    let block_list = requests
        .iter()
        .filter(|request| request.method == "PUT" && request.query("comp") == Some("blocklist"))
        .count();
    assert_eq!(block_puts, 4, "200 bytes / 64 byte blocks");
    assert_eq!(block_list, 1);

    // Archive tier: reads report Archived until rehydrated with Set Blob Tier.
    let options = AzurePutOptions {
        storage_class: Some("Archive".to_string()),
        ..AzurePutOptions::default()
    };
    client
        .put_object_with_options("archived.bin", b"cold-bytes", &options)
        .expect("put archive");
    assert_eq!(
        mock.blob_tier("limnium-test", "slabs/archived.bin")
            .as_deref(),
        Some("Archive")
    );
    let error = client
        .get_object("archived.bin")
        .expect_err("archived read");
    assert!(error.is_archived(), "{error:?}");
    client
        .set_blob_tier("archived.bin", "Hot")
        .expect("rehydrate");
    assert_eq!(
        client.get_object("archived.bin").expect("get hydrated"),
        b"cold-bytes"
    );

    // Delete is idempotent.
    client.delete_object("slab-1.bin").expect("delete");
    client.delete_object("slab-1.bin").expect("delete again");
    assert!(!mock
        .object_keys("limnium-test")
        .contains(&"slabs/slab-1.bin".to_string()));

    // Retryable statuses retry; auth failures refresh once; 403 is Forbidden.
    mock.fail_next(503, 1);
    let listed = client.list_blobs("").expect("retried list");
    assert_eq!(listed.len(), 2);
    // A single 401 refreshes the token and succeeds; a persistent 401
    // is reported as an auth failure.
    mock.fail_next(401, 1);
    client.list_blobs("").expect("refreshed token");
    // Two client instances (main + block-staging) each exchanged a token,
    // and the 401 refresh exchanged one more.
    assert_eq!(mock.token_requests(), 3);
    mock.fail_next(401, 2);
    let error = client.list_blobs("").expect_err("auth error");
    assert!(error.is_access_denied(), "{error:?}");
    mock.fail_next(403, 1);
    let error = client.list_blobs("").expect_err("forbidden");
    assert!(error.is_access_denied(), "{error:?}");

    // Debug output never leaks the client secret.
    let debug = format!("{client:?}");
    assert!(!debug.contains("client-secret-value"), "{debug}");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn sas_auth_signs_query_and_rejects_bad_signature() {
    let work = workdir("sas");
    let mock = MockAzure::start();
    let sas = "sv=2023-11-03&ss=bt&srt=sco&sp=rwdlacx&sig=sas-test-signature";
    mock.require_sas(sas);
    mock.create_container("limnium-test");
    let sas_ref = write_secret(&work, "sas", &format!("?{sas}\n"));
    let transport = sas_transport(&mock, sas_ref);
    let client = AzureClient::from_transport(&transport).expect("client");
    let payload = noise(5_000, 2);
    client.put_object("sas.bin", &payload).expect("put");
    assert_eq!(client.get_object("sas.bin").expect("get"), payload);
    assert_eq!(
        client.get_object_range("sas.bin", 10, 30).expect("range"),
        payload[10..40]
    );
    let listed = client.list_blobs("").expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(mock.token_requests(), 0, "SAS never exchanges tokens");
    let requests = mock.requests();
    for request in &requests {
        assert!(request.authorization.is_none(), "{request:?}");
        assert_eq!(request.query("sig"), Some("sas-test-signature"));
    }

    // Wrong SAS is rejected with an auth error.
    let bad_ref = write_secret(&work, "bad-sas", "sv=2023-11-03&sig=wrong-signature");
    let bad_transport = sas_transport(&mock, bad_ref);
    let bad_client = AzureClient::from_transport(&bad_transport).expect("client");
    let error = bad_client.list_blobs("").expect_err("bad sas");
    assert!(error.is_access_denied(), "{error:?}");

    // Missing/bare SAS references are validated.
    let mut bare = transport.clone();
    bare.credentials.sas_ref = Some("raw-sas-value".to_string());
    assert!(bare.validate().is_err());
    let mut empty = transport.clone();
    empty.credentials.sas_ref = None;
    assert!(empty.validate().is_err());
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn legal_holds_and_immutability_policies() {
    let work = workdir("immutable");
    let mock = MockAzure::start();
    mock.require_oauth("test-client", "client-secret-value");
    let secret_ref = write_secret(&work, "secret", "client-secret-value");
    let transport = oauth_transport(&mock, secret_ref);
    let client = AzureClient::from_transport(&transport).expect("client");
    client.create_container().expect("container");

    let options = AzurePutOptions {
        storage_class: None,
        legal_hold: true,
        immutability_until: Some("2030-01-01T00:00:00Z".to_string()),
        immutability_mode: Some("unlocked".to_string()),
    };
    client
        .put_object_with_options("held.bin", b"hold-bytes", &options)
        .expect("put held");
    let properties = client
        .stat_blob("held.bin")
        .expect("stat")
        .expect("present");
    assert_eq!(properties.legal_hold, Some(true));
    assert_eq!(
        properties.immutability_until.as_deref(),
        Some("2030-01-01T00:00:00Z")
    );
    assert_eq!(properties.immutability_mode.as_deref(), Some("unlocked"));
    let error = client.delete_object("held.bin").expect_err("held delete");
    assert!(error.is_held(), "{error:?}");

    // Clearing the legal hold still leaves the immutability policy.
    client
        .set_blob_legal_hold("held.bin", false)
        .expect("clear hold");
    assert_eq!(
        client
            .stat_blob("held.bin")
            .expect("stat")
            .expect("present")
            .legal_hold,
        Some(false)
    );
    let error = client
        .delete_object("held.bin")
        .expect_err("immutable delete");
    assert!(error.is_held(), "{error:?}");

    // Container-level immutability policy is readable and blocks deletes.
    client.put_object("plain.bin", b"plain").expect("put plain");
    client
        .set_container_immutability_policy("2031-01-01T00:00:00Z", "locked")
        .expect("container policy");
    let policy = client
        .get_container_immutability_policy()
        .expect("get policy")
        .expect("policy present");
    assert_eq!(policy.until_date.as_deref(), Some("2031-01-01T00:00:00Z"));
    assert_eq!(policy.mode.as_deref(), Some("locked"));
    let error = client
        .delete_object("plain.bin")
        .expect_err("container immutable");
    assert!(error.is_held(), "{error:?}");
    // A locked container policy cannot be replaced.
    let error = client
        .set_container_immutability_policy("2032-01-01T00:00:00Z", "unlocked")
        .expect_err("locked policy");
    assert!(error.is_held(), "{error:?}");

    // Invalid immutability mode is rejected locally.
    assert!(client
        .set_blob_immutability_policy("held.bin", "2030-01-01T00:00:00Z", "forever")
        .is_err());
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn keychain_secret_refs_and_validation() {
    let work = workdir("keychain");
    let mock = MockAzure::start();
    mock.require_oauth("test-client", "keychain-secret");
    mock.create_container("limnium-test");
    let backend =
        MemoryKeychain::with_entry("limnium-azure-test", "client-secret", "keychain-secret");
    let mut transport = oauth_transport(
        &mock,
        "keychain:limnium-azure-test/client-secret".to_string(),
    );
    transport.credentials.token_url = Some(mock.token_url());
    transport.validate().expect("keychain ref validates");
    let client = AzureClient::from_transport_with_backend(&transport, &backend).expect("client");
    client.put_object("k.bin", b"keychain").expect("put");
    assert_eq!(client.list_blobs("").expect("list").len(), 1);

    // Missing keychain entry names the reference only.
    let missing = AzureTransport {
        credentials: AzureCredentialRef {
            mode: "oauth2".to_string(),
            client_id: Some("test-client".to_string()),
            client_secret_ref: Some("keychain:limnium-azure-test/missing".to_string()),
            token_url: Some(mock.token_url()),
            ..AzureCredentialRef::default()
        },
        ..transport.clone()
    };
    let error = AzureClient::from_transport_with_backend(&missing, &backend)
        .expect_err("missing keychain")
        .to_string();
    assert!(
        error.contains("keychain:limnium-azure-test/missing"),
        "{error}"
    );

    // Raw secrets in credential slots are refused.
    let mut raw = transport.clone();
    raw.credentials.client_secret_ref = Some("raw-secret-value".to_string());
    assert!(raw.validate().is_err());
    let mut bad_mode = transport.clone();
    bad_mode.credentials.mode = "magic".to_string();
    assert!(bad_mode.validate().is_err());
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn provider_router_reads_and_charges_egress_ledger() {
    let work = workdir("router");
    let mock = MockAzure::start();
    mock.require_oauth("test-client", "client-secret-value");
    mock.create_container("limnium-test");
    let secret_ref = write_secret(&work, "secret", "client-secret-value");
    let transport = oauth_transport(&mock, secret_ref);
    let config = ProviderConfig {
        providers: vec![ProviderEndpoint {
            id: "azure-hot".to_string(),
            transport: ProviderTransport::Azure(transport),
            latency_ms: 0,
            storage_class: None,
        }],
        allow_archive: true,
        ..ProviderConfig::default()
    };
    config.validate().expect("config validates");
    let book = PriceBook::default_2026();
    let router = ProviderRouter::from_config(&work, &config, &book).expect("router");
    let payload = noise(25_000, 4);
    router
        .write_object("azure-hot", "slab-0.bin", &payload)
        .expect("write");
    assert_eq!(
        router.length("azure-hot", "slab-0.bin").expect("length"),
        Some(payload.len() as u64)
    );
    let listed = router.list_objects("azure-hot", "").expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "slab-0.bin");
    let fetched = router
        .fetch(
            &["provider:azure-hot/slab-0.bin".to_string()],
            None,
            None,
            false,
        )
        .expect("fetch")
        .expect("candidate");
    assert_eq!(fetched.provider, "azure-hot");
    assert_eq!(fetched.bytes, payload);
    let ranged = router
        .read_object_range("azure-hot", "slab-0.bin", 5, 15)
        .expect("range");
    assert_eq!(ranged, payload[5..20]);
    let ledger = router.ledger();
    assert_eq!(
        ledger.egressed_bytes.get("azure-hot").copied(),
        Some(payload.len() as u64 + 15)
    );
    let stats = router.stats();
    let usage = stats.get("azure-hot").expect("usage");
    assert_eq!(usage.objects_written, 1);
    assert_eq!(usage.requests, 2);
    router
        .delete_object("azure-hot", "slab-0.bin")
        .expect("delete");
    let remaining = router.list_objects("azure-hot", "").expect("list empty");
    assert_eq!(remaining, Vec::new());

    // Price rows and honest cold restore costs.
    let archive = book.provider("azure-archive").expect("azure-archive row");
    assert!((archive.restore_charge(1_000_000_000_000, 1_000_000_000_000) - 97.0).abs() < 1e-9);
    assert_eq!(archive.minimum_storage_days, 180);
    assert!(archive.restore_time.contains("rehydrate"));
    let cool = book.provider("azure-cool").expect("azure-cool row");
    assert!((cool.restore_charge(1_000_000_000_000, 1_000_000_000_000) - 97.0).abs() < 1e-9);
    let _ = std::fs::remove_dir_all(&work);
}
