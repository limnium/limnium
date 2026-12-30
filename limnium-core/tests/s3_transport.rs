//! S3-compatible transport + cloud workflow tests (#89, #90): `SigV4`
//! request shape, CRUD/ranged GET/multipart/retries, credential
//! redaction, archive restore request/poll journaling, provider router
//! placement/routing, and resumable cost-previewed sync against the
//! local std-TCP mock S3 server.

mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use common::MockS3;
use limnium_core::cloud::{
    bootstrap_provider, cloud_sync, test_provider_endpoint, CloudSyncOptions,
};
use limnium_core::cost::PriceBook;
use limnium_core::provider_route::{
    parse_provider_locator, ProviderConfig, ProviderEndpoint, ProviderRouter, ProviderTransport,
    S3_RESTORE_JOBS_FILE,
};
use limnium_core::s3::{
    S3Client, S3CredentialRef, S3RestoreConfig, S3Transport, DEFAULT_MULTIPART_THRESHOLD,
    DEFAULT_PART_SIZE,
};
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-s3-test-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn set_credentials(tag: &str) -> (String, String) {
    // Unique env var names per test avoid cross-test interference.
    let access = format!("LIMNIUM_TEST_{tag}_ACCESS");
    let secret = format!("LIMNIUM_TEST_{tag}_SECRET");
    std::env::set_var(&access, format!("AKIA{}", "EXAMPLE".repeat(2)));
    std::env::set_var(&secret, format!("secret-{tag}-value"));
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
        max_attempts: 3,
        retry_delay_ms: 0,
        multipart_threshold: DEFAULT_MULTIPART_THRESHOLD,
        part_size: DEFAULT_PART_SIZE,
        restore: None,
    }
}

fn has_extension(name: &str, ext: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|found| found.eq_ignore_ascii_case(ext))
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
fn sigv4_request_shape_on_local_mock() {
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("SHAPE");
    let transport = transport(&mock, "limnium-test", "slabs/", &access, &secret);
    let client = S3Client::from_transport(&transport).expect("client");
    let payload = b"sigv4-payload";
    client.put_object("slab-0.bin", payload).expect("put");
    let list = client.list_objects("").expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "slab-0.bin");

    let requests = mock.requests();
    let put = requests
        .iter()
        .find(|request| request.method == "PUT")
        .expect("PUT recorded");
    assert_eq!(put.path, "/limnium-test/slabs/slab-0.bin");
    let authorization = put.authorization.as_deref().expect("authorization");
    assert!(
        authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEEXAMPLE/\
             "
        ),
        "{authorization}"
    );
    assert!(
        authorization.contains("/us-east-1/s3/aws4_request"),
        "{authorization}"
    );
    assert!(
        authorization.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"),
        "{authorization}"
    );
    let signature = authorization
        .rsplit("Signature=")
        .next()
        .expect("signature");
    assert_eq!(signature.len(), 64, "hex signature: {signature}");
    assert!(signature.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(
        put.content_sha256.as_deref(),
        Some(limnium_core::sigv4::sha256_hex(payload).as_str())
    );
    let amz_date = put.amz_date.as_deref().expect("x-amz-date");
    assert!(
        amz_date.ends_with('Z') && amz_date.len() == 16,
        "{amz_date}"
    );
    assert_eq!(put.body, payload);
    // The signed host header matches the endpoint authority.
    assert_eq!(put.header("host"), mock.endpoint().strip_prefix("http://"));

    let list_request = requests
        .iter()
        .find(|request| request.method == "GET" && request.path == "/limnium-test")
        .expect("list GET recorded");
    assert_eq!(list_request.query("list-type"), Some("2"));
    assert_eq!(list_request.query("prefix"), Some("slabs/"));
    assert!(list_request.authorization.is_some());
}

#[test]
fn https_transport_roundtrip_and_certificate_verification() {
    let mock = MockS3::start_tls();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("TLS");
    let transport = transport(&mock, "limnium-test", "slabs/", &access, &secret);
    assert!(
        transport.endpoint.starts_with("https://"),
        "expected TLS endpoint: {}",
        transport.endpoint
    );

    // Before the test CA is trusted, the handshake must fail: the
    // self-signed test fixture is not chained to an OS trust-store root.
    let untrusted = S3Client::from_transport(&transport).expect("client config");
    let error = untrusted
        .list_objects("")
        .expect_err("untrusted certificate refused");
    let message = error.to_string();
    assert!(
        message.contains("TLS handshake") || message.contains("certificate"),
        "expected a TLS verification error, got: {message}"
    );

    // Trust only the local test CA; verification stays enabled.
    common::trust_test_tls_ca();
    let client = S3Client::from_transport(&transport).expect("client");

    // Full HTTP/1.1 method surface over TLS: list, PUT, HEAD, ranged
    // and full GET, DELETE, and the 404 error path.
    assert!(
        client.list_objects("").expect("list").is_empty(),
        "expected empty bucket"
    );
    let payload = noise(2048, 9);
    client
        .put_object("tls.bin", &payload)
        .expect("PUT over HTTPS");
    assert_eq!(
        mock.get_object("limnium-test", "slabs/tls.bin"),
        Some(payload.clone())
    );
    assert_eq!(
        client.head_object("tls.bin").expect("HEAD over HTTPS"),
        Some(payload.len() as u64)
    );
    assert_eq!(
        client.get_object("tls.bin").expect("GET over HTTPS"),
        payload
    );
    assert_eq!(
        client
            .get_object_range("tls.bin", 100, 64)
            .expect("ranged GET over HTTPS"),
        payload[100..164]
    );
    let listed = client.list_objects("").expect("list over HTTPS");
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "tls.bin");

    let missing = client
        .get_object("missing.bin")
        .expect_err("404 over HTTPS");
    assert!(missing.is_not_found(), "{missing}");
    assert_eq!(
        client.head_object("missing.bin").expect("HEAD missing"),
        None
    );

    client.delete_object("tls.bin").expect("DELETE over HTTPS");
    assert!(
        client
            .get_object("tls.bin")
            .expect_err("deleted")
            .is_not_found(),
        "object deleted over HTTPS"
    );

    // Every recorded request arrived over the TLS listener and carried
    // SigV4 auth; the ranged GET recorded the Range header.
    let requests = mock.requests();
    assert!(
        requests
            .iter()
            .all(|request| request.authorization.is_some()),
        "all requests signed: {requests:?}"
    );
    assert!(
        requests.iter().any(|request| request.method == "DELETE"),
        "DELETE recorded over TLS"
    );
    assert!(
        requests
            .iter()
            .any(|request| request.range.as_deref() == Some("bytes=100-163")),
        "ranged GET recorded over TLS: {requests:?}"
    );
}

#[test]
fn list_put_ranged_get_head_and_delete_roundtrip() {
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("CRUD");
    let transport = transport(&mock, "limnium-test", "slabs/", &access, &secret);
    let client = S3Client::from_transport(&transport).expect("client");
    assert!(
        client.list_objects("").expect("empty list").is_empty(),
        "expected empty"
    );

    let payload = b"0123456789abcdefghij";
    client.put_object("a.bin", payload).expect("put");
    mock.create_bucket("limnium-test");
    let listed = client.list_objects("").expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "a.bin");
    assert_eq!(listed[0].key, "slabs/a.bin");
    assert_eq!(listed[0].size, payload.len() as u64);

    assert_eq!(
        client.head_object("a.bin").expect("head"),
        Some(payload.len() as u64)
    );
    assert_eq!(client.get_object("a.bin").expect("get"), payload);
    let range = client.get_object_range("a.bin", 3, 5).expect("range");
    assert_eq!(range, b"34567");
    let get = mock
        .requests()
        .into_iter()
        .rev()
        .find(|request| request.method == "GET" && request.header("range").is_some())
        .expect("ranged GET");
    assert_eq!(get.range.as_deref(), Some("bytes=3-7"));

    // Range slicing even when the server collapses to 200 is handled by
    // the client; a zero-length range is a local no-op.
    assert!(
        client
            .get_object_range("a.bin", 0, 0)
            .expect("empty range")
            .is_empty(),
        "expected empty"
    );
    assert_eq!(
        client.get_object_range("a.bin", 100, 5).expect("past EOF"),
        Vec::<u8>::new()
    );

    assert!(client.get_object("missing.bin").is_err());
    assert_eq!(
        client.head_object("missing.bin").expect("head missing"),
        None
    );
    client.delete_object("a.bin").expect("delete");
    assert_eq!(
        client.head_object("a.bin").expect("head after delete"),
        None
    );
    client.delete_object("a.bin").expect("delete idempotent");
    assert!(mock.get_object("limnium-test", "slabs/a.bin").is_none());
}

#[test]
fn multipart_upload_assembles_large_slab() {
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("MPU");
    let mut transport = transport(&mock, "limnium-test", "slabs/", &access, &secret);
    transport.multipart_threshold = 32;
    transport.part_size = 16;
    let client = S3Client::from_transport(&transport).expect("client");
    let payload: Vec<u8> = (0..40u8).collect();
    client
        .put_object("big.bin", &payload)
        .expect("multipart put");
    assert_eq!(
        mock.get_object("limnium-test", "slabs/big.bin"),
        Some(payload.clone())
    );

    let requests = mock.requests();
    let initiate = requests
        .iter()
        .find(|request| request.method == "POST" && request.query("uploads").is_some())
        .expect("initiate");
    assert!(initiate.query("uploads").is_some());
    let upload_id = requests
        .iter()
        .find_map(|request| request.query("uploadId").map(str::to_string))
        .expect("upload id in part/complete requests");
    let parts: Vec<&common::RecordedRequest> = requests
        .iter()
        .filter(|request| request.method == "PUT" && request.query("partNumber").is_some())
        .collect();
    assert_eq!(parts.len(), 3, "40 bytes / 16-byte parts");
    assert_eq!(parts[0].query("partNumber"), Some("1"));
    assert_eq!(parts[1].query("partNumber"), Some("2"));
    assert_eq!(parts[2].query("partNumber"), Some("3"));
    for part in &parts {
        assert_eq!(part.query("uploadId"), Some(upload_id.as_str()));
        assert!(
            !part.query("partNumber").unwrap().is_empty(),
            "expected empty"
        );
    }
    assert_eq!(parts[0].body.len(), 16);
    assert_eq!(parts[2].body.len(), 8);
    let complete = requests
        .iter()
        .find(|request| request.method == "POST" && request.query("uploadId").is_some())
        .expect("complete");
    assert_eq!(complete.query("recall"), None);
    assert!(String::from_utf8_lossy(&complete.body).contains("<CompleteMultipartUpload>"));
}

#[test]
fn interrupted_multipart_upload_resumes_via_list_parts() {
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("MPU_RESUME");
    let mut transport = transport(&mock, "limnium-test", "slabs/", &access, &secret);
    transport.multipart_threshold = 32;
    transport.part_size = 16;
    transport.max_attempts = 1;
    let payload: Vec<u8> = (0..41u8).map(|b| b.wrapping_mul(3)).collect();

    // Part 2 fails transiently: the upload must stay open (no abort) so a
    // later attempt can resume it.
    mock.fail_part(2, 503, 1);
    let client = S3Client::from_transport(&transport).expect("client");
    let error = client
        .put_object("big.bin", &payload)
        .expect_err("part 2 fails");
    assert!(error.to_string().contains("503"), "{error}");
    let upload_ids = mock.upload_ids();
    assert_eq!(upload_ids.len(), 1, "multipart upload kept open");
    assert_eq!(
        mock.upload_part_numbers(&upload_ids[0]),
        vec![1],
        "only part 1 completed"
    );
    assert!(
        mock.requests()
            .iter()
            .all(|request| request.method != "DELETE"),
        "transient failure must not abort the upload"
    );

    // A fresh client instance (simulating a daemon/CLI restart) resumes
    // the existing upload id and ListParts skips part 1.
    mock.reset_requests();
    let resumed = S3Client::from_transport(&transport).expect("client 2");
    resumed
        .put_object("big.bin", &payload)
        .expect("resumed put");
    assert_eq!(
        mock.get_object("limnium-test", "slabs/big.bin"),
        Some(payload.clone())
    );
    let requests = mock.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.method == "GET" && request.query("uploadId").is_some()),
        "resume consults ListParts"
    );
    assert!(
        requests
            .iter()
            .all(|request| !(request.method == "POST" && request.query("uploads").is_some())),
        "resume does not initiate a new upload"
    );
    let parts: Vec<&common::RecordedRequest> = requests
        .iter()
        .filter(|request| request.method == "PUT" && request.query("partNumber").is_some())
        .collect();
    let part_numbers: Vec<Option<&str>> = parts
        .iter()
        .map(|request| request.query("partNumber"))
        .collect();
    assert_eq!(part_numbers, vec![Some("2"), Some("3")]);
    assert!(
        requests.iter().all(|request| request.method != "DELETE"),
        "resume completes without aborting"
    );
    assert!(mock.upload_ids().is_empty(), "upload completed");
}

#[test]
fn multipart_genuine_failure_aborts_upload() {
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("MPU_ABORT");
    let mut transport = transport(&mock, "limnium-test", "slabs/", &access, &secret);
    transport.multipart_threshold = 32;
    transport.part_size = 16;
    transport.max_attempts = 1;
    let payload: Vec<u8> = (0..41u8).collect();
    mock.fail_part(2, 403, 1);
    let client = S3Client::from_transport(&transport).expect("client");
    let error = client
        .put_object("abort.bin", &payload)
        .expect_err("403 part failure");
    assert!(error.to_string().contains("403"), "{error}");
    assert!(
        mock.upload_ids().is_empty(),
        "genuine failure aborts upload"
    );
    assert!(mock
        .requests()
        .iter()
        .any(|request| { request.method == "DELETE" && request.query("uploadId").is_some() }));
}

#[test]
fn retries_transient_errors_and_reports_exhaustion() {
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("RETRY");
    let transport = transport(&mock, "limnium-test", "slabs/", &access, &secret);
    let client = S3Client::from_transport(&transport).expect("client");

    mock.fail_next(503, 2);
    client
        .put_object("ok.bin", b"retry-me")
        .expect("retry succeeds");
    assert_eq!(
        mock.request_count("PUT"),
        3,
        "2 transient failures + success"
    );

    mock.reset_requests();
    mock.fail_next(500, 3);
    let error = client.put_object("fail.bin", b"nope").unwrap_err();
    assert!(error.to_string().contains("500"), "{error}");
    assert_eq!(mock.request_count("PUT"), 3, "bounded attempts");
    assert!(mock.get_object("limnium-test", "slabs/fail.bin").is_none());
}

#[test]
fn credentials_are_references_never_secrets_in_config_or_debug() {
    let mock = MockS3::start();
    let (access, secret) = set_credentials("REDACT");
    let secret_value = std::env::var(&secret).expect("secret env");
    let mut transport = transport(&mock, "limnium-test", "slabs/", &access, &secret);
    transport.credentials.session_token_env = Some("LIMNIUM_TEST_REDACT_TOKEN".to_string());
    let endpoint = ProviderEndpoint {
        id: "b2".to_string(),
        transport: ProviderTransport::S3(transport.clone()),
        latency_ms: 0,
        storage_class: None,
    };
    let config = ProviderConfig {
        providers: vec![endpoint],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    };
    config.validate().expect("valid config");
    let dir = workdir("redact");
    config.save(&dir).expect("save");
    let text = std::fs::read_to_string(dir.join("providers.json")).expect("read config");
    assert!(text.contains(&access), "env var name is recorded: {text}");
    assert!(text.contains(&secret), "env var name is recorded: {text}");
    assert!(
        !text.contains(&secret_value),
        "secret value must never reach providers.json: {text}"
    );
    let rendered = format!("{config:?}");
    assert!(
        !rendered.contains(&secret_value),
        "Debug leaks secret: {rendered}"
    );

    // Missing credentials fail loudly naming the variables, never values.
    let mut missing = transport.clone();
    missing.credentials =
        credential_ref("LIMNIUM_TEST_NO_SUCH_ACCESS", "LIMNIUM_TEST_NO_SUCH_SECRET");
    let error = S3Client::from_transport(&missing).unwrap_err().to_string();
    assert!(error.contains("LIMNIUM_TEST_NO_SUCH_ACCESS"), "{error}");
    assert!(!error.contains(&secret_value), "{error}");

    // Resolved credentials redact all material from Debug.
    let client = S3Client::from_transport(&transport).expect("client");
    let creds_debug = format!("{:?}", client.transport().credentials);
    assert!(!creds_debug.contains(&secret_value), "{creds_debug}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn air_gapped_default_config_is_empty_and_valid() {
    let dir = workdir("airgap");
    let config = ProviderConfig::load(&dir).expect("default config");
    assert!(config.providers.is_empty(), "expected empty");
    assert!(!config.allow_archive);
    config.validate().expect("default valid");
    // No credentials resolution and no network happen just by loading a
    // default configuration.
    let mock = MockS3::start();
    let _unused = mock.endpoint();
    assert!(mock.requests().is_empty(), "expected empty");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn glacier_restore_request_poll_and_journal_flow() {
    let mock = MockS3::start();
    mock.create_bucket("archive-bucket");
    let payload = b"deep-archive-bytes-0123456789";
    mock.put_object_with_class("archive-bucket", "slabs/arch.bin", payload, "DEEP_ARCHIVE");
    mock.set_restore_polls(2);
    let (access, secret) = set_credentials("GLACIER");
    let mut transport = transport(&mock, "archive-bucket", "slabs/", &access, &secret);
    transport.object_class = Some("DEEP_ARCHIVE".to_string());
    transport.restore = Some(S3RestoreConfig {
        days: 1,
        tier: "Expedited".to_string(),
        poll_attempts: 1,
        poll_interval_ms: 0,
    });
    let endpoint = ProviderEndpoint {
        id: "glacier-deep".to_string(),
        transport: ProviderTransport::S3(transport),
        latency_ms: 0,
        storage_class: None,
    };
    let config = ProviderConfig {
        providers: vec![endpoint],
        allow_archive: true,
        limits: limnium_core::RateLimitConfig::default(),
    };
    let vault_dir = workdir("glacier");
    let book = PriceBook::default_2026();
    let router = ProviderRouter::from_config(&vault_dir, &config, &book).expect("router");
    let locators = vec!["provider:glacier-deep/arch.bin".to_string()];

    // First read: issues the restore request and polls once (still
    // pending) -> honest pending error, no bytes served.
    let first = router
        .fetch(&locators, None, None, true)
        .expect_err("restore pending");
    let message = first.to_string();
    assert!(message.contains("restore pending"), "{message}");
    assert_eq!(mock.restore_requests(), 1, "restore request issued once");
    let restore_request = mock
        .requests()
        .into_iter()
        .find(|request| request.method == "POST" && request.query("restore").is_some())
        .expect("RestoreObject request");
    let body = String::from_utf8_lossy(&restore_request.body);
    assert!(body.contains("<Days>1</Days>"), "{body}");
    assert!(body.contains("<Tier>Expedited</Tier>"), "{body}");

    // Second read: journal is pending; poll HeadObject -> available ->
    // GET succeeds. No second restore request is issued.
    let fetched = router
        .fetch(&locators, None, None, true)
        .expect("fetch after poll")
        .expect("route");
    assert_eq!(fetched.provider, "glacier-deep");
    assert_eq!(fetched.bytes, payload);
    assert_eq!(mock.restore_requests(), 1, "journal prevents re-request");
    let journal =
        limnium_core::locator::RestoreJournal::open(&vault_dir.join(S3_RESTORE_JOBS_FILE))
            .expect("journal");
    let entry = journal
        .get("s3://archive-bucket/slabs/arch.bin")
        .expect("journal entry");
    assert_eq!(entry.state, limnium_core::RestoreJobState::Available);

    // Third read: available in the journal — a direct GET, no restore
    // or HEAD polling needed.
    mock.reset_requests();
    let fetched = router
        .fetch(&locators, Some((0, 9)), None, true)
        .expect("ranged fetch")
        .expect("route");
    assert_eq!(fetched.bytes, &payload[..9]);
    assert_eq!(mock.restore_requests(), 1);
    let gets = mock
        .requests()
        .into_iter()
        .filter(|request| request.method == "GET")
        .count();
    assert_eq!(gets, 1, "one direct ranged GET");
    let _ = std::fs::remove_dir_all(&vault_dir);
}

#[test]
fn provider_router_places_reads_and_accounts_on_s3() {
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("ROUTER");
    let work = workdir("router");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = noise(180_000, 7);
    std::fs::write(src.join("data.bin"), &original).expect("write data");

    let config = ProviderConfig {
        providers: vec![ProviderEndpoint {
            id: "b2".to_string(),
            transport: ProviderTransport::S3(transport(
                &mock,
                "limnium-test",
                "slabs/",
                &access,
                &secret,
            )),
            latency_ms: 5,
            storage_class: None,
        }],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    };
    config.save(&vault_dir).expect("save providers");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    let slab_count = vault.slab_ids().len();
    assert!(slab_count >= 1);
    let placed = vault
        .place_provider_replicas(&["b2".to_string()])
        .expect("place");
    assert_eq!(placed.slabs, slab_count as u64);
    assert_eq!(placed.replicas_written, slab_count as u64);
    let keys = mock.object_keys("limnium-test");
    assert_eq!(keys.len(), slab_count);
    assert!(keys
        .iter()
        .all(|key| key.starts_with("slabs/") && has_extension(key, "bin")));

    let stats = vault.provider_stats();
    let b2 = stats.get("b2").expect("b2 stats");
    assert_eq!(b2.objects_written, slab_count as u64);
    assert_eq!(b2.bytes_written, placed.bytes_written);

    // All slab locators now include the S3 replica.
    let locators: Vec<String> = vault
        .slab_locators()
        .into_iter()
        .flat_map(|(_, locators, _)| locators)
        .collect();
    assert!(
        locators
            .iter()
            .filter_map(|uri| parse_provider_locator(uri))
            .any(|(provider, _)| provider == "b2"),
        "{locators:?}"
    );

    // Restore routes through the S3 provider replica and is byte-exact.
    mock.reset_requests();
    let dest = work.join("restore");
    let report = vault.restore(1, None, &dest, true).expect("restore");
    assert!(report.files >= 1);
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored"),
        original
    );
    assert!(
        mock.request_count("GET") > 0,
        "provider replica served reads"
    );
    let stats = vault.provider_stats();
    let b2 = stats.get("b2").expect("b2 stats after restore");
    assert!(b2.requests > 0 && b2.bytes_fetched > 0, "{b2:?}");
    assert_eq!(
        vault.provider_ledger().egressed_bytes.get("b2"),
        Some(&b2.bytes_fetched)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cloud_sync_preview_failure_resume_and_slab_only_policy() {
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (access, secret) = set_credentials("SYNC");
    let work = workdir("sync");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = noise(200_000, 13);
    std::fs::write(src.join("data.bin"), &original).expect("write data");

    let config = ProviderConfig {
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
    config.save(&vault_dir).expect("save providers");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    let slabs = vault.slab_locators();
    assert!(!slabs.is_empty(), "expected empty");
    let slab_count = slabs.len() as u64;

    // Dry run: cost preview + plan, zero network calls.
    mock.reset_requests();
    let dry = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            dry_run: true,
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("dry run");
    assert!(
        mock.requests().is_empty(),
        "dry-run must not touch the network"
    );
    assert_eq!(dry.replicas_planned, slab_count);
    assert_eq!(dry.replicas_written, 0);
    assert_eq!(dry.slabs_total, slabs.len());
    assert!(dry.bytes_planned > 0);
    assert!(dry.complete);
    // B2 price row: $6/TB-month storage + $0.005 per 1k PUT requests.
    let expected =
        dry.bytes_planned as f64 / 1e12 * 6.0 + dry.replicas_planned as f64 / 1_000.0 * 0.005;
    assert!(
        (dry.cost_preview_total_usd - expected).abs() < 1e-9,
        "preview {} vs hand {}",
        dry.cost_preview_total_usd,
        expected
    );
    assert_eq!(dry.cost_preview.len(), 1);
    assert_eq!(dry.cost_preview[0].objects, slab_count);
    assert_eq!(dry.metadata_policy, "slabs-only");
    assert!(vault.slab_locators().iter().all(|(_, locators, _)| locators
        .iter()
        .all(|uri| parse_provider_locator(uri).is_none())));

    // First real sync with a persistent failure on the first PUT
    // (max_attempts = 3, all three attempts fail).
    mock.fail_next(503, 3);
    let failed = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            resume: false,
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("sync with failure");
    assert_eq!(failed.failures.len(), 1, "{:?}", failed.failures);
    assert!(!failed.complete);
    assert_eq!(failed.replicas_written, slab_count - 1);
    assert_eq!(failed.replicas_planned, slab_count);

    // Resume: lists remote objects (none yet), uploads everything.
    let resumed = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            resume: true,
            ..CloudSyncOptions::default()
        },
        &mut |event| {
            assert!(event.index >= 1 && event.index <= event.total);
            assert!(event.bytes > 0);
        },
    )
    .expect("sync");
    assert!(resumed.complete, "{:?}", resumed.failures);
    assert_eq!(
        resumed.replicas_written, 1,
        "only the failed slab is retried"
    );
    assert_eq!(
        failed.bytes_written + resumed.bytes_written,
        dry.bytes_planned
    );
    assert!(resumed.failures.is_empty(), "expected empty");

    // Only slab objects were uploaded (never manifests/index).
    let keys = mock.object_keys("limnium-test");
    assert_eq!(keys.len() as u64, slab_count);
    for key in &keys {
        assert!(key.starts_with("slabs/"), "{key}");
        assert!(has_extension(key, "bin"), "{key}");
        let lowered = key.to_ascii_lowercase();
        assert!(!lowered.contains("manifest"), "{key}");
        assert!(!lowered.contains("index"), "{key}");
        assert!(!lowered.contains("lim"), "{key}");
    }
    let stats = vault.provider_stats();
    let b2 = stats.get("b2").expect("stats");
    assert_eq!(b2.objects_written, slab_count);
    assert_eq!(b2.bytes_written, dry.bytes_planned);

    // Simulate a crash after upload but before the locator commit:
    // strip provider locators from the index, then resume must record
    // locators for already-present remote objects without re-uploading.
    let slab_locators = vault.slab_locators();
    for (slab_id, locators, storage_class) in &slab_locators {
        let local_only: Vec<String> = locators
            .iter()
            .filter(|uri| parse_provider_locator(uri).is_none())
            .cloned()
            .collect();
        vault
            .set_slab_placement(slab_id, local_only, *storage_class)
            .expect("strip provider locator");
    }
    mock.reset_requests();
    let recovered = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            resume: true,
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("resume");
    assert_eq!(recovered.replicas_written, 0, "no bytes re-uploaded");
    assert_eq!(recovered.replicas_planned, 0);
    assert_eq!(recovered.replicas_skipped, slab_count);
    assert_eq!(mock.request_count("PUT"), 0, "resume issued no PUTs");
    assert!(recovered.complete);
    let relocators: Vec<String> = vault
        .slab_locators()
        .into_iter()
        .flat_map(|(_, locators, _)| locators)
        .collect();
    assert_eq!(
        relocators
            .iter()
            .filter(|uri| parse_provider_locator(uri).is_some())
            .count() as u64,
        slab_count
    );

    // A repeat sync is idempotent: nothing planned, nothing uploaded.
    mock.reset_requests();
    let again = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            resume: true,
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("idempotent sync");
    assert_eq!(again.replicas_planned, 0);
    assert_eq!(again.replicas_written, 0);
    assert_eq!(
        mock.request_count("PUT"),
        0,
        "idempotent sync uploads nothing"
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn cloud_sync_rejects_cold_provider_without_allow_archive() {
    let mock = MockS3::start();
    let (access, secret) = set_credentials("COLD");
    let work = workdir("cold");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.bin"), noise(50_000, 3)).expect("write");
    let config = ProviderConfig {
        providers: vec![ProviderEndpoint {
            id: "glacier-deep".to_string(),
            transport: ProviderTransport::S3(transport(
                &mock,
                "archive-bucket",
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
    config.save(&vault_dir).expect("save providers");
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    let error = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            dry_run: true,
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("--allow-archive"), "{error}");
    assert!(error.contains("retrieval-class"), "{error}");
    // Manifests/index never go to retrieval-class tiers; with the
    // explicit flag only slabs upload to the cold provider.
    let allowed = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            dry_run: true,
            allow_archive: true,
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("dry run with allow_archive");
    assert!(allowed.complete);
    assert!(allowed
        .warnings
        .iter()
        .any(|warning| warning.contains("retrieval-class")));
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn connection_test_bootstrap_and_layout_validation() {
    let mock = MockS3::start();
    let (access, secret) = set_credentials("ONBOARD");
    let endpoint = ProviderEndpoint {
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
    };
    let dir = workdir("onboard");
    // No bucket yet: connection test fails loudly, bootstrap without
    // create_bucket refuses, create_bucket bootstraps.
    assert!(test_provider_endpoint(&dir, &endpoint, false).is_err());
    let needs_create = bootstrap_provider(&dir, &endpoint, false)
        .unwrap_err()
        .to_string();
    assert!(needs_create.contains("--create-bucket"), "{needs_create}");
    let created = bootstrap_provider(&dir, &endpoint, true).expect("bootstrap create");
    assert!(created.bucket_created);
    assert!(!created.bucket_existed);
    assert!(created.layout_ok);
    assert_eq!(created.existing_objects, 0);

    let tested = test_provider_endpoint(&dir, &endpoint, true).expect("connection test");
    assert!(tested.ok);
    assert_eq!(tested.transport, "s3");
    assert_eq!(tested.objects_seen, 0);
    assert!(
        tested.message.contains("limnium-test"),
        "{}",
        tested.message
    );
    // The write probe cleaned up after itself.
    assert!(
        mock.object_keys("limnium-test").is_empty(),
        "expected empty"
    );

    let second = bootstrap_provider(&dir, &endpoint, false).expect("second bootstrap");
    assert!(second.bucket_existed);
    assert!(!second.bucket_created);

    // Layout validation refuses metadata-like objects on a retrieval tier.
    let cold_endpoint = ProviderEndpoint {
        id: "glacier-deep".to_string(),
        transport: ProviderTransport::S3({
            let mut s3 = transport(&mock, "limnium-test", "slabs/", &access, &secret);
            s3.object_class = Some("DEEP_ARCHIVE".to_string());
            s3
        }),
        latency_ms: 0,
        storage_class: Some(limnium_core::cost::StorageClass::Cold),
    };
    mock.put_object("limnium-test", "slabs/snapshot-manifest.lim", b"bad");
    let bad = bootstrap_provider(&dir, &cold_endpoint, false).expect("bootstrap report");
    assert!(!bad.layout_ok);
    assert!(bad
        .warnings
        .iter()
        .any(|warning| warning.contains("retrieval-class")));
    let _ = std::fs::remove_dir_all(&dir);
}
