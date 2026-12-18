//! `WebDAV` provider backend tests (#105): Basic-auth credential refs
//! and redaction, PUT/ranged-GET/HEAD/DELETE/PROPFIND listing against
//! the local mock `WebDAV` server, retries, collection bootstrap,
//! cloud sync with resume + HEAD fallback, provider routing/placement,
//! and restore through the `WebDAV` replica.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use common::MockWebDav;
use limnium_core::cloud::{
    bootstrap_provider, cloud_sync, test_provider_endpoint, CloudSyncOptions,
};
use limnium_core::cost::PriceBook;
use limnium_core::provider_route::{
    parse_provider_locator, ProviderConfig, ProviderEndpoint, ProviderRouter, ProviderTransport,
};
use limnium_core::webdav_client::{
    WebDavClient, WebDavCredentialRef, WebDavError, WebDavTransport,
};
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-webdav-provider-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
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

fn set_credentials(tag: &str, username: &str, password: &str) -> (String, String) {
    let user_env = format!("LIMNIUM_TEST_DAV_{tag}_USER");
    let pass_env = format!("LIMNIUM_TEST_DAV_{tag}_PASS");
    std::env::set_var(&user_env, username);
    std::env::set_var(&pass_env, password);
    (user_env, pass_env)
}

fn dav_transport(
    mock: &MockWebDav,
    prefix: &str,
    user_env: &str,
    pass_env: &str,
) -> WebDavTransport {
    WebDavTransport {
        endpoint: mock.endpoint().to_string(),
        prefix: prefix.to_string(),
        credentials: WebDavCredentialRef {
            username_env: user_env.to_string(),
            password_env: pass_env.to_string(),
            credentials_file: None,
            profile: None,
        },
        max_attempts: 3,
        retry_delay_ms: 0,
    }
}

fn endpoint_for(id: &str, transport: WebDavTransport) -> ProviderEndpoint {
    ProviderEndpoint {
        id: id.to_string(),
        transport: ProviderTransport::WebDav(transport),
        latency_ms: 0,
        storage_class: None,
    }
}

fn provider_config(endpoint: ProviderEndpoint) -> ProviderConfig {
    ProviderConfig {
        providers: vec![endpoint],
        allow_archive: false,
        limits: limnium_core::RateLimitConfig::default(),
    }
}

fn slab_names(vault: &Vault) -> Vec<String> {
    vault
        .slab_locators()
        .into_iter()
        .map(|(_, locators, _)| {
            locators
                .iter()
                .find_map(|uri| {
                    limnifs_core::locator::local_sidecar_name(uri)
                        .ok()
                        .map(str::to_string)
                })
                .expect("local slab sidecar locator")
        })
        .collect()
}

fn has_extension(name: &str, ext: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|found| found.eq_ignore_ascii_case(ext))
}

#[test]
#[allow(clippy::too_many_lines)]
fn webdav_client_crud_ranges_listing_and_retries() {
    let mock = MockWebDav::start();
    mock.create_collection("slabs");
    let (user_env, pass_env) = set_credentials("CRUD", "davuser", "davsecret");
    let transport = dav_transport(&mock, "slabs/", &user_env, &pass_env);
    let client = WebDavClient::from_transport(&transport).expect("client");

    let payload = noise(1024, 3);
    client.put_object("slab-0.bin", &payload).expect("put");
    assert_eq!(
        mock.get_object("slabs/slab-0.bin").expect("stored object"),
        payload
    );
    assert_eq!(client.get_object("slab-0.bin").expect("get"), payload);
    assert_eq!(
        client
            .get_object_range("slab-0.bin", 10, 20)
            .expect("ranged get"),
        payload[10..30]
    );
    // Range beyond the object maps 416 to an empty byte range.
    assert!(
        client
            .get_object_range("slab-0.bin", 5000, 10)
            .expect("416 empty")
            .is_empty(),
        "416 range must be empty"
    );
    assert_eq!(
        client.head_object("slab-0.bin").expect("head"),
        Some(payload.len() as u64)
    );
    assert_eq!(
        client.head_object("missing.bin").expect("head missing"),
        None
    );

    let listed = client.list_objects("").expect("propfind list");
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "slab-0.bin");
    assert_eq!(listed[0].size, payload.len() as u64);

    // Every request carried Basic auth and the /dav base path prefix.
    let requests = mock.requests();
    assert!(!requests.is_empty(), "expected recorded requests");
    let expected_auth = mock.auth_header();
    for request in &requests {
        assert_eq!(
            request.authorization.as_deref(),
            Some(expected_auth.as_str()),
            "{} {} missing Basic auth",
            request.method,
            request.path
        );
        assert!(
            request.path.starts_with("/dav/"),
            "unexpected path: {}",
            request.path
        );
    }
    let propfind = requests
        .iter()
        .find(|request| request.method == "PROPFIND")
        .expect("PROPFIND request");
    assert_eq!(propfind.path, "/dav/slabs/");
    assert_eq!(propfind.header("depth"), Some("1"));
    let ranged = requests
        .iter()
        .find(|request| request.method == "GET" && request.range.is_some())
        .expect("ranged GET request");
    assert_eq!(ranged.range.as_deref(), Some("bytes=10-29"));

    client.delete_object("slab-0.bin").expect("delete");
    assert!(client.get_object("slab-0.bin").unwrap_err().is_not_found());
    client
        .delete_object("missing.bin")
        .expect("delete idempotent");

    // Retryable 503s are retried with bounded attempts.
    mock.reset_requests();
    mock.fail_next(503, 2);
    client.put_object("retry.bin", b"retry-me").expect("retry");
    assert_eq!(mock.request_count("PUT"), 3, "2 failures + success");
    assert_eq!(
        mock.get_object("slabs/retry.bin").expect("retried object"),
        b"retry-me"
    );

    mock.reset_requests();
    mock.fail_next(500, 3);
    let error = client.put_object("fail.bin", b"nope").unwrap_err();
    assert!(error.to_string().contains("500"), "{error}");
    assert_eq!(mock.request_count("PUT"), 3, "bounded attempts");
    assert!(mock.get_object("slabs/fail.bin").is_none());

    // A server refusing PROPFIND reports ListingUnsupported and HEAD
    // probes still find candidates.
    mock.disable_propfind();
    let error = client.list_objects("").unwrap_err();
    assert!(
        matches!(error, WebDavError::ListingUnsupported),
        "expected listing unsupported: {error}"
    );
    let probed = client
        .probe_objects(&["retry.bin".to_string(), "absent.bin".to_string()])
        .expect("probe");
    assert_eq!(probed.len(), 1);
    assert_eq!(probed[0].name, "retry.bin");
    assert_eq!(probed[0].size, 8);
}

#[test]
fn webdav_credentials_are_references_never_secrets_and_errors_redact() {
    let mock = MockWebDav::start_with_auth("davuser", "davsecret");
    mock.create_collection("slabs");
    let (user_env, pass_env) = set_credentials("REDACT", "davuser", "davsecret");
    let transport = dav_transport(&mock, "slabs/", &user_env, &pass_env);
    let config = provider_config(endpoint_for("b2", transport.clone()));
    config.validate().expect("valid config");
    let dir = workdir("redact");
    config.save(&dir).expect("save");
    let text = std::fs::read_to_string(dir.join("providers.json")).expect("read config");
    assert!(text.contains(&user_env), "{text}");
    assert!(text.contains(&pass_env), "{text}");
    assert!(text.contains("\"webdav\""), "{text}");
    assert!(!text.contains("davsecret"), "{text}");
    let rendered = format!("{config:?}");
    assert!(!rendered.contains("davsecret"), "{rendered}");
    let client = WebDavClient::from_transport(&transport).expect("client");
    assert!(!format!("{client:?}").contains("davsecret"));
    let resolved = transport.credentials.resolve().expect("resolve");
    assert_eq!(resolved.username, "davuser");
    assert_eq!(resolved.password, "davsecret");
    let creds_debug = format!("{resolved:?}");
    assert!(!creds_debug.contains("davsecret"), "{creds_debug}");
    assert!(!creds_debug.contains("davuser"), "{creds_debug}");

    // Missing credentials fail loudly naming the variables, never values.
    let mut missing = transport.clone();
    missing.credentials = WebDavCredentialRef {
        username_env: "LIMNIUM_TEST_DAV_NOPE_USER".to_string(),
        password_env: "LIMNIUM_TEST_DAV_NOPE_PASS".to_string(),
        credentials_file: None,
        profile: None,
    };
    let error = WebDavClient::from_transport(&missing)
        .unwrap_err()
        .to_string();
    assert!(error.contains("LIMNIUM_TEST_DAV_NOPE_USER"), "{error}");
    assert!(!error.contains("davsecret"), "{error}");

    // Wrong credentials produce an auth error that never echoes the
    // password value.
    let (bad_user, bad_pass) = set_credentials("WRONG", "davuser", "WRONG-SECRET-VALUE");
    let wrong = dav_transport(&mock, "slabs/", &bad_user, &bad_pass);
    let wrong_client = WebDavClient::from_transport(&wrong).expect("client");
    let error = wrong_client.list_objects("").unwrap_err().to_string();
    assert!(error.contains("401"), "{error}");
    assert!(error.contains("authentication"), "{error}");
    assert!(!error.contains("WRONG-SECRET-VALUE"), "{error}");
    assert!(!std::fs::read_to_string(dir.join("providers.json"))
        .expect("config")
        .contains("WRONG-SECRET-VALUE"));

    // Credentials-file references resolve without storing values.
    let file = dir.join("dav-credentials");
    std::fs::write(
        &file,
        "[default]\nusername = fileuser\npassword = filepass\n\n\
         [backup]\nusername = backupuser\npassword = backupsecret\n",
    )
    .expect("write creds");
    let reference = WebDavCredentialRef {
        username_env: "LIMNIUM_TEST_DAV_NOPE_USER".to_string(),
        password_env: "LIMNIUM_TEST_DAV_NOPE_PASS".to_string(),
        credentials_file: Some(file),
        profile: Some("backup".to_string()),
    };
    let creds = reference.resolve().expect("file creds");
    assert_eq!(creds.username, "backupuser");
    assert_eq!(creds.password, "backupsecret");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn webdav_https_endpoint_is_accepted() {
    let mut transport = WebDavTransport::new("https://dav.example.com");
    transport.validate().expect("https accepted");
    transport.endpoint = "ftp://dav.example.com".to_string();
    let error = transport.validate().unwrap_err().to_string();
    assert!(error.contains("http:// or https://"), "{error}");
    transport.endpoint = "http://127.0.0.1:1/dav".to_string();
    transport.prefix = "../escape".to_string();
    assert!(transport.validate().is_err());
}

#[test]
fn https_webdav_client_roundtrip_and_certificate_verification() {
    let mock = MockWebDav::start_tls();
    let (user_env, pass_env) = set_credentials("TLS", "davuser", "davsecret");
    let transport = dav_transport(&mock, "slabs/", &user_env, &pass_env);
    assert!(
        transport.endpoint.starts_with("https://"),
        "expected TLS endpoint: {}",
        transport.endpoint
    );

    // Before the test CA is trusted, the handshake must fail.
    let untrusted = WebDavClient::from_transport(&transport).expect("client config");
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
    let client = WebDavClient::from_transport(&transport).expect("client");

    // MKCOL collection setup over TLS, then PUT, GET, ranged GET,
    // HEAD, PROPFIND, DELETE and the not-found error path.
    assert!(
        client.ensure_collection("").expect("MKCOL over HTTPS"),
        "collection created over HTTPS"
    );
    assert!(mock.collection_exists("slabs"), "collection exists in mock");

    let payload = noise(1024, 11);
    client
        .put_object("tls.bin", &payload)
        .expect("PUT over HTTPS");
    assert_eq!(mock.get_object("slabs/tls.bin"), Some(payload.clone()));
    assert_eq!(
        client.get_object("tls.bin").expect("GET over HTTPS"),
        payload
    );
    assert_eq!(
        client
            .get_object_range("tls.bin", 10, 20)
            .expect("ranged GET over HTTPS"),
        payload[10..30]
    );
    assert_eq!(
        client.head_object("tls.bin").expect("HEAD over HTTPS"),
        Some(payload.len() as u64)
    );
    let listed = client.list_objects("").expect("PROPFIND over HTTPS");
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "tls.bin");
    assert_eq!(listed[0].size, payload.len() as u64);

    let missing = client.get_object("missing.bin").unwrap_err();
    assert!(missing.is_not_found(), "{missing}");
    assert_eq!(
        client.head_object("missing.bin").expect("HEAD missing"),
        None
    );

    client.delete_object("tls.bin").expect("DELETE over HTTPS");
    assert!(client.get_object("tls.bin").unwrap_err().is_not_found());

    let requests = mock.requests();
    assert!(
        requests.iter().any(|request| request.method == "MKCOL"),
        "MKCOL recorded over TLS: {requests:?}"
    );
    assert!(
        requests.iter().any(|request| request.method == "PROPFIND"),
        "PROPFIND recorded over TLS: {requests:?}"
    );
    assert!(
        requests.iter().any(|request| request.method == "DELETE"),
        "DELETE recorded over TLS: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|request| request.method == "GET" && request.range.is_some()),
        "ranged GET recorded over TLS: {requests:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn webdav_bootstrap_test_probe_and_layout_validation() {
    let mock = MockWebDav::start(); // collection "slabs" does not exist yet
    let (user_env, pass_env) = set_credentials("BOOT", "davuser", "davsecret");
    let transport = dav_transport(&mock, "slabs/", &user_env, &pass_env);
    let endpoint = endpoint_for("b2", transport.clone());
    let dir = workdir("bootstrap");

    // Without --create-bucket a missing collection is an error.
    let error = bootstrap_provider(&dir, &endpoint, false).unwrap_err();
    assert!(error.to_string().contains("does not exist"), "{error}");
    assert!(!mock.collection_exists("slabs"));

    // With create_bucket, MKCOL creates the collection.
    let report = bootstrap_provider(&dir, &endpoint, true).expect("bootstrap");
    assert!(report.bucket_created, "{report:?}");
    assert!(!report.bucket_existed, "{report:?}");
    assert!(report.layout_ok, "{report:?}");
    assert_eq!(report.transport, "webdav");
    assert_eq!(report.existing_objects, 0);
    assert!(mock.collection_exists("slabs"), "MKCOL created collection");
    assert!(mock.request_count("MKCOL") >= 1);

    // Connection test: list + write probe (PUT/HEAD/DELETE).
    let test = test_provider_endpoint(&dir, &endpoint, true).expect("test");
    assert!(test.ok);
    assert_eq!(test.transport, "webdav");
    assert_eq!(test.objects_seen, 0);
    assert!(test.warnings.is_empty(), "{:?}", test.warnings);
    assert!(
        !mock
            .object_keys()
            .iter()
            .any(|key| key.contains(".limnium-probe-")),
        "write probe object cleaned up"
    );
    let probe_puts = mock
        .requests()
        .iter()
        .filter(|request| request.method == "PUT" && request.path.contains(".limnium-probe-"))
        .count();
    assert_eq!(probe_puts, 1, "write probe PUT once");
    let probe_deletes = mock
        .requests()
        .iter()
        .filter(|request| request.method == "DELETE" && request.path.contains(".limnium-probe-"))
        .count();
    assert_eq!(probe_deletes, 1, "write probe cleanup DELETE once");

    // Metadata-like objects on a cold WebDAV provider fail layout
    // validation with an actionable warning.
    mock.put_object("slabs/manifest.lim", b"metadata");
    let mut cold = endpoint.clone();
    cold.storage_class = Some(limnium_core::cost::StorageClass::Cold);
    let report = bootstrap_provider(&dir, &cold, false).expect("bootstrap cold");
    assert!(!report.layout_ok, "{report:?}");
    assert!(report
        .warnings
        .iter()
        .any(|warning| warning.contains("manifest.lim")));
    assert_eq!(report.existing_objects, 1);

    // Test with write probe exposes the object count and still probes.
    let test = test_provider_endpoint(&dir, &endpoint, false).expect("test");
    assert_eq!(test.objects_seen, 1);

    // A server without PROPFIND still passes the connection test with
    // a warning; the write probe uses HEAD/PUT/DELETE.
    mock.remove_object("slabs/manifest.lim");
    mock.disable_propfind();
    let test = test_provider_endpoint(&dir, &endpoint, false).expect("test fallback");
    assert!(test.ok);
    assert_eq!(test.objects_seen, 0);
    assert!(
        test.warnings
            .iter()
            .any(|warning| warning.contains("PROPFIND")),
        "{:?}",
        test.warnings
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn vault_fixture(name: &str, len: usize, seed: u64) -> (PathBuf, PathBuf, Vault, Vec<u8>) {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = noise(len, seed);
    std::fs::write(src.join("data.bin"), &original).expect("write data");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    vault.checkpoint().expect("checkpoint");
    (work, vault_dir, vault, original)
}

#[test]
#[allow(clippy::too_many_lines)]
fn webdav_cloud_sync_cost_preview_placement_routing_and_restore() {
    let (work, vault_dir, mut vault, original) = vault_fixture("sync", 400_000, 7);
    let mock = MockWebDav::start();
    mock.create_collection("slabs");
    let (user_env, pass_env) = set_credentials("SYNC", "davuser", "davsecret");
    let transport = dav_transport(&mock, "slabs/", &user_env, &pass_env);
    let endpoint = endpoint_for("b2", transport.clone());
    let config = provider_config(endpoint);
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("config router");
    let names = slab_names(&vault);
    assert!(!names.is_empty(), "expected slabs");

    // Dry-run: plan + cost preview, zero network calls, zero uploads.
    let dry = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: true,
            resume: true,
            allow_archive: false,
            max_objects: None,
            bytes_per_second: None,
        },
        &mut |_| {},
    )
    .expect("dry-run");
    assert!(mock.requests().is_empty(), "dry-run must not touch network");
    assert_eq!(dry.replicas_planned as usize, names.len());
    assert_eq!(dry.replicas_written, 0);
    assert!(dry.bytes_planned > 0);
    assert!(dry.cost_preview_total_usd > 0.0);
    assert_eq!(dry.cost_preview[0].provider, "b2");
    assert_eq!(dry.metadata_policy, "slabs-only");
    assert!(dry.complete);

    // Sync uploads slab objects only under the prefix.
    let report = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: false,
            resume: true,
            allow_archive: false,
            max_objects: None,
            bytes_per_second: None,
        },
        &mut |_| {},
    )
    .expect("sync");
    assert!(report.complete, "{report:?}");
    assert_eq!(report.replicas_written as usize, names.len());
    assert!(report.failures.is_empty(), "{report:?}");
    let keys = mock.object_keys();
    assert_eq!(keys.len(), names.len());
    for key in &keys {
        assert!(key.starts_with("slabs/"), "{key}");
        assert!(has_extension(key, "bin"), "{key}");
    }
    for name in &names {
        let key = format!("slabs/{name}");
        let local = std::fs::read(vault_dir.join(name)).expect("local slab");
        assert_eq!(
            mock.get_object(&key).expect("remote slab"),
            local,
            "uploaded bytes match local slab"
        );
    }
    // Locators now carry provider:b2 replicas; usage counters charge uploads.
    let locators: Vec<String> = vault
        .slab_locators()
        .into_iter()
        .flat_map(|(_, locators, _)| locators)
        .collect();
    assert!(
        locators
            .iter()
            .filter_map(|uri| parse_provider_locator(uri))
            .all(|(provider, _)| provider == "b2"),
        "{locators:?}"
    );
    let stats = vault.provider_stats();
    let b2 = stats.get("b2").expect("b2 stats");
    assert_eq!(b2.objects_written as usize, names.len());
    assert_eq!(b2.bytes_written, report.bytes_written);

    // Provider router (from providers.json) places/reads via WebDAV.
    let book = PriceBook::default_2026();
    let router = ProviderRouter::from_config(&vault_dir, &config, &book).expect("router");
    let first = &names[0];
    let range = router
        .fetch(
            &[format!("provider:b2/{first}")],
            Some((0, 16)),
            None,
            false,
        )
        .expect("fetch")
        .expect("route");
    assert_eq!(range.provider, "b2");
    assert_eq!(range.bytes.len(), 16);

    // Restore reads slab bytes through the WebDAV replica.
    mock.reset_requests();
    let dest = work.join("restore");
    let restored = vault.restore(1, None, &dest, true).expect("restore");
    assert!(restored.files >= 1);
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored data"),
        original
    );
    assert!(mock.request_count("GET") > 0, "WebDAV served restore reads");
    let stats = vault.provider_stats();
    let b2 = stats.get("b2").expect("b2 stats after restore");
    assert!(b2.requests > 0 && b2.bytes_fetched > 0, "{b2:?}");
    let _ = work;
}

#[test]
#[allow(clippy::too_many_lines)]
fn webdav_sync_failure_report_and_resume() {
    let (_work, vault_dir, mut vault, _original) = vault_fixture("resume", 300_000, 11);
    let mock = MockWebDav::start();
    mock.create_collection("slabs");
    let (user_env, pass_env) = set_credentials("RESUME", "davuser", "davsecret");
    let transport = dav_transport(&mock, "slabs/", &user_env, &pass_env);
    let config = provider_config(endpoint_for("b2", transport));
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("config router");
    let names = slab_names(&vault);
    assert!(!names.is_empty(), "fixture must have slabs");

    // Exhaust the first slab's PUT retries (3 attempts); the rest upload.
    mock.fail_next(500, 3);
    let failed = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: false,
            resume: false,
            allow_archive: false,
            max_objects: None,
            bytes_per_second: None,
        },
        &mut |_| {},
    )
    .expect("sync with failure");
    assert!(!failed.complete, "{failed:?}");
    assert_eq!(failed.failures.len(), 1, "{failed:?}");
    assert_eq!(failed.failures[0].provider, "b2");
    assert_eq!(
        failed.replicas_written as usize,
        names.len().saturating_sub(1),
        "{failed:?}"
    );

    // Resume lists remote objects via PROPFIND and uploads only the
    // missing slab.
    let resumed = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: false,
            resume: true,
            allow_archive: false,
            max_objects: None,
            bytes_per_second: None,
        },
        &mut |_| {},
    )
    .expect("resume");
    assert!(resumed.complete, "{resumed:?}");
    assert!(resumed.failures.is_empty(), "{resumed:?}");
    assert_eq!(resumed.replicas_written, 1, "{resumed:?}");
    assert_eq!(
        mock.object_keys().len(),
        names.len(),
        "all slab objects present after resume"
    );
}

#[test]
fn webdav_resume_falls_back_to_head_probes_without_propfind() {
    let (_work, vault_dir, mut vault, _original) = vault_fixture("headfallback", 300_000, 17);
    let mock = MockWebDav::start();
    mock.create_collection("slabs");
    mock.disable_propfind();
    let (user_env, pass_env) = set_credentials("HEAD", "davuser", "davsecret");
    let transport = dav_transport(&mock, "slabs/", &user_env, &pass_env);
    let config = provider_config(endpoint_for("b2", transport));
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("config router");

    let names = slab_names(&vault);
    assert!(!names.is_empty(), "fixture must have slabs");
    // Pretend the first slab was uploaded by an interrupted run.
    let first = &names[0];
    let first_bytes = std::fs::read(vault_dir.join(first)).expect("first slab");
    mock.put_object(&format!("slabs/{first}"), &first_bytes);
    mock.reset_requests();

    let report = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: false,
            resume: true,
            allow_archive: false,
            max_objects: None,
            bytes_per_second: None,
        },
        &mut |_| {},
    )
    .expect("fallback resume");
    assert!(report.complete, "{report:?}");
    assert_eq!(report.replicas_skipped, 1, "{report:?}");
    assert_eq!(
        report.replicas_written as usize,
        names.len().saturating_sub(1),
        "{report:?}"
    );
    assert!(
        mock.request_count("PROPFIND") == 1,
        "PROPFIND attempted once then fell back"
    );
    assert!(
        mock.request_count("HEAD") >= names.len(),
        "HEAD probes cover the planned slab names: {}",
        mock.request_count("HEAD")
    );
    assert_eq!(mock.object_keys().len(), names.len());
    // The recovered slab's locator was recorded without re-uploading it.
    let locators: Vec<String> = vault
        .slab_locators()
        .into_iter()
        .flat_map(|(_, locators, _)| locators)
        .collect();
    assert!(
        locators.contains(&format!("provider:b2/{first}")),
        "{locators:?}"
    );
    let put_paths: Vec<String> = mock
        .requests()
        .into_iter()
        .filter(|request| request.method == "PUT")
        .map(|request| request.path)
        .collect();
    assert!(
        !put_paths.iter().any(|path| path.ends_with(first)),
        "recovered slab must not be re-uploaded: {put_paths:?}"
    );
    for name in &names {
        let key = format!("slabs/{name}");
        assert_eq!(
            mock.get_object(&key).expect("remote slab"),
            std::fs::read(vault_dir.join(name)).expect("local slab")
        );
    }
}
