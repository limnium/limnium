//! SMB2/3 provider backend tests (wave 19): transport against the local
//! loopback mock SMB2 server — CRUD/ranges/listing, credential redaction,
//! bootstrap/test probes, cloud sync with resume + restore, router
//! placement/routing, restore through the SMB replica, and WORM refusal.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use common::{MockSmb, MockSmbConfig, MockSmbFailure};
use limnium_core::cloud::{
    bootstrap_provider, cloud_sync, test_provider_endpoint, CloudSyncOptions,
};
use limnium_core::cost::{PriceBook, StorageClass};
use limnium_core::provider_route::{
    parse_provider_locator, ProviderConfig, ProviderEndpoint, ProviderRouter, ProviderTransport,
};
use limnium_core::smb::{SmbClient, SmbTransport};
use limnium_core::worm::{WormObjectKind, WormUploadContext};
use limnium_core::{SnapshotOptions, Vault, VaultError};

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(name: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-smb-provider-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("workdir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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

fn base_transport(mock: &MockSmb, prefix: &str, password_env: &str) -> SmbTransport {
    let mut transport = SmbTransport::new(
        mock.host(),
        mock.config().share.clone(),
        mock.config().username.clone(),
        format!("env:{password_env}"),
    );
    transport.port = mock.port();
    transport.prefix = prefix.to_string();
    transport.timeout_ms = 5_000;
    transport.retry_delay_ms = 1;
    transport
}

fn endpoint_for(id: &str, transport: SmbTransport) -> ProviderEndpoint {
    ProviderEndpoint {
        id: id.to_string(),
        transport: ProviderTransport::Smb(transport),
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

fn vault_fixture(work: &Path, name: &str, len: usize, seed: u64) -> (PathBuf, Vault, Vec<u8>) {
    let vault_dir = work.join(name).join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let src = work.join(name).join("src");
    std::fs::create_dir_all(&src).expect("src");
    let original = noise(len, seed);
    std::fs::write(src.join("data.bin"), &original).expect("write data");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .snapshot(&src, "s1", &SnapshotOptions::default())
        .expect("snapshot");
    vault.checkpoint().expect("checkpoint");
    (vault_dir, vault, original)
}

#[test]
#[allow(clippy::too_many_lines)]
fn smb_client_crud_ranges_listing_and_retries() {
    let mock = MockSmb::start();
    let pass_env = "LIMNIUM_TEST_SMB_CRUD_PASS";
    let password = mock.config().password.clone();
    std::env::set_var(pass_env, &password);
    let transport = base_transport(&mock, "limnium/slabs", pass_env);
    let client = SmbClient::from_transport(&transport).expect("client");

    // ensure_root creates the share-relative path segment by segment and is
    // idempotent.
    assert!(client.ensure_root().expect("ensure root"), "root created");
    assert!(
        !client.ensure_root().expect("ensure root again"),
        "second ensure_root is idempotent"
    );
    assert!(mock.has_dir("limnium/slabs"), "directory created on server");

    let payload = noise(150_000, 3);
    client.put_object("b.bin", &payload[..512]).expect("put b");
    client.put_object("a.bin", &payload).expect("put a");
    assert_eq!(
        mock.file("limnium/slabs/a.bin").expect("stored file"),
        payload
    );
    assert_eq!(client.get_object("a.bin").expect("get"), payload);
    assert_eq!(
        client.get_object_range("a.bin", 10, 20).expect("range"),
        payload[10..30]
    );
    assert_eq!(
        client
            .get_object_range("a.bin", 70_000, 100_000)
            .expect("cross-chunk range"),
        payload[70_000..150_000]
    );
    assert_eq!(
        client
            .get_object_range("a.bin", 500_000, 10)
            .expect("range past EOF"),
        Vec::<u8>::new(),
        "range past EOF is empty"
    );
    assert!(
        client
            .get_object_range("a.bin", 0, 0)
            .expect("zero range")
            .is_empty(),
        "zero length range is empty"
    );
    assert_eq!(
        client.head_object("a.bin").expect("head"),
        Some(payload.len() as u64)
    );
    assert_eq!(
        client.head_object("missing.bin").expect("missing head"),
        None
    );
    let missing = client.get_object("missing.bin").unwrap_err();
    assert!(missing.is_not_found(), "{missing}");

    let listed = client.list_objects("").expect("list");
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert_eq!(listed[0].name, "a.bin", "deterministic sorted listing");
    assert_eq!(listed[1].name, "b.bin");
    assert_eq!(listed[0].size, payload.len() as u64);
    assert_eq!(listed[1].size, 512);
    let filtered = client.list_objects("b.").expect("filtered list");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "b.bin");
    let probed = client
        .probe_objects(&["b.bin".to_string(), "missing.bin".to_string()])
        .expect("probe");
    assert_eq!(probed.len(), 1);
    assert_eq!(probed[0].name, "b.bin");

    client
        .delete_object("missing.bin")
        .expect("delete idempotent");
    client.delete_object("b.bin").expect("delete b");
    assert!(!mock
        .file_names("limnium/slabs")
        .contains(&"b.bin".to_string()));
    client.delete_object("a.bin").expect("delete a");
    assert!(
        client.list_objects("").expect("list empty").is_empty(),
        "listing is empty after deletes"
    );

    // Never send traversal-shaped object names.
    let error = client.get_object("../escape").unwrap_err();
    assert!(
        error.to_string().contains("invalid SMB object name"),
        "{error}"
    );
    let error = client.get_object("dir/slab.bin").unwrap_err();
    assert!(
        error.to_string().contains("invalid SMB object name"),
        "{error}"
    );

    // The session is signed end to end (both directions) for a named
    // account, and the mock verified every client signature.
    assert!(
        mock.signed_requests() > 0,
        "client signed requests; mock verified {}",
        mock.signed_requests()
    );

    // Retryable connection loss reconnects and succeeds within max_attempts.
    mock.fail_next(MockSmbFailure::CloseConnection);
    client
        .put_object("retry.bin", b"retry-bytes")
        .expect("retry");
    assert_eq!(
        mock.file("limnium/slabs/retry.bin").expect("retried file"),
        b"retry-bytes"
    );

    // Exhausted attempts report a failure and leave the next call working.
    mock.fail_next(MockSmbFailure::CloseConnection);
    mock.fail_next(MockSmbFailure::CloseConnection);
    mock.fail_next(MockSmbFailure::CloseConnection);
    let error = client.put_object("fail.bin", b"nope").unwrap_err();
    assert!(
        matches!(error, limnium_core::smb::SmbError::Transport(_)),
        "exhausted attempts surface as transport errors: {error}"
    );
    assert!(mock.file("limnium/slabs/fail.bin").is_none());
    client
        .put_object("after.bin", b"after")
        .expect("after failure");
    assert_eq!(client.get_object("after.bin").expect("after get"), b"after");
}

#[test]
fn smb_auth_failure_signing_and_encryption_requirements() {
    let mock = MockSmb::start();
    let pass_env = "LIMNIUM_TEST_SMB_AUTH_PASS";
    std::env::set_var(pass_env, "wrong-password-value");
    let transport = base_transport(&mock, "slabs", pass_env);
    transport.validate().expect("valid");
    let client = SmbClient::from_transport(&transport).expect("client");
    let error = client.list_objects("").unwrap_err();
    assert!(
        matches!(error, limnium_core::smb::SmbError::Auth(_)),
        "wrong password is an auth failure: {error}"
    );
    assert!(!error.to_string().contains("wrong-password-value"));

    // Correct password: list works, and require_encryption refuses a share
    // that did not negotiate encryption.
    std::env::set_var(pass_env, mock.config().password.clone());
    let mut encrypted = transport.clone();
    encrypted.require_encryption = true;
    let client = SmbClient::from_transport(&encrypted).expect("client");
    let error = client.list_objects("").unwrap_err();
    assert!(
        matches!(error, limnium_core::smb::SmbError::Security(_)),
        "missing encryption is a security error: {error}"
    );

    // Signing-required negotiation still succeeds (named account signs).
    let config = MockSmbConfig {
        signing_required: true,
        ..MockSmbConfig::default()
    };
    let signed_mock = MockSmb::start_with(config);
    let signed_env = "LIMNIUM_TEST_SMB_SIGNED_PASS";
    std::env::set_var(signed_env, signed_mock.config().password.clone());
    let signed_transport = base_transport(&signed_mock, "", signed_env);
    let signed_client = SmbClient::from_transport(&signed_transport).expect("client");
    assert_eq!(signed_client.list_objects("").expect("list"), Vec::new());
    assert!(signed_mock.signed_requests() > 0);
}

#[test]
fn smb_error_status_mapping_and_missing_root() {
    let mock = MockSmb::start();
    let pass_env = "LIMNIUM_TEST_SMB_ERR_PASS";
    std::env::set_var(pass_env, mock.config().password.clone());
    // Missing prefix directory: listing is NotFound, create_directory
    // returns AlreadyExists for an existing directory.
    let transport = base_transport(&mock, "missing/dir", pass_env);
    let client = SmbClient::from_transport(&transport).expect("client");
    let error = client.list_objects("").unwrap_err();
    assert!(error.is_not_found(), "{error}");

    mock.seed_dir("slabs");
    let transport = base_transport(&mock, "slabs", pass_env);
    let client = SmbClient::from_transport(&transport).expect("client");
    let error = client.create_directory("slabs").unwrap_err();
    assert!(
        matches!(error, limnium_core::smb::SmbError::AlreadyExists),
        "{error}"
    );
    // Access denied status maps to PermissionDenied.
    mock.fail_next(MockSmbFailure::Status(
        smb2::types::status::NtStatus::ACCESS_DENIED,
    ));
    let error = client.list_objects("").unwrap_err();
    assert!(
        matches!(error, limnium_core::smb::SmbError::PermissionDenied),
        "{error}"
    );
}

#[test]
fn smb_metadata_redaction_bootstrap_and_connection_test() {
    let work = WorkDir::new("bootstrap");
    let password = "smb-bootstrap-secret";
    let config = MockSmbConfig {
        password: password.to_string(),
        ..MockSmbConfig::default()
    };
    let mock = MockSmb::start_with(config);
    let pass_env = "LIMNIUM_TEST_SMB_BOOT_PASS";
    std::env::set_var(pass_env, password);
    let transport = base_transport(&mock, "limnium/slabs", pass_env);

    // Credentials stay references in providers.json and Debug output.
    let config = provider_config(endpoint_for("b2", transport.clone()));
    config.validate().expect("valid config");
    config.save(work.path()).expect("save");
    let text = std::fs::read_to_string(work.path().join("providers.json")).expect("read config");
    assert!(text.contains("\"smb\""), "{text}");
    assert!(text.contains(pass_env), "{text}");
    assert!(!text.contains(password), "{text}");
    let debug = format!("{config:?}");
    assert!(!debug.contains(password), "{debug}");
    let client = SmbClient::from_transport(&transport).expect("client");
    let debug = format!("{client:?}");
    assert!(!debug.contains(password), "{debug}");

    // Test endpoint: listing + write probe round-trip.
    let endpoint = endpoint_for("b2", transport.clone());
    client.ensure_root().expect("ensure root");
    mock.seed_file("limnium/slabs/existing.bin", b"old");
    let report = test_provider_endpoint(work.path(), &endpoint, true).expect("test report");
    assert_eq!(report.transport, "smb");
    assert!(report.ok, "{report:?}");
    assert_eq!(report.objects_seen, 1);
    assert!(
        report.warnings.is_empty(),
        "write probe clean: {:?}",
        report.warnings
    );
    assert_eq!(
        mock.file("limnium/slabs/existing.bin").expect("existing"),
        b"old"
    );

    // Bootstrap: existing directory + metadata-on-cold layout validation.
    mock.seed_file("limnium/slabs/manifest.lim", b"metadata");
    let mut cold = endpoint.clone();
    cold.storage_class = Some(StorageClass::Cold);
    let report = bootstrap_provider(work.path(), &cold, false).expect("bootstrap");
    assert_eq!(report.transport, "smb");
    assert!(report.bucket_existed);
    assert!(!report.bucket_created);
    assert!(!report.layout_ok, "metadata-like object flagged");
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("manifest.lim")),
        "{:?}",
        report.warnings
    );

    // Missing prefix refuses bootstrap without --create-bucket...
    let missing = base_transport(&mock, "newdir/slabs", pass_env);
    let endpoint = endpoint_for("b2", missing.clone());
    let error = bootstrap_provider(work.path(), &endpoint, false).unwrap_err();
    assert!(error.to_string().contains("does not exist"), "{error}");
    // ...and creates the directory tree when asked.
    let report = bootstrap_provider(work.path(), &endpoint, true).expect("bootstrap create");
    assert!(!report.bucket_existed);
    assert!(report.bucket_created);
    assert!(mock.has_dir("newdir/slabs"), "directory created");
}

#[test]
#[allow(clippy::too_many_lines)]
fn smb_cloud_sync_cost_preview_router_and_restore() {
    let work = WorkDir::new("sync");
    let mock = MockSmb::start();
    let pass_env = "LIMNIUM_TEST_SMB_SYNC_PASS";
    std::env::set_var(pass_env, mock.config().password.clone());
    let transport = base_transport(&mock, "limnium/slabs", pass_env);
    let (vault_dir, mut vault, original) = vault_fixture(work.path(), "fixture", 120_000, 9);
    let config = provider_config(endpoint_for("b2", transport.clone()));
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("config router");
    let names = slab_names(&vault);
    assert!(!names.is_empty(), "expected slabs");
    let endpoint = endpoint_for("b2", transport.clone());
    let keychain = base_transport(&mock, "limnium/slabs", pass_env);
    let _ = keychain;
    let bootstrap = bootstrap_provider(&vault_dir, &endpoint, true).expect("bootstrap");
    assert!(
        bootstrap.bucket_created || bootstrap.bucket_existed,
        "{bootstrap:?}"
    );

    // Dry-run: plan + cost preview, zero uploads.
    let dry = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            dry_run: true,
            resume: true,
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("dry-run");
    assert_eq!(dry.replicas_planned as usize, names.len());
    assert_eq!(dry.replicas_written, 0);
    assert!(dry.bytes_planned > 0);
    assert!(dry.cost_preview_total_usd > 0.0);
    assert_eq!(dry.cost_preview[0].provider, "b2");
    assert_eq!(dry.metadata_policy, "slabs-only");
    assert!(dry.complete);
    assert!(
        mock.file_names("limnium/slabs").is_empty(),
        "dry-run wrote nothing"
    );

    // Sync uploads every slab object under the prefix.
    let report = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            resume: true,
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("sync");
    assert!(report.complete, "{report:?}");
    assert!(report.failures.is_empty(), "{report:?}");
    assert_eq!(report.replicas_written as usize, names.len());
    let mut stored = mock.file_names("limnium/slabs");
    stored.sort();
    let mut expected = names.clone();
    expected.sort();
    assert_eq!(stored, expected, "slabs uploaded under prefix");
    for name in &names {
        assert_eq!(
            mock.file(&format!("limnium/slabs/{name}"))
                .expect("remote slab"),
            std::fs::read(vault_dir.join(name)).expect("local slab")
        );
    }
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

    // Router fetches ranged and whole objects over SMB.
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
    let whole = router
        .fetch(&[format!("provider:b2/{first}")], None, None, false)
        .expect("fetch whole")
        .expect("route whole");
    assert_eq!(
        whole.bytes,
        std::fs::read(vault_dir.join(first)).expect("slab")
    );
    router
        .write_object("b2", "extra.bin", b"router-extra")
        .expect("router write");
    assert_eq!(router.length("b2", "extra.bin").expect("length"), Some(12));
    assert_eq!(
        mock.file("limnium/slabs/extra.bin").expect("router file"),
        b"router-extra"
    );
    router
        .delete_object("b2", "extra.bin")
        .expect("router delete");
    assert!(mock.file("limnium/slabs/extra.bin").is_none());

    // Restore reads slab bytes through the SMB replica.
    let dest = work.path().join("restore");
    let restored = vault.restore(1, None, &dest, true).expect("restore");
    assert!(restored.files >= 1);
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored data"),
        original
    );
    let stats = vault.provider_stats();
    let b2 = stats.get("b2").expect("b2 stats after restore");
    assert!(b2.requests > 0 && b2.bytes_fetched > 0, "{b2:?}");

    // Placement writes slab objects to the SMB provider and records locators.
    let placed = vault
        .place_provider_replicas(&["b2".to_string()])
        .expect("place replicas");
    assert_eq!(placed.providers, vec!["b2".to_string()]);
    assert_eq!(placed.slabs as usize, names.len());
}

#[test]
fn smb_sync_failure_report_and_resume() {
    let work = WorkDir::new("resume");
    let mock = MockSmb::start();
    let pass_env = "LIMNIUM_TEST_SMB_RESUME_PASS";
    std::env::set_var(pass_env, mock.config().password.clone());
    let transport = base_transport(&mock, "limnium/slabs", pass_env);
    let (vault_dir, mut vault, _original) = vault_fixture(work.path(), "fixture", 60_000, 11);
    let config = provider_config(endpoint_for("b2", transport.clone()));
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("config router");
    let names = slab_names(&vault);
    assert!(!names.is_empty(), "fixture must have slabs");
    let endpoint = endpoint_for("b2", transport.clone());
    bootstrap_provider(&vault_dir, &endpoint, true).expect("bootstrap");

    // Inject one connection loss mid-sync: the provider client retries and
    // the run completes, uploading every slab.
    mock.fail_next(MockSmbFailure::CloseConnection);
    let report = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            resume: true,
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("sync");
    assert!(report.complete, "{report:?}");
    assert_eq!(report.replicas_written as usize, names.len());

    // Simulate a lost locator for one uploaded slab: resume lists remote
    // objects and adopts it without re-uploading.
    let first = &names[0];
    let local = mock
        .file(&format!("limnium/slabs/{first}"))
        .expect("uploaded slab");
    let locators = vault.slab_locators();
    let (slab_id, ()) = locators
        .iter()
        .find(|(_, locators, _)| {
            locators
                .iter()
                .any(|uri| uri.ends_with(&format!("/{first}")))
        })
        .map(|(slab_id, _, _)| (*slab_id, ()))
        .expect("slab record");
    let remaining: Vec<String> = vault
        .slab_locators()
        .into_iter()
        .find(|(id, _, _)| *id == slab_id)
        .map(|(_, locators, _)| {
            locators
                .into_iter()
                .filter(|uri| parse_provider_locator(uri).is_none())
                .collect()
        })
        .expect("locators");
    let storage_class = vault.slab_storage_class(&slab_id);
    vault
        .set_slab_placement(&slab_id, remaining, storage_class)
        .expect("drop provider locator");
    let resume = cloud_sync(
        &mut vault,
        &CloudSyncOptions {
            providers: vec!["b2".to_string()],
            resume: true,
            ..CloudSyncOptions::default()
        },
        &mut |_| {},
    )
    .expect("resume");
    assert!(resume.complete, "{resume:?}");
    assert_eq!(
        resume.replicas_skipped, 1,
        "remote slab adopted without upload"
    );
    assert_eq!(resume.replicas_written, 0);
    assert_eq!(
        mock.file(&format!("limnium/slabs/{first}")).expect("slab"),
        local
    );
    let locators: Vec<String> = vault
        .slab_locators()
        .into_iter()
        .flat_map(|(_, locators, _)| locators)
        .collect();
    assert!(
        locators.contains(&format!("provider:b2/{first}")),
        "resume recorded locator: {locators:?}"
    );
}

#[test]
fn smb_place_replicas_writes_slab_objects() {
    let work = WorkDir::new("place");
    let mock = MockSmb::start();
    let pass_env = "LIMNIUM_TEST_SMB_PLACE_PASS";
    std::env::set_var(pass_env, mock.config().password.clone());
    let transport = base_transport(&mock, "limnium/slabs", pass_env);
    let (vault_dir, mut vault, _original) = vault_fixture(work.path(), "fixture", 80_000, 17);
    let config = provider_config(endpoint_for("b2", transport.clone()));
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("config router");
    let names = slab_names(&vault);
    let endpoint = endpoint_for("b2", transport);
    bootstrap_provider(&vault_dir, &endpoint, true).expect("bootstrap");
    let report = vault
        .place_provider_replicas(&["b2".to_string()])
        .expect("place replicas");
    assert_eq!(report.providers, vec!["b2".to_string()]);
    assert_eq!(report.slabs as usize, names.len());
    assert_eq!(report.replicas_written as usize, names.len());
    assert!(report.bytes_written > 0);
    for name in &names {
        assert_eq!(
            mock.file(&format!("limnium/slabs/{name}"))
                .expect("remote slab"),
            std::fs::read(vault_dir.join(name)).expect("local slab")
        );
    }
    let locators: Vec<String> = vault
        .slab_locators()
        .into_iter()
        .flat_map(|(_, locators, _)| locators)
        .collect();
    for name in &names {
        assert!(
            locators.contains(&format!("provider:b2/{name}")),
            "missing replica locator for {name}: {locators:?}"
        );
    }
}

#[test]
fn smb_provider_refuses_worm_object_lock() {
    let work = WorkDir::new("worm");
    std::fs::write(
        work.path().join("policy.json"),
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
            "worm": { "mode": "compliance", "retention_days": 30 }
        }))
        .expect("policy json"),
    )
    .expect("write policy");
    let mut transport = SmbTransport::new(
        "127.0.0.1",
        "backups",
        "backup",
        "env:LIMNIUM_TEST_SMB_WORM_PASS",
    );
    transport.prefix = "slabs".to_string();
    let transport = ProviderTransport::Smb(transport);
    let now = 1_800_000_000_000u64;
    let mut ctx = WormUploadContext::for_vault(work.path(), now).expect("worm ctx");
    ctx.prepare_provider("b2", &transport).expect("prepare");
    let error = ctx
        .lock_uploaded_as(
            "b2",
            &transport,
            WormObjectKind::Slab,
            "slab-0.bin",
            "0-abc",
            now,
        )
        .expect_err("SMB refuses Object Lock");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(error.to_string().contains("Object Lock"), "{error}");
}

#[test]
fn smb_error_types_are_safe_and_not_found_maps() {
    let error = limnium_core::smb::SmbError::NotFound;
    assert!(error.is_not_found());
    let locator: limnifs_core::fetch::LocatorError = error.into();
    assert!(matches!(
        locator,
        limnifs_core::fetch::LocatorError::NotFound
    ));
    let vault_error: VaultError =
        limnium_core::smb::SmbError::Protocol("bad frame".to_string()).into();
    assert!(vault_error.to_string().contains("smb"));
}
