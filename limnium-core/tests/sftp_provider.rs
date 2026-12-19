//! SFTP provider backend tests (#105): SSH/SFTP transport against the
//! local loopback mock SSH/SFTP server — CRUD/ranges/listing, password
//! and Ed25519 publickey auth, host-key verification failure, credential
//! redaction, bootstrap/test probes, cloud sync with resume + restore,
//! router placement/routing, and WORM refusal.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use common::MockSftp;
use limnium_core::cloud::{
    bootstrap_provider, cloud_sync, test_provider_endpoint, CloudSyncOptions,
};
use limnium_core::cost::{PriceBook, StorageClass};
use limnium_core::provider_route::{
    parse_provider_locator, ProviderConfig, ProviderEndpoint, ProviderRouter, ProviderTransport,
};
use limnium_core::sftp::{SftpClient, SftpError, SftpTransport};
use limnium_core::worm::{WormObjectKind, WormUploadContext};
use limnium_core::{SnapshotOptions, Vault, VaultError};

const TEST_KEY_PEM: &str = include_str!("fixtures/ssh/id_ed25519_test");
const TEST_KEY_PUB: &str = include_str!("fixtures/ssh/id_ed25519_test.pub");

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(name: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-sftp-provider-{}-{name}-{n}",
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

fn test_public_key() -> [u8; 32] {
    let encoded = TEST_KEY_PUB.split_whitespace().nth(1).expect("pub blob");
    let blob = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("pub base64");
    let mut pos = 0usize;
    let read_u32 = |pos: &mut usize| {
        let value =
            u32::from_be_bytes([blob[*pos], blob[*pos + 1], blob[*pos + 2], blob[*pos + 3]]);
        *pos += 4;
        value as usize
    };
    let type_len = read_u32(&mut pos);
    pos += type_len;
    let key_len = read_u32(&mut pos);
    assert_eq!(key_len, 32, "ed25519 public key length");
    let mut key = [0u8; 32];
    key.copy_from_slice(&blob[pos..pos + 32]);
    key
}

fn write_test_key(dir: &Path) -> PathBuf {
    let path = dir.join("id_ed25519_test");
    std::fs::write(&path, TEST_KEY_PEM).expect("write test key");
    path
}

fn base_password_transport(mock: &MockSftp, prefix: &str, password_env: &str) -> SftpTransport {
    let mut transport = SftpTransport::new(mock.host(), "backup");
    transport.port = mock.port();
    transport.prefix = prefix.to_string();
    transport.password_ref = Some(format!("env:{password_env}"));
    transport.host_key_fingerprint = Some(mock.host_key_fingerprint().to_string());
    transport.timeout_ms = 5_000;
    transport.retry_delay_ms = 1;
    transport
}

fn endpoint_for(id: &str, transport: SftpTransport) -> ProviderEndpoint {
    ProviderEndpoint {
        id: id.to_string(),
        transport: ProviderTransport::Sftp(transport),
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
fn sftp_client_crud_ranges_listing_key_auth_and_retries() {
    let work = WorkDir::new("crud");
    let root = work.path().join("remote");
    std::fs::create_dir_all(&root).expect("remote root");
    let public_key = test_public_key();
    let mock = MockSftp::start_with_key(root.clone(), public_key);
    let key_path = write_test_key(work.path());

    let mut transport = SftpTransport::new(mock.host(), "backup");
    transport.port = mock.port();
    transport.prefix = "slabs/".to_string();
    transport.key_ref = Some(format!("file:{}", key_path.display()));
    transport.host_key_fingerprint = Some(mock.host_key_fingerprint().to_string());
    transport.timeout_ms = 5_000;
    transport.retry_delay_ms = 1;
    let client = SftpClient::from_transport(&transport).expect("client");

    assert!(client.ensure_root().expect("ensure root"), "root created");
    assert!(
        !client.ensure_root().expect("ensure root again"),
        "second ensure_root is idempotent"
    );
    assert!(root.join("slabs").is_dir(), "root directory created");
    assert!(
        mock.auth_method_count("publickey") >= 1,
        "publickey auth used"
    );

    let payload = noise(1024, 3);
    client.put_object("b.bin", &payload[..512]).expect("put b");
    client.put_object("a.bin", &payload).expect("put a");
    assert_eq!(
        std::fs::read(root.join("slabs/a.bin")).expect("stored file"),
        payload
    );
    assert_eq!(client.get_object("a.bin").expect("get"), payload);
    assert_eq!(
        client.get_object_range("a.bin", 10, 20).expect("range"),
        payload[10..30]
    );
    assert!(
        client
            .get_object_range("a.bin", 5000, 10)
            .expect("range past EOF")
            .is_empty(),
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

    assert_eq!(
        client.lstat("slabs/a.bin").expect("lstat").size,
        Some(payload.len() as u64)
    );
    assert_eq!(
        client.stat("slabs/a.bin").expect("stat").size,
        Some(payload.len() as u64)
    );
    let real = client.realpath("slabs").expect("realpath");
    assert_eq!(real, "/slabs");
    client.mkdir("slabs/sub").expect("mkdir");
    assert!(root.join("slabs/sub").is_dir(), "mkdir on disk");
    client.rmdir("slabs/sub").expect("rmdir");
    assert!(!root.join("slabs/sub").exists(), "rmdir on disk");
    client
        .rename("slabs/b.bin", "slabs/renamed.bin")
        .expect("rename");
    assert_eq!(
        client.get_object("renamed.bin").expect("renamed"),
        payload[..512]
    );
    client.remove_file("slabs/renamed.bin").expect("remove");
    client
        .delete_object("missing.bin")
        .expect("delete idempotent");
    client.delete_object("a.bin").expect("delete");
    assert!(
        client.list_objects("").expect("list empty").is_empty(),
        "listing is empty after deletes"
    );

    // Never send traversal-shaped object names.
    let error = client.get_object("../escape").unwrap_err();
    assert!(
        error.to_string().contains("invalid SFTP object name"),
        "{error}"
    );

    // Retryable write failure reconnects and succeeds within max_attempts.
    mock.reset_requests();
    mock.fail_next_writes(1);
    client
        .put_object("retry.bin", b"retry-bytes")
        .expect("retry");
    assert!(
        mock.connections() >= 1,
        "retry reconnected after reset: {}",
        mock.connections()
    );
    assert_eq!(
        std::fs::read(root.join("slabs/retry.bin")).expect("retried file"),
        b"retry-bytes"
    );

    // Exhausted attempts report a failure and leave the next call working.
    mock.fail_next_writes(3);
    let error = client.put_object("fail.bin", b"nope").unwrap_err();
    assert!(error.to_string().contains('4'), "{error}");
    assert!(!root.join("slabs/fail.bin").exists());
    client
        .put_object("after.bin", b"after")
        .expect("after failure");
    assert_eq!(client.get_object("after.bin").expect("after get"), b"after");
}

#[test]
#[allow(clippy::too_many_lines)]
fn sftp_password_auth_host_key_verification_and_redaction() {
    let work = WorkDir::new("auth");
    let root = work.path().join("remote");
    std::fs::create_dir_all(&root).expect("remote root");
    let password = "sftp-correct-password-value";
    let mock = MockSftp::start_with_password(root.clone(), password);
    let pass_env = "LIMNIUM_TEST_SFTP_AUTH_PASS";
    std::env::set_var(pass_env, password);
    let transport = base_password_transport(&mock, "slabs/", pass_env);
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client.put_object("x.bin", b"password-auth").expect("put");
    assert_eq!(client.get_object("x.bin").expect("get"), b"password-auth");
    assert!(mock.auth_method_count("password") >= 1);

    // Credentials stay references in providers.json and Debug output.
    let config = provider_config(endpoint_for("b2", transport.clone()));
    config.validate().expect("valid config");
    config.save(work.path()).expect("save");
    let text = std::fs::read_to_string(work.path().join("providers.json")).expect("read config");
    assert!(text.contains("\"sftp\""), "{text}");
    assert!(text.contains(pass_env), "{text}");
    assert!(!text.contains(password), "{text}");
    let debug_config = format!("{config:?}");
    assert!(!debug_config.contains(password), "{debug_config}");
    let debug_client = format!("{client:?}");
    assert!(!debug_client.contains(password), "{debug_client}");

    // Raw secrets in refs are rejected at validation without echoing.
    let mut raw = transport.clone();
    raw.password_ref = Some("raw-password-secret".to_string());
    let error = raw.validate().unwrap_err().to_string();
    assert!(error.contains("password_ref"), "{error}");
    assert!(!error.contains("raw-password-secret"), "{error}");

    // Unknown fields (a raw "password" key) fail deserialization.
    let parsed: Result<ProviderConfig, _> = serde_json::from_str(&format!(
        r#"{{"providers":[{{"id":"b2","transport":{{"sftp":{{
            "host":"127.0.0.1","username":"backup","password":"raw-secret",
            "password_ref":"env:{pass_env}",
            "host_key_fingerprint":"{}"
        }}}}}}]}}"#,
        mock.host_key_fingerprint()
    ));
    assert!(parsed.is_err(), "raw password field rejected");

    // Wrong password fails authentication without leaking either value.
    let wrong_env = "LIMNIUM_TEST_SFTP_AUTH_WRONG_PASS";
    let wrong_value = "sftp-WRONG-password-value";
    std::env::set_var(wrong_env, wrong_value);
    let mut wrong = transport.clone();
    wrong.password_ref = Some(format!("env:{wrong_env}"));
    let wrong_client = SftpClient::from_transport(&wrong).expect("client");
    let error = wrong_client.list_objects("").unwrap_err().to_string();
    assert!(error.contains("authentication"), "{error}");
    assert!(!error.contains(wrong_value), "{error}");
    assert!(!error.contains(password), "{error}");

    // Wrong fingerprint fails closed before auth.
    let mut bad_fp = transport.clone();
    bad_fp.host_key_fingerprint =
        Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string());
    let bad_client = SftpClient::from_transport(&bad_fp).expect("client");
    let error = bad_client.list_objects("").unwrap_err().to_string();
    assert!(error.contains("host key"), "{error}");
    assert!(error.contains("fingerprint"), "{error}");

    // No host-key policy is refused at validation.
    let mut no_policy = transport.clone();
    no_policy.host_key_fingerprint = None;
    no_policy.known_hosts_ref = None;
    let error = no_policy.validate().unwrap_err().to_string();
    assert!(
        error.contains("host_key_fingerprint") || error.contains("known_hosts_ref"),
        "{error}"
    );

    // known_hosts reference succeeds for the matching host entry and
    // fails closed for another key/host.
    let known_hosts = work.path().join("known_hosts");
    std::fs::write(&known_hosts, format!("{}\n", mock.known_hosts_line())).expect("known_hosts");
    let mut via_hosts = transport.clone();
    via_hosts.host_key_fingerprint = None;
    via_hosts.known_hosts_ref = Some(format!("file:{}", known_hosts.display()));
    let hosts_client = SftpClient::from_transport(&via_hosts).expect("client");
    assert_eq!(
        hosts_client.get_object("x.bin").expect("get"),
        b"password-auth"
    );

    let wrong_hosts = work.path().join("known_hosts_wrong");
    let mut wrong_blob = Vec::new();
    wrong_blob.extend_from_slice(&11u32.to_be_bytes());
    wrong_blob.extend_from_slice(b"ssh-ed25519");
    wrong_blob.extend_from_slice(&32u32.to_be_bytes());
    wrong_blob.extend_from_slice(&[0u8; 32]);
    let wrong_encoded = base64::engine::general_purpose::STANDARD.encode(&wrong_blob);
    std::fs::write(
        &wrong_hosts,
        format!("127.0.0.1 ssh-ed25519 {wrong_encoded}\n"),
    )
    .expect("wrong known_hosts");
    let mut mismatch = via_hosts.clone();
    mismatch.known_hosts_ref = Some(format!("file:{}", wrong_hosts.display()));
    let mismatch_client = SftpClient::from_transport(&mismatch).expect("client");
    let error = mismatch_client.list_objects("").unwrap_err().to_string();
    assert!(
        error.contains("host key") || error.contains("known_hosts"),
        "{error}"
    );

    // Missing env variable names the variable, never a secret value.
    let mut missing = transport;
    missing.password_ref = Some("env:LIMNIUM_TEST_SFTP_AUTH_MISSING".to_string());
    missing.host_key_fingerprint = None;
    missing.known_hosts_ref = Some(format!("file:{}", known_hosts.display()));
    let missing_client = SftpClient::from_transport(&missing).expect("client");
    let error = missing_client.list_objects("").unwrap_err().to_string();
    assert!(error.contains("LIMNIUM_TEST_SFTP_AUTH_MISSING"), "{error}");
    assert!(!error.contains(password), "{error}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn sftp_bootstrap_test_probe_and_layout_validation() {
    let work = WorkDir::new("bootstrap");
    let root = work.path().join("remote");
    std::fs::create_dir_all(&root).expect("remote root");
    let pass_env = "LIMNIUM_TEST_SFTP_BOOT_PASS";
    std::env::set_var(pass_env, "boot-password");
    let mock = MockSftp::start_with_password(root.clone(), "boot-password");
    let transport = base_password_transport(&mock, "slabs/", pass_env);
    let endpoint = endpoint_for("b2", transport.clone());

    // Missing root: bootstrap refuses without --create-bucket.
    let error = bootstrap_provider(work.path(), &endpoint, false).unwrap_err();
    assert!(error.to_string().contains("does not exist"), "{error}");
    assert!(!root.join("slabs").exists());

    let report = bootstrap_provider(work.path(), &endpoint, true).expect("bootstrap");
    assert!(report.bucket_created, "{report:?}");
    assert!(!report.bucket_existed, "{report:?}");
    assert!(report.layout_ok, "{report:?}");
    assert_eq!(report.transport, "sftp");
    assert_eq!(report.existing_objects, 0);
    assert!(root.join("slabs").is_dir(), "root directory created");
    assert_eq!(report.bucket, format!("backup@127.0.0.1:{}", mock.port()));

    // Connection test with write probe: PUT + STAT + DELETE cleanup.
    mock.reset_requests();
    let test = test_provider_endpoint(work.path(), &endpoint, true).expect("test");
    assert!(test.ok);
    assert_eq!(test.transport, "sftp");
    assert_eq!(test.objects_seen, 0);
    assert!(test.warnings.is_empty(), "{:?}", test.warnings);
    assert!(
        std::fs::read_dir(root.join("slabs"))
            .expect("read root")
            .next()
            .is_none(),
        "write probe object cleaned up"
    );
    assert!(mock.operation_count("OPEN") >= 1, "probe opened file");
    assert!(mock.operation_count("WRITE") >= 1);
    assert!(mock.operation_count("STAT") >= 1);
    assert!(mock.operation_count("REMOVE") >= 1);

    // Metadata-like object on a cold provider fails layout validation.
    std::fs::write(root.join("slabs/manifest.lim"), b"metadata").expect("metadata");
    let mut cold = endpoint.clone();
    cold.storage_class = Some(StorageClass::Cold);
    let report = bootstrap_provider(work.path(), &cold, false).expect("cold bootstrap");
    assert!(!report.layout_ok, "{report:?}");
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("manifest.lim")),
        "{:?}",
        report.warnings
    );
    assert_eq!(report.existing_objects, 1);
    let test = test_provider_endpoint(work.path(), &endpoint, false).expect("test objects");
    assert_eq!(test.objects_seen, 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn sftp_cloud_sync_cost_preview_router_and_restore() {
    let work = WorkDir::new("sync");
    let (vault_dir, mut vault, original) = vault_fixture(work.path(), "fixture", 400_000, 7);
    let root = work.path().join("remote");
    std::fs::create_dir_all(root.join("slabs")).expect("remote root");
    let pass_env = "LIMNIUM_TEST_SFTP_SYNC_PASS";
    std::env::set_var(pass_env, "sync-password");
    let mock = MockSftp::start_with_password(root.clone(), "sync-password");
    let transport = base_password_transport(&mock, "slabs/", pass_env);
    let config = provider_config(endpoint_for("b2", transport));
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("config router");
    let names = slab_names(&vault);
    assert!(!names.is_empty(), "expected slabs");

    // Dry-run: plan + cost preview, zero connections, zero uploads.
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
    assert_eq!(mock.connections(), 0, "dry-run must not touch the network");
    assert_eq!(dry.replicas_planned as usize, names.len());
    assert_eq!(dry.replicas_written, 0);
    assert!(dry.bytes_planned > 0);
    assert!(dry.cost_preview_total_usd > 0.0);
    assert_eq!(dry.cost_preview[0].provider, "b2");
    assert_eq!(dry.metadata_policy, "slabs-only");
    assert!(dry.complete);

    // Sync uploads slab objects under the prefix.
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
    for name in &names {
        let local = std::fs::read(vault_dir.join(name)).expect("local slab");
        assert_eq!(
            std::fs::read(root.join("slabs").join(name)).expect("remote slab"),
            local,
            "uploaded bytes match local slab"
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

    // Provider router fetches ranged and whole objects over SFTP.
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
        std::fs::read(root.join("slabs/extra.bin")).expect("router file"),
        b"router-extra"
    );
    router
        .delete_object("b2", "extra.bin")
        .expect("router delete");

    // Restore reads slab bytes through the SFTP replica.
    mock.reset_requests();
    let dest = work.path().join("restore");
    let restored = vault.restore(1, None, &dest, true).expect("restore");
    assert!(restored.files >= 1);
    assert_eq!(
        std::fs::read(dest.join("data.bin")).expect("restored data"),
        original
    );
    assert!(
        mock.operation_count("READ") > 0,
        "SFTP served restore reads"
    );
    let stats = vault.provider_stats();
    let b2 = stats.get("b2").expect("b2 stats after restore");
    assert!(b2.requests > 0 && b2.bytes_fetched > 0, "{b2:?}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn sftp_sync_failure_report_and_resume() {
    let work = WorkDir::new("resume");
    let (vault_dir, mut vault, _original) = vault_fixture(work.path(), "fixture", 300_000, 11);
    let root = work.path().join("remote");
    std::fs::create_dir_all(root.join("slabs")).expect("remote root");
    let pass_env = "LIMNIUM_TEST_SFTP_RESUME_PASS";
    std::env::set_var(pass_env, "resume-password");
    let mock = MockSftp::start_with_password(root.clone(), "resume-password");
    let mut transport = base_password_transport(&mock, "slabs/", pass_env);
    transport.max_attempts = 3;
    let config = provider_config(endpoint_for("b2", transport));
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("config router");
    let names = slab_names(&vault);
    assert!(!names.is_empty(), "fixture must have slabs");

    // Exhaust the first slab's write attempts; the rest upload.
    mock.fail_next_writes(3);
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

    // Resume lists remote objects and uploads only the missing slab.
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
        std::fs::read_dir(root.join("slabs"))
            .expect("read root")
            .count(),
        names.len(),
        "all slab objects present after resume"
    );

    // Resume recovery: an object present remotely but not recorded in the
    // index is adopted without re-uploading.
    let work2 = WorkDir::new("resume-adopt");
    let (vault_dir2, mut vault2, _) = vault_fixture(work2.path(), "fixture", 200_000, 13);
    let root2 = work2.path().join("remote");
    std::fs::create_dir_all(root2.join("slabs")).expect("remote root");
    let mock2 = MockSftp::start_with_password(root2.clone(), "resume-password");
    let transport2 = base_password_transport(&mock2, "slabs/", pass_env);
    let config2 = provider_config(endpoint_for("b2", transport2));
    config2.save(&vault_dir2).expect("save providers");
    vault2.set_provider_config(&config2).expect("config router");
    let names2 = slab_names(&vault2);
    let first = &names2[0];
    let first_bytes = std::fs::read(vault_dir2.join(first)).expect("first slab");
    std::fs::write(root2.join("slabs").join(first), &first_bytes).expect("pre-existing remote");
    mock2.reset_requests();
    let adopted = cloud_sync(
        &mut vault2,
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
    .expect("resume adopt");
    assert!(adopted.complete, "{adopted:?}");
    assert_eq!(adopted.replicas_skipped, 1, "{adopted:?}");
    assert_eq!(
        adopted.replicas_written as usize,
        names2.len().saturating_sub(1),
        "{adopted:?}"
    );
    let locators: Vec<String> = vault2
        .slab_locators()
        .into_iter()
        .flat_map(|(_, locators, _)| locators)
        .collect();
    assert!(
        locators.contains(&format!("provider:b2/{first}")),
        "adopted locator recorded: {locators:?}"
    );
    for name in &names2 {
        let remote = std::fs::read(root2.join("slabs").join(name)).expect("remote");
        assert_eq!(remote, std::fs::read(vault_dir2.join(name)).expect("local"));
    }
}

#[test]
fn sftp_provider_refuses_worm_object_lock() {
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
    let mut transport = SftpTransport::new("127.0.0.1", "backup");
    transport.password_ref = Some("env:LIMNIUM_TEST_SFTP_WORM_PASS".to_string());
    transport.host_key_fingerprint =
        Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string());
    let transport = ProviderTransport::Sftp(transport);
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
        .expect_err("SFTP refuses Object Lock");
    assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
    assert!(error.to_string().contains("Object Lock"), "{error}");
}

#[test]
fn sftp_error_types_are_safe_and_not_found_maps() {
    let error = SftpError::NotFound;
    assert!(error.is_not_found());
    let locator: limnifs_core::fetch::LocatorError = error.into();
    assert!(matches!(
        locator,
        limnifs_core::fetch::LocatorError::NotFound
    ));
    let vault_error: VaultError = SftpError::Protocol("bad frame".to_string()).into();
    assert!(vault_error.to_string().contains("sftp"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn sftp_place_replicas_writes_slab_objects() {
    let work = WorkDir::new("place");
    let (vault_dir, mut vault, _original) = vault_fixture(work.path(), "fixture", 250_000, 17);
    let root = work.path().join("remote");
    std::fs::create_dir_all(root.join("slabs")).expect("remote root");
    let pass_env = "LIMNIUM_TEST_SFTP_PLACE_PASS";
    std::env::set_var(pass_env, "place-password");
    let mock = MockSftp::start_with_password(root.clone(), "place-password");
    let transport = base_password_transport(&mock, "slabs/", pass_env);
    let config = provider_config(endpoint_for("b2", transport));
    config.save(&vault_dir).expect("save providers");
    vault.set_provider_config(&config).expect("config router");
    let names = slab_names(&vault);
    assert!(!names.is_empty(), "fixture must have slabs");

    let report = vault
        .place_provider_replicas(&["b2".to_string()])
        .expect("place replicas");
    assert_eq!(report.providers, vec!["b2".to_string()]);
    assert_eq!(report.slabs as usize, names.len());
    assert_eq!(report.replicas_written as usize, names.len());
    assert!(report.bytes_written > 0);
    for name in &names {
        assert_eq!(
            std::fs::read(root.join("slabs").join(name)).expect("remote slab"),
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
