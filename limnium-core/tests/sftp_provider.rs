//! SFTP provider backend tests (#105): SSH/SFTP transport against the
//! local loopback mock SSH/SFTP server — CRUD/ranges/listing, cipher and
//! host-key negotiation (AES-CTR/GCM; Ed25519/ECDSA/RSA), password,
//! publickey (Ed25519/ECDSA/RSA, encrypted and unencrypted), and
//! keyboard-interactive auth, hashed `known_hosts`, atomic overwrite
//! extensions, host-key verification failure, credential redaction,
//! bootstrap/test probes, cloud sync with resume + restore, router
//! placement/routing, and WORM refusal.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use common::{mock_user_certificate_blob, MockHostKey, MockSftp, MockSftpConfig};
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
const ECDSA_P256_KEY_PEM: &str = include_str!("fixtures/ssh/id_ecdsa_p256_test");
const ECDSA_P256_PUB: &str = include_str!("fixtures/ssh/id_ecdsa_p256_test.pub");
const ECDSA_P256_ENC_PEM: &str = include_str!("fixtures/ssh/id_ecdsa_p256_encrypted_test");
const ECDSA_P384_KEY_PEM: &str = include_str!("fixtures/ssh/id_ecdsa_p384_test");
const ECDSA_P384_PUB: &str = include_str!("fixtures/ssh/id_ecdsa_p384_test.pub");
const RSA_KEY_PEM: &str = include_str!("fixtures/ssh/id_rsa_test");
const RSA_PUB: &str = include_str!("fixtures/ssh/id_rsa_test.pub");
const RSA_ENC_PEM: &str = include_str!("fixtures/ssh/id_rsa_encrypted_test");
const KEY_PASSPHRASE: &str = "limnium-test-passphrase";

fn fixture_pub_blob(text: &str) -> Vec<u8> {
    let encoded = text.split_whitespace().nth(1).expect("pub blob");
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("pub blob base64")
}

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

#[test]
fn sftp_cipher_negotiation_aes256_ctr_and_aes_gcm() {
    let work = WorkDir::new("ciphers");
    for (index, cipher) in [
        "aes256-ctr",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
    ]
    .iter()
    .enumerate()
    {
        let root = work.path().join(format!("remote-{index}"));
        std::fs::create_dir_all(&root).expect("remote root");
        let password = format!("cipher-password-{index}");
        let pass_env = format!("LIMNIUM_TEST_SFTP_CIPHER_PASS_{index}");
        std::env::set_var(&pass_env, &password);
        let config = MockSftpConfig {
            password: Some(password),
            ciphers: vec![(*cipher).to_string()],
            ..MockSftpConfig::default()
        };
        let mock = MockSftp::start_with_config(root.clone(), config);
        let transport = base_password_transport(&mock, "slabs/", &pass_env);
        let client = SftpClient::from_transport(&transport).expect("client");
        client.ensure_root().expect("ensure root");
        assert!(
            mock.negotiated_cipher_count(cipher) >= 1,
            "negotiated cipher {cipher}"
        );
        let payload = noise(70_000, index as u64 + 5);
        client.put_object("c.bin", &payload).expect("put");
        assert_eq!(
            client.get_object("c.bin").expect("get"),
            payload,
            "cipher {cipher}"
        );
        client.put_object("c.bin", b"overwrite").expect("overwrite");
        assert_eq!(
            client.get_object("c.bin").expect("get overwrite"),
            b"overwrite",
            "cipher {cipher}"
        );
    }

    // Client preference (GCM before CTR) governs the negotiated cipher on
    // both directions; the mock selects by the same client-first rule so a
    // mismatch would fail the handshake.
    let root = work.path().join("preference");
    std::fs::create_dir_all(&root).expect("remote root");
    let pass_env = "LIMNIUM_TEST_SFTP_CIPHER_PREF_PASS";
    std::env::set_var(pass_env, "pref-password");
    let config = MockSftpConfig {
        password: Some("pref-password".to_string()),
        ciphers: vec![
            "aes128-ctr".to_string(),
            "aes256-gcm@openssh.com".to_string(),
            "chacha20-poly1305@openssh.com".to_string(),
        ],
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root.clone(), config);
    let transport = base_password_transport(&mock, "slabs/", pass_env);
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client.put_object("pref.bin", b"preference").expect("put");
    assert_eq!(client.get_object("pref.bin").expect("get"), b"preference");
    assert_eq!(
        mock.negotiated_cipher_count("chacha20-poly1305@openssh.com"),
        1,
        "client preference order selects chacha20-poly1305 over GCM/CTR"
    );
    assert_eq!(
        mock.negotiated_cipher_count("aes256-gcm@openssh.com"),
        0,
        "only the preferred cipher is negotiated"
    );
}

#[test]
fn sftp_cipher_negotiation_aes192_hmac512_and_etm() {
    let work = WorkDir::new("newmacs");
    for (index, (cipher, mac)) in [
        ("aes192-ctr", "hmac-sha2-512"),
        ("aes192-ctr", "hmac-sha2-256-etm@openssh.com"),
        ("aes256-ctr", "hmac-sha2-512-etm@openssh.com"),
        ("aes192-ctr", "hmac-sha2-512-etm@openssh.com"),
    ]
    .iter()
    .enumerate()
    {
        let root = work.path().join(format!("remote-{index}"));
        std::fs::create_dir_all(&root).expect("remote root");
        let password = format!("newmac-password-{index}");
        let pass_env = format!("LIMNIUM_TEST_SFTP_NEWMAC_PASS_{index}");
        std::env::set_var(&pass_env, &password);
        let config = MockSftpConfig {
            password: Some(password),
            ciphers: vec![(*cipher).to_string()],
            macs: vec![(*mac).to_string()],
            ..MockSftpConfig::default()
        };
        let mock = MockSftp::start_with_config(root.clone(), config);
        let transport = base_password_transport(&mock, "slabs/", &pass_env);
        let client = SftpClient::from_transport(&transport).expect("client");
        client.ensure_root().expect("ensure root");
        assert_eq!(
            mock.negotiated_cipher_count(cipher),
            1,
            "negotiated cipher {cipher}"
        );
        assert_eq!(
            mock.negotiated_mac_count(mac),
            1,
            "negotiated MAC {mac} for {cipher}"
        );
        let payload = noise(90_000, index as u64 + 17);
        client.put_object("m.bin", &payload).expect("put");
        assert_eq!(
            client.get_object("m.bin").expect("get"),
            payload,
            "cipher {cipher} with MAC {mac}"
        );
        client
            .put_object("m.bin", b"overwrite-etm")
            .expect("overwrite");
        assert_eq!(
            client.get_object("m.bin").expect("get overwrite"),
            b"overwrite-etm"
        );
    }

    // Client preference: ETM HMAC-SHA2-512 wins when the server offers
    // all of the new MACs alongside the old default.
    let root = work.path().join("mac-preference");
    std::fs::create_dir_all(&root).expect("remote root");
    let pass_env = "LIMNIUM_TEST_SFTP_NEWMAC_PREF_PASS";
    std::env::set_var(pass_env, "pref-mac-password");
    let config = MockSftpConfig {
        password: Some("pref-mac-password".to_string()),
        ciphers: vec!["aes192-ctr".to_string()],
        macs: vec![
            "hmac-sha2-256".to_string(),
            "hmac-sha2-512-etm@openssh.com".to_string(),
            "hmac-sha2-256-etm@openssh.com".to_string(),
        ],
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root.clone(), config);
    let transport = base_password_transport(&mock, "slabs/", pass_env);
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client.put_object("p.bin", b"pref").expect("put");
    assert_eq!(
        mock.negotiated_mac_count("hmac-sha2-512-etm@openssh.com"),
        1,
        "client preference selects ETM SHA-512"
    );
    assert_eq!(
        mock.negotiated_mac_count("hmac-sha2-256"),
        0,
        "non-ETM MAC not negotiated when ETM is available"
    );
}

#[test]
fn sftp_host_keys_ecdsa_rsa_fingerprint_and_hashed_known_hosts() {
    let work = WorkDir::new("hostkeys");
    for (index, kind) in [
        MockHostKey::EcdsaP256,
        MockHostKey::EcdsaP384,
        MockHostKey::Rsa,
    ]
    .into_iter()
    .enumerate()
    {
        let root = work.path().join(format!("remote-{index}"));
        std::fs::create_dir_all(&root).expect("remote root");
        let password = format!("hostkey-password-{index}");
        let pass_env = format!("LIMNIUM_TEST_SFTP_HOSTKEY_PASS_{index}");
        std::env::set_var(&pass_env, &password);
        let config = MockSftpConfig {
            password: Some(password),
            host_key: kind,
            ..MockSftpConfig::default()
        };
        let mock = MockSftp::start_with_config(root.clone(), config);
        let transport = base_password_transport(&mock, "slabs/", &pass_env);
        let client = SftpClient::from_transport(&transport).expect("client");
        client.ensure_root().expect("ensure root");
        client.put_object("hk.bin", b"hostkey").expect("put");
        assert_eq!(
            client.get_object("hk.bin").expect("get"),
            b"hostkey",
            "{kind:?}"
        );

        // Plain known_hosts line for the negotiated key type.
        let known_hosts = work.path().join(format!("known_hosts_{index}"));
        std::fs::write(&known_hosts, format!("{}\n", mock.known_hosts_line()))
            .expect("known_hosts");
        let mut via_hosts = transport.clone();
        via_hosts.host_key_fingerprint = None;
        via_hosts.known_hosts_ref = Some(format!("file:{}", known_hosts.display()));
        let hosts_client = SftpClient::from_transport(&via_hosts).expect("client");
        assert_eq!(
            hosts_client
                .get_object("hk.bin")
                .expect("get via known_hosts"),
            b"hostkey",
            "{kind:?}"
        );

        // Hashed known_hosts (`|1|salt|hash`) entry.
        let hashed = work.path().join(format!("hashed_known_hosts_{index}"));
        std::fs::write(
            &hashed,
            format!("{}\n", mock.hashed_known_hosts_line(&[0x5au8; 20])),
        )
        .expect("hashed known_hosts");
        let mut via_hashed = transport.clone();
        via_hashed.host_key_fingerprint = None;
        via_hashed.known_hosts_ref = Some(format!("file:{}", hashed.display()));
        let hashed_client = SftpClient::from_transport(&via_hashed).expect("client");
        assert_eq!(
            hashed_client.get_object("hk.bin").expect("get via hashed"),
            b"hostkey",
            "{kind:?}"
        );
    }

    // RSA host keys negotiate rsa-sha2-256 explicitly when offered alone.
    let root = work.path().join("rsa256");
    std::fs::create_dir_all(&root).expect("remote root");
    let pass_env = "LIMNIUM_TEST_SFTP_HOSTKEY_RSA256_PASS";
    std::env::set_var(pass_env, "rsa256-password");
    let config = MockSftpConfig {
        password: Some("rsa256-password".to_string()),
        host_key: MockHostKey::Rsa,
        host_key_algorithms: vec!["rsa-sha2-256".to_string()],
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root.clone(), config);
    let transport = base_password_transport(&mock, "slabs/", pass_env);
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    assert_eq!(
        client.list_objects("").expect("list").len(),
        0,
        "rsa-sha2-256 host key accepted"
    );
}

fn run_publickey_case(
    work: &Path,
    name: &str,
    key_pem: &str,
    pub_text: &str,
    passphrase: Option<&str>,
    server_sig_algs: Option<Vec<&str>>,
    expected_algorithm: &str,
) {
    let root = work.join(format!("remote-{name}"));
    std::fs::create_dir_all(&root).expect("remote root");
    let config = MockSftpConfig {
        authorized_blobs: vec![fixture_pub_blob(pub_text)],
        server_sig_algs: server_sig_algs.map(|algs| algs.into_iter().map(str::to_string).collect()),
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root.clone(), config);
    let key_path = work.join(format!("key-{name}"));
    std::fs::write(&key_path, key_pem).expect("write key");
    let mut transport = SftpTransport::new(mock.host(), "backup");
    transport.port = mock.port();
    transport.prefix = "slabs/".to_string();
    transport.key_ref = Some(format!("file:{}", key_path.display()));
    if let Some(passphrase) = passphrase {
        let env = format!(
            "LIMNIUM_TEST_SFTP_KEY_PASS_{}",
            name.to_ascii_uppercase().replace('-', "_")
        );
        std::env::set_var(&env, passphrase);
        transport.key_passphrase_ref = Some(format!("env:{env}"));
    }
    transport.host_key_fingerprint = Some(mock.host_key_fingerprint().to_string());
    transport.timeout_ms = 5_000;
    transport.retry_delay_ms = 1;
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client.put_object("pk.bin", b"publickey").expect("put");
    assert_eq!(
        client.get_object("pk.bin").expect("get"),
        b"publickey",
        "{name}"
    );
    assert!(
        mock.auth_method_count("publickey") >= 1,
        "{name}: publickey auth used"
    );
    assert!(
        mock.auth_algorithm_count(expected_algorithm) >= 1,
        "{name}: expected {expected_algorithm} signature, got {:?}",
        mock.auth_algorithm_count(expected_algorithm)
    );
}

#[test]
fn sftp_publickey_auth_ecdsa_rsa_encrypted_and_server_sig_algs() {
    let work = WorkDir::new("pubkey");
    run_publickey_case(
        work.path(),
        "ecdsa-p256",
        ECDSA_P256_KEY_PEM,
        ECDSA_P256_PUB,
        None,
        None,
        "ecdsa-sha2-nistp256",
    );
    run_publickey_case(
        work.path(),
        "ecdsa-p384",
        ECDSA_P384_KEY_PEM,
        ECDSA_P384_PUB,
        None,
        None,
        "ecdsa-sha2-nistp384",
    );
    run_publickey_case(
        work.path(),
        "ecdsa-p256-enc",
        ECDSA_P256_ENC_PEM,
        ECDSA_P256_PUB,
        Some(KEY_PASSPHRASE),
        None,
        "ecdsa-sha2-nistp256",
    );
    run_publickey_case(
        work.path(),
        "rsa-sha2-512",
        RSA_KEY_PEM,
        RSA_PUB,
        None,
        Some(vec!["rsa-sha2-512", "rsa-sha2-256"]),
        "rsa-sha2-512",
    );
    run_publickey_case(
        work.path(),
        "rsa-sha2-256",
        RSA_KEY_PEM,
        RSA_PUB,
        None,
        Some(vec!["rsa-sha2-256"]),
        "rsa-sha2-256",
    );
    run_publickey_case(
        work.path(),
        "rsa-default",
        RSA_KEY_PEM,
        RSA_PUB,
        None,
        None,
        "rsa-sha2-256",
    );
    run_publickey_case(
        work.path(),
        "rsa-encrypted",
        RSA_ENC_PEM,
        RSA_PUB,
        Some(KEY_PASSPHRASE),
        None,
        "rsa-sha2-256",
    );

    // A server that advertises only legacy ssh-rsa (no rsa-sha2-*) is
    // refused before an RSA publickey request is sent.
    let root = work.path().join("remote-refuse");
    std::fs::create_dir_all(&root).expect("remote root");
    let config = MockSftpConfig {
        authorized_blobs: vec![fixture_pub_blob(RSA_PUB)],
        server_sig_algs: Some(vec!["ssh-ed25519".to_string(), "ssh-rsa".to_string()]),
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root, config);
    let key_path = work.path().join("key-refuse");
    std::fs::write(&key_path, RSA_KEY_PEM).expect("write key");
    let mut transport = SftpTransport::new(mock.host(), "backup");
    transport.port = mock.port();
    transport.key_ref = Some(format!("file:{}", key_path.display()));
    transport.host_key_fingerprint = Some(mock.host_key_fingerprint().to_string());
    transport.timeout_ms = 5_000;
    transport.retry_delay_ms = 1;
    let client = SftpClient::from_transport(&transport).expect("client");
    let error = client
        .list_objects("")
        .expect_err("legacy RSA refused")
        .to_string();
    assert!(error.contains("rsa-sha2"), "{error}");
    assert!(
        mock.auth_algorithm_count("ssh-rsa") == 0,
        "no legacy ssh-rsa auth was sent"
    );
}

#[test]
fn sftp_keyboard_interactive_auth_answers_every_prompt() {
    let work = WorkDir::new("kbdint");
    let root = work.path().join("remote");
    std::fs::create_dir_all(&root).expect("remote root");
    let pass_env = "LIMNIUM_TEST_SFTP_KBD_PASS";
    std::env::set_var(pass_env, "kbd-password");
    let config = MockSftpConfig {
        password: Some("kbd-password".to_string()),
        password_auth_enabled: false,
        keyboard_interactive: true,
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root.clone(), config);
    let transport = base_password_transport(&mock, "slabs/", pass_env);
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client.put_object("kbd.bin", b"interactive").expect("put");
    assert_eq!(client.get_object("kbd.bin").expect("get"), b"interactive");
    assert!(
        mock.auth_method_count("password") >= 1,
        "password auth was attempted before falling back"
    );
    assert!(
        mock.auth_method_count("keyboard-interactive") >= 1,
        "keyboard-interactive auth was used"
    );

    // Wrong answers fail without leaking the configured secret.
    let wrong_env = "LIMNIUM_TEST_SFTP_KBD_WRONG_PASS";
    let wrong_value = "kbd-WRONG-secret-value";
    std::env::set_var(wrong_env, wrong_value);
    let mut wrong = transport.clone();
    wrong.password_ref = Some(format!("env:{wrong_env}"));
    let wrong_client = SftpClient::from_transport(&wrong).expect("client");
    let error = wrong_client
        .list_objects("")
        .expect_err("wrong password")
        .to_string();
    assert!(error.contains("authentication"), "{error}");
    assert!(!error.contains(wrong_value), "{error}");
    assert!(!error.contains("kbd-password"), "{error}");
}

#[test]
fn sftp_atomic_overwrite_posix_rename_fsync_and_fallback() {
    let work = WorkDir::new("atomic");
    let root = work.path().join("remote");
    std::fs::create_dir_all(&root).expect("remote root");
    let pass_env = "LIMNIUM_TEST_SFTP_ATOMIC_PASS";
    std::env::set_var(pass_env, "atomic-password");
    let mock = MockSftp::start_with_password(root.clone(), "atomic-password");
    let transport = base_password_transport(&mock, "slabs/", pass_env);
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client
        .put_object("atomic.bin", b"first")
        .expect("put first");
    client
        .put_object("atomic.bin", b"second version")
        .expect("put second");
    assert_eq!(
        client.get_object("atomic.bin").expect("get"),
        b"second version"
    );
    assert!(
        mock.operation_count("EXTENDED") >= 4,
        "fsync + posix-rename extended requests: {}",
        mock.operation_count("EXTENDED")
    );
    let temp_entries: Vec<String> = std::fs::read_dir(root.join("slabs"))
        .expect("read root")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".limnium-tmp-"))
        .collect();
    assert!(
        temp_entries.is_empty(),
        "no temp uploads left: {temp_entries:?}"
    );

    // Stale temp files are not returned by deterministic listings.
    std::fs::write(root.join("slabs/.limnium-tmp-ghost"), b"ghost").expect("ghost temp");
    let listed = client.list_objects("").expect("list");
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "atomic.bin");

    // Servers without posix-rename@openssh.com fall back to RENAME (with a
    // remove of an existing destination), still leaving no temp behind.
    let root2 = work.path().join("remote-fallback");
    std::fs::create_dir_all(&root2).expect("remote root");
    let pass_env2 = "LIMNIUM_TEST_SFTP_ATOMIC_FALLBACK_PASS";
    std::env::set_var(pass_env2, "fallback-password");
    let config = MockSftpConfig {
        password: Some("fallback-password".to_string()),
        sftp_extensions: false,
        ..MockSftpConfig::default()
    };
    let mock2 = MockSftp::start_with_config(root2.clone(), config);
    let transport2 = base_password_transport(&mock2, "slabs/", pass_env2);
    let client2 = SftpClient::from_transport(&transport2).expect("client");
    client2.ensure_root().expect("ensure root");
    client2.put_object("fb.bin", b"v1").expect("put v1");
    client2.put_object("fb.bin", b"v2").expect("put v2");
    assert_eq!(client2.get_object("fb.bin").expect("get"), b"v2");
    assert!(
        mock2.operation_count("RENAME") >= 2,
        "legacy RENAME used: {}",
        mock2.operation_count("RENAME")
    );
    assert_eq!(
        mock2.operation_count("EXTENDED"),
        0,
        "no EXTENDED packets when the server advertises none"
    );
    let temp_entries: Vec<String> = std::fs::read_dir(root2.join("slabs"))
        .expect("read root")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".limnium-tmp-"))
        .collect();
    assert!(
        temp_entries.is_empty(),
        "no temp uploads left: {temp_entries:?}"
    );
}

fn jump_capable_mock(root: PathBuf, password: &str) -> MockSftp {
    std::fs::create_dir_all(&root).expect("jump root");
    MockSftp::start_with_config(
        root,
        MockSftpConfig {
            password: Some(password.to_string()),
            direct_tcpip_allowed: true,
            ..MockSftpConfig::default()
        },
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn sftp_proxy_jump_single_and_chained_hops() {
    let work = WorkDir::new("jump");
    let password = "jump-password";
    let pass_env = "LIMNIUM_TEST_SFTP_JUMP_PASS";
    std::env::set_var(pass_env, password);

    // Single jump; both mocks use the fixed Ed25519 test host key, so the
    // reused fingerprint verifies every hop.
    let target_root = work.path().join("target-root");
    std::fs::create_dir_all(&target_root).expect("target root");
    let target = MockSftp::start_with_password(target_root, password);
    let jump = jump_capable_mock(work.path().join("jump-root"), password);
    let mut transport = base_password_transport(&target, "slabs/", pass_env);
    transport.host_key_fingerprint = Some(target.host_key_fingerprint().to_string());
    transport.proxy_jump = Some(format!("jumpuser@127.0.0.1:{}", jump.port()));
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client
        .put_object("via-jump.bin", b"jump payload")
        .expect("put via jump");
    assert_eq!(
        client.get_object("via-jump.bin").expect("get via jump"),
        b"jump payload"
    );
    assert!(
        jump.operation_count("DIRECT_TCPIP") >= 1,
        "jump opened a direct-tcpip channel"
    );
    assert!(
        jump.auth_method_count("password") >= 1,
        "jump hop authenticated"
    );
    assert!(target.operation_count("WRITE") >= 1, "target wrote data");

    // Two-hop chain resolved through a known_hosts file covering all three
    // hosts (a fingerprint is per-key, known_hosts is the multi-host policy).
    let chain_target_root = work.path().join("chain-target");
    let hop1_root = work.path().join("hop1");
    let hop2_root = work.path().join("hop2");
    std::fs::create_dir_all(&chain_target_root).expect("chain target root");
    let chain_target = MockSftp::start_with_password(chain_target_root, password);
    let hop1 = jump_capable_mock(hop1_root, password);
    let hop2 = jump_capable_mock(hop2_root, password);
    let known_hosts = work.path().join("jump_known_hosts");
    std::fs::write(
        &known_hosts,
        format!(
            "{}\n{}\n{}\n",
            hop1.known_hosts_line(),
            hop2.known_hosts_line(),
            chain_target.known_hosts_line()
        ),
    )
    .expect("write known hosts");
    let mut chain = base_password_transport(&chain_target, "slabs/", pass_env);
    chain.host_key_fingerprint = None;
    chain.known_hosts_ref = Some(format!("file:{}", known_hosts.display()));
    chain.proxy_jump = Some(format!(
        "127.0.0.1:{},127.0.0.1:{}",
        hop1.port(),
        hop2.port()
    ));
    let chain_client = SftpClient::from_transport(&chain).expect("chain client");
    chain_client.ensure_root().expect("chain root");
    chain_client
        .put_object("chain.bin", b"two-hop payload")
        .expect("put through chain");
    assert_eq!(
        chain_client
            .get_object("chain.bin")
            .expect("get through chain"),
        b"two-hop payload"
    );
    assert!(
        hop1.operation_count("DIRECT_TCPIP") >= 1,
        "first hop tunnelled"
    );
    assert!(
        hop2.operation_count("DIRECT_TCPIP") >= 1,
        "second hop tunnelled"
    );
    assert!(chain_target.operation_count("WRITE") >= 1);
}

#[test]
fn sftp_proxy_jump_from_ssh_config_alias_and_proxycommand_refused() {
    let work = WorkDir::new("jump-config");
    let password = "config-jump-password";
    let pass_env = "LIMNIUM_TEST_SFTP_JUMP_CONFIG_PASS";
    std::env::set_var(pass_env, password);
    let target_root = work.path().join("target-root");
    std::fs::create_dir_all(&target_root).expect("target root");
    let target = MockSftp::start_with_password(target_root, password);
    let jump = jump_capable_mock(work.path().join("jump-root"), password);
    let config_path = work.path().join("ssh_config");
    std::fs::write(
        &config_path,
        format!(
            "Host nas-alias\n  HostName 127.0.0.1\n  Port {}\n  User backup\n  ProxyJump bastion-alias\n\
             Host bastion-alias\n  HostName 127.0.0.1\n  Port {}\n  User jumpuser\n\
             Host cmd-only\n  HostName 127.0.0.1\n  Port {}\n  ProxyCommand ssh -W %h:%p bastion\n",
            target.port(),
            jump.port(),
            target.port()
        ),
    )
    .expect("write ssh config");
    let mut transport = base_password_transport(&target, "slabs/", pass_env);
    transport.host_key_fingerprint = Some(target.host_key_fingerprint().to_string());
    transport.config_ref = Some(format!("file:{}", config_path.display()));
    transport.host_alias = Some("nas-alias".to_string());
    transport.proxy_jump = None;
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client
        .put_object("cfg.bin", b"config alias jump")
        .expect("put config alias jump");
    assert_eq!(
        client.get_object("cfg.bin").expect("get"),
        b"config alias jump"
    );
    assert!(
        jump.operation_count("DIRECT_TCPIP") >= 1,
        "config ProxyJump hop used"
    );

    // ProxyCommand is refused with a clear error (no subprocesses).
    let mut command = transport.clone();
    command.host_alias = Some("cmd-only".to_string());
    let error = SftpClient::from_transport(&command)
        .expect("client")
        .list_objects("")
        .expect_err("ProxyCommand refused")
        .to_string();
    assert!(error.contains("ProxyCommand"), "{error}");

    // Invalid jump lists and aliases without a config are rejected at
    // validation time without echoing any secret.
    let mut invalid_jump = transport.clone();
    invalid_jump.proxy_jump = Some("host:notaport".to_string());
    let error = invalid_jump.validate().expect_err("bad port").to_string();
    assert!(
        error.contains("Port") || error.contains("invalid"),
        "{error}"
    );
    let mut alias_without_config = transport.clone();
    alias_without_config.config_ref = None;
    let error = alias_without_config
        .validate()
        .expect_err("alias needs config")
        .to_string();
    assert!(error.contains("config_ref"), "{error}");
}

#[test]
fn sftp_proxy_jump_refusal_is_clear() {
    let work = WorkDir::new("jump-refused");
    let password = "refused-password";
    let pass_env = "LIMNIUM_TEST_SFTP_JUMP_REFUSED_PASS";
    std::env::set_var(pass_env, password);
    let target_root = work.path().join("target-root");
    let jump_root = work.path().join("jump-root");
    std::fs::create_dir_all(&target_root).expect("target root");
    std::fs::create_dir_all(&jump_root).expect("jump root");
    let target = MockSftp::start_with_password(target_root, password);
    // Baseline mock refuses direct-tcpip unless explicitly allowed.
    let jump = MockSftp::start_with_password(jump_root, password);
    let mut transport = base_password_transport(&target, "slabs/", pass_env);
    transport.proxy_jump = Some(format!("127.0.0.1:{}", jump.port()));
    let error = SftpClient::from_transport(&transport)
        .expect("client")
        .list_objects("")
        .expect_err("direct-tcpip refused")
        .to_string();
    assert!(error.contains("direct-tcpip"), "{error}");
    assert!(error.contains("refused"), "{error}");
    assert!(
        error.contains("direct-tcpip disabled"),
        "server reason surfaced: {error}"
    );
    assert_eq!(target.connections(), 0, "target was never contacted");
}

#[test]
fn sftp_host_certificate_with_cert_authority_verifies() {
    let work = WorkDir::new("hostcert");
    let root = work.path().join("remote");
    std::fs::create_dir_all(&root).expect("remote root");
    let password = "cert-auth-password";
    let pass_env = "LIMNIUM_TEST_SFTP_CERT_PASS";
    std::env::set_var(pass_env, password);
    let config = MockSftpConfig {
        password: Some(password.to_string()),
        host_certificate: true,
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root, config);
    assert!(
        mock.known_hosts_line().contains("cert-v01@openssh.com"),
        "mock presents a host certificate: {}",
        mock.known_hosts_line()
    );

    let ca_blob = common::mock_host_certificate_ca_blob();
    let ca_encoded = base64::engine::general_purpose::STANDARD.encode(&ca_blob);
    let known_hosts = work.path().join("known_hosts");
    std::fs::write(
        &known_hosts,
        format!(
            "@cert-authority [127.0.0.1]:{} ssh-ed25519 {ca_encoded}\n",
            mock.port()
        ),
    )
    .expect("known_hosts");

    let mut transport = SftpTransport::new(mock.host(), "backup");
    transport.port = mock.port();
    transport.prefix = "slabs/".to_string();
    transport.password_ref = Some(format!("env:{pass_env}"));
    transport.known_hosts_ref = Some(format!("file:{}", known_hosts.display()));
    transport.timeout_ms = 5_000;
    transport.retry_delay_ms = 1;
    transport.validate().expect("valid certificate transport");
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client
        .put_object("cert.bin", b"certificate-host-key")
        .expect("put over certified host key");
    assert_eq!(
        client
            .get_object("cert.bin")
            .expect("get over certified host key"),
        b"certificate-host-key"
    );

    // Without the @cert-authority entry the certificate is refused.
    let untrusted_hosts = work.path().join("known_hosts_untrusted");
    let wrong_ca = base64::engine::general_purpose::STANDARD.encode([0u8; 51]);
    std::fs::write(
        &untrusted_hosts,
        format!(
            "@cert-authority [127.0.0.1]:{} ssh-ed25519 {wrong_ca}\n",
            mock.port()
        ),
    )
    .expect("untrusted known_hosts");
    let mut untrusted = transport;
    untrusted.known_hosts_ref = Some(format!("file:{}", untrusted_hosts.display()));
    untrusted.max_attempts = 1;
    let error = SftpClient::from_transport(&untrusted)
        .expect("client")
        .list_objects("")
        .expect_err("untrusted CA is refused")
        .to_string();
    assert!(
        error.contains("certificate")
            || error.contains("@cert-authority")
            || error.contains("known_hosts"),
        "{error}"
    );
}

#[test]
#[cfg(unix)]
fn sftp_agent_authentication_uses_mock_agent_identity() {
    use common::ssh_agent::ed25519_blob;
    use common::MockSshAgent;
    use ed25519_dalek::SigningKey;

    let work = WorkDir::new("agent");
    let root = work.path().join("remote");
    std::fs::create_dir_all(&root).expect("remote root");
    let signing = SigningKey::from_bytes(&[0x42; 32]);
    let key_blob = ed25519_blob(&signing);
    let config = MockSftpConfig {
        authorized_blobs: vec![key_blob],
        password_auth_enabled: false,
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root, config);
    // An unsupported identity is advertised first and must be skipped.
    let agent = MockSshAgent::start(signing, vec![vec![1, 2, 3]]);
    let mut transport = SftpTransport::new(mock.host(), "backup");
    transport.port = mock.port();
    transport.prefix = "slabs/".to_string();
    transport.host_key_fingerprint = Some(mock.host_key_fingerprint().to_string());
    transport.timeout_ms = 5_000;
    transport.retry_delay_ms = 1;
    transport.agent = true;
    transport.agent_socket = Some(agent.socket_path());
    transport.validate().expect("valid agent transport");
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client
        .put_object("agent.bin", b"agent-auth")
        .expect("put with agent");
    assert_eq!(
        client.get_object("agent.bin").expect("get with agent"),
        b"agent-auth"
    );
    assert!(
        mock.auth_method_count("publickey") >= 1,
        "agent authenticated publickey"
    );
    assert!(
        agent.sign_count() >= 1,
        "mock agent signed the userauth data"
    );
    assert!(
        mock.auth_method_count("password") == 0,
        "no password fallback used"
    );

    // A missing agent socket produces a clear error, not a panic.
    let mut missing = transport.clone();
    missing.agent_socket = Some(format!(
        "/tmp/limnium-missing-agent-{}.sock",
        std::process::id()
    ));
    missing.max_attempts = 1;
    let error = SftpClient::from_transport(&missing)
        .expect("client")
        .list_objects("")
        .expect_err("missing agent socket")
        .to_string();
    assert!(
        error.contains("ssh-agent") || error.contains("SSH_AUTH_SOCK"),
        "{error}"
    );
}

#[test]
fn sftp_kex_ecdh_nistp256_and_nistp384_negotiation() {
    let work = WorkDir::new("ecdh-kex");
    for (index, kex) in ["ecdh-sha2-nistp256", "ecdh-sha2-nistp384"]
        .into_iter()
        .enumerate()
    {
        let root = work.path().join(format!("remote-{index}"));
        std::fs::create_dir_all(&root).expect("remote root");
        let password = format!("kex-password-{index}");
        let pass_env = format!("LIMNIUM_TEST_SFTP_KEX_PASS_{index}");
        std::env::set_var(&pass_env, &password);
        let config = MockSftpConfig {
            password: Some(password),
            kex: vec![kex.to_string()],
            ..MockSftpConfig::default()
        };
        let mock = MockSftp::start_with_config(root, config);
        let transport = base_password_transport(&mock, "slabs/", &pass_env);
        let client = SftpClient::from_transport(&transport).expect("client");
        client.ensure_root().expect("ensure root");
        assert_eq!(mock.negotiated_kex_count(kex), 1, "negotiated {kex}");
        let payload = noise(40_000, index as u64 + 31);
        client.put_object("k.bin", &payload).expect("put");
        assert_eq!(client.get_object("k.bin").expect("get"), payload, "{kex}");
        assert_eq!(
            client.get_object("k.bin").expect("get again"),
            payload,
            "repeated {kex} session"
        );
    }

    // Without curve25519, client preference selects P-256 over P-384.
    let root = work.path().join("preference");
    std::fs::create_dir_all(&root).expect("remote root");
    let pass_env = "LIMNIUM_TEST_SFTP_KEX_PREF_PASS";
    std::env::set_var(pass_env, "kex-pref-password");
    let config = MockSftpConfig {
        password: Some("kex-pref-password".to_string()),
        kex: vec![
            "ecdh-sha2-nistp384".to_string(),
            "ecdh-sha2-nistp256".to_string(),
        ],
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root, config);
    let transport = base_password_transport(&mock, "slabs/", pass_env);
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client.put_object("pref.bin", b"kex-pref").expect("put");
    assert_eq!(client.get_object("pref.bin").expect("get"), b"kex-pref");
    assert_eq!(
        mock.negotiated_kex_count("ecdh-sha2-nistp256"),
        1,
        "client preference selects ECDH P-256 over P-384"
    );
    assert_eq!(
        mock.negotiated_kex_count("ecdh-sha2-nistp384"),
        0,
        "only the preferred ECDH curve is negotiated"
    );
}

#[test]
fn sftp_compression_zlib_openssh_delayed_and_immediate() {
    let work = WorkDir::new("compression");
    for (index, compression) in ["zlib@openssh.com", "zlib"].into_iter().enumerate() {
        let root = work.path().join(format!("remote-{index}"));
        std::fs::create_dir_all(&root).expect("remote root");
        let password = format!("compression-password-{index}");
        let pass_env = format!("LIMNIUM_TEST_SFTP_COMPRESSION_PASS_{index}");
        std::env::set_var(&pass_env, &password);
        let config = MockSftpConfig {
            password: Some(password),
            compression: vec![compression.to_string()],
            ..MockSftpConfig::default()
        };
        let mock = MockSftp::start_with_config(root, config);
        let transport = base_password_transport(&mock, "slabs/", &pass_env);
        let client = SftpClient::from_transport(&transport).expect("client");
        client.ensure_root().expect("ensure root");
        assert_eq!(
            mock.negotiated_compression_count(compression),
            1,
            "negotiated {compression}"
        );
        let payload = noise(70_000, index as u64 + 41);
        client.put_object("z.bin", &payload).expect("put");
        assert_eq!(
            client.get_object("z.bin").expect("get"),
            payload,
            "roundtrip with {compression}"
        );
        client
            .put_object("z.bin", b"compressed")
            .expect("overwrite");
        assert_eq!(
            client.get_object("z.bin").expect("get overwrite"),
            b"compressed",
            "overwrite with {compression}"
        );
    }

    // Client preference: delayed zlib@openssh.com wins over zlib/none.
    let root = work.path().join("preference");
    std::fs::create_dir_all(&root).expect("remote root");
    let pass_env = "LIMNIUM_TEST_SFTP_COMPRESSION_PREF_PASS";
    std::env::set_var(pass_env, "compression-pref-password");
    let config = MockSftpConfig {
        password: Some("compression-pref-password".to_string()),
        compression: vec![
            "none".to_string(),
            "zlib".to_string(),
            "zlib@openssh.com".to_string(),
        ],
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root, config);
    let transport = base_password_transport(&mock, "slabs/", pass_env);
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client.put_object("p.bin", b"pref").expect("put");
    assert_eq!(client.get_object("p.bin").expect("get"), b"pref");
    assert_eq!(
        mock.negotiated_compression_count("zlib@openssh.com"),
        1,
        "client preference selects zlib@openssh.com"
    );
    assert_eq!(mock.negotiated_compression_count("zlib"), 0);
    assert_eq!(mock.negotiated_compression_count("none"), 0);
}

#[test]
fn sftp_user_certificate_authentication_presents_certificate() {
    let work = WorkDir::new("usercert");
    let root = work.path().join("remote");
    std::fs::create_dir_all(&root).expect("remote root");
    let cert_blob = mock_user_certificate_blob(&test_public_key(), "backup", 0, u64::MAX);
    let config = MockSftpConfig {
        authorized_blobs: vec![cert_blob.clone()],
        password_auth_enabled: false,
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root, config);
    let key_path = write_test_key(work.path());
    let cert_path = work.path().join("id_ed25519_test-cert.pub");
    std::fs::write(
        &cert_path,
        format!(
            "# OpenSSH user certificate\nssh-ed25519-cert-v01@openssh.com {}\n",
            base64::engine::general_purpose::STANDARD.encode(&cert_blob)
        ),
    )
    .expect("write cert");
    let mut transport = SftpTransport::new(mock.host(), "backup");
    transport.port = mock.port();
    transport.prefix = "slabs/".to_string();
    transport.key_ref = Some(format!("file:{}", key_path.display()));
    transport.key_cert_ref = Some(format!("file:{}", cert_path.display()));
    transport.host_key_fingerprint = Some(mock.host_key_fingerprint().to_string());
    transport.timeout_ms = 5_000;
    transport.retry_delay_ms = 1;
    transport.validate().expect("valid certificate transport");
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client
        .put_object("cert.bin", b"user-certificate")
        .expect("put with user certificate");
    assert_eq!(
        client
            .get_object("cert.bin")
            .expect("get with user certificate"),
        b"user-certificate"
    );
    assert!(
        mock.auth_algorithm_count("ssh-ed25519-cert-v01@openssh.com") >= 1,
        "user certificate algorithm presented for publickey auth"
    );
    assert_eq!(
        mock.auth_algorithm_count("ssh-ed25519"),
        0,
        "plain key algorithm not used when the certificate authenticates"
    );

    // A certificate issued for another principal is rejected locally
    // before the client authenticates.
    let other = mock_user_certificate_blob(&test_public_key(), "other", 0, u64::MAX);
    std::fs::write(
        &cert_path,
        format!(
            "ssh-ed25519-cert-v01@openssh.com {}\n",
            base64::engine::general_purpose::STANDARD.encode(&other)
        ),
    )
    .expect("write other cert");
    let mut wrong = transport.clone();
    wrong.max_attempts = 1;
    let error = SftpClient::from_transport(&wrong)
        .expect("client")
        .list_objects("")
        .expect_err("wrong principal rejected")
        .to_string();
    assert!(error.contains("not valid for user"), "{error}");
}

#[test]
fn sftp_ssh_config_certificate_file_resolves_key_cert_ref() {
    let work = WorkDir::new("config-cert");
    let root = work.path().join("remote");
    std::fs::create_dir_all(&root).expect("remote root");
    let cert_blob = mock_user_certificate_blob(&test_public_key(), "backup", 0, u64::MAX);
    let config = MockSftpConfig {
        authorized_blobs: vec![cert_blob.clone()],
        password_auth_enabled: false,
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root, config);
    let key_path = write_test_key(work.path());
    let cert_path = work.path().join("id_ed25519_test-cert.pub");
    std::fs::write(
        &cert_path,
        format!(
            "ssh-ed25519-cert-v01@openssh.com {}\n",
            base64::engine::general_purpose::STANDARD.encode(&cert_blob)
        ),
    )
    .expect("write cert");
    let ssh_config = work.path().join("ssh_config");
    std::fs::write(
        &ssh_config,
        format!(
            "Host nas\n  HostName 127.0.0.1\n  Port {}\n  User backup\n  IdentityFile {}\n  CertificateFile {}\n",
            mock.port(),
            key_path.display(),
            cert_path.display()
        ),
    )
    .expect("write ssh config");
    let mut transport = SftpTransport::new(mock.host(), "backup");
    transport.port = mock.port();
    transport.prefix = "slabs/".to_string();
    transport.host_key_fingerprint = Some(mock.host_key_fingerprint().to_string());
    transport.config_ref = Some(format!("file:{}", ssh_config.display()));
    transport.host_alias = Some("nas".to_string());
    transport.timeout_ms = 5_000;
    transport.retry_delay_ms = 1;
    transport.validate().expect("valid config transport");
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client
        .put_object("cfgc.bin", b"config cert")
        .expect("put with config cert");
    assert_eq!(
        client.get_object("cfgc.bin").expect("get with config cert"),
        b"config cert"
    );
    assert!(
        mock.auth_algorithm_count("ssh-ed25519-cert-v01@openssh.com") >= 1,
        "CertificateFile from ssh_config authenticated with the certificate"
    );
}

#[test]
#[cfg(unix)]
fn sftp_agent_authentication_uses_user_certificate_identity() {
    use common::MockSshAgent;
    use ed25519_dalek::SigningKey;

    let work = WorkDir::new("agent-cert");
    let root = work.path().join("remote");
    std::fs::create_dir_all(&root).expect("remote root");
    let signing = SigningKey::from_bytes(&[0x43; 32]);
    let public = signing.verifying_key().to_bytes();
    let cert_blob = mock_user_certificate_blob(&public, "backup", 0, u64::MAX);
    let config = MockSftpConfig {
        authorized_blobs: vec![cert_blob.clone()],
        password_auth_enabled: false,
        ..MockSftpConfig::default()
    };
    let mock = MockSftp::start_with_config(root, config);
    // The agent advertises the user certificate first; the client must
    // present it as a certificate identity and have the agent sign.
    let agent = MockSshAgent::start(signing, vec![cert_blob]);
    let mut transport = SftpTransport::new(mock.host(), "backup");
    transport.port = mock.port();
    transport.prefix = "slabs/".to_string();
    transport.host_key_fingerprint = Some(mock.host_key_fingerprint().to_string());
    transport.timeout_ms = 5_000;
    transport.retry_delay_ms = 1;
    transport.agent = true;
    transport.agent_socket = Some(agent.socket_path());
    transport.validate().expect("valid agent transport");
    let client = SftpClient::from_transport(&transport).expect("client");
    client.ensure_root().expect("ensure root");
    client
        .put_object("agent-cert.bin", b"agent-cert")
        .expect("put with agent certificate");
    assert_eq!(
        client
            .get_object("agent-cert.bin")
            .expect("get with agent certificate"),
        b"agent-cert"
    );
    assert!(
        mock.auth_algorithm_count("ssh-ed25519-cert-v01@openssh.com") >= 1,
        "agent certificate identity authenticated publickey"
    );
    assert_eq!(
        mock.auth_algorithm_count("ssh-ed25519"),
        0,
        "plain agent identity not needed"
    );
    assert!(
        agent.sign_count() >= 1,
        "mock agent signed with the certified key"
    );
}
