//! External-key custody backends (#293): mock KMS bind / unlock /
//! rotate / unbind across every provider API model, failure classes,
//! credential hygiene, mixed software + KMS recipients, and external
//! signing verification offline.

use std::path::{Path, PathBuf};

use limnium_core::externalkeys::{
    api_spec, mock_call_log, mock_has_key, MockKmsBackend, KMS_CREDENTIAL_REF_ENV,
};
use limnium_core::keycustody::{HardwareKeyBackend as _, HardwareProvider};
use limnium_core::vaultkeys::{RecipientIdentity, VaultKeyStore};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-external-custody-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn token_file(work: &Path) -> PathBuf {
    let path = work.join("kms-token.txt");
    std::fs::write(&path, "mock-kms-token-value\n").expect("token");
    path
}

fn credential_ref(token: &Path) -> String {
    format!("file:{}", token.display())
}

fn vault_files_contain(vault_dir: &Path, needle: &str) -> bool {
    let mut stack = vec![vault_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(bytes) = std::fs::read(&path) {
                if String::from_utf8_lossy(&bytes).contains(needle) {
                    return true;
                }
            }
        }
    }
    false
}

fn mock_private_keys(provider: HardwareProvider, dir: &Path) -> Vec<String> {
    let path = dir.join(format!("{}.json", provider.as_str()));
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    value["keys"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, record)| record["private_key"].as_str().map(str::to_string))
        .collect()
}

#[test]
fn every_external_provider_binds_unlocks_rotates_and_unbinds_through_mock_kms() {
    for provider in HardwareProvider::EXTERNAL {
        let work = workdir(provider.as_str());
        let token = token_file(&work);
        let vault_dir = work.join("vault");
        std::fs::create_dir_all(&vault_dir).expect("vault dir");
        let store = VaultKeyStore::new(&vault_dir);
        let alice = RecipientIdentity::generate().expect("alice");
        store
            .init(&[alice.public_key()], 1_000)
            .expect("init vault");
        let master = store.unwrap(&alice).expect("initial unwrap").master_key;
        let kms_dir = work.join("kms");
        let backend = MockKmsBackend::with_config(
            provider,
            kms_dir.clone(),
            credential_ref(&token),
            "tenant-core",
            None,
        );
        backend.check_available().expect("backend available");

        // Bind: private key stays in the mock KMS store; vault records
        // only the public binding and non-secret key reference.
        let report = store
            .bind_hardware_with(&backend, Some(&alice), 2_000)
            .expect("bind");
        assert_eq!(report.provider, provider.as_str());
        assert!(report.bound);
        assert!(!report.exportable);
        let spec = api_spec(provider).expect("api spec");
        assert!(
            report.key_reference.starts_with(&spec.reference_prefix),
            "{} does not start with {}",
            report.key_reference,
            spec.reference_prefix
        );
        assert!(report.key_reference.contains("tenant-core"));
        let calls = mock_call_log(provider, &kms_dir).expect("calls");
        assert!(
            calls.iter().any(|(op, _, _)| op == &spec.create_operation),
            "{provider:?} create op missing: {calls:?}"
        );
        let listing = store.list().expect("list");
        assert_eq!(listing.envelope_version, Some(3));
        assert_eq!(listing.recipients.len(), 1);
        assert_eq!(
            listing.recipients[0].key_reference.as_deref(),
            Some(report.key_reference.as_str())
        );
        let custodied = store
            .unwrap_with_custody_backend(&backend)
            .expect("custody unwrap");
        assert_eq!(custodied.master_key, master);
        assert_eq!(custodied.generation, 2);

        // The mock private key and credential value never enter the
        // vault directory.
        let private_keys = mock_private_keys(provider, &kms_dir);
        assert_eq!(private_keys.len(), 1, "mock store holds one key");
        assert_ne!(private_keys[0], "");
        assert!(!vault_files_contain(&vault_dir, &private_keys[0]));
        assert!(!vault_files_contain(&vault_dir, "mock-kms-token-value"));

        // Rotate the KMS key: new backend version, same logical
        // reference, fresh vault recipient, same master key.
        let rotated = store
            .rotate_custody_key_with(&backend, 3_000)
            .expect("rotate");
        assert_eq!(rotated.generation, 3);
        assert_eq!(rotated.key_reference, report.key_reference);
        assert_eq!(rotated.provider, provider.as_str());
        let calls = mock_call_log(provider, &kms_dir).expect("calls after rotate");
        assert!(
            calls
                .iter()
                .any(|(op, _, version)| op == &spec.rotate_operation && *version >= 2),
            "{provider:?} rotate op missing: {calls:?}"
        );
        let rotated_master = store
            .unwrap_with_custody_backend(&backend)
            .expect("unwrap after rotate");
        assert_eq!(rotated_master.master_key, master);
        assert_eq!(rotated_master.generation, 3);
        assert!(!vault_files_contain(&vault_dir, &private_keys[0]));

        // Unbind to a software identity: KMS key deleted, vault opens
        // with the software recipient.
        let bob = RecipientIdentity::generate().expect("bob");
        let unbound = store
            .unbind_hardware_with(&backend, &bob, 4_000)
            .expect("unbind");
        assert!(!unbound.bound);
        assert!(unbound.hardware_key_deleted);
        assert!(!mock_has_key(provider, &kms_dir, &report.key_reference).expect("has key"));
        assert_eq!(
            store.unwrap(&bob).expect("software unwrap").master_key,
            master
        );
        assert!(store.unwrap_with_custody_backend(&backend).is_err());
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn failure_classes_and_credential_hygiene() {
    let work = workdir("failures");
    let token = token_file(&work);
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    store
        .init(&[alice.public_key()], 1_000)
        .expect("init vault");

    // Raw secret in the credential reference is refused and never
    // echoed back.
    let raw = "super-secret-raw-credential-value";
    let raw_backend = MockKmsBackend::with_config(
        HardwareProvider::AwsKms,
        work.join("kms-raw"),
        raw,
        "tenant",
        None,
    );
    let error = raw_backend.check_available().expect_err("raw refused");
    let text = error.to_string();
    assert!(text.contains("raw secrets are refused"), "{text}");
    assert!(!text.contains(raw), "raw credential echoed: {text}");

    // Missing credential reference.
    let empty = MockKmsBackend::with_config(
        HardwareProvider::AwsKms,
        work.join("kms-empty"),
        "",
        "tenant",
        None,
    );
    assert!(empty.check_available().is_err());

    // Valid reference whose env var is unset.
    let unset_ref = format!("env:LIMNIUM_KMS_TEST_UNSET_{}", std::process::id());
    assert!(std::env::var(&unset_ref[4..]).is_err());
    let unset = MockKmsBackend::with_config(
        HardwareProvider::AwsKms,
        work.join("kms-unset"),
        &unset_ref,
        "tenant",
        None,
    );
    let text = unset.check_available().expect_err("unset").to_string();
    assert!(text.contains("cannot be resolved"), "{text}");
    let _ = KMS_CREDENTIAL_REF_ENV;

    // Injected outage: bind fails closed with the unavailable class and
    // leaves no vault binding behind.
    let kms_dir = work.join("kms-outage");
    let unavailable = MockKmsBackend::with_config(
        HardwareProvider::AwsKms,
        kms_dir.clone(),
        credential_ref(&token),
        "tenant",
        Some("unavailable"),
    );
    let error = store
        .bind_hardware_with(&unavailable, Some(&alice), 2_000)
        .expect_err("outage refused");
    assert!(error.to_string().contains("unavailable"), "{error}");
    assert!(!error.to_string().contains("mock-kms-token-value"));
    assert!(store.custody_state().expect("state").is_none());
    assert_eq!(store.list().expect("list").envelope_version, Some(1));

    // Bind with a healthy backend, then inject access denied: unlock
    // fails with the backend error class, never leaking the token.
    let healthy = MockKmsBackend::with_config(
        HardwareProvider::AwsKms,
        kms_dir.clone(),
        credential_ref(&token),
        "tenant",
        None,
    );
    store
        .bind_hardware_with(&healthy, Some(&alice), 3_000)
        .expect("bind");
    let denied = MockKmsBackend::with_config(
        HardwareProvider::AwsKms,
        kms_dir.clone(),
        credential_ref(&token),
        "tenant",
        Some("denied"),
    );
    let error = store
        .unwrap_with_custody_backend(&denied)
        .expect_err("denied");
    let text = error.to_string();
    assert!(text.contains("access denied"), "{text}");
    assert!(!text.contains("mock-kms-token-value"), "{text}");

    // Timeout class.
    let timeout = MockKmsBackend::with_config(
        HardwareProvider::AwsKms,
        kms_dir.clone(),
        credential_ref(&token),
        "tenant",
        Some("timeout"),
    );
    let error = store
        .unwrap_with_custody_backend(&timeout)
        .expect_err("timeout");
    assert!(error.to_string().contains("timed out"), "{error}");

    // Stale key version after rotation is rejected explicitly.
    let _rotated = store
        .rotate_custody_key_with(&healthy, 4_000)
        .expect("rotate");
    let binding = store
        .custody_state()
        .expect("state")
        .expect("custody")
        .binding()
        .expect("binding");
    let mut stale = binding.hardware_key();
    stale.key_blob = Some(1u32.to_le_bytes().to_vec());
    let error = healthy
        .ecdh(&stale, &binding.ephemeral_public_key)
        .expect_err("stale version");
    assert!(error.to_string().contains("no longer active"), "{error}");
}

#[test]
fn mixed_software_and_kms_recipients_both_unwrap() {
    let work = workdir("mixed");
    let token = token_file(&work);
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    let bob = RecipientIdentity::generate().expect("bob");
    store
        .init(&[alice.public_key()], 1_000)
        .expect("init vault");
    let master = store.unwrap(&alice).expect("unwrap").master_key;
    let kms_dir = work.join("kms");
    let backend = MockKmsBackend::with_config(
        HardwareProvider::AwsKms,
        kms_dir,
        credential_ref(&token),
        "tenant-mixed",
        None,
    );
    store
        .bind_hardware_with(&backend, Some(&alice), 2_000)
        .expect("bind");
    store
        .add_recipient_with_backend(&bob.public_key(), None, &backend, 3_000)
        .expect("add software recipient");
    let listing = store.list().expect("list");
    assert_eq!(listing.recipients.len(), 2);
    assert!(listing
        .recipients
        .iter()
        .any(|r| r.algorithm == "x25519" && r.key_reference.is_none()));
    assert!(listing.recipients.iter().any(|r| r.key_reference.is_some()));
    // Both the external KMS recipient and the software recipient open
    // the same master key.
    assert_eq!(
        store
            .unwrap_with_custody_backend(&backend)
            .expect("kms unwrap")
            .master_key,
        master
    );
    assert_eq!(
        store.unwrap(&bob).expect("software unwrap").master_key,
        master
    );
}

#[test]
fn custody_policy_is_recorded_and_enforced_on_unbind() {
    let work = workdir("policy");
    let token = token_file(&work);
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    store
        .init(&[alice.public_key()], 1_000)
        .expect("init vault");
    let backend = MockKmsBackend::with_config(
        HardwareProvider::GcpKms,
        work.join("kms"),
        credential_ref(&token),
        "tenant-policy",
        None,
    );
    store
        .bind_hardware_with(&backend, Some(&alice), 2_000)
        .expect("bind");
    let policy = limnium_core::vaultkeys::CustodyPolicy {
        require_external: true,
        require_external_signing: true,
    };
    let report = store.set_custody_policy(policy, 3_000).expect("policy");
    assert!(report.require_external);
    assert!(report.require_external_signing);
    assert_eq!(
        store.custody_policy().expect("read policy"),
        limnium_core::vaultkeys::CustodyPolicy {
            require_external: true,
            require_external_signing: true,
        }
    );
    // Unbinding is refused while the policy requires external custody.
    let bob = RecipientIdentity::generate().expect("bob");
    let error = store
        .unbind_hardware_with(&backend, &bob, 4_000)
        .expect_err("unbind refused by policy");
    assert!(
        error.to_string().contains("custody policy requires"),
        "{error}"
    );
    // Clearing the policy allows unbinding.
    store
        .set_custody_policy(limnium_core::vaultkeys::CustodyPolicy::default(), 5_000)
        .expect("clear policy");
    store
        .unbind_hardware_with(&backend, &bob, 6_000)
        .expect("unbind");
}
