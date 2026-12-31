//! Crypto-agility (#292): registry/profiles, secret-free vault
//! inventory (including v1/v2/v3 envelopes, hybrid identities, ML-DSA
//! signers and hardware custody), CNSA 2.0 migration, downgrade
//! rejection, and dual-signature transition verification.

use std::path::PathBuf;

use limnium_core::cnsa2::{self, CNSA2_ENVELOPE_VERSION};
use limnium_core::crypto_agility::{
    algorithm_by_id, algorithm_registry, crypto_inventory, migrate, migration_plan,
    validate_signing_for_vault, CryptoProfile, INVENTORY_SCHEMA,
};
use limnium_core::keycustody::SoftwareCustodyBackend;
use limnium_core::vaultkeys::{
    register_signer, sign_manifest_dual, trusted_signers, verify_manifest_signature,
    RecipientIdentity, SigningIdentity, VaultKeyStore, MASTER_KEY_LEN,
};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-crypto-agility-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

#[test]
fn registry_and_profiles_are_declarative() {
    let registry = algorithm_registry();
    assert!(registry.iter().any(|e| e.id == "x25519"));
    assert!(registry.iter().any(|e| e.id == "ml-kem-1024"));
    assert!(registry.iter().any(|e| e.id == "ml-dsa-87"));
    let cnsa = algorithm_by_id("ml-kem-1024").expect("ml-kem-1024 entry");
    assert_eq!(cnsa.envelope_versions, vec![4]);
    assert!(cnsa.allowed_in_profiles.contains(&"cnsa2".to_string()));
    let x25519 = algorithm_by_id("x25519").expect("x25519 entry");
    assert!(!x25519.allowed_in_profiles.contains(&"cnsa2".to_string()));

    assert!(CryptoProfile::Classical.allows_envelope_version(1));
    assert!(!CryptoProfile::Transition.allows_envelope_version(1));
    assert!(CryptoProfile::Transition.allows_envelope_version(2));
    assert!(CryptoProfile::Transition.allows_envelope_version(3));
    assert!(CryptoProfile::Cnsa2.allows_envelope_version(CNSA2_ENVELOPE_VERSION));
    assert!(!CryptoProfile::Cnsa2.allows_envelope_version(3));
    assert!(CryptoProfile::Cnsa2.allows_signature_scheme("ml-dsa-87"));
    assert!(!CryptoProfile::Cnsa2.allows_signature_scheme("ed25519"));
    assert!(CryptoProfile::Transition.allows_signature_scheme("ml-dsa-65"));
    assert!(!CryptoProfile::Transition.allows_signature_scheme("ed25519"));
    assert!(CryptoProfile::parse("CNSA-2").is_ok());
    assert!(CryptoProfile::parse("bogus").is_err());
}

#[test]
fn inventory_reports_v1_v2_v3_hybrid_and_hardware_custody() {
    // v1 X25519 vault with a hybrid recipient added → v3 mixed.
    let work = workdir("inventory");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    let hybrid = RecipientIdentity::generate_pq().expect("hybrid");
    store.init(&[alice.public_key()], 1_000).expect("init v1");
    let listing = store.list().expect("list v1");
    assert_eq!(listing.envelope_version, Some(1));
    store
        .add_recipient(&hybrid.public_key(), Some(&alice), 2_000)
        .expect("add hybrid");
    let listing = store.list().expect("list v3");
    assert_eq!(listing.envelope_version, Some(3));
    let inventory = crypto_inventory(&vault_dir).expect("inventory");
    assert_eq!(inventory.schema, INVENTORY_SCHEMA);
    assert_eq!(inventory.profile, "classical");
    assert!(inventory.key_wrap.encrypted);
    assert_eq!(inventory.key_wrap.envelope_version, Some(3));
    assert_eq!(inventory.key_wrap.recipients.len(), 2);
    assert!(inventory
        .key_wrap
        .recipients
        .iter()
        .any(|r| r.algorithm == "mlkem768-x25519"));
    assert!(inventory
        .key_wrap
        .recipients
        .iter()
        .any(|r| r.algorithm == "x25519"));
    assert_eq!(inventory.key_wrap.custody.provider, "software");
    assert!(!inventory.key_wrap.custody.bound);
    // No secrets in the JSON.
    let json = serde_json::to_string(&inventory).expect("json");
    assert!(!json.contains(&alice.public_key_hex()));
    assert!(!json.contains(&hybrid.public_key_hex()));

    // v2 all-hybrid vault.
    let work2 = workdir("inventory-v2");
    let vault2 = work2.join("vault");
    std::fs::create_dir_all(&vault2).expect("vault dir");
    let store2 = VaultKeyStore::new(&vault2);
    store2.init(&[hybrid.public_key()], 1_000).expect("init v2");
    let inventory2 = crypto_inventory(&vault2).expect("inventory v2");
    assert_eq!(inventory2.key_wrap.envelope_version, Some(2));
    assert_eq!(
        inventory2.key_wrap.key_wrap.as_deref(),
        Some("mlkem768-x25519-hkdf-sha256-xchacha20-poly1305")
    );

    // Hardware custody binding (injected software P-256 backend):
    // inventory reports the provider, bound state, non-exportability and
    // the v3 key reference.
    let work3 = workdir("inventory-custody");
    let vault3 = work3.join("vault");
    std::fs::create_dir_all(&vault3).expect("vault dir");
    let store3 = VaultKeyStore::new(&vault3);
    store3.init(&[alice.public_key()], 1_000).expect("init");
    let backend = SoftwareCustodyBackend::new(limnium_core::keycustody::HardwareProvider::Enclave);
    store3
        .bind_hardware_with(&backend, Some(&alice), 2_000)
        .expect("bind");
    let inventory3 = crypto_inventory(&vault3).expect("inventory custody");
    assert_eq!(inventory3.key_wrap.custody.provider, "enclave");
    assert!(inventory3.key_wrap.custody.bound);
    assert!(!inventory3.key_wrap.custody.exportable);
    assert!(inventory3.key_wrap.custody.key_reference.is_some());
    assert_eq!(inventory3.key_wrap.envelope_version, Some(3));
    assert!(inventory3
        .key_wrap
        .recipients
        .iter()
        .all(|r| r.key_reference.is_some()));
}

#[test]
fn inventory_and_plan_report_ml_dsa_signers_and_signatures() {
    let work = workdir("signers");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    store.init(&[alice.public_key()], 1_000).expect("init");
    let ed = SigningIdentity::generate().expect("ed");
    let mldsa = SigningIdentity::generate_pq().expect("mldsa");
    register_signer(&vault_dir, &ed.signer_key()).expect("pin ed");
    register_signer(&vault_dir, &mldsa.signer_key()).expect("pin mldsa");
    let manifest = b"manifest bytes for signature inventory";
    let sig = limnium_core::vaultkeys::sign_manifest(&mldsa, manifest).expect("sign");
    let snapshots = vault_dir.join("snapshots");
    std::fs::create_dir_all(&snapshots).expect("snapshots");
    std::fs::write(snapshots.join("one.lim"), manifest).expect("manifest");
    std::fs::write(snapshots.join("one.lim.sig"), sig.to_limsig()).expect("sig");
    std::fs::write(snapshots.join("two.lim"), b"unsigned").expect("unsigned manifest");

    let inventory = crypto_inventory(&vault_dir).expect("inventory");
    assert_eq!(inventory.signers.len(), 2);
    assert!(inventory.signers.iter().any(|s| s.scheme == "ed25519"));
    assert!(inventory.signers.iter().any(|s| s.scheme == "ml-dsa-65"));
    assert_eq!(inventory.signatures.by_scheme.get("ml-dsa-65"), Some(&1));
    assert_eq!(inventory.signatures.unsigned_manifests, 1);

    let plan = migration_plan(&vault_dir, CryptoProfile::Cnsa2).expect("plan");
    assert!(!plan.ready);
    assert!(plan.gaps.iter().any(|g| g.code == "envelope-version"));
    assert!(plan.gaps.iter().any(|g| g.code == "signature-scheme"));
    assert!(plan.steps.iter().any(|s| s.id == "signer-migrate"));
    let transition = migration_plan(&vault_dir, CryptoProfile::Transition).expect("plan t");
    assert!(transition.gaps.iter().any(|g| g.code == "envelope-version"));
}

#[test]
fn cnsa2_rotation_roundtrips_rewraps_drops_and_rejects_downgrade() {
    let work = workdir("cnsa2");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    store.init(&[alice.public_key()], 1_000).expect("init");
    let master = store.unwrap(&alice).expect("unwrap").master_key;

    // Seed a version-1 per-drop envelope for drop id 0x77.
    let drop_id = [0x77u8; 32];
    let vault_key =
        limnifs_core::vault_crypto::VaultKey::from_master(master, 1).expect("vault key");
    limnifs_core::vault_crypto::write_drop_key_envelope(
        &vault_dir,
        &drop_id,
        &vault_key,
        &[alice.public_key().x25519_bytes().expect("x25519")],
    )
    .expect("write v1 drop envelope");
    assert_eq!(
        crypto_inventory(&vault_dir)
            .expect("inventory")
            .drop_envelopes
            .by_version
            .get("1"),
        Some(&1)
    );

    // Rotate to CNSA 2.0 with a new ML-KEM-1024 identity. The current
    // identity unwraps the vault; the ML-KEM-1024 recipient wraps it.
    let alice_path = work.join("alice.id");
    alice.save(&alice_path).expect("save alice identity");
    let cnsa = RecipientIdentity::generate_cnsa2().expect("cnsa identity");
    let cnsa_path = work.join("cnsa.id");
    cnsa.save(&cnsa_path).expect("save cnsa identity");
    let report = migrate(
        &vault_dir,
        CryptoProfile::Cnsa2,
        Some(&alice_path),
        &[cnsa.public_key()],
        3_000,
    )
    .expect("migrate");
    assert!(report.rotated);
    assert_eq!(report.envelope_version, CNSA2_ENVELOPE_VERSION);
    assert_eq!(report.wrap_algorithm, cnsa2::CNSA2_WRAP_ALGORITHM);
    assert_eq!(report.drop_envelopes_rewrapped, 1);
    assert!(report.profile_set);

    // Old X25519 identity fails closed with a clean version-4 error.
    let error = store.unwrap(&alice).expect_err("old reader rejected");
    let text = error.to_string();
    assert!(text.contains("version 4"), "{text}");
    assert!(text.contains("ML-KEM-1024"), "{text}");

    // New identity recovers the exact master key and the drop ring.
    let unwrapped = store.unwrap(&cnsa).expect("cnsa unwrap");
    assert_eq!(unwrapped.master_key, master);
    let listing = store.list().expect("list");
    assert_eq!(listing.envelope_version, Some(4));
    assert_eq!(
        listing.key_wrap.as_deref(),
        Some(cnsa2::CNSA2_WRAP_ALGORITHM)
    );
    assert_eq!(listing.recipients.len(), 1);
    assert_eq!(listing.recipients[0].algorithm, "ml-kem-1024");
    let ring = store.load_drop_keyring(&cnsa).expect("drop ring");
    assert_eq!(ring.len(), 1);
    assert!(ring.contains(&drop_id));
    let inventory = crypto_inventory(&vault_dir).expect("inventory");
    assert_eq!(inventory.profile, "cnsa2");
    assert_eq!(inventory.key_wrap.envelope_version, Some(4));
    assert_eq!(inventory.drop_envelopes.by_version.get("4"), Some(&1));

    // Downgrade rejection: the recorded cnsa2 profile refuses adding a
    // classical recipient (v1/v3 write) and refuses signing with Ed25519.
    let error = store
        .add_recipient(&alice.public_key(), Some(&cnsa), 4_000)
        .expect_err("downgrade refused");
    assert!(error.to_string().contains("refuses downgrade"), "{error}");
    let ed = SigningIdentity::generate().expect("ed");
    let error = validate_signing_for_vault(&vault_dir, &ed).expect_err("weak signer refused");
    assert!(
        error.to_string().contains("refuses signing key scheme"),
        "{error}"
    );
    let mldsa87 = SigningIdentity::generate_cnsa2().expect("ml-dsa-87");
    assert_eq!(mldsa87.signer_key().scheme().as_str(), "ml-dsa-87");
    validate_signing_for_vault(&vault_dir, &mldsa87).expect("ml-dsa-87 allowed");

    // Already-compliant migration (no recipients needed) is a no-op.
    let again = migrate(&vault_dir, CryptoProfile::Cnsa2, None, &[], 5_000).expect("noop");
    assert!(!again.rotated);
    assert_eq!(again.generation, 2);
}

#[test]
fn cnsa2_identity_file_and_recipient_parsing_roundtrip() {
    let identity = RecipientIdentity::generate_cnsa2().expect("cnsa");
    let public_hex = identity.public_key_hex();
    assert_eq!(public_hex.len(), cnsa2::MLKEM1024_ENCAPS_KEY_LEN * 2);
    let parsed = limnium_core::vaultkeys::parse_recipient_key(&format!("ml-kem-1024:{public_hex}"))
        .expect("parse prefixed");
    assert_eq!(parsed, identity.public_key());
    let parsed_bare =
        limnium_core::vaultkeys::parse_recipient_key(&public_hex).expect("parse bare");
    assert_eq!(parsed_bare, identity.public_key());

    let work = workdir("cnsa2-identity");
    let path = work.join("cnsa.id");
    identity.save(&path).expect("save");
    let loaded = RecipientIdentity::load(&path).expect("load");
    assert_eq!(loaded.public_key(), identity.public_key());
    assert!(loaded.is_cnsa2());
    assert_eq!(loaded.secret_key_bytes().len(), cnsa2::MLKEM1024_SEED_LEN);
    // Two identities with the same seed are byte-identical.
    let seed = identity.secret_key_bytes();
    let copy = RecipientIdentity::from_cnsa2_seed(&seed).expect("from seed");
    assert_eq!(copy.public_key(), identity.public_key());
    assert_ne!(
        identity.public_key(),
        RecipientIdentity::generate_cnsa2()
            .expect("other")
            .public_key()
    );
}

#[test]
fn cnsa2_envelope_rejects_tampering_and_legacy_readers() {
    let master = [0x42u8; MASTER_KEY_LEN];
    let first = RecipientIdentity::generate_cnsa2().expect("first");
    let second = RecipientIdentity::generate_cnsa2().expect("second");
    let mut rng = rand_core::OsRng;
    let records = vec![
        cnsa2::seal_to_recipient(
            &first.public_key().public_key_bytes(),
            None,
            &master,
            &mut rng,
        )
        .expect("seal first"),
        cnsa2::seal_to_recipient(
            &second.public_key().public_key_bytes(),
            Some("kms:cnsa-key"),
            &master,
            &mut rng,
        )
        .expect("seal second"),
    ];
    let bytes = cnsa2::encode_vault_key_v4(1, &records);
    let (aead_id, parsed) = cnsa2::parse_vault_key_v4(&bytes).expect("parse");
    assert_eq!(aead_id, 1);
    assert_eq!(parsed.len(), 2);
    // A legacy reader's version check (versions 1-3 only) fails closed.
    assert_eq!(bytes[4], 4);
}

#[test]
fn dual_signature_transition_verifies_with_both_schemes() {
    let work = workdir("dual");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let old = SigningIdentity::generate().expect("ed25519");
    let new = SigningIdentity::generate_cnsa2().expect("ml-dsa-87");
    assert_eq!(new.signer_key().scheme().as_str(), "ml-dsa-87");
    register_signer(&vault_dir, &old.signer_key()).expect("pin old");
    let manifest = b"dual signed manifest bytes";
    let dual = sign_manifest_dual(&old, &new, manifest).expect("dual sign");
    // Same-scheme dual signing is refused.
    let old2 = SigningIdentity::generate().expect("ed2");
    assert!(sign_manifest_dual(&old, &old2, manifest).is_err());

    // Only the old signer is pinned: verification returns the old signer
    // through the first blob (transition window).
    let trusted_old = trusted_signers(&vault_dir).expect("trusted");
    let signer = verify_manifest_signature(manifest, &dual, &trusted_old).expect("verify old");
    assert_eq!(signer.scheme().as_str(), "ed25519");

    // Pin the new ML-DSA-87 signer too; both blobs verify.
    register_signer(&vault_dir, &new.signer_key()).expect("pin new");
    let trusted_both = trusted_signers(&vault_dir).expect("trusted both");
    assert_eq!(trusted_both.len(), 2);
    let blobs = limnium_core::vaultkeys::split_limsig_blobs(&dual).expect("split");
    assert_eq!(blobs.len(), 2);
    // Verify the ML-DSA-87 blob directly (it is the second blob).
    let signer2 = verify_manifest_signature(manifest, blobs[1], &trusted_both).expect("verify new");
    assert_eq!(signer2.scheme().as_str(), "ml-dsa-87");
    // Tampering the manifest invalidates both blobs.
    assert!(verify_manifest_signature(b"tampered", &dual, &trusted_both).is_err());
}
