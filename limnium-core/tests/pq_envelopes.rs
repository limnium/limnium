//! Post-quantum envelopes (#218): hybrid X25519+ML-KEM-768 key wrap
//! (`MLKEM768-X25519`), mixed-reader vaults, `rotate --pq` version
//! rejection, ML-DSA-65 manifest signing with Ed25519 transition
//! verification, recovery shares, and the `signing.mldsa` config.

use std::path::{Path, PathBuf};

use limnium_core::vaultkeys::{
    hex_encode, parse_recipient_key, sign_manifest, trusted_signers, validate_signing_profile,
    verify_limsig, verify_manifest_signature, KeyState, RecipientAlgorithm, RecipientIdentity,
    RecipientKey, SignerKey, SignerScheme, SigningIdentity, VaultKeyStore, MASTER_KEY_LEN,
    MIXED_WRAP_ALGORITHM, PQ_WRAP_ALGORITHM, WRAP_ALGORITHM,
};
use limnium_core::{SnapshotOptions, Vault, VaultConfig};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnium-pq-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn rewrite_checksum(bytes: &mut [u8]) {
    let body_len = bytes.len() - 32;
    let checksum = limnifs_core::hash_section(&bytes[..body_len]);
    bytes[body_len..].copy_from_slice(&checksum);
}

fn source_file(work: &Path, name: &str, contents: &[u8]) -> PathBuf {
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join(name), contents).expect("write source");
    src
}

fn envelope_version(vault_dir: &Path) -> u8 {
    limnifs_core::vault_crypto::vault_key_envelope_version(vault_dir).expect("envelope version")
}

#[test]
fn hybrid_identity_round_trips_and_default_stays_x25519() {
    let work = workdir("identity");
    let pq = RecipientIdentity::generate_pq().expect("pq identity");
    assert_eq!(pq.algorithm(), RecipientAlgorithm::MlKem768X25519);
    assert!(pq.is_pq());
    assert_eq!(pq.public_key_hex().len(), 2432, "1216-byte hybrid ek");
    assert_eq!(pq.secret_bytes().len(), 32);
    assert_eq!(
        pq.document().algorithm,
        limnium_core::vaultkeys::IDENTITY_ALGORITHM_HYBRID
    );

    let path = work.join("alice-pq.id");
    pq.save(&path).expect("save pq identity");
    let loaded = RecipientIdentity::load(&path).expect("load pq identity");
    assert_eq!(loaded.algorithm(), RecipientAlgorithm::MlKem768X25519);
    assert_eq!(loaded.public_key(), pq.public_key());
    assert_eq!(loaded.secret_bytes(), pq.secret_bytes());

    // Key parsing accepts the prefixed and bare hybrid forms.
    let key = pq.public_key();
    assert_eq!(parse_recipient_key(&key.to_hex()).expect("bare"), key);
    assert_eq!(
        parse_recipient_key(&format!("mlkem768-x25519:{}", key.to_hex())).expect("prefixed"),
        key
    );

    // The default identity is still classical X25519 (unchanged).
    let classical = RecipientIdentity::generate().expect("x25519 identity");
    assert_eq!(classical.algorithm(), RecipientAlgorithm::X25519);
    assert!(!classical.is_pq());
    assert_eq!(classical.public_key_hex().len(), 64);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn hybrid_vault_round_trip_restores_through_hybrid_identity() {
    let work = workdir("hybrid-roundtrip");
    let vault_dir = work.join("vault");
    let src = source_file(&work, "doc.txt", b"hybrid envelope payload");
    drop(Vault::open(&vault_dir).expect("open vault"));
    let store = VaultKeyStore::new(&vault_dir);

    let alice = RecipientIdentity::generate_pq().expect("alice pq");
    let bob = RecipientIdentity::generate_pq().expect("bob pq");
    let init = store
        .init(&[alice.public_key(), bob.public_key()], 1_000)
        .expect("init hybrid vault");
    assert_eq!(init.generation, 1);
    assert_eq!(init.recipients.len(), 2);

    let bytes = std::fs::read(store.vault_key_path()).expect("vault.key");
    assert_eq!(&bytes[..4], b"LVKE");
    assert_eq!(bytes[4], 2, "hybrid vault.key is envelope version 2");
    assert_eq!(
        bytes.len(),
        limnifs_core::vault_crypto::envelope_file_size_hybrid(2)
    );
    let state = store.state().expect("state").expect("key state");
    assert_eq!(state.key_wrap, PQ_WRAP_ALGORITHM);

    let a = store.unwrap(&alice).expect("unwrap alice");
    let b = store.unwrap(&bob).expect("unwrap bob");
    assert_eq!(a.master_key.len(), MASTER_KEY_LEN);
    assert_eq!(a.master_key, b.master_key);
    assert_eq!(a.recipient, alice.public_key_hex());
    assert_eq!(store.load_vault_key(&alice).expect("load").aead_id(), 0x01);

    // A non-recipient hybrid identity cannot unwrap.
    let carol = RecipientIdentity::generate_pq().expect("carol pq");
    assert!(store.unwrap(&carol).is_err());

    // Listing reports the hybrid algorithm and envelope version.
    let listing = store.list().expect("list");
    assert_eq!(listing.envelope_version, Some(2));
    assert_eq!(listing.key_wrap.as_deref(), Some(PQ_WRAP_ALGORITHM));
    assert_eq!(listing.recipients.len(), 2);
    for recipient in &listing.recipients {
        assert_eq!(recipient.algorithm, "mlkem768-x25519");
        assert_eq!(recipient.wrap_algorithm, PQ_WRAP_ALGORITHM);
    }

    // Encrypted snapshot + restore through the hybrid identity.
    let mut vault = Vault::open(&vault_dir).expect("reopen");
    vault.unlock_with_identity(&alice).expect("hybrid unlock");
    let entry = vault
        .snapshot(&src, "pq", &SnapshotOptions::default())
        .expect("snapshot");
    drop(vault);
    let mut vault = Vault::open(&vault_dir).expect("reopen restore");
    vault.unlock_with_identity(&bob).expect("bob unlock");
    let dest = work.join("restored");
    vault
        .restore(entry.seq, None, &dest, false)
        .expect("restore");
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        b"hybrid envelope payload"
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn rotate_pq_rewraps_every_recipient_and_rejects_classical_readers() {
    let work = workdir("rotate-pq");
    let vault_dir = work.join("vault");
    let src = source_file(&work, "doc.txt", b"rotate pq payload");
    drop(Vault::open(&vault_dir).expect("open vault"));
    let store = VaultKeyStore::new(&vault_dir);

    let alice_x = RecipientIdentity::generate().expect("alice x25519");
    let bob_x = RecipientIdentity::generate().expect("bob x25519");
    store
        .init(&[alice_x.public_key(), bob_x.public_key()], 1_000)
        .expect("init v1");
    let master = store.unwrap(&alice_x).expect("v1 unwrap").master_key;
    assert_eq!(envelope_version(&vault_dir), 1);

    // Seal a snapshot under the v1 master so rotation must preserve it.
    let mut vault = Vault::open(&vault_dir).expect("open sealed");
    vault.unlock_with_identity(&alice_x).expect("unlock v1");
    let entry = vault
        .snapshot(&src, "v1", &SnapshotOptions::default())
        .expect("snapshot");
    drop(vault);

    let alice_pq = RecipientIdentity::generate_pq().expect("alice pq");
    let bob_pq = RecipientIdentity::generate_pq().expect("bob pq");

    // A classical-only vault with no hybrid recipients requires explicit
    // hybrid recipient keys.
    let err = store
        .rotate_pq(&alice_x, &[], 2_000)
        .expect_err("classical-only vault cannot infer hybrid recipients");
    assert!(err.to_string().contains("hybrid recipients"), "{err}");
    // Passing an X25519 key to --pq is refused.
    let err = store
        .rotate_pq(&alice_x, &[alice_x.public_key()], 2_000)
        .expect_err("x25519 recipient rejected");
    assert!(err.to_string().contains("mlkem768-x25519"), "{err}");
    // A non-recipient cannot authorize the rotation.
    let rogue = RecipientIdentity::generate_pq().expect("rogue");
    assert!(store
        .rotate_pq(&rogue, &[alice_pq.public_key()], 2_000)
        .is_err());

    let report = store
        .rotate_pq(
            &alice_x,
            &[alice_pq.public_key(), bob_pq.public_key()],
            2_000,
        )
        .expect("rotate to hybrid");
    assert_eq!(report.generation, 2);
    assert_eq!(report.recipients.len(), 2);
    assert!(report.bytes_written < 1_048_576);

    // The rotated vault.key is version 2 and wraps the same master key.
    assert_eq!(envelope_version(&vault_dir), 2);
    assert_eq!(
        std::fs::metadata(store.vault_key_path())
            .expect("vault.key")
            .len() as usize,
        limnifs_core::vault_crypto::envelope_file_size_hybrid(2)
    );
    let state = store.state().expect("state").expect("key state");
    assert_eq!(state.key_wrap, PQ_WRAP_ALGORITHM);
    assert_eq!(state.generation, 2);
    assert_eq!(
        store.unwrap(&alice_pq).expect("pq unwrap").master_key,
        master
    );
    assert_eq!(store.unwrap(&bob_pq).expect("pq unwrap").master_key, master);

    // Old X25519 identities fail cleanly with a version error, both
    // through the product path and the engine's classical loader (the
    // behavior an old reader sees).
    let err = store.unwrap(&alice_x).expect_err("old reader fails");
    assert!(err.to_string().contains("version 2"), "{err}");
    assert!(err.to_string().contains("hybrid"), "{err}");
    let err = store.load_vault_key(&alice_x).expect_err("old load fails");
    assert!(err.to_string().contains("version 2"), "{err}");
    let classic = limnifs_core::key_wrap::KeyPair::from_secret_bytes(alice_x.secret_bytes());
    let err = limnifs_core::vault_crypto::load_vault_key_with_identity(&vault_dir, &classic)
        .expect_err("classical engine loader rejects version 2");
    assert!(err.to_string().contains("version 2"), "{err}");
    assert!(
        matches!(err, limnifs_core::CoreError::UnsupportedFeature { .. }),
        "{err:?}"
    );

    // Scanning/list output is still readable by hybrid identities.
    let listing = store.list().expect("list rotated");
    assert_eq!(listing.envelope_version, Some(2));
    assert_eq!(listing.recipients.len(), 2);

    // Rewrap on the hybrid vault stays version 2 and preserves the master.
    let rewrapped = store.rewrap(&alice_pq, 3_000).expect("rewrap hybrid");
    assert_eq!(rewrapped.generation, 3);
    assert_eq!(envelope_version(&vault_dir), 2);
    assert_eq!(store.unwrap(&bob_pq).expect("unwrap").master_key, master);
    assert!(store.rewrap(&alice_x, 3_000).is_err());

    // Adding/removing hybrid recipients keeps the v2 format.
    let carol_pq = RecipientIdentity::generate_pq().expect("carol pq");
    let added = store
        .add_recipient(&carol_pq.public_key(), Some(&alice_pq), 3_500)
        .expect("add hybrid");
    assert_eq!(added.recipients.len(), 3);
    assert_eq!(envelope_version(&vault_dir), 2);
    let removed = store
        .remove_recipient(&carol_pq.public_key(), &alice_pq, 4_000)
        .expect("remove hybrid");
    assert_eq!(removed.generation, 4);
    assert_eq!(envelope_version(&vault_dir), 2);

    // The snapshot sealed before rotation restores through the hybrid
    // identity (the master key was preserved).
    let mut vault = Vault::open(&vault_dir).expect("reopen pq");
    vault.unlock_with_identity(&alice_pq).expect("pq unlock");
    let dest = work.join("restored");
    vault
        .restore(entry.seq, None, &dest, false)
        .expect("restore");
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        b"rotate pq payload"
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn mixed_reader_vault_supports_x25519_and_pq_recipients() {
    let work = workdir("mixed");
    let vault_dir = work.join("vault");
    let src = source_file(&work, "doc.txt", b"mixed reader payload");
    drop(Vault::open(&vault_dir).expect("open vault"));
    let store = VaultKeyStore::new(&vault_dir);

    let alice_x = RecipientIdentity::generate().expect("alice x25519");
    let bob_pq = RecipientIdentity::generate_pq().expect("bob pq");
    let carol_x = RecipientIdentity::generate().expect("carol x25519");
    store.init(&[alice_x.public_key()], 1_000).expect("init v1");
    let master = store.unwrap(&alice_x).expect("v1 unwrap").master_key;
    assert_eq!(envelope_version(&vault_dir), 1);

    // Adding a hybrid recipient upgrades the file to the mixed v3 layout.
    let added = store
        .add_recipient(&bob_pq.public_key(), Some(&alice_x), 2_000)
        .expect("add pq recipient");
    assert_eq!(added.recipients.len(), 2);
    assert_eq!(envelope_version(&vault_dir), 3);
    let state = store.state().expect("state").expect("key state");
    assert_eq!(state.key_wrap, MIXED_WRAP_ALGORITHM);

    // Both readers unwrap the same master key through their own path.
    assert_eq!(
        store.unwrap(&alice_x).expect("x25519 unwrap").master_key,
        master
    );
    assert_eq!(store.unwrap(&bob_pq).expect("pq unwrap").master_key, master);
    assert_eq!(
        store.load_vault_key(&alice_x).expect("x load").aead_id(),
        0x01
    );
    assert_eq!(
        store.load_vault_key(&bob_pq).expect("pq load").aead_id(),
        0x01
    );

    let listing = store.list().expect("list mixed");
    assert_eq!(listing.envelope_version, Some(3));
    let mut algorithms: Vec<String> = listing
        .recipients
        .iter()
        .map(|recipient| recipient.algorithm.clone())
        .collect();
    algorithms.sort();
    assert_eq!(algorithms, vec!["mlkem768-x25519", "x25519"]);

    // The mixed vault works end-to-end for both identities.
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault.unlock_with_identity(&alice_x).expect("x unlock");
    let entry = vault
        .snapshot(&src, "mixed", &SnapshotOptions::default())
        .expect("snapshot");
    drop(vault);
    let mut vault = Vault::open(&vault_dir).expect("reopen");
    vault.unlock_with_identity(&bob_pq).expect("pq unlock");
    let dest = work.join("restored-pq");
    vault
        .restore(entry.seq, None, &dest, false)
        .expect("pq restore");
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        b"mixed reader payload"
    );
    drop(vault);

    // Removing the classical recipient leaves an all-hybrid v2 file.
    let removed = store
        .remove_recipient(&alice_x.public_key(), &bob_pq, 3_000)
        .expect("remove x25519");
    assert_eq!(removed.generation, 2);
    assert_eq!(envelope_version(&vault_dir), 2);
    let err = store.unwrap(&alice_x).expect_err("removed x25519 fails");
    assert!(err.to_string().contains("version 2"), "{err}");
    assert_eq!(
        store.unwrap(&bob_pq).expect("pq still works").master_key,
        master
    );

    // Adding a classical recipient back produces mixed v3 again.
    let added = store
        .add_recipient(&carol_x.public_key(), Some(&bob_pq), 4_000)
        .expect("add x25519 to v2");
    assert_eq!(added.recipients.len(), 2);
    assert_eq!(envelope_version(&vault_dir), 3);
    assert_eq!(
        store.unwrap(&carol_x).expect("carol unwrap").master_key,
        master
    );
    assert_eq!(
        store.unwrap(&bob_pq).expect("bob unwrap").master_key,
        master
    );

    // Removing the hybrid recipient from the mix goes back to v1.
    let removed = store
        .remove_recipient(&bob_pq.public_key(), &carol_x, 5_000)
        .expect("remove pq");
    assert_eq!(removed.generation, 3);
    assert_eq!(envelope_version(&vault_dir), 1);
    assert_eq!(
        std::fs::metadata(store.vault_key_path())
            .expect("vault.key")
            .len() as usize,
        limnifs_core::vault_crypto::envelope_file_size(1)
    );
    assert_eq!(
        store.unwrap(&carol_x).expect("carol unwrap").master_key,
        master
    );
    let _ = std::fs::remove_dir_all(&work);
}

const HEADER: usize = 10;
const EK: usize = 1216;
const KEM_CT: usize = 1120;

#[test]
fn tampered_hybrid_envelopes_fail_closed() {
    let work = workdir("tamper");
    let vault_dir = work.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open vault");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate_pq().expect("alice pq");
    store.init(&[alice.public_key()], 1_000).expect("init v2");

    let path = store.vault_key_path();
    let good = std::fs::read(&path).expect("vault.key");
    // v2 record layout after the 10-byte header:
    // ek(1216) || kem_ct(1120) || len(4) || wrapped(48), then checksum.

    // Flip a byte in the wrapped master-key ciphertext and rewrite the
    // file checksum: the hybrid AEAD tag must still reject it.
    let mut tampered = good.clone();
    tampered[HEADER + EK + KEM_CT + 4 + 3] ^= 0xFF;
    rewrite_checksum(&mut tampered);
    std::fs::write(&path, &tampered).expect("write tampered wrapped key");
    let err = store.unwrap(&alice).expect_err("tampered wrapped key");
    assert!(err.to_string().contains("unwrap failed"), "{err}");
    assert!(store.load_vault_key(&alice).is_err());

    // Flip a byte in the ML-KEM ciphertext half.
    let mut tampered = good.clone();
    tampered[HEADER + EK + 10] ^= 0xFF;
    rewrite_checksum(&mut tampered);
    std::fs::write(&path, &tampered).expect("write tampered kem ciphertext");
    let err = store.unwrap(&alice).expect_err("tampered kem ciphertext");
    assert!(err.to_string().contains("unwrap failed"), "{err}");

    // Flip a byte in the X25519 ephemeral half of the KEM ciphertext.
    let mut tampered = good.clone();
    tampered[HEADER + EK + KEM_CT - 1] ^= 0xFF;
    rewrite_checksum(&mut tampered);
    std::fs::write(&path, &tampered).expect("write tampered ephemeral");
    assert!(store.unwrap(&alice).is_err());

    // A single flipped byte anywhere still fails the file checksum
    // before any unwrap is attempted.
    let mut flipped = good.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0xFF;
    std::fs::write(&path, &flipped).expect("write checksum tamper");
    let err = store.unwrap(&alice).expect_err("checksum mismatch");
    assert!(err.to_string().contains("checksum"), "{err}");

    // Restoring the original bytes makes the vault readable again.
    std::fs::write(&path, &good).expect("restore envelope");
    assert!(store.unwrap(&alice).is_ok());
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn unknown_versions_and_downgrade_attempts_fail_closed() {
    let work = workdir("versions");
    let vault_dir = work.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open vault");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate_pq().expect("alice pq");
    store.init(&[alice.public_key()], 1_000).expect("init v2");
    let path = store.vault_key_path();
    let good = std::fs::read(&path).expect("vault.key");

    // Unknown future envelope version -> clean unsupported version error.
    let mut future = good.clone();
    future[4] = 9;
    rewrite_checksum(&mut future);
    std::fs::write(&path, &future).expect("write future version");
    let err = store.unwrap(&alice).expect_err("unknown version");
    assert!(
        err.to_string().contains("unsupported envelope version 9"),
        "{err}"
    );
    assert!(store.list().is_err());
    assert!(store.load_vault_key(&alice).is_err());

    // Relabeling the v2 hybrid file as v1 (downgrade attack) does not
    // parse as a valid v1 file: clean corruption error, never a panic.
    let mut downgraded = good.clone();
    downgraded[4] = 1;
    rewrite_checksum(&mut downgraded);
    std::fs::write(&path, &downgraded).expect("write downgraded version");
    assert!(store.unwrap(&alice).is_err());
    assert!(store.list().is_err());

    // And a v1 X25519 file relabeled as v2 is rejected cleanly too.
    std::fs::write(&path, &good).expect("restore");
    let bob = RecipientIdentity::generate().expect("bob x25519");
    let v1_dir = work.join("v1-vault");
    std::fs::create_dir_all(&v1_dir).expect("v1 dir");
    let v1_store = VaultKeyStore::new(&v1_dir);
    v1_store.init(&[bob.public_key()], 1_000).expect("init v1");
    let v1_path = v1_store.vault_key_path();
    let mut relabeled = std::fs::read(&v1_path).expect("v1 vault.key");
    relabeled[4] = 2;
    rewrite_checksum(&mut relabeled);
    std::fs::write(&v1_path, &relabeled).expect("write relabeled");
    assert!(v1_store.unwrap(&bob).is_err());
    assert!(v1_store.list().is_err());

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn recovery_shares_work_for_hybrid_vaults() {
    let work = workdir("recovery");
    let vault_dir = work.join("vault");
    let src = source_file(&work, "doc.txt", b"pq recovery payload");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault.checkpoint().expect("checkpoint");
    let store = VaultKeyStore::new(&vault_dir);

    let alice = RecipientIdentity::generate_pq().expect("alice pq");
    store.init(&[alice.public_key()], 1_000).expect("init v2");
    let master = store.unwrap(&alice).expect("unwrap").master_key;
    vault.unlock_with_identity(&alice).expect("unlock");
    let entry = vault
        .snapshot(&src, "pq", &SnapshotOptions::default())
        .expect("snapshot");
    drop(vault);

    // Split shares with the hybrid identity, recover to a new classical
    // identity: the mixed v3 file keeps the hybrid recipient and adds
    // the X25519 recipient.
    let shares = store
        .split_recovery_shares(&alice, 2, 3)
        .expect("split")
        .shares;
    let rescued_x = RecipientIdentity::generate().expect("rescued x25519");
    let report = store
        .recover_with_shares(
            &[shares[0].clone(), shares[2].clone()],
            &rescued_x.public_key(),
            2_000,
        )
        .expect("recover with x25519");
    assert_eq!(report.shares_used, 2);
    assert_eq!(report.recipients.len(), 2);
    assert_eq!(report.generation, 1);
    let state = store.state().expect("state").expect("key state");
    assert_eq!(state.key_wrap, MIXED_WRAP_ALGORITHM);
    assert_eq!(
        store.unwrap(&rescued_x).expect("x unwrap").master_key,
        master
    );
    assert_eq!(store.unwrap(&alice).expect("pq unwrap").master_key, master);

    // The recovered identity restores the pre-recovery snapshot.
    let mut vault = Vault::open(&vault_dir).expect("reopen");
    vault
        .unlock_with_identity(&rescued_x)
        .expect("rescued unlock");
    let dest = work.join("restored");
    vault
        .restore(entry.seq, None, &dest, false)
        .expect("restore");
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        b"pq recovery payload"
    );
    drop(vault);

    // Recovering to a new hybrid identity keeps an all-hybrid v2 file.
    let rescued_pq = RecipientIdentity::generate_pq().expect("rescued pq");
    let report = store
        .recover_with_shares(
            &[shares[1].clone(), shares[2].clone()],
            &rescued_pq.public_key(),
            3_000,
        )
        .expect("recover with hybrid");
    assert_eq!(report.recipients.len(), 3);
    assert_eq!(envelope_version(&vault_dir), 3);
    assert_eq!(
        store.unwrap(&rescued_pq).expect("pq unwrap").master_key,
        master
    );

    // The recovery plan reports the recipients and mixed wrap name.
    let plan = limnium_core::recovery::plan_recovery(&vault_dir).expect("recovery plan");
    assert!(plan.keys.encrypted);
    assert_eq!(plan.keys.key_wrap.as_deref(), Some(MIXED_WRAP_ALGORITHM));
    assert_eq!(plan.keys.recipients.len(), 3);
    assert_eq!(
        plan.keys
            .recipients
            .iter()
            .filter(|recipient| recipient.wrap_algorithm == PQ_WRAP_ALGORITHM)
            .count(),
        2
    );
    assert_eq!(
        plan.keys
            .recipients
            .iter()
            .filter(|recipient| recipient.wrap_algorithm == WRAP_ALGORITHM)
            .count(),
        1
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)]
fn ml_dsa_manifest_profile_signs_and_verifies_with_ed25519_transition() {
    let work = workdir("mldsa");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"manifest profile").expect("doc");

    let ed = SigningIdentity::generate().expect("ed25519 signer");
    let pq = SigningIdentity::generate_pq().expect("ml-dsa-65 signer");
    assert_eq!(ed.scheme(), SignerScheme::Ed25519);
    assert!(!ed.is_pq());
    assert_eq!(pq.scheme(), SignerScheme::MlDsa65);
    assert!(pq.is_pq());
    assert_eq!(pq.public_key_bytes().len(), 1952);
    assert_eq!(pq.public_key_hex().len(), 3904);

    // ML-DSA identity PEM round-trips with the scheme-tagged label.
    let pq_path = work.join("signer-mldsa.pem");
    pq.save_pem(&pq_path).expect("save mldsa pem");
    let pem = std::fs::read_to_string(&pq_path).expect("pem");
    assert!(
        pem.contains("-----BEGIN ML-DSA-65 PRIVATE KEY-----"),
        "{pem}"
    );
    let loaded = SigningIdentity::load(&pq_path).expect("load mldsa pem");
    assert_eq!(loaded.scheme(), SignerScheme::MlDsa65);
    assert_eq!(loaded.signer_key(), pq.signer_key());
    assert!(loaded.seed_bytes().is_none());

    // Opt-in policy: default Ed25519; ML-DSA only with the profile.
    assert!(validate_signing_profile(&ed, false).is_ok());
    assert!(validate_signing_profile(&pq, true).is_ok());
    let err = validate_signing_profile(&pq, false).expect_err("opt-in required");
    assert!(err.to_string().contains("signing.mldsa"), "{err}");
    let err = validate_signing_profile(&ed, true).expect_err("needs mldsa key");
    assert!(err.to_string().contains("--ml-dsa"), "{err}");

    // Sign a snapshot with Ed25519, then another with ML-DSA-65.
    let mut vault = Vault::open(&vault_dir).expect("open");
    let opts = SnapshotOptions {
        signing: Some(ed.clone()),
        ..SnapshotOptions::default()
    };
    let ed_entry = vault.snapshot(&src, "ed", &opts).expect("ed snapshot");
    let pq_opts = SnapshotOptions {
        signing: Some(pq.clone()),
        ..SnapshotOptions::default()
    };
    let pq_entry = vault
        .snapshot(&src, "mldsa", &pq_opts)
        .expect("mldsa snapshot");

    let snapshots = vault_dir.join("snapshots");
    let ed_sig =
        std::fs::read(snapshots.join(ed_entry.signature.as_deref().expect("sig"))).expect("ed sig");
    assert_eq!(
        ed_sig.len(),
        limnifs_core::signing::LIMSIG_LEN,
        "legacy v1 Ed25519 sidecar"
    );
    assert_eq!(ed_sig[4], 1);
    let pq_sig_name = pq_entry.signature.as_deref().expect("pq sig");
    let pq_sig = std::fs::read(snapshots.join(pq_sig_name)).expect("pq sig");
    assert_eq!(&pq_sig[..4], b"LMSG");
    assert_eq!(pq_sig[4], 2, "scheme-tagged v2 limsig");
    assert_eq!(pq_sig[5], 2, "ML-DSA-65 scheme id");
    assert_eq!(
        pq_sig.len(),
        limnifs_core::signing::ManifestSignature::limsig_v2_len(
            limnifs_core::signing::SignScheme::MlDsa65
        )
    );

    // Both schemes stay pinned in keys/signers.json.
    let trusted = trusted_signers(&vault_dir).expect("trusted");
    assert!(trusted.contains(&ed.signer_key()), "ed signer pinned");
    assert!(trusted.contains(&pq.signer_key()), "mldsa signer pinned");
    let signers_doc: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault_dir.join("keys/signers.json")).expect("signers"),
    )
    .expect("json");
    let entries = signers_doc["signers"].as_array().expect("signers array");
    assert!(entries.iter().any(|entry| entry
        .as_str()
        .is_some_and(|text| text.starts_with("ml-dsa-65:"))));
    assert!(entries.iter().any(|entry| entry
        .as_str()
        .is_some_and(|text| text == ed.public_key_hex())));

    // Older Ed25519 manifests still verify after the ML-DSA profile is
    // used, and the new ML-DSA manifest verifies too.
    for entry in [&ed_entry, &pq_entry] {
        let outcome = vault.verify(Some(entry.seq), None).expect("verify");
        assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
        let manifest = vault.manifest_bytes(entry.seq).expect("verified manifest");
        assert_ne!(manifest.len(), 0, "verified manifest bytes");
        let dest = work.join(format!("restore-{}", entry.seq));
        vault
            .restore(entry.seq, None, &dest, false)
            .expect("restore signed");
        assert_eq!(
            std::fs::read(dest.join("doc.txt")).expect("restored"),
            b"manifest profile"
        );
    }

    // Signature verification accepts both schemes and enforces pinning.
    let ed_manifest = vault.manifest_bytes(ed_entry.seq).expect("ed manifest");
    let ed_bundle = sign_manifest(&ed, &ed_manifest).expect("ed sign");
    let verified_ed = verify_manifest_signature(&ed_manifest, &ed_bundle.to_limsig(), &trusted)
        .expect("ed verifies");
    assert_eq!(verified_ed.scheme(), SignerScheme::Ed25519);
    let pq_manifest = vault.manifest_bytes(pq_entry.seq).expect("pq manifest");
    let pq_bundle = sign_manifest(&pq, &pq_manifest).expect("pq sign");
    let pq_bytes = pq_bundle.to_limsig();
    let verified_pq =
        verify_manifest_signature(&pq_manifest, &pq_bytes, &trusted).expect("pq verifies");
    assert_eq!(verified_pq.scheme(), SignerScheme::MlDsa65);
    assert_eq!(verified_pq.public_key_hex(), pq.public_key_hex());
    assert_eq!(
        verify_limsig(&pq_bytes).expect("limsig verifies").scheme,
        limnifs_core::signing::SignScheme::MlDsa65
    );
    // An Ed25519 trust list alone does not trust the ML-DSA signer.
    let err = verify_manifest_signature(&pq_manifest, &pq_bytes, &[ed.signer_key()])
        .expect_err("untrusted mldsa");
    assert!(err.to_string().contains("untrusted"), "{err}");

    // Tampering the ML-DSA manifest fails verification.
    let manifest_path = snapshots.join(&pq_entry.manifest);
    let original = std::fs::read(&manifest_path).expect("manifest");
    let mut tampered = original.clone();
    tampered[0] ^= 0xFF;
    std::fs::write(&manifest_path, &tampered).expect("tamper");
    let err = vault
        .verify(Some(pq_entry.seq), None)
        .expect_err("tamper fails");
    assert!(err.to_string().contains("signature"), "{err}");
    std::fs::write(&manifest_path, &original).expect("restore manifest");
    vault
        .verify(Some(pq_entry.seq), None)
        .expect("verify after restore");

    // An untrusted ML-DSA signer is rejected.
    let rogue = SigningIdentity::generate_pq().expect("rogue mldsa");
    let rogue_bundle = sign_manifest(&rogue, &pq_manifest).expect("rogue sign");
    let err = verify_manifest_signature(&pq_manifest, &rogue_bundle.to_limsig(), &trusted)
        .expect_err("rogue untrusted");
    assert!(err.to_string().contains("untrusted"), "{err}");

    // A legacy signers.json with bare Ed25519 hex entries still loads.
    let legacy_dir = work.join("legacy-signers");
    std::fs::create_dir_all(legacy_dir.join("keys")).expect("keys");
    std::fs::write(
        legacy_dir.join("keys/signers.json"),
        format!(
            "{{\"version\": 1, \"signers\": [\"{}\"]}}",
            ed.public_key_hex()
        ),
    )
    .expect("legacy signers");
    let legacy = trusted_signers(&legacy_dir).expect("legacy trusted");
    assert_eq!(
        legacy,
        vec![SignerKey::parse_wire(&ed.public_key_hex()).expect("parse")]
    );
    assert_eq!(legacy[0].scheme(), SignerScheme::Ed25519);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn vault_config_signing_mldsa_parses_both_forms() {
    let default = VaultConfig::default();
    assert!(!default.signing.mldsa);
    let rendered = default.render();
    assert!(rendered.contains("mldsa = false"), "{rendered}");
    assert_eq!(VaultConfig::parse(&rendered).expect("roundtrip"), default);

    let dotted = VaultConfig::parse("signing.mldsa = true\n").expect("dotted form");
    assert!(dotted.signing.mldsa);
    let section = VaultConfig::parse("[signing]\nmldsa = true\n").expect("section form");
    assert!(section.signing.mldsa);
    let off = VaultConfig::parse("[signing]\nmldsa = false\n").expect("explicit false");
    assert!(!off.signing.mldsa);
    let err = VaultConfig::parse("[signing]\nmldsa = yes\n").expect_err("invalid bool");
    assert!(err.to_string().contains("true` or `false"), "{err}");

    let enabled = VaultConfig {
        signing: limnium_core::SigningConfig { mldsa: true },
        ..VaultConfig::default()
    };
    assert_eq!(
        VaultConfig::parse(&enabled.render()).expect("render"),
        enabled
    );
}

// Compile-time sanity that the public state/report types remain
// constructible by external callers (the test harness constructs a
// KeyState for legacy fixtures).
#[test]
fn key_state_type_is_still_public() {
    let state = KeyState {
        version: limnium_core::vaultkeys::KEY_SCHEMA_VERSION,
        aead: limnium_core::vaultkeys::AEAD_ALGORITHM.to_string(),
        key_wrap: WRAP_ALGORITHM.to_string(),
        generation: 1,
        created_ms: 1,
        updated_ms: 1,
        metadata_sealed: false,
        per_drop_keys: false,
        custody: None,
        custody_policy: None,
        external_signer: None,
        crypto_profile: None,
    };
    assert_eq!(state.generation, 1);
    // Accept both bare and prefixed classical keys.
    let x = [7u8; 32];
    let rec = RecipientKey::X25519(x);
    assert_eq!(rec.x25519_bytes(), Some(x));
    assert_eq!(parse_recipient_key(&hex_encode(&x)).expect("x"), rec);
}
