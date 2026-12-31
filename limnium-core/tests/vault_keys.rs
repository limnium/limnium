//! Product-side vault key model (#5): recipient envelopes, cheap
//! rotation, manifest signing, and unencrypted-vault compatibility.

use std::path::{Path, PathBuf};

use limnium_core::vaultkeys::{
    parse_public_key, parse_recipient_key, parse_threshold_share, recover_threshold_key,
    split_threshold_shares, trusted_signers, RecipientIdentity, SigningIdentity, VaultKeyStore,
    MASTER_KEY_LEN, WRAP_ALGORITHM,
};
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnium-keys-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn keys_text(vault_dir: &Path) -> String {
    let mut text = String::new();
    for entry in std::fs::read_dir(vault_dir.join("keys")).expect("keys dir") {
        let entry = entry.expect("entry");
        if entry.file_type().expect("file type").is_file() {
            text.push_str(&String::from_utf8_lossy(
                &std::fs::read(entry.path()).expect("read key file"),
            ));
        }
    }
    text
}

fn snapshot_files(vault_dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out: Vec<(PathBuf, Vec<u8>)> = std::fs::read_dir(vault_dir)
        .expect("vault dir")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_type().is_ok_and(|t| t.is_file())
                && entry.path().extension().is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("bin") || ext.eq_ignore_ascii_case("slab")
                })
        })
        .map(|entry| {
            (
                entry.path(),
                std::fs::read(entry.path()).expect("read slab"),
            )
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn init_wraps_master_key_to_recipients_and_never_writes_plaintext() {
    let work = workdir("init");
    let vault_dir = work.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open vault");
    let store = VaultKeyStore::new(&vault_dir);

    let alice = RecipientIdentity::generate().expect("alice");
    let bob = RecipientIdentity::generate().expect("bob");
    let report = store
        .init(&[alice.public_key(), bob.public_key()], 1_000)
        .expect("init");
    assert_eq!(report.generation, 1);
    assert_eq!(report.recipients.len(), 2);
    assert_ne!(report.bytes_written, 0);

    let a = store.unwrap(&alice).expect("unwrap alice");
    let b = store.unwrap(&bob).expect("unwrap bob");
    assert_eq!(a.master_key.len(), MASTER_KEY_LEN);
    assert_eq!(a.master_key, b.master_key);
    assert_eq!(a.generation, 1);
    assert_eq!(a.recipient, alice.public_key_hex());

    let carol = RecipientIdentity::generate().expect("carol");
    assert!(store.unwrap(&carol).is_err(), "non-recipient cannot unwrap");

    // Engine envelope file carries one HPKE envelope per recipient and
    // no JSON per-recipient files remain.
    let vault_key_path = store.vault_key_path();
    let envelope_bytes = std::fs::read(&vault_key_path).expect("vault.key");
    assert_eq!(&envelope_bytes[..4], b"LVKE");
    assert_eq!(
        envelope_bytes.len(),
        limnifs_core::vault_crypto::envelope_file_size(2)
    );
    assert!(!store.envelope_path(&alice.public_key()).exists());

    // Never the plaintext master key or recipient secret in the vault.
    let text = keys_text(&vault_dir);
    assert!(!text.contains(&a.master_key_hex()), "master key leaked");
    let secret_hex = limnium_core::vaultkeys::hex_encode(&alice.secret_bytes());
    assert!(!text.contains(&secret_hex), "recipient secret leaked");

    let state = store.state().expect("state").expect("key state");
    assert_eq!(state.aead, "xchacha20-poly1305");
    assert_eq!(state.key_wrap, WRAP_ALGORITHM);
    assert_eq!(state.created_ms, 1_000);

    // Second init refuses to clobber existing key state.
    assert!(store.init(&[bob.public_key()], 2_000).is_err());
}

#[test]
fn add_recipient_shares_master_and_upgrades_unencrypted_vault() {
    let work = workdir("add");
    let vault_dir = work.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open vault");
    let store = VaultKeyStore::new(&vault_dir);

    let alice = RecipientIdentity::generate().expect("alice");
    let bob = RecipientIdentity::generate().expect("bob");
    let carol = RecipientIdentity::generate().expect("carol");

    // Adding to an unencrypted vault initializes fresh key state.
    let first = store
        .add_recipient(&alice.public_key(), None, 1_000)
        .expect("init via add");
    assert!(first.initialized);
    assert_eq!(first.generation, 1);
    let master = store.unwrap(&alice).expect("unwrap alice").master_key;

    // Adding to an encrypted vault requires an existing identity.
    assert!(store.add_recipient(&bob.public_key(), None, 2_000).is_err());
    // A non-recipient identity cannot authorize adding a recipient.
    assert!(store
        .add_recipient(&bob.public_key(), Some(&carol), 2_000)
        .is_err());
    let added = store
        .add_recipient(&bob.public_key(), Some(&alice), 2_000)
        .expect("add bob");
    assert!(!added.initialized);
    assert_eq!(added.generation, 1);
    assert_eq!(added.recipients.len(), 2);
    // Same master key wrapped to the new recipient.
    assert_eq!(store.unwrap(&bob).expect("unwrap bob").master_key, master);
    assert_eq!(
        store.unwrap(&alice).expect("unwrap alice").master_key,
        master
    );

    // Duplicate recipient is rejected.
    assert!(store
        .add_recipient(&bob.public_key(), Some(&alice), 3_000)
        .is_err());
    // Bob can authorize adding Carol too.
    let third = store
        .add_recipient(&carol.public_key(), Some(&bob), 3_000)
        .expect("add carol");
    assert_eq!(third.recipients.len(), 3);
    assert_eq!(
        store.unwrap(&carol).expect("unwrap carol").master_key,
        master
    );
}

#[test]
fn rewrap_and_remove_rotate_master_and_strand_removed_recipient() {
    let work = workdir("rotate");
    let vault_dir = work.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open vault");
    let store = VaultKeyStore::new(&vault_dir);

    let alice = RecipientIdentity::generate().expect("alice");
    let bob = RecipientIdentity::generate().expect("bob");
    let carol = RecipientIdentity::generate().expect("carol");
    store
        .init(&[alice.public_key(), bob.public_key()], 1_000)
        .expect("init");
    let master_v1 = store.unwrap(&alice).expect("unwrap").master_key;

    let rewrapped = store.rewrap(&alice, 2_000).expect("rewrap");
    assert_eq!(rewrapped.generation, 2);
    assert_eq!(rewrapped.recipients.len(), 2);
    let master_v2 = store.unwrap(&bob).expect("bob after rewrap").master_key;
    assert_eq!(
        master_v2, master_v1,
        "rewrap preserves the master key so sealed slabs stay readable"
    );
    assert_eq!(
        store.unwrap(&alice).expect("alice after").master_key,
        master_v1
    );
    assert!(
        store.rewrap(&carol, 3_000).is_err(),
        "non-recipient cannot rotate"
    );

    let removed = store
        .remove_recipient(&bob.public_key(), &alice, 4_000)
        .expect("remove bob");
    assert_eq!(removed.generation, 3);
    assert_eq!(removed.recipients, vec![alice.public_key_hex()]);
    assert_eq!(
        removed.removed.as_deref(),
        Some(bob.public_key_hex().as_str())
    );
    let master_v3 = store.unwrap(&alice).expect("alice after remove").master_key;
    assert_eq!(master_v3, master_v2);
    assert!(
        store.unwrap(&bob).is_err(),
        "removed recipient must not unwrap"
    );
    assert_eq!(
        std::fs::metadata(store.vault_key_path())
            .expect("vault.key")
            .len() as usize,
        limnifs_core::vault_crypto::envelope_file_size(1),
        "removed recipient's envelope is gone from vault.key"
    );
    assert!(store.vault_key_path().exists());

    // Removing the last recipient is refused.
    assert!(store
        .remove_recipient(&alice.public_key(), &alice, 5_000)
        .is_err());
    // Removing an absent recipient fails.
    assert!(store
        .remove_recipient(&bob.public_key(), &alice, 5_000)
        .is_err());

    // Bob can be re-added by Alice and unwraps the current master.
    let readded = store
        .add_recipient(&bob.public_key(), Some(&alice), 6_000)
        .expect("re-add bob");
    assert_eq!(readded.generation, 3);
    assert_eq!(
        store.unwrap(&bob).expect("bob re-added").master_key,
        master_v3
    );

    let listing = store.list().expect("list");
    assert!(listing.enabled);
    assert_eq!(listing.generation, Some(3));
    assert_eq!(listing.recipients.len(), 2);
    assert!(listing.recipients.iter().all(|r| r.envelope_bytes > 0));
}

#[test]
fn rewrap_rewrites_only_tiny_envelopes_never_slabs() {
    let work = workdir("size");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let big = noise(2_000_000);
    std::fs::write(src.join("big.bin"), &big).expect("big");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "large", &SnapshotOptions::default())
        .expect("snapshot");
    let slab_bytes = vault.status().expect("status").slab_bytes;
    assert!(
        slab_bytes > 1_048_576,
        "vault must hold >1 MiB of slabs, got {slab_bytes}"
    );
    let slabs_before = snapshot_files(&vault_dir);
    assert!(!slabs_before.is_empty(), "snapshot produced slabs");
    drop(vault);

    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    let bob = RecipientIdentity::generate().expect("bob");
    store
        .init(&[alice.public_key(), bob.public_key()], 1_000)
        .expect("init");

    let report = store.rewrap(&alice, 2_000).expect("rewrap");
    assert!(
        report.bytes_written < 1_048_576,
        "rewrap must rewrite < 1 MiB, wrote {}",
        report.bytes_written
    );
    assert!(
        report.envelope_bytes < 1_048_576,
        "envelope store must stay tiny, is {}",
        report.envelope_bytes
    );
    assert_eq!(report.generation, 2);
    assert_eq!(
        store.envelope_bytes().expect("envelope bytes"),
        report.envelope_bytes
    );

    // Slab bytes are untouched.
    assert_eq!(snapshot_files(&vault_dir), slabs_before);
}

#[test]
fn unencrypted_vault_is_backward_compatible() {
    let work = workdir("plain");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("note.txt"), b"plaintext vault").expect("note");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let store = VaultKeyStore::new(&vault_dir);
    assert!(store.state().expect("state").is_none());
    let listing = store.list().expect("list");
    assert!(!listing.enabled);
    assert!(listing.recipients.is_empty(), "expected empty");

    let entry = vault
        .snapshot(&src, "plain", &SnapshotOptions::default())
        .expect("snapshot");
    assert!(entry.signature.is_none());
    let outcome = vault.verify(Some(entry.seq), None).expect("verify plain");
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
    let dest = work.join("restored");
    vault
        .restore(entry.seq, None, &dest, false)
        .expect("restore plain");
    assert_eq!(
        std::fs::read(dest.join("note.txt")).expect("restored"),
        b"plaintext vault"
    );

    // An unencrypted vault can be upgraded by adding the first recipient.
    let alice = RecipientIdentity::generate().expect("alice");
    let added = store
        .add_recipient(&alice.public_key(), None, 1_000)
        .expect("upgrade");
    assert!(added.initialized);
    assert_eq!(added.generation, 1);
}

#[test]
fn manifest_signing_verifies_and_rejects_tampering() {
    let work = workdir("sign");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"manifest signing test").expect("doc");

    let mut vault = Vault::open(&vault_dir).expect("open");
    let unsigned = vault
        .snapshot(&src, "unsigned", &SnapshotOptions::default())
        .expect("unsigned snapshot");
    assert!(unsigned.signature.is_none());

    let signer = SigningIdentity::generate().expect("signer");
    let signed_opts = SnapshotOptions {
        signing: Some(signer.clone()),
        ..SnapshotOptions::default()
    };
    let signed_entry = vault
        .snapshot(&src, "signed", &signed_opts)
        .expect("signed snapshot");
    let sig_name = signed_entry.signature.clone().expect("signature recorded");
    assert!(
        Path::new(&sig_name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("sig")),
        "{sig_name}"
    );
    let manifest_path = vault_dir.join("snapshots").join(&signed_entry.manifest);
    let sig_path = vault_dir.join("snapshots").join(&sig_name);
    assert!(sig_path.exists(), "signature sidecar written");
    assert!(
        trusted_signers(&vault_dir)
            .expect("trusted")
            .contains(&signer.signer_key()),
        "signer pinned on first signed snapshot"
    );

    // Signed snapshot verifies, restores, and exposes its manifest.
    vault
        .verify(Some(signed_entry.seq), None)
        .expect("verify signed");
    vault
        .manifest_bytes(signed_entry.seq)
        .expect("manifest bytes verified");
    let dest = work.join("restored");
    vault
        .restore(signed_entry.seq, None, &dest, false)
        .expect("restore signed");
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        b"manifest signing test"
    );

    // Tamper one byte of the thin manifest: verification fails.
    let original = std::fs::read(&manifest_path).expect("manifest");
    let mut tampered = original.clone();
    tampered[0] ^= 0xFF;
    std::fs::write(&manifest_path, &tampered).expect("tamper manifest");
    let err = vault
        .verify(Some(signed_entry.seq), None)
        .expect_err("tamper fails");
    assert!(
        err.to_string().contains("signature"),
        "error should name signature verification: {err}"
    );
    let restore_dest = work.join("restored-tampered");
    assert!(vault
        .restore(signed_entry.seq, None, &restore_dest, false)
        .is_err());
    std::fs::write(&manifest_path, &original).expect("restore manifest");
    vault
        .verify(Some(signed_entry.seq), None)
        .expect("verify after restore");

    // Tamper the signature sidecar itself.
    let original_sig = std::fs::read(&sig_path).expect("sig");
    let mut bad_sig = original_sig.clone();
    bad_sig[10] ^= 0x01;
    std::fs::write(&sig_path, &bad_sig).expect("tamper sig");
    assert!(vault.verify(Some(signed_entry.seq), None).is_err());
    std::fs::write(&sig_path, &original_sig).expect("restore sig");
    vault
        .verify(Some(signed_entry.seq), None)
        .expect("verify after sig restore");

    // A signature from an untrusted key is rejected.
    let rogue = SigningIdentity::generate().expect("rogue");
    let bundle = rogue
        .sign_manifest_bytes(&original)
        .expect("rogue signature");
    std::fs::write(&sig_path, bundle.to_limsig()).expect("rogue sig");
    let err = vault
        .verify(Some(signed_entry.seq), None)
        .expect_err("untrusted signer fails");
    assert!(
        err.to_string().contains("untrusted") || err.to_string().contains("signature"),
        "unexpected error: {err}"
    );
    std::fs::write(&sig_path, &original_sig).expect("restore sig");
    let outcome = vault
        .verify(Some(unsigned.seq), None)
        .expect("unsigned snapshot still verifies");
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
}

#[test]
fn identity_files_round_trip_and_parse_prefix() {
    let work = workdir("ident");
    let alice_path = work.join("alice.id");
    let alice = RecipientIdentity::generate().expect("alice");
    alice.save(&alice_path).expect("save identity");
    let loaded = RecipientIdentity::load(&alice_path).expect("load identity");
    assert_eq!(loaded.public_key(), alice.public_key());
    assert_eq!(loaded.secret_bytes(), alice.secret_bytes());

    let prefixed = format!("x25519:{}", alice.public_key_hex());
    assert_eq!(
        parse_recipient_key(&prefixed).expect("prefixed key"),
        alice.public_key()
    );
    assert_eq!(
        parse_recipient_key(&alice.public_key_hex()).expect("bare hex"),
        alice.public_key()
    );
    assert_eq!(
        parse_public_key(&prefixed).expect("x25519 key"),
        alice.public_key().x25519_bytes().expect("x25519")
    );
    assert!(parse_public_key("not-hex").is_err());
    assert!(parse_public_key("abcd").is_err());

    let signer_path = work.join("signer.pem");
    let signer = SigningIdentity::generate().expect("signer");
    signer.save_pem(&signer_path).expect("save pem");
    let loaded_signer = SigningIdentity::load(&signer_path).expect("load pem");
    assert_eq!(loaded_signer.signer_key(), signer.signer_key());
    assert_eq!(loaded_signer.seed_bytes(), signer.seed_bytes());
}

#[test]
fn encrypted_snapshot_round_trip_zero_knowledge_and_tamper_names_slab() {
    let work = workdir("sealed");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let marker = b"LIMNIUM-ZERO-KNOWLEDGE-PLAINTEXT-MARKER-0123456789";
    let mut big = noise(600_000);
    big[1_000..1_000 + marker.len()].copy_from_slice(marker);
    big[300_000..300_000 + marker.len()].copy_from_slice(marker);
    std::fs::write(src.join("secret.bin"), &big).expect("write");
    std::fs::write(src.join("note.txt"), b"sealed note contents").expect("write");

    let alice = RecipientIdentity::generate().expect("alice");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let store = VaultKeyStore::new(&vault_dir);
    store.init(&[alice.public_key()], 1_000).expect("init keys");
    vault.unlock_with_identity(&alice).expect("unlock");
    let entry = vault
        .snapshot(&src, "sealed", &SnapshotOptions::default())
        .expect("sealed snapshot");

    // Every drop record on disk is AEAD-sealed and no plaintext marker
    // appears in any slab file.
    let slab_list = vault.slab_paths().expect("slab paths");
    assert_ne!(slab_list.len(), 0, "snapshot produced slabs");
    for (_, path) in &slab_list {
        let bytes = std::fs::read(path).expect("read slab");
        assert!(
            !bytes.windows(marker.len()).any(|w| w == marker),
            "plaintext leaked into {}",
            path.display()
        );
        let view = limnifs_core::parse_slab(&bytes).expect("parse slab");
        assert_ne!(view.drop_records().len(), 0);
        for record in view.drop_records() {
            assert_eq!(
                record.representation.aead, 0x01,
                "drop must carry AEAD 0x01"
            );
        }
    }
    drop(vault);

    // A fresh handle without the key fails closed with a clear error.
    let mut vault = Vault::open(&vault_dir).expect("reopen");
    let denied = work.join("denied");
    let err = vault
        .restore(entry.seq, None, &denied, false)
        .expect_err("sealed restore must fail without key")
        .to_string();
    assert!(
        err.contains("identity") || err.contains("encrypted"),
        "fail-closed error should be clear: {err}"
    );
    assert!(
        vault.verify(Some(entry.seq), None).is_err(),
        "sealed verify must fail closed without key"
    );
    assert!(vault.restore_listing(entry.seq).is_err());

    // Unlocking with only Alice's identity restores byte-exact.
    vault.unlock_with_identity(&alice).expect("unlock alice");
    let dest = work.join("restored");
    vault
        .restore(entry.seq, None, &dest, false)
        .expect("restore with alice");
    assert_eq!(std::fs::read(dest.join("secret.bin")).expect("secret"), big);
    assert_eq!(
        std::fs::read(dest.join("note.txt")).expect("note"),
        b"sealed note contents"
    );
    let outcome = vault.verify(Some(entry.seq), None).expect("verify");
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);

    // Tamper one slab byte -> verify names the offending slab id.
    let (target_id, target_path) = slab_list[0].clone();
    let mut bytes = std::fs::read(&target_path).expect("read slab");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    std::fs::write(&target_path, &bytes).expect("tamper slab");
    let outcome = vault
        .verify(Some(entry.seq), None)
        .expect("verify tampered");
    assert_ne!(outcome.failed.len(), 0, "tamper must be detected");
    let slab_hex = limnium_core::encode_slab_id(&target_id);
    let joined = outcome.failed.join(" | ");
    assert!(
        joined.contains(&slab_hex),
        "verify failure must name slab {slab_hex}: {joined}"
    );
}

#[test]
fn encrypted_vault_multiple_recipients_and_rotation_keep_readable() {
    let work = workdir("sealed-rotate");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let big = noise(500_000);
    std::fs::write(src.join("big.bin"), &big).expect("big");

    let alice = RecipientIdentity::generate().expect("alice");
    let bob = RecipientIdentity::generate().expect("bob");
    let carol = RecipientIdentity::generate().expect("carol");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let store = VaultKeyStore::new(&vault_dir);
    store
        .init(&[alice.public_key(), bob.public_key()], 1_000)
        .expect("init");
    vault.unlock_with_identity(&alice).expect("unlock alice");
    let entry = vault
        .snapshot(&src, "sealed", &SnapshotOptions::default())
        .expect("snapshot");
    let slabs_before = snapshot_files(&vault_dir);
    assert_ne!(slabs_before.len(), 0);
    drop(vault);

    // Bob (second recipient) can restore with only his identity.
    let mut vault = Vault::open(&vault_dir).expect("reopen");
    vault.unlock_with_identity(&bob).expect("unlock bob");
    let dest_bob = work.join("bob");
    vault
        .restore(entry.seq, None, &dest_bob, false)
        .expect("bob restore");
    assert_eq!(std::fs::read(dest_bob.join("big.bin")).expect("bob"), big);
    drop(vault);

    // Rewrap rewrites < 1 MiB, keeps slabs untouched, and the master
    // key preserved (sealed drops still restore).
    let report = store.rewrap(&alice, 2_000).expect("rewrap");
    assert_eq!(report.generation, 2);
    assert!(report.bytes_written < 1_048_576, "{}", report.bytes_written);
    assert!(
        report.envelope_bytes < 1_048_576,
        "{}",
        report.envelope_bytes
    );
    assert_eq!(snapshot_files(&vault_dir), slabs_before);
    assert_eq!(
        store.unwrap(&bob).expect("bob after rewrap").master_key,
        store.unwrap(&alice).expect("alice after rewrap").master_key
    );

    // Add Carol, remove Bob: Bob cannot unwrap/restore; Carol can.
    let added = store
        .add_recipient(&carol.public_key(), Some(&alice), 3_000)
        .expect("add carol");
    assert_eq!(added.recipients.len(), 3);
    assert_eq!(added.generation, 2);
    let removed = store
        .remove_recipient(&bob.public_key(), &alice, 4_000)
        .expect("remove bob");
    assert_eq!(removed.generation, 3);
    assert_eq!(removed.recipients.len(), 2);
    assert!(store.unwrap(&bob).is_err());
    let mut vault = Vault::open(&vault_dir).expect("reopen2");
    assert!(vault.unlock_with_identity(&bob).is_err());
    assert!(vault
        .restore(entry.seq, None, &work.join("nope"), false)
        .is_err());
    vault.unlock_with_identity(&carol).expect("unlock carol");
    let dest_carol = work.join("carol");
    vault
        .restore(entry.seq, None, &dest_carol, false)
        .expect("carol restore");
    assert_eq!(
        std::fs::read(dest_carol.join("big.bin")).expect("carol"),
        big
    );
    let outcome = vault.verify(Some(entry.seq), None).expect("verify carol");
    assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
}

fn write_legacy_envelopes(
    vault_dir: &Path,
    master: &[u8; 32],
    recipients: &[&RecipientIdentity],
    generation: u64,
) {
    let keys_dir = vault_dir.join(limnium_core::vaultkeys::KEYS_DIR);
    std::fs::create_dir_all(&keys_dir).expect("keys dir");
    let state = limnium_core::vaultkeys::KeyState {
        version: limnium_core::vaultkeys::KEY_SCHEMA_VERSION,
        aead: limnium_core::vaultkeys::AEAD_ALGORITHM.to_string(),
        key_wrap: WRAP_ALGORITHM.to_string(),
        generation,
        created_ms: 1,
        updated_ms: 1,
        metadata_sealed: false,
        per_drop_keys: false,
        custody: None,
        custody_policy: None,
        external_signer: None,
        crypto_profile: None,
    };
    std::fs::write(
        keys_dir.join("state.json"),
        serde_json::to_string_pretty(&state).expect("state json"),
    )
    .expect("state write");
    for identity in recipients {
        let keypair = limnifs_core::key_wrap::KeyPair::from_secret_bytes(identity.secret_bytes());
        let wrapped = limnifs_core::key_wrap::wrap_key(&keypair.public(), master).expect("wrap");
        let envelope = limnium_core::vaultkeys::RecipientEnvelope {
            version: limnium_core::vaultkeys::KEY_SCHEMA_VERSION,
            recipient: identity.public_key_hex(),
            recipient_id: limnium_core::vaultkeys::recipient_id(&identity.public_key()),
            created_ms: 1,
            wrap_algorithm: WRAP_ALGORITHM.to_string(),
            generation,
            ephemeral_public: limnium_core::vaultkeys::hex_encode(&wrapped.ephemeral_public),
            ciphertext: limnium_core::vaultkeys::hex_encode(&wrapped.ciphertext),
        };
        std::fs::write(
            keys_dir.join(format!("{}.json", identity.public_key_hex())),
            serde_json::to_string_pretty(&envelope).expect("envelope json"),
        )
        .expect("envelope write");
    }
}

#[test]
fn legacy_json_envelopes_are_readable_and_migrate_to_vault_key() {
    let work = workdir("legacy");
    let vault_dir = work.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open");
    let alice = RecipientIdentity::generate().expect("alice");
    let bob = RecipientIdentity::generate().expect("bob");
    let carol = RecipientIdentity::generate().expect("carol");
    let master_vec = noise(32);
    let mut master = [0u8; 32];
    master.copy_from_slice(&master_vec);
    write_legacy_envelopes(&vault_dir, &master, &[&alice, &bob], 1);

    let store = VaultKeyStore::new(&vault_dir);
    assert!(!store.vault_key_path().exists());
    let before = store.unwrap(&alice).expect("legacy unwrap");
    assert_eq!(before.master_key, master);
    assert_eq!(before.generation, 1);
    let listing = store.list().expect("legacy list");
    assert!(listing.enabled);
    assert_eq!(listing.recipients.len(), 2);

    // Rewrap migrates to the engine envelope file, preserves the
    // master key, and removes the legacy per-recipient envelopes.
    let report = store.rewrap(&alice, 2_000).expect("migrate");
    assert_eq!(report.generation, 2);
    assert!(store.vault_key_path().exists());
    assert_eq!(
        store.unwrap(&bob).expect("bob after migrate").master_key,
        master
    );
    assert!(!store.envelope_path(&alice.public_key()).exists());
    assert!(!store.envelope_path(&bob.public_key()).exists());
    assert_eq!(
        store
            .load_vault_key(&alice)
            .expect("engine key load")
            .aead_id(),
        limnifs_core::aead::AEAD_XCHACHA20_POLY1305
    );

    let added = store
        .add_recipient(&carol.public_key(), Some(&alice), 3_000)
        .expect("add carol");
    assert_eq!(added.recipients.len(), 3);
    assert_eq!(
        store.unwrap(&carol).expect("carol after add").master_key,
        master
    );
}

#[test]
fn corrupted_vault_key_envelope_fails_closed() {
    let work = workdir("corrupt-envelope");
    let vault_dir = work.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open vault");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    store.init(&[alice.public_key()], 1_000).expect("init");
    let path = store.vault_key_path();
    let good = std::fs::read(&path).expect("vault.key");

    // A single flipped byte anywhere fails the envelope-file checksum
    // before any unwrap is attempted.
    let mut flipped = good.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0xFF;
    std::fs::write(&path, &flipped).expect("write tampered envelope");
    let err = store
        .unwrap(&alice)
        .expect_err("checksum mismatch fails closed");
    assert!(err.to_string().contains("checksum"), "{err}");
    assert!(store.load_vault_key(&alice).is_err());
    assert!(store.list().is_err());

    // Truncation fails the header check cleanly.
    std::fs::write(&path, &good[..8]).expect("write truncated envelope");
    let err = store
        .unwrap(&alice)
        .expect_err("truncated envelope fails closed");
    assert!(
        err.to_string().contains("truncated") || err.to_string().contains("magic"),
        "{err}"
    );

    // Rewrite the trailing checksum over a tampered ciphertext: the
    // file checksum passes, but the HPKE AEAD tag rejects the envelope.
    let mut sealed = good.clone();
    let ciphertext_at = 4 + 1 + 1 + 4 + 32 + 32 + 4;
    sealed[ciphertext_at] ^= 0xFF;
    let body_len = sealed.len() - 32;
    let checksum = limnifs_core::hash_section(&sealed[..body_len]);
    sealed[body_len..].copy_from_slice(&checksum);
    std::fs::write(&path, &sealed).expect("write forged envelope");
    let err = store
        .unwrap(&alice)
        .expect_err("tampered ciphertext fails AEAD");
    assert!(err.to_string().contains("unwrap failed"), "{err}");
    assert!(store.load_vault_key(&alice).is_err());

    // Restoring the original bytes makes the vault readable again.
    std::fs::write(&path, &good).expect("restore envelope");
    assert!(store.unwrap(&alice).is_ok());

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn identity_file_rejects_mismatched_key_and_malformed_fields() {
    let work = workdir("bad-identity");
    let alice = RecipientIdentity::generate().expect("alice");
    let bob = RecipientIdentity::generate().expect("bob");
    let path = work.join("alice.id");
    alice.save(&path).expect("save");
    let original: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");

    let mut mismatched = original.clone();
    mismatched["public_key"] = serde_json::Value::String(bob.public_key_hex());
    std::fs::write(&path, serde_json::to_string(&mismatched).expect("json")).expect("write");
    let err = RecipientIdentity::load(&path).expect_err("mismatched public key");
    assert!(
        err.to_string().contains("public key does not match"),
        "{err}"
    );

    let mut short_secret = original.clone();
    short_secret["secret_key"] = serde_json::Value::String("0000".to_string());
    std::fs::write(&path, serde_json::to_string(&short_secret).expect("json")).expect("write");
    let err = RecipientIdentity::load(&path).expect_err("short secret");
    assert!(err.to_string().contains("32 bytes"), "{err}");

    let mut wrong_algorithm = original.clone();
    wrong_algorithm["algorithm"] = serde_json::Value::String("ed25519".to_string());
    std::fs::write(
        &path,
        serde_json::to_string(&wrong_algorithm).expect("json"),
    )
    .expect("write");
    let err = RecipientIdentity::load(&path).expect_err("wrong algorithm");
    assert!(err.to_string().contains("not an x25519 identity"), "{err}");

    // The genuine document still loads.
    std::fs::write(&path, serde_json::to_string(&original).expect("json")).expect("write");
    assert_eq!(
        RecipientIdentity::load(&path).expect("load").public_key(),
        alice.public_key()
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn unsupported_or_malformed_key_state_fails_closed() {
    let work = workdir("bad-state");
    let vault_dir = work.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open vault");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    store.init(&[alice.public_key()], 1_000).expect("init");
    let state_path = store.state_path();
    let original = std::fs::read_to_string(&state_path).expect("state");

    // A future/unknown schema version is refused rather than guessed.
    let mut state: serde_json::Value = serde_json::from_str(&original).expect("state json");
    state["version"] = serde_json::Value::from(99u64);
    std::fs::write(&state_path, serde_json::to_string(&state).expect("json")).expect("write");
    let err = store.state().expect_err("unknown version").to_string();
    assert!(err.contains("unsupported key state version"), "{err}");
    assert!(store.list().is_err());
    assert!(store.unwrap(&alice).is_err());

    // Malformed JSON is an error, not a panic or an unencrypted vault.
    std::fs::write(&state_path, b"{not json").expect("write");
    assert!(store.state().is_err());
    assert!(store.list().is_err());
    assert!(store.unwrap(&alice).is_err());

    // Restoring the state makes the vault readable again.
    std::fs::write(&state_path, &original).expect("restore state");
    assert!(store.state().expect("state").is_some());
    assert!(store.unwrap(&alice).is_ok());
    let _ = std::fs::remove_dir_all(&work);
}

#[cfg(unix)]
#[test]
fn key_material_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let work = workdir("perms");
    let vault_dir = work.join("vault");
    let _vault = Vault::open(&vault_dir).expect("open vault");
    let store = VaultKeyStore::new(&vault_dir);
    let alice = RecipientIdentity::generate().expect("alice");
    store.init(&[alice.public_key()], 1_000).expect("init");
    let mode = |path: &Path| {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(&store.keys_dir()), 0o700, "keys dir private");
    assert_eq!(mode(&store.vault_key_path()), 0o600, "vault.key owner-only");
    assert_eq!(mode(&store.state_path()), 0o600, "state.json owner-only");
    let identity_path = work.join("alice.id");
    alice.save(&identity_path).expect("save identity");
    assert_eq!(mode(&identity_path), 0o600, "identity file owner-only");
    let signer = SigningIdentity::generate().expect("signer");
    let signer_path = work.join("signer.pem");
    signer.save_pem(&signer_path).expect("save signer");
    assert_eq!(mode(&signer_path), 0o600, "signing key owner-only");
    // Rotation rewrites vault.key via the engine; permissions stay 0600.
    store.rewrap(&alice, 2_000).expect("rewrap");
    assert_eq!(
        mode(&store.vault_key_path()),
        0o600,
        "vault.key after rewrap"
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn threshold_shares_recover_master_key_with_any_k_of_n_and_reject_bad_sets() {
    let work = workdir("threshold");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault.checkpoint().expect("checkpoint");
    let store = VaultKeyStore::new(&vault_dir);

    let alice = RecipientIdentity::generate().expect("alice");
    store.init(&[alice.public_key()], 1_000).expect("init");
    let master = store.unwrap(&alice).expect("unwrap").master_key;

    let report = store
        .split_recovery_shares(&alice, 3, 5)
        .expect("split recovery shares");
    assert_eq!(report.threshold, 3);
    assert_eq!(report.shares_total, 5);
    assert_eq!(report.shares.len(), 5);
    assert_eq!(report.vault_id.len(), 64);
    for (index, text) in report.shares.iter().enumerate() {
        let parsed = parse_threshold_share(text).expect("parse share");
        assert_eq!(parsed.threshold, 3);
        assert_eq!(parsed.shares, 5);
        assert_eq!(usize::from(parsed.index), index + 1);
        assert_eq!(
            limnium_core::vaultkeys::hex_encode(&parsed.vault_id),
            report.vault_id
        );
        assert!(!text.contains(&limnium_core::vaultkeys::hex_encode(&master)));
    }

    // Any 3 of the 5 shares recover the exact master key.
    let picks = [[0usize, 1, 2], [0, 2, 4], [1, 3, 4], [2, 3, 4]];
    for pick in picks {
        let subset: Vec<String> = pick.iter().map(|i| report.shares[*i].clone()).collect();
        let recovered = recover_threshold_key(&subset).expect("recover");
        assert_eq!(recovered.master_key, master);
        assert_eq!(recovered.shares_used, 3);
        assert_eq!(recovered.threshold, 3);
        assert_eq!(
            limnium_core::vaultkeys::hex_encode(&recovered.vault_id),
            report.vault_id
        );
    }
    // All five also recover (first threshold deterministically used).
    let all = recover_threshold_key(&report.shares).expect("recover all");
    assert_eq!(all.master_key, master);
    assert_eq!(all.shares_used, 3);

    // Two shares are below the threshold.
    assert!(recover_threshold_key(&report.shares[..2]).is_err());
    // Duplicate indices do not count twice.
    let dup = vec![
        report.shares[0].clone(),
        report.shares[0].clone(),
        report.shares[1].clone(),
    ];
    assert!(recover_threshold_key(&dup).is_err());
    // Tampering with the share body is caught by the checksum.
    let mut chars: Vec<char> = report.shares[1].chars().collect();
    let pos = chars.len() / 2;
    chars[pos] = if chars[pos] == '0' { '1' } else { '0' };
    let tampered: String = chars.into_iter().collect();
    assert!(
        recover_threshold_key(&[report.shares[0].clone(), tampered, report.shares[2].clone()])
            .is_err()
    );
    // Shares from a different vault id are rejected.
    let other = split_threshold_shares(&master, &[0x77; 32], 3, 5).expect("other split");
    assert!(recover_threshold_key(&[
        report.shares[0].clone(),
        report.shares[1].clone(),
        other[2].clone()
    ])
    .is_err());
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn threshold_recover_rewraps_key_to_new_identity_without_existing_identity() {
    let work = workdir("threshold-recover");
    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault.checkpoint().expect("checkpoint");
    let store = VaultKeyStore::new(&vault_dir);

    let alice = RecipientIdentity::generate().expect("alice");
    store.init(&[alice.public_key()], 1_000).expect("init");
    let master = store.unwrap(&alice).expect("unwrap").master_key;
    let shares = store
        .split_recovery_shares(&alice, 2, 3)
        .expect("split")
        .shares;

    // Recover with a brand-new recipient using only two shares.
    let rescued = RecipientIdentity::generate().expect("rescued");
    let report = store
        .recover_with_shares(
            &[shares[0].clone(), shares[2].clone()],
            &rescued.public_key(),
            5_000,
        )
        .expect("recover_with_shares");
    assert_eq!(report.threshold, 2);
    assert_eq!(report.shares_used, 2);
    assert_eq!(report.recipient, rescued.public_key_hex());
    assert!(report.recipients.contains(&alice.public_key_hex()));
    assert!(report.recipients.contains(&rescued.public_key_hex()));

    // Both the original and newly wrapped recipients unwrap the same master key.
    assert_eq!(store.unwrap(&alice).expect("alice").master_key, master);
    assert_eq!(store.unwrap(&rescued).expect("rescued").master_key, master);

    // Insufficient shares leave the vault untouched.
    let bob = RecipientIdentity::generate().expect("bob");
    let before = std::fs::read(store.vault_key_path()).expect("vault.key");
    assert!(store
        .recover_with_shares(&[shares[0].clone()], &bob.public_key(), 6_000)
        .is_err());
    assert!(store.unwrap(&bob).is_err());
    assert_eq!(
        std::fs::read(store.vault_key_path()).expect("vault.key"),
        before
    );

    // Shares from another vault are rejected.
    let other_vault = work.join("other-vault");
    let mut other = Vault::open(&other_vault).expect("open other");
    other.checkpoint().expect("checkpoint other");
    let other_store = VaultKeyStore::new(&other_vault);
    let carol = RecipientIdentity::generate().expect("carol");
    other_store
        .init(&[carol.public_key()], 1_000)
        .expect("init other");
    let other_master = other_store.unwrap(&carol).expect("unwrap other").master_key;
    let other_shares = split_threshold_shares(&other_master, &[0x33; 32], 2, 3).expect("split");
    let dave = RecipientIdentity::generate().expect("dave");
    assert!(store
        .recover_with_shares(&other_shares[..2], &dave.public_key(), 7_000)
        .is_err());
    let _ = std::fs::remove_dir_all(&work);
}
