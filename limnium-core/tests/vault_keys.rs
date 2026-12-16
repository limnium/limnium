//! Product-side vault key model (#5): recipient envelopes, cheap
//! rotation, manifest signing, and unencrypted-vault compatibility.

use std::path::{Path, PathBuf};

use limnium_core::vaultkeys::{
    parse_public_key, trusted_signers, RecipientIdentity, SigningIdentity, VaultKeyStore,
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

    // Envelope file carries recipient metadata + wrapped ciphertext.
    let envelope_path = store.envelope_path(&alice.public_key());
    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&envelope_path).expect("envelope file"))
            .expect("envelope json");
    assert_eq!(envelope["recipient"], alice.public_key_hex());
    assert_eq!(
        envelope["recipient_id"]
            .as_str()
            .expect("recipient_id")
            .len(),
        16
    );
    assert_eq!(envelope["created_ms"], 1_000);
    assert_eq!(envelope["wrap_algorithm"], WRAP_ALGORITHM);
    assert_eq!(envelope["generation"], 1);
    assert_eq!(
        envelope["ephemeral_public"].as_str().expect("eph").len(),
        64
    );
    assert_eq!(envelope["ciphertext"].as_str().expect("ct").len(), 96);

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
    assert_ne!(master_v2, master_v1, "rewrap must rotate the master key");
    assert_eq!(
        store.unwrap(&alice).expect("alice after").master_key,
        master_v2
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
    assert_ne!(master_v3, master_v2);
    assert!(
        store.unwrap(&bob).is_err(),
        "removed recipient must not unwrap"
    );
    assert!(!store.envelope_path(&bob.public_key()).exists());
    assert!(store.envelope_path(&alice.public_key()).exists());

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
    assert!(listing.recipients.is_empty());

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
            .contains(&signer.public_key()),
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
        parse_public_key(&prefixed).expect("prefixed key"),
        alice.public_key()
    );
    assert!(parse_public_key("not-hex").is_err());
    assert!(parse_public_key("abcd").is_err());

    let signer_path = work.join("signer.pem");
    let signer = SigningIdentity::generate().expect("signer");
    signer.save_pem(&signer_path).expect("save pem");
    let loaded_signer = SigningIdentity::load(&signer_path).expect("load pem");
    assert_eq!(loaded_signer.public_key(), signer.public_key());
    assert_eq!(loaded_signer.seed_bytes(), signer.seed_bytes());
}
