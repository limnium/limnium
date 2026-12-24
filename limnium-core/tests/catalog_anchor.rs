//! Signed catalog anchor: Ed25519 attestation of the catalog head
//! (`catalog.anchor.json`) and rollback detection.

use std::path::{Path, PathBuf};

use limnium_core::vaultkeys::{trusted_signers, SigningIdentity};
use limnium_core::{
    load_catalog_anchor, parse_catalog_anchor, sign_catalog_anchor, verify_catalog_anchor,
    CatalogAnchorStatus, SnapshotOptions, Vault, CATALOG_ANCHOR_FILE, CATALOG_ANCHOR_VERSION,
};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-anchor-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn signed(signer: &SigningIdentity) -> SnapshotOptions {
    SnapshotOptions {
        signing: Some(signer.clone()),
        ..SnapshotOptions::default()
    }
}

fn source(work: &Path, files: &[(&str, &[u8])]) -> PathBuf {
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    for (name, bytes) in files {
        let path = src.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("parent");
        }
        std::fs::write(path, bytes).expect("write source file");
    }
    src
}

#[test]
fn signed_snapshot_writes_and_verifies_fresh_anchor() {
    let work = workdir("fresh");
    let vault_dir = work.join("vault");
    let src = source(&work, &[("a.txt", b"anchor test")]);

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "unsigned", &SnapshotOptions::default())
        .expect("unsigned snapshot");
    assert!(
        load_catalog_anchor(&vault_dir)
            .expect("load anchor")
            .is_none(),
        "unsigned snapshots must not write an anchor"
    );

    let signer = SigningIdentity::generate().expect("signer");
    vault
        .snapshot(&src, "signed", &signed(&signer))
        .expect("signed snapshot");

    let anchor = load_catalog_anchor(&vault_dir)
        .expect("load anchor")
        .expect("signed snapshot writes an anchor");
    assert_eq!(anchor.version, CATALOG_ANCHOR_VERSION);
    assert_eq!(anchor.snapshots, 2);
    assert_eq!(anchor.max_seq, 2);
    assert!(anchor.signature.is_some(), "anchor carries a signature");
    assert!(
        trusted_signers(&vault_dir)
            .expect("trusted")
            .contains(&signer.public_key()),
        "signer pinned in keys/signers.json"
    );

    let verification = verify_catalog_anchor(&vault_dir, &anchor).expect("verify");
    assert!(verification.ok, "{verification:?}");
    assert_eq!(verification.status, CatalogAnchorStatus::Fresh);
    assert!(verification.signature_valid);
    assert_eq!(
        verification.signer.as_deref(),
        Some(signer.public_key_hex().as_str())
    );
    assert_eq!(verification.snapshots, 2);
    assert_eq!(verification.max_seq, 2);
    assert_eq!(verification.catalog_digest, anchor.catalog_digest);
    assert!(verification.errors.is_empty(), "{:?}", verification.errors);
}

#[test]
fn anchor_detects_catalog_rollback_against_offsite_copy() {
    let work = workdir("rollback");
    let vault_dir = work.join("vault");
    let src = source(&work, &[("a.txt", b"first")]);

    let mut vault = Vault::open(&vault_dir).expect("open");
    let signer = SigningIdentity::generate().expect("signer");
    vault
        .snapshot(&src, "one", &signed(&signer))
        .expect("snapshot 1");
    let catalog_one = std::fs::read(vault_dir.join("catalog.json")).expect("catalog");
    let anchor_one = load_catalog_anchor(&vault_dir)
        .expect("load")
        .expect("anchor after 1");

    std::fs::write(src.join("b.txt"), b"second").expect("second file");
    vault
        .snapshot(&src, "two", &signed(&signer))
        .expect("snapshot 2");
    let anchor_two = load_catalog_anchor(&vault_dir)
        .expect("load")
        .expect("anchor after 2");

    // An offsite copy of the newest anchor still records two snapshots.
    let external_json = serde_json::to_vec_pretty(&anchor_two).expect("anchor json");
    let external = parse_catalog_anchor(&external_json).expect("parse offsite anchor");

    // Attacker replays the older catalog bytes (and the local anchor).
    std::fs::write(vault_dir.join("catalog.json"), &catalog_one).expect("replay catalog");
    std::fs::write(
        vault_dir.join(CATALOG_ANCHOR_FILE),
        serde_json::to_vec_pretty(&anchor_one).expect("anchor one json"),
    )
    .expect("replay anchor");

    let verification = verify_catalog_anchor(&vault_dir, &external).expect("verify");
    assert!(!verification.ok, "{verification:?}");
    assert_eq!(verification.status, CatalogAnchorStatus::Rollback);
    assert!(
        verification.signature_valid,
        "offsite anchor signature valid"
    );
    assert_eq!(verification.snapshots, 1);
    assert_eq!(verification.max_seq, 1);
    assert_eq!(verification.anchor_snapshots, 2);
    assert_eq!(verification.anchor_max_seq, 2);

    // The rolled-back local anchor alone cannot detect the replay.
    let local = load_catalog_anchor(&vault_dir)
        .expect("load")
        .expect("local anchor");
    let local_verification = verify_catalog_anchor(&vault_dir, &local).expect("verify local");
    assert!(local_verification.ok, "{local_verification:?}");
    assert_eq!(local_verification.status, CatalogAnchorStatus::Fresh);
}

#[test]
fn anchor_reports_modified_and_ahead_catalogs() {
    let work = workdir("modified");
    let vault_dir = work.join("vault");
    let src = source(&work, &[("a.txt", b"modified test")]);

    let mut vault = Vault::open(&vault_dir).expect("open");
    let signer = SigningIdentity::generate().expect("signer");
    vault
        .snapshot(&src, "one", &signed(&signer))
        .expect("snapshot 1");
    let anchor = load_catalog_anchor(&vault_dir)
        .expect("load")
        .expect("anchor");

    // Same snapshot count and sequence, different bytes: modified.
    let catalog_path = vault_dir.join("catalog.json");
    let original = std::fs::read(&catalog_path).expect("catalog");
    let mut edited: serde_json::Value = serde_json::from_slice(&original).expect("catalog json");
    edited["snapshots"][0]["tag"] = serde_json::Value::String("evil".to_string());
    std::fs::write(
        &catalog_path,
        serde_json::to_vec_pretty(&edited).expect("edited json"),
    )
    .expect("write edited catalog");
    let verification = verify_catalog_anchor(&vault_dir, &anchor).expect("verify");
    assert!(!verification.ok, "{verification:?}");
    assert_eq!(verification.status, CatalogAnchorStatus::Modified);
    assert!(verification.signature_valid, "the anchor itself is valid");
    assert_eq!(verification.snapshots, 1);
    assert_eq!(verification.max_seq, 1);

    // Restore the catalog, then add an unsigned snapshot: catalog is
    // ahead of the anchor, which is not a rollback.
    std::fs::write(&catalog_path, &original).expect("restore catalog");
    std::fs::write(src.join("b.txt"), b"unsigned addition").expect("b");
    vault
        .snapshot(&src, "two", &SnapshotOptions::default())
        .expect("unsigned snapshot");
    let verification = verify_catalog_anchor(&vault_dir, &anchor).expect("verify");
    assert!(verification.ok, "{verification:?}");
    assert_eq!(verification.status, CatalogAnchorStatus::Ahead);
    assert_eq!(verification.snapshots, 2);
    assert_eq!(verification.max_seq, 2);
    assert_eq!(verification.anchor_snapshots, 1);
}

#[test]
fn anchor_rejects_tampered_signature_and_untrusted_signer() {
    let work = workdir("tamper");
    let vault_dir = work.join("vault");
    let src = source(&work, &[("a.txt", b"tamper test")]);

    let mut vault = Vault::open(&vault_dir).expect("open");
    let signer = SigningIdentity::generate().expect("signer");
    vault
        .snapshot(&src, "one", &signed(&signer))
        .expect("snapshot");

    let anchor = load_catalog_anchor(&vault_dir)
        .expect("load")
        .expect("anchor");

    // Flip a byte in the signature: signature verification fails.
    let mut bad_sig = anchor.clone();
    let sig = bad_sig.signature.as_mut().expect("signature");
    let mut chars: Vec<char> = sig.chars().collect();
    chars[20] = if chars[20] == '0' { '1' } else { '0' };
    *sig = chars.into_iter().collect();
    let verification = verify_catalog_anchor(&vault_dir, &bad_sig).expect("verify");
    assert!(!verification.ok);
    assert!(!verification.signature_valid);
    assert!(
        verification.errors.iter().any(|e| e.contains("signature")),
        "{:?}",
        verification.errors
    );

    // Editing the signed counts without re-signing invalidates the
    // signature (the payload is authenticated, not just the digest).
    let mut edited_counts = anchor.clone();
    edited_counts.snapshots = 99;
    let verification = verify_catalog_anchor(&vault_dir, &edited_counts).expect("verify");
    assert!(!verification.ok);
    assert!(!verification.signature_valid);
    assert!(
        verification
            .errors
            .iter()
            .any(|e| e.contains("does not cover")),
        "{:?}",
        verification.errors
    );

    // A correctly formed anchor signed by an unpinned key is rejected.
    let rogue = SigningIdentity::generate().expect("rogue");
    let mut forged = anchor.clone();
    forged.signature = None;
    let payload = serde_json::to_vec(&forged).expect("payload");
    let bundle = rogue.sign_manifest_bytes(&payload).expect("rogue sign");
    forged.signature = Some(limnium_core::vaultkeys::hex_encode(&bundle.to_limsig()));
    let verification = verify_catalog_anchor(&vault_dir, &forged).expect("verify");
    assert!(!verification.ok);
    assert!(!verification.signature_valid);
    assert!(
        verification.errors.iter().any(|e| e.contains("untrusted")),
        "{:?}",
        verification.errors
    );

    // An unsigned anchor document is rejected too.
    let mut unsigned = anchor.clone();
    unsigned.signature = None;
    let verification = verify_catalog_anchor(&vault_dir, &unsigned).expect("verify");
    assert!(!verification.ok);
    assert!(!verification.signature_valid);
    assert!(
        verification.errors.iter().any(|e| e.contains("unsigned")),
        "{:?}",
        verification.errors
    );
}

#[test]
fn sign_catalog_anchor_requires_a_catalog() {
    let work = workdir("nocatalog");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let signer = SigningIdentity::generate().expect("signer");
    let err = sign_catalog_anchor(&vault_dir, &signer, 1_000).expect_err("no catalog");
    assert!(
        err.to_string().contains("catalog.json"),
        "unexpected error: {err}"
    );
    assert!(load_catalog_anchor(&vault_dir).expect("load").is_none());
}

#[test]
fn prune_refreshes_the_anchor_when_a_signing_key_is_configured() {
    let work = workdir("prune");
    let vault_dir = work.join("vault");
    let src = source(&work, &[("a.txt", b"prune test")]);
    let signer = SigningIdentity::generate().expect("signer");
    let pem_path = work.join("signer.pem");
    signer.save_pem(&pem_path).expect("save pem");

    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "one", &signed(&signer))
        .expect("snapshot 1");
    std::fs::write(src.join("b.txt"), b"second").expect("b");
    vault
        .snapshot(&src, "two", &signed(&signer))
        .expect("snapshot 2");
    let before = load_catalog_anchor(&vault_dir)
        .expect("load")
        .expect("anchor");
    assert_eq!(before.snapshots, 2);

    // Without a configured signing key a prune leaves the anchor stale.
    vault.prune_keep_latest(1).expect("prune");
    let stale = load_catalog_anchor(&vault_dir)
        .expect("load")
        .expect("anchor after prune");
    let verification = verify_catalog_anchor(&vault_dir, &stale).expect("verify");
    assert!(!verification.ok, "{verification:?}");
    assert_eq!(verification.status, CatalogAnchorStatus::Rollback);

    // With a configured signing key (`daemon.json` `signing_key`), prune
    // re-anchors the catalog automatically.
    std::fs::write(
        vault_dir.join("daemon.json"),
        serde_json::json!({"signing_key": pem_path.to_string_lossy()}).to_string(),
    )
    .expect("daemon.json");
    vault
        .snapshot(&src, "three", &signed(&signer))
        .expect("snapshot 3");
    vault.prune_keep_latest(1).expect("prune with key");
    let refreshed = load_catalog_anchor(&vault_dir)
        .expect("load")
        .expect("anchor after prune with key");
    assert_eq!(refreshed.snapshots, 1);
    assert_eq!(refreshed.max_seq, 3);
    let verification = verify_catalog_anchor(&vault_dir, &refreshed).expect("verify");
    assert!(verification.ok, "{verification:?}");
    assert_eq!(verification.status, CatalogAnchorStatus::Fresh);
}
