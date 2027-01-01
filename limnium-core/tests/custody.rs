//! Acceptance tests for chain-of-custody reports and proofs (#328).

use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::custody::{
    build_proof, build_report, parse_report, render_markdown, sign_report, verify_report,
    CustodyOptions, CustodyProofBinding, CUSTODY_KIND,
};
use limnium_core::disclosure;
use limnium_core::vaultkeys::SigningIdentity;
use limnium_core::{catalog_anchor, SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-custody-{}-{name}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

fn setup(name: &str) -> (PathBuf, Guard, PathBuf) {
    let work = workdir(name);
    let guard = Guard(work.clone());
    let vault_dir = work.join("vault");
    let src = work.join("src");
    write(&src.join("docs/a.txt"), b"alpha content");
    write(&src.join("docs/b.txt"), b"beta content");
    write(&src.join("root.bin"), &[1u8, 2, 3, 4]);
    let mut vault = Vault::open(&vault_dir).expect("open");
    vault
        .snapshot(&src, "case", &SnapshotOptions::default())
        .expect("snapshot");
    drop(vault);
    (work, guard, vault_dir)
}

#[test]
#[allow(clippy::too_many_lines)]
fn custody_report_is_deterministic_signed_and_verified() {
    let (work, _guard, vault_dir) = setup("report");
    let identity = SigningIdentity::generate().expect("identity");
    let now_ms = 1_800_000_000_000_u64;
    {
        let mut vault = Vault::open(&vault_dir).expect("open");
        catalog_anchor::sign_catalog_anchor(vault.dir(), &identity, now_ms)
            .expect("catalog anchor");
        let options = CustodyOptions {
            case_id: Some("case-2027-001".to_string()),
            note: Some("Board minutes".to_string()),
            storage_anchor: None,
        };
        let first = build_report(&mut vault, 1, &options, now_ms).expect("report");
        assert_eq!(first.version, 1);
        assert_eq!(first.kind, CUSTODY_KIND);
        assert_eq!(first.snapshot.seq, 1);
        assert_eq!(first.snapshot.root.len(), 64);
        assert_eq!(first.entries.files, 3);
        assert_eq!(
            first.entries.bytes,
            (b"alpha content".len() + b"beta content".len() + 4) as u64
        );
        assert_eq!(first.entries.listing_blake3.len(), 64);
        assert!(!first.holds.snapshot_held);
        assert!(
            first.worm.audit_chain_valid,
            "empty WORM chain should verify"
        );
        assert!(first.anchor.present);
        assert!(first.anchor.ok);
        assert_eq!(first.anchor.status, "fresh");
        assert!(first.anchor.signature_valid);
        assert_eq!(first.witness_receipts, 0);
        assert!(first.report_blake3.is_some());
        assert!(first.signature.is_none());

        // Determinism: same inputs, same report bytes.
        let second = build_report(&mut vault, 1, &options, now_ms).expect("report again");
        assert_eq!(first, second);

        let mut signed = first.clone();
        sign_report(vault.dir(), &mut signed, &identity).expect("sign");
        assert!(signed.signature.is_some());
        assert_eq!(signed.signer, Some(identity.public_key_hex()));
        let verification = verify_report(vault.dir(), &signed).expect("verify");
        assert!(verification.ok, "errors: {:?}", verification.errors);
        assert!(verification.digest_valid);
        assert!(verification.signature_valid);
        assert!(verification.snapshot_present);
        assert!(verification.snapshot_root_matches);
        assert_eq!(verification.signer, Some(identity.public_key_hex()));
        assert!(verification
            .warnings
            .iter()
            .any(|warning| warning.contains("not currently under a legal hold")));

        // Parse round-trip.
        let bytes = serde_json::to_vec_pretty(&signed).expect("json");
        let parsed = parse_report(&bytes).expect("parse");
        assert_eq!(parsed, signed);

        // Tampered content invalidates digest and signature.
        let mut tampered = signed.clone();
        tampered.note = Some("changed after signing".to_string());
        let verification = verify_report(vault.dir(), &tampered).expect("verify tampered");
        assert!(!verification.ok);
        assert!(!verification.digest_valid);
        assert!(!verification.signature_valid);

        // Unsigned report never verifies.
        let verification = verify_report(vault.dir(), &first).expect("verify unsigned");
        assert!(!verification.ok);
        assert!(verification
            .errors
            .iter()
            .any(|error| error.contains("unsigned")));

        // Root mismatch against the live catalog is detected.
        let mut wrong_root = signed.clone();
        wrong_root.snapshot.root = "0".repeat(64);
        let verification = verify_report(vault.dir(), &wrong_root).expect("verify root");
        assert!(!verification.ok);
        assert!(verification.snapshot_present);
        assert!(!verification.snapshot_root_matches);

        // Missing snapshot is detected.
        let mut wrong_seq = signed.clone();
        wrong_seq.snapshot.seq = 99;
        let verification = verify_report(vault.dir(), &wrong_seq).expect("verify seq");
        assert!(!verification.ok);
        assert!(!verification.snapshot_present);

        let markdown = render_markdown(&signed);
        assert!(markdown.contains("# Chain-of-custody report — case-2027-001"));
        assert!(markdown.contains(&signed.snapshot.root));
        assert!(markdown.contains("Signature: `"));
    }

    // Legal hold is reflected and removes the warning.
    limnium_core::anomaly::pin_snapshots(&vault_dir, &[1], false).expect("hold");
    let mut vault = Vault::open(&vault_dir).expect("reopen");
    let held = build_report(&mut vault, 1, &CustodyOptions::default(), now_ms + 1_000)
        .expect("held report");
    assert!(held.holds.snapshot_held);
    assert!(held.holds.legal_holds.contains(&1));
    let mut signed = held.clone();
    sign_report(&vault_dir, &mut signed, &identity).expect("sign held");
    let verification = verify_report(&vault_dir, &signed).expect("verify held");
    assert!(verification.ok, "errors: {:?}", verification.errors);
    assert_eq!(verification.warnings.len(), 0);

    // Storage anchor binding: a pending proof for the snapshot binds; a
    // proof for a different snapshot root is refused.
    let anchor =
        disclosure::storage_anchor(&vault, Some(1), None, 1_800_000_000).expect("storage anchor");
    let anchor_path = work.join("anchor.json");
    write(
        &anchor_path,
        serde_json::to_string_pretty(&anchor.proof)
            .expect("anchor json")
            .as_bytes(),
    );
    let bound = build_report(
        &mut vault,
        1,
        &CustodyOptions {
            case_id: Some("anchored".to_string()),
            note: None,
            storage_anchor: Some(anchor_path),
        },
        now_ms,
    )
    .expect("anchor-bound report");
    let storage = bound.storage_anchor.expect("storage anchor");
    assert!(storage.ok);
    assert_eq!(storage.status, "pending");
    assert_eq!(storage.root, bound.snapshot.root);
    assert_eq!(storage.digest, bound.snapshot.root);
    assert_eq!(storage.proof_file.as_deref(), Some("anchor.json"));

    // Change a file and snapshot again; binding snapshot 2's proof to a
    // report for snapshot 1 must fail.
    write(&work.join("src/docs/a.txt"), b"changed content");
    vault
        .snapshot(&work.join("src"), "case2", &SnapshotOptions::default())
        .expect("snapshot 2");
    let other_anchor =
        disclosure::storage_anchor(&vault, Some(2), None, 1_800_000_001).expect("anchor 2");
    let other_path = work.join("anchor2.json");
    write(
        &other_path,
        serde_json::to_string_pretty(&other_anchor.proof)
            .expect("anchor json")
            .as_bytes(),
    );
    let error = build_report(
        &mut vault,
        1,
        &CustodyOptions {
            case_id: None,
            note: None,
            storage_anchor: Some(other_path),
        },
        now_ms,
    )
    .expect_err("wrong anchor root");
    assert!(error
        .to_string()
        .contains("does not verify against snapshot manifest root"));
}

#[test]
fn custody_proof_is_case_bound_and_still_verifies_as_a_proof() {
    let (_work, _guard, vault_dir) = setup("proof");
    let identity = SigningIdentity::generate().expect("identity");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let report = build_report(
        &mut vault,
        1,
        &CustodyOptions {
            case_id: Some("case-proof".to_string()),
            note: None,
            storage_anchor: None,
        },
        1_800_000_000_000,
    )
    .expect("report");
    let mut signed = report.clone();
    sign_report(&vault_dir, &mut signed, &identity).expect("sign");
    let binding = CustodyProofBinding {
        case_id: signed.case_id.clone(),
        report_blake3: signed.report_blake3.clone(),
        report_seq: Some(signed.snapshot.seq),
        report_root: Some(signed.snapshot.root.clone()),
    };
    let proof = build_proof(&vault, 1, "docs/a.txt", &[], None, Some(&binding)).expect("proof");
    assert_eq!(proof["kind"], "limnium.custody.proof");
    assert_eq!(proof["case_id"], "case-proof");
    assert_eq!(
        proof["case_report_blake3"].as_str(),
        signed.report_blake3.as_deref()
    );
    assert_eq!(proof["root"].as_str(), Some(signed.snapshot.root.as_str()));

    // The case fields do not break the standard proof verifier.
    let bytes = serde_json::to_vec_pretty(&proof).expect("json");
    let verification = disclosure::verify_proof_document(&bytes, None).expect("verify proof");
    assert!(verification.ok);

    // Predicate proof works too.
    let predicate = build_proof(
        &vault,
        1,
        "docs/a.txt",
        &["size<=1024".to_string()],
        None,
        None,
    )
    .expect("predicate proof");
    assert_eq!(predicate["kind"], "limnium.custody.proof");
    assert!(predicate.get("case_id").is_none());

    // A report bound to another snapshot root is refused.
    let wrong = CustodyProofBinding {
        case_id: None,
        report_blake3: None,
        report_seq: Some(1),
        report_root: Some("f".repeat(64)),
    };
    let error =
        build_proof(&vault, 1, "docs/a.txt", &[], None, Some(&wrong)).expect_err("root mismatch");
    assert!(error.to_string().contains("does not match proof root"));
}
