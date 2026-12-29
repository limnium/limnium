//! Engine 0.4 surface (#201): `limnium prove|prove-verify` selective
//! disclosure proofs and `limnium storage-anchor|storage-anchor-verify`
//! OpenTimestamps-compatible anchor proofs.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-engine-surface-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_json(args: &[&str], vault: &Path) -> serde_json::Value {
    let out = run(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}):\nstdout: {}\nstderr: {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "`limnium {}` did not print JSON ({error}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn run_fail(args: &[&str], vault: &Path) -> String {
    let out = run(args, vault);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn prove_and_prove_verify_membership_and_predicates() {
    let work = workdir("prove");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(src.join("docs")).expect("src");
    std::fs::write(src.join("docs/secret.txt"), b"the launch code is 0000").expect("secret");
    let big: Vec<u8> = (0..400_000).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    std::fs::write(src.join("big.bin"), &big).expect("big");
    run_json(&["init", "--json"], &vault);
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "one",
            "--json",
        ],
        &vault,
    );

    // Membership proof for a small (inline) file.
    let proof_doc = work.join("membership.json");
    let proved = run_json(
        &[
            "prove",
            "1",
            "docs/secret.txt",
            "--out",
            proof_doc.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(proved["proof_type"], "membership", "{proved}");
    assert_eq!(proved["path"], "docs/secret.txt");
    assert_eq!(proved["seq"], 1);
    assert_eq!(proved["version"], 1);
    let root = proved["root"].as_str().expect("root").to_string();
    assert_eq!(root.len(), 64, "{root}");
    let digest = proved["content_digest"]
        .as_str()
        .expect("digest")
        .to_string();
    assert_eq!(digest.len(), 64);
    assert!(proof_doc.is_file());
    let doc_text = std::fs::read_to_string(&proof_doc).expect("doc");
    assert!(
        doc_text.contains("\"proof_type\": \"membership\""),
        "{doc_text}"
    );

    // Verify against the declared root and an explicit root.
    let verified = run_json(
        &["prove-verify", proof_doc.to_str().expect("utf8"), "--json"],
        &vault,
    );
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["proof_type"], "membership");
    assert_eq!(verified["path"], "/docs/secret.txt");
    assert_eq!(verified["root"], root);
    assert_eq!(verified["size"], 23);
    let verified = run_json(
        &[
            "prove-verify",
            proof_doc.to_str().expect("utf8"),
            "--root",
            &root,
            "--json",
        ],
        &vault,
    );
    assert_eq!(verified["ok"], true, "{verified}");

    // Wrong expected root fails verification.
    let wrong = run_fail(
        &[
            "prove-verify",
            proof_doc.to_str().expect("utf8"),
            "--root",
            &"00".repeat(32),
            "--json",
        ],
        &vault,
    );
    assert!(wrong.contains("error"), "{wrong}");

    // Tampered proof document fails verification.
    let tampered = work.join("tampered.json");
    std::fs::write(
        &tampered,
        doc_text.replace("docs/secret.txt", "docs/other.txt"),
    )
    .expect("tampered");
    let failed = run_fail(
        &["prove-verify", tampered.to_str().expect("utf8"), "--json"],
        &vault,
    );
    assert!(!failed.is_empty(), "tampered proof must fail verification");

    // Predicate proof: size<=N holds, proves and verifies.
    let pred_doc = work.join("predicate.json");
    let proved = run_json(
        &[
            "prove",
            "1",
            "docs/secret.txt",
            "--predicate",
            "size<=100",
            "--out",
            pred_doc.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(proved["proof_type"], "predicate", "{proved}");
    assert_eq!(proved["predicates"], serde_json::json!(["size<=100"]));
    let verified = run_json(
        &["prove-verify", pred_doc.to_str().expect("utf8"), "--json"],
        &vault,
    );
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["proof_type"], "predicate");
    assert_eq!(verified["predicates"], serde_json::json!(["size<=100"]));

    // A predicate that does not hold is refused at generation time.
    let refused = run_fail(
        &[
            "prove",
            "1",
            "docs/secret.txt",
            "--predicate",
            "size<=1",
            "--json",
        ],
        &vault,
    );
    assert!(refused.contains("error"), "{refused}");
    let bad_predicate = run_fail(
        &[
            "prove",
            "1",
            "docs/secret.txt",
            "--predicate",
            "bogus=1",
            "--json",
        ],
        &vault,
    );
    assert!(
        bad_predicate.contains("unknown predicate"),
        "{bad_predicate}"
    );

    // hash-prefix predicate using the disclosed content digest.
    let prefix = &digest[..8];
    let hash_doc = work.join("hash.json");
    let proved = run_json(
        &[
            "prove",
            "1",
            "docs/secret.txt",
            "--predicate",
            &format!("hash-prefix={prefix}"),
            "--out",
            hash_doc.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(proved["proof_type"], "predicate");
    let verified = run_json(
        &["prove-verify", hash_doc.to_str().expect("utf8"), "--json"],
        &vault,
    );
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(
        verified["predicates"],
        serde_json::json!([format!("hash-prefix={prefix}")])
    );

    // Slice-backed file membership proof.
    let big_doc = work.join("big.json");
    let proved = run_json(
        &[
            "prove",
            "1",
            "big.bin",
            "--out",
            big_doc.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(proved["proof_type"], "membership");
    let verified = run_json(
        &["prove-verify", big_doc.to_str().expect("utf8"), "--json"],
        &vault,
    );
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["size"], 400_000);
    assert!(
        !verified["drop_ids"]
            .as_array()
            .expect("drop ids")
            .is_empty(),
        "slice-backed proof lists the file's drop ids"
    );

    // Unknown snapshot fails.
    let missing = run_fail(&["prove", "99", "docs/secret.txt", "--json"], &vault);
    assert!(!missing.is_empty(), "unknown snapshot must report an error");
}

#[test]
#[allow(clippy::too_many_lines)]
fn storage_anchor_and_verify_pending_and_bitcoin_header() {
    let work = workdir("anchor");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"anchor me").expect("doc");
    run_json(&["init", "--json"], &vault);
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "one",
            "--json",
        ],
        &vault,
    );
    let proved = run_json(&["prove", "1", "doc.txt", "--json"], &vault);
    let manifest_root = proved["root"].as_str().expect("root").to_string();

    let anchor_file = work.join("anchor.json");
    let ots_file = work.join("anchor.ots");
    let anchored = run_json(&["storage-anchor", "--json"], &vault);
    assert_eq!(anchored["seq"], 1);
    assert_eq!(anchored["root"], manifest_root);
    assert_eq!(anchored["proof"]["format"], "limnifs-anchor-v1");
    assert_eq!(anchored["proof"]["digest"], manifest_root);
    assert_eq!(anchored["proof"]["attestation"]["kind"], "pending");
    assert!(anchored["proof"]["attestation"]["calendar"]
        .as_str()
        .is_some());

    // --out and --ots-out write both formats.
    let anchored = run_json(
        &[
            "storage-anchor",
            "--seq",
            "1",
            "--calendar",
            "https://example.invalid/ots",
            "--out",
            anchor_file.to_str().expect("utf8"),
            "--ots-out",
            ots_file.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        anchored["proof"]["attestation"]["calendar"],
        "https://example.invalid/ots"
    );
    assert!(anchor_file.is_file());
    let ots_bytes = std::fs::read(&ots_file).expect("ots bytes");
    assert!(!ots_bytes.is_empty(), "ots file written");

    // Verify JSON and .ots forms.
    let verified = run_json(
        &[
            "storage-anchor-verify",
            anchor_file.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["status"], "pending");
    assert_eq!(verified["digest"], manifest_root);
    assert_eq!(verified["root"], manifest_root);
    let verified_ots = run_json(
        &[
            "storage-anchor-verify",
            ots_file.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(verified_ots["ok"], true, "{verified_ots}");
    assert_eq!(verified_ots["status"], "pending");

    // Explicit root must match.
    let verified = run_json(
        &[
            "storage-anchor-verify",
            anchor_file.to_str().expect("utf8"),
            "--root",
            &manifest_root,
            "--json",
        ],
        &vault,
    );
    assert_eq!(verified["ok"], true, "{verified}");
    let wrong_root = run_fail(
        &[
            "storage-anchor-verify",
            anchor_file.to_str().expect("utf8"),
            "--root",
            &"11".repeat(32),
            "--json",
        ],
        &vault,
    );
    assert!(!wrong_root.is_empty(), "wrong root must report an error");

    // Bitcoin block-header attestation: build a header whose merkle
    // root equals the anchored digest and verify it as `verified`.
    let mut header = vec![0u8; 80];
    header[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    let digest_bytes = unhex(&manifest_root);
    header[36..68].copy_from_slice(&digest_bytes);
    header[68..72].copy_from_slice(&1_700_000_000u32.to_le_bytes());
    header[72..76].copy_from_slice(&0x1d00_ffffu32.to_le_bytes());
    header[76..80].copy_from_slice(&42u32.to_le_bytes());
    let header_hex = hex_of(&header);

    let mut bitcoin_proof: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&anchor_file).expect("anchor json")).expect("json");
    bitcoin_proof["attestation"] = serde_json::json!({
        "kind": "bitcoin-block-header",
        "height": 800_000,
        "header": header_hex,
    });
    let bitcoin_file = work.join("anchor-bitcoin.json");
    std::fs::write(
        &bitcoin_file,
        serde_json::to_vec_pretty(&bitcoin_proof).expect("json"),
    )
    .expect("write");
    let verified = run_json(
        &[
            "storage-anchor-verify",
            bitcoin_file.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["status"], "verified");
    assert_eq!(verified["block_height"], 800_000);
    assert_eq!(verified["block_time"], 1_700_000_000);
    assert_eq!(verified["merkle_root"], manifest_root);

    // Header supplied separately (hex) also verifies; a conflicting
    // header is refused.
    let verified = run_json(
        &[
            "storage-anchor-verify",
            bitcoin_file.to_str().expect("utf8"),
            "--header",
            &header_hex,
            "--json",
        ],
        &vault,
    );
    assert_eq!(verified["ok"], true, "{verified}");
    let mut wrong_header = vec![0u8; 80];
    wrong_header[68..72].copy_from_slice(&1_700_000_001u32.to_le_bytes());
    let conflict = run_fail(
        &[
            "storage-anchor-verify",
            bitcoin_file.to_str().expect("utf8"),
            "--header",
            &hex_of(&wrong_header),
            "--json",
        ],
        &vault,
    );
    assert!(conflict.contains("error"), "{conflict}");

    // Human output paths render without JSON.
    let text = run(&["prove", "1", "doc.txt"], &vault);
    assert!(text.status.success());
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("proof (membership)"), "{text}");
    let text = run(&["storage-anchor"], &vault);
    assert!(text.status.success());
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("storage anchor"), "{text}");
    let text = run(
        &[
            "storage-anchor-verify",
            bitcoin_file.to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(text.status.success());
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("verified"), "{text}");
}
