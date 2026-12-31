//! End-to-end CLI journeys for crypto-agility (#292): `crypto
//! inventory`, `crypto migrate-plan`, `crypto migrate --to cnsa2`,
//! profile downgrade rejection, and dual-signature transitions.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-crypto-agility-cli-{}-{name}-{n}",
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
        .env_remove("LIMNIUM_IDENTITY")
        .env_remove("LIMNIUM_SIGNING_KEY")
        .output()
        .expect("spawn limnium")
}

fn run_ok(args: &[&str], vault: &Path) -> Value {
    let out = run(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "`limnium {}` did not print JSON ({e}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn run_fail(args: &[&str], vault: &Path) -> Output {
    let out = run(args, vault);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout)
    );
    out
}

fn combined(out: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn gen_identity(path: &Path, vault: &Path, extra: &[&str]) -> String {
    let mut args = vec![
        "key",
        "generate",
        "--out",
        path.to_str().expect("utf8"),
        "--json",
    ];
    args.extend_from_slice(extra);
    let out = run_ok(&args, vault);
    out["public_key"].as_str().expect("public key").to_string()
}

#[test]
#[allow(clippy::too_many_lines)]
fn inventory_reports_envelopes_hybrid_identities_and_mldsa_signers() {
    let work = workdir("inventory");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"inventory payload").expect("doc");

    let alice = work.join("alice.id");
    let alice_pub = gen_identity(&alice, &vault, &[]);
    run_ok(&["init", "--recipient", &alice_pub, "--json"], &vault);

    // Add a hybrid recipient → mixed v3 envelopes.
    let hybrid = work.join("hybrid.id");
    let hybrid_pub = gen_identity(&hybrid, &vault, &["--pq"]);
    run_ok(
        &[
            "key",
            "add",
            "--recipient",
            &hybrid_pub,
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );

    // Pin an Ed25519 and an ML-DSA-65 signer and sign a manifest with
    // ML-DSA-65.
    let ed_key = work.join("ed.pem");
    run_ok(
        &[
            "key",
            "generate-signing",
            "--out",
            ed_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    // Pin the Ed25519 signer with an Ed25519-signed manifest.
    run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "ed",
            "--signing-key",
            ed_key.to_str().expect("utf8"),
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let mldsa_key = work.join("mldsa.pem");
    run_ok(
        &[
            "key",
            "generate-signing",
            "--ml-dsa",
            "--out",
            mldsa_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "signed",
            "--ml-dsa",
            "--signing-key",
            mldsa_key.to_str().expect("utf8"),
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );

    let inventory = run_ok(&["crypto", "inventory", "--json"], &vault);
    assert_eq!(inventory["schema"].as_u64(), Some(1));
    assert_eq!(inventory["profile"].as_str(), Some("classical"));
    assert_eq!(inventory["key_wrap"]["envelope_version"].as_u64(), Some(3));
    assert_eq!(
        inventory["key_wrap"]["recipients"].as_array().map(Vec::len),
        Some(2)
    );
    let algorithms: Vec<&str> = inventory["key_wrap"]["recipients"]
        .as_array()
        .expect("recipients")
        .iter()
        .filter_map(|r| r["algorithm"].as_str())
        .collect();
    assert!(algorithms.contains(&"x25519"), "{algorithms:?}");
    assert!(algorithms.contains(&"mlkem768-x25519"), "{algorithms:?}");
    let signers: Vec<&str> = inventory["signers"]
        .as_array()
        .expect("signers")
        .iter()
        .filter_map(|s| s["scheme"].as_str())
        .collect();
    assert!(signers.contains(&"ed25519"), "{signers:?}");
    assert!(signers.contains(&"ml-dsa-65"), "{signers:?}");
    assert_eq!(
        inventory["signatures"]["by_scheme"]["ml-dsa-65"].as_u64(),
        Some(1)
    );
    assert_eq!(
        inventory["key_wrap"]["custody"]["provider"].as_str(),
        Some("software")
    );
    assert_eq!(
        inventory["key_wrap"]["custody"]["exportable"].as_bool(),
        Some(true)
    );
    let registry_ids: Vec<&str> = inventory["registry"]
        .as_array()
        .expect("registry")
        .iter()
        .filter_map(|e| e["id"].as_str())
        .collect();
    assert!(registry_ids.contains(&"ml-kem-1024"));
    assert!(registry_ids.contains(&"ml-dsa-87"));

    // Neither identity secret nor any private key material appears.
    let text = serde_json::to_string(&inventory).expect("json");
    let identity_doc = std::fs::read_to_string(&alice).expect("identity");
    let doc: Value = serde_json::from_str(&identity_doc).expect("identity json");
    let secret = doc["secret_key"].as_str().expect("secret_key");
    assert!(!text.contains(secret), "identity secret leaked");
    assert!(
        !text.contains(alice_pub.as_str()),
        "full public key not needed in inventory"
    );

    // Human output renders the same inventory.
    let human = combined(&run(&["crypto", "inventory"], &vault));
    assert!(human.contains("crypto inventory"), "{human}");
    assert!(human.contains("version 3"), "{human}");
    assert!(human.contains("mlkem768-x25519"), "{human}");
    assert!(human.contains("ml-dsa-65"), "{human}");
    assert!(!human.contains(secret), "human output leaked a secret");
}

#[test]
#[allow(clippy::too_many_lines)]
fn migrate_plan_and_apply_to_cnsa2_restores_byte_exact_and_rejects_old_readers() {
    let work = workdir("migrate");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let payload = b"cnsa2 migration restores these exact bytes";
    std::fs::write(src.join("doc.txt"), payload).expect("doc");

    let alice = work.join("alice.id");
    let alice_pub = gen_identity(&alice, &vault, &[]);
    run_ok(&["init", "--recipient", &alice_pub, "--json"], &vault);
    run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "pre",
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );

    // Migration plan reports the v1 envelope gap and a remediation step.
    let plan = run_ok(
        &["crypto", "migrate-plan", "--to", "cnsa2", "--json"],
        &vault,
    );
    assert_eq!(plan["target_profile"].as_str(), Some("cnsa2"));
    assert_eq!(plan["ready"].as_bool(), Some(false));
    assert!(plan["gaps"]
        .as_array()
        .expect("gaps")
        .iter()
        .any(|g| g["code"].as_str() == Some("envelope-version")));
    assert!(plan["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .any(|s| s["id"].as_str() == Some("rotate-envelope")));
    let plan_human = combined(&run(&["crypto", "migrate-plan", "--to", "cnsa2"], &vault));
    assert!(plan_human.contains("crypto migration plan"), "{plan_human}");
    assert!(plan_human.contains("envelope-version"), "{plan_human}");

    // New CNSA 2.0 ML-KEM-1024 identity.
    let cnsa = work.join("cnsa.id");
    let cnsa_pub = gen_identity(&cnsa, &vault, &["--cnsa2"]);
    assert_eq!(cnsa_pub.len(), 1568 * 2);

    // Apply the migration.
    let report = run_ok(
        &[
            "crypto",
            "migrate",
            "--to",
            "cnsa2",
            "--identity",
            alice.to_str().expect("utf8"),
            "--recipient",
            &cnsa_pub,
            "--json",
        ],
        &vault,
    );
    assert_eq!(report["rotated"].as_bool(), Some(true));
    assert_eq!(report["envelope_version"].as_u64(), Some(4));
    assert_eq!(
        report["wrap_algorithm"].as_str(),
        Some("mlkem1024-hkdf-sha384-aes256gcm")
    );
    assert_eq!(report["target_profile"].as_str(), Some("cnsa2"));
    assert_eq!(report["profile_set"].as_bool(), Some(true));

    // Key listing reports v4 + ML-KEM-1024.
    let listed = run_ok(&["key", "list", "--json"], &vault);
    assert_eq!(listed["envelope_version"].as_u64(), Some(4));
    assert_eq!(listed["generation"].as_u64(), Some(2));
    assert_eq!(
        listed["key_wrap"].as_str(),
        Some("mlkem1024-hkdf-sha384-aes256gcm")
    );
    assert_eq!(
        listed["recipients"][0]["algorithm"].as_str(),
        Some("ml-kem-1024")
    );

    // New identity unwraps the same master key and restores byte-exact.
    let master_new = run_ok(
        &[
            "key",
            "unwrap",
            "--identity",
            cnsa.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(master_new["generation"].as_u64(), Some(2));
    let dest = work.join("restored");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--identity",
            cnsa.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        payload
    );

    // Old X25519 identity fails closed with a clean version-4 error.
    let failed = run_fail(
        &[
            "key",
            "unwrap",
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let error = combined(&failed);
    assert!(error.contains("version 4"), "{error}");
    assert!(error.contains("ML-KEM-1024"), "{error}");
    let denied = work.join("restored-old");
    let failed = run_fail(
        &[
            "restore",
            "1",
            "--to",
            denied.to_str().expect("utf8"),
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let error = combined(&failed);
    assert!(error.contains("version 4"), "{error}");

    // Inventory reflects the cnsa2 profile and v4 envelopes.
    let inventory = run_ok(&["crypto", "inventory", "--json"], &vault);
    assert_eq!(inventory["profile"].as_str(), Some("cnsa2"));
    assert_eq!(inventory["key_wrap"]["envelope_version"].as_u64(), Some(4));
    assert_eq!(
        inventory["key_wrap"]["key_wrap"].as_str(),
        Some("mlkem1024-hkdf-sha384-aes256gcm")
    );

    // Fail-closed downgrade rejection: adding a classical recipient or
    // signing with Ed25519 is refused once profile = cnsa2.
    let eve = work.join("eve.id");
    let eve_pub = gen_identity(&eve, &vault, &[]);
    let failed = run_fail(
        &[
            "key",
            "add",
            "--recipient",
            &eve_pub,
            "--identity",
            cnsa.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(
        combined(&failed).contains("refuses downgrade"),
        "{}",
        combined(&failed)
    );
    let ed_key = work.join("ed.pem");
    run_ok(
        &[
            "key",
            "generate-signing",
            "--out",
            ed_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let failed = run_fail(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "weak",
            "--signing-key",
            ed_key.to_str().expect("utf8"),
            "--identity",
            cnsa.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(
        combined(&failed).contains("refuses signing key scheme"),
        "{}",
        combined(&failed)
    );

    // Re-migrating is a no-op; profile show reports cnsa2.
    let noop = run_ok(&["crypto", "migrate", "--to", "cnsa2", "--json"], &vault);
    assert_eq!(noop["rotated"].as_bool(), Some(false));
    let profile = run_ok(&["crypto", "profile", "show", "--json"], &vault);
    assert_eq!(profile["profile"].as_str(), Some("cnsa2"));
    let profile_human = combined(&run(&["crypto", "profile", "show"], &vault));
    assert!(
        profile_human.contains("crypto profile: cnsa2"),
        "{profile_human}"
    );
    let _ = cnsa;
}

#[test]
fn dual_signature_transition_sidecar_verifies_both_schemes() {
    let work = workdir("dual");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"dual signature payload").expect("doc");
    run_ok(&["init", "--json"], &vault);

    let ed_key = work.join("ed.pem");
    let ed = run_ok(
        &[
            "key",
            "generate-signing",
            "--out",
            ed_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let cnsa_key = work.join("mldsa87.pem");
    let cnsa = run_ok(
        &[
            "key",
            "generate-signing",
            "--ml-dsa-87",
            "--out",
            cnsa_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(cnsa["algorithm"].as_str(), Some("ml-dsa-87"));
    assert_eq!(cnsa["public_key"].as_str().map_or(0, str::len), 2592 * 2);

    let snap = run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "dual",
            "--signing-key",
            ed_key.to_str().expect("utf8"),
            "--transition-signing-key",
            cnsa_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let sig_name = snap["signature"].as_str().expect("signature");
    let sig = std::fs::read(vault.join("snapshots").join(sig_name)).expect("sidecar");
    // Ed25519 v1 (134 bytes) + ML-DSA-87 v2 (4+1+1+1+32+2592+4627).
    assert_eq!(sig.len(), 134 + 4 + 1 + 1 + 1 + 32 + 2592 + 4627);
    assert_eq!(&sig[..4], b"LMSG");
    assert_eq!(sig[4], 1);
    // The second blob starts at byte 134 with the ML-DSA-87 scheme id 3.
    assert_eq!(&sig[134..138], b"LMSG");
    assert_eq!(sig[134 + 4], 2);
    assert_eq!(sig[134 + 5], 3);

    // Both signers are pinned; verification succeeds; restore works.
    let signers: Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("keys/signers.json")).expect("signers"),
    )
    .expect("signers json");
    let entries = signers["signers"].as_array().expect("signers array");
    assert!(entries
        .iter()
        .any(|e| e.as_str() == ed["public_key"].as_str()));
    assert!(entries
        .iter()
        .any(|e| e.as_str().is_some_and(|s| s.starts_with("ml-dsa-87:"))));
    let verified = run_ok(&["verify", "--json"], &vault);
    assert!(
        verified["failed"].as_array().is_some_and(Vec::is_empty),
        "{verified}"
    );
    let dest = work.join("restored");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        b"dual signature payload"
    );

    // Tampering a single byte fails verification.
    let manifest_name = snap["manifest"].as_str().expect("manifest");
    let manifest_path = vault.join("snapshots").join(manifest_name);
    let original = std::fs::read(&manifest_path).expect("manifest");
    let mut tampered = original.clone();
    tampered[0] ^= 0xFF;
    std::fs::write(&manifest_path, &tampered).expect("tamper");
    let failed = run_fail(&["verify", "--json"], &vault);
    assert!(
        combined(&failed).contains("signature"),
        "{}",
        combined(&failed)
    );
    std::fs::write(&manifest_path, &original).expect("restore manifest");
}
