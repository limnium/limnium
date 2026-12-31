//! End-to-end CLI journeys for post-quantum envelopes (#218):
//! hybrid `key generate --pq`, mixed-reader `key add`, `key rotate --pq`
//! version rejection, PQ recovery shares/kit, and the opt-in ML-DSA-65
//! manifest profile (`--ml-dsa` / `signing.mldsa`).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-pq-cli-{}-{name}-{n}", std::process::id()));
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
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    )
}

fn gen_identity(path: &Path, vault: &Path) -> String {
    let out = run_ok(
        &[
            "key",
            "generate",
            "--out",
            path.to_str().expect("utf8"),
            "--json",
        ],
        vault,
    );
    assert_eq!(out["algorithm"].as_str(), Some("x25519"));
    let public = out["public_key"].as_str().expect("public key").to_string();
    assert_eq!(public.len(), 64);
    public
}

fn gen_pq_identity(path: &Path, vault: &Path) -> String {
    let out = run_ok(
        &[
            "key",
            "generate",
            "--pq",
            "--out",
            path.to_str().expect("utf8"),
            "--json",
        ],
        vault,
    );
    assert_eq!(out["algorithm"].as_str(), Some("mlkem768-x25519"));
    let public = out["public_key"].as_str().expect("public key").to_string();
    assert_eq!(public.len(), 2432, "1216-byte hybrid ek hex");
    assert!(path.exists());
    public
}

fn unwrap_master(identity: &Path, vault: &Path) -> (String, u64) {
    let out = run_ok(
        &[
            "key",
            "unwrap",
            "--identity",
            identity.to_str().expect("utf8"),
            "--json",
        ],
        vault,
    );
    (
        out["master_key"].as_str().expect("master_key").to_string(),
        out["generation"].as_u64().expect("generation"),
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn pq_rotate_rewraps_and_old_x25519_reader_fails_cleanly() {
    let work = workdir("rotate");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"pq cli payload").expect("doc");

    let alice = work.join("alice.id");
    let bob = work.join("bob.id");
    let alice_pub = gen_identity(&alice, &vault);
    let bob_pub = gen_identity(&bob, &vault);
    run_ok(
        &[
            "init",
            "--recipient",
            &alice_pub,
            "--recipient",
            &bob_pub,
            "--json",
        ],
        &vault,
    );
    let snap = run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "day1",
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(snap["seq"].as_u64(), Some(1));
    let (master_before, _) = unwrap_master(&alice, &vault);
    let initial = run_ok(&["key", "list", "--json"], &vault);
    assert_eq!(initial["envelope_version"].as_u64(), Some(1));
    assert_eq!(initial["key_wrap"].as_str().map(str::len), Some(37));

    // Hybrid identity generation via CLI (text output included).
    let alice_pq = work.join("alice-pq.id");
    let bob_pq = work.join("bob-pq.id");
    let alice_pq_pub = gen_pq_identity(&alice_pq, &vault);
    let bob_pq_pub = gen_pq_identity(&bob_pq, &vault);
    let text_identity = work.join("text-pq.id");
    let generated_text = run(
        &[
            "key",
            "generate",
            "--pq",
            "--out",
            text_identity.to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(generated_text.status.success());
    let text = combined(&generated_text);
    assert!(text.contains("public key"), "{text}");
    assert!(text_identity.exists());

    // Rotate to hybrid X25519+ML-KEM-768 envelopes.
    let rotated = run_ok(
        &[
            "key",
            "rotate",
            "--pq",
            "--identity",
            alice.to_str().expect("utf8"),
            "--recipient",
            &alice_pq_pub,
            "--recipient",
            &bob_pq_pub,
            "--json",
        ],
        &vault,
    );
    assert_eq!(rotated["generation"].as_u64(), Some(2));
    assert_eq!(rotated["recipients"].as_array().map_or(0, Vec::len), 2);
    assert!(
        rotated["bytes_written"].as_u64().unwrap_or(u64::MAX) < 1_048_576,
        "rotation must stay tiny: {rotated}"
    );

    // Listing reports version 2 + hybrid algorithms (JSON and text).
    let listed = run_ok(&["key", "list", "--json"], &vault);
    assert_eq!(listed["envelope_version"].as_u64(), Some(2));
    assert_eq!(
        listed["key_wrap"].as_str(),
        Some("mlkem768-x25519-hkdf-sha256-xchacha20-poly1305")
    );
    for entry in listed["recipients"].as_array().expect("recipients") {
        assert_eq!(entry["algorithm"].as_str(), Some("mlkem768-x25519"));
        assert_eq!(
            entry["wrap_algorithm"].as_str(),
            Some("mlkem768-x25519-hkdf-sha256-xchacha20-poly1305")
        );
        assert_eq!(entry["recipient_id"].as_str().map_or(0, str::len), 16);
    }
    let listed_text = combined(&run(&["key", "list"], &vault));
    assert!(
        listed_text.contains("vault keys: generation 2"),
        "{listed_text}"
    );
    assert!(listed_text.contains("mlkem768-x25519"), "{listed_text}");
    assert!(listed_text.contains("2 recipient(s)"), "{listed_text}");

    // Rotated vault unwraps only through the hybrid path.
    let (alice_master, generation) = unwrap_master(&alice_pq, &vault);
    assert_eq!(generation, 2);
    assert_eq!(
        alice_master, master_before,
        "rotation preserves the master key"
    );
    let (bob_master, _) = unwrap_master(&bob_pq, &vault);
    assert_eq!(bob_master, master_before);

    // Old X25519 identities fail cleanly with a version error (JSON
    // and text error paths).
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
    let error_text = combined(&failed);
    assert!(error_text.contains("version 2"), "{error_text}");
    assert!(error_text.contains("hybrid"), "{error_text}");
    let failed_text = run_fail(
        &["key", "unwrap", "--identity", alice.to_str().expect("utf8")],
        &vault,
    );
    let text = combined(&failed_text);
    assert!(text.contains("version 2"), "{text}");

    // The pre-rotation snapshot restores through the hybrid identity and
    // fails closed for the classical identity.
    let dest = work.join("restored-pq");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--identity",
            alice_pq.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        b"pq cli payload"
    );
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
    let text = combined(&failed);
    assert!(text.contains("version 2"), "{text}");

    // Re-rotating an already-hybrid vault reuses its hybrid recipients;
    // the text report renders the rotation summary.
    let rerotated = run(
        &[
            "key",
            "rotate",
            "--pq",
            "--identity",
            alice_pq.to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(
        rerotated.status.success(),
        "{}",
        String::from_utf8_lossy(&rerotated.stderr)
    );
    let text = combined(&rerotated);
    assert!(text.contains("generation 3"), "{text}");
    assert!(text.contains("2 recipient(s)"), "{text}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn mixed_reader_cli_add_remove_and_hybrid_init() {
    let work = workdir("mixed");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("note.txt"), b"mixed cli").expect("note");

    let alice = work.join("alice.id");
    let bob_pq = work.join("bob-pq.id");
    let alice_pub = gen_identity(&alice, &vault);
    let bob_pq_pub = gen_pq_identity(&bob_pq, &vault);
    run_ok(&["init", "--recipient", &alice_pub, "--json"], &vault);

    // Adding a hybrid recipient upgrades to the mixed v3 envelope file;
    // both the classical and hybrid readers unwrap the same master key.
    let added = run_ok(
        &[
            "key",
            "add",
            "--recipient",
            &bob_pq_pub,
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(added["recipients"].as_array().map_or(0, Vec::len), 2);
    let listed = run_ok(&["key", "list", "--json"], &vault);
    assert_eq!(listed["envelope_version"].as_u64(), Some(3));
    let (x_master, _) = unwrap_master(&alice, &vault);
    let (pq_master, _) = unwrap_master(&bob_pq, &vault);
    assert_eq!(x_master, pq_master);

    // Backup with the hybrid identity and restore with the classical one.
    run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "mixed",
            "--identity",
            bob_pq.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let dest = work.join("restored");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        std::fs::read(dest.join("note.txt")).expect("restored"),
        b"mixed cli"
    );

    // Removing the classical recipient leaves a hybrid-only v2 file.
    let removed = run_ok(
        &[
            "key",
            "remove",
            "--recipient",
            &alice_pub,
            "--identity",
            bob_pq.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(removed["generation"].as_u64(), Some(2));
    let listed = run_ok(&["key", "list", "--json"], &vault);
    assert_eq!(listed["envelope_version"].as_u64(), Some(2));
    assert_eq!(listed["recipients"].as_array().map_or(0, Vec::len), 1);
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
    assert!(
        combined(&failed).contains("version 2"),
        "{}",
        combined(&failed)
    );
    assert_eq!(unwrap_master(&bob_pq, &vault).0, x_master);

    // Initializing directly with hybrid recipients writes a v2 vault.
    let pq_vault = work.join("pq-vault");
    let carol_pq = work.join("carol-pq.id");
    let carol_pq_pub = gen_pq_identity(&carol_pq, &pq_vault);
    let init = run_ok(&["init", "--recipient", &carol_pq_pub, "--json"], &pq_vault);
    assert_eq!(init["key_recipients"].as_u64(), Some(1));
    let listed = run_ok(&["key", "list", "--json"], &pq_vault);
    assert_eq!(listed["envelope_version"].as_u64(), Some(2));
    assert_eq!(
        listed["key_wrap"].as_str(),
        Some("mlkem768-x25519-hkdf-sha256-xchacha20-poly1305")
    );
    assert_eq!(unwrap_master(&carol_pq, &pq_vault).1, 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn pq_recovery_shares_and_recovery_kit() {
    let work = workdir("recovery");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"pq recovery cli").expect("doc");

    let alice_pq = work.join("alice-pq.id");
    let alice_pub = gen_pq_identity(&alice_pq, &vault);
    run_ok(&["init", "--recipient", &alice_pub, "--json"], &vault);
    let (master, _) = unwrap_master(&alice_pq, &vault);
    run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "day1",
            "--identity",
            alice_pq.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );

    // The recovery plan reports the hybrid recipient metadata.
    let plan = run_ok(&["recovery", "plan", "--json"], &vault);
    assert_eq!(plan["keys"]["encrypted"].as_bool(), Some(true));
    assert_eq!(
        plan["keys"]["key_wrap"].as_str(),
        Some("mlkem768-x25519-hkdf-sha256-xchacha20-poly1305")
    );
    assert_eq!(plan["keys"]["recipients"].as_array().map_or(0, Vec::len), 1);
    assert_eq!(
        plan["keys"]["recipients"][0]["wrap_algorithm"].as_str(),
        Some("mlkem768-x25519-hkdf-sha256-xchacha20-poly1305")
    );

    // Split with the hybrid identity, then recover to a hybrid identity
    // (--pq): keeps the vault all-hybrid v2.
    let split = run_ok(
        &[
            "key",
            "split",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--identity",
            alice_pq.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let shares: Vec<String> = split["shares"]
        .as_array()
        .expect("shares")
        .iter()
        .map(|value| value.as_str().expect("share").to_string())
        .collect();
    assert_eq!(shares.len(), 3);

    let rescued_pq = work.join("rescued-pq.id");
    let recovered = run_ok(
        &[
            "key",
            "recover",
            "--pq",
            "--share",
            &shares[0],
            "--share",
            &shares[2],
            "--out",
            rescued_pq.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(recovered["algorithm"].as_str(), Some("mlkem768-x25519"));
    assert_eq!(recovered["public_key"].as_str().map_or(0, str::len), 2432);
    assert_eq!(recovered["recipients"].as_array().map_or(0, Vec::len), 2);
    let listed = run_ok(&["key", "list", "--json"], &vault);
    assert_eq!(listed["envelope_version"].as_u64(), Some(2));
    assert_eq!(unwrap_master(&rescued_pq, &vault).0, master);
    assert_eq!(unwrap_master(&alice_pq, &vault).0, master);

    // Recovery to a classical identity mixes readers (v3) and restores.
    let rescued_x = work.join("rescued-x.id");
    let recovered_x = run_ok(
        &[
            "key",
            "recover",
            "--share",
            &shares[1],
            "--share",
            &shares[2],
            "--out",
            rescued_x.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(recovered_x["algorithm"].as_str(), Some("x25519"));
    assert_eq!(recovered_x["public_key"].as_str().map_or(0, str::len), 64);
    let listed = run_ok(&["key", "list", "--json"], &vault);
    assert_eq!(listed["envelope_version"].as_u64(), Some(3));
    assert_eq!(unwrap_master(&rescued_x, &vault).0, master);
    let dest = work.join("restored");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--identity",
            rescued_x.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        b"pq recovery cli"
    );

    // The recovery kit bundle/verify path still works on a PQ vault.
    let bin = work.join("fake-bin");
    std::fs::create_dir_all(&bin).expect("bin");
    let names = if cfg!(windows) {
        ["limnium.exe", "limniumd.exe"]
    } else {
        ["limnium", "limniumd"]
    };
    for name in names {
        std::fs::write(bin.join(name), format!("#!/bin/sh\necho {name}\n")).expect("bin");
    }
    let kit = work.join("kit");
    let bundle = run_ok(
        &[
            "recovery",
            "bundle",
            "--to",
            kit.to_str().expect("utf8"),
            "--bin-dir",
            bin.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(bundle["latest_seq"].as_u64(), Some(1));
    let runbook = std::fs::read_to_string(kit.join("RECOVERY.md")).expect("runbook");
    assert!(runbook.contains("mixed-x25519-mlkem768"), "{runbook}");
    let verified = run_ok(
        &["recovery", "verify", kit.to_str().expect("utf8"), "--json"],
        &vault,
    );
    assert_eq!(verified["ok"].as_bool(), Some(true), "{verified}");
}

fn sign_sidecar(vault: &Path, sig_name: &str) -> Vec<u8> {
    std::fs::read(vault.join("snapshots").join(sig_name)).expect("sig sidecar")
}

#[test]
#[allow(clippy::too_many_lines)]
fn ml_dsa_manifest_profile_cli_and_ed25519_transition() {
    let work = workdir("mldsa");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"mldsa manifest cli").expect("doc");
    run_ok(&["init", "--json"], &vault);

    let ed_key = work.join("signer.pem");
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
    assert_eq!(ed["algorithm"].as_str(), Some("ed25519"));
    assert_eq!(ed["public_key"].as_str().map_or(0, str::len), 64);
    let pq_key = work.join("signer-mldsa.pem");
    let pq = run_ok(
        &[
            "key",
            "generate-signing",
            "--ml-dsa",
            "--out",
            pq_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(pq["algorithm"].as_str(), Some("ml-dsa-65"));
    assert_eq!(pq["public_key"].as_str().map_or(0, str::len), 3904);
    let pem = std::fs::read_to_string(&pq_key).expect("pem");
    assert!(
        pem.contains("-----BEGIN ML-DSA-65 PRIVATE KEY-----"),
        "{pem}"
    );

    // Default (Ed25519) manifest signature is unchanged.
    let ed_snap = run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "ed",
            "--signing-key",
            ed_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let ed_sig = sign_sidecar(&vault, ed_snap["signature"].as_str().expect("sig"));
    assert_eq!(ed_sig.len(), 134);
    assert_eq!(ed_sig[4], 1);

    // ML-DSA key without the opt-in fails closed with guidance.
    let failed = run_fail(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "pq-denied",
            "--signing-key",
            pq_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(
        combined(&failed).contains("--ml-dsa"),
        "{}",
        combined(&failed)
    );
    // --ml-dsa with an Ed25519 key is refused.
    let failed = run_fail(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "ed-denied",
            "--ml-dsa",
            "--signing-key",
            ed_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(
        combined(&failed).contains("ML-DSA-65"),
        "{}",
        combined(&failed)
    );
    // --ml-dsa without a signing key is refused.
    let failed = run_fail(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "no-key",
            "--ml-dsa",
            "--json",
        ],
        &vault,
    );
    assert!(
        combined(&failed).contains("--signing-key"),
        "{}",
        combined(&failed)
    );

    // Opt-in via --ml-dsa signs the new snapshot with ML-DSA-65.
    let pq_snap = run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "pq",
            "--ml-dsa",
            "--signing-key",
            pq_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let pq_sig = sign_sidecar(&vault, pq_snap["signature"].as_str().expect("sig"));
    assert_eq!(&pq_sig[..4], b"LMSG");
    assert_eq!(pq_sig[4], 2, "scheme-tagged v2 limsig");
    assert_eq!(pq_sig[5], 2, "ML-DSA-65 scheme id");
    assert_eq!(pq_sig.len(), 5300);

    // Both the old Ed25519 manifest and the new ML-DSA manifest verify,
    // and the signers list pins both schemes.
    let verified = run_ok(&["verify", "--json"], &vault);
    assert!(
        verified["failed"].as_array().is_some_and(Vec::is_empty),
        "{verified}"
    );
    let signers: Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("keys/signers.json")).expect("signers"),
    )
    .expect("signers json");
    let entries = signers["signers"].as_array().expect("signers array");
    assert!(entries
        .iter()
        .any(|entry| entry.as_str().is_some_and(|s| s.starts_with("ml-dsa-65:"))));
    assert!(entries
        .iter()
        .any(|entry| entry.as_str() == ed["public_key"].as_str()));

    for seq in [1u64, 2u64] {
        let dest = work.join(format!("restore-{seq}"));
        run_ok(
            &[
                "restore",
                &seq.to_string(),
                "--to",
                dest.to_str().expect("utf8"),
                "--json",
            ],
            &vault,
        );
        assert_eq!(
            std::fs::read(dest.join("doc.txt")).expect("restored"),
            b"mldsa manifest cli"
        );
    }

    // Tampering the ML-DSA manifest fails verification.
    let manifest_path = vault
        .join("snapshots")
        .join(pq_snap["manifest"].as_str().expect("manifest"));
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
    let verified = run_ok(&["verify", "--json"], &vault);
    assert!(verified["failed"].as_array().is_some_and(Vec::is_empty));

    // Vault config `[signing] mldsa = true` opts in without the flag,
    // and the profile requires an ML-DSA signing key.
    let toml_path = vault.join("vault.toml");
    let toml = std::fs::read_to_string(&toml_path).expect("vault.toml");
    assert!(toml.contains("mldsa = false"), "{toml}");
    std::fs::write(&toml_path, toml.replace("mldsa = false", "mldsa = true"))
        .expect("enable signing.mldsa");
    let config_snap = run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "pq-config",
            "--signing-key",
            pq_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let config_sig = sign_sidecar(&vault, config_snap["signature"].as_str().expect("sig"));
    assert_eq!(config_sig[4], 2);
    assert_eq!(config_sig[5], 2);
    let failed = run_fail(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "ed-config-mismatch",
            "--signing-key",
            ed_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(
        combined(&failed).contains("ML-DSA-65 signing key"),
        "{}",
        combined(&failed)
    );

    // The literal dotted `signing.mldsa = true` form works too.
    std::fs::write(
        &toml_path,
        "signing.mldsa = true\n[vault]\nlocator_class = \"local\"\n",
    )
    .expect("dotted vault.toml");
    let dotted_snap = run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "pq-dotted",
            "--signing-key",
            pq_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let dotted_sig = sign_sidecar(&vault, dotted_snap["signature"].as_str().expect("sig"));
    assert_eq!(dotted_sig[4], 2);
    assert_eq!(dotted_sig[5], 2);
    let verified = run_ok(&["verify", "--json"], &vault);
    assert!(
        verified["failed"].as_array().is_some_and(Vec::is_empty),
        "all manifests verify across schemes: {verified}"
    );
}
