//! End-to-end CLI journeys for external-key custody (#293): mock KMS
//! bind/unlock/rotate/unbind, mixed software + KMS recipients, custody
//! policy enforcement, and external ML-DSA-87 signing verified offline.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const TOKEN_VALUE: &str = "cli-mock-kms-token-value";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-external-custody-cli-{}-{name}-{n}",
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

fn run_kms(args: &[&str], vault: &Path, kms_dir: &Path, extra_env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_limnium"));
    command
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .env("LIMNIUM_KMS_MOCK_DIR", kms_dir)
        .env("LIMNIUM_KMS_CREDENTIAL_REF", "env:LIMNIUM_KMS_TOKEN")
        .env("LIMNIUM_KMS_TOKEN", TOKEN_VALUE)
        .env("LIMNIUM_KMS_KEY_PREFIX", "tenant-cli")
        .env_remove("LIMNIUM_IDENTITY")
        .env_remove("LIMNIUM_SIGNING_KEY")
        .env_remove("LIMNIUM_KMS_FAIL")
        .env_remove("LIMNIUM_TLS_KX");
    for (key, value) in extra_env {
        if value.is_empty() {
            command.env_remove(key);
        } else {
            command.env(key, value);
        }
    }
    command.output().expect("spawn limnium")
}

fn combined(out: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn run_ok_env(args: &[&str], vault: &Path, kms_dir: &Path, extra_env: &[(&str, &str)]) -> Value {
    let out = run_kms(args, vault, kms_dir, extra_env);
    assert!(
        out.status.success(),
        "`limnium {}` failed: {}",
        args.join(" "),
        combined(&out)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "`limnium {}` did not print JSON ({e}): {}",
            args.join(" "),
            combined(&out)
        )
    })
}

fn run_fail_env(args: &[&str], vault: &Path, kms_dir: &Path, extra_env: &[(&str, &str)]) -> Output {
    let out = run_kms(args, vault, kms_dir, extra_env);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded: {}",
        args.join(" "),
        combined(&out)
    );
    out
}

fn gen_identity(path: &Path, vault: &Path, kms_dir: &Path) -> String {
    let out = run_ok_env(
        &[
            "key",
            "generate",
            "--out",
            path.to_str().expect("utf8"),
            "--json",
        ],
        vault,
        kms_dir,
        &[],
    );
    out["public_key"].as_str().expect("public key").to_string()
}

fn vault_contains(vault_dir: &Path, needle: &str) -> bool {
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

fn mock_store(kms_dir: &Path, provider: &str) -> Value {
    let text =
        std::fs::read_to_string(kms_dir.join(format!("{provider}.json"))).expect("mock store");
    serde_json::from_str(&text).expect("mock store JSON")
}

#[test]
#[allow(clippy::too_many_lines)]
fn bind_mock_kms_snapshot_restore_rotate_unbind_and_no_secret_leak() {
    let work = workdir("kms");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let kms_dir = work.join("kms");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"kms custody payload").expect("doc");

    let alice = work.join("alice.id");
    let alice_pub = gen_identity(&alice, &vault, &kms_dir);
    run_ok_env(
        &["init", "--recipient", &alice_pub, "--json"],
        &vault,
        &kms_dir,
        &[],
    );
    run_ok_env(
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
        &kms_dir,
        &[],
    );
    let master_before = run_ok_env(
        &[
            "key",
            "unwrap",
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    )["master_key"]
        .as_str()
        .expect("master")
        .to_string();

    // Bind to the mock AWS KMS external key.
    let bound = run_ok_env(
        &[
            "keys",
            "bind",
            "--to",
            "aws-kms",
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(bound["bound"].as_bool(), Some(true));
    assert_eq!(bound["provider"].as_str(), Some("aws-kms"));
    assert_eq!(bound["exportable"].as_bool(), Some(false));
    let reference = bound["key_reference"].as_str().expect("reference");
    assert!(reference.starts_with("aws-kms:tenant-cli/"), "{reference}");
    assert_eq!(bound["generation"].as_u64(), Some(2));

    // The private key and credential value live only in the mock KMS
    // store — never in the vault or CLI output.
    let store = mock_store(&kms_dir, "aws-kms");
    let private_key = store["keys"]
        .as_object()
        .expect("keys")
        .values()
        .next()
        .expect("key")["private_key"]
        .as_str()
        .expect("private_key")
        .to_string();
    assert!(!private_key.is_empty());
    assert!(!vault_contains(&vault, &private_key));
    assert!(!vault_contains(&vault, TOKEN_VALUE));
    assert!(!bound.to_string().contains(TOKEN_VALUE));
    assert!(!bound.to_string().contains(&private_key));

    // Snapshot, restore and unwrap need no software identity while the
    // KMS backend is available.
    let snap = run_ok_env(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "kms",
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(snap["seq"].as_u64(), Some(2));
    let unwrapped = run_ok_env(&["key", "unwrap", "--json"], &vault, &kms_dir, &[]);
    assert_eq!(
        unwrapped["master_key"].as_str(),
        Some(master_before.as_str())
    );
    assert_eq!(unwrapped["generation"].as_u64(), Some(2));
    let dest = work.join("restored-kms");
    run_ok_env(
        &[
            "restore",
            "2",
            "--to",
            dest.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        b"kms custody payload"
    );

    // Rotate the KMS key version: generation bumps, master key stays.
    let rotated = run_ok_env(&["keys", "rotate-custody", "--json"], &vault, &kms_dir, &[]);
    assert_eq!(rotated["generation"].as_u64(), Some(3));
    assert_eq!(rotated["key_reference"].as_str(), Some(reference));
    let store = mock_store(&kms_dir, "aws-kms");
    let calls = store["calls"].as_array().expect("calls");
    assert!(calls
        .iter()
        .any(|c| c["operation"].as_str() == Some("RotateKeyOnDemand")));
    let new_private = store["keys"]
        .as_object()
        .expect("keys")
        .values()
        .next()
        .expect("key")["private_key"]
        .as_str()
        .expect("private_key")
        .to_string();
    assert_ne!(
        new_private, private_key,
        "rotation creates new key material"
    );
    assert!(!vault_contains(&vault, &new_private));
    let dest_rot = work.join("restored-rotated");
    run_ok_env(
        &[
            "restore",
            "1",
            "--to",
            dest_rot.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(
        std::fs::read(dest_rot.join("doc.txt")).expect("restored"),
        b"kms custody payload"
    );
    let master_rot = run_ok_env(&["key", "unwrap", "--json"], &vault, &kms_dir, &[]);
    assert_eq!(
        master_rot["master_key"].as_str(),
        Some(master_before.as_str())
    );
    assert_eq!(master_rot["generation"].as_u64(), Some(3));

    // Outage: the KMS is unavailable; unlock fails closed with a clear
    // error and no secret leakage.
    for mode in ["unavailable", "denied", "timeout"] {
        let failed = run_fail_env(
            &["key", "unwrap", "--json"],
            &vault,
            &kms_dir,
            &[("LIMNIUM_KMS_FAIL", mode)],
        );
        let text = combined(&failed);
        assert!(
            text.contains("unavailable")
                || text.contains("access denied")
                || text.contains("timed out"),
            "{text}"
        );
        assert!(!text.contains(TOKEN_VALUE), "token leaked: {text}");
        assert!(!text.contains(&new_private), "private key leaked: {text}");
    }

    // Unbind to a software identity: the KMS key is deleted and the
    // vault opens with the software recipient again.
    let bob = work.join("bob.id");
    let bob_pub = gen_identity(&bob, &vault, &kms_dir);
    assert_eq!(bob_pub.len(), 64);
    let unbound = run_ok_env(
        &[
            "keys",
            "unbind",
            "--identity",
            bob.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(unbound["bound"].as_bool(), Some(false));
    assert_eq!(unbound["exportable"].as_bool(), Some(true));
    let store = mock_store(&kms_dir, "aws-kms");
    assert!(store["keys"]
        .as_object()
        .is_some_and(|keys| keys.is_empty()));
    let master_after = run_ok_env(
        &[
            "key",
            "unwrap",
            "--identity",
            bob.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(
        master_after["master_key"].as_str(),
        Some(master_before.as_str())
    );
    let status = run_ok_env(&["keys", "status", "--json"], &vault, &kms_dir, &[]);
    assert_eq!(status["provider"].as_str(), Some("software"));
    assert_eq!(status["bound"].as_bool(), Some(false));
}

#[test]
#[allow(clippy::too_many_lines)]
fn mixed_software_and_kms_recipients_and_policy_enforcement() {
    let work = workdir("mixed");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let kms_dir = work.join("kms");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"mixed recipients payload").expect("doc");

    let alice = work.join("alice.id");
    let alice_pub = gen_identity(&alice, &vault, &kms_dir);
    run_ok_env(
        &["init", "--recipient", &alice_pub, "--json"],
        &vault,
        &kms_dir,
        &[],
    );
    run_ok_env(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "mixed",
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    run_ok_env(
        &[
            "keys",
            "bind",
            "--to",
            "vault-transit",
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    let bob = work.join("bob.id");
    let bob_pub = gen_identity(&bob, &vault, &kms_dir);
    run_ok_env(
        &["key", "add", "--recipient", &bob_pub, "--json"],
        &vault,
        &kms_dir,
        &[],
    );
    let listed = run_ok_env(&["key", "list", "--json"], &vault, &kms_dir, &[]);
    let recipients = listed["recipients"].as_array().expect("recipients");
    assert_eq!(recipients.len(), 2);
    assert!(recipients
        .iter()
        .any(|r| r["algorithm"].as_str() == Some("x25519") && r["key_reference"].is_null()));
    assert!(recipients.iter().any(|r| r["key_reference"]
        .as_str()
        .is_some_and(|r| r.starts_with("vault-transit:"))));

    // Both the KMS handle and the software identity restore.
    let dest_kms = work.join("restored-kms");
    run_ok_env(
        &[
            "restore",
            "1",
            "--to",
            dest_kms.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(
        std::fs::read(dest_kms.join("doc.txt")).expect("restored"),
        b"mixed recipients payload"
    );
    let dest_sw = work.join("restored-sw");
    run_ok_env(
        &[
            "restore",
            "1",
            "--to",
            dest_sw.to_str().expect("utf8"),
            "--identity",
            bob.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(
        std::fs::read(dest_sw.join("doc.txt")).expect("restored"),
        b"mixed recipients payload"
    );

    // KMS outage: mixed vault falls back to the software recipient
    // unless the custody policy requires external custody.
    let dest_fallback = work.join("restored-fallback");
    run_ok_env(
        &[
            "restore",
            "1",
            "--to",
            dest_fallback.to_str().expect("utf8"),
            "--identity",
            bob.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[("LIMNIUM_KMS_FAIL", "unavailable")],
    );
    assert_eq!(
        std::fs::read(dest_fallback.join("doc.txt")).expect("restored"),
        b"mixed recipients payload"
    );
    let denied = run_fail_env(
        &[
            "restore",
            "1",
            "--to",
            work.join("no-key").to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[("LIMNIUM_KMS_FAIL", "unavailable")],
    );
    assert!(
        combined(&denied).contains("unavailable"),
        "{}",
        combined(&denied)
    );

    // Custody policy: require external custody for unlock.
    let policy = run_ok_env(
        &["keys", "policy", "set", "--require-external", "--json"],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(policy["require_external"].as_bool(), Some(true));
    assert_eq!(policy["require_external_signing"].as_bool(), Some(false));
    let show = run_ok_env(&["keys", "policy", "show", "--json"], &vault, &kms_dir, &[]);
    assert_eq!(show["require_external"].as_bool(), Some(true));

    // Policy refuses the software fallback during a KMS outage.
    let refused = run_fail_env(
        &[
            "restore",
            "1",
            "--to",
            work.join("policy-denied").to_str().expect("utf8"),
            "--identity",
            bob.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[("LIMNIUM_KMS_FAIL", "unavailable")],
    );
    let text = combined(&refused);
    assert!(!text.is_empty());
    assert!(!text.contains(TOKEN_VALUE));

    // Unbind is refused while the policy requires external custody.
    let refused = run_fail_env(
        &[
            "keys",
            "unbind",
            "--identity",
            bob.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert!(
        combined(&refused).contains("custody policy requires"),
        "{}",
        combined(&refused)
    );

    // Clearing the policy allows unbending and software unlock.
    run_ok_env(
        &["keys", "policy", "clear", "--json"],
        &vault,
        &kms_dir,
        &[],
    );
    let show = run_ok_env(&["keys", "policy", "show", "--json"], &vault, &kms_dir, &[]);
    assert_eq!(show["require_external"].as_bool(), Some(false));
    run_ok_env(
        &[
            "keys",
            "unbind",
            "--identity",
            bob.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn external_signer_signs_manifests_and_verifies_offline() {
    let work = workdir("signing");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let kms_dir = work.join("kms");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"external signing payload").expect("doc");

    let alice = work.join("alice.id");
    let alice_pub = gen_identity(&alice, &vault, &kms_dir);
    run_ok_env(
        &["init", "--recipient", &alice_pub, "--json"],
        &vault,
        &kms_dir,
        &[],
    );

    // Bind an external ML-DSA-87 signing key held by the mock KMS.
    let binding = run_ok_env(
        &["keys", "signer", "bind", "--to", "aws-kms", "--json"],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(binding["pinned"].as_bool(), Some(true));
    assert_eq!(binding["signer"]["algorithm"].as_str(), Some("ml-dsa-87"));
    assert_eq!(
        binding["signer"]["key_reference"].as_str(),
        Some("aws-kms:tenant-cli/vault-signing")
    );
    assert_eq!(binding["public_key"].as_str().map_or(0, str::len), 2592 * 2);
    let show = run_ok_env(&["keys", "signer", "show", "--json"], &vault, &kms_dir, &[]);
    assert_eq!(
        show["signer"]["key_reference"].as_str(),
        Some("aws-kms:tenant-cli/vault-signing")
    );

    // Require external signing for manifests.
    let policy = run_ok_env(
        &[
            "keys",
            "policy",
            "set",
            "--require-external-signing",
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(policy["require_external_signing"].as_bool(), Some(true));

    // Backup without --signing-key signs through the mock KMS handle.
    let snap = run_ok_env(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "external",
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    let sig_name = snap["signature"].as_str().expect("signature");
    let sig = std::fs::read(vault.join("snapshots").join(sig_name)).expect("sidecar");
    assert_eq!(&sig[..4], b"LMSG");
    assert_eq!(sig[4], 3, "version-3 limsig with key reference");
    assert_eq!(sig[5], 3, "ML-DSA-87 scheme id");
    let sig_text = String::from_utf8_lossy(&sig);
    assert!(sig_text.contains("aws-kms:tenant-cli/vault-signing"));
    let signers: Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("keys/signers.json")).expect("signers"),
    )
    .expect("signers json");
    assert!(signers["signers"]
        .as_array()
        .expect("signers array")
        .iter()
        .any(|s| s.as_str().is_some_and(|s| s.starts_with("ml-dsa-87:"))));

    // Verification succeeds with the backend available and offline
    // (after the mock KMS store is removed).
    let verified = run_ok_env(
        &[
            "verify",
            "--json",
            "--identity",
            alice.to_str().expect("utf8"),
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert!(
        verified["failed"].as_array().is_some_and(Vec::is_empty),
        "{verified}"
    );
    std::fs::remove_dir_all(&kms_dir).expect("remove mock kms");
    let verified_offline = run_ok_env(
        &[
            "verify",
            "--json",
            "--identity",
            alice.to_str().expect("utf8"),
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert!(
        verified_offline["failed"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "{verified_offline}"
    );
    let dest = work.join("restored");
    run_ok_env(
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
        &kms_dir,
        &[],
    );
    assert_eq!(
        std::fs::read(dest.join("doc.txt")).expect("restored"),
        b"external signing payload"
    );

    // Policy refuses file-based signing keys.
    let ed_key = work.join("ed.pem");
    run_ok_env(
        &[
            "key",
            "generate-signing",
            "--out",
            ed_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    let refused = run_fail_env(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "file-key",
            "--identity",
            alice.to_str().expect("utf8"),
            "--signing-key",
            ed_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    assert!(
        combined(&refused).contains("requires external signing"),
        "{}",
        combined(&refused)
    );

    // Clear policy, unbind the external signer, and file signing works.
    run_ok_env(
        &["keys", "policy", "clear", "--json"],
        &vault,
        &kms_dir,
        &[],
    );
    let unbound = run_ok_env(
        &["keys", "signer", "unbind", "--json"],
        &vault,
        &kms_dir,
        &[],
    );
    assert_eq!(unbound["removed"].as_bool(), Some(true));
    let show = run_ok_env(&["keys", "signer", "show", "--json"], &vault, &kms_dir, &[]);
    assert!(show["signer"].is_null());
    run_ok_env(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "file-key",
            "--identity",
            alice.to_str().expect("utf8"),
            "--signing-key",
            ed_key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
        &kms_dir,
        &[],
    );
    let refused = run_fail_env(
        &["keys", "signer", "bind", "--to", "enclave", "--json"],
        &vault,
        &kms_dir,
        &[],
    );
    assert!(
        combined(&refused).contains("external KMS provider"),
        "{}",
        combined(&refused)
    );
}
