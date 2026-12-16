//! End-to-end CLI journeys for the vault key model (#5): recipients,
//! envelope rotation, master-key unwrap, manifest signing, and
//! unencrypted-vault backward compatibility.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-crypto-cli-{}-{name}-{n}",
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
    let public = out["public_key"].as_str().expect("public key").to_string();
    assert_eq!(public.len(), 64, "{out}");
    assert!(path.exists(), "identity file written");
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

fn slab_files(vault: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out: Vec<(PathBuf, Vec<u8>)> = std::fs::read_dir(vault)
        .expect("vault dir")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_type().is_ok_and(|t| t.is_file())
                && entry.path().extension().is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("bin") || ext.eq_ignore_ascii_case("slab")
                })
        })
        .map(|entry| {
            let path = entry.path();
            let bytes = std::fs::read(&path).expect("read slab");
            (path, bytes)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn vault_text(root: &Path) -> String {
    let mut stack = vec![root.to_path_buf()];
    let mut out = String::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read dir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            if entry.file_type().expect("type").is_dir() {
                stack.push(path);
            } else {
                out.push_str(&String::from_utf8_lossy(
                    &std::fs::read(&path).expect("read file"),
                ));
            }
        }
    }
    out
}

fn assert_initial_key_listing(vault: &Path) {
    let listed = run_ok(&["key", "list", "--json"], vault);
    assert_eq!(listed["enabled"].as_bool(), Some(true));
    assert_eq!(listed["generation"].as_u64(), Some(1));
    assert_eq!(listed["recipients"].as_array().map_or(0, Vec::len), 2);
    for entry in listed["recipients"].as_array().expect("recipients") {
        assert_eq!(entry["recipient_id"].as_str().map_or(0, str::len), 16);
        assert_eq!(entry["wrap_algorithm"].as_str().map(str::len), Some(37));
        assert!(entry["created_ms"].is_u64());
    }
}

fn exercise_key_rotation(
    vault: &Path,
    alice: &Path,
    bob: &Path,
    carol: &Path,
    bob_pub: &str,
    carol_pub: &str,
    master1: &str,
) -> String {
    let alice_s = alice.to_str().expect("utf8");
    let bob_s = bob.to_str().expect("utf8");
    let added = run_ok(
        &[
            "key",
            "add",
            "--recipient",
            carol_pub,
            "--identity",
            alice_s,
            "--json",
        ],
        vault,
    );
    assert_eq!(added["recipients"].as_array().map_or(0, Vec::len), 3);
    assert_eq!(added["initialized"].as_bool(), Some(false));

    let rewrapped = run_ok(&["rewrap", "--identity", alice_s, "--json"], vault);
    assert_eq!(rewrapped["generation"].as_u64(), Some(2));
    for field in ["bytes_written", "envelope_bytes"] {
        assert!(
            rewrapped[field].as_u64().unwrap_or(u64::MAX) < 1_048_576,
            "rewrap {field} too big: {rewrapped}"
        );
    }
    let (master2, generation2) = unwrap_master(alice, vault);
    assert_eq!(generation2, 2);
    assert_ne!(master2, master1, "rewrap rotates the master key");
    let (carol_master2, _) = unwrap_master(carol, vault);
    assert_eq!(carol_master2, master2);

    let removed = run_ok(
        &[
            "key",
            "remove",
            "--recipient",
            bob_pub,
            "--identity",
            alice_s,
            "--json",
        ],
        vault,
    );
    assert_eq!(removed["generation"].as_u64(), Some(3));
    assert_eq!(removed["removed"].as_str(), Some(bob_pub));
    assert_eq!(removed["recipients"].as_array().map_or(0, Vec::len), 2);
    assert!(removed["bytes_written"].as_u64().unwrap_or(u64::MAX) < 1_048_576);
    run_fail(&["key", "unwrap", "--identity", bob_s, "--json"], vault);
    let (master3, generation3) = unwrap_master(alice, vault);
    assert_eq!(generation3, 3);
    assert_ne!(master3, master2);
    let (carol_master3, _) = unwrap_master(carol, vault);
    assert_eq!(carol_master3, master3);
    master3
}

#[test]
fn key_lifecycle_rewrap_unwrap_and_size_bound() {
    let work = workdir("lifecycle");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("big.bin"), noise(1_500_000)).expect("big");

    let alice = work.join("alice.id");
    let bob = work.join("bob.id");
    let carol = work.join("carol.id");
    let alice_pub = gen_identity(&alice, &vault);
    let bob_pub = gen_identity(&bob, &vault);
    let carol_pub = gen_identity(&carol, &vault);

    let init = run_ok(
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
    assert_eq!(init["key_recipients"].as_u64(), Some(2));
    assert_eq!(init["generation"].as_u64(), Some(1));
    assert!(vault.join("keys/state.json").exists());
    run_fail(&["init", "--recipient", &alice_pub, "--json"], &vault);

    let snap = run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "day1",
            "--chunk-kb",
            "64",
            "--json",
        ],
        &vault,
    );
    assert_eq!(snap["seq"].as_u64(), Some(1));
    let status = run_ok(&["status", "--json"], &vault);
    assert!(
        status["slab_bytes"].as_u64().unwrap_or(0) > 1_048_576,
        "vault must hold >1 MiB of slabs: {status}"
    );
    let slabs_before = slab_files(&vault);
    assert!(!slabs_before.is_empty(), "snapshot produced slabs");
    assert_initial_key_listing(&vault);

    let (master1, generation1) = unwrap_master(&alice, &vault);
    let (bob_master1, _) = unwrap_master(&bob, &vault);
    assert_eq!(generation1, 1);
    assert_eq!(master1.len(), 64);
    assert_eq!(master1, bob_master1);
    run_fail(
        &[
            "key",
            "unwrap",
            "--identity",
            carol.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );

    let master3 =
        exercise_key_rotation(&vault, &alice, &bob, &carol, &bob_pub, &carol_pub, &master1);

    let out_file = work.join("master.hex");
    let unwrapped = run_ok(
        &[
            "key",
            "unwrap",
            "--identity",
            alice.to_str().expect("utf8"),
            "--out",
            out_file.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(unwrapped.get("master_key").is_none());
    assert_eq!(
        std::fs::read_to_string(&out_file)
            .expect("master file")
            .trim(),
        master3
    );

    // Rotation never touches slab bytes, and no secret material leaks
    // into the vault directory.
    assert_eq!(slab_files(&vault), slabs_before);
    let text = vault_text(&vault);
    assert!(!text.contains(&master3), "master key plaintext leaked");
    let alice_doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&alice).expect("alice id")).expect("json");
    let secret = alice_doc["secret_key"].as_str().expect("secret");
    assert!(!text.contains(secret), "identity secret leaked into vault");
}

fn setup_signed_snapshot(work: &Path, vault: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"signed manifest").expect("doc");
    let init = run_ok(&["init", "--json"], vault);
    assert!(init.get("key_recipients").is_none(), "{init}");
    let signer = work.join("signer.pem");
    let generated = run_ok(
        &[
            "key",
            "generate-signing",
            "--out",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        vault,
    );
    assert_eq!(generated["public_key"].as_str().map_or(0, str::len), 64);
    assert!(signer.exists());
    let entry = run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "signed",
            "--signing-key",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        vault,
    );
    let sig_name = entry["signature"]
        .as_str()
        .expect("signature recorded")
        .to_string();
    assert!(
        Path::new(&sig_name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("sig")),
        "{sig_name}"
    );
    let manifest = entry["manifest"].as_str().expect("manifest").to_string();
    (
        signer,
        vault.join("snapshots").join(manifest),
        vault.join("snapshots").join(sig_name),
    )
}

fn tamper_manifest_fails(vault: &Path, manifest_path: &Path, work: &Path) {
    let original = std::fs::read(manifest_path).expect("manifest");
    let mut tampered = original.clone();
    tampered[0] ^= 0xFF;
    std::fs::write(manifest_path, &tampered).expect("tamper manifest");
    let failed = run_fail(&["verify", "--json"], vault);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&failed.stderr),
        String::from_utf8_lossy(&failed.stdout)
    );
    assert!(
        text.contains("signature"),
        "verify error should mention signature verification: {text}"
    );
    let tampered_dest = work.join("tampered");
    run_fail(
        &[
            "restore",
            "1",
            "--to",
            tampered_dest.to_str().expect("utf8"),
            "--json",
        ],
        vault,
    );
    std::fs::write(manifest_path, &original).expect("restore manifest");
    run_ok(&["verify", "--json"], vault);
}

#[test]
fn manifest_signing_verify_and_tamper_fail() {
    let work = workdir("signing");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let (signer, manifest_path, sig_path) = setup_signed_snapshot(&work, &vault);
    assert!(sig_path.exists(), "signature sidecar written");

    let verified = run_ok(&["verify", "--json"], &vault);
    assert!(
        verified["failed"].as_array().is_some_and(Vec::is_empty),
        "signed snapshot verifies: {verified}"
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
        b"signed manifest"
    );

    tamper_manifest_fails(&vault, &manifest_path, &work);

    // Schedule persists the signing key path for daemon snapshots.
    let sched = run_ok(
        &[
            "schedule",
            "--rpo",
            "1h",
            "--signing-key",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(sched["rpo_secs"].as_u64(), Some(3_600));
    let daemon_json: Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(
        daemon_json["signing_key"].as_str(),
        Some(signer.to_str().expect("utf8"))
    );
}

#[test]
fn unencrypted_vault_stays_compatible() {
    let work = workdir("plain");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("note.txt"), b"hello").expect("note");

    let init = run_ok(&["init", "--json"], &vault);
    assert!(init.get("key_recipients").is_none(), "{init}");
    let entry = run_ok(&["backup", src.to_str().expect("utf8"), "--json"], &vault);
    assert!(entry.get("signature").is_none(), "{entry}");
    let verified = run_ok(&["verify", "--json"], &vault);
    assert!(verified["failed"].as_array().is_some_and(Vec::is_empty));
    let listing = run_ok(&["key", "list", "--json"], &vault);
    assert_eq!(listing["enabled"].as_bool(), Some(false));

    let alice = work.join("alice.id");
    let _ = gen_identity(&alice, &vault);
    run_fail(
        &[
            "key",
            "unwrap",
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );

    let bob = work.join("bob.id");
    let bob_pub = gen_identity(&bob, &vault);
    let added = run_ok(&["key", "add", "--recipient", &bob_pub, "--json"], &vault);
    assert_eq!(added["initialized"].as_bool(), Some(true));
    assert_eq!(added["generation"].as_u64(), Some(1));
    let (master, generation) = unwrap_master(&bob, &vault);
    assert_eq!(generation, 1);
    assert_eq!(master.len(), 64);
}
