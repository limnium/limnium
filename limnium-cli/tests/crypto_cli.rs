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
    assert_eq!(master2, master1, "rewrap preserves the vault master key");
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
    assert_eq!(master3, master2);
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
    assert!(vault.join("vault.key").exists());
    run_fail(&["init", "--recipient", &alice_pub, "--json"], &vault);

    let snap = run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "day1",
            "--chunk-kb",
            "64",
            "--identity",
            alice.to_str().expect("utf8"),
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

fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    )
}

fn assert_fail_closed(out: &Output, label: &str) {
    let text = combined(out);
    assert!(
        text.contains("identity") || text.contains("encrypted"),
        "clear fail-closed {label} error: {text}"
    );
}

fn sealed_restore_ok(vault: &Path, dest: &Path, identity: &str) {
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--identity",
            identity,
            "--json",
        ],
        vault,
    );
}

struct CliIdentities<'a> {
    alice: &'a str,
    bob: &'a str,
    carol: &'a str,
    bob_pub: &'a str,
    carol_pub: &'a str,
}

fn cli_rotation_preserves_sealed_data(
    vault: &Path,
    work: &Path,
    ids: &CliIdentities<'_>,
    big: &[u8],
) {
    let alice_s = ids.alice;
    let bob_s = ids.bob;
    let carol_s = ids.carol;
    let bob_pub = ids.bob_pub;
    let carol_pub = ids.carol_pub;
    let (master_before, _) = unwrap_master(Path::new(alice_s), vault);
    let slabs_before = slab_files(vault);
    let rewrapped = run_ok(&["rewrap", "--identity", alice_s, "--json"], vault);
    assert_eq!(rewrapped["generation"].as_u64(), Some(2));
    assert!(
        rewrapped["bytes_written"].as_u64().unwrap_or(u64::MAX) < 1_048_576,
        "{rewrapped}"
    );
    assert_eq!(slab_files(vault), slabs_before);
    let (master_after, _) = unwrap_master(Path::new(bob_s), vault);
    assert_eq!(master_after, master_before);

    run_ok(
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
    run_ok(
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
    let removed_dest = work.join("removed");
    run_fail(
        &[
            "restore",
            "1",
            "--to",
            removed_dest.to_str().expect("utf8"),
            "--identity",
            bob_s,
            "--json",
        ],
        vault,
    );
    let carol_dest = work.join("carol");
    sealed_restore_ok(vault, &carol_dest, carol_s);
    assert_eq!(
        std::fs::read(carol_dest.join("secret.bin")).expect("carol"),
        big
    );
}

fn assert_tamper_names_slab(vault: &Path, target: &Path, identity: &str) {
    let mut bytes = std::fs::read(target).expect("read slab");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    std::fs::write(target, &bytes).expect("tamper slab");
    let report = run_ok(&["verify", "--identity", identity, "--json"], vault);
    let failed = report["failed"].as_array().expect("failed array");
    assert_ne!(failed.len(), 0, "tamper must be detected: {report}");
    let text = failed
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        text.contains("slab "),
        "verify failure must name the offending slab: {text}"
    );
}

#[test]
fn encrypted_cli_round_trip_rotation_and_tamper() {
    let work = workdir("encrypted");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let mut big = noise(600_000);
    let marker = b"LIMNIUM-CLI-SECRET-PLAINTEXT-MARKER-0123456789";
    big[2_000..2_000 + marker.len()].copy_from_slice(marker);
    std::fs::write(src.join("secret.bin"), &big).expect("secret");
    std::fs::write(src.join("note.txt"), b"encrypted cli note").expect("note");

    let alice = work.join("alice.id");
    let bob = work.join("bob.id");
    let carol = work.join("carol.id");
    let alice_pub = gen_identity(&alice, &vault);
    let bob_pub = gen_identity(&bob, &vault);
    let carol_pub = gen_identity(&carol, &vault);
    let alice_s = alice.to_str().expect("utf8");
    let bob_s = bob.to_str().expect("utf8");
    let carol_s = carol.to_str().expect("utf8");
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

    // Encrypted vault: snapshot without an identity fails closed.
    let failed = run_fail(&["backup", src.to_str().expect("utf8"), "--json"], &vault);
    assert_fail_closed(&failed, "backup");
    let snap = run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "enc",
            "--identity",
            alice_s,
            "--json",
        ],
        &vault,
    );
    assert_eq!(snap["seq"].as_u64(), Some(1));

    // Ciphertext slabs carry no plaintext marker.
    let slabs = slab_files(&vault);
    assert_ne!(slabs.len(), 0, "snapshot produced slabs");
    for (_, bytes) in &slabs {
        assert!(
            !bytes.windows(marker.len()).any(|w| w == marker),
            "plaintext leaked into slab"
        );
    }

    // Restore and verify fail closed without an identity.
    let denied_dest = work.join("denied");
    let failed = run_fail(
        &[
            "restore",
            "1",
            "--to",
            denied_dest.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_fail_closed(&failed, "restore");
    let failed = run_fail(&["verify", "--json"], &vault);
    assert_fail_closed(&failed, "verify");

    // Bob (the second recipient) restores byte-exact with only his identity.
    let bob_dest = work.join("bob");
    sealed_restore_ok(&vault, &bob_dest, bob_s);
    assert_eq!(
        std::fs::read(bob_dest.join("secret.bin")).expect("bob"),
        big
    );
    assert_eq!(
        std::fs::read(bob_dest.join("note.txt")).expect("note"),
        b"encrypted cli note"
    );
    let verified = run_ok(&["verify", "--identity", alice_s, "--json"], &vault);
    assert!(
        verified["failed"].as_array().is_some_and(Vec::is_empty),
        "sealed verify clean: {verified}"
    );

    // Rotation, recipient changes, and tamper detection.
    let ids = CliIdentities {
        alice: alice_s,
        bob: bob_s,
        carol: carol_s,
        bob_pub: &bob_pub,
        carol_pub: &carol_pub,
    };
    cli_rotation_preserves_sealed_data(&vault, &work, &ids, &big);
    assert_tamper_names_slab(&vault, &slabs[0].0, alice_s);
}

#[cfg(unix)]
struct ChildGuard(std::process::Child);

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
#[test]
fn daemon_unlocks_encrypted_vault_with_identity() {
    use std::time::{Duration, Instant};

    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let work = std::env::temp_dir().join(format!("ldc-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("workdir");
    let _guard = Guard(work.clone());
    let vault = work.join("v");
    let src = work.join("s");
    std::fs::create_dir_all(&src).expect("src");
    let data = noise(120_000);
    std::fs::write(src.join("data.bin"), &data).expect("data");

    let alice = work.join("a.id");
    let alice_pub = gen_identity(&alice, &vault);
    let alice_s = alice.to_str().expect("utf8");
    run_ok(&["init", "--recipient", &alice_pub, "--json"], &vault);

    let child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_limniumd"))
            .args([
                "--vault",
                vault.to_str().expect("utf8"),
                "--source",
                src.to_str().expect("utf8"),
                "--rpo",
                "3600",
                "--identity",
                alice_s,
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn limniumd"),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let socket = limnium_cli::ipc::socket_path(&vault);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon never opened its socket");
        std::thread::sleep(Duration::from_millis(100));
    }
    loop {
        let status =
            limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Status).expect("status");
        assert!(status.ok, "status: {status:?}");
        let count = status
            .result
            .as_ref()
            .and_then(|v| v["snapshots"].as_u64())
            .unwrap_or(0);
        if count >= 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon never snapshotted the encrypted vault"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // The daemon holds the unlocked key: daemon-driven verify works.
    let verified = run_ok(&["--daemon", "verify", "--json"], &vault);
    assert_eq!(
        verified["failed"], 0,
        "daemon verify on sealed vault: {verified}"
    );
    assert!(
        verified["verified"].as_u64().unwrap_or(0) >= 1,
        "{verified}"
    );
    // Stop the daemon (single-writer lock), then restore directly: the
    // daemon's snapshot is sealed and needs Alice's identity.
    drop(child);
    let dest = work.join("r");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            dest.to_str().expect("utf8"),
            "--identity",
            alice_s,
            "--json",
        ],
        &vault,
    );
    assert_eq!(std::fs::read(dest.join("data.bin")).expect("data"), data);
}

fn setup_threshold_shares(work: &Path) -> (PathBuf, PathBuf, Vec<String>, String) {
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"threshold recovery\n").expect("doc");
    let alice = work.join("alice.id");
    let alice_pub = gen_identity(&alice, &vault);
    run_ok(&["init", "--recipient", &alice_pub, "--json"], &vault);
    run_ok(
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
    let (master, _) = unwrap_master(&alice, &vault);
    let shares_dir = work.join("shares");
    let split = run_ok(
        &[
            "key",
            "split",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--identity",
            alice.to_str().expect("utf8"),
            "--out-dir",
            shares_dir.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let shares: Vec<String> = split["shares"]
        .as_array()
        .expect("shares")
        .iter()
        .map(|v| v.as_str().expect("share").to_string())
        .collect();
    assert_eq!(shares.len(), 3);
    assert_eq!(split["threshold"].as_u64(), Some(2));
    assert_eq!(split["shares_total"].as_u64(), Some(3));
    for share in &shares {
        assert!(share.starts_with("LIMNIUM-SHARE-V1:"), "{share}");
        assert!(!share.contains(&master), "share leaked the master key");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for index in 1..=3 {
            let path = shares_dir.join(format!("share-{index}.txt"));
            let text = std::fs::read_to_string(&path).expect("share file");
            assert_eq!(text.trim(), shares[index - 1]);
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "share file owner-only");
        }
    }
    (vault, alice, shares, master)
}

#[test]
fn threshold_key_split_and_recover_cli_journey() {
    let work = workdir("threshold");
    let _guard = Guard(work.clone());
    let (vault, alice, shares, master) = setup_threshold_shares(&work);

    // Recovering with fewer than the threshold fails and writes no identity.
    let short_out = work.join("short.id");
    let short = run_fail(
        &[
            "key",
            "recover",
            "--share",
            &shares[0],
            "--out",
            short_out.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let short_text = String::from_utf8_lossy(&short.stdout);
    assert!(
        short_text.contains("threshold is 2"),
        "{short_text} {}",
        String::from_utf8_lossy(&short.stderr)
    );
    assert!(!short_out.exists());

    // Recovering with two shares wraps the key to a fresh identity.
    let rescued = work.join("rescued.id");
    let recovered = run_ok(
        &[
            "key",
            "recover",
            "--share",
            &shares[0],
            "--share",
            &shares[2],
            "--out",
            rescued.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let rescued_pub = recovered["public_key"].as_str().expect("public key");
    assert_eq!(recovered["recipient"].as_str(), Some(rescued_pub));
    assert_eq!(recovered["threshold"].as_u64(), Some(2));
    assert_eq!(recovered["shares_used"].as_u64(), Some(2));
    assert!(rescued.exists());
    let (rescued_master, _) = unwrap_master(&rescued, &vault);
    assert_eq!(rescued_master, master, "recovered key unwraps same master");
    let (alice_master, _) = unwrap_master(&alice, &vault);
    assert_eq!(alice_master, master, "original recipient still unwraps");
    let listed = run_ok(&["key", "list", "--json"], &vault);
    assert_eq!(listed["recipients"].as_array().map_or(0, Vec::len), 2);

    // The rescued identity restores the snapshot.
    let restored = work.join("restored");
    run_ok(
        &[
            "restore",
            "1",
            "--to",
            restored.to_str().expect("utf8"),
            "--identity",
            rescued.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        std::fs::read(restored.join("doc.txt")).expect("restored"),
        b"threshold recovery\n"
    );
}

#[test]
fn threshold_key_recover_from_share_files_and_refuses_overwrite() {
    let work = workdir("threshold-files");
    let _guard = Guard(work.clone());
    let (vault, _alice, shares, _master) = setup_threshold_shares(&work);
    let shares_dir = work.join("shares");
    let rescued_file = work.join("rescued-file.id");
    let via_file = run_ok(
        &[
            "key",
            "recover",
            "--share-file",
            shares_dir.join("share-1.txt").to_str().expect("utf8"),
            "--share-file",
            shares_dir.join("share-2.txt").to_str().expect("utf8"),
            "--out",
            rescued_file.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(via_file["shares_used"].as_u64(), Some(2));
    let existing = run_fail(
        &[
            "key",
            "recover",
            "--share",
            &shares[0],
            "--share",
            &shares[1],
            "--out",
            rescued_file.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let existing_text = String::from_utf8_lossy(&existing.stdout);
    assert!(
        existing_text.contains("refusing to overwrite"),
        "{existing_text} {}",
        String::from_utf8_lossy(&existing.stderr)
    );
}
