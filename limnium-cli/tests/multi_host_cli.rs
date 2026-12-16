//! Multi-host CLI acceptance (#7): two `limnium backup --multi-host`
//! processes snapshot into a fresh shared vault concurrently.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Barrier;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-multihost-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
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

fn run_bin(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn assert_ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed ({}): stderr: {} stdout: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn two_cli_hosts_backup_concurrently_into_one_shared_vault() {
    let work = workdir("concurrent");
    let vault = work.join("vault");
    let src_a = work.join("host-a");
    let src_b = work.join("host-b");
    fs::create_dir_all(&src_a).expect("src a");
    fs::create_dir_all(&src_b).expect("src b");

    let shared = pattern(120_000, 5);
    let only_a = pattern(280_000, 6);
    let only_b = pattern(280_000, 8);
    fs::write(src_a.join("shared.bin"), &shared).expect("a shared");
    fs::write(src_a.join("a.bin"), &only_a).expect("a unique");
    fs::write(src_b.join("shared.bin"), &shared).expect("b shared");
    fs::write(src_b.join("b.bin"), &only_b).expect("b unique");

    let barrier = Barrier::new(2);
    let (out_a, out_b) = std::thread::scope(|scope| {
        let barrier = &barrier;
        let vault = &vault;
        let spawn_a = || {
            barrier.wait();
            let source = src_a.to_str().expect("utf8");
            run_bin(
                &[
                    "backup",
                    source,
                    "--tag",
                    "host-a",
                    "--multi-host",
                    "--json",
                ],
                vault,
            )
        };
        let spawn_b = || {
            barrier.wait();
            let source = src_b.to_str().expect("utf8");
            run_bin(
                &[
                    "backup",
                    source,
                    "--tag",
                    "host-b",
                    "--multi-host",
                    "--json",
                ],
                vault,
            )
        };
        let handle_a = scope.spawn(spawn_a);
        let handle_b = scope.spawn(spawn_b);
        (
            handle_a.join().expect("join a"),
            handle_b.join().expect("join b"),
        )
    });
    assert_ok(&out_a, "host-a backup");
    assert_ok(&out_b, "host-b backup");

    // Both commits are in the merged catalog with unique sequence
    // numbers and each host's manifest is restorable byte-exact.
    let listed = run_bin(&["snapshots", "--json"], &vault);
    assert_ok(&listed, "snapshots");
    let entries: Vec<serde_json::Value> =
        serde_json::from_slice(&listed.stdout).expect("snapshots json");
    assert_eq!(entries.len(), 2, "both host snapshots listed: {entries:?}");
    let seq_of = |tag: &str| -> u64 {
        entries
            .iter()
            .find(|entry| entry["tag"] == tag)
            .and_then(|entry| entry["seq"].as_u64())
            .unwrap_or_else(|| panic!("missing snapshot {tag}: {entries:?}"))
    };
    let seq_a = seq_of("host-a");
    let seq_b = seq_of("host-b");
    assert_ne!(seq_a, seq_b, "sequence numbers must be unique");

    for (seq, unique_name, unique_bytes) in [
        (seq_a, "a.bin", only_a.as_slice()),
        (seq_b, "b.bin", only_b.as_slice()),
    ] {
        let dest = work.join(format!("restore-{seq}"));
        fs::create_dir_all(&dest).expect("dest");
        let out = run_bin(
            &[
                "restore",
                &seq.to_string(),
                "--to",
                dest.to_str().expect("utf8"),
            ],
            &vault,
        );
        assert_ok(&out, "restore");
        assert_eq!(fs::read(dest.join("shared.bin")).expect("shared"), shared);
        assert_eq!(
            fs::read(dest.join(unique_name)).expect("unique"),
            unique_bytes
        );
    }

    let verify = run_bin(&["verify", "--json"], &vault);
    assert_ok(&verify, "verify");
    let report: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("verify json");
    assert!(
        report["failed"].as_array().is_some_and(Vec::is_empty),
        "verify must be clean: {report}"
    );
}
