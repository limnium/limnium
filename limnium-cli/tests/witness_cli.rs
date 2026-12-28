//! End-to-end CLI tests for the external transparency witness (#216):
//! `limnium anchor witness --url` / `--dir` and
//! `limnium anchor verify --witness <dir|url>`, driven against an
//! in-process witness server and a directory witness.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use limnium_cli::witness_server::WitnessServer;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-witness-cli-{}-{name}-{n}",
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
        .env_remove("LIMNIUM_SIGNING_KEY")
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
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "`limnium {}` did not print JSON ({e}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn run_fail_json(args: &[&str], vault: &Path) -> serde_json::Value {
    let out = run(args, vault);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "`limnium {}` failure did not print JSON ({e}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn signed_backup(src: &Path, signer: &Path, vault: &Path, tag: &str) {
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            tag,
            "--signing-key",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        vault,
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn witness_url_and_dir_detect_rollback_and_rewrites() {
    let work = workdir("roundtrip");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"witness cli test").expect("doc");
    run_json(&["init", "--json"], &vault);
    let signer = work.join("signer.pem");
    run_json(
        &[
            "key",
            "generate-signing",
            "--out",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    signed_backup(&src, &signer, &vault, "one");

    // In-process HTTP witness server.
    let http_dir = work.join("witness-http");
    let mut server = WitnessServer::start(&http_dir, "127.0.0.1:0").expect("start witness");
    let url = server.url();

    // Verify before any receipt: witness reports no receipts.
    let verified = run_fail_json(&["anchor", "verify", "--witness", &url, "--json"], &vault);
    assert_eq!(verified["witness"]["status"], "no_receipts", "{verified}");
    assert_eq!(verified["witness"]["receipts"], 0);
    assert_eq!(verified["local_ok"], true, "{verified}");

    // Witness the anchor over HTTP.
    let witnessed = run_json(&["anchor", "witness", "--url", &url, "--json"], &vault);
    assert_eq!(witnessed["snapshots"], 1);
    assert_eq!(witnessed["max_seq"], 1);
    assert_eq!(witnessed["source"], url);
    assert_eq!(witnessed["receipt"]["leaf_index"], 0);
    assert_eq!(witnessed["receipt"]["tree_size"], 1);
    assert_eq!(witnessed["receipts_total"], 1);
    let witness_key = witnessed["witness_public_key"]
        .as_str()
        .expect("witness key")
        .to_string();
    assert_eq!(witness_key.len(), 64);
    assert!(vault.join("catalog.anchor.receipts.json").is_file());

    // Verify against the witness: ok, with the key pinned and unpinned.
    let verified = run_json(&["anchor", "verify", "--witness", &url, "--json"], &vault);
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["status"], "fresh");
    assert_eq!(verified["local_ok"], true);
    assert_eq!(verified["witness"]["ok"], true, "{verified}");
    assert_eq!(verified["witness"]["status"], "ok");
    assert_eq!(verified["witness"]["receipts"], 1);
    assert_eq!(verified["witness"]["witness_tree_size"], 1);
    assert_eq!(verified["witness"]["witness_public_key"], witness_key);
    assert_eq!(verified["witness"]["latest_witnessed"]["max_seq"], 1);
    assert_eq!(verified["witness"]["latest_witnessed"]["leaf_index"], 0);
    let pinned = run_json(
        &[
            "anchor",
            "verify",
            "--witness",
            &url,
            "--witness-key",
            &witness_key,
            "--json",
        ],
        &vault,
    );
    assert_eq!(pinned["ok"], true, "{pinned}");
    let wrong_key = run_fail_json(
        &[
            "anchor",
            "verify",
            "--witness",
            &url,
            "--witness-key",
            &"ff".repeat(32),
            "--json",
        ],
        &vault,
    );
    assert_eq!(wrong_key["ok"], false);
    assert_eq!(wrong_key["witness"]["status"], "invalid");
    assert!(wrong_key["witness"]["errors"]
        .to_string()
        .contains("pinned key"));

    // A directory witness on the same vault (distinct witness key).
    let dir_witness = work.join("witness-dir");
    let dir_witnessed = run_json(
        &[
            "anchor",
            "witness",
            "--dir",
            dir_witness.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(dir_witnessed["receipt"]["leaf_index"], 0);
    assert_eq!(dir_witnessed["receipts_total"], 2);
    let dir_verified = run_json(
        &[
            "anchor",
            "verify",
            "--witness",
            dir_witness.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(dir_verified["ok"], true, "{dir_verified}");
    assert_eq!(dir_verified["witness"]["status"], "ok");
    assert_eq!(dir_verified["witness"]["receipts"], 1);
    // The HTTP witness still verifies only its own receipt.
    let http_verified = run_json(&["anchor", "verify", "--witness", &url, "--json"], &vault);
    assert_eq!(http_verified["witness"]["receipts"], 1);

    // Keep the one-snapshot catalog and anchor (the witnessed state).
    let catalog_one = std::fs::read(vault.join("catalog.json")).expect("catalog one");
    let anchor_one = std::fs::read(vault.join("catalog.anchor.json")).expect("anchor one");

    // Second signed snapshot: local fresh, witness ahead, then re-witness.
    std::fs::write(src.join("more.txt"), b"second snapshot").expect("more");
    signed_backup(&src, &signer, &vault, "two");
    let ahead = run_json(&["anchor", "verify", "--witness", &url, "--json"], &vault);
    assert_eq!(ahead["ok"], true, "{ahead}");
    assert_eq!(ahead["witness"]["status"], "ahead");
    assert_eq!(ahead["witness"]["latest_witnessed"]["max_seq"], 1);
    let witnessed_two = run_json(&["anchor", "witness", "--url", &url, "--json"], &vault);
    assert_eq!(witnessed_two["receipt"]["leaf_index"], 1);
    assert_eq!(witnessed_two["receipt"]["tree_size"], 2);
    let verified = run_json(&["anchor", "verify", "--witness", &url, "--json"], &vault);
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["witness"]["status"], "ok");
    assert_eq!(verified["witness"]["witness_tree_size"], 2);
    let catalog_two = std::fs::read(vault.join("catalog.json")).expect("catalog two");
    let anchor_two = std::fs::read(vault.join("catalog.anchor.json")).expect("anchor two");

    // Rollback attack: replay the old catalog AND the old local anchor
    // (both self-consistent). Local verification passes; the witness
    // remembers the newer anchor and reports rollback.
    std::fs::write(vault.join("catalog.json"), &catalog_one).expect("replay catalog");
    std::fs::write(vault.join("catalog.anchor.json"), &anchor_one).expect("replay anchor");
    let rolled_back = run_fail_json(&["anchor", "verify", "--witness", &url, "--json"], &vault);
    assert_eq!(rolled_back["local_ok"], true, "{rolled_back}");
    assert_eq!(rolled_back["status"], "fresh");
    assert_eq!(rolled_back["ok"], false);
    assert_eq!(rolled_back["witness"]["ok"], false);
    assert_eq!(rolled_back["witness"]["status"], "rollback");
    assert!(rolled_back["witness"]["errors"]
        .to_string()
        .contains("rolled back"));
    // The HTTP witness alone catches it; the directory witness (only
    // having witnessed the first anchor) still agrees with the rolled
    // back anchor.
    let dir_after_rollback = run_json(
        &[
            "anchor",
            "verify",
            "--witness",
            dir_witness.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(dir_after_rollback["ok"], true, "{dir_after_rollback}");

    // Restore the real head before the rewrite test.
    std::fs::write(vault.join("catalog.json"), &catalog_two).expect("restore catalog");
    std::fs::write(vault.join("catalog.anchor.json"), &anchor_two).expect("restore anchor");
    let verified = run_json(&["anchor", "verify", "--witness", &url, "--json"], &vault);
    assert_eq!(verified["ok"], true, "{verified}");

    // Witness rewrites history: stop the server, alter a witnessed leaf,
    // and restart on the same data (same key, different tree).
    server.stop();
    let leaves_path = http_dir.join("leaves.json");
    let leaves = std::fs::read_to_string(&leaves_path).expect("leaves");
    let first_digest = witnessed["anchor_digest"].as_str().expect("digest");
    let forged = "ee".repeat(32);
    assert!(leaves.contains(first_digest), "{leaves}");
    std::fs::write(&leaves_path, leaves.replace(first_digest, &forged)).expect("rewrite");
    let mut server = WitnessServer::start(&http_dir, "127.0.0.1:0").expect("restart witness");
    let rewritten_url = server.url();
    let rewritten = run_fail_json(
        &["anchor", "verify", "--witness", &rewritten_url, "--json"],
        &vault,
    );
    assert_eq!(rewritten["ok"], false, "{rewritten}");
    assert_eq!(rewritten["witness"]["status"], "split_view");
    assert_eq!(rewritten["witness"]["witness_public_key"], witness_key);
    server.stop();

    // `anchor witness` without --url/--dir is refused.
    let missing = run(&["anchor", "witness", "--json"], &vault);
    assert!(!missing.status.success());
    // Wrong witness directory is refused.
    let absent = run(
        &[
            "anchor",
            "verify",
            "--witness",
            work.join("no-such-witness").to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(!absent.status.success());
}

#[test]
fn witness_text_output_and_help() {
    let work = workdir("text");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"witness text test").expect("doc");
    run_json(&["init", "--json"], &vault);
    let signer = work.join("signer.pem");
    run_json(
        &[
            "key",
            "generate-signing",
            "--out",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    signed_backup(&src, &signer, &vault, "text");

    let dir_witness = work.join("witness-dir");
    let witnessed = run(
        &[
            "anchor",
            "witness",
            "--dir",
            dir_witness.to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(witnessed.status.success());
    let text = String::from_utf8_lossy(&witnessed.stdout);
    assert!(text.contains("anchor witnessed"), "{text}");
    assert!(text.contains("source: "), "{text}");

    let verified = run(
        &[
            "anchor",
            "verify",
            "--witness",
            dir_witness.to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(verified.status.success());
    let text = String::from_utf8_lossy(&verified.stdout);
    assert!(text.contains("witness: ok"), "{text}");
    assert!(text.contains("witnessed:"), "{text}");
}
