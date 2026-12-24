//! End-to-end CLI tests for the signed catalog anchor
//! (`limnium anchor show|sign|verify`).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-anchor-cli-{}-{name}-{n}",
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

#[test]
#[allow(clippy::too_many_lines)]
fn anchor_cli_show_sign_verify_and_rollback_detection() {
    let work = workdir("roundtrip");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"anchor cli test").expect("doc");

    run_json(&["init", "--json"], &vault);
    let signer = work.join("signer.pem");
    let generated = run_json(
        &[
            "key",
            "generate-signing",
            "--out",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let signer_hex = generated["public_key"]
        .as_str()
        .expect("public key")
        .to_string();

    // No anchor before a signed snapshot.
    run_fail(&["anchor", "show", "--json"], &vault);
    run_fail(&["anchor", "verify", "--json"], &vault);

    // A signed backup writes the anchor automatically.
    let entry = run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "signed",
            "--signing-key",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(entry["seq"].as_u64(), Some(1));

    let shown = run_json(&["anchor", "show", "--json"], &vault);
    assert_eq!(shown["version"].as_u64(), Some(1));
    assert_eq!(shown["snapshots"].as_u64(), Some(1));
    assert_eq!(shown["max_seq"].as_u64(), Some(1));
    assert!(
        shown["signature"].as_str().is_some_and(|s| !s.is_empty()),
        "{shown}"
    );

    let verified = run_json(&["anchor", "verify", "--json"], &vault);
    assert_eq!(verified["ok"].as_bool(), Some(true), "{verified}");
    assert_eq!(verified["status"].as_str(), Some("fresh"));
    assert_eq!(verified["signature_valid"].as_bool(), Some(true));
    assert_eq!(verified["signer"].as_str(), Some(signer_hex.as_str()));

    // Explicit re-sign with an offsite copy of the anchor.
    let offsite = work.join("offsite-anchor.json");
    let refreshed = run_json(
        &[
            "anchor",
            "sign",
            "--signing-key",
            signer.to_str().expect("utf8"),
            "--out",
            offsite.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(refreshed["signature"].as_str().is_some());
    assert_eq!(
        refreshed["out"].as_str(),
        Some(offsite.to_string_lossy().as_ref())
    );
    assert!(offsite.exists(), "offsite anchor written");

    // Verify the offsite anchor explicitly.
    let verified = run_json(
        &[
            "anchor",
            "verify",
            "--file",
            offsite.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(verified["ok"].as_bool(), Some(true), "{verified}");
    assert_eq!(verified["status"].as_str(), Some("fresh"));

    // Keep a copy of the catalog at one snapshot, then add another
    // signed snapshot so the anchor (and offsite copy) record two.
    let catalog_one = std::fs::read(vault.join("catalog.json")).expect("catalog");
    let anchor_one = std::fs::read(vault.join("catalog.anchor.json")).expect("anchor file");
    std::fs::write(src.join("more.txt"), b"second snapshot").expect("more");
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "signed-two",
            "--signing-key",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    run_json(
        &[
            "anchor",
            "sign",
            "--signing-key",
            signer.to_str().expect("utf8"),
            "--out",
            offsite.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let verified = run_json(
        &[
            "anchor",
            "verify",
            "--file",
            offsite.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(verified["status"].as_str(), Some("fresh"));
    assert_eq!(verified["snapshots"].as_u64(), Some(2));

    // Replay the older catalog and local anchor: the offsite copy
    // detects the rollback and `anchor verify` exits non-zero.
    std::fs::write(vault.join("catalog.json"), &catalog_one).expect("replay catalog");
    std::fs::write(vault.join("catalog.anchor.json"), &anchor_one).expect("replay anchor");
    let failed = run_fail(
        &[
            "anchor",
            "verify",
            "--file",
            offsite.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let verified: serde_json::Value =
        serde_json::from_slice(&failed.stdout).expect("verify failure still prints JSON");
    assert_eq!(verified["ok"].as_bool(), Some(false), "{verified}");
    assert_eq!(verified["status"].as_str(), Some("rollback"));
    assert_eq!(verified["signature_valid"].as_bool(), Some(true));
    assert_eq!(verified["snapshots"].as_u64(), Some(1));
    assert_eq!(verified["anchor_snapshots"].as_u64(), Some(2));
}

#[test]
fn anchor_cli_text_output_and_missing_signing_key() {
    let work = workdir("text");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("doc.txt"), b"anchor text test").expect("doc");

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
    run_json(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--signing-key",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );

    // `anchor sign` without --signing-key and without a configured key
    // fails with a clear error.
    let failed = run_fail(&["anchor", "sign"], &vault);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&failed.stdout),
        String::from_utf8_lossy(&failed.stderr)
    );
    assert!(text.contains("signing"), "{text}");

    // Text output paths render without JSON.
    let shown = run(&["anchor", "show"], &vault);
    assert!(shown.status.success());
    let shown_text = String::from_utf8_lossy(&shown.stdout);
    assert!(shown_text.contains("catalog anchor"), "{shown_text}");
    let verified = run(&["anchor", "verify"], &vault);
    assert!(verified.status.success());
    let verified_text = String::from_utf8_lossy(&verified.stdout);
    assert!(verified_text.contains("fresh"), "{verified_text}");
}
