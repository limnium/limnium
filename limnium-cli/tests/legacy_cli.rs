//! CLI wiring for `limnium legacy` kits (#329).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-legacy-cli-{}-{name}-{n}",
        std::process::id()
    ));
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

fn run(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "not JSON ({error}): {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn ok(output: &Output) {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn legacy_create_and_verify_roundtrip_on_encrypted_vault() {
    let work = workdir("roundtrip");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    write(&src.join("docs/minutes.md"), b"# Minutes\nApproved.\n");

    let alice = work.join("alice.id");
    let keygen = run(
        &[
            "key",
            "generate",
            "--out",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    ok(&keygen);
    let public = json(&keygen)["public_key"]
        .as_str()
        .expect("public key")
        .to_string();
    ok(&run(&["init", "--recipient", &public, "--json"], &vault));
    ok(&run(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "legacy",
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));

    let bin = work.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let (limnium_bin, daemon_bin) = if cfg!(windows) {
        ("limnium.exe", "limniumd.exe")
    } else {
        ("limnium", "limniumd")
    };
    write(&bin.join(limnium_bin), b"fake-limnium");
    write(&bin.join(daemon_bin), b"fake-limniumd");

    let kit = work.join("kit");
    let created = run(
        &[
            "legacy",
            "create",
            "--out",
            kit.to_str().expect("utf8"),
            "--threshold",
            "2",
            "--shares",
            "3",
            "--bin-dir",
            bin.to_str().expect("utf8"),
            "--label",
            "family-2027",
            "--identity",
            alice.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    ok(&created);
    let report = json(&created);
    assert_eq!(report["threshold"], 2);
    assert_eq!(report["shares_total"], 3);
    assert_eq!(report["recovery_bundle_ok"], true);
    assert_eq!(report["label"], "family-2027");
    assert_eq!(report["shares"].as_array().expect("shares").len(), 3);
    let output_text = String::from_utf8_lossy(&created.stdout);
    assert!(
        !output_text.contains("LIMNIUM-SHARE"),
        "shares leaked in JSON"
    );
    assert!(kit.join("LEGACY.md").is_file());
    assert!(kit.join("legacy.json").is_file());
    assert!(kit.join("shares/share-1.txt").is_file());

    let verified = run(
        &[
            "legacy",
            "verify",
            "--dir",
            kit.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    ok(&verified);
    let verification = json(&verified);
    assert_eq!(verification["ok"], true);
    assert_eq!(verification["recovery_bundle_ok"], true);
    assert_eq!(verification["manifest_valid"], true);
    assert_eq!(verification["shares_valid"], true);
    assert_eq!(verification["threshold"], 2);
    assert_eq!(verification["shares_total"], 3);
    assert_eq!(verification["errors"].as_array().expect("errors").len(), 0);

    let human = run(
        &["legacy", "verify", "--dir", kit.to_str().expect("utf8")],
        &vault,
    );
    ok(&human);
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("legacy verify: PASS"), "stdout: {text}");
    assert!(text.contains("2-of-3"));

    // Tamper a share: verification fails and exits non-zero without echoing content.
    let share = kit.join("shares/share-1.txt");
    let original = fs::read_to_string(&share).expect("share");
    assert!(original.trim().starts_with("LIMNIUM-SHARE-V1:"));
    fs::write(&share, format!("{original}extra\n")).expect("tamper");
    let failed = run(
        &[
            "legacy",
            "verify",
            "--dir",
            kit.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(!failed.status.success());
    let verification = json(&failed);
    assert_eq!(verification["ok"], false);
    assert_eq!(verification["shares_valid"], false);
    assert!(verification["errors"]
        .as_array()
        .expect("errors")
        .iter()
        .any(|error| error.as_str().unwrap_or_default().contains("share file")));
    let failed_text = String::from_utf8_lossy(&failed.stdout);
    assert!(
        !failed_text.contains("LIMNIUM-SHARE"),
        "share leaked in failure output"
    );
}
