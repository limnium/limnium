//! CLI wiring for `BagIt` / RO-Crate export and verification (#327).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-bagit-cli-{}-{name}-{n}",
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

#[test]
#[allow(clippy::too_many_lines)]
fn export_bagit_and_verify_roundtrip_with_tamper_failure() {
    let work = workdir("roundtrip");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    write(&src.join("docs/minutes.md"), b"# Minutes\nApproved.\n");
    write(&src.join("data.csv"), b"a,b\n1,2\n");

    let init = run(&["init"], &vault);
    assert!(init.status.success());
    let backup = run(&["backup", src.to_str().expect("utf8"), "--json"], &vault);
    assert!(
        backup.status.success(),
        "{}",
        String::from_utf8_lossy(&backup.stderr)
    );
    let backup_json = json(&backup);
    let seq = backup_json["seq"].as_u64().expect("seq");

    let bag = work.join("bag");
    let export = run(
        &[
            "export",
            "bagit",
            "--snapshot",
            &seq.to_string(),
            "--to",
            bag.to_str().expect("utf8"),
            "--rocrate",
            "--source-org",
            "Example Org",
            "--contact",
            "Ada <ada@example.org>",
            "--description",
            "Minutes",
            "--json",
        ],
        &vault,
    );
    assert!(
        export.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&export.stdout),
        String::from_utf8_lossy(&export.stderr)
    );
    let report = json(&export);
    assert_eq!(report["snapshot"], seq);
    assert_eq!(report["payload_files"], 2);
    assert_eq!(report["rocrate"], true);
    assert!(bag.join("bagit.txt").is_file());
    assert!(bag.join("manifest-sha256.txt").is_file());
    assert!(bag.join("ro-crate-metadata.json").is_file());
    assert_eq!(
        fs::read(bag.join("data/docs/minutes.md")).expect("payload"),
        b"# Minutes\nApproved.\n"
    );

    let verify = run(
        &[
            "export",
            "bagit-verify",
            "--dir",
            bag.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(verify.status.success());
    let verification = json(&verify);
    assert_eq!(verification["ok"], true);
    assert_eq!(verification["snapshot"], seq);
    assert_eq!(verification["rocrate"], true);
    assert_eq!(verification["errors"].as_array().expect("errors").len(), 0);

    // Human output.
    let human = run(
        &[
            "export",
            "bagit-verify",
            "--dir",
            bag.to_str().expect("utf8"),
        ],
        &vault,
    );
    assert!(human.status.success());
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("bagit verify: PASS"), "stdout: {text}");

    // Tamper a payload file: verification reports failure and exits non-zero.
    write(&bag.join("data/docs/minutes.md"), b"# Minutes\nChanged.\n");
    let failed = run(
        &[
            "export",
            "bagit-verify",
            "--dir",
            bag.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(!failed.status.success());
    let verification = json(&failed);
    assert_eq!(verification["ok"], false);
    assert!(verification["errors"]
        .as_array()
        .expect("errors")
        .iter()
        .any(|error| error
            .as_str()
            .unwrap_or_default()
            .contains("sha256 mismatch")));
}
