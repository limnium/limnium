//! CLI wiring for `limnium custody` reports, verification and proofs (#328).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-custody-cli-{}-{name}-{n}",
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
fn custody_seal_verify_and_proof_roundtrip() {
    let work = workdir("roundtrip");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    write(&src.join("docs/minutes.md"), b"# Minutes\nApproved.\n");
    write(&src.join("data.csv"), b"a,b\n1,2\n");

    ok(&run(&["init"], &vault));
    ok(&run(
        &["backup", src.to_str().expect("utf8"), "--json"],
        &vault,
    ));
    let key = work.join("signing.pem");
    ok(&run(
        &[
            "key",
            "generate-signing",
            "--out",
            key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));

    let anchor = work.join("anchor.json");
    let report = work.join("report.json");
    let markdown = work.join("report.md");
    let sealed = run(
        &[
            "custody",
            "seal",
            "1",
            "--hold",
            "--anchor-out",
            anchor.to_str().expect("utf8"),
            "--out",
            report.to_str().expect("utf8"),
            "--markdown",
            markdown.to_str().expect("utf8"),
            "--case-id",
            "case-2027-001",
            "--note",
            "Board minutes",
            "--sign",
            "--signing-key",
            key.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    ok(&sealed);
    let sealed = json(&sealed);
    assert_eq!(sealed["kind"], "limnium.custody.report");
    assert_eq!(sealed["case_id"], "case-2027-001");
    assert_eq!(sealed["snapshot"]["seq"], 1);
    assert_eq!(sealed["entries"]["files"], 2);
    assert_eq!(sealed["holds"]["snapshot_held"], true);
    assert_eq!(sealed["storage_anchor"]["ok"], true);
    assert_eq!(sealed["storage_anchor"]["status"], "pending");
    assert!(sealed["signature"].is_string());
    assert!(sealed["signer"].is_string());
    assert!(report.is_file());
    assert!(anchor.is_file());
    assert!(markdown.is_file());
    assert!(fs::read_to_string(&markdown)
        .expect("markdown")
        .contains("Chain-of-custody report"));

    let verify = run(
        &[
            "custody",
            "verify",
            report.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    ok(&verify);
    let verification = json(&verify);
    assert_eq!(verification["ok"], true);
    assert_eq!(verification["signature_valid"], true);
    assert_eq!(verification["snapshot_root_matches"], true);
    assert_eq!(verification["errors"].as_array().expect("errors").len(), 0);

    let human = run(
        &["custody", "verify", report.to_str().expect("utf8")],
        &vault,
    );
    ok(&human);
    assert!(String::from_utf8_lossy(&human.stdout).contains("custody verify: PASS"));

    // Case-bound selective disclosure proof verifies with prove-verify.
    let proof = work.join("proof.json");
    let proof_out = run(
        &[
            "custody",
            "proof",
            "1",
            "docs/minutes.md",
            "--case-report",
            report.to_str().expect("utf8"),
            "--out",
            proof.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    ok(&proof_out);
    let proof_json = json(&proof_out);
    assert_eq!(proof_json["kind"], "limnium.custody.proof");
    assert_eq!(proof_json["case_id"], "case-2027-001");
    assert_eq!(proof_json["case_report_blake3"], sealed["report_blake3"]);
    let proof_verify = run(
        &["prove-verify", proof.to_str().expect("utf8"), "--json"],
        &vault,
    );
    ok(&proof_verify);
    assert_eq!(json(&proof_verify)["ok"], true);

    // Tampering with the report after signing fails verification.
    let mut tampered: serde_json::Value =
        serde_json::from_slice(&fs::read(&report).expect("report")).expect("json");
    tampered["note"] = serde_json::Value::String("changed".to_string());
    let tampered_path = work.join("tampered.json");
    write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered)
            .expect("json")
            .as_bytes(),
    );
    let failed = run(
        &[
            "custody",
            "verify",
            tampered_path.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(!failed.status.success());
    let verification = json(&failed);
    assert_eq!(verification["ok"], false);
    assert_eq!(verification["digest_valid"], false);
    assert_eq!(verification["signature_valid"], false);
}
