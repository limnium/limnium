//! End-to-end CLI coverage for `limnium portable create|verify` (#332).

#![allow(clippy::too_many_lines)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Work {
    path: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "limnium-cli-portable-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("workdir");
        Self { path }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.env_remove("LIMNIUM_LOCALE");
    cmd.env_remove("LIMNIUM_VAULT");
    cmd.env_remove("LIMNIUM_IDENTITY");
    cmd
}

fn run_in(vault: &Path, args: &[&str]) -> Output {
    bin()
        .arg("--vault")
        .arg(vault)
        .args(args)
        .output()
        .expect("spawn limnium")
}

fn run_plain(args: &[&str]) -> Output {
    bin().args(args).output().expect("spawn limnium")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed: stdout={} stderr={}",
        stdout(output),
        stderr(output)
    );
}

fn json_stdout(output: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(output))
        .unwrap_or_else(|error| panic!("invalid JSON ({error}): {}", stdout(output)))
}

fn fake_binaries(dir: &Path) {
    write(&dir.join("limnium"), b"#!/bin/sh\necho fake limnium\n");
    write(&dir.join("limniumd"), b"#!/bin/sh\necho fake limniumd\n");
}

fn setup_vault(vault: &Path, src: &Path) {
    write(&src.join("docs/report.txt"), b"report bytes");
    write(&src.join("photo.bin"), b"photo bytes");
    assert_ok(&run_in(vault, &["--json", "init"]), "init");
    assert_ok(
        &run_in(vault, &["--json", "backup", path_str(src), "--tag", "case"]),
        "backup",
    );
}

fn airgap_manifest_json() -> String {
    serde_json::json!({
        "version": 1,
        "set": "Limnium-Export-20270115-080000",
        "created_ms": 1_800_000_000_000_u64,
        "created": "2027-01-15T08:00:00Z",
        "limnium_version": "0.1.0",
        "media_id": "media-123",
        "catalog_digest": "ab".repeat(32),
        "snapshots": 4,
        "max_seq": 4,
        "encrypted": true,
        "files": 12,
        "bytes": 4096,
        "skipped": ["limnium.lock"],
        "verify": "none",
        "verify_ok": true,
        "sample": null,
        "verify_note": null,
        "recovery_kit_error": null
    })
    .to_string()
}

#[test]
fn portable_create_verify_vault_and_airgap_kits_over_cli() {
    let work = Work::new("flow");
    let vault = work.path.join("vault");
    let src = work.path.join("src");
    setup_vault(&vault, &src);
    let binaries = work.path.join("bin");
    fake_binaries(&binaries);

    // Full vault-copy kit with an explicit platform label.
    let kit = work.path.join("kit");
    let out = run_in(
        &vault,
        &[
            "--json",
            "portable",
            "create",
            "--out",
            path_str(&kit),
            "--bin-dir",
            path_str(&binaries),
            "--platform",
            &format!("linux-x86_64={}", path_str(&binaries)),
        ],
    );
    // `--bin-dir` and `--platform` are mutually exclusive.
    assert!(!out.status.success());
    let value = json_stdout(&out);
    assert!(value["error"]
        .as_str()
        .is_some_and(|error| error.contains("--bin-dir")));

    let created = run_in(
        &vault,
        &[
            "--json",
            "portable",
            "create",
            "--out",
            path_str(&kit),
            "--bin-dir",
            path_str(&binaries),
        ],
    );
    assert_ok(&created, "portable create default platform");
    let report = json_stdout(&created);
    assert_eq!(report["version"], 1);
    assert_eq!(report["out"], path_str(&kit).replace('\\', "/"));
    let manifest = &report["manifest"];
    assert_eq!(manifest["version"], 1);
    assert_eq!(
        manifest["platforms"].as_array().expect("platforms").len(),
        1
    );
    assert_eq!(
        manifest["platforms"][0]["binaries"]
            .as_array()
            .expect("binaries")
            .len(),
        2
    );
    assert_eq!(manifest["vault"]["root"], "vault");
    assert_eq!(manifest["vault"]["catalog_snapshots"], 1);
    assert_eq!(manifest["vault"]["catalog_max_seq"], 1);
    assert!(manifest.get("airgap_reference").is_none());
    assert_eq!(manifest["scripts"].as_array().expect("scripts").len(), 4);
    assert_eq!(
        report["files_listed"],
        manifest["files"].as_u64().unwrap() + 1
    );
    assert!(kit.join("PORTABLE.md").is_file());
    assert!(kit.join("index.html").is_file());
    assert!(kit.join("SHA256SUMS").is_file());
    assert!(kit.join("portable.json").is_file());
    assert!(kit.join("scripts/restore.sh").is_file());
    assert!(kit.join("scripts/restore.ps1").is_file());
    assert!(kit.join("scripts/serve-readonly.sh").is_file());
    assert!(kit.join("scripts/serve-readonly.ps1").is_file());
    assert!(kit.join("vault/catalog.json").is_file());

    let verified = run_plain(&["--json", "portable", "verify", "--dir", path_str(&kit)]);
    assert_ok(&verified, "portable verify");
    let verification = json_stdout(&verified);
    assert_eq!(verification["ok"], true);
    assert_eq!(verification["files_checked"], report["files_listed"]);
    assert_eq!(verification["bytes_checked"], report["bytes_listed"]);
    assert_eq!(verification["manifest_ok"], true);
    assert_eq!(verification["scripts_ok"], true);
    assert_eq!(verification["vault_ok"], true);
    assert_eq!(verification["airgap_ok"], true);
    assert_eq!(verification["binaries_ok"], true);
    assert_eq!(verification["platforms"], 1);

    // Human output for create and verify.
    let human_create = run_in(
        &vault,
        &[
            "portable",
            "create",
            "--out",
            path_str(&work.path.join("kit-human")),
            "--bin-dir",
            path_str(&binaries),
        ],
    );
    assert_ok(&human_create, "portable create human");
    let text = stdout(&human_create);
    assert!(text.contains("portable kit: "), "{text}");
    assert!(text.contains("vault copy"), "{text}");
    assert!(text.contains("portable verify --dir"), "{text}");
    let human_verify = run_plain(&[
        "portable",
        "verify",
        "--dir",
        path_str(&work.path.join("kit-human")),
    ]);
    assert_ok(&human_verify, "portable verify human");
    let text = stdout(&human_verify);
    assert!(text.contains("portable verify: PASS"), "{text}");
    assert!(text.contains("vault ok"), "{text}");

    // Tamper detection over the CLI: modify a checksummed file and verify
    // exits non-zero with mismatch details.
    write(&kit.join("PORTABLE.md"), b"tampered");
    let tampered = run_plain(&["--json", "portable", "verify", "--dir", path_str(&kit)]);
    assert!(!tampered.status.success());
    let verification = json_stdout(&tampered);
    assert_eq!(verification["ok"], false);
    assert!(verification["mismatched"]
        .as_array()
        .expect("mismatched")
        .iter()
        .any(|path| path == "PORTABLE.md"));
    let human_tampered = run_plain(&["portable", "verify", "--dir", path_str(&kit)]);
    assert!(!human_tampered.status.success());
    assert!(stdout(&human_tampered).contains("portable verify: FAIL"));

    // Air-gap reference kit needs no vault copy.
    let set = work.path.join("Limnium-Export-20270115-080000");
    write(&set.join("export.json"), airgap_manifest_json().as_bytes());
    write(&set.join("SHA256SUMS"), b"");
    let airgap_kit = work.path.join("kit-airgap");
    let created = run_plain(&[
        "--json",
        "portable",
        "create",
        "--out",
        path_str(&airgap_kit),
        "--bin-dir",
        path_str(&binaries),
        "--airgap-ref",
        path_str(&set),
    ]);
    assert_ok(&created, "portable create airgap");
    let report = json_stdout(&created);
    assert!(report["manifest"].get("vault").is_none());
    assert_eq!(
        report["manifest"]["airgap_reference"]["set"],
        "Limnium-Export-20270115-080000"
    );
    assert!(airgap_kit.join("airgap-reference.json").is_file());
    assert!(!airgap_kit.join("vault").exists());
    let verification = json_stdout(&run_plain(&[
        "--json",
        "portable",
        "verify",
        "--dir",
        path_str(&airgap_kit),
    ]));
    assert_eq!(verification["ok"], true);
    assert_eq!(verification["airgap_ok"], true);
    assert_eq!(verification["vault_ok"], true);

    // Validation errors are deterministic JSON errors.
    let bad_spec = run_in(
        &vault,
        &[
            "--json",
            "portable",
            "create",
            "--out",
            path_str(&work.path.join("bad")),
            "--platform",
            "no-equals",
        ],
    );
    assert!(!bad_spec.status.success());
    let value = json_stdout(&bad_spec);
    assert!(value["error"]
        .as_str()
        .is_some_and(|error| error.contains("LABEL=DIR")));
}

#[test]
fn portable_cli_refuses_non_empty_destination_and_preserves_unrelated_files() {
    let work = Work::new("nonempty");
    let vault = work.path.join("vault");
    let src = work.path.join("src");
    setup_vault(&vault, &src);
    let binaries = work.path.join("bin");
    fake_binaries(&binaries);
    let out_dir = work.path.join("stick");
    write(&out_dir.join("keep.txt"), b"keep me");

    let refused = run_in(
        &vault,
        &[
            "--json",
            "portable",
            "create",
            "--out",
            path_str(&out_dir),
            "--bin-dir",
            path_str(&binaries),
        ],
    );
    assert!(!refused.status.success());
    let value = json_stdout(&refused);
    assert!(value["error"]
        .as_str()
        .is_some_and(|error| error.contains("not empty")));
    assert_eq!(
        fs::read(out_dir.join("keep.txt")).expect("keep"),
        b"keep me"
    );
    assert!(!out_dir.join("portable.json").exists());

    let forced = run_in(
        &vault,
        &[
            "--json",
            "portable",
            "create",
            "--out",
            path_str(&out_dir),
            "--bin-dir",
            path_str(&binaries),
            "--force",
        ],
    );
    assert_ok(&forced, "forced create");
    assert_eq!(
        fs::read(out_dir.join("keep.txt")).expect("keep"),
        b"keep me"
    );
    let verification = json_stdout(&run_plain(&[
        "--json",
        "portable",
        "verify",
        "--dir",
        path_str(&out_dir),
    ]));
    assert_eq!(verification["ok"], true);
    assert!(verification["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .any(|warning| warning
            .as_str()
            .is_some_and(|text| text.contains("keep.txt"))));
    assert!(!fs::read_to_string(out_dir.join("SHA256SUMS"))
        .expect("sums")
        .contains("keep.txt"));

    let missing = run_plain(&[
        "--json",
        "portable",
        "verify",
        "--dir",
        path_str(&work.path.join("nope")),
    ]);
    assert!(!missing.status.success());
    let value = json_stdout(&missing);
    assert!(value["error"]
        .as_str()
        .is_some_and(|error| error.contains("not found")));
}
