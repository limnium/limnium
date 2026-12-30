//! `limnium drill` CLI surface (#112): deterministic restore drills,
//! JSON pass/fail report, scratch cleanup, and failure exit codes for
//! corrupted/missing slabs and RPO breaches.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-drill-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn run_raw(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
    let out = run_raw(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}): {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim()).expect("json")
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 37 + seed as usize * 11 + 5) % 251) as u8)
        .collect()
}

fn slab_files(vault_dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(vault_dir)
        .expect("read vault dir")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path.extension().is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("bin") || ext.eq_ignore_ascii_case("slab")
                })
        })
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_drill_reports_pass_corruption_and_missing_slab() {
    let work = workdir("flow");
    let vault = work.join("vault");
    let src = work.join("src");
    let scratch = work.join("scratch");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("alpha.bin"), payload(64_000, 1)).expect("alpha");
    std::fs::write(src.join("beta.txt"), b"drill text body\n".repeat(500)).expect("beta");

    run_bin(&["init"], &vault);
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "s1"],
        &vault,
    );

    let out = run_bin(
        &[
            "drill",
            "1",
            "--seed",
            "7",
            "--sample",
            "2",
            "--scratch-dir",
            scratch.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let report = json(&out);
    assert_eq!(report["passed"], true, "{report}");
    assert_eq!(report["snapshot"], 1);
    assert_eq!(report["files_selected"], 2);
    assert_eq!(report["files_passed"], 2);
    assert_eq!(report["files_failed"], 0);
    assert_eq!(report["scratch_cleaned"], true);
    assert!(report["rto_ms"].is_u64(), "{report}");
    assert!(report["rpo_age_ms"].is_u64(), "{report}");
    assert_eq!(report["rpo_compliant"], true);
    assert_eq!(report["erofs_verification"]["verified"], true, "{report}");
    assert_eq!(report["erofs_verified"], true, "{report}");
    assert_eq!(
        report["erofs_verification"]["sha256"]
            .as_str()
            .map(str::len),
        Some(64),
        "{report}"
    );
    assert!(
        report["erofs_verification"]["entries"]
            .as_u64()
            .unwrap_or(0)
            >= 3,
        "{report}"
    );
    for file in report["files"].as_array().expect("files") {
        assert_eq!(file["passed"], true, "{file}");
        assert_eq!(file["content_verified"], true, "{file}");
        assert_eq!(file["metadata_verified"], true, "{file}");
        assert_eq!(file["blake3"], file["expected_blake3"], "{file}");
    }
    assert!(
        std::fs::read_dir(&scratch).map_or(true, |entries| entries.count() == 0),
        "scratch directory must be cleaned"
    );

    // Human output still reports PASS and the snapshot.
    let human = run_bin(
        &[
            "drill",
            "1",
            "--sample",
            "1",
            "--scratch-dir",
            scratch.to_str().expect("utf8"),
        ],
        &vault,
    );
    let text = String::from_utf8_lossy(human.stdout.as_slice());
    assert!(text.contains("PASS"), "{text}");
    assert!(text.contains("snapshot #1"), "{text}");
    assert!(text.contains("erofs: verified"), "{text}");

    // Corrupt a slab payload byte: the drill must fail (non-zero exit)
    // and still emit a structured JSON report.
    let slabs = slab_files(&vault);
    assert!(!slabs.is_empty(), "expected slab files");
    let target = &slabs[0];
    let original = std::fs::read(target).expect("read slab");
    let mut damaged = original.clone();
    let mid = damaged.len() * 3 / 4;
    damaged[mid] ^= 0xFF;
    std::fs::write(target, &damaged).expect("corrupt slab");
    let bad = run_raw(
        &[
            "drill",
            "1",
            "--seed",
            "7",
            "--sample",
            "2",
            "--scratch-dir",
            scratch.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(
        !bad.status.success(),
        "corrupt slab drill must exit non-zero: {}",
        String::from_utf8_lossy(&bad.stdout)
    );
    let report = json(&bad);
    assert_eq!(report["passed"], false, "{report}");
    assert!(
        report["files_failed"].as_u64().unwrap_or(0) >= 1,
        "{report}"
    );
    assert!(report["scratch_cleaned"] == true, "{report}");

    // Restore the slab, then remove it: a missing slab must also fail.
    std::fs::write(target, &original).expect("restore slab");
    std::fs::remove_file(target).expect("remove slab");
    let missing = run_raw(
        &[
            "drill",
            "1",
            "--sample",
            "2",
            "--scratch-dir",
            scratch.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(
        !missing.status.success(),
        "missing slab drill must exit non-zero"
    );
    let report = json(&missing);
    assert_eq!(report["passed"], false, "{report}");
    assert_eq!(report["erofs_verification"]["verified"], false, "{report}");
    assert!(
        report["erofs_verification"]["error"].is_string(),
        "{report}"
    );
    assert!(
        report["files_failed"].as_u64().unwrap_or(0) >= 1,
        "{report}"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn cli_drill_rpo_breach_fails_with_structured_report() {
    let work = workdir("rpo");
    let vault = work.join("vault");
    let src = work.join("src");
    let scratch = work.join("scratch");
    std::fs::create_dir_all(&src).expect("tree");
    std::fs::write(src.join("data.bin"), payload(32_000, 2)).expect("data");
    run_bin(&["init"], &vault);
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "s1"],
        &vault,
    );
    std::thread::sleep(Duration::from_millis(25));

    let out = run_raw(
        &[
            "drill",
            "1",
            "--sample",
            "1",
            "--scratch-dir",
            scratch.to_str().expect("utf8"),
            "--rpo-target",
            "0",
            "--json",
        ],
        &vault,
    );
    assert!(
        !out.status.success(),
        "RPO breach must exit non-zero: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let report = json(&out);
    assert_eq!(report["passed"], false, "{report}");
    assert_eq!(report["rpo_compliant"], false, "{report}");
    assert_eq!(report["rpo_target_ms"], 0, "{report}");
    assert!(
        report["files_passed"].as_u64().unwrap_or(0) >= 1,
        "{report}"
    );

    // A generous RTO target passes.
    let ok = run_bin(
        &[
            "drill",
            "1",
            "--sample",
            "1",
            "--scratch-dir",
            scratch.to_str().expect("utf8"),
            "--rpo-target",
            "1h",
            "--rto-target",
            "1h",
            "--json",
        ],
        &vault,
    );
    let report = json(&ok);
    assert_eq!(report["passed"], true, "{report}");
    assert_eq!(report["rpo_compliant"], true, "{report}");
    assert_eq!(report["rto_ok"], true, "{report}");

    let _ = std::fs::remove_dir_all(&work);
}
