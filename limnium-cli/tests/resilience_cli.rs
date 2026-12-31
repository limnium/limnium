//! CLI acceptance tests for #297 resilience: attested drill reports,
//! trends and schema; canary plant/scan with alerts and quarantine;
//! clean-room orchestration; immutable presets, status, media verify,
//! round-trip, runbook, and lock.

#![allow(
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::field_reassign_with_default,
    clippy::uninlined_format_args,
    clippy::bool_assert_comparison,
    clippy::assert_is_empty
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-resilience-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_cli(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_ok(args: &[&str], vault: &Path) -> Output {
    let out = run_cli(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}):\nstdout: {}\nstderr: {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

fn run_fail(args: &[&str], vault: &Path) -> Output {
    let out = run_cli(args, vault);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded:\nstdout: {}\nstderr: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap_or_else(|error| {
        panic!(
            "invalid json ({error}): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        for byte in z.to_le_bytes() {
            if out.len() == len {
                break;
            }
            out.push(byte);
        }
    }
    out
}

fn plaintext(index: usize, len: usize) -> Vec<u8> {
    format!("document {index}: the lake remembers\n")
        .bytes()
        .cycle()
        .take(len)
        .collect()
}

#[test]
fn cli_drill_attest_verify_trend_schema_and_sla_alert() {
    let work = workdir("drill");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    fs::write(src.join("alpha.bin"), noise(32_000, 1)).expect("alpha");
    fs::write(src.join("beta.txt"), b"beta text\n".repeat(300)).expect("beta");
    run_ok(&["init"], &vault);
    run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "s1",
            "--json",
        ],
        &vault,
    );
    run_ok(&["verify", "--json"], &vault);
    let signer = work.join("signer.pem");
    run_ok(
        &[
            "key",
            "generate-signing",
            "--out",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let report_path = work.join("report.json");
    let markdown_path = work.join("report.md");
    let out = run_ok(
        &[
            "--json",
            "drill",
            "1",
            "--seed",
            "7",
            "--sample",
            "2",
            "--attest",
            "--signing-key",
            signer.to_str().expect("utf8"),
            "--out",
            report_path.to_str().expect("utf8"),
            "--markdown",
            markdown_path.to_str().expect("utf8"),
        ],
        &vault,
    );
    let report = json(&out);
    assert_eq!(report["passed"], true, "{report}");
    assert!(
        report["signature"].as_str().is_some_and(|s| !s.is_empty()),
        "{report}"
    );
    assert_eq!(report["report"]["passed"], true);
    assert!(
        report["verify_coverage"]["present"]
            .as_bool()
            .unwrap_or(false),
        "{report}"
    );
    assert_eq!(report["out"].as_str(), Some(report_path.to_str().unwrap()));
    assert_eq!(
        report["markdown"].as_str(),
        Some(markdown_path.to_str().unwrap())
    );
    let markdown = fs::read_to_string(&markdown_path).expect("markdown");
    assert!(
        markdown.contains("# Limnium attested restore drill report"),
        "{markdown}"
    );
    assert!(markdown.contains("RTO"), "{markdown}");
    assert!(markdown.contains("Verify coverage"), "{markdown}");
    assert!(markdown.contains("Signature"), "{markdown}");
    assert!(
        !markdown.contains("coverage ledger present"),
        "coverage present: {markdown}"
    );

    // Verify the signed report.
    let verified = json(&run_ok(
        &[
            "--json",
            "drill",
            "--verify",
            report_path.to_str().expect("utf8"),
        ],
        &vault,
    ));
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["signature_valid"], true);
    assert_eq!(verified["digest_valid"], true);

    // Tampering invalidates the report; verification exits non-zero.
    let tampered_path = work.join("tampered.json");
    let original = fs::read_to_string(&report_path).expect("report json");
    let tampered = original.replacen("\"seed\": 7", "\"seed\": 8", 1);
    assert_ne!(original, tampered);
    fs::write(&tampered_path, tampered).expect("tampered report");
    let failed = run_fail(
        &[
            "--json",
            "drill",
            "--verify",
            tampered_path.to_str().expect("utf8"),
        ],
        &vault,
    );
    let bad = json(&failed);
    assert_eq!(bad["ok"], false, "{bad}");
    assert_eq!(bad["signature_valid"], false);

    // Trend dashboard.
    let trend = json(&run_ok(&["--json", "drill", "--trend"], &vault));
    assert_eq!(trend["summary"]["runs"], 1, "{trend}");
    assert_eq!(trend["summary"]["passed"], 1);
    assert_eq!(trend["points"].as_array().map(Vec::len), Some(1));
    assert_eq!(trend["points"][0]["signed"], true);

    // Schema.
    let schema = json(&run_ok(&["--json", "drill", "--schema"], &vault));
    assert!(schema["$schema"]
        .as_str()
        .is_some_and(|s| s.contains("2020-12")));
    assert_eq!(
        schema["$id"].as_str(),
        Some("https://limnium.com/schemas/drill-attestation-v1.schema.json")
    );
    assert!(schema["properties"]["report"].is_object());

    // SLA breach: RTO target 0 fails the drill, signs the attestation,
    // and raises a sla_breach alert.
    let breach_out = run_fail(
        &[
            "--json",
            "drill",
            "1",
            "--seed",
            "7",
            "--sample",
            "1",
            "--rto-target",
            "0",
            "--attest",
            "--signing-key",
            signer.to_str().expect("utf8"),
        ],
        &vault,
    );
    let breach = json(&breach_out);
    assert_eq!(breach["sla_breach"], true, "{breach}");
    assert_eq!(breach["alert"]["kind"], "sla_breach", "{breach}");
    let alerts_path = vault.join("alerts.json");
    let alerts: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&alerts_path).expect("alerts")).expect("json");
    assert!(
        alerts["alerts"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|alert| alert["kind"] == "sla_breach"),
        "{alerts}"
    );
    let trend = json(&run_ok(&["--json", "drill", "--trend"], &vault));
    assert_eq!(trend["summary"]["runs"], 2);
    assert_eq!(trend["summary"]["sla_breaches"], 1);
}

#[test]
fn cli_canary_scan_alert_quarantine_and_cleanroom() {
    let work = workdir("canary");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    for index in 0..8 {
        fs::write(
            src.join(format!("doc{index:02}.txt")),
            plaintext(index, 4_096),
        )
        .expect("doc");
    }
    run_ok(&["init"], &vault);
    let planted = json(&run_ok(
        &[
            "--json",
            "canary",
            "plant",
            src.to_str().expect("utf8"),
            "--count",
            "2",
            "--seed",
            "7",
        ],
        &vault,
    ));
    let canaries = planted["canaries"].as_array().expect("canaries").clone();
    assert_eq!(canaries.len(), 2);
    let first_path = src.join(canaries[0]["path"].as_str().expect("path"));
    let second_path = src.join(canaries[1]["path"].as_str().expect("path"));
    assert!(first_path.is_file() && second_path.is_file());
    let listed = json(&run_ok(&["--json", "canary", "list"], &vault));
    assert_eq!(
        listed["manifest"]["canaries"].as_array().map(Vec::len),
        Some(2)
    );

    run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "docs",
            "--json",
        ],
        &vault,
    );
    fs::write(src.join("doc00.txt"), plaintext(99, 4_096)).expect("benign edit");
    run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "docs",
            "--json",
        ],
        &vault,
    );
    let clean = json(&run_ok(&["--json", "canary", "scan", "--seq", "2"], &vault));
    assert_eq!(clean["verdict"], "clean", "{clean}");
    assert!(clean.get("alert_kind").is_none(), "{clean}");

    // Ransomware simulation.
    for index in 0..8 {
        fs::write(
            src.join(format!("doc{index:02}.txt")),
            noise(4_096, index as u64 + 1),
        )
        .expect("encrypt");
    }
    fs::write(&first_path, noise(1_024, 55)).expect("encrypt canary");
    fs::remove_file(&second_path).expect("delete canary");
    run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "docs",
            "--json",
        ],
        &vault,
    );
    let failed = run_fail(&["--json", "canary", "scan", "--seq", "3"], &vault);
    let detected = json(&failed);
    assert_eq!(detected["verdict"], "ransomware_suspected", "{detected}");
    assert_eq!(detected["alert_kind"], "ransomware_suspected");
    assert_eq!(detected["recommended_recovery_seq"], 2, "{detected}");
    assert_eq!(detected["alert"]["kind"], "ransomware_suspected");
    assert_eq!(
        detected["alert"]["matched"], 0,
        "no webhook configured; alert still recorded"
    );
    let alerts: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(vault.join("alerts.json")).expect("alerts"))
            .expect("json");
    assert!(
        alerts["alerts"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|alert| alert["kind"] == "ransomware_suspected"
                && alert["details"]["recommended_recovery_seq"] == 2),
        "{alerts}"
    );

    // Quarantine via scan: pins the clean recovery snapshot and the
    // compromised snapshot; list + release.
    let _ = run_fail(
        &[
            "--json",
            "canary",
            "scan",
            "--seq",
            "3",
            "--quarantine",
            "--reason",
            "ransomware simulation",
        ],
        &vault,
    );
    let listed = json(&run_ok(&["--json", "quarantine", "list"], &vault));
    assert_eq!(
        listed["quarantine"]["records"].as_array().map(Vec::len),
        Some(1),
        "{listed}"
    );
    assert_eq!(listed["quarantine"]["records"][0]["seq"], 3);
    assert_eq!(listed["quarantine"]["records"][0]["clean_recovery_seq"], 2);
    assert!(listed["holds"]
        .as_array()
        .expect("holds")
        .iter()
        .any(|h| h == 2));
    assert!(listed["holds"]
        .as_array()
        .expect("holds")
        .iter()
        .any(|h| h == 3));
    let released = json(&run_ok(&["--json", "quarantine", "release", "3"], &vault));
    assert_eq!(released["released"], serde_json::json!([3]));
    assert!(!released["holds"]
        .as_array()
        .expect("holds")
        .iter()
        .any(|h| h == 3));

    // Clean-room run + attestation.
    let signer = work.join("signer.pem");
    run_ok(
        &[
            "key",
            "generate-signing",
            "--out",
            signer.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let cleanroom_json = work.join("cleanroom.json");
    let cleanroom_md = work.join("cleanroom.md");
    let cleanroom = json(&run_ok(
        &[
            "--json",
            "cleanroom",
            "run",
            "2",
            "--seed",
            "7",
            "--attest",
            "--signing-key",
            signer.to_str().expect("utf8"),
            "--out",
            cleanroom_json.to_str().expect("utf8"),
            "--markdown",
            cleanroom_md.to_str().expect("utf8"),
        ],
        &vault,
    ));
    assert_eq!(cleanroom["passed"], true, "{cleanroom}");
    assert_eq!(cleanroom["isolation"]["network"], "none");
    assert_eq!(cleanroom["isolation"]["isolated"], true);
    assert!(cleanroom["files_restored"].as_u64().unwrap_or(0) >= 10);
    assert_eq!(cleanroom["drift"]["drift"], false);
    assert_eq!(cleanroom["scan"]["safe"], true);
    assert_eq!(cleanroom["drill"]["passed"], true);
    assert_eq!(cleanroom["launch"]["executed"], true);
    assert_eq!(cleanroom["scratch_cleaned"], true);
    assert!(cleanroom["attestation"]["signature"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert!(cleanroom_json.is_file() && cleanroom_md.is_file());
    assert!(fs::read_to_string(&cleanroom_md)
        .expect("md")
        .contains("attested restore drill report"));
    let verified = json(&run_ok(
        &[
            "--json",
            "drill",
            "--verify",
            cleanroom_json.to_str().expect("utf8"),
        ],
        &vault,
    ));
    assert_eq!(verified["ok"], true, "{verified}");

    // Invalid profile/network and dry-run behavior.
    let bad = run_fail(
        &["--json", "cleanroom", "run", "2", "--network", "bridge"],
        &vault,
    );
    let bad_value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&bad.stdout).trim()).expect("json error");
    assert!(
        bad_value["error"]
            .as_str()
            .unwrap_or("")
            .contains("not isolated"),
        "{bad_value}"
    );
    let dry = json(&run_ok(
        &[
            "--json",
            "cleanroom",
            "run",
            "2",
            "--dry-run",
            "--seed",
            "7",
        ],
        &vault,
    ));
    assert_eq!(dry["dry_run"], true, "{dry}");
    assert_eq!(dry["passed"], false);
    let container = json(&run_ok(
        &[
            "--json",
            "cleanroom",
            "run",
            "2",
            "--target",
            "container",
            "--container-image",
            "limnium-cleanroom:test",
        ],
        &vault,
    ));
    assert_eq!(container["passed"], true, "{container}");
    assert_eq!(container["launch"]["executable"], "docker");
    assert!(container["launch"]["args"]
        .as_array()
        .expect("args")
        .windows(2)
        .any(|pair| pair[0] == "--network" && pair[1] == "none"));
    assert_eq!(container["launch"]["executed"], false);
}

#[test]
fn cli_immutable_preset_roundtrip_status_media_and_runbook() {
    let work = workdir("immutable");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    fs::write(src.join("doc.txt"), plaintext(1, 4_096)).expect("doc");
    fs::write(src.join("bin.dat"), noise(16_000, 2)).expect("bin");
    run_ok(&["init"], &vault);
    run_ok(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "s1",
            "--json",
        ],
        &vault,
    );

    let presets = json(&run_ok(&["--json", "immutable", "presets"], &vault));
    assert_eq!(presets.as_array().map(Vec::len), Some(5));
    let preview = json(&run_ok(
        &["--json", "immutable", "preset", "--name", "immutable-90d"],
        &vault,
    ));
    assert_eq!(preview["applied"], false);
    assert_eq!(preview["mode"], "governance");
    assert_eq!(preview["retention_days"], 90);
    assert!(!vault.join("policy.json").exists());
    let applied = json(&run_ok(
        &[
            "--json",
            "immutable",
            "preset",
            "--name",
            "immutable-90d",
            "--apply",
        ],
        &vault,
    ));
    assert_eq!(applied["applied"], true);
    assert!(vault.join("policy.json").is_file());
    let bogus = run_fail(
        &[
            "--json",
            "immutable",
            "preset",
            "--name",
            "bogus",
            "--apply",
        ],
        &vault,
    );
    let bogus_value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&bogus.stdout).trim()).expect("json");
    assert!(bogus_value["error"]
        .as_str()
        .unwrap_or("")
        .contains("unknown WORM preset"));

    let media = work.join("offsite");
    fs::create_dir_all(&media).expect("media");
    run_ok(
        &[
            "export",
            "init",
            "--to",
            media.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    let configured = json(&run_ok(
        &[
            "--json",
            "immutable",
            "configure",
            "--airgap-volume",
            media.to_str().expect("utf8"),
            "--rotate",
            "2",
            "--offline-media",
            "ironkey-01",
            "--independent-copy",
            "gcs-immutable",
            "--sla-rto",
            "5m",
            "--sla-rpo",
            "1d",
        ],
        &vault,
    ));
    assert_eq!(configured["airgap_rotate"], 2, "{configured}");
    assert_eq!(configured["sla_rto_ms"], 300_000);
    assert_eq!(configured["sla_rpo_ms"], 86_400_000);

    let roundtrip = json(&run_ok(
        &[
            "--json",
            "immutable",
            "roundtrip",
            "--to",
            media.to_str().expect("utf8"),
            "--seq",
            "1",
            "--seed",
            "7",
        ],
        &vault,
    ));
    assert_eq!(roundtrip["passed"], true, "{roundtrip}");
    assert_eq!(roundtrip["byte_identical"], true);
    assert_eq!(roundtrip["original"], roundtrip["exported"]);
    assert_eq!(roundtrip["worm_chain_valid"], true);
    assert!(!roundtrip["locks_applied"]
        .as_array()
        .expect("locks")
        .is_empty());
    let set_name = roundtrip["set"].as_str().expect("set").to_string();
    assert!(media.join(&set_name).join("export.json").is_file());

    let verified = json(&run_ok(
        &[
            "--json",
            "immutable",
            "verify-media",
            "--to",
            media.to_str().expect("utf8"),
            "--seed",
            "7",
        ],
        &vault,
    ));
    assert_eq!(verified["verification"]["ok"], true, "{verified}");
    assert_eq!(verified["policy_updated"], true);

    let status = json(&run_ok(&["--json", "immutable", "status"], &vault));
    let checks: std::collections::BTreeMap<String, bool> = status["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .map(|check| {
            (
                check["id"].as_str().expect("id").to_string(),
                check["ok"].as_bool().expect("ok"),
            )
        })
        .collect();
    assert_eq!(checks.get("1.offline"), Some(&true), "{status}");
    assert_eq!(checks.get("1.immutable"), Some(&true), "{status}");
    assert_eq!(checks.get("0.errors"), Some(&true), "{status}");
    assert_eq!(checks.get("3.copies"), Some(&false), "{status}");
    assert_eq!(status["compliant"], false);

    let runbook_path = work.join("runbook.md");
    let runbook = json(&run_ok(
        &[
            "--json",
            "immutable",
            "runbook",
            "--out",
            runbook_path.to_str().expect("utf8"),
        ],
        &vault,
    ));
    assert!(runbook["runbook"]
        .as_str()
        .unwrap_or("")
        .contains("restore-from-airgap runbook"));
    assert!(fs::read_to_string(&runbook_path)
        .expect("runbook file")
        .contains("cleanroom run --from-airgap"));

    let lock = json(&run_ok(&["--json", "immutable", "lock"], &vault));
    assert_eq!(lock["chain_valid"], true, "{lock}");
    assert!(!lock["locked"].as_array().expect("locked").is_empty());
    let dry_lock = json(&run_ok(
        &["--json", "immutable", "lock", "--dry-run"],
        &vault,
    ));
    assert_eq!(dry_lock["dry_run"], true);

    // Second export + rotation.
    let second = json(&run_ok(
        &[
            "--json",
            "immutable",
            "roundtrip",
            "--to",
            media.to_str().expect("utf8"),
            "--seq",
            "1",
            "--seed",
            "7",
        ],
        &vault,
    ));
    assert_ne!(second["set"], roundtrip["set"]);
    let rotated = json(&run_ok(
        &[
            "--json",
            "immutable",
            "rotate-media",
            "--to",
            media.to_str().expect("utf8"),
            "--keep",
            "1",
        ],
        &vault,
    ));
    assert!(
        rotated["removed"]
            .as_array()
            .is_some_and(|removed| !removed.is_empty()),
        "{rotated}"
    );

    // Clean room from the air-gap set that survived rotation.
    let second_set = second["set"].as_str().expect("second set");
    let set_dir = media.join(second_set);
    let canonical_set = fs::canonicalize(&set_dir).expect("canonical set dir");
    let from_airgap = json(&run_ok(
        &[
            "--json",
            "cleanroom",
            "run",
            "--from-airgap",
            set_dir.to_str().expect("utf8"),
            "--seed",
            "7",
        ],
        &vault,
    ));
    assert_eq!(from_airgap["passed"], true, "{from_airgap}");
    assert_eq!(
        from_airgap["source"],
        canonical_set.to_string_lossy().as_ref()
    );
    assert_eq!(from_airgap["files_restored"], 2);
}
