//! CLI acceptance tests for #114 (`limnium policy validate|explain|plan|
//! migrate`) and #115 (`limnium anomalies`).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-policy-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn run_bin_raw(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_bin(args: &[&str], vault: &Path) -> Output {
    let out = run_bin_raw(args, vault);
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
#[allow(clippy::too_many_lines)] // end-to-end CLI surface assertion matrix
fn policy_validate_explain_plan_and_migrate() {
    let work = workdir("policy");
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("note.txt"), b"hello policy").expect("note");
    run_bin(&["init"], &vault);
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "base"],
        &vault,
    );

    // Legacy configs (no policy.json yet).
    std::fs::write(
        vault.join("daemon.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "sources": [{ "path": src.to_string_lossy(), "tag": "docs" }],
            "rpo_secs": 600,
            "retention": { "daily": 7, "hold": [2] },
            "power_policy": "ac-only"
        }))
        .expect("json"),
    )
    .expect("daemon.json");
    std::fs::write(
        vault.join("tier.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "hot_slabs": null,
            "cold_class": 2,
            "horizons": { "warm_days": 90, "cold_days": 180 },
            "max_retrieval_tier": "cold"
        }))
        .expect("json"),
    )
    .expect("tier.json");
    std::fs::write(
        vault.join("cost.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "providers": [],
            "tier_providers": { "hot": "b2", "cold": "glacier-deep" }
        }))
        .expect("json"),
    )
    .expect("cost.json");
    assert!(!vault.join("policy.json").exists());

    // validate resolves the migrated legacy config without writing it.
    let validated = json(&run_bin(&["policy", "validate", "--json"], &vault));
    assert_eq!(validated["valid"], true);
    assert_eq!(validated["source"], "migrated");
    assert_eq!(validated["policy"]["schedule"]["rpo_secs"], 600);
    assert_eq!(validated["policy"]["retention"]["daily"], 7);
    assert_eq!(
        validated["policy"]["retention"]["hold"],
        serde_json::json!([2])
    );
    assert_eq!(
        validated["policy"]["guardrails"]["max_retrieval_tier"],
        "cold"
    );
    assert_eq!(
        validated["policy"]["placement"]["tier_providers"]["hot"],
        "b2"
    );
    let files = validated["migration"]["files"]
        .as_array()
        .expect("migration files");
    assert!(files.iter().any(|file| file == "daemon.json"));
    assert!(files.iter().any(|file| file == "tier.json"));
    assert!(files.iter().any(|file| file == "cost.json"));
    assert!(!vault.join("policy.json").exists());

    // migrate --write persists policy.json; a second migrate refuses.
    let migrated = json(&run_bin(
        &["policy", "migrate", "--write", "--json"],
        &vault,
    ));
    assert_eq!(migrated["written"], true);
    assert!(vault.join("policy.json").is_file());
    let validated = json(&run_bin(&["policy", "validate", "--json"], &vault));
    assert_eq!(validated["source"], "file");
    let again = run_bin_raw(&["policy", "migrate", "--write", "--json"], &vault);
    assert!(!again.status.success());
    let error = json(&again);
    assert_eq!(error["ok"], false);
    assert!(error["error"]
        .as_str()
        .unwrap_or("")
        .contains("already exists"));

    // explain returns every section plus a deterministic projection.
    let explain = json(&run_bin(
        &["policy", "explain", "--years", "2", "--json"],
        &vault,
    ));
    assert_eq!(explain["source"], "file");
    let sections = explain["explanation"]["sections"]
        .as_array()
        .expect("sections");
    assert!(sections.len() >= 12);
    assert!(sections
        .iter()
        .any(|section| section["section"] == "guardrails"));
    let projection = &explain["explanation"]["projection"];
    assert_eq!(projection["years"], 2);
    assert_eq!(projection["yearly"].as_array().map(Vec::len), Some(2));
    assert!(projection["final_monthly_cost_usd"].as_f64().unwrap_or(0.0) >= 0.0);
    // Dedup-aware projection fields are additive JSON.
    assert!(
        projection["retention"]["reclaimed_bytes"].is_u64(),
        "{projection}"
    );
    assert!(projection["retention"]["live_unique_bytes"].is_u64());
    assert!(projection["retention"]["unique_bytes_introduced"].is_u64());
    assert!(projection["yearly"][0]["reclaimed_bytes"].is_u64());
    assert!(projection["retention"]["years"][0]["reclaimed_bytes"].is_u64());
    assert!(projection["retention"]["years"][0]["live_unique_bytes"].is_u64());
    // Human output renders the reclaimed/live-unique retention summary and
    // the independent anomaly cadence in the maintenance section.
    let shown = run_bin(&["policy", "show"], &vault);
    let text = String::from_utf8_lossy(shown.stdout.as_slice()).to_string();
    assert!(text.contains("reclaimed"), "{text}");
    assert!(text.contains("live unique"), "{text}");
    assert!(text.contains("anomaly every"), "{text}");

    // plan is a dry-run projection using the real cost model.
    let plan = json(&run_bin(
        &[
            "policy", "plan", "--years", "1", "--growth", "100GB", "--json",
        ],
        &vault,
    ));
    assert_eq!(plan["dry_run"], true);
    assert_eq!(plan["plan"]["years"], 1);
    assert_eq!(plan["plan"]["annual_growth_bytes"], 100_000_000_000u64);
    assert!(plan["plan"]["final_stored_bytes"].as_u64().unwrap_or(0) >= 100_000_000_000);
    assert_eq!(plan["plan"]["retention"]["simulated_snapshots"], 365);
    assert!(plan["plan"]["restore"]["full_restore_usd"]
        .as_f64()
        .is_some());
    assert!(plan["plan"]["guardrails"]["ok"].is_boolean());

    // A policy whose cost cap is breached reports guardrail violations.
    std::fs::write(
        vault.join("policy.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "placement": { "tier_providers": { "hot": "b2" } },
            "guardrails": { "monthly_cost_cap_usd": 0.01 }
        }))
        .expect("json"),
    )
    .expect("write capped policy");
    let capped = json(&run_bin(
        &[
            "policy", "plan", "--years", "1", "--growth", "100GB", "--json",
        ],
        &vault,
    ));
    assert_eq!(capped["plan"]["guardrails"]["ok"], false);
    assert_eq!(capped["plan"]["guardrails"]["within_cost_cap"], false);
    let violations = capped["plan"]["guardrails"]["violations"]
        .as_array()
        .expect("violations");
    assert!(violations
        .iter()
        .any(|violation| violation["code"] == "monthly-cost-cap"));
    let enforced = run_bin_raw(
        &[
            "policy",
            "plan",
            "--years",
            "1",
            "--growth",
            "100GB",
            "--enforce",
            "--json",
        ],
        &vault,
    );
    assert!(!enforced.status.success());
    let error = json(&enforced);
    assert_eq!(error["ok"], false);
    assert!(error["error"]
        .as_str()
        .unwrap_or("")
        .contains("monthly-cost-cap"));

    // Validation rejects a policy that would put manifests on a
    // retrieval-class tier; --json errors are machine readable.
    std::fs::write(
        vault.join("policy.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "placement": { "tier_providers": { "hot": "glacier-deep" } }
        }))
        .expect("json"),
    )
    .expect("write bad policy");
    let bad = run_bin_raw(&["policy", "validate", "--json"], &vault);
    assert!(!bad.status.success());
    let error = json(&bad);
    assert_eq!(error["ok"], false);
    assert!(error["error"].as_str().unwrap_or("").contains("manifests"));
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
#[allow(clippy::too_many_lines)] // end-to-end CLI surface assertion matrix
fn anomalies_cli_scans_pins_safe_restores_and_respects_thresholds() {
    let work = workdir("anomalies");
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    for index in 0..12 {
        std::fs::write(
            src.join(format!("doc{index:02}.txt")),
            plaintext(index, 2048),
        )
        .expect("baseline file");
    }
    run_bin(&["init"], &vault);
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "baseline"],
        &vault,
    );
    for index in 0..12 {
        std::fs::write(
            src.join(format!("doc{index:02}.txt")),
            noise(2304, index as u64 + 1),
        )
        .expect("encrypt in place");
    }
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "encrypted"],
        &vault,
    );

    // Default scan detects the attack and pins the pre-incident
    // snapshot via daemon.json retention.hold.
    let report = json(&run_bin(&["anomalies", "--json"], &vault));
    assert_eq!(report["anomalous"], true);
    assert_eq!(report["max_severity"], "critical");
    assert_eq!(report["snapshots_analyzed"], 2);
    let incident = &report["incidents"][0];
    assert_eq!(incident["pre_incident_seq"], 1);
    assert_eq!(incident["first_seq"], 1);
    assert_eq!(incident["last_seq"], 2);
    let kinds: Vec<&str> = incident["signals"]
        .as_array()
        .expect("signals")
        .iter()
        .filter_map(|signal| signal["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"mass-modification"), "{kinds:?}");
    assert!(kinds.contains(&"entropy-spike"), "{kinds:?}");
    assert_eq!(report["recovery"]["recommended_seq"], 1);
    assert_eq!(
        report["recovery"]["clean_snapshots"],
        serde_json::json!([1])
    );
    assert_eq!(
        report["recovery"]["quarantined_snapshots"],
        serde_json::json!([2])
    );
    assert_eq!(report["pin"]["added"], serde_json::json!([1]));
    assert_eq!(report["pin"]["written"], true);
    assert_eq!(report["dry_run"], false);
    assert_eq!(report["worm"]["mode"], "none");
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon["retention"]["hold"], serde_json::json!([1]));

    // Dry-run is read-only and idempotent; --no-pin leaves pin null.
    let dry = json(&run_bin(&["anomalies", "--dry-run", "--json"], &vault));
    assert_eq!(dry["pin"]["written"], false);
    assert_eq!(dry["pin"]["added"], serde_json::json!([]));
    assert_eq!(dry["pin"]["already_held"], serde_json::json!([1]));
    assert_eq!(dry["dry_run"], true);
    let no_pin = json(&run_bin(&["anomalies", "--no-pin", "--json"], &vault));
    assert!(no_pin["pin"].is_null());

    // Threshold overrides suppress the same delta (false-positive control).
    let thresholds_file = work.join("thresholds.json");
    std::fs::write(
        &thresholds_file,
        serde_json::to_string_pretty(&serde_json::json!({
            "min_modified_files": 100,
            "min_entropy_spike_files": 100
        }))
        .expect("json"),
    )
    .expect("thresholds");
    let suppressed = json(&run_bin(
        &[
            "anomalies",
            "--no-pin",
            "--thresholds",
            thresholds_file.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(suppressed["anomalous"], false);
    assert_eq!(suppressed["incidents"].as_array().map(Vec::len), Some(0));

    // Restore-target scan on suspicious artifacts reports unsafe with
    // evidence; on a clean directory it reports safe.
    let dirty = work.join("dirty");
    std::fs::create_dir_all(&dirty).expect("dirty");
    for index in 0..4 {
        std::fs::write(
            dirty.join(format!("doc{index:02}.txt.locked")),
            noise(4096, 100 + index),
        )
        .expect("dirty file");
    }
    let scan = json(&run_bin(
        &[
            "anomalies",
            "--scan",
            dirty.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(scan["safe"], false);
    assert_eq!(scan["suspicious_extensions"], 4);
    let evidence_kinds: Vec<&str> = scan["evidence"]
        .as_array()
        .expect("evidence")
        .iter()
        .filter_map(|evidence| evidence["kind"].as_str())
        .collect();
    assert!(evidence_kinds.contains(&"suspicious-extension"));
    assert!(evidence_kinds.contains(&"entropy-spike"));

    // One-command safe restore restores the clean recovery point and
    // verifies the restored tree.
    let dest = work.join("safe-restore");
    let safe = json(&run_bin(
        &[
            "anomalies",
            "--no-pin",
            "--restore-to",
            dest.to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(safe["safe_restore"]["seq"], 1);
    assert_eq!(safe["safe_restore"]["safe"], true);
    assert_eq!(safe["safe_restore"]["files"], 12);
    for index in 0..12 {
        assert_eq!(
            std::fs::read(dest.join(format!("doc{index:02}.txt"))).expect("restored"),
            plaintext(index, 2048)
        );
    }
    assert!(!dest.join("doc00.txt.locked").exists());
    let _ = std::fs::remove_dir_all(&work);
}
