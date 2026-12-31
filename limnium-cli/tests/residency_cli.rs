//! `limnium residency` (#295): policy validation/apply, allowed-region
//! and source enforcement, egress budget, air-gap/audit-only modes,
//! egress-ledger hash chain + tamper detection, and the residency report.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-residency-cli-{}-{name}-{n}",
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

fn run_raw(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run(args: &[&str], vault: &Path) -> Output {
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

fn json(args: &[&str], vault: &Path) -> serde_json::Value {
    let out = run(args, vault);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "`limnium {}` did not print JSON ({error}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn fail(args: &[&str], vault: &Path) -> String {
    let out = run_raw(args, vault);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded",
        args.join(" ")
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn check(args: &[&str], vault: &Path) -> serde_json::Value {
    let value = json(args, vault);
    value["decision"].clone()
}

#[test]
#[allow(clippy::too_many_lines)]
fn residency_policy_enforces_regions_sources_budget_and_records_evidence() {
    let work = workdir("policy");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    run(&["init"], &vault);
    let policy_path = work.join("residency.json");
    std::fs::write(
        &policy_path,
        r#"{
  "version": 1,
  "home_region": "eu",
  "allowed_regions": ["eu", "us"],
  "enforce": true,
  "air_gap": false,
  "providers": {
    "eu-store": {"region": "eu", "allow_writes": true, "allow_reads": true},
    "us-store": {"region": "us", "allow_writes": true, "allow_reads": true, "max_egress_bytes_30d": 100},
    "readonly-eu": {"region": "eu", "allow_writes": false, "allow_reads": true}
  },
  "sources": {
    "/data/eu": {"region": "eu", "allowed_providers": ["eu-store"]},
    "/data/us": {"region": "us", "allowed_providers": ["us-store"]}
  }
}
"#,
    )
    .expect("policy");
    let applied = json(
        &[
            "residency",
            "apply",
            policy_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    assert_eq!(applied["applied"].as_bool(), Some(true), "{applied}");
    assert_eq!(applied["digest"].as_str().map(str::len), Some(64));
    let shown = json(&["residency", "show", "--json"], &vault);
    assert_eq!(shown["present"].as_bool(), Some(true));
    assert_eq!(shown["policy"]["home_region"].as_str(), Some("eu"));

    // Allowed write: provider + source regions permitted.
    let allowed = check(
        &[
            "residency",
            "check",
            "eu-store",
            "--direction",
            "write",
            "--source",
            "/data/eu/ledger.db",
            "--bytes",
            "10",
            "--json",
        ],
        &vault,
    );
    assert_eq!(allowed["allowed"].as_bool(), Some(true), "{allowed}");
    assert_eq!(allowed["region"].as_str(), Some("eu"));
    assert_eq!(allowed["source_region"].as_str(), Some("eu"));
    assert_eq!(allowed["enforced"].as_bool(), Some(true));
    assert_eq!(allowed["air_gap"].as_bool(), Some(false));

    // Source rule: /data/eu may not use us-store.
    let source_denied = check(
        &[
            "residency",
            "check",
            "us-store",
            "--direction",
            "write",
            "--source",
            "/data/eu/ledger.db",
            "--bytes",
            "10",
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        source_denied["allowed"].as_bool(),
        Some(false),
        "{source_denied}"
    );
    assert!(
        source_denied["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("may not use provider")),
        "{source_denied}"
    );

    // Undeclared provider is refused under enforce.
    let unknown = check(
        &[
            "residency",
            "check",
            "mystery",
            "--direction",
            "read",
            "--json",
        ],
        &vault,
    );
    assert_eq!(unknown["allowed"].as_bool(), Some(false), "{unknown}");
    assert!(
        unknown["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("not declared")),
        "{unknown}"
    );

    // Write to a read-only provider is refused.
    let read_only = check(
        &[
            "residency",
            "check",
            "readonly-eu",
            "--direction",
            "write",
            "--bytes",
            "1",
            "--json",
        ],
        &vault,
    );
    assert_eq!(read_only["allowed"].as_bool(), Some(false), "{read_only}");
    assert!(
        read_only["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("denies writes")),
        "{read_only}"
    );

    // Egress budget (rolling 30 days) for reads on us-store.
    let read_ok = check(
        &[
            "residency",
            "check",
            "us-store",
            "--direction",
            "read",
            "--source",
            "/data/us/file",
            "--bytes",
            "60",
            "--json",
        ],
        &vault,
    );
    assert_eq!(read_ok["allowed"].as_bool(), Some(true), "{read_ok}");
    let read_budget = check(
        &[
            "residency",
            "check",
            "us-store",
            "--direction",
            "read",
            "--source",
            "/data/us/file",
            "--bytes",
            "60",
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        read_budget["allowed"].as_bool(),
        Some(false),
        "{read_budget}"
    );
    assert!(
        read_budget["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("budget")),
        "{read_budget}"
    );

    // Ledger chain: every allowed and denied decision is recorded.
    let verified = json(&["residency", "verify", "--json"], &vault);
    assert_eq!(
        verified["ledger"]["valid"].as_bool(),
        Some(true),
        "{verified}"
    );
    let entries_before = verified["ledger"]["entries"].as_u64().expect("entries");
    assert_eq!(entries_before, 6);

    // --dry-run evaluates without appending a ledger entry.
    let dry = json(
        &[
            "residency",
            "check",
            "eu-store",
            "--direction",
            "read",
            "--dry-run",
            "--json",
        ],
        &vault,
    );
    assert_eq!(dry["dry_run"].as_bool(), Some(true));
    assert_eq!(dry["recorded"].as_bool(), Some(false));
    assert_eq!(dry["decision"]["allowed"].as_bool(), Some(true));
    let verified = json(&["residency", "verify", "--json"], &vault);
    assert_eq!(verified["ledger"]["entries"].as_u64(), Some(entries_before));

    // --strict turns a refusal into a non-zero exit.
    let strict = fail(
        &[
            "residency",
            "check",
            "mystery",
            "--direction",
            "read",
            "--dry-run",
            "--strict",
            "--json",
        ],
        &vault,
    );
    assert!(strict.contains("residency policy refused"), "{strict}");

    // Report: policy digest, provider table, denials, warnings.
    let report_path = work.join("residency-report.json");
    let markdown_path = work.join("residency-report.md");
    let report = json(
        &[
            "residency",
            "report",
            "--out",
            report_path.to_str().unwrap(),
            "--markdown",
            markdown_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    assert_eq!(report["policy_present"].as_bool(), Some(true), "{report}");
    assert_eq!(report["policy_digest"].as_str().map(str::len), Some(64));
    assert_eq!(report["ledger"]["valid"].as_bool(), Some(true));
    assert_eq!(report["ledger"]["denied"].as_u64(), Some(4));
    assert_eq!(report["ledger"]["allowed"].as_u64(), Some(2));
    assert_eq!(
        report["denials"].as_array().map(Vec::len),
        Some(4),
        "{report}"
    );
    assert!(
        report["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings
                .iter()
                .any(|warning| warning.as_str().is_some_and(|w| w.contains("denied")))),
        "{report}"
    );
    let providers = report["providers"].as_array().expect("providers");
    assert!(providers.iter().any(|p| p["id"] == "eu-store"));
    assert!(providers
        .iter()
        .any(|p| p["id"] == "us-store" && p["denied"] == 2));
    let markdown = std::fs::read_to_string(&markdown_path).expect("markdown");
    assert!(
        markdown.contains("# Limnium data residency report"),
        "{markdown}"
    );
    assert!(markdown.contains("## Denied operations"), "{markdown}");
    assert!(markdown.contains("us-store"), "{markdown}");

    // Audit-only mode logs would-refuse without blocking.
    let audit_only_path = work.join("audit-only.json");
    std::fs::write(
        &audit_only_path,
        r#"{"version":1,"home_region":"eu","enforce":false,"providers":{}}"#,
    )
    .expect("audit-only policy");
    run(
        &[
            "residency",
            "apply",
            audit_only_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    let audit_only = check(
        &[
            "residency",
            "check",
            "mystery",
            "--direction",
            "read",
            "--json",
        ],
        &vault,
    );
    assert_eq!(audit_only["allowed"].as_bool(), Some(true), "{audit_only}");
    assert_eq!(audit_only["enforced"].as_bool(), Some(false));
    assert!(
        audit_only["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("audit-only")),
        "{audit_only}"
    );

    // Air-gap mode refuses every remote operation even in audit-only mode.
    let airgap_path = work.join("airgap.json");
    std::fs::write(
        &airgap_path,
        r#"{"version":1,"home_region":"eu","enforce":false,"air_gap":true,"providers":{"eu-store":{"region":"eu"}}}"#,
    )
    .expect("airgap policy");
    run(
        &[
            "residency",
            "apply",
            airgap_path.to_str().unwrap(),
            "--json",
        ],
        &vault,
    );
    let airgap = check(
        &[
            "residency",
            "check",
            "eu-store",
            "--direction",
            "read",
            "--json",
        ],
        &vault,
    );
    assert_eq!(airgap["allowed"].as_bool(), Some(false), "{airgap}");
    assert_eq!(airgap["air_gap"].as_bool(), Some(true));
    assert!(
        airgap["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("air-gap")),
        "{airgap}"
    );
    let report = json(&["residency", "report", "--json"], &vault);
    assert!(
        report["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings
                .iter()
                .any(|warning| warning.as_str().is_some_and(|w| w.contains("air-gap")))),
        "{report}"
    );

    // Invalid policy is rejected before writing.
    let bad_path = work.join("bad.json");
    std::fs::write(
        &bad_path,
        r#"{"version":1,"home_region":"eu","providers":{"p":{"region":"mars"}}}"#,
    )
    .expect("bad policy");
    let err = fail(
        &["residency", "apply", bad_path.to_str().unwrap(), "--json"],
        &vault,
    );
    assert!(err.contains("not in allowed_regions"), "{err}");

    // Tampering the egress ledger is detected by verify + report.
    let ledger_path = vault.join("egress-ledger.jsonl");
    let text = std::fs::read_to_string(&ledger_path).expect("ledger");
    let tampered = text.replacen("\"allowed\":true", "\"allowed\":false", 1);
    assert_ne!(text, tampered);
    std::fs::write(&ledger_path, tampered).expect("tamper");
    let verified = json(&["residency", "verify", "--json"], &vault);
    assert_eq!(
        verified["ledger"]["valid"].as_bool(),
        Some(false),
        "{verified}"
    );
    assert!(
        verified["ledger"]["errors"]
            .as_array()
            .is_some_and(|errors| !errors.is_empty()),
        "{verified}"
    );
    let report = json(&["residency", "report", "--json"], &vault);
    assert_eq!(report["ledger"]["valid"].as_bool(), Some(false));
    assert!(
        report["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings.iter().any(|warning| warning
                .as_str()
                .is_some_and(|w| w.contains("chain is invalid")))),
        "{report}"
    );
}

#[test]
fn residency_check_without_policy_fails_with_guidance() {
    let work = workdir("no-policy");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    run(&["init"], &vault);
    let err = fail(
        &[
            "residency",
            "check",
            "eu-store",
            "--direction",
            "read",
            "--json",
        ],
        &vault,
    );
    assert!(err.contains("no residency policy configured"), "{err}");
    let shown = json(&["residency", "show", "--json"], &vault);
    assert_eq!(shown["present"].as_bool(), Some(false));
    let report = json(&["residency", "report", "--json"], &vault);
    assert_eq!(report["policy_present"].as_bool(), Some(false));
    assert_eq!(report["ledger"]["entries"].as_u64(), Some(0));
    assert_eq!(report["ledger"]["valid"].as_bool(), Some(true));
}
