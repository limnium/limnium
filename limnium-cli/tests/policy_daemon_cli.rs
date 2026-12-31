//! Acceptance tests for #114 policy daemon/GUI parity: direct CLI
//! `policy show/apply/run/reload`, daemon IPC policy get/validate/
//! explain/plan/apply/reload/run, scheduled maintenance orchestration with
//! injectable clocks, guardrail refusals, and config mapping.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("lp-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct BinGuard(PathBuf);

impl Drop for BinGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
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
        "`limnium {}` failed ({}):\nstdout: {}\nstderr: {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(out.stdout.as_slice()).trim()).expect("json")
}

fn write_json(path: &Path, value: &serde_json::Value) {
    std::fs::write(path, serde_json::to_string_pretty(value).expect("json")).expect("write json");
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

fn base_policy_json(src: &Path, name: &str) -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "name": name,
        "sources": [{ "path": src.to_string_lossy(), "tag": "docs", "enabled": true }],
        "schedule": { "rpo_secs": 900, "power_policy": "always", "enabled": true },
        "retention": { "daily": 3, "hold": [1] },
        "tiers": {
            "hot_days": 2,
            "warm_days": 9,
            "hot_slabs": 4,
            "cold_class": 1,
            "billable_horizons": { "warm_days": 30, "cold_days": 90 }
        },
        "placement": {
            "providers": [
                { "name": "b2", "failure_domain": "b2", "media": "object", "local": false, "object_lock": true },
                { "name": "glacier-deep", "failure_domain": "aws", "media": "cold-archive", "local": false, "object_lock": true }
            ],
            "topology": { "kind": "mirror", "replicas": 2 },
            "tier_providers": { "hot": "b2", "cold": "glacier-deep" }
        },
        "cloud_sync": {
            "enabled": true,
            "endpoint": "b2",
            "token_ref": "env:LIMNIUM_TOKEN",
            "every_secs": 120
        },
        "bandwidth": {
            "upload_kbps": 64,
            "download_kbps": 32,
            "windows": [{ "days": ["daily"], "start": "22:00", "end": "06:00" }]
        },
        "maintenance": {
            "scrub_every_days": 1,
            "scrub_mode": "sample",
            "scrub_percent": 50.0,
            "audit_every_days": 1,
            "anomaly_every_days": 1,
            "restore_drill_every_days": 1,
            "health_check_every_secs": 1
        },
        "guardrails": {
            "monthly_cost_cap_usd": 100.0,
            "max_retrieval_tier": "cold",
            "dry_run_destructive": false
        }
    })
}

#[test]
#[allow(clippy::too_many_lines)] // end-to-end CLI policy matrix
fn cli_policy_show_apply_run_and_guardrails() {
    let work = workdir("direct");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(200_000, 7)).expect("write");
    run_bin(&["init"], &vault);
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "base"],
        &vault,
    );

    let policy = base_policy_json(&src, "cli-policy");
    write_json(&vault.join("policy.json"), &policy);
    let provider_root = work.join("provider-root");
    std::fs::create_dir_all(&provider_root).expect("provider root");
    write_json(
        &vault.join("providers.json"),
        &serde_json::json!({
            "providers": [{
                "id": "b2",
                "transport": { "local-dir": { "root": provider_root.to_string_lossy() } }
            }],
            "allow_archive": false
        }),
    );

    // show returns source, sections, projection, and maintenance status.
    let shown = json(&run_bin(&["policy", "show", "--json"], &vault));
    assert_eq!(shown["source"], "file");
    assert_eq!(shown["policy_file"], true);
    assert_eq!(shown["policy"]["name"], "cli-policy");
    assert!(shown["sections"].as_array().map_or(0, Vec::len) >= 12);
    assert_eq!(shown["projection"]["years"], 3);
    assert_eq!(shown["guardrails"]["ok"], true);
    assert!(shown["maintenance"]["last_run_ms"].is_null());

    // Dry run builds the plan without writing any config.
    let dry = json(&run_bin(
        &["policy", "apply", "--dry-run", "--json"],
        &vault,
    ));
    assert_eq!(dry["applied"], false);
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["written_files"].as_array().map(Vec::len), Some(0));
    let changes = dry["changes"].as_array().expect("changes");
    assert!(changes.iter().any(|c| c["file"] == "daemon.json"
        && c["action"] == "write"
        && c["summary"].as_str().unwrap_or("").contains("rpo_secs=900")));
    assert!(!vault.join("daemon.json").exists(), "dry run wrote files");

    // Apply persists policy.json and maps every legacy config.
    let applied = json(&run_bin(&["policy", "apply", "--json"], &vault));
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["dry_run"], false);
    let written: Vec<&str> = applied["written_files"]
        .as_array()
        .expect("written")
        .iter()
        .filter_map(|f| f.as_str())
        .collect();
    for file in [
        "daemon.json",
        "vault.toml",
        "tier.json",
        "cost.json",
        "redundancy.json",
        "policy.json",
    ] {
        assert!(written.contains(&file), "missing {file}: {written:?}");
    }
    let daemon: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon["rpo_secs"], 900, "{daemon}");
    assert_eq!(daemon["power_policy"], "always", "{daemon}");
    assert_eq!(daemon["sources"][0]["tag"], "docs", "{daemon}");
    assert_eq!(daemon["retention"]["daily"], 3, "{daemon}");
    assert_eq!(daemon["retention"]["hold"], serde_json::json!([1]));
    assert_eq!(daemon["limits"]["upload_bps"], 64_000, "{daemon}");
    assert_eq!(daemon["limits"]["download_bps"], 32_000, "{daemon}");
    assert_eq!(
        daemon["limits"]["pause_windows"][0]["start_minute"],
        22 * 60
    );
    assert_eq!(daemon["cloud_sync"]["enabled"], true, "{daemon}");
    assert_eq!(daemon["cloud_sync"]["providers"][0], "b2", "{daemon}");
    assert_eq!(daemon["cloud_sync"]["every_secs"], 120, "{daemon}");
    assert_eq!(daemon["cloud_sync"]["after_snapshot"], false, "{daemon}");
    let tier: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vault.join("tier.json")).expect("tier.json"))
            .expect("tier json");
    assert_eq!(tier["hot_slabs"], 4, "{tier}");
    assert_eq!(tier["cold_class"], 1, "{tier}");
    assert_eq!(tier["horizons"]["warm_days"], 30, "{tier}");
    assert_eq!(tier["max_retrieval_tier"], "cold", "{tier}");
    let vault_toml = std::fs::read_to_string(vault.join("vault.toml")).expect("vault.toml");
    assert!(vault_toml.contains("hot_days = 2"), "{vault_toml}");
    assert!(vault_toml.contains("warm_days = 9"), "{vault_toml}");
    let cost: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vault.join("cost.json")).expect("cost.json"))
            .expect("cost json");
    assert_eq!(cost["tier_providers"]["hot"], "b2", "{cost}");
    assert_eq!(cost["tier_providers"]["cold"], "glacier-deep", "{cost}");
    let redundancy: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("redundancy.json")).expect("redundancy.json"),
    )
    .expect("redundancy json");
    assert_eq!(redundancy["topology"]["kind"], "mirror", "{redundancy}");
    assert_eq!(redundancy["providers"].as_array().map(Vec::len), Some(2));

    let daemon_before = std::fs::read_to_string(vault.join("daemon.json")).expect("daemon");

    // Guardrail refusals via --file leave the applied configs untouched.
    let expensive = serde_json::json!({
        "id": "b2",
        "name": "Expensive B2",
        "tier": "hot",
        "storage_per_tb_month": 1_000_000_000.0,
        "egress_per_tb": 0.0
    });
    let capped = serde_json::json!({
        "version": 1,
        "placement": {
            "tier_providers": { "hot": "b2" },
            "price_overrides": [expensive]
        },
        "guardrails": { "monthly_cost_cap_usd": 0.000_001 }
    });
    write_json(&work.join("capped.json"), &capped);
    let out = run_bin_raw(
        &[
            "policy",
            "apply",
            "--file",
            work.join("capped.json").to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(!out.status.success());
    let error = json(&out);
    assert_eq!(error["ok"], false);
    assert!(
        error["error"]
            .as_str()
            .unwrap_or("")
            .contains("monthly-cost-cap"),
        "{error}"
    );
    assert_eq!(
        std::fs::read_to_string(vault.join("daemon.json")).expect("daemon"),
        daemon_before
    );

    let ceiling = serde_json::json!({
        "version": 1,
        "placement": { "tier_providers": { "cold": "glacier-deep" } },
        "guardrails": { "max_retrieval_tier": "hot" }
    });
    write_json(&work.join("ceiling.json"), &ceiling);
    let out = run_bin_raw(
        &[
            "policy",
            "apply",
            "--file",
            work.join("ceiling.json").to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(!out.status.success());
    let error = json(&out);
    assert!(
        error["error"]
            .as_str()
            .unwrap_or("")
            .contains("max-retrieval-tier"),
        "{error}"
    );

    let manifests = serde_json::json!({
        "version": 1,
        "guardrails": { "manifests_hot_only": false }
    });
    write_json(&work.join("manifests.json"), &manifests);
    let out = run_bin_raw(
        &[
            "policy",
            "apply",
            "--file",
            work.join("manifests.json").to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(!out.status.success());
    let error = json(&out);
    assert!(
        error["error"].as_str().unwrap_or("").contains("manifests"),
        "{error}"
    );

    let worm_policy = serde_json::json!({
        "version": 1,
        "worm": { "mode": "compliance", "retention_days": 30 },
        "placement": {
            "providers": [
                { "name": "b2", "failure_domain": "b2", "media": "object", "local": false, "object_lock": false }
            ]
        }
    });
    write_json(&work.join("worm.json"), &worm_policy);
    let out = run_bin_raw(
        &[
            "policy",
            "apply",
            "--file",
            work.join("worm.json").to_str().expect("utf8"),
            "--json",
        ],
        &vault,
    );
    assert!(!out.status.success());
    let error = json(&out);
    assert!(
        error["error"]
            .as_str()
            .unwrap_or("")
            .contains("object-lock"),
        "{error}"
    );

    // Direct policy run: dry preview then a real pass with an injected
    // future clock so tier transitions apply.
    let preview = json(&run_bin(
        &["policy", "run", "--dry-run", "--force", "--json"],
        &vault,
    ));
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["actions"].as_array().map(Vec::len), Some(8));
    let preview_actions = preview["actions"].as_array().expect("actions");
    let names: Vec<&str> = preview_actions
        .iter()
        .filter_map(|action| action["action"].as_str())
        .collect();
    for expected in [
        "retention",
        "tier",
        "cloud-sync",
        "scrub",
        "audit",
        "drill",
        "health",
        "anomaly",
    ] {
        assert!(names.contains(&expected), "missing {expected}: {names:?}");
    }
    assert!(!vault.join("maintenance.json").exists());

    let future = limnium_core::now_ms() + 20 * 86_400_000;
    let report = json(&run_bin(
        &[
            "policy",
            "run",
            "--force",
            "--confirm-destructive",
            "--now-ms",
            &future.to_string(),
            "--json",
        ],
        &vault,
    ));
    assert_eq!(report["dry_run"], false);
    assert_eq!(report["ok"], true, "{report}");
    let actions = report["actions"].as_array().expect("actions");
    let tier = actions
        .iter()
        .find(|a| a["action"] == "tier")
        .expect("tier action");
    assert!(tier["ran"].as_bool().unwrap_or(false), "{tier}");
    assert!(
        tier["summary"].as_str().unwrap_or("").contains("applied"),
        "{tier}"
    );
    let tiers_state: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("tiers.json")).expect("tiers.json"),
    )
    .expect("tiers state");
    assert!(
        tiers_state["overrides"]
            .as_object()
            .is_some_and(|overrides| !overrides.is_empty()),
        "{tiers_state}"
    );
    let scrub = actions
        .iter()
        .find(|a| a["action"] == "scrub")
        .expect("scrub");
    assert!(scrub["ran"].as_bool().unwrap_or(false), "{scrub}");
    assert!(scrub["ok"].as_bool().unwrap_or(false), "{scrub}");
    let scratch = actions
        .iter()
        .find(|a| a["action"] == "drill")
        .expect("drill");
    assert!(scratch["ran"].as_bool().unwrap_or(false), "{scratch}");
    assert!(scratch["ok"].as_bool().unwrap_or(false), "{scratch}");
    let audit = actions
        .iter()
        .find(|a| a["action"] == "audit")
        .expect("audit");
    assert!(audit["ran"].as_bool().unwrap_or(false), "{audit}");
    assert!(audit["ok"].as_bool().unwrap_or(false), "{audit}");
    let anomaly = actions
        .iter()
        .find(|a| a["action"] == "anomaly")
        .expect("anomaly");
    assert!(anomaly["ok"].as_bool().unwrap_or(false), "{anomaly}");
    let cloud = actions
        .iter()
        .find(|a| a["action"] == "cloud-sync")
        .expect("cloud-sync");
    assert!(cloud["ran"].as_bool().unwrap_or(false), "{cloud}");
    assert!(cloud["ok"].as_bool().unwrap_or(false), "{cloud}");
    assert!(
        cloud["detail"]["replicas_written"].as_u64().unwrap_or(0) >= 1,
        "{cloud}"
    );
    assert!(vault.join("maintenance.json").is_file());

    // A follow-up run without force respects cadence.
    let second = json(&run_bin(&["policy", "run", "--json"], &vault));
    assert_eq!(second["ok"], true, "{second}");
    let scrub = second["actions"]
        .as_array()
        .expect("actions")
        .iter()
        .find(|a| a["action"] == "scrub")
        .expect("scrub");
    assert_eq!(scrub["due"], false, "{scrub}");
    assert_eq!(scrub["skipped_reason"], "not due", "{scrub}");

    // Reload re-resolves the file.
    let reloaded = json(&run_bin(&["policy", "reload", "--json"], &vault));
    assert_eq!(reloaded["reloaded"], true);
    assert_eq!(reloaded["source"], "file");
    assert_eq!(reloaded["policy"]["name"], "cli-policy");
}

#[cfg(unix)]
fn snapshot_count(vault: &Path) -> u64 {
    limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Snapshots)
        .ok()
        .and_then(|reply| reply.result)
        .and_then(|value| value.as_array().map(|list| list.len() as u64))
        .unwrap_or(0)
}

#[cfg(unix)]
fn spawn_daemon(vault: &Path, src: &Path) -> (std::process::Child, PathBuf) {
    let child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args([
            "--vault",
            vault.to_str().expect("utf8"),
            "--source",
            src.to_str().expect("utf8"),
            "--rpo",
            "3600",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn limniumd");
    let socket = limnium_cli::ipc::socket_path(vault);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !socket.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "daemon never opened its socket"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    while snapshot_count(vault) < 1 {
        assert!(
            std::time::Instant::now() < deadline,
            "daemon never snapshotted"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    (child, socket)
}

#[cfg(unix)]
fn shutdown_daemon(vault: &Path, socket: &Path, mut child: std::process::Child) {
    let _ = limnium_cli::ipc::call(vault, &limnium_cli::ipc::Request::Shutdown);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while socket.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "daemon never removed its socket"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.wait();
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)] // full daemon policy IPC + scheduler matrix
fn daemon_policy_ipc_and_scheduled_maintenance() {
    use limnium_cli::ipc::{self, Request};
    use limnium_core::policy::Policy;

    let work = workdir("daemon");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(200_000, 11)).expect("write");
    run_bin(&["init"], &vault);
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "base"],
        &vault,
    );
    let mut policy_json = base_policy_json(&src, "daemon-policy");
    policy_json["schedule"]["rpo_secs"] = serde_json::json!(3600);
    policy_json["maintenance"] = serde_json::json!({
        "scrub_every_days": 1,
        "scrub_mode": "sample",
        "scrub_percent": 50.0,
        "audit_every_days": 1,
        "anomaly_every_days": 1,
        "restore_drill_every_days": 1,
        "health_check_every_secs": 1
    });
    policy_json["cloud_sync"] = serde_json::json!({ "enabled": false });
    policy_json["guardrails"] = serde_json::json!({
        "monthly_cost_cap_usd": 100.0,
        "max_retrieval_tier": "cold",
        "dry_run_destructive": false
    });
    write_json(&vault.join("policy.json"), &policy_json);

    let (child, socket) = spawn_daemon(&vault, &src);

    // Scheduled policy maintenance runs automatically after the first
    // snapshot cycle and reports in Status.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        let reply = ipc::call(&vault, &Request::Status).expect("status");
        assert!(reply.ok, "{reply:?}");
        let value = reply.result.expect("status result");
        if value["maintenance"]["last_report"].is_object() {
            break value;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "scheduled policy maintenance never reported: {value}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    assert_eq!(status["policy"]["source"], "file", "{status}");
    assert_eq!(status["policy"]["policy_file"], true, "{status}");
    let auto_report = &status["maintenance"]["last_report"];
    assert_eq!(auto_report["ok"], true, "{auto_report}");
    assert_eq!(
        auto_report["actions"].as_array().map(Vec::len),
        Some(8),
        "{auto_report}"
    );
    let find_action = |value: &serde_json::Value, name: &str| -> serde_json::Value {
        value["actions"]
            .as_array()
            .expect("actions")
            .iter()
            .find(|action| action["action"] == name)
            .unwrap_or_else(|| panic!("missing {name}: {value}"))
            .clone()
    };
    for name in ["retention", "tier", "scrub", "audit", "drill", "anomaly"] {
        let action = find_action(auto_report, name);
        assert!(action["ok"].as_bool().unwrap_or(false), "{name}: {action}");
    }
    let scrub = find_action(auto_report, "scrub");
    assert_eq!(scrub["detail"]["deep"], true, "{scrub}");
    let audit = find_action(auto_report, "audit");
    assert_eq!(audit["detail"]["por"]["local_only"], true, "{audit}");
    assert!(
        vault.join("coverage.json").is_file(),
        "scheduled scrub/PoR must update the verify-coverage ledger"
    );
    let health = find_action(auto_report, "health");
    assert_eq!(
        health["skipped_reason"], "no providers configured",
        "{health}"
    );
    let cloud = find_action(auto_report, "cloud-sync");
    assert_eq!(cloud["due"], false, "{cloud}");
    assert!(vault.join("maintenance.json").is_file());

    // Daemon IPC policy view / validate / explain / plan.
    let view = ipc::call(
        &vault,
        &Request::Policy {
            years: 3,
            growth_bytes: 0,
            restore_bytes: 0,
        },
    )
    .expect("policy view");
    assert!(view.ok, "{view:?}");
    let view = view.result.expect("view result");
    assert_eq!(view["source"], "file", "{view}");
    assert_eq!(view["policy"]["name"], "daemon-policy", "{view}");
    assert!(view["sections"].as_array().map_or(0, Vec::len) >= 12);
    assert_eq!(view["projection"]["years"], 3, "{view}");
    assert_eq!(view["guardrails"]["ok"], true, "{view}");
    assert!(view["maintenance"]["last_report"].is_object(), "{view}");

    let validated = ipc::call(&vault, &Request::PolicyValidate).expect("validate");
    assert!(validated.ok, "{validated:?}");
    let validated = validated.result.expect("validated");
    assert_eq!(validated["valid"], true);
    assert_eq!(validated["apply_safe"], true, "{validated}");
    assert_eq!(validated["source"], "file");

    let explained = ipc::call(
        &vault,
        &Request::PolicyExplain {
            years: 2,
            growth_bytes: 1_000_000,
            restore_bytes: 0,
        },
    )
    .expect("explain");
    assert!(explained.ok, "{explained:?}");
    let explained = explained.result.expect("explained");
    assert_eq!(explained["explanation"]["projection"]["years"], 2);
    assert_eq!(
        explained["explanation"]["projection"]["annual_growth_bytes"],
        1_000_000
    );

    let planned = ipc::call(
        &vault,
        &Request::PolicyPlan {
            years: 1,
            growth_bytes: 0,
            restore_bytes: 0,
            enforce: true,
        },
    )
    .expect("plan");
    assert!(planned.ok, "{planned:?}");
    assert_eq!(
        planned.result.expect("planned")["plan"]["guardrails"]["ok"],
        true
    );

    // CLI --daemon parity.
    let shown = json(&run_bin(&["--daemon", "policy", "show", "--json"], &vault));
    assert_eq!(shown["source"], "file");
    assert_eq!(shown["policy"]["name"], "daemon-policy");
    let validated = json(&run_bin(
        &["--daemon", "policy", "validate", "--json"],
        &vault,
    ));
    assert_eq!(validated["valid"], true);
    let explained = json(&run_bin(
        &["--daemon", "policy", "explain", "--years", "1", "--json"],
        &vault,
    ));
    assert_eq!(explained["explanation"]["projection"]["years"], 1);
    let planned = json(&run_bin(
        &["--daemon", "policy", "plan", "--years", "1", "--json"],
        &vault,
    ));
    assert_eq!(planned["dry_run"], true);

    // Explicit dry-run maintenance leaves maintenance.json untouched.
    let state_before = std::fs::read_to_string(vault.join("maintenance.json")).expect("state");
    let preview = ipc::call(
        &vault,
        &Request::PolicyRun {
            dry_run: true,
            force: true,
            confirm_destructive: false,
            now_ms: None,
        },
    )
    .expect("policy run dry");
    assert!(preview.ok, "{preview:?}");
    let preview = preview.result.expect("preview result");
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["actions"].as_array().map(Vec::len), Some(8));
    assert_eq!(find_action(&preview, "drill")["skipped_reason"], "dry run");
    assert_eq!(
        std::fs::read_to_string(vault.join("maintenance.json")).expect("state"),
        state_before
    );
    let cli_preview = json(&run_bin(
        &[
            "--daemon",
            "policy",
            "run",
            "--dry-run",
            "--force",
            "--json",
        ],
        &vault,
    ));
    assert_eq!(cli_preview["dry_run"], true);
    assert_eq!(cli_preview["actions"].as_array().map(Vec::len), Some(8));

    // Cadence: a non-forced run right after the scheduled pass skips
    // daily actions.
    let cadence = ipc::call(
        &vault,
        &Request::PolicyRun {
            dry_run: false,
            force: false,
            confirm_destructive: false,
            now_ms: None,
        },
    )
    .expect("policy run cadence");
    assert!(cadence.ok, "{cadence:?}");
    let cadence = cadence.result.expect("cadence result");
    assert_eq!(find_action(&cadence, "scrub")["due"], false, "{cadence}");
    assert_eq!(find_action(&cadence, "scrub")["skipped_reason"], "not due");

    // Reload picks up an on-disk policy edit; an invalid file is refused
    // and keeps the last good policy.
    let mut reloaded_json = policy_json.clone();
    reloaded_json["name"] = serde_json::json!("reloaded-policy");
    write_json(&vault.join("policy.json"), &reloaded_json);
    let reloaded = ipc::call(&vault, &Request::PolicyReload).expect("reload");
    assert!(reloaded.ok, "{reloaded:?}");
    let reloaded = reloaded.result.expect("reload result");
    assert_eq!(reloaded["reloaded"], true);
    assert_eq!(reloaded["source"], "file");
    assert_eq!(reloaded["policy"]["name"], "reloaded-policy");

    write_json(
        &vault.join("policy.json"),
        &serde_json::json!({ "version": 2 }),
    );
    let bad = ipc::call(&vault, &Request::PolicyReload).expect("bad reload");
    assert!(!bad.ok, "{bad:?}");
    assert!(bad.error.unwrap_or_default().contains("version"));
    let kept = ipc::call(
        &vault,
        &Request::Policy {
            years: 1,
            growth_bytes: 0,
            restore_bytes: 0,
        },
    )
    .expect("policy after bad reload");
    assert!(kept.ok, "{kept:?}");
    assert_eq!(
        kept.result.expect("kept")["policy"]["name"],
        "reloaded-policy"
    );

    // Dry-run apply over IPC writes nothing.
    let mut dry_doc: Policy = serde_json::from_value(policy_json.clone()).expect("policy parse");
    dry_doc.name = Some("dry-policy".to_string());
    dry_doc.schedule.rpo_secs = 1800;
    let daemon_before_apply =
        std::fs::read_to_string(vault.join("daemon.json")).expect("daemon before");
    let dry_apply = ipc::call(
        &vault,
        &Request::PolicyApply {
            policy: Some(Box::new(dry_doc)),
            dry_run: true,
        },
    )
    .expect("dry apply");
    assert!(dry_apply.ok, "{dry_apply:?}");
    let dry_apply = dry_apply.result.expect("dry apply result");
    assert_eq!(dry_apply["applied"], false);
    assert_eq!(dry_apply["dry_run"], true);
    assert_eq!(dry_apply["written_files"].as_array().map(Vec::len), Some(0));
    assert_eq!(
        std::fs::read_to_string(vault.join("daemon.json")).expect("daemon"),
        daemon_before_apply
    );

    // Real apply maps the policy onto daemon.json, tier/cost/vault
    // configs, persists policy.json, and updates live daemon state.
    let applied_doc = serde_json::json!({
        "version": 1,
        "name": "applied-policy",
        "sources": [{ "path": src.to_string_lossy(), "tag": "applied", "enabled": true }],
        "schedule": { "rpo_secs": 900, "power_policy": "always", "enabled": true },
        "retention": { "daily": 2, "hold": [1] },
        "tiers": {
            "hot_days": 3,
            "warm_days": 12,
            "hot_slabs": 4,
            "cold_class": 1,
            "billable_horizons": { "warm_days": 20, "cold_days": 60 }
        },
        "placement": { "tier_providers": { "hot": "b2", "cold": "glacier-deep" } },
        "cloud_sync": {
            "enabled": true,
            "endpoint": "b2",
            "token_ref": "env:LIMNIUM_TOKEN",
            "every_secs": 120
        },
        "bandwidth": {
            "upload_kbps": 128,
            "download_kbps": 64,
            "windows": [{ "days": ["daily"], "start": "22:00", "end": "06:00" }]
        },
        "guardrails": {
            "monthly_cost_cap_usd": 100.0,
            "max_retrieval_tier": "cold",
            "dry_run_destructive": false
        }
    });
    let applied_doc: Policy = serde_json::from_value(applied_doc).expect("applied policy");
    let applied = ipc::call(
        &vault,
        &Request::PolicyApply {
            policy: Some(Box::new(applied_doc)),
            dry_run: false,
        },
    )
    .expect("apply");
    assert!(applied.ok, "{applied:?}");
    let applied = applied.result.expect("apply result");
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["dry_run"], false);
    let written: Vec<&str> = applied["written_files"]
        .as_array()
        .expect("written")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    for file in [
        "daemon.json",
        "vault.toml",
        "tier.json",
        "cost.json",
        "policy.json",
    ] {
        assert!(written.contains(&file), "missing {file}: {written:?}");
    }

    let schedule = ipc::call(&vault, &Request::Schedule).expect("schedule");
    assert!(schedule.ok, "{schedule:?}");
    let schedule = schedule.result.expect("schedule result");
    assert_eq!(schedule["rpo_secs"], 900, "{schedule}");
    assert_eq!(schedule["power_policy"], "always", "{schedule}");
    assert_eq!(schedule["sources"][0]["tag"], "applied", "{schedule}");
    assert_eq!(schedule["retention"]["daily"], 2, "{schedule}");
    assert_eq!(schedule["retention"]["hold"], serde_json::json!([1]));
    assert_eq!(schedule["limits"]["upload_bps"], 128_000, "{schedule}");
    assert_eq!(schedule["limits"]["download_bps"], 64_000, "{schedule}");
    assert_eq!(schedule["cloud_sync"]["enabled"], true, "{schedule}");
    assert_eq!(schedule["cloud_sync"]["every_secs"], 120, "{schedule}");
    assert_eq!(
        schedule["cloud_sync"]["after_snapshot"], false,
        "{schedule}"
    );

    let daemon_on_disk: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("daemon.json")).expect("daemon.json"),
    )
    .expect("daemon json");
    assert_eq!(daemon_on_disk["rpo_secs"], 900);
    assert_eq!(daemon_on_disk["sources"][0]["tag"], "applied");
    let policy_on_disk: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("policy.json")).expect("policy.json"),
    )
    .expect("policy json");
    assert_eq!(policy_on_disk["name"], "applied-policy");
    let vault_toml = std::fs::read_to_string(vault.join("vault.toml")).expect("vault.toml");
    assert!(vault_toml.contains("hot_days = 3"), "{vault_toml}");
    assert!(vault_toml.contains("warm_days = 12"), "{vault_toml}");

    // Status reflects the applied schedule and resets maintenance cadence.
    let status = ipc::call(&vault, &Request::Status).expect("status");
    let status = status.result.expect("status result");
    assert_eq!(status["rpo_secs"], 900, "{status}");
    let scrub_status = status["maintenance"]["actions"]["scrub"]["last_ms"].clone();
    assert!(scrub_status.is_null(), "apply marks actions due: {status}");

    let shown = json(&run_bin(&["--daemon", "policy", "show", "--json"], &vault));
    assert_eq!(shown["policy"]["name"], "applied-policy");
    assert_eq!(shown["source"], "file");

    // Guardrail refusal over IPC: cost cap violation leaves daemon.json
    // untouched and refuses clearly.
    let daemon_after_apply =
        std::fs::read_to_string(vault.join("daemon.json")).expect("daemon after apply");
    let capped_doc = serde_json::json!({
        "version": 1,
        "name": "capped",
        "placement": {
            "tier_providers": { "hot": "b2" },
            "price_overrides": [{
                "id": "b2",
                "name": "Expensive B2",
                "tier": "hot",
                "storage_per_tb_month": 1_000_000_000.0,
                "egress_per_tb": 0.0
            }]
        },
        "guardrails": { "monthly_cost_cap_usd": 0.000_001 }
    });
    let capped_doc: Policy = serde_json::from_value(capped_doc).expect("capped policy");
    let refused = ipc::call(
        &vault,
        &Request::PolicyApply {
            policy: Some(Box::new(capped_doc)),
            dry_run: false,
        },
    )
    .expect("apply capped");
    assert!(!refused.ok, "{refused:?}");
    let error = refused.error.unwrap_or_default();
    assert!(error.contains("monthly-cost-cap"), "{error}");
    assert_eq!(
        std::fs::read_to_string(vault.join("daemon.json")).expect("daemon"),
        daemon_after_apply
    );
    let schedule = ipc::call(&vault, &Request::Schedule).expect("schedule");
    assert_eq!(schedule.result.expect("schedule")["rpo_secs"], 900);

    shutdown_daemon(&vault, &socket, child);
}

#[test]
fn backup_refuses_below_min_free_space_floor_and_runs_when_met() {
    let work = workdir("min-free-backup");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(20_000, 5)).expect("write");
    run_bin(&["init"], &vault);
    write_json(
        &vault.join("policy.json"),
        &serde_json::json!({
            "version": 1,
            "guardrails": { "min_free_space_bytes": u64::MAX / 2 }
        }),
    );

    let out = run_bin_raw(
        &[
            "backup",
            src.to_str().expect("utf8"),
            "--tag",
            "x",
            "--json",
        ],
        &vault,
    );
    assert!(
        !out.status.success(),
        "backup below the free-space floor must be refused"
    );
    let error = json(&out);
    assert_eq!(error["ok"], false, "{error}");
    let message = error["error"].as_str().unwrap_or("");
    assert!(message.contains("policy refused"), "{message}");
    assert!(message.contains("min_free_space_bytes"), "{message}");
    let snapshots = json(&run_bin(&["snapshots", "--json"], &vault));
    assert_eq!(
        snapshots.as_array().map(Vec::len),
        Some(0),
        "refused backup must not create a snapshot: {snapshots}"
    );

    // A tiny floor is met: the backup proceeds.
    write_json(
        &vault.join("policy.json"),
        &serde_json::json!({ "version": 1, "guardrails": { "min_free_space_bytes": 1 } }),
    );
    run_bin(
        &["backup", src.to_str().expect("utf8"), "--tag", "x"],
        &vault,
    );
    let snapshots = json(&run_bin(&["snapshots", "--json"], &vault));
    assert_eq!(snapshots.as_array().map(Vec::len), Some(1), "{snapshots}");
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)] // spawn + stream parse + IPC shutdown sequence
fn daemon_once_skips_snapshot_below_min_free_space_with_alert_and_telemetry() {
    use std::io::{BufRead, BufReader};
    use std::sync::mpsc;

    let work = workdir("min-free-daemon");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(50_000, 9)).expect("write");
    run_bin(&["init"], &vault);
    let canonical_src = std::fs::canonicalize(&src).expect("canonical src");
    write_json(
        &vault.join("policy.json"),
        &serde_json::json!({
            "version": 1,
            "guardrails": { "min_free_space_bytes": u64::MAX / 2 }
        }),
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args([
            "--vault",
            vault.to_str().expect("utf8"),
            "--source",
            src.to_str().expect("utf8"),
            "--once",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn limniumd");
    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel::<serde_json::Value>();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                if tx.send(value).is_err() {
                    break;
                }
            }
        }
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut skipped: Option<serde_json::Value> = None;
    let mut low_space: Option<serde_json::Value> = None;
    while skipped.is_none() || low_space.is_none() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "daemon never emitted snapshot-skipped telemetry + low-space alert"
        );
        let event = rx.recv_timeout(remaining).expect("daemon telemetry event");
        match event["event"].as_str().unwrap_or("") {
            "snapshot-skipped" => skipped = Some(event),
            "alert" if event["kind"] == "low_space" => low_space = Some(event),
            _ => {}
        }
    }
    let skipped = skipped.expect("snapshot-skipped event");
    assert_eq!(skipped["tag"], "src");
    assert_eq!(skipped["source"], canonical_src.display().to_string());
    assert_eq!(skipped["reason"], "min_free_space");
    assert_eq!(skipped["required_bytes"], u64::MAX / 2);
    let available = skipped["available_bytes"]
        .as_u64()
        .expect("available bytes");
    assert!(available < u64::MAX / 2);
    let low_space = low_space.expect("low-space alert event");
    assert_eq!(low_space["kind"], "low_space");
    assert!(
        low_space["message"]
            .as_str()
            .unwrap_or("")
            .contains("min_free_space_bytes"),
        "{low_space}"
    );

    // Stop the idle daemon through IPC (a skipped `--once` cycle only
    // exits after a successful snapshot).
    let socket = limnium_cli::ipc::socket_path(&vault);
    while !socket.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "daemon never opened its socket"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let _ = limnium_cli::ipc::call(&vault, &limnium_cli::ipc::Request::Shutdown);
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            break;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            panic!("daemon did not stop after Shutdown");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = reader.join();

    // No snapshot was created; the LowSpace alert was persisted.
    let snapshots = json(&run_bin(&["snapshots", "--json"], &vault));
    assert_eq!(snapshots.as_array().map(Vec::len), Some(0), "{snapshots}");
    let alerts = limnium_core::notify::load_alerts(&vault);
    assert!(
        alerts
            .iter()
            .any(|alert| alert.kind == limnium_core::notify::AlertKind::LowSpace),
        "low-space alert persisted: {alerts:?}"
    );
}

#[cfg(unix)]
#[test]
fn daemon_once_snapshots_when_min_free_space_floor_is_met() {
    let work = workdir("min-free-daemon-ok");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(30_000, 13)).expect("write");
    run_bin(&["init"], &vault);
    write_json(
        &vault.join("policy.json"),
        &serde_json::json!({ "version": 1, "guardrails": { "min_free_space_bytes": 1 } }),
    );
    let out = Command::new(env!("CARGO_BIN_EXE_limniumd"))
        .args([
            "--vault",
            vault.to_str().expect("utf8"),
            "--source",
            src.to_str().expect("utf8"),
            "--once",
        ])
        .output()
        .expect("spawn limniumd");
    assert!(
        out.status.success(),
        "limniumd --once failed: {}",
        String::from_utf8_lossy(out.stderr.as_slice())
    );
    let stdout = String::from_utf8_lossy(out.stdout.as_slice());
    let events: Vec<serde_json::Value> = stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line.trim()).ok())
        .collect();
    assert!(
        events.iter().any(|event| event["event"] == "snapshot"),
        "{stdout}"
    );
    assert!(
        !events
            .iter()
            .any(|event| event["event"] == "snapshot-skipped"),
        "{stdout}"
    );
    let snapshots = json(&run_bin(&["snapshots", "--json"], &vault));
    assert_eq!(snapshots.as_array().map(Vec::len), Some(1), "{snapshots}");
}
