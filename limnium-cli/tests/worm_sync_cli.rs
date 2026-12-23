//! End-to-end CLI tests for provider-side manifest sync
//! (`limnium worm sync-manifests`) and provider-side snapshot legal-hold
//! sync (`limnium hold sync-providers`) against the local mock S3
//! server (#115).

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::MockS3;

const ACCESS_ENV: &str = "LIMNIUM_CLI_WORMSYNC_S3_ACCESS";
const SECRET_ENV: &str = "LIMNIUM_CLI_WORMSYNC_S3_SECRET";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-worm-sync-{}-{name}-{n}",
        std::process::id()
    ));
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

fn run_cli(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .env(ACCESS_ENV, "AKIACLIWORMSYNC00000")
        .env(SECRET_ENV, "cli-worm-sync-secret-value")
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

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("json output")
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

fn seed_vault_with_provider(work: &Path, mock: &MockS3) -> (PathBuf, PathBuf) {
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(400_000, 1)).expect("write");
    run_ok(&["init"], &vault);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "day1"],
        &vault,
    );
    run_ok(
        &[
            "provider",
            "add",
            "--id",
            "b2",
            "--s3-endpoint",
            mock.endpoint(),
            "--bucket",
            "limnium-test",
            "--prefix",
            "slabs/",
            "--access-key-env",
            ACCESS_ENV,
            "--secret-key-env",
            SECRET_ENV,
            "--max-attempts",
            "1",
            "--retry-delay-ms",
            "0",
            "--json",
        ],
        &vault,
    );
    (vault, src)
}

fn write_worm_policy(vault: &Path) {
    std::fs::write(
        vault.join("policy.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "placement": {
                "providers": [{
                    "name": "b2",
                    "failure_domain": "b2",
                    "media": "object",
                    "local": false,
                    "object_lock": true
                }]
            },
            "worm": { "mode": "compliance", "retention_days": 30 }
        }))
        .expect("policy json"),
    )
    .expect("policy");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_worm_sync_manifests_and_hold_sync_providers() {
    let work = workdir("sync");
    let _guard = BinGuard(work.clone());
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (vault, _src) = seed_vault_with_provider(&work, &mock);
    write_worm_policy(&vault);

    let catalog: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("catalog.json")).expect("catalog"),
    )
    .expect("catalog json");
    let manifest = catalog["snapshots"][0]["manifest"]
        .as_str()
        .expect("manifest name")
        .to_string();

    // Dry-run manifest sync: zero requests, plan reported, nothing written.
    let dry_text = run_ok(&["worm", "sync-manifests", "--dry-run"], &vault);
    let text = String::from_utf8_lossy(&dry_text.stdout);
    assert!(text.contains("worm manifest sync (dry-run)"), "{text}");
    assert!(text.contains("planned upload"), "{text}");
    let dry = json(&run_ok(
        &["worm", "sync-manifests", "--dry-run", "--json"],
        &vault,
    ));
    assert_eq!(dry["dry_run"], true, "{dry}");
    assert_eq!(dry["complete"], true, "{dry}");
    assert_eq!(dry["manifests_total"], 1, "{dry}");
    assert_eq!(dry["planned_uploads"], 1, "{dry}");
    assert_eq!(dry["uploaded"], 0, "{dry}");
    assert_eq!(dry["bytes_uploaded"], 0, "{dry}");
    assert!(dry["bytes_planned"].as_u64().unwrap_or(0) > 0, "{dry}");
    assert!(
        mock.requests().is_empty(),
        "dry-run must make zero requests"
    );
    assert!(!vault.join("worm-lock.json").exists());

    // Real manifest sync uploads + locks under `snapshots/<manifest>`.
    let synced = json(&run_ok(
        &["worm", "sync-manifests", "--provider", "b2", "--json"],
        &vault,
    ));
    assert_eq!(synced["complete"], true, "{synced}");
    assert_eq!(synced["uploaded"], 1, "{synced}");
    assert_eq!(synced["failures"].as_array().map(Vec::len), Some(0));
    let manifest_key = format!("slabs/snapshots/{manifest}");
    assert!(mock.get_object("limnium-test", &manifest_key).is_some());
    let (mode, _) = mock
        .object_retention("limnium-test", &manifest_key)
        .expect("manifest retention");
    assert_eq!(mode, "COMPLIANCE");
    let audit = json(&run_ok(&["worm", "audit", "--json"], &vault));
    assert_eq!(audit["locked_manifests"], 1, "{audit}");
    assert_eq!(audit["active_locks"], 1, "{audit}");
    assert_eq!(audit["audit_chain_valid"], true, "{audit}");

    // Slabs are synced by the regular provider sync path.
    let slab_sync = json(&run_ok(
        &["provider", "sync", "--providers", "b2", "--json"],
        &vault,
    ));
    assert_eq!(slab_sync["complete"], true, "{slab_sync}");
    assert!(slab_sync["replicas_written"].as_u64().unwrap_or(0) >= 1);
    let keys = mock.object_keys("limnium-test");
    assert!(keys.len() >= 2, "{keys:?}");

    // Place a snapshot legal hold, then preview provider-side holds.
    run_ok(&["hold", "add", "1", "--json"], &vault);
    mock.reset_requests();
    let hold_dry_text = run_ok(&["hold", "sync-providers", "--dry-run"], &vault);
    let text = String::from_utf8_lossy(&hold_dry_text.stdout);
    assert!(text.contains("provider legal holds (dry-run)"), "{text}");
    let hold_dry = json(&run_ok(
        &["hold", "sync-providers", "--dry-run", "--json"],
        &vault,
    ));
    assert_eq!(hold_dry["dry_run"], true, "{hold_dry}");
    assert_eq!(hold_dry["written"], false, "{hold_dry}");
    assert_eq!(hold_dry["complete"], true, "{hold_dry}");
    assert_eq!(hold_dry["adds"], hold_dry["objects_desired"], "{hold_dry}");
    assert_eq!(hold_dry["objects_desired"], keys.len() as u64, "{hold_dry}");
    assert!(
        mock.requests().is_empty(),
        "dry-run must make zero requests"
    );
    assert!(!vault.join("worm-provider-holds.json").exists());
    for key in &keys {
        assert!(!mock.object_legal_hold("limnium-test", key), "{key}");
    }

    // Real provider hold sync applies the legal hold to every object of
    // the held snapshot and records local state.
    let applied = json(&run_ok(
        &["hold", "sync-providers", "--provider", "b2", "--json"],
        &vault,
    ));
    assert_eq!(applied["complete"], true, "{applied}");
    assert_eq!(applied["written"], true, "{applied}");
    assert_eq!(applied["adds"], keys.len() as u64, "{applied}");
    assert_eq!(applied["removes"], 0, "{applied}");
    assert_eq!(applied["missing"], 0, "{applied}");
    for key in &keys {
        assert!(mock.object_legal_hold("limnium-test", key), "{key}");
    }
    let state: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("worm-provider-holds.json")).expect("state"),
    )
    .expect("state json");
    assert_eq!(state["version"], 1, "{state}");
    assert_eq!(
        state["providers"]["b2"]
            .as_object()
            .map(serde_json::Map::len),
        Some(keys.len()),
        "{state}"
    );

    // Rerun is idempotent: no legal-hold API calls, all unchanged.
    mock.reset_requests();
    let again = json(&run_ok(&["hold", "sync-providers", "--json"], &vault));
    assert_eq!(again["adds"], 0, "{again}");
    assert_eq!(again["removes"], 0, "{again}");
    assert_eq!(again["unchanged"], keys.len() as u64, "{again}");
    assert!(
        mock.requests()
            .iter()
            .all(|request| request.query("legal-hold").is_none()),
        "unchanged objects must not call the legal-hold API"
    );

    // Releasing the snapshot hold reconciles provider holds away.
    run_ok(&["hold", "remove", "1", "--json"], &vault);
    let cleared = json(&run_ok(&["hold", "sync-providers", "--json"], &vault));
    assert_eq!(cleared["complete"], true, "{cleared}");
    assert_eq!(cleared["holds"], serde_json::json!([]), "{cleared}");
    assert_eq!(cleared["objects_desired"], 0, "{cleared}");
    assert_eq!(cleared["removes"], keys.len() as u64, "{cleared}");
    for key in &keys {
        assert!(!mock.object_legal_hold("limnium-test", key), "{key}");
    }
    let state: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(vault.join("worm-provider-holds.json")).expect("state"),
    )
    .expect("state json");
    assert_eq!(
        state["providers"].as_object().map(serde_json::Map::len),
        Some(0),
        "{state}"
    );
}

#[test]
fn cli_worm_sync_refusals_and_direct_only_hold_sync() {
    let work = workdir("refuse");
    let _guard = BinGuard(work.clone());
    let mock = MockS3::start();
    mock.create_bucket("limnium-test");
    let (vault, _src) = seed_vault_with_provider(&work, &mock);

    // No policy: both provider-side flows refuse with actionable errors.
    let out = run_cli(&["worm", "sync-manifests", "--json"], &vault);
    assert!(!out.status.success());
    let value = json(&out);
    assert_eq!(value["ok"], false, "{value}");
    assert!(
        value["error"]
            .as_str()
            .unwrap_or("")
            .contains("WORM Object Lock"),
        "{value}"
    );
    let out = run_cli(&["hold", "sync-providers", "--json"], &vault);
    assert!(!out.status.success());
    let value = json(&out);
    assert_eq!(value["ok"], false, "{value}");
    assert!(
        value["error"]
            .as_str()
            .unwrap_or("")
            .contains("WORM Object Lock"),
        "{value}"
    );

    // Once a WORM policy is configured, daemon mode still refuses
    // `hold sync-providers` as a direct-only vault admin operation.
    write_worm_policy(&vault);
    let out = run_cli(&["--daemon", "hold", "sync-providers"], &vault);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("direct-only"), "{stderr}");

    // Unknown explicit provider ids are rejected.
    let out = run_cli(
        &[
            "worm",
            "sync-manifests",
            "--provider",
            "nope",
            "--dry-run",
            "--json",
        ],
        &vault,
    );
    assert!(!out.status.success());
    let value = json(&out);
    assert!(
        value["error"]
            .as_str()
            .unwrap_or("")
            .contains("not configured in providers.json"),
        "{value}"
    );
    let out = run_cli(
        &[
            "hold",
            "sync-providers",
            "--provider",
            "nope",
            "--dry-run",
            "--json",
        ],
        &vault,
    );
    assert!(!out.status.success());
    let value = json(&out);
    assert!(
        value["error"]
            .as_str()
            .unwrap_or("")
            .contains("not configured in providers.json"),
        "{value}"
    );
    assert!(mock.requests().is_empty());
}
