//! End-to-end CLI Object Lock enforcement against the local mock S3
//! server (#115): `provider sync` applies retention + mirrors the
//! ledger, and `limnium worm audit|verify` reports the chain.

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::MockS3;

const ACCESS_ENV: &str = "LIMNIUM_CLI_WORM_S3_ACCESS";
const SECRET_ENV: &str = "LIMNIUM_CLI_WORM_S3_SECRET";

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-worm-s3-{}-{name}-{n}",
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
        .env(ACCESS_ENV, "AKIACLIWORMKEY000000")
        .env(SECRET_ENV, "cli-worm-secret-value")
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

#[test]
#[allow(clippy::too_many_lines)]
fn cli_provider_sync_enforces_object_lock_and_worm_audit_reports_chain() {
    let work = workdir("sync");
    let _guard = BinGuard(work.clone());
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), noise(400_000, 1)).expect("write");

    let mock = MockS3::start();
    mock.create_bucket("limnium-test");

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

    let synced = json(&run_ok(
        &["provider", "sync", "--providers", "b2", "--json"],
        &vault,
    ));
    assert_eq!(synced["complete"], true, "{synced}");
    assert_eq!(synced["failures"], serde_json::json!([]), "{synced}");
    let written = synced["replicas_written"].as_u64().expect("written");
    assert!(written >= 1);

    // Every object has provider-side COMPLIANCE retention and the
    // PutObjectRetention calls were recorded (and SigV4 signed).
    let keys = mock.object_keys("limnium-test");
    assert_eq!(keys.len() as u64, written);
    for key in &keys {
        let (mode, _) = mock
            .object_retention("limnium-test", key)
            .unwrap_or_else(|| panic!("missing retention for {key}"));
        assert_eq!(mode, "COMPLIANCE");
    }
    let requests = mock.requests();
    let retention_calls = requests
        .iter()
        .filter(|request| request.method == "PUT" && request.query("retention").is_some())
        .count();
    assert_eq!(retention_calls, keys.len());
    assert!(requests
        .iter()
        .all(|request| request.query("retention").is_none() || request.authorization.is_some()));
    assert!(mock.object_lock_enabled("limnium-test"));

    // `limnium worm audit` reports the policy, locks, and valid chain.
    let audit = json(&run_ok(&["worm", "audit", "--json"], &vault));
    assert_eq!(audit["mode"], "compliance", "{audit}");
    assert_eq!(audit["eligible_providers"], serde_json::json!(["b2"]));
    assert_eq!(audit["active_locks"], keys.len(), "{audit}");
    assert_eq!(audit["audit_chain_valid"], true, "{audit}");
    assert!(audit["audit_entries"].as_u64().unwrap_or(0) >= keys.len() as u64);

    // `limnium worm verify` accepts the chain.
    let verified = json(&run_ok(&["worm", "verify", "--json"], &vault));
    assert_eq!(verified["valid"], true, "{verified}");
    assert!(verified["head_hash"].as_str().is_some(), "{verified}");

    // `limnium anomalies --json` embeds the same worm audit block.
    let anomalies = json(&run_ok(&["anomalies", "--no-pin", "--json"], &vault));
    assert_eq!(anomalies["worm"]["mode"], "compliance");
    assert_eq!(anomalies["worm"]["audit_chain_valid"], true, "{anomalies}");

    // Prune refuses the locked slabs locally (ledger mirrors provider locks).
    let prune = run_cli(&["prune", "--keep-latest", "0", "--json"], &vault);
    assert!(!prune.status.success(), "locked slabs must refuse prune");
    let prune_value = json(&prune);
    assert_eq!(prune_value["ok"], false);
    assert!(
        prune_value["error"]
            .as_str()
            .unwrap_or("")
            .contains("object lock"),
        "{prune_value}"
    );
}
