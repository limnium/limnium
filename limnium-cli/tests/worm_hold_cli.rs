//! CLI acceptance tests for `limnium hold` management (#115) and
//! `limnium worm verify|audit` signed audit-chain verification.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-worm-hold-{}-{name}-{n}",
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

fn run_ok(args: &[&str], vault: &Path) -> Output {
    let out = run_raw(args, vault);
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

fn seed_vault(work: &Path) -> (PathBuf, PathBuf) {
    let vault = work.join("vault");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("a.txt"), b"hold cli baseline").expect("file");
    run_ok(&["init"], &vault);
    run_ok(
        &["backup", src.to_str().expect("utf8"), "--tag", "base"],
        &vault,
    );
    (vault, src)
}

#[test]
#[allow(clippy::too_many_lines)]
fn hold_cli_add_list_remove_dry_run_and_json() {
    let work = workdir("hold");
    let (vault, _src) = seed_vault(&work);

    // Empty holds list on a fresh vault.
    let listed = json(&run_ok(&["hold", "list", "--json"], &vault));
    assert_eq!(listed["holds"], serde_json::json!([]));

    // Dry-run add reports the plan and writes nothing.
    let dry = json(&run_ok(
        &["hold", "add", "1", "--dry-run", "--json"],
        &vault,
    ));
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["requested"], serde_json::json!([1]));
    assert_eq!(dry["added"], serde_json::json!([1]));
    assert_eq!(dry["already_held"], serde_json::json!([]));
    assert_eq!(dry["holds"], serde_json::json!([1]));
    assert_eq!(dry["written"], false);
    assert!(!vault.join("daemon.json").exists());
    assert_eq!(
        json(&run_ok(&["hold", "list", "--json"], &vault))["holds"],
        serde_json::json!([])
    );

    // Real add persists to daemon.json and preserves other fields.
    std::fs::write(
        vault.join("daemon.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "rpo_secs": 600,
            "sources": [{ "path": "/data", "tag": "data" }]
        }))
        .expect("json"),
    )
    .expect("daemon.json");
    let added = json(&run_ok(&["hold", "add", "1,2", "--json"], &vault));
    assert_eq!(added["added"], serde_json::json!([1, 2]));
    assert_eq!(added["holds"], serde_json::json!([1, 2]));
    assert_eq!(added["written"], true);
    // --seq repeatable form.
    let added3 = json(&run_ok(
        &["hold", "add", "--seq", "3", "--dry-run", "--json"],
        &vault,
    ));
    assert_eq!(added3["added"], serde_json::json!([3]));
    assert_eq!(added3["holds"], serde_json::json!([1, 2, 3]));
    assert_eq!(added3["written"], false);
    let added3 = json(&run_ok(&["hold", "add", "--seq", "3", "--json"], &vault));
    assert_eq!(added3["written"], true);
    assert_eq!(added3["holds"], serde_json::json!([1, 2, 3]));

    let listed = json(&run_ok(&["hold", "list", "--json"], &vault));
    assert_eq!(listed["holds"], serde_json::json!([1, 2, 3]));
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vault.join("daemon.json")).expect("daemon"))
            .expect("daemon json");
    assert_eq!(doc["rpo_secs"], 600);
    assert_eq!(doc["sources"][0]["tag"], "data");
    assert_eq!(doc["retention"]["hold"], serde_json::json!([1, 2, 3]));

    // Idempotent add.
    let again = json(&run_ok(&["hold", "add", "2", "--json"], &vault));
    assert_eq!(again["added"], serde_json::json!([]));
    assert_eq!(again["already_held"], serde_json::json!([2]));
    assert_eq!(again["written"], false);

    // Dry-run remove writes nothing; real remove updates the array.
    let dry_remove = json(&run_ok(
        &["hold", "remove", "2", "--dry-run", "--json"],
        &vault,
    ));
    assert_eq!(dry_remove["removed"], serde_json::json!([2]));
    assert_eq!(dry_remove["holds"], serde_json::json!([1, 3]));
    assert_eq!(dry_remove["written"], false);
    assert_eq!(
        json(&run_ok(&["hold", "list", "--json"], &vault))["holds"],
        serde_json::json!([1, 2, 3])
    );
    let removed = json(&run_ok(&["hold", "remove", "2,99", "--json"], &vault));
    assert_eq!(removed["removed"], serde_json::json!([2]));
    assert_eq!(removed["not_held"], serde_json::json!([99]));
    assert_eq!(removed["holds"], serde_json::json!([1, 3]));
    assert_eq!(removed["written"], true);

    // Missing sequence numbers error loudly.
    let bad = run_raw(&["hold", "add", "--json"], &vault);
    assert!(!bad.status.success());
    assert!(
        !bad.stdout.is_empty() || !bad.stderr.is_empty(),
        "expected empty"
    );

    // Human-readable output.
    let human = String::from_utf8_lossy(&run_ok(&["hold", "list"], &vault).stdout).into_owned();
    assert!(human.contains("holds:"), "{human}");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn worm_verify_reports_valid_signed_chain_and_detects_tamper() {
    let work = workdir("verify");
    let (vault, _src) = seed_vault(&work);
    let signing_path = work.join("signing.pem");
    run_ok(
        &[
            "key",
            "generate-signing",
            "--out",
            signing_path.to_str().expect("utf8"),
        ],
        &vault,
    );
    std::fs::write(
        vault.join("daemon.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "signing_key": signing_path.to_string_lossy(),
            "retention": { "hold": [] }
        }))
        .expect("json"),
    )
    .expect("daemon.json");

    // Hold mutation signs audit entries via the configured identity.
    json(&run_ok(&["hold", "add", "1", "--json"], &vault));
    let verified = json(&run_ok(
        &["worm", "verify", "--require-signature", "--json"],
        &vault,
    ));
    assert_eq!(verified["valid"], true, "{verified}");
    assert_eq!(verified["entries"], 1);
    assert_eq!(verified["signed_entries"], 1);
    assert_eq!(verified["legacy"], false);
    assert!(verified["trusted_signer"].as_str().is_some(), "{verified}");
    assert!(verified["head_hash"].as_str().is_some(), "{verified}");

    // Explicit --signing-key must match.
    let verified = json(&run_ok(
        &[
            "worm",
            "verify",
            "--signing-key",
            signing_path.to_str().expect("utf8"),
            "--require-signature",
            "--json",
        ],
        &vault,
    ));
    assert_eq!(verified["valid"], true, "{verified}");

    // Audit summary includes chain state.
    let audit = json(&run_ok(&["worm", "audit", "--json"], &vault));
    assert_eq!(audit["audit_chain_valid"], true, "{audit}");
    assert_eq!(audit["audit_entries"], 1, "{audit}");
    assert_eq!(audit["audit_signed_entries"], 1, "{audit}");

    // Tamper with the ledger audit entry: verification fails (exit != 0).
    let ledger_path = vault.join("worm-lock.json");
    let mut ledger_value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&ledger_path).expect("ledger"))
            .expect("ledger json");
    let next_ts = differ(&ledger_value);
    ledger_value["audit"][0]["ts_ms"] = serde_json::json!(next_ts);
    std::fs::write(
        &ledger_path,
        serde_json::to_string_pretty(&ledger_value).expect("json"),
    )
    .expect("tamper ledger");

    let tampered = run_raw(&["worm", "verify", "--json"], &vault);
    assert!(
        !tampered.status.success(),
        "tampered chain must fail verify"
    );
    let report = json(&tampered);
    assert_eq!(report["valid"], false);
    assert!(report["errors"]
        .as_array()
        .is_some_and(|errors| !errors.is_empty()));
    assert!(
        report["errors"]
            .as_array()
            .expect("errors")
            .iter()
            .any(|error| error
                .as_str()
                .is_some_and(|text| text.contains("hash mismatch"))),
        "{report}"
    );
    let _ = std::fs::remove_dir_all(&work);
}

fn differ(ledger: &serde_json::Value) -> u64 {
    ledger["audit"][0]["ts_ms"]
        .as_u64()
        .unwrap_or(0)
        .saturating_add(1)
}
