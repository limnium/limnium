//! CLI tests for database backup sources (#302): `limnium db
//! add/list/backup/restore/pitr/verify/remove` against in-process
//! wire-protocol mocks, plus help/localization.

#![allow(clippy::too_many_lines)]

#[path = "../../limnium-core/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::db::{MockPostgres, MockSqlServer};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-db-cli-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_cli(args: &[&str], vault: &Path) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.args(args)
        .env("LIMNIUM_VAULT", vault)
        .env_remove("LIMNIUM_LOCALE");
    cmd.output().expect("spawn limnium")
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

fn json_output(out: &Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("json output")
}

#[test]
fn cli_db_postgres_backup_list_pitr_verify_remove() {
    let work = workdir("pg");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init"], &vault);

    let mock = MockPostgres::start();
    mock.set_current_lsn("0/100000");
    // WAL record timestamps are relative to the real clock because the CLI
    // uses wall-clock snapshot creation times (targets must not predate
    // the base backup).
    let base_now = limnium_core::now_ms();
    let target_ms = base_now + 90_000;
    mock.add_wal_record(0x10_0000, vec![1u8; 1024], base_now + 60_000);
    mock.add_wal_record(0x10_0400, vec![2u8; 2048], base_now + 120_000);

    let port = mock.port().to_string();
    let added = json_output(&run_ok(
        &[
            "--json",
            "db",
            "add",
            "--id",
            "pg",
            "--engine",
            "postgres",
            "--host",
            "127.0.0.1",
            "--port",
            &port,
            "--database",
            "app",
            "--username",
            "limnium",
            "--wal-segment-bytes",
            "1048576",
        ],
        &vault,
    ));
    assert_eq!(added["sources"][0]["id"], "pg", "{added}");
    assert_eq!(added["sources"][0]["engine"], "postgres", "{added}");
    assert_eq!(
        added["sources"][0]["options"]["wal_segment_bytes"],
        1_048_576
    );

    let full = json_output(&run_ok(
        &["--json", "db", "backup", "--id", "pg", "--kind", "full"],
        &vault,
    ));
    assert_eq!(full["kind"], "full", "{full}");
    assert_eq!(full["snapshot"]["seq"], 1, "{full}");
    assert_eq!(full["dry_run"], false);

    let log = json_output(&run_ok(
        &[
            "--json",
            "db",
            "backup",
            "--id",
            "pg",
            "--kind",
            "log",
            "--max-log-records",
            "1",
        ],
        &vault,
    ));
    assert_eq!(log["kind"], "log", "{log}");
    assert_eq!(
        log["segments_added"].as_array().map(Vec::len),
        Some(1),
        "{log}"
    );
    let resumed = json_output(&run_ok(
        &["--json", "db", "backup", "--id", "pg", "--kind", "log"],
        &vault,
    ));
    assert_eq!(
        resumed["segments_added"].as_array().map(Vec::len),
        Some(1),
        "{resumed}"
    );

    let to = work.join("pitr");
    let to_str = to.to_string_lossy().to_string();
    let target_arg = target_ms.to_string();
    let pitr = json_output(&run_ok(
        &[
            "--json",
            "db",
            "pitr",
            "--id",
            "pg",
            "--target-time",
            &target_arg,
            "--to",
            &to_str,
        ],
        &vault,
    ));
    assert_eq!(pitr["mode"], "pitr", "{pitr}");
    assert_eq!(pitr["target_time_ms"], target_ms, "{pitr}");
    assert!(to.join("postgresql.auto.conf").exists());
    assert!(to.join("recovery.signal").exists());
    let civil = limnium_core::civil_time::civil_from_ms(target_ms);
    let expected_target = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}+00",
        civil.year,
        civil.month,
        civil.day,
        civil.hour,
        civil.minute,
        civil.second,
        target_ms % 1000
    );
    let auto_conf = std::fs::read_to_string(to.join("postgresql.auto.conf")).expect("auto.conf");
    assert!(
        auto_conf.contains(&format!("recovery_target_time = '{expected_target}'")),
        "{auto_conf}"
    );

    let listed = json_output(&run_ok(&["--json", "db", "list", "--id", "pg"], &vault));
    assert_eq!(listed["sources"][0]["source"]["id"], "pg", "{listed}");
    assert_eq!(
        listed["backups"].as_array().map(Vec::len),
        Some(3),
        "{listed}"
    );
    assert_eq!(listed["segments"], 1, "{listed}");

    let verify = json_output(&run_ok(&["--json", "db", "verify", "--id", "pg"], &vault));
    assert_eq!(verify["ok"], true, "{verify}");
    assert_eq!(verify["segments_verified"], 1, "{verify}");

    // Human-readable list output.
    let human = run_ok(&["db", "list"], &vault);
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("db pg · postgres"), "{text}");
    assert!(text.contains("b000001"), "{text}");

    // Dry-run backup prints the projection and writes nothing.
    let dry = json_output(&run_ok(
        &[
            "--json",
            "db",
            "backup",
            "--id",
            "pg",
            "--kind",
            "full",
            "--dry-run",
        ],
        &vault,
    ));
    assert_eq!(dry["dry_run"], true, "{dry}");
    assert!(
        dry["cost_estimate"]["monthly_cost_usd"].is_number(),
        "{dry}"
    );

    let removed = json_output(&run_ok(&["--json", "db", "remove", "--id", "pg"], &vault));
    assert!(removed["sources"].as_array().is_some_and(Vec::is_empty));
}

#[test]
fn cli_db_sqlserver_chain_and_pitr() {
    let work = workdir("sqlserver");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init"], &vault);
    let mock = MockSqlServer::start();
    let base_now = limnium_core::now_ms();
    mock.set_clock(base_now);
    let port = mock.port().to_string();
    run_ok(
        &[
            "--json",
            "db",
            "add",
            "--id",
            "sqla",
            "--engine",
            "sqlserver",
            "--host",
            "127.0.0.1",
            "--port",
            &port,
            "--database",
            "app",
            "--backup-dir",
            "/var/opt/limnium/backup",
        ],
        &vault,
    );
    run_ok(
        &["--json", "db", "backup", "--id", "sqla", "--kind", "full"],
        &vault,
    );
    mock.set_clock(base_now + 10_000);
    run_ok(
        &[
            "--json",
            "db",
            "backup",
            "--id",
            "sqla",
            "--kind",
            "differential",
        ],
        &vault,
    );
    mock.set_clock(base_now + 20_000);
    run_ok(
        &["--json", "db", "backup", "--id", "sqla", "--kind", "log"],
        &vault,
    );
    let to = work.join("pitr");
    let to_str = to.to_string_lossy().to_string();
    let target_ms = base_now + 25_000;
    let target_arg = target_ms.to_string();
    let stopat = limnium_core::civil_time::iso8601_utc(target_ms);
    let report = json_output(&run_ok(
        &[
            "--json",
            "db",
            "pitr",
            "--id",
            "sqla",
            "--target-time",
            &target_arg,
            "--to",
            &to_str,
        ],
        &vault,
    ));
    assert_eq!(report["mode"], "pitr", "{report}");
    assert_eq!(
        report["segments"].as_array().map(Vec::len),
        Some(2),
        "{report}"
    );
    let script = std::fs::read_to_string(to.join("restore.sql")).expect("restore.sql");
    assert!(
        script.contains("RESTORE DATABASE [app] FROM DISK = N'"),
        "{script}"
    );
    assert!(
        script.contains(&format!("STOPAT = N'{stopat}'")),
        "{script}"
    );
    assert!(script.contains("WITH RECOVERY"), "{script}");
}

#[test]
fn cli_db_argument_validation_and_help() {
    let work = workdir("validation");
    let _guard = DirGuard(work.clone());
    let vault = work.join("vault");
    run_ok(&["init"], &vault);

    let bad_engine = run_cli(&["db", "add", "--id", "x", "--engine", "oracle"], &vault);
    assert!(!bad_engine.status.success());
    assert!(
        String::from_utf8_lossy(&bad_engine.stderr).contains("unknown db engine"),
        "{}",
        String::from_utf8_lossy(&bad_engine.stderr)
    );

    let raw_password = run_cli(
        &[
            "db",
            "add",
            "--id",
            "x",
            "--engine",
            "redis",
            "--password-ref",
            "hunter2",
        ],
        &vault,
    );
    assert!(
        !raw_password.status.success(),
        "raw password must be refused"
    );

    let missing_id = run_cli(&["db", "backup"], &vault);
    assert!(!missing_id.status.success());

    let help = run_ok(&["db", "--help"], &vault);
    let text = String::from_utf8_lossy(&help.stdout);
    for command in [
        "add", "list", "backup", "restore", "pitr", "verify", "remove",
    ] {
        assert!(
            text.contains(command),
            "db help missing `{command}`: {text}"
        );
    }
    let localized = run_ok(&["--locale", "de", "--help"], &vault);
    let de_text = String::from_utf8_lossy(&localized.stdout);
    assert!(
        de_text.contains("Datenbank-Point-in-Time- und CDC-Backups"),
        "{de_text}"
    );
}
