//! Database point-in-time and CDC backup tests (#302): PostgreSQL,
//! MySQL/MariaDB, MongoDB, Redis, and SQL Server against in-process
//! wire-protocol mock servers. Verifies base + incremental log backup,
//! resumable checkpoints, deduplicated WAL segments, PITR to an exact
//! timestamp with byte-consistent SQL/fixture state, corrupted
//! segment detection, credential references, and dry-run cost estimates.

#![allow(clippy::too_many_lines)]

mod common;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use common::db::{
    bson_doc, mongo_oplog_entry, MockMongo, MockMysql, MockPostgres, MockRedis, MockSqlServer,
};
use limnium_core::credentials::{KeychainBackend, MemoryKeychain};
use limnium_core::db::bson::BsonValue;
use limnium_core::db::{
    self, DbBackupKind, DbBackupOptions, DbEngine, DbRestoreOptions, DbSource, DbTlsMode,
    DbVerifyOptions,
};
use limnium_core::Vault;
use serde_json::{json, Value};

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnium-db-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn backend() -> Arc<dyn KeychainBackend> {
    Arc::new(MemoryKeychain::new())
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|index| (index as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn write_secret(path: &Path, secret: &str) -> String {
    std::fs::write(path, format!("{secret}\n")).expect("write secret");
    format!("file:{}", path.display())
}

fn base_source(id: &str, engine: DbEngine, port: u16, password_ref: Option<String>) -> DbSource {
    let mut source = DbSource::new(id, engine);
    source.host = "127.0.0.1".to_string();
    source.port = Some(port);
    source.database = Some("app".to_string());
    source.username = Some("limnium".to_string());
    source.password_ref = password_ref;
    source.timeout_secs = 10;
    source
}

fn tamper_segment_sha(vault_dir: &Path, id: &str) {
    let state_path = vault_dir.join("db").join(id).join("state.json");
    let mut state: Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).expect("read state"))
            .expect("parse state");
    let segments = state["segments"].as_array_mut().expect("segments");
    assert!(!segments.is_empty(), "need a segment to tamper with");
    segments[0]["sha256"] = json!("0".repeat(64));
    std::fs::write(
        &state_path,
        serde_json::to_string_pretty(&state).expect("serialize"),
    )
    .expect("write state");
}

fn init_vault(work: &Path) -> (PathBuf, Vault) {
    let vault_dir = work.join("vault");
    let vault = Vault::open(&vault_dir).expect("open vault");
    (vault_dir, vault)
}

fn add(vault: Vault, source: DbSource) -> Vault {
    db::add_source(vault.dir(), source).expect("add source");
    vault
}

// ---------------------------------------------------------------------------
// PostgreSQL
// ---------------------------------------------------------------------------

#[test]
fn postgres_physical_wal_resume_and_exact_pitr() {
    let work = workdir("pg-physical");
    let (vault_dir, vault) = init_vault(&work);
    let mock = MockPostgres::start();
    mock.set_current_lsn("0/100000");
    let payload1 = pattern(1024, 1);
    let payload2 = pattern(0x10_0000, 2);
    let payload3 = pattern(512, 3);
    let payload4 = pattern(256, 4);
    mock.add_wal_record(0x10_0000, payload1.clone(), 1_700_000_001_000);
    mock.add_wal_record(0x10_0400, payload2.clone(), 1_700_000_002_000);
    mock.add_wal_record(0x20_0400, payload3.clone(), 1_700_000_003_000);
    mock.add_wal_record(0x20_0600, payload4.clone(), 1_700_000_004_000);

    let mut source = base_source("pg", DbEngine::Postgres, mock.port(), None);
    source.options.wal_segment_bytes = Some(0x10_0000);
    let mut vault = add(vault, source);
    let now = 1_700_000_000_000u64;

    let full = db::backup_with(
        &mut vault,
        "pg",
        &DbBackupOptions {
            kind: DbBackupKind::Full,
            ..DbBackupOptions::default()
        },
        backend(),
        now,
    )
    .expect("full backup");
    assert_eq!(full.kind, Some(DbBackupKind::Full));
    assert_eq!(full.position.as_ref().and_then(|p| p.lsn), Some(0x10_0000));
    let full_snapshot = full.snapshot.as_ref().expect("snapshot").seq;
    assert_eq!(full_snapshot, 1);
    let full_files: Vec<&str> = full.files.iter().map(|f| f.path.as_str()).collect();
    assert!(full_files.contains(&"backups/b000001/base/PG_VERSION"));
    assert!(full_files.contains(&"backups/b000001/base/base/1/1234"));

    // Resumable WAL archive: stop after one record.
    let log1 = db::backup_with(
        &mut vault,
        "pg",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            max_log_records: Some(1),
            ..DbBackupOptions::default()
        },
        backend(),
        now + 1000,
    )
    .expect("log backup 1");
    assert_eq!(log1.kind, Some(DbBackupKind::Log));
    assert_eq!(log1.segments_added.len(), 1);
    assert_eq!(log1.segments_added[0].name, "000000010000000000000001");
    assert_eq!(log1.segments_added[0].bytes, 1024);
    assert_eq!(log1.segments_added[0].record_count, 1);
    assert_eq!(log1.position.as_ref().and_then(|p| p.lsn), Some(0x10_0400));
    assert!(log1
        .notes
        .iter()
        .any(|note| note.contains("max-log-records")));

    // Resume: records 2..4 extend segment 1 and start segment 2.
    let log2 = db::backup_with(
        &mut vault,
        "pg",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            ..DbBackupOptions::default()
        },
        backend(),
        now + 2000,
    )
    .expect("log backup 2");
    assert_eq!(log2.segments_added.len(), 2);
    assert_eq!(log2.position.as_ref().and_then(|p| p.lsn), Some(0x20_0700));
    let state = db::list(&vault_dir, Some("pg")).expect("list");
    assert_eq!(state.sources[0].state.segments.len(), 2);
    let seg1 = &state.sources[0].state.segments[0];
    let seg2 = &state.sources[0].state.segments[1];
    assert_eq!(seg1.name, "000000010000000000000001");
    assert_eq!(seg1.bytes, 0x10_0000);
    assert_eq!(seg1.record_count, 1);
    assert_eq!(seg2.name, "000000010000000000000002");
    assert_eq!(seg2.bytes, 0x700);
    assert_eq!(seg2.record_count, 3);

    // Re-running with nothing new re-emits nothing.
    let log3 = db::backup_with(
        &mut vault,
        "pg",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            ..DbBackupOptions::default()
        },
        backend(),
        now + 3000,
    )
    .expect("log backup 3");
    assert!(log3.segments_added.is_empty(), "unexpected segments");
    assert_eq!(log3.deduplicated_segments, 0);

    // PITR to an exact timestamp between record 2 and record 3.
    let to = work.join("pitr-pg");
    let target_ms = 1_700_000_002_500u64;
    let report = db::pitr(
        &mut vault,
        "pg",
        &DbRestoreOptions {
            to: to.clone(),
            target_time_ms: Some(target_ms),
            ..DbRestoreOptions::default()
        },
    )
    .expect("pitr");
    assert_eq!(report.mode, "pitr");
    assert_eq!(
        report.target_position.as_ref().and_then(|p| p.lsn),
        Some(0x20_0400)
    );
    assert_eq!(report.segments.len(), 2);
    let names: Vec<&str> = report.segments.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["000000010000000000000001", "000000010000000000000002"]
    );

    // Byte-identical WAL segments in the recovery bundle.
    let expected_stream: Vec<u8> = payload1
        .iter()
        .chain(payload2.iter())
        .chain(payload3.iter())
        .chain(payload4.iter())
        .copied()
        .collect();
    let wal1 = std::fs::read(to.join("wal/000000010000000000000001")).expect("wal 1");
    let wal2 = std::fs::read(to.join("wal/000000010000000000000002")).expect("wal 2");
    assert_eq!(wal1, expected_stream[..0x10_0000].to_vec());
    assert_eq!(wal2, expected_stream[0x10_0000..0x10_0700].to_vec());

    let auto_conf = std::fs::read_to_string(to.join("postgresql.auto.conf")).expect("auto.conf");
    assert!(
        auto_conf.contains("recovery_target_lsn = '0/200400'"),
        "{auto_conf}"
    );
    assert!(
        auto_conf.contains("recovery_target_time = '2023-11-14 22:13:22.500+00'"),
        "{auto_conf}"
    );
    assert!(
        auto_conf.contains("recovery_target_inclusive = on"),
        "{auto_conf}"
    );
    assert!(
        auto_conf.contains("recovery_target_action = 'promote'"),
        "{auto_conf}"
    );
    assert!(
        auto_conf.contains("restore_command = 'cp \""),
        "{auto_conf}"
    );
    assert_eq!(
        std::fs::read(to.join("recovery.signal"))
            .expect("signal")
            .len(),
        0
    );
    assert_eq!(
        std::fs::read(to.join("base/PG_VERSION")).expect("PG_VERSION"),
        b"16\n"
    );
    assert_eq!(
        std::fs::read(to.join("base/base/1/1234")).expect("base file"),
        b"mock postgres base file\n"
    );
    let plan: Value = serde_json::from_str(
        &std::fs::read_to_string(to.join("restore.json")).expect("restore.json"),
    )
    .expect("parse plan");
    assert_eq!(plan["mode"], "pitr");
    assert_eq!(plan["target_time_ms"], target_ms);

    // Explicit LSN target.
    let to_lsn = work.join("pitr-pg-lsn");
    let lsn_report = db::pitr(
        &mut vault,
        "pg",
        &DbRestoreOptions {
            to: to_lsn,
            target_lsn: Some(0x20_0600),
            ..DbRestoreOptions::default()
        },
    )
    .expect("pitr lsn");
    assert_eq!(
        lsn_report.target_position.as_ref().and_then(|p| p.lsn),
        Some(0x20_0600)
    );
    assert_eq!(lsn_report.segments.len(), 2);

    // Verify passes before corruption.
    let verify = db::verify(&mut vault, "pg", &DbVerifyOptions::default()).expect("verify");
    assert!(verify.ok, "{verify:?}");
    assert_eq!(verify.segments_verified, 2);
    assert_eq!(verify.files_verified, 2);

    // Corrupted archived segment is detected by verify and rejected by PITR.
    tamper_segment_sha(&vault_dir, "pg");
    let verify = db::verify(&mut vault, "pg", &DbVerifyOptions::default()).expect("verify");
    assert!(!verify.ok);
    assert!(
        verify.corrupted.iter().any(|item| item.kind == "segment"),
        "{verify:?}"
    );
    let error = db::pitr(
        &mut vault,
        "pg",
        &DbRestoreOptions {
            to: work.join("pitr-pg-corrupt"),
            target_time_ms: Some(target_ms),
            ..DbRestoreOptions::default()
        },
    )
    .expect_err("corrupt segment must fail pitr");
    assert!(error.to_string().contains("checksum mismatch"), "{error}");
}

#[test]
fn postgres_logical_snapshot_auth_dry_run_and_schedule() {
    let work = workdir("pg-logical");
    let (_vault_dir, vault) = init_vault(&work);
    let mock = MockPostgres::start();
    mock.set_password("pg-secret");
    let good_ref = write_secret(&work.join("pg.pw"), "pg-secret");
    let bad_ref = write_secret(&work.join("pg-bad.pw"), "wrong");
    let now = 1_700_000_000_000u64;

    let mut vault = add(
        vault,
        base_source("pglog", DbEngine::Postgres, mock.port(), Some(good_ref)),
    );
    let report = db::backup_with(
        &mut vault,
        "pglog",
        &DbBackupOptions {
            kind: DbBackupKind::Snapshot,
            ..DbBackupOptions::default()
        },
        backend(),
        now,
    )
    .expect("logical snapshot");
    assert_eq!(report.kind, Some(DbBackupKind::Snapshot));

    let expected = format!(
        "-- Limnium PostgreSQL logical dump\n\
         -- source: pglog\n\
         -- server_version: 16.4\n\
         -- generated_ms: {now}\n\
         BEGIN;\n\
         CREATE TABLE \"public\".\"t1\" (\"id\" integer, \"name\" text);\n\
         INSERT INTO \"public\".\"t1\" (\"id\", \"name\") VALUES (1, 'alice');\n\
         INSERT INTO \"public\".\"t1\" (\"id\", \"name\") VALUES (2, 'bob');\n\
         CREATE TABLE \"public\".\"t2\" (\"id\" integer);\n\
         INSERT INTO \"public\".\"t2\" (\"id\") VALUES (1);\n\
         INSERT INTO \"public\".\"t2\" (\"id\") VALUES (2);\n\
         COMMIT;\n"
    );
    let to = work.join("restore-pg-logical");
    let restore_report = db::restore(
        &mut vault,
        "pglog",
        &DbRestoreOptions {
            to: to.clone(),
            ..DbRestoreOptions::default()
        },
    )
    .expect("restore logical");
    assert_eq!(restore_report.mode, "restore");
    assert_eq!(
        std::fs::read_to_string(to.join("dump.sql")).expect("dump.sql"),
        expected
    );
    assert!(std::fs::read_to_string(to.join("restore.json"))
        .expect("plan")
        .contains("\"mode\": \"restore\""));

    // Dry-run backup estimates without writing a snapshot.
    let dry = db::backup_with(
        &mut vault,
        "pglog",
        &DbBackupOptions {
            kind: DbBackupKind::Full,
            dry_run: true,
            ..DbBackupOptions::default()
        },
        backend(),
        now + 1000,
    )
    .expect("dry run");
    assert!(dry.dry_run);
    assert!(dry.snapshot.is_none());
    let estimate = dry.cost_estimate.expect("cost estimate");
    assert_eq!(estimate.projected_log_bytes, Some(0));
    assert_eq!(estimate.price_source, "indicative");
    assert!(estimate.monthly_cost_usd.is_some());
    let listed = db::list(vault.dir(), Some("pglog")).expect("list");
    assert_eq!(listed.backups.len(), 1, "dry run wrote no backup");

    // Wrong password reference surfaces a credential failure.
    let mut bad_vault = add(
        Vault::open(&work.join("bad-vault")).expect("open"),
        base_source("pgbad", DbEngine::Postgres, mock.port(), Some(bad_ref)),
    );
    let error = db::backup_with(
        &mut bad_vault,
        "pgbad",
        &DbBackupOptions::default(),
        backend(),
        now,
    )
    .expect_err("bad password");
    assert!(
        error.to_string().contains("password authentication failed"),
        "{error}"
    );

    // Scheduled backups: not due before schedule_secs, due after.
    let mut due_vault = add(Vault::open(&work.join("due-vault")).expect("open"), {
        let mut source = base_source(
            "pgdue",
            DbEngine::Postgres,
            mock.port(),
            Some(write_secret(&work.join("pg-due.pw"), "pg-secret")),
        );
        source.schedule_secs = Some(60);
        source
    });
    let first = db::backup_due(&mut due_vault, now, backend()).expect("due 1");
    assert_eq!(first.reports.len(), 1);
    let not_due = db::backup_due(&mut due_vault, now + 30_000, backend()).expect("due 2");
    assert!(not_due.reports.is_empty(), "{not_due:?}");
    let due = db::backup_due(&mut due_vault, now + 120_000, backend()).expect("due 3");
    assert_eq!(due.reports.len(), 1, "{due:?}");
}

// ---------------------------------------------------------------------------
// MySQL / MariaDB
// ---------------------------------------------------------------------------

fn mysql_expected_dump(now: u64) -> String {
    format!(
        "-- Limnium MySQL logical dump\n\
         -- source: my\n\
         -- server_version: 8.0.36-mock\n\
         -- schema: app\n\
         -- generated_ms: {now}\n\
         SET FOREIGN_KEY_CHECKS=0;\n\
         DROP TABLE IF EXISTS `t1`;\n\
         CREATE TABLE `t1` (\n  `id` int NOT NULL,\n  `name` varchar(64) DEFAULT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\
         INSERT INTO `t1` (`id`, `name`) VALUES (1, 'alice');\n\
         INSERT INTO `t1` (`id`, `name`) VALUES (2, 'bob');\n\
         DROP TABLE IF EXISTS `t2`;\n\
         CREATE TABLE `t2` (\n  `id` int NOT NULL\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\
         INSERT INTO `t2` (`id`) VALUES (1);\n\
         SET FOREIGN_KEY_CHECKS=1;\n\
         COMMIT;\n"
    )
}

fn mysql_state_sql(dump: &str, target_ms: u64, statements: &[&str]) -> String {
    let mut text = dump.to_string();
    let _ = writeln!(
        text,
        "-- Limnium MySQL PITR replay up to {} ({target_ms} ms)",
        limnium_core::civil_time::iso8601_utc(target_ms)
    );
    text.push_str("SET FOREIGN_KEY_CHECKS=0;\n");
    text.push_str("START TRANSACTION;\n");
    for statement in statements {
        text.push_str(statement);
        text.push_str(";\n");
    }
    text.push_str("COMMIT;\n");
    text.push_str("SET FOREIGN_KEY_CHECKS=1;\n");
    text
}

#[test]
fn mysql_snapshot_binlog_resume_and_exact_pitr() {
    let work = workdir("mysql");
    let (vault_dir, vault) = init_vault(&work);
    let mock = MockMysql::start();
    mock.set_password("my-secret");
    let secret_ref = write_secret(&work.join("mysql.pw"), "my-secret");
    let now = 1_700_000_000_000u64;
    let mut vault = add(
        vault,
        base_source("my", DbEngine::Mysql, mock.port(), Some(secret_ref)),
    );

    let full = db::backup_with(
        &mut vault,
        "my",
        &DbBackupOptions {
            kind: DbBackupKind::Full,
            ..DbBackupOptions::default()
        },
        backend(),
        now,
    )
    .expect("mysql full");
    assert_eq!(full.kind, Some(DbBackupKind::Full));
    let position = full.position.clone().expect("position");
    assert_eq!(position.binlog_file.as_deref(), Some("mysql-bin.000001"));
    assert_eq!(position.binlog_pos, Some(500));
    assert_eq!(
        position.gtid_set.as_deref(),
        Some("11111111-2222-3333-4444-555555555555:1-2")
    );

    // Resumable binlog: FDE + GTID + first QUERY event.
    let log1 = db::backup_with(
        &mut vault,
        "my",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            max_log_records: Some(3),
            ..DbBackupOptions::default()
        },
        backend(),
        now + 1000,
    )
    .expect("mysql log 1");
    assert_eq!(log1.segments_added.len(), 1);
    assert_eq!(log1.segments_added[0].record_count, 3);
    assert!(log1.segments_added[0].index.is_some());
    let pos1 = log1.position.clone().expect("position");
    assert!(pos1.binlog_pos.unwrap_or(0) > 500);

    let log2 = db::backup_with(
        &mut vault,
        "my",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            ..DbBackupOptions::default()
        },
        backend(),
        now + 2000,
    )
    .expect("mysql log 2");
    assert_eq!(log2.segments_added.len(), 1);
    assert_eq!(log2.segments_added[0].record_count, 2);
    let state = db::list(&vault_dir, Some("my")).expect("list");
    assert_eq!(state.sources[0].state.segments.len(), 2);

    // PITR to a timestamp including events at seconds 1 and 2, excluding 3.
    let target_ms = 1_700_000_002_500u64;
    let to = work.join("pitr-my");
    let report = db::pitr(
        &mut vault,
        "my",
        &DbRestoreOptions {
            to: to.clone(),
            target_time_ms: Some(target_ms),
            ..DbRestoreOptions::default()
        },
    )
    .expect("mysql pitr");
    assert_eq!(report.mode, "pitr");
    assert_eq!(report.segments.len(), 2);
    let dump = mysql_expected_dump(now);
    let expected = mysql_state_sql(
        &dump,
        target_ms,
        &[
            "INSERT INTO `t1` (`id`, `name`) VALUES (3, 'carol')",
            "UPDATE `t1` SET `name` = 'carol2' WHERE `id` = 3",
        ],
    );
    let state_sql = std::fs::read_to_string(to.join("state.sql")).expect("state.sql");
    assert_eq!(state_sql, expected);
    assert!(!state_sql.contains("dave"), "post-target event leaked");
    assert_eq!(
        std::fs::read_to_string(to.join("dump.sql")).expect("dump"),
        dump
    );
    let recovery: Value =
        serde_json::from_str(&std::fs::read_to_string(to.join("recovery.json")).expect("recovery"))
            .expect("parse recovery");
    assert_eq!(recovery["statements_applied"], 2);
    assert_eq!(recovery["mode"], "pitr");

    // Earlier target includes only the first statement.
    let early = work.join("pitr-my-early");
    let early_report = db::pitr(
        &mut vault,
        "my",
        &DbRestoreOptions {
            to: early.clone(),
            target_time_ms: Some(1_700_000_001_500),
            ..DbRestoreOptions::default()
        },
    )
    .expect("mysql pitr early");
    assert_eq!(early_report.segments.len(), 1);
    assert_eq!(
        std::fs::read_to_string(early.join("state.sql")).expect("state.sql"),
        mysql_state_sql(
            &dump,
            1_700_000_001_500,
            &["INSERT INTO `t1` (`id`, `name`) VALUES (3, 'carol')"]
        )
    );

    let verify = db::verify(&mut vault, "my", &DbVerifyOptions::default()).expect("verify");
    assert!(verify.ok, "{verify:?}");
    assert_eq!(verify.segments_verified, 2);

    // Corrupted archived segment detected.
    tamper_segment_sha(&vault_dir, "my");
    let verify = db::verify(&mut vault, "my", &DbVerifyOptions::default()).expect("verify");
    assert!(!verify.ok);
    let error = db::pitr(
        &mut vault,
        "my",
        &DbRestoreOptions {
            to: work.join("pitr-my-corrupt"),
            target_time_ms: Some(target_ms),
            ..DbRestoreOptions::default()
        },
    )
    .expect_err("corrupt binlog segment must fail");
    assert!(error.to_string().contains("checksum mismatch"), "{error}");
}

#[test]
fn mysql_corrupt_binlog_event_and_bad_password_are_detected() {
    let work = workdir("mysql-corrupt");
    let (_vault_dir, vault) = init_vault(&work);
    let now = 1_700_000_000_000u64;

    let mock = MockMysql::start();
    mock.set_corrupt_event(Some(2));
    let mut vault = add(
        vault,
        base_source("myc", DbEngine::Mysql, mock.port(), None),
    );
    let _ = db::backup_with(
        &mut vault,
        "myc",
        &DbBackupOptions {
            kind: DbBackupKind::Full,
            ..DbBackupOptions::default()
        },
        backend(),
        now,
    )
    .expect("full");
    let error = db::backup_with(
        &mut vault,
        "myc",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            ..DbBackupOptions::default()
        },
        backend(),
        now + 1000,
    )
    .expect_err("corrupt event must fail");
    assert!(error.to_string().contains("checksum mismatch"), "{error}");

    let mock2 = MockMysql::start();
    mock2.set_password("right");
    let bad_ref = write_secret(&work.join("bad.pw"), "wrong");
    let mut bad_vault = add(
        Vault::open(&work.join("bad-vault")).expect("open"),
        base_source("mybad", DbEngine::Mysql, mock2.port(), Some(bad_ref)),
    );
    let error = db::backup_with(
        &mut bad_vault,
        "mybad",
        &DbBackupOptions::default(),
        backend(),
        now,
    )
    .expect_err("bad password");
    assert!(error.to_string().contains("error 1045"), "{error}");
}

// ---------------------------------------------------------------------------
// MongoDB
// ---------------------------------------------------------------------------

fn mongo_fixture(mock: &MockMongo) {
    mock.add_collection(
        "users",
        vec![
            bson_doc(vec![
                ("_id", BsonValue::Int32(1)),
                ("name", BsonValue::str("alice")),
            ]),
            bson_doc(vec![
                ("_id", BsonValue::Int32(2)),
                ("name", BsonValue::str("bob")),
            ]),
        ],
    );
    mock.add_collection(
        "orders",
        vec![bson_doc(vec![
            ("_id", BsonValue::Int32(100)),
            ("total", BsonValue::Int32(10)),
        ])],
    );
    mock.add_oplog(mongo_oplog_entry(
        1_700_000_000,
        1,
        "n",
        "",
        Vec::new(),
        None,
        1_700_000_000_000,
    ));
    // Another database's oplog entries must not leak into `app`.
    mock.add_oplog(mongo_oplog_entry(
        1_700_000_000,
        2,
        "i",
        "other.users",
        vec![("_id".to_string(), BsonValue::Int32(9))],
        None,
        1_700_000_000_000,
    ));
}

fn mongo_add_changes(mock: &MockMongo) {
    mock.add_oplog(mongo_oplog_entry(
        1_700_000_001,
        1,
        "i",
        "app.users",
        bson_doc(vec![
            ("_id", BsonValue::Int32(3)),
            ("name", BsonValue::str("carol")),
        ]),
        None,
        1_700_000_001_000,
    ));
    mock.add_oplog(mongo_oplog_entry(
        1_700_000_002,
        1,
        "u",
        "app.users",
        bson_doc(vec![
            ("$v", BsonValue::Int32(2)),
            (
                "diff",
                BsonValue::doc(vec![(
                    "u",
                    BsonValue::doc(vec![("name", BsonValue::str("bob2"))]),
                )]),
            ),
        ]),
        Some(bson_doc(vec![("_id", BsonValue::Int32(2))])),
        1_700_000_002_000,
    ));
    mock.add_oplog(mongo_oplog_entry(
        1_700_000_003,
        1,
        "d",
        "app.orders",
        bson_doc(vec![("_id", BsonValue::Int32(100))]),
        None,
        1_700_000_003_000,
    ));
    mock.add_oplog(mongo_oplog_entry(
        1_700_000_004,
        1,
        "i",
        "app.users",
        bson_doc(vec![
            ("_id", BsonValue::Int32(4)),
            ("name", BsonValue::str("dave")),
        ]),
        None,
        1_700_000_004_000,
    ));
}

#[test]
fn mongodb_dump_oplog_resume_and_exact_pitr() {
    let work = workdir("mongo");
    let (vault_dir, vault) = init_vault(&work);
    let mock = MockMongo::start();
    mongo_fixture(&mock);
    let now = 1_700_000_000_000u64;
    let mut vault = add(
        vault,
        base_source("mg", DbEngine::Mongodb, mock.port(), None),
    );

    let full = db::backup_with(
        &mut vault,
        "mg",
        &DbBackupOptions {
            kind: DbBackupKind::Full,
            ..DbBackupOptions::default()
        },
        backend(),
        now,
    )
    .expect("mongo full");
    assert_eq!(full.kind, Some(DbBackupKind::Full));
    assert_eq!(
        full.position.as_ref().and_then(|p| p.oplog_sec),
        Some(1_700_000_000)
    );
    let full_files: Vec<&str> = full.files.iter().map(|f| f.path.as_str()).collect();
    assert!(full_files.contains(&"backups/b000001/collections/users.jsonl"));
    assert!(full_files.contains(&"backups/b000001/collections/orders.jsonl"));
    assert!(full_files.contains(&"backups/b000001/dump_meta.json"));

    mongo_add_changes(&mock);

    // Resumable oplog stream: two entries per run.
    let log1 = db::backup_with(
        &mut vault,
        "mg",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            max_log_records: Some(2),
            ..DbBackupOptions::default()
        },
        backend(),
        now + 1000,
    )
    .expect("mongo log 1");
    assert_eq!(log1.segments_added.len(), 1);
    assert_eq!(
        log1.position.as_ref().and_then(|p| p.oplog_sec),
        Some(1_700_000_002)
    );
    let log2 = db::backup_with(
        &mut vault,
        "mg",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            ..DbBackupOptions::default()
        },
        backend(),
        now + 2000,
    )
    .expect("mongo log 2");
    assert_eq!(log2.segments_added.len(), 1);
    assert_eq!(
        log2.position.as_ref().and_then(|p| p.oplog_sec),
        Some(1_700_000_004)
    );
    let state = db::list(&vault_dir, Some("mg")).expect("list");
    assert_eq!(state.sources[0].state.segments.len(), 2);

    // PITR to 1_700_000_002_500: entries 1 and 2 applied, entries 3/4 not.
    let target_ms = 1_700_000_002_500u64;
    let to = work.join("pitr-mg");
    let report = db::pitr(
        &mut vault,
        "mg",
        &DbRestoreOptions {
            to: to.clone(),
            target_time_ms: Some(target_ms),
            ..DbRestoreOptions::default()
        },
    )
    .expect("mongo pitr");
    assert_eq!(report.mode, "pitr");
    assert_eq!(report.segments.len(), 1);
    let users = std::fs::read_to_string(to.join("state/users.jsonl")).expect("users state");
    assert_eq!(
        users,
        "{\"_id\":1,\"name\":\"alice\"}\n{\"_id\":2,\"name\":\"bob2\"}\n{\"_id\":3,\"name\":\"carol\"}\n"
    );
    let orders = std::fs::read_to_string(to.join("state/orders.jsonl")).expect("orders state");
    assert_eq!(orders, "{\"_id\":100,\"total\":10}\n");
    let state_text = std::fs::read_to_string(to.join("state.json")).expect("state.json");
    let state_json: Value = serde_json::from_str(&state_text).expect("parse state");
    assert_eq!(state_json["engine"], "mongodb");
    assert_eq!(state_json["database"], "app");
    assert_eq!(
        state_json["collections"]["users"],
        json!([{"_id": 1, "name": "alice"}, {"_id": 2, "name": "bob2"}, {"_id": 3, "name": "carol"}])
    );
    assert_eq!(
        state_json["oplog_ts"],
        json!({"i": 1, "t": 1_700_000_002u32})
    );

    // Deterministic bytes across two identical PITR runs.
    let to2 = work.join("pitr-mg-2");
    let _ = db::pitr(
        &mut vault,
        "mg",
        &DbRestoreOptions {
            to: to2.clone(),
            target_time_ms: Some(target_ms),
            ..DbRestoreOptions::default()
        },
    )
    .expect("mongo pitr 2");
    assert_eq!(
        state_text,
        std::fs::read_to_string(to2.join("state.json")).expect("state.json 2")
    );

    // Later target applies the delete and the fourth insert.
    let late = work.join("pitr-mg-late");
    let late_report = db::pitr(
        &mut vault,
        "mg",
        &DbRestoreOptions {
            to: late.clone(),
            target_time_ms: Some(1_700_000_004_500),
            ..DbRestoreOptions::default()
        },
    )
    .expect("mongo pitr late");
    assert_eq!(late_report.segments.len(), 2);
    assert_eq!(
        std::fs::read_to_string(late.join("state/users.jsonl")).expect("users"),
        "{\"_id\":1,\"name\":\"alice\"}\n{\"_id\":2,\"name\":\"bob2\"}\n{\"_id\":3,\"name\":\"carol\"}\n{\"_id\":4,\"name\":\"dave\"}\n"
    );
    assert_eq!(
        std::fs::read_to_string(late.join("state/orders.jsonl")).expect("orders"),
        ""
    );

    let verify = db::verify(&mut vault, "mg", &DbVerifyOptions::default()).expect("verify");
    assert!(verify.ok, "{verify:?}");
    assert_eq!(verify.segments_verified, 2);

    tamper_segment_sha(&vault_dir, "mg");
    let error = db::pitr(
        &mut vault,
        "mg",
        &DbRestoreOptions {
            to: work.join("pitr-mg-corrupt"),
            target_time_ms: Some(target_ms),
            ..DbRestoreOptions::default()
        },
    )
    .expect_err("corrupt oplog segment must fail");
    assert!(error.to_string().contains("checksum mismatch"), "{error}");
}

// ---------------------------------------------------------------------------
// Redis
// ---------------------------------------------------------------------------

fn resp_cmd(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[test]
fn redis_snapshot_replication_resume_and_exact_pitr() {
    let work = workdir("redis");
    let (vault_dir, vault) = init_vault(&work);
    let mock = MockRedis::start();
    mock.set_password("redis-secret");
    let secret_ref = write_secret(&work.join("redis.pw"), "redis-secret");
    let now = 1_700_000_000_000u64;
    let mut vault = add(
        vault,
        base_source("rd", DbEngine::Redis, mock.port(), Some(secret_ref)),
    );

    let full = db::backup_with(
        &mut vault,
        "rd",
        &DbBackupOptions {
            kind: DbBackupKind::Full,
            ..DbBackupOptions::default()
        },
        backend(),
        now,
    )
    .expect("redis full");
    assert_eq!(full.kind, Some(DbBackupKind::Full));
    assert_eq!(
        full.position.as_ref().and_then(|p| p.repl_offset),
        Some(1000)
    );
    assert!(full
        .files
        .iter()
        .any(|f| f.path == "backups/b000001/snapshot.json"));

    // Partial resync from the base position: first command, then the rest.
    let log1 = db::backup_with(
        &mut vault,
        "rd",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            max_log_records: Some(1),
            ..DbBackupOptions::default()
        },
        backend(),
        now + 1000,
    )
    .expect("redis log 1");
    assert_eq!(log1.segments_added.len(), 1);
    assert_eq!(log1.segments_added[0].record_count, 1);
    let log2 = db::backup_with(
        &mut vault,
        "rd",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            ..DbBackupOptions::default()
        },
        backend(),
        now + 2000,
    )
    .expect("redis log 2");
    assert_eq!(log2.segments_added.len(), 1);
    assert_eq!(log2.segments_added[0].record_count, 2);
    let state = db::list(&vault_dir, Some("rd")).expect("list");
    assert_eq!(state.sources[0].state.segments.len(), 2);
    assert_eq!(
        state.sources[0].state.checkpoint.repl_id.as_deref(),
        Some("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4")
    );

    // PITR to 1_700_000_002_500: SET user:2 and HSET cfg retries 5 applied;
    // DEL user:1 (t=3) not applied.
    let target_ms = 1_700_000_002_500u64;
    let to = work.join("pitr-rd");
    let report = db::pitr(
        &mut vault,
        "rd",
        &DbRestoreOptions {
            to: to.clone(),
            target_time_ms: Some(target_ms),
            ..DbRestoreOptions::default()
        },
    )
    .expect("redis pitr");
    assert_eq!(report.mode, "pitr");
    assert_eq!(report.segments.len(), 2);

    let state_text = std::fs::read_to_string(to.join("state.json")).expect("state.json");
    let state_json: Value = serde_json::from_str(&state_text).expect("parse state");
    assert_eq!(state_json["engine"], "redis");
    assert_eq!(state_json["key_count"], 3);
    let keys = state_json["keys"].as_array().expect("keys");
    assert_eq!(keys[0]["key"], "cfg");
    assert_eq!(keys[0]["type"], "hash");
    assert_eq!(keys[0]["pttl_ms"], 60000);
    assert_eq!(keys[0]["value"], json!({"mode": "on", "retries": "5"}));
    assert_eq!(keys[1]["key"], "user:1");
    assert_eq!(keys[1]["type"], "string");
    assert_eq!(keys[1]["pttl_ms"], -1);
    assert_eq!(keys[1]["value"], "alice");
    assert_eq!(keys[2]["key"], "user:2");
    assert_eq!(keys[2]["value"], "bob");

    let mut expected_aof = Vec::new();
    expected_aof.extend_from_slice(&resp_cmd(&["DEL", "cfg"]));
    expected_aof.extend_from_slice(&resp_cmd(&["HSET", "cfg", "mode", "on", "retries", "5"]));
    expected_aof.extend_from_slice(&resp_cmd(&["PEXPIRE", "cfg", "60000"]));
    expected_aof.extend_from_slice(&resp_cmd(&["DEL", "user:1"]));
    expected_aof.extend_from_slice(&resp_cmd(&["SET", "user:1", "alice"]));
    expected_aof.extend_from_slice(&resp_cmd(&["DEL", "user:2"]));
    expected_aof.extend_from_slice(&resp_cmd(&["SET", "user:2", "bob"]));
    assert_eq!(
        std::fs::read(to.join("restore.aof")).expect("restore.aof"),
        expected_aof
    );

    // Deterministic across two identical runs.
    let to2 = work.join("pitr-rd-2");
    let _ = db::pitr(
        &mut vault,
        "rd",
        &DbRestoreOptions {
            to: to2.clone(),
            target_time_ms: Some(target_ms),
            ..DbRestoreOptions::default()
        },
    )
    .expect("redis pitr 2");
    assert_eq!(
        state_text,
        std::fs::read_to_string(to2.join("state.json")).expect("state 2")
    );

    // Earlier target: only the SET is applied.
    let early = work.join("pitr-rd-early");
    let _ = db::pitr(
        &mut vault,
        "rd",
        &DbRestoreOptions {
            to: early.clone(),
            target_time_ms: Some(1_700_000_001_500),
            ..DbRestoreOptions::default()
        },
    )
    .expect("redis pitr early");
    let early_state: Value =
        serde_json::from_str(&std::fs::read_to_string(early.join("state.json")).expect("state"))
            .expect("parse");
    assert_eq!(early_state["key_count"], 3);
    let early_keys = early_state["keys"].as_array().expect("keys");
    assert_eq!(
        early_keys[0]["value"],
        json!({"mode": "on", "retries": "3"})
    );
    assert_eq!(early_keys[1]["value"], "alice");
    assert_eq!(early_keys[2]["value"], "bob");

    let verify = db::verify(&mut vault, "rd", &DbVerifyOptions::default()).expect("verify");
    assert!(verify.ok, "{verify:?}");

    tamper_segment_sha(&vault_dir, "rd");
    let error = db::pitr(
        &mut vault,
        "rd",
        &DbRestoreOptions {
            to: work.join("pitr-rd-corrupt"),
            target_time_ms: Some(target_ms),
            ..DbRestoreOptions::default()
        },
    )
    .expect_err("corrupt replication segment must fail");
    assert!(error.to_string().contains("checksum mismatch"), "{error}");
}

#[test]
fn redis_bad_password_is_rejected() {
    let work = workdir("redis-auth");
    let (_vault_dir, vault) = init_vault(&work);
    let mock = MockRedis::start();
    mock.set_password("redis-secret");
    let bad_ref = write_secret(&work.join("bad.pw"), "wrong");
    let mut vault = add(
        vault,
        base_source("rdbad", DbEngine::Redis, mock.port(), Some(bad_ref)),
    );
    let error = db::backup_with(
        &mut vault,
        "rdbad",
        &DbBackupOptions::default(),
        backend(),
        1_700_000_000_000,
    )
    .expect_err("bad password");
    assert!(error.to_string().contains("WRONGPASS"), "{error}");
}

// ---------------------------------------------------------------------------
// SQL Server
// ---------------------------------------------------------------------------

#[test]
fn sqlserver_chain_and_exact_pitr_script() {
    let work = workdir("sqlserver");
    let (_vault_dir, vault) = init_vault(&work);
    let mock = MockSqlServer::start();
    let now = 1_700_000_000_000u64;
    mock.set_clock(now);
    let mut vault = add(vault, {
        let mut source = base_source("sqla", DbEngine::SqlServer, mock.port(), None);
        source.database = Some("app".to_string());
        source.options.backup_dir = Some("/var/opt/limnium/backup".to_string());
        source
    });

    let full = db::backup_with(
        &mut vault,
        "sqla",
        &DbBackupOptions {
            kind: DbBackupKind::Full,
            ..DbBackupOptions::default()
        },
        backend(),
        now,
    )
    .expect("full");
    assert_eq!(full.kind, Some(DbBackupKind::Full));
    assert_eq!(
        full.position.as_ref().and_then(|p| p.lsn_text.clone()),
        Some("0000001A:00000001:0002".to_string())
    );
    assert_eq!(full.files.len(), 1);
    assert!(full.files[0].path.ends_with("b000001-full.bak"));

    mock.set_clock(now + 10_000);
    let diff = db::backup_with(
        &mut vault,
        "sqla",
        &DbBackupOptions {
            kind: DbBackupKind::Differential,
            ..DbBackupOptions::default()
        },
        backend(),
        now + 10_000,
    )
    .expect("diff");
    assert_eq!(diff.kind, Some(DbBackupKind::Differential));
    assert_eq!(diff.segments_added.len(), 1);
    assert_eq!(diff.segments_added[0].name, "b000002-diff.bak");
    assert!(diff.segments_added[0].bytes > 0);

    mock.set_clock(now + 20_000);
    let log1 = db::backup_with(
        &mut vault,
        "sqla",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            ..DbBackupOptions::default()
        },
        backend(),
        now + 20_000,
    )
    .expect("log 1");
    assert_eq!(log1.segments_added.len(), 1);
    assert_eq!(log1.segments_added[0].name, "b000003-log.bak");
    assert_eq!(log1.segments_added[0].first_ms, now + 20_000);

    mock.set_clock(now + 30_000);
    let log2 = db::backup_with(
        &mut vault,
        "sqla",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            ..DbBackupOptions::default()
        },
        backend(),
        now + 30_000,
    )
    .expect("log 2");
    assert_eq!(log2.segments_added.len(), 1);
    assert_eq!(log2.segments_added[0].name, "b000004-log.bak");

    // PITR inside log1's window: full + latest differential + log1 STOPAT.
    let target_ms = now + 25_000;
    let to = work.join("pitr-sqla");
    let report = db::pitr(
        &mut vault,
        "sqla",
        &DbRestoreOptions {
            to: to.clone(),
            target_time_ms: Some(target_ms),
            ..DbRestoreOptions::default()
        },
    )
    .expect("sqlserver pitr");
    assert_eq!(report.mode, "pitr");
    let used: Vec<&str> = report.segments.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(used, vec!["b000002-diff.bak", "b000003-log.bak"]);
    let stopat = limnium_core::civil_time::iso8601_utc(target_ms);
    let backups = to.join("backups");
    let expected_script = format!(
        "-- Limnium SQL Server PITR restore script (source sqla)\n\
         -- target time: {stopat}\n\
         RESTORE DATABASE [app] FROM DISK = N'{full}' WITH NORECOVERY, REPLACE;\n\
         RESTORE DATABASE [app] FROM DISK = N'{diff}' WITH NORECOVERY;\n\
         RESTORE LOG [app] FROM DISK = N'{log}' WITH RECOVERY, STOPAT = N'{stopat}';\n",
        full = backups.join("b000001-full.bak").display(),
        diff = backups.join("b000002-diff.bak").display(),
        log = backups.join("b000003-log.bak").display(),
    );
    assert_eq!(
        std::fs::read_to_string(to.join("restore.sql")).expect("restore.sql"),
        expected_script
    );

    // Byte-identical archived .bak payloads (deterministic mock bytes).
    assert_eq!(
        std::fs::read(to.join("backups/b000003-log.bak")).expect("log bak"),
        b"SQLSERVER-BACKUP:log:app:3:/var/opt/limnium/backup/limnium-sqla-b000003-log.bak"
    );
    assert_eq!(
        std::fs::read(to.join("backups/b000002-diff.bak")).expect("diff bak"),
        b"SQLSERVER-BACKUP:diff:app:2:/var/opt/limnium/backup/limnium-sqla-b000002-diff.bak"
    );
    assert_eq!(
        std::fs::read(to.join("backups/b000001-full.bak")).expect("full bak"),
        b"SQLSERVER-BACKUP:full:app:1:/var/opt/limnium/backup/limnium-sqla-b000001-full.bak"
    );

    // Target after both logs includes both, final log WITH RECOVERY STOPAT.
    let late_target = now + 40_000;
    let late = work.join("pitr-sqla-late");
    let late_report = db::pitr(
        &mut vault,
        "sqla",
        &DbRestoreOptions {
            to: late.clone(),
            target_time_ms: Some(late_target),
            ..DbRestoreOptions::default()
        },
    )
    .expect("sqlserver pitr late");
    assert_eq!(late_report.segments.len(), 3, "diff + both logs selected");
    let late_stopat = limnium_core::civil_time::iso8601_utc(late_target);
    let script = std::fs::read_to_string(late.join("restore.sql")).expect("script");
    let late_backups = late.join("backups");
    assert!(
        script.contains("RESTORE LOG [app] FROM DISK = N'"),
        "{script}"
    );
    assert!(
        script.contains(&format!(
            "RESTORE LOG [app] FROM DISK = N'{}' WITH NORECOVERY;",
            late_backups.join("b000003-log.bak").display()
        )),
        "{script}"
    );
    assert!(
        script.contains(&format!(
            "RESTORE LOG [app] FROM DISK = N'{}' WITH RECOVERY, STOPAT = N'{late_stopat}';",
            late_backups.join("b000004-log.bak").display()
        )),
        "{script}"
    );

    // Plain restore emits a base restore script.
    let base_to = work.join("restore-sqla");
    let restore_report = db::restore(
        &mut vault,
        "sqla",
        &DbRestoreOptions {
            to: base_to.clone(),
            ..DbRestoreOptions::default()
        },
    )
    .expect("sqlserver restore");
    assert_eq!(restore_report.mode, "restore");
    let base_script = std::fs::read_to_string(base_to.join("restore.sql")).expect("base script");
    assert!(
        base_script.contains("WITH RECOVERY, REPLACE;"),
        "{base_script}"
    );

    let verify = db::verify(&mut vault, "sqla", &DbVerifyOptions::default()).expect("verify");
    assert!(verify.ok, "{verify:?}");
    assert_eq!(verify.segments_verified, 3);
    assert!(verify.files_verified >= 1);
}

#[test]
fn sqlserver_bad_password_is_rejected() {
    let work = workdir("sqlserver-auth");
    let (_vault_dir, vault) = init_vault(&work);
    let mock = MockSqlServer::start();
    mock.set_password("sql-secret");
    let bad_ref = write_secret(&work.join("bad.pw"), "wrong");
    let mut vault = add(
        vault,
        base_source("sqlbad", DbEngine::SqlServer, mock.port(), Some(bad_ref)),
    );
    let error = db::backup_with(
        &mut vault,
        "sqlbad",
        &DbBackupOptions::default(),
        backend(),
        1_700_000_000_000,
    )
    .expect_err("bad password");
    assert!(error.to_string().contains("Login failed"), "{error}");
}

// ---------------------------------------------------------------------------
// Config / shared types
// ---------------------------------------------------------------------------

#[test]
fn source_validation_refuses_raw_secrets_and_bad_tls() {
    let mut source = DbSource::new("cfg", DbEngine::Postgres);
    source.password_ref = Some("hunter2".to_string());
    assert!(source.validate().is_err());
    source.password_ref = Some("env:PGPASSWORD".to_string());
    source.tls = db::DbTlsConfig {
        mode: DbTlsMode::Disable,
        ca_file: Some(PathBuf::from("/tmp/ca.pem")),
        ..db::DbTlsConfig::default()
    };
    assert!(source.validate().is_err());
    source.tls = db::DbTlsConfig::default();
    source.schedule_secs = Some(0);
    assert!(source.validate().is_err());
    source.schedule_secs = Some(3600);
    source.validate().expect("valid config");
    let json = serde_json::to_string(&source).expect("serialize");
    assert!(!json.contains("hunter2"));
    assert!(
        serde_json::from_str::<DbSource>(r#"{"id":"x","engine":"redis","password":"secret"}"#)
            .is_err()
    );
}
