//! Optional real-database integration tests for #302.
//!
//! These tests require a reachable PostgreSQL / MySQL / MariaDB / SQL
//! Server / MongoDB / Redis server (for example a container started by
//! the operator). They skip with a printed reason when the engine's
//! `LIMNIUM_DB_REAL_<ENGINE>_JSON` environment variable is not set, so a
//! normal `cargo test` never depends on a container runtime.
//!
//! The variable holds a JSON `DbSource` fragment (without `id`/`engine`),
//! e.g. for PostgreSQL:
//!
//! ```text
//! LIMNIUM_DB_REAL_POSTGRES_JSON='{"host":"127.0.0.1","port":5432,
//!   "database":"app","username":"postgres","password_ref":"env:PGPASSWORD"}'
//! ```

#![allow(clippy::too_many_lines)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use limnium_core::credentials::{KeychainBackend, SystemKeychain};
use limnium_core::db::{self, DbBackupKind, DbBackupOptions, DbEngine, DbSource, DbVerifyOptions};
use limnium_core::Vault;

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limnium-db-real-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn backend() -> Arc<dyn KeychainBackend> {
    Arc::new(SystemKeychain)
}

/// Load the real-server configuration for `engine` or return `None`
/// (printing the skip reason).
fn real_source(engine: DbEngine, env_var: &str) -> Option<DbSource> {
    let Ok(text) = std::env::var(env_var) else {
        eprintln!(
            "skipped: {env_var} is not set (no real {} container/DSN available in this environment)",
            engine.as_str()
        );
        return None;
    };
    let mut source = DbSource::new("real", engine);
    let value: serde_json::Value = serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("{env_var} must be a JSON object: {error}"));
    let object = value
        .as_object()
        .unwrap_or_else(|| panic!("{env_var} must be a JSON object"));
    for (key, field_value) in object {
        match key.as_str() {
            "host" => source.host = field_value.as_str().unwrap_or("127.0.0.1").to_string(),
            "port" => source.port = field_value.as_u64().map(|p| p as u16),
            "database" => {
                source.database = field_value.as_str().map(str::to_string);
            }
            "username" => {
                source.username = field_value.as_str().map(str::to_string);
            }
            "password_ref" => {
                source.password_ref = field_value.as_str().map(str::to_string);
            }
            "schema" => {
                source.options.schema = field_value.as_str().map(str::to_string);
            }
            "backup_dir" => {
                source.options.backup_dir = field_value.as_str().map(str::to_string);
            }
            other => panic!("{env_var}: unsupported field `{other}`"),
        }
    }
    if let Err(error) = source.validate() {
        panic!("{env_var}: {error}");
    }
    Some(source)
}

fn real_roundtrip(engine: DbEngine, env_var: &str) {
    let Some(source) = real_source(engine, env_var) else {
        return;
    };
    let work = workdir(engine.as_str());
    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    db::add_source(vault.dir(), source).expect("add source");
    let now = limnium_core::now_ms();
    let full = db::backup_with(
        &mut vault,
        "real",
        &DbBackupOptions {
            kind: DbBackupKind::Full,
            ..DbBackupOptions::default()
        },
        backend(),
        now,
    )
    .expect("real full backup");
    assert_eq!(full.kind, Some(DbBackupKind::Full));
    assert!(full.snapshot.is_some());
    // A bounded log archive run (resumable; the checkpoint persists what
    // was captured).
    let log = db::backup_with(
        &mut vault,
        "real",
        &DbBackupOptions {
            kind: DbBackupKind::Log,
            max_log_records: Some(16),
            ..DbBackupOptions::default()
        },
        backend(),
        now + 1000,
    )
    .expect("real log backup");
    assert_eq!(log.kind, Some(DbBackupKind::Log));
    let verify =
        db::verify(&mut vault, "real", &DbVerifyOptions::default()).expect("verify real backups");
    assert!(verify.ok, "{verify:?}");
    assert_eq!(verify.backups_verified, 2);
    let listed = db::list(vault.dir(), Some("real")).expect("list");
    assert_eq!(listed.backups.len(), 2);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn real_postgres_roundtrip() {
    real_roundtrip(DbEngine::Postgres, "LIMNIUM_DB_REAL_POSTGRES_JSON");
}

#[test]
fn real_mysql_roundtrip() {
    real_roundtrip(DbEngine::Mysql, "LIMNIUM_DB_REAL_MYSQL_JSON");
}

#[test]
fn real_mariadb_roundtrip() {
    real_roundtrip(DbEngine::MariaDb, "LIMNIUM_DB_REAL_MARIADB_JSON");
}

#[test]
fn real_sqlserver_roundtrip() {
    real_roundtrip(DbEngine::SqlServer, "LIMNIUM_DB_REAL_SQLSERVER_JSON");
}

#[test]
fn real_mongodb_roundtrip() {
    real_roundtrip(DbEngine::Mongodb, "LIMNIUM_DB_REAL_MONGODB_JSON");
}

#[test]
fn real_redis_roundtrip() {
    real_roundtrip(DbEngine::Redis, "LIMNIUM_DB_REAL_REDIS_JSON");
}
