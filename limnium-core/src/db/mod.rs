//! Application-consistent database backups, CDC log archiving, and
//! point-in-time recovery (#302).
//!
//! Limnium's database sources speak each engine's wire protocol directly
//! in pure Rust — no `libpq`, no `pg_dump`/`mysqldump`/`mongodump`/
//! `mysqldump` binaries, no subprocesses, no C libraries:
//!
//! | engine | base backup | incremental log / CDC | PITR |
//! |---|---|---|---|
//! | `postgres` | streaming-replication `BASE_BACKUP` (physical tar stream) or SQL logical dump | WAL streaming (`START_REPLICATION PHYSICAL`), archived in segments with SHA-256 checksums | recovery bundle (`base/` + `wal/` + `recovery.signal` + `postgresql.auto.conf` `recovery_target_time`/`recovery_target_lsn`) and an exact-record selection plan |
//! | `mysql` / `mariadb` | consistent SQL snapshot (`START TRANSACTION WITH CONSISTENT SNAPSHOT`, optional `FLUSH TABLES WITH READ LOCK`) | binlog streaming (`COM_BINLOG_DUMP`/`COM_BINLOG_DUMP_GTID`) with CRC32 event checksums and per-event timestamps | replay script (`state.sql`: base dump + binlog statements up to the target timestamp), GTID/position checkpoint |
//! | `sqlserver` | pure-Rust TDS 7.4 client: full / differential / log backup chain via T-SQL `BACKUP ... TO DISK` + TDS `OPENROWSET(BULK ...)` streaming, `RESTORE HEADERONLY` metadata | log backups in the chain | generated `RESTORE DATABASE ... WITH NORECOVERY` / `RESTORE LOG ... WITH STOPAT = ...` script |
//! | `mongodb` | replica-set logical dump (`listCollections` + `find` + BSON) | oplog tail (`local.oplog.rs`) archived in segments | oplog replay in pure Rust to the target timestamp, deterministic extended-JSON state |
//! | `redis` | `SCAN` + per-type reads snapshot manifest | replication `PSYNC` RDB + command stream | command replay to the target timestamp, deterministic JSON state + restore command script |
//!
//! Every backup materializes into `<vault>/db/<id>/mirror/` and is
//! committed as an ordinary flat vault snapshot (tag `db:<id>`), so
//! vault-level client-side encryption, deduplication, `verify`, `prune`,
//! and `drill` all apply to database backups unchanged. Per-source
//! state (checkpoints for resumable streams, backup manifests, archived
//! segment index, audit log) lives in `<vault>/db/<id>/state.json` and
//! `<vault>/db/<id>/audit.jsonl` beside the mirror.
//!
//! Credentials are references only (`env:`, `file:`, `keychain:`);
//! configuration refuses unknown/raw-secret fields. TLS uses the same
//! pure-Rust rustls stack as the HTTP transports (OS trust store,
//! optional CA, optional mTLS client certificate).

#[doc(hidden)]
pub mod bson;
mod mongodb;
mod mysql;
mod postgres;
mod redis;
mod scram;
mod sqlserver;
mod transport;
mod wire;

pub use transport::{DbTlsConfig, DbTlsMode};

use std::collections::BTreeSet;
use std::fmt;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::credentials::KeychainBackend;
use crate::error::{Result, VaultError};
use crate::vault::{now_ms, SnapshotEntry, SnapshotOptions, Vault};

/// Source configuration file inside the vault directory.
pub const DB_CONFIG_FILE: &str = "db.json";
/// Directory holding per-source state and snapshot mirrors.
pub const DB_DIR: &str = "db";
/// Per-source state and checkpoint file name.
pub const DB_STATE_FILE: &str = "state.json";
/// Per-source append-only audit log file name.
pub const DB_AUDIT_FILE: &str = "audit.jsonl";
/// Per-source snapshot staging root (committed as a vault snapshot).
pub const DB_MIRROR_DIR: &str = "mirror";
/// Snapshot tag prefix (`db:<id>`).
pub const DB_TAG_PREFIX: &str = "db:";
/// Backup/state/manifest layout version.
pub const DB_FORMAT_VERSION: u32 = 1;

fn default_timeout_secs() -> u64 {
    30
}
fn default_keep_base() -> usize {
    8
}
fn default_keep_logs() -> usize {
    256
}
fn default_keep_log_days() -> u64 {
    30
}

/// Supported database engines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DbEngine {
    Postgres,
    Mysql,
    #[serde(rename = "mariadb")]
    MariaDb,
    #[serde(rename = "sqlserver")]
    SqlServer,
    Mongodb,
    Redis,
}

impl DbEngine {
    /// Parse an engine name (aliases: `postgresql`, `pg`, `mariadb`,
    /// `mysql`, `sql-server`, `mssql`, `mongo`, `redis`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => Some(Self::Postgres),
            "mysql" => Some(Self::Mysql),
            "mariadb" => Some(Self::MariaDb),
            "sqlserver" | "sql-server" | "mssql" | "tds" => Some(Self::SqlServer),
            "mongodb" | "mongo" => Some(Self::Mongodb),
            "redis" => Some(Self::Redis),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::MariaDb => "mariadb",
            Self::SqlServer => "sqlserver",
            Self::Mongodb => "mongodb",
            Self::Redis => "redis",
        }
    }

    /// Default TCP port for the engine.
    #[must_use]
    pub fn default_port(self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::Mysql | Self::MariaDb => 3306,
            Self::SqlServer => 1433,
            Self::Mongodb => 27017,
            Self::Redis => 6379,
        }
    }

    /// Human-readable protocol summary (docs/tests).
    #[must_use]
    pub fn protocol(self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL wire protocol v3 + streaming replication",
            Self::Mysql | Self::MariaDb => "MySQL client/server protocol + binlog dump",
            Self::SqlServer => "TDS 7.4",
            Self::Mongodb => "MongoDB OP_MSG + BSON",
            Self::Redis => "RESP2/RESP3 + PSYNC replication",
        }
    }
}

impl fmt::Display for DbEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Backup kind requested on the command line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DbBackupKind {
    /// Full base backup when no base exists yet, otherwise an
    /// incremental log backup.
    #[default]
    Auto,
    /// Physical/full base backup.
    Full,
    /// Logical SQL/JSON snapshot (base backup for small databases).
    Snapshot,
    /// Differential base backup (SQL Server only).
    Differential,
    /// Incremental log archive (WAL / binlog / oplog / replication
    /// stream).
    Log,
}

impl DbBackupKind {
    /// Parse a kind name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "full" => Some(Self::Full),
            "snapshot" | "logical" => Some(Self::Snapshot),
            "differential" | "diff" => Some(Self::Differential),
            "log" | "incremental" | "cdc" => Some(Self::Log),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Full => "full",
            Self::Snapshot => "snapshot",
            Self::Differential => "differential",
            Self::Log => "log",
        }
    }

    /// Base backups are independently restorable.
    #[must_use]
    pub fn is_base(self) -> bool {
        matches!(self, Self::Full | Self::Snapshot)
    }
}

/// Retention policy for one database source's archived artifacts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DbRetention {
    /// Number of most recent base backups kept in the mirror.
    #[serde(default = "default_keep_base")]
    pub keep_base: usize,
    /// Number of most recent log segments kept in the mirror.
    #[serde(default = "default_keep_logs")]
    pub keep_logs: usize,
    /// Maximum age of log segments in days (`0` disables the age limit).
    #[serde(default = "default_keep_log_days")]
    pub keep_log_days: u64,
}

impl Default for DbRetention {
    fn default() -> Self {
        Self {
            keep_base: default_keep_base(),
            keep_logs: default_keep_logs(),
            keep_log_days: default_keep_log_days(),
        }
    }
}

/// Engine-specific knobs. All optional; defaults are engine defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DbOptions {
    /// PostgreSQL logical replication slot name (informational for the
    /// streaming protocol; physical streaming does not require a slot
    /// in this implementation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication_slot: Option<String>,
    /// PostgreSQL WAL segment size in bytes for archive naming (default
    /// 16 MiB, matching PostgreSQL's default `wal_segment_size`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_segment_bytes: Option<u64>,
    /// MySQL/MariaDB: take `FLUSH TABLES WITH READ LOCK` around the
    /// consistent snapshot (default `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_tables: Option<bool>,
    /// MySQL/MariaDB schema to dump (default: the connection's
    /// database).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// MySQL/MariaDB replication client server id (default 1001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<u32>,
    /// MongoDB batch size for `find`/`getMore` (default 1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oplog_batch: Option<usize>,
    /// MongoDB authentication database (default `admin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_source: Option<String>,
    /// Redis database index to `SELECT` (default 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_db: Option<u32>,
    /// SQL Server server-side directory for `BACKUP ... TO DISK`
    /// (default `C:\limnium-backup` on Windows / `/var/opt/limnium/backup`
    /// elsewhere; must be writable by the SQL Server service account).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_dir: Option<String>,
}

impl DbOptions {
    #[must_use]
    pub fn wal_segment_bytes(&self) -> u64 {
        self.wal_segment_bytes
            .unwrap_or(16 * 1024 * 1024)
            .max(1024 * 1024)
    }

    #[must_use]
    pub fn lock_tables(&self) -> bool {
        self.lock_tables.unwrap_or(true)
    }

    #[must_use]
    pub fn server_id(&self) -> u32 {
        self.server_id.unwrap_or(1001)
    }

    #[must_use]
    pub fn oplog_batch(&self) -> usize {
        self.oplog_batch.unwrap_or(1000).max(1)
    }

    #[must_use]
    pub fn backup_dir(&self) -> &str {
        self.backup_dir.as_deref().unwrap_or(if cfg!(windows) {
            r"C:\limnium-backup"
        } else {
            "/var/opt/limnium/backup"
        })
    }

    #[must_use]
    pub fn redis_db(&self) -> u32 {
        self.redis_db.unwrap_or(0)
    }
}

/// One configured database source in `<vault>/db.json`. Contains only
/// credential references and endpoint settings — never raw passwords
/// (`deny_unknown_fields` refuses `password`, `token`, etc.).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbSource {
    /// Source id (`[A-Za-z0-9._-]`, used as the state directory name).
    pub id: String,
    /// Database engine.
    pub engine: DbEngine,
    /// Host name or IP address.
    #[serde(default = "default_host")]
    pub host: String,
    /// TCP port (default: engine default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Database name (PostgreSQL/MySQL/MongoDB/SQL Server; optional for
    /// Redis).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// User name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Password reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_ref: Option<String>,
    /// TLS options.
    #[serde(default)]
    pub tls: DbTlsConfig,
    /// Optional backup cadence in seconds (used by `db backup --due` and
    /// the daemon's schedule loop). `None` = manual only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_secs: Option<u64>,
    /// Retention policy for base backups and archived log segments.
    #[serde(default)]
    pub retention: DbRetention,
    /// Per-operation timeout in seconds.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Engine-specific options.
    #[serde(default)]
    pub options: DbOptions,
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

impl DbSource {
    /// Build a source with defaults for everything except `id`/`engine`.
    #[must_use]
    pub fn new(id: impl Into<String>, engine: DbEngine) -> Self {
        Self {
            id: id.into(),
            engine,
            host: default_host(),
            port: None,
            database: None,
            username: None,
            password_ref: None,
            tls: DbTlsConfig::default(),
            schedule_secs: None,
            retention: DbRetention::default(),
            timeout_secs: default_timeout_secs(),
            options: DbOptions::default(),
        }
    }

    /// Effective TCP port.
    #[must_use]
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or_else(|| self.engine.default_port())
    }

    /// Effective database name or empty string (used in protocol
    /// handshakes / default dump paths).
    #[must_use]
    pub fn database_name(&self) -> &str {
        self.database.as_deref().unwrap_or("")
    }

    /// Validate the configuration (no network, no credential resolution).
    pub fn validate(&self) -> Result<()> {
        validate_source_id(&self.id)?;
        if self.host.trim().is_empty() {
            return Err(VaultError::InvalidInput(format!(
                "db source `{}`: host must not be empty",
                self.id
            )));
        }
        if self.port == Some(0) {
            return Err(VaultError::InvalidInput(format!(
                "db source `{}`: port must be 1-65535",
                self.id
            )));
        }
        if self.timeout_secs == 0 {
            return Err(VaultError::InvalidInput(format!(
                "db source `{}`: timeout_secs must be at least 1",
                self.id
            )));
        }
        if self.schedule_secs == Some(0) {
            return Err(VaultError::InvalidInput(format!(
                "db source `{}`: schedule_secs must be at least 1",
                self.id
            )));
        }
        if self.retention.keep_base == 0 || self.retention.keep_logs == 0 {
            return Err(VaultError::InvalidInput(format!(
                "db source `{}`: retention.keep_base and keep_logs must be at least 1",
                self.id
            )));
        }
        if let Some(reference) = &self.password_ref {
            crate::credentials::validate_reference(reference).map_err(|error| {
                VaultError::InvalidInput(format!("db source `{}`: {error}", self.id))
            })?;
        }
        self.tls.validate().map_err(|error| {
            VaultError::InvalidInput(format!("db source `{}`: {error}", self.id))
        })?;
        {
            match self.engine {
                DbEngine::Postgres => {
                    if let Some(slot) = &self.options.replication_slot {
                        let valid = !slot.is_empty()
                            && slot.len() <= 63
                            && slot.chars().all(|ch| {
                                ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_'
                            });
                        if !valid {
                            return Err(VaultError::InvalidInput(format!(
                                "db source `{}`: invalid replication_slot `{slot}`",
                                self.id
                            )));
                        }
                    }
                    if let Some(bytes) = self.options.wal_segment_bytes {
                        if bytes != 16 * 1024 * 1024 {
                            // Non-default sizes are only meaningful for
                            // non-standard PostgreSQL clusters; accept
                            // powers of two >= 1 MiB.
                            if !bytes.is_power_of_two() || bytes < 1024 * 1024 {
                                return Err(VaultError::InvalidInput(format!(
                                    "db source `{}`: wal_segment_bytes must be a power of two >= 1 MiB",
                                    self.id
                                )));
                            }
                        }
                    }
                }
                DbEngine::Mysql | DbEngine::MariaDb => {
                    if self.options.server_id() == 0 {
                        return Err(VaultError::InvalidInput(format!(
                            "db source `{}`: server_id must be non-zero",
                            self.id
                        )));
                    }
                }
                DbEngine::SqlServer => {
                    if self.options.backup_dir().trim().is_empty() {
                        return Err(VaultError::InvalidInput(format!(
                            "db source `{}`: backup_dir must not be empty",
                            self.id
                        )));
                    }
                }
                DbEngine::Mongodb => {
                    if self.options.oplog_batch() == 0 {
                        return Err(VaultError::InvalidInput(format!(
                            "db source `{}`: oplog_batch must be at least 1",
                            self.id
                        )));
                    }
                }
                DbEngine::Redis => {}
            }
        }
        Ok(())
    }
}

fn validate_source_id(id: &str) -> Result<()> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && id != "."
        && id != ".."
        && id
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    if !valid {
        return Err(VaultError::InvalidInput(format!(
            "invalid db source id `{id}` (1-64 chars: ASCII letters/digits/'.'/'_'/'-', \
             starting alphanumeric)"
        )));
    }
    Ok(())
}

/// The vault's configured database sources (`<vault>/db.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbConfig {
    #[serde(default = "default_format_version")]
    pub version: u32,
    #[serde(default)]
    pub sources: Vec<DbSource>,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            version: DB_FORMAT_VERSION,
            sources: Vec::new(),
        }
    }
}

fn default_format_version() -> u32 {
    DB_FORMAT_VERSION
}

impl DbConfig {
    /// Load `<vault>/db.json`; a missing file is an empty config.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = vault_dir.join(DB_CONFIG_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path).map_err(|error| {
            VaultError::Corrupt(format!("cannot read {}: {error}", path.display()))
        })?;
        let config: Self = serde_json::from_str(&text)
            .map_err(|error| VaultError::Corrupt(format!("invalid db.json: {error}")))?;
        config.validate()?;
        Ok(config)
    }

    /// Persist atomically in deterministic id order.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        self.validate()?;
        let mut sorted = self.clone();
        sorted.sources.sort_by(|a, b| a.id.cmp(&b.id));
        let mut text = serde_json::to_string_pretty(&sorted)?;
        text.push('\n');
        crate::vault::atomic_write(&vault_dir.join(DB_CONFIG_FILE), text.as_bytes())
    }

    /// Validate every source and refuse duplicate ids.
    pub fn validate(&self) -> Result<()> {
        if self.version != DB_FORMAT_VERSION {
            return Err(VaultError::Corrupt(format!(
                "unsupported db.json version {} (expected {DB_FORMAT_VERSION})",
                self.version
            )));
        }
        let mut seen = BTreeSet::new();
        for source in &self.sources {
            source.validate()?;
            if !seen.insert(source.id.clone()) {
                return Err(VaultError::Corrupt(format!(
                    "duplicate db source id `{}` in db.json",
                    source.id
                )));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn source(&self, id: &str) -> Option<&DbSource> {
        self.sources.iter().find(|source| source.id == id)
    }

    /// Add or replace one source (validated, deterministic id order).
    pub fn upsert(&mut self, source: DbSource) -> Result<()> {
        source.validate()?;
        self.sources.retain(|item| item.id != source.id);
        self.sources.push(source);
        self.sources.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(())
    }

    /// Remove one source; returns whether it existed.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.sources.len();
        self.sources.retain(|source| source.id != id);
        self.sources.len() != before
    }
}

/// Load `<vault>/db.json`.
pub fn load_config(vault_dir: &Path) -> Result<DbConfig> {
    DbConfig::load(vault_dir)
}

/// Save `<vault>/db.json`.
pub fn save_config(vault_dir: &Path, config: &DbConfig) -> Result<()> {
    config.save(vault_dir)
}

/// Add or replace a database source in `<vault>/db.json`.
pub fn add_source(vault_dir: &Path, source: DbSource) -> Result<DbConfig> {
    let mut config = DbConfig::load(vault_dir)?;
    config.upsert(source)?;
    config.save(vault_dir)?;
    Ok(config)
}

/// Remove a database source from `<vault>/db.json`.
pub fn remove_source(vault_dir: &Path, id: &str) -> Result<DbConfig> {
    let mut config = DbConfig::load(vault_dir)?;
    if !config.remove(id) {
        return Err(VaultError::Corrupt(format!(
            "db source `{id}` is not configured in db.json"
        )));
    }
    config.save(vault_dir)?;
    Ok(config)
}

/// `<vault>/db/<id>` directory (state, audit log, mirror).
#[must_use]
pub fn source_dir(vault_dir: &Path, id: &str) -> PathBuf {
    vault_dir.join(DB_DIR).join(id)
}

/// `<vault>/db/<id>/mirror` snapshot staging root.
#[must_use]
pub fn source_mirror_dir(vault_dir: &Path, id: &str) -> PathBuf {
    source_dir(vault_dir, id).join(DB_MIRROR_DIR)
}

/// An engine-native position (LSN, binlog position, oplog timestamp,
/// replication offset, LSN chain text). Every field is optional; each
/// engine populates its own vocabulary and `serde_json` skips the rest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbPosition {
    /// PostgreSQL WAL end position (byte offset in the WAL stream) or
    /// SQL Server log sequence number as a string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsn: Option<u64>,
    /// PostgreSQL timeline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeline: Option<u32>,
    /// MySQL/MariaDB binlog file name (`mysql-bin.000001`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binlog_file: Option<String>,
    /// MySQL/MariaDB position inside `binlog_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binlog_pos: Option<u64>,
    /// MySQL/MariaDB executed GTID set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gtid_set: Option<String>,
    /// MySQL/MariaDB binlog event checksums enabled (CRC32); persisted so
    /// a resumed binlog stream started mid-file verifies checksums even
    /// without re-reading the format-description event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binlog_checksum: Option<bool>,
    /// MongoDB oplog timestamp (seconds component).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oplog_sec: Option<u32>,
    /// MongoDB oplog timestamp (increment component).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oplog_inc: Option<u32>,
    /// Redis replication id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repl_id: Option<String>,
    /// Redis replication stream offset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repl_offset: Option<u64>,
    /// SQL Server LSN text (`0000001A:000000B4:0001`) for the backup
    /// chain (`first_lsn` / `last_lsn` / `checkpoint_lsn`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsn_text: Option<String>,
    /// SQL Server `checkpoint_lsn` text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_lsn: Option<String>,
}

impl DbPosition {
    /// Human-readable single-line description.
    #[must_use]
    pub fn describe(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(lsn) = self.lsn {
            parts.push(format!("lsn={lsn:#x}"));
        }
        if let Some(tli) = self.timeline {
            parts.push(format!("timeline={tli}"));
        }
        if let Some(file) = &self.binlog_file {
            parts.push(format!("binlog={file}:{}", self.binlog_pos.unwrap_or(0)));
        }
        if let Some(gtid) = &self.gtid_set {
            if !gtid.is_empty() {
                parts.push(format!("gtid={gtid}"));
            }
        }
        if let (Some(sec), Some(inc)) = (self.oplog_sec, self.oplog_inc) {
            parts.push(format!("oplog={sec}.{inc}"));
        }
        if let Some(offset) = self.repl_offset {
            parts.push(format!("offset={offset}"));
        }
        if let Some(text) = &self.lsn_text {
            parts.push(format!("lsn={text}"));
        }
        if let Some(text) = &self.checkpoint_lsn {
            parts.push(format!("checkpoint_lsn={text}"));
        }
        if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join(" ")
        }
    }
}

/// One file recorded in a backup manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbFileRecord {
    /// Path relative to the snapshot root (`backups/<id>/...`).
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// One archived log segment (WAL / binlog / oplog / Redis stream /
/// SQL Server log backup).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbLogSegment {
    /// Monotonic sequence number per source (ordering key).
    pub seq: u64,
    /// File name under `logs/`.
    pub name: String,
    pub engine: DbEngine,
    pub bytes: u64,
    pub sha256: String,
    /// Backup record sequence that first archived this segment.
    pub backup_seq: u64,
    /// Vault snapshot sequence holding this segment's bytes.
    pub snapshot_seq: u64,
    pub created_ms: u64,
    /// First and last event wall-clock time covered by the segment.
    pub first_ms: u64,
    pub last_ms: u64,
    /// Engine position at the start and end of the segment.
    pub start: DbPosition,
    pub end: DbPosition,
    pub record_count: u64,
    /// Optional companion record-index file (`logs/<name>.records.jsonl`)
    /// used for exact record-level PITR selection (PostgreSQL WAL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<DbFileRecord>,
}

/// Manifest of one backup (embedded in state and also stored at
/// `backups/<id>/manifest.json` inside the snapshot).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbBackupManifest {
    pub version: u32,
    pub backup_id: String,
    pub source_id: String,
    pub engine: DbEngine,
    pub kind: DbBackupKind,
    pub created_ms: u64,
    /// Base backup this backup builds on (`None` for a base backup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_backup_id: Option<String>,
    /// Engine position at base capture start.
    pub base_position: DbPosition,
    /// Engine position at the end of this backup (checkpoint).
    pub position: DbPosition,
    /// Base files (empty for a log backup), paths relative to the
    /// snapshot root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<DbFileRecord>,
    /// Log segment names newly archived by this backup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segments: Vec<String>,
    /// Engine-specific metadata (WAL start LSN, SQL Server backup LSNs,
    /// MongoDB dump collection list, ...).
    #[serde(default)]
    pub meta: serde_json::Value,
}

/// One backup record in the source state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbBackupRecord {
    /// Monotonic sequence number (1-based).
    pub seq: u64,
    pub id: String,
    pub kind: DbBackupKind,
    pub created_ms: u64,
    /// Vault snapshot sequence holding this backup's files.
    pub snapshot_seq: u64,
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_backup_id: Option<String>,
    pub manifest: DbBackupManifest,
    /// Total base-file bytes + new segment bytes.
    pub bytes: u64,
}

impl DbBackupRecord {
    /// True when this record is an independently restorable base.
    #[must_use]
    pub fn is_base(&self) -> bool {
        self.kind.is_base()
    }
}

/// Per-source resumable backup state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbState {
    pub version: u32,
    pub id: String,
    pub engine: DbEngine,
    /// Next backup sequence number (starts at 1).
    pub next_backup_seq: u64,
    /// Next log segment sequence number (starts at 1).
    #[serde(default)]
    pub next_segment_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_schedule_ms: Option<u64>,
    /// Resume checkpoint for incremental log streaming.
    #[serde(default)]
    pub checkpoint: DbPosition,
    #[serde(default)]
    pub backups: Vec<DbBackupRecord>,
    #[serde(default)]
    pub segments: Vec<DbLogSegment>,
}

impl DbState {
    /// Fresh state for a source.
    #[must_use]
    pub fn new(id: &str, engine: DbEngine) -> Self {
        Self {
            version: DB_FORMAT_VERSION,
            id: id.to_string(),
            engine,
            next_backup_seq: 1,
            next_segment_seq: 1,
            last_backup_id: None,
            last_success_ms: None,
            last_schedule_ms: None,
            checkpoint: DbPosition::default(),
            backups: Vec::new(),
            segments: Vec::new(),
        }
    }

    /// Load `<source_dir>/state.json`; missing file yields fresh state.
    pub fn load(path: &Path, id: &str, engine: DbEngine) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::new(id, engine));
        }
        let text = fs::read_to_string(path).map_err(|error| {
            VaultError::Corrupt(format!("cannot read {}: {error}", path.display()))
        })?;
        let state: Self = serde_json::from_str(&text)
            .map_err(|error| VaultError::Corrupt(format!("invalid db state: {error}")))?;
        if state.version != DB_FORMAT_VERSION {
            return Err(VaultError::Corrupt(format!(
                "unsupported db state version {} (expected {DB_FORMAT_VERSION})",
                state.version
            )));
        }
        if state.id != id || state.engine != engine {
            return Err(VaultError::Corrupt(format!(
                "db state `{}` does not match source `{id}` ({engine})",
                state.id
            )));
        }
        Ok(state)
    }

    /// Persist atomically.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        crate::vault::atomic_write(path, text.as_bytes())
    }

    /// Latest base backup record.
    #[must_use]
    pub fn latest_base(&self) -> Option<&DbBackupRecord> {
        self.backups.iter().rev().find(|record| record.is_base())
    }

    /// Segments archived after `backup_seq`, in sequence order.
    #[must_use]
    pub fn segments_after(&self, backup_seq: u64) -> Vec<&DbLogSegment> {
        let mut out: Vec<&DbLogSegment> = self
            .segments
            .iter()
            .filter(|segment| segment.backup_seq > backup_seq)
            .collect();
        out.sort_by_key(|segment| segment.seq);
        out
    }
}

/// One appended audit record (`<vault>/db/<id>/audit.jsonl`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbAuditEntry {
    pub at_ms: u64,
    /// `backup`, `restore`, `pitr`, `verify`, or `schedule`.
    pub action: String,
    pub source: String,
    pub engine: DbEngine,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<DbBackupKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_seq: Option<u64>,
    pub bytes: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Append one audit record to `<source_dir>/audit.jsonl`.
pub fn append_audit(source_dir: &Path, entry: &DbAuditEntry) -> Result<()> {
    use std::io::Write as _;
    fs::create_dir_all(source_dir)?;
    let path = source_dir.join(DB_AUDIT_FILE);
    let mut line = serde_json::to_string(entry)?;
    line.push('\n');
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    file.write_all(line.as_bytes())?;
    file.sync_data().ok();
    Ok(())
}

/// Read the last `limit` audit entries (oldest first).
pub fn read_audit(source_dir: &Path, limit: usize) -> Result<Vec<DbAuditEntry>> {
    let path = source_dir.join(DB_AUDIT_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)
        .map_err(|error| VaultError::Corrupt(format!("cannot read {}: {error}", path.display())))?;
    let mut entries: Vec<DbAuditEntry> = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let entry: DbAuditEntry = serde_json::from_str(line)
            .map_err(|error| VaultError::Corrupt(format!("invalid audit log entry: {error}")))?;
        entries.push(entry);
    }
    if entries.len() > limit {
        entries.drain(0..entries.len() - limit);
    }
    Ok(entries)
}

/// Options for `db backup`.
#[derive(Clone, Debug, Default)]
pub struct DbBackupOptions {
    /// Backup kind (`Auto` = full when no base exists, else log).
    pub kind: DbBackupKind,
    /// Snapshot tag override (default `db:<id>`).
    pub tag: Option<String>,
    /// Estimate only: connect for metadata, print projected bytes/cost,
    /// write nothing.
    pub dry_run: bool,
    /// Bound the number of log records/events archived in this run
    /// (resumable streams; `None` = stream until the server pauses /
    /// snapshot point).
    pub max_log_records: Option<usize>,
}

/// Options for `db restore` and `db pitr`.
#[derive(Clone, Debug)]
pub struct DbRestoreOptions {
    /// Base backup id (`None` = latest base backup).
    pub backup: Option<String>,
    /// Destination directory for the restored artifacts.
    pub to: PathBuf,
    /// PITR target wall-clock time (unix milliseconds; inclusive).
    pub target_time_ms: Option<u64>,
    /// PITR target engine LSN (PostgreSQL physical WAL).
    pub target_lsn: Option<u64>,
    /// Overwrite existing files in `to`.
    pub overwrite: bool,
    /// Plan and verify only: select segments and compute the restore
    /// without writing to `to`.
    pub dry_run: bool,
}

impl Default for DbRestoreOptions {
    fn default() -> Self {
        Self {
            backup: None,
            to: PathBuf::new(),
            target_time_ms: None,
            target_lsn: None,
            overwrite: false,
            dry_run: false,
        }
    }
}

impl DbRestoreOptions {
    /// True when a point-in-time target is requested.
    #[must_use]
    pub fn is_pitr(&self) -> bool {
        self.target_time_ms.is_some() || self.target_lsn.is_some()
    }
}

/// Estimated cost of a projected backup (printed before paid work).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DbCostEstimate {
    /// Estimated base backup bytes (`None` when unknown/not requested).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_base_bytes: Option<u64>,
    /// Estimated new log bytes (`None` when unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_log_bytes: Option<u64>,
    /// Sum of known projections.
    pub projected_total_bytes: u64,
    /// Projected monthly storage cost in USD, when a price table is
    /// available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_cost_usd: Option<f64>,
    /// Where the price came from (`cost.json`, `indicative`, or
    /// `unavailable`).
    pub price_source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Result of `db backup`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DbBackupReport {
    pub source: String,
    pub engine: DbEngine,
    pub kind: Option<DbBackupKind>,
    pub backup_id: Option<String>,
    pub created_ms: u64,
    pub duration_ms: u64,
    /// Vault snapshot committed for this backup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_position: Option<DbPosition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<DbPosition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<DbFileRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub segments_added: Vec<DbLogSegment>,
    pub deduplicated_segments: u64,
    pub bytes_written: u64,
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_estimate: Option<DbCostEstimate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<DbRetentionReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<DbAuditEntry>,
}

/// What retention removed from the mirror after a backup.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbRetentionReport {
    pub removed_backups: Vec<String>,
    pub removed_segments: Vec<String>,
    pub removed_bytes: u64,
}

/// One file written by a restore/pitr.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbWrittenFile {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// One log segment included in a restore/pitr.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbSelectedSegment {
    pub name: String,
    pub seq: u64,
    pub sha256: String,
    pub first_ms: u64,
    pub last_ms: u64,
    pub record_count: u64,
    pub snapshot_seq: u64,
    pub start: DbPosition,
    pub end: DbPosition,
}

impl From<&DbLogSegment> for DbSelectedSegment {
    fn from(segment: &DbLogSegment) -> Self {
        Self {
            name: segment.name.clone(),
            seq: segment.seq,
            sha256: segment.sha256.clone(),
            first_ms: segment.first_ms,
            last_ms: segment.last_ms,
            record_count: segment.record_count,
            snapshot_seq: segment.snapshot_seq,
            start: segment.start.clone(),
            end: segment.end.clone(),
        }
    }
}

/// Result of `db restore` / `db pitr`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbRestoreReport {
    /// `restore` or `pitr`.
    pub mode: String,
    pub source: String,
    pub engine: DbEngine,
    pub base_backup: String,
    pub base_snapshot_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_lsn: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_position: Option<DbPosition>,
    #[serde(default)]
    pub segments: Vec<DbSelectedSegment>,
    #[serde(default)]
    pub files: Vec<DbWrittenFile>,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub meta: serde_json::Value,
    pub dry_run: bool,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// One corrupt/missing artifact found by `db verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbCorruptItem {
    /// `backup` or `segment`.
    pub kind: String,
    pub name: String,
    pub error: String,
}

/// Options for `db verify`.
#[derive(Clone, Debug)]
pub struct DbVerifyOptions {
    /// Also run a vault restore drill on the source's latest snapshot.
    pub drill: bool,
    /// Drill sample count.
    pub sample: usize,
    /// Drill selection seed.
    pub seed: u64,
}

impl Default for DbVerifyOptions {
    fn default() -> Self {
        Self {
            drill: false,
            sample: crate::drill::DEFAULT_DRILL_SAMPLE,
            seed: crate::drill::DEFAULT_DRILL_SEED,
        }
    }
}

/// Result of `db verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbVerifyReport {
    pub source: String,
    pub engine: DbEngine,
    pub ok: bool,
    pub backups_verified: usize,
    pub segments_verified: usize,
    pub files_verified: usize,
    pub bytes_verified: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub corrupted: Vec<DbCorruptItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drill: Option<crate::drill::DrillReport>,
}

/// Per-source status row for `db status` / `db list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbStatus {
    pub source: DbSource,
    pub state: DbState,
    pub mirror_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_schedule_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit_tail: Vec<DbAuditEntry>,
}

/// Result of `db list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbListReport {
    pub sources: Vec<DbStatus>,
    pub backups: Vec<DbBackupSummary>,
    pub segments: usize,
}

/// One backup row in `db list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbBackupSummary {
    pub source: String,
    pub id: String,
    pub seq: u64,
    pub kind: DbBackupKind,
    pub created_ms: u64,
    pub snapshot_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_backup_id: Option<String>,
    pub position: DbPosition,
    pub bytes: u64,
    pub files: usize,
    pub segments: usize,
}

/// Result of `db backup --due`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DbDueReport {
    pub reports: Vec<DbBackupReport>,
    pub failures: Vec<DbScheduleFailure>,
}

/// One scheduled backup failure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbScheduleFailure {
    pub source: String,
    pub error: String,
}

/// Backend for production calls (OS keychain).
fn system_backend() -> Arc<dyn KeychainBackend> {
    Arc::new(crate::credentials::SystemKeychain)
}

/// `db backup` (production keychain backend, wall clock).
pub fn backup(vault: &mut Vault, id: &str, options: &DbBackupOptions) -> Result<DbBackupReport> {
    backup_with(vault, id, options, system_backend(), now_ms())
}

/// `db backup` with an injected keychain backend and clock (tests).
#[allow(clippy::needless_pass_by_value, clippy::too_many_lines)]
pub fn backup_with(
    vault: &mut Vault,
    id: &str,
    options: &DbBackupOptions,
    backend: Arc<dyn KeychainBackend>,
    now_ms: u64,
) -> Result<DbBackupReport> {
    let config = DbConfig::load(vault.dir())?;
    let source = config.source(id).cloned().ok_or_else(|| {
        VaultError::Corrupt(format!(
            "db source `{id}` is not configured in db.json (run `limnium db add` first)"
        ))
    })?;
    source.validate()?;
    let dir = source_dir(vault.dir(), id);
    fs::create_dir_all(&dir)?;
    let state_path = dir.join(DB_STATE_FILE);
    let mut state = DbState::load(&state_path, id, source.engine)?;
    let mirror = source_mirror_dir(vault.dir(), id);
    fs::create_dir_all(&mirror)?;

    let has_base = state.latest_base().is_some();
    let kind = match options.kind {
        DbBackupKind::Auto => {
            if has_base {
                DbBackupKind::Log
            } else {
                DbBackupKind::Full
            }
        }
        other => other,
    };
    if kind == DbBackupKind::Differential && source.engine != DbEngine::SqlServer {
        return Err(VaultError::InvalidInput(format!(
            "differential backups are only supported for sqlserver (source `{id}` is {})",
            source.engine
        )));
    }
    if kind == DbBackupKind::Snapshot && source.engine == DbEngine::SqlServer {
        return Err(VaultError::InvalidInput(format!(
            "sqlserver source `{id}` supports full, differential, and log backups (not snapshot)"
        )));
    }
    if !kind.is_base() && state.latest_base().is_none() {
        return Err(VaultError::InvalidInput(format!(
            "db source `{id}` has no base backup yet: run `limnium db backup --id {id} --kind full` first"
        )));
    }
    if kind == DbBackupKind::Differential && source.engine == DbEngine::SqlServer {
        let has_full = state
            .backups
            .iter()
            .any(|record| record.kind == DbBackupKind::Full);
        if !has_full {
            return Err(VaultError::InvalidInput(format!(
                "sqlserver source `{id}` needs a full backup before a differential backup"
            )));
        }
    }

    let started = Instant::now();
    let backup_id = format!("b{:06}", state.next_backup_seq);
    let latest_base_id = state.latest_base().map(|record| record.id.clone());

    if options.dry_run {
        let cx = BackupCtx {
            source: &source,
            backend: backend.as_ref(),
            kind,
            previous: &state,
            now_ms,
            max_log_records: options.max_log_records,
            backup_id: backup_id.clone(),
            vault,
        };
        let estimate = estimate_engine(&cx)?;
        let cost = estimate_cost(vault.dir(), &state, &source, kind, &estimate);
        return Ok(DbBackupReport {
            source: source.id.clone(),
            engine: source.engine,
            kind: Some(kind),
            backup_id: Some(backup_id),
            created_ms: now_ms,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            snapshot: None,
            base_position: None,
            position: Some(estimate.position),
            files: Vec::new(),
            segments_added: Vec::new(),
            deduplicated_segments: 0,
            bytes_written: 0,
            dry_run: true,
            cost_estimate: Some(cost),
            notes: estimate.notes,
            retention: None,
            audit: None,
        });
    }

    let mut cx = BackupCtx {
        source: &source,
        backend: backend.as_ref(),
        kind,
        previous: &state,
        now_ms,
        max_log_records: options.max_log_records,
        backup_id: backup_id.clone(),
        vault,
    };
    let artifact = backup_engine(&mut cx)?;

    // Write base files into the mirror.
    let mut manifest_files: Vec<DbFileRecord> = Vec::new();
    let mut bytes_written: u64 = 0;
    for file in &artifact.base_files {
        let rel = format!("backups/{backup_id}/{}", file.name);
        let sha = wire::sha256_hex(&file.bytes);
        write_mirror_file(&mirror, &rel, &file.bytes)?;
        let bytes = file.bytes.len() as u64;
        bytes_written = bytes_written.saturating_add(bytes);
        manifest_files.push(DbFileRecord {
            path: rel,
            bytes,
            sha256: sha,
        });
    }

    // Archive log segments (deduplicated by name + SHA-256; a partial
    // WAL segment re-emitted as an extension of archived bytes replaces
    // the segment in place).
    let mut new_segments: Vec<DbLogSegment> = Vec::new();
    let mut updated_segments: Vec<DbLogSegment> = Vec::new();
    let mut deduplicated_segments: u64 = 0;
    for segment in artifact.segments {
        let sha = wire::sha256_hex(&segment.bytes);
        if let Some(existing) = state.segments.iter().find(|item| item.name == segment.name) {
            if existing.sha256 == sha {
                deduplicated_segments = deduplicated_segments.saturating_add(1);
                continue;
            }
            // A partial WAL segment may be extended on a later resumable
            // run: the archived bytes must be a prefix of the new segment.
            let old_bytes = {
                let mut buf = Vec::new();
                vault.cat(
                    existing.snapshot_seq,
                    &format!("logs/{}", segment.name),
                    &mut buf,
                )?;
                buf
            };
            if !segment.bytes.starts_with(&old_bytes) {
                return Err(VaultError::Corrupt(format!(
                    "db source `{id}`: segment `{}` re-emitted with different, non-extension content (sha256 {} != {})",
                    segment.name, sha, existing.sha256
                )));
            }
            let rel = format!("logs/{}", segment.name);
            write_mirror_file(&mirror, &rel, &segment.bytes)?;
            bytes_written = bytes_written.saturating_add(segment.bytes.len() as u64);
            let mut updated = existing.clone();
            updated.bytes = segment.bytes.len() as u64;
            updated.sha256 = sha;
            updated.backup_seq = state.next_backup_seq;
            updated.snapshot_seq = 0;
            updated.created_ms = now_ms;
            updated.first_ms = segment.first_ms;
            updated.last_ms = segment.last_ms;
            updated.start = segment.start;
            updated.end = segment.end;
            updated.record_count = segment.record_count;
            updated.index =
                write_segment_index(&mirror, segment.index.as_ref(), &mut bytes_written)?;
            updated_segments.push(updated);
            continue;
        }
        let rel = format!("logs/{}", segment.name);
        write_mirror_file(&mirror, &rel, &segment.bytes)?;
        let bytes = segment.bytes.len() as u64;
        bytes_written = bytes_written.saturating_add(bytes);
        let index_record =
            write_segment_index(&mirror, segment.index.as_ref(), &mut bytes_written)?;
        new_segments.push(DbLogSegment {
            seq: state.next_segment_seq,
            name: segment.name,
            engine: source.engine,
            bytes,
            sha256: sha,
            backup_seq: state.next_backup_seq,
            snapshot_seq: 0,
            created_ms: now_ms,
            first_ms: segment.first_ms,
            last_ms: segment.last_ms,
            start: segment.start,
            end: segment.end,
            record_count: segment.record_count,
            index: index_record,
        });
        state.next_segment_seq = state.next_segment_seq.saturating_add(1);
    }

    let base_backup_id = if kind.is_base() {
        Some(backup_id.clone())
    } else {
        latest_base_id
    };
    let manifest = DbBackupManifest {
        version: DB_FORMAT_VERSION,
        backup_id: backup_id.clone(),
        source_id: source.id.clone(),
        engine: source.engine,
        kind,
        created_ms: now_ms,
        base_backup_id: base_backup_id.clone(),
        base_position: artifact.base_position.clone(),
        position: artifact.end_position.clone(),
        files: manifest_files.clone(),
        segments: new_segments
            .iter()
            .chain(updated_segments.iter())
            .map(|segment| segment.name.clone())
            .collect(),
        meta: artifact.meta.clone(),
    };
    let manifest_bytes = {
        let mut text = serde_json::to_string_pretty(&manifest)?;
        text.push('\n');
        text.into_bytes()
    };
    write_mirror_file(
        &mirror,
        &format!("backups/{backup_id}/manifest.json"),
        &manifest_bytes,
    )?;

    // Self-describing index inside the snapshot mirror.
    let mut preview_backups = state.backups.clone();
    let record = DbBackupRecord {
        seq: state.next_backup_seq,
        id: backup_id.clone(),
        kind,
        created_ms: now_ms,
        snapshot_seq: 0,
        tag: options
            .tag
            .clone()
            .unwrap_or_else(|| format!("{DB_TAG_PREFIX}{id}")),
        base_backup_id,
        manifest,
        bytes: manifest_files.iter().map(|f| f.bytes).sum::<u64>()
            + new_segments.iter().map(|s| s.bytes).sum::<u64>(),
    };
    preview_backups.push(record.clone());
    let mut preview_segments = state.segments.clone();
    for updated in &updated_segments {
        if let Some(slot) = preview_segments
            .iter_mut()
            .find(|item| item.name == updated.name)
        {
            *slot = updated.clone();
        }
    }
    preview_segments.extend(new_segments.iter().cloned());
    let index_bytes = db_index_json(
        id,
        source.engine,
        now_ms,
        &preview_backups,
        &preview_segments,
    )?;
    write_mirror_file(&mirror, "index.json", &index_bytes)?;

    // Commit as an ordinary flat vault snapshot.
    let tag = record.tag.clone();
    let snapshot = vault.snapshot(&mirror, &tag, &SnapshotOptions::default())?;
    let seq = snapshot.seq;

    let mut record = record;
    record.snapshot_seq = seq;
    for segment in &mut new_segments {
        segment.snapshot_seq = seq;
    }
    for updated in &mut updated_segments {
        updated.snapshot_seq = seq;
        if let Some(slot) = state
            .segments
            .iter_mut()
            .find(|item| item.name == updated.name)
        {
            *slot = updated.clone();
        }
    }

    state.backups.push(record.clone());
    state.segments.extend(new_segments.iter().cloned());
    state.checkpoint = artifact.end_position.clone();
    state.last_backup_id = Some(backup_id.clone());
    state.last_success_ms = Some(now_ms);
    state.next_backup_seq = state.next_backup_seq.saturating_add(1);

    let mut notes = artifact.notes;
    let retention = apply_retention(&mirror, &mut state, &source.retention, now_ms)?;
    for note in &retention.check_notes {
        notes.push(note.clone());
    }
    state.save(&state_path)?;

    let mut all_report_segments: Vec<DbLogSegment> = new_segments.clone();
    all_report_segments.extend(updated_segments.iter().cloned());
    let audit = DbAuditEntry {
        at_ms: now_ms,
        action: "backup".to_string(),
        source: source.id.clone(),
        engine: source.engine,
        backup_id: Some(backup_id.clone()),
        kind: Some(kind),
        snapshot_seq: Some(seq),
        bytes: record.bytes,
        ok: true,
        sha256: Some(artifact_digest(&manifest_files, &all_report_segments)),
        detail: format!(
            "{} base file(s), {} new segment(s), {} deduplicated, retention removed {} backup(s)/{} segment(s)",
            manifest_files.len(),
            all_report_segments.len(),
            deduplicated_segments,
            retention.report.removed_backups.len(),
            retention.report.removed_segments.len()
        ),
    };
    append_audit(&dir, &audit)?;

    Ok(DbBackupReport {
        source: source.id.clone(),
        engine: source.engine,
        kind: Some(kind),
        backup_id: Some(backup_id),
        created_ms: now_ms,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        snapshot: Some(snapshot),
        base_position: Some(artifact.base_position),
        position: Some(artifact.end_position),
        files: manifest_files,
        segments_added: all_report_segments,
        deduplicated_segments,
        bytes_written,
        dry_run: false,
        cost_estimate: None,
        notes,
        retention: Some(retention.report),
        audit: Some(audit),
    })
}

fn artifact_digest(files: &[DbFileRecord], segments: &[DbLogSegment]) -> String {
    let mut data = String::new();
    for file in files {
        let _ = writeln!(data, "{}:{}", file.path, file.sha256);
    }
    for segment in segments {
        let _ = writeln!(data, "{}:{}", segment.name, segment.sha256);
    }
    wire::sha256_hex(data.as_bytes())
}

fn db_index_json(
    id: &str,
    engine: DbEngine,
    updated_ms: u64,
    backups: &[DbBackupRecord],
    segments: &[DbLogSegment],
) -> Result<Vec<u8>> {
    let value = serde_json::json!({
        "version": DB_FORMAT_VERSION,
        "source_id": id,
        "engine": engine,
        "updated_ms": updated_ms,
        "backups": backups,
        "segments": segments,
    });
    let mut text = serde_json::to_string_pretty(&value)?;
    text.push('\n');
    Ok(text.into_bytes())
}

/// Write one file under the mirror root, creating parent directories.
fn write_mirror_file(mirror: &Path, rel: &str, bytes: &[u8]) -> Result<()> {
    if rel.contains("..") || rel.starts_with('/') {
        return Err(VaultError::Corrupt(format!(
            "refusing unsafe db mirror path `{rel}`"
        )));
    }
    let path = mirror.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, bytes)?;
    Ok(())
}

/// Write a segment's companion index file (if any) under `logs/` and
/// return its file record.
fn write_segment_index(
    mirror: &Path,
    index: Option<&EngineFile>,
    bytes_written: &mut u64,
) -> Result<Option<DbFileRecord>> {
    let Some(index) = index else {
        return Ok(None);
    };
    let index_rel = format!("logs/{}", index.name);
    let index_sha = wire::sha256_hex(&index.bytes);
    write_mirror_file(mirror, &index_rel, &index.bytes)?;
    *bytes_written = bytes_written.saturating_add(index.bytes.len() as u64);
    Ok(Some(DbFileRecord {
        path: index_rel,
        bytes: index.bytes.len() as u64,
        sha256: index_sha,
    }))
}

/// Remove mirror files for retained-out backups/segments.
struct RetentionOutcome {
    report: DbRetentionReport,
    check_notes: Vec<String>,
}

fn apply_retention(
    mirror: &Path,
    state: &mut DbState,
    retention: &DbRetention,
    now_ms: u64,
) -> Result<RetentionOutcome> {
    let mut report = DbRetentionReport::default();
    // Base backups.
    let base_seqs: Vec<u64> = state
        .backups
        .iter()
        .filter(|record| record.is_base())
        .map(|record| record.seq)
        .collect();
    if base_seqs.len() > retention.keep_base {
        let remove_count = base_seqs.len() - retention.keep_base;
        let remove_set: BTreeSet<u64> = base_seqs[..remove_count].iter().copied().collect();
        let mut removed_records: Vec<DbBackupRecord> = Vec::new();
        let mut kept: Vec<DbBackupRecord> = Vec::new();
        for record in state.backups.drain(..) {
            if remove_set.contains(&record.seq) {
                removed_records.push(record);
            } else {
                kept.push(record);
            }
        }
        state.backups = kept;
        for record in removed_records {
            for file in &record.manifest.files {
                let path = mirror.join(&file.path);
                if path.exists() {
                    let len = fs::metadata(&path).map_or(0, |m| m.len());
                    fs::remove_file(&path)?;
                    report.removed_bytes = report.removed_bytes.saturating_add(len);
                }
            }
            let dir = mirror.join("backups").join(&record.id);
            if dir.exists() {
                let _ = fs::remove_dir_all(&dir);
            }
            report.removed_backups.push(record.id);
        }
    }
    // Log segments: keep newest `keep_logs`, and drop segments older
    // than `keep_log_days` when enabled.
    let cutoff_ms = if retention.keep_log_days == 0 {
        None
    } else {
        Some(now_ms.saturating_sub(retention.keep_log_days.saturating_mul(86_400_000)))
    };
    let mut ordered: Vec<DbLogSegment> = state.segments.clone();
    ordered.sort_by_key(|segment| segment.seq);
    let max_by_count = retention.keep_logs;
    let mut remove_names: BTreeSet<String> = BTreeSet::new();
    if ordered.len() > max_by_count {
        for segment in &ordered[..ordered.len() - max_by_count] {
            remove_names.insert(segment.name.clone());
        }
    }
    if let Some(cutoff) = cutoff_ms {
        for segment in &ordered {
            if segment.last_ms < cutoff {
                remove_names.insert(segment.name.clone());
            }
        }
    }
    if !remove_names.is_empty() {
        state.segments.retain(|segment| {
            if remove_names.contains(&segment.name) {
                report.removed_segments.push(segment.name.clone());
                let path = mirror.join("logs").join(&segment.name);
                if path.exists() {
                    let len = fs::metadata(&path).map_or(0, |m| m.len());
                    let _ = fs::remove_file(&path);
                    report.removed_bytes = report.removed_bytes.saturating_add(len);
                }
                false
            } else {
                true
            }
        });
    }
    let mut notes = Vec::new();
    if !report.removed_backups.is_empty() || !report.removed_segments.is_empty() {
        notes.push(format!(
            "retention removed {} base backup(s) and {} log segment(s) from the mirror (older vault snapshots remain until `limnium prune`)",
            report.removed_backups.len(),
            report.removed_segments.len()
        ));
    }
    Ok(RetentionOutcome {
        report,
        check_notes: notes,
    })
}

/// `db list` (no vault lock needed: reads `db.json` and per-source
/// state files).
pub fn list(vault_dir: &Path, id: Option<&str>) -> Result<DbListReport> {
    let config = DbConfig::load(vault_dir)?;
    let sources: Vec<&DbSource> = match id {
        Some(id) => vec![config.source(id).ok_or_else(|| {
            VaultError::Corrupt(format!("db source `{id}` is not configured in db.json"))
        })?],
        None => config.sources.iter().collect(),
    };
    let mut statuses = Vec::new();
    let mut backups = Vec::new();
    let mut segment_total = 0usize;
    for source in sources {
        let dir = source_dir(vault_dir, &source.id);
        let state = DbState::load(&dir.join(DB_STATE_FILE), &source.id, source.engine)?;
        let last_ms = state.last_schedule_ms.or(state.last_success_ms);
        let next_schedule_ms = match (source.schedule_secs, last_ms) {
            (Some(secs), Some(last)) => Some(last.saturating_add(secs.saturating_mul(1000))),
            _ => None,
        };
        for record in &state.backups {
            backups.push(DbBackupSummary {
                source: source.id.clone(),
                id: record.id.clone(),
                seq: record.seq,
                kind: record.kind,
                created_ms: record.created_ms,
                snapshot_seq: record.snapshot_seq,
                base_backup_id: record.base_backup_id.clone(),
                position: record.manifest.position.clone(),
                bytes: record.bytes,
                files: record.manifest.files.len(),
                segments: record.manifest.segments.len(),
            });
        }
        segment_total += state.segments.len();
        let audit_tail = read_audit(&dir, 10).unwrap_or_default();
        statuses.push(DbStatus {
            source: source.clone(),
            state,
            mirror_dir: source_mirror_dir(vault_dir, &source.id)
                .to_string_lossy()
                .to_string(),
            next_schedule_ms,
            audit_tail,
        });
    }
    Ok(DbListReport {
        sources: statuses,
        backups,
        segments: segment_total,
    })
}

/// `db restore` (production keychain backend, wall clock).
pub fn restore(vault: &mut Vault, id: &str, options: &DbRestoreOptions) -> Result<DbRestoreReport> {
    restore_with(vault, id, options, system_backend(), now_ms())
}

/// `db pitr` — point-in-time restore to `target_time_ms` (or
/// `target_lsn`); requires a target.
pub fn pitr(vault: &mut Vault, id: &str, options: &DbRestoreOptions) -> Result<DbRestoreReport> {
    if !options.is_pitr() {
        return Err(VaultError::InvalidInput(
            "pitr requires --target-time <RFC3339|unix-ms> or --target-lsn <lsn>".to_string(),
        ));
    }
    restore_with(vault, id, options, system_backend(), now_ms())
}

/// `db restore`/`db pitr` with injected backend and clock.
#[allow(clippy::too_many_lines)]
#[allow(clippy::needless_pass_by_value)]
pub fn restore_with(
    vault: &mut Vault,
    id: &str,
    options: &DbRestoreOptions,
    backend: Arc<dyn KeychainBackend>,
    now_ms: u64,
) -> Result<DbRestoreReport> {
    let _ = &backend;
    let config = DbConfig::load(vault.dir())?;
    let source = config.source(id).cloned().ok_or_else(|| {
        VaultError::Corrupt(format!(
            "db source `{id}` is not configured in db.json (run `limnium db add` first)"
        ))
    })?;
    let dir = source_dir(vault.dir(), id);
    let state = DbState::load(&dir.join(DB_STATE_FILE), id, source.engine)?;
    let started = Instant::now();
    let base = match &options.backup {
        Some(backup_id) => {
            let record = state
                .backups
                .iter()
                .find(|record| &record.id == backup_id)
                .ok_or_else(|| {
                    VaultError::Corrupt(format!("db source `{id}`: backup `{backup_id}` not found"))
                })?;
            if !record.is_base() {
                return Err(VaultError::InvalidInput(format!(
                    "backup `{backup_id}` is a {} backup, not a restorable base backup",
                    record.kind.as_str()
                )));
            }
            record.clone()
        }
        None => state
            .latest_base()
            .cloned()
            .ok_or_else(|| {
                VaultError::InvalidInput(format!(
                    "db source `{id}` has no base backup to restore (run `limnium db backup --id {id} --kind full`)"
                ))
            })?,
    };

    if let Some(target) = options.target_time_ms {
        if target < base.created_ms {
            return Err(VaultError::InvalidInput(format!(
                "PITR target {target} predates base backup `{}` ({})",
                base.id, base.created_ms
            )));
        }
    }
    let pitr = options.is_pitr();
    let segment_refs = state
        .segments_after(base.seq)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();

    // Dry-run restores into a private scratch directory so selection,
    // checksum verification, and engine output hashing all run, then
    // discards it without touching `to`.
    let dry_run = options.dry_run;
    let scratch = if dry_run {
        Some(ScratchDir::create(vault.dir(), id)?)
    } else {
        None
    };
    let dest = scratch
        .as_ref()
        .map_or(options.to.as_path(), |dir| dir.path());
    if dry_run {
        fs::create_dir_all(dest)?;
    } else {
        if options.to.as_os_str().is_empty() {
            return Err(VaultError::InvalidInput(
                "restore destination `--to <dir>` is required".to_string(),
            ));
        }
        fs::create_dir_all(dest)?;
        if !options.overwrite && !dir_is_empty(dest)? {
            return Err(VaultError::InvalidInput(format!(
                "restore destination {} is not empty (pass --overwrite)",
                dest.display()
            )));
        }
    }

    let mut ctx = RestoreCtx {
        source: &source,
        base: &base,
        segments: &segment_refs,
        target_time_ms: options.target_time_ms,
        target_lsn: options.target_lsn,
        to: dest,
        overwrite: options.overwrite || dry_run,
        vault,
    };
    let outcome = restore_engine(&mut ctx)?;
    let used: BTreeSet<&str> = outcome.used_segments.iter().map(String::as_str).collect();
    let selected: Vec<DbSelectedSegment> = segment_refs
        .iter()
        .filter(|segment| used.contains(segment.name.as_str()))
        .map(DbSelectedSegment::from)
        .collect();

    let mode = if pitr { "pitr" } else { "restore" };
    let mut report = DbRestoreReport {
        mode: mode.to_string(),
        source: source.id.clone(),
        engine: source.engine,
        base_backup: base.id.clone(),
        base_snapshot_seq: base.snapshot_seq,
        target_time_ms: options.target_time_ms,
        target_lsn: options.target_lsn,
        target_position: Some(outcome.target_position),
        segments: selected,
        files: outcome.files,
        meta: outcome.meta,
        dry_run,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        notes: outcome.notes,
    };
    if !dry_run {
        let plan_path = dest.join("restore.json");
        let mut text = serde_json::to_string_pretty(&report)?;
        text.push('\n');
        fs::write(&plan_path, text.as_bytes())?;
        report.files.push(DbWrittenFile {
            path: "restore.json".to_string(),
            bytes: text.len() as u64,
            sha256: wire::sha256_hex(text.as_bytes()),
        });
        let audit = DbAuditEntry {
            at_ms: now_ms,
            action: mode.to_string(),
            source: source.id.clone(),
            engine: source.engine,
            backup_id: Some(base.id.clone()),
            kind: None,
            snapshot_seq: Some(base.snapshot_seq),
            bytes: report.files.iter().map(|file| file.bytes).sum(),
            ok: true,
            sha256: None,
            detail: format!(
                "{} segment(s) selected, {} file(s) written to {}",
                report.segments.len(),
                report.files.len(),
                dest.display()
            ),
        };
        append_audit(&dir, &audit)?;
    }
    drop(scratch);
    Ok(report)
}

fn dir_is_empty(path: &Path) -> Result<bool> {
    let mut entries = fs::read_dir(path)?;
    Ok(entries.next().is_none())
}

/// Private scratch directory removed on drop.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn create(_vault_dir: &Path, id: &str) -> Result<Self> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nonce = wire::hex(&wire::random_bytes(6)?);
        let base = std::env::temp_dir();
        let path = base.join(format!(
            "limnium-db-dryrun-{id}-{}-{n}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `db verify`: re-read every archived base file and log segment from
/// the vault snapshots and check its SHA-256, optionally followed by a
/// vault restore drill on the source's latest snapshot.
pub fn verify(vault: &mut Vault, id: &str, options: &DbVerifyOptions) -> Result<DbVerifyReport> {
    let config = DbConfig::load(vault.dir())?;
    let source = config.source(id).cloned().ok_or_else(|| {
        VaultError::Corrupt(format!(
            "db source `{id}` is not configured in db.json (run `limnium db add` first)"
        ))
    })?;
    let dir = source_dir(vault.dir(), id);
    let state = DbState::load(&dir.join(DB_STATE_FILE), id, source.engine)?;
    let mut report = DbVerifyReport {
        source: source.id.clone(),
        engine: source.engine,
        ok: true,
        backups_verified: 0,
        segments_verified: 0,
        files_verified: 0,
        bytes_verified: 0,
        corrupted: Vec::new(),
        drill: None,
    };
    for record in &state.backups {
        let mut record_ok = true;
        for file in &record.manifest.files {
            match read_snapshot_file(
                vault,
                record.snapshot_seq,
                &file.path,
                Some(file.sha256.as_str()),
            ) {
                Ok(bytes) => {
                    report.files_verified += 1;
                    report.bytes_verified =
                        report.bytes_verified.saturating_add(bytes.len() as u64);
                }
                Err(error) => {
                    record_ok = false;
                    report.corrupted.push(DbCorruptItem {
                        kind: "backup".to_string(),
                        name: format!("{}:{}", record.id, file.path),
                        error: error.to_string(),
                    });
                }
            }
        }
        if record_ok {
            report.backups_verified += 1;
        }
    }
    for segment in &state.segments {
        match read_snapshot_file(
            vault,
            segment.snapshot_seq,
            &format!("logs/{}", segment.name),
            Some(segment.sha256.as_str()),
        ) {
            Ok(bytes) => {
                report.segments_verified += 1;
                report.bytes_verified = report.bytes_verified.saturating_add(bytes.len() as u64);
            }
            Err(error) => {
                report.corrupted.push(DbCorruptItem {
                    kind: "segment".to_string(),
                    name: segment.name.clone(),
                    error: error.to_string(),
                });
            }
        }
    }
    if options.drill {
        let latest = state
            .backups
            .iter()
            .max_by_key(|record| record.snapshot_seq)
            .map(|record| record.snapshot_seq);
        match latest {
            Some(seq) => {
                let drill = crate::drill::run_drill(
                    vault,
                    &crate::drill::DrillOptions {
                        seq: Some(seq),
                        seed: options.seed,
                        sample_count: options.sample,
                        ..crate::drill::DrillOptions::default()
                    },
                )?;
                if !drill.passed {
                    report.ok = false;
                }
                report.drill = Some(drill);
            }
            None => {
                report.corrupted.push(DbCorruptItem {
                    kind: "drill".to_string(),
                    name: id.to_string(),
                    error: "no db snapshot to drill".to_string(),
                });
            }
        }
    }
    report.ok = report.ok && report.corrupted.is_empty();
    Ok(report)
}

/// Back up every source whose `schedule_secs` cadence is due at `now_ms`
/// (used by `db backup --due` and the daemon schedule loop).
#[allow(clippy::needless_pass_by_value)]
pub fn backup_due(
    vault: &mut Vault,
    now_ms: u64,
    backend: Arc<dyn KeychainBackend>,
) -> Result<DbDueReport> {
    let config = DbConfig::load(vault.dir())?;
    let mut report = DbDueReport::default();
    for source in &config.sources {
        let Some(secs) = source.schedule_secs else {
            continue;
        };
        let dir = source_dir(vault.dir(), &source.id);
        let state = DbState::load(&dir.join(DB_STATE_FILE), &source.id, source.engine)?;
        let last = state.last_schedule_ms.or(state.last_success_ms);
        let due = match last {
            Some(last_ms) => last_ms.saturating_add(secs.saturating_mul(1000)) <= now_ms,
            None => true,
        };
        if !due {
            continue;
        }
        match backup_with(
            vault,
            &source.id,
            &DbBackupOptions::default(),
            Arc::clone(&backend),
            now_ms,
        ) {
            Ok(entry) => {
                let mut state = DbState::load(&dir.join(DB_STATE_FILE), &source.id, source.engine)?;
                state.last_schedule_ms = Some(now_ms);
                state.save(&dir.join(DB_STATE_FILE))?;
                report.reports.push(entry);
            }
            Err(error) => report.failures.push(DbScheduleFailure {
                source: source.id.clone(),
                error: error.to_string(),
            }),
        }
    }
    Ok(report)
}

/// Read one file from a vault snapshot and verify its SHA-256 when
/// expected.
pub(crate) fn read_snapshot_file(
    vault: &mut Vault,
    snapshot_seq: u64,
    path: &str,
    expected_sha256: Option<&str>,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    vault.cat(snapshot_seq, path, &mut out).map_err(|error| {
        VaultError::Corrupt(format!(
            "db artifact `{path}` missing/unreadable in snapshot {snapshot_seq}: {error}"
        ))
    })?;
    if let Some(expected) = expected_sha256 {
        let actual = wire::sha256_hex(&out);
        if actual != expected {
            return Err(VaultError::Corrupt(format!(
                "db artifact `{path}` checksum mismatch: expected {expected}, got {actual}"
            )));
        }
    }
    Ok(out)
}

/// Estimate the cost of a projected backup.
fn estimate_cost(
    vault_dir: &Path,
    state: &DbState,
    _source: &DbSource,
    kind: DbBackupKind,
    estimate: &EngineEstimate,
) -> DbCostEstimate {
    let mut notes = estimate.notes.clone();
    let base_bytes = if kind.is_base() {
        estimate.base_bytes_hint.or_else(|| {
            state
                .backups
                .iter()
                .rev()
                .find(|record| record.is_base() && record.kind == kind)
                .map(|record| record.manifest.files.iter().map(|f| f.bytes).sum())
        })
    } else {
        Some(0)
    };
    let segment_sizes: Vec<u64> = state.segments.iter().map(|s| s.bytes).collect();
    let log_bytes = if kind.is_base() {
        Some(0)
    } else {
        estimate.log_bytes_hint.or_else(|| {
            if segment_sizes.is_empty() {
                None
            } else {
                Some(segment_sizes.iter().sum::<u64>() / segment_sizes.len() as u64)
            }
        })
    };
    if kind.is_base() && base_bytes.is_none() {
        notes.push("first base backup size is not known until it runs".to_string());
    }
    if !kind.is_base() && log_bytes.is_none() {
        notes.push("no prior log segment history to project new log bytes".to_string());
    }
    let total = base_bytes
        .unwrap_or(0)
        .saturating_add(log_bytes.unwrap_or(0));
    let cost_config = vault_dir.join(crate::cost::CONFIG_FILE);
    let (monthly, price_source) = if cost_config.exists() {
        match crate::cost::CostConfig::load(vault_dir) {
            Ok(config) => {
                let book = config.price_book();
                let provider = config.provider_for(crate::cost::StorageClass::Hot);
                let line = book
                    .provider(provider)
                    .map(|pricing| pricing.line(total, 0, 0, 1).storage_usd);
                match line {
                    Some(usd) => (Some(usd), "cost.json".to_string()),
                    None => (None, "unavailable".to_string()),
                }
            }
            Err(_) => (None, "unavailable".to_string()),
        }
    } else {
        let table = crate::cost::PriceTable::indicative();
        let usd = table.monthly_storage_usd(crate::tierpolicy::TierClass::Hot, total);
        (Some(usd), "indicative".to_string())
    };
    DbCostEstimate {
        projected_base_bytes: base_bytes,
        projected_log_bytes: log_bytes,
        projected_total_bytes: total,
        monthly_cost_usd: monthly,
        price_source,
        notes,
    }
}

// ---------------------------------------------------------------------------
// Engine dispatch
// ---------------------------------------------------------------------------

/// One base file produced by an engine backup implementation.
pub(crate) struct EngineFile {
    /// File name relative to `backups/<backup_id>/`.
    pub name: String,
    pub bytes: Vec<u8>,
}

/// One log segment produced by an engine backup implementation.
pub(crate) struct EngineSegment {
    /// File name under `logs/`.
    pub name: String,
    pub bytes: Vec<u8>,
    pub start: DbPosition,
    pub end: DbPosition,
    pub first_ms: u64,
    pub last_ms: u64,
    pub record_count: u64,
    /// Optional companion index file written under `logs/` alongside the
    /// segment (e.g. PostgreSQL WAL record index).
    pub index: Option<EngineFile>,
}

/// Engine backup output.
pub(crate) struct EngineBackup {
    pub base_files: Vec<EngineFile>,
    pub base_position: DbPosition,
    pub end_position: DbPosition,
    pub segments: Vec<EngineSegment>,
    pub meta: serde_json::Value,
    pub notes: Vec<String>,
}

/// Engine dry-run metadata.
pub(crate) struct EngineEstimate {
    pub position: DbPosition,
    pub base_bytes_hint: Option<u64>,
    pub log_bytes_hint: Option<u64>,
    pub notes: Vec<String>,
}

/// Context for an engine backup.
pub(crate) struct BackupCtx<'a> {
    pub source: &'a DbSource,
    pub backend: &'a dyn KeychainBackend,
    pub kind: DbBackupKind,
    pub previous: &'a DbState,
    pub now_ms: u64,
    pub max_log_records: Option<usize>,
    pub backup_id: String,
    /// Vault handle for reading archived segment bytes when extending a
    /// partially archived log segment (e.g. resumable PostgreSQL WAL).
    pub vault: &'a mut Vault,
}

/// Context for an engine restore/pitr.
pub(crate) struct RestoreCtx<'a> {
    pub source: &'a DbSource,
    pub base: &'a DbBackupRecord,
    pub segments: &'a [DbLogSegment],
    pub target_time_ms: Option<u64>,
    pub target_lsn: Option<u64>,
    pub to: &'a Path,
    pub overwrite: bool,
    pub vault: &'a mut Vault,
}

/// Engine restore output.
pub(crate) struct EngineRestore {
    pub files: Vec<DbWrittenFile>,
    pub used_segments: Vec<String>,
    pub target_position: DbPosition,
    pub meta: serde_json::Value,
    pub notes: Vec<String>,
}

/// Join a destination directory and a relative path for display in
/// generated restore scripts (chooses `\` when the base path does).
pub(crate) fn join_display(base: &Path, rel: &str) -> String {
    let text = base.to_string_lossy();
    let sep = if text.contains('\\') { "\\" } else { "/" };
    let rel = rel.replace('/', sep);
    format!("{}{}{}", text.trim_end_matches(['/', '\\']), sep, rel)
}

/// Write one output file under the restore destination.
pub(crate) fn write_out(
    to: &Path,
    rel: &str,
    bytes: &[u8],
    overwrite: bool,
) -> Result<DbWrittenFile> {
    if rel.contains("..") || rel.starts_with('/') {
        return Err(VaultError::Corrupt(format!(
            "refusing unsafe restore path `{rel}`"
        )));
    }
    let path = to.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.exists() && !overwrite {
        return Err(VaultError::InvalidInput(format!(
            "restore output {} already exists (pass --overwrite)",
            path.display()
        )));
    }
    fs::write(&path, bytes)?;
    Ok(DbWrittenFile {
        path: rel.to_string(),
        bytes: bytes.len() as u64,
        sha256: wire::sha256_hex(bytes),
    })
}

/// Read a base file from the vault using the backup record's snapshot.
#[allow(dead_code)]
pub(crate) fn read_base_file(
    vault: &mut Vault,
    base: &DbBackupRecord,
    rel_under_backup: &str,
) -> Result<Vec<u8>> {
    let path = format!("backups/{}/{}", base.id, rel_under_backup);
    let expected = base
        .manifest
        .files
        .iter()
        .find(|file| file.path == path)
        .map(|file| file.sha256.as_str());
    read_snapshot_file(vault, base.snapshot_seq, &path, expected)
}

/// Read a log segment's bytes from its vault snapshot and verify SHA-256.
pub(crate) fn read_segment(vault: &mut Vault, segment: &DbLogSegment) -> Result<Vec<u8>> {
    read_snapshot_file(
        vault,
        segment.snapshot_seq,
        &format!("logs/{}", segment.name),
        Some(segment.sha256.as_str()),
    )
}

fn backup_engine(cx: &mut BackupCtx<'_>) -> Result<EngineBackup> {
    match cx.source.engine {
        DbEngine::Postgres => postgres::backup(cx),
        DbEngine::Mysql | DbEngine::MariaDb => mysql::backup(cx),
        DbEngine::SqlServer => sqlserver::backup(cx),
        DbEngine::Mongodb => mongodb::backup(cx),
        DbEngine::Redis => redis::backup(cx),
    }
}

fn estimate_engine(cx: &BackupCtx<'_>) -> Result<EngineEstimate> {
    match cx.source.engine {
        DbEngine::Postgres => postgres::estimate(cx),
        DbEngine::Mysql | DbEngine::MariaDb => mysql::estimate(cx),
        DbEngine::SqlServer => sqlserver::estimate(cx),
        DbEngine::Mongodb => mongodb::estimate(cx),
        DbEngine::Redis => redis::estimate(cx),
    }
}

fn restore_engine(ctx: &mut RestoreCtx<'_>) -> Result<EngineRestore> {
    match ctx.source.engine {
        DbEngine::Postgres => postgres::restore(ctx),
        DbEngine::Mysql | DbEngine::MariaDb => mysql::restore(ctx),
        DbEngine::SqlServer => sqlserver::restore(ctx),
        DbEngine::Mongodb => mongodb::restore(ctx),
        DbEngine::Redis => redis::restore(ctx),
    }
}

/// Parse a point-in-time target: unix milliseconds, or RFC 3339 /
/// `YYYY-MM-DDTHH:MM:SSZ` / `YYYY-MM-DD HH:MM:SS` / `YYYY-MM-DD` in UTC
/// (fractional seconds accepted; non-UTC offsets rejected — pass UTC).
pub fn parse_target_time(text: &str) -> Result<u64> {
    let trimmed = text.trim();
    if let Ok(ms) = trimmed.parse::<u64>() {
        return Ok(ms);
    }
    let invalid = || {
        VaultError::InvalidInput(format!(
            "invalid target time `{text}` (expected unix ms, RFC 3339 UTC like \
             `2026-12-31T12:00:00Z`, `YYYY-MM-DD HH:MM:SS`, or `YYYY-MM-DD`)"
        ))
    };
    let normalized = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .unwrap_or(trimmed)
        .replace('T', " ");
    let (date, time_part) = match normalized.split_once(' ') {
        Some((date, time)) => (date, time.trim()),
        None => (normalized.as_str(), ""),
    };
    let mut date_parts = date.split('-');
    let year: i64 = date_parts
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let month: u32 = date_parts
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let day: u32 = date_parts
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(invalid());
    }
    let mut seconds_of_day: u64 = 0;
    if !time_part.is_empty() {
        if time_part.contains('+') || time_part.matches('-').count() > 0 {
            return Err(invalid());
        }
        let (clock, frac) = match time_part.split_once('.') {
            Some((clock, frac)) => (clock, Some(frac)),
            None => (time_part, None),
        };
        let mut parts = clock.split(':');
        let hour: u64 = parts
            .next()
            .ok_or_else(invalid)?
            .parse()
            .map_err(|_| invalid())?;
        let minute: u64 = parts
            .next()
            .ok_or_else(invalid)?
            .parse()
            .map_err(|_| invalid())?;
        let second: u64 = parts.next().unwrap_or("0").parse().map_err(|_| invalid())?;
        if parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
            return Err(invalid());
        }
        seconds_of_day = hour * 3600 + minute * 60 + second;
        if let Some(frac) = frac {
            if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            let ms: u64 = frac.parse().map_err(|_| invalid())?;
            let scale = match frac.len() {
                1 => 100,
                2 => 10,
                _ => 1,
            };
            seconds_of_day = seconds_of_day
                .saturating_mul(1000)
                .saturating_add(ms * scale);
        }
    }
    let base_ms = if time_part.is_empty() || !time_part.contains('.') {
        seconds_of_day * 1000
    } else {
        seconds_of_day
    };
    // Howard Hinnant's days-from-civil (UTC).
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return Err(invalid());
    }
    let ms = days as u64 * 86_400_000 + base_ms;
    Ok(ms)
}

/// Parse a PostgreSQL LSN (`X/Y` hex halves or decimal bytes).
pub fn parse_lsn(text: &str) -> Result<u64> {
    let trimmed = text.trim();
    if let Some((hi, lo)) = trimmed.split_once('/') {
        let hi = u64::from_str_radix(hi.trim(), 16)
            .map_err(|_| VaultError::InvalidInput(format!("invalid LSN `{text}`")))?;
        let lo = u64::from_str_radix(lo.trim(), 16)
            .map_err(|_| VaultError::InvalidInput(format!("invalid LSN `{text}`")))?;
        return Ok((hi << 32) | (lo & 0xFFFF_FFFF));
    }
    wire::parse_u64(trimmed)
}

/// Format a PostgreSQL LSN as `X/Y`.
#[must_use]
pub fn format_lsn(lsn: u64) -> String {
    format!("{:X}/{:X}", lsn >> 32, lsn & 0xFFFF_FFFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsn_and_time_helpers() {
        assert_eq!(parse_lsn("0/1500000").expect("lsn"), 0x0150_0000);
        assert_eq!(format_lsn(0x0150_0000), "0/1500000");
        assert_eq!(parse_lsn("0x10").expect("hex"), 16);
        assert_eq!(parse_lsn("42").expect("dec"), 42);
        assert!(parse_lsn("not-a-lsn").is_err());
    }

    #[test]
    fn config_roundtrip_and_validation() {
        let dir = std::env::temp_dir().join(format!("limnium-db-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let mut source = DbSource::new("pg1", DbEngine::Postgres);
        source.database = Some("app".to_string());
        source.password_ref = Some("env:PGPASSWORD".to_string());
        source.schedule_secs = Some(3600);
        let config = add_source(&dir, source).expect("add");
        assert_eq!(config.sources.len(), 1);
        let loaded = load_config(&dir).expect("load");
        assert_eq!(loaded.sources[0].effective_port(), 5432);
        let mut bad = DbSource::new("bad id", DbEngine::Redis);
        bad.host = "127.0.0.1".to_string();
        assert!(add_source(&dir, bad).is_err());
        // Raw password fields are refused by deny_unknown_fields.
        let text = r#"{"id":"x","engine":"redis","password":"hunter2"}"#;
        assert!(serde_json::from_str::<DbSource>(text).is_err());
        let removed = remove_source(&dir, "pg1").expect("remove");
        assert_eq!(removed.sources, Vec::new());
        let _ = fs::remove_dir_all(&dir);
    }
}
