# Database point-in-time and CDC backups (#302)

Limnium can protect databases directly: consistent base backups plus
incremental change-log archiving (WAL, binlog, oplog, Redis replication
stream, SQL Server log chain) committed as ordinary flat vault
snapshots, with restore and point-in-time recovery (PITR) to a chosen
timestamp.

Every engine client is implemented in **pure Rust** against the engine's
wire protocol in `limnium-core/src/db/`:

* no `libpq`/`libmariadb`/FreeTDS/ODBC C libraries,
* no `pg_dump`, `pg_basebackup`, `mysqldump`, `mysqlbinlog`,
  `mongodump`, `mongorestore`, `redis-cli`, `sqlcmd`, `bcp`, or any
  other subprocess in product paths,
* no telemetry: nothing is contacted until a source is configured and a
  backup runs.

## Compatibility matrix

| Engine (`--engine`) | Base backup (`full` / `snapshot`) | Incremental log (`log`) | PITR | Tested against |
|---|---|---|---|---|
| `postgres` | streaming-replication `BASE_BACKUP` physical tar stream (`full`) or SQL logical dump (`snapshot`) | WAL streaming via `START_REPLICATION PHYSICAL` archived in segment files with SHA-256 checksums and per-record LSN/timestamp indexes | recovery bundle: `base/` + `wal/` + `recovery.signal` + `postgresql.auto.conf` with `recovery_target_time` / `recovery_target_lsn`; exact record selected by timestamp | in-process wire-protocol mock; optional real server via `LIMNIUM_DB_REAL_POSTGRES_JSON` |
| `mysql` / `mariadb` | consistent logical snapshot (`START TRANSACTION WITH CONSISTENT SNAPSHOT`, optional `FLUSH TABLES WITH READ LOCK`; `SHOW MASTER STATUS` → binlog position/GTID) | `COM_BINLOG_DUMP` streaming with CRC32 event-checksum verification and event decoding (`FORMAT_DESCRIPTION`, `ROTATE`, `GTID`, `QUERY_EVENT`) | `state.sql` = base dump + statement-based binlog `QUERY_EVENT` statements in order up to the target timestamp; `recovery.json` with binlog file/position/GTID; raw binlog segments bundled under `binlog/` | mock; optional real server via `LIMNIUM_DB_REAL_MYSQL_JSON` / `LIMNIUM_DB_REAL_MARIADB_JSON` |
| `sqlserver` | pure-Rust TDS 7.4 client: `BACKUP DATABASE ... WITH COPY_ONLY` (full), `BACKUP DATABASE ... WITH DIFFERENTIAL`, `BACKUP LOG`; `RESTORE HEADERONLY` metadata; `.bak` streamed back via TDS `OPENROWSET(BULK ..., SINGLE_BLOB)` in PLP chunks | log backups in the chain (`first_lsn` / `last_lsn` / `checkpoint_lsn` in the manifest) | generated `restore.sql`: `RESTORE DATABASE ... WITH NORECOVERY, REPLACE` → latest differential `WITH NORECOVERY` → log backups in order → final `RESTORE LOG ... WITH RECOVERY, STOPAT = N'<target>'`; `.bak` files bundled under `backups/` | mock wire protocol; optional real server via `LIMNIUM_DB_REAL_SQLSERVER_JSON` |
| `mongodb` | replica-set logical dump (`listCollections` + `find`/`getMore`) to canonical extended-JSON, plus latest `local.oplog.rs` timestamp | oplog tail (`ts > checkpoint`) archived in JSONL segments | pure-Rust oplog replay (`i`/`u`/`d`/`c`, `$set`/`$unset`/`$inc`, `$v: 2` `diff`) to the target timestamp → deterministic `state.json` + `state/<collection>.jsonl` | mock; optional real server via `LIMNIUM_DB_REAL_MONGODB_JSON` |
| `redis` | `SCAN` + `TYPE`/`PTTL` + per-type reads (`GET`, `HGETALL`, `LRANGE`, `SMEMBERS`, `ZRANGE WITHSCORES`) → `snapshot.json` manifest with replication position | replication `PSYNC` (full resync RDB archived as `rdb.bin`, or partial `CONTINUE`) + AOF-formatted command stream archived in segments with offsets and `#TS:` timestamps | pure-Rust command replay to the target timestamp → deterministic `state.json` + `restore.aof` command script | mock; optional real server via `LIMNIUM_DB_REAL_REDIS_JSON` |

All base and log artifacts are stored under `<vault>/db/<id>/mirror/`
and committed as ordinary vault snapshots tagged `db:<id>`:

```text
<vault>/db.json                              configured sources (credential refs + TLS)
<vault>/db/<id>/state.json                   checkpoints, backup manifests, segment index
<vault>/db/<id>/audit.jsonl                  append-only audit log (backup/restore/pitr)
<vault>/db/<id>/mirror/index.json            self-describing index inside the snapshot
<vault>/db/<id>/mirror/backups/<id>/...      base files + manifest.json
<vault>/db/<id>/mirror/logs/<segment>        archived WAL/binlog/oplog/replication segments
<vault>/db/<id>/mirror/logs/<segment>.records.jsonl  per-record/event index
```

Because backups are ordinary vault snapshots, vault-level
client-side encryption (vault master key), deduplication,
`limnium verify`, `limnium prune`, and `limnium drill` apply unchanged.
`limnium db verify --id <id> --drill` runs a vault restore drill on the
latest database snapshot in addition to the per-artifact checksum
verification.

## Quick start

```sh
# 1. Register a database source (credentials are references only)
limnium db add --id app-pg --engine postgres \
  --host db.internal --port 5432 --database app --username limnium \
  --password-ref keychain:limnium-db/app-pg \
  --tls-mode verify-full --tls-ca /etc/ssl/certs/internal-ca.pem \
  --schedule-secs 3600 --keep-base 8 --keep-logs 256 --keep-log-days 30

# 2. Full base backup, then incremental WAL archive
limnium db backup --id app-pg                 # auto: full if no base exists
limnium db backup --id app-pg --kind log      # resume from the checkpoint

# 3. Inspect
limnium db list
limnium db status --id app-pg
limnium db verify --id app-pg --drill

# 4. Point-in-time recovery to an exact timestamp
limnium db pitr --id app-pg --target-time 2026-12-31T12:00:00Z --to ./restore

# 5. Older states / plain base restore
limnium db restore --id app-pg --to ./restore-base --overwrite
limnium db pitr --id app-pg --target-lsn 0/200400 --to ./restore-lsn
```

`limnium db backup` without a target is blocked on `--id`; `--due`
backs up every scheduled source whose `--schedule-secs` cadence is due.
The daemon's schedule loop also calls the same due evaluation
(`limnium_core::db::backup_due`).

## Credentials and TLS

* Credentials are **references only**: `--password-ref env:VAR`,
  `file:PATH`, or `keychain:SERVICE/ACCOUNT`. Raw passwords are refused
  at parse time (`deny_unknown_fields` on the source JSON). References
  are validated on `db add` and resolved only when a connection is
  opened; secrets never appear in state, manifests, reports, or audit
  logs.
* TLS uses the same pure-Rust `rustls` client as the HTTP transports
  (OS native trust store, optional `--tls-ca`, optional mTLS
  `--tls-client-cert` / `--tls-client-key`); there is **no
  insecure-skip-verify mode**.
  * `--tls-mode disable` — plaintext only.
  * `prefer` — negotiate TLS when the protocol supports it
    (PostgreSQL `SSLRequest`, MySQL `CLIENT_SSL`, TDS prelogin
    encryption). Falls back to plaintext only when the server explicitly
    declines. For `mongodb` and `redis` (connection-level TLS) this
    behaves like `require`.
  * `require` / `verify-full` / `verify-ca` — TLS mandatory; the chain
    and host name are verified. `verify-ca` is accepted as a
    strictly-verified alias of `require`.
  * `--tls-server-name` overrides the certificate host name when
    connecting by IP address.
* `limnium db add` validates TLS file pairing/readability without
  opening a connection.

## CLI reference

```text
limnium db add --id <id> --engine postgres|mysql|mariadb|sqlserver|mongodb|redis [options]
limnium db list [--id <id>]
limnium db status [--id <id>]
limnium db remove --id <id>
limnium db backup [--id <id>] [--kind auto|full|snapshot|differential|log] [--dry-run]
                  [--max-log-records <n>] [--tag <tag>] [--due]
limnium db restore --id <id> [--backup <id>] --to <dir> [--target-time <t>]
                   [--target-lsn <lsn>] [--overwrite] [--dry-run]
limnium db pitr --id <id> --target-time <t>|--target-lsn <lsn> --to <dir>
                [--backup <id>] [--overwrite] [--dry-run]
limnium db verify [--id <id>] [--drill] [--sample <n>] [--seed <n>]
```

`--target-time` accepts unix milliseconds or UTC RFC 3339
(`YYYY-MM-DDTHH:MM:SS[.mmm]Z`), `YYYY-MM-DD HH:MM:SS`, or `YYYY-MM-DD`.
`--target-lsn` accepts PostgreSQL `X/Y` hex LSNs or decimal bytes.

Engine-specific `db add` options:

| Flag | Engine | Meaning |
|---|---|---|
| `--replication-slot <name>` | postgres | logical replication slot name (informational) |
| `--wal-segment-bytes <n>` | postgres | WAL segment size for archive naming (default 16 MiB; power of two ≥ 1 MiB) |
| `--no-lock-tables` | mysql/mariadb | skip `FLUSH TABLES WITH READ LOCK` (InnoDB consistent snapshot only) |
| `--schema <name>` | mysql/mariadb | schema to dump (default: the database) |
| `--server-id <n>` | mysql/mariadb | replication client server id (default 1001) |
| `--oplog-batch <n>` | mongodb | `find`/`getMore` batch size (default 1000) |
| `--auth-source <db>` | mongodb | authentication database (default `admin`) |
| `--redis-db <n>` | redis | database index to `SELECT` (default 0) |
| `--backup-dir <path>` | sqlserver | server-side directory for `BACKUP ... TO DISK` |
| `--schedule-secs <n>` | all | backup cadence used by `--due` and the daemon schedule loop |
| `--keep-base`, `--keep-logs`, `--keep-log-days` | all | retention for base backups and log segments (counts / days) |
| `--timeout-secs <n>` | all | per-operation timeout |

## PITR guarantees and limitations

Common guarantees:

* **Exact point selection.** Log segments carry per-record timestamps
  and engine positions. PITR selects the last record/event at or before
  the target time (or the explicit target LSN), bundles every segment
  needed to cover the base position through that point, and reports
  `target_position` and the selected segments in `restore.json` and the
  JSON report.
* **Checksum verification.** Every archived segment and base file has a
  SHA-256 recorded in the backup manifest/state. `db verify` and every
  restore/PITR re-read and verify them; a mismatch is a hard error
  (`db artifact ... checksum mismatch`) — a corrupted log segment is
  never silently replayed. MySQL binlog events additionally verify
  their CRC32 checksum during streaming; PostgreSQL physical base
  backups request `VERIFY_CHECKSUM` and `MANIFEST 'yes'` from the
  server.
* **Resumability.** `state.json` persists the engine checkpoint after
  every successful backup. `--max-log-records <n>` bounds one run; the
  next run resumes from the checkpoint. WAL segments that grow across
  resumed runs are extended in place (only when the archived bytes are
  a prefix of the new segment); identical re-emitted segments are
  deduplicated. Vault snapshots carry forward unchanged segment files
  without reading them.
* **Client-side encryption.** Base and log artifacts are snapshotted
  into the vault; an encrypted vault seals them with the vault master
  key exactly like any other snapshot data (restore requires the vault
  identity).
* **Audit.** Every backup, restore, and PITR appends a JSON record to
  `<vault>/db/<id>/audit.jsonl` (timestamp, action, source, backup id,
  snapshot seq, bytes, sha256, result detail). `db status` shows the
  latest entries.
* **Metrics and scheduled runs.** The daemon schedule loop calls
  `limnium_core::db::backup_due` for sources configured with
  `--schedule-secs` and emits `db-backup` / `error` telemetry records;
  `limniumd --metrics-listen` exposes `limnium_db_sources`,
  `limnium_db_backups`, `limnium_db_segments`, and
  `limnium_db_last_backup_timestamp_seconds` on `/metrics` (counts and
  timestamps only — no paths, hosts, or source names). `limnium db
  backup --due` runs the same due evaluation on demand.
* **Dry run / cost estimate.** `db backup --dry-run` performs metadata
  queries only and prints projected bytes with a monthly storage cost
  drawn from `cost.json` or Limnium's indicative hot-tier price table
  (`price_source`).
* **Dry-run and cost estimate.** `db backup --dry-run` connects for
  metadata only, writes no snapshot/state, and reports projected base
  and log bytes with a monthly storage projection from `cost.json`
  (`price_source: "cost.json"`) or Limnium's indicative hot-tier table
  (`"indicative"`). `db restore --dry-run` / `db pitr --dry-run` run
  selection, checksum verification, and engine output hashing in a
  private scratch directory and discard it without touching `--to`.
* **Retention.** `--keep-base` / `--keep-logs` / `--keep-log-days` remove
  older base files and log segments from the mirror after a successful
  snapshot; older vault snapshots remain restorable until
  `limnium prune`.

Engine limitations (honest scope):

* **PostgreSQL.** Physical PITR produces the recovery bundle and
  configuration (`recovery.signal`, `postgresql.auto.conf`,
  `restore_command = 'cp "<to>/wal/%f" "%p"'`, `recovery_target_time`,
  `recovery_target_lsn`, `recovery_target_inclusive = on`); PostgreSQL
  itself replays the WAL, because decoding WAL into SQL in pure Rust is
  out of scope. WAL record/page CRC32C validation is delegated to
  PostgreSQL during replay; Limnium verifies segment SHA-256 checksums
  and trusts the server's `BASE_BACKUP` manifest checksums. `BASE_BACKUP`
  archives the protocol CopyData stream (`n` new file / `d` data / `p`
  progress) and the standard tar-stream variant. `snapshot` produces a
  deterministic SQL dump for small databases (`public` schema tables,
  text-format `SELECT *` values, sorted rows). SCRAM-SHA-256 uses the
  password as-is (SASLprep normalization of non-ASCII passwords is not
  applied). Physical streaming does not create a replication slot.
* **MySQL / MariaDB.** Base backups are consistent logical SQL snapshots
  (no XtraBackup-style physical page copy). PITR state replay applies
  **statement-based** binlog `QUERY_EVENT`s; row-based events
  (`WRITE/UPDATE/DELETE_ROWS`), which are the MySQL default, are
  archived byte-for-byte in the binlog segments and preserved for
  server-side replay, and are counted in the segment index but not
  converted to SQL by Limnium. Binlog event timestamps have
  one-second resolution, so the PITR cutoff is accurate to the second.
  `caching_sha2_password` fast authentication is supported; full
  authentication requires TLS (RSA-authenticated full auth without TLS
  is not implemented). MariaDB uses the same protocol with
  `mysql_native_password`. `COM_BINLOG_DUMP_GTID` is not issued; resume
  is by binlog file + position, and the executed GTID set from
  `SHOW MASTER STATUS` / `GTID_EVENT`s is recorded in manifests and
  `recovery.json`.
* **SQL Server.** The full/differential/log chain and PITR restore
  script follow T-SQL `BACKUP` / `RESTORE HEADERONLY` semantics. The
  in-process TDS mock exercises plaintext PRELOGIN/LOGIN7/SQL batches;
  the TDS 7.4 prelogin-encapsulated TLS handshake is implemented in the
  client (`TdsTlsIo`) but is only exercised against a real SQL Server
  with `tls.mode=require`. The
  `.bak` payload is read back through TDS
  `OPENROWSET(BULK N'<path>', SINGLE_BLOB)` in PLP chunks, which is
  limited to SQL Server's 2 GB `varbinary(max)` size; larger databases
  need striped native backups or a VDI-capable extension. SQL Server
  TLS uses TDS 7.4 prelogin-encapsulated TLS handshakes. Differential
  selection uses the latest archived differential; LSN-chain
  validation is based on the recorded `first_lsn`/`last_lsn`/
  `checkpoint_lsn`.
* **MongoDB.** The logical dump reads collections in `_id` order without
  a snapshot `readConcern`; use it on a replica-set member or with
  quiesced writes for consistency. PITR replays a subset of update
  operators (`$set`, `$unset`, `$inc`, `$v: 2` `diff` `u`/`i`/`d`) and
  `i`/`u`/`d`/`c` oplog entries; unsupported operations are counted in
  `recovery.json` (`unsupported`) rather than silently applied. Oplog
  timestamps are compared using the `wall` clock when present (else
  `ts` seconds). SCRAM-SHA-256 authentication is implemented.
* **Redis.** The base snapshot is a `SCAN`-based logical capture into
  canonical JSON (not a server-generated RDB); full resync RDB bytes
  from `PSYNC` are archived verbatim as `rdb.bin`. Replication command
  timestamps come from Redis 7 AOF `#TS:<seconds>` annotations when
  present, otherwise the capture clock; the precision is therefore one
  second with annotations. TTLs are replayed as relative `PTTL`
  values. PITR replays common data commands (`SET`/`SETEX`/`PSETEX`/
  `SETNX`/`APPEND`/`INCR*`/`DEL`/`UNLINK`/TTL commands/`HSET`/`HDEL`/
  `LPUSH`/`RPUSH`/`LPOP`/`RPOP`/`SADD`/`SREM`/`ZADD`/`ZREM`/`RENAME`/
  `FLUSHDB`/`FLUSHALL`); unimplemented commands are counted
  (`commands_unsupported`) in `recovery.json`. Redis Cluster topology is
  not handled (single primary).

## Verification and drill integration

`limnium db verify [--id <id>]` re-reads every base file and archived
segment from its vault snapshot, verifies SHA-256, and reports
`files_verified`, `segments_verified`, `bytes_verified`, and any
`corrupted` items (`backup` or `segment`). With `--drill` it also runs
`limnium_core::drill::run_drill` on the source's latest database snapshot
(sampled file restore + BLAKE3 + EROFS self-verification), returning the
standard `DrillReport`. `limnium drill <seq>` (the vault-wide drill)
covers database snapshots directly too because they are ordinary
snapshots.

## Tests

* `limnium-core/tests/common/db.rs` — in-process wire-protocol mocks:
  PostgreSQL v3 + streaming replication, MySQL handshake/`COM_QUERY`/
  `COM_BINLOG_DUMP` with CRC32 events, MongoDB `OP_MSG` + BSON,
  Redis RESP + `PSYNC`, SQL Server TDS `PRELOGIN`/`LOGIN7`/tokens/PLP.
* `limnium-core/tests/database_backup.rs` — base + log backup, resumable
  checkpoints, WAL segment extension/dedup, exact-timestamp PITR with
  byte-consistent SQL/fixture state (PostgreSQL WAL bundle and
  `postgresql.auto.conf`, PostgreSQL logical SQL dump, MySQL
  `state.sql`, MongoDB `state.json`/`state/*.jsonl`, Redis
  `state.json`/`restore.aof`, SQL Server `restore.sql` and `.bak`
  bytes), corrupted segment/event detection, credential-reference
  authentication, dry-run cost estimates, scheduled `backup_due`.
* `limnium-core/tests/database_backup_real.rs` — optional real-server
  round-trips that skip with a printed reason unless
  `LIMNIUM_DB_REAL_{POSTGRES,MYSQL,MARIADB,SQLSERVER,MONGODB,REDIS}_JSON`
  is set to a JSON `DbSource` fragment.
* `limnium-cli/tests/db_cli.rs` — end-to-end CLI tests (`db
  add/list/backup/restore/pitr/verify/remove`, dry-run, argument
  validation, localized help).
