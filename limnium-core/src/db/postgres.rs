//! PostgreSQL wire-protocol v3 client + streaming replication (#302).
//!
//! Pure Rust: startup, cleartext/MD5/SCRAM-SHA-256 authentication,
//! simple query (`T`/`D`/`C`/`E`/`Z`), SQL logical dump, and the
//! streaming-replication sub-protocol on a `replication=true`
//! connection:
//!
//! * `IDENTIFY_SYSTEM` → `(systemid, timeline, xlogpos, dbname)`
//! * `BASE_BACKUP (...)` → physical base backup stream (`n` new file /
//!   `d` data / `p` progress `CopyData` messages) plus its `recptr` LSN
//! * `START_REPLICATION PHYSICAL <lsn> TIMELINE <tli>` → `XLogData`
//!   (`w`), keepalive (`k`) messages archived into WAL segment files
//!   with per-record LSN/timestamp indexes and SHA-256 checksums.
//!
//! No `libpq`, no `pg_dump`/`pg_basebackup` subprocesses, no C
//! libraries. TLS uses the shared rustls client (`SSLRequest` →
//! `S`/`N` negotiation).

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};

use crate::credentials::KeychainBackend;
use crate::error::{Result, VaultError};

use super::scram::ScramClient;
use super::transport::{connect_tcp, resolve_credentials, start_tls, timeout_for, DbStream};
use super::wire::{self, Reader, Writer};
use super::{
    format_lsn, parse_lsn, BackupCtx, DbBackupKind, DbFileRecord, DbLogSegment, DbPosition,
    DbSource, EngineBackup, EngineEstimate, EngineFile, EngineRestore, EngineSegment, RestoreCtx,
};

/// PostgreSQL epoch (2000-01-01T00:00:00Z) in unix milliseconds.
const PG_EPOCH_MS: i64 = 946_684_800_000;

/// One PostgreSQL protocol connection.
pub(crate) type BaseBackupResult = (u64, Vec<(String, Vec<u8>)>);

struct PgConn {
    stream: DbStream,
}

impl PgConn {
    /// Open a connection (optional TLS, optional replication mode).
    pub(crate) fn connect(
        source: &DbSource,
        backend: &dyn KeychainBackend,
        replication: bool,
    ) -> Result<Self> {
        let tls_mode = source.tls.mode;
        let timeout = timeout_for(source);
        let mut stream =
            DbStream::Plain(connect_tcp(&source.host, source.effective_port(), timeout)?);
        if tls_mode.enabled() {
            // SSLRequest: length 8, code 80877103.
            let mut req = Writer::with_capacity(8);
            req.u32_be(8);
            req.u32_be(80_877_103);
            stream.write_all(req.as_slice())?;
            stream.flush()?;
            let mut reply = [0u8; 1];
            stream.read_exact(&mut reply)?;
            match reply[0] {
                b'S' => {
                    stream = match stream {
                        DbStream::Plain(tcp) => start_tls(tcp, &source.tls, &source.host)?,
                        tls @ DbStream::Tls(_) => tls,
                    };
                }
                b'N' => {
                    if tls_mode.required() {
                        return Err(VaultError::Corrupt(format!(
                            "postgres source `{}`: server declined TLS but tls.mode={}",
                            source.id,
                            tls_mode.as_str()
                        )));
                    }
                }
                other => {
                    return Err(VaultError::Corrupt(format!(
                        "postgres source `{}`: unexpected SSLRequest reply byte {other:#x}",
                        source.id
                    )));
                }
            }
        }
        let creds = resolve_credentials(source, backend)?;
        let mut conn = Self { stream };
        let mut params: Vec<(&str, &str)> = vec![
            ("user", creds.username.as_str()),
            ("application_name", "limnium"),
            ("client_encoding", "UTF8"),
        ];
        if !source.database_name().is_empty() {
            params.push(("database", source.database_name()));
        }
        if replication {
            params.push(("replication", "true"));
        }
        conn.send_startup(&params)?;
        let password = creds
            .password
            .as_ref()
            .map(|secret| secret.expose().to_string());
        conn.authenticate(password.as_deref(), &creds.username)?;
        Ok(conn)
    }

    fn read_message(&mut self) -> Result<(u8, Vec<u8>)> {
        let mut header = [0u8; 5];
        self.stream.read_exact(&mut header).map_err(|error| {
            VaultError::Corrupt(format!("postgres: connection closed/read error: {error}"))
        })?;
        let kind = header[0];
        let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        if !(4..=256 * 1024 * 1024).contains(&len) {
            return Err(VaultError::Corrupt(format!(
                "postgres: invalid message length {len} for message type {kind:#x}"
            )));
        }
        let mut payload = vec![0u8; (len - 4) as usize];
        self.stream.read_exact(&mut payload)?;
        Ok((kind, payload))
    }

    fn send_message(&mut self, kind: u8, payload: &[u8]) -> Result<()> {
        let mut out = Vec::with_capacity(payload.len() + 5);
        out.push(kind);
        out.extend_from_slice(&((payload.len() as u32 + 4).to_be_bytes()));
        out.extend_from_slice(payload);
        self.stream.write_all(&out)?;
        self.stream.flush()?;
        Ok(())
    }

    fn send_startup(&mut self, params: &[(&str, &str)]) -> Result<()> {
        let mut body = Writer::new();
        body.u32_be(196_608); // protocol 3.0
        for (key, value) in params {
            body.cstring(key);
            body.cstring(value);
        }
        body.u8(0);
        let mut out = Writer::with_capacity(body.as_slice().len() + 4);
        out.u32_be((body.as_slice().len() + 4) as u32);
        out.bytes(body.as_slice());
        self.stream.write_all(out.as_slice())?;
        self.stream.flush()?;
        Ok(())
    }

    fn authenticate(&mut self, password: Option<&str>, username: &str) -> Result<()> {
        let mut scram: Option<ScramClient> = None;
        loop {
            let (kind, payload) = self.read_message()?;
            match kind {
                b'R' => {
                    let mut r = Reader::new(&payload);
                    let code = r.u32_be()?;
                    match code {
                        0 => {}
                        3 => {
                            let secret = require_password(password, "cleartext")?;
                            let mut msg = Writer::new();
                            msg.bytes(secret.as_bytes());
                            msg.u8(0);
                            self.send_message(b'p', msg.as_slice())?;
                        }
                        5 => {
                            let secret = require_password(password, "md5")?;
                            let salt = r.take(4)?;
                            let inner = md5_hex(format!("{secret}{username}").as_bytes());
                            let outer = md5_hex(&[inner.as_bytes(), salt].concat());
                            let mut msg = Writer::new();
                            msg.bytes(b"md5");
                            msg.bytes(outer.as_bytes());
                            msg.u8(0);
                            self.send_message(b'p', msg.as_slice())?;
                        }
                        10 => {
                            let mut mechanisms = Vec::new();
                            while r.remaining() > 0 {
                                let mechanism = r.cstring_utf8()?;
                                if mechanism.is_empty() {
                                    break;
                                }
                                mechanisms.push(mechanism);
                            }
                            if !mechanisms.iter().any(|m| m == "SCRAM-SHA-256") {
                                return Err(VaultError::Corrupt(format!(
                                    "postgres: no supported SASL mechanism (server offered {mechanisms:?})"
                                )));
                            }
                            let secret = require_password(password, "SCRAM-SHA-256")?;
                            let state = ScramClient::new(username, secret)?;
                            let client_first = state.client_first_message();
                            let mut msg = Writer::new();
                            msg.cstring("SCRAM-SHA-256");
                            msg.i32_be(client_first.len() as i32);
                            msg.bytes(client_first.as_bytes());
                            self.send_message(b'p', msg.as_slice())?;
                            scram = Some(state);
                        }
                        11 => {
                            let state = scram.as_mut().ok_or_else(|| {
                                VaultError::Corrupt(
                                    "postgres: SASLContinue without SASL start".to_string(),
                                )
                            })?;
                            let server_first = String::from_utf8(payload).map_err(|_| {
                                VaultError::Corrupt(
                                    "postgres: invalid SASLContinue payload".to_string(),
                                )
                            })?;
                            let client_final = state.client_final_message(&server_first)?;
                            self.send_message(b'p', client_final.as_bytes())?;
                        }
                        12 => {
                            let state = scram.as_ref().ok_or_else(|| {
                                VaultError::Corrupt(
                                    "postgres: SASLFinal without SASL start".to_string(),
                                )
                            })?;
                            let server_final = String::from_utf8(payload).map_err(|_| {
                                VaultError::Corrupt(
                                    "postgres: invalid SASLFinal payload".to_string(),
                                )
                            })?;
                            state.verify_server_final(&server_final)?;
                        }
                        other => {
                            return Err(VaultError::Corrupt(format!(
                                "postgres: unsupported authentication method {other}"
                            )));
                        }
                    }
                }
                b'E' => return Err(pg_error(&payload)),
                b'Z' => return Ok(()),
                _ => {}
            }
        }
    }

    /// Run a simple query, returning columns, text rows and the tag.
    pub(crate) fn simple_query(&mut self, sql: &str) -> Result<PgResult> {
        let mut msg = Writer::new();
        msg.bytes(sql.as_bytes());
        msg.u8(0);
        self.send_message(b'Q', msg.as_slice())?;
        let mut result = PgResult::default();
        loop {
            let (kind, payload) = self.read_message()?;
            match kind {
                b'T' => result.columns = parse_row_description(&payload)?,
                b'D' => result.rows.push(parse_data_row(&payload)?),
                b'C' => {
                    let mut r = Reader::new(&payload);
                    result.tag = r.cstring_utf8()?;
                }
                b'E' => return Err(pg_error(&payload)),
                b'N' | b'S' | b'A' | b'I' | b'n' | b's' => {}
                b'Z' => return Ok(result),
                other => {
                    return Err(VaultError::Corrupt(format!(
                        "postgres: unexpected message type {other:#x} in simple query"
                    )));
                }
            }
        }
    }

    /// `SELECT pg_current_wal_lsn()` as a numeric LSN.
    fn current_wal_lsn(&mut self) -> Result<u64> {
        let result = self.simple_query("SELECT pg_current_wal_lsn()")?;
        let text = result
            .rows
            .first()
            .and_then(|row| row.first())
            .and_then(|value| value.as_deref())
            .ok_or_else(|| {
                VaultError::Corrupt("postgres: pg_current_wal_lsn() returned no row".to_string())
            })?;
        parse_lsn(text)
    }

    /// `SHOW server_version`.
    fn server_version(&mut self) -> Result<String> {
        let result = self.simple_query("SHOW server_version")?;
        Ok(result
            .rows
            .first()
            .and_then(|row| row.first())
            .and_then(Clone::clone)
            .unwrap_or_default())
    }

    /// `IDENTIFY_SYSTEM` on a replication connection:
    /// `(systemid, timeline, xlogpos)`.
    fn identify_system(&mut self) -> Result<(String, u32, u64)> {
        let result = self.simple_query("IDENTIFY_SYSTEM")?;
        let row = result.rows.first().ok_or_else(|| {
            VaultError::Corrupt("postgres: IDENTIFY_SYSTEM returned no row".to_string())
        })?;
        let systemid = row.first().and_then(Clone::clone).unwrap_or_default();
        let timeline = row
            .get(1)
            .and_then(|v| v.as_deref())
            .and_then(|text| text.parse::<u32>().ok())
            .ok_or_else(|| {
                VaultError::Corrupt("postgres: IDENTIFY_SYSTEM missing timeline".to_string())
            })?;
        let xlogpos = row.get(2).and_then(|v| v.as_deref()).ok_or_else(|| {
            VaultError::Corrupt("postgres: IDENTIFY_SYSTEM missing xlogpos".to_string())
        })?;
        let lsn = parse_lsn(xlogpos)?;
        Ok((systemid, timeline, lsn))
    }

    /// Physical base backup via `BASE_BACKUP`. Returns `(recptr, files)`
    /// where each file name is the server-sent relative path.
    fn base_backup(&mut self, label: &str) -> Result<BaseBackupResult> {
        let sql = format!(
            "BASE_BACKUP (LABEL '{}', PROGRESS, CHECKPOINT 'fast', WAL true, MANIFEST 'yes', \
             VERIFY_CHECKSUM true, COMPRESSION 'none')",
            label.replace('\'', "''")
        );
        let mut msg = Writer::new();
        msg.bytes(sql.as_bytes());
        msg.u8(0);
        self.send_message(b'Q', msg.as_slice())?;
        let mut recptr: Option<u64> = None;
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut current: Option<(String, Vec<u8>)> = None;
        loop {
            let (kind, payload) = self.read_message()?;
            match kind {
                b'T' | b'H' | b'W' | b'C' | b'N' | b'S' => {}
                b'D' => {
                    let row = parse_data_row(&payload)?;
                    if let Some(text) = row.first().and_then(|v| v.as_deref()) {
                        recptr = Some(parse_lsn(text)?);
                    }
                }
                b'd' => {
                    if payload.is_empty() {
                        continue;
                    }
                    match payload[0] {
                        b'n' => {
                            if let Some((name, data)) = current.take() {
                                files.push((name, data));
                            }
                            let name = String::from_utf8_lossy(&payload[1..]).to_string();
                            validate_rel_path(&name)?;
                            current = Some((name, Vec::new()));
                        }
                        b'd' => {
                            let data = &payload[1..];
                            if let Some((_, buffer)) = current.as_mut() {
                                buffer.extend_from_slice(data);
                            } else {
                                // Tar-stream variant: accumulate into base.tar.
                                let entry = files.iter_mut().find(|(name, _)| name == "base.tar");
                                match entry {
                                    Some((_, buffer)) => buffer.extend_from_slice(data),
                                    None => files.push(("base.tar".to_string(), data.to_vec())),
                                }
                            }
                        }
                        _ => {}
                    }
                }
                b'c' => {
                    if let Some((name, data)) = current.take() {
                        files.push((name, data));
                    }
                }
                b'E' => return Err(pg_error(&payload)),
                b'Z' => {
                    if let Some((name, data)) = current.take() {
                        files.push((name, data));
                    }
                    let recptr = recptr.ok_or_else(|| {
                        VaultError::Corrupt(
                            "postgres: BASE_BACKUP returned no recptr row".to_string(),
                        )
                    })?;
                    return Ok((recptr, files));
                }
                other => {
                    return Err(VaultError::Corrupt(format!(
                        "postgres: unexpected message type {other:#x} during BASE_BACKUP"
                    )));
                }
            }
        }
    }

    /// Stream WAL from `start_lsn` for `timeline` until caught up to the
    /// server's reported end (or `max_records`).
    fn stream_wal(
        &mut self,
        start_lsn: u64,
        timeline: Option<u32>,
        segment_size: u64,
        max_records: Option<usize>,
        seed: Option<&WalSeed>,
    ) -> Result<WalStream> {
        let sql = match timeline {
            Some(tli) => format!(
                "START_REPLICATION PHYSICAL {} TIMELINE {tli}",
                format_lsn(start_lsn)
            ),
            None => format!("START_REPLICATION PHYSICAL {}", format_lsn(start_lsn)),
        };
        let mut msg = Writer::new();
        msg.bytes(sql.as_bytes());
        msg.u8(0);
        self.send_message(b'Q', msg.as_slice())?;
        let mut segments: Vec<WalSegmentBuilder> = Vec::new();
        let mut archived_end = start_lsn;
        let mut latest_server_end = start_lsn;
        let mut records: u64 = 0;
        loop {
            let (kind, payload) = self.read_message()?;
            match kind {
                b'W' => {}
                b'd' => {
                    if payload.is_empty() {
                        continue;
                    }
                    let mut r = Reader::new(&payload[1..]);
                    match payload[0] {
                        b'w' => {
                            let data_start = r.u64_be()?;
                            let wal_end = r.u64_be()?;
                            let server_time = r.i64_be()?;
                            let data = r.rest();
                            let timestamp_ms = (PG_EPOCH_MS + server_time / 1000).max(0) as u64;
                            if data_start + data.len() as u64 > archived_end {
                                archived_end = data_start + data.len() as u64;
                            }
                            latest_server_end = latest_server_end.max(wal_end);
                            if !data.is_empty() {
                                archive_record(
                                    &mut segments,
                                    segment_size,
                                    timeline.unwrap_or(1),
                                    data_start,
                                    data,
                                    timestamp_ms,
                                    seed,
                                )?;
                                records += 1;
                            }
                            // Acknowledge progress (standby status update;
                            // advisory: a peer that already closed the
                            // stream must not fail the archived records).
                            let _ = self.send_standby_status(archived_end);
                            if max_records.is_some_and(|limit| records as usize >= limit) {
                                return Ok(WalStream::finish(
                                    segments,
                                    archived_end,
                                    records,
                                    true,
                                ));
                            }
                            if records > 0 && archived_end >= latest_server_end {
                                return Ok(WalStream::finish(
                                    segments,
                                    archived_end,
                                    records,
                                    false,
                                ));
                            }
                        }
                        b'k' => {
                            let wal_end = r.u64_be()?;
                            let _server_time = r.i64_be()?;
                            let reply_requested = r.u8().unwrap_or(0);
                            latest_server_end = latest_server_end.max(wal_end);
                            if reply_requested != 0 {
                                let _ = self.send_standby_status(archived_end);
                            }
                            if archived_end >= latest_server_end {
                                return Ok(WalStream::finish(
                                    segments,
                                    archived_end,
                                    records,
                                    false,
                                ));
                            }
                        }
                        _ => {}
                    }
                }
                b'E' => return Err(pg_error(&payload)),
                b'c' | b'C' | b'Z' | b'N' | b'S' => {
                    return Ok(WalStream::finish(segments, archived_end, records, false));
                }
                other => {
                    return Err(VaultError::Corrupt(format!(
                        "postgres: unexpected message type {other:#x} during START_REPLICATION"
                    )));
                }
            }
        }
    }

    fn send_standby_status(&mut self, lsn: u64) -> Result<()> {
        let now_us = (crate::vault::now_ms().saturating_sub(PG_EPOCH_MS as u64)) * 1000;
        let mut body = Writer::new();
        body.bytes(b"r");
        body.u64_be(lsn); // write
        body.u64_be(lsn); // flush
        body.u64_be(lsn); // apply
        body.i64_be(now_us as i64);
        body.u8(0); // reply requested: no
        self.send_message(b'd', body.as_slice())
    }

    fn close(&mut self) {
        let _ = self.send_message(b'X', &[]);
    }
}

/// Previously archived partial segment seeded into a resumed archive
/// run so the extended segment is a strict prefix-extension of the old
/// bytes (PostgreSQL WAL segments are fixed-size files that fill up over
/// multiple streaming runs).
struct WalSeed {
    segno: u64,
    bytes: Vec<u8>,
    start_lsn: u64,
    end_lsn: u64,
    first_ms: u64,
    last_ms: u64,
    record_count: u64,
    index_prefix: String,
}

struct WalSegmentBuilder {
    segno: u64,
    timeline: u32,
    bytes: Vec<u8>,
    start_lsn: u64,
    end_lsn: u64,
    first_ms: u64,
    last_ms: u64,
    record_count: u64,
    records: Vec<(u64, u64, u64)>,
    index_prefix: String,
}

struct WalStream {
    segments: Vec<WalSegmentBuilder>,
    end_lsn: u64,
    records: u64,
    truncated: bool,
}

impl WalStream {
    fn finish(
        segments: Vec<WalSegmentBuilder>,
        end_lsn: u64,
        records: u64,
        truncated: bool,
    ) -> Self {
        Self {
            segments,
            end_lsn,
            records,
            truncated,
        }
    }
}

fn wal_segment_name(timeline: u32, segno: u64) -> String {
    format!("{:08X}{:08X}{:08X}", timeline, segno >> 8, segno & 0xFF)
}

fn archive_record(
    segments: &mut Vec<WalSegmentBuilder>,
    segment_size: u64,
    timeline: u32,
    start_lsn: u64,
    data: &[u8],
    timestamp_ms: u64,
    seed: Option<&WalSeed>,
) -> Result<()> {
    let mut pos = start_lsn;
    let end_lsn = start_lsn + data.len() as u64;
    let mut offset = 0usize;
    while offset < data.len() {
        let segno = pos / segment_size;
        let seg_offset = (pos % segment_size) as usize;
        let take = (data.len() - offset).min((segment_size as usize).saturating_sub(seg_offset));
        if take == 0 {
            return Err(VaultError::Corrupt(
                "postgres: WAL archive position beyond segment".to_string(),
            ));
        }
        let idx = if let Some(idx) = segments.iter().position(|seg| seg.segno == segno) {
            idx
        } else {
            let builder = match seed.filter(|seed| seed.segno == segno) {
                Some(seed) => {
                    if seed.bytes.len() > seg_offset {
                        return Err(VaultError::Corrupt(format!(
                                "postgres: WAL stream restarts inside archived segment {segno} ({} archived bytes > offset {seg_offset})",
                                seed.bytes.len()
                            )));
                    }
                    let mut bytes = seed.bytes.clone();
                    bytes.resize(seg_offset, 0);
                    WalSegmentBuilder {
                        segno,
                        timeline,
                        bytes,
                        start_lsn: seed.start_lsn,
                        end_lsn: seed.end_lsn.max(pos + take as u64),
                        first_ms: seed.first_ms.min(timestamp_ms),
                        last_ms: seed.last_ms.max(timestamp_ms),
                        record_count: seed.record_count,
                        records: Vec::new(),
                        index_prefix: seed.index_prefix.clone(),
                    }
                }
                None => WalSegmentBuilder {
                    segno,
                    timeline,
                    bytes: vec![0u8; seg_offset],
                    start_lsn: pos,
                    end_lsn: pos + take as u64,
                    first_ms: timestamp_ms,
                    last_ms: timestamp_ms,
                    record_count: 0,
                    records: Vec::new(),
                    index_prefix: String::new(),
                },
            };
            segments.push(builder);
            segments.len() - 1
        };
        let seg = &mut segments[idx];
        let needed = seg_offset + take;
        if seg.bytes.len() < needed {
            seg.bytes.resize(needed, 0);
        }
        seg.bytes[seg_offset..needed].copy_from_slice(&data[offset..offset + take]);
        seg.start_lsn = seg.start_lsn.min(pos);
        seg.end_lsn = seg.end_lsn.max(pos + take as u64);
        seg.first_ms = seg.first_ms.min(timestamp_ms);
        seg.last_ms = seg.last_ms.max(timestamp_ms);
        offset += take;
        pos += take as u64;
    }
    // Record index entries attach to the segment containing the record
    // end (where the last byte landed).
    let last_segno = end_lsn.saturating_sub(1) / segment_size;
    if let Some(seg) = segments.iter_mut().find(|seg| seg.segno == last_segno) {
        seg.record_count += 1;
        seg.records.push((start_lsn, end_lsn, timestamp_ms));
    }
    Ok(())
}

fn wal_segments_to_engine(stream: WalStream) -> Vec<EngineSegment> {
    stream
        .segments
        .into_iter()
        .map(|seg| {
            let name = wal_segment_name(seg.timeline, seg.segno);
            let mut index = seg.index_prefix;
            for (start, end, ts) in &seg.records {
                let _ = writeln!(
                    index,
                    "{{\"start_lsn\":{start},\"end_lsn\":{end},\"timestamp_ms\":{ts}}}"
                );
            }
            let start = DbPosition {
                lsn: Some(seg.start_lsn),
                timeline: Some(seg.timeline),
                ..DbPosition::default()
            };
            let end = DbPosition {
                lsn: Some(seg.end_lsn),
                timeline: Some(seg.timeline),
                ..DbPosition::default()
            };
            EngineSegment {
                name,
                bytes: seg.bytes,
                start,
                end,
                first_ms: seg.first_ms,
                last_ms: seg.last_ms,
                record_count: seg.record_count,
                index: Some(EngineFile {
                    name: format!(
                        "{}.records.jsonl",
                        wal_segment_name(seg.timeline, seg.segno)
                    ),
                    bytes: index.into_bytes(),
                }),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Authentication helpers
// ---------------------------------------------------------------------------

fn require_password<'a>(password: Option<&'a str>, method: &str) -> Result<&'a str> {
    password.ok_or_else(|| {
        VaultError::Corrupt(format!(
            "postgres: server requested {method} authentication but no password_ref is configured"
        ))
    })
}

fn md5_hex(bytes: &[u8]) -> String {
    use md5::Digest as _;
    wire::hex(md5::Md5::digest(bytes).as_slice())
}

// ---------------------------------------------------------------------------
// Protocol message parsing
// ---------------------------------------------------------------------------

/// Result of a simple query.
#[derive(Clone, Debug, Default)]
#[allow(dead_code)]
pub(crate) struct PgResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub tag: String,
}

fn parse_row_description(payload: &[u8]) -> Result<Vec<String>> {
    let mut r = Reader::new(payload);
    let count = r.u16_be()? as usize;
    let mut columns = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let name = r.cstring_utf8()?;
        r.take(4 + 2 + 4 + 2 + 4 + 2)?;
        columns.push(name);
    }
    Ok(columns)
}

fn parse_data_row(payload: &[u8]) -> Result<Vec<Option<String>>> {
    let mut r = Reader::new(payload);
    let count = r.u16_be()? as usize;
    if count > 65535 {
        return Err(VaultError::Corrupt(
            "postgres: excessive data row columns".to_string(),
        ));
    }
    let mut row = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let len = r.i32_be()?;
        if len < 0 {
            row.push(None);
        } else {
            let bytes = r.take(len as usize)?;
            row.push(Some(String::from_utf8_lossy(bytes).to_string()));
        }
    }
    Ok(row)
}

fn pg_error(payload: &[u8]) -> VaultError {
    let mut r = Reader::new(payload);
    let mut severity = String::new();
    let mut code = String::new();
    let mut message = String::new();
    let mut detail = String::new();
    while r.remaining() > 0 {
        let field = r.u8().unwrap_or(0);
        if field == 0 {
            break;
        }
        let value = r.cstring_utf8().unwrap_or_default();
        match field {
            b'S' => severity = value,
            b'C' => code = value,
            b'M' => message = value,
            b'D' => detail = value,
            _ => {}
        }
    }
    let text = format!("postgres: {severity} {code}: {message}")
        .trim()
        .to_string();
    if detail.is_empty() {
        VaultError::Corrupt(text)
    } else {
        VaultError::Corrupt(format!("{text} ({detail})"))
    }
}

fn validate_rel_path(name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
    {
        return Err(VaultError::Corrupt(format!(
            "postgres: unsafe base backup file name `{name}`"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SQL value formatting
// ---------------------------------------------------------------------------

fn pg_quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn pg_quote_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn is_numeric_type(data_type: &str) -> bool {
    let lower = data_type.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "smallint"
            | "integer"
            | "bigint"
            | "numeric"
            | "real"
            | "double precision"
            | "boolean"
            | "serial"
            | "bigserial"
            | "smallserial"
    )
}

fn format_pg_value(data_type: &str, value: Option<&str>) -> String {
    match value {
        None => "NULL".to_string(),
        Some(text) => {
            if is_numeric_type(data_type)
                && !text.is_empty()
                && text
                    .chars()
                    .all(|ch| ch.is_ascii_digit() || matches!(ch, '-' | '+' | '.' | 'e' | 'E'))
            {
                text.to_string()
            } else if data_type.eq_ignore_ascii_case("boolean") && matches!(text, "t" | "f") {
                if text == "t" { "true" } else { "false" }.to_string()
            } else {
                pg_quote_literal(text)
            }
        }
    }
}

/// Build a deterministic logical SQL dump.
fn logical_dump(
    conn: &mut PgConn,
    source: &DbSource,
    now_ms: u64,
) -> Result<(String, Vec<String>)> {
    let server_version = conn.server_version().unwrap_or_default();
    let tables = conn.simple_query(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind = 'r' AND n.nspname = 'public' ORDER BY c.relname",
    )?;
    let mut dump = String::new();
    dump.push_str("-- Limnium PostgreSQL logical dump\n");
    let _ = writeln!(dump, "-- source: {}", source.id);
    let _ = writeln!(dump, "-- server_version: {server_version}");
    let _ = writeln!(dump, "-- generated_ms: {now_ms}");
    dump.push_str("BEGIN;\n");
    let mut dumped_tables = Vec::new();
    for row in &tables.rows {
        let Some(table) = row.first().and_then(|value| value.as_deref()) else {
            continue;
        };
        let escaped_table = table.replace('\'', "''");
        let columns = conn.simple_query(&format!(
            "SELECT column_name, data_type FROM information_schema.columns \
             WHERE table_schema = 'public' AND table_name = '{escaped_table}' \
             ORDER BY ordinal_position"
        ))?;
        let mut col_names = Vec::new();
        let mut col_types = Vec::new();
        for col in &columns.rows {
            if let Some(name) = col.first().and_then(|v| v.as_deref()) {
                col_names.push(name.to_string());
                col_types.push(
                    col.get(1)
                        .and_then(|v| v.as_deref())
                        .unwrap_or("text")
                        .to_string(),
                );
            }
        }
        if col_names.is_empty() {
            continue;
        }
        let definition: Vec<String> = col_names
            .iter()
            .zip(col_types.iter())
            .map(|(name, data_type)| format!("{} {data_type}", pg_quote_ident(name)))
            .collect();
        let _ = writeln!(
            dump,
            "CREATE TABLE {}.{} ({});",
            pg_quote_ident("public"),
            pg_quote_ident(table),
            definition.join(", ")
        );
        let data = conn.simple_query(&format!(
            "SELECT * FROM {}.{}",
            pg_quote_ident("public"),
            pg_quote_ident(table)
        ))?;
        let mut tuples: Vec<String> = data
            .rows
            .iter()
            .map(|row| {
                let values: Vec<String> = col_types
                    .iter()
                    .enumerate()
                    .map(|(idx, data_type)| {
                        format_pg_value(data_type, row.get(idx).and_then(|v| v.as_deref()))
                    })
                    .collect();
                format!("({})", values.join(", "))
            })
            .collect();
        tuples.sort();
        let column_list: Vec<String> = col_names.iter().map(|name| pg_quote_ident(name)).collect();
        for tuple in tuples {
            let _ = writeln!(
                dump,
                "INSERT INTO {}.{} ({}) VALUES {};",
                pg_quote_ident("public"),
                pg_quote_ident(table),
                column_list.join(", "),
                tuple
            );
        }
        dumped_tables.push(table.to_string());
    }
    dump.push_str("COMMIT;\n");
    Ok((dump, dumped_tables))
}

// ---------------------------------------------------------------------------
// Backup
// ---------------------------------------------------------------------------

fn physical_base_files(
    files: Vec<(String, Vec<u8>)>,
    recptr: u64,
    timeline: u32,
    systemid: &str,
) -> (Vec<EngineFile>, serde_json::Value) {
    let mut base_files = Vec::new();
    let mut manifest_entries = Vec::new();
    for (name, data) in files {
        let sha = wire::sha256_hex(&data);
        manifest_entries.push(serde_json::json!({
            "name": name,
            "bytes": data.len(),
            "sha256": sha,
        }));
        base_files.push(EngineFile {
            name: format!("base/{name}"),
            bytes: data,
        });
    }
    let mut meta = serde_json::json!({
        "backup_method": "physical",
        "recptr_lsn": recptr,
        "recptr": format_lsn(recptr),
        "timeline": timeline,
        "systemid": systemid,
        "files": manifest_entries.clone(),
    });
    meta["base_files"] = serde_json::Value::Array(manifest_entries);
    (base_files, meta)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn backup(cx: &mut BackupCtx<'_>) -> Result<EngineBackup> {
    let source = cx.source;
    match cx.kind {
        DbBackupKind::Full => {
            let mut conn = PgConn::connect(source, cx.backend, true)?;
            let (systemid, timeline, _xlogpos) = conn.identify_system()?;
            let (recptr, files) = conn.base_backup(&format!("limnium-{}", source.id))?;
            conn.close();
            let (base_files, meta) = physical_base_files(files, recptr, timeline, &systemid);
            let position = DbPosition {
                lsn: Some(recptr),
                timeline: Some(timeline),
                ..DbPosition::default()
            };
            Ok(EngineBackup {
                base_files,
                base_position: position.clone(),
                end_position: position,
                segments: Vec::new(),
                meta,
                notes: vec![format!(
                    "physical BASE_BACKUP from {} (timeline {timeline})",
                    format_lsn(recptr)
                )],
            })
        }
        DbBackupKind::Snapshot => {
            let mut conn = PgConn::connect(source, cx.backend, false)?;
            let lsn = conn.current_wal_lsn()?;
            let (dump, tables) = logical_dump(&mut conn, source, cx.now_ms)?;
            conn.close();
            let position = DbPosition {
                lsn: Some(lsn),
                ..DbPosition::default()
            };
            Ok(EngineBackup {
                base_files: vec![EngineFile {
                    name: "dump.sql".to_string(),
                    bytes: dump.into_bytes(),
                }],
                base_position: position.clone(),
                end_position: position,
                segments: Vec::new(),
                meta: serde_json::json!({
                    "backup_method": "logical",
                    "tables": tables,
                    "wal_lsn": lsn,
                    "wal_position": format_lsn(lsn),
                }),
                notes: vec![format!(
                    "logical SQL snapshot of {} table(s) at WAL {}",
                    tables.len(),
                    format_lsn(lsn)
                )],
            })
        }
        DbBackupKind::Log => {
            let base = cx.previous.latest_base().ok_or_else(|| {
                VaultError::InvalidInput(format!(
                    "postgres source `{}`: WAL archiving needs a base backup first",
                    source.id
                ))
            })?;
            let start_lsn = cx
                .previous
                .checkpoint
                .lsn
                .or(base.manifest.base_position.lsn)
                .ok_or_else(|| {
                    VaultError::Corrupt(format!(
                        "postgres source `{}`: base/state has no WAL LSN to resume from",
                        source.id
                    ))
                })?;
            let mut conn = PgConn::connect(source, cx.backend, true)?;
            let (_systemid, timeline, _xlogpos) = conn.identify_system()?;
            let timeline_use = cx.previous.checkpoint.timeline.unwrap_or(timeline);
            let segment_size = source.options.wal_segment_bytes();
            let start_segno = start_lsn / segment_size;
            let start_name = wal_segment_name(timeline_use, start_segno);
            let seed = if let Some(existing) = cx
                .previous
                .segments
                .iter()
                .find(|seg| seg.name == start_name)
            {
                let bytes = super::read_snapshot_file(
                    &mut *cx.vault,
                    existing.snapshot_seq,
                    &format!("logs/{}", existing.name),
                    Some(existing.sha256.as_str()),
                )?;
                let index_prefix = if let Some(index) = &existing.index {
                    let raw = super::read_snapshot_file(
                        &mut *cx.vault,
                        existing.snapshot_seq,
                        &index.path,
                        Some(index.sha256.as_str()),
                    )?;
                    String::from_utf8_lossy(&raw).to_string()
                } else {
                    String::new()
                };
                Some(WalSeed {
                    segno: start_segno,
                    bytes,
                    start_lsn: existing.start.lsn.unwrap_or(start_lsn),
                    end_lsn: existing.end.lsn.unwrap_or(start_lsn),
                    first_ms: existing.first_ms,
                    last_ms: existing.last_ms,
                    record_count: existing.record_count,
                    index_prefix,
                })
            } else {
                None
            };
            let stream = conn.stream_wal(
                start_lsn,
                Some(timeline_use),
                segment_size,
                cx.max_log_records,
                seed.as_ref(),
            )?;
            conn.close();
            let end_lsn = stream.end_lsn;
            let records = stream.records;
            let truncated = stream.truncated;
            let segments = wal_segments_to_engine(stream);
            let end_position = DbPosition {
                lsn: Some(end_lsn),
                timeline: Some(timeline_use),
                ..DbPosition::default()
            };
            let mut notes = vec![format!(
                "streamed {records} WAL record(s) from {} to {} into {} segment(s)",
                format_lsn(start_lsn),
                format_lsn(end_lsn),
                segments.len()
            )];
            if truncated {
                notes.push(
                    "stream stopped at --max-log-records; checkpoint persisted for resume"
                        .to_string(),
                );
            }
            Ok(EngineBackup {
                base_files: Vec::new(),
                base_position: base.manifest.base_position.clone(),
                end_position,
                segments,
                meta: serde_json::json!({
                    "backup_method": "wal_stream",
                    "start_lsn": start_lsn,
                    "end_lsn": end_lsn,
                    "timeline": timeline_use,
                    "records": records,
                    "segment_bytes": segment_size,
                    "truncated": truncated,
                }),
                notes,
            })
        }
        other => Err(VaultError::InvalidInput(format!(
            "postgres source `{}` does not support {} backups",
            source.id,
            other.as_str()
        ))),
    }
}

pub(crate) fn estimate(cx: &BackupCtx<'_>) -> Result<EngineEstimate> {
    let source = cx.source;
    let mut conn = PgConn::connect(source, cx.backend, false)?;
    let lsn = conn.current_wal_lsn()?;
    let version = conn.server_version().unwrap_or_default();
    conn.close();
    let mut notes = vec![format!(
        "postgres {version}: current WAL position {}",
        format_lsn(lsn)
    )];
    let log_hint =
        cx.previous.checkpoint.lsn.and_then(
            |prev| {
                if lsn > prev {
                    Some(lsn - prev)
                } else {
                    None
                }
            },
        );
    if cx.previous.checkpoint.lsn.is_none() && !cx.kind.is_base() {
        notes.push("no WAL checkpoint yet".to_string());
    }
    Ok(EngineEstimate {
        position: DbPosition {
            lsn: Some(lsn),
            ..DbPosition::default()
        },
        base_bytes_hint: None,
        log_bytes_hint: log_hint,
        notes,
    })
}

// ---------------------------------------------------------------------------
// Restore / PITR
// ---------------------------------------------------------------------------

struct WalIndexRecord {
    end_lsn: u64,
    timestamp_ms: u64,
}

fn read_segment_index(
    vault: &mut crate::Vault,
    segment: &DbLogSegment,
) -> Result<Vec<WalIndexRecord>> {
    let Some(index) = &segment.index else {
        return Err(VaultError::Corrupt(format!(
            "postgres: WAL segment `{}` has no record index",
            segment.name
        )));
    };
    let bytes = super::read_snapshot_file(
        vault,
        segment.snapshot_seq,
        &index.path,
        Some(index.sha256.as_str()),
    )?;
    let mut records = Vec::new();
    for line in String::from_utf8_lossy(&bytes).lines() {
        if line.trim().is_empty() {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(line).map_err(|error| {
            VaultError::Corrupt(format!("postgres: WAL index `{}`: {error}", segment.name))
        })?;
        let Some(end_lsn) = value.get("end_lsn").and_then(serde_json::Value::as_u64) else {
            return Err(VaultError::Corrupt(format!(
                "postgres: WAL index `{}` missing end_lsn",
                segment.name
            )));
        };
        let timestamp_ms = value
            .get("timestamp_ms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        records.push(WalIndexRecord {
            end_lsn,
            timestamp_ms,
        });
    }
    Ok(records)
}

fn format_pg_time(ms: u64) -> String {
    let civil = crate::civil_time::civil_from_ms(ms);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}+00",
        civil.year,
        civil.month,
        civil.day,
        civil.hour,
        civil.minute,
        civil.second,
        ms % 1000
    )
}

#[allow(clippy::too_many_lines)]
pub(crate) fn restore(ctx: &mut RestoreCtx<'_>) -> Result<EngineRestore> {
    let source = ctx.source;
    let base_id = ctx.base.id.clone();
    let base_snapshot = ctx.base.snapshot_seq;
    let base_lsn = ctx.base.manifest.base_position.lsn.unwrap_or(0);
    let timeline = ctx
        .base
        .manifest
        .meta
        .get("timeline")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(1) as u32;
    let base_files: Vec<DbFileRecord> = ctx.base.manifest.files.clone();
    // Copy base files out of the vault.
    let mut written = Vec::new();
    let mut files = Vec::new();
    for file in &base_files {
        let bytes = super::read_snapshot_file(
            &mut *ctx.vault,
            base_snapshot,
            &file.path,
            Some(file.sha256.as_str()),
        )?;
        let rel = file
            .path
            .strip_prefix(&format!("backups/{base_id}/"))
            .unwrap_or(&file.path);
        written.push(super::write_out(ctx.to, rel, &bytes, ctx.overwrite)?);
        files.push(rel.to_string());
    }
    let manifest_meta = ctx.base.manifest.meta.clone();
    let method = manifest_meta
        .get("backup_method")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("physical");

    if ctx.target_time_ms.is_none() && ctx.target_lsn.is_none() {
        // Plain base restore.
        let mut meta = serde_json::json!({
            "backup_method": method,
            "base_backup": base_id,
            "position": ctx.base.manifest.position,
            "base_files": files,
        });
        if method == "logical" {
            meta["dump"] = serde_json::json!("dump.sql");
        }
        let note = format!(
            "restored {} base file(s) from backup `{base_id}`",
            written.len()
        );
        return Ok(EngineRestore {
            files: written,
            used_segments: Vec::new(),
            target_position: ctx.base.manifest.position.clone(),
            meta,
            notes: vec![note],
        });
    }

    // PITR: verify every segment's checksum (corruption detection).
    for segment in ctx.segments {
        let _ = super::read_segment(&mut *ctx.vault, segment)?;
    }

    let mut target_lsn = ctx.target_lsn;
    let target_time = ctx.target_time_ms;
    if target_lsn.is_none() {
        let target_ms = target_time.ok_or_else(|| {
            VaultError::InvalidInput("postgres PITR needs a target time or LSN".to_string())
        })?;
        let mut selected_end: Option<(u64, u64)> = None;
        for segment in ctx.segments {
            for record in read_segment_index(&mut *ctx.vault, segment)? {
                if record.timestamp_ms <= target_ms
                    && selected_end.is_none_or(|(ts, _)| record.timestamp_ms >= ts)
                {
                    selected_end = Some((record.timestamp_ms, record.end_lsn));
                }
            }
        }
        let (_, lsn) = selected_end.ok_or_else(|| {
            VaultError::InvalidInput(format!(
                "PITR target {target_ms} precedes the first archived WAL record after base `{base_id}`"
            ))
        })?;
        target_lsn = Some(lsn);
    }
    let target_lsn = target_lsn.ok_or_else(|| {
        VaultError::InvalidInput("postgres PITR target resolves to no LSN".to_string())
    })?;
    if target_lsn < base_lsn {
        return Err(VaultError::InvalidInput(format!(
            "PITR target LSN {} predates base backup LSN {}",
            format_lsn(target_lsn),
            format_lsn(base_lsn)
        )));
    }
    let mut used = Vec::new();
    let mut wal_bytes_total: u64 = 0;
    for segment in ctx.segments {
        let seg_start = segment.start.lsn.unwrap_or(0);
        let seg_end = segment.end.lsn.unwrap_or(0);
        if seg_end <= base_lsn || seg_start >= target_lsn {
            continue;
        }
        let bytes = super::read_segment(&mut *ctx.vault, segment)?;
        wal_bytes_total = wal_bytes_total.saturating_add(bytes.len() as u64);
        let rel = format!("wal/{}", segment.name);
        written.push(super::write_out(ctx.to, &rel, &bytes, ctx.overwrite)?);
        used.push(segment.name.clone());
    }
    let tli = ctx
        .segments
        .last()
        .and_then(|segment| segment.end.timeline)
        .unwrap_or(timeline);
    let target_position = DbPosition {
        lsn: Some(target_lsn),
        timeline: Some(tli),
        ..DbPosition::default()
    };
    let mut auto_conf = format!(
        "# Limnium PITR recovery configuration (postgres, source {})\n\
         restore_command = 'cp \"{}/wal/%f\" \"%p\"'\n",
        source.id,
        ctx.to.display(),
    );
    if let Some(ms) = target_time {
        let _ = writeln!(auto_conf, "recovery_target_time = '{}'", format_pg_time(ms));
    }
    let _ = writeln!(
        auto_conf,
        "recovery_target_lsn = '{}'\nrecovery_target_inclusive = on\nrecovery_target_timeline = 'latest'\nrecovery_target_action = 'promote'",
        format_lsn(target_lsn)
    );
    written.push(super::write_out(
        ctx.to,
        "recovery.signal",
        b"",
        ctx.overwrite,
    )?);
    written.push(super::write_out(
        ctx.to,
        "postgresql.auto.conf",
        auto_conf.as_bytes(),
        ctx.overwrite,
    )?);
    let meta = serde_json::json!({
        "backup_method": method,
        "base_backup": base_id,
        "base_lsn": format_lsn(base_lsn),
        "target_lsn": format_lsn(target_lsn),
        "target_lsn_numeric": target_lsn,
        "target_time_ms": target_time,
        "timeline": tli,
        "wal_segments": used,
        "wal_bytes": wal_bytes_total,
        "recovery_config": "postgresql.auto.conf",
        "recovery_signal": "recovery.signal",
    });
    Ok(EngineRestore {
        files: written,
        used_segments: used,
        target_position,
        meta,
        notes: vec![
            format!(
                "PostgreSQL PITR bundle: base `{base_id}` + {} WAL segment(s) to {}",
                ctx.segments.len(),
                format_lsn(target_lsn)
            ),
            "PostgreSQL replays the WAL segments and stops at recovery_target_time/recovery_target_lsn; copy `base/` over PGDATA and start the server with `recovery.signal` present".to_string(),
        ],
    })
}
