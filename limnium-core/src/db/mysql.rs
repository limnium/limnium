//! MySQL / MariaDB client/server protocol client + binlog streaming (#302).
//!
//! Pure Rust, no `mysql`/`libmariadb` C libraries and no `mysqldump`/
//! `mysqlbinlog` subprocesses.
//!
//! * Handshake v10 with `mysql_native_password` (SHA-1 scramble),
//!   `caching_sha2_password` (fast-auth scramble; full auth over TLS),
//!   `sha256_password` over TLS, and `mysql_clear_password` over TLS;
//!   TLS via `CLIENT_SSL` + `SSLRequest` using the shared rustls client.
//! * `COM_QUERY` result-set parsing (column definitions, rows, EOF/OK/ERR).
//! * Consistent logical snapshot: `FLUSH TABLES WITH READ LOCK` (optional)
//!   → `SHOW MASTER STATUS` → `START TRANSACTION WITH CONSISTENT SNAPSHOT`
//!   → `UNLOCK TABLES` → `SHOW CREATE TABLE` / `SELECT *` per table →
//!   `COMMIT`; deterministic SQL dump.
//! * Binlog streaming via `COM_BINLOG_DUMP` (non-blocking) with
//!   CRC32 event-checksum verification, `FORMAT_DESCRIPTION`,
//!   `ROTATE`, `GTID`, `QUERY_EVENT` decoding, raw segment archiving and
//!   a per-event JSONL index used for timestamp-accurate PITR replay
//!   (statement-based `QUERY_EVENT`s up to the target timestamp).

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};

use sha1::Sha1;
use sha2::{Digest as _, Sha256};

use crate::credentials::KeychainBackend;
use crate::error::{Result, VaultError};

use super::transport::{connect_tcp, resolve_credentials, start_tls, timeout_for, DbStream};
use super::wire::{self, Reader, Writer};
use super::{
    BackupCtx, DbBackupKind, DbLogSegment, DbPosition, DbSource, EngineBackup, EngineEstimate,
    EngineFile, EngineRestore, EngineSegment, RestoreCtx,
};

// Capability flags.
const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_SSL: u32 = 0x0000_0800;
const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;

// Commands.
const COM_QUIT: u8 = 0x01;
const COM_QUERY: u8 = 0x03;
const COM_BINLOG_DUMP: u8 = 0x12;

// Binlog event types.
const EVENT_QUERY: u8 = 2;
const EVENT_STOP: u8 = 3;
const EVENT_ROTATE: u8 = 4;
const EVENT_FORMAT_DESCRIPTION: u8 = 15;
const EVENT_GTID: u8 = 33;

// Column types used by SQL value formatting.
const TYPE_DECIMAL: u8 = 0x00;
const TYPE_TINY: u8 = 0x01;
const TYPE_SHORT: u8 = 0x02;
const TYPE_LONG: u8 = 0x03;
const TYPE_FLOAT: u8 = 0x04;
const TYPE_DOUBLE: u8 = 0x05;
const TYPE_LONGLONG: u8 = 0x08;
const TYPE_INT24: u8 = 0x09;
const TYPE_YEAR: u8 = 0x0D;
const TYPE_BIT: u8 = 0x10;
const TYPE_NEWDECIMAL: u8 = 0xF6;

/// One MySQL protocol connection.
pub(crate) struct MysqlConn {
    stream: DbStream,
    seq: u8,
    server_version: String,
    /// The schema (database) the connection is using.
    schema: String,
}

/// Column definition parsed from a result set.
#[derive(Clone, Debug, Default)]
struct ColumnDef {
    name: String,
    column_type: u8,
}

/// One parsed query result.
#[derive(Clone, Debug, Default)]
pub(crate) struct MysqlResult {
    columns: Vec<ColumnDef>,
    rows: Vec<Vec<Option<Vec<u8>>>>,
}

impl MysqlResult {
    fn text(&self, row: usize, col: usize) -> Option<String> {
        self.rows
            .get(row)
            .and_then(|r| r.get(col))
            .and_then(|v| v.as_ref())
            .map(|bytes| String::from_utf8_lossy(bytes).to_string())
    }
}

impl MysqlConn {
    /// Open and authenticate a connection.
    pub(crate) fn connect(source: &DbSource, backend: &dyn KeychainBackend) -> Result<Self> {
        let creds = resolve_credentials(source, backend)?;
        let timeout = timeout_for(source);
        let mut stream =
            DbStream::Plain(connect_tcp(&source.host, source.effective_port(), timeout)?);
        let mut seq = 0u8;
        seq = seq.wrapping_add(1);
        let handshake = read_packet(&mut stream, &mut seq)?;
        if handshake.first() == Some(&0xFF) {
            return Err(mysql_error(&handshake));
        }
        let initial = parse_handshake(&handshake)?;
        let server_caps = initial.capabilities;
        let use_tls = source.tls.mode.enabled() && (server_caps & CLIENT_SSL) != 0;
        if source.tls.mode.required() && !use_tls {
            return Err(VaultError::Corrupt(format!(
                "mysql source `{}`: server does not advertise CLIENT_SSL but tls.mode={}",
                source.id,
                source.tls.mode.as_str()
            )));
        }
        let mut client_caps = CLIENT_LONG_PASSWORD
            | CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONNECTION
            | CLIENT_TRANSACTIONS;
        if !source.database_name().is_empty() {
            client_caps |= CLIENT_CONNECT_WITH_DB;
        }
        if (server_caps & CLIENT_PLUGIN_AUTH) != 0 {
            client_caps |= CLIENT_PLUGIN_AUTH;
        }
        if use_tls {
            client_caps |= CLIENT_SSL;
            // SSLRequest: capabilities, max packet size, charset, 23 zeros.
            let mut req = Writer::with_capacity(32);
            req.u32_le(client_caps);
            req.u32_le(16 * 1024 * 1024);
            req.u8(45); // utf8mb4_general_ci
            req.bytes(&[0u8; 23]);
            write_packet(&mut stream, seq, req.as_slice())?;
            seq = seq.wrapping_add(1);
            stream = match stream {
                DbStream::Plain(tcp) => start_tls(tcp, &source.tls, &source.host)?,
                tls @ DbStream::Tls(_) => tls,
            };
        }
        let password = creds.password.as_ref().map(|p| p.expose().to_string());
        let plugin = if initial.plugin.is_empty() {
            "mysql_native_password".to_string()
        } else {
            initial.plugin.clone()
        };
        let auth_response = scramble(&plugin, password.as_deref(), &initial.salt, use_tls)?;
        let mut response = Writer::new();
        response.u32_le(client_caps);
        response.u32_le(16 * 1024 * 1024);
        response.u8(45);
        response.bytes(&[0u8; 23]);
        response.cstring(&creds.username);
        response.u8(u8::try_from(auth_response.len()).unwrap_or(0));
        response.bytes(&auth_response);
        if !source.database_name().is_empty() {
            response.cstring(source.database_name());
        }
        if (client_caps & CLIENT_PLUGIN_AUTH) != 0 {
            response.cstring(&plugin);
        }
        write_packet(&mut stream, seq, response.as_slice())?;
        let mut conn = Self {
            stream,
            seq: seq.wrapping_add(1),
            server_version: initial.server_version,
            schema: source.database_name().to_string(),
        };
        conn.finish_auth(password.as_deref(), &plugin, &initial.salt, use_tls)?;
        Ok(conn)
    }

    fn finish_auth(
        &mut self,
        password: Option<&str>,
        plugin: &str,
        salt: &[u8],
        tls: bool,
    ) -> Result<()> {
        let mut current_plugin = plugin.to_string();
        let mut current_salt = salt.to_vec();
        loop {
            let packet = self.read_packet()?;
            match packet.first().copied() {
                Some(0x00) => return Ok(()),
                Some(0xFF) => return Err(mysql_error(&packet)),
                Some(0xFE) => {
                    // AuthSwitchRequest: plugin name cstring + salt.
                    let mut r = Reader::new(&packet[1..]);
                    let new_plugin = r.cstring_utf8()?;
                    let new_salt = r.peek_rest().to_vec();
                    let response = scramble(&new_plugin, password, &new_salt, tls)?;
                    self.write_packet(&response)?;
                    current_plugin = new_plugin;
                    current_salt = new_salt;
                }
                Some(0x01) => {
                    let more = &packet[1..];
                    if current_plugin == "caching_sha2_password" {
                        match more.first().copied() {
                            Some(0x03) => {
                                // Fast auth success; an OK packet follows.
                                let ok = self.read_packet()?;
                                if ok.first() == Some(&0xFF) {
                                    return Err(mysql_error(&ok));
                                }
                                return Ok(());
                            }
                            Some(0x04) => {
                                if !tls {
                                    return Err(VaultError::Corrupt(
                                        "mysql: caching_sha2_password full authentication needs TLS \
                                         (use tls.mode=require or a mysql_native_password account)"
                                            .to_string(),
                                    ));
                                }
                                let secret = password.unwrap_or("");
                                let mut msg = secret.as_bytes().to_vec();
                                msg.push(0);
                                self.write_packet(&msg)?;
                            }
                            _ => {
                                return Err(VaultError::Corrupt(
                                    "mysql: unexpected caching_sha2_password auth data".to_string(),
                                ));
                            }
                        }
                    } else {
                        return Err(VaultError::Corrupt(format!(
                            "mysql: unexpected auth-more-data for plugin {current_plugin} (salt len {})",
                            current_salt.len()
                        )));
                    }
                }
                _ => {
                    return Err(VaultError::Corrupt(
                        "mysql: unexpected authentication reply".to_string(),
                    ));
                }
            }
        }
    }

    fn read_packet(&mut self) -> Result<Vec<u8>> {
        read_packet(&mut self.stream, &mut self.seq)
    }

    fn write_packet(&mut self, payload: &[u8]) -> Result<()> {
        write_packet(&mut self.stream, self.seq, payload)?;
        self.seq = self.seq.wrapping_add(1);
        Ok(())
    }

    fn command(&mut self, cmd: u8, payload: &[u8]) -> Result<()> {
        self.seq = 0;
        let mut body = Vec::with_capacity(payload.len() + 1);
        body.push(cmd);
        body.extend_from_slice(payload);
        write_packet(&mut self.stream, self.seq, &body)?;
        self.seq = 1;
        Ok(())
    }

    /// Run `COM_QUERY`, returning rows/columns or an error.
    pub(crate) fn query(&mut self, sql: &str) -> Result<MysqlResult> {
        self.command(COM_QUERY, sql.as_bytes())?;
        let first = self.read_packet()?;
        match first.first().copied() {
            Some(0x00) => return Ok(MysqlResult::default()),
            Some(0xFF) => return Err(mysql_error(&first)),
            Some(0xFE) if first.len() < 9 => return Ok(MysqlResult::default()),
            Some(_) => {}
            None => {
                return Err(VaultError::Corrupt(
                    "mysql: empty query response".to_string(),
                ));
            }
        }
        let mut pos = 0usize;
        let column_count = lenenc_int(&first, &mut pos)
            .ok_or_else(|| VaultError::Corrupt("mysql: invalid column-count packet".to_string()))?
            as usize;
        if column_count > 4096 {
            return Err(VaultError::Corrupt(format!(
                "mysql: excessive column count {column_count}"
            )));
        }
        let mut columns = Vec::with_capacity(column_count);
        for _ in 0..column_count {
            let packet = self.read_packet()?;
            if packet.first() == Some(&0xFF) {
                return Err(mysql_error(&packet));
            }
            columns.push(parse_column_def(&packet).unwrap_or_default());
        }
        // EOF packet after column definitions (CLIENT_DEPRECATE_EOF is off).
        let terminator = self.read_packet()?;
        if terminator.first() == Some(&0xFF) {
            return Err(mysql_error(&terminator));
        }
        let mut rows = Vec::new();
        loop {
            let packet = self.read_packet()?;
            match packet.first().copied() {
                Some(0xFF) => return Err(mysql_error(&packet)),
                Some(0xFE) if packet.len() < 9 => break,
                Some(_) => rows.push(parse_row(&packet, column_count)?),
                None => {
                    return Err(VaultError::Corrupt(
                        "mysql: truncated result row".to_string(),
                    ));
                }
            }
        }
        Ok(MysqlResult { columns, rows })
    }

    /// Run a query expecting an OK packet only.
    fn exec(&mut self, sql: &str) -> Result<()> {
        let _ = self.query(sql)?;
        Ok(())
    }

    fn close(&mut self) {
        let _ = self.command(COM_QUIT, &[]);
    }
}

fn read_packet(stream: &mut DbStream, seq: &mut u8) -> Result<Vec<u8>> {
    let (length, packet_seq) = {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).map_err(|error| {
            VaultError::Corrupt(format!("mysql: connection closed/read error: {error}"))
        })?;
        let length =
            usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
        (length, header[3])
    };
    *seq = packet_seq.wrapping_add(1);
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

fn write_packet(stream: &mut DbStream, seq: u8, payload: &[u8]) -> Result<()> {
    let mut header = [0u8; 4];
    let length = payload.len().min(0xFF_FFFF);
    header[0] = (length & 0xFF) as u8;
    header[1] = ((length >> 8) & 0xFF) as u8;
    header[2] = ((length >> 16) & 0xFF) as u8;
    header[3] = seq;
    stream.write_all(&header)?;
    stream.write_all(&payload[..length])?;
    stream.flush()?;
    Ok(())
}

struct Handshake {
    server_version: String,
    capabilities: u32,
    salt: Vec<u8>,
    plugin: String,
}

fn parse_handshake(payload: &[u8]) -> Result<Handshake> {
    let mut r = Reader::new(payload);
    let protocol = r.u8()?;
    if protocol != 10 {
        return Err(VaultError::Corrupt(format!(
            "mysql: unsupported handshake protocol version {protocol}"
        )));
    }
    let server_version = r.cstring_utf8()?;
    let _connection_id = r.u32_le()?;
    let part1 = r.take(8)?.to_vec();
    let _filler = r.u8()?;
    let cap_lower = u32::from(r.u16_le()?);
    let _charset = r.u8()?;
    let _status = r.u16_le()?;
    let cap_upper = u32::from(r.u16_le()?);
    let mut capabilities = cap_lower | (cap_upper << 16);
    let auth_len = r.u8()?;
    let _reserved = r.take(10)?;
    let mut salt = part1;
    if (capabilities & CLIENT_SECURE_CONNECTION) != 0 {
        let part2_len = std::cmp::max(13, usize::from(auth_len).saturating_sub(8));
        let part2 = r.take(part2_len)?;
        salt.extend_from_slice(part2);
        while salt.last() == Some(&0) {
            salt.pop();
        }
    }
    let plugin = if (capabilities & CLIENT_PLUGIN_AUTH) != 0 && r.remaining() > 0 {
        r.cstring_utf8().unwrap_or_default()
    } else {
        String::new()
    };
    if salt.len() > 20 {
        salt.truncate(20);
    }
    // Advertise only capabilities we implement.
    capabilities &= CLIENT_LONG_PASSWORD
        | CLIENT_CONNECT_WITH_DB
        | CLIENT_PROTOCOL_41
        | CLIENT_SSL
        | CLIENT_TRANSACTIONS
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH;
    Ok(Handshake {
        server_version,
        capabilities,
        salt,
        plugin,
    })
}

fn scramble(plugin: &str, password: Option<&str>, salt: &[u8], tls: bool) -> Result<Vec<u8>> {
    let Some(password) = password else {
        return Ok(Vec::new());
    };
    if password.is_empty() {
        return Ok(Vec::new());
    }
    match plugin {
        "mysql_native_password" => {
            let stage1 = Sha1::digest(password.as_bytes());
            let stage2 = Sha1::digest(stage1);
            let mut hasher = Sha1::new();
            hasher.update(salt);
            hasher.update(stage2);
            let stage3 = hasher.finalize();
            Ok(stage1
                .iter()
                .zip(stage3.iter())
                .map(|(a, b)| a ^ b)
                .collect())
        }
        "caching_sha2_password" => {
            let stage1 = Sha256::digest(password.as_bytes());
            let stage2 = Sha256::digest(stage1);
            let mut hasher = Sha256::new();
            hasher.update(stage2);
            hasher.update(salt);
            let stage3 = hasher.finalize();
            Ok(stage1
                .iter()
                .zip(stage3.iter())
                .map(|(a, b)| a ^ b)
                .collect())
        }
        "sha256_password" | "mysql_clear_password" => {
            if !tls {
                return Err(VaultError::Corrupt(format!(
                    "mysql: auth plugin {plugin} sends the password in clear text and requires TLS"
                )));
            }
            let mut out = password.as_bytes().to_vec();
            out.push(0);
            Ok(out)
        }
        other => Err(VaultError::Corrupt(format!(
            "mysql: unsupported authentication plugin `{other}`"
        ))),
    }
}

fn lenenc_int(payload: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *payload.get(*pos)?;
    *pos += 1;
    match first {
        0..=0xFA => Some(u64::from(first)),
        0xFB | 0xFF => None,
        0xFC => {
            let bytes = payload.get(*pos..*pos + 2)?;
            *pos += 2;
            Some(u64::from(u16::from_le_bytes([bytes[0], bytes[1]])))
        }
        0xFD => {
            let bytes = payload.get(*pos..*pos + 3)?;
            *pos += 3;
            Some(u64::from(bytes[0]) | (u64::from(bytes[1]) << 8) | (u64::from(bytes[2]) << 16))
        }
        0xFE => {
            let bytes = payload.get(*pos..*pos + 8)?;
            *pos += 8;
            Some(u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]))
        }
    }
}

fn lenenc_bytes<'a>(payload: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = lenenc_int(payload, pos)? as usize;
    let bytes = payload.get(*pos..*pos + len)?;
    *pos += len;
    Some(bytes)
}

fn parse_column_def(payload: &[u8]) -> Option<ColumnDef> {
    let mut pos = 0usize;
    let _catalog = lenenc_bytes(payload, &mut pos)?;
    let _schema = lenenc_bytes(payload, &mut pos)?;
    let _table = lenenc_bytes(payload, &mut pos)?;
    let _org_table = lenenc_bytes(payload, &mut pos)?;
    let name = String::from_utf8_lossy(lenenc_bytes(payload, &mut pos)?).to_string();
    let _org_name = lenenc_bytes(payload, &mut pos)?;
    let _fixed_len = lenenc_int(payload, &mut pos)?;
    let _charset = payload.get(pos..pos + 2)?;
    pos += 2;
    let _column_len = payload.get(pos..pos + 4)?;
    pos += 4;
    let column_type = *payload.get(pos)?;
    Some(ColumnDef { name, column_type })
}

fn parse_row(payload: &[u8], column_count: usize) -> Result<Vec<Option<Vec<u8>>>> {
    let mut pos = 0usize;
    let mut row = Vec::with_capacity(column_count);
    for _ in 0..column_count {
        let Some(&first) = payload.get(pos) else {
            return Err(VaultError::Corrupt(
                "mysql: truncated row packet".to_string(),
            ));
        };
        if first == 0xFB {
            pos += 1;
            row.push(None);
            continue;
        }
        let Some(value) = lenenc_bytes(payload, &mut pos) else {
            return Err(VaultError::Corrupt(
                "mysql: invalid length-encoded row value".to_string(),
            ));
        };
        row.push(Some(value.to_vec()));
    }
    Ok(row)
}

fn mysql_error(payload: &[u8]) -> VaultError {
    let mut r = Reader::new(payload);
    let _ = r.u8();
    let code = r.u16_le().unwrap_or(0);
    let mut sqlstate = String::new();
    if r.peek_rest().first() == Some(&b'#') {
        let _ = r.u8();
        if let Ok(state) = r.take(5) {
            sqlstate = String::from_utf8_lossy(state).to_string();
        }
    }
    let message = String::from_utf8_lossy(r.rest()).to_string();
    VaultError::Corrupt(format!("mysql: error {code} ({sqlstate}): {message}"))
}

// ---------------------------------------------------------------------------
// SQL dump
// ---------------------------------------------------------------------------

fn is_numeric_column(column_type: u8) -> bool {
    matches!(
        column_type,
        TYPE_DECIMAL
            | TYPE_TINY
            | TYPE_SHORT
            | TYPE_LONG
            | TYPE_FLOAT
            | TYPE_DOUBLE
            | TYPE_LONGLONG
            | TYPE_INT24
            | TYPE_YEAR
            | TYPE_BIT
            | TYPE_NEWDECIMAL
    )
}

fn mysql_quote_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

fn mysql_quote_value(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len() + 2);
    out.push('\'');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\0' => out.push_str("\\0"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\u{1a}' => out.push_str("\\Z"),
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

#[allow(clippy::too_many_lines)]
fn logical_snapshot(
    conn: &mut MysqlConn,
    source: &DbSource,
    now_ms: u64,
) -> Result<(Vec<u8>, Vec<String>, DbPosition)> {
    let lock_tables = source.options.lock_tables();
    conn.exec("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")?;
    if lock_tables {
        conn.exec("FLUSH TABLES WITH READ LOCK")?;
    }
    let master = conn.query("SHOW MASTER STATUS")?;
    let position = if master.rows.is_empty() {
        DbPosition::default()
    } else {
        DbPosition {
            binlog_file: master.text(0, 0),
            binlog_pos: master.text(0, 1).and_then(|text| text.parse::<u64>().ok()),
            gtid_set: master.text(0, 4).filter(|text| !text.is_empty()),
            ..DbPosition::default()
        }
    };
    conn.exec("START TRANSACTION WITH CONSISTENT SNAPSHOT")?;
    if lock_tables {
        conn.exec("UNLOCK TABLES")?;
    }
    if let Some(schema) = source.options.schema.as_deref() {
        if !schema.is_empty() {
            conn.exec(&format!("USE {}", mysql_quote_ident(schema)))?;
            conn.schema = schema.to_string();
        }
    }
    if conn.schema.is_empty() {
        if let Some(current) = conn.query("SELECT DATABASE()")?.text(0, 0) {
            if !current.is_empty() {
                conn.schema = current;
            }
        }
    }
    let schema = conn.schema.clone();
    if schema.is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "mysql source `{}`: no database selected (set database or options.schema)",
            source.id
        )));
    }
    let tables = conn.query("SHOW TABLES")?;
    let mut table_names: Vec<String> = (0..tables.rows.len())
        .filter_map(|row| tables.text(row, 0))
        .collect();
    table_names.sort();
    let mut dump = String::new();
    dump.push_str("-- Limnium MySQL logical dump\n");
    let _ = writeln!(dump, "-- source: {}", source.id);
    let _ = writeln!(dump, "-- server_version: {}", conn.server_version);
    let _ = writeln!(dump, "-- schema: {schema}");
    let _ = writeln!(dump, "-- generated_ms: {now_ms}");
    dump.push_str("SET FOREIGN_KEY_CHECKS=0;\n");
    let mut dumped = Vec::new();
    for table in &table_names {
        let create = conn.query(&format!("SHOW CREATE TABLE {}", mysql_quote_ident(table)))?;
        let Some(create_sql) = create.text(0, 1) else {
            continue;
        };
        let _ = writeln!(dump, "DROP TABLE IF EXISTS {};", mysql_quote_ident(table));
        dump.push_str(&create_sql);
        dump.push_str(";\n");
        let data = conn.query(&format!("SELECT * FROM {}", mysql_quote_ident(table)))?;
        let column_list: Vec<String> = data
            .columns
            .iter()
            .map(|column| mysql_quote_ident(&column.name))
            .collect();
        let mut tuples: Vec<String> = data
            .rows
            .iter()
            .map(|row| {
                let values: Vec<String> = row
                    .iter()
                    .enumerate()
                    .map(|(idx, value)| match value {
                        None => "NULL".to_string(),
                        Some(bytes) => {
                            let column_type = data
                                .columns
                                .get(idx)
                                .map_or(TYPE_LONG, |column| column.column_type);
                            let text = String::from_utf8_lossy(bytes);
                            if is_numeric_column(column_type)
                                && !text.is_empty()
                                && text.chars().all(|ch| {
                                    ch.is_ascii_digit() || matches!(ch, '-' | '.' | 'e' | 'E' | '+')
                                })
                            {
                                text.to_string()
                            } else {
                                mysql_quote_value(bytes)
                            }
                        }
                    })
                    .collect();
                format!("({})", values.join(", "))
            })
            .collect();
        tuples.sort();
        for tuple in tuples {
            let _ = writeln!(
                dump,
                "INSERT INTO {} ({}) VALUES {};",
                mysql_quote_ident(table),
                column_list.join(", "),
                tuple
            );
        }
        dumped.push(table.clone());
    }
    dump.push_str("SET FOREIGN_KEY_CHECKS=1;\n");
    dump.push_str("COMMIT;\n");
    let _ = conn.exec("COMMIT");
    Ok((dump.into_bytes(), dumped, position))
}

// ---------------------------------------------------------------------------
// Binlog streaming
// ---------------------------------------------------------------------------

struct BinlogEvent {
    timestamp_sec: u32,
    event_type: u8,
    log_pos: u64,
    payload: Vec<u8>,
    /// Decoded query text for `QUERY_EVENT`s.
    query: Option<String>,
    db: Option<String>,
    gtid: Option<String>,
}

struct BinlogStream {
    events: Vec<BinlogEvent>,
    end_position: DbPosition,
    truncated: bool,
}

impl MysqlConn {
    #[allow(clippy::too_many_lines)]
    fn stream_binlog(
        &mut self,
        file: &str,
        pos: u64,
        server_id: u32,
        max_records: Option<usize>,
        initial_checksum: bool,
    ) -> Result<BinlogStream> {
        let mut payload = Writer::new();
        payload.u16_le(0x01); // BINLOG_DUMP_NON_BLOCK: send EOF when caught up
        payload.u32_le(server_id);
        payload.u32_le(file.len() as u32);
        payload.bytes(file.as_bytes());
        payload.u32_le(u32::try_from(pos).unwrap_or(u32::MAX));
        self.command(COM_BINLOG_DUMP, payload.as_slice())?;
        let mut events: Vec<BinlogEvent> = Vec::new();
        let mut current_file = file.to_string();
        let mut current_pos = pos;
        let mut checksum_enabled = initial_checksum;
        let mut stopped = false;
        loop {
            let packet = self.read_packet()?;
            match packet.first().copied() {
                Some(0xFF) => return Err(mysql_error(&packet)),
                Some(0xFE) => break, // EOF (non-blocking dump caught up)
                Some(0x00) => {}
                _ => {
                    return Err(VaultError::Corrupt(
                        "mysql: unexpected packet during binlog dump".to_string(),
                    ));
                }
            }
            let mut event = packet[1..].to_vec();
            // Reassemble events larger than one packet.
            while let Some(event_size) = event_size_of(&event) {
                if event.len() >= event_size {
                    break;
                }
                let next = self.read_packet()?;
                if next.first() != Some(&0x00) {
                    return Err(VaultError::Corrupt(
                        "mysql: truncated multi-packet binlog event".to_string(),
                    ));
                }
                event.extend_from_slice(&next[1..]);
            }
            if event.len() < 19 {
                return Err(VaultError::Corrupt(format!(
                    "mysql: short binlog event ({} bytes)",
                    event.len()
                )));
            }
            let event_type = event[4];
            let event_size =
                u32::from_le_bytes([event[9], event[10], event[11], event[12]]) as usize;
            if event_size < 19 || event_size > event.len() {
                return Err(VaultError::Corrupt(format!(
                    "mysql: invalid binlog event size {event_size} (packet {} bytes)",
                    event.len()
                )));
            }
            event.truncate(event_size);
            if event_type == EVENT_FORMAT_DESCRIPTION && event.len() >= 24 {
                // Checksum algorithm byte lives just before the 4-byte checksum.
                let alg = event[event.len() - 5];
                if alg == 1 {
                    let expected = u32::from_le_bytes([
                        event[event.len() - 4],
                        event[event.len() - 3],
                        event[event.len() - 2],
                        event[event.len() - 1],
                    ]);
                    let actual = wire::crc32(&event[..event.len() - 4]);
                    if actual != expected {
                        return Err(VaultError::Corrupt(format!(
                            "mysql: binlog FORMAT_DESCRIPTION checksum mismatch ({actual:#010x} != {expected:#010x})"
                        )));
                    }
                    checksum_enabled = true;
                } else if alg == 0 {
                    checksum_enabled = false;
                } else {
                    return Err(VaultError::Corrupt(format!(
                        "mysql: unsupported binlog checksum algorithm {alg}"
                    )));
                }
            } else if checksum_enabled {
                if event.len() < 23 {
                    return Err(VaultError::Corrupt(
                        "mysql: short checksummed binlog event".to_string(),
                    ));
                }
                let expected = u32::from_le_bytes([
                    event[event.len() - 4],
                    event[event.len() - 3],
                    event[event.len() - 2],
                    event[event.len() - 1],
                ]);
                let actual = wire::crc32(&event[..event.len() - 4]);
                if actual != expected {
                    return Err(VaultError::Corrupt(format!(
                        "mysql: binlog event checksum mismatch at {current_file}:{current_pos} (type {event_type}, {actual:#010x} != {expected:#010x})"
                    )));
                }
            }
            let body_end = if checksum_enabled {
                event.len().saturating_sub(4)
            } else {
                event.len()
            };
            let mut header = Reader::new(&event[..19]);
            let timestamp_sec = header.u32_le()?;
            let _event_type = header.u8()?;
            let _server_id = header.u32_le()?;
            let _size = header.u32_le()?;
            let log_pos = header.u32_le()?;
            let _flags = header.u16_le()?;
            let body = &event[19..body_end];
            let mut decoded = BinlogEvent {
                timestamp_sec,
                event_type,
                log_pos: u64::from(log_pos),
                payload: event.clone(),
                query: None,
                db: None,
                gtid: None,
            };
            match event_type {
                EVENT_ROTATE => {
                    let mut r = Reader::new(body);
                    let next_pos = r.u64_le().unwrap_or(4);
                    let name = String::from_utf8_lossy(r.rest()).to_string();
                    if !name.is_empty() {
                        current_file = name;
                        current_pos = next_pos;
                    }
                }
                EVENT_QUERY => {
                    if body.len() >= 13 {
                        let mut r = Reader::new(body);
                        let _thread_id = r.u32_le().unwrap_or(0);
                        let _exec_time = r.u32_le().unwrap_or(0);
                        let db_len = r.u8().unwrap_or(0) as usize;
                        let _error_code = r.u16_le().unwrap_or(0);
                        let status_len = r.u16_le().unwrap_or(0) as usize;
                        if status_len <= r.remaining() {
                            let _ = r.take(status_len);
                            if let Ok(db) = r.take(db_len) {
                                decoded.db = Some(String::from_utf8_lossy(db).to_string());
                            }
                            // The schema name is followed by a NUL byte that is
                            // not counted in `db_len`.
                            let _ = r.u8();
                            let query = r.rest();
                            decoded.query = Some(String::from_utf8_lossy(query).to_string());
                        }
                    }
                }
                EVENT_GTID => {
                    if body.len() >= 25 {
                        let mut r = Reader::new(body);
                        let _flags = r.u8().unwrap_or(0);
                        // SID: 16 bytes stored as big-endian UUID.
                        if let Ok(sid) = r.take(16) {
                            let text = wire::hex(sid);
                            decoded.gtid = Some(format!(
                                "{}-{}-{}-{}-{}:{}",
                                &text[0..8],
                                &text[8..12],
                                &text[12..16],
                                &text[16..20],
                                &text[20..32],
                                r.u64_le().unwrap_or(0)
                            ));
                        }
                    }
                }
                EVENT_STOP => stopped = true,
                _ => {}
            }
            if log_pos > 0 {
                current_pos = u64::from(log_pos);
            }
            events.push(decoded);
            if max_records.is_some_and(|limit| events.len() >= limit) {
                stopped = true;
            }
            if stopped {
                break;
            }
        }
        let end_position = DbPosition {
            binlog_file: Some(current_file),
            binlog_pos: Some(current_pos),
            binlog_checksum: Some(checksum_enabled),
            ..DbPosition::default()
        };
        Ok(BinlogStream {
            truncated: stopped && max_records.is_some_and(|limit| events.len() >= limit),
            events,
            end_position,
        })
    }
}

fn event_size_of(event: &[u8]) -> Option<usize> {
    if event.len() < 13 {
        None
    } else {
        Some(u32::from_le_bytes([event[9], event[10], event[11], event[12]]) as usize)
    }
}

fn sanitize_file_component(name: &str) -> String {
    name.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Backup
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub(crate) fn backup(cx: &mut BackupCtx<'_>) -> Result<EngineBackup> {
    let source = cx.source;
    match cx.kind {
        DbBackupKind::Full | DbBackupKind::Snapshot => {
            let mut conn = MysqlConn::connect(source, cx.backend)?;
            let (dump, tables, position) = logical_snapshot(&mut conn, source, cx.now_ms)?;
            let server_version = conn.server_version.clone();
            let schema = conn.schema.clone();
            conn.close();
            let table_count = tables.len();
            let position_text = position.describe();
            let meta = serde_json::json!({
                "backup_method": "logical_snapshot",
                "server_version": server_version,
                "schema": schema,
                "tables": tables,
                "binlog_file": position.binlog_file,
                "binlog_pos": position.binlog_pos,
                "gtid_set": position.gtid_set,
                "table_count": table_count,
            });
            Ok(EngineBackup {
                base_files: vec![EngineFile {
                    name: "dump.sql".to_string(),
                    bytes: dump,
                }],
                base_position: position.clone(),
                end_position: position,
                segments: Vec::new(),
                meta,
                notes: vec![format!(
                    "consistent SQL snapshot of {table_count} table(s) at {position_text}"
                )],
            })
        }
        DbBackupKind::Log => {
            let base = cx.previous.latest_base().ok_or_else(|| {
                VaultError::InvalidInput(format!(
                    "mysql source `{}`: binlog archiving needs a base backup first",
                    source.id
                ))
            })?;
            let start_file = cx
                .previous
                .checkpoint
                .binlog_file
                .clone()
                .or_else(|| base.manifest.base_position.binlog_file.clone())
                .ok_or_else(|| {
                    VaultError::InvalidInput(format!(
                        "mysql source `{}`: base backup has no binlog position (binary logging disabled?)",
                        source.id
                    ))
                })?;
            let start_pos = cx
                .previous
                .checkpoint
                .binlog_pos
                .or(base.manifest.base_position.binlog_pos)
                .unwrap_or(4);
            let mut conn = MysqlConn::connect(source, cx.backend)?;
            let initial_checksum = cx
                .previous
                .checkpoint
                .binlog_checksum
                .or(base.manifest.base_position.binlog_checksum)
                .unwrap_or(true);
            let stream = conn.stream_binlog(
                &start_file,
                start_pos,
                source.options.server_id(),
                cx.max_log_records,
                initial_checksum,
            )?;
            conn.close();
            let end_position = stream.end_position.clone();
            let events = stream.events;
            let record_count = events.len() as u64;
            let first_ms = events
                .iter()
                .map(|e| u64::from(e.timestamp_sec) * 1000)
                .min()
                .unwrap_or(cx.now_ms);
            let last_ms = events
                .iter()
                .map(|e| u64::from(e.timestamp_sec) * 1000)
                .max()
                .unwrap_or(cx.now_ms);
            let mut segment_bytes = Vec::new();
            let mut index_text = String::new();
            for event in &events {
                let start_pos = event.log_pos.saturating_sub(event.payload.len() as u64);
                segment_bytes.extend_from_slice(&event.payload);
                let record = serde_json::json!({
                    "timestamp_ms": u64::from(event.timestamp_sec) * 1000,
                    "event_type": event.event_type,
                    "start_pos": start_pos,
                    "end_pos": event.log_pos,
                    "size": event.payload.len(),
                    "db": event.db,
                    "query": event.query,
                    "gtid": event.gtid,
                });
                index_text.push_str(&record.to_string());
                index_text.push('\n');
            }
            let safe_file = sanitize_file_component(&start_file);
            let segment_name = format!("binlog-{safe_file}-{start_pos:010}.seg");
            let segments = if events.is_empty() {
                Vec::new()
            } else {
                vec![EngineSegment {
                    name: segment_name.clone(),
                    bytes: segment_bytes,
                    start: DbPosition {
                        binlog_file: Some(start_file.clone()),
                        binlog_pos: Some(start_pos),
                        ..DbPosition::default()
                    },
                    end: end_position.clone(),
                    first_ms,
                    last_ms,
                    record_count,
                    index: Some(EngineFile {
                        name: format!("binlog-{safe_file}-{start_pos:010}.records.jsonl"),
                        bytes: index_text.into_bytes(),
                    }),
                }]
            };
            let mut notes = vec![format!(
                "streamed {record_count} binlog event(s) from {start_file}:{start_pos} to {}:{}",
                end_position.binlog_file.as_deref().unwrap_or("-"),
                end_position.binlog_pos.unwrap_or(0)
            )];
            if stream.truncated {
                notes.push(
                    "stream stopped at --max-log-records; checkpoint persisted for resume"
                        .to_string(),
                );
            }
            Ok(EngineBackup {
                base_files: Vec::new(),
                base_position: base.manifest.base_position.clone(),
                end_position: end_position.clone(),
                segments,
                meta: serde_json::json!({
                    "backup_method": "binlog_stream",
                    "start_file": start_file,
                    "start_pos": start_pos,
                    "end": end_position,
                    "events": record_count,
                    "truncated": stream.truncated,
                }),
                notes,
            })
        }
        other => Err(VaultError::InvalidInput(format!(
            "mysql source `{}` does not support {} backups",
            source.id,
            other.as_str()
        ))),
    }
}

pub(crate) fn estimate(cx: &BackupCtx<'_>) -> Result<EngineEstimate> {
    let source = cx.source;
    let mut conn = MysqlConn::connect(source, cx.backend)?;
    let master = conn.query("SHOW MASTER STATUS")?;
    let version = conn.server_version.clone();
    conn.close();
    let position = if master.rows.is_empty() {
        DbPosition::default()
    } else {
        DbPosition {
            binlog_file: master.text(0, 0),
            binlog_pos: master.text(0, 1).and_then(|text| text.parse::<u64>().ok()),
            gtid_set: master.text(0, 4).filter(|text| !text.is_empty()),
            ..DbPosition::default()
        }
    };
    let mut notes = vec![format!(
        "mysql {version}: current binlog position {}",
        position.describe()
    )];
    let log_hint = match (&cx.previous.checkpoint.binlog_file, &position.binlog_file) {
        (Some(prev_file), Some(file)) if prev_file == file => position.binlog_pos.and_then(|pos| {
            cx.previous
                .checkpoint
                .binlog_pos
                .filter(|prev| pos > *prev)
                .map(|prev| pos - prev)
        }),
        _ => None,
    };
    if position.binlog_file.is_none() {
        notes.push("binary logging appears disabled (SHOW MASTER STATUS empty)".to_string());
    }
    Ok(EngineEstimate {
        position,
        base_bytes_hint: None,
        log_bytes_hint: log_hint,
        notes,
    })
}

// ---------------------------------------------------------------------------
// Restore / PITR
// ---------------------------------------------------------------------------

struct BinlogIndexRecord {
    timestamp_ms: u64,
    event_type: u8,
    start_pos: u64,
    end_pos: u64,
    db: Option<String>,
    query: Option<String>,
    gtid: Option<String>,
}

fn read_binlog_index(
    vault: &mut crate::Vault,
    segment: &DbLogSegment,
) -> Result<Vec<BinlogIndexRecord>> {
    let Some(index) = &segment.index else {
        return Err(VaultError::Corrupt(format!(
            "mysql: binlog segment `{}` has no event index",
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
            VaultError::Corrupt(format!("mysql: binlog index `{}`: {error}", segment.name))
        })?;
        records.push(BinlogIndexRecord {
            timestamp_ms: value
                .get("timestamp_ms")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            event_type: value
                .get("event_type")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as u8,
            start_pos: value
                .get("start_pos")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            end_pos: value
                .get("end_pos")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            db: value
                .get("db")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            query: value
                .get("query")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            gtid: value
                .get("gtid")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
        });
    }
    Ok(records)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn restore(ctx: &mut RestoreCtx<'_>) -> Result<EngineRestore> {
    let source = ctx.source;
    let base_id = ctx.base.id.clone();
    let base_snapshot = ctx.base.snapshot_seq;
    let schema = source
        .options
        .schema
        .clone()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| source.database_name().to_string());
    let base_pos = ctx.base.manifest.base_position.clone();
    let base_dump: Vec<u8> = {
        let mut dump = Vec::new();
        for file in &ctx.base.manifest.files {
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
            if rel == "dump.sql" {
                dump = bytes;
            } else {
                super::write_out(ctx.to, rel, &bytes, ctx.overwrite)?;
            }
        }
        dump
    };
    let mut written = vec![super::write_out(
        ctx.to,
        "dump.sql",
        &base_dump,
        ctx.overwrite,
    )?];

    if ctx.target_time_ms.is_none() && ctx.target_lsn.is_none() {
        let recovery = serde_json::json!({
            "engine": "mysql",
            "base_backup": base_id.clone(),
            "binlog_file": base_pos.binlog_file.clone(),
            "binlog_pos": base_pos.binlog_pos,
            "gtid_set": base_pos.gtid_set.clone(),
            "mode": "restore",
        });
        let mut text = serde_json::to_string_pretty(&recovery)?;
        text.push('\n');
        written.push(super::write_out(
            ctx.to,
            "recovery.json",
            text.as_bytes(),
            ctx.overwrite,
        )?);
        return Ok(EngineRestore {
            files: written,
            used_segments: Vec::new(),
            target_position: base_pos,
            meta: recovery,
            notes: vec![format!(
                "restored MySQL logical dump from backup `{base_id}` ({} bytes)",
                base_dump.len()
            )],
        });
    }

    let target_ms = ctx.target_time_ms.ok_or_else(|| {
        VaultError::InvalidInput(
            "mysql PITR targets a timestamp (binlog event timestamps have second resolution)"
                .to_string(),
        )
    })?;
    let mut statements: Vec<String> = Vec::new();
    let mut used = Vec::new();
    let mut last_gtid: Option<String> = None;
    let mut last_pos = base_pos.binlog_pos.unwrap_or(0);
    let mut last_file = base_pos.binlog_file.clone();
    let segments: Vec<DbLogSegment> = ctx.segments.to_vec();
    for segment in &segments {
        // Verify the raw segment checksum first (corruption detection).
        let raw = super::read_segment(&mut *ctx.vault, segment)?;
        let records = read_binlog_index(&mut *ctx.vault, segment)?;
        let mut included = false;
        for record in &records {
            if record.timestamp_ms > target_ms {
                continue;
            }
            if record.start_pos < base_pos.binlog_pos.unwrap_or(0) {
                continue;
            }
            included = true;
            if let Some(gtid) = &record.gtid {
                last_gtid = Some(gtid.clone());
            }
            if record.event_type == EVENT_QUERY {
                if let Some(query) = &record.query {
                    let db_matches = match &record.db {
                        Some(db) if !db.is_empty() => {
                            schema.is_empty() || db.eq_ignore_ascii_case(&schema)
                        }
                        _ => schema.is_empty(),
                    };
                    let upper = query.trim_start().to_ascii_uppercase();
                    let skip = upper.starts_with("BEGIN")
                        || upper.starts_with("COMMIT")
                        || upper.starts_with("ROLLBACK");
                    if db_matches && !skip {
                        statements.push(query.trim_end().trim_end_matches(';').to_string());
                    }
                }
            }
            last_pos = last_pos.max(record.end_pos);
        }
        if included {
            let rel = format!("binlog/{}", segment.name);
            written.push(super::write_out(ctx.to, &rel, &raw, ctx.overwrite)?);
            used.push(segment.name.clone());
            if let Some(file) = &segment.start.binlog_file {
                last_file = Some(file.clone());
            }
        }
    }
    // Target position: end of the last included event.
    let mut replay = String::from_utf8_lossy(&base_dump).to_string();
    let _ = writeln!(
        replay,
        "-- Limnium MySQL PITR replay up to {} ({target_ms} ms)",
        crate::civil_time::iso8601_utc(target_ms)
    );
    replay.push_str("SET FOREIGN_KEY_CHECKS=0;\n");
    replay.push_str("START TRANSACTION;\n");
    for statement in &statements {
        replay.push_str(statement);
        replay.push_str(";\n");
    }
    replay.push_str("COMMIT;\n");
    replay.push_str("SET FOREIGN_KEY_CHECKS=1;\n");
    written.push(super::write_out(
        ctx.to,
        "state.sql",
        replay.as_bytes(),
        ctx.overwrite,
    )?);
    let recovery = serde_json::json!({
        "engine": "mysql",
        "base_backup": base_id.clone(),
        "binlog_file": last_file.clone(),
        "binlog_pos": last_pos,
        "gtid_set": last_gtid.clone().or_else(|| base_pos.gtid_set.clone()),
        "target_time_ms": target_ms,
        "statements_applied": statements.len(),
        "mode": "pitr",
    });
    let mut text = serde_json::to_string_pretty(&recovery)?;
    text.push('\n');
    written.push(super::write_out(
        ctx.to,
        "recovery.json",
        text.as_bytes(),
        ctx.overwrite,
    )?);
    let meta = serde_json::json!({
        "engine": "mysql",
        "base_backup": base_id.clone(),
        "target_time_ms": target_ms,
        "statements_applied": statements.len(),
        "state_file": "state.sql",
        "replay_sha256": wire::sha256_hex(replay.as_bytes()),
        "binlog_file": recovery["binlog_file"],
        "binlog_pos": recovery["binlog_pos"],
        "gtid_set": recovery["gtid_set"],
    });
    let target_position = DbPosition {
        binlog_file: last_file,
        binlog_pos: Some(last_pos),
        gtid_set: last_gtid.clone().or_else(|| base_pos.gtid_set.clone()),
        ..DbPosition::default()
    };
    Ok(EngineRestore {
        files: written,
        used_segments: used,
        target_position,
        meta,
        notes: vec![
            format!(
                "MySQL PITR replay: base `{base_id}` + {} statement(s) from {} binlog segment(s) up to {}",
                statements.len(),
                ctx.segments.len(),
                crate::civil_time::iso8601_utc(target_ms)
            ),
            "state.sql is the base dump followed by statement-based binlog events in order; row-based events are preserved in the archived binlog segments for server-side replay".to_string(),
        ],
    })
}
