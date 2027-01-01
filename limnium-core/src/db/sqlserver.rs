//! SQL Server TDS 7.4 client + full/differential/log backup chain and
//! PITR restore planning (#302).
//!
//! Pure Rust, no `sqlcmd`/`bcp`/FreeTDS/ODBC and no C libraries:
//!
//! * TDS packet framing (multi-packet messages, EOM), `PRELOGIN` with
//!   encryption negotiation, optional TLS handshake encapsulated in
//!   `PRELOGIN` packets (TDS 7.4 style), `LOGIN7` (SQL Server
//!   authentication, password obfuscation), `SQL_BATCH` (`0x01`) and
//!   token stream parsing (`COLMETADATA`, `ROW` including PLP
//!   `varbinary(max)` chunk streaming, `DONE*`, `ERROR`, `INFO`,
//!   `LOGINACK`, `ENVCHANGE`).
//! * Backup chain: `BACKUP DATABASE ... WITH COPY_ONLY` (full),
//!   `BACKUP DATABASE ... WITH DIFFERENTIAL`, `BACKUP LOG`; metadata
//!   via `RESTORE HEADERONLY FROM DISK`; the server-side `.bak` is
//!   streamed back through TDS `OPENROWSET(BULK ..., SINGLE_BLOB)` in
//!   PLP chunks and archived in the vault with SHA-256 checksums.
//! * PITR: generates the `RESTORE DATABASE ... WITH NORECOVERY` /
//!   `RESTORE LOG ... WITH RECOVERY, STOPAT = N'...'` script from the
//!   chain (full → latest differential → log backups up to the target
//!   time) and bundles the referenced `.bak` files.
//!
//! Limitation (documented): `OPENROWSET(BULK ..., SINGLE_BLOB)` reads
//! server-side files up to SQL Server's 2 GB `varbinary(max)` limit; use
//! striped native backups or a VDI-capable build for larger databases.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use serde_json::{json, Value};

use crate::credentials::KeychainBackend;
use crate::error::{Result, VaultError};

use super::transport::{connect_tcp, resolve_credentials, timeout_for, DbStream};
use super::wire::{sha256_hex, Reader, Writer};
use super::{
    BackupCtx, DbBackupKind, DbFileRecord, DbLogSegment, DbPosition, DbSource, EngineBackup,
    EngineEstimate, EngineFile, EngineRestore, EngineSegment, RestoreCtx,
};

const PACKET_PRELOGIN: u8 = 0x12;
const PACKET_LOGIN7: u8 = 0x10;
const PACKET_SQL_BATCH: u8 = 0x01;

const STATUS_EOM: u8 = 0x01;

const ENCRYPT_OFF: u8 = 0x00;
const ENCRYPT_ON: u8 = 0x01;
const ENCRYPT_NOT_SUP: u8 = 0x02;
const ENCRYPT_REQ: u8 = 0x03;

/// One TDS token-stream result.
#[derive(Clone, Debug, Default)]
pub(crate) struct TdsReply {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<TdsValue>>,
    pub messages: Vec<String>,
    pub errors: Vec<String>,
}

impl TdsReply {
    pub(crate) fn text(&self, row: usize, column: &str) -> Option<String> {
        let index = self.columns.iter().position(|name| name == column)?;
        self.rows
            .get(row)
            .and_then(|r| r.get(index))
            .and_then(TdsValue::as_text)
    }
}

/// One decoded TDS row value.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TdsValue {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
    DateTimeMs(i64),
}

impl TdsValue {
    fn as_text(&self) -> Option<String> {
        match self {
            Self::Null => None,
            Self::Int(value) => Some(value.to_string()),
            Self::Float(value) => Some(format!("{value}")),
            Self::Text(text) => Some(text.clone()),
            Self::Bytes(bytes) => Some(String::from_utf8_lossy(bytes).to_string()),
            Self::DateTimeMs(ms) => Some(crate::civil_time::iso8601_utc((*ms).max(0) as u64)),
        }
    }
}

// ---------------------------------------------------------------------------
// TDS connection
// ---------------------------------------------------------------------------

struct TdsTlsIo<'a> {
    tcp: &'a mut TcpStream,
    pending: Vec<u8>,
    pending_pos: usize,
    out_seq: u8,
}

impl Read for TdsTlsIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pending_pos >= self.pending.len() {
            let mut header = [0u8; 8];
            self.tcp.read_exact(&mut header)?;
            let kind = header[0];
            let status = header[1];
            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
            if kind != PACKET_PRELOGIN {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("tds: expected PRELOGIN-wrapped TLS packet, got type {kind:#x}"),
                ));
            }
            let mut payload = vec![0u8; length.saturating_sub(8)];
            self.tcp.read_exact(&mut payload)?;
            // Multi-packet prelogin-wrapped TLS handshake chunks: keep
            // reading while the EOM bit is not set.
            if status & STATUS_EOM == 0 {
                loop {
                    let mut next = [0u8; 8];
                    self.tcp.read_exact(&mut next)?;
                    let next_len = usize::from(u16::from_be_bytes([next[2], next[3]]));
                    let mut more = vec![0u8; next_len.saturating_sub(8)];
                    self.tcp.read_exact(&mut more)?;
                    payload.extend_from_slice(&more);
                    if next[1] & STATUS_EOM != 0 {
                        break;
                    }
                }
            }
            self.pending = payload;
            self.pending_pos = 0;
        }
        let available = &self.pending[self.pending_pos..];
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        self.pending_pos += n;
        Ok(n)
    }
}

impl Write for TdsTlsIo<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for chunk in buf.chunks(4088) {
            let mut header = [0u8; 8];
            header[0] = PACKET_PRELOGIN;
            header[1] = STATUS_EOM;
            let length = (chunk.len() + 8) as u16;
            header[2..4].copy_from_slice(&length.to_be_bytes());
            header[6] = self.out_seq;
            self.out_seq = self.out_seq.wrapping_add(1);
            self.tcp.write_all(&header)?;
            self.tcp.write_all(chunk)?;
            self.tcp.flush()?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// One TDS connection.
pub(crate) struct TdsConn {
    stream: DbStream,
    tcp: Option<TcpStream>,
    packet_size: usize,
    pub(crate) server_version: String,
}

impl TdsConn {
    /// Connect, negotiate prelogin/TLS, and LOGIN7.
    pub(crate) fn connect(source: &DbSource, backend: &dyn KeychainBackend) -> Result<Self> {
        let creds = resolve_credentials(source, backend)?;
        let timeout = timeout_for(source);
        let tcp = connect_tcp(&source.host, source.effective_port(), timeout)?;
        let mut conn = Self {
            stream: DbStream::Plain(tcp.try_clone().map_err(VaultError::Io)?),
            tcp: Some(tcp),
            packet_size: 4096,
            server_version: String::new(),
        };
        // PRELOGIN.
        let encryption = match source.tls.mode {
            super::DbTlsMode::Disable => ENCRYPT_OFF,
            super::DbTlsMode::Prefer => ENCRYPT_ON,
            _ => ENCRYPT_REQ,
        };
        let prelogin = build_prelogin(encryption);
        conn.write_packet(PACKET_PRELOGIN, &prelogin)?;
        let response = conn.read_packet()?;
        let server_encryption = parse_prelogin_encryption(&response)?;
        let use_tls = match server_encryption {
            Some(ENCRYPT_NOT_SUP) => {
                if source.tls.mode.required() {
                    return Err(VaultError::Corrupt(format!(
                        "sqlserver source `{}`: server does not support encryption but tls.mode={}",
                        source.id,
                        source.tls.mode.as_str()
                    )));
                }
                false
            }
            Some(ENCRYPT_OFF) => {
                if source.tls.mode.required() {
                    return Err(VaultError::Corrupt(format!(
                        "sqlserver source `{}`: server declined encryption but tls.mode={}",
                        source.id,
                        source.tls.mode.as_str()
                    )));
                }
                false
            }
            Some(ENCRYPT_ON | ENCRYPT_REQ) => match source.tls.mode {
                super::DbTlsMode::Disable => {
                    if server_encryption == Some(ENCRYPT_REQ) {
                        return Err(VaultError::Corrupt(format!(
                            "sqlserver source `{}`: server requires encryption; set tls.mode=require",
                            source.id
                        )));
                    }
                    false
                }
                _ => true,
            },
            _ => {
                if source.tls.mode.required() {
                    return Err(VaultError::Corrupt(format!(
                        "sqlserver source `{}`: server advertised unknown encryption value {server_encryption:?}",
                        source.id
                    )));
                }
                false
            }
        };
        if use_tls {
            let tcp = conn.tcp.take().ok_or_else(|| {
                VaultError::Corrupt("tds: missing TCP stream for TLS".to_string())
            })?;
            let options = source.tls.client_options()?;
            let config: Arc<ClientConfig> = crate::http::client_tls_config(&options)?;
            let server_name: ServerName<'static> = source.tls.server_name_for(&source.host)?;
            let mut tls_conn = ClientConnection::new(config, server_name)
                .map_err(|error| VaultError::Corrupt(format!("tds TLS client: {error}")))?;
            let mut tcp = tcp;
            {
                let mut io = TdsTlsIo {
                    tcp: &mut tcp,
                    pending: Vec::new(),
                    pending_pos: 0,
                    out_seq: 1,
                };
                tls_conn.complete_io(&mut io).map_err(|error| {
                    VaultError::Io(std::io::Error::new(
                        error.kind(),
                        format!("TDS TLS handshake with {}: {error}", source.host),
                    ))
                })?;
            }
            tcp.set_read_timeout(Some(timeout))?;
            tcp.set_write_timeout(Some(timeout))?;
            conn.stream = DbStream::Tls(Box::new(rustls::StreamOwned::new(tls_conn, tcp)));
            conn.tcp = None;
        }
        // LOGIN7.
        let login = build_login7(source, &creds);
        conn.write_packet(PACKET_LOGIN7, &login)?;
        let reply = conn.read_reply(None)?;
        if !reply.errors.is_empty() {
            return Err(VaultError::Corrupt(format!(
                "sqlserver login failed: {}",
                reply.errors.join("; ")
            )));
        }
        Ok(conn)
    }

    fn write_packet(&mut self, kind: u8, payload: &[u8]) -> Result<()> {
        let max_payload = self.packet_size.saturating_sub(8).max(1);
        let mut packet_id: u8 = 1;
        let chunks: Vec<&[u8]> = if payload.is_empty() {
            vec![&[][..]]
        } else {
            payload.chunks(max_payload).collect()
        };
        let total = chunks.len();
        for (index, chunk) in chunks.iter().enumerate() {
            let mut header = [0u8; 8];
            header[0] = kind;
            header[1] = if index + 1 == total { STATUS_EOM } else { 0 };
            let length = (chunk.len() + 8) as u16;
            header[2..4].copy_from_slice(&length.to_be_bytes());
            // spid 0, packet id, window 0
            header[6] = packet_id;
            packet_id = packet_id.wrapping_add(1);
            self.stream.write_all(&header)?;
            self.stream.write_all(chunk)?;
        }
        self.stream.flush()?;
        Ok(())
    }

    /// Read one complete TDS message (all packets until EOM).
    fn read_packet(&mut self) -> Result<Vec<u8>> {
        let mut payload = Vec::new();
        loop {
            let mut header = [0u8; 8];
            self.stream.read_exact(&mut header).map_err(|error| {
                VaultError::Corrupt(format!("tds: connection closed/read error: {error}"))
            })?;
            let kind = header[0];
            let status = header[1];
            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
            if length < 8 {
                return Err(VaultError::Corrupt(format!(
                    "tds: invalid packet length {length} (type {kind:#x})"
                )));
            }
            let mut body = vec![0u8; length - 8];
            self.stream.read_exact(&mut body)?;
            payload.extend_from_slice(&body);
            if status & STATUS_EOM != 0 {
                break;
            }
            if payload.len() > 64 * 1024 * 1024 {
                return Err(VaultError::Corrupt(
                    "tds: message exceeds 64 MiB".to_string(),
                ));
            }
        }
        Ok(payload)
    }

    /// Send a SQL batch and parse the reply token stream.
    fn sql_batch(&mut self, sql: &str) -> Result<TdsReply> {
        let encoded = utf16le(sql);
        self.write_packet(PACKET_SQL_BATCH, &encoded)?;
        let payload = self.read_packet()?;
        let reply = parse_tokens(&payload, None)?;
        if !reply.errors.is_empty() {
            return Err(VaultError::Corrupt(format!(
                "sqlserver: {}",
                reply.errors.join("; ")
            )));
        }
        Ok(reply)
    }

    fn read_reply(&mut self, plp_sink: Option<&mut Vec<u8>>) -> Result<TdsReply> {
        let payload = self.read_packet()?;
        parse_tokens(&payload, plp_sink)
    }

    /// Run a query and return the token-stream result.
    fn query(&mut self, sql: &str) -> Result<TdsReply> {
        self.sql_batch(sql)
    }

    /// Run `BACKUP`/`RESTORE` statements that only report INFO rows.
    fn exec(&mut self, sql: &str) -> Result<()> {
        let _ = self.sql_batch(sql)?;
        Ok(())
    }
}

fn utf16le(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn from_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn build_prelogin(encryption: u8) -> Vec<u8> {
    // Options: VERSION, ENCRYPTION, INSTOPT, THREADID, MARS.
    let options: [(u8, Vec<u8>); 5] = [
        (0x00, vec![0, 0, 0, 0, 0, 0]),
        (0x01, vec![encryption]),
        (0x02, vec![0]),
        (0x03, vec![0, 0, 0, 0]),
        (0x04, vec![0]),
    ];
    let header_len = options.len() * 5 + 1;
    let mut data = Vec::new();
    let mut headers = Vec::new();
    for (token, value) in &options {
        let offset = (header_len + data.len()) as u16;
        let mut header = Vec::with_capacity(5);
        header.push(*token);
        header.extend_from_slice(&offset.to_be_bytes());
        header.extend_from_slice(&(value.len() as u16).to_be_bytes());
        headers.push(header);
        data.extend_from_slice(value);
    }
    let mut out = Vec::with_capacity(header_len + data.len());
    for header in headers {
        out.extend_from_slice(&header);
    }
    out.push(0xFF);
    out.extend_from_slice(&data);
    out
}

fn parse_prelogin_encryption(payload: &[u8]) -> Result<Option<u8>> {
    let mut r = Reader::new(payload);
    loop {
        if r.remaining() == 0 {
            return Ok(None);
        }
        let token = r.u8()?;
        if token == 0xFF {
            return Ok(None);
        }
        let offset = usize::from(r.u16_be()?);
        let length = usize::from(r.u16_be()?);
        if token == 0x01 {
            if length < 1 || offset + length > payload.len() {
                return Err(VaultError::Corrupt(
                    "tds: prelogin encryption option out of bounds".to_string(),
                ));
            }
            return Ok(Some(payload[offset]));
        }
    }
}

fn build_login7(source: &DbSource, creds: &super::transport::DbCredentials) -> Vec<u8> {
    let password_plain = creds.password.as_ref().map_or("", |p| p.expose());
    let password: Vec<u8> = password_plain
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .map(|byte| ((byte & 0x0F) << 4 | (byte & 0xF0) >> 4) ^ 0xA5)
        .collect();
    let hostname = utf16le("limnium");
    let username = utf16le(&creds.username);
    let appname = utf16le("limnium");
    let servername = utf16le(&source.host);
    let libname = utf16le("limnium");
    let language = utf16le("");
    let database = utf16le(source.database_name());
    let fields: [&[u8]; 9] = [
        &hostname,
        &username,
        &password,
        &appname,
        &servername,
        b"",
        &libname,
        &language,
        &database,
    ];
    let fixed_len = 94usize;
    let mut variable = Vec::new();
    let mut offsets: Vec<(u16, u16)> = Vec::new();
    for field in fields {
        let offset = (fixed_len + variable.len()) as u16;
        offsets.push((offset, field.len() as u16));
        variable.extend_from_slice(field);
    }
    let total = fixed_len + variable.len();
    let mut out = Writer::with_capacity(total);
    out.u32_le(total as u32);
    out.u32_le(0x7400_0004); // TDS 7.4
    out.u32_le(4096); // packet size
    out.u32_le(0x0000_0001); // client program version
    out.u32_le(0); // client PID
    out.u32_le(0); // connection id
    out.u8(0xE0); // option flags 1: use db / database / set lang
    out.u8(0x03); // option flags 2
    out.u8(0x00); // type flags: SQL
    out.u8(0x00); // option flags 3
    out.i32_le(0); // client timezone
    out.u32_le(0x0000_0409); // client LCID en-US
    for (offset, length) in &offsets {
        out.u16_le(*offset);
        out.u16_le(*length);
    }
    out.bytes(&[0u8; 6]); // client id
    out.u16_le(0); // SSPI offset
    out.u16_le(0); // SSPI length
    out.u16_le(0); // attach db offset
    out.u16_le(0); // attach db length
    out.u16_le(0); // change password offset
    out.u16_le(0); // change password length
    out.u32_le(0); // long SSPI length
    debug_assert_eq!(out.as_slice().len(), fixed_len);
    out.bytes(&variable);
    out.into_vec()
}

// ---------------------------------------------------------------------------
// Token stream parsing
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum LenPrefix {
    None,
    Byte,
    U16,
    Plp,
}

#[derive(Clone, Debug)]
enum ValueKind {
    Int,
    Bit,
    Float,
    Money,
    Decimal { scale: u8 },
    DateTime,
    Date,
    Time,
    DateTime2,
    DateTimeOffset,
    Guid,
    NVarChar,
    VarChar,
    VarBinary,
    Null,
}

#[derive(Clone, Debug)]
struct TdsColumn {
    name: String,
    prefix: LenPrefix,
    kind: ValueKind,
    fixed_size: usize,
}

#[allow(clippy::too_many_lines)]
fn parse_column_type(r: &mut Reader<'_>) -> Result<TdsColumn> {
    let _user_type = r.u32_le()?;
    let _flags = r.u16_le()?;
    let type_byte = r.u8()?;
    let (prefix, kind, fixed_size) = match type_byte {
        0x1F => (LenPrefix::None, ValueKind::Null, 0),
        0x30 => (LenPrefix::None, ValueKind::Int, 1),
        0x32 => (LenPrefix::None, ValueKind::Bit, 1),
        0x34 => (LenPrefix::None, ValueKind::Int, 2),
        0x38 => (LenPrefix::None, ValueKind::Int, 4),
        0x3A => (LenPrefix::None, ValueKind::DateTime, 4),
        0x3B => (LenPrefix::None, ValueKind::Float, 4),
        0x3C => (LenPrefix::None, ValueKind::Money, 8),
        0x3D => (LenPrefix::None, ValueKind::DateTime, 8),
        0x3E => (LenPrefix::None, ValueKind::Float, 8),
        0x7A => (LenPrefix::None, ValueKind::Money, 4),
        0x7F => (LenPrefix::None, ValueKind::Int, 8),
        0x26 => (LenPrefix::Byte, ValueKind::Int, 0),
        0x68 => (LenPrefix::Byte, ValueKind::Bit, 0),
        0x6D => (LenPrefix::Byte, ValueKind::Float, 0),
        0x6E => (LenPrefix::Byte, ValueKind::Money, 0),
        0x6F => (LenPrefix::Byte, ValueKind::DateTime, 0),
        0x28 => (LenPrefix::Byte, ValueKind::Date, 0),
        0x29 => {
            let _scale = r.u8()?;
            (LenPrefix::Byte, ValueKind::Time, 0)
        }
        0x2A => {
            let _scale = r.u8()?;
            (LenPrefix::Byte, ValueKind::DateTime2, 0)
        }
        0x2B => {
            let _scale = r.u8()?;
            (LenPrefix::Byte, ValueKind::DateTimeOffset, 0)
        }
        0x6A | 0x6C => {
            let _precision = r.u8()?;
            let scale = r.u8()?;
            (LenPrefix::Byte, ValueKind::Decimal { scale }, 0)
        }
        0x37 | 0x3F => {
            let _precision = r.u8()?;
            let scale = r.u8()?;
            (LenPrefix::None, ValueKind::Decimal { scale }, 17)
        }
        0x24 => (LenPrefix::None, ValueKind::Guid, 16),
        0xE7 | 0xEF => {
            let max_len = r.u16_le()?;
            let _collation = r.take(5)?;
            let prefix = if max_len == 0xFFFF {
                LenPrefix::Plp
            } else {
                LenPrefix::U16
            };
            (prefix, ValueKind::NVarChar, 0)
        }
        0xA7 | 0xAF => {
            let max_len = r.u16_le()?;
            let _collation = r.take(5)?;
            let prefix = if max_len == 0xFFFF {
                LenPrefix::Plp
            } else {
                LenPrefix::U16
            };
            (prefix, ValueKind::VarChar, 0)
        }
        0x27 | 0x2F => {
            let _max_len = r.u8()?;
            let _collation = r.take(5)?;
            (LenPrefix::Byte, ValueKind::VarChar, 0)
        }
        0xA5 | 0xAD => {
            let max_len = r.u16_le()?;
            let prefix = if max_len == 0xFFFF {
                LenPrefix::Plp
            } else {
                LenPrefix::U16
            };
            (prefix, ValueKind::VarBinary, 0)
        }
        0x25 | 0x2D => {
            let _max_len = r.u8()?;
            (LenPrefix::Byte, ValueKind::VarBinary, 0)
        }
        0x23 | 0x63 => {
            let _max_len = r.u32_le()?;
            let _collation = r.take(5)?;
            (LenPrefix::Plp, ValueKind::VarBinary, 0)
        }
        0x22 => {
            let _max_len = r.u32_le()?;
            (LenPrefix::Plp, ValueKind::VarBinary, 0)
        }
        0xF1 => {
            // XMLTYPE: optional schema info then PLP.
            let _schema_present = r.u8()?;
            (LenPrefix::Plp, ValueKind::VarBinary, 0)
        }
        0x62 => {
            let max_len = r.u32_le()?;
            let prefix = if max_len == 0xFFFF_FFFF {
                LenPrefix::Plp
            } else {
                LenPrefix::U16
            };
            (prefix, ValueKind::VarBinary, 0)
        }
        other => {
            return Err(VaultError::Corrupt(format!(
                "tds: unsupported column type {other:#x}"
            )));
        }
    };
    let name_len = usize::from(r.u8()?);
    let name_bytes = r.take(name_len * 2)?;
    Ok(TdsColumn {
        name: from_utf16le(name_bytes),
        prefix,
        kind,
        fixed_size,
    })
}

fn parse_tokens(payload: &[u8], plp_sink: Option<&mut Vec<u8>>) -> Result<TdsReply> {
    let mut reply = TdsReply::default();
    let mut columns: Vec<TdsColumn> = Vec::new();
    let mut r = Reader::new(payload);
    let mut plp_sink = plp_sink;
    while r.remaining() > 0 {
        let token = r.u8()?;
        match token {
            0x81 => {
                let count = r.u16_le()?;
                columns.clear();
                if count != 0xFFFF {
                    for _ in 0..count {
                        columns.push(parse_column_type(&mut r)?);
                    }
                    reply.columns = columns.iter().map(|c| c.name.clone()).collect();
                }
            }
            0xD1 => {
                let mut row = Vec::with_capacity(columns.len());
                for column in &columns {
                    let value = parse_row_value(&mut r, column, plp_sink.as_deref_mut())?;
                    row.push(value);
                }
                reply.rows.push(row);
            }
            0xAA => {
                let _number = r.i32_le()?;
                let _state = r.u8()?;
                let _class = r.u8()?;
                let msg_len = usize::from(r.u16_le()?);
                let message = from_utf16le(r.take(msg_len * 2)?);
                let server_len = usize::from(r.u8()?);
                let _server = from_utf16le(r.take(server_len * 2)?);
                let proc_len = usize::from(r.u8()?);
                let _proc = from_utf16le(r.take(proc_len * 2)?);
                let _line = r.i32_le()?;
                reply.errors.push(message);
            }
            0xAB => {
                let _number = r.i32_le()?;
                let _state = r.u8()?;
                let _class = r.u8()?;
                let msg_len = usize::from(r.u16_le()?);
                let message = from_utf16le(r.take(msg_len * 2)?);
                let server_len = usize::from(r.u8()?);
                let _server = r.take(server_len * 2)?;
                let proc_len = usize::from(r.u8()?);
                let _proc = r.take(proc_len * 2)?;
                let _line = r.i32_le()?;
                reply.messages.push(message);
            }
            0xAD => {
                let _length = r.u8()?;
                let _interface = r.u8()?;
                let _tds_version = r.u32_be()?;
                let prog_len = usize::from(r.u8()?);
                let prog = from_utf16le(r.take(prog_len * 2)?);
                let _prog_version = r.take(4)?;
                reply.messages.push(format!("loginack {prog}"));
            }
            0xE3 => {
                let length = usize::from(r.u16_le()?);
                let _ = r.take(length)?;
            }
            0xFD..=0xFF => {
                let _status = r.u16_le()?;
                let _curcmd = r.u16_le()?;
                let _rowcount = r.u64_le()?;
            }
            0x79 => {
                let _status = r.i32_le()?;
            }
            0xA4 | 0xA5 | 0xA9 => {
                // TABNAME / COLINFO / ORDER: B_VARCHAR name.
                let len = usize::from(r.u8()?);
                let _ = r.take(len * 2)?;
            }
            0xD2..=0xD9 => {
                // NBCROW / alt row tokens are not used by our queries.
                return Err(VaultError::Corrupt(format!(
                    "tds: unsupported row token {token:#x}"
                )));
            }
            other => {
                return Err(VaultError::Corrupt(format!(
                    "tds: unsupported token {other:#x}"
                )));
            }
        }
    }
    Ok(reply)
}

fn parse_row_value(
    r: &mut Reader<'_>,
    column: &TdsColumn,
    mut plp_sink: Option<&mut Vec<u8>>,
) -> Result<TdsValue> {
    match column.prefix {
        LenPrefix::Plp => {
            let total = r.u64_le()?;
            if total == 0xFFFF_FFFF_FFFF_FFFF {
                return Ok(TdsValue::Null);
            }
            let mut collected = Vec::new();
            loop {
                let chunk_len = r.u32_le()? as usize;
                if chunk_len == 0 {
                    break;
                }
                let chunk = r.take(chunk_len)?;
                if let Some(sink) = plp_sink.as_deref_mut() {
                    sink.extend_from_slice(chunk);
                } else {
                    collected.extend_from_slice(chunk);
                }
            }
            if plp_sink.is_some() {
                Ok(TdsValue::Null)
            } else {
                Ok(decode_value(&column.kind, &collected))
            }
        }
        LenPrefix::None => {
            if matches!(column.kind, ValueKind::Null) {
                return Ok(TdsValue::Null);
            }
            let bytes = r.take(column.fixed_size)?;
            Ok(decode_value(&column.kind, bytes))
        }
        LenPrefix::Byte => {
            let len = usize::from(r.u8()?);
            if len == 0 {
                return Ok(TdsValue::Null);
            }
            let bytes = r.take(len)?;
            Ok(decode_value(&column.kind, bytes))
        }
        LenPrefix::U16 => {
            let len = usize::from(r.u16_le()?);
            if len == 0xFFFF {
                return Ok(TdsValue::Null);
            }
            let bytes = r.take(len)?;
            Ok(decode_value(&column.kind, bytes))
        }
    }
}

fn decode_value(kind: &ValueKind, bytes: &[u8]) -> TdsValue {
    match kind {
        ValueKind::Null => TdsValue::Null,
        ValueKind::Int => {
            let value = match bytes.len() {
                1 => i64::from(bytes[0] as i8),
                2 => i64::from(i16::from_le_bytes([bytes[0], bytes[1]])),
                4 => i64::from(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
                8 => i64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]),
                _ => 0,
            };
            TdsValue::Int(value)
        }
        ValueKind::Bit => TdsValue::Int(i64::from(bytes.first().is_some_and(|b| *b != 0))),
        ValueKind::Float => {
            let value = match bytes.len() {
                4 => f64::from(f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
                8 => f64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]),
                _ => 0.0,
            };
            TdsValue::Float(value)
        }
        ValueKind::Money => {
            let raw = match bytes.len() {
                4 => i64::from(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
                8 => i64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]),
                _ => 0,
            };
            TdsValue::Text(format!("{}.{:04}", raw / 10_000, (raw % 10_000).abs()))
        }
        ValueKind::Decimal { scale } => {
            if bytes.is_empty() {
                return TdsValue::Null;
            }
            let negative = bytes[0] == 0;
            let magnitude = &bytes[1..];
            // Little-endian big integer to decimal string.
            let mut digits: Vec<u8> = vec![0];
            for &byte in magnitude.iter().rev() {
                let mut carry = u32::from(byte);
                for digit in &mut digits {
                    let value = u32::from(*digit) * 256 + carry;
                    *digit = (value % 10) as u8;
                    carry = value / 10;
                }
                while carry > 0 {
                    digits.push((carry % 10) as u8);
                    carry /= 10;
                }
            }
            while digits.len() > 1 && digits.last() == Some(&0) {
                digits.pop();
            }
            let mut text: String = digits.iter().rev().map(|d| char::from(b'0' + d)).collect();
            let scale = usize::from(*scale);
            if scale > 0 {
                while text.len() <= scale {
                    text.insert(0, '0');
                }
                let split = text.len() - scale;
                text.insert(split, '.');
            }
            if negative {
                text.insert(0, '-');
            }
            TdsValue::Text(text)
        }
        ValueKind::DateTime => {
            let ms = match bytes.len() {
                4 => {
                    let days = i64::from(u16::from_le_bytes([bytes[0], bytes[1]]));
                    let minutes = i64::from(u16::from_le_bytes([bytes[2], bytes[3]]));
                    (days * 86_400 + minutes * 60) * 1000
                }
                8 => {
                    let days =
                        i64::from(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
                    let ticks =
                        i64::from(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]));
                    (days * 86_400 + ticks / 300) * 1000 + (ticks % 300) * 1000 / 300
                }
                _ => 0,
            };
            // SQL Server DATETIME epoch is 1900-01-01.
            TdsValue::DateTimeMs(ms - 2_208_988_800_000)
        }
        ValueKind::Date | ValueKind::Time | ValueKind::DateTime2 | ValueKind::DateTimeOffset => {
            TdsValue::Bytes(bytes.to_vec())
        }
        ValueKind::Guid => TdsValue::Text(super::wire::hex(bytes)),
        ValueKind::NVarChar => TdsValue::Text(from_utf16le(bytes)),
        ValueKind::VarChar => TdsValue::Text(String::from_utf8_lossy(bytes).to_string()),
        ValueKind::VarBinary => TdsValue::Bytes(bytes.to_vec()),
    }
}

// ---------------------------------------------------------------------------
// Backup chain helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct BackupHeader {
    backup_type: i64,
    database: String,
    first_lsn: String,
    last_lsn: String,
    checkpoint_lsn: String,
    start_ms: i64,
    finish_ms: i64,
    size: i64,
}

fn quote_literal(value: &str) -> String {
    format!("N'{}'", value.replace('\'', "''"))
}

fn quote_ident(name: &str) -> String {
    format!("[{}]", name.replace(']', "]]"))
}

fn sql_backup_file(source: &DbSource, backup_id: &str, suffix: &str) -> String {
    let dir = source.options.backup_dir().trim_end_matches(['/', '\\']);
    let sep = if dir.contains('\\') { "\\" } else { "/" };
    format!("{dir}{sep}limnium-{}-{backup_id}-{suffix}.bak", source.id)
}

fn header_from_reply(reply: &TdsReply) -> Result<BackupHeader> {
    if reply.rows.is_empty() {
        return Err(VaultError::Corrupt(
            "sqlserver: RESTORE HEADERONLY returned no rows".to_string(),
        ));
    }
    Ok(BackupHeader {
        backup_type: reply
            .text(0, "BackupType")
            .and_then(|t| t.parse::<i64>().ok())
            .unwrap_or(0),
        database: reply.text(0, "DatabaseName").unwrap_or_default(),
        first_lsn: reply.text(0, "FirstLSN").unwrap_or_default(),
        last_lsn: reply.text(0, "LastLSN").unwrap_or_default(),
        checkpoint_lsn: reply.text(0, "CheckpointLSN").unwrap_or_default(),
        start_ms: reply
            .text(0, "BackupStartDate")
            .and_then(|t| super::parse_target_time(&t).ok())
            .map_or(0, |v| v as i64),
        finish_ms: reply
            .text(0, "BackupFinishDate")
            .and_then(|t| super::parse_target_time(&t).ok())
            .map_or(0, |v| v as i64),
        size: reply
            .text(0, "BackupSize")
            .and_then(|t| t.parse::<i64>().ok())
            .unwrap_or(0),
    })
}

fn read_header(conn: &mut TdsConn, server_path: &str) -> Result<BackupHeader> {
    let reply = conn.query(&format!(
        "RESTORE HEADERONLY FROM DISK = {}",
        quote_literal(server_path)
    ))?;
    header_from_reply(&reply)
}

fn fetch_backup_bytes(conn: &mut TdsConn, server_path: &str) -> Result<Vec<u8>> {
    let sql = format!(
        "SELECT BulkColumn FROM OPENROWSET(BULK {}, SINGLE_BLOB) AS b",
        quote_literal(server_path)
    );
    conn.write_packet(PACKET_SQL_BATCH, &utf16le(&sql))?;
    let mut bytes = Vec::new();
    let reply = conn.read_reply(Some(&mut bytes))?;
    if !reply.errors.is_empty() {
        return Err(VaultError::Corrupt(format!(
            "sqlserver: OPENROWSET failed: {}",
            reply.errors.join("; ")
        )));
    }
    Ok(bytes)
}

fn position_from_header(header: &BackupHeader) -> DbPosition {
    DbPosition {
        lsn_text: Some(header.last_lsn.clone()),
        checkpoint_lsn: Some(header.checkpoint_lsn.clone()),
        ..DbPosition::default()
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn backup(cx: &mut BackupCtx<'_>) -> Result<EngineBackup> {
    let source = cx.source;
    let database = source.database_name();
    if database.is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "sqlserver source `{}`: database is required",
            source.id
        )));
    }
    match cx.kind {
        DbBackupKind::Full => {
            let mut conn = TdsConn::connect(source, cx.backend)?;
            let server_path = sql_backup_file(source, &cx.backup_id, "full");
            conn.exec(&format!(
                "BACKUP DATABASE {} TO DISK = {} WITH FORMAT, INIT, COMPRESSION, CHECKSUM, \
                 COPY_ONLY, STATS = 10",
                quote_ident(database),
                quote_literal(&server_path)
            ))?;
            let header = read_header(&mut conn, &server_path)?;
            let bytes = fetch_backup_bytes(&mut conn, &server_path)?;
            let position = position_from_header(&header);
            let meta = json!({
                "backup_method": "full",
                "backup_type": header.backup_type,
                "database": header.database.clone(),
                "first_lsn": header.first_lsn.clone(),
                "last_lsn": header.last_lsn.clone(),
                "checkpoint_lsn": header.checkpoint_lsn.clone(),
                "backup_start_ms": header.start_ms,
                "backup_finish_ms": header.finish_ms,
                "backup_size": header.size,
                "server_path": server_path,
                "sqla_version": conn.server_version,
            });
            Ok(EngineBackup {
                base_files: vec![EngineFile {
                    name: format!("{}-full.bak", cx.backup_id),
                    bytes,
                }],
                base_position: position.clone(),
                end_position: position,
                segments: Vec::new(),
                meta,
                notes: vec![format!(
                    "SQL Server full backup of {} ({} -> {})",
                    database, header.first_lsn, header.last_lsn
                )],
            })
        }
        DbBackupKind::Differential => {
            let base = cx.previous.latest_base().ok_or_else(|| {
                VaultError::InvalidInput(format!(
                    "sqlserver source `{}`: a differential backup needs a full base backup first",
                    source.id
                ))
            })?;
            let mut conn = TdsConn::connect(source, cx.backend)?;
            let server_path = sql_backup_file(source, &cx.backup_id, "diff");
            conn.exec(&format!(
                "BACKUP DATABASE {} TO DISK = {} WITH DIFFERENTIAL, FORMAT, INIT, COMPRESSION, \
                 CHECKSUM, STATS = 10",
                quote_ident(database),
                quote_literal(&server_path)
            ))?;
            let header = read_header(&mut conn, &server_path)?;
            let bytes = fetch_backup_bytes(&mut conn, &server_path)?;
            let end_position = position_from_header(&header);
            let start_position = DbPosition {
                lsn_text: Some(header.first_lsn.clone()),
                checkpoint_lsn: Some(header.checkpoint_lsn.clone()),
                ..DbPosition::default()
            };
            let segment = EngineSegment {
                name: format!("{}-diff.bak", cx.backup_id),
                bytes,
                start: start_position,
                end: end_position.clone(),
                first_ms: header.start_ms.max(0) as u64,
                last_ms: header.finish_ms.max(0) as u64,
                record_count: 1,
                index: None,
            };
            let meta = json!({
                "backup_method": "differential",
                "backup_type": header.backup_type,
                "database": header.database.clone(),
                "first_lsn": header.first_lsn.clone(),
                "last_lsn": header.last_lsn.clone(),
                "checkpoint_lsn": header.checkpoint_lsn.clone(),
                "backup_start_ms": header.start_ms,
                "backup_finish_ms": header.finish_ms,
                "backup_size": header.size,
                "server_path": server_path,
                "sqla_version": conn.server_version,
            });
            Ok(EngineBackup {
                base_files: Vec::new(),
                base_position: base.manifest.base_position.clone(),
                end_position,
                segments: vec![segment],
                meta,
                notes: vec![format!(
                    "SQL Server differential backup of {} ({} -> {})",
                    database, header.first_lsn, header.last_lsn
                )],
            })
        }
        DbBackupKind::Log => {
            let base = cx.previous.latest_base().ok_or_else(|| {
                VaultError::InvalidInput(format!(
                    "sqlserver source `{}`: a log backup needs a full base backup first",
                    source.id
                ))
            })?;
            let mut conn = TdsConn::connect(source, cx.backend)?;
            let server_path = sql_backup_file(source, &cx.backup_id, "log");
            conn.exec(&format!(
                "BACKUP LOG {} TO DISK = {} WITH FORMAT, INIT, COMPRESSION, CHECKSUM, STATS = 10",
                quote_ident(database),
                quote_literal(&server_path)
            ))?;
            let header = read_header(&mut conn, &server_path)?;
            let bytes = fetch_backup_bytes(&mut conn, &server_path)?;
            let end_position = position_from_header(&header);
            let start_position = DbPosition {
                lsn_text: Some(header.first_lsn.clone()),
                checkpoint_lsn: Some(header.checkpoint_lsn.clone()),
                ..DbPosition::default()
            };
            let segment = EngineSegment {
                name: format!("{}-log.bak", cx.backup_id),
                bytes,
                start: start_position,
                end: end_position.clone(),
                first_ms: header.start_ms.max(0) as u64,
                last_ms: header.finish_ms.max(0) as u64,
                record_count: 1,
                index: None,
            };
            let meta = json!({
                "backup_method": "log",
                "backup_type": header.backup_type,
                "database": header.database.clone(),
                "first_lsn": header.first_lsn.clone(),
                "last_lsn": header.last_lsn.clone(),
                "checkpoint_lsn": header.checkpoint_lsn.clone(),
                "backup_start_ms": header.start_ms,
                "backup_finish_ms": header.finish_ms,
                "backup_size": header.size,
                "server_path": server_path,
                "sqla_version": conn.server_version,
            });
            Ok(EngineBackup {
                base_files: Vec::new(),
                base_position: base.manifest.base_position.clone(),
                end_position,
                segments: vec![segment],
                meta,
                notes: vec![format!(
                    "SQL Server log backup of {} ({} -> {})",
                    database, header.first_lsn, header.last_lsn
                )],
            })
        }
        other => Err(VaultError::InvalidInput(format!(
            "sqlserver source `{}` does not support {} backups",
            source.id,
            other.as_str()
        ))),
    }
}

pub(crate) fn estimate(cx: &BackupCtx<'_>) -> Result<EngineEstimate> {
    let source = cx.source;
    let mut conn = TdsConn::connect(source, cx.backend)?;
    let reply = conn.query("SELECT @@VERSION AS version")?;
    let version = reply.text(0, "version").unwrap_or_default();
    let first_line = version.lines().next().unwrap_or("").trim().to_string();
    conn.server_version.clone_from(&first_line);
    Ok(EngineEstimate {
        position: cx.previous.checkpoint.clone(),
        base_bytes_hint: None,
        log_bytes_hint: None,
        notes: vec![format!("sqlserver {first_line}")],
    })
}

// ---------------------------------------------------------------------------
// Restore / PITR
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub(crate) fn restore(ctx: &mut RestoreCtx<'_>) -> Result<EngineRestore> {
    let source = ctx.source;
    let base_id = ctx.base.id.clone();
    let base_snapshot = ctx.base.snapshot_seq;
    let database = if source.database_name().is_empty() {
        ctx.base
            .manifest
            .meta
            .get("database")
            .and_then(Value::as_str)
            .unwrap_or("database")
            .to_string()
    } else {
        source.database_name().to_string()
    };
    let base_files: Vec<DbFileRecord> = ctx.base.manifest.files.clone();
    let mut written = Vec::new();
    let mut base_bak: Option<String> = None;
    for file in &base_files {
        let bytes = super::read_snapshot_file(
            &mut *ctx.vault,
            base_snapshot,
            &file.path,
            Some(file.sha256.as_str()),
        )?;
        let name = file
            .path
            .rsplit('/')
            .next()
            .unwrap_or("backup.bak")
            .to_string();
        let rel = format!("backups/{name}");
        written.push(super::write_out(ctx.to, &rel, &bytes, ctx.overwrite)?);
        if name.ends_with("-full.bak") {
            base_bak = Some(rel);
        }
    }
    let base_bak = base_bak.ok_or_else(|| {
        VaultError::Corrupt(format!(
            "sqlserver: base backup `{base_id}` has no full .bak file"
        ))
    })?;
    let base_pos = ctx.base.manifest.base_position.clone();

    if ctx.target_time_ms.is_none() && ctx.target_lsn.is_none() {
        let script = format!(
            "-- Limnium SQL Server restore script (source {id})\n\
             -- target: base backup {base_id}\n\
             RESTORE DATABASE {db} FROM DISK = {disk} WITH RECOVERY, REPLACE;\n",
            id = source.id,
            db = quote_ident(&database),
            disk = quote_literal(&super::join_display(ctx.to, &base_bak)),
        );
        written.push(super::write_out(
            ctx.to,
            "restore.sql",
            script.as_bytes(),
            ctx.overwrite,
        )?);
        let recovery = json!({
            "engine": "sqlserver",
            "mode": "restore",
            "database": database.clone(),
            "base_backup": base_id.clone(),
            "backup_file": base_bak,
            "script": "restore.sql",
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
                "restored SQL Server full backup file from `{base_id}` and wrote restore.sql"
            )],
        });
    }

    let target_ms = ctx.target_time_ms.ok_or_else(|| {
        VaultError::InvalidInput(
            "sqlserver PITR targets a timestamp (use --target-time; LSN targets are not exposed)"
                .to_string(),
        )
    })?;

    // Verify every segment checksum first (corruption detection).
    let segments: Vec<DbLogSegment> = ctx.segments.to_vec();
    for segment in &segments {
        let _ = super::read_segment(&mut *ctx.vault, segment)?;
    }

    // Latest differential before the target; logs from full/diff onward.
    let mut differential: Option<DbLogSegment> = None;
    let mut logs: Vec<DbLogSegment> = Vec::new();
    let mut used = Vec::new();
    for segment in &segments {
        if segment.name.ends_with("-diff.bak") {
            if differential
                .as_ref()
                .is_none_or(|existing| segment.seq > existing.seq)
            {
                differential = Some(segment.clone());
            }
        } else if segment.name.ends_with("-log.bak") {
            logs.push(segment.clone());
        }
    }
    logs.sort_by_key(|segment| segment.seq);
    // Include logs whose coverage starts no later than the target.
    let mut selected_logs: Vec<DbLogSegment> = Vec::new();
    for log in logs {
        if log.last_ms <= target_ms || log.first_ms <= target_ms {
            selected_logs.push(log);
        }
    }
    if selected_logs.is_empty() && differential.is_none() {
        return Err(VaultError::InvalidInput(format!(
            "sqlserver PITR target {target_ms} precedes all archived log backups after base `{base_id}`"
        )));
    }

    let mut script = format!(
        "-- Limnium SQL Server PITR restore script (source {})\n\
         -- target time: {}\n\
         RESTORE DATABASE {} FROM DISK = {} WITH NORECOVERY, REPLACE;\n",
        source.id,
        crate::civil_time::iso8601_utc(target_ms),
        quote_ident(&database),
        quote_literal(&super::join_display(ctx.to, &base_bak)),
    );
    if let Some(diff) = &differential {
        let bytes = super::read_segment(&mut *ctx.vault, diff)?;
        let rel = format!("backups/{}", diff.name);
        written.push(super::write_out(ctx.to, &rel, &bytes, ctx.overwrite)?);
        used.push(diff.name.clone());
        let _ = writeln!(
            script,
            "RESTORE DATABASE {} FROM DISK = {} WITH NORECOVERY;",
            quote_ident(&database),
            quote_literal(&super::join_display(ctx.to, &rel)),
        );
    }
    for (index, log) in selected_logs.iter().enumerate() {
        let bytes = super::read_segment(&mut *ctx.vault, log)?;
        let rel = format!("backups/{}", log.name);
        written.push(super::write_out(ctx.to, &rel, &bytes, ctx.overwrite)?);
        used.push(log.name.clone());
        let last = index + 1 == selected_logs.len();
        if last {
            let _ = writeln!(
                script,
                "RESTORE LOG {} FROM DISK = {} WITH RECOVERY, STOPAT = {};",
                quote_ident(&database),
                quote_literal(&super::join_display(ctx.to, &rel)),
                quote_literal(&crate::civil_time::iso8601_utc(target_ms)),
            );
        } else {
            let _ = writeln!(
                script,
                "RESTORE LOG {} FROM DISK = {} WITH NORECOVERY;",
                quote_ident(&database),
                quote_literal(&super::join_display(ctx.to, &rel)),
            );
        }
    }
    written.push(super::write_out(
        ctx.to,
        "restore.sql",
        script.as_bytes(),
        ctx.overwrite,
    )?);
    let target_position = selected_logs
        .last()
        .map(|log| log.end.clone())
        .or_else(|| differential.as_ref().map(|diff| diff.end.clone()))
        .unwrap_or_else(|| base_pos.clone());
    let recovery = json!({
        "engine": "sqlserver",
        "mode": "pitr",
        "database": database.clone(),
        "base_backup": base_id.clone(),
        "differential": differential.as_ref().map(|diff| diff.name.clone()),
        "log_backups": selected_logs.iter().map(|log| log.name.clone()).collect::<Vec<_>>(),
        "target_time_ms": target_ms,
        "stopat": crate::civil_time::iso8601_utc(target_ms),
        "script": "restore.sql",
    });
    let mut text = serde_json::to_string_pretty(&recovery)?;
    text.push('\n');
    written.push(super::write_out(
        ctx.to,
        "recovery.json",
        text.as_bytes(),
        ctx.overwrite,
    )?);
    let meta = json!({
        "engine": "sqlserver",
        "base_backup": base_id.clone(),
        "target_time_ms": target_ms,
        "differential": differential.as_ref().map(|diff| diff.name.clone()),
        "log_backups": selected_logs.iter().map(|log| log.name.clone()).collect::<Vec<_>>(),
        "script": "restore.sql",
        "script_sha256": sha256_hex(script.as_bytes()),
    });
    Ok(EngineRestore {
        files: written,
        used_segments: used,
        target_position,
        meta,
        notes: vec![
            format!(
                "SQL Server PITR restore script: full `{base_id}`{} + {} log backup(s), STOPAT {}",
                if differential.is_some() { " + differential" } else { "" },
                selected_logs.len(),
                crate::civil_time::iso8601_utc(target_ms)
            ),
            "restore.sql restores the full backup WITH NORECOVERY, the latest differential, then log backups in order; the final log restores WITH RECOVERY, STOPAT = the target time".to_string(),
        ],
    })
}
