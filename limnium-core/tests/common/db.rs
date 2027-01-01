//! In-process wire-protocol mock servers for the database backup clients
//! (#302). Std TCP only; each mock speaks the real framing of its engine
//! so the production client code under `limnium_core::db` is exercised
//! end to end without a database server.
//!
//! Mocks record nothing sensitive: passwords are compared only against a
//! test-injected value.

#![allow(dead_code)]
#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use limnium_core::db::bson::{decode_document, encode_document, BsonDoc, BsonValue};

// ---------------------------------------------------------------------------
// Server harness
// ---------------------------------------------------------------------------

pub struct MockServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.handle.take();
    }
}

/// Spawn a loopback server that accepts connections and runs `handler`
/// on each (in its own thread). Returns the bound port and a stop flag
/// stored in the server handle.
fn spawn_tcp<H>(handler: H) -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>)
where
    H: Fn(TcpStream) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock listener");
    let port = listener.local_addr().expect("local addr").port();
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop);
    let handler = Arc::new(handler);
    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let handler = Arc::clone(&handler);
                    thread::spawn(move || handler(stream));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (port, stop, handle)
}

fn make_mock(
    name: &str,
    port: u16,
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
) -> MockServer {
    let _ = name;
    MockServer {
        port,
        stop,
        handle: Some(handle),
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL mock
// ---------------------------------------------------------------------------

pub type PgTable = (String, Vec<(String, String)>, Vec<Vec<Option<String>>>);

#[derive(Clone, Default)]
pub struct PgState {
    pub current_lsn: String,
    pub require_password: Option<String>,
    pub base_files: Vec<(String, Vec<u8>)>,
    /// `(start_lsn, payload, timestamp_ms)`
    pub wal_records: Vec<(u64, Vec<u8>, u64)>,
    pub tables: Vec<PgTable>,
}

pub struct MockPostgres {
    pub server: MockServer,
    state: Arc<Mutex<PgState>>,
}

impl MockPostgres {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(PgState {
            current_lsn: "0/100000".to_string(),
            require_password: None,
            base_files: vec![
                ("PG_VERSION".to_string(), b"16\n".to_vec()),
                (
                    "base/1/1234".to_string(),
                    b"mock postgres base file\n".to_vec(),
                ),
            ],
            wal_records: Vec::new(),
            tables: vec![
                (
                    "t1".to_string(),
                    vec![
                        ("id".to_string(), "integer".to_string()),
                        ("name".to_string(), "text".to_string()),
                    ],
                    vec![
                        vec![Some("1".to_string()), Some("alice".to_string())],
                        vec![Some("2".to_string()), Some("bob".to_string())],
                    ],
                ),
                (
                    "t2".to_string(),
                    vec![("id".to_string(), "integer".to_string())],
                    vec![vec![Some("1".to_string())], vec![Some("2".to_string())]],
                ),
            ],
        }));
        let state_thread = Arc::clone(&state);
        let (port, stop, handle) = spawn_tcp(move |stream| {
            let state = Arc::clone(&state_thread);
            let _ = handle_pg(stream, &state);
        });
        Self {
            server: make_mock("postgres", port, stop, handle),
            state,
        }
    }

    pub fn port(&self) -> u16 {
        self.server.port
    }

    pub fn set_password(&self, password: &str) {
        self.state.lock().unwrap().require_password = Some(password.to_string());
    }

    pub fn set_current_lsn(&self, lsn: &str) {
        self.state.lock().unwrap().current_lsn = lsn.to_string();
    }

    /// Add a WAL record at `start_lsn` (payload length defines end).
    pub fn add_wal_record(&self, start_lsn: u64, payload: Vec<u8>, timestamp_ms: u64) {
        self.state
            .lock()
            .unwrap()
            .wal_records
            .push((start_lsn, payload, timestamp_ms));
        self.state
            .lock()
            .unwrap()
            .wal_records
            .sort_by_key(|(lsn, _, _)| *lsn);
    }
}

fn pg_msg(out: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(payload);
}

fn pg_cstr(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(text.as_bytes());
    out.push(0);
}

fn pg_ready(out: &mut Vec<u8>) {
    pg_msg(out, b'Z', b"I");
}

fn pg_command_complete(out: &mut Vec<u8>, tag: &str) {
    let mut payload = Vec::new();
    pg_cstr(&mut payload, tag);
    pg_msg(out, b'C', &payload);
}

fn pg_row_description(out: &mut Vec<u8>, columns: &[&str]) {
    let mut payload = Vec::new();
    payload.extend_from_slice(&(columns.len() as u16).to_be_bytes());
    for column in columns {
        pg_cstr(&mut payload, column);
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(&0i16.to_be_bytes());
        payload.extend_from_slice(&25u32.to_be_bytes());
        payload.extend_from_slice(&(-1i16).to_be_bytes());
        payload.extend_from_slice(&(-1i32).to_be_bytes());
        payload.extend_from_slice(&0i16.to_be_bytes());
    }
    pg_msg(out, b'T', &payload);
}

fn pg_data_row(out: &mut Vec<u8>, values: &[Option<&str>]) {
    let mut payload = Vec::new();
    payload.extend_from_slice(&(values.len() as u16).to_be_bytes());
    for value in values {
        match value {
            None => payload.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(text) => {
                payload.extend_from_slice(&(text.len() as i32).to_be_bytes());
                payload.extend_from_slice(text.as_bytes());
            }
        }
    }
    pg_msg(out, b'D', &payload);
}

fn pg_error(out: &mut Vec<u8>, code: &str, message: &str) {
    let mut payload = Vec::new();
    payload.push(b'S');
    pg_cstr(&mut payload, "ERROR");
    payload.push(b'C');
    pg_cstr(&mut payload, code);
    payload.push(b'M');
    pg_cstr(&mut payload, message);
    payload.push(0);
    pg_msg(out, b'E', &payload);
}

fn pg_query_reply(out: &mut Vec<u8>, columns: &[&str], rows: &[Vec<Option<String>>]) {
    pg_row_description(out, columns);
    for row in rows {
        let values: Vec<Option<&str>> = row.iter().map(|v| v.as_deref()).collect();
        pg_data_row(out, &values);
    }
    pg_command_complete(out, &format!("SELECT {}", rows.len()));
    pg_ready(out);
}

fn read_pg_message(stream: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header)?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if !(4..=64 * 1024 * 1024).contains(&len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad message length",
        ));
    }
    let mut payload = vec![0u8; len - 4];
    stream.read_exact(&mut payload)?;
    Ok((header[0], payload))
}

fn read_pg_startup(stream: &mut TcpStream) -> std::io::Result<Option<Vec<(String, String)>>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if !(8..=64 * 1024).contains(&len) {
        return Ok(None);
    }
    let mut body = vec![0u8; len - 4];
    stream.read_exact(&mut body)?;
    let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    if code == 80_877_103 {
        // SSLRequest: decline TLS.
        stream.write_all(b"N")?;
        stream.flush()?;
        return read_pg_startup(stream);
    }
    if code != 196_608 {
        return Ok(None);
    }
    let mut params = Vec::new();
    let mut offset = 4;
    while offset < body.len() && body[offset] != 0 {
        let key_end = body[offset..]
            .iter()
            .position(|&b| b == 0)
            .map_or(body.len(), |p| offset + p);
        let key = String::from_utf8_lossy(&body[offset..key_end]).to_string();
        offset = key_end + 1;
        let val_end = body[offset..]
            .iter()
            .position(|&b| b == 0)
            .map_or(body.len(), |p| offset + p);
        let value = String::from_utf8_lossy(&body[offset..val_end]).to_string();
        offset = val_end + 1;
        params.push((key, value));
    }
    Ok(Some(params))
}

fn handle_pg(mut stream: TcpStream, state: &Arc<Mutex<PgState>>) -> std::io::Result<()> {
    let Some(params) = read_pg_startup(&mut stream)? else {
        return Ok(());
    };
    let _ = params;
    let require_password = state.lock().unwrap().require_password.clone();
    let mut out = Vec::new();
    if let Some(expected) = require_password {
        pg_msg(&mut out, b'R', &3u32.to_be_bytes());
        stream.write_all(&out)?;
        stream.flush()?;
        let Ok((kind, payload)) = read_pg_message(&mut stream) else {
            return Ok(());
        };
        if kind != b'p' {
            return Ok(());
        }
        let supplied = String::from_utf8_lossy(&payload)
            .trim_end_matches('\0')
            .to_string();
        if supplied != expected {
            let mut err = Vec::new();
            pg_error(&mut err, "28P01", "password authentication failed");
            err.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
            stream.write_all(&err)?;
            return Ok(());
        }
        out.clear();
    }
    // AuthenticationOk + parameter status + ready.
    pg_msg(&mut out, b'R', &0u32.to_be_bytes());
    let mut status = Vec::new();
    pg_cstr(&mut status, "server_version");
    pg_cstr(&mut status, "16.4");
    pg_msg(&mut out, b'S', &status);
    let mut key = Vec::new();
    key.extend_from_slice(&1u32.to_be_bytes());
    key.extend_from_slice(&2u32.to_be_bytes());
    pg_msg(&mut out, b'K', &key);
    pg_ready(&mut out);
    stream.write_all(&out)?;
    stream.flush()?;

    loop {
        let Ok((kind, payload)) = read_pg_message(&mut stream) else {
            return Ok(());
        };
        match kind {
            b'X' => return Ok(()),
            b'Q' => {}
            _ => continue,
        }
        let sql = String::from_utf8_lossy(&payload)
            .trim_end_matches('\0')
            .trim()
            .to_string();
        let mut response = Vec::new();
        if sql == "IDENTIFY_SYSTEM" {
            let lsn = state.lock().unwrap().current_lsn.clone();
            pg_query_reply(
                &mut response,
                &["systemid", "timeline", "xlogpos", "dbname"],
                &[vec![
                    Some("1234567890".to_string()),
                    Some("1".to_string()),
                    Some(lsn),
                    Some("postgres".to_string()),
                ]],
            );
        } else if sql == "SELECT pg_current_wal_lsn()" {
            let lsn = state.lock().unwrap().current_lsn.clone();
            pg_query_reply(&mut response, &["pg_current_wal_lsn"], &[vec![Some(lsn)]]);
        } else if sql == "SHOW server_version" {
            pg_query_reply(
                &mut response,
                &["server_version"],
                &[vec![Some("16.4".to_string())]],
            );
        } else if sql.starts_with("SELECT c.relname FROM pg_class") {
            let tables = state.lock().unwrap().tables.clone();
            let rows: Vec<Vec<Option<String>>> = tables
                .iter()
                .map(|(name, _, _)| vec![Some(name.clone())])
                .collect();
            pg_query_reply(&mut response, &["relname"], &rows);
        } else if sql.starts_with("SELECT column_name, data_type FROM information_schema.columns") {
            let tables = state.lock().unwrap().tables.clone();
            let table = tables
                .iter()
                .find(|(name, _, _)| sql.contains(&format!("'{name}'")));
            let rows: Vec<Vec<Option<String>>> = table
                .map(|(_, columns, _)| {
                    columns
                        .iter()
                        .map(|(name, kind)| vec![Some(name.clone()), Some(kind.clone())])
                        .collect()
                })
                .unwrap_or_default();
            pg_query_reply(&mut response, &["column_name", "data_type"], &rows);
        } else if sql.starts_with("SELECT * FROM \"public\".") {
            let tables = state.lock().unwrap().tables.clone();
            let table = tables
                .iter()
                .find(|(name, _, _)| sql.contains(&format!("\"{name}\"")));
            let (columns, rows): (Vec<&str>, Vec<Vec<Option<String>>>) = match table {
                Some((_, columns, rows)) => (
                    columns.iter().map(|(name, _)| name.as_str()).collect(),
                    rows.clone(),
                ),
                None => (Vec::new(), Vec::new()),
            };
            pg_query_reply(&mut response, &columns, &rows);
        } else if sql.starts_with("BASE_BACKUP") {
            let (lsn, files) = {
                let state = state.lock().unwrap();
                (state.current_lsn.clone(), state.base_files.clone())
            };
            pg_row_description(&mut response, &["recptr"]);
            pg_data_row(&mut response, &[Some(lsn.as_str())]);
            pg_command_complete(&mut response, "SELECT 0");
            // CopyOutResponse: text format, 0 columns.
            let copy_out = [0u8, 0, 0];
            pg_msg(&mut response, b'H', &copy_out);
            for (name, bytes) in files {
                let mut new_file = vec![b'n'];
                new_file.extend_from_slice(name.as_bytes());
                pg_msg(&mut response, b'd', &new_file);
                for chunk in bytes.chunks(4) {
                    let mut data = vec![b'd'];
                    data.extend_from_slice(chunk);
                    pg_msg(&mut response, b'd', &data);
                }
            }
            pg_msg(&mut response, b'c', &[]);
            pg_command_complete(&mut response, "BACKUP");
            pg_ready(&mut response);
        } else if sql.starts_with("START_REPLICATION PHYSICAL ") {
            let requested = sql
                .split_whitespace()
                .nth(2)
                .and_then(|token| {
                    let (hi, lo) = token.split_once('/')?;
                    Some(
                        (u64::from_str_radix(hi, 16).ok()? << 32)
                            | u64::from_str_radix(lo, 16).ok()?,
                    )
                })
                .unwrap_or(0);
            let records: Vec<(u64, Vec<u8>, u64)> = state
                .lock()
                .unwrap()
                .wal_records
                .iter()
                .filter(|(start, _, _)| *start >= requested)
                .cloned()
                .collect();
            let max_end = records
                .iter()
                .map(|(start, payload, _)| start + payload.len() as u64)
                .max()
                .unwrap_or(requested);
            let copy_both = [0u8, 0, 0];
            pg_msg(&mut response, b'W', &copy_both);
            for (start, payload, timestamp_ms) in &records {
                let end = start + payload.len() as u64;
                let server_time = (timestamp_ms.saturating_sub(946_684_800_000) * 1000) as i64;
                let mut data = Vec::with_capacity(payload.len() + 25);
                data.push(b'w');
                data.extend_from_slice(&start.to_be_bytes());
                data.extend_from_slice(&max_end.to_be_bytes());
                data.extend_from_slice(&server_time.to_be_bytes());
                data.extend_from_slice(payload);
                pg_msg(&mut response, b'd', &data);
                let _ = end;
            }
            if records.is_empty() {
                let server_time = 0i64;
                let mut keepalive = Vec::with_capacity(18);
                keepalive.push(b'k');
                keepalive.extend_from_slice(&max_end.to_be_bytes());
                keepalive.extend_from_slice(&server_time.to_be_bytes());
                keepalive.push(0);
                pg_msg(&mut response, b'd', &keepalive);
            }
        } else {
            pg_error(&mut response, "42601", "unsupported mock query");
            pg_ready(&mut response);
        }
        if stream.write_all(&response).is_err() {
            return Ok(());
        }
        let _ = stream.flush();
        if sql.starts_with("START_REPLICATION") {
            // Keep the replication stream open until the client closes
            // it (after consuming the records and sending its standby
            // status updates), like a real walsender.
            let mut scratch = [0u8; 256];
            while stream.read(&mut scratch).is_ok_and(|n| n > 0) {}
            return Ok(());
        }
    }
}

// ---------------------------------------------------------------------------
// MySQL / MariaDB mock
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct MysqlBinlogFixture {
    /// `(timestamp_seconds, database, query)`
    pub events: Vec<(u32, String, String)>,
}

type MysqlColumnFixture = (&'static str, u8, Vec<Option<Vec<u8>>>);
type MysqlTableFixture = (String, String, Vec<MysqlColumnFixture>);

#[derive(Clone)]
pub struct MysqlState {
    pub password: Option<String>,
    pub binlog_file: String,
    pub base_pos: u32,
    pub gtid_set: String,
    pub schema: String,
    pub tables: Vec<MysqlTableFixture>,
    pub binlog: MysqlBinlogFixture,
    pub corrupt_event: Option<usize>,
}

pub struct MockMysql {
    pub server: MockServer,
    state: Arc<Mutex<MysqlState>>,
}

impl MockMysql {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(MysqlState {
            password: None,
            binlog_file: "mysql-bin.000001".to_string(),
            base_pos: 500,
            gtid_set: "11111111-2222-3333-4444-555555555555:1-2".to_string(),
            schema: "app".to_string(),
            tables: vec![
                (
                    "t1".to_string(),
                    "CREATE TABLE `t1` (\n  `id` int NOT NULL,\n  `name` varchar(64) DEFAULT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4".to_string(),
                    vec![
                        (
                            "id",
                            0x03,
                            vec![Some(b"1".to_vec()), Some(b"2".to_vec())],
                        ),
                        (
                            "name",
                            0xFD,
                            vec![Some(b"alice".to_vec()), Some(b"bob".to_vec())],
                        ),
                    ],
                ),
                (
                    "t2".to_string(),
                    "CREATE TABLE `t2` (\n  `id` int NOT NULL\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
                        .to_string(),
                    vec![("id", 0x03, vec![Some(b"1".to_vec())])],
                ),
            ],
            binlog: MysqlBinlogFixture {
                events: vec![
                    (1_700_000_001, "app".to_string(), "INSERT INTO `t1` (`id`, `name`) VALUES (3, 'carol')".to_string()),
                    (1_700_000_002, "app".to_string(), "UPDATE `t1` SET `name` = 'carol2' WHERE `id` = 3".to_string()),
                    (1_700_000_003, "app".to_string(), "INSERT INTO `t1` (`id`, `name`) VALUES (4, 'dave')".to_string()),
                ],
            },
            corrupt_event: None,
        }));
        let state_thread = Arc::clone(&state);
        let (port, stop, handle) = spawn_tcp(move |stream| {
            let state = Arc::clone(&state_thread);
            let _ = handle_mysql(stream, &state);
        });
        Self {
            server: make_mock("mysql", port, stop, handle),
            state,
        }
    }

    pub fn port(&self) -> u16 {
        self.server.port
    }

    pub fn set_password(&self, password: &str) {
        self.state.lock().unwrap().password = Some(password.to_string());
    }

    pub fn set_corrupt_event(&self, index: Option<usize>) {
        self.state.lock().unwrap().corrupt_event = index;
    }
}

fn mysql_lenenc_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len();
    if len < 251 {
        out.push(len as u8);
    } else if len < 65536 {
        out.push(0xFC);
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        out.push(0xFD);
        out.extend_from_slice(&[
            (len & 0xFF) as u8,
            ((len >> 8) & 0xFF) as u8,
            ((len >> 16) & 0xFF) as u8,
        ]);
    }
    out.extend_from_slice(bytes);
}

fn mysql_write_packet(stream: &mut TcpStream, seq: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut header = [0u8; 4];
    let len = payload.len();
    header[0] = (len & 0xFF) as u8;
    header[1] = ((len >> 8) & 0xFF) as u8;
    header[2] = ((len >> 16) & 0xFF) as u8;
    header[3] = seq;
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()
}

fn mysql_read_packet(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    let len =
        usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

fn mysql_ok() -> Vec<u8> {
    vec![0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]
}

fn mysql_err(code: u16, message: &str) -> Vec<u8> {
    let mut out = vec![0xFF];
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(b"#HY000");
    out.extend_from_slice(message.as_bytes());
    out
}

fn mysql_eof() -> Vec<u8> {
    vec![0xFE, 0x00, 0x00, 0x02, 0x00]
}

fn mysql_cstring(payload: &[u8], pos: &mut usize) -> String {
    let start = *pos;
    while *pos < payload.len() && payload[*pos] != 0 {
        *pos += 1;
    }
    let text = String::from_utf8_lossy(&payload[start..*pos]).to_string();
    if *pos < payload.len() {
        *pos += 1;
    }
    text
}

fn mysql_send_result(
    stream: &mut TcpStream,
    columns: &[(&str, u8)],
    rows: &[Vec<Option<Vec<u8>>>],
) -> std::io::Result<()> {
    let mut seq = 1u8;
    let count = vec![columns.len() as u8];
    mysql_write_packet(stream, seq, &count)?;
    seq = seq.wrapping_add(1);
    for (name, column_type) in columns {
        let mut def = Vec::new();
        for text in ["def", "", "", "", name, ""] {
            mysql_lenenc_bytes(&mut def, text.as_bytes());
        }
        mysql_lenenc_bytes(&mut def, &[0x0c]);
        def.extend_from_slice(&33u16.to_le_bytes());
        def.extend_from_slice(&255u32.to_le_bytes());
        def.push(*column_type);
        def.extend_from_slice(&0u16.to_le_bytes());
        def.push(0);
        def.extend_from_slice(&0u16.to_le_bytes());
        mysql_write_packet(stream, seq, &def)?;
        seq = seq.wrapping_add(1);
    }
    mysql_write_packet(stream, seq, &mysql_eof())?;
    seq = seq.wrapping_add(1);
    for row in rows {
        let mut packet = Vec::new();
        for value in row {
            match value {
                None => packet.push(0xFB),
                Some(bytes) => mysql_lenenc_bytes(&mut packet, bytes),
            }
        }
        mysql_write_packet(stream, seq, &packet)?;
        seq = seq.wrapping_add(1);
    }
    mysql_write_packet(stream, seq, &mysql_eof())?;
    Ok(())
}

fn mysql_result_row(columns: &[(&str, u8)], row: &[Option<&str>]) -> Vec<Option<Vec<u8>>> {
    let _ = columns;
    row.iter()
        .map(|value| value.map(|text| text.as_bytes().to_vec()))
        .collect()
}

fn mysql_native_scramble(password: &str, salt: &[u8]) -> Vec<u8> {
    use sha1::Digest as _;
    let stage1 = sha1::Sha1::digest(password.as_bytes());
    let stage2 = sha1::Sha1::digest(stage1);
    let mut hasher = sha1::Sha1::new();
    hasher.update(salt);
    hasher.update(stage2);
    let stage3 = hasher.finalize();
    stage1
        .iter()
        .zip(stage3.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

fn handle_mysql(mut stream: TcpStream, state: &Arc<Mutex<MysqlState>>) -> std::io::Result<()> {
    let (password, binlog_file, base_pos, gtid_set, schema, tables, binlog, corrupt_event) = {
        let guard = state.lock().unwrap();
        (
            guard.password.clone(),
            guard.binlog_file.clone(),
            guard.base_pos,
            guard.gtid_set.clone(),
            guard.schema.clone(),
            guard.tables.clone(),
            guard.binlog.clone(),
            guard.corrupt_event,
        )
    };
    let salt: Vec<u8> = (0u8..20)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    // HandshakeV10, seq 0.
    let mut handshake = Vec::new();
    handshake.push(10);
    handshake.extend_from_slice(b"8.0.36-mock\0");
    handshake.extend_from_slice(&1u32.to_le_bytes());
    handshake.extend_from_slice(&salt[..8]);
    handshake.push(0);
    let caps: u32 =
        0x0000_0001 | 0x0000_0008 | 0x0000_0200 | 0x0000_2000 | 0x0000_8000 | 0x0008_0000;
    handshake.extend_from_slice(&(caps as u16).to_le_bytes());
    handshake.push(45);
    handshake.extend_from_slice(&0x0002u16.to_le_bytes());
    handshake.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
    handshake.push(21);
    handshake.extend_from_slice(&[0u8; 10]);
    handshake.extend_from_slice(&salt[8..20]);
    handshake.push(0);
    handshake.extend_from_slice(b"mysql_native_password\0");
    mysql_write_packet(&mut stream, 0, &handshake)?;

    let response = mysql_read_packet(&mut stream)?;
    let mut pos = 32usize; // caps(4) + maxpkt(4) + charset(1) + filler(23)
    if response.len() < 32 {
        return Ok(());
    }
    let _username = mysql_cstring(&response, &mut pos);
    let auth_len = *response.get(pos).unwrap_or(&0) as usize;
    pos += 1;
    let auth = response.get(pos..pos + auth_len).unwrap_or(&[]).to_vec();
    pos += auth_len;
    let _database = mysql_cstring(&response, &mut pos);
    if let Some(expected) = password {
        if auth != mysql_native_scramble(&expected, &salt) {
            mysql_write_packet(&mut stream, 2, &mysql_err(1045, "access denied"))?;
            return Ok(());
        }
    }
    mysql_write_packet(&mut stream, 2, &mysql_ok())?;

    loop {
        let Ok(packet) = mysql_read_packet(&mut stream) else {
            return Ok(());
        };
        let Some(&command) = packet.first() else {
            return Ok(());
        };
        match command {
            0x01 => return Ok(()),
            0x12 => {
                // COM_BINLOG_DUMP
                let mut r = 1usize;
                if packet.len() < 10 {
                    return Ok(());
                }
                let _flags = u16::from_le_bytes([packet[r], packet[r + 1]]);
                r += 2;
                let _server_id =
                    u32::from_le_bytes([packet[r], packet[r + 1], packet[r + 2], packet[r + 3]]);
                r += 4;
                let name_len =
                    u32::from_le_bytes([packet[r], packet[r + 1], packet[r + 2], packet[r + 3]])
                        as usize;
                r += 4;
                let _name =
                    String::from_utf8_lossy(packet.get(r..r + name_len).unwrap_or(&[])).to_string();
                r += name_len;
                let request_pos = if packet.len() >= r + 4 {
                    u32::from_le_bytes([packet[r], packet[r + 1], packet[r + 2], packet[r + 3]])
                } else {
                    4
                };
                let events = build_binlog_events(base_pos, &binlog, corrupt_event);
                let mut cursor = base_pos;
                let mut seq = 1u8;
                for event in events {
                    let event_size = event.len() as u32;
                    let end_pos = cursor + event_size;
                    if end_pos > request_pos {
                        let mut payload = vec![0x00];
                        payload.extend_from_slice(&event);
                        mysql_write_packet(&mut stream, seq, &payload)?;
                        seq = seq.wrapping_add(1);
                    }
                    cursor = end_pos;
                }
                // EOF packet terminates the non-blocking dump.
                mysql_write_packet(&mut stream, seq, &mysql_eof())?;
            }
            0x03 => {
                let sql = String::from_utf8_lossy(&packet[1..]).trim().to_string();
                let upper = sql.to_ascii_uppercase();
                if upper.starts_with("SET SESSION")
                    || upper.starts_with("FLUSH TABLES")
                    || upper == "UNLOCK TABLES"
                    || upper.starts_with("START TRANSACTION")
                    || upper == "COMMIT"
                    || upper == "USE APP"
                {
                    mysql_write_packet(&mut stream, 1, &mysql_ok())?;
                } else if upper == "SHOW MASTER STATUS" {
                    let columns = [
                        ("File", 0xFD),
                        ("Position", 0x03),
                        ("Binlog_Do_DB", 0xFD),
                        ("Binlog_Ignore_DB", 0xFD),
                        ("Executed_Gtid_Set", 0xFD),
                    ];
                    let position_text = base_pos.to_string();
                    let row = mysql_result_row(
                        &columns,
                        &[
                            Some(binlog_file.as_str()),
                            Some(position_text.as_str()),
                            Some(""),
                            Some(""),
                            Some(gtid_set.as_str()),
                        ],
                    );
                    mysql_send_result(&mut stream, &columns, &[row])?;
                } else if upper == "SHOW TABLES" {
                    let columns = [("Tables_in_app", 0xFD)];
                    let rows: Vec<Vec<Option<Vec<u8>>>> = tables
                        .iter()
                        .map(|(name, _, _)| vec![Some(name.as_bytes().to_vec())])
                        .collect();
                    mysql_send_result(&mut stream, &columns, &rows)?;
                } else if upper.starts_with("SHOW CREATE TABLE ") {
                    let table_name = sql
                        .trim_start_matches("SHOW CREATE TABLE ")
                        .trim_matches('`')
                        .to_string();
                    let create = tables
                        .iter()
                        .find(|(name, _, _)| *name == table_name)
                        .map(|(_, create, _)| create.clone())
                        .unwrap_or_default();
                    let columns = [("Table", 0xFD), ("Create Table", 0xFD)];
                    let row = mysql_result_row(
                        &columns,
                        &[Some(table_name.as_str()), Some(create.as_str())],
                    );
                    mysql_send_result(&mut stream, &columns, &[row])?;
                } else if upper.starts_with("SELECT * FROM ") {
                    let table_name = sql
                        .trim_start_matches("SELECT * FROM ")
                        .trim_matches('`')
                        .to_string();
                    if let Some((_, _, table_columns)) =
                        tables.iter().find(|(name, _, _)| *name == table_name)
                    {
                        let columns: Vec<(&str, u8)> = table_columns
                            .iter()
                            .map(|(name, kind, _)| (*name, *kind))
                            .collect();
                        let row_count = table_columns
                            .iter()
                            .map(|(_, _, values)| values.len())
                            .max()
                            .unwrap_or(0);
                        let mut rows = Vec::new();
                        for row_idx in 0..row_count {
                            rows.push(
                                table_columns
                                    .iter()
                                    .map(|(_, _, values)| values.get(row_idx).cloned().flatten())
                                    .collect(),
                            );
                        }
                        mysql_send_result(&mut stream, &columns, &rows)?;
                    } else {
                        mysql_write_packet(&mut stream, 1, &mysql_err(1146, "unknown table"))?;
                    }
                } else if upper == "SELECT DATABASE()" {
                    let columns = [("DATABASE()", 0xFD)];
                    let row = mysql_result_row(&columns, &[Some(schema.as_str())]);
                    mysql_send_result(&mut stream, &columns, &[row])?;
                } else if upper == "SELECT @@VERSION" {
                    let columns = [("@@VERSION", 0xFD)];
                    let row = mysql_result_row(&columns, &[Some("8.0.36-mock")]);
                    mysql_send_result(&mut stream, &columns, &[row])?;
                } else {
                    mysql_write_packet(&mut stream, 1, &mysql_err(1064, "unsupported mock query"))?;
                }
            }
            _ => {
                mysql_write_packet(&mut stream, 1, &mysql_err(1047, "unsupported command"))?;
            }
        }
    }
}

fn mysql_make_event(timestamp: u32, event_type: u8, body: &[u8], end_pos: u32) -> Vec<u8> {
    let event_size = 19 + body.len() + 4;
    let mut event = Vec::with_capacity(event_size);
    event.extend_from_slice(&timestamp.to_le_bytes());
    event.push(event_type);
    event.extend_from_slice(&1u32.to_le_bytes());
    event.extend_from_slice(&(event_size as u32).to_le_bytes());
    event.extend_from_slice(&end_pos.to_le_bytes());
    event.extend_from_slice(&0u16.to_le_bytes());
    event.extend_from_slice(body);
    let crc = crc32(&event);
    event.extend_from_slice(&crc.to_le_bytes());
    event
}

fn crc32(bytes: &[u8]) -> u32 {
    // CRC32 (IEEE 802.3) — matches MySQL binlog checksums.
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn push_binlog_event(
    events: &mut Vec<Vec<u8>>,
    cursor: &mut u32,
    timestamp: u32,
    event_type: u8,
    body: &[u8],
) -> usize {
    let size = (19 + body.len() + 4) as u32;
    let end = *cursor + size;
    let event = mysql_make_event(timestamp, event_type, body, end);
    *cursor = end;
    events.push(event);
    events.len() - 1
}

fn build_binlog_events(
    base_pos: u32,
    fixture: &MysqlBinlogFixture,
    corrupt_event: Option<usize>,
) -> Vec<Vec<u8>> {
    let mut events: Vec<Vec<u8>> = Vec::new();
    let mut cursor = base_pos;
    // FORMAT_DESCRIPTION_EVENT with CRC32 checksum algorithm byte.
    let mut fde_body = Vec::new();
    fde_body.extend_from_slice(&4u16.to_le_bytes());
    let mut server_version = [0u8; 50];
    let name = b"8.0.36-mock";
    server_version[..name.len()].copy_from_slice(name);
    fde_body.extend_from_slice(&server_version);
    fde_body.extend_from_slice(&0u32.to_le_bytes());
    fde_body.push(19);
    fde_body.extend_from_slice(&[0u8; 40]);
    fde_body.push(1); // CRC32
    let _ = push_binlog_event(&mut events, &mut cursor, 1_700_000_000, 15, &fde_body);
    // GTID event.
    let mut gtid_body = vec![0u8];
    gtid_body.extend_from_slice(&[0x11u8; 16]);
    gtid_body.extend_from_slice(&3u64.to_le_bytes());
    push_binlog_event(&mut events, &mut cursor, 1_700_000_000, 33, &gtid_body);
    // Statement-based QUERY events.
    for (timestamp, db, query) in &fixture.events {
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_le_bytes()); // thread id
        body.extend_from_slice(&0u32.to_le_bytes()); // exec time
        body.push(db.len() as u8);
        body.extend_from_slice(&0u16.to_le_bytes()); // error code
        body.extend_from_slice(&0u16.to_le_bytes()); // status vars len
        body.extend_from_slice(db.as_bytes());
        body.push(0);
        body.extend_from_slice(query.as_bytes());
        push_binlog_event(&mut events, &mut cursor, *timestamp, 2, &body);
    }
    if let Some(index) = corrupt_event {
        if let Some(event) = events.get_mut(index) {
            // Flip a byte inside the payload, invalidating the CRC32.
            let last = event.len().saturating_sub(5);
            if !event.is_empty() {
                event[last] ^= 0xFF;
            }
        }
    }
    events
}

// ---------------------------------------------------------------------------
// MongoDB mock
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct MongoState {
    pub collections: BTreeMap<String, Vec<BsonDoc>>,
    pub oplog: Vec<BsonDoc>,
    pub cursors: HashMap<i64, (String, Vec<BsonDoc>)>,
    pub next_cursor: i64,
}

pub struct MockMongo {
    pub server: MockServer,
    state: Arc<Mutex<MongoState>>,
}

impl MockMongo {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(MongoState {
            collections: BTreeMap::new(),
            oplog: Vec::new(),
            cursors: HashMap::new(),
            next_cursor: 100,
        }));
        let state_thread = Arc::clone(&state);
        let (port, stop, handle) = spawn_tcp(move |stream| {
            let state = Arc::clone(&state_thread);
            let _ = handle_mongo(stream, &state);
        });
        Self {
            server: make_mock("mongodb", port, stop, handle),
            state,
        }
    }

    pub fn port(&self) -> u16 {
        self.server.port
    }

    pub fn add_collection(&self, name: &str, docs: Vec<BsonDoc>) {
        self.state
            .lock()
            .unwrap()
            .collections
            .insert(name.to_string(), docs);
    }

    pub fn add_oplog(&self, entry: BsonDoc) {
        self.state.lock().unwrap().oplog.push(entry);
    }
}

/// Build an oplog entry for a fixture.
pub fn mongo_oplog_entry(
    sec: u32,
    inc: u32,
    op: &str,
    ns: &str,
    o: BsonDoc,
    o2: Option<BsonDoc>,
    wall_ms: i64,
) -> BsonDoc {
    let mut entry = vec![
        ("ts".to_string(), BsonValue::Timestamp(sec, inc)),
        ("op".to_string(), BsonValue::str(op)),
        ("ns".to_string(), BsonValue::str(ns)),
        ("o".to_string(), BsonValue::Doc(o)),
        ("wall".to_string(), BsonValue::DateTime(wall_ms)),
    ];
    if let Some(o2) = o2 {
        entry.push(("o2".to_string(), BsonValue::Doc(o2)));
    }
    entry
}

fn mongo_read_message(stream: &mut TcpStream) -> std::io::Result<(i32, Vec<u8>)> {
    let mut header = [0u8; 16];
    stream.read_exact(&mut header)?;
    let len = i32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if !(16..=64 * 1024 * 1024).contains(&len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad mongo length",
        ));
    }
    let request_id = i32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let mut body = vec![0u8; (len - 16) as usize];
    stream.read_exact(&mut body)?;
    Ok((request_id, body))
}

fn mongo_write_reply(
    stream: &mut TcpStream,
    response_to: i32,
    doc: &BsonDoc,
) -> std::io::Result<()> {
    let encoded = encode_document(doc)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    let total = 16 + 4 + 1 + encoded.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(total as i32).to_le_bytes());
    out.extend_from_slice(&1i32.to_le_bytes());
    out.extend_from_slice(&response_to.to_le_bytes());
    out.extend_from_slice(&2013i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(0);
    out.extend_from_slice(&encoded);
    stream.write_all(&out)?;
    stream.flush()
}

fn mongo_sort_docs(docs: &mut [BsonDoc], sort: Option<&BsonDoc>) {
    if let Some(sort) = sort {
        if let Some(BsonValue::Int32(direction)) = limnium_core::db::bson::doc_get(sort, "ts") {
            docs.sort_by_key(|doc| match limnium_core::db::bson::doc_get(doc, "ts") {
                Some(BsonValue::Timestamp(sec, inc)) => ((*sec as u64) << 32) | u64::from(*inc),
                _ => 0,
            });
            if *direction < 0 {
                docs.reverse();
            }
        }
    }
}

fn handle_mongo(mut stream: TcpStream, state: &Arc<Mutex<MongoState>>) -> std::io::Result<()> {
    loop {
        let Ok((request_id, body)) = mongo_read_message(&mut stream) else {
            return Ok(());
        };
        if body.len() < 5 {
            return Ok(());
        }
        let Ok((command, _)) = decode_document(&body[5..]) else {
            return Ok(());
        };
        let db = limnium_core::db::bson::doc_get(&command, "$db")
            .and_then(BsonValue::as_str)
            .unwrap_or("admin")
            .to_string();
        let reply = if limnium_core::db::bson::doc_get(&command, "hello").is_some() {
            BsonValue::doc(vec![
                ("isWritablePrimary", BsonValue::Bool(true)),
                ("maxWireVersion", BsonValue::Int32(17)),
                ("ok", BsonValue::Double(1.0)),
            ])
        } else if limnium_core::db::bson::doc_get(&command, "listCollections").is_some() {
            let names: Vec<BsonValue> = {
                let guard = state.lock().unwrap();
                guard
                    .collections
                    .keys()
                    .map(|name| {
                        BsonValue::doc(vec![
                            ("name", BsonValue::str(name)),
                            ("type", BsonValue::str("collection")),
                        ])
                    })
                    .collect()
            };
            cursor_reply(&db, "$cmd.listCollections", 0, names)
        } else if let Some(collection) =
            limnium_core::db::bson::doc_get(&command, "find").and_then(BsonValue::as_str)
        {
            let collection = collection.to_string();
            let filter = limnium_core::db::bson::doc_get(&command, "filter")
                .and_then(BsonValue::as_doc)
                .cloned()
                .unwrap_or_default();
            let sort = limnium_core::db::bson::doc_get(&command, "sort")
                .and_then(BsonValue::as_doc)
                .cloned();
            let limit =
                limnium_core::db::bson::doc_get(&command, "limit").and_then(BsonValue::as_i64);
            let batch_size = limnium_core::db::bson::doc_get(&command, "batchSize")
                .and_then(BsonValue::as_i64)
                .unwrap_or(1000)
                .max(1) as usize;
            let mut docs: Vec<BsonDoc> = if db == "local" && collection == "oplog.rs" {
                let guard = state.lock().unwrap();
                let mut docs = guard.oplog.clone();
                if let Some(ts_filter) =
                    limnium_core::db::bson::doc_get(&filter, "ts").and_then(BsonValue::as_doc)
                {
                    if let Some(BsonValue::Timestamp(sec, inc)) =
                        limnium_core::db::bson::doc_get(ts_filter, "$gt")
                    {
                        docs.retain(|entry| match limnium_core::db::bson::doc_get(entry, "ts") {
                            Some(BsonValue::Timestamp(s, i)) => (*s, *i) > (*sec, *inc),
                            _ => false,
                        });
                    }
                }
                docs
            } else {
                let guard = state.lock().unwrap();
                guard
                    .collections
                    .get(&collection)
                    .cloned()
                    .unwrap_or_default()
            };
            mongo_sort_docs(&mut docs, sort.as_ref());
            if let Some(limit) = limit {
                docs.truncate(limit.max(0) as usize);
            }
            let mut cursor_id = 0i64;
            let first_batch: Vec<BsonValue> = if docs.len() > batch_size {
                let rest = docs.split_off(batch_size);
                let mut guard = state.lock().unwrap();
                let id = guard.next_cursor;
                guard.next_cursor += 1;
                guard.cursors.insert(id, (collection.clone(), rest));
                cursor_id = id;
                docs.into_iter().map(BsonValue::Doc).collect()
            } else {
                docs.into_iter().map(BsonValue::Doc).collect()
            };
            cursor_reply(&db, &format!("{db}.{collection}"), cursor_id, first_batch)
        } else if let Some(cursor_id) =
            limnium_core::db::bson::doc_get(&command, "getMore").and_then(BsonValue::as_i64)
        {
            let batch_size = limnium_core::db::bson::doc_get(&command, "batchSize")
                .and_then(BsonValue::as_i64)
                .unwrap_or(1000)
                .max(1) as usize;
            let (ns, batch, next_id) = {
                let mut guard = state.lock().unwrap();
                match guard.cursors.remove(&cursor_id) {
                    Some((collection, mut docs)) => {
                        let rest = if docs.len() > batch_size {
                            docs.split_off(batch_size)
                        } else {
                            Vec::new()
                        };
                        let next = if rest.is_empty() {
                            0
                        } else {
                            let id = guard.next_cursor;
                            guard.next_cursor += 1;
                            guard.cursors.insert(id, (collection.clone(), rest));
                            id
                        };
                        let ns = format!("{db}.{collection}");
                        (ns, docs.into_iter().map(BsonValue::Doc).collect(), next)
                    }
                    None => (format!("{db}.?"), Vec::new(), 0),
                }
            };
            cursor_reply_with(&ns, next_id, "nextBatch", batch)
        } else {
            BsonValue::doc(vec![
                (
                    "errmsg",
                    BsonValue::str(format!(
                        "unsupported command: {:?}",
                        command.first().map(|(key, _)| key)
                    )),
                ),
                ("code", BsonValue::Int32(59)),
                ("ok", BsonValue::Double(0.0)),
            ])
        };
        let reply_doc = match reply {
            BsonValue::Doc(doc) => doc,
            _ => Vec::new(),
        };
        mongo_write_reply(&mut stream, request_id, &reply_doc)?;
    }
}

fn cursor_reply(db: &str, ns: &str, cursor_id: i64, batch: Vec<BsonValue>) -> BsonValue {
    cursor_reply_with(&format!("{db}.{ns}"), cursor_id, "firstBatch", batch)
}

fn cursor_reply_with(
    ns: &str,
    cursor_id: i64,
    batch_field: &str,
    batch: Vec<BsonValue>,
) -> BsonValue {
    BsonValue::doc(vec![
        (
            "cursor",
            BsonValue::doc(vec![
                ("id", BsonValue::Int64(cursor_id)),
                ("ns", BsonValue::str(ns)),
                (batch_field, BsonValue::Array(batch)),
            ]),
        ),
        ("ok", BsonValue::Double(1.0)),
    ])
}

// ---------------------------------------------------------------------------
// Redis mock
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum MockRedisValue {
    String(Vec<u8>),
    Hash(BTreeMap<Vec<u8>, Vec<u8>>),
    List(Vec<Vec<u8>>),
    Set(Vec<Vec<u8>>),
    ZSet(Vec<(Vec<u8>, f64)>),
}

#[derive(Clone, Debug)]
pub struct MockRedisKey {
    pub value: MockRedisValue,
    pub pttl_ms: i64,
}

#[derive(Clone)]
pub struct RedisStreamEntry {
    pub ts_ms: u64,
    pub args: Vec<Vec<u8>>,
}

#[derive(Clone)]
pub struct RedisState {
    pub keys: BTreeMap<Vec<u8>, MockRedisKey>,
    pub repl_id: String,
    pub base_offset: u64,
    pub entries: Vec<RedisStreamEntry>,
    pub password: Option<String>,
}

pub struct MockRedis {
    pub server: MockServer,
    state: Arc<Mutex<RedisState>>,
}

impl MockRedis {
    pub fn start() -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(
            b"user:1".to_vec(),
            MockRedisKey {
                value: MockRedisValue::String(b"alice".to_vec()),
                pttl_ms: -1,
            },
        );
        keys.insert(
            b"cfg".to_vec(),
            MockRedisKey {
                value: MockRedisValue::Hash(BTreeMap::from([
                    (b"mode".to_vec(), b"on".to_vec()),
                    (b"retries".to_vec(), b"3".to_vec()),
                ])),
                pttl_ms: 60000,
            },
        );
        let state = Arc::new(Mutex::new(RedisState {
            keys,
            repl_id: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4".to_string(),
            base_offset: 1000,
            entries: vec![
                RedisStreamEntry {
                    ts_ms: 1_700_000_001_000,
                    args: vec![b"SET".to_vec(), b"user:2".to_vec(), b"bob".to_vec()],
                },
                RedisStreamEntry {
                    ts_ms: 1_700_000_002_000,
                    args: vec![
                        b"HSET".to_vec(),
                        b"cfg".to_vec(),
                        b"retries".to_vec(),
                        b"5".to_vec(),
                    ],
                },
                RedisStreamEntry {
                    ts_ms: 1_700_000_003_000,
                    args: vec![b"DEL".to_vec(), b"user:1".to_vec()],
                },
            ],
            password: None,
        }));
        let state_thread = Arc::clone(&state);
        let (port, stop, handle) = spawn_tcp(move |stream| {
            let state = Arc::clone(&state_thread);
            let _ = handle_redis(stream, &state);
        });
        Self {
            server: make_mock("redis", port, stop, handle),
            state,
        }
    }

    pub fn port(&self) -> u16 {
        self.server.port
    }

    pub fn set_password(&self, password: &str) {
        self.state.lock().unwrap().password = Some(password.to_string());
    }
}

fn redis_encode(args: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = args.iter().map(Vec::as_slice).collect();
    let mut out = Vec::new();
    out.extend_from_slice(format!("*{}\r\n", refs.len()).as_bytes());
    for arg in refs {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn redis_read_command(stream: &mut TcpStream) -> std::io::Result<Option<Vec<Vec<u8>>>> {
    let mut line = Vec::new();
    if !redis_read_line(stream, &mut line)? {
        return Ok(None);
    }
    if line.is_empty() || line[0] != b'*' {
        return Ok(None);
    }
    let count: usize = String::from_utf8_lossy(&line[1..])
        .trim()
        .parse()
        .unwrap_or(0);
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let mut header = Vec::new();
        if !redis_read_line(stream, &mut header)? || header.first() != Some(&b'$') {
            return Ok(None);
        }
        let len: usize = String::from_utf8_lossy(&header[1..])
            .trim()
            .parse()
            .unwrap_or(0);
        let mut data = vec![0u8; len];
        stream.read_exact(&mut data)?;
        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf)?;
        args.push(data);
    }
    Ok(Some(args))
}

fn redis_read_line(stream: &mut TcpStream, line: &mut Vec<u8>) -> std::io::Result<bool> {
    line.clear();
    loop {
        let mut byte = [0u8; 1];
        match stream.read_exact(&mut byte) {
            Ok(()) => {}
            Err(_) => return Ok(false),
        }
        if byte[0] == b'\r' {
            let mut next = [0u8; 1];
            let _ = stream.read_exact(&mut next);
            return Ok(true);
        }
        line.push(byte[0]);
        if line.len() > 1024 * 1024 {
            return Ok(false);
        }
    }
}

fn resp_bulk(bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("${}\r\n", bytes.len()).into_bytes();
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
    out
}

fn resp_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", items.len()).into_bytes();
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn handle_redis(mut stream: TcpStream, state: &Arc<Mutex<RedisState>>) -> std::io::Result<()> {
    let password = state.lock().unwrap().password.clone();
    loop {
        let Ok(Some(args)) = redis_read_command(&mut stream) else {
            return Ok(());
        };
        let Some(command) = args.first() else {
            return Ok(());
        };
        let upper = String::from_utf8_lossy(command).to_ascii_uppercase();
        match upper.as_str() {
            "AUTH" => {
                if let Some(expected) = &password {
                    // AUTH password  |  AUTH username password
                    let supplied = args.last().map(|v| String::from_utf8_lossy(v).to_string());
                    if supplied.as_deref() != Some(expected.as_str()) {
                        stream.write_all(b"-WRONGPASS invalid password\r\n")?;
                        stream.flush()?;
                        continue;
                    }
                }
                stream.write_all(b"+OK\r\n")?;
            }
            "SELECT" | "REPLCONF" | "PING" => {
                let reply: &[u8] = if upper == "PING" {
                    b"+PONG\r\n"
                } else {
                    b"+OK\r\n"
                };
                stream.write_all(reply)?;
            }
            "INFO" => {
                let guard = state.lock().unwrap();
                let text = format!(
                    "# Replication\r\nrole:master\r\nmaster_replid:{}\r\nmaster_repl_offset:{}\r\n",
                    guard.repl_id, guard.base_offset
                );
                drop(guard);
                stream.write_all(&resp_bulk(text.as_bytes()))?;
            }
            "SCAN" => {
                let guard = state.lock().unwrap();
                let items: Vec<Vec<u8>> = guard.keys.keys().map(|key| resp_bulk(key)).collect();
                drop(guard);
                let reply = resp_array(&[resp_bulk(b"0"), resp_array(&items)]);
                stream.write_all(&reply)?;
            }
            "TYPE" => {
                let guard = state.lock().unwrap();
                let kind = guard
                    .keys
                    .get(&args[1])
                    .map_or("none", |entry| match entry.value {
                        MockRedisValue::String(_) => "string",
                        MockRedisValue::Hash(_) => "hash",
                        MockRedisValue::List(_) => "list",
                        MockRedisValue::Set(_) => "set",
                        MockRedisValue::ZSet(_) => "zset",
                    });
                drop(guard);
                stream.write_all(format!("+{kind}\r\n").as_bytes())?;
            }
            "PTTL" => {
                let guard = state.lock().unwrap();
                let pttl = guard.keys.get(&args[1]).map_or(-2, |entry| entry.pttl_ms);
                drop(guard);
                stream.write_all(format!(":{pttl}\r\n").as_bytes())?;
            }
            "GET" => {
                let guard = state.lock().unwrap();
                let reply = match guard.keys.get(&args[1]).map(|entry| &entry.value) {
                    Some(MockRedisValue::String(bytes)) => resp_bulk(bytes),
                    _ => b"$-1\r\n".to_vec(),
                };
                drop(guard);
                stream.write_all(&reply)?;
            }
            "HGETALL" => {
                let guard = state.lock().unwrap();
                let mut items = Vec::new();
                if let Some(MockRedisKey {
                    value: MockRedisValue::Hash(fields),
                    ..
                }) = guard.keys.get(&args[1])
                {
                    for (field, value) in fields {
                        items.push(resp_bulk(field));
                        items.push(resp_bulk(value));
                    }
                }
                drop(guard);
                stream.write_all(&resp_array(&items))?;
            }
            "LRANGE" | "SMEMBERS" | "ZRANGE" => {
                let guard = state.lock().unwrap();
                let mut items = Vec::new();
                match guard.keys.get(&args[1]).map(|entry| &entry.value) {
                    Some(MockRedisValue::List(list)) => {
                        for item in list {
                            items.push(resp_bulk(item));
                        }
                    }
                    Some(MockRedisValue::Set(set)) => {
                        for item in set {
                            items.push(resp_bulk(item));
                        }
                    }
                    Some(MockRedisValue::ZSet(members)) => {
                        let with_scores = args.len() >= 5;
                        for (member, score) in members {
                            items.push(resp_bulk(member));
                            if with_scores {
                                items.push(resp_bulk(format!("{score}").as_bytes()));
                            }
                        }
                    }
                    _ => {}
                }
                drop(guard);
                stream.write_all(&resp_array(&items))?;
            }
            "PSYNC" => {
                let requested_offset = args
                    .get(2)
                    .and_then(|v| String::from_utf8_lossy(v).parse::<u64>().ok())
                    .unwrap_or(0);
                let (repl_id, base_offset, entries) = {
                    let guard = state.lock().unwrap();
                    (
                        guard.repl_id.clone(),
                        guard.base_offset,
                        guard.entries.clone(),
                    )
                };
                let full = requested_offset == 0 || requested_offset < base_offset;
                let mut out = Vec::new();
                if full {
                    out.extend_from_slice(
                        format!("+FULLRESYNC {repl_id} {base_offset}\r\n").as_bytes(),
                    );
                    let rdb = b"REDIS0011-mock-rdb-payload";
                    out.extend_from_slice(format!("${}\r\n", rdb.len()).as_bytes());
                    out.extend_from_slice(rdb);
                } else {
                    out.extend_from_slice(
                        format!("+CONTINUE {repl_id} {requested_offset}\r\n").as_bytes(),
                    );
                }
                let mut offset = base_offset;
                for entry in &entries {
                    let encoded = redis_encode(&entry.args);
                    let end_offset = offset + encoded.len() as u64;
                    if end_offset > requested_offset || full {
                        out.extend_from_slice(format!("#TS:{}\r\n", entry.ts_ms / 1000).as_bytes());
                        out.extend_from_slice(&encoded);
                    }
                    offset = end_offset;
                }
                stream.write_all(&out)?;
                stream.flush()?;
                // Stream complete: close this connection.
                return Ok(());
            }
            _ => {
                stream.write_all(b"-ERR unsupported mock command\r\n")?;
            }
        }
        stream.flush()?;
    }
}

// ---------------------------------------------------------------------------
// SQL Server (TDS) mock
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct SqlBackupHeaderFixture {
    pub backup_type: i64,
    pub database: String,
    pub first_lsn: String,
    pub last_lsn: String,
    pub checkpoint_lsn: String,
    pub start_ms: u64,
    pub finish_ms: u64,
    pub size: i64,
}

#[derive(Clone)]
pub struct SqlState {
    pub files: HashMap<String, Vec<u8>>,
    pub headers: HashMap<String, SqlBackupHeaderFixture>,
    pub clock_ms: u64,
    pub lsn_counter: u64,
    pub password: Option<String>,
}

pub struct MockSqlServer {
    pub server: MockServer,
    state: Arc<Mutex<SqlState>>,
}

impl MockSqlServer {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(SqlState {
            files: HashMap::new(),
            headers: HashMap::new(),
            clock_ms: 1_700_000_000_000,
            lsn_counter: 1,
            password: None,
        }));
        let state_thread = Arc::clone(&state);
        let (port, stop, handle) = spawn_tcp(move |stream| {
            let state = Arc::clone(&state_thread);
            let _ = handle_sqlserver(stream, &state);
        });
        Self {
            server: make_mock("sqlserver", port, stop, handle),
            state,
        }
    }

    pub fn port(&self) -> u16 {
        self.server.port
    }

    pub fn set_password(&self, password: &str) {
        self.state.lock().unwrap().password = Some(password.to_string());
    }

    pub fn set_clock(&self, ms: u64) {
        self.state.lock().unwrap().clock_ms = ms;
    }
}

fn tds_read_message(stream: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut payload = Vec::new();
    loop {
        let mut header = [0u8; 8];
        stream.read_exact(&mut header)?;
        let kind = header[0];
        let status = header[1];
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if length < 8 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bad tds length",
            ));
        }
        let mut body = vec![0u8; length - 8];
        stream.read_exact(&mut body)?;
        payload.extend_from_slice(&body);
        if status & 0x01 != 0 {
            return Ok((kind, payload));
        }
    }
}

fn tds_write_message(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    let max = 4088usize;
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[][..]]
    } else {
        payload.chunks(max).collect()
    };
    let total = chunks.len();
    for (index, chunk) in chunks.iter().enumerate() {
        let mut header = [0u8; 8];
        header[0] = 0x04;
        header[1] = u8::from(index + 1 == total);
        let length = (chunk.len() + 8) as u16;
        header[2..4].copy_from_slice(&length.to_be_bytes());
        header[6] = (index + 1) as u8;
        stream.write_all(&header)?;
        stream.write_all(chunk)?;
    }
    stream.flush()
}

fn utf16le(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn tds_token_done(out: &mut Vec<u8>) {
    out.push(0xFD);
    out.extend_from_slice(&0u16.to_le_bytes()); // status: final
    out.extend_from_slice(&0u16.to_le_bytes()); // curcmd
    out.extend_from_slice(&0u64.to_le_bytes()); // rowcount
}

fn tds_token_info(out: &mut Vec<u8>, message: &str) {
    out.push(0xAB);
    out.extend_from_slice(&0i32.to_le_bytes());
    out.push(0);
    out.push(0);
    let units: Vec<u16> = message.encode_utf16().collect();
    out.extend_from_slice(&(units.len() as u16).to_le_bytes());
    out.extend_from_slice(&utf16le(message));
    out.push(0); // server name len
    out.push(0); // proc name len
    out.extend_from_slice(&1i32.to_le_bytes());
}

fn tds_column_nvarchar(out: &mut Vec<u8>, name: &str) {
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.push(0xE7);
    out.extend_from_slice(&(512u16).to_le_bytes());
    out.extend_from_slice(&[0u8; 5]); // collation
    out.push(name.encode_utf16().count() as u8);
    out.extend_from_slice(&utf16le(name));
}

fn tds_column_int(out: &mut Vec<u8>, name: &str) {
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.push(0x26); // INTNTYPE
    out.push(name.encode_utf16().count() as u8);
    out.extend_from_slice(&utf16le(name));
}

fn tds_colmetadata(out: &mut Vec<u8>, columns: &[(&str, bool)]) {
    out.push(0x81);
    out.extend_from_slice(&(columns.len() as u16).to_le_bytes());
    for (name, is_text) in columns {
        if *is_text {
            tds_column_nvarchar(out, name);
        } else {
            tds_column_int(out, name);
        }
    }
}

fn tds_row(out: &mut Vec<u8>, values: &[TdsRowValue]) {
    out.push(0xD1);
    for value in values {
        match value {
            TdsRowValue::Int(number) => {
                out.push(4);
                out.extend_from_slice(&(*number as i32).to_le_bytes());
            }
            TdsRowValue::Text(text) => {
                let units = utf16le(text);
                out.extend_from_slice(&(units.len() as u16).to_le_bytes());
                out.extend_from_slice(&units);
            }
            TdsRowValue::Plp(bytes) => {
                out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                for chunk in bytes.chunks(4096) {
                    out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
                    out.extend_from_slice(chunk);
                }
                out.extend_from_slice(&0u32.to_le_bytes());
            }
        }
    }
}

#[derive(Clone)]
pub enum TdsRowValue {
    Int(i64),
    Text(String),
    Plp(Vec<u8>),
}

fn handle_sqlserver(mut stream: TcpStream, state: &Arc<Mutex<SqlState>>) -> std::io::Result<()> {
    // PRELOGIN.
    let Ok((kind, _prelogin)) = tds_read_message(&mut stream) else {
        return Ok(());
    };
    if kind != 0x12 {
        return Ok(());
    }
    // Response: VERSION (6 bytes) + ENCRYPTION (NOT_SUP) + terminator.
    let mut response = Vec::new();
    let header_len = 2 * 5 + 1;
    response.extend_from_slice(&[0x00]);
    response.extend_from_slice(&(header_len as u16).to_be_bytes());
    response.extend_from_slice(&6u16.to_be_bytes());
    response.extend_from_slice(&[0x01]);
    response.extend_from_slice(&((header_len + 6) as u16).to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.push(0xFF);
    response.extend_from_slice(&[0u8; 6]);
    response.push(0x02); // ENCRYPT_NOT_SUP
    tds_write_message(&mut stream, &response)?;

    // LOGIN7.
    let Ok((kind, login)) = tds_read_message(&mut stream) else {
        return Ok(());
    };
    if kind != 0x10 {
        return Ok(());
    }
    let password_ok = {
        let guard = state.lock().unwrap();
        if let Some(expected) = &guard.password {
            // Password field is the 3rd offset/length pair at byte 48.
            let offset = usize::from(u16::from_le_bytes([login[48], login[49]]));
            let length = usize::from(u16::from_le_bytes([login[50], login[51]]));
            let obfuscated = login.get(offset..offset + length).unwrap_or(&[]);
            let mut bytes = Vec::with_capacity(obfuscated.len());
            for byte in obfuscated {
                let swapped = ((byte & 0x0F) << 4) | ((byte & 0xF0) >> 4);
                bytes.push(swapped ^ 0xA5);
            }
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units) == *expected
        } else {
            true
        }
    };
    let mut login_reply = Vec::new();
    if password_ok {
        // LOGINACK
        login_reply.push(0xAD);
        let prog = "limnium";
        let payload_len = 1 + 1 + 4 + 1 + prog.len() * 2 + 4;
        login_reply.push(payload_len as u8);
        login_reply.push(1);
        login_reply.extend_from_slice(&0x7400_0004u32.to_be_bytes());
        login_reply.push(prog.len() as u8);
        login_reply.extend_from_slice(&utf16le(prog));
        login_reply.extend_from_slice(&[0u8; 4]);
        tds_token_done(&mut login_reply);
    } else {
        login_reply.push(0xAA);
        login_reply.extend_from_slice(&18456i32.to_le_bytes());
        login_reply.push(1);
        login_reply.push(14);
        let message = "Login failed for user";
        let units: Vec<u16> = message.encode_utf16().collect();
        login_reply.extend_from_slice(&(units.len() as u16).to_le_bytes());
        login_reply.extend_from_slice(&utf16le(message));
        login_reply.push(0);
        login_reply.push(0);
        login_reply.extend_from_slice(&1i32.to_le_bytes());
        tds_token_done(&mut login_reply);
    }
    tds_write_message(&mut stream, &login_reply)?;
    if !password_ok {
        return Ok(());
    }

    loop {
        let Ok((kind, payload)) = tds_read_message(&mut stream) else {
            return Ok(());
        };
        if kind != 0x01 {
            return Ok(());
        }
        let units: Vec<u16> = payload
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let sql = String::from_utf16_lossy(&units);
        let sql_trim = sql.trim();
        let upper = sql_trim.to_ascii_uppercase();
        let mut out = Vec::new();
        if upper.starts_with("BACKUP DATABASE") || upper.starts_with("BACKUP LOG") {
            let is_log = upper.starts_with("BACKUP LOG");
            let is_diff = upper.contains("DIFFERENTIAL");
            let (backup_type, kind_name) = if is_log {
                (2, "log")
            } else if is_diff {
                (5, "diff")
            } else {
                (1, "full")
            };
            let disk = sql_trim
                .split("TO DISK = N'")
                .nth(1)
                .and_then(|rest| rest.split('\'').next())
                .unwrap_or("backup.bak")
                .to_string();
            let database = sql_trim
                .split('[')
                .nth(1)
                .and_then(|rest| rest.split(']').next())
                .unwrap_or("app")
                .to_string();
            let mut guard = state.lock().unwrap();
            let now = guard.clock_ms;
            guard.clock_ms += 1000;
            let lsn = guard.lsn_counter;
            guard.lsn_counter += 1;
            let bytes =
                format!("SQLSERVER-BACKUP:{kind_name}:{database}:{lsn}:{disk}").into_bytes();
            let size = bytes.len() as i64;
            let first_lsn = format!("0000001A:{lsn:08X}:0001");
            let last_lsn = format!("0000001A:{lsn:08X}:0002");
            let checkpoint = format!("0000001A:{lsn:08X}:0000");
            guard.files.insert(disk.clone(), bytes);
            guard.headers.insert(
                disk.clone(),
                SqlBackupHeaderFixture {
                    backup_type,
                    database,
                    first_lsn,
                    last_lsn,
                    checkpoint_lsn: checkpoint,
                    start_ms: now,
                    finish_ms: now + 500,
                    size,
                },
            );
            drop(guard);
            tds_token_info(&mut out, "BACKUP DATABASE successfully processed pages.");
            tds_token_done(&mut out);
        } else if upper.starts_with("RESTORE HEADERONLY") {
            let disk = sql_trim
                .split("DISK = N'")
                .nth(1)
                .and_then(|rest| rest.split('\'').next())
                .unwrap_or("")
                .to_string();
            let header = state.lock().unwrap().headers.get(&disk).cloned();
            if let Some(header) = header {
                let columns = [
                    ("BackupType", false),
                    ("DatabaseName", true),
                    ("FirstLSN", true),
                    ("LastLSN", true),
                    ("CheckpointLSN", true),
                    ("DatabaseBackupLSN", true),
                    ("BackupStartDate", true),
                    ("BackupFinishDate", true),
                    ("BackupSize", false),
                    ("Position", false),
                ];
                tds_colmetadata(&mut out, &columns);
                tds_row(
                    &mut out,
                    &[
                        TdsRowValue::Int(header.backup_type),
                        TdsRowValue::Text(header.database.clone()),
                        TdsRowValue::Text(header.first_lsn.clone()),
                        TdsRowValue::Text(header.last_lsn.clone()),
                        TdsRowValue::Text(header.checkpoint_lsn.clone()),
                        TdsRowValue::Text(header.first_lsn.clone()),
                        TdsRowValue::Text(limnium_core::civil_time::iso8601_utc(header.start_ms)),
                        TdsRowValue::Text(limnium_core::civil_time::iso8601_utc(header.finish_ms)),
                        TdsRowValue::Int(header.size),
                        TdsRowValue::Int(1),
                    ],
                );
                tds_token_done(&mut out);
            } else {
                tds_token_info(&mut out, "no backup header");
                tds_token_done(&mut out);
            }
        } else if upper.starts_with("SELECT BULKCOLUMN FROM OPENROWSET") {
            let disk = sql_trim
                .split("BULK N'")
                .nth(1)
                .and_then(|rest| rest.split('\'').next())
                .unwrap_or("")
                .to_string();
            let file = state.lock().unwrap().files.get(&disk).cloned();
            if let Some(bytes) = file {
                // COLMETADATA: one BIGVARBINARYTYPE (0xA5) PLP column.
                out.push(0x81);
                out.extend_from_slice(&1u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.push(0xA5);
                out.extend_from_slice(&0xFFFFu16.to_le_bytes());
                let name = "BulkColumn";
                out.push(name.len() as u8);
                out.extend_from_slice(&utf16le(name));
                tds_row(&mut out, &[TdsRowValue::Plp(bytes)]);
                tds_token_done(&mut out);
            } else {
                tds_token_info(&mut out, "file not found");
                tds_token_done(&mut out);
            }
        } else if upper.starts_with("SELECT @@VERSION") {
            tds_colmetadata(&mut out, &[("version", true)]);
            tds_row(
                &mut out,
                &[TdsRowValue::Text(
                    "Microsoft SQL Server 2022 (mock)\r\n16.0.1000.6".to_string(),
                )],
            );
            tds_token_done(&mut out);
        } else {
            tds_token_info(&mut out, "unsupported mock batch");
            tds_token_done(&mut out);
        }
        tds_write_message(&mut stream, &out)?;
    }
}

// Helpers used by the tests to build BSON values without importing private
// internals.

pub fn bson_int(value: i32) -> BsonValue {
    BsonValue::Int32(value)
}

pub fn bson_doc(entries: Vec<(&str, BsonValue)>) -> BsonDoc {
    entries
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}
