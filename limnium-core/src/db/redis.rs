//! Redis `RESP` client + RDB/AOF streaming snapshot with PITR (#302).
//!
//! Pure Rust, no `redis-cli`/`redis-server` binaries and no C
//! libraries:
//!
//! * Snapshot (`full`/`snapshot`): `SCAN` + `TYPE`/`PTTL` + per-type
//!   reads (`GET`, `HGETALL`, `LRANGE`, `SMEMBERS`, `ZRANGE
//!   WITHSCORES`) into a deterministic canonical state manifest
//!   (`snapshot.json`) plus the replication position from
//!   `INFO replication`.
//! * Log (`log`): replication `PSYNC` handshake (full resync RDB bytes
//!   archived verbatim as `rdb.bin` on request, or partial `CONTINUE`),
//!   then the command stream (AOF-formatted RESP commands) archived in
//!   segments with per-command timestamps from Redis 7 `#TS:<seconds>`
//!   AOF timestamp annotations (or the capture clock) and offsets.
//! * PITR: replays the archived commands in pure Rust (`SET`/`DEL`/TTL/
//!   hash/list/set/zset/rename/flush commands) up to the target
//!   timestamp into a deterministic `state.json` and a Redis command
//!   `restore.aof`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};

use base64::Engine as _;
use serde_json::{json, Map, Value};

use crate::credentials::KeychainBackend;
use crate::error::{Result, VaultError};

use super::transport::{connect_stream, resolve_credentials, timeout_for, DbStream};
use super::wire::sha256_hex;
use super::{
    BackupCtx, DbBackupKind, DbLogSegment, DbPosition, DbSource, EngineBackup, EngineEstimate,
    EngineFile, EngineRestore, EngineSegment, RestoreCtx,
};

/// A parsed RESP reply.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(crate) enum RespValue {
    Simple(String),
    Error(String),
    Integer(i64),
    Bulk(Option<Vec<u8>>),
    Array(Option<Vec<RespValue>>),
    Null,
    Boolean(bool),
    Double(f64),
    Map(Vec<(RespValue, RespValue)>),
    Set(Vec<RespValue>),
    Push(Vec<RespValue>),
    Verbatim(String, Vec<u8>),
}

impl RespValue {
    fn text(&self) -> Option<String> {
        match self {
            Self::Simple(text) => Some(text.clone()),
            Self::Bulk(Some(bytes)) => Some(String::from_utf8_lossy(bytes).to_string()),
            _ => None,
        }
    }

    fn int(&self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(*value),
            _ => None,
        }
    }

    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bulk(Some(bytes)) => Some(bytes),
            Self::Simple(text) => Some(text.as_bytes()),
            _ => None,
        }
    }

    fn array(&self) -> Option<&[RespValue]> {
        match self {
            Self::Array(items) => items.as_deref(),
            Self::Push(items) => Some(items),
            _ => None,
        }
    }
}

/// Buffered RESP connection with byte accounting for replication offsets.
pub(crate) struct RespConn {
    stream: DbStream,
    buf: Vec<u8>,
    pos: usize,
}

impl RespConn {
    fn new(stream: DbStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn read_more(&mut self) -> Result<usize> {
        if self.pos > 0 && self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 64 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut chunk = [0u8; 8192];
        match self.stream.read(&mut chunk) {
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                Ok(n)
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(0)
            }
            Err(error) => Err(VaultError::Corrupt(format!(
                "redis: connection closed/read error: {error}"
            ))),
        }
    }

    fn available(&self) -> &[u8] {
        &self.buf[self.pos.min(self.buf.len())..]
    }

    fn advance(&mut self, n: usize) {
        self.pos += n;
    }

    /// Read one CRLF-terminated line (without the CRLF).
    fn read_line(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(index) = self.available().windows(2).position(|w| w == b"\r\n") {
                let line = self.available()[..index].to_vec();
                self.advance(index + 2);
                return Ok(line);
            }
            if self.available().len() > 1024 * 1024 {
                return Err(VaultError::Corrupt(
                    "redis: reply line too long".to_string(),
                ));
            }
            let n = self.read_more()?;
            if n == 0 {
                if self.available().is_empty() {
                    return Ok(Vec::new()); // EOF or idle timeout at a boundary
                }
                return Err(VaultError::Corrupt(
                    "redis: stream ended in the middle of a line".to_string(),
                ));
            }
        }
    }

    fn read_exact_bytes(&mut self, len: usize) -> Result<Vec<u8>> {
        if len > 512 * 1024 * 1024 {
            return Err(VaultError::Corrupt(format!(
                "redis: bulk payload too large ({len} bytes)"
            )));
        }
        while self.available().len() < len {
            let n = self.read_more()?;
            if n == 0 {
                return Err(VaultError::Corrupt(
                    "redis: truncated bulk payload".to_string(),
                ));
            }
        }
        let out = self.available()[..len].to_vec();
        self.advance(len);
        Ok(out)
    }

    fn parse_reply(&mut self) -> Result<RespValue> {
        self.parse_reply_depth(0)
    }

    fn parse_reply_depth(&mut self, depth: usize) -> Result<RespValue> {
        if depth > 32 {
            return Err(VaultError::Corrupt(
                "redis: reply nesting exceeds 32 levels".to_string(),
            ));
        }
        let line = self.read_line()?;
        let Some(&prefix) = line.first() else {
            return Err(VaultError::Corrupt("redis: empty reply".to_string()));
        };
        let body = &line[1..];
        match prefix {
            b'+' => Ok(RespValue::Simple(String::from_utf8_lossy(body).to_string())),
            b'-' => Ok(RespValue::Error(String::from_utf8_lossy(body).to_string())),
            b':' => Ok(RespValue::Integer(parse_i64(body)?)),
            b'_' => Ok(RespValue::Null),
            b'#' => Ok(RespValue::Boolean(body == b"t")),
            b',' => Ok(RespValue::Double(
                String::from_utf8_lossy(body).parse().unwrap_or(0.0),
            )),
            b'$' => {
                let len = parse_i64(body)?;
                if len < 0 {
                    return Ok(RespValue::Bulk(None));
                }
                let bytes = self.read_exact_bytes(len as usize)?;
                // Consume the trailing CRLF after the payload.
                let trailer = self.read_exact_bytes(2)?;
                if trailer != b"\r\n" {
                    return Err(VaultError::Corrupt(
                        "redis: bulk payload missing CRLF".to_string(),
                    ));
                }
                Ok(RespValue::Bulk(Some(bytes)))
            }
            b'=' => {
                let len = parse_i64(body)?;
                if len < 4 {
                    return Err(VaultError::Corrupt(
                        "redis: invalid verbatim length".to_string(),
                    ));
                }
                let bytes = self.read_exact_bytes(len as usize)?;
                let trailer = self.read_exact_bytes(2)?;
                if trailer != b"\r\n" {
                    return Err(VaultError::Corrupt(
                        "redis: verbatim missing CRLF".to_string(),
                    ));
                }
                let format = String::from_utf8_lossy(&bytes[..3]).to_string();
                Ok(RespValue::Verbatim(format, bytes[4..].to_vec()))
            }
            b'*' => {
                let count = parse_i64(body)?;
                if count < 0 {
                    return Ok(RespValue::Array(None));
                }
                let mut items = Vec::with_capacity((count as usize).min(1024));
                for _ in 0..count {
                    items.push(self.parse_reply_depth(depth + 1)?);
                }
                Ok(RespValue::Array(Some(items)))
            }
            b'~' => {
                let count = parse_i64(body)?;
                let mut items = Vec::new();
                for _ in 0..count.max(0) {
                    items.push(self.parse_reply_depth(depth + 1)?);
                }
                Ok(RespValue::Set(items))
            }
            b'>' => {
                let count = parse_i64(body)?;
                let mut items = Vec::new();
                for _ in 0..count.max(0) {
                    items.push(self.parse_reply_depth(depth + 1)?);
                }
                Ok(RespValue::Push(items))
            }
            b'%' => {
                let count = parse_i64(body)?;
                let mut pairs = Vec::new();
                for _ in 0..count.max(0) {
                    let key = self.parse_reply_depth(depth + 1)?;
                    let value = self.parse_reply_depth(depth + 1)?;
                    pairs.push((key, value));
                }
                Ok(RespValue::Map(pairs))
            }
            other => Err(VaultError::Corrupt(format!(
                "redis: unknown RESP type byte {other:#x}"
            ))),
        }
    }

    /// Send one command as a RESP array of bulk strings.
    fn send_command(&mut self, args: &[&[u8]]) -> Result<()> {
        let encoded = encode_resp_command(args);
        self.stream.write_all(&encoded)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Execute one command and return the reply.
    fn command(&mut self, args: &[&[u8]]) -> Result<RespValue> {
        self.send_command(args)?;
        let reply = self.parse_reply()?;
        if let RespValue::Error(message) = reply {
            return Err(VaultError::Corrupt(format!("redis: {message}")));
        }
        Ok(reply)
    }

    fn command_str(&mut self, args: &[&str]) -> Result<RespValue> {
        let bytes: Vec<&[u8]> = args.iter().map(|arg| arg.as_bytes()).collect();
        self.command(&bytes)
    }
}

fn parse_i64(text: &[u8]) -> Result<i64> {
    std::str::from_utf8(text)
        .ok()
        .and_then(|text| text.trim().parse::<i64>().ok())
        .ok_or_else(|| {
            VaultError::Corrupt(format!(
                "redis: invalid integer `{}`",
                String::from_utf8_lossy(text)
            ))
        })
}

/// Encode one command as a RESP array of bulk strings (canonical form).
pub(crate) fn encode_resp_command(args: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn encode_resp_args(args: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = args.iter().map(Vec::as_slice).collect();
    encode_resp_command(&refs)
}

fn connect_redis(source: &DbSource, backend: &dyn KeychainBackend) -> Result<RespConn> {
    let stream = connect_stream(
        &source.host,
        source.effective_port(),
        timeout_for(source),
        &source.tls,
    )?;
    let mut conn = RespConn::new(stream);
    let creds = resolve_credentials(source, backend)?;
    if let Some(password) = creds.password.as_ref() {
        if creds.username.is_empty() {
            let _ = conn.command(&[b"AUTH", password.expose().as_bytes()])?;
        } else {
            let _ = conn.command(&[
                b"AUTH",
                creds.username.as_bytes(),
                password.expose().as_bytes(),
            ])?;
        }
    }
    let db = source.options.redis_db();
    if db != 0 {
        let _ = conn.command_str(&["SELECT", &db.to_string()])?;
    }
    Ok(conn)
}

fn info_replication(conn: &mut RespConn) -> Result<(String, u64)> {
    let reply = conn.command_str(&["INFO", "replication"])?;
    let text = reply.text().unwrap_or_default();
    let mut repl_id = String::new();
    let mut offset = 0u64;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("master_replid:") {
            repl_id = value.trim().to_string();
        } else if let Some(value) = line.strip_prefix("master_repl_offset:") {
            offset = value.trim().parse().unwrap_or(0);
        }
    }
    Ok((repl_id, offset))
}

// ---------------------------------------------------------------------------
// State model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum RedisValue {
    String(Vec<u8>),
    Hash(BTreeMap<Vec<u8>, Vec<u8>>),
    List(Vec<Vec<u8>>),
    Set(BTreeSet<Vec<u8>>),
    ZSet(BTreeMap<Vec<u8>, f64>),
}

#[derive(Clone, Debug, PartialEq)]
struct RedisEntry {
    pttl_ms: i64,
    value: RedisValue,
}

type RedisState = BTreeMap<Vec<u8>, RedisEntry>;

fn bytes_to_json(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text)
            if !text
                .chars()
                .any(|ch| ch.is_control() && ch != '\n' && ch != '\t') =>
        {
            Value::String(text.to_string())
        }
        _ => {
            let mut map = Map::new();
            map.insert(
                "$base64".to_string(),
                Value::String(base64::engine::general_purpose::STANDARD.encode(bytes)),
            );
            Value::Object(map)
        }
    }
}

fn bytes_from_json(value: &Value) -> Result<Vec<u8>> {
    match value {
        Value::String(text) => Ok(text.as_bytes().to_vec()),
        Value::Object(map) => {
            let encoded = map.get("$base64").and_then(Value::as_str).ok_or_else(|| {
                VaultError::Corrupt("redis: invalid byte value in state".to_string())
            })?;
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|error| VaultError::Corrupt(format!("redis: base64: {error}")))
        }
        _ => Err(VaultError::Corrupt(
            "redis: invalid byte value in state".to_string(),
        )),
    }
}

fn entry_to_json(key: &[u8], entry: &RedisEntry) -> Value {
    let (kind, value) = match &entry.value {
        RedisValue::String(bytes) => ("string", bytes_to_json(bytes)),
        RedisValue::Hash(fields) => {
            let mut map = Map::new();
            for (field, value) in fields {
                let field_key = match bytes_to_json(field) {
                    Value::String(text) => text,
                    other => other.to_string(),
                };
                map.insert(field_key, bytes_to_json(value));
            }
            ("hash", Value::Object(map))
        }
        RedisValue::List(items) => (
            "list",
            Value::Array(items.iter().map(|item| bytes_to_json(item)).collect()),
        ),
        RedisValue::Set(items) => (
            "set",
            Value::Array(items.iter().map(|item| bytes_to_json(item)).collect()),
        ),
        RedisValue::ZSet(members) => {
            let mut map = Map::new();
            for (member, score) in members {
                let member_key = match bytes_to_json(member) {
                    Value::String(text) => text,
                    other => other.to_string(),
                };
                map.insert(
                    member_key,
                    Value::Number(
                        serde_json::Number::from_f64(*score)
                            .unwrap_or_else(|| serde_json::Number::from(0)),
                    ),
                );
            }
            ("zset", Value::Object(map))
        }
    };
    json!({
        "key": bytes_to_json(key),
        "type": kind,
        "pttl_ms": entry.pttl_ms,
        "value": value,
    })
}

fn entry_from_json(value: &Value) -> Result<(Vec<u8>, RedisEntry)> {
    let key = bytes_from_json(
        value
            .get("key")
            .ok_or_else(|| VaultError::Corrupt("redis: state entry missing key".to_string()))?,
    )?;
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::Corrupt("redis: state entry missing type".to_string()))?;
    let pttl_ms = value.get("pttl_ms").and_then(Value::as_i64).unwrap_or(-1);
    let raw = value.get("value").cloned().unwrap_or(Value::Null);
    let parsed = match kind {
        "string" => RedisValue::String(bytes_from_json(&raw)?),
        "hash" => {
            let map = raw
                .as_object()
                .ok_or_else(|| VaultError::Corrupt("redis: invalid hash state".to_string()))?;
            let mut fields = BTreeMap::new();
            for (field, item) in map {
                fields.insert(field.as_bytes().to_vec(), bytes_from_json(item)?);
            }
            RedisValue::Hash(fields)
        }
        "list" => {
            let items = raw
                .as_array()
                .ok_or_else(|| VaultError::Corrupt("redis: invalid list state".to_string()))?;
            let mut list = Vec::new();
            for item in items {
                list.push(bytes_from_json(item)?);
            }
            RedisValue::List(list)
        }
        "set" => {
            let items = raw
                .as_array()
                .ok_or_else(|| VaultError::Corrupt("redis: invalid set state".to_string()))?;
            let mut set = BTreeSet::new();
            for item in items {
                set.insert(bytes_from_json(item)?);
            }
            RedisValue::Set(set)
        }
        "zset" => {
            let map = raw
                .as_object()
                .ok_or_else(|| VaultError::Corrupt("redis: invalid zset state".to_string()))?;
            let mut members = BTreeMap::new();
            for (member, score) in map {
                members.insert(member.as_bytes().to_vec(), score.as_f64().unwrap_or(0.0));
            }
            RedisValue::ZSet(members)
        }
        other => {
            return Err(VaultError::Corrupt(format!(
                "redis: unknown state type `{other}`"
            )));
        }
    };
    Ok((
        key,
        RedisEntry {
            pttl_ms,
            value: parsed,
        },
    ))
}

fn state_to_json(database: u32, target_time_ms: Option<u64>, state: &RedisState) -> Value {
    let keys: Vec<Value> = state
        .iter()
        .map(|(key, entry)| entry_to_json(key, entry))
        .collect();
    json!({
        "engine": "redis",
        "db": database,
        "target_time_ms": target_time_ms,
        "key_count": state.len(),
        "keys": keys,
    })
}

fn state_from_json(value: &Value) -> Result<RedisState> {
    let mut state = RedisState::new();
    let keys = value
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| VaultError::Corrupt("redis: snapshot missing keys".to_string()))?;
    for entry in keys {
        let (key, parsed) = entry_from_json(entry)?;
        state.insert(key, parsed);
    }
    Ok(state)
}

fn state_pretty(state: &RedisState, database: u32, target_time_ms: Option<u64>) -> Result<String> {
    let mut text = serde_json::to_string_pretty(&state_to_json(database, target_time_ms, state))?;
    text.push('\n');
    Ok(text)
}

/// Build the Redis command script that reproduces `state`.
fn restore_aof(state: &RedisState) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, entry) in state {
        let key: &[u8] = key.as_slice();
        // Replace any existing key first (deterministic full restore).
        out.extend_from_slice(&encode_resp_command(&[b"DEL".as_slice(), key]));
        match &entry.value {
            RedisValue::String(bytes) => {
                out.extend_from_slice(&encode_resp_command(&[
                    b"SET".as_slice(),
                    key,
                    bytes.as_slice(),
                ]));
            }
            RedisValue::Hash(fields) => {
                if !fields.is_empty() {
                    let mut args: Vec<&[u8]> = vec![b"HSET".as_slice(), key];
                    for (field, value) in fields {
                        args.push(field.as_slice());
                        args.push(value.as_slice());
                    }
                    out.extend_from_slice(&encode_resp_command(&args));
                }
            }
            RedisValue::List(items) => {
                if !items.is_empty() {
                    let mut args: Vec<&[u8]> = vec![b"RPUSH".as_slice(), key];
                    args.extend(items.iter().map(Vec::as_slice));
                    out.extend_from_slice(&encode_resp_command(&args));
                }
            }
            RedisValue::Set(items) => {
                if !items.is_empty() {
                    let mut args: Vec<&[u8]> = vec![b"SADD".as_slice(), key];
                    args.extend(items.iter().map(Vec::as_slice));
                    out.extend_from_slice(&encode_resp_command(&args));
                }
            }
            RedisValue::ZSet(members) => {
                if !members.is_empty() {
                    let mut args: Vec<Vec<u8>> = vec![b"ZADD".to_vec(), key.to_vec()];
                    for (member, score) in members {
                        args.push(format!("{score}").into_bytes());
                        args.push(member.clone());
                    }
                    out.extend_from_slice(&encode_resp_args(&args));
                }
            }
        }
        if entry.pttl_ms > 0 {
            let ttl = entry.pttl_ms.to_string();
            out.extend_from_slice(&encode_resp_command(&[
                b"PEXPIRE".as_slice(),
                key,
                ttl.as_bytes(),
            ]));
        } else if entry.pttl_ms == 0 {
            out.extend_from_slice(&encode_resp_command(&[b"PERSIST".as_slice(), key]));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Snapshot capture
// ---------------------------------------------------------------------------

fn scan_keys(conn: &mut RespConn) -> Result<Vec<Vec<u8>>> {
    let mut keys: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut cursor = "0".to_string();
    let mut guard = 0;
    loop {
        guard += 1;
        if guard > 1_000_000 {
            return Err(VaultError::Corrupt(
                "redis: SCAN did not terminate".to_string(),
            ));
        }
        let reply = conn.command_str(&["SCAN", &cursor, "COUNT", "1000"])?;
        let items = reply
            .array()
            .ok_or_else(|| VaultError::Corrupt("redis: SCAN reply is not an array".to_string()))?;
        if items.len() != 2 {
            return Err(VaultError::Corrupt(
                "redis: SCAN reply must have two elements".to_string(),
            ));
        }
        let next = items[0].text().unwrap_or_else(|| "0".to_string());
        if let Some(batch) = items[1].array() {
            for key in batch {
                if let Some(bytes) = key.bytes() {
                    keys.insert(bytes.to_vec());
                }
            }
        }
        if next == "0" {
            break;
        }
        cursor = next;
    }
    Ok(keys.into_iter().collect())
}

fn capture_snapshot(conn: &mut RespConn) -> Result<RedisState> {
    let keys = scan_keys(conn)?;
    let mut state = RedisState::new();
    for key in keys {
        let kind_reply = conn.command(&[b"TYPE", &key])?;
        let kind = kind_reply.text().unwrap_or_default();
        let pttl_reply = conn.command(&[b"PTTL", &key])?;
        let pttl_ms = pttl_reply.int().unwrap_or(-1);
        let value = match kind.as_str() {
            "string" => {
                let reply = conn.command(&[b"GET", &key])?;
                RedisValue::String(reply.bytes().unwrap_or(&[]).to_vec())
            }
            "hash" => {
                let reply = conn.command(&[b"HGETALL", &key])?;
                let mut fields = BTreeMap::new();
                if let Some(items) = reply.array() {
                    for pair in items.chunks(2) {
                        if pair.len() == 2 {
                            fields.insert(
                                pair[0].bytes().unwrap_or(&[]).to_vec(),
                                pair[1].bytes().unwrap_or(&[]).to_vec(),
                            );
                        }
                    }
                }
                RedisValue::Hash(fields)
            }
            "list" => {
                let reply = conn.command(&[b"LRANGE", &key, b"0", b"-1"])?;
                let items = reply
                    .array()
                    .map(|items| {
                        items
                            .iter()
                            .map(|item| item.bytes().unwrap_or(&[]).to_vec())
                            .collect()
                    })
                    .unwrap_or_default();
                RedisValue::List(items)
            }
            "set" => {
                let reply = conn.command(&[b"SMEMBERS", &key])?;
                let mut set = BTreeSet::new();
                if let Some(items) = reply.array() {
                    for item in items {
                        set.insert(item.bytes().unwrap_or(&[]).to_vec());
                    }
                }
                RedisValue::Set(set)
            }
            "zset" => {
                let reply = conn.command(&[b"ZRANGE", &key, b"0", b"-1", b"WITHSCORES"])?;
                let mut members = BTreeMap::new();
                if let Some(items) = reply.array() {
                    for pair in items.chunks(2) {
                        if pair.len() == 2 {
                            let member = pair[0].bytes().unwrap_or(&[]).to_vec();
                            let score = pair[1]
                                .text()
                                .and_then(|text| text.parse::<f64>().ok())
                                .unwrap_or(0.0);
                            members.insert(member, score);
                        }
                    }
                }
                RedisValue::ZSet(members)
            }
            "none" => continue,
            other => {
                return Err(VaultError::Corrupt(format!(
                    "redis: unsupported key type `{other}` for key {}",
                    String::from_utf8_lossy(&key)
                )));
            }
        };
        state.insert(key, RedisEntry { pttl_ms, value });
    }
    Ok(state)
}

// ---------------------------------------------------------------------------
// Backup
// ---------------------------------------------------------------------------

pub(crate) fn backup(cx: &mut BackupCtx<'_>) -> Result<EngineBackup> {
    let source = cx.source;
    match cx.kind {
        DbBackupKind::Full | DbBackupKind::Snapshot => {
            let mut conn = connect_redis(source, cx.backend)?;
            let (repl_id, offset) = info_replication(&mut conn).unwrap_or_default();
            let state = capture_snapshot(&mut conn)?;
            let database = source.options.redis_db();
            let text = state_pretty(&state, database, None)?;
            let position = DbPosition {
                repl_id: if repl_id.is_empty() {
                    None
                } else {
                    Some(repl_id)
                },
                repl_offset: Some(offset),
                ..DbPosition::default()
            };
            let meta = json!({
                "backup_method": "scan_snapshot",
                "db": database,
                "keys": state.len(),
                "repl_id": position.repl_id,
                "repl_offset": position.repl_offset,
                "snapshot_sha256": sha256_hex(text.as_bytes()),
            });
            Ok(EngineBackup {
                base_files: vec![EngineFile {
                    name: "snapshot.json".to_string(),
                    bytes: text.into_bytes(),
                }],
                base_position: position.clone(),
                end_position: position,
                segments: Vec::new(),
                meta,
                notes: vec![format!(
                    "SCAN snapshot of {} key(s) in db {database}",
                    state.len()
                )],
            })
        }
        DbBackupKind::Log => replication_log_backup(cx),
        other => Err(VaultError::InvalidInput(format!(
            "redis source `{}` does not support {} backups",
            source.id,
            other.as_str()
        ))),
    }
}

struct StreamRecord {
    ts_ms: u64,
    offset: u64,
    args: Vec<Vec<u8>>,
}

#[allow(clippy::too_many_lines)]
fn replication_log_backup(cx: &BackupCtx<'_>) -> Result<EngineBackup> {
    let source = cx.source;
    let base = cx.previous.latest_base().ok_or_else(|| {
        VaultError::InvalidInput(format!(
            "redis source `{}`: replication log archiving needs a base snapshot first",
            source.id
        ))
    })?;
    let prev_id = cx
        .previous
        .checkpoint
        .repl_id
        .clone()
        .or_else(|| base.manifest.base_position.repl_id.clone());
    let prev_offset = cx
        .previous
        .checkpoint
        .repl_offset
        .or(base.manifest.base_position.repl_offset);
    let mut conn = connect_redis(source, cx.backend)?;
    let _ = conn.command_str(&["REPLCONF", "listening-port", "0"])?;
    let _ = conn.command_str(&["REPLCONF", "capa", "eof", "capa", "psync2"])?;
    let (psync_id, psync_offset) = match (&prev_id, prev_offset) {
        (Some(id), Some(offset)) if !id.is_empty() => (id.clone(), offset.to_string()),
        _ => ("?".to_string(), "-1".to_string()),
    };
    conn.send_command(&[b"PSYNC", psync_id.as_bytes(), psync_offset.as_bytes()])?;
    let reply = conn.parse_reply()?;
    let reply_text = reply.text().unwrap_or_default();
    let mut repl_id = psync_id.clone();
    let mut stream_offset = prev_offset.unwrap_or(0);
    let mut rdb_bytes: Option<Vec<u8>> = None;
    let mut full_resync = false;
    if let Some(rest) = reply_text.strip_prefix("FULLRESYNC ") {
        full_resync = true;
        let mut parts = rest.split_whitespace();
        if let Some(id) = parts.next() {
            repl_id = id.to_string();
        }
        if let Some(offset) = parts.next().and_then(|text| text.parse::<u64>().ok()) {
            stream_offset = offset;
        }
        // RDB bulk: `$<len>\r\n<bytes>` with no trailing CRLF.
        let len_line = conn.read_line()?;
        if len_line.first() != Some(&b'$') {
            return Err(VaultError::Corrupt(format!(
                "redis: expected RDB bulk payload, got `{}`",
                String::from_utf8_lossy(&len_line)
            )));
        }
        let len = parse_i64(&len_line[1..])?;
        if len < 0 {
            return Err(VaultError::Corrupt(
                "redis: full resync sent no RDB payload".to_string(),
            ));
        }
        rdb_bytes = Some(conn.read_exact_bytes(len as usize)?);
    } else if reply_text.starts_with("CONTINUE") {
        if let Some(id) = reply_text.split_whitespace().nth(1) {
            repl_id = id.to_string();
        }
        if let Some(offset) = reply_text
            .split_whitespace()
            .nth(2)
            .and_then(|text| text.parse::<u64>().ok())
        {
            stream_offset = offset;
        }
    } else {
        return Err(VaultError::Corrupt(format!(
            "redis: unexpected PSYNC reply `{reply_text}`"
        )));
    }
    let start_offset = stream_offset;
    let start_position = DbPosition {
        repl_id: if repl_id.is_empty() {
            None
        } else {
            Some(repl_id.clone())
        },
        repl_offset: Some(start_offset),
        ..DbPosition::default()
    };

    let mut records: Vec<StreamRecord> = Vec::new();
    let mut current_ts_ms: Option<u64> = None;
    let mut stream_bytes: u64 = 0;
    let mut truncated = false;
    loop {
        if cx
            .max_log_records
            .is_some_and(|limit| records.len() >= limit)
        {
            truncated = true;
            break;
        }
        let line = conn.read_line()?;
        if line.is_empty() {
            break; // EOF or idle timeout: caught up
        }
        if let Some(ts) = line.strip_prefix(b"#TS:") {
            let text = String::from_utf8_lossy(ts).trim().to_string();
            if let Ok(value) = text.parse::<u64>() {
                current_ts_ms = Some(if value >= 1_000_000_000_000 {
                    value
                } else {
                    value.saturating_mul(1000)
                });
            }
            continue;
        }
        match line[0] {
            b'*' => {
                let count = parse_i64(&line[1..])?;
                if count < 0 {
                    continue;
                }
                let mut args: Vec<Vec<u8>> = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let element_line = conn.read_line()?;
                    match element_line.first().copied() {
                        Some(b'$') => {
                            let len = parse_i64(&element_line[1..])?;
                            if len < 0 {
                                args.push(Vec::new());
                            } else {
                                let bytes = conn.read_exact_bytes(len as usize)?;
                                let trailer = conn.read_exact_bytes(2)?;
                                if trailer != b"\r\n" {
                                    return Err(VaultError::Corrupt(
                                        "redis: stream bulk string missing CRLF".to_string(),
                                    ));
                                }
                                args.push(bytes);
                            }
                        }
                        Some(b'+' | b':') => {
                            args.push(element_line[1..].to_vec());
                        }
                        _ => {
                            return Err(VaultError::Corrupt(
                                "redis: unexpected element in replication stream".to_string(),
                            ));
                        }
                    }
                }
                if args.is_empty() {
                    continue;
                }
                let encoded_len = encode_resp_args(&args).len() as u64;
                stream_bytes = stream_bytes.saturating_add(encoded_len);
                let offset = start_offset.saturating_add(stream_bytes);
                records.push(StreamRecord {
                    ts_ms: current_ts_ms.unwrap_or(cx.now_ms),
                    offset,
                    args,
                });
            }
            b'$' => {
                // A stray bulk payload (e.g. RDB sent without FULLRESYNC):
                // consume and archive it.
                let len = parse_i64(&line[1..])?;
                if len >= 0 {
                    rdb_bytes = Some(conn.read_exact_bytes(len as usize)?);
                }
            }
            _ => {}
        }
    }
    let end_offset = records.last().map_or(start_offset, |record| record.offset);
    let end_position = DbPosition {
        repl_id: if repl_id.is_empty() {
            None
        } else {
            Some(repl_id.clone())
        },
        repl_offset: Some(end_offset),
        ..DbPosition::default()
    };
    let mut base_files = Vec::new();
    if let Some(rdb) = rdb_bytes {
        base_files.push(EngineFile {
            name: "rdb.bin".to_string(),
            bytes: rdb,
        });
    }
    let segments = if records.is_empty() {
        Vec::new()
    } else {
        let mut aof = Vec::new();
        let mut index_text = String::new();
        for record in &records {
            aof.extend_from_slice(&encode_resp_args(&record.args));
            let encoded_args: Vec<Value> = record
                .args
                .iter()
                .map(|arg| Value::String(base64::engine::general_purpose::STANDARD.encode(arg)))
                .collect();
            let line = json!({
                "ts_ms": record.ts_ms,
                "offset": record.offset,
                "args": encoded_args,
            });
            index_text.push_str(&line.to_string());
            index_text.push('\n');
        }
        let first_ms = records.iter().map(|r| r.ts_ms).min().unwrap_or(cx.now_ms);
        let last_ms = records.iter().map(|r| r.ts_ms).max().unwrap_or(cx.now_ms);
        let repl_tag: String = repl_id.chars().take(8).collect();
        let safe_tag: String = repl_tag
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
            .collect();
        let name = format!("redis-{safe_tag}-{start_offset:012}.seg");
        let index_name = format!("redis-{safe_tag}-{start_offset:012}.records.jsonl");
        vec![EngineSegment {
            name,
            bytes: aof,
            start: start_position.clone(),
            end: end_position.clone(),
            first_ms,
            last_ms,
            record_count: records.len() as u64,
            index: Some(EngineFile {
                name: index_name,
                bytes: index_text.into_bytes(),
            }),
        }]
    };
    let mut notes = vec![format!(
        "replication stream: {} full-resync, {} command(s), offset {start_offset} -> {end_offset}",
        if full_resync { "with" } else { "without" },
        records.len()
    )];
    if truncated {
        notes.push(
            "stream stopped at --max-log-records; checkpoint persisted for resume".to_string(),
        );
    }
    if full_resync {
        notes.push(
            "full resync archived the RDB payload (rdb.bin); base snapshot state comes from the SCAN snapshot"
                .to_string(),
        );
    }
    Ok(EngineBackup {
        base_files,
        base_position: base.manifest.base_position.clone(),
        end_position,
        segments,
        meta: json!({
            "backup_method": "replication_stream",
            "full_resync": full_resync,
            "repl_id": repl_id,
            "start_offset": start_offset,
            "end_offset": end_offset,
            "commands": records.len(),
            "truncated": truncated,
        }),
        notes,
    })
}

pub(crate) fn estimate(cx: &BackupCtx<'_>) -> Result<EngineEstimate> {
    let source = cx.source;
    let mut conn = connect_redis(source, cx.backend)?;
    let (repl_id, offset) = info_replication(&mut conn)?;
    let position = DbPosition {
        repl_id: if repl_id.is_empty() {
            None
        } else {
            Some(repl_id)
        },
        repl_offset: Some(offset),
        ..DbPosition::default()
    };
    let mut notes = vec![format!(
        "redis replication position {}",
        position.describe()
    )];
    if let (Some(prev), Some(current)) = (cx.previous.checkpoint.repl_offset, position.repl_offset)
    {
        if current > prev && prev > 0 && notes.len() == 1 {
            notes.push(format!(
                "projected replay-stream growth {} bytes",
                current - prev
            ));
        }
    }
    Ok(EngineEstimate {
        position,
        base_bytes_hint: None,
        log_bytes_hint: None,
        notes,
    })
}

// ---------------------------------------------------------------------------
// Restore / PITR
// ---------------------------------------------------------------------------

struct RedisIndexRecord {
    ts_ms: u64,
    offset: u64,
    args: Vec<Vec<u8>>,
}

fn read_redis_index(
    vault: &mut crate::Vault,
    segment: &DbLogSegment,
) -> Result<Vec<RedisIndexRecord>> {
    let Some(index) = &segment.index else {
        return Err(VaultError::Corrupt(format!(
            "redis: segment `{}` has no command index",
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
        let value: Value = serde_json::from_str(line).map_err(|error| {
            VaultError::Corrupt(format!("redis: index `{}`: {error}", segment.name))
        })?;
        let ts_ms = value.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
        let offset = value.get("offset").and_then(Value::as_u64).unwrap_or(0);
        let mut args = Vec::new();
        if let Some(items) = value.get("args").and_then(Value::as_array) {
            for item in items {
                let encoded = item.as_str().ok_or_else(|| {
                    VaultError::Corrupt("redis: index args must be base64 strings".to_string())
                })?;
                args.push(
                    base64::engine::general_purpose::STANDARD
                        .decode(encoded)
                        .map_err(|error| VaultError::Corrupt(format!("redis: base64: {error}")))?,
                );
            }
        }
        records.push(RedisIndexRecord {
            ts_ms,
            offset,
            args,
        });
    }
    Ok(records)
}

#[derive(Default)]
struct RedisApplyCounters {
    applied: u64,
    unsupported: u64,
    skipped: u64,
}

fn parse_int_arg(bytes: &[u8]) -> Option<i64> {
    std::str::from_utf8(bytes).ok()?.trim().parse().ok()
}

#[allow(clippy::too_many_lines)]
fn apply_redis_command(
    state: &mut RedisState,
    args: &[Vec<u8>],
    ts_ms: u64,
    counters: &mut RedisApplyCounters,
) {
    let Some(command) = args.first().map(|arg| arg.to_ascii_uppercase()) else {
        return;
    };
    let command = String::from_utf8_lossy(&command).to_string();
    let arg = |index: usize| args.get(index).map(Vec::as_slice);
    match command.as_str() {
        "SET" => {
            let (Some(key), Some(value)) = (arg(1), arg(2)) else {
                counters.skipped += 1;
                return;
            };
            let mut pttl_ms = -1i64;
            let mut keep_ttl = false;
            let mut index = 3;
            while index < args.len() {
                match String::from_utf8_lossy(&args[index])
                    .to_ascii_uppercase()
                    .as_str()
                {
                    "PX" => {
                        pttl_ms = arg(index + 1).and_then(parse_int_arg).unwrap_or(-1);
                        index += 2;
                    }
                    "EX" => {
                        pttl_ms = arg(index + 1)
                            .and_then(parse_int_arg)
                            .map_or(-1, |sec| sec.saturating_mul(1000));
                        index += 2;
                    }
                    "EXAT" => {
                        let at = arg(index + 1).and_then(parse_int_arg).unwrap_or(0);
                        pttl_ms = at.saturating_mul(1000).saturating_sub(ts_ms as i64);
                        index += 2;
                    }
                    "PXAT" => {
                        let at = arg(index + 1).and_then(parse_int_arg).unwrap_or(0);
                        pttl_ms = at.saturating_sub(ts_ms as i64);
                        index += 2;
                    }
                    "KEEPTTL" => {
                        keep_ttl = true;
                        index += 1;
                    }
                    _ => index += 1,
                }
            }
            if keep_ttl {
                pttl_ms = state.get(key).map_or(-1, |entry| entry.pttl_ms);
            }
            state.insert(
                key.to_vec(),
                RedisEntry {
                    pttl_ms,
                    value: RedisValue::String(value.to_vec()),
                },
            );
            counters.applied += 1;
        }
        "SETEX" | "PSETEX" => {
            let (Some(key), Some(ttl), Some(value)) = (arg(1), arg(2), arg(3)) else {
                counters.skipped += 1;
                return;
            };
            let ttl = parse_int_arg(ttl).unwrap_or(0);
            let pttl_ms = if command == "SETEX" {
                ttl.saturating_mul(1000)
            } else {
                ttl
            };
            state.insert(
                key.to_vec(),
                RedisEntry {
                    pttl_ms,
                    value: RedisValue::String(value.to_vec()),
                },
            );
            counters.applied += 1;
        }
        "SETNX" => {
            let (Some(key), Some(value)) = (arg(1), arg(2)) else {
                counters.skipped += 1;
                return;
            };
            state.entry(key.to_vec()).or_insert_with(|| RedisEntry {
                pttl_ms: -1,
                value: RedisValue::String(value.to_vec()),
            });
            counters.applied += 1;
        }
        "APPEND" => {
            let (Some(key), Some(value)) = (arg(1), arg(2)) else {
                counters.skipped += 1;
                return;
            };
            let is_string = matches!(
                state.get(key),
                Some(RedisEntry {
                    value: RedisValue::String(_),
                    ..
                })
            );
            if is_string {
                if let Some(RedisEntry {
                    value: RedisValue::String(existing),
                    ..
                }) = state.get_mut(key)
                {
                    existing.extend_from_slice(value);
                }
            } else {
                let pttl_ms = state.get(key).map_or(-1, |entry| entry.pttl_ms);
                state.insert(
                    key.to_vec(),
                    RedisEntry {
                        pttl_ms,
                        value: RedisValue::String(value.to_vec()),
                    },
                );
            }
            counters.applied += 1;
        }
        "INCR" | "DECR" | "INCRBY" | "DECRBY" => {
            let Some(key) = arg(1) else {
                counters.skipped += 1;
                return;
            };
            let delta = match command.as_str() {
                "INCR" => 1,
                "DECR" => -1,
                "INCRBY" => arg(2).and_then(parse_int_arg).unwrap_or(0),
                _ => -arg(2).and_then(parse_int_arg).unwrap_or(0),
            };
            let current = state
                .get(key)
                .and_then(|entry| match &entry.value {
                    RedisValue::String(bytes) => parse_int_arg(bytes),
                    _ => None,
                })
                .unwrap_or(0);
            let pttl_ms = state.get(key).map_or(-1, |entry| entry.pttl_ms);
            state.insert(
                key.to_vec(),
                RedisEntry {
                    pttl_ms,
                    value: RedisValue::String((current + delta).to_string().into_bytes()),
                },
            );
            counters.applied += 1;
        }
        "DEL" | "UNLINK" => {
            for key in args.iter().skip(1) {
                state.remove(key);
            }
            counters.applied += 1;
        }
        "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" => {
            let Some(key) = arg(1) else {
                counters.skipped += 1;
                return;
            };
            let value = arg(2).and_then(parse_int_arg).unwrap_or(0);
            let pttl_ms = match command.as_str() {
                "EXPIRE" => value.saturating_mul(1000),
                "PEXPIRE" => value,
                "EXPIREAT" => value.saturating_mul(1000).saturating_sub(ts_ms as i64),
                _ => value.saturating_sub(ts_ms as i64),
            };
            if let Some(entry) = state.get_mut(key) {
                entry.pttl_ms = pttl_ms;
            }
            counters.applied += 1;
        }
        "PERSIST" => {
            if let Some(key) = arg(1) {
                if let Some(entry) = state.get_mut(key) {
                    entry.pttl_ms = -1;
                }
            }
            counters.applied += 1;
        }
        "HSET" | "HMSET" => {
            let Some(key) = arg(1) else {
                counters.skipped += 1;
                return;
            };
            let pttl_ms = state.get(key).map_or(-1, |entry| entry.pttl_ms);
            let entry = state.entry(key.to_vec()).or_insert_with(|| RedisEntry {
                pttl_ms,
                value: RedisValue::Hash(BTreeMap::new()),
            });
            if !matches!(&entry.value, RedisValue::Hash(_)) {
                entry.value = RedisValue::Hash(BTreeMap::new());
            }
            if let RedisValue::Hash(fields) = &mut entry.value {
                for pair in args[2..].chunks(2) {
                    if pair.len() == 2 {
                        fields.insert(pair[0].clone(), pair[1].clone());
                    }
                }
            }
            counters.applied += 1;
        }
        "HDEL" => {
            let Some(key) = arg(1) else {
                counters.skipped += 1;
                return;
            };
            if let Some(entry) = state.get_mut(key) {
                if let RedisValue::Hash(fields) = &mut entry.value {
                    for field in args.iter().skip(2) {
                        fields.remove(field);
                    }
                }
            }
            counters.applied += 1;
        }
        "LPUSH" | "RPUSH" => {
            let Some(key) = arg(1) else {
                counters.skipped += 1;
                return;
            };
            let pttl_ms = state.get(key).map_or(-1, |entry| entry.pttl_ms);
            let entry = state.entry(key.to_vec()).or_insert_with(|| RedisEntry {
                pttl_ms,
                value: RedisValue::List(Vec::new()),
            });
            if !matches!(&entry.value, RedisValue::List(_)) {
                entry.value = RedisValue::List(Vec::new());
            }
            if let RedisValue::List(items) = &mut entry.value {
                let push_front = command == "LPUSH";
                for value in args.iter().skip(2) {
                    if push_front {
                        items.insert(0, value.clone());
                    } else {
                        items.push(value.clone());
                    }
                }
            }
            counters.applied += 1;
        }
        "LPOP" | "RPOP" => {
            let Some(key) = arg(1) else {
                counters.skipped += 1;
                return;
            };
            let count = arg(2).and_then(parse_int_arg).unwrap_or(1).max(0) as usize;
            if let Some(entry) = state.get_mut(key) {
                if let RedisValue::List(items) = &mut entry.value {
                    for _ in 0..count {
                        if command == "LPOP" {
                            if items.is_empty() {
                                break;
                            }
                            items.remove(0);
                        } else if items.pop().is_none() {
                            break;
                        }
                    }
                }
            }
            counters.applied += 1;
        }
        "SADD" => {
            let Some(key) = arg(1) else {
                counters.skipped += 1;
                return;
            };
            let pttl_ms = state.get(key).map_or(-1, |entry| entry.pttl_ms);
            let entry = state.entry(key.to_vec()).or_insert_with(|| RedisEntry {
                pttl_ms,
                value: RedisValue::Set(BTreeSet::new()),
            });
            if !matches!(&entry.value, RedisValue::Set(_)) {
                entry.value = RedisValue::Set(BTreeSet::new());
            }
            if let RedisValue::Set(items) = &mut entry.value {
                for member in args.iter().skip(2) {
                    items.insert(member.clone());
                }
            }
            counters.applied += 1;
        }
        "SREM" => {
            let Some(key) = arg(1) else {
                counters.skipped += 1;
                return;
            };
            if let Some(entry) = state.get_mut(key) {
                if let RedisValue::Set(items) = &mut entry.value {
                    for member in args.iter().skip(2) {
                        items.remove(member);
                    }
                }
            }
            counters.applied += 1;
        }
        "ZADD" => {
            let Some(key) = arg(1) else {
                counters.skipped += 1;
                return;
            };
            let mut index = 2;
            let mut incr = false;
            while index < args.len() {
                let token = String::from_utf8_lossy(&args[index]).to_ascii_uppercase();
                match token.as_str() {
                    "NX" | "XX" | "GT" | "LT" | "CH" => index += 1,
                    "INCR" => {
                        incr = true;
                        index += 1;
                    }
                    _ => break,
                }
            }
            let pttl_ms = state.get(key).map_or(-1, |entry| entry.pttl_ms);
            let entry = state.entry(key.to_vec()).or_insert_with(|| RedisEntry {
                pttl_ms,
                value: RedisValue::ZSet(BTreeMap::new()),
            });
            if !matches!(&entry.value, RedisValue::ZSet(_)) {
                entry.value = RedisValue::ZSet(BTreeMap::new());
            }
            if let RedisValue::ZSet(members) = &mut entry.value {
                for pair in args[index..].chunks(2) {
                    if pair.len() == 2 {
                        let score = String::from_utf8_lossy(&pair[0])
                            .parse::<f64>()
                            .unwrap_or(0.0);
                        let delta = if incr {
                            members.get(&pair[1]).copied().unwrap_or(0.0)
                        } else {
                            0.0
                        };
                        members.insert(pair[1].clone(), score + delta);
                    }
                }
            }
            counters.applied += 1;
        }
        "ZREM" => {
            let Some(key) = arg(1) else {
                counters.skipped += 1;
                return;
            };
            if let Some(entry) = state.get_mut(key) {
                if let RedisValue::ZSet(members) = &mut entry.value {
                    for member in args.iter().skip(2) {
                        members.remove(member);
                    }
                }
            }
            counters.applied += 1;
        }
        "RENAME" => {
            let (Some(from), Some(to)) = (arg(1), arg(2)) else {
                counters.skipped += 1;
                return;
            };
            if let Some(entry) = state.remove(from) {
                state.insert(to.to_vec(), entry);
            }
            counters.applied += 1;
        }
        "FLUSHDB" | "FLUSHALL" => {
            state.clear();
            counters.applied += 1;
        }
        "SELECT" | "PING" | "MULTI" | "EXEC" | "DISCARD" | "REPLCONF" | "CLIENT" | "AUTH"
        | "CONFIG" | "WATCH" | "UNWATCH" | "READONLY" | "READWRITE" => {
            counters.skipped += 1;
        }
        _ => {
            counters.unsupported += 1;
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn restore(ctx: &mut RestoreCtx<'_>) -> Result<EngineRestore> {
    let source = ctx.source;
    let database = source.options.redis_db();
    let base_id = ctx.base.id.clone();
    let base_snapshot = ctx.base.snapshot_seq;
    let snapshot_file = ctx
        .base
        .manifest
        .files
        .iter()
        .find(|file| file.path.ends_with("/snapshot.json"))
        .cloned()
        .ok_or_else(|| {
            VaultError::Corrupt(format!(
                "redis: base backup `{base_id}` has no snapshot.json"
            ))
        })?;
    let snapshot_bytes = super::read_snapshot_file(
        &mut *ctx.vault,
        base_snapshot,
        &snapshot_file.path,
        Some(snapshot_file.sha256.as_str()),
    )?;
    let snapshot_json: Value = serde_json::from_slice(&snapshot_bytes)
        .map_err(|error| VaultError::Corrupt(format!("redis: snapshot.json: {error}")))?;
    let mut state = state_from_json(&snapshot_json)?;
    let base_position = ctx.base.manifest.base_position.clone();

    if ctx.target_time_ms.is_none() && ctx.target_lsn.is_none() {
        let mut written = vec![super::write_out(
            ctx.to,
            "snapshot.json",
            &snapshot_bytes,
            ctx.overwrite,
        )?];
        let aof = restore_aof(&state);
        written.push(super::write_out(
            ctx.to,
            "restore.aof",
            &aof,
            ctx.overwrite,
        )?);
        let recovery = json!({
            "engine": "redis",
            "mode": "restore",
            "db": database,
            "base_backup": base_id.clone(),
            "repl_id": base_position.repl_id.clone(),
            "repl_offset": base_position.repl_offset,
            "keys": state.len(),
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
            target_position: base_position,
            meta: recovery,
            notes: vec![format!(
                "restored Redis snapshot from backup `{base_id}` ({} key(s)) and generated restore.aof",
                state.len()
            )],
        });
    }

    let target_ms = ctx.target_time_ms.ok_or_else(|| {
        VaultError::InvalidInput(
            "redis PITR targets a timestamp (replication offsets are not time-ordered without AOF timestamps)"
                .to_string(),
        )
    })?;
    let mut counters = RedisApplyCounters::default();
    let mut used = Vec::new();
    let mut last_offset = base_position.repl_offset.unwrap_or(0);
    let segments: Vec<DbLogSegment> = ctx.segments.to_vec();
    for segment in &segments {
        let raw = super::read_segment(&mut *ctx.vault, segment)?;
        let records = read_redis_index(&mut *ctx.vault, segment)?;
        let mut included = false;
        for record in &records {
            if record.ts_ms > target_ms {
                continue;
            }
            apply_redis_command(&mut state, &record.args, record.ts_ms, &mut counters);
            last_offset = last_offset.max(record.offset);
            included = true;
        }
        if included {
            let rel = format!("aof/{}", segment.name);
            super::write_out(ctx.to, &rel, &raw, ctx.overwrite)?;
            used.push(segment.name.clone());
        }
    }
    let state_text = state_pretty(&state, database, Some(target_ms))?;
    let mut written = vec![super::write_out(
        ctx.to,
        "state.json",
        state_text.as_bytes(),
        ctx.overwrite,
    )?];
    let aof = restore_aof(&state);
    written.push(super::write_out(
        ctx.to,
        "restore.aof",
        &aof,
        ctx.overwrite,
    )?);
    let recovery = json!({
        "engine": "redis",
        "mode": "pitr",
        "db": database,
        "base_backup": base_id.clone(),
        "target_time_ms": target_ms,
        "repl_id": base_position.repl_id.clone(),
        "repl_offset": last_offset,
        "commands_applied": counters.applied,
        "commands_skipped": counters.skipped,
        "commands_unsupported": counters.unsupported,
    });
    let mut text = serde_json::to_string_pretty(&recovery)?;
    text.push('\n');
    written.push(super::write_out(
        ctx.to,
        "recovery.json",
        text.as_bytes(),
        ctx.overwrite,
    )?);
    let target_position = DbPosition {
        repl_id: base_position.repl_id.clone(),
        repl_offset: Some(last_offset),
        ..DbPosition::default()
    };
    let meta = json!({
        "engine": "redis",
        "base_backup": base_id.clone(),
        "target_time_ms": target_ms,
        "keys": state.len(),
        "commands_applied": counters.applied,
        "commands_skipped": counters.skipped,
        "commands_unsupported": counters.unsupported,
        "repl_offset": last_offset,
        "state_sha256": sha256_hex(state_text.as_bytes()),
        "restore_aof_sha256": sha256_hex(&aof),
    });
    Ok(EngineRestore {
        files: written,
        used_segments: used,
        target_position,
        meta,
        notes: vec![format!(
            "Redis PITR: base `{base_id}` + {} command(s) replayed to offset {last_offset} up to {} ({} key(s))",
            counters.applied,
            crate::civil_time::iso8601_utc(target_ms),
            state.len()
        )],
    })
}
