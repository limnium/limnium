//! MongoDB `OP_MSG` wire protocol client + replica-set logical backup and
//! oplog PITR (#302).
//!
//! Pure Rust: BSON codec (`bson` module), `hello` handshake, SCRAM-SHA-256
//! authentication (`saslStart`/`saslContinue`), `listCollections`,
//! `find`/`getMore` cursor iteration, and oplog streaming from
//! `local.oplog.rs`.
//!
//! * Base backup: every collection dumped to canonical extended-JSON
//!   lines, plus the latest oplog timestamp at dump time.
//! * Log backup: oplog entries after the checkpoint (`ts > last_ts`)
//!   archived in JSONL segments with SHA-256 checksums.
//! * PITR: the oplog is replayed in pure Rust (`i`/`u`/`d`/`c` entries,
//!   `$set`/`$unset`/`$inc` and `$v: 2` `diff` updates) up to the
//!   target timestamp, producing a deterministic state JSON and
//!   per-collection JSONL files.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};

use crate::credentials::KeychainBackend;
use crate::error::{Result, VaultError};

use super::bson::{
    canonical_line, doc_get, doc_set, encode_document, from_canonical_json, to_canonical_json,
    BsonDoc, BsonValue,
};
use super::scram::ScramClient;
use super::transport::{connect_stream, resolve_credentials, timeout_for, DbStream};
use super::wire::{sha256_hex, Writer};
use super::{
    BackupCtx, DbBackupKind, DbLogSegment, DbPosition, DbSource, EngineBackup, EngineEstimate,
    EngineFile, EngineRestore, EngineSegment, RestoreCtx,
};

const OP_MSG: i32 = 2013;

/// One MongoDB connection.
pub(crate) struct MongoConn {
    stream: DbStream,
    request_id: i32,
    pub(crate) hello: BsonDoc,
}

impl MongoConn {
    /// Connect, run `hello`, and authenticate when credentials exist.
    pub(crate) fn connect(source: &DbSource, backend: &dyn KeychainBackend) -> Result<Self> {
        let stream = connect_stream(
            &source.host,
            source.effective_port(),
            timeout_for(source),
            &source.tls,
        )?;
        let mut conn = Self {
            stream,
            request_id: 1,
            hello: Vec::new(),
        };
        conn.hello = conn.command("admin", vec![("hello".to_string(), BsonValue::Int32(1))])?;
        let creds = resolve_credentials(source, backend)?;
        if let Some(password) = creds.password.as_ref() {
            let auth_source = source
                .options
                .auth_source
                .clone()
                .unwrap_or_else(|| "admin".to_string());
            conn.authenticate(&auth_source, &creds.username, password.expose())?;
        }
        Ok(conn)
    }

    fn authenticate(&mut self, auth_source: &str, username: &str, password: &str) -> Result<()> {
        let mut scram = ScramClient::new(username, password)?;
        let first = scram.client_first_message();
        let reply = self.command(
            auth_source,
            vec![
                ("saslStart".to_string(), BsonValue::Int32(1)),
                ("mechanism".to_string(), BsonValue::str("SCRAM-SHA-256")),
                (
                    "payload".to_string(),
                    BsonValue::Binary(0, first.into_bytes()),
                ),
                ("autoAuthorize".to_string(), BsonValue::Int32(1)),
                (
                    "options".to_string(),
                    BsonValue::doc(vec![("skipEmptyExchange", BsonValue::Bool(true))]),
                ),
            ],
        )?;
        let conversation_id = doc_get(&reply, "conversationId")
            .and_then(BsonValue::as_i64)
            .unwrap_or(1);
        let payload = match doc_get(&reply, "payload") {
            Some(BsonValue::Binary(_, bytes)) => bytes.clone(),
            _ => {
                return Err(VaultError::Corrupt(
                    "mongodb: saslStart reply missing payload".to_string(),
                ));
            }
        };
        let server_first = String::from_utf8(payload)
            .map_err(|_| VaultError::Corrupt("mongodb: invalid SCRAM payload".to_string()))?;
        let client_final = scram.client_final_message(&server_first)?;
        let reply = self.command(
            auth_source,
            vec![
                ("saslContinue".to_string(), BsonValue::Int32(1)),
                (
                    "conversationId".to_string(),
                    BsonValue::Int32(conversation_id as i32),
                ),
                (
                    "payload".to_string(),
                    BsonValue::Binary(0, client_final.into_bytes()),
                ),
            ],
        )?;
        let payload = match doc_get(&reply, "payload") {
            Some(BsonValue::Binary(_, bytes)) => bytes.clone(),
            _ => Vec::new(),
        };
        let server_final = String::from_utf8(payload).unwrap_or_default();
        scram.verify_server_final(&server_final)?;
        let done = doc_get(&reply, "done")
            .and_then(BsonValue::as_bool)
            .unwrap_or(false);
        if !done {
            // Complete the exchange with an empty continuation.
            let _ = self.command(
                auth_source,
                vec![
                    ("saslContinue".to_string(), BsonValue::Int32(1)),
                    (
                        "conversationId".to_string(),
                        BsonValue::Int32(conversation_id as i32),
                    ),
                    ("payload".to_string(), BsonValue::Binary(0, Vec::new())),
                ],
            )?;
        }
        Ok(())
    }

    /// Send one `OP_MSG` command and return the reply document.
    pub(crate) fn command(&mut self, db: &str, mut body: BsonDoc) -> Result<BsonDoc> {
        doc_set(&mut body, "$db", BsonValue::str(db));
        let encoded = encode_document(&body)?;
        let mut message = Writer::with_capacity(encoded.len() + 21);
        message.i32_le(0); // placeholder length
        message.i32_le(self.request_id);
        message.i32_le(0); // responseTo
        message.i32_le(OP_MSG);
        message.u32_le(0); // flagBits
        message.u8(0); // section kind 0: body
        message.bytes(&encoded);
        let mut bytes = message.into_vec();
        let length = bytes.len() as i32;
        bytes[0..4].copy_from_slice(&length.to_le_bytes());
        self.stream.write_all(&bytes)?;
        self.stream.flush()?;
        self.request_id = self.request_id.wrapping_add(1);
        let reply = self.read_reply()?;
        let ok = doc_get(&reply, "ok")
            .and_then(BsonValue::as_i64)
            .unwrap_or(0);
        if ok != 1 {
            let errmsg = doc_get(&reply, "errmsg")
                .and_then(BsonValue::as_str)
                .unwrap_or("unknown error");
            let code = doc_get(&reply, "code")
                .and_then(BsonValue::as_i64)
                .unwrap_or(0);
            return Err(VaultError::Corrupt(format!(
                "mongodb: command failed ({code}): {errmsg}"
            )));
        }
        Ok(reply)
    }

    fn read_reply(&mut self) -> Result<BsonDoc> {
        let mut header = [0u8; 16];
        self.stream.read_exact(&mut header).map_err(|error| {
            VaultError::Corrupt(format!("mongodb: connection closed/read error: {error}"))
        })?;
        let length = i32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let opcode = i32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        if !(16..=64 * 1024 * 1024).contains(&length) {
            return Err(VaultError::Corrupt(format!(
                "mongodb: invalid reply length {length}"
            )));
        }
        let mut body = vec![0u8; (length - 16) as usize];
        self.stream.read_exact(&mut body)?;
        if opcode != OP_MSG {
            return Err(VaultError::Corrupt(format!(
                "mongodb: unsupported reply opcode {opcode}"
            )));
        }
        if body.len() < 5 {
            return Err(VaultError::Corrupt(
                "mongodb: truncated OP_MSG reply".to_string(),
            ));
        }
        // flagBits u32 LE + section kind 0 + BSON body.
        let kind = body[4];
        if kind != 0 {
            return Err(VaultError::Corrupt(format!(
                "mongodb: unsupported OP_MSG section kind {kind}"
            )));
        }
        let (doc, _) = super::bson::decode_document(&body[5..])?;
        Ok(doc)
    }

    /// `listCollections` (name only), following the cursor.
    fn list_collections(&mut self, db: &str) -> Result<Vec<String>> {
        let reply = self.command(
            db,
            vec![
                ("listCollections".to_string(), BsonValue::Int32(1)),
                ("nameOnly".to_string(), BsonValue::Bool(true)),
            ],
        )?;
        let docs = cursor_docs(self, db, "$cmd.listCollections", &reply)?;
        let mut names: Vec<String> = docs
            .iter()
            .filter_map(|doc| doc_get(doc, "name").and_then(BsonValue::as_str))
            .map(str::to_string)
            .collect();
        names.sort();
        Ok(names)
    }

    /// `find` with automatic `getMore` cursor drain.
    fn find(
        &mut self,
        db: &str,
        coll: &str,
        filter: BsonDoc,
        sort: Option<BsonDoc>,
        limit: Option<i64>,
        batch_size: usize,
    ) -> Result<Vec<BsonDoc>> {
        let mut body: BsonDoc = vec![
            ("find".to_string(), BsonValue::str(coll)),
            ("filter".to_string(), BsonValue::Doc(filter)),
            ("batchSize".to_string(), BsonValue::Int32(batch_size as i32)),
        ];
        if let Some(sort) = sort {
            body.push(("sort".to_string(), BsonValue::Doc(sort)));
        }
        if let Some(limit) = limit {
            body.push(("limit".to_string(), BsonValue::Int64(limit)));
        }
        let reply = self.command(db, body)?;
        let namespace = format!("{db}.{coll}");
        cursor_docs(self, db, &namespace, &reply)
    }

    fn get_more(&mut self, db: &str, coll: &str, cursor_id: i64) -> Result<BsonDoc> {
        self.command(
            db,
            vec![
                ("getMore".to_string(), BsonValue::Int64(cursor_id)),
                ("collection".to_string(), BsonValue::str(coll)),
            ],
        )
    }
}

fn cursor_batch(reply: &BsonDoc) -> Result<(i64, Vec<BsonDoc>)> {
    let cursor = doc_get(reply, "cursor")
        .and_then(BsonValue::as_doc)
        .ok_or_else(|| VaultError::Corrupt("mongodb: reply missing cursor".to_string()))?;
    let id = doc_get(cursor, "id")
        .and_then(BsonValue::as_i64)
        .unwrap_or(0);
    let batch = doc_get(cursor, "firstBatch")
        .or_else(|| doc_get(cursor, "nextBatch"))
        .and_then(|value| match value {
            BsonValue::Array(items) => Some(
                items
                    .iter()
                    .filter_map(|item| item.as_doc().cloned())
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .unwrap_or_default();
    Ok((id, batch))
}

fn cursor_docs(
    conn: &mut MongoConn,
    db: &str,
    coll: &str,
    reply: &BsonDoc,
) -> Result<Vec<BsonDoc>> {
    let (mut cursor_id, mut docs) = cursor_batch(reply)?;
    let mut guard = 0;
    while cursor_id != 0 && guard < 100_000 {
        guard += 1;
        let next = conn.get_more(db, coll, cursor_id)?;
        let (id, batch) = cursor_batch(&next)?;
        docs.extend(batch);
        cursor_id = id;
    }
    Ok(docs)
}

fn oplog_ts(entry: &BsonDoc) -> Option<(u32, u32)> {
    doc_get(entry, "ts").and_then(BsonValue::as_timestamp)
}

fn entry_ms(entry: &BsonDoc) -> u64 {
    if let Some(BsonValue::DateTime(ms)) = doc_get(entry, "wall") {
        if *ms >= 0 {
            return *ms as u64;
        }
    }
    oplog_ts(entry).map_or(0, |(sec, _)| u64::from(sec) * 1000)
}

fn ts_position(ts: (u32, u32)) -> DbPosition {
    DbPosition {
        oplog_sec: Some(ts.0),
        oplog_inc: Some(ts.1),
        ..DbPosition::default()
    }
}

fn ts_from_position(position: &DbPosition) -> Option<(u32, u32)> {
    Some((position.oplog_sec?, position.oplog_inc?))
}

fn safe_name(name: &str) -> String {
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

fn empty_filter() -> BsonDoc {
    Vec::new()
}

fn filter_ts_gt(ts: (u32, u32)) -> BsonDoc {
    vec![(
        "ts".to_string(),
        BsonValue::doc(vec![("$gt", BsonValue::Timestamp(ts.0, ts.1))]),
    )]
}

fn sort_id() -> BsonDoc {
    vec![("_id".to_string(), BsonValue::Int32(1))]
}

fn sort_ts_desc() -> BsonDoc {
    vec![("ts".to_string(), BsonValue::Int32(-1))]
}

fn sort_ts() -> BsonDoc {
    vec![("ts".to_string(), BsonValue::Int32(1))]
}

fn latest_oplog_ts(conn: &mut MongoConn) -> Result<Option<(u32, u32)>> {
    let docs = conn.find(
        "local",
        "oplog.rs",
        empty_filter(),
        Some(sort_ts_desc()),
        Some(1),
        1,
    )?;
    Ok(docs.first().and_then(oplog_ts))
}

// ---------------------------------------------------------------------------
// Backup
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub(crate) fn backup(cx: &mut BackupCtx<'_>) -> Result<EngineBackup> {
    let source = cx.source;
    let db = source.database_name();
    if db.is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "mongodb source `{}`: database is required",
            source.id
        )));
    }
    match cx.kind {
        DbBackupKind::Full | DbBackupKind::Snapshot => {
            let mut conn = MongoConn::connect(source, cx.backend)?;
            let start_ts = latest_oplog_ts(&mut conn)?;
            let collections = conn.list_collections(db)?;
            let mut files = Vec::new();
            let mut meta_collections = Vec::new();
            let mut total_docs = 0usize;
            for coll in &collections {
                if coll.starts_with("system.") {
                    continue;
                }
                let mut docs = conn.find(
                    db,
                    coll,
                    empty_filter(),
                    Some(sort_id()),
                    None,
                    source.options.oplog_batch(),
                )?;
                docs.sort_by_key(|doc| canonical_line(&BsonValue::Doc(doc.clone())));
                let mut text = String::new();
                for doc in &docs {
                    text.push_str(&canonical_line(&BsonValue::Doc(doc.clone())));
                    text.push('\n');
                }
                total_docs += docs.len();
                meta_collections.push(serde_json::json!({
                    "name": coll,
                    "documents": docs.len(),
                    "sha256": sha256_hex(text.as_bytes()),
                }));
                files.push(EngineFile {
                    name: format!("collections/{}.jsonl", safe_name(coll)),
                    bytes: text.into_bytes(),
                });
            }
            let position = start_ts.map_or_else(DbPosition::default, ts_position);
            let dump_meta = serde_json::json!({
                "engine": "mongodb",
                "database": db,
                "collections": meta_collections,
                "documents": total_docs,
                "oplog_start": {
                    "t": position.oplog_sec,
                    "i": position.oplog_inc,
                },
            });
            let mut meta_text = serde_json::to_string_pretty(&dump_meta)?;
            meta_text.push('\n');
            files.push(EngineFile {
                name: "dump_meta.json".to_string(),
                bytes: meta_text.into_bytes(),
            });
            let mut notes = vec![format!(
                "logical dump of {} collection(s), {total_docs} document(s) at oplog {}",
                meta_collections.len(),
                position.describe()
            )];
            if start_ts.is_none() {
                notes.push(
                    "local.oplog.rs is empty: PITR log archiving needs a replica-set member with an oplog"
                        .to_string(),
                );
            }
            let mut meta = dump_meta;
            meta["backup_method"] = serde_json::json!("logical_dump");
            meta["oplog_start_position"] = serde_json::to_value(&position)?;
            Ok(EngineBackup {
                base_files: files,
                base_position: position.clone(),
                end_position: position,
                segments: Vec::new(),
                meta,
                notes,
            })
        }
        DbBackupKind::Log => {
            let base = cx.previous.latest_base().ok_or_else(|| {
                VaultError::InvalidInput(format!(
                    "mongodb source `{}`: oplog archiving needs a base backup first",
                    source.id
                ))
            })?;
            let start_ts = ts_from_position(&cx.previous.checkpoint)
                .or_else(|| ts_from_position(&base.manifest.base_position))
                .ok_or_else(|| {
                    VaultError::InvalidInput(format!(
                        "mongodb source `{}`: no oplog position to resume from (base has no oplog timestamp)",
                        source.id
                    ))
                })?;
            let mut conn = MongoConn::connect(source, cx.backend)?;
            let mut entries = conn.find(
                "local",
                "oplog.rs",
                filter_ts_gt(start_ts),
                Some(sort_ts()),
                None,
                source.options.oplog_batch(),
            )?;
            entries.sort_by_key(oplog_ts);
            if let Some(limit) = cx.max_log_records {
                entries.truncate(limit);
            }
            // Drop entries for non-matching databases from the segment
            // payload while keeping the checkpoint based on every entry.
            let mut segment_text = String::new();
            let mut record_count = 0u64;
            let mut first_ms = u64::MAX;
            let mut last_ms = 0u64;
            let mut end_ts = start_ts;
            for entry in &entries {
                let ms = entry_ms(entry);
                first_ms = first_ms.min(ms);
                last_ms = last_ms.max(ms);
                if let Some(ts) = oplog_ts(entry) {
                    end_ts = ts;
                }
                let ns = doc_get(entry, "ns")
                    .and_then(BsonValue::as_str)
                    .unwrap_or("");
                let db_matches =
                    ns == "$cmd" || ns.starts_with(&format!("{db}.")) || ns == format!("{db}.$cmd");
                if db_matches {
                    segment_text.push_str(&canonical_line(&BsonValue::Doc(entry.clone())));
                    segment_text.push('\n');
                }
                record_count += 1;
            }
            let truncated = cx
                .max_log_records
                .is_some_and(|limit| entries.len() >= limit);
            let end_position = ts_position(end_ts);
            let segments = if record_count == 0 {
                Vec::new()
            } else {
                let name = format!("oplog-{:010}-{:06}.jsonl", start_ts.0, start_ts.1);
                let start_position = ts_position(start_ts);
                vec![EngineSegment {
                    name,
                    bytes: segment_text.into_bytes(),
                    start: start_position,
                    end: end_position.clone(),
                    first_ms: if first_ms == u64::MAX {
                        cx.now_ms
                    } else {
                        first_ms
                    },
                    last_ms: if first_ms == u64::MAX {
                        cx.now_ms
                    } else {
                        last_ms
                    },
                    record_count,
                    index: None,
                }]
            };
            let mut notes = vec![format!(
                "streamed {record_count} oplog entry/entries after {} up to {}",
                start_ts.0, end_ts.0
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
                end_position: end_position.clone(),
                segments,
                meta: serde_json::json!({
                    "backup_method": "oplog_stream",
                    "start": {"t": start_ts.0, "i": start_ts.1},
                    "end": {"t": end_ts.0, "i": end_ts.1},
                    "entries": record_count,
                    "truncated": truncated,
                }),
                notes,
            })
        }
        other => Err(VaultError::InvalidInput(format!(
            "mongodb source `{}` does not support {} backups",
            source.id,
            other.as_str()
        ))),
    }
}

pub(crate) fn estimate(cx: &BackupCtx<'_>) -> Result<EngineEstimate> {
    let source = cx.source;
    let mut conn = MongoConn::connect(source, cx.backend)?;
    let ts = latest_oplog_ts(&mut conn)?;
    let version = doc_get(&conn.hello, "maxWireVersion")
        .and_then(BsonValue::as_i64)
        .map_or_else(
            || "wire version unknown".to_string(),
            |v| format!("maxWireVersion {v}"),
        );
    let position = ts.map_or_else(DbPosition::default, ts_position);
    let description = position.describe();
    Ok(EngineEstimate {
        position,
        base_bytes_hint: None,
        log_bytes_hint: None,
        notes: vec![format!(
            "mongodb {version}: latest oplog position {description}"
        )],
    })
}

// ---------------------------------------------------------------------------
// Restore / PITR
// ---------------------------------------------------------------------------

fn doc_id_key(doc: &BsonDoc) -> String {
    if let Some(id) = doc_get(doc, "_id") {
        canonical_line(id)
    } else {
        canonical_line(&BsonValue::Doc(doc.clone()))
    }
}

fn collection_of<'a>(ns: &'a str, database: &str) -> Option<&'a str> {
    let prefix = format!("{database}.");
    ns.strip_prefix(&prefix)
}

#[allow(clippy::too_many_lines)]
fn apply_oplog_update(target: &mut BsonDoc, change: &BsonDoc) {
    for (key, value) in change {
        match key.as_str() {
            "u" | "i" => {
                if let Some(updated) = value.as_doc() {
                    for (field, field_value) in updated {
                        doc_set(target, field, field_value.clone());
                    }
                }
            }
            "d" => {
                if let Some(updated) = value.as_doc() {
                    for (field, _) in updated {
                        let _ = super::bson::doc_remove(target, field);
                    }
                }
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_lines)]
fn apply_oplog_entry(
    collections: &mut BTreeMap<String, BTreeMap<String, BsonValue>>,
    entry: &BsonDoc,
    database: &str,
    counters: &mut OplogCounters,
) {
    let op = doc_get(entry, "op")
        .and_then(BsonValue::as_str)
        .unwrap_or("");
    let ns = doc_get(entry, "ns")
        .and_then(BsonValue::as_str)
        .unwrap_or("");
    if ns == "$cmd" || ns == format!("{database}.$cmd") {
        if let Some(BsonValue::Doc(command)) = doc_get(entry, "o") {
            if let Some(BsonValue::String(drop_coll)) = doc_get(command, "drop") {
                collections.remove(drop_coll);
                counters.commands += 1;
            } else if let Some(BsonValue::String(create_coll)) = doc_get(command, "create") {
                collections.entry(create_coll.clone()).or_default();
                counters.commands += 1;
            }
        }
        return;
    }
    let Some(coll) = collection_of(ns, database) else {
        return;
    };
    let Some(o) = doc_get(entry, "o").and_then(BsonValue::as_doc) else {
        return;
    };
    match op {
        "i" => {
            let coll_map = collections.entry(coll.to_string()).or_default();
            coll_map.insert(doc_id_key(o), BsonValue::Doc(o.clone()));
            counters.inserts += 1;
        }
        "u" => {
            let Some(o2) = doc_get(entry, "o2").and_then(BsonValue::as_doc) else {
                return;
            };
            let Some(id_value) = doc_get(o2, "_id") else {
                return;
            };
            let key = canonical_line(id_value);
            let coll_map = collections.entry(coll.to_string()).or_default();
            let Some(BsonValue::Doc(mut target)) = coll_map.get(&key).cloned() else {
                counters.missing_updates += 1;
                return;
            };
            let is_diff = doc_get(o, "diff").is_some()
                || doc_get(o, "$v").and_then(BsonValue::as_i64) == Some(2);
            if let Some(BsonValue::Doc(diff)) = doc_get(o, "diff") {
                apply_oplog_update(&mut target, diff);
            } else if o.iter().any(|(key, _)| key.starts_with('$')) {
                if let Some(BsonValue::Doc(set)) = doc_get(o, "$set") {
                    for (field, value) in set {
                        doc_set(&mut target, field, value.clone());
                    }
                }
                if let Some(BsonValue::Doc(unset)) = doc_get(o, "$unset") {
                    for (field, _) in unset {
                        let _ = super::bson::doc_remove(&mut target, field);
                    }
                }
                if let Some(BsonValue::Doc(inc)) = doc_get(o, "$inc") {
                    for (field, value) in inc {
                        let delta = value.as_i64().unwrap_or(0);
                        let current = doc_get(&target, field)
                            .and_then(BsonValue::as_i64)
                            .unwrap_or(0);
                        doc_set(
                            &mut target,
                            field,
                            if i32::try_from(current + delta).is_ok() {
                                BsonValue::Int32((current + delta) as i32)
                            } else {
                                BsonValue::Int64(current + delta)
                            },
                        );
                    }
                }
            } else if !is_diff {
                // Full document replacement (preserve `_id`).
                let mut replacement: BsonDoc = o.clone();
                doc_set(&mut replacement, "_id", id_value.clone());
                target = replacement;
            }
            coll_map.insert(key, BsonValue::Doc(target));
            counters.updates += 1;
        }
        "d" => {
            if let Some(id_value) = doc_get(o, "_id") {
                let key = canonical_line(id_value);
                if let Some(coll_map) = collections.get_mut(coll) {
                    coll_map.remove(&key);
                }
                counters.deletes += 1;
            }
        }
        "n" => {}
        _ => {
            counters.unsupported += 1;
        }
    }
}

#[derive(Default)]
struct OplogCounters {
    inserts: u64,
    updates: u64,
    deletes: u64,
    commands: u64,
    missing_updates: u64,
    unsupported: u64,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn restore(ctx: &mut RestoreCtx<'_>) -> Result<EngineRestore> {
    let source = ctx.source;
    let database = source.database_name().to_string();
    if database.is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "mongodb source `{}`: database is required",
            source.id
        )));
    }
    let base_id = ctx.base.id.clone();
    let base_snapshot = ctx.base.snapshot_seq;
    let base_files: Vec<(String, Vec<u8>)> = {
        let mut out = Vec::new();
        let manifest_files: Vec<super::DbFileRecord> = ctx.base.manifest.files.clone();
        for file in &manifest_files {
            let rel = file
                .path
                .strip_prefix(&format!("backups/{base_id}/"))
                .unwrap_or(&file.path)
                .to_string();
            let bytes = super::read_snapshot_file(
                &mut *ctx.vault,
                base_snapshot,
                &file.path,
                Some(file.sha256.as_str()),
            )?;
            out.push((rel, bytes));
        }
        out
    };
    let base_position = ctx.base.manifest.base_position.clone();

    if ctx.target_time_ms.is_none() && ctx.target_lsn.is_none() {
        let mut written = Vec::new();
        for (rel, bytes) in &base_files {
            written.push(super::write_out(ctx.to, rel, bytes, ctx.overwrite)?);
        }
        let recovery = serde_json::json!({
            "engine": "mongodb",
            "mode": "restore",
            "database": database,
            "base_backup": base_id,
            "oplog_start": {"t": base_position.oplog_sec, "i": base_position.oplog_inc},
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
                "restored MongoDB logical dump from backup `{base_id}`"
            )],
        });
    }

    let target_ms = ctx.target_time_ms.ok_or_else(|| {
        VaultError::InvalidInput(
            "mongodb PITR targets a timestamp (oplog timestamps are converted to wall-clock ms)"
                .to_string(),
        )
    })?;

    // Load base collections.
    let mut collections: BTreeMap<String, BTreeMap<String, BsonValue>> = BTreeMap::new();
    for (rel, bytes) in &base_files {
        let Some(rest) = rel.strip_prefix("collections/") else {
            continue;
        };
        let Some(coll) = rest.strip_suffix(".jsonl") else {
            continue;
        };
        let map = collections.entry(coll.to_string()).or_default();
        for line in String::from_utf8_lossy(bytes).lines() {
            if line.trim().is_empty() {
                continue;
            }
            let value: serde_json::Value = serde_json::from_str(line).map_err(|error| {
                VaultError::Corrupt(format!("mongodb: base collection `{coll}`: {error}"))
            })?;
            let bson = from_canonical_json(&value)?;
            if let BsonValue::Doc(doc) = bson {
                map.insert(doc_id_key(&doc), BsonValue::Doc(doc));
            }
        }
    }

    let mut counters = OplogCounters::default();
    let mut used = Vec::new();
    let mut applied_entries: u64 = 0;
    let mut last_ts: Option<(u32, u32)> = ts_from_position(&base_position);
    let segments: Vec<DbLogSegment> = ctx.segments.to_vec();
    for segment in &segments {
        let raw = super::read_segment(&mut *ctx.vault, segment)?;
        let text = String::from_utf8_lossy(&raw);
        let mut included = false;
        let mut entries_here: Vec<(BsonDoc, u64)> = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let value: serde_json::Value = serde_json::from_str(line).map_err(|error| {
                VaultError::Corrupt(format!(
                    "mongodb: oplog segment `{}`: {error}",
                    segment.name
                ))
            })?;
            let bson = from_canonical_json(&value)?;
            let BsonValue::Doc(entry) = bson else {
                continue;
            };
            let ms = entry_ms(&entry);
            if ms <= target_ms {
                entries_here.push((entry, ms));
            }
        }
        entries_here.sort_by_key(|(entry, _)| oplog_ts(entry));
        for (entry, _) in &entries_here {
            apply_oplog_entry(&mut collections, entry, &database, &mut counters);
            applied_entries += 1;
            included = true;
            if let Some(ts) = oplog_ts(entry) {
                last_ts = Some(ts);
            }
        }
        if included {
            let rel = format!("oplog/{}", segment.name);
            super::write_out(ctx.to, &rel, &raw, ctx.overwrite)?;
            used.push(segment.name.clone());
        }
    }

    // Canonical state output.
    let mut state_collections = serde_json::Map::new();
    let mut written = Vec::new();
    let mut total_docs = 0usize;
    for (coll, map) in &collections {
        let mut docs: Vec<&BsonValue> = map.values().collect();
        docs.sort_by_key(|doc| canonical_line(doc));
        total_docs += docs.len();
        let mut jsonl = String::new();
        let mut json_docs = Vec::with_capacity(docs.len());
        for doc in &docs {
            jsonl.push_str(&canonical_line(doc));
            jsonl.push('\n');
            json_docs.push(to_canonical_json(doc));
        }
        state_collections.insert(coll.clone(), serde_json::Value::Array(json_docs));
        written.push(super::write_out(
            ctx.to,
            &format!("state/{}.jsonl", safe_name(coll)),
            jsonl.as_bytes(),
            ctx.overwrite,
        )?);
    }
    let state = serde_json::json!({
        "engine": "mongodb",
        "database": database,
        "target_time_ms": target_ms,
        "oplog_ts": last_ts.map(|(t, i)| serde_json::json!({"t": t, "i": i})),
        "collections": state_collections,
    });
    let mut state_text = serde_json::to_string_pretty(&state)?;
    state_text.push('\n');
    written.push(super::write_out(
        ctx.to,
        "state.json",
        state_text.as_bytes(),
        ctx.overwrite,
    )?);
    let recovery = serde_json::json!({
        "engine": "mongodb",
        "mode": "pitr",
        "database": database,
        "base_backup": base_id,
        "target_time_ms": target_ms,
        "oplog_ts": last_ts.map(|(t, i)| serde_json::json!({"t": t, "i": i})),
        "oplog_entries_applied": applied_entries,
        "counts": {
            "inserts": counters.inserts,
            "updates": counters.updates,
            "deletes": counters.deletes,
            "commands": counters.commands,
            "missing_updates": counters.missing_updates,
            "unsupported": counters.unsupported,
        },
    });
    let mut recovery_text = serde_json::to_string_pretty(&recovery)?;
    recovery_text.push('\n');
    written.push(super::write_out(
        ctx.to,
        "recovery.json",
        recovery_text.as_bytes(),
        ctx.overwrite,
    )?);
    let target_position = last_ts.map_or(base_position.clone(), ts_position);
    let meta = serde_json::json!({
        "engine": "mongodb",
        "base_backup": base_id,
        "target_time_ms": target_ms,
        "oplog_entries_applied": applied_entries,
        "documents": total_docs,
        "state_sha256": sha256_hex(state_text.as_bytes()),
        "oplog_ts": last_ts.map(|(t, i)| serde_json::json!({"t": t, "i": i})),
    });
    Ok(EngineRestore {
        files: written,
        used_segments: used,
        target_position,
        meta,
        notes: vec![format!(
            "MongoDB oplog PITR: base `{base_id}` + {applied_entries} oplog entry/entries up to {} ({} collection(s), {total_docs} document(s))",
            crate::civil_time::iso8601_utc(target_ms),
            collections.len()
        )],
    })
}
