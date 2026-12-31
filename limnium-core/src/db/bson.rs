//! Minimal pure-Rust BSON codec and canonical extended-JSON rendering
//! used by the MongoDB backup client (#302).
//!
//! Supports the BSON types a replica-set dump/oplog needs: double,
//! string, embedded document, array, binary, `ObjectId`, boolean,
//! UTC datetime, null, regex, int32, timestamp, int64, undefined,
//! min-key and max-key. Decoding is bounds-checked and depth-limited
//! so malformed peer input cannot panic or exhaust the stack.
//!
//! Canonical JSON is deterministic: document keys are sorted, documents
//! in collections are ordered by `_id`, and BSON-specific types render
//! as extended-JSON wrappers (`$oid`, `$date`, `$timestamp`, `$binary`,
//! `$regularExpression`, `$numberDouble`, `$minKey`, `$maxKey`). The
//! inverse (`from_canonical_json`) reconstructs the same BSON types so
//! oplog updates can be applied to dumped documents.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

/// A BSON document: ordered key/value pairs (wire order preserved on
/// decode; canonical rendering sorts keys).
pub type BsonDoc = Vec<(String, BsonValue)>;

/// One BSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum BsonValue {
    Double(f64),
    String(String),
    Doc(BsonDoc),
    Array(Vec<BsonValue>),
    Binary(u8, Vec<u8>),
    ObjectId([u8; 12]),
    Bool(bool),
    /// UTC datetime: milliseconds since the Unix epoch.
    DateTime(i64),
    Null,
    Undefined,
    Regex(String, String),
    Int32(i32),
    /// BSON timestamp: `(seconds, increment)`.
    Timestamp(u32, u32),
    Int64(i64),
    MinKey,
    MaxKey,
}

impl BsonValue {
    /// Convenience: string value.
    #[must_use]
    pub fn str(text: impl Into<String>) -> Self {
        Self::String(text.into())
    }

    /// Convenience: document value.
    #[must_use]
    pub fn doc(entries: Vec<(&str, Self)>) -> Self {
        Self::Doc(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_string(), value))
                .collect(),
        )
    }

    /// Convenience: array value.
    #[must_use]
    pub fn array(values: Vec<Self>) -> Self {
        Self::Array(values)
    }

    #[must_use]
    pub fn as_doc(&self) -> Option<&BsonDoc> {
        match self {
            Self::Doc(doc) => Some(doc),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int32(v) => Some(i64::from(*v)),
            Self::Int64(v) => Some(*v),
            Self::Double(v) if v.is_finite() => Some(*v as i64),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_timestamp(&self) -> Option<(u32, u32)> {
        match self {
            Self::Timestamp(sec, inc) => Some((*sec, *inc)),
            _ => None,
        }
    }
}

/// Look up a key in a document.
#[must_use]
pub fn doc_get<'a>(doc: &'a BsonDoc, key: &str) -> Option<&'a BsonValue> {
    doc.iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

/// Insert or replace a key in a document (preserving position).
pub fn doc_set(doc: &mut BsonDoc, key: &str, value: BsonValue) {
    if let Some((_, slot)) = doc.iter_mut().find(|(name, _)| name == key) {
        *slot = value;
    } else {
        doc.push((key.to_string(), value));
    }
}

/// Remove a key from a document.
pub fn doc_remove(doc: &mut BsonDoc, key: &str) -> Option<BsonValue> {
    doc.iter()
        .position(|(name, _)| name == key)
        .map(|index| doc.remove(index).1)
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// Encode one BSON document.
///
/// # Errors
///
/// Returns [`crate::VaultError::Corrupt`] when a string contains an
/// interior NUL (not representable in BSON) or nesting exceeds 64.
pub fn encode_document(doc: &BsonDoc) -> crate::error::Result<Vec<u8>> {
    encode_doc_at_depth(doc, 0)
}

#[allow(clippy::too_many_lines)]
fn encode_doc_at_depth(doc: &BsonDoc, depth: usize) -> crate::error::Result<Vec<u8>> {
    if depth > 64 {
        return Err(crate::error::VaultError::Corrupt(
            "bson: document nesting exceeds 64 levels".to_string(),
        ));
    }
    let mut body = Vec::new();
    for (key, value) in doc {
        if key.as_bytes().contains(&0) {
            return Err(crate::error::VaultError::Corrupt(
                "bson: document key contains NUL".to_string(),
            ));
        }
        encode_element(&mut body, key, value, depth)?;
    }
    body.push(0);
    if body.len() + 4 > i32::MAX as usize {
        return Err(crate::error::VaultError::Corrupt(
            "bson: document too large".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&((body.len() + 4) as i32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

#[allow(clippy::too_many_lines)]
fn encode_element(
    out: &mut Vec<u8>,
    key: &str,
    value: &BsonValue,
    depth: usize,
) -> crate::error::Result<()> {
    match value {
        BsonValue::Double(v) => {
            out.push(0x01);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            out.extend_from_slice(&v.to_le_bytes());
        }
        BsonValue::String(text) => {
            out.push(0x02);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            if text.as_bytes().contains(&0) {
                return Err(crate::error::VaultError::Corrupt(
                    "bson: string contains NUL".to_string(),
                ));
            }
            let len = (text.len() + 1) as i32;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(text.as_bytes());
            out.push(0);
        }
        BsonValue::Doc(doc) => {
            out.push(0x03);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            out.extend_from_slice(&encode_doc_at_depth(doc, depth + 1)?);
        }
        BsonValue::Array(items) => {
            out.push(0x04);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            let array_doc: BsonDoc = items
                .iter()
                .enumerate()
                .map(|(idx, item)| (idx.to_string(), item.clone()))
                .collect();
            out.extend_from_slice(&encode_doc_at_depth(&array_doc, depth + 1)?);
        }
        BsonValue::Binary(subtype, bytes) => {
            out.push(0x05);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            out.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
            out.push(*subtype);
            out.extend_from_slice(bytes);
        }
        BsonValue::ObjectId(id) => {
            out.push(0x07);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            out.extend_from_slice(id);
        }
        BsonValue::Bool(v) => {
            out.push(0x08);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            out.push(u8::from(*v));
        }
        BsonValue::DateTime(ms) => {
            out.push(0x09);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            out.extend_from_slice(&ms.to_le_bytes());
        }
        BsonValue::Null => {
            out.push(0x0A);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
        }
        BsonValue::Undefined => {
            out.push(0x06);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
        }
        BsonValue::Regex(pattern, options) => {
            out.push(0x0B);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            out.extend_from_slice(pattern.as_bytes());
            out.push(0);
            out.extend_from_slice(options.as_bytes());
            out.push(0);
        }
        BsonValue::Int32(v) => {
            out.push(0x10);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            out.extend_from_slice(&v.to_le_bytes());
        }
        BsonValue::Timestamp(sec, inc) => {
            out.push(0x11);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            let combined = (u64::from(*sec) << 32) | u64::from(*inc);
            out.extend_from_slice(&combined.to_le_bytes());
        }
        BsonValue::Int64(v) => {
            out.push(0x12);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
            out.extend_from_slice(&v.to_le_bytes());
        }
        BsonValue::MinKey => {
            out.push(0xFF);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
        }
        BsonValue::MaxKey => {
            out.push(0x7F);
            out.extend_from_slice(key.as_bytes());
            out.push(0);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// Decode one BSON document from `bytes`, returning `(doc, bytes_used)`.
///
/// # Errors
///
/// Returns [`crate::VaultError::Corrupt`] on truncated, malformed, or
/// over-nested input.
pub fn decode_document(bytes: &[u8]) -> crate::error::Result<(BsonDoc, usize)> {
    let (doc, used) = decode_doc_at_depth(bytes, 0)?;
    Ok((doc, used))
}

fn decode_doc_at_depth(bytes: &[u8], depth: usize) -> crate::error::Result<(BsonDoc, usize)> {
    if depth > 64 {
        return Err(crate::error::VaultError::Corrupt(
            "bson: document nesting exceeds 64 levels".to_string(),
        ));
    }
    if bytes.len() < 5 {
        return Err(crate::error::VaultError::Corrupt(
            "bson: truncated document".to_string(),
        ));
    }
    let len = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if len < 5 {
        return Err(crate::error::VaultError::Corrupt(format!(
            "bson: invalid document length {len}"
        )));
    }
    let len = len as usize;
    if len > bytes.len() {
        return Err(crate::error::VaultError::Corrupt(format!(
            "bson: document length {len} exceeds input ({})",
            bytes.len()
        )));
    }
    let end = len - 1;
    if bytes[end] != 0 {
        return Err(crate::error::VaultError::Corrupt(
            "bson: document missing trailing NUL".to_string(),
        ));
    }
    let mut pos = 4usize;
    let mut doc = BsonDoc::new();
    while pos < end {
        let elem_type = bytes[pos];
        pos += 1;
        let key_end = bytes[pos..end]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| {
                crate::error::VaultError::Corrupt("bson: unterminated element key".to_string())
            })?;
        let key = String::from_utf8(bytes[pos..pos + key_end].to_vec()).map_err(|_| {
            crate::error::VaultError::Corrupt("bson: invalid UTF-8 in element key".to_string())
        })?;
        pos += key_end + 1;
        let (value, consumed) = decode_value(elem_type, &bytes[pos..end], depth)?;
        pos += consumed;
        doc.push((key, value));
    }
    if pos != end {
        return Err(crate::error::VaultError::Corrupt(
            "bson: document element overflow".to_string(),
        ));
    }
    Ok((doc, len))
}

fn read_i32(bytes: &[u8]) -> crate::error::Result<i32> {
    bytes
        .get(..4)
        .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| crate::error::VaultError::Corrupt("bson: truncated int32".to_string()))
}

fn read_i64(bytes: &[u8]) -> crate::error::Result<i64> {
    bytes
        .get(..8)
        .map(|b| i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
        .ok_or_else(|| crate::error::VaultError::Corrupt("bson: truncated int64".to_string()))
}

fn read_cstring(bytes: &[u8]) -> crate::error::Result<(String, usize)> {
    let end = bytes.iter().position(|&b| b == 0).ok_or_else(|| {
        crate::error::VaultError::Corrupt("bson: unterminated cstring".to_string())
    })?;
    let text = String::from_utf8(bytes[..end].to_vec()).map_err(|_| {
        crate::error::VaultError::Corrupt("bson: invalid UTF-8 cstring".to_string())
    })?;
    Ok((text, end + 1))
}

fn decode_value(
    elem_type: u8,
    bytes: &[u8],
    depth: usize,
) -> crate::error::Result<(BsonValue, usize)> {
    let corrupt = |message: &str| crate::error::VaultError::Corrupt(format!("bson: {message}"));
    match elem_type {
        0x01 => {
            let raw = bytes.get(..8).ok_or_else(|| corrupt("truncated double"))?;
            let value = f64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);
            Ok((BsonValue::Double(value), 8))
        }
        0x02 => {
            let len = read_i32(bytes)?;
            if len < 1 {
                return Err(corrupt("invalid string length"));
            }
            let len = len as usize;
            let body = bytes
                .get(4..4 + len)
                .ok_or_else(|| corrupt("truncated string"))?;
            if body[len - 1] != 0 {
                return Err(corrupt("string missing trailing NUL"));
            }
            let text = String::from_utf8(body[..len - 1].to_vec())
                .map_err(|_| corrupt("invalid UTF-8 string"))?;
            Ok((BsonValue::String(text), 4 + len))
        }
        0x03 => {
            let (doc, used) = decode_doc_at_depth(bytes, depth + 1)?;
            Ok((BsonValue::Doc(doc), used))
        }
        0x04 => {
            let (doc, used) = decode_doc_at_depth(bytes, depth + 1)?;
            let mut items = Vec::with_capacity(doc.len());
            for (index, (key, value)) in doc.into_iter().enumerate() {
                if key != index.to_string() {
                    return Err(corrupt("array index out of order"));
                }
                items.push(value);
            }
            Ok((BsonValue::Array(items), used))
        }
        0x05 => {
            let len = read_i32(bytes)?;
            if len < 0 {
                return Err(corrupt("negative binary length"));
            }
            let len = len as usize;
            let subtype = *bytes
                .get(4)
                .ok_or_else(|| corrupt("truncated binary subtype"))?;
            let data = bytes
                .get(5..5 + len)
                .ok_or_else(|| corrupt("truncated binary payload"))?
                .to_vec();
            Ok((BsonValue::Binary(subtype, data), 5 + len))
        }
        0x06 => Ok((BsonValue::Undefined, 0)),
        0x07 => {
            let raw = bytes
                .get(..12)
                .ok_or_else(|| corrupt("truncated ObjectId"))?;
            let mut id = [0u8; 12];
            id.copy_from_slice(raw);
            Ok((BsonValue::ObjectId(id), 12))
        }
        0x08 => {
            let value = *bytes.first().ok_or_else(|| corrupt("truncated bool"))?;
            Ok((BsonValue::Bool(value != 0), 1))
        }
        0x09 => Ok((BsonValue::DateTime(read_i64(bytes)?), 8)),
        0x0A => Ok((BsonValue::Null, 0)),
        0x0B => {
            let (pattern, used1) = read_cstring(bytes)?;
            let (options, used2) = read_cstring(&bytes[used1..])?;
            Ok((BsonValue::Regex(pattern, options), used1 + used2))
        }
        0x10 => Ok((BsonValue::Int32(read_i32(bytes)?), 4)),
        0x11 => {
            let raw = bytes
                .get(..8)
                .ok_or_else(|| corrupt("truncated timestamp"))?;
            let combined = u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);
            Ok((
                BsonValue::Timestamp((combined >> 32) as u32, combined as u32),
                8,
            ))
        }
        0x12 => Ok((BsonValue::Int64(read_i64(bytes)?), 8)),
        0x7F => Ok((BsonValue::MaxKey, 0)),
        0xFF => Ok((BsonValue::MinKey, 0)),
        other => Err(corrupt(&format!("unsupported BSON type {other:#x}"))),
    }
}

// ---------------------------------------------------------------------------
// Canonical extended JSON
// ---------------------------------------------------------------------------

/// Render a BSON value as deterministic canonical extended JSON: object
/// keys are sorted recursively.
#[must_use]
pub fn to_canonical_json(value: &BsonValue) -> Value {
    match value {
        BsonValue::Double(v) => {
            let text = if v.is_nan() {
                "NaN".to_string()
            } else if v.is_infinite() {
                if *v > 0.0 {
                    "Infinity".to_string()
                } else {
                    "-Infinity".to_string()
                }
            } else {
                format!("{v:?}")
            };
            let mut map = Map::new();
            map.insert("$numberDouble".to_string(), Value::String(text));
            Value::Object(map)
        }
        BsonValue::String(text) => Value::String(text.clone()),
        BsonValue::Doc(doc) => Value::Object(doc_to_sorted_object(doc)),
        BsonValue::Array(items) => Value::Array(items.iter().map(to_canonical_json).collect()),
        BsonValue::Binary(subtype, bytes) => {
            use base64::Engine as _;
            let mut inner = Map::new();
            inner.insert(
                "base64".to_string(),
                Value::String(base64::engine::general_purpose::STANDARD.encode(bytes)),
            );
            inner.insert(
                "subType".to_string(),
                Value::String(format!("{subtype:02x}")),
            );
            let mut map = Map::new();
            map.insert("$binary".to_string(), Value::Object(inner));
            Value::Object(map)
        }
        BsonValue::ObjectId(id) => {
            let mut map = Map::new();
            map.insert("$oid".to_string(), Value::String(hex_of(id)));
            Value::Object(map)
        }
        BsonValue::Bool(v) => Value::Bool(*v),
        BsonValue::DateTime(ms) => {
            let mut map = Map::new();
            map.insert("$date".to_string(), Value::Number((*ms).into()));
            Value::Object(map)
        }
        BsonValue::Null | BsonValue::Undefined => Value::Null,
        BsonValue::Regex(pattern, options) => {
            let mut inner = Map::new();
            inner.insert("pattern".to_string(), Value::String(pattern.clone()));
            inner.insert("options".to_string(), Value::String(options.clone()));
            let mut map = Map::new();
            map.insert("$regularExpression".to_string(), Value::Object(inner));
            Value::Object(map)
        }
        BsonValue::Int32(v) => Value::Number((*v).into()),
        BsonValue::Int64(v) => Value::Number((*v).into()),
        BsonValue::Timestamp(sec, inc) => {
            let mut inner = Map::new();
            inner.insert("t".to_string(), Value::Number((*sec).into()));
            inner.insert("i".to_string(), Value::Number((*inc).into()));
            let mut map = Map::new();
            map.insert("$timestamp".to_string(), Value::Object(inner));
            Value::Object(map)
        }
        BsonValue::MinKey => {
            let mut map = Map::new();
            map.insert("$minKey".to_string(), Value::Number(1.into()));
            Value::Object(map)
        }
        BsonValue::MaxKey => {
            let mut map = Map::new();
            map.insert("$maxKey".to_string(), Value::Number(1.into()));
            Value::Object(map)
        }
    }
}

fn doc_to_sorted_object(doc: &BsonDoc) -> Map<String, Value> {
    let mut sorted: BTreeMap<&str, &BsonValue> = BTreeMap::new();
    for (key, value) in doc {
        sorted.insert(key.as_str(), value);
    }
    let mut map = Map::new();
    for (key, value) in sorted {
        map.insert(key.to_string(), to_canonical_json(value));
    }
    map
}

fn hex_of(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn unhex_of(text: &str) -> crate::error::Result<Vec<u8>> {
    if text.len() % 2 != 0 {
        return Err(crate::error::VaultError::Corrupt(
            "bson: odd-length hex".to_string(),
        ));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let nibble = |b: u8| -> crate::error::Result<u8> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                b'A'..=b'F' => Ok(b - b'A' + 10),
                _ => Err(crate::error::VaultError::Corrupt(
                    "bson: invalid hex digit".to_string(),
                )),
            }
        };
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

/// Parse canonical extended JSON back into a BSON value.
#[allow(clippy::too_many_lines)]
pub fn from_canonical_json(value: &Value) -> crate::error::Result<BsonValue> {
    let corrupt = |message: &str| crate::error::VaultError::Corrupt(format!("bson: {message}"));
    match value {
        Value::Null => Ok(BsonValue::Null),
        Value::Bool(v) => Ok(BsonValue::Bool(*v)),
        Value::Number(number) => {
            if let Some(i) = number.as_i64() {
                if i32::try_from(i).is_ok() {
                    Ok(BsonValue::Int32(i as i32))
                } else {
                    Ok(BsonValue::Int64(i))
                }
            } else if let Some(f) = number.as_f64() {
                Ok(BsonValue::Double(f))
            } else {
                Err(corrupt("unrepresentable number"))
            }
        }
        Value::String(text) => Ok(BsonValue::String(text.clone())),
        Value::Array(items) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(from_canonical_json(item)?);
            }
            Ok(BsonValue::Array(values))
        }
        Value::Object(map) => {
            if map.len() == 1 {
                if let Some(inner) = map.get("$oid") {
                    let bytes = unhex_of(inner.as_str().ok_or_else(|| corrupt("$oid"))?)?;
                    if bytes.len() != 12 {
                        return Err(corrupt("$oid length"));
                    }
                    let mut id = [0u8; 12];
                    id.copy_from_slice(&bytes);
                    return Ok(BsonValue::ObjectId(id));
                }
                if let Some(inner) = map.get("$numberDouble") {
                    let text = inner.as_str().ok_or_else(|| corrupt("$numberDouble"))?;
                    let v = match text {
                        "NaN" => f64::NAN,
                        "Infinity" => f64::INFINITY,
                        "-Infinity" => f64::NEG_INFINITY,
                        other => other.parse::<f64>().map_err(|_| corrupt("$numberDouble"))?,
                    };
                    return Ok(BsonValue::Double(v));
                }
                if let Some(inner) = map.get("$timestamp") {
                    let sec = inner
                        .get("t")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| corrupt("$timestamp.t"))?
                        as u32;
                    let inc = inner
                        .get("i")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| corrupt("$timestamp.i"))?
                        as u32;
                    return Ok(BsonValue::Timestamp(sec, inc));
                }
                if let Some(inner) = map.get("$date") {
                    let ms = inner
                        .as_i64()
                        .or_else(|| {
                            inner
                                .as_str()
                                .and_then(|text| super::parse_target_time(text).ok())
                                .and_then(|ms| i64::try_from(ms).ok())
                        })
                        .ok_or_else(|| corrupt("$date"))?;
                    return Ok(BsonValue::DateTime(ms));
                }
                if let Some(inner) = map.get("$binary") {
                    use base64::Engine as _;
                    let b64 = inner
                        .get("base64")
                        .and_then(Value::as_str)
                        .ok_or_else(|| corrupt("$binary.base64"))?;
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(b64)
                        .map_err(|_| corrupt("$binary.base64"))?;
                    let subtype = inner
                        .get("subType")
                        .and_then(Value::as_str)
                        .and_then(|text| u8::from_str_radix(text, 16).ok())
                        .unwrap_or(0);
                    return Ok(BsonValue::Binary(subtype, bytes));
                }
                if let Some(inner) = map.get("$regularExpression") {
                    let pattern = inner
                        .get("pattern")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let options = inner
                        .get("options")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    return Ok(BsonValue::Regex(pattern, options));
                }
                if map.contains_key("$minKey") {
                    return Ok(BsonValue::MinKey);
                }
                if map.contains_key("$maxKey") {
                    return Ok(BsonValue::MaxKey);
                }
            }
            let mut doc = BsonDoc::new();
            for (key, item) in map {
                doc.push((key.clone(), from_canonical_json(item)?));
            }
            Ok(BsonValue::Doc(doc))
        }
    }
}

/// Canonical pretty JSON string for a document (sorted keys, 2-space
/// indent, trailing newline).
pub fn canonical_pretty(value: &BsonValue) -> String {
    let mut text = serde_json::to_string_pretty(&to_canonical_json(value))
        .unwrap_or_else(|_| "null".to_string());
    text.push('\n');
    text
}

/// Canonical single-line JSON for a document (for JSONL files).
pub fn canonical_line(value: &BsonValue) -> String {
    serde_json::to_string(&to_canonical_json(value)).unwrap_or_else(|_| "null".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_document_with_types() {
        let doc: BsonDoc = vec![
            ("_id".to_string(), BsonValue::ObjectId([1u8; 12])),
            ("name".to_string(), BsonValue::str("alice")),
            ("age".to_string(), BsonValue::Int32(30)),
            ("big".to_string(), BsonValue::Int64(9_000_000_000)),
            ("score".to_string(), BsonValue::Double(1.5)),
            ("active".to_string(), BsonValue::Bool(true)),
            ("ts".to_string(), BsonValue::Timestamp(1_700_000_000, 1)),
            ("when".to_string(), BsonValue::DateTime(1_700_000_000_000)),
            ("none".to_string(), BsonValue::Null),
            ("raw".to_string(), BsonValue::Binary(0, vec![1, 2, 3])),
            (
                "tags".to_string(),
                BsonValue::Array(vec![BsonValue::str("a"), BsonValue::str("b")]),
            ),
        ];
        let encoded = encode_document(&doc).expect("encode");
        let (decoded, used) = decode_document(&encoded).expect("decode");
        assert_eq!(used, encoded.len());
        assert_eq!(decoded, doc);
        // Canonical JSON sorts document keys; decode → encode round-trip
        // preserves wire order, while JSON round-trips compare canonically.
        let json = to_canonical_json(&BsonValue::Doc(decoded.clone()));
        let back = from_canonical_json(&json).expect("from json");
        assert_eq!(
            to_canonical_json(&back),
            to_canonical_json(&BsonValue::Doc(doc))
        );
    }

    #[test]
    fn decode_rejects_malformed_input() {
        assert!(decode_document(&[1, 0, 0, 0]).is_err());
        assert!(decode_document(&[5, 0, 0, 0, 0]).is_ok());
        assert!(decode_document(&[5, 0, 0, 0, 1, 0]).is_err());
    }
}
