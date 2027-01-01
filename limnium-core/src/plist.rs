//! Minimal pure-Rust property-list reader (XML and binary `bplist00`).
//!
//! Used for display/metadata plists (iOS device backups in
//! `mobile_backup.rs`, Time Machine `Info.plist` /
//! `BackupHostInfo.plist` in `time_machine.rs`). No C dependencies and no
//! subprocesses. Untrusted plist bytes are bounded: input size, object
//! count, nesting depth, and per-value lengths are validated before
//! allocation.

use std::collections::BTreeMap;

/// Maximum input size accepted by [`parse_bytes`].
const MAX_PLIST_BYTES: usize = 16 << 20;
/// Maximum nesting depth of arrays/dicts.
const MAX_PLIST_DEPTH: usize = 64;
/// Maximum object decodes (guards shared-reference blowup in binary
/// plists).
const MAX_PLIST_OBJECTS: usize = 1_000_000;

/// A decoded property-list value.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Value {
    String(String),
    Bool(bool),
    Integer(i64),
    Real(f64),
    Date(String),
    /// Length in bytes of a `<data>` payload.
    Data(usize),
    Array(Vec<Value>),
    Dict(BTreeMap<String, Value>),
}

impl Value {
    #[must_use]
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn as_dict(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Dict(map) => Some(map),
            _ => None,
        }
    }
}

/// Parse a property list from raw file bytes: binary (`bplist…`) plists
/// are decoded by [`parse_binary`], everything else is treated as an XML
/// plist ([`parse`]).
///
/// # Errors
///
/// Returns a human-readable parse error for malformed or oversized
/// input.
pub(crate) fn parse_bytes(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > MAX_PLIST_BYTES {
        return Err(format!(
            "plist exceeds {MAX_PLIST_BYTES} bytes (got {})",
            bytes.len()
        ));
    }
    if bytes.starts_with(b"bplist") {
        return parse_binary(bytes);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "plist is not valid UTF-8".to_string())?;
    parse(text.trim_start_matches('\u{feff}').trim_start())
}

/// Parse an XML property list (`<plist version="1.0">…</plist>`).
///
/// # Errors
///
/// Returns a parse error for malformed XML or unsupported elements.
pub(crate) fn parse(text: &str) -> Result<Value, String> {
    let mut parser = Parser { text, pos: 0 };
    parser.skip_misc();
    let open = parser.open_tag()?;
    if open.name != "plist" {
        return Err(format!("expected <plist>, found <{}>", open.name));
    }
    if open.self_closing {
        return Err("empty <plist/>".to_string());
    }
    let value = parser.parse_value(0)?;
    parser.skip_misc();
    let close = parser.close_tag()?;
    if close != "plist" {
        return Err(format!("expected </plist>, found </{close}>"));
    }
    Ok(value)
}

struct OpenTag {
    name: String,
    self_closing: bool,
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_ascii_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn skip_misc(&mut self) {
        loop {
            self.skip_ws();
            if self.rest().starts_with("<?") {
                if let Some(end) = self.rest().find("?>") {
                    self.pos += end + 2;
                    continue;
                }
                self.pos = self.text.len();
                return;
            }
            if self.rest().starts_with("<!--") {
                if let Some(end) = self.rest().find("-->") {
                    self.pos += end + 3;
                    continue;
                }
                self.pos = self.text.len();
                return;
            }
            if self.rest().starts_with("<!") {
                let bytes = self.rest().as_bytes();
                let mut i = 2;
                let mut bracket = 0i32;
                while i < bytes.len() {
                    match bytes[i] {
                        b'[' => bracket += 1,
                        b']' => bracket -= 1,
                        b'>' if bracket <= 0 => {
                            i += 1;
                            break;
                        }
                        _ => {}
                    }
                    i += 1;
                }
                self.pos += i;
                continue;
            }
            break;
        }
    }

    fn open_tag(&mut self) -> Result<OpenTag, String> {
        self.skip_misc();
        if !self.rest().starts_with('<') {
            return Err("expected `<`".to_string());
        }
        let Some(end) = self.rest().find('>') else {
            return Err("unterminated tag".to_string());
        };
        let inner = self.rest().get(1..end).unwrap_or("");
        self.pos += end + 1;
        let trimmed = inner.trim_end();
        let (body, self_closing) = match trimmed.strip_suffix('/') {
            Some(stripped) => (stripped.trim_end(), true),
            None => (trimmed, false),
        };
        let name = body
            .split(|ch: char| ch.is_ascii_whitespace())
            .next()
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            return Err("empty tag name".to_string());
        }
        Ok(OpenTag { name, self_closing })
    }

    fn close_tag(&mut self) -> Result<String, String> {
        self.skip_misc();
        if !self.rest().starts_with("</") {
            return Err("expected closing tag".to_string());
        }
        let Some(end) = self.rest().find('>') else {
            return Err("unterminated closing tag".to_string());
        };
        let name = self.rest().get(2..end).unwrap_or("").trim().to_string();
        self.pos += end + 1;
        Ok(name)
    }

    fn read_text_until(&mut self, tag: &str) -> Result<String, String> {
        let closing = format!("</{tag}>");
        let Some(index) = self.rest().find(&closing) else {
            return Err(format!("unterminated <{tag}>"));
        };
        let raw = &self.rest()[..index];
        self.pos += index + closing.len();
        Ok(decode_entities(raw))
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_PLIST_DEPTH {
            return Err("plist nesting too deep".to_string());
        }
        let open = self.open_tag()?;
        match open.name.as_str() {
            "dict" => self.parse_dict(open.self_closing, depth),
            "array" => self.parse_array(open.self_closing, depth),
            "string" => self.parse_text_value(&open, "string", Value::String),
            "date" => self.parse_text_value(&open, "date", Value::Date),
            "integer" => {
                if open.self_closing {
                    Ok(Value::Integer(0))
                } else {
                    let text = self.read_text_until("integer")?;
                    Ok(Value::Integer(text.trim().parse::<i64>().unwrap_or(0)))
                }
            }
            "real" => {
                if open.self_closing {
                    Ok(Value::Real(0.0))
                } else {
                    let text = self.read_text_until("real")?;
                    Ok(Value::Real(text.trim().parse::<f64>().unwrap_or(0.0)))
                }
            }
            "data" => {
                if open.self_closing {
                    Ok(Value::Data(0))
                } else {
                    let text = self.read_text_until("data")?;
                    Ok(Value::Data(text.trim().len()))
                }
            }
            "true" => {
                if !open.self_closing {
                    let _ = self.read_text_until("true")?;
                }
                Ok(Value::Bool(true))
            }
            "false" => {
                if !open.self_closing {
                    let _ = self.read_text_until("false")?;
                }
                Ok(Value::Bool(false))
            }
            other => Err(format!("unsupported plist element <{other}>")),
        }
    }

    fn parse_text_value(
        &mut self,
        open: &OpenTag,
        tag: &str,
        wrap: fn(String) -> Value,
    ) -> Result<Value, String> {
        if open.self_closing {
            Ok(wrap(String::new()))
        } else {
            Ok(wrap(self.read_text_until(tag)?))
        }
    }

    fn parse_dict(&mut self, self_closing: bool, depth: usize) -> Result<Value, String> {
        let mut map = BTreeMap::new();
        if self_closing {
            return Ok(Value::Dict(map));
        }
        loop {
            self.skip_misc();
            if self.rest().starts_with("</") {
                let name = self.close_tag()?;
                if name != "dict" {
                    return Err(format!("expected </dict>, found </{name}>"));
                }
                return Ok(Value::Dict(map));
            }
            let open = self.open_tag()?;
            if open.name != "key" {
                return Err(format!("expected <key>, found <{}>", open.name));
            }
            let key = if open.self_closing {
                String::new()
            } else {
                self.read_text_until("key")?
            };
            let value = self.parse_value(depth + 1)?;
            map.insert(key, value);
        }
    }

    fn parse_array(&mut self, self_closing: bool, depth: usize) -> Result<Value, String> {
        let mut items = Vec::new();
        if self_closing {
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_misc();
            if self.rest().starts_with("</") {
                let name = self.close_tag()?;
                if name != "array" {
                    return Err(format!("expected </array>, found </{name}>"));
                }
                return Ok(Value::Array(items));
            }
            items.push(self.parse_value(depth + 1)?);
        }
    }
}

fn decode_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let after = &rest[index..];
        let Some(end) = after.find(';') else {
            out.push_str(after);
            return out;
        };
        let entity = &after[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            text if text.starts_with("#x") || text.starts_with("#X") => {
                u32::from_str_radix(&text[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            text if text.starts_with('#') => text[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match decoded {
            Some(ch) => out.push(ch),
            None => out.push_str(&after[..=end]),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// Binary property list (bplist00)
// ---------------------------------------------------------------------------

struct Binary<'a> {
    bytes: &'a [u8],
    object_ref_size: usize,
    num_objects: usize,
    offsets: Vec<usize>,
    budget: std::cell::Cell<usize>,
}

/// Parse a binary property list (`bplist00`).
///
/// # Errors
///
/// Returns a parse error for malformed trailers, out-of-range object
/// references/offsets, unsupported markers, or inputs exceeding the
/// object/depth limits.
pub(crate) fn parse_binary(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > MAX_PLIST_BYTES {
        return Err(format!(
            "plist exceeds {MAX_PLIST_BYTES} bytes (got {})",
            bytes.len()
        ));
    }
    if bytes.len() < 8 + 32 || !bytes.starts_with(b"bplist") {
        return Err("not a binary plist".to_string());
    }
    let trailer = &bytes[bytes.len() - 32..];
    let offset_int_size = usize::from(trailer[6]);
    let object_ref_size = usize::from(trailer[7]);
    let num_objects = read_be_u64(&trailer[8..16]);
    let top_object = read_be_u64(&trailer[16..24]);
    let offset_table_offset = read_be_u64(&trailer[24..32]);
    if !(1..=8).contains(&offset_int_size) || !(1..=8).contains(&object_ref_size) {
        return Err(format!(
            "unsupported binary plist integer sizes ({offset_int_size}/{object_ref_size})"
        ));
    }
    let table_start = usize::try_from(offset_table_offset)
        .map_err(|_| "binary plist offset table out of range".to_string())?;
    let count = usize::try_from(num_objects)
        .map_err(|_| "binary plist object count out of range".to_string())?;
    if count == 0 || count > MAX_PLIST_OBJECTS {
        return Err(format!("binary plist object count {count} out of range"));
    }
    let table_len = count
        .checked_mul(offset_int_size)
        .ok_or_else(|| "binary plist offset table size overflow".to_string())?;
    let table_end = table_start
        .checked_add(table_len)
        .ok_or_else(|| "binary plist offset table overflow".to_string())?;
    if table_start < 8 || table_end > bytes.len() - 32 {
        return Err("binary plist offset table outside input".to_string());
    }
    let mut offsets = Vec::with_capacity(count);
    for index in 0..count {
        let start = table_start + index * offset_int_size;
        let offset = read_be_uint(&bytes[start..start + offset_int_size]);
        let offset = usize::try_from(offset)
            .map_err(|_| "binary plist object offset out of range".to_string())?;
        if offset < 8 || offset >= table_start {
            return Err("binary plist object offset outside object area".to_string());
        }
        offsets.push(offset);
    }
    let top = usize::try_from(top_object)
        .map_err(|_| "binary plist top object out of range".to_string())?;
    if top >= count {
        return Err("binary plist top object index out of range".to_string());
    }
    let binary = Binary {
        bytes,
        object_ref_size,
        num_objects: count,
        offsets,
        budget: std::cell::Cell::new(MAX_PLIST_OBJECTS),
    };
    binary.object(top, 0)
}

impl Binary<'_> {
    #[allow(clippy::too_many_lines)]
    fn object(&self, index: usize, depth: usize) -> Result<Value, String> {
        if depth > MAX_PLIST_DEPTH {
            return Err("binary plist nesting too deep".to_string());
        }
        let remaining = self.budget.get();
        if remaining == 0 {
            return Err("binary plist object limit exceeded".to_string());
        }
        self.budget.set(remaining - 1);
        if index >= self.num_objects {
            return Err("binary plist object reference out of range".to_string());
        }
        let offset = self.offsets[index];
        let marker = *self
            .bytes
            .get(offset)
            .ok_or_else(|| "binary plist object marker out of range".to_string())?;
        let kind = marker >> 4;
        let info = marker & 0x0F;
        let body = offset + 1;
        match kind {
            0x0 => match info {
                0x8 => Ok(Value::Bool(false)),
                0x9 => Ok(Value::Bool(true)),
                // null/fill placeholders decode as an empty string.
                _ => Ok(Value::String(String::new())),
            },
            0x1 => {
                let len = 1usize
                    .checked_shl(u32::from(info))
                    .filter(|size| *size <= 8)
                    .ok_or_else(|| "invalid binary plist integer size".to_string())?;
                let raw = self.slice(body, len)?;
                let mut value = 0i64;
                for byte in raw {
                    value = (value << 8) | i64::from(*byte);
                }
                // Sign-extend negative values.
                let bits = len * 8;
                if bits < 64 && (value & (1i64 << (bits - 1))) != 0 {
                    value |= !0i64 << bits;
                }
                Ok(Value::Integer(value))
            }
            0x2 => {
                let len = 1usize
                    .checked_shl(u32::from(info))
                    .filter(|size| *size == 4 || *size == 8)
                    .ok_or_else(|| "invalid binary plist real size".to_string())?;
                let raw = self.slice(body, len)?;
                if len == 4 {
                    let bytes: [u8; 4] = raw.try_into().map_err(|_| "bad real")?;
                    Ok(Value::Real(f64::from(f32::from_be_bytes(bytes))))
                } else {
                    let bytes: [u8; 8] = raw.try_into().map_err(|_| "bad real")?;
                    Ok(Value::Real(f64::from_be_bytes(bytes)))
                }
            }
            0x3 => {
                if info != 3 {
                    return Err("unsupported binary plist date size".to_string());
                }
                let raw = self.slice(body, 8)?;
                let bytes: [u8; 8] = raw.try_into().map_err(|_| "bad date")?;
                let seconds = f64::from_be_bytes(bytes);
                Ok(Value::Date(format_bplist_date(seconds)))
            }
            0x4 => {
                let len = self.length(body, info)?;
                Ok(Value::Data(len))
            }
            0x5 => {
                let len = self.length(body, info)?;
                let raw = self.slice_after_count(body, info, len)?;
                let text: String = raw
                    .iter()
                    .map(|byte| char::from(if *byte < 0x80 { *byte } else { b'?' }))
                    .collect();
                Ok(Value::String(text))
            }
            0x6 => {
                let len = self.length(body, info)?;
                let raw = self.slice_after_count(body, info, len)?;
                if len % 2 != 0 {
                    return Err("binary plist UTF-16 string has odd length".to_string());
                }
                let mut units = Vec::with_capacity(len / 2);
                for pair in raw.as_chunks::<2>().0 {
                    units.push(u16::from_be_bytes([pair[0], pair[1]]));
                }
                Ok(Value::String(String::from_utf16_lossy(&units)))
            }
            0x8 => {
                let len = info as usize + 1;
                let raw = self.slice(body, len)?;
                let mut value = 0i64;
                for byte in raw {
                    value = (value << 8) | i64::from(*byte);
                }
                Ok(Value::Integer(value))
            }
            0xA | 0xC => {
                let count = self.length(body, info)?;
                let data_start = self.advance(body, info)?;
                let mut items = Vec::with_capacity(count.min(1024));
                for item in 0..count {
                    let ref_start = data_start + item * self.object_ref_size;
                    let ref_bytes = self.slice(ref_start, self.object_ref_size)?;
                    let ref_index = usize::try_from(read_be_uint(ref_bytes))
                        .map_err(|_| "binary plist reference out of range".to_string())?;
                    items.push(self.object(ref_index, depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            0xD => {
                let count = self.length(body, info)?;
                let data_start = self.advance(body, info)?;
                let refs_len = count
                    .checked_mul(self.object_ref_size)
                    .and_then(|size| size.checked_mul(2))
                    .ok_or_else(|| "binary plist dict size overflow".to_string())?;
                if data_start + refs_len > self.bytes.len() {
                    return Err("binary plist dict out of range".to_string());
                }
                let mut map = BTreeMap::new();
                for item in 0..count {
                    let key_ref_start = data_start + item * self.object_ref_size;
                    let value_ref_start = data_start + (count + item) * self.object_ref_size;
                    let key_ref_bytes = self.slice(key_ref_start, self.object_ref_size)?;
                    let value_ref_bytes = self.slice(value_ref_start, self.object_ref_size)?;
                    let key_ref = usize::try_from(read_be_uint(key_ref_bytes))
                        .map_err(|_| "binary plist key reference out of range".to_string())?;
                    let value_ref = usize::try_from(read_be_uint(value_ref_bytes))
                        .map_err(|_| "binary plist value reference out of range".to_string())?;
                    let key = match self.object(key_ref, depth + 1)? {
                        Value::String(text) => text,
                        other => format!("{other:?}"),
                    };
                    let value = self.object(value_ref, depth + 1)?;
                    map.insert(key, value);
                }
                Ok(Value::Dict(map))
            }
            other => Err(format!("unsupported binary plist object kind 0x{other:x}")),
        }
    }

    fn length(&self, body: usize, info: u8) -> Result<usize, String> {
        if info != 0x0F {
            return Ok(usize::from(info));
        }
        let marker = *self
            .bytes
            .get(body)
            .ok_or_else(|| "binary plist length marker out of range".to_string())?;
        if marker >> 4 != 0x1 {
            return Err("binary plist extended length is not an integer".to_string());
        }
        let len_bytes = 1usize
            .checked_shl(u32::from(marker & 0x0F))
            .filter(|size| *size <= 8)
            .ok_or_else(|| "binary plist extended length size invalid".to_string())?;
        let raw = self.slice(body + 1, len_bytes)?;
        let value = read_be_uint(raw);
        usize::try_from(value).map_err(|_| "binary plist length out of range".to_string())
    }

    fn advance(&self, body: usize, info: u8) -> Result<usize, String> {
        if info != 0x0F {
            return Ok(body);
        }
        let marker = *self
            .bytes
            .get(body)
            .ok_or_else(|| "binary plist length marker out of range".to_string())?;
        let len_bytes = 1usize
            .checked_shl(u32::from(marker & 0x0F))
            .filter(|size| *size <= 8)
            .ok_or_else(|| "binary plist extended length size invalid".to_string())?;
        body.checked_add(1)
            .and_then(|start| start.checked_add(len_bytes))
            .ok_or_else(|| "binary plist length overflow".to_string())
    }

    fn slice_after_count(&self, body: usize, info: u8, len: usize) -> Result<&[u8], String> {
        let start = self.advance(body, info)?;
        self.slice(start, len)
    }

    fn slice(&self, start: usize, len: usize) -> Result<&[u8], String> {
        let end = start
            .checked_add(len)
            .ok_or_else(|| "binary plist slice overflow".to_string())?;
        if end > self.bytes.len() {
            return Err("binary plist slice out of range".to_string());
        }
        Ok(&self.bytes[start..end])
    }
}

fn read_be_u64(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for byte in bytes.iter().take(8) {
        value = (value << 8) | u64::from(*byte);
    }
    value
}

fn read_be_uint(bytes: &[u8]) -> u64 {
    read_be_u64(bytes)
}

/// Convert a binary plist date (seconds since 2001-01-01 UTC) to
/// `YYYY-MM-DDTHH:MM:SSZ`; non-finite or out-of-range dates fall back to
/// the epoch.
fn format_bplist_date(seconds: f64) -> String {
    if !seconds.is_finite() {
        return "1970-01-01T00:00:00Z".to_string();
    }
    let unix = (seconds + 978_307_200.0).trunc();
    let clamped = unix.clamp(0.0, 253_402_300_799.0);
    let secs = clamped as i64;
    let days = secs.div_euclid(86_400);
    let second_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = second_of_day / 3600;
    let minute = (second_of_day % 3600) / 60;
    let second = second_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_binary_plist_dictionaries() {
        // bplist00 with {"Name": "Limnium", "Count": 2}.
        // Object 0: dict with 2 entries (key refs 1, 2; value refs 3, 4).
        let objects: Vec<Vec<u8>> = vec![
            vec![0xD2, 1, 2, 3, 4],
            [&[0x54][..], b"Name"].concat(),
            [&[0x55][..], b"Count"].concat(),
            [&[0x57][..], b"Limnium"].concat(),
            vec![0x11, 0x00, 0x02], // 2-byte integer 2
        ];
        let mut bytes = b"bplist00".to_vec();
        let mut offsets = Vec::new();
        for object in &objects {
            offsets.push(u8::try_from(bytes.len()).expect("offset"));
            bytes.extend_from_slice(object);
        }
        let table = bytes.len();
        bytes.extend_from_slice(&offsets);
        bytes.extend_from_slice(&[0u8; 6]);
        bytes.push(1); // offset size
        bytes.push(1); // ref size
        bytes.extend_from_slice(&(objects.len() as u64).to_be_bytes());
        bytes.extend_from_slice(&0u64.to_be_bytes());
        bytes.extend_from_slice(&(table as u64).to_be_bytes());
        let value = parse_bytes(&bytes).expect("binary plist");
        let dict = value.as_dict().expect("dict");
        assert_eq!(dict.get("Name").and_then(Value::as_str), Some("Limnium"));
        assert_eq!(dict.get("Count"), Some(&Value::Integer(2)));
        // Truncated binary plists are rejected, never panic.
        assert!(parse_bytes(b"bplist00").is_err());
        assert!(parse_bytes(&bytes[..bytes.len() - 10]).is_err());
    }

    #[test]
    fn xml_plists_parse_nested_values() {
        let xml = r#"<plist version="1.0"><dict>
<key>Flag</key><true/>
<key>Nested</key><array><integer>1</integer><string>two</string></array>
<key>Blob</key><data>AAAA</data>
</dict></plist>"#;
        let value = parse(xml).expect("xml");
        let dict = value.as_dict().expect("dict");
        assert_eq!(dict.get("Flag").and_then(Value::as_bool), Some(true));
        assert_eq!(dict.get("Blob"), Some(&Value::Data(4)));
        assert!(matches!(dict.get("Nested"), Some(Value::Array(items)) if items.len() == 2));
        assert!(parse("<dict><key>A</key>").is_err());
    }
}
