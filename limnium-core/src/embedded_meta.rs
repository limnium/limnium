//! Embedded document date extraction for recovery forensics (#337).
//!
//! Pure-Rust, dependency-free (beyond the workspace's existing pure-Rust
//! deflate reader) extraction of created/modified timestamps from the
//! formats most common in recovered document and photo corpora:
//!
//! * PDF (`Info` dictionary `/CreationDate` `/ModDate` and XMP dates),
//! * OOXML (`docProps/core.xml`) and ODF (`meta.xml`) inside ZIP
//!   archives (stored or deflate entries; a minimal central-directory
//!   reader),
//! * JPEG/TIFF/PNG/WebP EXIF (`DateTimeOriginal`, `DateTimeDigitized`,
//!   `DateTime` plus offset tags),
//! * ISOBMFF (`mvhd` creation/modification time for MP4/MOV/HEIC).
//!
//! Nothing is invented: a missing or unparsable date stays `None`. The
//! caller attaches honest source labels (`exif:DateTimeOriginal`,
//! `pdf:Info/CreationDate`, …). No subprocesses, no network, no new
//! dependencies.

use std::io::Read as _;

use serde::{Deserialize, Serialize};

/// Default per-file byte cap for embedded metadata extraction (16 MiB).
pub const EMBEDDED_META_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Default total file cap for one reconstruct run.
pub const EMBEDDED_META_MAX_FILES: usize = 2_048;
/// Cap for a single decompressed ZIP metadata entry (1 MiB).
pub const EMBEDDED_META_MAX_ZIP_ENTRY_BYTES: usize = 1024 * 1024;

/// QuickTime/ISOBMFF Mac epoch (1904-01-01) to Unix epoch offset in seconds.
const MAC_EPOCH_OFFSET: u64 = 2_082_844_800;

/// Embedded created/modified dates extracted from one file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedDates {
    /// Detected container format (`pdf`, `ooxml`, `odf`, `jpeg`, `tiff`,
    /// `png`, `webp`, `isobmff`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Earliest creation-like embedded timestamp (unix ms, UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_ms: Option<u64>,
    /// Source label for `created_ms` (e.g. `exif:DateTimeOriginal`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_source: Option<String>,
    /// Latest modification-like embedded timestamp (unix ms, UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_ms: Option<u64>,
    /// Source label for `modified_ms` (e.g. `pdf:Info/ModDate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_source: Option<String>,
}

impl EmbeddedDates {
    /// True when at least one embedded date was found.
    #[must_use]
    pub fn has_dates(&self) -> bool {
        self.created_ms.is_some() || self.modified_ms.is_some()
    }

    fn set_created(&mut self, ms: u64, source: &str) {
        match self.created_ms {
            Some(existing) if existing <= ms => {}
            _ => {
                self.created_ms = Some(ms);
                self.created_source = Some(source.to_string());
            }
        }
    }

    fn set_modified(&mut self, ms: u64, source: &str) {
        match self.modified_ms {
            Some(existing) if existing >= ms => {}
            _ => {
                self.modified_ms = Some(ms);
                self.modified_source = Some(source.to_string());
            }
        }
    }

    fn merge(&mut self, other: Self) {
        if self.format.is_none() {
            self.format = other.format;
        }
        if let (Some(ms), Some(source)) = (other.created_ms, other.created_source) {
            self.set_created(ms, &source);
        }
        if let (Some(ms), Some(source)) = (other.modified_ms, other.modified_source) {
            self.set_modified(ms, &source);
        }
    }
}

/// True when `path`'s extension and `size` make it a candidate for
/// embedded metadata extraction. Unknown extensions and oversized files
/// are skipped honestly (never read).
#[must_use]
pub fn metadata_candidate(path: &str, size: u64, max_file_bytes: u64) -> bool {
    if size == 0 || size > max_file_bytes {
        return false;
    }
    let Some((_, extension)) = path.rsplit_once('.') else {
        return false;
    };
    matches!(
        extension.to_ascii_lowercase().as_str(),
        "pdf"
            | "docx"
            | "xlsx"
            | "pptx"
            | "docm"
            | "xlsm"
            | "pptm"
            | "odt"
            | "ods"
            | "odp"
            | "jpg"
            | "jpeg"
            | "jpe"
            | "tif"
            | "tiff"
            | "png"
            | "webp"
            | "heic"
            | "heif"
            | "avif"
            | "mp4"
            | "m4v"
            | "mov"
            | "3gp"
            | "3g2"
            | "m4a"
    )
}

/// Extract embedded dates from `bytes` by content sniffing (the extension
/// only gates whether the caller reads the file; detection is by magic).
#[must_use]
pub fn extract_embedded_dates(bytes: &[u8]) -> EmbeddedDates {
    let mut out = EmbeddedDates::default();
    if bytes.len() < 4 {
        return out;
    }
    if bytes.starts_with(b"%PDF-") {
        out.merge(parse_pdf(bytes));
    } else if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        out.merge(parse_zip_dates(bytes));
    } else if bytes.starts_with(&[0xFF, 0xD8]) {
        out.merge(parse_jpeg(bytes));
    } else if bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*") {
        out.merge(parse_tiff_dates(bytes));
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        out.merge(parse_png(bytes));
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        out.merge(parse_webp(bytes));
    } else if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        out.merge(parse_isobmff(bytes));
    }
    out
}

// ---------------------------------------------------------------------------
// Date parsing
// ---------------------------------------------------------------------------

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let month = i64::from(month);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(year: i64, month: u32) -> u32 {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn utc_ms(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    offset_secs: i64,
) -> Option<u64> {
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let local = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?;
    let utc = local.checked_sub(offset_secs)?;
    if utc < 0 {
        return None;
    }
    u64::try_from(utc).ok()?.checked_mul(1_000)
}

fn parse_offset_text(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.is_empty() || text.eq_ignore_ascii_case("z") {
        return Some(0);
    }
    let bytes = text.as_bytes();
    let sign = match bytes[0] {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => return None,
    };
    let rest = &text[1..];
    let digits: String = rest.chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 2 {
        return None;
    }
    let hours: i64 = digits[0..2].parse().ok()?;
    let minutes: i64 = if digits.len() >= 4 {
        digits[2..4].parse().ok()?
    } else {
        0
    };
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some(sign * (hours * 3_600 + minutes * 60))
}

/// Parse an EXIF `YYYY:MM:DD HH:MM:SS` timestamp with an optional offset
/// string (`+05:30`, `-0800`, `Z`). Missing offsets are treated as UTC
/// and labelled by the caller (never silently shifted).
fn parse_exif_datetime(text: &str, offset: Option<&str>) -> Option<u64> {
    let trimmed = text.trim_matches(|ch: char| ch == '\0' || ch.is_ascii_whitespace());
    // Normalize separators and keep only digits so `YYYY:MM:DD HH:MM:SS`
    // and `YYYY-MM-DDTHH:MM:SS` both parse deterministically.
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 8 {
        return None;
    }
    let year: i64 = digits[0..4].parse().ok()?;
    let month: u32 = digits[4..6].parse().ok()?;
    let day: u32 = digits[6..8].parse().ok()?;
    let hour: u32 = digits.get(8..10).and_then(|s| s.parse().ok()).unwrap_or(0);
    let minute: u32 = digits.get(10..12).and_then(|s| s.parse().ok()).unwrap_or(0);
    let second: u32 = digits.get(12..14).and_then(|s| s.parse().ok()).unwrap_or(0);
    let offset_secs = offset.and_then(parse_offset_text).unwrap_or(0);
    utc_ms(year, month, day, hour, minute, second, offset_secs)
}

/// Parse ISO 8601 / W3CDTF (`2022-06-01T12:00:00Z`, with optional
/// fractional seconds and `±HH:MM` offset). Missing offsets are UTC.
fn parse_iso_datetime(text: &str) -> Option<u64> {
    let trimmed = text.trim().trim_matches(|ch: char| ch == '\'' || ch == '"');
    if trimmed.len() < 10 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let year: i64 = trimmed[0..4].parse().ok()?;
    let (month, day, rest) = if bytes.get(4) == Some(&b'-') {
        let month: u32 = trimmed.get(5..7)?.parse().ok()?;
        let day: u32 = trimmed.get(8..10)?.parse().ok()?;
        (month, day, trimmed.get(10..).unwrap_or(""))
    } else if bytes.get(4) == Some(&b':') {
        // EXIF-like compact fallback is handled elsewhere.
        return None;
    } else {
        return None;
    };
    let rest = rest.trim();
    let rest = rest
        .strip_prefix('T')
        .or_else(|| rest.strip_prefix(' '))
        .unwrap_or(rest);
    let mut time_part = rest;
    let mut offset_secs = 0i64;
    if let Some(pos) = rest.rfind(['Z', 'z']) {
        if pos + 1 == rest.len() {
            time_part = &rest[..pos];
            offset_secs = 0;
        }
    } else if let Some(pos) = rest.rfind(['+', '-']) {
        if pos >= 8 {
            time_part = &rest[..pos];
            offset_secs = parse_offset_text(&rest[pos..])?;
        }
    }
    if let Some(dot) = time_part.find('.') {
        time_part = &time_part[..dot];
    }
    let fields: Vec<&str> = time_part.split(':').collect();
    let hour: u32 = fields
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let minute: u32 = fields
        .get(1)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let second: u32 = fields
        .get(2)
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    utc_ms(year, month, day, hour, minute, second, offset_secs)
}

/// Parse a PDF date literal (`D:YYYYMMDDHHmmSSOHH'mm'`).
fn parse_pdf_date(text: &str) -> Option<u64> {
    let trimmed = text
        .trim()
        .trim_matches(|ch: char| ch == '\0' || ch.is_ascii_whitespace());
    let trimmed = trimmed.strip_prefix("D:").unwrap_or(trimmed);
    if trimmed.len() < 4 {
        return None;
    }
    let digits_end = trimmed
        .char_indices()
        .find(|(_, ch)| !ch.is_ascii_digit())
        .map_or(trimmed.len(), |(idx, _)| idx);
    let digits = &trimmed[..digits_end];
    let take = |start: usize, len: usize| -> Option<u32> {
        if digits.len() >= start + len {
            digits[start..start + len].parse().ok()
        } else {
            Some(0)
        }
    };
    let year: i64 = digits.get(0..4)?.parse().ok()?;
    let month = take(4, 2)?;
    let day = take(6, 2)?;
    let hour = take(8, 2)?;
    let minute = take(10, 2)?;
    let second = take(12, 2)?;
    if !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let tz = trimmed[digits_end..].trim();
    let offset_secs = if tz.is_empty() {
        0
    } else {
        parse_offset_text(tz)?
    };
    utc_ms(year, month, day, hour, minute, second, offset_secs)
}

// ---------------------------------------------------------------------------
// XML / XMP helpers
// ---------------------------------------------------------------------------

fn xml_element_or_attr(text: &str, name: &str) -> Option<String> {
    let attr_needle = format!("{name}=\"");
    if let Some(start) = text.find(&attr_needle) {
        let value_start = start + attr_needle.len();
        if let Some(end) = text[value_start..].find('"') {
            return Some(text[value_start..value_start + end].trim().to_string());
        }
    }
    let open = format!("<{name}");
    let close = format!("</{name}>");
    if let Some(start) = text.find(&open) {
        let after = start + open.len();
        let tag_end = text[after..].find('>')? + after;
        let value_start = tag_end + 1;
        let value_end = text[value_start..].find(&close)? + value_start;
        return Some(text[value_start..value_end].trim().to_string());
    }
    None
}

fn parse_xmp(text: &str) -> EmbeddedDates {
    let mut out = EmbeddedDates::default();
    for (tag, kind) in [
        ("xmp:CreateDate", 0u8),
        ("exif:DateTimeOriginal", 0u8),
        ("photoshop:DateCreated", 0u8),
        ("xmp:ModifyDate", 1u8),
        ("xmp:MetadataDate", 1u8),
        ("photoshop:DateModified", 1u8),
    ] {
        if let Some(value) = xml_element_or_attr(text, tag) {
            let Some(ms) = parse_iso_datetime(&value) else {
                continue;
            };
            let source = if tag.starts_with("xmp:") {
                tag.to_string()
            } else {
                format!("xmp:{tag}")
            };
            match kind {
                0 => out.set_created(ms, &source),
                _ => out.set_modified(ms, &source),
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// PDF
// ---------------------------------------------------------------------------

fn pdf_literal_string(bytes: &[u8], mut pos: usize) -> Option<String> {
    if bytes.get(pos) != Some(&b'(') {
        return None;
    }
    pos += 1;
    let mut depth = 1usize;
    let mut out = Vec::new();
    while pos < bytes.len() {
        let byte = bytes[pos];
        pos += 1;
        match byte {
            b'\\' if pos < bytes.len() => {
                let escaped = bytes[pos];
                pos += 1;
                match escaped {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    other => out.push(other),
                }
            }
            b'(' => {
                depth += 1;
                out.push(byte);
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                out.push(byte);
            }
            other => out.push(other),
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn pdf_hex_string(bytes: &[u8], pos: usize) -> Option<String> {
    if bytes.get(pos) != Some(&b'<') {
        return None;
    }
    let end = bytes[pos + 1..].iter().position(|byte| *byte == b'>')? + pos + 1;
    let digits: Vec<u8> = bytes[pos + 1..end]
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let mut out = Vec::with_capacity(digits.len() / 2);
    let mut index = 0;
    while index + 1 < digits.len() {
        let high = (digits[index] as char).to_digit(16)?;
        let low = (digits[index + 1] as char).to_digit(16)?;
        out.push(((high << 4) | low) as u8);
        index += 2;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn pdf_value_after(bytes: &[u8], needle: &[u8]) -> Option<String> {
    let mut search = 0usize;
    while let Some(rel) = bytes[search..]
        .windows(needle.len())
        .position(|w| w == needle)
    {
        let mut pos = search + rel + needle.len();
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if bytes.get(pos) == Some(&b'(') {
            return pdf_literal_string(bytes, pos);
        }
        if bytes.get(pos) == Some(&b'<') {
            return pdf_hex_string(bytes, pos);
        }
        search = pos.max(search + 1);
    }
    None
}

fn parse_pdf(bytes: &[u8]) -> EmbeddedDates {
    let mut out = EmbeddedDates {
        format: Some("pdf".to_string()),
        ..EmbeddedDates::default()
    };
    if let Some(value) = pdf_value_after(bytes, b"/CreationDate") {
        if let Some(ms) = parse_pdf_date(&value) {
            out.set_created(ms, "pdf:Info/CreationDate");
        }
    }
    if let Some(value) = pdf_value_after(bytes, b"/ModDate") {
        if let Some(ms) = parse_pdf_date(&value) {
            out.set_modified(ms, "pdf:Info/ModDate");
        }
    }
    let text = String::from_utf8_lossy(bytes);
    out.merge(parse_xmp(&text));
    out
}

// ---------------------------------------------------------------------------
// ZIP (OOXML / ODF)
// ---------------------------------------------------------------------------

fn find_eocd(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 22 {
        return None;
    }
    let minimum = bytes.len().saturating_sub(65_557);
    let mut pos = bytes.len() - 22;
    loop {
        if bytes[pos..pos + 4] == *b"PK\x05\x06" {
            return Some(pos);
        }
        if pos == minimum {
            return None;
        }
        pos -= 1;
    }
}

fn read_zip_metadata_entry(bytes: &[u8], wanted: &[&str]) -> Option<(String, Vec<u8>)> {
    let eocd = find_eocd(bytes)?;
    if eocd + 22 > bytes.len() {
        return None;
    }
    let entry_count = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let central_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;
    if entry_count == 0 || entry_count > 20_000 || central_offset >= bytes.len() {
        return None;
    }
    let mut pos = central_offset;
    for _ in 0..entry_count {
        if pos + 46 > bytes.len() || bytes[pos..pos + 4] != *b"PK\x01\x02" {
            return None;
        }
        let method = u16::from_le_bytes([bytes[pos + 10], bytes[pos + 11]]);
        let compressed_size = u32::from_le_bytes([
            bytes[pos + 20],
            bytes[pos + 21],
            bytes[pos + 22],
            bytes[pos + 23],
        ]) as usize;
        let uncompressed_size = u32::from_le_bytes([
            bytes[pos + 24],
            bytes[pos + 25],
            bytes[pos + 26],
            bytes[pos + 27],
        ]) as usize;
        let name_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[pos + 30], bytes[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[pos + 32], bytes[pos + 33]]) as usize;
        let local_offset = u32::from_le_bytes([
            bytes[pos + 42],
            bytes[pos + 43],
            bytes[pos + 44],
            bytes[pos + 45],
        ]) as usize;
        let name_start = pos + 46;
        let name_end = name_start.checked_add(name_len)?;
        if name_end > bytes.len() {
            return None;
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
        if wanted.contains(&name.as_str())
            && compressed_size != u32::MAX as usize
            && uncompressed_size <= EMBEDDED_META_MAX_ZIP_ENTRY_BYTES
        {
            if local_offset + 30 > bytes.len()
                || bytes[local_offset..local_offset + 4] != *b"PK\x03\x04"
            {
                return None;
            }
            let local_name_len =
                u16::from_le_bytes([bytes[local_offset + 26], bytes[local_offset + 27]]) as usize;
            let local_extra_len =
                u16::from_le_bytes([bytes[local_offset + 28], bytes[local_offset + 29]]) as usize;
            let data_start = local_offset
                .checked_add(30)?
                .checked_add(local_name_len)?
                .checked_add(local_extra_len)?;
            let data_end = data_start.checked_add(compressed_size)?;
            if data_end > bytes.len() {
                return None;
            }
            let compressed = &bytes[data_start..data_end];
            let data = match method {
                0 => compressed.to_vec(),
                8 => {
                    let mut out = Vec::new();
                    let decoder = flate2::read::DeflateDecoder::new(compressed);
                    if decoder
                        .take((EMBEDDED_META_MAX_ZIP_ENTRY_BYTES + 1) as u64)
                        .read_to_end(&mut out)
                        .is_err()
                    {
                        return None;
                    }
                    if out.len() > EMBEDDED_META_MAX_ZIP_ENTRY_BYTES {
                        return None;
                    }
                    out
                }
                _ => return None,
            };
            return Some((name, data));
        }
        pos = name_end.checked_add(extra_len)?.checked_add(comment_len)?;
    }
    None
}

fn parse_zip_dates(bytes: &[u8]) -> EmbeddedDates {
    let Some((name, data)) = read_zip_metadata_entry(bytes, &["docProps/core.xml", "meta.xml"])
    else {
        return EmbeddedDates::default();
    };
    let text = String::from_utf8_lossy(&data);
    let mut out = EmbeddedDates::default();
    if name == "docProps/core.xml" {
        out.format = Some("ooxml".to_string());
        if let Some(value) = xml_element_or_attr(&text, "dcterms:created") {
            if let Some(ms) = parse_iso_datetime(&value) {
                out.set_created(ms, "ooxml:dcterms:created");
            }
        }
        if let Some(value) = xml_element_or_attr(&text, "dcterms:modified") {
            if let Some(ms) = parse_iso_datetime(&value) {
                out.set_modified(ms, "ooxml:dcterms:modified");
            }
        }
    } else {
        out.format = Some("odf".to_string());
        if let Some(value) = xml_element_or_attr(&text, "meta:creation-date") {
            if let Some(ms) = parse_iso_datetime(&value) {
                out.set_created(ms, "odf:meta:creation-date");
            }
        }
        if let Some(value) = xml_element_or_attr(&text, "dc:date") {
            if let Some(ms) = parse_iso_datetime(&value) {
                out.set_modified(ms, "odf:dc:date");
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// TIFF / EXIF (and JPEG / PNG / WebP wrappers)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, bytes: &[u8], offset: usize) -> Option<u16> {
        let slice = bytes.get(offset..offset + 2)?;
        Some(match self {
            Self::Little => u16::from_le_bytes([slice[0], slice[1]]),
            Self::Big => u16::from_be_bytes([slice[0], slice[1]]),
        })
    }

    fn u32(self, bytes: &[u8], offset: usize) -> Option<u32> {
        let slice = bytes.get(offset..offset + 4)?;
        Some(match self {
            Self::Little => u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]),
            Self::Big => u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]),
        })
    }
}

fn tiff_ascii(bytes: &[u8], endian: Endian, entry_offset: usize) -> Option<String> {
    let count = endian.u32(bytes, entry_offset + 4)? as usize;
    if count > 1024 {
        return None;
    }
    let value = if count <= 4 {
        bytes.get(entry_offset + 8..entry_offset + 8 + count)?
    } else {
        let offset = endian.u32(bytes, entry_offset + 8)? as usize;
        bytes.get(offset..offset.checked_add(count)?)?
    };
    let trimmed = value.split(|byte| *byte == 0).next().unwrap_or(value);
    Some(String::from_utf8_lossy(trimmed).trim().to_string())
}

fn parse_tiff_ifd(bytes: &[u8], endian: Endian, offset: usize) -> Option<Vec<(u16, u8, usize)>> {
    if offset + 2 > bytes.len() {
        return None;
    }
    let count = endian.u16(bytes, offset)? as usize;
    if count > 1024 || offset + 2 + count * 12 > bytes.len() {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let entry = offset + 2 + index * 12;
        let tag = endian.u16(bytes, entry)?;
        let field_type = *bytes.get(entry + 2)?;
        entries.push((tag, field_type, entry));
    }
    Some(entries)
}

fn parse_tiff_dates(bytes: &[u8]) -> EmbeddedDates {
    let bytes = bytes.strip_prefix(b"Exif\0\0").unwrap_or(bytes);
    if bytes.len() < 8 {
        return EmbeddedDates::default();
    }
    let endian = match &bytes[0..2] {
        b"II" => Endian::Little,
        b"MM" => Endian::Big,
        _ => return EmbeddedDates::default(),
    };
    if endian.u16(bytes, 2) != Some(42) {
        return EmbeddedDates::default();
    }
    let Some(ifd0_offset) = endian.u32(bytes, 4).map(|value| value as usize) else {
        return EmbeddedDates::default();
    };
    let Some(ifd0) = parse_tiff_ifd(bytes, endian, ifd0_offset) else {
        return EmbeddedDates::default();
    };
    let mut exif_ifd_offset: Option<usize> = None;
    let mut date_time: Option<String> = None;
    let mut offset_time: Option<String> = None;
    for (tag, field_type, entry) in ifd0 {
        match tag {
            0x0132 if field_type == 2 => date_time = tiff_ascii(bytes, endian, entry),
            0x9010 if field_type == 2 => offset_time = tiff_ascii(bytes, endian, entry),
            0x8769 if field_type == 4 => {
                exif_ifd_offset = endian.u32(bytes, entry + 8).map(|value| value as usize);
            }
            _ => {}
        }
    }
    let mut out = EmbeddedDates {
        format: Some("tiff".to_string()),
        ..EmbeddedDates::default()
    };
    if let Some(ms) = date_time
        .as_deref()
        .and_then(|text| parse_exif_datetime(text, offset_time.as_deref()))
    {
        out.set_modified(ms, "exif:DateTime");
    }
    if let Some(exif_offset) = exif_ifd_offset {
        if let Some(exif_ifd) = parse_tiff_ifd(bytes, endian, exif_offset) {
            let mut original: Option<String> = None;
            let mut digitized: Option<String> = None;
            let mut offset_original: Option<String> = None;
            let mut offset_digitized: Option<String> = None;
            let mut offset_general: Option<String> = None;
            for (tag, field_type, entry) in exif_ifd {
                if field_type != 2 {
                    continue;
                }
                match tag {
                    0x9003 => original = tiff_ascii(bytes, endian, entry),
                    0x9004 => digitized = tiff_ascii(bytes, endian, entry),
                    0x9010 => offset_general = tiff_ascii(bytes, endian, entry),
                    0x9011 => offset_original = tiff_ascii(bytes, endian, entry),
                    0x9012 => offset_digitized = tiff_ascii(bytes, endian, entry),
                    _ => {}
                }
            }
            if offset_general.is_some() {
                offset_time = offset_general;
            }
            if let Some(ms) = original
                .as_deref()
                .and_then(|text| parse_exif_datetime(text, offset_original.as_deref()))
            {
                out.set_created(ms, "exif:DateTimeOriginal");
            } else if let Some(ms) = digitized
                .as_deref()
                .and_then(|text| parse_exif_datetime(text, offset_digitized.as_deref()))
            {
                out.set_created(ms, "exif:DateTimeDigitized");
            }
        }
    }
    if out.created_ms.is_none() {
        if let Some(ms) = date_time
            .as_deref()
            .and_then(|text| parse_exif_datetime(text, offset_time.as_deref()))
        {
            out.set_created(ms, "exif:DateTime");
        }
    }
    out
}

fn parse_jpeg(bytes: &[u8]) -> EmbeddedDates {
    let mut out = EmbeddedDates {
        format: Some("jpeg".to_string()),
        ..EmbeddedDates::default()
    };
    let mut pos = 2usize;
    while pos + 4 <= bytes.len() {
        if bytes[pos] != 0xFF {
            pos += 1;
            continue;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let marker = bytes[pos];
        pos += 1;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if pos + 2 > bytes.len() {
            break;
        }
        let length = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if length < 2 || pos + length > bytes.len() {
            break;
        }
        let data = &bytes[pos + 2..pos + length];
        if marker == 0xE1 {
            if let Some(exif) = data.strip_prefix(b"Exif\0\0") {
                out.merge(parse_tiff_dates(exif));
            } else if let Some(xmp) = data.strip_prefix(b"http://ns.adobe.com/xap/1.0/\0") {
                out.merge(parse_xmp(&String::from_utf8_lossy(xmp)));
            }
        }
        pos += length;
    }
    out
}

fn parse_png(bytes: &[u8]) -> EmbeddedDates {
    let mut out = EmbeddedDates {
        format: Some("png".to_string()),
        ..EmbeddedDates::default()
    };
    let mut pos = 8usize;
    while pos + 12 <= bytes.len() {
        let length =
            u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                as usize;
        let kind = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(length) else {
            break;
        };
        if data_end + 4 > bytes.len() {
            break;
        }
        let data = &bytes[data_start..data_end];
        match kind {
            b"eXIf" => out.merge(parse_tiff_dates(data)),
            b"tIME" if length == 7 => {
                let year = u16::from_be_bytes([data[0], data[1]]) as i64;
                let ms = utc_ms(
                    year,
                    u32::from(data[2]),
                    u32::from(data[3]),
                    u32::from(data[4]),
                    u32::from(data[5]),
                    u32::from(data[6]),
                    0,
                );
                if let Some(ms) = ms {
                    out.set_modified(ms, "png:tIME");
                }
            }
            b"tEXt" | b"iTXt" => {
                let text = String::from_utf8_lossy(data);
                if let Some((keyword, value)) = text.split_once('\0') {
                    if keyword == "Creation Time" || keyword == "XML:com.adobe.xmp" {
                        if keyword == "XML:com.adobe.xmp" {
                            out.merge(parse_xmp(value));
                        } else if let Some(ms) = parse_iso_datetime(value) {
                            out.set_created(ms, "png:tEXt/Creation Time");
                        }
                    }
                }
            }
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }
    out
}

fn parse_webp(bytes: &[u8]) -> EmbeddedDates {
    let mut out = EmbeddedDates {
        format: Some("webp".to_string()),
        ..EmbeddedDates::default()
    };
    let mut pos = 12usize;
    while pos + 8 <= bytes.len() {
        let fourcc = &bytes[pos..pos + 4];
        let length = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(length) else {
            break;
        };
        if data_end > bytes.len() {
            break;
        }
        let data = &bytes[data_start..data_end];
        match fourcc {
            b"EXIF" => out.merge(parse_tiff_dates(data)),
            b"XMP " => out.merge(parse_xmp(&String::from_utf8_lossy(data))),
            _ => {}
        }
        pos = data_end + (length & 1);
    }
    out
}

// ---------------------------------------------------------------------------
// ISOBMFF (MP4 / MOV / HEIC mvhd)
// ---------------------------------------------------------------------------

fn isobmff_boxes(bytes: &[u8], start: usize, end: usize) -> Vec<(usize, [u8; 4], usize, usize)> {
    let mut boxes = Vec::new();
    let mut pos = start;
    while pos + 8 <= end {
        let size32 =
            u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        let kind = [
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ];
        let (header, size) = if size32 == 1 {
            if pos + 16 > end {
                break;
            }
            let large = u64::from_be_bytes([
                bytes[pos + 8],
                bytes[pos + 9],
                bytes[pos + 10],
                bytes[pos + 11],
                bytes[pos + 12],
                bytes[pos + 13],
                bytes[pos + 14],
                bytes[pos + 15],
            ]);
            (16usize, usize::try_from(large).unwrap_or(usize::MAX))
        } else if size32 == 0 {
            (8usize, end - pos)
        } else {
            (8usize, size32 as usize)
        };
        if size < header || pos.checked_add(size).is_none_or(|next| next > end) {
            break;
        }
        boxes.push((pos, kind, pos + header, pos + size));
        pos += size;
    }
    boxes
}

fn parse_isobmff(bytes: &[u8]) -> EmbeddedDates {
    let mut out = EmbeddedDates {
        format: Some("isobmff".to_string()),
        ..EmbeddedDates::default()
    };
    for (_pos, kind, payload_start, payload_end) in isobmff_boxes(bytes, 0, bytes.len()) {
        if &kind != b"moov" {
            continue;
        }
        for (_child_pos, child_kind, child_start, child_end) in
            isobmff_boxes(bytes, payload_start, payload_end)
        {
            if &child_kind != b"mvhd" || child_start + 32 > child_end {
                continue;
            }
            let version = bytes[child_start];
            let (created_raw, modified_raw) = if version == 1 {
                if child_start + 20 > child_end {
                    continue;
                }
                let created = u64::from_be_bytes([
                    bytes[child_start + 4],
                    bytes[child_start + 5],
                    bytes[child_start + 6],
                    bytes[child_start + 7],
                    bytes[child_start + 8],
                    bytes[child_start + 9],
                    bytes[child_start + 10],
                    bytes[child_start + 11],
                ]);
                let modified = u64::from_be_bytes([
                    bytes[child_start + 12],
                    bytes[child_start + 13],
                    bytes[child_start + 14],
                    bytes[child_start + 15],
                    bytes[child_start + 16],
                    bytes[child_start + 17],
                    bytes[child_start + 18],
                    bytes[child_start + 19],
                ]);
                (created, modified)
            } else {
                let created = u32::from_be_bytes([
                    bytes[child_start + 4],
                    bytes[child_start + 5],
                    bytes[child_start + 6],
                    bytes[child_start + 7],
                ]) as u64;
                let modified = u32::from_be_bytes([
                    bytes[child_start + 8],
                    bytes[child_start + 9],
                    bytes[child_start + 10],
                    bytes[child_start + 11],
                ]) as u64;
                (created, modified)
            };
            // QuickTime/ISOBMFF epoch is 1904-01-01; unix epoch offset is
            // 2,082,844,800 seconds. Zero means "unset".
            if created_raw > MAC_EPOCH_OFFSET {
                if let Some(ms) = (created_raw - MAC_EPOCH_OFFSET).checked_mul(1_000) {
                    out.set_created(ms, "isobmff:mvhd/creation_time");
                }
            }
            if modified_raw > MAC_EPOCH_OFFSET {
                if let Some(ms) = (modified_raw - MAC_EPOCH_OFFSET).checked_mul(1_000) {
                    out.set_modified(ms, "isobmff:mvhd/modification_time");
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> u64 {
        utc_ms(year, month, day, hour, minute, second, 0).expect("valid timestamp")
    }

    fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&[20, 0]); // version needed
            out.extend_from_slice(&[0, 0]); // flags
            out.extend_from_slice(&[0, 0]); // method: stored
            out.extend_from_slice(&[0, 0]); // time
            out.extend_from_slice(&[0, 0]); // date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc (not checked)
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&[20, 0]); // version made by
            central.extend_from_slice(&[20, 0]); // version needed
            central.extend_from_slice(&[0, 0]); // flags
            central.extend_from_slice(&[0, 0]); // method: stored
            central.extend_from_slice(&[0, 0]); // time
            central.extend_from_slice(&[0, 0]); // date
            central.extend_from_slice(&0u32.to_le_bytes()); // crc
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let central_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&central_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn parses_date_formats_and_offsets() {
        let expected = ts(2022, 6, 1, 12, 0, 0);
        assert_eq!(
            parse_exif_datetime("2022:06:01 12:00:00", None),
            Some(expected)
        );
        assert_eq!(
            parse_exif_datetime("2022:06:01 17:30:00", Some("+05:30")),
            Some(expected)
        );
        assert_eq!(parse_iso_datetime("2022-06-01T12:00:00Z"), Some(expected));
        assert_eq!(
            parse_iso_datetime("2022-06-01T12:00:00.123+00:00"),
            Some(expected)
        );
        assert_eq!(
            parse_iso_datetime("2022-06-01"),
            Some(ts(2022, 6, 1, 0, 0, 0))
        );
        assert_eq!(parse_pdf_date("D:20220601120000Z"), Some(expected));
        assert_eq!(parse_pdf_date("D:20220601173000+05'30'"), Some(expected));
        assert_eq!(parse_iso_datetime("not a date"), None);
        assert_eq!(parse_exif_datetime("2022:02:30 12:00:00", None), None);
    }

    #[test]
    fn extracts_pdf_info_and_xmp_dates() {
        let pdf = b"%PDF-1.4\n1 0 obj\n<< /CreationDate (D:20220601120000Z) /ModDate (D:20220602130000+02'00') >>\nendobj\n";
        let dates = extract_embedded_dates(pdf);
        assert_eq!(dates.format.as_deref(), Some("pdf"));
        assert_eq!(dates.created_ms, Some(ts(2022, 6, 1, 12, 0, 0)));
        assert_eq!(
            dates.created_source.as_deref(),
            Some("pdf:Info/CreationDate")
        );
        assert_eq!(dates.modified_ms, Some(ts(2022, 6, 2, 11, 0, 0)));
        assert_eq!(dates.modified_source.as_deref(), Some("pdf:Info/ModDate"));

        let xmp = b"%PDF-1.4\n<x:xmpmeta><rdf:Description xmp:CreateDate=\"2023-01-02T03:04:05Z\" xmp:ModifyDate=\"2023-01-03T00:00:00Z\" /></x:xmpmeta>";
        let dates = extract_embedded_dates(xmp);
        assert_eq!(dates.created_ms, Some(ts(2023, 1, 2, 3, 4, 5)));
        assert_eq!(dates.created_source.as_deref(), Some("xmp:CreateDate"));
        assert_eq!(dates.modified_ms, Some(ts(2023, 1, 3, 0, 0, 0)));
    }

    #[test]
    fn extracts_ooxml_and_odf_dates_from_stored_zips() {
        let core = br#"<?xml version="1.0"?><cp:coreProperties><dcterms:created xsi:type="dcterms:W3CDTF">2022-06-01T12:00:00Z</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">2022-06-02T12:00:00Z</dcterms:modified></cp:coreProperties>"#;
        let zip = stored_zip(&[
            ("docProps/core.xml", core),
            ("[Content_Types].xml", b"<x/>"),
        ]);
        let dates = extract_embedded_dates(&zip);
        assert_eq!(dates.format.as_deref(), Some("ooxml"));
        assert_eq!(dates.created_ms, Some(ts(2022, 6, 1, 12, 0, 0)));
        assert_eq!(
            dates.created_source.as_deref(),
            Some("ooxml:dcterms:created")
        );
        assert_eq!(dates.modified_ms, Some(ts(2022, 6, 2, 12, 0, 0)));

        let meta = br"<office:document-meta><meta:creation-date>2021-03-04T05:06:07Z</meta:creation-date><dc:date>2021-03-05T00:00:00Z</dc:date></office:document-meta>";
        let odt = stored_zip(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            ("meta.xml", meta),
        ]);
        let dates = extract_embedded_dates(&odt);
        assert_eq!(dates.format.as_deref(), Some("odf"));
        assert_eq!(dates.created_ms, Some(ts(2021, 3, 4, 5, 6, 7)));
        assert_eq!(dates.modified_ms, Some(ts(2021, 3, 5, 0, 0, 0)));
        assert_eq!(dates.modified_source.as_deref(), Some("odf:dc:date"));
    }

    fn tiff_exif_le() -> Vec<u8> {
        // Little-endian TIFF: IFD0 has DateTime and ExifIFD pointer; Exif
        // IFD has DateTimeOriginal + OffsetTimeOriginal.
        let mut out = Vec::new();
        out.extend_from_slice(b"II*\0");
        out.extend_from_slice(&8u32.to_le_bytes()); // IFD0 offset
                                                    // IFD0: 2 entries at 8, data at 8 + 2 + 24 + 4 = 38.
        out.extend_from_slice(&2u16.to_le_bytes());
        // DateTime (0x0132) ASCII count 20 at offset 38
        out.extend_from_slice(&0x0132u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&20u32.to_le_bytes());
        out.extend_from_slice(&38u32.to_le_bytes());
        // ExifIFD pointer (0x8769) LONG count 1 -> offset 64
        out.extend_from_slice(&0x8769u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&64u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // next IFD
        assert_eq!(out.len(), 38);
        out.extend_from_slice(b"2022:06:02 13:00:00\0");
        while out.len() < 64 {
            out.push(0);
        }
        // Exif IFD at 64: 2 entries; data at 64 + 2 + 24 + 4 = 94.
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&0x9003u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&20u32.to_le_bytes());
        out.extend_from_slice(&94u32.to_le_bytes());
        out.extend_from_slice(&0x9011u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&7u32.to_le_bytes());
        out.extend_from_slice(&114u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // next IFD
        assert_eq!(out.len(), 94);
        out.extend_from_slice(b"2022:06:01 17:30:00\0");
        assert_eq!(out.len(), 114);
        out.extend_from_slice(b"+05:30\0");
        out
    }

    #[test]
    fn extracts_tiff_jpeg_png_and_webp_exif_dates() {
        let tiff = tiff_exif_le();
        let dates = extract_embedded_dates(&tiff);
        assert_eq!(dates.format.as_deref(), Some("tiff"));
        assert_eq!(dates.created_ms, Some(ts(2022, 6, 1, 12, 0, 0)));
        assert_eq!(
            dates.created_source.as_deref(),
            Some("exif:DateTimeOriginal")
        );
        assert_eq!(dates.modified_ms, Some(ts(2022, 6, 2, 13, 0, 0)));
        assert_eq!(dates.modified_source.as_deref(), Some("exif:DateTime"));

        // Minimal JPEG wrapping the Exif APP1 segment.
        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(&[0xFF, 0xD8]);
        let mut app1 = Vec::new();
        app1.extend_from_slice(b"Exif\0\0");
        app1.extend_from_slice(&tiff);
        jpeg.extend_from_slice(&[0xFF, 0xE1]);
        jpeg.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(&app1);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        let dates = extract_embedded_dates(&jpeg);
        assert_eq!(dates.format.as_deref(), Some("jpeg"));
        assert_eq!(dates.created_ms, Some(ts(2022, 6, 1, 12, 0, 0)));

        // PNG eXIf chunk.
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&(tiff.len() as u32).to_be_bytes());
        png.extend_from_slice(b"eXIf");
        png.extend_from_slice(&tiff);
        png.extend_from_slice(&[0, 0, 0, 0]);
        let dates = extract_embedded_dates(&png);
        assert_eq!(dates.format.as_deref(), Some("png"));
        assert_eq!(dates.created_ms, Some(ts(2022, 6, 1, 12, 0, 0)));

        // WebP EXIF chunk (padded to even length).
        let mut webp = Vec::new();
        webp.extend_from_slice(b"RIFF");
        webp.extend_from_slice(&0u32.to_le_bytes());
        webp.extend_from_slice(b"WEBPVP8X");
        webp.extend_from_slice(&0u32.to_le_bytes());
        webp.extend_from_slice(b"EXIF");
        webp.extend_from_slice(&(tiff.len() as u32).to_le_bytes());
        webp.extend_from_slice(&tiff);
        if tiff.len() % 2 == 1 {
            webp.push(0);
        }
        let dates = extract_embedded_dates(&webp);
        assert_eq!(dates.format.as_deref(), Some("webp"));
        assert_eq!(dates.created_ms, Some(ts(2022, 6, 1, 12, 0, 0)));
    }

    #[test]
    fn extracts_isobmff_mvhd_dates() {
        let created_unix = ts(2022, 6, 1, 12, 0, 0) / 1_000;
        let modified_unix = ts(2022, 6, 2, 12, 0, 0) / 1_000;
        let mac_offset = 2_082_844_800u64;
        let mut mvhd = Vec::new();
        mvhd.extend_from_slice(&[0, 0, 0, 0]); // version 0 + flags
        mvhd.extend_from_slice(&((created_unix + mac_offset) as u32).to_be_bytes());
        mvhd.extend_from_slice(&((modified_unix + mac_offset) as u32).to_be_bytes());
        mvhd.extend_from_slice(&[0u8; 80]);
        let mut mvhd_box = Vec::new();
        mvhd_box.extend_from_slice(&((mvhd.len() + 8) as u32).to_be_bytes());
        mvhd_box.extend_from_slice(b"mvhd");
        mvhd_box.extend_from_slice(&mvhd);
        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&20u32.to_be_bytes());
        mp4.extend_from_slice(b"ftypisom\0\0\0\0isom");
        mp4.extend_from_slice(&((mvhd_box.len() + 8) as u32).to_be_bytes());
        mp4.extend_from_slice(b"moov");
        mp4.extend_from_slice(&mvhd_box);
        let dates = extract_embedded_dates(&mp4);
        assert_eq!(dates.format.as_deref(), Some("isobmff"));
        assert_eq!(dates.created_ms, Some(created_unix * 1_000));
        assert_eq!(
            dates.created_source.as_deref(),
            Some("isobmff:mvhd/creation_time")
        );
        assert_eq!(dates.modified_ms, Some(modified_unix * 1_000));
    }

    #[test]
    fn candidate_gate_checks_extension_and_size() {
        assert!(metadata_candidate("a/b/photo.JPG", 100, 1_000));
        assert!(metadata_candidate("report.pdf", 1_000, 1_000));
        assert!(!metadata_candidate("archive.bin", 100, 1_000));
        assert!(!metadata_candidate("noext", 100, 1_000));
        assert!(!metadata_candidate("big.pdf", 1_001, 1_000));
        assert!(!metadata_candidate("empty.pdf", 0, 1_000));
    }
}
