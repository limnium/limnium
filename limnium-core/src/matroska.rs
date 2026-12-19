//! Minimal bounded EBML/Matroska reader for perceptual dispatch (#133).
//!
//! Parses only the EBML header, `Segment`/`Tracks` track entries, and
//! `Cluster` keyframe blocks (`SimpleBlock`/`BlockGroup`). All reads are
//! slice-bounded with explicit element-count and nesting limits.

/// EBML magic (`1A 45 DF A3`).
pub(crate) const EBML_MAGIC: [u8; 4] = [0x1A, 0x45, 0xDF, 0xA3];
/// Maximum nesting depth accepted while walking master elements.
const MAX_DEPTH: usize = 8;
/// Maximum EBML elements visited per parse walk.
const MAX_ELEMENTS: usize = 1_000_000;

const ID_EBML: u32 = 0x1A45_DFA3;
const ID_DOC_TYPE: u32 = 0x4282;
const ID_SEGMENT: u32 = 0x1853_8067;
const ID_TRACKS: u32 = 0x1654_AE6B;
const ID_TRACK_ENTRY: u32 = 0xAE;
const ID_TRACK_NUMBER: u32 = 0xD7;
const ID_TRACK_TYPE: u32 = 0x83;
const ID_CODEC_ID: u32 = 0x86;
const ID_CODEC_PRIVATE: u32 = 0x63A2;
const ID_CLUSTER: u32 = 0x1F43_B675;
const ID_SIMPLE_BLOCK: u32 = 0xA3;
const ID_BLOCK_GROUP: u32 = 0xA0;
const ID_BLOCK: u32 = 0xA1;
const ID_REFERENCE_BLOCK: u32 = 0xFB;

/// Media track type: video.
pub(crate) const TRACK_TYPE_VIDEO: u64 = 1;
/// Media track type: audio.
pub(crate) const TRACK_TYPE_AUDIO: u64 = 2;

#[derive(Clone, Debug)]
pub(crate) struct Track {
    pub number: u64,
    pub kind: u64,
    pub codec_id: String,
    pub codec_private: Option<Vec<u8>>,
}

struct Element<'a> {
    id: u32,
    payload: &'a [u8],
    unknown_size: bool,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
    end: usize,
    elements: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8], start: usize, end: usize) -> Self {
        Self {
            data,
            pos: start,
            end: end.min(data.len()),
            elements: 0,
        }
    }

    fn next(&mut self, allow_unknown: bool) -> Result<Option<Element<'a>>, String> {
        if self.pos >= self.end {
            return Ok(None);
        }
        if self.elements >= MAX_ELEMENTS {
            return Err("too many EBML elements".to_string());
        }
        self.elements += 1;
        let (id, id_len) = read_id(self.data, self.pos, self.end)?;
        let size_pos = self.pos + id_len;
        let (size, size_len) = read_size(self.data, size_pos, self.end)?;
        let data_start = size_pos + size_len;
        let (data_end, unknown_size) = if let Some(size) = size {
            let size =
                usize::try_from(size).map_err(|_| "EBML element size overflows".to_string())?;
            let data_end = data_start
                .checked_add(size)
                .ok_or_else(|| "EBML element size overflows".to_string())?;
            if data_end > self.end {
                return Err("EBML element extends beyond its parent".to_string());
            }
            (data_end, false)
        } else {
            if !allow_unknown {
                return Err("EBML element has unknown size".to_string());
            }
            (self.end, true)
        };
        let payload = self
            .data
            .get(data_start..data_end)
            .ok_or_else(|| "EBML element data out of range".to_string())?;
        self.pos = data_end;
        Ok(Some(Element {
            id,
            payload,
            unknown_size,
        }))
    }
}

fn read_id(data: &[u8], pos: usize, end: usize) -> Result<(u32, usize), String> {
    if pos >= end {
        return Err("truncated EBML element id".to_string());
    }
    let first = data[pos];
    if first == 0 {
        return Err("invalid EBML element id".to_string());
    }
    let len = first.leading_zeros() as usize + 1;
    if len > 4 || pos + len > end {
        return Err("invalid EBML element id".to_string());
    }
    let mut id = 0u32;
    for &byte in &data[pos..pos + len] {
        id = (id << 8) | u32::from(byte);
    }
    Ok((id, len))
}

fn read_vint_raw(data: &[u8], pos: usize, end: usize) -> Result<(u64, usize), String> {
    if pos >= end {
        return Err("truncated EBML variable integer".to_string());
    }
    let first = data[pos];
    if first == 0 {
        return Err("invalid EBML variable integer".to_string());
    }
    let len = first.leading_zeros() as usize + 1;
    if len > 8 || pos + len > end {
        return Err("invalid EBML variable integer".to_string());
    }
    let mask = if len == 8 {
        0u8
    } else {
        (1u8 << (8 - len)) - 1
    };
    let mut value = u64::from(first & mask);
    for &byte in &data[pos + 1..pos + len] {
        value = (value << 8) | u64::from(byte);
    }
    Ok((value, len))
}

fn read_size(data: &[u8], pos: usize, end: usize) -> Result<(Option<u64>, usize), String> {
    let (value, len) = read_vint_raw(data, pos, end)?;
    let max = (1u64 << (7 * len)) - 1;
    if value == max {
        Ok((None, len))
    } else {
        Ok((Some(value), len))
    }
}

fn read_uint(payload: &[u8]) -> Result<u64, String> {
    if payload.len() > 8 {
        return Err("EBML uint wider than 8 bytes".to_string());
    }
    let mut value = 0u64;
    for &byte in payload {
        value = (value << 8) | u64::from(byte);
    }
    Ok(value)
}

fn read_string(payload: &[u8]) -> Result<String, String> {
    let mut end = payload.len();
    while end > 0 && payload[end - 1] == 0 {
        end -= 1;
    }
    let text =
        std::str::from_utf8(&payload[..end]).map_err(|_| "EBML string is not UTF-8".to_string())?;
    Ok(text.to_string())
}

fn parse_ebml_header(payload: &[u8]) -> Result<(), String> {
    let mut cursor = Cursor::new(payload, 0, payload.len());
    let mut doc_type = None;
    while let Some(element) = cursor.next(false)? {
        if element.id == ID_DOC_TYPE {
            let value = read_string(element.payload)?;
            if value != "matroska" && value != "webm" {
                return Err(format!("unsupported EBML DocType `{value}`"));
            }
            doc_type = Some(value);
        }
    }
    if doc_type.is_none() {
        return Err("missing EBML DocType".to_string());
    }
    Ok(())
}

fn segment_payload(data: &[u8]) -> Result<&[u8], String> {
    if !data.starts_with(&EBML_MAGIC) {
        return Err("missing EBML header".to_string());
    }
    let mut cursor = Cursor::new(data, 0, data.len());
    let header = cursor
        .next(false)?
        .ok_or_else(|| "missing EBML header".to_string())?;
    if header.id != ID_EBML {
        return Err("missing EBML header".to_string());
    }
    parse_ebml_header(header.payload)?;
    while let Some(element) = cursor.next(true)? {
        if element.unknown_size && element.id != ID_SEGMENT {
            return Err("unknown-size element before Segment".to_string());
        }
        if element.id == ID_SEGMENT {
            return Ok(element.payload);
        }
    }
    Err("missing Segment element".to_string())
}

fn parse_track_entry(payload: &[u8]) -> Result<Track, String> {
    let mut cursor = Cursor::new(payload, 0, payload.len());
    let mut number = None;
    let mut track_type = None;
    let mut codec_id = String::new();
    let mut codec_private = None;
    while let Some(element) = cursor.next(false)? {
        match element.id {
            ID_TRACK_NUMBER => number = Some(read_uint(element.payload)?),
            ID_TRACK_TYPE => track_type = Some(read_uint(element.payload)?),
            ID_CODEC_ID => codec_id = read_string(element.payload)?,
            ID_CODEC_PRIVATE => codec_private = Some(element.payload.to_vec()),
            _ => {}
        }
    }
    let number = number.ok_or_else(|| "track entry missing TrackNumber".to_string())?;
    let track_type = track_type.ok_or_else(|| "track entry missing TrackType".to_string())?;
    Ok(Track {
        number,
        kind: track_type,
        codec_id,
        codec_private,
    })
}

/// Parse the Matroska/WebM container header and track entries. Returns
/// the first track table in file order; malformed containers, missing
/// track tables, and unknown nesting are errors.
pub(crate) fn parse_tracks(data: &[u8]) -> Result<Vec<Track>, String> {
    let segment = segment_payload(data)?;
    let mut cursor = Cursor::new(segment, 0, segment.len());
    let mut tracks = Vec::new();
    let mut found_tracks = false;
    while let Some(element) = cursor.next(true)? {
        if element.unknown_size && element.id != ID_CLUSTER {
            return Err("unknown-size element in Segment".to_string());
        }
        if element.id != ID_TRACKS {
            continue;
        }
        found_tracks = true;
        let mut entries = Cursor::new(element.payload, 0, element.payload.len());
        while let Some(entry) = entries.next(false)? {
            if entry.id == ID_TRACK_ENTRY {
                tracks.push(parse_track_entry(entry.payload)?);
            }
        }
    }
    if !found_tracks {
        return Err("missing Tracks element".to_string());
    }
    Ok(tracks)
}

fn parse_block(payload: &[u8]) -> Result<(u64, u8, &[u8]), String> {
    let (track, len) = read_vint_raw(payload, 0, payload.len())?;
    let rest = payload
        .get(len..)
        .ok_or_else(|| "truncated block header".to_string())?;
    if rest.len() < 3 {
        return Err("truncated block header".to_string());
    }
    Ok((track, rest[2], &rest[3..]))
}

fn scan_block_group(
    payload: &[u8],
    track_number: u64,
    depth: usize,
) -> Result<Option<&[u8]>, String> {
    if depth > MAX_DEPTH {
        return Err("EBML nesting too deep".to_string());
    }
    let mut cursor = Cursor::new(payload, 0, payload.len());
    let mut block = None;
    let mut has_reference = false;
    while let Some(element) = cursor.next(false)? {
        match element.id {
            ID_BLOCK => block = Some(element.payload),
            ID_REFERENCE_BLOCK => has_reference = true,
            _ => {}
        }
    }
    if has_reference {
        return Ok(None);
    }
    let Some(block) = block else {
        return Ok(None);
    };
    let (track, flags, frame) = parse_block(block)?;
    if track == track_number && flags & 0x06 == 0 {
        Ok(Some(frame))
    } else {
        Ok(None)
    }
}

fn scan_cluster(payload: &[u8], track_number: u64, depth: usize) -> Result<Option<&[u8]>, String> {
    if depth > MAX_DEPTH {
        return Err("EBML nesting too deep".to_string());
    }
    let mut cursor = Cursor::new(payload, 0, payload.len());
    while let Some(element) = cursor.next(false)? {
        match element.id {
            ID_SIMPLE_BLOCK => {
                let (track, flags, frame) = parse_block(element.payload)?;
                if track == track_number && flags & 0x80 != 0 && flags & 0x06 == 0 {
                    return Ok(Some(frame));
                }
            }
            ID_BLOCK_GROUP => {
                if let Some(frame) = scan_block_group(element.payload, track_number, depth + 1)? {
                    return Ok(Some(frame));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

/// Return the first keyframe payload for `track_number` in file order.
/// A `SimpleBlock` keyframe carries flag bit 7; a `BlockGroup` keyframe
/// has a `Block` and no `ReferenceBlock`. Laced blocks are skipped.
pub(crate) fn first_video_keyframe(
    data: &[u8],
    track_number: u64,
) -> Result<Option<&[u8]>, String> {
    let segment = segment_payload(data)?;
    let mut cursor = Cursor::new(segment, 0, segment.len());
    while let Some(element) = cursor.next(true)? {
        if element.unknown_size && element.id != ID_CLUSTER {
            return Err("unknown-size element in Segment".to_string());
        }
        if element.id != ID_CLUSTER {
            continue;
        }
        if let Some(frame) = scan_cluster(element.payload, track_number, 1)? {
            return Ok(Some(frame));
        }
    }
    Ok(None)
}
