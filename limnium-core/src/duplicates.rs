//! Duplicate and similarity foundation (#96, #111).
//!
//! * **Exact duplicates** are grouped by the full ordered sequence of
//!   content-defined chunk hashes (BLAKE3 per chunk) — the same drop
//!   identity the vault uses, computed for live files with a streaming
//!   boundary-identical `FastCDC` implementation. Identical content gives
//!   identical sequences; grouping is byte-exact.
//! * **Near duplicates** cluster files whose content-defined chunk sets
//!   have a Jaccard overlap at or above `min_jaccard` (inverted index +
//!   union-find, bounded candidate pairs) and explain the evidence
//!   (shared chunks, Jaccard range, size delta).
//! * **Perceptual similarity** is a pure-Rust, no-C-dependency
//!   `aHash` + `dHash` (128 bits) over PNG, JPEG, BMP, PNM
//!   (`P2`/`P3`/`P5`/`P6`), WebP (first frame), and GIF (first frame)
//!   images with a pigeonhole-bucketed candidate search. Decoding uses
//!   pure-Rust crates (`png`, `zune-jpeg`, `image-webp`, `gif`); formats
//!   are sniffed from magic bytes, with the extension as a fallback for
//!   malformed payloads. HEIC/HEIF, AVIF, audio, and video remain out of
//!   scope (see the module docs in `docs/space-duplicates.md`).
//! * The scanner accepts live directories, vault snapshots (reusing
//!   manifest drop lists; multi-host catalogs work through the shared
//!   `Vault`), or both together for cross live↔snapshot clusters.
//! * **Trust law**: only [`DuplicateKind::Exact`] clusters carry
//!   `auto_selectable = true`. [`select_exact_cleanup`] never selects
//!   near/perceptual members.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use limnifs_core::inode::ContentHandle;
use limnifs_core::merkle::hash_section;
use limnifs_core::query;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::space::{hardlink_key, mtime_ms, CleanupCandidate, ScanIssue};
use crate::vault::{parse_manifest, SnapshotEntry, Vault};

/// Default Jaccard overlap threshold for near-duplicate clusters.
pub const DEFAULT_MIN_JACCARD: f64 = 0.25;
/// Default maximum combined `aHash` + `dHash` Hamming distance (of 128).
pub const DEFAULT_PERCEPTUAL_DISTANCE: u32 = 24;
/// Default `FastCDC` minimum chunk size (matches the engine default).
pub const CHUNK_MIN: usize = 64 * 1024;
/// Default `FastCDC` average chunk size (matches the engine default).
pub const CHUNK_AVG: usize = 256 * 1024;
/// Default `FastCDC` maximum chunk size (matches the engine default).
pub const CHUNK_MAX: usize = 1024 * 1024;
/// Maximum file size decoded for perceptual hashing (bounded memory).
pub const PERCEPTUAL_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum pixels decoded for perceptual hashing (decompression-bomb bound).
pub const PERCEPTUAL_MAX_PIXELS: usize = 16_000_000;
/// Number of 8-bit bands used for pigeonhole candidate bucketing.
const PERCEPTUAL_BANDS: usize = 16;
/// Default cap on candidate pairs explored by similarity clustering.
pub const DEFAULT_MAX_CANDIDATE_PAIRS: usize = 2_000_000;

// ---------------------------------------------------------------------------
// Streaming content-defined chunking (boundary-identical to the engine)
// ---------------------------------------------------------------------------

/// `FastCDC` chunk-size parameters. Derive from an average the same way
/// the vault does (`min = avg / 4`, `max = avg * 4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkSizes {
    pub min: usize,
    pub avg: usize,
    pub max: usize,
}

impl Default for ChunkSizes {
    fn default() -> Self {
        Self {
            min: CHUNK_MIN,
            avg: CHUNK_AVG,
            max: CHUNK_MAX,
        }
    }
}

impl ChunkSizes {
    /// Build from an average chunk size using the vault's derivation
    /// (`min = avg / 4`, `max = avg * 4`).
    pub fn from_avg(avg: usize) -> Result<Self> {
        if avg < 8 {
            return Err(VaultError::InvalidInput(format!(
                "average chunk size {avg} is too small (minimum 8 bytes)"
            )));
        }
        let min = (avg / 4).max(1);
        let max = avg.checked_mul(4).ok_or_else(|| {
            VaultError::InvalidInput(format!("average chunk size {avg} overflows"))
        })?;
        Self::new(min, avg, max)
    }

    /// Validate explicit sizes (`0 < min < avg < max`).
    pub fn new(min: usize, avg: usize, max: usize) -> Result<Self> {
        if min == 0 || min >= avg || avg >= max {
            return Err(VaultError::InvalidInput(format!(
                "invalid chunk sizes: min={min} avg={avg} max={max} (need 0 < min < avg < max)"
            )));
        }
        Ok(Self { min, avg, max })
    }
}

fn mask_for(range: usize) -> u64 {
    if range == 0 {
        return 0;
    }
    let bits = (usize::BITS - range.leading_zeros())
        .saturating_sub(1)
        .max(1);
    (1u64 << bits) - 1
}

fn splitmix64(mut state: u64) -> u64 {
    state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn gear_table() -> [u64; 256] {
    // Mirrors the engine's `GearTable::default` exactly: the outer state
    // is replaced by each splitmix64 output (not a classic incrementing
    // stream), which keeps chunk boundaries byte-identical.
    let mut table = [0u64; 256];
    let mut state: u64 = 0x0123_4567_89AB_CDEF;
    for entry in &mut table {
        state = splitmix64(state);
        *entry = state;
    }
    table
}

/// Streaming `FastCDC` chunker that emits chunk hashes instead of
/// buffering whole files. Boundary decisions mirror the engine's
/// `FastCDC::chunk_slice` / `find_boundary` exactly, so live chunk
/// hashes equal the engine's `DropId`s for the same parameters and
/// content. Memory is bounded by `max` chunk bytes plus one hash per
/// chunk.
struct ChunkStream {
    sizes: ChunkSizes,
    mask1: u64,
    mask2: u64,
    gear: [u64; 256],
    buffer: Vec<u8>,
    fp: u64,
    hashes: Vec<[u8; 32]>,
}

impl ChunkStream {
    fn new(sizes: ChunkSizes) -> Self {
        Self {
            sizes,
            mask1: mask_for(sizes.avg - sizes.min),
            mask2: mask_for(sizes.max - sizes.avg),
            gear: gear_table(),
            buffer: Vec::with_capacity(sizes.max),
            fp: 0,
            hashes: Vec::new(),
        }
    }

    fn push(&mut self, byte: u8) {
        self.buffer.push(byte);
        let len = self.buffer.len();
        if len <= self.sizes.min {
            return;
        }
        self.fp = (self.fp << 1).wrapping_add(self.gear[usize::from(byte)]);
        let mask = if len <= self.sizes.avg {
            self.mask1
        } else {
            self.mask2
        };
        if self.fp & mask == 0 || len >= self.sizes.max {
            self.emit();
        }
    }

    fn emit(&mut self) {
        if !self.buffer.is_empty() {
            self.hashes.push(hash_section(&self.buffer));
            self.buffer.clear();
            self.fp = 0;
        }
    }

    fn finish(mut self) -> Vec<[u8; 32]> {
        self.emit();
        self.hashes
    }
}

fn chunk_hashes_from_reader(reader: &mut dyn Read, sizes: ChunkSizes) -> io::Result<Vec<[u8; 32]>> {
    let mut stream = ChunkStream::new(sizes);
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        for &byte in &buffer[..read] {
            stream.push(byte);
        }
    }
    Ok(stream.finish())
}

fn canonical_chunk_uniques(sequence: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut set = sequence.to_vec();
    set.sort_unstable();
    set.dedup();
    set
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn fingerprint_from_hashes(hashes: &[[u8; 32]]) -> String {
    let mut joined = Vec::with_capacity(hashes.len() * 32);
    for hash in hashes {
        joined.extend_from_slice(hash);
    }
    hex_lower(&hash_section(&joined))
}

/// Content fingerprint used by cleanup plans: BLAKE3 over the ordered
/// default-sized chunk hashes of the file (streaming, bounded memory).
pub fn file_fingerprint(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let hashes = chunk_hashes_from_reader(&mut file, ChunkSizes::default())?;
    Ok(fingerprint_from_hashes(&hashes))
}

// ---------------------------------------------------------------------------
// Perceptual similarity (pure Rust: aHash + dHash over BMP / PNM)
// ---------------------------------------------------------------------------

/// Perceptual hash of an image: 64-bit average hash plus 64-bit
/// horizontal difference hash over an 8x8 (resp. 9x8) grayscale grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerceptualHash {
    pub ahash: u64,
    pub dhash: u64,
    pub width: u32,
    pub height: u32,
}

impl PerceptualHash {
    /// Combined Hamming distance over 128 bits (`aHash` 64 + `dHash` 64).
    #[must_use]
    pub fn distance(&self, other: &Self) -> u32 {
        (self.ahash ^ other.ahash).count_ones() + (self.dhash ^ other.dhash).count_ones()
    }

    /// `aHash` Hamming distance alone (64 bits).
    #[must_use]
    pub fn ahash_distance(&self, other: &Self) -> u32 {
        (self.ahash ^ other.ahash).count_ones()
    }

    /// `dHash` Hamming distance alone (64 bits).
    #[must_use]
    pub fn dhash_distance(&self, other: &Self) -> u32 {
        (self.dhash ^ other.dhash).count_ones()
    }

    fn as_bytes(&self) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&self.ahash.to_le_bytes());
        bytes[8..].copy_from_slice(&self.dhash.to_le_bytes());
        bytes
    }
}

#[derive(Clone, Debug)]
struct RgbImage {
    width: usize,
    height: usize,
    rgb: Vec<[u8; 3]>,
}

fn is_perceptual_extension(ext_lower: &str) -> bool {
    matches!(
        ext_lower,
        "bmp" | "ppm" | "pgm" | "pnm" | "png" | "jpg" | "jpeg" | "webp" | "gif"
    )
}

/// Image formats understood by the perceptual hasher. Formats are
/// detected from magic bytes first; the file extension is only a
/// fallback for payloads whose magic is missing or malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ImageFormat {
    Bmp,
    Pnm,
    Png,
    Jpeg,
    WebP,
    Gif,
}

fn sniff_image_format(data: &[u8]) -> Option<ImageFormat> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(ImageFormat::Png)
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(ImageFormat::Jpeg)
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some(ImageFormat::Gif)
    } else if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        Some(ImageFormat::WebP)
    } else if data.starts_with(b"BM") {
        Some(ImageFormat::Bmp)
    } else if data.len() >= 2 && data[0] == b'P' && matches!(data[1], b'2' | b'3' | b'5' | b'6') {
        Some(ImageFormat::Pnm)
    } else {
        None
    }
}

fn format_from_extension(ext_lower: &str) -> Option<ImageFormat> {
    match ext_lower {
        "bmp" => Some(ImageFormat::Bmp),
        "ppm" | "pgm" | "pnm" => Some(ImageFormat::Pnm),
        "png" => Some(ImageFormat::Png),
        "jpg" | "jpeg" => Some(ImageFormat::Jpeg),
        "webp" => Some(ImageFormat::WebP),
        "gif" => Some(ImageFormat::Gif),
        _ => None,
    }
}

fn extension_lower(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
}

fn parse_u32_token(token: &str) -> std::result::Result<u32, String> {
    token
        .parse::<u32>()
        .map_err(|_| format!("invalid PNM number `{token}`"))
}

fn next_pnm_token<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    while *pos < data.len() {
        let byte = data[*pos];
        if byte.is_ascii_whitespace() {
            *pos += 1;
        } else if byte == b'#' {
            while *pos < data.len() && data[*pos] != b'\n' {
                *pos += 1;
            }
        } else {
            break;
        }
    }
    if *pos >= data.len() {
        return None;
    }
    let start = *pos;
    while *pos < data.len() && !data[*pos].is_ascii_whitespace() && data[*pos] != b'#' {
        *pos += 1;
    }
    Some(&data[start..*pos])
}

#[allow(clippy::too_many_lines)]
fn decode_pnm(data: &[u8]) -> std::result::Result<RgbImage, String> {
    let mut pos = 0usize;
    let magic = next_pnm_token(data, &mut pos).ok_or_else(|| "empty PNM image".to_string())?;
    if magic.len() != 2 || magic[0] != b'P' {
        return Err("not a PNM image (magic must be P2/P3/P5/P6)".to_string());
    }
    let kind = magic[1];
    if !matches!(kind, b'2' | b'3' | b'5' | b'6') {
        return Err(format!("unsupported PNM magic P{}", char::from(kind)));
    }
    let width = next_pnm_token(data, &mut pos)
        .ok_or_else(|| "PNM missing width".to_string())
        .and_then(|token| std::str::from_utf8(token).map_err(|_| "bad width".to_string()))
        .and_then(parse_u32_token)? as usize;
    let height = next_pnm_token(data, &mut pos)
        .ok_or_else(|| "PNM missing height".to_string())
        .and_then(|token| std::str::from_utf8(token).map_err(|_| "bad height".to_string()))
        .and_then(parse_u32_token)? as usize;
    let maxval = next_pnm_token(data, &mut pos)
        .ok_or_else(|| "PNM missing maxval".to_string())
        .and_then(|token| std::str::from_utf8(token).map_err(|_| "bad maxval".to_string()))
        .and_then(parse_u32_token)?;
    if width == 0 || height == 0 {
        return Err("PNM image has zero dimension".to_string());
    }
    let pixels = width
        .checked_mul(height)
        .ok_or_else(|| "PNM dimensions overflow".to_string())?;
    if pixels > PERCEPTUAL_MAX_PIXELS {
        return Err(format!(
            "PNM image too large: {pixels} pixels (max {PERCEPTUAL_MAX_PIXELS})"
        ));
    }
    if maxval == 0 || maxval > 255 {
        return Err(format!("unsupported PNM maxval {maxval}"));
    }
    match kind {
        b'6' | b'5' => {
            // Binary data starts after one whitespace byte (CRLF aware).
            if pos < data.len() && data[pos] == b'\r' && data.get(pos + 1) == Some(&b'\n') {
                pos += 2;
            } else if pos < data.len() && data[pos].is_ascii_whitespace() {
                pos += 1;
            } else {
                return Err("PNM binary header missing whitespace separator".to_string());
            }
            let channels = if kind == b'6' { 3 } else { 1 };
            let needed = pixels
                .checked_mul(channels)
                .ok_or_else(|| "PNM pixel data overflow".to_string())?;
            if data.len().saturating_sub(pos) < needed {
                return Err("PNM pixel data truncated".to_string());
            }
            let mut rgb = Vec::with_capacity(pixels);
            let scale = |value: u8| -> u8 {
                if maxval == 255 {
                    value
                } else {
                    ((u32::from(value) * 255) / maxval) as u8
                }
            };
            let body = &data[pos..pos + needed];
            if channels == 3 {
                for pixel in body.chunks_exact(3) {
                    rgb.push([scale(pixel[0]), scale(pixel[1]), scale(pixel[2])]);
                }
            } else {
                for &value in body {
                    let gray = scale(value);
                    rgb.push([gray, gray, gray]);
                }
            }
            Ok(RgbImage { width, height, rgb })
        }
        b'3' | b'2' => {
            let channels = if kind == b'3' { 3 } else { 1 };
            let mut values: Vec<u8> = Vec::with_capacity(pixels * channels);
            while values.len() < pixels * channels {
                let token = next_pnm_token(data, &mut pos)
                    .ok_or_else(|| "PNM ASCII pixel data truncated".to_string())?;
                let text = std::str::from_utf8(token).map_err(|_| "bad pixel".to_string())?;
                let value = parse_u32_token(text)?;
                if value > maxval {
                    return Err(format!("PNM sample {value} exceeds maxval {maxval}"));
                }
                let scaled = if maxval == 255 {
                    value as u8
                } else {
                    ((u64::from(value) * 255) / u64::from(maxval)) as u8
                };
                values.push(scaled);
            }
            let mut rgb = Vec::with_capacity(pixels);
            if channels == 3 {
                for pixel in values.chunks_exact(3) {
                    rgb.push([pixel[0], pixel[1], pixel[2]]);
                }
            } else {
                for &value in &values {
                    rgb.push([value, value, value]);
                }
            }
            Ok(RgbImage { width, height, rgb })
        }
        _ => Err("unsupported PNM format".to_string()),
    }
}

fn le_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn decode_bmp(data: &[u8]) -> std::result::Result<RgbImage, String> {
    if data.len() < 54 || &data[..2] != b"BM" {
        return Err("not a BMP file".to_string());
    }
    let pixel_offset = le_u32(data, 10).ok_or_else(|| "BMP truncated header".to_string())? as usize;
    let dib_size = le_u32(data, 14).ok_or_else(|| "BMP truncated header".to_string())? as usize;
    if dib_size < 40 {
        return Err(format!("unsupported BMP DIB header size {dib_size}"));
    }
    let width_i = le_u32(data, 18).ok_or_else(|| "BMP truncated header".to_string())? as i32;
    let height_i = le_u32(data, 22).ok_or_else(|| "BMP truncated header".to_string())? as i32;
    let planes = le_u16(data, 26).ok_or_else(|| "BMP truncated header".to_string())?;
    let bpp = le_u16(data, 28).ok_or_else(|| "BMP truncated header".to_string())?;
    let compression = le_u32(data, 30).ok_or_else(|| "BMP truncated header".to_string())?;
    if planes != 1 || compression != 0 {
        return Err("only uncompressed BI_RGB BMP files are supported".to_string());
    }
    if !matches!(bpp, 8 | 24 | 32) {
        return Err(format!("unsupported BMP bit depth {bpp}"));
    }
    if width_i <= 0 || height_i == 0 {
        return Err("BMP has invalid dimensions".to_string());
    }
    let width = width_i as usize;
    let top_down = height_i < 0;
    let height = height_i.unsigned_abs() as usize;
    let pixels = width
        .checked_mul(height)
        .ok_or_else(|| "BMP dimensions overflow".to_string())?;
    if pixels > PERCEPTUAL_MAX_PIXELS {
        return Err(format!(
            "BMP image too large: {pixels} pixels (max {PERCEPTUAL_MAX_PIXELS})"
        ));
    }
    let row_size = (width * usize::from(bpp)).div_ceil(32) * 4;
    let data_len = row_size
        .checked_mul(height)
        .ok_or_else(|| "BMP pixel data overflow".to_string())?;
    let end = pixel_offset
        .checked_add(data_len)
        .ok_or_else(|| "BMP pixel offset overflow".to_string())?;
    if end > data.len() {
        return Err("BMP pixel data truncated".to_string());
    }
    let palette_start = 14 + dib_size;
    let palette = if bpp == 8 {
        if palette_start > data.len() {
            return Err("BMP palette truncated".to_string());
        }
        Some(palette_start)
    } else {
        None
    };
    let mut rgb = vec![[0u8; 3]; pixels];
    for file_row in 0..height {
        let y = if top_down {
            file_row
        } else {
            height - 1 - file_row
        };
        let row =
            &data[pixel_offset + file_row * row_size..pixel_offset + (file_row + 1) * row_size];
        for x in 0..width {
            let pixel = match bpp {
                24 => [row[x * 3 + 2], row[x * 3 + 1], row[x * 3]],
                32 => [row[x * 4 + 2], row[x * 4 + 1], row[x * 4]],
                _ => {
                    let index = usize::from(row[x]);
                    let base = palette.unwrap_or(0) + index * 4;
                    let entry = data
                        .get(base..base + 3)
                        .ok_or_else(|| "BMP palette index out of range".to_string())?;
                    [entry[2], entry[1], entry[0]]
                }
            };
            rgb[y * width + x] = pixel;
        }
    }
    Ok(RgbImage { width, height, rgb })
}

fn grid_luma(image: &RgbImage, cols: usize, rows: usize) -> Vec<u32> {
    let mut grid = Vec::with_capacity(cols * rows);
    for ty in 0..rows {
        let y0 = ty * image.height / rows;
        let mut y1 = (ty + 1) * image.height / rows;
        if y1 <= y0 {
            y1 = (y0 + 1).min(image.height);
        }
        for tx in 0..cols {
            let x0 = tx * image.width / cols;
            let mut x1 = (tx + 1) * image.width / cols;
            if x1 <= x0 {
                x1 = (x0 + 1).min(image.width);
            }
            let mut sum: u64 = 0;
            let mut count: u64 = 0;
            for y in y0..y1 {
                for x in x0..x1 {
                    let [r, g, b] = image.rgb[y * image.width + x];
                    sum += u64::from(r) * 299 + u64::from(g) * 587 + u64::from(b) * 114;
                    count += 1;
                }
            }
            grid.push((sum / (count.max(1) * 1000)) as u32);
        }
    }
    grid
}

fn perceptual_hash_image(image: &RgbImage) -> PerceptualHash {
    let grid = grid_luma(image, 8, 8);
    let mean = grid.iter().map(|&value| u64::from(value)).sum::<u64>() / 64;
    let mut ahash = 0u64;
    for (index, &value) in grid.iter().enumerate() {
        if u64::from(value) > mean {
            ahash |= 1u64 << index;
        }
    }
    let wide = grid_luma(image, 9, 8);
    let mut dhash = 0u64;
    for row in 0..8 {
        for col in 0..8 {
            let left = wide[row * 9 + col];
            let right = wide[row * 9 + col + 1];
            if left > right {
                dhash |= 1u64 << (row * 8 + col);
            }
        }
    }
    PerceptualHash {
        ahash,
        dhash,
        width: image.width as u32,
        height: image.height as u32,
    }
}

/// Decode a PNG image (palette, grayscale, RGB, RGBA; any bit depth
/// normalized to 8-bit) into an RGB raster. Bounded by
/// [`PERCEPTUAL_MAX_PIXELS`] and the decoder's allocation limit.
fn decode_png(data: &[u8]) -> std::result::Result<RgbImage, String> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(data));
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    // The decoder's own intermediate allocations stay near the pixel
    // cap; the RGB raster below is checked separately.
    decoder.set_limits(png::Limits {
        bytes: PERCEPTUAL_MAX_PIXELS
            .saturating_mul(4)
            .saturating_add(16 * 1024 * 1024),
    });
    {
        let header = decoder
            .read_header_info()
            .map_err(|error| format!("invalid PNG header: {error}"))?;
        let width = header.width as usize;
        let height = header.height as usize;
        if width == 0 || height == 0 {
            return Err("PNG image has zero dimension".to_string());
        }
        let pixels = width
            .checked_mul(height)
            .ok_or_else(|| "PNG dimensions overflow".to_string())?;
        if pixels > PERCEPTUAL_MAX_PIXELS {
            return Err(format!(
                "PNG image too large: {pixels} pixels (max {PERCEPTUAL_MAX_PIXELS})"
            ));
        }
    }
    let mut reader = decoder
        .read_info()
        .map_err(|error| format!("invalid PNG: {error}"))?;
    let buffer_size = reader
        .output_buffer_size()
        .ok_or_else(|| "PNG output buffer size overflow".to_string())?;
    let mut buffer = vec![0u8; buffer_size];
    let frame = reader
        .next_frame(&mut buffer)
        .map_err(|error| format!("PNG decode failed: {error}"))?;
    let width = frame.width as usize;
    let height = frame.height as usize;
    let pixels = width
        .checked_mul(height)
        .ok_or_else(|| "PNG dimensions overflow".to_string())?;
    if pixels > PERCEPTUAL_MAX_PIXELS {
        return Err(format!(
            "PNG image too large: {pixels} pixels (max {PERCEPTUAL_MAX_PIXELS})"
        ));
    }
    let bytes = &buffer[..frame.buffer_size()];
    let mut rgb = Vec::with_capacity(pixels);
    match frame.color_type {
        png::ColorType::Rgb => {
            for pixel in bytes.chunks_exact(3) {
                rgb.push([pixel[0], pixel[1], pixel[2]]);
            }
        }
        png::ColorType::Rgba => {
            for pixel in bytes.chunks_exact(4) {
                rgb.push([pixel[0], pixel[1], pixel[2]]);
            }
        }
        png::ColorType::Grayscale => {
            for &value in bytes {
                rgb.push([value, value, value]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for pixel in bytes.chunks_exact(2) {
                rgb.push([pixel[0], pixel[0], pixel[0]]);
            }
        }
        png::ColorType::Indexed => {
            return Err("PNG palette was not expanded to RGB".to_string());
        }
    }
    if rgb.len() != pixels {
        return Err(format!(
            "PNG pixel data truncated: got {} of {pixels} pixels",
            rgb.len()
        ));
    }
    Ok(RgbImage { width, height, rgb })
}

/// Decode a JPEG image into an RGB raster. Baseline and progressive
/// JPEGs are supported through `zune-jpeg`; dimensions are validated
/// before the pixel decode so an oversized header cannot allocate.
fn decode_jpeg(data: &[u8]) -> std::result::Result<RgbImage, String> {
    let mut decoder = zune_jpeg::JpegDecoder::new(std::io::Cursor::new(data));
    decoder
        .decode_headers()
        .map_err(|error| format!("invalid JPEG header: {error}"))?;
    let (width, height) = decoder
        .dimensions()
        .ok_or_else(|| "JPEG missing dimensions".to_string())?;
    if width == 0 || height == 0 {
        return Err("JPEG image has zero dimension".to_string());
    }
    let pixels = width
        .checked_mul(height)
        .ok_or_else(|| "JPEG dimensions overflow".to_string())?;
    if pixels > PERCEPTUAL_MAX_PIXELS {
        return Err(format!(
            "JPEG image too large: {pixels} pixels (max {PERCEPTUAL_MAX_PIXELS})"
        ));
    }
    let buffer_size = decoder
        .output_buffer_size()
        .ok_or_else(|| "JPEG output buffer size overflow".to_string())?;
    let components = buffer_size / pixels;
    if !(1..=4).contains(&components) {
        return Err(format!("unsupported JPEG component count {components}"));
    }
    let frame_bytes = decoder
        .decode()
        .map_err(|error| format!("JPEG decode failed: {error}"))?;
    let expected = pixels
        .checked_mul(components)
        .ok_or_else(|| "JPEG output size overflow".to_string())?;
    if frame_bytes.len() != expected {
        return Err(format!(
            "JPEG pixel data truncated: got {} of {expected} bytes",
            frame_bytes.len()
        ));
    }
    let mut rgb = Vec::with_capacity(pixels);
    match components {
        1 => {
            for &luma in &frame_bytes {
                rgb.push([luma, luma, luma]);
            }
        }
        2 => {
            for pixel in frame_bytes.chunks_exact(2) {
                let value = pixel[0];
                rgb.push([value, value, value]);
            }
        }
        3 => {
            for pixel in frame_bytes.chunks_exact(3) {
                rgb.push([pixel[0], pixel[1], pixel[2]]);
            }
        }
        4 => {
            for pixel in frame_bytes.chunks_exact(4) {
                rgb.push([pixel[0], pixel[1], pixel[2]]);
            }
        }
        _ => unreachable!("component count checked above"),
    }
    Ok(RgbImage { width, height, rgb })
}

/// Decode the first frame of a WebP image (lossy VP8, lossless VP8L, or
/// an extended/animated container) into an RGB raster. Dimensions are
/// validated before the pixel decode; alpha is ignored like PNG/JPEG.
fn decode_webp(data: &[u8]) -> std::result::Result<RgbImage, String> {
    let mut decoder = image_webp::WebPDecoder::new(std::io::Cursor::new(data))
        .map_err(|error| format!("invalid WebP header: {error}"))?;
    let (raw_width, raw_height) = decoder.dimensions();
    if raw_width == 0 || raw_height == 0 {
        return Err("WebP image has zero dimension".to_string());
    }
    let width = raw_width as usize;
    let height = raw_height as usize;
    let pixels = width
        .checked_mul(height)
        .ok_or_else(|| "WebP dimensions overflow".to_string())?;
    if pixels > PERCEPTUAL_MAX_PIXELS {
        return Err(format!(
            "WebP image too large: {pixels} pixels (max {PERCEPTUAL_MAX_PIXELS})"
        ));
    }
    decoder.set_memory_limit(
        PERCEPTUAL_MAX_PIXELS
            .saturating_mul(4)
            .saturating_add(16 * 1024 * 1024),
    );
    let has_alpha = decoder.has_alpha();
    let components = if has_alpha { 4 } else { 3 };
    let expected = pixels
        .checked_mul(components)
        .ok_or_else(|| "WebP output size overflow".to_string())?;
    let buffer_size = decoder
        .output_buffer_size()
        .ok_or_else(|| "WebP output buffer size overflow".to_string())?;
    if buffer_size != expected {
        return Err(format!(
            "WebP output buffer mismatch: {buffer_size} bytes for {pixels} pixels"
        ));
    }
    let mut buffer = vec![0u8; buffer_size];
    decoder
        .read_image(&mut buffer)
        .map_err(|error| format!("WebP decode failed: {error}"))?;
    let mut rgb = Vec::with_capacity(pixels);
    if has_alpha {
        for pixel in buffer.chunks_exact(4) {
            rgb.push([pixel[0], pixel[1], pixel[2]]);
        }
    } else {
        for pixel in buffer.chunks_exact(3) {
            rgb.push([pixel[0], pixel[1], pixel[2]]);
        }
    }
    if rgb.len() != pixels {
        return Err(format!(
            "WebP pixel data truncated: got {} of {pixels} pixels",
            rgb.len()
        ));
    }
    Ok(RgbImage { width, height, rgb })
}

/// Decode the first frame of a GIF87a/GIF89a image into an RGB raster.
/// Frames smaller than the logical screen are blitted at their offset
/// on a black canvas; alpha is ignored like PNG/JPEG.
fn decode_gif(data: &[u8]) -> std::result::Result<RgbImage, String> {
    let mut options = gif::DecodeOptions::new();
    options.set_color_output(gif::ColorOutput::RGBA);
    let limit = PERCEPTUAL_MAX_PIXELS
        .saturating_mul(4)
        .saturating_add(16 * 1024 * 1024);
    let limit_bytes = u64::try_from(limit).unwrap_or(u64::MAX);
    if let Some(non_zero) = std::num::NonZeroU64::new(limit_bytes) {
        options.set_memory_limit(gif::MemoryLimit::Bytes(non_zero));
    }
    let mut decoder = options
        .read_info(std::io::Cursor::new(data))
        .map_err(|error| format!("invalid GIF header: {error}"))?;
    let width = usize::from(decoder.width());
    let height = usize::from(decoder.height());
    if width == 0 || height == 0 {
        return Err("GIF image has zero dimension".to_string());
    }
    let pixels = width
        .checked_mul(height)
        .ok_or_else(|| "GIF dimensions overflow".to_string())?;
    if pixels > PERCEPTUAL_MAX_PIXELS {
        return Err(format!(
            "GIF image too large: {pixels} pixels (max {PERCEPTUAL_MAX_PIXELS})"
        ));
    }
    let frame = decoder
        .read_next_frame()
        .map_err(|error| format!("GIF decode failed: {error}"))?
        .ok_or_else(|| "GIF image has no frames".to_string())?;
    let frame_width = usize::from(frame.width);
    let frame_height = usize::from(frame.height);
    if frame_width == 0 || frame_height == 0 {
        return Err("GIF frame has zero dimension".to_string());
    }
    let frame_pixels = frame_width
        .checked_mul(frame_height)
        .ok_or_else(|| "GIF frame dimensions overflow".to_string())?;
    if frame_pixels > PERCEPTUAL_MAX_PIXELS {
        return Err(format!(
            "GIF frame too large: {frame_pixels} pixels (max {PERCEPTUAL_MAX_PIXELS})"
        ));
    }
    let expected = frame_pixels
        .checked_mul(4)
        .ok_or_else(|| "GIF frame output size overflow".to_string())?;
    if frame.buffer.len() != expected {
        return Err(format!(
            "GIF frame pixel data truncated: got {} of {expected} bytes",
            frame.buffer.len()
        ));
    }
    let left = usize::from(frame.left);
    let top = usize::from(frame.top);
    let mut rgb = vec![[0u8; 3]; pixels];
    for y in 0..frame_height {
        let dest_y = top + y;
        if dest_y >= height {
            break;
        }
        for x in 0..frame_width {
            let dest_x = left + x;
            if dest_x >= width {
                continue;
            }
            let at = (y * frame_width + x) * 4;
            rgb[dest_y * width + dest_x] =
                [frame.buffer[at], frame.buffer[at + 1], frame.buffer[at + 2]];
        }
    }
    Ok(RgbImage { width, height, rgb })
}

/// Decode a PNG, JPEG, BMP, PNM (P2/P3/P5/P6), WebP, or GIF image and
/// compute its perceptual hash. Formats are sniffed from magic bytes
/// first; `extension` is only a fallback for payloads without a
/// recognized magic. Returns a human error string for unsupported
/// formats or malformed/oversized images.
pub fn perceptual_hash_bytes(
    data: &[u8],
    extension: &str,
) -> std::result::Result<PerceptualHash, String> {
    let ext = extension.trim_start_matches('.').to_ascii_lowercase();
    let format = sniff_image_format(data)
        .or_else(|| format_from_extension(&ext))
        .ok_or_else(|| format!("unsupported image extension `{ext}`"))?;
    let image = match format {
        ImageFormat::Bmp => decode_bmp(data)?,
        ImageFormat::Pnm => decode_pnm(data)?,
        ImageFormat::Png => decode_png(data)?,
        ImageFormat::Jpeg => decode_jpeg(data)?,
        ImageFormat::WebP => decode_webp(data)?,
        ImageFormat::Gif => decode_gif(data)?,
    };
    Ok(perceptual_hash_image(&image))
}

fn perceptual_hash_file(path: &Path, ext: &str, size: u64) -> Result<Option<PerceptualHash>> {
    if !is_perceptual_extension(ext) {
        return Ok(None);
    }
    if size > PERCEPTUAL_MAX_FILE_BYTES {
        return Err(VaultError::InvalidInput(format!(
            "image {} is {size} bytes (perceptual decode cap {PERCEPTUAL_MAX_FILE_BYTES})",
            path.display()
        )));
    }
    let data = fs::read(path)?;
    perceptual_hash_bytes(&data, ext)
        .map(Some)
        .map_err(VaultError::InvalidInput)
}

// ---------------------------------------------------------------------------
// Report types
// ---------------------------------------------------------------------------

/// Where a duplicate member came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum MemberOrigin {
    Live {
        /// Canonical live scan root.
        root: String,
    },
    Snapshot {
        seq: u64,
        tag: String,
    },
}

impl MemberOrigin {
    /// True for a live filesystem member (the only kind a cleanup plan
    /// may ever target).
    #[must_use]
    pub fn is_live(&self) -> bool {
        matches!(self, Self::Live { .. })
    }
}

/// One file occurrence in a duplicate cluster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateMember {
    pub origin: MemberOrigin,
    /// Live root (canonical) or the snapshot's recorded source path.
    pub source: String,
    /// Absolute path for live members; snapshot-relative path for
    /// snapshot members.
    pub path: String,
    pub size: u64,
    pub modified_ms: u64,
    /// Number of content-defined chunks in the file.
    pub chunks: usize,
    /// Content fingerprint over the ordered chunk hashes.
    pub fingerprint: String,
}

/// Why two or more files were grouped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterEvidence {
    pub kind: String,
    pub detail: String,
}

/// Category of a duplicate cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DuplicateKind {
    Exact,
    Near,
    Perceptual,
}

impl DuplicateKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Near => "near",
            Self::Perceptual => "perceptual",
        }
    }
}

/// Deterministic policy suggestion for a cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DuplicatePolicy {
    NewestWins,
    LargestWins,
    KeepAll,
    DecideLater,
}

impl DuplicatePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NewestWins => "newest-wins",
            Self::LargestWins => "largest-wins",
            Self::KeepAll => "keep-all",
            Self::DecideLater => "decide-later",
        }
    }

    /// Parse a CLI policy spelling.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "newest-wins" | "newest" => Some(Self::NewestWins),
            "largest-wins" | "largest" => Some(Self::LargestWins),
            "keep-all" | "keep" => Some(Self::KeepAll),
            "decide-later" | "later" | "review" => Some(Self::DecideLater),
            _ => None,
        }
    }
}

/// One duplicate/similarity cluster with deterministic ordering and
/// explainable evidence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DuplicateCluster {
    /// Deterministic cluster id derived from the member set.
    pub id: String,
    pub kind: DuplicateKind,
    pub members: Vec<DuplicateMember>,
    /// Bytes that could be saved by keeping one copy (potential upper
    /// bound for near/perceptual clusters; exact for exact clusters).
    pub reclaimable_bytes: u64,
    /// True only for exact duplicates (Trust law: similar files always
    /// require review).
    pub auto_selectable: bool,
    pub evidence: Vec<ClusterEvidence>,
    pub suggested_policy: DuplicatePolicy,
    pub policy_reason: String,
    /// Paths that the suggested policy would keep (empty for
    /// `decide-later`).
    pub suggested_keep: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_jaccard: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_jaccard: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_chunks: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hamming: Option<u32>,
}

/// Scanner options (filters apply to both live files and snapshot files).
#[derive(Clone, Debug)]
pub struct DuplicateOptions {
    pub min_jaccard: f64,
    pub chunk_sizes: ChunkSizes,
    pub min_file_size: u64,
    pub max_file_size: Option<u64>,
    /// Lower-case extensions without a leading dot; empty = all files.
    pub extensions: Vec<String>,
    pub perceptual: bool,
    /// Combined `aHash` + `dHash` Hamming distance threshold (0..=128).
    pub perceptual_max_distance: u32,
    /// Cap on accepted files per source collection (bounded scan).
    pub max_files: Option<usize>,
    /// Cap on candidate pairs explored during similarity clustering.
    pub max_candidate_pairs: usize,
}

impl Default for DuplicateOptions {
    fn default() -> Self {
        Self {
            min_jaccard: DEFAULT_MIN_JACCARD,
            chunk_sizes: ChunkSizes::default(),
            min_file_size: 0,
            max_file_size: None,
            extensions: Vec::new(),
            perceptual: true,
            perceptual_max_distance: DEFAULT_PERCEPTUAL_DISTANCE,
            max_files: None,
            max_candidate_pairs: DEFAULT_MAX_CANDIDATE_PAIRS,
        }
    }
}

/// Progress callback payload (files/bytes accepted so far, with totals
/// known after the metadata pass).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateProgress {
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

/// Full duplicate/similarity scan report.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DuplicateReport {
    /// Canonical live roots scanned (sorted, unique).
    pub roots: Vec<String>,
    /// Snapshot sequence numbers scanned (sorted).
    pub snapshots_scanned: Vec<u64>,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub skipped_symlinks: u64,
    pub skipped_hardlinks: u64,
    pub skipped_oversized: u64,
    pub skipped_filtered: u64,
    /// True when a scan or candidate-pair cap stopped work early.
    pub truncated: bool,
    pub errors: Vec<ScanIssue>,
    pub exact_clusters: Vec<DuplicateCluster>,
    pub near_clusters: Vec<DuplicateCluster>,
    pub perceptual_clusters: Vec<DuplicateCluster>,
    pub exact_reclaimable_bytes: u64,
    /// Upper-bound bytes in similar (near + perceptual) clusters;
    /// review required before any cleanup.
    pub similar_potential_bytes: u64,
}

// ---------------------------------------------------------------------------
// Internal scan records
// ---------------------------------------------------------------------------

struct Record {
    member: DuplicateMember,
    chunk_seq: Vec<[u8; 32]>,
    chunk_uniques: Vec<[u8; 32]>,
    perceptual: Option<PerceptualHash>,
}

#[derive(Default)]
struct ScanCounters {
    skipped_symlinks: u64,
    skipped_hardlinks: u64,
    skipped_oversized: u64,
    skipped_filtered: u64,
    truncated: bool,
}

struct LiveFile {
    path: PathBuf,
    path_display: String,
    root_display: String,
    size: u64,
    modified_ms: u64,
}

struct LiveCollect {
    roots: Vec<String>,
    files: Vec<LiveFile>,
    bytes: u64,
}

fn extension_allowed(path: &Path, extensions: &[String]) -> bool {
    if extensions.is_empty() {
        return true;
    }
    extension_lower(path).is_some_and(|ext| extensions.contains(&ext))
}

fn normalize_extensions(extensions: &[String]) -> Vec<String> {
    let mut normalized: Vec<String> = extensions
        .iter()
        .map(|ext| ext.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|ext| !ext.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();
    normalized
}

fn passes_size_filters(size: u64, opts: &DuplicateOptions, counters: &mut ScanCounters) -> bool {
    if opts.max_file_size.is_some_and(|max| size > max) {
        counters.skipped_oversized += 1;
        return false;
    }
    if size < opts.min_file_size {
        counters.skipped_filtered += 1;
        return false;
    }
    true
}

#[allow(clippy::too_many_lines)]
fn collect_live_files(
    roots: &[PathBuf],
    opts: &DuplicateOptions,
    extensions: &[String],
    errors: &mut Vec<ScanIssue>,
    counters: &mut ScanCounters,
) -> Result<LiveCollect> {
    let mut canonical_roots: Vec<String> = Vec::new();
    let mut files: Vec<LiveFile> = Vec::new();
    let mut seen_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut stopped = false;

    let mut sorted_roots: Vec<PathBuf> = roots.to_vec();
    sorted_roots.sort();
    for root in sorted_roots {
        if stopped {
            break;
        }
        let link_metadata = fs::symlink_metadata(&root).map_err(|error| {
            VaultError::InvalidInput(format!(
                "cannot read duplicate scan root {}: {error}",
                root.display()
            ))
        })?;
        if link_metadata.file_type().is_symlink() {
            return Err(VaultError::InvalidInput(format!(
                "refusing to follow symlink scan root {}",
                root.display()
            )));
        }
        let root_canon = fs::canonicalize(&root)?;
        let root_display = root_canon.display().to_string();
        if !canonical_roots.contains(&root_display) {
            canonical_roots.push(root_display.clone());
        }
        let target_meta = fs::symlink_metadata(&root_canon)?;
        if !target_meta.is_file() && !target_meta.is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "duplicate scan root is not a file or directory: {}",
                root.display()
            )));
        }
        let root_is_file = target_meta.is_file();
        let mut stack: Vec<(PathBuf, bool)> = vec![(root_canon.clone(), root_is_file)];
        while let Some((path, is_file)) = stack.pop() {
            if stopped {
                break;
            }
            if is_file {
                // Root itself is a single file.
                let meta = fs::symlink_metadata(&path)?;
                if let Some(limit) = opts.max_files {
                    if files.len() >= limit {
                        counters.truncated = true;
                        stopped = true;
                        break;
                    }
                }
                if !passes_size_filters(meta.len(), opts, counters) {
                    continue;
                }
                if !extension_allowed(&path, extensions) {
                    counters.skipped_filtered += 1;
                    continue;
                }
                if seen_paths.insert(path.clone()) {
                    files.push(LiveFile {
                        path_display: path.display().to_string(),
                        path,
                        root_display: root_display.clone(),
                        size: meta.len(),
                        modified_ms: mtime_ms(&meta),
                    });
                }
                continue;
            }
            let entries = match fs::read_dir(&path) {
                Ok(iter) => {
                    let mut list: Vec<(String, PathBuf)> = Vec::new();
                    let mut errored = false;
                    for entry in iter {
                        match entry {
                            Ok(entry) => list.push((
                                entry.file_name().to_string_lossy().into_owned(),
                                entry.path(),
                            )),
                            Err(error) => {
                                errored = true;
                                errors.push(ScanIssue {
                                    path: path.display().to_string(),
                                    error: error.to_string(),
                                });
                            }
                        }
                    }
                    if errored && list.is_empty() {
                        continue;
                    }
                    list.sort_by(|a, b| a.0.cmp(&b.0));
                    list
                }
                Err(error) => {
                    errors.push(ScanIssue {
                        path: path.display().to_string(),
                        error: error.to_string(),
                    });
                    continue;
                }
            };
            let mut children: Vec<PathBuf> = Vec::new();
            for (_, child) in entries {
                let meta = match fs::symlink_metadata(&child) {
                    Ok(meta) => meta,
                    Err(error) => {
                        errors.push(ScanIssue {
                            path: child.display().to_string(),
                            error: error.to_string(),
                        });
                        continue;
                    }
                };
                let file_type = meta.file_type();
                if file_type.is_symlink() {
                    counters.skipped_symlinks += 1;
                    continue;
                }
                if file_type.is_dir() {
                    children.push(child);
                    continue;
                }
                if !file_type.is_file() {
                    continue;
                }
                if hardlink_key(&meta).is_some_and(|key| !seen_inodes.insert(key)) {
                    counters.skipped_hardlinks += 1;
                    continue;
                }
                if !passes_size_filters(meta.len(), opts, counters) {
                    continue;
                }
                if !extension_allowed(&child, extensions) {
                    counters.skipped_filtered += 1;
                    continue;
                }
                if let Some(limit) = opts.max_files {
                    if files.len() >= limit {
                        counters.truncated = true;
                        stopped = true;
                        break;
                    }
                }
                if seen_paths.insert(child.clone()) {
                    files.push(LiveFile {
                        path_display: child.display().to_string(),
                        path: child,
                        root_display: root_display.clone(),
                        size: meta.len(),
                        modified_ms: mtime_ms(&meta),
                    });
                }
            }
            // Push children in reverse so the smallest name is visited first.
            for child in children.into_iter().rev() {
                stack.push((child, false));
            }
        }
    }

    files.sort_by(|a, b| a.path_display.cmp(&b.path_display));
    let bytes = files
        .iter()
        .fold(0u64, |sum, file| sum.saturating_add(file.size));
    canonical_roots.sort();
    canonical_roots.dedup();
    Ok(LiveCollect {
        roots: canonical_roots,
        files,
        bytes,
    })
}

fn snapshot_file_chunks(inode: &limnifs_core::inode::Inode) -> Option<Vec<[u8; 32]>> {
    match &inode.content_handle {
        ContentHandle::InlineData(data) => {
            if data.is_empty() {
                Some(Vec::new())
            } else {
                Some(vec![hash_section(data)])
            }
        }
        ContentHandle::SliceMap(slices) => Some(
            slices
                .iter()
                .map(|slice| *slice.drop_id.as_bytes())
                .collect(),
        ),
        ContentHandle::SharedInline(_)
        | ContentHandle::Directory(_)
        | ContentHandle::Symlink(_)
        | ContentHandle::Device(_)
        | ContentHandle::Pipe(_) => None,
    }
}

#[allow(clippy::too_many_lines)]
fn collect_vault_records(
    vault: &Vault,
    seqs: &[u64],
    opts: &DuplicateOptions,
    extensions: &[String],
    remaining_files: Option<usize>,
    errors: &mut Vec<ScanIssue>,
    counters: &mut ScanCounters,
) -> Result<(Vec<Record>, Vec<u64>)> {
    let mut selected: Vec<&SnapshotEntry> = Vec::new();
    if seqs.is_empty() {
        selected.extend(vault.snapshots().iter());
    } else {
        let want: BTreeSet<u64> = seqs.iter().copied().collect();
        for seq in &want {
            if !vault.snapshots().iter().any(|entry| entry.seq == *seq) {
                return Err(VaultError::SnapshotNotFound(*seq));
            }
        }
        selected.extend(
            vault
                .snapshots()
                .iter()
                .filter(|entry| want.contains(&entry.seq)),
        );
    }
    let mut records = Vec::new();
    let mut scanned = Vec::new();
    let mut stopped = false;
    for entry in selected {
        if stopped {
            break;
        }
        scanned.push(entry.seq);
        let manifest = vault.manifest_bytes(entry.seq)?;
        let (blob, root_inode) = parse_manifest(&manifest)?;
        let paths = query::path_map(&blob, root_inode)?;
        for (path, info) in &paths {
            if path.as_os_str().is_empty() {
                continue;
            }
            if query::is_symlink(info.mode) {
                counters.skipped_symlinks += 1;
                continue;
            }
            if !query::is_regular_file(info.mode) {
                continue;
            }
            if !passes_size_filters(info.size, opts, counters) {
                continue;
            }
            if !extension_allowed(path, extensions) {
                counters.skipped_filtered += 1;
                continue;
            }
            if let Some(limit) = remaining_files {
                if records.len() >= limit {
                    counters.truncated = true;
                    stopped = true;
                    break;
                }
            }
            let rel = path.to_string_lossy().replace('\\', "/");
            let Some(inode) = blob.inode_by_number(info.inode_number) else {
                errors.push(ScanIssue {
                    path: format!("snapshot:{}:{rel}", entry.seq),
                    error: format!("inode {} missing from metadata", info.inode_number),
                });
                continue;
            };
            let Some(chunk_seq) = snapshot_file_chunks(inode) else {
                errors.push(ScanIssue {
                    path: format!("snapshot:{}:{rel}", entry.seq),
                    error: "regular file has no chunk content handle".to_string(),
                });
                continue;
            };
            let chunk_uniques = canonical_chunk_uniques(&chunk_seq);
            let fingerprint = fingerprint_from_hashes(&chunk_seq);
            records.push(Record {
                member: DuplicateMember {
                    origin: MemberOrigin::Snapshot {
                        seq: entry.seq,
                        tag: entry.tag.clone(),
                    },
                    source: entry.source.clone(),
                    path: rel,
                    size: info.size,
                    modified_ms: info.mtime_ns / 1_000_000,
                    chunks: chunk_seq.len(),
                    fingerprint,
                },
                chunk_seq,
                chunk_uniques,
                perceptual: None,
            });
        }
    }
    scanned.sort_unstable();
    Ok((records, scanned))
}

// ---------------------------------------------------------------------------
// Public scan entry points
// ---------------------------------------------------------------------------

fn validate_options(opts: &DuplicateOptions) -> Result<Vec<String>> {
    if !opts.min_jaccard.is_finite() || opts.min_jaccard <= 0.0 || opts.min_jaccard > 1.0 {
        return Err(VaultError::InvalidInput(format!(
            "min_jaccard must be in (0, 1], got {}",
            opts.min_jaccard
        )));
    }
    ChunkSizes::new(
        opts.chunk_sizes.min,
        opts.chunk_sizes.avg,
        opts.chunk_sizes.max,
    )?;
    if opts.perceptual_max_distance > 128 {
        return Err(VaultError::InvalidInput(format!(
            "perceptual max distance must be <= 128, got {}",
            opts.perceptual_max_distance
        )));
    }
    if opts.max_candidate_pairs == 0 {
        return Err(VaultError::InvalidInput(
            "max_candidate_pairs must be > 0".to_string(),
        ));
    }
    Ok(normalize_extensions(&opts.extensions))
}

/// Scan live directories only.
pub fn scan_live_duplicates(roots: &[PathBuf], opts: &DuplicateOptions) -> Result<DuplicateReport> {
    let mut noop = |_progress: DuplicateProgress| true;
    scan_duplicates_with_progress(None, roots, &[], opts, &mut noop)
}

/// Scan vault snapshots only (all snapshots when `seqs` is empty).
pub fn scan_vault_duplicates(
    vault: &Vault,
    seqs: &[u64],
    opts: &DuplicateOptions,
) -> Result<DuplicateReport> {
    let mut noop = |_progress: DuplicateProgress| true;
    scan_duplicates_with_progress(Some(vault), &[], seqs, opts, &mut noop)
}

/// Scan live directories and/or vault snapshots into one clustered report.
pub fn scan_duplicates(
    vault: Option<&Vault>,
    roots: &[PathBuf],
    seqs: &[u64],
    opts: &DuplicateOptions,
) -> Result<DuplicateReport> {
    let mut noop = |_progress: DuplicateProgress| true;
    scan_duplicates_with_progress(vault, roots, seqs, opts, &mut noop)
}

/// Like [`scan_duplicates`], with a progress callback that may return
/// `false` to cancel (returns [`VaultError::Cancelled`]).
#[allow(clippy::too_many_lines)]
pub fn scan_duplicates_with_progress(
    vault: Option<&Vault>,
    roots: &[PathBuf],
    seqs: &[u64],
    opts: &DuplicateOptions,
    on_progress: &mut dyn FnMut(DuplicateProgress) -> bool,
) -> Result<DuplicateReport> {
    let extensions = validate_options(opts)?;
    let mut errors: Vec<ScanIssue> = Vec::new();
    let mut counters = ScanCounters::default();

    let live = if roots.is_empty() {
        LiveCollect {
            roots: Vec::new(),
            files: Vec::new(),
            bytes: 0,
        }
    } else {
        collect_live_files(roots, opts, &extensions, &mut errors, &mut counters)?
    };

    let (vault_records, snapshots_scanned) = if let Some(vault) = vault {
        let remaining = opts
            .max_files
            .map(|max| max.saturating_sub(live.files.len()));
        if remaining == Some(0) && !vault.snapshots().is_empty() && !seqs.is_empty() {
            counters.truncated = true;
            (Vec::new(), Vec::new())
        } else {
            collect_vault_records(
                vault,
                seqs,
                opts,
                &extensions,
                remaining,
                &mut errors,
                &mut counters,
            )?
        }
    } else {
        (Vec::new(), Vec::new())
    };

    let total_files = live.files.len() as u64 + vault_records.len() as u64;
    let vault_bytes = vault_records
        .iter()
        .fold(0u64, |sum, record| sum.saturating_add(record.member.size));
    let total_bytes = live.bytes.saturating_add(vault_bytes);
    let initial = DuplicateProgress {
        files_done: vault_records.len() as u64,
        files_total: total_files,
        bytes_done: vault_bytes,
        bytes_total: total_bytes,
    };
    if !on_progress(initial) {
        return Err(VaultError::Cancelled);
    }

    let mut records = vault_records;
    let mut files_done = records.len() as u64;
    let mut bytes_done = vault_bytes;

    for live_file in &live.files {
        let mut hashes: Option<Vec<[u8; 32]>> = None;
        match File::open(&live_file.path) {
            Ok(mut file) => match chunk_hashes_from_reader(&mut file, opts.chunk_sizes) {
                Ok(value) => hashes = Some(value),
                Err(error) => errors.push(ScanIssue {
                    path: live_file.path_display.clone(),
                    error: error.to_string(),
                }),
            },
            Err(error) => errors.push(ScanIssue {
                path: live_file.path_display.clone(),
                error: error.to_string(),
            }),
        }
        let Some(chunk_seq) = hashes else {
            files_done += 1;
            bytes_done = bytes_done.saturating_add(live_file.size);
            if !on_progress(DuplicateProgress {
                files_done,
                files_total: total_files,
                bytes_done,
                bytes_total: total_bytes,
            }) {
                return Err(VaultError::Cancelled);
            }
            continue;
        };
        let mut perceptual = None;
        if opts.perceptual {
            if let Some(ext) = extension_lower(&live_file.path) {
                if is_perceptual_extension(&ext) {
                    match perceptual_hash_file(&live_file.path, &ext, live_file.size) {
                        Ok(value) => perceptual = value,
                        Err(error) => errors.push(ScanIssue {
                            path: live_file.path_display.clone(),
                            error: error.to_string(),
                        }),
                    }
                }
            }
        }
        let chunk_uniques = canonical_chunk_uniques(&chunk_seq);
        let fingerprint = fingerprint_from_hashes(&chunk_seq);
        records.push(Record {
            member: DuplicateMember {
                origin: MemberOrigin::Live {
                    root: live_file.root_display.clone(),
                },
                source: live_file.root_display.clone(),
                path: live_file.path_display.clone(),
                size: live_file.size,
                modified_ms: live_file.modified_ms,
                chunks: chunk_seq.len(),
                fingerprint,
            },
            chunk_seq,
            chunk_uniques,
            perceptual,
        });
        files_done += 1;
        bytes_done = bytes_done.saturating_add(live_file.size);
        if !on_progress(DuplicateProgress {
            files_done,
            files_total: total_files,
            bytes_done,
            bytes_total: total_bytes,
        }) {
            return Err(VaultError::Cancelled);
        }
    }

    records.sort_by(|a, b| member_cmp(&a.member, &b.member));
    let clustered = cluster_records(&records, opts);
    if clustered.truncated {
        counters.truncated = true;
    }
    errors.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.error.cmp(&b.error)));
    let total_files_scanned = records.len();
    let bytes_scanned_total = records
        .iter()
        .fold(0u64, |sum, record| sum.saturating_add(record.member.size));

    Ok(DuplicateReport {
        roots: live.roots,
        snapshots_scanned,
        files_scanned: total_files_scanned,
        bytes_scanned: bytes_scanned_total,
        skipped_symlinks: counters.skipped_symlinks,
        skipped_hardlinks: counters.skipped_hardlinks,
        skipped_oversized: counters.skipped_oversized,
        skipped_filtered: counters.skipped_filtered,
        truncated: counters.truncated,
        errors,
        exact_clusters: clustered.exact_clusters,
        near_clusters: clustered.near_clusters,
        perceptual_clusters: clustered.perceptual_clusters,
        exact_reclaimable_bytes: clustered.exact_reclaimable,
        similar_potential_bytes: clustered.similar_potential,
    })
}

// ---------------------------------------------------------------------------
// Clustering
// ---------------------------------------------------------------------------

struct Clustered {
    exact_clusters: Vec<DuplicateCluster>,
    near_clusters: Vec<DuplicateCluster>,
    perceptual_clusters: Vec<DuplicateCluster>,
    exact_reclaimable: u64,
    similar_potential: u64,
    truncated: bool,
}

fn member_cmp(a: &DuplicateMember, b: &DuplicateMember) -> std::cmp::Ordering {
    a.path
        .cmp(&b.path)
        .then_with(|| a.source.cmp(&b.source))
        .then_with(|| origin_seq(&a.origin).cmp(&origin_seq(&b.origin)))
        .then_with(|| origin_tag(&a.origin).cmp(&origin_tag(&b.origin)))
}

fn origin_seq(origin: &MemberOrigin) -> u64 {
    match origin {
        MemberOrigin::Live { .. } => 0,
        MemberOrigin::Snapshot { seq, .. } => *seq,
    }
}

fn origin_tag(origin: &MemberOrigin) -> String {
    match origin {
        MemberOrigin::Live { .. } => String::new(),
        MemberOrigin::Snapshot { tag, .. } => tag.clone(),
    }
}

fn cluster_id(prefix: &str, members: &[DuplicateMember]) -> String {
    let mut input = String::new();
    for member in members {
        match &member.origin {
            MemberOrigin::Live { root } => {
                let _ = writeln!(input, "live|{root}|{}", member.path);
            }
            MemberOrigin::Snapshot { seq, tag } => {
                let _ = writeln!(input, "snap|{seq}|{tag}|{}|{}", member.source, member.path);
            }
        }
    }
    let digest = hash_section(input.as_bytes());
    format!("{prefix}-{}", hex_lower(&digest[..8]))
}

fn first_path(cluster: &DuplicateCluster) -> &str {
    cluster
        .members
        .first()
        .map_or("", |member| member.path.as_str())
}

fn suggest_policy(
    kind: DuplicateKind,
    members: &[DuplicateMember],
) -> (DuplicatePolicy, String, Vec<String>) {
    let label = match kind {
        DuplicateKind::Exact => "exact duplicates",
        DuplicateKind::Near => "near duplicates",
        DuplicateKind::Perceptual => "perceptually similar files",
    };
    if kind == DuplicateKind::Exact {
        let mut sorted: Vec<&DuplicateMember> = members.iter().collect();
        sorted.sort_by(|a, b| {
            b.modified_ms
                .cmp(&a.modified_ms)
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.source.cmp(&b.source))
        });
        let keep = sorted.first().map(|m| m.path.clone()).into_iter().collect();
        return (
            DuplicatePolicy::NewestWins,
            format!(
                "{label}: identical content; keep the newest copy (by modified time), review the others"
            ),
            keep,
        );
    }
    let sizes: BTreeSet<u64> = members.iter().map(|member| member.size).collect();
    let mtimes: BTreeSet<u64> = members.iter().map(|member| member.modified_ms).collect();
    if sizes.len() > 1 {
        let mut sorted: Vec<&DuplicateMember> = members.iter().collect();
        sorted.sort_by(|a, b| {
            b.size
                .cmp(&a.size)
                .then_with(|| b.modified_ms.cmp(&a.modified_ms))
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.source.cmp(&b.source))
        });
        let keep = sorted.first().map(|m| m.path.clone()).into_iter().collect();
        (
            DuplicatePolicy::LargestWins,
            format!(
                "{label}: sizes differ; largest member is the likely original — review required (similar files are never auto-selected)"
            ),
            keep,
        )
    } else if mtimes.len() > 1 {
        let mut sorted: Vec<&DuplicateMember> = members.iter().collect();
        sorted.sort_by(|a, b| {
            b.modified_ms
                .cmp(&a.modified_ms)
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.source.cmp(&b.source))
        });
        let keep = sorted.first().map(|m| m.path.clone()).into_iter().collect();
        (
            DuplicatePolicy::NewestWins,
            format!("{label}: same size; newest modified candidate suggested — review required"),
            keep,
        )
    } else {
        (
            DuplicatePolicy::DecideLater,
            format!("{label}: same size and timestamps; review manually"),
            Vec::new(),
        )
    }
}

fn set_overlap(a: &[[u8; 32]], b: &[[u8; 32]]) -> (usize, f64) {
    let (mut i, mut j, mut shared) = (0usize, 0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                shared += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let union = a.len() + b.len() - shared;
    let jaccard = if union == 0 {
        0.0
    } else {
        shared as f64 / union as f64
    };
    (shared, jaccard)
}

fn find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn union(parent: &mut [usize], a: usize, b: usize) {
    let ra = find(parent, a);
    let rb = find(parent, b);
    if ra != rb {
        parent[rb] = ra;
    }
}

struct Rep {
    member_indices: Vec<usize>,
    chunk_uniques: Vec<[u8; 32]>,
}

fn build_exact_cluster(members: Vec<DuplicateMember>, reclaimable: u64) -> DuplicateCluster {
    let (suggested_policy, policy_reason, suggested_keep) =
        suggest_policy(DuplicateKind::Exact, &members);
    let chunks = members.first().map_or(0, |member| member.chunks);
    let fingerprint = members
        .first()
        .map_or_else(String::new, |member| member.fingerprint.clone());
    let sources: BTreeSet<&str> = members
        .iter()
        .map(|member| member.source.as_str())
        .collect();
    let evidence = vec![
        ClusterEvidence {
            kind: "content".to_string(),
            detail: format!(
                "byte-identical content fingerprint {fingerprint} across {chunks} chunk(s)"
            ),
        },
        ClusterEvidence {
            kind: "scope".to_string(),
            detail: format!(
                "{} copy/copies from {} source(s), {} bytes each",
                members.len(),
                sources.len(),
                members.first().map_or(0, |member| member.size),
            ),
        },
    ];
    DuplicateCluster {
        id: cluster_id("exact", &members),
        kind: DuplicateKind::Exact,
        members,
        reclaimable_bytes: reclaimable,
        auto_selectable: true,
        evidence,
        suggested_policy,
        policy_reason,
        suggested_keep,
        min_jaccard: Some(1.0),
        max_jaccard: Some(1.0),
        shared_chunks: Some(chunks),
        max_hamming: None,
    }
}

#[allow(clippy::too_many_lines)]
fn cluster_near(
    records: &[Record],
    reps: &[Rep],
    opts: &DuplicateOptions,
) -> (Vec<DuplicateCluster>, u64, bool) {
    let mut chunk_to_reps: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
    for (rep_idx, rep) in reps.iter().enumerate() {
        for chunk in &rep.chunk_uniques {
            chunk_to_reps.entry(*chunk).or_default().push(rep_idx);
        }
    }
    let mut pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut truncated = false;
    'buckets: for indices in chunk_to_reps.values() {
        if indices.len() < 2 {
            continue;
        }
        for i in 0..indices.len() {
            for j in (i + 1)..indices.len() {
                if pairs.len() >= opts.max_candidate_pairs {
                    truncated = true;
                    break 'buckets;
                }
                let (a, b) = (indices[i], indices[j]);
                pairs.insert((a.min(b), a.max(b)));
            }
        }
    }

    let mut parent: Vec<usize> = (0..reps.len()).collect();
    let mut edges: Vec<(usize, f64, usize)> = Vec::new();
    for (a, b) in pairs {
        let (shared, jaccard) = set_overlap(&reps[a].chunk_uniques, &reps[b].chunk_uniques);
        if shared > 0 && jaccard >= opts.min_jaccard {
            union(&mut parent, a, b);
            edges.push((a, jaccard, shared));
        }
    }

    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..reps.len() {
        let root = find(&mut parent, idx);
        components.entry(root).or_default().push(idx);
    }
    let mut comp_stats: BTreeMap<usize, (f64, f64, usize)> = BTreeMap::new();
    for (a, jaccard, shared) in &edges {
        let root = find(&mut parent, *a);
        let stats = comp_stats
            .entry(root)
            .or_insert((*jaccard, *jaccard, *shared));
        if *jaccard < stats.0 {
            stats.0 = *jaccard;
        }
        if *jaccard > stats.1 {
            stats.1 = *jaccard;
        }
        if *shared > stats.2 {
            stats.2 = *shared;
        }
    }

    let mut clusters = Vec::new();
    let mut potential = 0u64;
    for (root, rep_indices) in components {
        if rep_indices.len() < 2 {
            continue;
        }
        let Some(&(min_j, max_j, max_shared)) = comp_stats.get(&root) else {
            continue;
        };
        let mut member_indices: Vec<usize> = rep_indices
            .iter()
            .flat_map(|&rep| reps[rep].member_indices.iter().copied())
            .collect();
        member_indices.sort_by(|&a, &b| member_cmp(&records[a].member, &records[b].member));
        member_indices.dedup();
        let members: Vec<DuplicateMember> = member_indices
            .iter()
            .map(|&idx| records[idx].member.clone())
            .collect();
        if members.len() < 2 {
            continue;
        }
        let total = members
            .iter()
            .fold(0u64, |sum, member| sum.saturating_add(member.size));
        let max_size = members.iter().map(|member| member.size).max().unwrap_or(0);
        let min_size = members.iter().map(|member| member.size).min().unwrap_or(0);
        let reclaimable = total.saturating_sub(max_size);
        potential = potential.saturating_add(reclaimable);
        let (suggested_policy, policy_reason, suggested_keep) =
            suggest_policy(DuplicateKind::Near, &members);
        let evidence = vec![
            ClusterEvidence {
                kind: "chunks".to_string(),
                detail: format!(
                    "shared content-defined chunks: max {max_shared} shared, Jaccard {min_j:.3}..{max_j:.3} across {} files",
                    members.len()
                ),
            },
            ClusterEvidence {
                kind: "size".to_string(),
                detail: format!("sizes {min_size}..{max_size} bytes"),
            },
        ];
        clusters.push(DuplicateCluster {
            id: cluster_id("near", &members),
            kind: DuplicateKind::Near,
            members,
            reclaimable_bytes: reclaimable,
            auto_selectable: false,
            evidence,
            suggested_policy,
            policy_reason,
            suggested_keep,
            min_jaccard: Some(min_j),
            max_jaccard: Some(max_j),
            shared_chunks: Some(max_shared),
            max_hamming: None,
        });
    }
    clusters.sort_by(|a, b| {
        b.max_jaccard
            .unwrap_or(0.0)
            .total_cmp(&a.max_jaccard.unwrap_or(0.0))
            .then_with(|| first_path(a).cmp(first_path(b)))
    });
    (clusters, potential, truncated)
}

fn neighbors_within(value: u8, radius: u32) -> Vec<u8> {
    if radius >= 8 {
        return (0..=255u8).collect();
    }
    (0..=255u8)
        .filter(|candidate| (candidate ^ value).count_ones() <= radius)
        .collect()
}

#[allow(clippy::too_many_lines)]
fn cluster_perceptual(
    records: &[Record],
    opts: &DuplicateOptions,
) -> (Vec<DuplicateCluster>, u64, bool) {
    let images: Vec<usize> = (0..records.len())
        .filter(|&idx| records[idx].perceptual.is_some())
        .collect();
    if images.len() < 2 {
        return (Vec::new(), 0, false);
    }
    let radius = opts.perceptual_max_distance / (PERCEPTUAL_BANDS as u32);
    let mut buckets: BTreeMap<(u8, u8), Vec<usize>> = BTreeMap::new();
    for (image_idx, &record_idx) in images.iter().enumerate() {
        let hash = records[record_idx].perceptual.expect("filtered image");
        let bytes = hash.as_bytes();
        for (band, &value) in bytes.iter().enumerate() {
            for neighbor in neighbors_within(value, radius) {
                buckets
                    .entry((band as u8, neighbor))
                    .or_default()
                    .push(image_idx);
            }
        }
    }
    let mut pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut truncated = false;
    'buckets: for bucket in buckets.values() {
        if bucket.len() < 2 {
            continue;
        }
        for i in 0..bucket.len() {
            for j in (i + 1)..bucket.len() {
                if pairs.len() >= opts.max_candidate_pairs {
                    truncated = true;
                    break 'buckets;
                }
                let (a, b) = (bucket[i], bucket[j]);
                pairs.insert((a.min(b), a.max(b)));
            }
        }
    }
    let mut parent: Vec<usize> = (0..images.len()).collect();
    let mut edges: Vec<(usize, u32, u32, u32)> = Vec::new();
    for (a, b) in pairs {
        let ha = records[images[a]].perceptual.expect("filtered image");
        let hb = records[images[b]].perceptual.expect("filtered image");
        let combined = ha.distance(&hb);
        if combined <= opts.perceptual_max_distance {
            let ahash_dist = ha.ahash_distance(&hb);
            let dhash_dist = ha.dhash_distance(&hb);
            union(&mut parent, a, b);
            edges.push((a, combined, ahash_dist, dhash_dist));
        }
    }
    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..images.len() {
        let root = find(&mut parent, idx);
        components.entry(root).or_default().push(idx);
    }
    let mut stats: BTreeMap<usize, (u32, u32, u32)> = BTreeMap::new();
    for (a, combined, ahash_dist, dhash_dist) in &edges {
        let root = find(&mut parent, *a);
        let entry = stats
            .entry(root)
            .or_insert((*combined, *ahash_dist, *dhash_dist));
        entry.0 = entry.0.max(*combined);
        entry.1 = entry.1.max(*ahash_dist);
        entry.2 = entry.2.max(*dhash_dist);
    }
    let mut clusters = Vec::new();
    let mut potential = 0u64;
    for (root, image_indices) in components {
        if image_indices.len() < 2 {
            continue;
        }
        let Some(&(worst_combined, worst_average, worst_difference)) = stats.get(&root) else {
            continue;
        };
        let mut member_indices: Vec<usize> = image_indices
            .iter()
            .map(|&image_idx| images[image_idx])
            .collect();
        member_indices.sort_by(|&a, &b| member_cmp(&records[a].member, &records[b].member));
        member_indices.dedup();
        let members: Vec<DuplicateMember> = member_indices
            .iter()
            .map(|&idx| records[idx].member.clone())
            .collect();
        if members.len() < 2 {
            continue;
        }
        let total = members
            .iter()
            .fold(0u64, |sum, member| sum.saturating_add(member.size));
        let max_size = members.iter().map(|member| member.size).max().unwrap_or(0);
        let reclaimable = total.saturating_sub(max_size);
        potential = potential.saturating_add(reclaimable);
        let (suggested_policy, policy_reason, suggested_keep) =
            suggest_policy(DuplicateKind::Perceptual, &members);
        let evidence = vec![ClusterEvidence {
            kind: "perceptual".to_string(),
            detail: format!(
                "aHash+dHash Hamming distance max {worst_combined}/128 (threshold {}; max aHash {worst_average}, dHash {worst_difference})",
                opts.perceptual_max_distance
            ),
        }];
        clusters.push(DuplicateCluster {
            id: cluster_id("perceptual", &members),
            kind: DuplicateKind::Perceptual,
            members,
            reclaimable_bytes: reclaimable,
            auto_selectable: false,
            evidence,
            suggested_policy,
            policy_reason,
            suggested_keep,
            min_jaccard: None,
            max_jaccard: None,
            shared_chunks: None,
            max_hamming: Some(worst_combined),
        });
    }
    clusters.sort_by(|a, b| {
        a.max_hamming
            .unwrap_or(u32::MAX)
            .cmp(&b.max_hamming.unwrap_or(u32::MAX))
            .then_with(|| first_path(a).cmp(first_path(b)))
    });
    (clusters, potential, truncated)
}

#[allow(clippy::too_many_lines)]
fn cluster_records(records: &[Record], opts: &DuplicateOptions) -> Clustered {
    let mut by_key: BTreeMap<Vec<[u8; 32]>, Vec<usize>> = BTreeMap::new();
    for (idx, record) in records.iter().enumerate() {
        by_key
            .entry(record.chunk_seq.clone())
            .or_default()
            .push(idx);
    }
    let mut exact_clusters = Vec::new();
    let mut exact_reclaimable = 0u64;
    let mut reps: Vec<Rep> = Vec::new();
    for (key, mut indices) in by_key {
        indices.sort_by(|&a, &b| member_cmp(&records[a].member, &records[b].member));
        let members: Vec<DuplicateMember> = indices
            .iter()
            .map(|&idx| records[idx].member.clone())
            .collect();
        if indices.len() >= 2 {
            let size = members.first().map_or(0, |member| member.size);
            let reclaimable = size.saturating_mul((members.len() - 1) as u64);
            exact_reclaimable = exact_reclaimable.saturating_add(reclaimable);
            exact_clusters.push(build_exact_cluster(members, reclaimable));
        }
        let first = indices[0];
        if !records[first].chunk_uniques.is_empty() {
            reps.push(Rep {
                member_indices: indices,
                chunk_uniques: records[first].chunk_uniques.clone(),
            });
        }
        let _ = key;
    }
    exact_clusters.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| first_path(a).cmp(first_path(b)))
    });

    let (near_clusters, near_potential, near_truncated) = cluster_near(records, &reps, opts);
    let (perceptual_clusters, perceptual_potential, perceptual_truncated) = if opts.perceptual {
        cluster_perceptual(records, opts)
    } else {
        (Vec::new(), 0, false)
    };
    Clustered {
        exact_clusters,
        near_clusters,
        perceptual_clusters,
        exact_reclaimable,
        similar_potential: near_potential.saturating_add(perceptual_potential),
        truncated: near_truncated || perceptual_truncated,
    }
}

// ---------------------------------------------------------------------------
// Safe cleanup selection (exact-only under the Trust law)
// ---------------------------------------------------------------------------

/// Result of selecting exact-duplicate losers under a policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedCleanup {
    pub policy: DuplicatePolicy,
    pub clusters_selected: usize,
    /// Near + perceptual clusters left for explicit review.
    pub review_only_clusters: usize,
    pub candidates: Vec<CleanupCandidate>,
    /// Live paths kept as the winner of each selected exact cluster.
    pub kept: Vec<String>,
    pub bytes_selected: u64,
    pub notes: Vec<String>,
}

/// Select cleanup candidates from exact clusters only. Snapshot members
/// are never candidates (they are immutable historical copies); near and
/// perceptual clusters are counted but never selected.
pub fn select_exact_cleanup(report: &DuplicateReport, policy: DuplicatePolicy) -> SelectedCleanup {
    let mut candidates: Vec<CleanupCandidate> = Vec::new();
    let mut kept: Vec<String> = Vec::new();
    let mut clusters_selected = 0usize;
    let mut bytes_selected = 0u64;
    if !matches!(
        policy,
        DuplicatePolicy::KeepAll | DuplicatePolicy::DecideLater
    ) {
        for cluster in &report.exact_clusters {
            if !cluster.auto_selectable {
                continue;
            }
            let mut live: Vec<&DuplicateMember> = cluster
                .members
                .iter()
                .filter(|member| member.origin.is_live())
                .collect();
            if live.len() < 2 {
                continue;
            }
            match policy {
                DuplicatePolicy::NewestWins => live.sort_by(|a, b| {
                    b.modified_ms
                        .cmp(&a.modified_ms)
                        .then_with(|| a.path.cmp(&b.path))
                        .then_with(|| a.source.cmp(&b.source))
                }),
                DuplicatePolicy::LargestWins => live.sort_by(|a, b| {
                    b.size
                        .cmp(&a.size)
                        .then_with(|| b.modified_ms.cmp(&a.modified_ms))
                        .then_with(|| a.path.cmp(&b.path))
                        .then_with(|| a.source.cmp(&b.source))
                }),
                DuplicatePolicy::KeepAll | DuplicatePolicy::DecideLater => {}
            }
            let winner = live.remove(0);
            kept.push(winner.path.clone());
            clusters_selected += 1;
            for loser in live {
                candidates.push(CleanupCandidate::new(
                    loser.path.clone(),
                    format!(
                        "exact duplicate cluster {} ({} bytes; keep {} under {})",
                        cluster.id,
                        loser.size,
                        winner.path,
                        policy.as_str()
                    ),
                ));
                bytes_selected = bytes_selected.saturating_add(loser.size);
            }
        }
    }
    candidates.sort_by(|a, b| a.path.cmp(&b.path));
    kept.sort();
    let review_only_clusters = report.near_clusters.len() + report.perceptual_clusters.len();
    let mut notes = vec![
        "only exact duplicates are auto-selected; near and perceptual clusters remain review-only (Trust law)"
            .to_string(),
    ];
    if candidates.is_empty() {
        notes.push("no exact-duplicate losers selected under this policy".to_string());
    }
    if review_only_clusters > 0 {
        notes.push(format!(
            "{review_only_clusters} similar cluster(s) require explicit review and were not selected"
        ));
    }
    SelectedCleanup {
        policy,
        clusters_selected,
        review_only_clusters,
        candidates,
        kept,
        bytes_selected,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    #[test]
    fn streaming_chunker_matches_engine_fastcdc_boundaries() {
        use limnifs_write::chunker::FastCDC;
        let sizes = ChunkSizes::new(1024, 4096, 16_384).expect("sizes");
        let engine = FastCDC::new(sizes.min, sizes.avg, sizes.max).expect("engine");
        for len in [0usize, 17, 1024, 4096, 20_000, 120_000] {
            let data = pattern(len, 7 + len as u64);
            let expected: Vec<[u8; 32]> = engine
                .chunk_slice(&data)
                .iter()
                .map(|chunk| hash_section(chunk))
                .collect();
            let mut reader = std::io::Cursor::new(&data);
            let actual = chunk_hashes_from_reader(&mut reader, sizes).expect("chunk");
            assert_eq!(actual, expected, "chunk hashes differ for len {len}");
        }
    }

    #[test]
    fn perceptual_hash_detects_resized_ppm_variant() {
        fn ppm(width: usize, height: usize) -> Vec<u8> {
            let mut out = format!("P6\n{width} {height}\n255\n").into_bytes();
            for y in 0..height {
                for x in 0..width {
                    let r = ((x * 200) / width.max(1) + 20) as u8;
                    let g = ((y * 180) / height.max(1) + 30) as u8;
                    let b = (((x + y) * 120) / (width + height).max(1) + 40) as u8;
                    out.extend_from_slice(&[r, g, b]);
                }
            }
            out
        }
        let base = perceptual_hash_bytes(&ppm(64, 64), "ppm").expect("base");
        let resized = perceptual_hash_bytes(&ppm(32, 32), "ppm").expect("resized");
        assert!(
            base.distance(&resized) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized distance {} exceeds threshold",
            base.distance(&resized)
        );
    }

    #[test]
    fn perceptual_hash_bmp_round_trip() {
        // 24-bit bottom-up BMP of a simple gradient.
        let (width, height) = (16usize, 16usize);
        let row_size = (width * 3).div_ceil(4) * 4;
        let pixel_bytes = row_size * height;
        let mut bmp = vec![0u8; 54 + pixel_bytes];
        bmp[..2].copy_from_slice(b"BM");
        bmp[2..6].copy_from_slice(&((54 + pixel_bytes) as u32).to_le_bytes());
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&(width as i32).to_le_bytes());
        bmp[22..26].copy_from_slice(&(height as i32).to_le_bytes());
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
        bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
        for y in 0..height {
            for x in 0..width {
                let at = 54 + y * row_size + x * 3;
                // BMP stores B, G, R; the matching PPM below stores R, G, B.
                bmp[at] = ((x + y) * 6) as u8;
                bmp[at + 1] = (y * 12) as u8;
                bmp[at + 2] = (x * 12) as u8;
            }
        }
        let hash = perceptual_hash_bytes(&bmp, "bmp").expect("bmp");
        assert_eq!((hash.width, hash.height), (16, 16));
        let ppm = {
            let mut out = format!("P6\n{width} {height}\n255\n").into_bytes();
            for y in (0..height).rev() {
                for x in 0..width {
                    out.extend_from_slice(&[(x * 12) as u8, (y * 12) as u8, ((x + y) * 6) as u8]);
                }
            }
            out
        };
        let ppm_hash = perceptual_hash_bytes(&ppm, "ppm").expect("ppm");
        assert_eq!(hash.distance(&ppm_hash), 0);
    }

    #[test]
    fn set_overlap_is_jaccard() {
        let a = vec![[1u8; 32], [2u8; 32], [3u8; 32]];
        let b = vec![[2u8; 32], [3u8; 32], [4u8; 32]];
        let (shared, jaccard) = set_overlap(&a, &b);
        assert_eq!(shared, 2);
        assert!((jaccard - 0.5).abs() < 1e-9);
    }

    fn gradient_ppm(width: usize, height: usize) -> Vec<u8> {
        let mut out = format!("P6\n{width} {height}\n255\n").into_bytes();
        for y in 0..height {
            for x in 0..width {
                let r = ((x * 200) / width.max(1) + 20) as u8;
                let g = ((y * 180) / height.max(1) + 30) as u8;
                let b = (((x + y) * 120) / (width + height).max(1) + 40) as u8;
                out.extend_from_slice(&[r, g, b]);
            }
        }
        out
    }

    #[test]
    fn perceptual_extension_gate_covers_png_jpeg_webp_and_gif() {
        for ext in [
            "png", "jpg", "jpeg", "webp", "gif", "PNG", "JPG", "WEBP", "GIF",
        ] {
            assert!(
                is_perceptual_extension(ext.to_ascii_lowercase().as_str()),
                "{ext} must be perceptually hashed"
            );
        }
        for ext in ["heic", "heif", "avif", "tif", "tiff", "mp3", "mp4"] {
            assert!(
                !is_perceptual_extension(ext),
                "{ext} stays outside the perceptual set"
            );
        }
    }

    #[test]
    fn sniff_image_format_recognizes_magic_bytes() {
        assert_eq!(
            sniff_image_format(b"\x89PNG\r\n\x1a\nrest"),
            Some(ImageFormat::Png)
        );
        assert_eq!(
            sniff_image_format(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some(ImageFormat::Jpeg)
        );
        assert_eq!(
            sniff_image_format(b"GIF87a\x01\x00"),
            Some(ImageFormat::Gif)
        );
        assert_eq!(
            sniff_image_format(b"GIF89a\x01\x00"),
            Some(ImageFormat::Gif)
        );
        assert_eq!(
            sniff_image_format(b"RIFF\x12\x00\x00\x00WEBPVP8L"),
            Some(ImageFormat::WebP)
        );
        assert_eq!(sniff_image_format(b"BM\x00\x00"), Some(ImageFormat::Bmp));
        assert_eq!(
            sniff_image_format(b"P6\n1 1\n255\n"),
            Some(ImageFormat::Pnm)
        );
        assert_eq!(sniff_image_format(b"not an image"), None);
        // RIFF containers that are not WebP are not misclassified.
        assert_eq!(sniff_image_format(b"RIFF\x12\x00\x00\x00WAVE"), None);
        assert_eq!(sniff_image_format(b"RIFF\x12\x00\x00\x00WEB"), None);
    }

    #[test]
    fn perceptual_hash_webp_fixtures_and_magic_dispatch() {
        let full = include_bytes!("../tests/fixtures/perceptual/gradient-64.webp");
        let small = include_bytes!("../tests/fixtures/perceptual/gradient-32.webp");
        let full_hash = perceptual_hash_bytes(full, "webp").expect("webp 64");
        let small_hash = perceptual_hash_bytes(small, "webp").expect("webp 32");
        assert_eq!((full_hash.width, full_hash.height), (64, 64));
        assert_eq!((small_hash.width, small_hash.height), (32, 32));
        assert!(
            full_hash.distance(&small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized WebP distance {} exceeds threshold",
            full_hash.distance(&small_hash)
        );
        // Lossless WebP and lossless PNG of the same gradient hash identically.
        let png = include_bytes!("../tests/fixtures/perceptual/gradient-64.png");
        let png_hash = perceptual_hash_bytes(png, "png").expect("png");
        assert_eq!(full_hash.distance(&png_hash), 0);

        // Alpha is ignored (RGB channels only), matching PNG/JPEG.
        let alpha = include_bytes!("../tests/fixtures/perceptual/gradient-64-alpha.webp");
        let alpha_hash = perceptual_hash_bytes(alpha, "webp").expect("alpha webp");
        assert_eq!(
            alpha_hash.distance(&full_hash),
            0,
            "WebP alpha must not change the RGB perceptual hash"
        );

        // Animated WebP containers hash their first frame only.
        let animated = include_bytes!("../tests/fixtures/perceptual/gradient-64-anim.webp");
        let anim_hash = perceptual_hash_bytes(animated, "webp").expect("animated webp");
        assert_eq!(
            anim_hash.distance(&full_hash),
            0,
            "animated WebP first frame must match the static gradient"
        );

        // Lossy WebP stays close to the lossless gradient.
        let lossy = perceptual_hash_bytes(
            include_bytes!("../tests/fixtures/perceptual/gradient-64-lossy.webp"),
            "webp",
        )
        .expect("lossy webp");
        assert!(
            lossy.distance(&full_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "lossy WebP distance {} exceeds threshold",
            lossy.distance(&full_hash)
        );

        // Magic bytes win over a misleading extension, and extensionless
        // payloads still sniff correctly.
        let as_png = perceptual_hash_bytes(full, "png").expect("webp magic as png");
        assert_eq!(as_png.distance(&full_hash), 0);
        let extensionless = perceptual_hash_bytes(full, "").expect("extensionless webp");
        assert_eq!(extensionless.distance(&full_hash), 0);

        // Malformed input is a clean error, never a panic.
        let error = perceptual_hash_bytes(b"not a webp", "webp").expect_err("malformed webp");
        assert!(error.contains("WebP"), "{error}");
        let truncated =
            perceptual_hash_bytes(b"RIFF\x10\x00\x00\x00WEBPVP8L", "webp").expect_err("truncated");
        assert!(truncated.contains("WebP"), "{truncated}");
    }

    #[test]
    fn perceptual_hash_gif_fixtures_and_magic_dispatch() {
        let full = include_bytes!("../tests/fixtures/perceptual/gradient-48.gif");
        let small = include_bytes!("../tests/fixtures/perceptual/gradient-24.gif");
        let full_hash = perceptual_hash_bytes(full, "gif").expect("gif 48");
        let small_hash = perceptual_hash_bytes(small, "gif").expect("gif 24");
        assert_eq!((full_hash.width, full_hash.height), (48, 48));
        assert_eq!((small_hash.width, small_hash.height), (24, 24));
        assert!(
            full_hash.distance(&small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized GIF distance {} exceeds threshold",
            full_hash.distance(&small_hash)
        );

        // GIF magic wins over a misleading extension and works without one.
        let as_jpeg = perceptual_hash_bytes(full, "jpg").expect("gif magic as jpg");
        assert_eq!(as_jpeg.distance(&full_hash), 0);
        let extensionless = perceptual_hash_bytes(full, "").expect("extensionless gif");
        assert_eq!(extensionless.distance(&full_hash), 0);

        // Animated GIFs hash their first frame (static gradient) only.
        let animated = include_bytes!("../tests/fixtures/perceptual/gradient-48-anim.gif");
        let anim_hash = perceptual_hash_bytes(animated, "gif").expect("animated gif");
        assert!(
            anim_hash.distance(&full_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "animated GIF first frame distance {} exceeds threshold",
            anim_hash.distance(&full_hash)
        );

        // Malformed input is a clean error, never a panic.
        let error = perceptual_hash_bytes(b"not a gif", "gif").expect_err("malformed gif");
        assert!(error.contains("GIF"), "{error}");
        let truncated = perceptual_hash_bytes(b"GIF89a\x01\x00\x01\x00", "gif")
            .expect_err("truncated gif header");
        assert!(truncated.contains("GIF"), "{truncated}");
    }

    #[test]
    fn perceptual_hash_png_matches_ppm_and_handles_color_types() {
        let png = include_bytes!("../tests/fixtures/perceptual/gradient-64.png");
        let png_hash = perceptual_hash_bytes(png, "png").expect("png");
        assert_eq!((png_hash.width, png_hash.height), (64, 64));
        let ppm_hash = perceptual_hash_bytes(&gradient_ppm(64, 64), "ppm").expect("ppm");
        assert_eq!(
            png_hash.distance(&ppm_hash),
            0,
            "lossless PNG and PPM of the same pixels must hash identically"
        );

        // Grayscale, RGBA, and palette PNGs all decode to the same raster.
        let gray = include_bytes!("../tests/fixtures/perceptual/gradient-gray-48.png");
        let rgba = include_bytes!("../tests/fixtures/perceptual/gradient-rgba-48.png");
        let palette = include_bytes!("../tests/fixtures/perceptual/gradient-palette-48.png");
        let cases: [(&str, &[u8]); 3] = [
            ("gray", gray.as_slice()),
            ("rgba", rgba.as_slice()),
            ("palette", palette.as_slice()),
        ];
        for (name, bytes) in cases {
            let hash = perceptual_hash_bytes(bytes, "png")
                .unwrap_or_else(|error| panic!("{name} PNG decode failed: {error}"));
            assert_eq!((hash.width, hash.height), (48, 48), "{name}");
        }

        // Extension is matched case-insensitively and accepts a leading dot.
        let uppercase = perceptual_hash_bytes(png, ".PNG").expect("uppercase png");
        assert_eq!(uppercase.distance(&png_hash), 0);

        // Malformed input is a clean error, never a panic.
        let error = perceptual_hash_bytes(b"not a png", "png").expect_err("malformed png");
        assert!(error.contains("PNG"), "{error}");
    }

    #[test]
    fn perceptual_hash_jpeg_fixtures_and_resized_variant() {
        let full = include_bytes!("../tests/fixtures/perceptual/gradient-64.jpg");
        let small = include_bytes!("../tests/fixtures/perceptual/gradient-32.jpg");
        let full_hash = perceptual_hash_bytes(full, "jpg").expect("jpeg 64");
        let small_hash = perceptual_hash_bytes(small, "jpeg").expect("jpeg 32");
        assert_eq!((full_hash.width, full_hash.height), (64, 64));
        assert_eq!((small_hash.width, small_hash.height), (32, 32));
        assert!(
            full_hash.distance(&small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized JPEG distance {} exceeds threshold",
            full_hash.distance(&small_hash)
        );
        // JPEG and lossless PNG of the same gradient stay close.
        let png = include_bytes!("../tests/fixtures/perceptual/gradient-64.png");
        let png_hash = perceptual_hash_bytes(png, "png").expect("png");
        assert!(
            full_hash.distance(&png_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "JPEG/PNG distance {} exceeds threshold",
            full_hash.distance(&png_hash)
        );

        let error = perceptual_hash_bytes(b"not a jpeg", "jpg").expect_err("malformed jpeg");
        assert!(error.contains("JPEG"), "{error}");
    }
}
