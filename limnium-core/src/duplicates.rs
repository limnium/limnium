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
//!   `aHash` + `dHash` (128 bits, rotation-canonicalized) over PNG,
//!   JPEG, BMP, PNM (`P2`/`P3`/`P5`/`P6`), WebP (first frame), GIF
//!   (first frame), TIFF (first page, classic or `BigTIFF`, chunky or
//!   planar), HEIC/HEIF, and AVIF still images, a first-keyframe
//!   fingerprint over AV1 video tracks in ISOBMFF (MP4/MOV) and
//!   Matroska/WebM (MKV/WebM/MKA), plus a 128-bit pitch-contour +
//!   energy-envelope fingerprint over WAV/PCM, MP3, FLAC, Ogg Vorbis,
//!   Ogg Opus, Matroska/WebM audio, M4A/AAC, ALAC, AIFF/AIFC, CAF, and
//!   ADPCM audio. Decoding uses pure-Rust crates (`png`, `zune-jpeg`,
//!   `image-webp`, `gif`, `tiff`, `heifer`, `symphonia`,
//!   `symphonia-opus`, `rustfft`); formats are sniffed from magic bytes,
//!   with the extension as a fallback for malformed payloads. Audio,
//!   image, and video fingerprints never cluster with each other.
//!   HEVC/H.264/VP9 video, TIFF `RGBPalette`, and AIFF ADPCM remain out
//!   of scope (see the module docs in `docs/space-duplicates.md`).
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
/// Default maximum perceptual distance (128-bit `aHash` + `dHash` Hamming,
/// or audio fingerprint Hamming, plus the image mean-luma penalty).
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
// Perceptual similarity (pure Rust image + audio fingerprints)
// ---------------------------------------------------------------------------

/// Which kind of media a [`PerceptualHash`] fingerprints. Audio, image,
/// and video fingerprints are only ever compared within their own kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PerceptualKind {
    #[default]
    Image,
    Audio,
    Video,
}

impl PerceptualKind {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn is_image(&self) -> bool {
        matches!(self, Self::Image)
    }
}

/// Perceptual hash of an image, video keyframe, or audio file. Images
/// and video keyframes use a 64-bit average hash plus a 64-bit
/// difference hash over an 8x8 (resp. 9x8) grayscale grid, canonicalized
/// over the four 90-degree rotations; audio uses 64 bits of pitch
/// contour and 64 bits of energy envelope from a bounded spectral
/// analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerceptualHash {
    pub ahash: u64,
    pub dhash: u64,
    pub width: u32,
    pub height: u32,
    #[serde(default, skip_serializing_if = "PerceptualKind::is_image")]
    pub kind: PerceptualKind,
    /// Mean luma of the sampled image grid (0..=255); `None` for audio.
    /// Used as a small polarity/brightness penalty in [`Self::distance`]
    /// so an inverted image stays distinct from a rotated one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mean_luma: Option<u8>,
}

impl PerceptualHash {
    /// True for an audio fingerprint.
    #[must_use]
    pub fn is_audio(&self) -> bool {
        self.kind == PerceptualKind::Audio
    }

    /// True for a video keyframe fingerprint.
    #[must_use]
    pub fn is_video(&self) -> bool {
        self.kind == PerceptualKind::Video
    }

    /// Combined perceptual distance: 128-bit Hamming distance (`aHash`
    /// 64 + `dHash` 64 for images and video keyframes, or audio
    /// pitch-contour + energy-envelope) plus, for images and video
    /// keyframes, twice the absolute mean-luma delta. Different media
    /// kinds are never similar (`u32::MAX`).
    #[must_use]
    pub fn distance(&self, other: &Self) -> u32 {
        if self.kind != other.kind {
            return u32::MAX;
        }
        let hamming =
            (self.ahash ^ other.ahash).count_ones() + (self.dhash ^ other.dhash).count_ones();
        if self.kind != PerceptualKind::Audio {
            if let (Some(left), Some(right)) = (self.mean_luma, other.mean_luma) {
                return hamming.saturating_add(u32::from(left.abs_diff(right)).saturating_mul(2));
            }
        }
        hamming
    }

    /// `aHash` Hamming distance alone (64 bits); `u32::MAX` across kinds.
    #[must_use]
    pub fn ahash_distance(&self, other: &Self) -> u32 {
        if self.kind != other.kind {
            return u32::MAX;
        }
        (self.ahash ^ other.ahash).count_ones()
    }

    /// `dHash` Hamming distance alone (64 bits); `u32::MAX` across kinds.
    #[must_use]
    pub fn dhash_distance(&self, other: &Self) -> u32 {
        if self.kind != other.kind {
            return u32::MAX;
        }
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

fn is_video_extension(ext_lower: &str) -> bool {
    matches!(ext_lower, "mp4" | "m4v" | "mov")
}

fn is_matroska_extension(ext_lower: &str) -> bool {
    matches!(ext_lower, "mka" | "mkv" | "webm")
}

fn is_matroska_candidate(data: &[u8]) -> bool {
    data.starts_with(&crate::matroska::EBML_MAGIC)
}

fn is_perceptual_extension(ext_lower: &str) -> bool {
    matches!(
        ext_lower,
        "bmp"
            | "ppm"
            | "pgm"
            | "pnm"
            | "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "gif"
            | "tif"
            | "tiff"
            | "heic"
            | "heif"
            | "avif"
    ) || is_video_extension(ext_lower)
        || crate::perceptual_audio::is_audio_extension(ext_lower)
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
    Tiff,
    Heif,
}

fn is_tiff_magic(data: &[u8]) -> bool {
    data.starts_with(b"II\x2A\x00")
        || data.starts_with(b"MM\x00\x2A")
        || (data.len() >= 4
            && ((&data[..2] == b"II" && &data[2..4] == b"\x2B\x00")
                || (&data[..2] == b"MM" && &data[2..4] == b"\x00\x2B")))
}

fn brand_equals(brand: &[u8], expected: &[u8]) -> bool {
    brand == expected
}

/// Major brand and remaining 4-byte compatible brands of a leading
/// ISOBMFF `ftyp` box.
fn ftyp_brands(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if data.len() < 12 || &data[4..8] != b"ftyp" {
        return None;
    }
    let size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let brand_start: usize = if size == 1 { 16 } else { 8 };
    let compatible_start = brand_start.checked_add(8)?;
    let end = if size == 0 || size == 1 {
        data.len()
    } else {
        (size as usize).min(data.len())
    };
    if end < compatible_start {
        return None;
    }
    let major = data.get(brand_start..brand_start + 4)?;
    let compatible = data.get(compatible_start..end)?;
    Some((major, compatible))
}

fn is_heif_image_brand(brand: &[u8]) -> bool {
    brand_equals(brand, b"avif")
        || brand_equals(brand, b"heic")
        || brand_equals(brand, b"heix")
        || brand_equals(brand, b"hevc")
        || brand_equals(brand, b"hevx")
        || brand_equals(brand, b"mif1")
        || brand_equals(brand, b"mif2")
}

fn is_isobmff_image(data: &[u8]) -> bool {
    let Some((major, compatible)) = ftyp_brands(data) else {
        return false;
    };
    if brand_equals(major, b"avis") || brand_equals(major, b"msf1") {
        return false;
    }
    is_heif_image_brand(major) || compatible.chunks_exact(4).any(is_heif_image_brand)
}

fn is_video_ftyp_brand(brand: &[u8]) -> bool {
    [
        b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"av01", b"qt  ",
        b"m4v ", b"dash", b"msdh", b"msix",
    ]
    .iter()
    .any(|expected| brand_equals(brand, expected.as_slice()))
}

fn is_isobmff_video_candidate(data: &[u8]) -> bool {
    ftyp_brands(data).is_some_and(|(major, _)| is_video_ftyp_brand(major))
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
    } else if is_tiff_magic(data) {
        Some(ImageFormat::Tiff)
    } else if is_isobmff_image(data) {
        Some(ImageFormat::Heif)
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
        "tif" | "tiff" => Some(ImageFormat::Tiff),
        "heic" | "heif" | "avif" => Some(ImageFormat::Heif),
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

fn grid_luma_rotated(image: &RgbImage, cols: usize, rows: usize, rotation: u8) -> Vec<u32> {
    let (out_width, out_height) = if rotation % 2 == 0 {
        (image.width, image.height)
    } else {
        (image.height, image.width)
    };
    let mut grid = Vec::with_capacity(cols * rows);
    for ty in 0..rows {
        let y0 = ty * out_height / rows;
        let mut y1 = (ty + 1) * out_height / rows;
        if y1 <= y0 {
            y1 = (y0 + 1).min(out_height);
        }
        for tx in 0..cols {
            let x0 = tx * out_width / cols;
            let mut x1 = (tx + 1) * out_width / cols;
            if x1 <= x0 {
                x1 = (x0 + 1).min(out_width);
            }
            let mut sum: u64 = 0;
            let mut count: u64 = 0;
            for oy in y0..y1 {
                for ox in x0..x1 {
                    let (source_x, source_y) = match rotation {
                        0 => (ox, oy),
                        1 => (oy, image.height - 1 - ox),
                        2 => (image.width - 1 - ox, image.height - 1 - oy),
                        _ => (image.width - 1 - oy, ox),
                    };
                    let [red, green, blue] = image.rgb[source_y * image.width + source_x];
                    sum += u64::from(red) * 299 + u64::from(green) * 587 + u64::from(blue) * 114;
                    count += 1;
                }
            }
            grid.push((sum / (count.max(1) * 1000)) as u32);
        }
    }
    grid
}

fn perceptual_hash_image(image: &RgbImage) -> PerceptualHash {
    perceptual_hash_raster(image, PerceptualKind::Image)
}

fn perceptual_hash_raster(image: &RgbImage, kind: PerceptualKind) -> PerceptualHash {
    // Canonicalize orientation: the minimum fingerprint over the four
    // 90-degree rotations is a rotation-invariant representative, so a
    // rotated copy hashes identically to the original.
    let mut best: Option<(u64, u64)> = None;
    let mut mean_luma = 0u8;
    for rotation in 0..4u8 {
        let grid = grid_luma_rotated(image, 8, 8, rotation);
        let mean = grid.iter().map(|&value| u64::from(value)).sum::<u64>() / 64;
        if rotation == 0 {
            mean_luma = mean.min(255) as u8;
        }
        let mut ahash = 0u64;
        for (index, &value) in grid.iter().enumerate() {
            if u64::from(value) > mean {
                ahash |= 1u64 << index;
            }
        }
        let wide = grid_luma_rotated(image, 9, 8, rotation);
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
        let candidate = (ahash, dhash);
        if best.is_none_or(|current| candidate < current) {
            best = Some(candidate);
        }
    }
    let (ahash, dhash) = best.unwrap_or((0, 0));
    PerceptualHash {
        ahash,
        dhash,
        width: image.width as u32,
        height: image.height as u32,
        kind,
        mean_luma: Some(mean_luma),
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

/// Decode the first page of a baseline or `BigTIFF` image into an RGB
/// raster. Little/big endian and 8/16/32-bit unsigned or 32/64-bit
/// float gray, gray+alpha, RGB, and RGBA samples are supported in
/// chunky or planar layouts; LZW, Deflate, `PackBits`, and
/// JPEG-in-TIFF compression decode through the pure-Rust `tiff` crate.
/// `RGBPalette` images are rejected by the `tiff` crate before pixel
/// decoding and remain unsupported.
#[allow(clippy::too_many_lines)]
fn decode_tiff(data: &[u8]) -> std::result::Result<RgbImage, String> {
    let mut decoder = tiff::decoder::Decoder::new(std::io::Cursor::new(data))
        .map_err(|error| format!("invalid TIFF header: {error}"))?;
    let (raw_width, raw_height) = decoder
        .dimensions()
        .map_err(|error| format!("invalid TIFF dimensions: {error}"))?;
    if raw_width == 0 || raw_height == 0 {
        return Err("TIFF image has zero dimension".to_string());
    }
    let width = raw_width as usize;
    let height = raw_height as usize;
    let pixels = width
        .checked_mul(height)
        .ok_or_else(|| "TIFF dimensions overflow".to_string())?;
    if pixels > PERCEPTUAL_MAX_PIXELS {
        return Err(format!(
            "TIFF image too large: {pixels} pixels (max {PERCEPTUAL_MAX_PIXELS})"
        ));
    }
    let colortype = decoder
        .colortype()
        .map_err(|error| format!("unsupported TIFF color type: {error}"))?;
    let (is_gray, samples_per_pixel) = match colortype {
        tiff::ColorType::Gray(_) => (true, 1usize),
        tiff::ColorType::GrayA(_) => (true, 2usize),
        tiff::ColorType::RGB(_) => (false, 3usize),
        tiff::ColorType::RGBA(_) => (false, 4usize),
        tiff::ColorType::Multiband { num_samples, .. } => match num_samples {
            1 => (true, 1),
            2 => (true, 2),
            3 => (false, 3),
            4 => (false, 4),
            other => return Err(format!("unsupported TIFF sample count {other}")),
        },
        _ => return Err("unsupported TIFF color type".to_string()),
    };
    let planar_configuration = decoder
        .find_tag_unsigned::<u16>(tiff::tags::Tag::PlanarConfiguration)
        .map_err(|error| format!("invalid TIFF planar configuration: {error}"))?
        .unwrap_or(1);
    let planar = match planar_configuration {
        1 => false,
        2 => true,
        other => return Err(format!("unsupported TIFF planar configuration {other}")),
    };
    let limit_bytes = PERCEPTUAL_MAX_PIXELS
        .saturating_mul(4)
        .saturating_add(16 * 1024 * 1024);
    let mut limits = tiff::decoder::Limits::default();
    limits.decoding_buffer_size = limit_bytes;
    limits.ifd_value_size = 1024 * 1024;
    limits.intermediate_buffer_size = limit_bytes;
    let mut decoder = decoder.with_limits(limits);
    let mut result = tiff::decoder::DecodingResult::U8(Vec::new());
    let layout = decoder
        .read_image_to_buffer(&mut result)
        .map_err(|error| format!("TIFF decode failed: {error}"))?;
    let decoded_bytes = result.as_buffer(0).byte_len();
    if decoded_bytes < layout.complete_len {
        return Err(format!(
            "TIFF pixel data truncated: {decoded_bytes} of {} bytes (decode limits)",
            layout.complete_len
        ));
    }
    let mut samples: Vec<u8> = match result {
        tiff::decoder::DecodingResult::U8(values) => values,
        tiff::decoder::DecodingResult::U16(values) => {
            values.into_iter().map(|value| (value >> 8) as u8).collect()
        }
        tiff::decoder::DecodingResult::U32(values) => values
            .into_iter()
            .map(|value| (value >> 24) as u8)
            .collect(),
        tiff::decoder::DecodingResult::U64(values) => values
            .into_iter()
            .map(|value| (value >> 56) as u8)
            .collect(),
        tiff::decoder::DecodingResult::F32(values) => values
            .into_iter()
            .map(|value| (value.clamp(0.0, 1.0) * 255.0).round() as u8)
            .collect(),
        tiff::decoder::DecodingResult::F64(values) => values
            .into_iter()
            .map(|value| (value.clamp(0.0, 1.0) * 255.0).round() as u8)
            .collect(),
        _ => return Err("unsupported TIFF sample format".to_string()),
    };
    let expected = pixels
        .checked_mul(samples_per_pixel)
        .ok_or_else(|| "TIFF sample count overflow".to_string())?;
    if samples.len() != expected {
        return Err(format!(
            "TIFF pixel data has {} samples, expected {expected}",
            samples.len()
        ));
    }
    if planar && samples_per_pixel > 1 {
        let planes: Vec<&[u8]> = samples.chunks_exact(pixels).collect();
        if planes.len() != samples_per_pixel {
            return Err(format!(
                "TIFF planar data has {} planes, expected {samples_per_pixel}",
                planes.len()
            ));
        }
        let mut chunky = Vec::with_capacity(expected);
        for pixel in 0..pixels {
            for plane in &planes {
                chunky.push(plane[pixel]);
            }
        }
        samples = chunky;
    }
    let mut rgb = Vec::with_capacity(pixels);
    match (is_gray, samples_per_pixel) {
        (true, 1) => {
            for &value in &samples {
                rgb.push([value, value, value]);
            }
        }
        (true, 2) => {
            for pixel in samples.chunks_exact(2) {
                rgb.push([pixel[0], pixel[0], pixel[0]]);
            }
        }
        (false, 3) => {
            for pixel in samples.chunks_exact(3) {
                rgb.push([pixel[0], pixel[1], pixel[2]]);
            }
        }
        (false, 4) => {
            for pixel in samples.chunks_exact(4) {
                rgb.push([pixel[0], pixel[1], pixel[2]]);
            }
        }
        _ => unreachable!("sample layout validated above"),
    }
    Ok(RgbImage { width, height, rgb })
}

fn checked_pixel_count(
    width: usize,
    height: usize,
    label: &str,
) -> std::result::Result<usize, String> {
    if width == 0 || height == 0 {
        return Err(format!("{label} image has zero dimension"));
    }
    let pixels = width
        .checked_mul(height)
        .ok_or_else(|| format!("{label} dimensions overflow"))?;
    if pixels > PERCEPTUAL_MAX_PIXELS {
        return Err(format!(
            "{label} image too large: {pixels} pixels (max {PERCEPTUAL_MAX_PIXELS})"
        ));
    }
    Ok(pixels)
}

fn rgb_from_rgba8(
    width: u32,
    height: u32,
    data: &[u8],
    label: &str,
) -> std::result::Result<RgbImage, String> {
    let width = width as usize;
    let height = height as usize;
    let pixels = checked_pixel_count(width, height, label)?;
    let expected = pixels
        .checked_mul(4)
        .ok_or_else(|| format!("{label} pixel data size overflow"))?;
    if data.len() != expected {
        return Err(format!(
            "{label} pixel data truncated: got {} of {expected} bytes",
            data.len()
        ));
    }
    let mut rgb = Vec::with_capacity(pixels);
    for pixel in data.chunks_exact(4) {
        rgb.push([pixel[0], pixel[1], pixel[2]]);
    }
    Ok(RgbImage { width, height, rgb })
}

fn is_avif_brand(data: &[u8]) -> bool {
    ftyp_brands(data).is_some_and(|(major, compatible)| {
        brand_equals(major, b"avif")
            || compatible
                .chunks_exact(4)
                .any(|brand| brand_equals(brand, b"avif"))
    })
}

fn heif_label(data: &[u8], extension: &str) -> &'static str {
    if is_avif_brand(data) || (ftyp_brands(data).is_none() && extension == "avif") {
        "AVIF"
    } else {
        "HEIC/HEIF"
    }
}

/// Decode a still HEIC/HEIF or AVIF image through `heifer` into an RGB
/// raster. Dimensions are checked before the pixel decode; the decoder
/// runs single-threaded with the shared pixel cap, and alpha is ignored
/// like PNG/JPEG.
fn decode_heif(data: &[u8], extension: &str) -> std::result::Result<RgbImage, String> {
    let label = heif_label(data, extension);
    if let Ok(info) = heifer::read_info(data) {
        checked_pixel_count(info.width as usize, info.height as usize, label)?;
    }
    let options = heifer::Options::new()
        .with_max_threads(1)
        .with_max_pixels(PERCEPTUAL_MAX_PIXELS as u64);
    let image = heifer::decode_rgba8(data, &options)
        .map_err(|error| format!("{label} decode failed: {error}"))?;
    rgb_from_rgba8(image.width, image.height, &image.data, label)
}

fn iso_child<'a>(content: &'a [u8], kind: &[u8]) -> std::result::Result<Option<&'a [u8]>, String> {
    for boxed in heifer::heifer_isobmff::BoxIter::new(content) {
        let boxed = boxed.map_err(|error| format!("invalid ISOBMFF video: {error}"))?;
        if boxed.header.box_type.0.as_slice() == kind {
            return Ok(Some(boxed.content));
        }
    }
    Ok(None)
}

fn required_child<'a>(
    content: &'a [u8],
    kind: &[u8],
    what: &str,
) -> std::result::Result<&'a [u8], String> {
    iso_child(content, kind)?.ok_or_else(|| format!("invalid ISOBMFF video: missing `{what}` box"))
}

/// Extract the `av1C` configuration record of the `track_index`-th
/// `trak` in the `moov` box.
fn track_av1_config(
    data: &[u8],
    track_index: usize,
) -> std::result::Result<heifer::heifer_isobmff::boxes::Av1Config, String> {
    let moov = required_child(data, b"moov", "moov")?;
    let mut index = 0usize;
    for boxed in heifer::heifer_isobmff::BoxIter::new(moov) {
        let boxed = boxed.map_err(|error| format!("invalid ISOBMFF video: {error}"))?;
        if boxed.header.box_type.0 != *b"trak" {
            continue;
        }
        if index == track_index {
            let mdia = required_child(boxed.content, b"mdia", "mdia")?;
            let minf = required_child(mdia, b"minf", "minf")?;
            let stbl = required_child(minf, b"stbl", "stbl")?;
            let stsd = required_child(stbl, b"stsd", "stsd")?;
            let entries = stsd
                .get(8..)
                .ok_or_else(|| "invalid ISOBMFF video: truncated `stsd` box".to_string())?;
            let entry = heifer::heifer_isobmff::BoxIter::new(entries)
                .next()
                .ok_or_else(|| "invalid ISOBMFF video: empty `stsd` box".to_string())?
                .map_err(|error| format!("invalid ISOBMFF video: {error}"))?;
            let children = entry.content.get(78..).ok_or_else(|| {
                "invalid ISOBMFF video: truncated `av01` sample entry".to_string()
            })?;
            for child in heifer::heifer_isobmff::BoxIter::new(children) {
                let child = child.map_err(|error| format!("invalid ISOBMFF video: {error}"))?;
                if child.header.box_type.0 == *b"av1C" {
                    return heifer::heifer_isobmff::boxes::Av1Config::parse(child.content)
                        .map_err(|error| format!("invalid AV1 configuration: {error}"));
                }
            }
            return Err("AV1 video track is missing its `av1C` box".to_string());
        }
        index += 1;
    }
    Err("AV1 video track not found in `moov`".to_string())
}

fn av1_picture_to_frame(
    picture: heifer_av1_dec::Picture,
    color: heifer_av1_dec::sequence::ColorConfig,
) -> heifer::heifer_hevc_dec::recon::Frame {
    let chroma_format = match (
        picture.planes.len(),
        color.subsampling_x,
        color.subsampling_y,
    ) {
        (1, ..) => 0,
        (_, true, true) => 1,
        (_, true, false) => 2,
        _ => 3,
    };
    let (width, height) = (picture.width, picture.height);
    let (chroma_width, chroma_height) = if chroma_format == 0 {
        (0, 0)
    } else {
        (
            (width + u32::from(color.subsampling_x)) >> u32::from(color.subsampling_x),
            (height + u32::from(color.subsampling_y)) >> u32::from(color.subsampling_y),
        )
    };
    let mut planes = picture.planes.into_iter();
    let mut next = || planes.next().unwrap_or_default();
    heifer::heifer_hevc_dec::recon::Frame {
        widths: [width, chroma_width, chroma_width],
        heights: [height, chroma_height, chroma_height],
        planes: [next(), next(), next()],
        bit_depth: [picture.bit_depth; 2],
        chroma_format,
        full_range: color.full_range,
        matrix_coeffs: color.matrix_coefficients,
    }
}

/// Decode the first displayed picture of an AV1 keyframe (frame OBUs
/// plus any `av1C` config OBUs) through `heifer-av1-dec` into the
/// rotation-canonical video raster hasher with the shared pixel cap.
fn av1_keyframe_fingerprint(
    sample_bytes: &[u8],
    config_obus: &[u8],
) -> std::result::Result<PerceptualHash, String> {
    let frames = heifer_av1_dec::frames(sample_bytes, config_obus)
        .map_err(|error| format!("invalid AV1 keyframe: {error}"))?;
    let mut decoder = heifer_av1_dec::Decoder::new().with_threads(1);
    let mut shown = None;
    for frame in &frames {
        checked_pixel_count(
            frame.header.upscaled_width as usize,
            frame.header.frame_height as usize,
            "AV1 video",
        )?;
        if let Some(picture) = decoder
            .decode(frame)
            .map_err(|error| format!("AV1 video decode failed: {error}"))?
        {
            shown = Some((picture, frame.sequence.color));
            break;
        }
    }
    let Some((picture, color)) = shown else {
        return Err("AV1 video keyframe produced no displayed picture".to_string());
    };
    let frame = av1_picture_to_frame(picture, color);
    let params = heifer::color::ColorParams {
        matrix: u16::from(color.matrix_coefficients),
        full_range: color.full_range,
    };
    let rgba = heifer::color::frame_to_rgba_as::<u8>(&frame, params);
    let image = rgb_from_rgba8(rgba.width, rgba.height, &rgba.data, "AV1 video")?;
    Ok(perceptual_hash_raster(&image, PerceptualKind::Video))
}

/// Fingerprint the first keyframe of the first AV1 video track in an
/// ISOBMFF (MP4/MOV) container. Returns `Ok(None)` when the file has
/// tracks but none is an `av01` video track (other codecs are not
/// fingerprinted); malformed containers and AV1 bitstreams are errors.
fn video_fingerprint(data: &[u8]) -> std::result::Result<Option<PerceptualHash>, String> {
    let tracks = heifer::heifer_isobmff::track::parse_tracks(data)
        .map_err(|error| format!("invalid ISOBMFF video: {error}"))?;
    if tracks.is_empty() {
        return Err("invalid ISOBMFF video: no track found".to_string());
    }
    let Some((track_index, track)) = tracks
        .iter()
        .enumerate()
        .find(|(_, track)| track.handler.0 == *b"vide" && track.coding.0 == *b"av01")
    else {
        return Ok(None);
    };
    let Some((sample_index, sample)) = track
        .samples
        .iter()
        .enumerate()
        .find(|(_, sample)| sample.sync)
    else {
        return Err("AV1 video track has no keyframe sample".to_string());
    };
    if sample.size == 0 {
        return Err("AV1 video keyframe sample is empty".to_string());
    }
    if u64::from(sample.size) > PERCEPTUAL_MAX_FILE_BYTES {
        return Err(format!(
            "AV1 video keyframe sample is too large: {} bytes (max {PERCEPTUAL_MAX_FILE_BYTES})",
            sample.size
        ));
    }
    let start = usize::try_from(sample.offset)
        .map_err(|_| "AV1 video sample offset overflow".to_string())?;
    let end = start
        .checked_add(sample.size as usize)
        .ok_or_else(|| "AV1 video sample range overflow".to_string())?;
    let sample_bytes = data
        .get(start..end)
        .ok_or_else(|| format!("AV1 video sample {sample_index} lies outside the input"))?;
    let config = track_av1_config(data, track_index)?;
    let hash = av1_keyframe_fingerprint(sample_bytes, &config.config_obus)?;
    Ok(Some(hash))
}

/// Fingerprint the first keyframe of the first `V_AV1` video track in a
/// Matroska/WebM container. `CodecPrivate` is parsed as an
/// `AV1CodecConfigurationRecord` when present; omitted private data
/// means the sequence header is expected in the keyframe block.
fn matroska_av1_fingerprint(
    data: &[u8],
    track: &crate::matroska::Track,
) -> std::result::Result<PerceptualHash, String> {
    let keyframe = crate::matroska::first_video_keyframe(data, track.number)
        .map_err(|error| format!("invalid Matroska/WebM: {error}"))?
        .ok_or_else(|| "AV1 video track has no keyframe sample".to_string())?;
    if keyframe.is_empty() {
        return Err("AV1 video keyframe sample is empty".to_string());
    }
    if keyframe.len() as u64 > PERCEPTUAL_MAX_FILE_BYTES {
        return Err(format!(
            "AV1 video keyframe sample is too large: {} bytes (max {PERCEPTUAL_MAX_FILE_BYTES})",
            keyframe.len()
        ));
    }
    let config_obus = match &track.codec_private {
        Some(private) => {
            let config = heifer::heifer_isobmff::boxes::Av1Config::parse(private)
                .map_err(|error| format!("invalid AV1 configuration: {error}"))?;
            config.config_obus
        }
        None => Vec::new(),
    };
    av1_keyframe_fingerprint(keyframe, &config_obus)
}

/// Route a Matroska/WebM container by its tracks: an AV1 video track
/// takes precedence (like AV1-in-ISOBMFF), otherwise an audio track is
/// fingerprinted, otherwise the file is skipped (`Ok(None)`) so
/// video-only non-AV1 containers are not per-file errors.
fn matroska_fingerprint(data: &[u8]) -> std::result::Result<Option<PerceptualHash>, String> {
    let tracks = crate::matroska::parse_tracks(data)
        .map_err(|error| format!("invalid Matroska/WebM: {error}"))?;
    if tracks.is_empty() {
        return Err("invalid Matroska/WebM: no track found".to_string());
    }
    if let Some(track) = tracks
        .iter()
        .find(|track| track.kind == crate::matroska::TRACK_TYPE_VIDEO && track.codec_id == "V_AV1")
    {
        return matroska_av1_fingerprint(data, track).map(Some);
    }
    if tracks
        .iter()
        .any(|track| track.kind == crate::matroska::TRACK_TYPE_AUDIO)
    {
        return crate::perceptual_audio::audio_fingerprint(data, "mkv").map(Some);
    }
    Ok(None)
}

fn hash_image_format(
    format: ImageFormat,
    data: &[u8],
    extension: &str,
) -> std::result::Result<PerceptualHash, String> {
    let image = match format {
        ImageFormat::Bmp => decode_bmp(data)?,
        ImageFormat::Pnm => decode_pnm(data)?,
        ImageFormat::Png => decode_png(data)?,
        ImageFormat::Jpeg => decode_jpeg(data)?,
        ImageFormat::WebP => decode_webp(data)?,
        ImageFormat::Gif => decode_gif(data)?,
        ImageFormat::Tiff => decode_tiff(data)?,
        ImageFormat::Heif => decode_heif(data, extension)?,
    };
    Ok(perceptual_hash_image(&image))
}

fn perceptual_hash_bytes_maybe(
    data: &[u8],
    ext: &str,
) -> std::result::Result<Option<PerceptualHash>, String> {
    if let Some(format) = sniff_image_format(data) {
        return hash_image_format(format, data, ext).map(Some);
    }
    if let Some(hint) = crate::perceptual_audio::sniff_audio_extension(data) {
        if hint == "mkv" {
            return matroska_fingerprint(data);
        }
        return crate::perceptual_audio::audio_fingerprint(data, hint).map(Some);
    }
    if let Some(format) = format_from_extension(ext) {
        return hash_image_format(format, data, ext).map(Some);
    }
    if is_video_extension(ext) || is_isobmff_video_candidate(data) {
        return video_fingerprint(data);
    }
    if is_matroska_extension(ext) {
        return matroska_fingerprint(data);
    }
    if crate::perceptual_audio::is_audio_extension(ext) {
        return crate::perceptual_audio::audio_fingerprint(data, ext).map(Some);
    }
    Ok(None)
}

/// Decode a PNG, JPEG, BMP, PNM (P2/P3/P5/P6), WebP, GIF, TIFF,
/// HEIC/HEIF, or AVIF still image, an AV1 video track's first keyframe
/// in an ISOBMFF (MP4/MOV) or Matroska/WebM container, or a supported
/// audio file (WAV/PCM, MP3, FLAC, Ogg Vorbis, Ogg Opus, M4A/AAC, ALAC,
/// AIFF/AIFC, CAF, ADPCM, Matroska/WebM audio), and compute its
/// perceptual fingerprint. Formats are sniffed from magic bytes first;
/// `extension` is only a fallback for payloads without a recognized
/// magic. Returns a human error string for unsupported formats,
/// containers without a supported audio or AV1 video track, or
/// malformed/oversized inputs.
pub fn perceptual_hash_bytes(
    data: &[u8],
    extension: &str,
) -> std::result::Result<PerceptualHash, String> {
    let ext = extension.trim_start_matches('.').to_ascii_lowercase();
    match perceptual_hash_bytes_maybe(data, &ext)? {
        Some(hash) => Ok(hash),
        None if is_video_extension(&ext) || is_isobmff_video_candidate(data) => {
            if ext.is_empty() {
                Err("no AV1 video track in ISOBMFF input".to_string())
            } else {
                Err(format!("no AV1 video track in `{ext}` input"))
            }
        }
        None if is_matroska_extension(&ext) || is_matroska_candidate(data) => {
            if ext.is_empty() {
                Err("no audio or AV1 video track in Matroska/WebM input".to_string())
            } else {
                Err(format!("no audio or AV1 video track in `{ext}` input"))
            }
        }
        None => Err(format!("unsupported perceptual extension `{ext}`")),
    }
}

fn perceptual_hash_file(path: &Path, ext: &str, size: u64) -> Result<Option<PerceptualHash>> {
    if !is_perceptual_extension(ext) {
        return Ok(None);
    }
    if size > PERCEPTUAL_MAX_FILE_BYTES {
        return Err(VaultError::InvalidInput(format!(
            "perceptual input {} is {size} bytes (decode cap {PERCEPTUAL_MAX_FILE_BYTES})",
            path.display()
        )));
    }
    let data = fs::read(path)?;
    perceptual_hash_bytes_maybe(&data, ext).map_err(VaultError::InvalidInput)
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
    /// Perceptual distance threshold: 128-bit Hamming for images/audio,
    /// plus twice the image mean-luma delta (0..=128 by option
    /// validation).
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
    let mut buckets: BTreeMap<(PerceptualKind, u8, u8), Vec<usize>> = BTreeMap::new();
    for (image_idx, &record_idx) in images.iter().enumerate() {
        let hash = records[record_idx].perceptual.expect("filtered image");
        let bytes = hash.as_bytes();
        for (band, &value) in bytes.iter().enumerate() {
            for neighbor in neighbors_within(value, radius) {
                buckets
                    .entry((hash.kind, band as u8, neighbor))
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
        if ha.kind != hb.kind {
            continue;
        }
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
        let cluster_kind = image_indices
            .first()
            .and_then(|&image_idx| records[images[image_idx]].perceptual)
            .map(|hash| hash.kind);
        let detail = match cluster_kind {
            Some(PerceptualKind::Audio) => format!(
                "audio fingerprint Hamming distance max {worst_combined}/128 (threshold {}; max pitch-contour {worst_average}, energy-envelope {worst_difference})",
                opts.perceptual_max_distance
            ),
            Some(PerceptualKind::Video) => format!(
                "video keyframe aHash+dHash Hamming distance plus 2x mean-luma delta max {worst_combined} (threshold {}; max aHash {worst_average}, dHash {worst_difference})",
                opts.perceptual_max_distance
            ),
            _ => format!(
                "aHash+dHash Hamming distance plus 2x mean-luma delta max {worst_combined} (threshold {}; max aHash {worst_average}, dHash {worst_difference})",
                opts.perceptual_max_distance
            ),
        };
        let evidence = vec![ClusterEvidence {
            kind: "perceptual".to_string(),
            detail,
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
    use crate::perceptual_audio::sniff_audio_extension;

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
    fn perceptual_extension_gate_covers_supported_formats() {
        for ext in [
            "png", "jpg", "jpeg", "webp", "gif", "tif", "tiff", "heic", "heif", "avif", "mp4",
            "m4v", "mov", "wav", "wave", "mp3", "flac", "ogg", "oga", "opus", "m4a", "aac",
            "aif", "aiff", "aifc", "caf", "mka", "mkv", "webm", "PNG", "JPG", "WEBP", "GIF",
            "TIFF", "HEIC", "HEIF", "AVIF", "MP4", "M4V", "MOV", "WAV", "MP3", "FLAC", "OGG",
            "OPUS", "M4A", "AIF", "AIFF", "AIFC", "CAF", "MKA", "MKV", "WEBM",
        ] {
            assert!(
                is_perceptual_extension(ext.to_ascii_lowercase().as_str()),
                "{ext} must be perceptually hashed"
            );
        }
        for ext in ["heics", "avis", "alac", "ogv"] {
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
        // ISOBMFF still-image brands (AVIF/HEIC/HEIF) are images; video
        // and generic MP4 brands are not.
        assert_eq!(
            sniff_image_format(b"\x00\x00\x00\x18ftypavif\x00\x00\x00\x00mif1avif"),
            Some(ImageFormat::Heif)
        );
        assert_eq!(
            sniff_image_format(b"\x00\x00\x00\x18ftypxxxx\x00\x00\x00\x00avifmif1"),
            Some(ImageFormat::Heif)
        );
        assert_eq!(
            sniff_image_format(b"\x00\x00\x00\x14ftypheic\x00\x00\x00\x00"),
            Some(ImageFormat::Heif)
        );
        assert_eq!(
            sniff_image_format(b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2"),
            None
        );
        assert_eq!(
            sniff_image_format(b"\x00\x00\x00\x18ftypav01\x00\x00\x00\x00av01mp41"),
            None
        );
        assert_eq!(
            sniff_image_format(b"\x00\x00\x00\x18ftypavis\x00\x00\x00\x00avisavif"),
            None
        );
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

    fn sine_notes(notes_hz: &[f64], note_seconds: f64, sample_rate: u32) -> Vec<f32> {
        let per_note = (note_seconds * f64::from(sample_rate)).round() as usize;
        let mut samples = Vec::with_capacity(per_note * notes_hz.len());
        for &frequency in notes_hz {
            for index in 0..per_note {
                let t = index as f64 / f64::from(sample_rate);
                samples.push((std::f64::consts::TAU * frequency * t).sin() as f32);
            }
        }
        samples
    }

    fn wav_pcm16(sample_rate: u32, samples: &[f32]) -> Vec<u8> {
        let data_len = samples.len() * 2;
        let mut out = Vec::with_capacity(44 + data_len);
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&((36 + data_len) as u32).to_le_bytes());
        out.extend_from_slice(b"WAVE");
        out.extend_from_slice(b"fmt ");
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&sample_rate.to_le_bytes());
        out.extend_from_slice(&(sample_rate * 2).to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(b"data");
        out.extend_from_slice(&(data_len as u32).to_le_bytes());
        for &sample in samples {
            let value = (sample.clamp(-1.0, 1.0) * 32767.0).round() as i16;
            out.extend_from_slice(&value.to_le_bytes());
        }
        out
    }

    fn extended80(value: f64) -> [u8; 10] {
        let mut bytes = [0u8; 10];
        if value == 0.0 {
            return bytes;
        }
        let sign = if value < 0.0 { 0x8000u16 } else { 0 };
        let exponent = value.abs().log2().floor() as i32;
        let mantissa = value.abs() / 2f64.powi(exponent);
        let significand = (mantissa * 2f64.powi(63)) as u64;
        let biased = (exponent + 16_383) as u16 | sign;
        bytes[0] = (biased >> 8) as u8;
        bytes[1] = (biased & 0xff) as u8;
        bytes[2..].copy_from_slice(&significand.to_be_bytes());
        bytes
    }

    fn aiff_pcm16(sample_rate: u32, samples: &[f32]) -> Vec<u8> {
        let data_len = samples.len() * 2;
        let mut body = Vec::with_capacity(46 + data_len);
        body.extend_from_slice(b"AIFF");
        body.extend_from_slice(b"COMM");
        body.extend_from_slice(&18u32.to_be_bytes());
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&(samples.len() as u32).to_be_bytes());
        body.extend_from_slice(&16u16.to_be_bytes());
        body.extend_from_slice(&extended80(f64::from(sample_rate)));
        body.extend_from_slice(b"SSND");
        body.extend_from_slice(&((8 + data_len) as u32).to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        for &sample in samples {
            let value = (sample.clamp(-1.0, 1.0) * 32767.0).round() as i16;
            body.extend_from_slice(&value.to_be_bytes());
        }
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(b"FORM");
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn aifc_sowt_pcm16(sample_rate: u32, samples: &[f32]) -> Vec<u8> {
        let data_len = samples.len() * 2;
        let mut body = Vec::with_capacity(48 + data_len);
        body.extend_from_slice(b"AIFC");
        body.extend_from_slice(b"COMM");
        body.extend_from_slice(&24u32.to_be_bytes());
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&(samples.len() as u32).to_be_bytes());
        body.extend_from_slice(&16u16.to_be_bytes());
        body.extend_from_slice(&extended80(f64::from(sample_rate)));
        body.extend_from_slice(b"sowt");
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(b"SSND");
        body.extend_from_slice(&((8 + data_len) as u32).to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        for &sample in samples {
            let value = (sample.clamp(-1.0, 1.0) * 32767.0).round() as i16;
            body.extend_from_slice(&value.to_le_bytes());
        }
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(b"FORM");
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn align4(value: usize) -> usize {
        (value + 3) & !3
    }

    fn write_ifd_entry(out: &mut Vec<u8>, tag: u16, field_type: u16, count: u32, value: u32) {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&field_type.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn planar_rgb_tiff(width: u16, height: u16, rgb: &[u8]) -> Vec<u8> {
        let pixels = width as usize * height as usize;
        let plane_len = pixels;
        assert_eq!(rgb.len(), pixels * 3, "planar RGB input must be chunky RGB");
        let entry_count = 11u16;
        let ifd_start = 8usize;
        let aux_start = ifd_start + 2 + usize::from(entry_count) * 12 + 4;
        let bits_off = align4(aux_start);
        let sample_format_off = align4(bits_off + 6);
        let strip_offsets_off = align4(sample_format_off + 6);
        let strip_byte_counts_off = align4(strip_offsets_off + 12);
        let pixel_off = align4(strip_byte_counts_off + 12);
        let mut out = Vec::new();
        out.extend_from_slice(b"II");
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&(ifd_start as u32).to_le_bytes());
        assert_eq!(out.len(), ifd_start);
        out.extend_from_slice(&entry_count.to_le_bytes());
        write_ifd_entry(&mut out, 256, 3, 1, u32::from(width));
        write_ifd_entry(&mut out, 257, 3, 1, u32::from(height));
        write_ifd_entry(&mut out, 258, 3, 3, bits_off as u32);
        write_ifd_entry(&mut out, 259, 3, 1, 1);
        write_ifd_entry(&mut out, 262, 3, 1, 2);
        write_ifd_entry(&mut out, 273, 4, 3, strip_offsets_off as u32);
        write_ifd_entry(&mut out, 277, 3, 1, 3);
        write_ifd_entry(&mut out, 278, 4, 1, u32::from(height));
        write_ifd_entry(&mut out, 279, 4, 3, strip_byte_counts_off as u32);
        write_ifd_entry(&mut out, 284, 3, 1, 2);
        write_ifd_entry(&mut out, 339, 3, 3, sample_format_off as u32);
        out.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(out.len(), aux_start);
        out.resize(bits_off, 0);
        for _ in 0..3 {
            out.extend_from_slice(&8u16.to_le_bytes());
        }
        out.resize(sample_format_off, 0);
        for _ in 0..3 {
            out.extend_from_slice(&1u16.to_le_bytes());
        }
        out.resize(strip_offsets_off, 0);
        for plane in 0..3 {
            let offset = pixel_off + plane * plane_len;
            out.extend_from_slice(&(offset as u32).to_le_bytes());
        }
        out.resize(strip_byte_counts_off, 0);
        for _ in 0..3 {
            out.extend_from_slice(&(plane_len as u32).to_le_bytes());
        }
        out.resize(pixel_off, 0);
        for channel in 0..3 {
            for pixel in 0..pixels {
                out.push(rgb[pixel * 3 + channel]);
            }
        }
        out
    }

    #[test]
    fn perceptual_hash_audio_wav_melody_variants() {
        let melody = [261.63, 293.66, 329.63, 349.23, 392.0, 440.0, 493.88, 523.25];
        let base_samples = sine_notes(&melody, 0.18, 16_000);
        let base = perceptual_hash_bytes(&wav_pcm16(16_000, &base_samples), "wav").expect("wav");
        assert!(base.is_audio(), "WAV must hash as audio");
        assert_eq!(base.kind, PerceptualKind::Audio);

        let transposed: Vec<f64> = melody.iter().map(|f| f * 2f64.powf(5.0 / 12.0)).collect();
        let transposed_hash = perceptual_hash_bytes(
            &wav_pcm16(16_000, &sine_notes(&transposed, 0.18, 16_000)),
            "wav",
        )
        .expect("transposed wav");
        assert!(
            transposed_hash.distance(&base) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "transposed melody distance {} exceeds {}",
            transposed_hash.distance(&base),
            DEFAULT_PERCEPTUAL_DISTANCE
        );

        let quieter: Vec<f32> = base_samples.iter().map(|sample| sample * 0.35).collect();
        let quiet_hash =
            perceptual_hash_bytes(&wav_pcm16(16_000, &quieter), "wav").expect("quiet wav");
        assert!(
            quiet_hash.distance(&base) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "volume-scaled melody distance {} exceeds {}",
            quiet_hash.distance(&base),
            DEFAULT_PERCEPTUAL_DISTANCE
        );

        let different: Vec<f64> = melody.iter().rev().copied().collect();
        let different_hash = perceptual_hash_bytes(
            &wav_pcm16(16_000, &sine_notes(&different, 0.18, 16_000)),
            "wav",
        )
        .expect("different wav");
        assert!(
            different_hash.distance(&base) > DEFAULT_PERCEPTUAL_DISTANCE,
            "different melody distance {} should exceed {}",
            different_hash.distance(&base),
            DEFAULT_PERCEPTUAL_DISTANCE
        );

        // Magic wins over a misleading extension, and extensionless WAV dispatches.
        let as_png =
            perceptual_hash_bytes(&wav_pcm16(16_000, &base_samples), "png").expect("magic");
        assert_eq!(as_png.distance(&base), 0);
        let extensionless =
            perceptual_hash_bytes(&wav_pcm16(16_000, &base_samples), "").expect("no ext");
        assert_eq!(extensionless.distance(&base), 0);

        // Malformed audio is a clean error naming the format.
        let error = perceptual_hash_bytes(b"RIFF\x10\x00\x00\x00WAVEfmt ", "wav")
            .expect_err("truncated wav");
        assert!(error.contains("WAV"), "{error}");
        let error = perceptual_hash_bytes(b"not audio", "mp3").expect_err("bad mp3");
        assert!(error.contains("MP3"), "{error}");

        // Audio and image fingerprints are never compared with each other.
        let image_hash = perceptual_hash_bytes(&gradient_ppm(64, 64), "ppm").expect("ppm");
        assert_eq!(image_hash.kind, PerceptualKind::Image);
        assert_eq!(base.distance(&image_hash), u32::MAX);
        assert_eq!(base.ahash_distance(&image_hash), u32::MAX);
        assert_eq!(base.dhash_distance(&image_hash), u32::MAX);
    }

    #[test]
    fn perceptual_hash_tiff_fixtures_and_magic_dispatch() {
        let rgb = include_bytes!("../tests/fixtures/perceptual/gradient-64.tif");
        let small = include_bytes!("../tests/fixtures/perceptual/gradient-32.tif");
        let be = include_bytes!("../tests/fixtures/perceptual/gradient-64-be.tif");
        let big = include_bytes!("../tests/fixtures/perceptual/gradient-64-big.tif");
        let gray = include_bytes!("../tests/fixtures/perceptual/gradient-gray-48.tif");
        let rgba = include_bytes!("../tests/fixtures/perceptual/gradient-rgba-48.tif");

        let rgb_hash = perceptual_hash_bytes(rgb, "tif").expect("tiff rgb");
        assert_eq!(rgb_hash.kind, PerceptualKind::Image);
        assert_eq!((rgb_hash.width, rgb_hash.height), (64, 64));
        let small_hash = perceptual_hash_bytes(small, "tiff").expect("tiff small");
        assert_eq!((small_hash.width, small_hash.height), (32, 32));
        assert!(
            rgb_hash.distance(&small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized TIFF distance {} exceeds threshold",
            rgb_hash.distance(&small_hash)
        );

        // LZW TIFF and lossless PNG of the same pixels hash identically.
        let png = include_bytes!("../tests/fixtures/perceptual/gradient-64.png");
        let png_hash = perceptual_hash_bytes(png, "png").expect("png");
        assert_eq!(
            rgb_hash.distance(&png_hash),
            0,
            "lossless TIFF and PNG of the same pixels must hash identically"
        );

        // Big-endian and BigTIFF TIFFs decode to the same raster.
        let be_hash = perceptual_hash_bytes(be, "tif").expect("tiff big endian");
        assert_eq!(be_hash.distance(&rgb_hash), 0);
        let big_hash = perceptual_hash_bytes(big, "tif").expect("bigtiff");
        assert_eq!(big_hash.distance(&rgb_hash), 0);

        // Gray and RGBA variants decode (alpha ignored).
        let gray_hash = perceptual_hash_bytes(gray, "tif").expect("tiff gray");
        assert_eq!((gray_hash.width, gray_hash.height), (48, 48));
        let rgba_tiff_hash = perceptual_hash_bytes(rgba, "tif").expect("tiff rgba");
        assert_eq!((rgba_tiff_hash.width, rgba_tiff_hash.height), (48, 48));

        // Magic wins over a misleading extension and works without one.
        let as_png = perceptual_hash_bytes(rgb, "png").expect("tiff magic as png");
        assert_eq!(as_png.distance(&rgb_hash), 0);
        let extensionless = perceptual_hash_bytes(rgb, "").expect("extensionless tiff");
        assert_eq!(extensionless.distance(&rgb_hash), 0);

        // Malformed TIFF is a clean error naming the format.
        let error = perceptual_hash_bytes(b"II\x2A\x00", "tif").expect_err("truncated tiff");
        assert!(error.contains("TIFF"), "{error}");
        let error = perceptual_hash_bytes(b"not a tiff", "tiff").expect_err("bad tiff");
        assert!(error.contains("TIFF"), "{error}");
    }

    #[test]
    fn sniff_image_format_recognizes_tiff_magic() {
        assert_eq!(
            sniff_image_format(b"II\x2A\x00\x08\x00\x00\x00"),
            Some(ImageFormat::Tiff)
        );
        assert_eq!(
            sniff_image_format(b"MM\x00\x2A\x00\x00\x00\x08"),
            Some(ImageFormat::Tiff)
        );
        assert_eq!(
            sniff_image_format(b"II\x2B\x00\x08\x00\x00\x00"),
            Some(ImageFormat::Tiff)
        );
        assert_eq!(
            sniff_image_format(b"MM\x00\x2B\x00\x08\x00\x00"),
            Some(ImageFormat::Tiff)
        );
        assert_eq!(sniff_image_format(b"II\x2A"), None);
    }

    #[test]
    fn perceptual_hash_avif_and_heic_fixtures() {
        let png = include_bytes!("../tests/fixtures/perceptual/gradient-64.png");
        let png_hash = perceptual_hash_bytes(png, "png").expect("png");
        let heic = include_bytes!("../tests/fixtures/perceptual/gradient-64.heic");
        let heic_small = include_bytes!("../tests/fixtures/perceptual/gradient-32.heic");
        let avif = include_bytes!("../tests/fixtures/perceptual/gradient-64.avif");
        let avif_small = include_bytes!("../tests/fixtures/perceptual/gradient-32.avif");

        let heic_hash = perceptual_hash_bytes(heic, "heic").expect("heic 64");
        assert_eq!(heic_hash.kind, PerceptualKind::Image);
        assert_eq!((heic_hash.width, heic_hash.height), (64, 64));
        assert_eq!(
            heic_hash.distance(&png_hash),
            0,
            "lossless HEIC and PNG of the same pixels must hash identically"
        );
        let heic_small_hash = perceptual_hash_bytes(heic_small, "heic").expect("heic 32");
        assert_eq!((heic_small_hash.width, heic_small_hash.height), (32, 32));
        assert!(
            heic_hash.distance(&heic_small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized HEIC distance {} exceeds threshold",
            heic_hash.distance(&heic_small_hash)
        );
        // `.heif` shares the HEIF path; magic wins over a misleading extension.
        let heif_extension = perceptual_hash_bytes(heic, "heif").expect("heif extension");
        assert_eq!(heif_extension.distance(&heic_hash), 0);
        let heic_as_png = perceptual_hash_bytes(heic, "png").expect("heic magic as png");
        assert_eq!(heic_as_png.distance(&heic_hash), 0);
        let heic_extensionless = perceptual_hash_bytes(heic, "").expect("extensionless heic");
        assert_eq!(heic_extensionless.distance(&heic_hash), 0);

        let avif_hash = perceptual_hash_bytes(avif, "avif").expect("avif 64");
        assert_eq!(avif_hash.kind, PerceptualKind::Image);
        assert_eq!((avif_hash.width, avif_hash.height), (64, 64));
        assert!(
            avif_hash.distance(&png_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "lossy AVIF/PNG distance {} exceeds threshold",
            avif_hash.distance(&png_hash)
        );
        let avif_small_hash = perceptual_hash_bytes(avif_small, "AVIF").expect("avif 32");
        assert_eq!((avif_small_hash.width, avif_small_hash.height), (32, 32));
        assert!(
            avif_hash.distance(&avif_small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized AVIF distance {} exceeds threshold",
            avif_hash.distance(&avif_small_hash)
        );
        let avif_extensionless = perceptual_hash_bytes(avif, "").expect("extensionless avif");
        assert_eq!(avif_extensionless.distance(&avif_hash), 0);

        // Malformed and truncated HEIC/AVIF are clean errors naming the format.
        let error = perceptual_hash_bytes(b"not an avif", "avif").expect_err("bad avif");
        assert!(error.contains("AVIF"), "{error}");
        let error =
            perceptual_hash_bytes(&avif[..16.min(avif.len())], "avif").expect_err("truncated avif");
        assert!(error.contains("AVIF"), "{error}");
        let error = perceptual_hash_bytes(b"not a heic", "heic").expect_err("bad heic");
        assert!(error.contains("HEIC"), "{error}");
        let error =
            perceptual_hash_bytes(&heic[..16.min(heic.len())], "heic").expect_err("truncated heic");
        assert!(error.contains("HEIC"), "{error}");
    }

    #[test]
    fn perceptual_hash_av1_video_fixtures_and_kind_isolation() {
        let video = include_bytes!("../tests/fixtures/perceptual/gradient-64-av1.mp4");
        let small = include_bytes!("../tests/fixtures/perceptual/gradient-32-av1.mp4");
        let video_hash = perceptual_hash_bytes(video, "mp4").expect("av1 mp4 64");
        assert_eq!(video_hash.kind, PerceptualKind::Video);
        assert!(video_hash.is_video());
        assert!(!video_hash.is_audio());
        assert_eq!((video_hash.width, video_hash.height), (64, 64));
        let small_hash = perceptual_hash_bytes(small, "mp4").expect("av1 mp4 32");
        assert_eq!((small_hash.width, small_hash.height), (32, 32));
        assert!(
            video_hash.distance(&small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized AV1 video distance {} exceeds threshold",
            video_hash.distance(&small_hash)
        );

        // Alternate video extensions and magic dispatch reach the same hash.
        let as_m4v = perceptual_hash_bytes(video, "M4V").expect("av1 video as m4v");
        assert_eq!(as_m4v.distance(&video_hash), 0);
        let extensionless = perceptual_hash_bytes(video, "").expect("extensionless av1 mp4");
        assert_eq!(extensionless.distance(&video_hash), 0);

        // Video keyframes never compare equal to images or audio.
        let png = include_bytes!("../tests/fixtures/perceptual/gradient-64.png");
        let png_hash = perceptual_hash_bytes(png, "png").expect("png");
        assert_eq!(video_hash.distance(&png_hash), u32::MAX);
        assert_eq!(video_hash.ahash_distance(&png_hash), u32::MAX);
        assert_eq!(video_hash.dhash_distance(&png_hash), u32::MAX);
        let audio = PerceptualHash {
            ahash: video_hash.ahash,
            dhash: video_hash.dhash,
            width: 0,
            height: 0,
            kind: PerceptualKind::Audio,
            mean_luma: None,
        };
        assert_eq!(video_hash.distance(&audio), u32::MAX);

        // A non-AV1 track (here the same container with `av01` retagged
        // `avc1`) is skipped instead of fingerprinted.
        let mut non_av1 = video.to_vec();
        let positions: Vec<usize> = non_av1
            .windows(4)
            .enumerate()
            .filter(|(_, window)| *window == b"av01")
            .map(|(index, _)| index)
            .collect();
        assert!(!positions.is_empty(), "fixture must contain av01 markers");
        for position in positions {
            non_av1[position..position + 4].copy_from_slice(b"avc1");
        }
        assert!(
            video_fingerprint(&non_av1)
                .expect("non-AV1 container parses")
                .is_none(),
            "non-AV1 video track must be skipped"
        );
        let error = perceptual_hash_bytes(&non_av1, "mp4").expect_err("non-av1 mp4");
        assert!(error.contains("AV1"), "{error}");

        // Malformed MP4 is a clean error.
        let error = perceptual_hash_bytes(b"not an mp4", "mp4").expect_err("bad mp4");
        assert!(error.contains("ISOBMFF"), "{error}");
        let error =
            perceptual_hash_bytes(&video[..24.min(video.len())], "mp4").expect_err("truncated mp4");
        assert!(
            error.contains("ISOBMFF") || error.contains("AV1"),
            "{error}"
        );
    }

    #[test]
    fn perceptual_hash_tiff_rotation_is_canonical() {
        let ppm = gradient_ppm(64, 64);
        let base = perceptual_hash_bytes(&ppm, "ppm").expect("base ppm");
        for rotation in 1..=3u8 {
            let rotated = rotate_ppm(&ppm, 64, 64, rotation);
            let rotated_hash = perceptual_hash_bytes(&rotated, "ppm").expect("rotated ppm");
            assert_eq!(
                rotated_hash.distance(&base),
                0,
                "{rotation}-rotation must hash identically to the original"
            );
        }
    }

    fn rotate_ppm(ppm: &[u8], width: usize, height: usize, rotation: u8) -> Vec<u8> {
        let body_start = ppm
            .windows(4)
            .position(|window| window == b"255\n")
            .map_or(0, |index| index + 4);
        let body = &ppm[body_start..];
        let (out_w, out_h) = if rotation % 2 == 0 {
            (width, height)
        } else {
            (height, width)
        };
        let mut out = format!("P6\n{out_w} {out_h}\n255\n").into_bytes();
        for oy in 0..out_h {
            for ox in 0..out_w {
                let (x, y) = match rotation {
                    0 => (ox, oy),
                    1 => (oy, height - 1 - ox),
                    2 => (width - 1 - ox, height - 1 - oy),
                    _ => (width - 1 - oy, ox),
                };
                let at = (y * width + x) * 3;
                out.extend_from_slice(&body[at..at + 3]);
            }
        }
        out
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn perceptual_hash_audio_compressed_fixtures_match_wav_melody() {
        let melody = [261.63, 293.66, 329.63, 349.23, 392.0, 440.0, 493.88, 523.25];
        let wav = wav_pcm16(16_000, &sine_notes(&melody, 0.18, 16_000));
        let base = perceptual_hash_bytes(&wav, "wav").expect("wav melody");
        let cases: [(&str, &[u8], &str); 10] = [
            (
                "mp3",
                include_bytes!("../tests/fixtures/perceptual/audio/melody.mp3"),
                "mp3",
            ),
            (
                "flac",
                include_bytes!("../tests/fixtures/perceptual/audio/melody.flac"),
                "flac",
            ),
            (
                "ogg",
                include_bytes!("../tests/fixtures/perceptual/audio/melody.ogg"),
                "ogg",
            ),
            (
                "m4a",
                include_bytes!("../tests/fixtures/perceptual/audio/melody.m4a"),
                "m4a",
            ),
            (
                "aac",
                include_bytes!("../tests/fixtures/perceptual/audio/melody.aac"),
                "aac",
            ),
            (
                "alac",
                include_bytes!("../tests/fixtures/perceptual/audio/melody-alac.m4a"),
                "m4a",
            ),
            (
                "opus",
                include_bytes!("../tests/fixtures/perceptual/audio/melody.opus"),
                "opus",
            ),
            (
                "adpcm-ima",
                include_bytes!("../tests/fixtures/perceptual/audio/melody-adpcm-ima.wav"),
                "wav",
            ),
            (
                "adpcm-ms",
                include_bytes!("../tests/fixtures/perceptual/audio/melody-adpcm-ms.wav"),
                "wav",
            ),
            (
                "adpcm-caf",
                include_bytes!("../tests/fixtures/perceptual/audio/melody-adpcm-caf.caf"),
                "caf",
            ),
        ];
        for (name, bytes, extension) in cases {
            let hash = perceptual_hash_bytes(bytes, extension)
                .unwrap_or_else(|error| panic!("{name} decode failed: {error}"));
            assert!(hash.is_audio(), "{name} must hash as audio");
            assert!(
                hash.distance(&base) <= DEFAULT_PERCEPTUAL_DISTANCE,
                "{name} distance {} exceeds threshold {}",
                hash.distance(&base),
                DEFAULT_PERCEPTUAL_DISTANCE
            );
            let sniffed = perceptual_hash_bytes(bytes, "")
                .unwrap_or_else(|error| panic!("{name} magic dispatch failed: {error}"));
            assert_eq!(
                sniffed.distance(&hash),
                0,
                "{name} magic dispatch must match extension dispatch"
            );
        }
        assert_eq!(
            sniff_audio_extension(b"RIFF\x10\x00\x00\x00WAVE"),
            Some("wav")
        );
        assert_eq!(
            sniff_audio_extension(b"FORM\x00\x00\x00\x0cAIFF"),
            Some("aiff")
        );
        assert_eq!(
            sniff_audio_extension(b"FORM\x00\x00\x00\x0cAIFC"),
            Some("aiff")
        );
        assert_eq!(sniff_audio_extension(b"FORM\x00\x00\x00\x0cJUNK"), None);
        assert_eq!(sniff_audio_extension(b"caff\x00\x01\x00\x00"), Some("caf"));
        assert_eq!(sniff_audio_extension(b"fLaC\x00\x00"), Some("flac"));
        assert_eq!(sniff_audio_extension(b"OggS\x00\x00"), Some("ogg"));
        assert_eq!(sniff_audio_extension(b"ID3\x04\x00"), Some("mp3"));
        assert_eq!(
            sniff_audio_extension(b"\x00\x00\x00\x18ftypM4A "),
            Some("m4a")
        );
        // ISO BMFF video and HEIF/AVIF image containers are not M4A audio.
        assert_eq!(
            sniff_audio_extension(b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2"),
            None
        );
        assert_eq!(
            sniff_audio_extension(b"\x00\x00\x00\x18ftypav01\x00\x00\x00\x00av01mp41"),
            None
        );
        assert_eq!(
            sniff_audio_extension(b"\x00\x00\x00\x18ftypavif\x00\x00\x00\x00mif1avif"),
            None
        );
        assert_eq!(
            sniff_audio_extension(b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic"),
            None
        );
        assert_eq!(
            sniff_audio_extension(b"\xFF\xF1\x50\x80\x00\x1F\xFC"),
            Some("aac")
        );
        assert_eq!(sniff_audio_extension(b"\xFF\xFB\x90\x64"), Some("mp3"));
        assert_eq!(sniff_audio_extension(b"not audio"), None);
        let error =
            perceptual_hash_bytes(b"fLaC\x00\x00not a flac stream", "").expect_err("bad flac");
        assert!(error.contains("FLAC"), "{error}");
    }

    #[test]
    #[allow(clippy::similar_names)]
    fn perceptual_hash_audio_aiff_and_aifc_melody_matches_wav() {
        let melody = [261.63, 293.66, 329.63, 349.23, 392.0, 440.0, 493.88, 523.25];
        let samples = sine_notes(&melody, 0.18, 16_000);
        let base = perceptual_hash_bytes(&wav_pcm16(16_000, &samples), "wav").expect("wav melody");
        let aiff_data = aiff_pcm16(16_000, &samples);
        let aifc_data = aifc_sowt_pcm16(16_000, &samples);
        for (name, bytes, extension) in [
            ("aiff", aiff_data.as_slice(), "aiff"),
            ("aif", aiff_data.as_slice(), "aif"),
            ("aifc", aifc_data.as_slice(), "aifc"),
        ] {
            let hash = perceptual_hash_bytes(bytes, extension)
                .unwrap_or_else(|error| panic!("{name} decode failed: {error}"));
            assert!(hash.is_audio(), "{name} must hash as audio");
            assert_eq!(
                hash.distance(&base),
                0,
                "{name} must match the WAV melody fingerprint"
            );
            let sniffed = perceptual_hash_bytes(bytes, "")
                .unwrap_or_else(|error| panic!("{name} magic dispatch failed: {error}"));
            assert_eq!(
                sniffed.distance(&hash),
                0,
                "{name} magic dispatch must match extension dispatch"
            );
        }
        for (bytes, extension, label) in [
            (b"FORM\x00\x00\x00\x04AIFF".as_slice(), "aiff", "AIFF"),
            (b"FORM\x00\x00\x00\x04AIFC".as_slice(), "aifc", "AIFF"),
            (b"caff\x00\x01\x00\x00".as_slice(), "caf", "CAF"),
        ] {
            let error =
                perceptual_hash_bytes(bytes, extension).expect_err("malformed audio must fail");
            assert!(
                error.contains(label),
                "{extension} error must name {label}: {error}"
            );
        }
        let error =
            perceptual_hash_bytes(b"FORM\x00\x00\x00\x04AIFF", "").expect_err("bad aiff magic");
        assert!(error.contains("AIFF"), "{error}");
        let error = perceptual_hash_bytes(b"caff\x00\x01\x00\x00", "").expect_err("bad caf magic");
        assert!(error.contains("CAF"), "{error}");
    }

    #[test]
    fn perceptual_hash_tiff_planar_layout_matches_chunky() {
        let (width, height) = (48usize, 48usize);
        let ppm = gradient_ppm(width, height);
        let body_start = ppm
            .windows(4)
            .position(|window| window == b"255\n")
            .map_or(0, |index| index + 4);
        let planar = planar_rgb_tiff(width as u16, height as u16, &ppm[body_start..]);
        let planar_hash = perceptual_hash_bytes(&planar, "tif").expect("planar tiff");
        assert_eq!(
            (planar_hash.width, planar_hash.height),
            (width as u32, height as u32)
        );
        let ppm_hash = perceptual_hash_bytes(&ppm, "ppm").expect("ppm");
        assert_eq!(
            planar_hash.distance(&ppm_hash),
            0,
            "planar RGB TIFF must decode to the same raster as chunky PPM"
        );
        let extensionless = perceptual_hash_bytes(&planar, "").expect("extensionless planar tiff");
        assert_eq!(extensionless.distance(&planar_hash), 0);
    }

    #[test]
    fn perceptual_hash_tiff_16bit_via_encoder_matches_8bit() {
        let (width, height) = (16usize, 16usize);
        let mut data: Vec<u16> = Vec::with_capacity(width * height * 3);
        let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
        for y in 0..height {
            for x in 0..width {
                let r = ((x * 200) / width + 20) as u8;
                let g = ((y * 180) / height + 30) as u8;
                let b = (((x + y) * 120) / (width + height) + 40) as u8;
                data.extend_from_slice(&[u16::from(r) * 257, u16::from(g) * 257]);
                data.push(u16::from(b) * 257);
                ppm.extend_from_slice(&[r, g, b]);
            }
        }
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut encoder = tiff::encoder::TiffEncoder::new(&mut cursor).expect("tiff encoder");
            encoder
                .write_image::<tiff::encoder::colortype::RGB16>(width as u32, height as u32, &data)
                .expect("write 16-bit tiff");
        }
        let bytes = cursor.into_inner();
        let hash = perceptual_hash_bytes(&bytes, "tif").expect("16-bit tiff");
        assert_eq!((hash.width, hash.height), (16, 16));
        let ppm_hash = perceptual_hash_bytes(&ppm, "ppm").expect("ppm");
        assert_eq!(
            hash.distance(&ppm_hash),
            0,
            "16-bit TIFF must normalize to the same 8-bit raster"
        );
    }

    #[test]
    fn perceptual_hash_serde_defaults_image_kind() {
        let old: PerceptualHash =
            serde_json::from_str(r#"{"ahash":1,"dhash":2,"width":3,"height":4}"#)
                .expect("legacy json");
        assert_eq!(old.kind, PerceptualKind::Image);
        let audio = PerceptualHash {
            ahash: 5,
            dhash: 6,
            width: 0,
            height: 0,
            kind: PerceptualKind::Audio,
            mean_luma: None,
        };
        let json = serde_json::to_string(&audio).expect("audio json");
        assert!(json.contains(r#""kind":"audio""#), "{json}");
        let round_trip: PerceptualHash = serde_json::from_str(&json).expect("round trip");
        assert_eq!(round_trip, audio);
        let image = PerceptualHash {
            ahash: 7,
            dhash: 8,
            width: 9,
            height: 10,
            kind: PerceptualKind::Image,
            mean_luma: None,
        };
        let image_json = serde_json::to_string(&image).expect("image json");
        assert!(!image_json.contains("kind"), "{image_json}");
        let video = PerceptualHash {
            ahash: 11,
            dhash: 12,
            width: 13,
            height: 14,
            kind: PerceptualKind::Video,
            mean_luma: Some(15),
        };
        let video_json = serde_json::to_string(&video).expect("video json");
        assert!(video_json.contains(r#""kind":"video""#), "{video_json}");
        let video_round_trip: PerceptualHash =
            serde_json::from_str(&video_json).expect("video round trip");
        assert_eq!(video_round_trip, video);
    }

    fn ebml_vint(value: u64) -> Vec<u8> {
        let mut len = 1usize;
        while len < 8 && value >= (1u64 << (7 * len)) - 1 {
            len += 1;
        }
        let mut out = Vec::with_capacity(len);
        let first = ((1u16 << (8 - len)) | (value >> (8 * (len - 1))) as u16) as u8;
        out.push(first);
        for index in (1..len).rev() {
            out.push((value >> (8 * (index - 1))) as u8);
        }
        out
    }

    fn ebml_element(id: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = id.to_vec();
        out.extend_from_slice(&ebml_vint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }

    fn ebml_uint(id: &[u8], value: u64) -> Vec<u8> {
        let raw = value.to_be_bytes();
        let start = raw
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(raw.len() - 1);
        ebml_element(id, &raw[start..])
    }

    fn ebml_string(id: &[u8], value: &str) -> Vec<u8> {
        ebml_element(id, value.as_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    fn matroska_av1_document(
        sample: &[u8],
        codec_private: Option<&[u8]>,
        doc_type: &str,
        block_group: bool,
        keyframe: bool,
    ) -> Vec<u8> {
        let header_payload = [
            ebml_uint(&[0x42, 0x86], 1),
            ebml_uint(&[0x42, 0xF7], 1),
            ebml_uint(&[0x42, 0xF2], 4),
            ebml_uint(&[0x42, 0xF3], 8),
            ebml_string(&[0x42, 0x82], doc_type),
            ebml_uint(&[0x42, 0x87], 4),
            ebml_uint(&[0x42, 0x85], 2),
        ]
        .concat();
        let header = ebml_element(&[0x1A, 0x45, 0xDF, 0xA3], &header_payload);
        let info_payload = [
            ebml_uint(&[0x2A, 0xD7, 0xB1], 1_000_000),
            ebml_string(&[0x4D, 0x80], "limnium"),
            ebml_string(&[0x57, 0x41], "limnium"),
        ]
        .concat();
        let info = ebml_element(&[0x15, 0x49, 0xA9, 0x66], &info_payload);
        let video_payload = [ebml_uint(&[0xB0], 64), ebml_uint(&[0xBA], 64)].concat();
        let video = ebml_element(&[0xE0], &video_payload);
        let mut entry_payload = vec![
            ebml_uint(&[0xD7], 1),
            ebml_uint(&[0x73, 0xC5], 1),
            ebml_uint(&[0x83], 1),
            ebml_uint(&[0x9C], 0),
            ebml_string(&[0x86], "V_AV1"),
        ];
        if let Some(private) = codec_private {
            entry_payload.push(ebml_element(&[0x63, 0xA2], private));
        }
        entry_payload.push(video);
        let entry = ebml_element(&[0xAE], &entry_payload.concat());
        let tracks = ebml_element(&[0x16, 0x54, 0xAE, 0x6B], &entry);
        let mut block_payload = vec![0x81, 0x00, 0x00];
        block_payload.push(if keyframe { 0x80 } else { 0x00 });
        block_payload.extend_from_slice(sample);
        let mut cluster_children = vec![ebml_uint(&[0xE7], 0)];
        if block_group {
            let mut group_payload = vec![ebml_element(&[0xA1], &block_payload)];
            if !keyframe {
                group_payload.push(ebml_element(&[0xFB], &[0]));
            }
            cluster_children.push(ebml_element(&[0xA0], &group_payload.concat()));
        } else {
            cluster_children.push(ebml_element(&[0xA3], &block_payload));
        }
        let cluster = ebml_element(&[0x1F, 0x43, 0xB6, 0x75], &cluster_children.concat());
        let segment_payload = [info, tracks, cluster].concat();
        let segment = ebml_element(&[0x18, 0x53, 0x80, 0x67], &segment_payload);
        [header, segment].concat()
    }

    fn matroska_av1_fixture_sample(bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let tracks = crate::matroska::parse_tracks(bytes).expect("fixture tracks");
        let track = tracks
            .iter()
            .find(|track| track.codec_id == "V_AV1")
            .expect("fixture AV1 track");
        let sample = crate::matroska::first_video_keyframe(bytes, track.number)
            .expect("fixture keyframe")
            .expect("fixture keyframe bytes")
            .to_vec();
        let private = track.codec_private.clone().expect("fixture av1C");
        (sample, private)
    }

    #[test]
    fn perceptual_hash_matroska_audio_fixtures_match_wav_melody() {
        let melody = [261.63, 293.66, 329.63, 349.23, 392.0, 440.0, 493.88, 523.25];
        let wav = wav_pcm16(16_000, &sine_notes(&melody, 0.18, 16_000));
        let base = perceptual_hash_bytes(&wav, "wav").expect("wav melody");
        let cases: [(&str, &[u8], &str); 2] = [
            (
                "mka",
                include_bytes!("../tests/fixtures/perceptual/audio/melody.mka").as_slice(),
                "mka",
            ),
            (
                "webm",
                include_bytes!("../tests/fixtures/perceptual/audio/melody.webm").as_slice(),
                "webm",
            ),
        ];
        for (name, bytes, extension) in cases {
            let hash = perceptual_hash_bytes(bytes, extension)
                .unwrap_or_else(|error| panic!("{name} decode failed: {error}"));
            assert!(hash.is_audio(), "{name} must hash as audio");
            assert!(
                hash.distance(&base) <= DEFAULT_PERCEPTUAL_DISTANCE,
                "{name} distance {} exceeds threshold {}",
                hash.distance(&base),
                DEFAULT_PERCEPTUAL_DISTANCE
            );
            let sniffed = perceptual_hash_bytes(bytes, "")
                .unwrap_or_else(|error| panic!("{name} magic dispatch failed: {error}"));
            assert_eq!(
                sniffed.distance(&hash),
                0,
                "{name} magic dispatch must match extension dispatch"
            );
            let upper = extension.to_ascii_uppercase();
            let upper_hash = perceptual_hash_bytes(bytes, &upper)
                .unwrap_or_else(|error| panic!("{name} uppercase dispatch failed: {error}"));
            assert_eq!(
                upper_hash.distance(&hash),
                0,
                "{name} uppercase extension must match"
            );
            let as_jpeg = perceptual_hash_bytes(bytes, "jpg")
                .unwrap_or_else(|error| panic!("{name} magic precedence failed: {error}"));
            assert_eq!(
                as_jpeg.distance(&hash),
                0,
                "{name} magic must win over a misleading extension"
            );
        }
        assert_eq!(sniff_audio_extension(b"\x1A\x45\xDF\xA3"), Some("mkv"));
        assert_eq!(sniff_audio_extension(b"\x1A\x45\xDF"), None);
        let error = perceptual_hash_bytes(b"\x1A\x45\xDF\xA3not ebml", "mkv")
            .expect_err("malformed Matroska");
        assert!(
            error.contains("Matroska") || error.contains("WebM"),
            "{error}"
        );
        let error =
            perceptual_hash_bytes(b"not a matroska file", "mka").expect_err("malformed mka");
        assert!(
            error.contains("Matroska") || error.contains("WebM"),
            "{error}"
        );
        let video_only =
            include_bytes!("../tests/fixtures/perceptual/video-only-vp9.webm").as_slice();
        assert!(
            matroska_fingerprint(video_only)
                .expect("video-only Matroska parses")
                .is_none(),
            "video-only non-AV1 Matroska must be skipped"
        );
        let error = perceptual_hash_bytes(video_only, "webm").expect_err("video-only webm");
        assert!(error.contains("AV1"), "{error}");
        let error = perceptual_hash_bytes(video_only, "").expect_err("extensionless video-only");
        assert!(error.contains("AV1"), "{error}");
    }

    #[test]
    fn perceptual_hash_av1_video_matroska_fixtures_and_variants() {
        let webm = include_bytes!("../tests/fixtures/perceptual/gradient-64-av1.webm").as_slice();
        let small = include_bytes!("../tests/fixtures/perceptual/gradient-32-av1.webm").as_slice();
        let mp4 = include_bytes!("../tests/fixtures/perceptual/gradient-64-av1.mp4").as_slice();
        let webm_hash = perceptual_hash_bytes(webm, "webm").expect("AV1 WebM");
        assert_eq!(webm_hash.kind, PerceptualKind::Video);
        assert!(webm_hash.is_video());
        assert_eq!((webm_hash.width, webm_hash.height), (64, 64));
        let mp4_hash = perceptual_hash_bytes(mp4, "mp4").expect("AV1 MP4");
        assert_eq!(
            webm_hash.distance(&mp4_hash),
            0,
            "the same keyframe OBUs wrapped in EBML must hash identically to ISOBMFF"
        );
        let small_hash = perceptual_hash_bytes(small, "webm").expect("AV1 WebM 32");
        assert_eq!((small_hash.width, small_hash.height), (32, 32));
        assert!(
            webm_hash.distance(&small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized AV1 WebM distance {} exceeds threshold",
            webm_hash.distance(&small_hash)
        );
        let as_mkv = perceptual_hash_bytes(webm, "MKV").expect("AV1 video as mkv");
        assert_eq!(as_mkv.distance(&webm_hash), 0);
        let extensionless = perceptual_hash_bytes(webm, "").expect("extensionless AV1 WebM");
        assert_eq!(extensionless.distance(&webm_hash), 0);
        let as_png = perceptual_hash_bytes(webm, "png").expect("EBML magic as png");
        assert_eq!(as_png.distance(&webm_hash), 0);

        let (sample, private) = matroska_av1_fixture_sample(webm);
        let block_group = matroska_av1_document(&sample, Some(&private), "matroska", true, true);
        let group_hash =
            perceptual_hash_bytes(&block_group, "mkv").expect("BlockGroup AV1 Matroska");
        assert_eq!(
            group_hash.distance(&webm_hash),
            0,
            "BlockGroup keyframe without ReferenceBlock must hash like SimpleBlock"
        );
        let no_private = matroska_av1_document(&sample, None, "webm", false, true);
        let private_hash =
            perceptual_hash_bytes(&no_private, "webm").expect("AV1 WebM without CodecPrivate");
        assert_eq!(
            private_hash.distance(&webm_hash),
            0,
            "omitted CodecPrivate with the sequence header in the keyframe must decode"
        );
        let no_keyframe = matroska_av1_document(&sample, Some(&private), "webm", true, false);
        let error = matroska_fingerprint(&no_keyframe).expect_err("no keyframe Matroska");
        assert!(error.contains("keyframe"), "{error}");

        let mut non_av1 = webm.to_vec();
        let positions: Vec<usize> = non_av1
            .windows(5)
            .enumerate()
            .filter(|(_, window)| *window == b"V_AV1")
            .map(|(index, _)| index)
            .collect();
        assert!(!positions.is_empty(), "fixture must contain V_AV1");
        for position in positions {
            non_av1[position..position + 5].copy_from_slice(b"V_VP9");
        }
        assert!(
            matroska_fingerprint(&non_av1)
                .expect("non-AV1 Matroska parses")
                .is_none(),
            "non-AV1 Matroska video track must be skipped"
        );
        let error = perceptual_hash_bytes(&non_av1, "webm").expect_err("non-AV1 webm");
        assert!(error.contains("AV1"), "{error}");

        let error = perceptual_hash_bytes(b"not a webm", "webm").expect_err("bad webm");
        assert!(
            error.contains("Matroska") || error.contains("WebM"),
            "{error}"
        );
        let error =
            perceptual_hash_bytes(&webm[..24.min(webm.len())], "webm").expect_err("truncated webm");
        assert!(
            error.contains("Matroska") || error.contains("WebM"),
            "{error}"
        );
    }
}
