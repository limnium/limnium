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
//!   (first frame), TIFF (first page, classic or `BigTIFF`, chunky,
//!   planar, or 1/2/4/8-bit `RGBPalette` strips/tiles), HEIC/HEIF and AVIF
//!   still images and image sequences (first frame), a first-keyframe
//!   fingerprint over AV1, HEVC, VP9, and H.264 video tracks in ISOBMFF
//!   (MP4/MOV) and Matroska/WebM (MKV/WebM/MKA), plus a 128-bit
//!   pitch-contour + energy-envelope fingerprint over WAV/PCM, MP3, FLAC,
//!   Ogg Vorbis, Ogg Opus, Matroska/WebM audio, M4A/AAC, ALAC, AIFF/AIFC
//!   (PCM, AIFF-C `ima4` IMA ADPCM, and MACE 3:1/6:1 ADPCM), CAF, and
//!   ADPCM audio. Decoding
//!   uses pure-Rust crates (`png`, `zune-jpeg`, `image-webp`, `gif`,
//!   `tiff`, `flate2`, `weezl`, `heifer`, `heifer-av1-dec`, `vp9dec`,
//!   `rusty_h264`, `symphonia`, `symphonia-opus`, `rustfft`); formats are
//!   sniffed from magic bytes, with the extension as a fallback for
//!   malformed payloads. Audio, image, and video fingerprints never
//!   cluster with each other. H.264/HEVC/AV1 VUI colour metadata drives
//!   the YUV→RGB conversion (with deterministic HDR tone mapping for
//!   PQ/HLG transfers).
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
use crate::vault::{parse_manifest_at, SnapshotEntry, Vault};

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
            | "heics"
            | "avis"
            | "avifs"
    ) || is_video_extension(ext_lower)
        || crate::perceptual_audio::is_audio_extension(ext_lower)
}

/// Image formats understood by the perceptual hasher. Formats are
/// detected from magic bytes first; the file extension is only a
/// fallback for payloads whose magic is missing or malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImageFormat {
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
        || brand_equals(brand, b"avis")
        || brand_equals(brand, b"heic")
        || brand_equals(brand, b"heix")
        || brand_equals(brand, b"hevc")
        || brand_equals(brand, b"hevx")
        || brand_equals(brand, b"mif1")
        || brand_equals(brand, b"mif2")
        || brand_equals(brand, b"msf1")
}

fn is_isobmff_image(data: &[u8]) -> bool {
    let Some((major, compatible)) = ftyp_brands(data) else {
        return false;
    };
    is_heif_image_brand(major)
        || compatible
            .as_chunks::<4>()
            .0
            .iter()
            .any(|brand| is_heif_image_brand(brand))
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

pub(crate) fn sniff_image_format(data: &[u8]) -> Option<ImageFormat> {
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
        "heic" | "heif" | "avif" | "heics" | "avis" | "avifs" => Some(ImageFormat::Heif),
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
                for pixel in body.as_chunks::<3>().0 {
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
                for pixel in values.as_chunks::<3>().0 {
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
            for pixel in bytes.as_chunks::<3>().0 {
                rgb.push([pixel[0], pixel[1], pixel[2]]);
            }
        }
        png::ColorType::Rgba => {
            for pixel in bytes.as_chunks::<4>().0 {
                rgb.push([pixel[0], pixel[1], pixel[2]]);
            }
        }
        png::ColorType::Grayscale => {
            for &value in bytes {
                rgb.push([value, value, value]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for pixel in bytes.as_chunks::<2>().0 {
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
            for pixel in frame_bytes.as_chunks::<2>().0 {
                let value = pixel[0];
                rgb.push([value, value, value]);
            }
        }
        3 => {
            for pixel in frame_bytes.as_chunks::<3>().0 {
                rgb.push([pixel[0], pixel[1], pixel[2]]);
            }
        }
        4 => {
            for pixel in frame_bytes.as_chunks::<4>().0 {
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
        for pixel in buffer.as_chunks::<4>().0 {
            rgb.push([pixel[0], pixel[1], pixel[2]]);
        }
    } else {
        for pixel in buffer.as_chunks::<3>().0 {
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
/// `RGBPalette` images (1/2/4/8-bit, strips or tiles) route to
/// [`decode_palette_tiff`].
#[allow(clippy::too_many_lines)]
fn decode_tiff(data: &[u8]) -> std::result::Result<RgbImage, String> {
    let mut decoder = tiff::decoder::Decoder::new(std::io::Cursor::new(data))
        .map_err(|error| format!("invalid TIFF header: {error}"))?;
    let photometric = decoder
        .find_tag_unsigned::<u16>(tiff::tags::Tag::PhotometricInterpretation)
        .map_err(|error| format!("invalid TIFF photometric interpretation: {error}"))?;
    if photometric == Some(tiff::tags::PhotometricInterpretation::RGBPalette.to_u16()) {
        return decode_palette_tiff(data);
    }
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
            for pixel in samples.as_chunks::<2>().0 {
                rgb.push([pixel[0], pixel[0], pixel[0]]);
            }
        }
        (false, 3) => {
            for pixel in samples.as_chunks::<3>().0 {
                rgb.push([pixel[0], pixel[1], pixel[2]]);
            }
        }
        (false, 4) => {
            for pixel in samples.as_chunks::<4>().0 {
                rgb.push([pixel[0], pixel[1], pixel[2]]);
            }
        }
        _ => unreachable!("sample layout validated above"),
    }
    Ok(RgbImage { width, height, rgb })
}

/// Decode the first page of an `RGBPalette` TIFF. The `tiff` crate
/// parses the IFD (classic and `BigTIFF`) but rejects palette images
/// before pixel decode (`Decoder::colortype`), so strips or tiles are
/// decompressed here (uncompressed, Deflate, `PackBits`, LZW, and
/// 8-bit grayscale JPEG-in-TIFF through `zune-jpeg`) and mapped through
/// the `ColorMap` (3 × 2^bits 16-bit entries, high byte taken as 8-bit
/// RGB). Bit depths 1, 2, 4, and 8 are supported for both strip and
/// tiled layouts; `Predictor` 2 (horizontal differencing) is applied at
/// the sample level per TIFF 6.0 section 14 for every packed depth
/// (packed components are unpacked, differenced modulo 2^bits, and
/// accumulated back the same way).
#[allow(clippy::too_many_lines)]
fn decode_palette_tiff(data: &[u8]) -> std::result::Result<RgbImage, String> {
    use tiff::decoder::ChunkType;
    use tiff::tags::Tag;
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
    let pixels = checked_pixel_count(width, height, "TIFF")?;
    let samples = decoder
        .find_tag_unsigned::<u16>(Tag::SamplesPerPixel)
        .map_err(|error| format!("invalid TIFF samples per pixel: {error}"))?
        .unwrap_or(1);
    if samples != 1 {
        return Err(format!("unsupported TIFF palette sample count {samples}"));
    }
    let bits = decoder
        .find_tag_unsigned_vec::<u16>(Tag::BitsPerSample)
        .map_err(|error| format!("invalid TIFF bits per sample: {error}"))?
        .unwrap_or_else(|| vec![1]);
    let bits_per_sample = match bits.as_slice() {
        [value] if matches!(*value, 1 | 2 | 4 | 8) => usize::from(*value),
        _ => return Err(format!("unsupported TIFF palette bit depth {bits:?}")),
    };
    let planar = decoder
        .find_tag_unsigned::<u16>(Tag::PlanarConfiguration)
        .map_err(|error| format!("invalid TIFF planar configuration: {error}"))?
        .unwrap_or(1);
    if planar != 1 {
        return Err(format!(
            "unsupported TIFF palette planar configuration {planar}"
        ));
    }
    let predictor = decoder
        .find_tag_unsigned::<u16>(Tag::Predictor)
        .map_err(|error| format!("invalid TIFF predictor: {error}"))?
        .unwrap_or(1);
    if !matches!(predictor, 1 | 2) {
        return Err(format!("unsupported TIFF palette predictor {predictor}"));
    }
    let compression = decoder
        .find_tag_unsigned::<u16>(Tag::Compression)
        .map_err(|error| format!("invalid TIFF compression: {error}"))?
        .unwrap_or(1);
    if compression == 7 {
        // TIFF JPEG compresses 8-bit samples into self-contained JPEG
        // streams; palette samples are single-channel indices.
        if bits_per_sample != 8 {
            return Err(format!(
                "unsupported TIFF palette JPEG bit depth {bits_per_sample}"
            ));
        }
        if predictor != 1 {
            return Err(format!(
                "unsupported TIFF palette predictor {predictor} with JPEG compression"
            ));
        }
    }
    let color_map = decoder
        .find_tag_unsigned_vec::<u16>(Tag::ColorMap)
        .map_err(|error| format!("invalid TIFF color map: {error}"))?
        .ok_or_else(|| "TIFF palette image is missing ColorMap".to_string())?;
    let expected_map = 3usize << bits_per_sample;
    if color_map.len() != expected_map {
        return Err(format!(
            "invalid TIFF palette ColorMap length {} (expected {expected_map})",
            color_map.len()
        ));
    }
    let mut indices = vec![0u8; pixels];
    match decoder.get_chunk_type() {
        ChunkType::Strip => {
            let rows_per_strip = decoder
                .find_tag_unsigned::<u32>(Tag::RowsPerStrip)
                .map_err(|error| format!("invalid TIFF rows per strip: {error}"))?
                .unwrap_or(raw_height);
            if rows_per_strip == 0 {
                return Err("invalid TIFF palette rows per strip: 0".to_string());
            }
            let offsets = decoder
                .find_tag_unsigned_vec::<u64>(Tag::StripOffsets)
                .map_err(|error| format!("invalid TIFF strip offsets: {error}"))?
                .ok_or_else(|| "TIFF palette image is missing StripOffsets".to_string())?;
            let counts = decoder
                .find_tag_unsigned_vec::<u64>(Tag::StripByteCounts)
                .map_err(|error| format!("invalid TIFF strip byte counts: {error}"))?
                .ok_or_else(|| "TIFF palette image is missing StripByteCounts".to_string())?;
            let rows_per_strip = rows_per_strip as usize;
            let strips = height.div_ceil(rows_per_strip);
            if offsets.len() != strips || counts.len() != strips {
                return Err(format!(
                    "TIFF palette strip table has {} offsets and {} byte counts, expected {strips}",
                    offsets.len(),
                    counts.len()
                ));
            }
            let row_bytes = width
                .checked_mul(bits_per_sample)
                .ok_or_else(|| "TIFF palette row size overflow".to_string())?
                .div_ceil(8);
            let mut row_start = 0usize;
            for (&offset, &count) in offsets.iter().zip(&counts) {
                let rows = (height - row_start).min(rows_per_strip);
                let expected = rows
                    .checked_mul(row_bytes)
                    .ok_or_else(|| "TIFF palette strip size overflow".to_string())?;
                let offset = usize::try_from(offset)
                    .map_err(|_| "TIFF palette strip offset overflow".to_string())?;
                let count = usize::try_from(count)
                    .map_err(|_| "TIFF palette strip size overflow".to_string())?;
                let end = offset
                    .checked_add(count)
                    .ok_or_else(|| "TIFF palette strip range overflow".to_string())?;
                let compressed = data
                    .get(offset..end)
                    .ok_or_else(|| "TIFF palette strip lies outside the input".to_string())?;
                let strip = decode_palette_chunk(
                    compressed,
                    compression,
                    width,
                    rows,
                    rows_per_strip,
                    expected,
                    "strip",
                )?;
                for (row_index, row) in strip.chunks_exact(row_bytes).enumerate() {
                    let dest_start = (row_start + row_index) * width;
                    decode_palette_row(
                        row,
                        width,
                        bits_per_sample,
                        predictor,
                        &mut indices[dest_start..dest_start + width],
                    )?;
                }
                row_start += rows;
            }
        }
        ChunkType::Tile => {
            let tile_width = decoder
                .find_tag_unsigned::<u32>(Tag::TileWidth)
                .map_err(|error| format!("invalid TIFF tile width: {error}"))?
                .ok_or_else(|| "TIFF palette image is missing TileWidth".to_string())?
                as usize;
            let tile_length = decoder
                .find_tag_unsigned::<u32>(Tag::TileLength)
                .map_err(|error| format!("invalid TIFF tile length: {error}"))?
                .ok_or_else(|| "TIFF palette image is missing TileLength".to_string())?
                as usize;
            if tile_width == 0 || tile_length == 0 {
                return Err("invalid TIFF palette tile dimension: 0".to_string());
            }
            let _tile_pixels = checked_pixel_count(tile_width, tile_length, "TIFF palette tile")?;
            let offsets = decoder
                .find_tag_unsigned_vec::<u64>(Tag::TileOffsets)
                .map_err(|error| format!("invalid TIFF tile offsets: {error}"))?
                .ok_or_else(|| "TIFF palette image is missing TileOffsets".to_string())?;
            let counts = decoder
                .find_tag_unsigned_vec::<u64>(Tag::TileByteCounts)
                .map_err(|error| format!("invalid TIFF tile byte counts: {error}"))?
                .ok_or_else(|| "TIFF palette image is missing TileByteCounts".to_string())?;
            let tiles_across = width.div_ceil(tile_width);
            let tiles_down = height.div_ceil(tile_length);
            let tiles = tiles_across
                .checked_mul(tiles_down)
                .ok_or_else(|| "TIFF palette tile count overflow".to_string())?;
            if offsets.len() != tiles || counts.len() != tiles {
                return Err(format!(
                    "TIFF palette tile table has {} offsets and {} byte counts, expected {tiles}",
                    offsets.len(),
                    counts.len()
                ));
            }
            let row_bytes = tile_width
                .checked_mul(bits_per_sample)
                .ok_or_else(|| "TIFF palette tile row size overflow".to_string())?
                .div_ceil(8);
            let expected = tile_length
                .checked_mul(row_bytes)
                .ok_or_else(|| "TIFF palette tile size overflow".to_string())?;
            for (tile_index, (&offset, &count)) in offsets.iter().zip(&counts).enumerate() {
                let offset = usize::try_from(offset)
                    .map_err(|_| "TIFF palette tile offset overflow".to_string())?;
                let count = usize::try_from(count)
                    .map_err(|_| "TIFF palette tile size overflow".to_string())?;
                let end = offset
                    .checked_add(count)
                    .ok_or_else(|| "TIFF palette tile range overflow".to_string())?;
                let compressed = data
                    .get(offset..end)
                    .ok_or_else(|| "TIFF palette tile lies outside the input".to_string())?;
                let tile = decode_palette_chunk(
                    compressed,
                    compression,
                    tile_width,
                    tile_length,
                    tile_length,
                    expected,
                    "tile",
                )?;
                let tile_x = tile_index % tiles_across;
                let tile_y = tile_index / tiles_across;
                let x0 = tile_x * tile_width;
                let y0 = tile_y * tile_length;
                let visible_width = (width - x0).min(tile_width);
                let mut row_samples = vec![0u8; tile_width];
                for (row_index, row) in tile.chunks_exact(row_bytes).enumerate() {
                    let y = y0 + row_index;
                    if y >= height {
                        break;
                    }
                    decode_palette_row(
                        row,
                        tile_width,
                        bits_per_sample,
                        predictor,
                        &mut row_samples,
                    )?;
                    let dest_start = y * width + x0;
                    indices[dest_start..dest_start + visible_width]
                        .copy_from_slice(&row_samples[..visible_width]);
                }
            }
        }
    }
    let palette_entries = 1usize << bits_per_sample;
    let mut rgb = Vec::with_capacity(pixels);
    for &index in &indices {
        let at = usize::from(index);
        rgb.push([
            (color_map[at] >> 8) as u8,
            (color_map[palette_entries + at] >> 8) as u8,
            (color_map[2 * palette_entries + at] >> 8) as u8,
        ]);
    }
    Ok(RgbImage { width, height, rgb })
}

/// Decode one decompressed palette chunk (strip or tile). `compression` 7
/// wraps an 8-bit single-component JPEG stream (`zune-jpeg`) whose decoded
/// luma samples are the palette indices; other compressions decompress
/// `expected` raw row bytes directly.
#[allow(clippy::too_many_arguments)]
fn decode_palette_chunk(
    compressed: &[u8],
    compression: u16,
    width: usize,
    rows: usize,
    rows_per_strip: usize,
    expected: usize,
    label: &str,
) -> std::result::Result<Vec<u8>, String> {
    if compression != 7 {
        return decode_palette_strip(compressed, compression, expected);
    }
    match decode_palette_jpeg(compressed, width, rows, label) {
        Ok(samples) => Ok(samples),
        Err(first_error) => {
            // Some writers encode the final strip at the full RowsPerStrip
            // height (padded) rather than its visible row count.
            if rows < rows_per_strip {
                let padded = decode_palette_jpeg(compressed, width, rows_per_strip, label)
                    .map_err(|_| first_error)?;
                let visible = rows
                    .checked_mul(width)
                    .ok_or_else(|| "TIFF palette strip size overflow".to_string())?;
                padded
                    .get(..visible)
                    .map(<[u8]>::to_vec)
                    .ok_or_else(|| "TIFF palette strip size overflow".to_string())
            } else {
                Err(first_error)
            }
        }
    }
}

/// Decode an 8-bit single-component JPEG strip/tile of an `RGBPalette`
/// TIFF into one palette index per pixel (luma samples in row order).
/// The JPEG must be 8-bit and have exactly one component; the decoded
/// dimensions must match the strip/tile geometry. Errors name the TIFF
/// palette JPEG so they surface as per-file errors.
fn decode_palette_jpeg(
    compressed: &[u8],
    width: usize,
    height: usize,
    label: &str,
) -> std::result::Result<Vec<u8>, String> {
    let options = zune_jpeg::zune_core::options::DecoderOptions::default()
        .jpeg_set_out_colorspace(zune_jpeg::zune_core::colorspace::ColorSpace::Luma);
    let mut decoder =
        zune_jpeg::JpegDecoder::new_with_options(std::io::Cursor::new(compressed), options);
    decoder
        .decode_headers()
        .map_err(|error| format!("invalid TIFF palette {label} JPEG header: {error}"))?;
    let info = decoder
        .info()
        .ok_or_else(|| format!("invalid TIFF palette {label} JPEG: missing header information"))?;
    if info.components != 1 {
        return Err(format!(
            "unsupported TIFF palette {label} JPEG component count {}",
            info.components
        ));
    }
    if info.pixel_density != 8 {
        return Err(format!(
            "unsupported TIFF palette {label} JPEG sample precision {}",
            info.pixel_density
        ));
    }
    let (jpeg_width, jpeg_height) = decoder
        .dimensions()
        .ok_or_else(|| format!("invalid TIFF palette {label} JPEG: missing dimensions"))?;
    if jpeg_width != width || jpeg_height != height {
        return Err(format!(
            "TIFF palette {label} JPEG dimensions {jpeg_width}x{jpeg_height}, expected {width}x{height}"
        ));
    }
    let pixels = checked_pixel_count(width, height, "TIFF palette JPEG")?;
    let samples = decoder
        .decode()
        .map_err(|error| format!("TIFF palette {label} JPEG decode failed: {error}"))?;
    if samples.len() != pixels {
        return Err(format!(
            "TIFF palette {label} JPEG decoded {} bytes, expected {pixels}",
            samples.len()
        ));
    }
    Ok(samples)
}

/// Unpack one palette row and undo TIFF `Predictor` 2 (horizontal
/// differencing) at sample resolution: packed components are unpacked,
/// then each sample is accumulated modulo `2^bits` from the previous
/// sample in the row (TIFF 6.0 section 14).
fn decode_palette_row(
    row: &[u8],
    count: usize,
    bits: usize,
    predictor: u16,
    out: &mut [u8],
) -> std::result::Result<(), String> {
    unpack_palette_row(row, count, bits, out)?;
    if predictor == 2 {
        let mask = u8::try_from((1u16 << bits) - 1).unwrap_or(0xff);
        let mut previous = 0u8;
        for sample in out.iter_mut().take(count) {
            *sample = sample.wrapping_add(previous) & mask;
            previous = *sample;
        }
    }
    Ok(())
}

/// Unpack `count` palette indices from one packed row (MSB first, sample
/// bits packed without byte-straddling padding beyond the row end).
fn unpack_palette_row(
    row: &[u8],
    count: usize,
    bits: usize,
    out: &mut [u8],
) -> std::result::Result<(), String> {
    let truncated = || "TIFF palette row is truncated".to_string();
    match bits {
        8 => {
            let source = row.get(..count).ok_or_else(truncated)?;
            out[..count].copy_from_slice(source);
        }
        4 => {
            for (index, slot) in out[..count].iter_mut().enumerate() {
                let byte = *row.get(index / 2).ok_or_else(truncated)?;
                *slot = if index % 2 == 0 {
                    byte >> 4
                } else {
                    byte & 0x0f
                };
            }
        }
        2 => {
            for (index, slot) in out[..count].iter_mut().enumerate() {
                let byte = *row.get(index / 4).ok_or_else(truncated)?;
                let shift = 6 - 2 * (index % 4);
                *slot = (byte >> shift) & 0x03;
            }
        }
        1 => {
            for (index, slot) in out[..count].iter_mut().enumerate() {
                let byte = *row.get(index / 8).ok_or_else(truncated)?;
                let shift = 7 - (index % 8);
                *slot = (byte >> shift) & 0x01;
            }
        }
        other => return Err(format!("unsupported TIFF palette bit depth {other}")),
    }
    Ok(())
}

fn decode_palette_strip(
    compressed: &[u8],
    compression: u16,
    expected: usize,
) -> std::result::Result<Vec<u8>, String> {
    match compression {
        1 => {
            if compressed.len() < expected {
                return Err(format!(
                    "TIFF palette strip truncated: {} of {expected} bytes",
                    compressed.len()
                ));
            }
            Ok(compressed[..expected].to_vec())
        }
        8 | 32946 => {
            let mut out = Vec::with_capacity(expected);
            let decoder = flate2::read::ZlibDecoder::new(compressed);
            decoder
                .take(expected as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|error| format!("TIFF palette Deflate decode failed: {error}"))?;
            if out.len() != expected {
                return Err(format!(
                    "TIFF palette Deflate strip has {} bytes, expected {expected}",
                    out.len()
                ));
            }
            Ok(out)
        }
        5 => decode_palette_lzw(compressed, expected),
        32773 => decode_palette_packbits(compressed, expected),
        other => Err(format!("unsupported TIFF palette compression {other}")),
    }
}

fn decode_palette_lzw(compressed: &[u8], expected: usize) -> std::result::Result<Vec<u8>, String> {
    let mut decoder = weezl::decode::Configuration::with_tiff_size_switch(weezl::BitOrder::Msb, 8)
        .with_yield_on_full_buffer(true)
        .build();
    let mut out = vec![0u8; expected];
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    loop {
        if out_pos == expected {
            break;
        }
        let result = decoder.decode_bytes(&compressed[in_pos..], &mut out[out_pos..]);
        in_pos += result.consumed_in;
        out_pos += result.consumed_out;
        match result.status {
            Ok(weezl::LzwStatus::Ok) => {
                if result.consumed_in == 0 && result.consumed_out == 0 {
                    return Err("TIFF palette LZW strip truncated".to_string());
                }
            }
            Ok(weezl::LzwStatus::Done) => break,
            Ok(weezl::LzwStatus::NoProgress) => {
                return Err("TIFF palette LZW strip truncated".to_string());
            }
            Err(error) => {
                return Err(format!("TIFF palette LZW decode failed: {error}"));
            }
        }
    }
    if out_pos != expected {
        return Err(format!(
            "TIFF palette LZW strip has {out_pos} bytes, expected {expected}"
        ));
    }
    Ok(out)
}

fn decode_palette_packbits(
    compressed: &[u8],
    expected: usize,
) -> std::result::Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(expected);
    let mut pos = 0usize;
    while pos < compressed.len() && out.len() < expected {
        let header = compressed[pos] as i8;
        pos += 1;
        if header >= 0 {
            let count = usize::from(header as u8) + 1;
            let take = count.min(expected - out.len());
            let end = pos
                .checked_add(take)
                .ok_or_else(|| "TIFF palette PackBits range overflow".to_string())?;
            let run = compressed
                .get(pos..end)
                .ok_or_else(|| "truncated TIFF palette PackBits strip".to_string())?;
            out.extend_from_slice(run);
            pos = end;
        } else if header != -128 {
            let value = *compressed
                .get(pos)
                .ok_or_else(|| "truncated TIFF palette PackBits strip".to_string())?;
            pos += 1;
            let count = (1i32 - i32::from(header)) as usize;
            let take = count.min(expected - out.len());
            out.extend(std::iter::repeat_n(value, take));
        }
    }
    if out.len() != expected {
        return Err(format!(
            "TIFF palette PackBits strip has {} bytes, expected {expected}",
            out.len()
        ));
    }
    Ok(out)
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
    for pixel in data.as_chunks::<4>().0 {
        rgb.push([pixel[0], pixel[1], pixel[2]]);
    }
    Ok(RgbImage { width, height, rgb })
}

fn is_avif_brand(data: &[u8]) -> bool {
    ftyp_brands(data).is_some_and(|(major, compatible)| {
        brand_equals(major, b"avif")
            || brand_equals(major, b"avis")
            || compatible
                .as_chunks::<4>()
                .0
                .iter()
                .any(|brand| brand_equals(brand, b"avif") || brand_equals(brand, b"avis"))
    })
}

fn heif_label(data: &[u8], extension: &str) -> &'static str {
    if is_avif_brand(data)
        || (ftyp_brands(data).is_none() && matches!(extension, "avif" | "avis" | "avifs"))
    {
        "AVIF"
    } else {
        "HEIC/HEIF"
    }
}

fn is_heif_sequence_candidate(data: &[u8], extension: &str) -> bool {
    let brand = ftyp_brands(data).is_some_and(|(major, compatible)| {
        [b"avis".as_slice(), b"msf1", b"hevc", b"hevx"]
            .iter()
            .any(|expected| brand_equals(major, expected))
            || compatible
                .as_chunks::<4>()
                .0
                .iter()
                .any(|brand| brand_equals(brand, b"avis") || brand_equals(brand, b"msf1"))
    });
    brand || matches!(extension, "heics" | "avis" | "avifs")
}

fn decode_heif_sequence(
    data: &[u8],
    options: &heifer::Options,
    label: &str,
) -> std::result::Result<RgbImage, String> {
    match heifer::decode_sequence_frame_with_options(data, 0, options) {
        Ok(image) => {
            let rgba = image.to_rgba8();
            rgb_from_rgba8(image.width, image.height, &rgba, label)
        }
        // heifer's sequence track reader handles HEVC (hvc1/hev1) only;
        // AV1 image sequences (`avis`) decode through heifer-av1-dec.
        Err(heifer::Error::Unsupported(_)) => avif_sequence_first_frame(data, label),
        Err(error) => Err(format!("{label} sequence decode failed: {error}")),
    }
}

fn avif_sequence_first_frame(data: &[u8], label: &str) -> std::result::Result<RgbImage, String> {
    let tracks = heifer::heifer_isobmff::track::parse_tracks(data)
        .map_err(|error| format!("invalid ISOBMFF sequence: {error}"))?;
    let Some((track_index, track)) = tracks.iter().enumerate().find(|(_, track)| {
        matches!(&track.handler.0, b"pict" | b"vide") && track.coding.0 == *b"av01"
    }) else {
        return Err(format!("{label} sequence has no AV1 track"));
    };
    let Some(sample_index) = track.samples.iter().position(|sample| sample.sync) else {
        return Err(format!("{label} sequence frame has no keyframe sample"));
    };
    let sample = &track.samples[sample_index];
    if sample.size == 0 {
        return Err(format!("{label} sequence keyframe sample is empty"));
    }
    if u64::from(sample.size) > PERCEPTUAL_MAX_FILE_BYTES {
        return Err(format!(
            "{label} sequence keyframe sample is too large: {} bytes (max {PERCEPTUAL_MAX_FILE_BYTES})",
            sample.size
        ));
    }
    let sample_bytes = track.sample_data(data, sample_index).map_err(|error| {
        format!("{label} sequence sample {sample_index} is unreadable: {error}")
    })?;
    let config = track_av1_config(data, track_index)
        .map_err(|error| format!("{label} sequence: {error}"))?;
    decode_av1_keyframe_raster(sample_bytes, &config.config_obus, label)
}

/// Decode the first frame of a HEIC/HEIF or AVIF still image or image
/// sequence through `heifer` into an RGB raster. Dimensions are checked
/// before the pixel decode; the decoder runs single-threaded with the
/// shared pixel cap, and alpha is ignored like PNG/JPEG. Sequence-only
/// files (no `meta` primary still) decode frame 0 through the sequence
/// track reader (AV1 sequences through `heifer-av1-dec`).
fn decode_heif(data: &[u8], extension: &str) -> std::result::Result<RgbImage, String> {
    let label = heif_label(data, extension);
    let options = heifer::Options::new()
        .with_max_threads(1)
        .with_max_pixels(PERCEPTUAL_MAX_PIXELS as u64);
    if let Ok(info) = heifer::read_info(data) {
        checked_pixel_count(info.width as usize, info.height as usize, label)?;
        if info.has_sequence && !info.has_primary_image {
            return decode_heif_sequence(data, &options, label);
        }
        let image = heifer::decode_rgba8(data, &options)
            .map_err(|error| format!("{label} decode failed: {error}"))?;
        return rgb_from_rgba8(image.width, image.height, &image.data, label);
    }
    if is_heif_sequence_candidate(data, extension) {
        return decode_heif_sequence(data, &options, label);
    }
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

/// Extract the `child_kind` box of the `track_index`-th `trak`'s
/// sample entry in the `moov` box (visual sample entries start their
/// child boxes 78 bytes in).
fn track_config_child(
    data: &[u8],
    track_index: usize,
    child_kind: [u8; 4],
    label: &str,
) -> std::result::Result<Vec<u8>, String> {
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
            let children = entry
                .content
                .get(78..)
                .ok_or_else(|| format!("invalid ISOBMFF video: truncated {label} sample entry"))?;
            for child in heifer::heifer_isobmff::BoxIter::new(children) {
                let child = child.map_err(|error| format!("invalid ISOBMFF video: {error}"))?;
                if child.header.box_type.0 == child_kind {
                    return Ok(child.content.to_vec());
                }
            }
            return Err(format!(
                "{label} video track is missing its `{}` box",
                String::from_utf8_lossy(&child_kind)
            ));
        }
        index += 1;
    }
    Err(format!("{label} video track not found in `moov`"))
}

fn track_av1_config(
    data: &[u8],
    track_index: usize,
) -> std::result::Result<heifer::heifer_isobmff::boxes::Av1Config, String> {
    let content = track_config_child(data, track_index, *b"av1C", "AV1")?;
    heifer::heifer_isobmff::boxes::Av1Config::parse(&content)
        .map_err(|error| format!("invalid AV1 configuration: {error}"))
}

/// `AVCDecoderConfigurationRecord` (`avcC`): parameter sets and the NAL
/// length prefix size of the samples.
struct AvcConfig {
    length_size: usize,
    parameter_sets: Vec<Vec<u8>>,
}

fn read_u16_at(data: &[u8], pos: &mut usize) -> std::result::Result<usize, String> {
    let end = pos
        .checked_add(2)
        .ok_or_else(|| "invalid AVC configuration: offset overflow".to_string())?;
    let bytes = data
        .get(*pos..end)
        .ok_or_else(|| "invalid AVC configuration: truncated `avcC`".to_string())?;
    *pos = end;
    Ok(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
}

impl AvcConfig {
    fn parse(data: &[u8]) -> std::result::Result<Self, String> {
        if data.len() < 7 {
            return Err("invalid AVC configuration: truncated `avcC`".to_string());
        }
        if data[0] != 1 {
            return Err(format!(
                "invalid AVC configuration: unsupported version {}",
                data[0]
            ));
        }
        let length_size = usize::from(data[4] & 0x03) + 1;
        if length_size == 3 {
            return Err("invalid AVC configuration: 3-byte NAL length size".to_string());
        }
        let mut pos = 5usize;
        let sps_count = usize::from(data[pos] & 0x1f);
        pos += 1;
        let mut parameter_sets = Vec::new();
        for _ in 0..sps_count {
            let len = read_u16_at(data, &mut pos)?;
            let end = pos
                .checked_add(len)
                .ok_or_else(|| "invalid AVC configuration: SPS length overflow".to_string())?;
            let nal = data
                .get(pos..end)
                .ok_or_else(|| "invalid AVC configuration: truncated SPS".to_string())?;
            validate_avc_sps(nal, "H.264 video")?;
            parameter_sets.push(nal.to_vec());
            pos = end;
        }
        let pps_count = *data
            .get(pos)
            .ok_or_else(|| "invalid AVC configuration: missing PPS count".to_string())?;
        pos += 1;
        for _ in 0..usize::from(pps_count) {
            let len = read_u16_at(data, &mut pos)?;
            let end = pos
                .checked_add(len)
                .ok_or_else(|| "invalid AVC configuration: PPS length overflow".to_string())?;
            let nal = data
                .get(pos..end)
                .ok_or_else(|| "invalid AVC configuration: truncated PPS".to_string())?;
            parameter_sets.push(nal.to_vec());
            pos = end;
        }
        if parameter_sets.is_empty() {
            return Err("invalid AVC configuration: no parameter sets".to_string());
        }
        Ok(Self {
            length_size,
            parameter_sets,
        })
    }
}

/// H.264 profile ids whose SPS carries the High-profile prefix
/// (`chroma_format_idc`, bit depths, and sequence scaling matrices).
const AVC_HIGH_PROFILE_IDCS: &[u8] =
    &[44, 83, 86, 100, 110, 118, 122, 128, 134, 135, 138, 139, 244];

/// H.273 colour metadata resolved from an H.264 SPS VUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AvcColorInfo {
    /// H.273 `matrix_coefficients` (default 5 = BT.601).
    matrix_coeffs: u8,
    /// `video_full_range_flag` (default limited range).
    full_range: bool,
    /// H.273 `colour_primaries` (default 2 = unspecified).
    colour_primaries: u8,
    /// H.273 `transfer_characteristics` (default 2 = unspecified).
    transfer_characteristics: u8,
}

impl Default for AvcColorInfo {
    fn default() -> Self {
        Self {
            matrix_coeffs: 5,
            full_range: false,
            colour_primaries: 2,
            transfer_characteristics: 2,
        }
    }
}

/// H.273 `transfer_characteristics` values that carry HDR (wide-luminance)
/// signal levels and therefore need a deterministic tone map before the
/// 8-bit SDR fingerprint raster is formed.
const H273_TRANSFER_PQ: u8 = 16;
const H273_TRANSFER_HLG: u8 = 18;
/// H.273 `colour_primaries` values converted to BT.709/sRGB linear primaries.
const H273_PRIMARIES_BT2020: u8 = 9;
const H273_PRIMARIES_P3_D65: u8 = 12;

/// HDR transfer functions understood by the video tone mapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HdrTransfer {
    /// SMPTE ST 2084 perceptual quantizer (PQ).
    Pq,
    /// ARIB STD-B67 / BT.2100 hybrid log-gamma (HLG).
    Hlg,
}

impl HdrTransfer {
    fn from_code(transfer_characteristics: u8) -> Option<Self> {
        match transfer_characteristics {
            H273_TRANSFER_PQ => Some(Self::Pq),
            H273_TRANSFER_HLG => Some(Self::Hlg),
            _ => None,
        }
    }

    /// Peak signal luminance relative to the BT.2408 reference white
    /// (203 cd/m², which is linear value 1.0 in the tone mapper).
    fn peak_ratio(self) -> f64 {
        match self {
            Self::Pq => HDR_PQ_PEAK_NITS / HDR_REFERENCE_WHITE_NITS,
            Self::Hlg => HDR_HLG_PEAK_NITS / HDR_REFERENCE_WHITE_NITS,
        }
    }
}

/// BT.2408 HDR reference white in cd/m².
const HDR_REFERENCE_WHITE_NITS: f64 = 203.0;
/// Peak luminance of SMPTE ST 2084 PQ.
const HDR_PQ_PEAK_NITS: f64 = 10_000.0;
/// Nominal peak luminance of the BT.2100 HLG reference OOTF.
const HDR_HLG_PEAK_NITS: f64 = 1_000.0;

/// SMPTE ST 2084 (PQ) EOTF: coded signal in `0.0..=1.0` to linear light on
/// the SDR-white scale (1.0 = 203 cd/m², peak ≈ 49.26).
fn pq_signal_to_linear_sdr_white(signal: f64) -> f64 {
    const M1: f64 = 2610.0 / 16384.0;
    const M2: f64 = 2523.0 / 4096.0 * 128.0;
    const C1: f64 = 3424.0 / 4096.0;
    const C2: f64 = 2413.0 / 4096.0 * 32.0;
    const C3: f64 = 2392.0 / 4096.0 * 32.0;
    let value = signal.clamp(0.0, 1.0).powf(1.0 / M2);
    let numerator = (value - C1).max(0.0);
    let denominator = C2 - C3 * value;
    if denominator <= 0.0 {
        return 0.0;
    }
    (numerator / denominator).powf(1.0 / M1) * (HDR_PQ_PEAK_NITS / HDR_REFERENCE_WHITE_NITS)
}

/// BT.2100 HLG inverse OETF followed by the 1 000 cd/m² reference OOTF
/// with BT.2020 luma, returning linear light on the SDR-white scale.
fn hlg_signal_to_linear_sdr_white(rgb: [f64; 3]) -> [f64; 3] {
    const A: f64 = 0.178_832_77;
    const B: f64 = 0.284_668_92;
    const C: f64 = 0.559_910_7;
    let scene = rgb.map(|value| {
        let value = value.clamp(0.0, 1.0);
        if value <= 0.5 {
            value * value / 3.0
        } else {
            (((value - C) / A).exp() + B) / 12.0
        }
    });
    let luma = 0.2627 * scene[0] + 0.6780 * scene[1] + 0.0593 * scene[2];
    let scale = luma.powf(0.2) * (HDR_HLG_PEAK_NITS / HDR_REFERENCE_WHITE_NITS);
    scene.map(|value| value * scale)
}

fn multiply_3x3(matrix: [[f64; 3]; 3], rgb: [f64; 3]) -> [f64; 3] {
    [
        matrix[0][0] * rgb[0] + matrix[0][1] * rgb[1] + matrix[0][2] * rgb[2],
        matrix[1][0] * rgb[0] + matrix[1][1] * rgb[1] + matrix[1][2] * rgb[2],
        matrix[2][0] * rgb[0] + matrix[2][1] * rgb[1] + matrix[2][2] * rgb[2],
    ]
}

/// Convert linear RGB from H.273 `colour_primaries` to BT.709/sRGB linear
/// primaries (BT.2020 and Display P3 D65 are converted; other codes leave
/// the values unchanged).
fn linear_primaries_to_bt709(rgb: [f64; 3], colour_primaries: u8) -> [f64; 3] {
    const BT2020_TO_BT709: [[f64; 3]; 3] = [
        [1.660_491, -0.587_641_1, -0.072_849_9],
        [-0.124_550_5, 1.132_899_9, -0.008_349_4],
        [-0.018_150_8, -0.100_578_9, 1.118_729_7],
    ];
    const P3_D65_TO_BT709: [[f64; 3]; 3] = [
        [1.224_940_1, -0.224_940_4, 0.0],
        [-0.042_056_9, 1.042_057_1, 0.0],
        [-0.019_637_6, -0.078_636_1, 1.098_273_5],
    ];
    match colour_primaries {
        H273_PRIMARIES_BT2020 => multiply_3x3(BT2020_TO_BT709, rgb),
        H273_PRIMARIES_P3_D65 => multiply_3x3(P3_D65_TO_BT709, rgb),
        _ => rgb,
    }
}

/// Deterministic extended-Reinhard tone map on linear BT.709 RGB with
/// `white_point` (the transfer's peak in SDR-white units) mapped to 1.0.
/// Luminance-preserving: all three channels scale with the mapped luma.
fn tone_map_linear_rgb(rgb: [f64; 3], white_point: f64) -> [f64; 3] {
    let luma = 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
    if !luma.is_finite() || luma <= 0.0 {
        return [0.0, 0.0, 0.0];
    }
    let mapped_luma = luma * (1.0 + luma / (white_point * white_point)) / (1.0 + luma);
    let scale = mapped_luma / luma;
    [
        (rgb[0] * scale).clamp(0.0, 1.0),
        (rgb[1] * scale).clamp(0.0, 1.0),
        (rgb[2] * scale).clamp(0.0, 1.0),
    ]
}

/// Linear sRGB (0..=1) to the sRGB transfer function.
fn linear_to_srgb(value: f64) -> f64 {
    let value = value.clamp(0.0, 1.0);
    if value <= 0.003_130_8 {
        12.92 * value
    } else {
        1.055 * value.powf(1.0 / 2.4) - 0.055
    }
}

fn linear_to_srgb_u8(value: f64) -> u8 {
    (linear_to_srgb(value).clamp(0.0, 1.0) * 255.0).round() as u8
}

/// Tone-map an 8-bit video raster whose colour metadata declares PQ or HLG
/// transfer into an SDR sRGB raster: linearize with the transfer EOTF,
/// convert the declared primaries to BT.709, apply a deterministic
/// extended-Reinhard tone map, and encode with the sRGB transfer. SDR
/// transfer codes are left untouched by [`rgb_from_video_rgba`].
fn tone_map_hdr_image(image: &RgbImage, transfer: HdrTransfer, colour_primaries: u8) -> RgbImage {
    let white_point = transfer.peak_ratio();
    let mut rgb = Vec::with_capacity(image.rgb.len());
    for &[red, green, blue] in &image.rgb {
        let encoded = [
            f64::from(red) / 255.0,
            f64::from(green) / 255.0,
            f64::from(blue) / 255.0,
        ];
        let linear = match transfer {
            HdrTransfer::Pq => encoded.map(pq_signal_to_linear_sdr_white),
            HdrTransfer::Hlg => hlg_signal_to_linear_sdr_white(encoded),
        };
        let linear =
            linear_primaries_to_bt709(linear, colour_primaries).map(|value| value.max(0.0));
        let mapped = tone_map_linear_rgb(linear, white_point);
        rgb.push([
            linear_to_srgb_u8(mapped[0]),
            linear_to_srgb_u8(mapped[1]),
            linear_to_srgb_u8(mapped[2]),
        ]);
    }
    RgbImage {
        width: image.width,
        height: image.height,
        rgb,
    }
}

/// Decode an RGBA video raster to RGB and apply the HDR tone map when the
/// stream's H.273 `transfer_characteristics` is PQ (16) or HLG (18).
fn rgb_from_video_rgba(
    width: u32,
    height: u32,
    data: &[u8],
    label: &str,
    transfer_characteristics: u8,
    colour_primaries: u8,
) -> std::result::Result<RgbImage, String> {
    let image = rgb_from_rgba8(width, height, data, label)?;
    match HdrTransfer::from_code(transfer_characteristics) {
        Some(transfer) => Ok(tone_map_hdr_image(&image, transfer, colour_primaries)),
        None => Ok(image),
    }
}

fn avc_read_bit(
    reader: &mut rusty_h264_common::BitReader<'_>,
    label: &str,
) -> std::result::Result<bool, String> {
    reader
        .read_bit()
        .map_err(|error| format!("invalid {label} SPS: {error}"))
}

fn avc_read_bits(
    reader: &mut rusty_h264_common::BitReader<'_>,
    label: &str,
    count: u32,
) -> std::result::Result<u32, String> {
    reader
        .read_bits(count)
        .map_err(|error| format!("invalid {label} SPS: {error}"))
}

fn avc_read_ue(
    reader: &mut rusty_h264_common::BitReader<'_>,
    label: &str,
) -> std::result::Result<u32, String> {
    reader
        .read_ue()
        .map_err(|error| format!("invalid {label} SPS: {error}"))
}

fn avc_read_se(
    reader: &mut rusty_h264_common::BitReader<'_>,
    label: &str,
) -> std::result::Result<i32, String> {
    reader
        .read_se()
        .map_err(|error| format!("invalid {label} SPS: {error}"))
}

/// Consume one SPS `scaling_list` (spec 7.3.2.1.1.1) without storing it.
fn skip_avc_scaling_list(
    reader: &mut rusty_h264_common::BitReader<'_>,
    size: usize,
    label: &str,
) -> std::result::Result<(), String> {
    let mut last_scale = 8i32;
    let mut next_scale = 8i32;
    for _ in 0..size {
        if next_scale != 0 {
            let delta = avc_read_se(reader, label)?;
            next_scale = (last_scale + delta + 256).rem_euclid(256);
        }
        if next_scale != 0 {
            last_scale = next_scale;
        }
    }
    Ok(())
}

/// Parse the VUI header of an H.264 SPS to resolve colour metadata:
/// `video_full_range_flag` and the `colour_description` primaries /
/// transfer / matrix coefficients (plus the shadowed timing fields so a
/// truncated VUI is rejected). Falls back to limited-range BT.601 when the
/// VUI or colour description is absent, or when `matrix_coefficients` is
/// unspecified (2).
#[allow(clippy::too_many_lines)]
fn parse_avc_sps_vui(nal: &[u8], label: &str) -> std::result::Result<AvcColorInfo, String> {
    if nal.len() < 2 {
        return Err(format!("invalid {label} SPS: truncated NAL unit"));
    }
    let rbsp = rusty_h264_common::nal::emulation_unprevent(&nal[1..]);
    let mut reader = rusty_h264_common::BitReader::new(&rbsp);
    let profile_idc = avc_read_bits(&mut reader, label, 8)? as u8;
    let _constraint_flags = avc_read_bits(&mut reader, label, 8)?;
    let _level_idc = avc_read_bits(&mut reader, label, 8)?;
    let _seq_parameter_set_id = avc_read_ue(&mut reader, label)?;
    if AVC_HIGH_PROFILE_IDCS.contains(&profile_idc) {
        let chroma_format_idc = avc_read_ue(&mut reader, label)?;
        if chroma_format_idc == 3 {
            let _separate_colour_plane = avc_read_bit(&mut reader, label)?;
        }
        let _bit_depth_luma_minus8 = avc_read_ue(&mut reader, label)?;
        let _bit_depth_chroma_minus8 = avc_read_ue(&mut reader, label)?;
        let _qpprime_y_zero_transform_bypass = avc_read_bit(&mut reader, label)?;
        if avc_read_bit(&mut reader, label)? {
            let lists = if chroma_format_idc == 3 { 12 } else { 8 };
            for index in 0..lists {
                if avc_read_bit(&mut reader, label)? {
                    skip_avc_scaling_list(&mut reader, if index < 6 { 16 } else { 64 }, label)?;
                }
            }
        }
    }
    let _log2_max_frame_num_minus4 = avc_read_ue(&mut reader, label)?;
    let pic_order_cnt_type = avc_read_ue(&mut reader, label)?;
    match pic_order_cnt_type {
        0 => {
            let _log2_max_pic_order_cnt_lsb_minus4 = avc_read_ue(&mut reader, label)?;
        }
        1 => {
            let _delta_pic_order_always_zero = avc_read_bit(&mut reader, label)?;
            let _offset_for_non_ref_pic = avc_read_se(&mut reader, label)?;
            let _offset_for_top_to_bottom_field = avc_read_se(&mut reader, label)?;
            let cycle = avc_read_ue(&mut reader, label)?;
            if cycle > 255 {
                return Err(format!("invalid {label} SPS: oversized POC cycle"));
            }
            for _ in 0..cycle {
                let _offset_for_ref_frame = avc_read_se(&mut reader, label)?;
            }
        }
        2 => {}
        _ => return Err(format!("invalid {label} SPS: invalid pic_order_cnt_type")),
    }
    let _max_num_ref_frames = avc_read_ue(&mut reader, label)?;
    let _gaps_in_frame_num_value_allowed = avc_read_bit(&mut reader, label)?;
    let _pic_width_in_mbs_minus1 = avc_read_ue(&mut reader, label)?;
    let _pic_height_in_map_units_minus1 = avc_read_ue(&mut reader, label)?;
    let frame_mbs_only_flag = avc_read_bit(&mut reader, label)?;
    if !frame_mbs_only_flag {
        let _mb_adaptive_frame_field_flag = avc_read_bit(&mut reader, label)?;
    }
    let _direct_8x8_inference = avc_read_bit(&mut reader, label)?;
    if avc_read_bit(&mut reader, label)? {
        for _ in 0..4 {
            let _frame_crop = avc_read_ue(&mut reader, label)?;
        }
    }
    let vui_parameters_present_flag = avc_read_bit(&mut reader, label)?;
    if !vui_parameters_present_flag {
        return Ok(AvcColorInfo::default());
    }
    if avc_read_bit(&mut reader, label)? {
        let aspect_ratio_idc = avc_read_bits(&mut reader, label, 8)?;
        if aspect_ratio_idc == 255 {
            let _sar_width = avc_read_bits(&mut reader, label, 16)?;
            let _sar_height = avc_read_bits(&mut reader, label, 16)?;
        }
    }
    if avc_read_bit(&mut reader, label)? {
        let _overscan_appropriate = avc_read_bit(&mut reader, label)?;
    }
    let mut matrix_coeffs = 5u8;
    let mut full_range = false;
    let mut colour_primaries = 2u8;
    let mut transfer_characteristics = 2u8;
    if avc_read_bit(&mut reader, label)? {
        let _video_format = avc_read_bits(&mut reader, label, 3)?;
        full_range = avc_read_bit(&mut reader, label)?;
        if avc_read_bit(&mut reader, label)? {
            colour_primaries = avc_read_bits(&mut reader, label, 8)? as u8;
            transfer_characteristics = avc_read_bits(&mut reader, label, 8)? as u8;
            let matrix = avc_read_bits(&mut reader, label, 8)? as u8;
            if matrix != 2 {
                matrix_coeffs = matrix;
            }
        }
    }
    if avc_read_bit(&mut reader, label)? {
        let _chroma_sample_loc_type_top_field = avc_read_ue(&mut reader, label)?;
        let _chroma_sample_loc_type_bottom_field = avc_read_ue(&mut reader, label)?;
    }
    if avc_read_bit(&mut reader, label)? {
        let _num_units_in_tick = avc_read_bits(&mut reader, label, 32)?;
        let _time_scale = avc_read_bits(&mut reader, label, 32)?;
        let _fixed_frame_rate_flag = avc_read_bit(&mut reader, label)?;
    }
    Ok(AvcColorInfo {
        matrix_coeffs,
        full_range,
        colour_primaries,
        transfer_characteristics,
    })
}

fn validate_avc_sps(nal: &[u8], label: &str) -> std::result::Result<AvcColorInfo, String> {
    if nal.len() < 2 {
        return Err(format!("invalid {label} SPS: truncated NAL unit"));
    }
    let rbsp = rusty_h264_common::nal::emulation_unprevent(&nal[1..]);
    let sps = rusty_h264_decoder::Sps::parse(&rbsp)
        .map_err(|error| format!("invalid {label} SPS: {error}"))?;
    checked_pixel_count(sps.coded_width(), sps.coded_height(), label)?;
    if sps.display_width() == 0 || sps.display_height() == 0 {
        return Err(format!("invalid {label} SPS: zero display size"));
    }
    parse_avc_sps_vui(nal, label)
}

/// Decode the first picture of an H.264 keyframe (`avcC` parameter sets
/// plus the sample's length-prefixed NAL units) through `rusty_h264`
/// into the rotation-canonical video raster hasher with the shared
/// pixel cap. The coded size is checked from the SPS before decoding.
/// SPS VUI colour metadata (`video_full_range_flag` and
/// `colour_description` matrix coefficients/transfer/primaries) selects
/// the YUV→RGB conversion (BT.601/BT.709/BT.2020 limited or full range)
/// and, for PQ/HLG transfer characteristics, the deterministic HDR tone
/// map; when the VUI or colour description is absent or unspecified the
/// H.264 default of limited-range BT.601 applies.
#[allow(clippy::too_many_lines)]
fn h264_keyframe_fingerprint(
    config: &AvcConfig,
    sample_bytes: &[u8],
    label: &str,
) -> std::result::Result<PerceptualHash, String> {
    let mut annex_b = Vec::new();
    let mut color: Option<AvcColorInfo> = None;
    for nal in &config.parameter_sets {
        if nal.first().map(|byte| byte & 0x1f) == Some(7) {
            let parsed = validate_avc_sps(nal, label)?;
            if color.is_none() {
                color = Some(parsed);
            }
        }
        annex_b.extend_from_slice(&[0, 0, 0, 1]);
        annex_b.extend_from_slice(nal);
    }
    let mut rest = sample_bytes;
    while !rest.is_empty() {
        let (prefix, tail) = rest
            .split_at_checked(config.length_size)
            .ok_or_else(|| format!("invalid {label} keyframe: truncated NAL length prefix"))?;
        let length = prefix
            .iter()
            .fold(0usize, |acc, &byte| (acc << 8) | usize::from(byte));
        let (nal, tail) = tail
            .split_at_checked(length)
            .ok_or_else(|| format!("invalid {label} keyframe: truncated NAL unit"))?;
        rest = tail;
        if nal.is_empty() {
            continue;
        }
        if nal.first().map(|byte| byte & 0x1f) == Some(7) {
            let parsed = validate_avc_sps(nal, label)?;
            if color.is_none() {
                color = Some(parsed);
            }
        }
        annex_b.extend_from_slice(&[0, 0, 0, 1]);
        annex_b.extend_from_slice(nal);
    }
    let color = color.unwrap_or_default();
    let mut decoder = rusty_h264_decoder::Decoder::new();
    let frame = decoder
        .decode(&annex_b)
        .map_err(|error| format!("{label} decode failed: {error}"))?
        .ok_or_else(|| format!("{label} keyframe produced no decoded picture"))?;
    let width = frame.width;
    let height = frame.height;
    checked_pixel_count(width, height, label)?;
    if width % 2 != 0 || height % 2 != 0 {
        return Err(format!(
            "unsupported {label} odd dimensions {width}x{height}"
        ));
    }
    let chroma_width = width / 2;
    let chroma_height = height / 2;
    let luma_len = width
        .checked_mul(height)
        .ok_or_else(|| format!("{label} dimensions overflow"))?;
    let chroma_len = chroma_width
        .checked_mul(chroma_height)
        .ok_or_else(|| format!("{label} chroma dimensions overflow"))?;
    if frame.y.len() != luma_len || frame.u.len() != chroma_len || frame.v.len() != chroma_len {
        return Err(format!(
            "{label} plane dimensions do not match {width}x{height}"
        ));
    }
    let plane = |data: &[u8]| -> Vec<u16> { data.iter().map(|&value| u16::from(value)).collect() };
    let heifer_frame = heifer::heifer_hevc_dec::recon::Frame {
        widths: [width as u32, chroma_width as u32, chroma_width as u32],
        heights: [height as u32, chroma_height as u32, chroma_height as u32],
        planes: [plane(&frame.y), plane(&frame.u), plane(&frame.v)],
        bit_depth: [8, 8],
        chroma_format: 1,
        full_range: color.full_range,
        matrix_coeffs: color.matrix_coeffs,
    };
    let params = heifer::color::ColorParams {
        matrix: u16::from(color.matrix_coeffs),
        full_range: color.full_range,
    };
    let rgba = heifer::color::frame_to_rgba_as::<u8>(&heifer_frame, params);
    let image = rgb_from_video_rgba(
        rgba.width,
        rgba.height,
        &rgba.data,
        label,
        color.transfer_characteristics,
        color.colour_primaries,
    )?;
    Ok(perceptual_hash_raster(&image, PerceptualKind::Video))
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
/// plus any `av1C` config OBUs) through `heifer-av1-dec` into an RGB
/// raster with the shared pixel cap. Dimensions are checked before the
/// pixel decode and the decoder runs single-threaded.
fn decode_av1_keyframe_raster(
    sample_bytes: &[u8],
    config_obus: &[u8],
    label: &str,
) -> std::result::Result<RgbImage, String> {
    let frames = heifer_av1_dec::frames(sample_bytes, config_obus)
        .map_err(|error| format!("invalid {label} keyframe: {error}"))?;
    let mut decoder = heifer_av1_dec::Decoder::new().with_threads(1);
    let mut shown = None;
    for frame in &frames {
        checked_pixel_count(
            frame.header.upscaled_width as usize,
            frame.header.frame_height as usize,
            label,
        )?;
        if let Some(picture) = decoder
            .decode(frame)
            .map_err(|error| format!("{label} decode failed: {error}"))?
        {
            shown = Some((picture, frame.sequence.color));
            break;
        }
    }
    let Some((picture, color)) = shown else {
        return Err(format!("{label} keyframe produced no displayed picture"));
    };
    let frame = av1_picture_to_frame(picture, color);
    let params = heifer::color::ColorParams {
        matrix: u16::from(color.matrix_coefficients),
        full_range: color.full_range,
    };
    let rgba = heifer::color::frame_to_rgba_as::<u8>(&frame, params);
    rgb_from_video_rgba(
        rgba.width,
        rgba.height,
        &rgba.data,
        label,
        color.transfer_characteristics,
        color.color_primaries,
    )
}

fn av1_keyframe_fingerprint(
    sample_bytes: &[u8],
    config_obus: &[u8],
) -> std::result::Result<PerceptualHash, String> {
    let image = decode_av1_keyframe_raster(sample_bytes, config_obus, "AV1 video")?;
    Ok(perceptual_hash_raster(&image, PerceptualKind::Video))
}

/// Resolve H.273 `transfer_characteristics` and `colour_primaries` from
/// the first SPS VUI in an Annex B HEVC bitstream (2 = unspecified when
/// no VUI/colour description is present or the SPS cannot be re-parsed).
fn hevc_color_metadata(annex_b: &[u8]) -> (u8, u8) {
    for nal in heifer::heifer_hevc_dec::split_annex_b(annex_b) {
        let Ok(unit) = heifer::heifer_hevc_dec::nal::NalUnit::parse(nal) else {
            continue;
        };
        if unit.header.unit_type != heifer::heifer_hevc_dec::nal::NalUnitType::Sps {
            continue;
        }
        let Ok(sps) = heifer::heifer_hevc_dec::params::Sps::parse(unit.rbsp.as_ref()) else {
            continue;
        };
        if let Some(vui) = sps.vui {
            return (vui.transfer_characteristics, vui.colour_primaries);
        }
    }
    (2, 2)
}

/// Decode the first picture of an HEVC keyframe (parameter sets from
/// `hvcC` plus the sample's length-prefixed NAL units) through
/// `heifer-hevc-dec` into the rotation-canonical video raster hasher
/// with the shared pixel cap.
fn hevc_keyframe_fingerprint(
    config: &heifer::heifer_isobmff::boxes::HevcConfig,
    sample_bytes: &[u8],
    label: &str,
) -> std::result::Result<PerceptualHash, String> {
    let annex_b = heifer::heifer_isobmff::hevc_annex_b(config, sample_bytes)
        .map_err(|error| format!("invalid {label} keyframe: {error}"))?;
    let (transfer_characteristics, colour_primaries) = hevc_color_metadata(&annex_b);
    let options =
        heifer::heifer_hevc_dec::DecodeOptions::new().with_max_pixels(PERCEPTUAL_MAX_PIXELS as u64);
    let frame = heifer::heifer_hevc_dec::decode_picture(&annex_b, options)
        .map_err(|error| format!("{label} decode failed: {error}"))?;
    checked_pixel_count(frame.widths[0] as usize, frame.heights[0] as usize, label)?;
    let params = heifer::color::ColorParams {
        matrix: u16::from(frame.matrix_coeffs),
        full_range: frame.full_range,
    };
    let rgba = heifer::color::frame_to_rgba_as::<u8>(&frame, params);
    let image = rgb_from_video_rgba(
        rgba.width,
        rgba.height,
        &rgba.data,
        label,
        transfer_characteristics,
        colour_primaries,
    )?;
    Ok(perceptual_hash_raster(&image, PerceptualKind::Video))
}

/// Minimal MSB-first bit reader for the VP9 uncompressed header's
/// colour fields (the `vp9dec` public frame omits colour metadata).
struct HeaderBits<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> HeaderBits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, bits: u32) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..bits {
            let byte = *self.data.get(self.pos / 8)?;
            value = (value << 1) | u32::from((byte >> (7 - (self.pos % 8))) & 1);
            self.pos += 1;
        }
        Some(value)
    }
}

/// Read the keyframe color-space/range bits from a VP9 uncompressed
/// header. Returns H.273 matrix coefficients and full-range flag,
/// defaulting to BT.601 limited range (code 2 is unspecified, which
/// heifer treats as BT.601) when the header cannot be parsed.
fn vp9_color_params(sample: &[u8]) -> (u16, bool) {
    fn parse(sample: &[u8]) -> Option<(u16, bool)> {
        let mut r = HeaderBits::new(sample);
        if r.take(2)? != 2 {
            return None;
        }
        let profile_low = r.take(1)?;
        let profile_high = r.take(1)?;
        let profile = (profile_high << 1) | profile_low;
        if profile == 3 {
            let _reserved = r.take(1)?;
        }
        if r.take(1)? != 0 {
            return None; // show_existing_frame: not a coded keyframe
        }
        if r.take(1)? != 0 {
            return None; // frame_type: not a key frame
        }
        let _show_frame = r.take(1)?;
        let _error_resilient = r.take(1)?;
        if r.take(24)? != 0x49_8342 {
            return None;
        }
        if profile >= 2 {
            let _bit_depth = r.take(1)?;
        }
        let color_space = r.take(3)?;
        let full_range = if color_space == 7 {
            false
        } else {
            r.take(1)? == 1
        };
        let matrix = match color_space {
            1 => 5,
            2 => 1,
            3 => 6,
            4 => 7,
            5 => 9,
            7 => 0,
            _ => 2,
        };
        Some((matrix, full_range))
    }
    parse(sample).unwrap_or((2, false))
}

fn vp9_frame_to_hevc_frame(
    frame: vp9dec::Frame,
    full_range: bool,
    matrix: u16,
    label: &str,
) -> std::result::Result<heifer::heifer_hevc_dec::recon::Frame, String> {
    let width = frame.width;
    let height = frame.height;
    let pixels = checked_pixel_count(width as usize, height as usize, label)?;
    let (sub_x, sub_y) = (frame.subsampling_x, frame.subsampling_y);
    let chroma_format = match (sub_x, sub_y) {
        (1, 1) => 1,
        (1, 0) => 2,
        (0, 0 | 1) => 3,
        _ => {
            return Err(format!(
                "unsupported {label} chroma subsampling {sub_x}x{sub_y}"
            ));
        }
    };
    let chroma_width = ((width + sub_x) >> sub_x) as usize;
    let chroma_height = ((height + sub_y) >> sub_y) as usize;
    let chroma_pixels = chroma_width
        .checked_mul(chroma_height)
        .ok_or_else(|| format!("{label} chroma dimensions overflow"))?;
    let plane =
        |data: vp9dec::PlaneData, expected: usize| -> std::result::Result<Vec<u16>, String> {
            match data {
                vp9dec::PlaneData::U8(values) => {
                    if values.len() != expected {
                        return Err(format!(
                            "{label} plane has {} samples, expected {expected}",
                            values.len()
                        ));
                    }
                    Ok(values.into_iter().map(u16::from).collect())
                }
                vp9dec::PlaneData::U16(values) => {
                    if values.len() != expected {
                        return Err(format!(
                            "{label} plane has {} samples, expected {expected}",
                            values.len()
                        ));
                    }
                    Ok(values)
                }
            }
        };
    let y = plane(frame.y, pixels)?;
    let u = plane(frame.u, chroma_pixels)?;
    let v = plane(frame.v, chroma_pixels)?;
    let bit_depth = frame.bit_depth;
    Ok(heifer::heifer_hevc_dec::recon::Frame {
        widths: [width, chroma_width as u32, chroma_width as u32],
        heights: [height, chroma_height as u32, chroma_height as u32],
        planes: [y, u, v],
        bit_depth: [bit_depth, bit_depth],
        chroma_format,
        full_range,
        matrix_coeffs: matrix as u8,
    })
}

/// Decode the first displayed picture of a VP9 keyframe through
/// `vp9dec` (bounded pre-allocation limits) into the shared
/// rotation-canonical video raster hasher.
fn vp9_keyframe_fingerprint(
    sample_bytes: &[u8],
    label: &str,
) -> std::result::Result<PerceptualHash, String> {
    if sample_bytes.is_empty() {
        return Err(format!("{label} keyframe sample is empty"));
    }
    let max_dimension = u32::try_from(PERCEPTUAL_MAX_PIXELS).unwrap_or(u32::MAX);
    let limits = vp9dec::DecoderLimits {
        max_luma_samples: PERCEPTUAL_MAX_PIXELS as u64,
        max_width: max_dimension,
        max_height: max_dimension,
    };
    let mut decoder = vp9dec::Decoder::with_limits(limits);
    let frames = decoder
        .decode_frame(sample_bytes)
        .map_err(|error| format!("{label} decode failed: {error}"))?;
    let Some(frame) = frames.into_iter().find_map(|decoded| decoded.frame) else {
        return Err(format!("{label} keyframe produced no displayed picture"));
    };
    let (matrix, full_range) = vp9_color_params(sample_bytes);
    let frame = vp9_frame_to_hevc_frame(frame, full_range, matrix, label)?;
    let params = heifer::color::ColorParams { matrix, full_range };
    let rgba = heifer::color::frame_to_rgba_as::<u8>(&frame, params);
    let image = rgb_from_rgba8(rgba.width, rgba.height, &rgba.data, label)?;
    Ok(perceptual_hash_raster(&image, PerceptualKind::Video))
}

fn isobmff_keyframe_sample<'a>(
    data: &'a [u8],
    track: &heifer::heifer_isobmff::track::Track,
    label: &str,
) -> std::result::Result<&'a [u8], String> {
    let Some((sample_index, sample)) = track
        .samples
        .iter()
        .enumerate()
        .find(|(_, sample)| sample.sync)
    else {
        return Err(format!("{label} video track has no keyframe sample"));
    };
    if sample.size == 0 {
        return Err(format!("{label} video keyframe sample is empty"));
    }
    if u64::from(sample.size) > PERCEPTUAL_MAX_FILE_BYTES {
        return Err(format!(
            "{label} video keyframe sample is too large: {} bytes (max {PERCEPTUAL_MAX_FILE_BYTES})",
            sample.size
        ));
    }
    let start = usize::try_from(sample.offset)
        .map_err(|_| format!("{label} video sample offset overflow"))?;
    let end = start
        .checked_add(sample.size as usize)
        .ok_or_else(|| format!("{label} video sample range overflow"))?;
    data.get(start..end)
        .ok_or_else(|| format!("{label} video sample {sample_index} lies outside the input"))
}

/// Fingerprint the first keyframe of the first supported video track in
/// an ISOBMFF (MP4/MOV) container: AV1 (`av01`), HEVC (`hvc1`/`hev1`),
/// or VP9 (`vp09`). Returns `Ok(None)` when the file has tracks but
/// none is a supported video track (other codecs are not fingerprinted);
/// malformed containers and bitstreams are errors.
fn video_fingerprint(data: &[u8]) -> std::result::Result<Option<PerceptualHash>, String> {
    let tracks = heifer::heifer_isobmff::track::parse_tracks(data)
        .map_err(|error| format!("invalid ISOBMFF video: {error}"))?;
    if tracks.is_empty() {
        return Err("invalid ISOBMFF video: no track found".to_string());
    }
    let Some((track_index, track)) = tracks.iter().enumerate().find(|(_, track)| {
        track.handler.0 == *b"vide"
            && matches!(
                &track.coding.0,
                b"av01" | b"hvc1" | b"hev1" | b"vp09" | b"avc1" | b"avc3"
            )
    }) else {
        return Ok(None);
    };
    let hash = if track.coding.0 == *b"av01" {
        let sample_bytes = isobmff_keyframe_sample(data, track, "AV1")?;
        let config = track_av1_config(data, track_index)?;
        av1_keyframe_fingerprint(sample_bytes, &config.config_obus)?
    } else if matches!(&track.coding.0, b"hvc1" | b"hev1") {
        let sample_bytes = isobmff_keyframe_sample(data, track, "HEVC")?;
        let config = track
            .hevc_config
            .as_ref()
            .ok_or_else(|| "HEVC video track is missing its `hvcC` box".to_string())?;
        hevc_keyframe_fingerprint(config, sample_bytes, "HEVC video")?
    } else if track.coding.0 == *b"vp09" {
        let sample_bytes = isobmff_keyframe_sample(data, track, "VP9")?;
        vp9_keyframe_fingerprint(sample_bytes, "VP9 video")?
    } else if matches!(&track.coding.0, b"avc1" | b"avc3") {
        let sample_bytes = isobmff_keyframe_sample(data, track, "H.264")?;
        let content = track_config_child(data, track_index, *b"avcC", "H.264")?;
        let config = AvcConfig::parse(&content)?;
        h264_keyframe_fingerprint(&config, sample_bytes, "H.264 video")?
    } else {
        return Ok(None);
    };
    Ok(Some(hash))
}

fn matroska_keyframe<'a>(
    data: &'a [u8],
    track: &crate::matroska::Track,
    label: &str,
) -> std::result::Result<&'a [u8], String> {
    let keyframe = crate::matroska::first_video_keyframe(data, track.number)
        .map_err(|error| format!("invalid Matroska/WebM: {error}"))?
        .ok_or_else(|| format!("{label} video track has no keyframe sample"))?;
    if keyframe.is_empty() {
        return Err(format!("{label} keyframe sample is empty"));
    }
    if keyframe.len() as u64 > PERCEPTUAL_MAX_FILE_BYTES {
        return Err(format!(
            "{label} keyframe sample is too large: {} bytes (max {PERCEPTUAL_MAX_FILE_BYTES})",
            keyframe.len()
        ));
    }
    Ok(keyframe)
}

/// Fingerprint the first keyframe of the first `V_AV1` video track in a
/// Matroska/WebM container. `CodecPrivate` is parsed as an
/// `AV1CodecConfigurationRecord` when present; omitted private data
/// means the sequence header is expected in the keyframe block.
fn matroska_av1_fingerprint(
    data: &[u8],
    track: &crate::matroska::Track,
) -> std::result::Result<PerceptualHash, String> {
    let keyframe = matroska_keyframe(data, track, "AV1 video")?;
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

/// Fingerprint the first keyframe of a `V_MPEGH/ISO/HEVC` Matroska/WebM
/// video track; `CodecPrivate` is the `hvcC` decoder configuration.
fn matroska_hevc_fingerprint(
    data: &[u8],
    track: &crate::matroska::Track,
) -> std::result::Result<PerceptualHash, String> {
    let keyframe = matroska_keyframe(data, track, "HEVC video")?;
    let private = track
        .codec_private
        .as_deref()
        .ok_or_else(|| "HEVC video track is missing its `hvcC` configuration".to_string())?;
    let config = heifer::heifer_isobmff::boxes::HevcConfig::parse(private)
        .map_err(|error| format!("invalid HEVC configuration: {error}"))?;
    hevc_keyframe_fingerprint(&config, keyframe, "HEVC video")
}

/// Fingerprint the first keyframe of a `V_VP9` Matroska/WebM video track.
fn matroska_vp9_fingerprint(
    data: &[u8],
    track: &crate::matroska::Track,
) -> std::result::Result<PerceptualHash, String> {
    let keyframe = matroska_keyframe(data, track, "VP9 video")?;
    vp9_keyframe_fingerprint(keyframe, "VP9 video")
}

/// Fingerprint the first keyframe of a `V_MPEG4/ISO/AVC` Matroska/WebM
/// video track; `CodecPrivate` is the `avcC` decoder configuration.
fn matroska_h264_fingerprint(
    data: &[u8],
    track: &crate::matroska::Track,
) -> std::result::Result<PerceptualHash, String> {
    let keyframe = matroska_keyframe(data, track, "H.264 video")?;
    let private = track
        .codec_private
        .as_deref()
        .ok_or_else(|| "H.264 video track is missing its `avcC` configuration".to_string())?;
    let config = AvcConfig::parse(private)?;
    h264_keyframe_fingerprint(&config, keyframe, "H.264 video")
}

/// Route a Matroska/WebM container by its tracks: a supported video
/// track (AV1, HEVC, VP9) takes precedence, otherwise an audio track is
/// fingerprinted, otherwise the file is skipped (`Ok(None)`) so
/// video-only unsupported containers are not per-file errors.
fn matroska_fingerprint(data: &[u8]) -> std::result::Result<Option<PerceptualHash>, String> {
    let tracks = crate::matroska::parse_tracks(data)
        .map_err(|error| format!("invalid Matroska/WebM: {error}"))?;
    if tracks.is_empty() {
        return Err("invalid Matroska/WebM: no track found".to_string());
    }
    let video = |codec: &str| {
        tracks.iter().find(|track| {
            track.kind == crate::matroska::TRACK_TYPE_VIDEO && track.codec_id == codec
        })
    };
    if let Some(track) = video("V_AV1") {
        return matroska_av1_fingerprint(data, track).map(Some);
    }
    if let Some(track) = video("V_MPEGH/ISO/HEVC") {
        return matroska_hevc_fingerprint(data, track).map(Some);
    }
    if let Some(track) = video("V_VP9") {
        return matroska_vp9_fingerprint(data, track).map(Some);
    }
    if let Some(track) = video("V_MPEG4/ISO/AVC") {
        return matroska_h264_fingerprint(data, track).map(Some);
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
/// HEIC/HEIF, or AVIF still image or image sequence (first frame), a
/// supported video track's first keyframe (AV1/HEVC/VP9/H.264) in an
/// ISOBMFF (MP4/MOV) or Matroska/WebM container, or a supported audio
/// file (WAV/PCM, MP3, FLAC, Ogg Vorbis, Ogg Opus, M4A/AAC, ALAC,
/// AIFF/AIFC, CAF, ADPCM, Matroska/WebM audio), and compute its
/// perceptual fingerprint. Formats are sniffed from magic bytes first;
/// `extension` is only a fallback for payloads without a recognized
/// magic. Returns a human error string for unsupported formats,
/// containers without a supported audio or video track, or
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
                Err("no AV1, HEVC, VP9, or H.264 video track in ISOBMFF input".to_string())
            } else {
                Err(format!(
                    "no AV1, HEVC, VP9, or H.264 video track in `{ext}` input"
                ))
            }
        }
        None if is_matroska_extension(&ext) || is_matroska_candidate(data) => {
            if ext.is_empty() {
                Err("no audio or AV1/HEVC/VP9/H.264 video track in Matroska/WebM input".to_string())
            } else {
                Err(format!(
                    "no audio or AV1/HEVC/VP9/H.264 video track in `{ext}` input"
                ))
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
        let (blob, root_inode) = parse_manifest_at(&manifest, vault.dir())?;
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
            "png", "jpg", "jpeg", "webp", "gif", "tif", "tiff", "heic", "heif", "avif", "heics",
            "avis", "avifs", "mp4", "m4v", "mov", "wav", "wave", "mp3", "flac", "ogg", "oga",
            "opus", "m4a", "aac", "aif", "aiff", "aifc", "caf", "mka", "mkv", "webm", "PNG", "JPG",
            "WEBP", "GIF", "TIFF", "HEIC", "HEIF", "AVIF", "HEICS", "AVIS", "MP4", "M4V", "MOV",
            "WAV", "MP3", "FLAC", "OGG", "OPUS", "M4A", "AIF", "AIFF", "AIFC", "CAF", "MKA", "MKV",
            "WEBM",
        ] {
            assert!(
                is_perceptual_extension(ext.to_ascii_lowercase().as_str()),
                "{ext} must be perceptually hashed"
            );
        }
        for ext in ["alac", "ogv"] {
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
        // Sequence brands (`avis`, `msf1`) route to the image-sequence decoder.
        assert_eq!(
            sniff_image_format(b"\x00\x00\x00\x18ftypavis\x00\x00\x00\x00avisavif"),
            Some(ImageFormat::Heif)
        );
        assert_eq!(
            sniff_image_format(b"\x00\x00\x00\x18ftypmsf1\x00\x00\x00\x00msf1hevc"),
            Some(ImageFormat::Heif)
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

    const TEST_IMA_INDEX_TABLE: [i32; 16] =
        [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];
    const TEST_IMA_STEP_TABLE: [i32; 89] = [
        7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60,
        66, 73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371,
        408, 449, 494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878,
        2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845,
        8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086,
        29794, 32767,
    ];

    struct TestImaState {
        predictor: i32,
        step_index: i32,
    }

    impl TestImaState {
        fn encode_nibble(&mut self, target: i32) -> u8 {
            let step = TEST_IMA_STEP_TABLE[self.step_index as usize];
            let sign = if target < self.predictor { 8u8 } else { 0u8 };
            let mut best_delta = 0u8;
            let mut best_error = i64::MAX;
            for delta in 0..8u8 {
                let diff = ((2 * i32::from(delta) + 1) * step) >> 3;
                let candidate = if sign != 0 {
                    self.predictor - diff
                } else {
                    self.predictor + diff
                };
                let candidate = candidate.clamp(i32::from(i16::MIN), i32::from(i16::MAX));
                let error = i64::from(candidate - target).abs();
                if error < best_error {
                    best_error = error;
                    best_delta = delta;
                }
            }
            let nibble = sign | best_delta;
            let diff = ((2 * i32::from(best_delta) + 1) * step) >> 3;
            let next = if sign != 0 {
                self.predictor - diff
            } else {
                self.predictor + diff
            };
            self.predictor = next.clamp(i32::from(i16::MIN), i32::from(i16::MAX));
            let index = self.step_index + TEST_IMA_INDEX_TABLE[usize::from(nibble)];
            self.step_index = index.clamp(0, 88);
            nibble
        }
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn aiff_chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len() + (payload.len() % 2));
        out.extend_from_slice(kind);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    /// Encode mono/stereo PCM (f32, -1..1) as an AIFF-C `ima4` file:
    /// interleaved 34-byte `QuickTime` IMA packets per 64-sample block per
    /// channel, big-endian 80-bit sample rate, `numSampleFrames` = packet count.
    #[allow(clippy::too_many_lines)]
    fn aifc_ima4(sample_rate: u32, channels: &[Vec<f32>]) -> Vec<u8> {
        assert!(!channels.is_empty(), "at least one channel");
        let frames = channels[0].len();
        assert!(
            channels.iter().all(|channel| channel.len() == frames),
            "channel lengths must match"
        );
        let packets = frames.div_ceil(64);
        let packet_bytes = 34 * channels.len();
        let mut audio = Vec::with_capacity(packets * packet_bytes);
        let mut states: Vec<TestImaState> = (0..channels.len())
            .map(|_| TestImaState {
                predictor: 0,
                step_index: 0,
            })
            .collect();
        for packet in 0..packets {
            for (channel_index, samples) in channels.iter().enumerate() {
                let state = &mut states[channel_index];
                let aligned = (state.predictor as i16) & !0x007f;
                state.predictor = i32::from(aligned);
                let header = (aligned as u16) | (state.step_index as u16 & 0x7f);
                audio.extend_from_slice(&header.to_be_bytes());
                let mut nibbles = [0u8; 32];
                for index in 0..64 {
                    let frame = packet * 64 + index;
                    let target = if frame < frames {
                        (f64::from(samples[frame].clamp(-1.0, 1.0)) * 32767.0).round() as i32
                    } else {
                        0
                    };
                    let nibble = state.encode_nibble(target);
                    if index % 2 == 0 {
                        nibbles[index / 2] |= nibble;
                    } else {
                        nibbles[index / 2] |= nibble << 4;
                    }
                }
                audio.extend_from_slice(&nibbles);
            }
        }
        let mut comm = Vec::with_capacity(24);
        comm.extend_from_slice(&(channels.len() as u16).to_be_bytes());
        comm.extend_from_slice(&(packets as u32).to_be_bytes());
        comm.extend_from_slice(&4u16.to_be_bytes());
        comm.extend_from_slice(&extended80(f64::from(sample_rate)));
        comm.extend_from_slice(b"ima4");
        comm.extend_from_slice(&[0, 0]);
        let fver = aiff_chunk(b"FVER", &0xa280_5140u32.to_be_bytes());
        let comm = aiff_chunk(b"COMM", &comm);
        let mut ssnd_payload = Vec::with_capacity(8 + audio.len());
        ssnd_payload.extend_from_slice(&0u32.to_be_bytes());
        ssnd_payload.extend_from_slice(&0u32.to_be_bytes());
        ssnd_payload.extend_from_slice(&audio);
        let ssnd = aiff_chunk(b"SSND", &ssnd_payload);
        let body = [
            b"AIFC".as_slice(),
            fver.as_slice(),
            comm.as_slice(),
            ssnd.as_slice(),
        ]
        .concat();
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

    fn packbits_encode_literal(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in data.chunks(128) {
            out.push((chunk.len() - 1) as u8);
            out.extend_from_slice(chunk);
        }
        out
    }

    #[allow(clippy::too_many_lines)]
    fn palette_tiff(
        width: usize,
        height: usize,
        indices: &[u8],
        palette: &[[u8; 3]],
        compression: u16,
        rows_per_strip: usize,
        predictor: u16,
    ) -> Vec<u8> {
        assert_eq!(indices.len(), width * height, "palette indices size");
        assert_eq!(palette.len(), 256, "palette entry count");
        let strip_count = height.div_ceil(rows_per_strip);
        let mut strips: Vec<Vec<u8>> = Vec::with_capacity(strip_count);
        for strip_index in 0..strip_count {
            let row_start = strip_index * rows_per_strip;
            let rows = rows_per_strip.min(height - row_start);
            let mut raw = indices[row_start * width..(row_start + rows) * width].to_vec();
            if predictor == 2 {
                for row in raw.chunks_exact_mut(width) {
                    let mut prev = row[0];
                    for value in &mut row[1..] {
                        *value = value.wrapping_sub(prev);
                        prev = value.wrapping_add(prev);
                    }
                }
            }
            let encoded = match compression {
                1 => raw,
                8 => {
                    use std::io::Write as _;
                    let mut encoder =
                        flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                    encoder.write_all(&raw).expect("zlib write");
                    encoder.finish().expect("zlib finish")
                }
                32773 => packbits_encode_literal(&raw),
                5 => {
                    let mut encoder =
                        weezl::encode::Encoder::with_tiff_size_switch(weezl::BitOrder::Msb, 8);
                    encoder.encode(&raw).expect("lzw encode")
                }
                other => panic!("unsupported test palette compression {other}"),
            };
            strips.push(encoded);
        }
        let entry_count = 12u16;
        let ifd_start = 8usize;
        let aux_start = ifd_start + 2 + usize::from(entry_count) * 12 + 4;
        let colormap_off = align4(aux_start);
        let offsets_off = align4(colormap_off + 3 * 256 * 2);
        let counts_off = align4(offsets_off + strip_count * 4);
        let data_off = align4(counts_off + strip_count * 4);
        // A single-value LONG tag stores the value inline; only multi-strip
        // tables point at an array.
        let offsets_value = if strip_count == 1 {
            data_off as u32
        } else {
            offsets_off as u32
        };
        let counts_value = if strip_count == 1 {
            strips[0].len() as u32
        } else {
            counts_off as u32
        };
        let mut out = Vec::new();
        out.extend_from_slice(b"II");
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&(ifd_start as u32).to_le_bytes());
        assert_eq!(out.len(), ifd_start);
        out.extend_from_slice(&entry_count.to_le_bytes());
        write_ifd_entry(&mut out, 256, 4, 1, width as u32);
        write_ifd_entry(&mut out, 257, 4, 1, height as u32);
        write_ifd_entry(&mut out, 258, 3, 1, 8);
        write_ifd_entry(&mut out, 259, 3, 1, u32::from(compression));
        write_ifd_entry(&mut out, 262, 3, 1, 3);
        write_ifd_entry(&mut out, 273, 4, strip_count as u32, offsets_value);
        write_ifd_entry(&mut out, 277, 3, 1, 1);
        write_ifd_entry(&mut out, 278, 4, 1, rows_per_strip as u32);
        write_ifd_entry(&mut out, 279, 4, strip_count as u32, counts_value);
        write_ifd_entry(&mut out, 284, 3, 1, 1);
        write_ifd_entry(&mut out, 317, 3, 1, u32::from(predictor));
        write_ifd_entry(&mut out, 320, 3, 768, colormap_off as u32);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.resize(colormap_off, 0);
        for channel in 0..3 {
            for entry in palette {
                let value = u16::from(entry[channel]) * 257;
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        out.resize(offsets_off, 0);
        let mut cursor = data_off;
        let mut offsets = Vec::with_capacity(strip_count);
        for strip in &strips {
            offsets.push(cursor as u32);
            cursor += strip.len();
        }
        for offset in &offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
        out.resize(counts_off, 0);
        for strip in &strips {
            out.extend_from_slice(&(strip.len() as u32).to_le_bytes());
        }
        out.resize(data_off, 0);
        for strip in &strips {
            out.extend_from_slice(strip);
        }
        out
    }

    fn palette_gradient(width: usize, height: usize) -> (Vec<u8>, Vec<[u8; 3]>, Vec<u8>) {
        let mut palette = Vec::with_capacity(256);
        for index in 0..=255u8 {
            palette.push([
                index.wrapping_mul(3).wrapping_add(20),
                255 - index,
                (index >> 1).wrapping_add(40),
            ]);
        }
        let mut indices = Vec::with_capacity(width * height);
        for y in 0..height {
            for x in 0..width {
                indices.push(((x * 5 + y * 7) % 256) as u8);
            }
        }
        let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
        for &index in &indices {
            ppm.extend_from_slice(&palette[usize::from(index)]);
        }
        (indices, palette, ppm)
    }

    fn write_packed_palette_sample(row: &mut [u8], x: usize, value: u8, bits: usize) {
        match bits {
            8 => row[x] = value,
            4 => {
                let shift = if x % 2 == 0 { 4 } else { 0 };
                row[x / 2] |= (value & 0x0f) << shift;
            }
            2 => {
                let shift = 6 - 2 * (x % 4);
                row[x / 4] |= (value & 0x03) << shift;
            }
            1 => {
                let shift = 7 - (x % 8);
                row[x / 8] |= (value & 0x01) << shift;
            }
            other => panic!("unsupported packed palette depth {other}"),
        }
    }

    fn read_packed_palette_sample(row: &[u8], x: usize, bits: usize) -> u8 {
        match bits {
            8 => row[x],
            4 => {
                let shift = if x % 2 == 0 { 4 } else { 0 };
                (row[x / 2] >> shift) & 0x0f
            }
            2 => {
                let shift = 6 - 2 * (x % 4);
                (row[x / 4] >> shift) & 0x03
            }
            1 => {
                let shift = 7 - (x % 8);
                (row[x / 8] >> shift) & 0x01
            }
            other => panic!("unsupported packed palette depth {other}"),
        }
    }

    /// Encode TIFF `Predictor` 2 (horizontal differencing) per TIFF 6.0
    /// section 14: unpack each row into `count` sample values, replace each
    /// with the difference from the previous sample modulo `2^bits`, and
    /// repack MSB-first (row padding bits are zero).
    fn predictor2_encode_packed(data: &mut [u8], row_bytes: usize, count: usize, bits: usize) {
        let mask = ((1u16 << bits) - 1) as u8;
        for row in data.chunks_exact_mut(row_bytes) {
            let mut samples: Vec<u8> = (0..count)
                .map(|x| read_packed_palette_sample(row, x, bits))
                .collect();
            let mut previous = 0u8;
            for sample in &mut samples {
                let original = *sample;
                *sample = original.wrapping_sub(previous) & mask;
                previous = original;
            }
            row.fill(0);
            for (x, &sample) in samples.iter().enumerate() {
                write_packed_palette_sample(row, x, sample, bits);
            }
        }
    }

    fn encode_tiff_chunk(raw: &[u8], compression: u16) -> Vec<u8> {
        match compression {
            1 => raw.to_vec(),
            8 => {
                use std::io::Write as _;
                let mut encoder =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(raw).expect("zlib write");
                encoder.finish().expect("zlib finish")
            }
            32773 => packbits_encode_literal(raw),
            5 => {
                let mut encoder =
                    weezl::encode::Encoder::with_tiff_size_switch(weezl::BitOrder::Msb, 8);
                encoder.encode(raw).expect("lzw encode")
            }
            other => panic!("unsupported test palette compression {other}"),
        }
    }

    /// Build a palette TIFF with 1/2/4/8-bit samples in either one-strip
    /// (`tiles: None`) or tiled layout (padding edge tiles like libtiff).
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn palette_tiff_packed(
        width: usize,
        height: usize,
        indices: &[u8],
        palette: &[[u8; 3]],
        bits: usize,
        tiles: Option<(usize, usize)>,
        compression: u16,
        predictor: u16,
    ) -> Vec<u8> {
        assert_eq!(indices.len(), width * height, "palette indices size");
        assert_eq!(palette.len(), 1 << bits, "palette entry count");
        assert!(matches!(bits, 1 | 2 | 4 | 8), "supported test bit depth");
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        if let Some((tile_width, tile_length)) = tiles {
            let tiles_across = width.div_ceil(tile_width);
            let tiles_down = height.div_ceil(tile_length);
            let row_bytes = (tile_width * bits).div_ceil(8);
            for tile_y in 0..tiles_down {
                for tile_x in 0..tiles_across {
                    let mut raw = vec![0u8; tile_length * row_bytes];
                    for ty in 0..tile_length {
                        let y = tile_y * tile_length + ty;
                        let row = &mut raw[ty * row_bytes..(ty + 1) * row_bytes];
                        for tx in 0..tile_width {
                            let x = tile_x * tile_width + tx;
                            let value = if y < height && x < width {
                                indices[y * width + x]
                            } else {
                                0
                            };
                            write_packed_palette_sample(row, tx, value, bits);
                        }
                    }
                    if predictor == 2 {
                        predictor2_encode_packed(&mut raw, row_bytes, tile_width, bits);
                    }
                    chunks.push(encode_tiff_chunk(&raw, compression));
                }
            }
        } else {
            let row_bytes = (width * bits).div_ceil(8);
            let mut raw = vec![0u8; height * row_bytes];
            for y in 0..height {
                let row = &mut raw[y * row_bytes..(y + 1) * row_bytes];
                for x in 0..width {
                    write_packed_palette_sample(row, x, indices[y * width + x], bits);
                }
            }
            if predictor == 2 {
                predictor2_encode_packed(&mut raw, row_bytes, width, bits);
            }
            chunks.push(encode_tiff_chunk(&raw, compression));
        }
        let chunk_count = chunks.len();
        let entry_count = if tiles.is_some() { 13u16 } else { 12u16 };
        let ifd_start = 8usize;
        let aux_start = ifd_start + 2 + usize::from(entry_count) * 12 + 4;
        let colormap_len = 3 * (1 << bits);
        let colormap_off = align4(aux_start);
        let offsets_off = align4(colormap_off + colormap_len * 2);
        let counts_off = align4(offsets_off + chunk_count * 4);
        let data_off = align4(counts_off + chunk_count * 4);
        let offsets_value = if chunk_count == 1 {
            data_off as u32
        } else {
            offsets_off as u32
        };
        let counts_value = if chunk_count == 1 {
            chunks[0].len() as u32
        } else {
            counts_off as u32
        };
        let mut out = Vec::new();
        out.extend_from_slice(b"II");
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&(ifd_start as u32).to_le_bytes());
        assert_eq!(out.len(), ifd_start);
        out.extend_from_slice(&entry_count.to_le_bytes());
        write_ifd_entry(&mut out, 256, 4, 1, width as u32);
        write_ifd_entry(&mut out, 257, 4, 1, height as u32);
        write_ifd_entry(&mut out, 258, 3, 1, bits as u32);
        write_ifd_entry(&mut out, 259, 3, 1, u32::from(compression));
        write_ifd_entry(&mut out, 262, 3, 1, 3);
        if let Some((tile_width, tile_length)) = tiles {
            write_ifd_entry(&mut out, 277, 3, 1, 1);
            write_ifd_entry(&mut out, 284, 3, 1, 1);
            write_ifd_entry(&mut out, 317, 3, 1, u32::from(predictor));
            write_ifd_entry(&mut out, 320, 3, colormap_len as u32, colormap_off as u32);
            write_ifd_entry(&mut out, 322, 4, 1, tile_width as u32);
            write_ifd_entry(&mut out, 323, 4, 1, tile_length as u32);
            write_ifd_entry(&mut out, 324, 4, chunk_count as u32, offsets_value);
            write_ifd_entry(&mut out, 325, 4, chunk_count as u32, counts_value);
        } else {
            write_ifd_entry(&mut out, 273, 4, chunk_count as u32, offsets_value);
            write_ifd_entry(&mut out, 277, 3, 1, 1);
            write_ifd_entry(&mut out, 278, 4, 1, height as u32);
            write_ifd_entry(&mut out, 279, 4, chunk_count as u32, counts_value);
            write_ifd_entry(&mut out, 284, 3, 1, 1);
            write_ifd_entry(&mut out, 317, 3, 1, u32::from(predictor));
            write_ifd_entry(&mut out, 320, 3, colormap_len as u32, colormap_off as u32);
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.resize(colormap_off, 0);
        for channel in 0..3 {
            for entry in palette {
                let value = u16::from(entry[channel]) * 257;
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        out.resize(offsets_off, 0);
        let mut cursor = data_off;
        let mut offsets = Vec::with_capacity(chunk_count);
        for chunk in &chunks {
            offsets.push(cursor as u32);
            cursor += chunk.len();
        }
        if chunk_count > 1 {
            for offset in &offsets {
                out.extend_from_slice(&offset.to_le_bytes());
            }
        }
        out.resize(counts_off, 0);
        if chunk_count > 1 {
            for chunk in &chunks {
                out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            }
        }
        out.resize(data_off, 0);
        for chunk in &chunks {
            out.extend_from_slice(chunk);
        }
        out
    }

    /// Build an `RGBPalette` TIFF with JPEG compression (`Compression` 7)
    /// from pre-encoded JPEG strip/tile chunks.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn palette_tiff_jpeg(
        width: usize,
        height: usize,
        palette: &[[u8; 3]],
        bits: usize,
        chunks: &[Vec<u8>],
        tiles: Option<(usize, usize)>,
        rows_per_strip: usize,
        predictor: u16,
    ) -> Vec<u8> {
        assert!(!chunks.is_empty(), "at least one JPEG chunk");
        assert_eq!(palette.len(), 1 << bits, "palette entry count");
        let chunk_count = chunks.len();
        let entry_count = if tiles.is_some() { 13u16 } else { 12u16 };
        let ifd_start = 8usize;
        let aux_start = ifd_start + 2 + usize::from(entry_count) * 12 + 4;
        let colormap_len = 3 * (1 << bits);
        let colormap_off = align4(aux_start);
        let offsets_off = align4(colormap_off + colormap_len * 2);
        let counts_off = align4(offsets_off + chunk_count * 4);
        let data_off = align4(counts_off + chunk_count * 4);
        let offsets_value = if chunk_count == 1 {
            data_off as u32
        } else {
            offsets_off as u32
        };
        let counts_value = if chunk_count == 1 {
            chunks[0].len() as u32
        } else {
            counts_off as u32
        };
        let mut out = Vec::new();
        out.extend_from_slice(b"II");
        out.extend_from_slice(&42u16.to_le_bytes());
        out.extend_from_slice(&(ifd_start as u32).to_le_bytes());
        out.extend_from_slice(&entry_count.to_le_bytes());
        write_ifd_entry(&mut out, 256, 4, 1, width as u32);
        write_ifd_entry(&mut out, 257, 4, 1, height as u32);
        write_ifd_entry(&mut out, 258, 3, 1, bits as u32);
        write_ifd_entry(&mut out, 259, 3, 1, 7);
        write_ifd_entry(&mut out, 262, 3, 1, 3);
        if let Some((tile_width, tile_length)) = tiles {
            write_ifd_entry(&mut out, 277, 3, 1, 1);
            write_ifd_entry(&mut out, 284, 3, 1, 1);
            write_ifd_entry(&mut out, 317, 3, 1, u32::from(predictor));
            write_ifd_entry(&mut out, 320, 3, colormap_len as u32, colormap_off as u32);
            write_ifd_entry(&mut out, 322, 4, 1, tile_width as u32);
            write_ifd_entry(&mut out, 323, 4, 1, tile_length as u32);
            write_ifd_entry(&mut out, 324, 4, chunk_count as u32, offsets_value);
            write_ifd_entry(&mut out, 325, 4, chunk_count as u32, counts_value);
        } else {
            write_ifd_entry(&mut out, 273, 4, chunk_count as u32, offsets_value);
            write_ifd_entry(&mut out, 277, 3, 1, 1);
            write_ifd_entry(&mut out, 278, 4, 1, rows_per_strip as u32);
            write_ifd_entry(&mut out, 279, 4, chunk_count as u32, counts_value);
            write_ifd_entry(&mut out, 284, 3, 1, 1);
            write_ifd_entry(&mut out, 317, 3, 1, u32::from(predictor));
            write_ifd_entry(&mut out, 320, 3, colormap_len as u32, colormap_off as u32);
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.resize(colormap_off, 0);
        for channel in 0..3 {
            for entry in palette {
                let value = u16::from(entry[channel]) * 257;
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        out.resize(offsets_off, 0);
        let mut cursor = data_off;
        let mut offsets = Vec::with_capacity(chunk_count);
        for chunk in chunks {
            offsets.push(cursor as u32);
            cursor += chunk.len();
        }
        if chunk_count > 1 {
            for offset in &offsets {
                out.extend_from_slice(&offset.to_le_bytes());
            }
        }
        out.resize(counts_off, 0);
        if chunk_count > 1 {
            for chunk in chunks {
                out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            }
        }
        out.resize(data_off, 0);
        for chunk in chunks {
            out.extend_from_slice(chunk);
        }
        out
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn perceptual_hash_tiff_palette_jpeg_compression() {
        let jpeg16 =
            include_bytes!("../tests/fixtures/perceptual/palette-indices-16x16.jpg").as_slice();
        let jpeg8 =
            include_bytes!("../tests/fixtures/perceptual/palette-indices-8x8.jpg").as_slice();
        let (_, palette, _) = palette_gradient(1, 1);
        let expected_ppm =
            |width: usize, height: usize, samples: &[u8], palette: &[[u8; 3]]| -> Vec<u8> {
                assert_eq!(samples.len(), width * height);
                let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
                for &sample in samples {
                    ppm.extend_from_slice(&palette[usize::from(sample)]);
                }
                ppm
            };

        // Single-strip 8-bit grayscale JPEG palette image matches the RGB PPM
        // of the decoded index raster.
        let luma16 = decode_palette_jpeg(jpeg16, 16, 16, "test").expect("grayscale JPEG");
        assert_eq!(luma16.len(), 16 * 16);
        assert!(
            luma16.iter().any(|&value| value != luma16[0]),
            "fixture must contain varied palette indices"
        );
        let ppm = expected_ppm(16, 16, &luma16, &palette);
        let ppm_hash = perceptual_hash_bytes(&ppm, "ppm").expect("JPEG palette PPM");
        let tiff = palette_tiff_jpeg(16, 16, &palette, 8, &[jpeg16.to_vec()], None, 16, 1);
        let hash = perceptual_hash_bytes(&tiff, "tif").expect("JPEG palette TIFF");
        assert_eq!((hash.width, hash.height), (16, 16));
        assert_eq!(hash.kind, PerceptualKind::Image);
        assert_eq!(
            hash.distance(&ppm_hash),
            0,
            "JPEG palette strip must decode to the same raster as its RGB PPM"
        );
        let extensionless = perceptual_hash_bytes(&tiff, "").expect("extensionless JPEG palette");
        assert_eq!(extensionless.distance(&hash), 0);

        // Multiple strips (same 16x16 JPEG repeated) decode in strip order.
        let mut two_strip_luma = Vec::with_capacity(32 * 16);
        two_strip_luma.extend_from_slice(&luma16);
        two_strip_luma.extend_from_slice(&luma16);
        let ppm = expected_ppm(16, 32, &two_strip_luma, &palette);
        let ppm_hash = perceptual_hash_bytes(&ppm, "ppm").expect("two-strip PPM");
        let tiff = palette_tiff_jpeg(
            16,
            32,
            &palette,
            8,
            &[jpeg16.to_vec(), jpeg16.to_vec()],
            None,
            16,
            1,
        );
        let hash = perceptual_hash_bytes(&tiff, "tif").expect("two-strip JPEG palette");
        assert_eq!(hash.distance(&ppm_hash), 0, "two-strip layout mismatch");

        // Tiled 8x8 JPEGs over a 12x10 image with partial edge tiles.
        let luma8 = decode_palette_jpeg(jpeg8, 8, 8, "test").expect("8x8 grayscale JPEG");
        let mut tiled_luma = Vec::with_capacity(12 * 10);
        for y in 0..10 {
            for x in 0..12 {
                tiled_luma.push(luma8[(y % 8) * 8 + (x % 8)]);
            }
        }
        let ppm = expected_ppm(12, 10, &tiled_luma, &palette);
        let ppm_hash = perceptual_hash_bytes(&ppm, "ppm").expect("tiled JPEG palette PPM");
        let chunks = vec![jpeg8.to_vec(); 4];
        let tiff = palette_tiff_jpeg(12, 10, &palette, 8, &chunks, Some((8, 8)), 8, 1);
        let hash = perceptual_hash_bytes(&tiff, "tif").expect("tiled JPEG palette");
        assert_eq!((hash.width, hash.height), (12, 10));
        assert_eq!(hash.distance(&ppm_hash), 0, "tiled JPEG palette mismatch");

        // Multi-component JPEGs are not valid palette index streams.
        let color_jpeg = include_bytes!("../tests/fixtures/perceptual/gradient-32.jpg");
        let bad_color = palette_tiff_jpeg(32, 32, &palette, 8, &[color_jpeg.to_vec()], None, 32, 1);
        let error = perceptual_hash_bytes(&bad_color, "tif").expect_err("color JPEG palette");
        assert!(
            error.contains("TIFF") && error.contains("component"),
            "{error}"
        );

        // JPEG requires 8-bit samples and Predictor 1.
        let small_palette: Vec<[u8; 3]> = palette.iter().take(16).copied().collect();
        let bad_depth =
            palette_tiff_jpeg(16, 16, &small_palette, 4, &[jpeg16.to_vec()], None, 16, 1);
        let error = perceptual_hash_bytes(&bad_depth, "tif").expect_err("4-bit JPEG palette");
        assert!(
            error.contains("TIFF") && error.contains("bit depth"),
            "{error}"
        );
        let bad_predictor = palette_tiff_jpeg(16, 16, &palette, 8, &[jpeg16.to_vec()], None, 16, 2);
        let error =
            perceptual_hash_bytes(&bad_predictor, "tif").expect_err("JPEG palette predictor 2");
        assert!(
            error.contains("TIFF") && error.contains("predictor") && error.contains("JPEG"),
            "{error}"
        );

        // JPEG dimensions must match the strip/tile geometry.
        let bad_dims = palette_tiff_jpeg(16, 16, &palette, 8, &[jpeg8.to_vec()], None, 16, 1);
        let error = perceptual_hash_bytes(&bad_dims, "tif").expect_err("mismatched JPEG dims");
        assert!(
            error.contains("TIFF") && error.contains("dimensions"),
            "{error}"
        );

        // Truncated/corrupt JPEG data is a clean per-file error.
        let truncated = jpeg16[..jpeg16.len() / 2].to_vec();
        let bad_jpeg = palette_tiff_jpeg(16, 16, &palette, 8, &[truncated], None, 16, 1);
        let error = perceptual_hash_bytes(&bad_jpeg, "tif").expect_err("truncated JPEG palette");
        assert!(error.contains("TIFF") && error.contains("JPEG"), "{error}");
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    fn perceptual_hash_tiff_palette_low_bit_depths_and_tiles() {
        // 1/2/4-bit palette images (odd width keeps packed-row padding) match
        // the RGB PPM of the expanded palette across compressions, including
        // sample-level Predictor 2 (TIFF 6.0 section 14).
        for (bits, compression, predictor) in [
            (1usize, 1u16, 1u16),
            (1, 32773, 2),
            (2, 32773, 1),
            (2, 8, 2),
            (4, 8, 1),
            (4, 5, 2),
        ] {
            let (width, height) = (45usize, 33usize);
            let entries = 1usize << bits;
            let mut palette = Vec::with_capacity(entries);
            for index in 0..entries {
                palette.push([
                    (index.wrapping_mul(37).wrapping_add(11)) as u8,
                    255u8.wrapping_sub((index * 17) as u8),
                    (index.wrapping_mul(13).wrapping_add(40)) as u8,
                ]);
            }
            let mut indices = Vec::with_capacity(width * height);
            for y in 0..height {
                for x in 0..width {
                    indices.push(((x * 3 + y * 5 + x * y) % entries) as u8);
                }
            }
            let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
            for &index in &indices {
                ppm.extend_from_slice(&palette[usize::from(index)]);
            }
            let ppm_hash = perceptual_hash_bytes(&ppm, "ppm").expect("low-bit ppm");
            let tiff = palette_tiff_packed(
                width,
                height,
                &indices,
                &palette,
                bits,
                None,
                compression,
                predictor,
            );
            let hash = perceptual_hash_bytes(&tiff, "tif")
                .unwrap_or_else(|error| panic!("{bits}-bit palette decode failed: {error}"));
            assert_eq!(
                (hash.width, hash.height),
                (width as u32, height as u32),
                "{bits}-bit"
            );
            assert_eq!(
                hash.distance(&ppm_hash),
                0,
                "{bits}-bit palette ({compression}, predictor {predictor}) must match its RGB PPM"
            );
        }

        // Tiled palette images with partial edge tiles: 4-bit (plain and
        // Predictor 2 over full padded tile rows) and 8-bit with Predictor 2.
        let (width, height) = (37usize, 29usize);
        let (four_indices, four_palette, four_ppm) = {
            let entries = 16usize;
            let mut palette = Vec::with_capacity(entries);
            for index in 0..entries {
                palette.push([
                    (index.wrapping_mul(11).wrapping_add(30)) as u8,
                    (255u8).wrapping_sub((index * 9) as u8),
                    (index.wrapping_mul(7).wrapping_add(80)) as u8,
                ]);
            }
            let mut indices = Vec::with_capacity(width * height);
            for y in 0..height {
                for x in 0..width {
                    indices.push(((x * 5 + y * 3 + x * y) % entries) as u8);
                }
            }
            let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
            for &index in &indices {
                ppm.extend_from_slice(&palette[usize::from(index)]);
            }
            (indices, palette, ppm)
        };
        let four_ppm_hash = perceptual_hash_bytes(&four_ppm, "ppm").expect("4-bit tiled ppm");
        let (eight_indices, eight_palette, eight_ppm) = palette_gradient(width, height);
        let eight_ppm_hash = perceptual_hash_bytes(&eight_ppm, "ppm").expect("8-bit tiled ppm");
        let cases: [(&str, &[u8], &[[u8; 3]], PerceptualHash, usize, u16, u16); 3] = [
            (
                "4-bit",
                four_indices.as_slice(),
                four_palette.as_slice(),
                four_ppm_hash,
                4,
                1,
                1,
            ),
            (
                "4-bit-predictor2",
                four_indices.as_slice(),
                four_palette.as_slice(),
                four_ppm_hash,
                4,
                8,
                2,
            ),
            (
                "8-bit",
                eight_indices.as_slice(),
                eight_palette.as_slice(),
                eight_ppm_hash,
                8,
                32773,
                2,
            ),
        ];
        for (name, indices, palette, ppm_hash, bits, compression, predictor) in cases {
            let tiff = palette_tiff_packed(
                width,
                height,
                indices,
                palette,
                bits,
                Some((16, 16)),
                compression,
                predictor,
            );
            let hash = perceptual_hash_bytes(&tiff, "tif")
                .unwrap_or_else(|error| panic!("tiled {name} palette failed: {error}"));
            assert_eq!(
                (hash.width, hash.height),
                (width as u32, height as u32),
                "{name}"
            );
            assert_eq!(
                hash.distance(&ppm_hash),
                0,
                "tiled {name} palette must match its RGB PPM"
            );
            let error = perceptual_hash_bytes(&tiff[..tiff.len() - 5], "tif")
                .expect_err("truncated tiled palette");
            assert!(error.contains("TIFF"), "{error}");
        }

        // Packed Predictor 2 reconstructs sample-level differences (TIFF 6.0
        // section 14: unpack components, accumulate modulo 2^bits, repack):
        // 4-bit diffs 0x51, 0x1D -> samples 5, 6, 7, 4; 2-bit diffs 0x5B ->
        // 1, 2, 0, 3; 1-bit XOR differences 0xBD -> 1, 1, 0, 1, 0, 1, 1, 0.
        let mut four_out = [0u8; 4];
        decode_palette_row(&[0x51, 0x1d], 4, 4, 2, &mut four_out).expect("4-bit predictor");
        assert_eq!(four_out, [5, 6, 7, 4]);
        let mut two_out = [0u8; 4];
        decode_palette_row(&[0x5b], 4, 2, 2, &mut two_out).expect("2-bit predictor");
        assert_eq!(two_out, [1, 2, 0, 3]);
        let mut one_out = [0u8; 8];
        decode_palette_row(&[0xbd], 8, 1, 2, &mut one_out).expect("1-bit predictor");
        assert_eq!(one_out, [1, 1, 0, 1, 0, 1, 1, 0]);

        // Unknown predictor values are rejected cleanly.
        let four_bits =
            palette_tiff_packed(width, height, &four_indices, &four_palette, 4, None, 1, 1);
        let mut bad_predictor = four_bits.clone();
        let entry_count = usize::from(u16::from_le_bytes(
            bad_predictor[8..10].try_into().expect("ifd count"),
        ));
        for index in 0..entry_count {
            let at = 10 + index * 12;
            if u16::from_le_bytes(bad_predictor[at..at + 2].try_into().expect("tag")) == 317 {
                bad_predictor[at + 8..at + 12].copy_from_slice(&3u32.to_le_bytes());
            }
        }
        let error =
            perceptual_hash_bytes(&bad_predictor, "tif").expect_err("4-bit palette predictor 3");
        assert!(
            error.contains("TIFF") && error.contains("predictor"),
            "{error}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn perceptual_hash_tiff_palette_matches_rgb() {
        let (width, height) = (48usize, 48usize);
        let (indices, palette, ppm) = palette_gradient(width, height);
        let ppm_hash = perceptual_hash_bytes(&ppm, "ppm").expect("ppm");
        let cases = [
            ("none", 1u16, height, 1u16),
            ("deflate", 8, 7, 1),
            ("packbits", 32773, 5, 1),
            ("lzw", 5, 6, 1),
            ("predictor", 1, 9, 2),
        ];
        for (name, compression, rows_per_strip, predictor) in cases {
            let tiff = palette_tiff(
                width,
                height,
                &indices,
                &palette,
                compression,
                rows_per_strip,
                predictor,
            );
            let hash = perceptual_hash_bytes(&tiff, "tif")
                .unwrap_or_else(|error| panic!("palette TIFF {name} decode failed: {error}"));
            assert_eq!(
                (hash.width, hash.height),
                (width as u32, height as u32),
                "{name}"
            );
            assert_eq!(hash.kind, PerceptualKind::Image, "{name}");
            assert_eq!(
                hash.distance(&ppm_hash),
                0,
                "palette TIFF {name} must decode to the same raster as its RGB PPM"
            );
            let extensionless = perceptual_hash_bytes(&tiff, "")
                .unwrap_or_else(|error| panic!("extensionless palette {name}: {error}"));
            assert_eq!(extensionless.distance(&hash), 0, "{name}");
        }

        // A different palette image does not cluster with the gradient.
        let black_palette = vec![[0u8, 0, 0]; 256];
        let black = palette_tiff(
            width,
            height,
            &vec![0u8; width * height],
            &black_palette,
            1,
            height,
            1,
        );
        let black_hash = perceptual_hash_bytes(&black, "tif").expect("black palette");
        assert!(
            black_hash.distance(&ppm_hash) > DEFAULT_PERCEPTUAL_DISTANCE,
            "different palette image distance {} must exceed threshold",
            black_hash.distance(&ppm_hash)
        );

        // PackBits repeat runs decode too (0xFE repeats the next byte three times).
        assert_eq!(
            decode_palette_packbits(&[0xFE, 0x2A, 0x02, 1, 2, 3], 6).expect("packbits repeat"),
            vec![42, 42, 42, 1, 2, 3]
        );

        // Missing ColorMap, bad bit depth, and truncated strips are clean errors.
        let tiff = palette_tiff(width, height, &indices, &palette, 1, height, 1);
        let entries_start = 10usize;
        let mut no_colormap = tiff.clone();
        let last_tag = entries_start + 11 * 12;
        assert_eq!(
            u16::from_le_bytes(no_colormap[last_tag..last_tag + 2].try_into().unwrap()),
            320
        );
        no_colormap[last_tag..last_tag + 2].copy_from_slice(&321u16.to_le_bytes());
        let error =
            perceptual_hash_bytes(&no_colormap, "tif").expect_err("palette without ColorMap");
        assert!(error.contains("ColorMap"), "{error}");

        let mut bad_depth = tiff.clone();
        let depth_value = entries_start + 2 * 12 + 8;
        bad_depth[depth_value..depth_value + 4].copy_from_slice(&16u32.to_le_bytes());
        let error = perceptual_hash_bytes(&bad_depth, "tif").expect_err("16-bit palette");
        assert!(
            error.contains("TIFF") && error.contains("bit depth"),
            "{error}"
        );

        let error = perceptual_hash_bytes(&tiff[..tiff.len() - 10], "tif")
            .expect_err("truncated palette strip");
        assert!(error.contains("TIFF"), "{error}");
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
    fn perceptual_hash_heic_sequences_fixtures_and_caps() {
        let png = include_bytes!("../tests/fixtures/perceptual/gradient-64.png");
        let png_hash = perceptual_hash_bytes(png, "png").expect("png");
        let seq = include_bytes!("../tests/fixtures/perceptual/gradient-64-sequence.heics");
        let small = include_bytes!("../tests/fixtures/perceptual/gradient-32-sequence.heics");
        let seq_hash = perceptual_hash_bytes(seq, "heics").expect("heics 64");
        assert_eq!(seq_hash.kind, PerceptualKind::Image);
        assert_eq!((seq_hash.width, seq_hash.height), (64, 64));
        assert_eq!(
            seq_hash.distance(&png_hash),
            0,
            "lossless HEIC sequence first frame must match PNG"
        );
        let small_hash = perceptual_hash_bytes(small, "heics").expect("heics 32");
        assert_eq!((small_hash.width, small_hash.height), (32, 32));
        assert!(
            seq_hash.distance(&small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized HEIC sequence distance {} exceeds threshold",
            seq_hash.distance(&small_hash)
        );
        let extensionless = perceptual_hash_bytes(seq, "").expect("extensionless heics");
        assert_eq!(extensionless.distance(&seq_hash), 0);

        let only = include_bytes!("../tests/fixtures/perceptual/gradient-64-sequence-only.heics");
        let info = heifer::read_info(only).expect("sequence-only read_info");
        assert!(
            !info.has_primary_image && info.has_sequence,
            "sequence-only metadata must report no primary still: {info:?}"
        );
        let only_hash = perceptual_hash_bytes(only, "heics").expect("sequence-only heics");
        assert_eq!(
            only_hash.distance(&seq_hash),
            0,
            "sequence-only first frame must match the primary still"
        );
        let extensionless_only =
            perceptual_hash_bytes(only, "").expect("extensionless sequence-only heics");
        assert_eq!(extensionless_only.distance(&seq_hash), 0);

        // Generic `mif1` sequence brand routes through the sequence track.
        let mut mif1 = only.to_vec();
        assert_eq!(&mif1[8..12], b"msf1");
        mif1[8..12].copy_from_slice(b"mif1");
        let mif1_hash = perceptual_hash_bytes(&mif1, "heif").expect("mif1 sequence");
        assert_eq!(mif1_hash.distance(&seq_hash), 0);

        // Pixel cap from sequence track metadata (tkhd width/height).
        let mut huge = only.to_vec();
        let tkhd = huge
            .windows(4)
            .position(|window| window == b"tkhd")
            .expect("tkhd box");
        let box_start = tkhd - 4;
        let box_size =
            u32::from_be_bytes(huge[box_start..box_start + 4].try_into().unwrap()) as usize;
        let end = box_start + box_size;
        let huge_dimension = 100_000u32 << 16;
        huge[end - 8..end - 4].copy_from_slice(&huge_dimension.to_be_bytes());
        huge[end - 4..end].copy_from_slice(&huge_dimension.to_be_bytes());
        let error = perceptual_hash_bytes(&huge, "heics").expect_err("oversized sequence");
        assert!(error.contains("too large"), "{error}");

        // Malformed and truncated sequences are clean errors naming the format.
        let error = perceptual_hash_bytes(b"not a heic sequence", "heics").expect_err("bad heics");
        assert!(error.contains("HEIC"), "{error}");
        let error =
            perceptual_hash_bytes(&seq[..16.min(seq.len())], "heics").expect_err("truncated heics");
        assert!(error.contains("HEIC"), "{error}");
        let error = perceptual_hash_bytes(&seq[..seq.len() / 2], "heics").expect_err("cut heics");
        assert!(error.contains("HEIC"), "{error}");
        let error = perceptual_hash_bytes(&only[..16.min(only.len())], "heics")
            .expect_err("truncated sequence-only heics");
        assert!(error.contains("HEIC"), "{error}");
    }

    #[test]
    fn perceptual_hash_avif_sequence_fixtures() {
        let avif = include_bytes!("../tests/fixtures/perceptual/gradient-64.avif");
        let avif_hash = perceptual_hash_bytes(avif, "avif").expect("avif");
        let animated = include_bytes!("../tests/fixtures/perceptual/gradient-64-avis.avis");
        let animated_small = include_bytes!("../tests/fixtures/perceptual/gradient-32-avis.avis");
        let animated_hash = perceptual_hash_bytes(animated, "avis").expect("avis 64");
        assert_eq!(animated_hash.kind, PerceptualKind::Image);
        assert_eq!((animated_hash.width, animated_hash.height), (64, 64));
        assert!(
            animated_hash.distance(&avif_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "AVIF sequence/AVIF still distance {} exceeds threshold",
            animated_hash.distance(&avif_hash)
        );
        let small_hash = perceptual_hash_bytes(animated_small, "avis").expect("avis 32");
        assert_eq!((small_hash.width, small_hash.height), (32, 32));
        assert!(
            animated_hash.distance(&small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized AVIF sequence distance {} exceeds threshold",
            animated_hash.distance(&small_hash)
        );
        let extensionless = perceptual_hash_bytes(animated, "").expect("extensionless avis");
        assert_eq!(extensionless.distance(&animated_hash), 0);
        let as_avif = perceptual_hash_bytes(animated, "avif").expect("avis magic as avif");
        assert_eq!(as_avif.distance(&animated_hash), 0);

        let error = perceptual_hash_bytes(b"not an avif sequence", "avis").expect_err("bad avis");
        assert!(error.contains("AVIF"), "{error}");
        let error = perceptual_hash_bytes(&animated[..16.min(animated.len())], "avis")
            .expect_err("truncated avis");
        assert!(error.contains("AVIF"), "{error}");
        let error =
            perceptual_hash_bytes(&animated[..animated.len() / 2], "avis").expect_err("cut avis");
        assert!(error.contains("AVIF"), "{error}");
    }

    #[test]
    fn perceptual_hash_hevc_video_fixtures() {
        let png = include_bytes!("../tests/fixtures/perceptual/gradient-64.png");
        let png_hash = perceptual_hash_bytes(png, "png").expect("png");
        let mp4 = include_bytes!("../tests/fixtures/perceptual/gradient-64-hevc.mp4");
        let mp4_small = include_bytes!("../tests/fixtures/perceptual/gradient-32-hevc.mp4");
        let mkv = include_bytes!("../tests/fixtures/perceptual/gradient-64-hevc.mkv");
        let mkv_small = include_bytes!("../tests/fixtures/perceptual/gradient-32-hevc.mkv");

        let mp4_hash = perceptual_hash_bytes(mp4, "mp4").expect("hevc mp4");
        assert_eq!(mp4_hash.kind, PerceptualKind::Video);
        assert!(mp4_hash.is_video());
        assert_eq!((mp4_hash.width, mp4_hash.height), (64, 64));
        let mut expected = png_hash;
        expected.kind = PerceptualKind::Video;
        assert_eq!(
            mp4_hash.distance(&expected),
            0,
            "lossless HEVC keyframe must match the PNG raster"
        );
        assert_eq!(
            mp4_hash.distance(&png_hash),
            u32::MAX,
            "video keyframes never compare with images"
        );
        let mp4_small_hash = perceptual_hash_bytes(mp4_small, "m4v").expect("hevc mp4 32");
        assert_eq!((mp4_small_hash.width, mp4_small_hash.height), (32, 32));
        assert!(
            mp4_hash.distance(&mp4_small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized HEVC MP4 distance {} exceeds threshold",
            mp4_hash.distance(&mp4_small_hash)
        );
        let mkv_hash = perceptual_hash_bytes(mkv, "mkv").expect("hevc mkv");
        assert_eq!(mkv_hash.kind, PerceptualKind::Video);
        assert_eq!(
            mkv_hash.distance(&mp4_hash),
            0,
            "the same HEVC keyframe in MP4 and Matroska must hash identically"
        );
        let mkv_small_hash = perceptual_hash_bytes(mkv_small, "webm").expect("hevc mkv 32");
        assert_eq!((mkv_small_hash.width, mkv_small_hash.height), (32, 32));
        assert!(
            mkv_hash.distance(&mkv_small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized HEVC Matroska distance {} exceeds threshold",
            mkv_hash.distance(&mkv_small_hash)
        );

        let extensionless = perceptual_hash_bytes(mp4, "").expect("extensionless hevc mp4");
        assert_eq!(extensionless.distance(&mp4_hash), 0);
        let as_png = perceptual_hash_bytes(mkv, "png").expect("EBML magic as png");
        assert_eq!(as_png.distance(&mp4_hash), 0);

        // Corrupt the HEVC keyframe sample: clean per-file error naming HEVC.
        let mut broken = mkv.to_vec();
        let (offset, length) = {
            let tracks = crate::matroska::parse_tracks(&broken).expect("mkv tracks");
            let track = tracks
                .iter()
                .find(|track| track.codec_id == "V_MPEGH/ISO/HEVC")
                .expect("hevc track");
            let sample = crate::matroska::first_video_keyframe(&broken, track.number)
                .expect("keyframe lookup")
                .expect("keyframe bytes");
            (
                sample.as_ptr() as usize - broken.as_ptr() as usize,
                sample.len(),
            )
        };
        for byte in &mut broken[offset..offset + length] {
            *byte = 0;
        }
        let error = perceptual_hash_bytes(&broken, "mkv").expect_err("broken hevc");
        assert!(error.contains("HEVC"), "{error}");

        let error = perceptual_hash_bytes(b"not an mp4", "mp4").expect_err("bad mp4");
        assert!(error.contains("ISOBMFF"), "{error}");
    }

    #[test]
    fn perceptual_hash_vp9_video_fixtures() {
        let png = include_bytes!("../tests/fixtures/perceptual/gradient-64.png");
        let png_hash = perceptual_hash_bytes(png, "png").expect("png");
        let webm = include_bytes!("../tests/fixtures/perceptual/gradient-64-vp9.webm");
        let small = include_bytes!("../tests/fixtures/perceptual/gradient-32-vp9.webm");
        let hash = perceptual_hash_bytes(webm, "webm").expect("vp9 64");
        assert_eq!(hash.kind, PerceptualKind::Video);
        assert_eq!((hash.width, hash.height), (64, 64));
        let mut expected = png_hash;
        expected.kind = PerceptualKind::Video;
        assert!(
            hash.distance(&expected) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "VP9 keyframe/PNG distance {} exceeds threshold",
            hash.distance(&expected)
        );
        assert_eq!(
            hash.distance(&png_hash),
            u32::MAX,
            "video keyframes never compare with images"
        );
        let small_hash = perceptual_hash_bytes(small, "webm").expect("vp9 32");
        assert_eq!((small_hash.width, small_hash.height), (32, 32));
        assert!(
            hash.distance(&small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized VP9 WebM distance {} exceeds threshold",
            hash.distance(&small_hash)
        );
        let extensionless = perceptual_hash_bytes(webm, "").expect("extensionless vp9");
        assert_eq!(extensionless.distance(&hash), 0);
        let as_mkv = perceptual_hash_bytes(webm, "MKV").expect("vp9 as mkv");
        assert_eq!(as_mkv.distance(&hash), 0);

        // The video-only fixture carries a 1-byte VP9 frame: malformed bitstream error.
        let error = perceptual_hash_bytes(
            include_bytes!("../tests/fixtures/perceptual/video-only-vp9.webm"),
            "webm",
        )
        .expect_err("malformed VP9");
        assert!(error.contains("VP9"), "{error}");
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn isobmff_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let size = u32::try_from(8 + payload.len()).expect("box size");
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn isobmff_full_box(kind: &[u8; 4], version: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
        let mut content = Vec::with_capacity(4 + payload.len());
        content.push(version);
        content.extend_from_slice(&flags.to_be_bytes()[1..]);
        content.extend_from_slice(payload);
        isobmff_box(kind, &content)
    }

    fn isobmff_identity_matrix(out: &mut Vec<u8>) {
        for value in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
            out.extend_from_slice(&value.to_be_bytes());
        }
    }

    fn vp9_webm_sample(webm: &[u8]) -> Vec<u8> {
        let tracks = crate::matroska::parse_tracks(webm).expect("webm tracks");
        let track = tracks
            .iter()
            .find(|track| track.codec_id == "V_VP9")
            .expect("VP9 track");
        crate::matroska::first_video_keyframe(webm, track.number)
            .expect("VP9 keyframe lookup")
            .expect("VP9 keyframe")
            .to_vec()
    }

    /// Wrap a raw VP9 keyframe sample in a minimal ISOBMFF container with a
    /// `vp09` visual sample entry and `vpcC` configuration box (similar to
    /// the committed AV1/HEVC/H.264 fixtures).
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn isobmff_vp9_document(sample: &[u8], width: u16, height: u16) -> Vec<u8> {
        let ftyp_payload = [
            b"isom".as_slice(),
            &0x0000_0200u32.to_be_bytes(),
            b"isom",
            b"iso2",
            b"vp09",
            b"mp41",
        ]
        .concat();
        let ftyp = isobmff_box(b"ftyp", &ftyp_payload);
        let mdat = isobmff_box(b"mdat", sample);
        let sample_offset = u32::try_from(ftyp.len() + 8).expect("sample offset");

        let mut mvhd = Vec::with_capacity(100);
        mvhd.extend_from_slice(&[0u8; 8]); // creation + modification
        mvhd.extend_from_slice(&1000u32.to_be_bytes()); // timescale
        mvhd.extend_from_slice(&1u32.to_be_bytes()); // duration
        mvhd.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // rate
        mvhd.extend_from_slice(&0x0100u16.to_be_bytes()); // volume
        mvhd.extend_from_slice(&[0u8; 2]); // reserved
        mvhd.extend_from_slice(&[0u8; 8]); // reserved
        isobmff_identity_matrix(&mut mvhd);
        mvhd.extend_from_slice(&[0u8; 24]); // pre_defined
        mvhd.extend_from_slice(&2u32.to_be_bytes()); // next_track_ID
        assert_eq!(mvhd.len(), 96, "mvhd payload");
        let mvhd = isobmff_full_box(b"mvhd", 0, 0, &mvhd);

        let mut tkhd = Vec::with_capacity(84);
        tkhd.extend_from_slice(&[0u8; 8]); // creation + modification
        tkhd.extend_from_slice(&1u32.to_be_bytes()); // track_ID
        tkhd.extend_from_slice(&0u32.to_be_bytes()); // reserved
        tkhd.extend_from_slice(&1u32.to_be_bytes()); // duration
        tkhd.extend_from_slice(&[0u8; 8]); // reserved
        tkhd.extend_from_slice(&[0u8; 8]); // layer/group/volume/reserved
        isobmff_identity_matrix(&mut tkhd);
        tkhd.extend_from_slice(&(u32::from(width) << 16).to_be_bytes());
        tkhd.extend_from_slice(&(u32::from(height) << 16).to_be_bytes());
        assert_eq!(tkhd.len(), 80, "tkhd payload");
        let tkhd = isobmff_full_box(b"tkhd", 0, 3, &tkhd);

        let mut mdhd = Vec::with_capacity(24);
        mdhd.extend_from_slice(&[0u8; 8]); // creation + modification
        mdhd.extend_from_slice(&1000u32.to_be_bytes()); // timescale
        mdhd.extend_from_slice(&1u32.to_be_bytes()); // duration
        mdhd.extend_from_slice(&0x55c4u16.to_be_bytes()); // language "und"
        mdhd.extend_from_slice(&[0u8; 2]); // pre_defined
        assert_eq!(mdhd.len(), 20, "mdhd payload");
        let mdhd = isobmff_full_box(b"mdhd", 0, 0, &mdhd);

        let mut hdlr = Vec::with_capacity(37);
        hdlr.extend_from_slice(&[0u8; 4]); // pre_defined
        hdlr.extend_from_slice(b"vide");
        hdlr.extend_from_slice(&[0u8; 12]); // reserved
        hdlr.extend_from_slice(b"VideoHandler\0");
        assert_eq!(hdlr.len(), 33, "hdlr payload");
        let hdlr = isobmff_full_box(b"hdlr", 0, 0, &hdlr);

        let vmhd = isobmff_full_box(b"vmhd", 0, 1, &[0u8; 8]);
        let url = isobmff_full_box(b"url ", 0, 1, &[]);
        let dref_payload = [1u32.to_be_bytes().as_slice(), url.as_slice()].concat();
        let dref = isobmff_full_box(b"dref", 0, 0, &dref_payload);
        let dinf = isobmff_box(b"dinf", &dref);

        let vpc_c = isobmff_full_box(b"vpcC", 1, 0, &[0, 10, 0x82, 2, 2, 2, 0, 0]);
        let mut visual = Vec::with_capacity(78);
        visual.extend_from_slice(&[0u8; 6]); // reserved
        visual.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
        visual.extend_from_slice(&[0u8; 16]); // pre_defined + reserved
        visual.extend_from_slice(&width.to_be_bytes());
        visual.extend_from_slice(&height.to_be_bytes());
        visual.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // horizresolution
        visual.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // vertresolution
        visual.extend_from_slice(&0u32.to_be_bytes()); // reserved
        visual.extend_from_slice(&1u16.to_be_bytes()); // frame_count
        visual.extend_from_slice(&[0u8; 32]); // compressorname
        visual.extend_from_slice(&0x0018u16.to_be_bytes()); // depth
        visual.extend_from_slice(&0xffffu16.to_be_bytes()); // pre_defined
        assert_eq!(visual.len(), 78, "visual sample entry");
        visual.extend_from_slice(&vpc_c);
        let entry = isobmff_box(b"vp09", &visual);
        let stsd_payload = [1u32.to_be_bytes().as_slice(), entry.as_slice()].concat();
        let stsd = isobmff_full_box(b"stsd", 0, 0, &stsd_payload);

        let stts_payload = [
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
            1000u32.to_be_bytes(),
        ]
        .concat();
        let stts = isobmff_full_box(b"stts", 0, 0, &stts_payload);
        let stsc_payload = [
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
        ]
        .concat();
        let stsc = isobmff_full_box(b"stsc", 0, 0, &stsc_payload);
        let sample_len = u32::try_from(sample.len()).expect("sample length");
        let stsz_payload = [
            0u32.to_be_bytes(),
            1u32.to_be_bytes(),
            sample_len.to_be_bytes(),
        ]
        .concat();
        let stsz = isobmff_full_box(b"stsz", 0, 0, &stsz_payload);
        let stco_payload = [1u32.to_be_bytes(), sample_offset.to_be_bytes()].concat();
        let stco = isobmff_full_box(b"stco", 0, 0, &stco_payload);

        let stbl = [stsd, stts, stsc, stsz, stco].concat();
        let minf = [vmhd, dinf, isobmff_box(b"stbl", &stbl)].concat();
        let mdia = [mdhd, hdlr, isobmff_box(b"minf", &minf)].concat();
        let trak = [tkhd, isobmff_box(b"mdia", &mdia)].concat();
        let moov = isobmff_box(b"moov", &[mvhd, isobmff_box(b"trak", &trak)].concat());
        [ftyp, mdat, moov].concat()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn perceptual_hash_vp9_isobmff_matches_webm_keyframes() {
        let webm_64 =
            include_bytes!("../tests/fixtures/perceptual/gradient-64-vp9.webm").as_slice();
        let webm_32 =
            include_bytes!("../tests/fixtures/perceptual/gradient-32-vp9.webm").as_slice();
        let webm_64_hash = perceptual_hash_bytes(webm_64, "webm").expect("VP9 WebM 64");
        let webm_32_hash = perceptual_hash_bytes(webm_32, "webm").expect("VP9 WebM 32");
        let mp4_64 = isobmff_vp9_document(&vp9_webm_sample(webm_64), 64, 64);
        let mp4_32 = isobmff_vp9_document(&vp9_webm_sample(webm_32), 32, 32);
        assert!(
            mp4_64.windows(4).any(|window| window == b"vpcC"),
            "minimal VP9 ISOBMFF must carry a vpcC configuration box"
        );
        let committed_64 =
            include_bytes!("../tests/fixtures/perceptual/gradient-64-vp9.mp4").as_slice();
        let committed_32 =
            include_bytes!("../tests/fixtures/perceptual/gradient-32-vp9.mp4").as_slice();
        assert_eq!(
            committed_64,
            mp4_64.as_slice(),
            "committed VP9 ISOBMFF fixture must match the test helper"
        );
        assert_eq!(
            committed_32,
            mp4_32.as_slice(),
            "committed 32px VP9 ISOBMFF fixture must match the test helper"
        );
        let mp4_64_hash = perceptual_hash_bytes(&mp4_64, "mp4").expect("VP9 ISOBMFF 64");
        assert_eq!(mp4_64_hash.kind, PerceptualKind::Video);
        assert_eq!((mp4_64_hash.width, mp4_64_hash.height), (64, 64));
        assert_eq!(
            mp4_64_hash.distance(&webm_64_hash),
            0,
            "VP9-in-ISOBMFF must hash identically to the same keyframe in WebM"
        );
        assert_eq!(
            perceptual_hash_bytes(&mp4_64, "")
                .expect("extensionless VP9 MP4")
                .distance(&webm_64_hash),
            0
        );
        assert_eq!(
            perceptual_hash_bytes(&mp4_64, "m4v")
                .expect("VP9 MP4 as m4v")
                .distance(&webm_64_hash),
            0
        );
        let mp4_32_hash = perceptual_hash_bytes(&mp4_32, "mp4").expect("VP9 ISOBMFF 32");
        assert_eq!((mp4_32_hash.width, mp4_32_hash.height), (32, 32));
        assert_eq!(mp4_32_hash.distance(&webm_32_hash), 0);
        assert_eq!(
            perceptual_hash_bytes(committed_64, "mp4")
                .expect("committed VP9 MP4")
                .distance(&webm_64_hash),
            0
        );
        assert_eq!(
            perceptual_hash_bytes(committed_32, "mp4")
                .expect("committed 32px VP9 MP4")
                .distance(&webm_32_hash),
            0
        );
        assert!(
            mp4_64_hash.distance(&mp4_32_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized VP9 ISOBMFF distance {} exceeds threshold",
            mp4_64_hash.distance(&mp4_32_hash)
        );

        // Retagging the sample entry to an unsupported codec skips the track.
        let mut unsupported = mp4_64.clone();
        let positions: Vec<usize> = unsupported
            .windows(4)
            .enumerate()
            .filter(|(_, window)| *window == b"vp09")
            .map(|(index, _)| index)
            .collect();
        assert!(!positions.is_empty(), "fixture must contain vp09 markers");
        for position in positions {
            unsupported[position..position + 4].copy_from_slice(b"vp08");
        }
        assert!(
            video_fingerprint(&unsupported)
                .expect("unsupported VP9 container parses")
                .is_none(),
            "an unsupported sample entry must be skipped"
        );
        let error = perceptual_hash_bytes(&mp4_64[..24], "mp4").expect_err("truncated VP9 MP4");
        assert!(
            error.contains("ISOBMFF") || error.contains("VP9"),
            "{error}"
        );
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

        // An unsupported track (here the same container with `av01`
        // retagged `jpeg`) is skipped instead of fingerprinted.
        let mut non_av1 = video.to_vec();
        let positions: Vec<usize> = non_av1
            .windows(4)
            .enumerate()
            .filter(|(_, window)| *window == b"av01")
            .map(|(index, _)| index)
            .collect();
        assert!(!positions.is_empty(), "fixture must contain av01 markers");
        for position in positions {
            non_av1[position..position + 4].copy_from_slice(b"jpeg");
        }
        assert!(
            video_fingerprint(&non_av1)
                .expect("unsupported container parses")
                .is_none(),
            "unsupported video track must be skipped"
        );
        let error = perceptual_hash_bytes(&non_av1, "mp4").expect_err("unsupported mp4");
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
    fn perceptual_hash_h264_video_fixtures() {
        let png = include_bytes!("../tests/fixtures/perceptual/gradient-64.png");
        let mut expected = perceptual_hash_bytes(png, "png").expect("png");
        expected.kind = PerceptualKind::Video;
        let mp4 = include_bytes!("../tests/fixtures/perceptual/gradient-64-h264.mp4");
        let mp4_small = include_bytes!("../tests/fixtures/perceptual/gradient-32-h264.mp4");
        let mkv = include_bytes!("../tests/fixtures/perceptual/gradient-64-h264.mkv");
        let mkv_small = include_bytes!("../tests/fixtures/perceptual/gradient-32-h264.mkv");

        let mp4_hash = perceptual_hash_bytes(mp4, "mp4").expect("h264 mp4");
        assert_eq!(mp4_hash.kind, PerceptualKind::Video);
        assert_eq!((mp4_hash.width, mp4_hash.height), (64, 64));
        assert!(
            mp4_hash.distance(&expected) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "H.264 keyframe/PNG distance {} exceeds threshold",
            mp4_hash.distance(&expected)
        );
        let mp4_small_hash = perceptual_hash_bytes(mp4_small, "m4v").expect("h264 mp4 32");
        assert_eq!((mp4_small_hash.width, mp4_small_hash.height), (32, 32));
        assert!(
            mp4_hash.distance(&mp4_small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized H.264 MP4 distance {} exceeds threshold",
            mp4_hash.distance(&mp4_small_hash)
        );
        let mkv_hash = perceptual_hash_bytes(mkv, "mkv").expect("h264 mkv");
        assert_eq!(mkv_hash.kind, PerceptualKind::Video);
        assert_eq!(
            mkv_hash.distance(&mp4_hash),
            0,
            "the same H.264 keyframe in MP4 and Matroska must hash identically"
        );
        let mkv_small_hash = perceptual_hash_bytes(mkv_small, "mkv").expect("h264 mkv 32");
        assert_eq!((mkv_small_hash.width, mkv_small_hash.height), (32, 32));
        assert!(
            mkv_hash.distance(&mkv_small_hash) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "resized H.264 Matroska distance {} exceeds threshold",
            mkv_hash.distance(&mkv_small_hash)
        );

        let extensionless = perceptual_hash_bytes(mp4, "").expect("extensionless h264 mp4");
        assert_eq!(extensionless.distance(&mp4_hash), 0);
        let as_png = perceptual_hash_bytes(mkv, "png").expect("EBML magic as png");
        assert_eq!(as_png.distance(&mp4_hash), 0);

        // Corrupt the H.264 keyframe sample: clean per-file error naming H.264.
        let mut broken = mkv.to_vec();
        let (offset, length) = {
            let tracks = crate::matroska::parse_tracks(&broken).expect("mkv tracks");
            let track = tracks
                .iter()
                .find(|track| track.codec_id == "V_MPEG4/ISO/AVC")
                .expect("h264 track");
            let sample = crate::matroska::first_video_keyframe(&broken, track.number)
                .expect("keyframe lookup")
                .expect("keyframe bytes");
            (
                sample.as_ptr() as usize - broken.as_ptr() as usize,
                sample.len(),
            )
        };
        for byte in &mut broken[offset..offset + length] {
            *byte = 0;
        }
        let error = perceptual_hash_bytes(&broken, "mkv").expect_err("broken h264");
        assert!(error.contains("H.264"), "{error}");

        let error = perceptual_hash_bytes(b"not an mp4", "mp4").expect_err("bad mp4");
        assert!(error.contains("ISOBMFF"), "{error}");
    }

    /// Build a minimal 64x64 Baseline SPS NAL with an optional VUI:
    /// `(video_format, full_range, colour_description, timing)`.
    #[allow(clippy::type_complexity)]
    fn avc_sps_with_vui(
        vui: Option<(u8, bool, Option<(u8, u8, u8)>, Option<(u32, u32)>)>,
    ) -> Vec<u8> {
        let mut writer = rusty_h264_common::BitWriter::new();
        writer.write_bits(66, 8); // Baseline profile
        writer.write_bits(0, 8); // constraint flags
        writer.write_bits(30, 8); // level 3.0
        writer.write_ue(0); // seq_parameter_set_id
        writer.write_ue(0); // log2_max_frame_num_minus4
        writer.write_ue(0); // pic_order_cnt_type
        writer.write_ue(0); // log2_max_pic_order_cnt_lsb_minus4
        writer.write_ue(1); // max_num_ref_frames
        writer.write_bit(false); // gaps_in_frame_num_value_allowed_flag
        writer.write_ue(3); // pic_width_in_mbs_minus1 = 4 MB = 64 px
        writer.write_ue(3); // pic_height_in_map_units_minus1 = 64 px
        writer.write_bit(true); // frame_mbs_only_flag
        writer.write_bit(true); // direct_8x8_inference_flag
        writer.write_bit(false); // frame_cropping_flag
        if let Some((video_format, full_range, colour, timing)) = vui {
            writer.write_bit(true); // vui_parameters_present_flag
            writer.write_bit(false); // aspect_ratio_info_present_flag
            writer.write_bit(false); // overscan_info_present_flag
            writer.write_bit(true); // video_signal_type_present_flag
            writer.write_bits(u32::from(video_format), 3);
            writer.write_bit(full_range);
            if let Some((primaries, transfer, matrix)) = colour {
                writer.write_bit(true);
                writer.write_bits(u32::from(primaries), 8);
                writer.write_bits(u32::from(transfer), 8);
                writer.write_bits(u32::from(matrix), 8);
            } else {
                writer.write_bit(false);
            }
            writer.write_bit(false); // chroma_loc_info_present_flag
            if let Some((num_units_in_tick, time_scale)) = timing {
                writer.write_bit(true);
                writer.write_bits(num_units_in_tick, 32);
                writer.write_bits(time_scale, 32);
                writer.write_bit(true);
            } else {
                writer.write_bit(false);
            }
        } else {
            writer.write_bit(false); // vui_parameters_present_flag
        }
        writer.rbsp_trailing_bits();
        let mut nal = vec![0x67];
        rusty_h264_common::nal::emulation_prevent_into(&writer.into_bytes(), &mut nal);
        nal
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn h264_sps_vui_colour_metadata_is_parsed_and_applied() {
        // The committed H.264 fixtures carry no VUI: fall back to limited BT.601.
        let mp4 = include_bytes!("../tests/fixtures/perceptual/gradient-64-h264.mp4");
        let avcc = track_config_child(mp4, 0, *b"avcC", "H.264").expect("avcC");
        let config = AvcConfig::parse(&avcc).expect("avc config");
        let fixture_sps = config
            .parameter_sets
            .iter()
            .find(|nal| nal.first().map(|byte| byte & 0x1f) == Some(7))
            .expect("fixture SPS");
        assert_eq!(
            validate_avc_sps(fixture_sps, "H.264 video").expect("fixture SPS"),
            AvcColorInfo::default()
        );

        // BT.709 full-range with primaries/transfer/matrix and timing VUI fields.
        let bt709 = avc_sps_with_vui(Some((5, true, Some((1, 1, 1)), Some((1001, 60_000)))));
        let info = validate_avc_sps(&bt709, "H.264 video").expect("BT.709 VUI SPS");
        assert_eq!(
            info,
            AvcColorInfo {
                matrix_coeffs: 1,
                full_range: true,
                colour_primaries: 1,
                transfer_characteristics: 1,
            }
        );
        assert_eq!(HdrTransfer::from_code(info.transfer_characteristics), None);
        // Unspecified matrix (2) falls back to BT.601; full range still applies.
        let unspecified = avc_sps_with_vui(Some((5, true, Some((2, 2, 2)), None)));
        assert_eq!(
            parse_avc_sps_vui(&unspecified, "H.264 video").expect("unspecified VUI"),
            AvcColorInfo {
                matrix_coeffs: 5,
                full_range: true,
                colour_primaries: 2,
                transfer_characteristics: 2,
            }
        );
        // BT.2020 non-constant-luminance matrix code 9 and PQ transfer (16)
        // are passed through and select the HDR transfer.
        let bt2020 = avc_sps_with_vui(Some((5, false, Some((9, 16, 9)), None)));
        let pq_info = parse_avc_sps_vui(&bt2020, "H.264 video").expect("BT.2020 PQ VUI");
        assert_eq!(
            pq_info,
            AvcColorInfo {
                matrix_coeffs: 9,
                full_range: false,
                colour_primaries: 9,
                transfer_characteristics: 16,
            }
        );
        assert_eq!(
            HdrTransfer::from_code(pq_info.transfer_characteristics),
            Some(HdrTransfer::Pq)
        );
        // BT.2020 HLG transfer (18) is also recognised.
        let hlg = avc_sps_with_vui(Some((5, false, Some((9, 18, 9)), None)));
        let hlg_info = parse_avc_sps_vui(&hlg, "H.264 video").expect("BT.2020 HLG VUI");
        assert_eq!(hlg_info.transfer_characteristics, 18);
        assert_eq!(
            HdrTransfer::from_code(hlg_info.transfer_characteristics),
            Some(HdrTransfer::Hlg)
        );
        // No VUI at all: default limited-range BT.601.
        let plain = avc_sps_with_vui(None);
        assert_eq!(
            validate_avc_sps(&plain, "H.264 video").expect("plain SPS"),
            AvcColorInfo::default()
        );
        // A VUI truncated inside timing info is a clean error.
        let mut truncated = bt709.clone();
        truncated.pop();
        let error = parse_avc_sps_vui(&truncated, "H.264 video").expect_err("truncated VUI");
        assert!(error.contains("H.264") && error.contains("SPS"), "{error}");

        // BT.709 full-range conversion math on a 2x2 4:2:0 frame.
        let frame = heifer::heifer_hevc_dec::recon::Frame {
            widths: [2, 1, 1],
            heights: [2, 1, 1],
            planes: [vec![200u16; 4], vec![110], vec![190]],
            bit_depth: [8, 8],
            chroma_format: 1,
            full_range: true,
            matrix_coeffs: 1,
        };
        let bt709_image = heifer::color::frame_to_rgba_as::<u8>(
            &frame,
            heifer::color::ColorParams {
                matrix: 1,
                full_range: true,
            },
        );
        let mut limited_frame = frame.clone();
        limited_frame.full_range = false;
        limited_frame.matrix_coeffs = 5;
        let limited_image = heifer::color::frame_to_rgba_as::<u8>(
            &limited_frame,
            heifer::color::ColorParams {
                matrix: 5,
                full_range: false,
            },
        );
        assert_ne!(
            &bt709_image.data[..3],
            &limited_image.data[..3],
            "full-range BT.709 must convert differently from limited BT.601"
        );
        let y = 200.0f64;
        let cb = 110.0f64 - 128.0;
        let cr = 190.0f64 - 128.0;
        let kr = 0.2126f64;
        let kb = 0.0722f64;
        let kg = 1.0 - kr - kb;
        let expected = [
            (y + 2.0 * (1.0 - kr) * cr).round().clamp(0.0, 255.0) as u8,
            (y - 2.0 * kr * (1.0 - kr) / kg * cr - 2.0 * kb * (1.0 - kb) / kg * cb)
                .round()
                .clamp(0.0, 255.0) as u8,
            (y + 2.0 * (1.0 - kb) * cb).round().clamp(0.0, 255.0) as u8,
        ];
        for (actual, expected) in bt709_image.data[..3].iter().zip(expected) {
            assert!(
                actual.abs_diff(expected) <= 1,
                "BT.709 full-range RGB {actual} differs from expected {expected}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn hdr_transfer_tone_map_math() {
        // PQ EOTF: 0.58 is the BT.2408 reference white; 1.0 is 10 000 cd/m².
        assert!(pq_signal_to_linear_sdr_white(0.0).abs() < 1e-12);
        assert!((pq_signal_to_linear_sdr_white(0.58) - 1.0).abs() < 0.01);
        assert!((pq_signal_to_linear_sdr_white(1.0) - 49.261).abs() < 0.05);
        let pq_monotonic = (0..=20)
            .map(|step| pq_signal_to_linear_sdr_white(f64::from(step) / 20.0))
            .collect::<Vec<_>>();
        assert!(
            pq_monotonic.windows(2).all(|pair| pair[1] >= pair[0]),
            "PQ EOTF must be monotonic"
        );

        // HLG inverse OETF + reference OOTF: 0.75 is reference white.
        for value in hlg_signal_to_linear_sdr_white([0.0; 3]) {
            assert!(value.abs() < 1e-12);
        }
        for value in hlg_signal_to_linear_sdr_white([0.75; 3]) {
            assert!((value - 1.0).abs() < 0.01, "HLG 0.75 -> {value}");
        }
        for value in hlg_signal_to_linear_sdr_white([1.0; 3]) {
            assert!((value - 4.926).abs() < 0.02, "HLG 1.0 -> {value}");
        }

        // Primaries conversion leaves white at white and maps BT.2020/P3 red.
        let white = linear_primaries_to_bt709([1.0, 1.0, 1.0], H273_PRIMARIES_BT2020);
        for value in white {
            assert!((value - 1.0).abs() < 1e-4, "BT.2020 white -> {value}");
        }
        let display_p3_white = linear_primaries_to_bt709([1.0, 1.0, 1.0], H273_PRIMARIES_P3_D65);
        for value in display_p3_white {
            assert!((value - 1.0).abs() < 1e-4, "P3 white -> {value}");
        }
        let red = linear_primaries_to_bt709([1.0, 0.0, 0.0], H273_PRIMARIES_BT2020);
        assert!((red[0] - 1.660_491).abs() < 1e-5);
        assert!((red[1] + 0.124_550_5).abs() < 1e-5);
        let unchanged = linear_primaries_to_bt709([0.2, 0.3, 0.1], 2);
        for (value, expected) in unchanged.iter().zip([0.2, 0.3, 0.1]) {
            assert!((value - expected).abs() < 1e-12, "{value} vs {expected}");
        }

        // Extended Reinhard: zero stays zero, the transfer peak maps to 1.0,
        // and the curve is monotonic without clipping mid-highlights.
        for value in tone_map_linear_rgb([0.0; 3], 49.0) {
            assert!(value.abs() < 1e-12);
        }
        let peak = tone_map_linear_rgb([49.0; 3], 49.0);
        for value in peak {
            assert!((value - 1.0).abs() < 1e-9, "peak -> {value}");
        }
        let reference_white = tone_map_linear_rgb([1.0; 3], 49.261)[0];
        assert!(
            (reference_white - 0.500_2).abs() < 0.005,
            "{reference_white}"
        );
        let mid = tone_map_linear_rgb([8.0; 3], 49.261)[0];
        assert!(mid > reference_white && mid < 1.0, "mid highlight {mid}");
        let hlg_reference_white = tone_map_linear_rgb([1.0; 3], 4.926)[0];
        assert!(
            (hlg_reference_white - reference_white).abs() < 0.05,
            "HLG reference white {hlg_reference_white} vs PQ {reference_white}"
        );

        // sRGB encode endpoints and mid-gray.
        assert_eq!(linear_to_srgb_u8(0.0), 0);
        assert_eq!(linear_to_srgb_u8(1.0), 255);
        assert_eq!(linear_to_srgb_u8(0.5), 188);

        // SDR transfer codes leave the raster unchanged; PQ/HLG tone map.
        let rgba = [10u8, 20, 30, 255];
        let sdr = rgb_from_video_rgba(1, 1, &rgba, "test", 1, 1).expect("SDR raster");
        assert_eq!(sdr.rgb, vec![[10, 20, 30]]);
        let pq_image = RgbImage {
            width: 1,
            height: 1,
            rgb: vec![[148, 148, 148]],
        };
        let mapped = tone_map_hdr_image(&pq_image, HdrTransfer::Pq, 2);
        assert_eq!(mapped.rgb.len(), 1);
        let pq_white = mapped.rgb[0][0];
        assert!(
            (180..=195).contains(&pq_white),
            "PQ reference white maps to SDR ~188, got {pq_white}"
        );
        let hlg_image = RgbImage {
            width: 1,
            height: 1,
            rgb: vec![[191, 191, 191]],
        };
        let mapped_hlg = tone_map_hdr_image(&hlg_image, HdrTransfer::Hlg, 2);
        let hlg_white = mapped_hlg.rgb[0][0];
        assert!(
            pq_white.abs_diff(hlg_white) <= 5,
            "HLG 0.75 white {hlg_white} should match PQ 0.58 white {pq_white}"
        );
        let bright = RgbImage {
            width: 1,
            height: 1,
            rgb: vec![[220, 220, 220]],
        };
        let mapped_bright = tone_map_hdr_image(&bright, HdrTransfer::Pq, 2);
        assert!(
            mapped_bright.rgb[0][0] > pq_white && mapped_bright.rgb[0][0] < 255,
            "HDR highlights must stay distinct and unclipped: {}",
            mapped_bright.rgb[0][0]
        );

        // Existing HEVC/AV1 fixtures expose default (unspecified) colour
        // metadata without breaking the video fingerprint paths.
        let hevc = include_bytes!("../tests/fixtures/perceptual/gradient-64-hevc.mp4");
        let hevc_hash = perceptual_hash_bytes(hevc, "mp4").expect("hevc fixture");
        assert_eq!(hevc_hash.kind, PerceptualKind::Video);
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
    #[allow(clippy::too_many_lines)]
    fn perceptual_hash_audio_aiffc_ima4_matches_wav_melody() {
        let melody = [261.63, 293.66, 329.63, 349.23, 392.0, 440.0, 493.88, 523.25];
        let samples = sine_notes(&melody, 0.18, 16_000);
        let base = perceptual_hash_bytes(&wav_pcm16(16_000, &samples), "wav").expect("wav melody");
        let ima = aifc_ima4(16_000, std::slice::from_ref(&samples));
        assert_eq!(sniff_audio_extension(&ima), Some("aiff"));
        for (name, extension) in [("aifc", "aifc"), ("aiff", "aiff"), ("aif", "aif")] {
            let hash = perceptual_hash_bytes(&ima, extension)
                .unwrap_or_else(|error| panic!("{name} IMA4 decode failed: {error}"));
            assert!(hash.is_audio(), "{name} IMA4 must hash as audio");
            assert!(
                hash.distance(&base) <= DEFAULT_PERCEPTUAL_DISTANCE,
                "{name} IMA4 distance {} exceeds threshold {}",
                hash.distance(&base),
                DEFAULT_PERCEPTUAL_DISTANCE
            );
            let sniffed = perceptual_hash_bytes(&ima, "")
                .unwrap_or_else(|error| panic!("{name} IMA4 magic dispatch failed: {error}"));
            assert_eq!(
                sniffed.distance(&hash),
                0,
                "{name} IMA4 magic dispatch must match extension dispatch"
            );
        }

        // Stereo packets are interleaved per channel; downmix still matches.
        let quieter: Vec<f32> = samples.iter().map(|sample| sample * 0.5).collect();
        let stereo = aifc_ima4(16_000, &[samples.clone(), quieter]);
        let stereo_hash =
            perceptual_hash_bytes(&stereo, "aifc").expect("stereo AIFF-C IMA4 decode");
        assert!(stereo_hash.is_audio(), "stereo IMA4 must hash as audio");
        assert!(
            stereo_hash.distance(&base) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "stereo IMA4 distance {} exceeds threshold {}",
            stereo_hash.distance(&base),
            DEFAULT_PERCEPTUAL_DISTANCE
        );

        // A DIFFERENT melody encoded alike must stay outside the threshold.
        let reversed: Vec<f64> = melody.iter().rev().copied().collect();
        let other = aifc_ima4(16_000, &[sine_notes(&reversed, 0.18, 16_000)]);
        let other_hash = perceptual_hash_bytes(&other, "aifc").expect("reversed IMA4");
        assert!(
            other_hash.distance(&base) > DEFAULT_PERCEPTUAL_DISTANCE,
            "reversed IMA4 melody distance {} should exceed threshold",
            other_hash.distance(&base)
        );

        // Declared packet count beyond the SSND data is a clean error.
        let comm = ima
            .windows(4)
            .position(|window| window == b"COMM")
            .expect("COMM chunk");
        let frames_offset = comm + 10;
        let declared = u32::from_be_bytes(
            ima[frames_offset..frames_offset + 4]
                .try_into()
                .expect("frame count"),
        );
        // Encoders that write the decoded sample-frame count instead of the
        // packet count still decode when it resolves to the same packet count.
        let mut sample_frames_variant = ima.clone();
        sample_frames_variant[frames_offset..frames_offset + 4]
            .copy_from_slice(&(samples.len() as u32).to_be_bytes());
        let variant_hash =
            perceptual_hash_bytes(&sample_frames_variant, "aifc").expect("sample-frame COMM count");
        assert_eq!(
            variant_hash.distance(&base),
            0,
            "sample-frame COMM count must decode the same IMA4 packets"
        );
        let mut truncated_packets = ima.clone();
        truncated_packets[frames_offset..frames_offset + 4]
            .copy_from_slice(&(declared + 1).to_be_bytes());
        let error =
            perceptual_hash_bytes(&truncated_packets, "aifc").expect_err("truncated IMA4 packets");
        assert!(error.contains("AIFF"), "{error}");

        // A truncated FORM chunk and a missing COMM chunk are clean errors.
        let error =
            perceptual_hash_bytes(&ima[..ima.len() - 1], "aifc").expect_err("truncated AIFF-C");
        assert!(error.contains("AIFF"), "{error}");
        let mut missing_comm = ima.clone();
        let comm_tag = ima
            .windows(4)
            .position(|window| window == b"COMM")
            .expect("COMM chunk");
        missing_comm[comm_tag..comm_tag + 4].copy_from_slice(b"XXXX");
        let error = perceptual_hash_bytes(&missing_comm, "aifc").expect_err("missing COMM chunk");
        assert!(error.contains("AIFF"), "{error}");

        // Unsupported AIFF-C compression types still fail cleanly naming AIFF.
        let mut unsupported = ima.clone();
        let compression = ima
            .windows(4)
            .position(|window| window == b"ima4")
            .expect("ima4 compression type");
        unsupported[compression..compression + 4].copy_from_slice(b"QDMC");
        let error = perceptual_hash_bytes(&unsupported, "aifc").expect_err("unsupported AIFF-C");
        assert!(error.contains("AIFF"), "{error}");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn perceptual_hash_audio_aiffc_mace_fixtures() {
        let melody = [261.63, 293.66, 329.63, 349.23, 392.0, 440.0, 493.88, 523.25];
        let wav = wav_pcm16(8000, &sine_notes(&melody, 0.22, 8000));
        let base = perceptual_hash_bytes(&wav, "wav").expect("wav melody");
        let mace3 = include_bytes!("../tests/fixtures/perceptual/audio/melody-mace3.aifc");
        let mace6 = include_bytes!("../tests/fixtures/perceptual/audio/melody-mace6.aifc");
        let mut hashes = Vec::new();
        for (name, bytes) in [("MACE3", mace3.as_slice()), ("MACE6", mace6.as_slice())] {
            assert_eq!(sniff_audio_extension(bytes), Some("aiff"));
            let hash = perceptual_hash_bytes(bytes, "aifc")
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
            assert_eq!(sniffed.distance(&hash), 0, "{name} magic dispatch");
            hashes.push(hash);
        }
        assert!(
            hashes[0].distance(&hashes[1]) <= DEFAULT_PERCEPTUAL_DISTANCE,
            "MACE3/MACE6 distance {} exceeds threshold",
            hashes[0].distance(&hashes[1])
        );

        // Truncated MACE payload data is a clean error naming AIFF.
        let truncated = &mace3[..mace3.len() - 40];
        let error = perceptual_hash_bytes(truncated, "aifc").expect_err("truncated MACE3");
        assert!(error.contains("AIFF"), "{error}");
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
        let vp9_fixture = include_bytes!("../tests/fixtures/perceptual/video-only-vp9.webm");
        let error = perceptual_hash_bytes(vp9_fixture, "webm").expect_err("malformed VP9");
        assert!(error.contains("VP9"), "{error}");
        let mut video_only = vp9_fixture.to_vec();
        let positions: Vec<usize> = video_only
            .windows(5)
            .enumerate()
            .filter(|(_, window)| *window == b"V_VP9")
            .map(|(index, _)| index)
            .collect();
        assert!(!positions.is_empty(), "fixture must contain V_VP9");
        for position in positions {
            video_only[position..position + 5].copy_from_slice(b"V_VP8");
        }
        assert!(
            matroska_fingerprint(&video_only)
                .expect("video-only Matroska parses")
                .is_none(),
            "video-only unsupported Matroska must be skipped"
        );
        let error = perceptual_hash_bytes(&video_only, "webm").expect_err("video-only webm");
        assert!(error.contains("AV1"), "{error}");
        let error = perceptual_hash_bytes(&video_only, "").expect_err("extensionless video-only");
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
            non_av1[position..position + 5].copy_from_slice(b"V_VP8");
        }
        assert!(
            matroska_fingerprint(&non_av1)
                .expect("non-AV1 Matroska parses")
                .is_none(),
            "unsupported Matroska video track must be skipped"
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
