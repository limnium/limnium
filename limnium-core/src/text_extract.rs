//! Opt-in OCR and PDF text extraction index (#212).
//!
//! `limnium index extract` walks the selected snapshot sources, reads
//! each unique file content once (bounded by per-file and total
//! budgets), extracts text from **PDFs** with pure-Rust [`pdf_extract`]
//! and from **images** with the platform OCR engine ([`crate::ocr`]:
//! Apple Vision on macOS, `Windows.Media.Ocr` on Windows, unsupported
//! on Linux in phase 1), and stores the text in
//! `<vault>/search-index/extracted.json` keyed by the file's content
//! identity (the same content hash the persistent search index uses for
//! version runs).
//!
//! Indexing is strictly opt-in: nothing is extracted until
//! [`build_extracted_index`] (the `limnium index extract` command) is
//! run. The store is keyed by content hash, so duplicated content is
//! extracted once, records survive path moves and snapshot pruning, and
//! the whole store is rebuildable from the vault (`rebuild: true`).
//!
//! Cost and battery: OCR is CPU/GPU/Neural-Engine work on the local
//! device (macOS Vision, Windows OCR) and PDF parsing is local CPU
//! work. Nothing is uploaded, no subprocess is spawned, and no
//! telemetry is emitted. [`ExtractOptions`] bounds the work with
//! `max_file_bytes` (per file) and `budget_bytes` (total payload bytes
//! read across one run); skipped files are counted in the report.
//!
//! Privacy: paths matching [`crate::search::DEFAULT_CONTENT_EXCLUDES`]
//! are never read unless `include_secrets` is set, and the store keeps
//! only extracted text keyed by content identity plus the payload
//! SHA-256 for audit. The vault's search-index directory is a derived
//! local cache (never uploaded, never synced).
//!
//! Linux: image OCR is documented as unsupported in phase 1 because
//! there is no acceptable pure-Rust OCR engine; PDF extraction works on
//! every platform.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::PathBuf;

use limnifs_core::inode::{ContentHandle, Inode};
use limnifs_core::query;
use serde::{Deserialize, Serialize};

use crate::embedding::sha256_hex;
use crate::error::{Result, VaultError};
use crate::ocr::{self, OcrEngine};
use crate::retention::path_matches;
use crate::search::secret_excluded;
use crate::search_index::{content_identity_for, index_dir, ContentIdentity};
use crate::vault::{parse_manifest_at, Vault};

/// File name of the extracted-text store inside the search-index dir.
pub const EXTRACTED_INDEX_FILE: &str = "extracted.json";
/// Kind marker for the extracted-text store.
pub const EXTRACTED_INDEX_KIND: &str = "limnium-extracted-text-index";
/// Version of the extracted-text store format.
pub const EXTRACTED_INDEX_VERSION: u32 = 1;
/// Default per-file payload bound for extraction (64 MiB).
pub const DEFAULT_EXTRACT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Default total payload read budget for one extraction run (512 MiB).
pub const DEFAULT_EXTRACT_BUDGET_BYTES: u64 = 512 * 1024 * 1024;
/// Default cap on stored text per content hash (1 MiB, UTF-8 bytes).
pub const DEFAULT_EXTRACT_MAX_TEXT_BYTES: usize = 1024 * 1024;

/// How a text record was extracted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractedKind {
    /// On-device OCR of an image (scanned PNG/JPEG/TIFF/HEIF/…).
    Ocr,
    /// Pure-Rust PDF text extraction.
    Pdf,
}

impl ExtractedKind {
    /// Stable lowercase name used in reports and JSON.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ocr => "ocr",
            Self::Pdf => "pdf",
        }
    }
}

/// Extracted text for one content hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedTextRecord {
    /// SHA-256 hex of the file payload the text was extracted from.
    pub sha256: String,
    /// Extraction kind (`ocr` or `pdf`).
    pub kind: ExtractedKind,
    /// Engine identifier (`macos-vision`, `windows-ocr`, `pdf-extract`).
    pub engine: String,
    /// Extracted text (bounded to `max_text_bytes`, controls flattened).
    pub text: String,
    /// The text was cut at the per-content byte cap.
    #[serde(default)]
    pub truncated: bool,
    /// Non-fatal extraction notice (for example an extraction error
    /// recorded so incremental runs do not retry it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

/// Extracted-text store document (`<vault>/search-index/extracted.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedTextIndex {
    pub kind: String,
    pub version: u32,
    /// Records keyed by the manifest content-identity key
    /// (`inline:<len>:<a>:<b>` or `slices:<digest>`).
    #[serde(default)]
    pub records: BTreeMap<String, ExtractedTextRecord>,
}

impl ExtractedTextIndex {
    /// Empty store with the current kind/version markers.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            kind: EXTRACTED_INDEX_KIND.to_string(),
            version: EXTRACTED_INDEX_VERSION,
            records: BTreeMap::new(),
        }
    }

    /// Record for `identity`, when its content has extracted text.
    #[must_use]
    pub fn record_for(&self, identity: &ContentIdentity) -> Option<&ExtractedTextRecord> {
        identity.key().and_then(|key| self.records.get(&key))
    }

    /// Record for a manifest content-identity key.
    #[must_use]
    pub fn record_for_key(&self, key: &str) -> Option<&ExtractedTextRecord> {
        self.records.get(key)
    }
}

/// State of the extracted-text store on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractedIndexState {
    /// No extracted-text store exists yet (extraction is off by default).
    Missing,
    /// Store is readable and compatible.
    Present,
    /// Store cannot be read or parsed.
    Unreadable,
    /// Store carries an unsupported kind or version.
    Incompatible,
}

/// Status report for the extracted-text store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedStatus {
    pub state: ExtractedIndexState,
    pub path: String,
    pub records: usize,
    pub ocr_records: usize,
    pub pdf_records: usize,
    pub text_bytes: u64,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

/// Options for [`build_extracted_index`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // opt-in switches (ocr/pdf/include_secrets/rebuild)
pub struct ExtractOptions {
    /// Snapshot source path prefixes or globs to index (empty = every
    /// source in the vault).
    pub sources: Vec<String>,
    /// Extract text from images with on-device OCR (default true).
    pub ocr: bool,
    /// Extract text from PDFs with pure-Rust extraction (default true).
    pub pdf: bool,
    /// Include paths matching [`crate::search::DEFAULT_CONTENT_EXCLUDES`].
    pub include_secrets: bool,
    /// Per-file payload bound in bytes.
    pub max_file_bytes: u64,
    /// Total payload read budget for one run in bytes.
    pub budget_bytes: u64,
    /// Ignore existing records and rebuild the store from the vault.
    pub rebuild: bool,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            ocr: true,
            pdf: true,
            include_secrets: false,
            max_file_bytes: DEFAULT_EXTRACT_MAX_FILE_BYTES,
            budget_bytes: DEFAULT_EXTRACT_BUDGET_BYTES,
            rebuild: false,
        }
    }
}

/// Report returned by [`build_extracted_index`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // platform/request flags plus rebuilt
pub struct ExtractReport {
    pub ocr_requested: bool,
    pub pdf_requested: bool,
    pub ocr_supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocr_engine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocr_unavailable_reason: Option<String>,
    /// Unique non-secret file contents selected for extraction.
    pub files_seen: usize,
    /// Contents extracted successfully in this run.
    pub files_extracted: usize,
    /// Contents that already had a record and were reused.
    pub files_cached: usize,
    /// Contents whose type is not an image or PDF.
    pub files_unsupported: usize,
    /// Contents whose detected type was disabled by the options.
    pub files_skipped_kind: usize,
    /// Paths skipped by the default secret exclusions.
    pub files_redacted: usize,
    /// Contents larger than `max_file_bytes`.
    pub files_oversize: usize,
    /// Contents skipped because the byte budget was exhausted.
    pub files_skipped_budget: usize,
    /// Image contents skipped because OCR is unavailable on this host.
    pub files_ocr_unavailable: usize,
    /// Contents whose extraction returned an error (recorded with a notice).
    pub extraction_failed: usize,
    /// Records in the store after the run.
    pub records_total: usize,
    /// Bytes of extracted text now stored.
    pub text_bytes: u64,
    /// Payload bytes read during this run.
    pub bytes_read: u64,
    /// Total payload budget for this run.
    pub budget_bytes: u64,
    pub rebuilt: bool,
}

/// Path of the extracted-text store for `vault`.
#[must_use]
pub fn extracted_index_path(vault: &Vault) -> PathBuf {
    index_dir(vault).join(EXTRACTED_INDEX_FILE)
}

fn validate_options(options: &ExtractOptions) -> Result<()> {
    if options.max_file_bytes == 0 {
        return Err(VaultError::InvalidSearch(
            "extract max file bytes must be at least 1".to_string(),
        ));
    }
    if options.budget_bytes == 0 {
        return Err(VaultError::InvalidSearch(
            "extract budget must be at least 1 byte".to_string(),
        ));
    }
    if options
        .sources
        .iter()
        .any(|pattern| pattern.trim().is_empty())
    {
        return Err(VaultError::InvalidSearch(
            "source pattern must not be empty".to_string(),
        ));
    }
    Ok(())
}

/// Load the store, returning `Ok(None)` when it does not exist and an
/// error when it exists but is unreadable or incompatible.
fn load_index_file(vault: &Vault) -> Result<Option<ExtractedTextIndex>> {
    let path = extracted_index_path(vault);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(VaultError::Corrupt(format!(
                "extracted-text index {} is unreadable: {error}",
                path.display()
            )));
        }
    };
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
        VaultError::Corrupt(format!("extracted-text index is malformed: {error}"))
    })?;
    if value.get("kind").and_then(serde_json::Value::as_str) != Some(EXTRACTED_INDEX_KIND)
        || value.get("version").and_then(serde_json::Value::as_u64)
            != Some(u64::from(EXTRACTED_INDEX_VERSION))
    {
        return Err(VaultError::Corrupt(
            "extracted-text index has an unsupported kind or version (run `limnium index extract --rebuild`)"
                .to_string(),
        ));
    }
    let index: ExtractedTextIndex = serde_json::from_value(value).map_err(|error| {
        VaultError::Corrupt(format!("extracted-text index is malformed: {error}"))
    })?;
    Ok(Some(index))
}

/// Load the extracted-text store for a search query; missing, unreadable
/// or incompatible stores yield an empty store so content search still
/// falls back to payload prefixes.
#[must_use]
pub(crate) fn load_extracted_index_for_query(vault: &Vault) -> ExtractedTextIndex {
    load_index_file(vault)
        .ok()
        .flatten()
        .unwrap_or_else(ExtractedTextIndex::empty)
}

/// Inspect the extracted-text store without modifying anything.
#[must_use]
pub fn extracted_status(vault: &Vault) -> ExtractedStatus {
    let path = extracted_index_path(vault);
    let display = path.to_string_lossy().to_string();
    let mut status = ExtractedStatus {
        state: ExtractedIndexState::Missing,
        path: display,
        records: 0,
        ocr_records: 0,
        pdf_records: 0,
        text_bytes: 0,
        bytes: 0,
        notice: None,
    };
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            status.notice = Some(
                "no extracted-text index (extraction is opt-in: run `limnium index extract`)"
                    .to_string(),
            );
            return status;
        }
        Err(error) => {
            status.state = ExtractedIndexState::Unreadable;
            status.notice = Some(format!("cannot read extracted-text index: {error}"));
            return status;
        }
    };
    status.bytes = bytes.len() as u64;
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        status.state = ExtractedIndexState::Unreadable;
        status.notice = Some("extracted-text index is not valid JSON".to_string());
        return status;
    };
    if value.get("kind").and_then(serde_json::Value::as_str) != Some(EXTRACTED_INDEX_KIND)
        || value.get("version").and_then(serde_json::Value::as_u64)
            != Some(u64::from(EXTRACTED_INDEX_VERSION))
    {
        status.state = ExtractedIndexState::Incompatible;
        status.notice = Some("extracted-text index has an unsupported kind or version".to_string());
        return status;
    }
    match serde_json::from_value::<ExtractedTextIndex>(value) {
        Ok(index) => {
            status.state = ExtractedIndexState::Present;
            status.records = index.records.len();
            for record in index.records.values() {
                match record.kind {
                    ExtractedKind::Ocr => status.ocr_records += 1,
                    ExtractedKind::Pdf => status.pdf_records += 1,
                }
                status.text_bytes += record.text.len() as u64;
            }
        }
        Err(error) => {
            status.state = ExtractedIndexState::Unreadable;
            status.notice = Some(format!("extracted-text index is malformed: {error}"));
        }
    }
    status
}

/// Classify file bytes as PDF or an OCR-able image by magic bytes.
#[must_use]
pub fn detect_kind(bytes: &[u8]) -> Option<ExtractedKind> {
    let window: &[u8] = &bytes[..bytes.len().min(1024)];
    if window.windows(5).any(|chunk| chunk == b"%PDF-") {
        return Some(ExtractedKind::Pdf);
    }
    if is_image_magic(bytes) {
        return Some(ExtractedKind::Ocr);
    }
    None
}

fn is_image_magic(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(&[0xFF, 0xD8, 0xFF])
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || bytes.starts_with(b"II*\0")
        || bytes.starts_with(b"MM\0*")
        || bytes.starts_with(b"II+\0")
        || bytes.starts_with(b"MM\0+")
    {
        return true;
    }
    if bytes.len() >= 2 && bytes[0] == b'B' && bytes[1] == b'M' {
        return true;
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return true;
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        let brand = &bytes[8..12];
        return brand == b"heic"
            || brand == b"heix"
            || brand == b"hevc"
            || brand == b"hevx"
            || brand == b"mif1"
            || brand == b"msf1"
            || brand == b"avif"
            || brand == b"avis";
    }
    false
}

/// Normalize extracted text: line endings to `\n`, control characters
/// flattened (keeping newlines), leading/trailing whitespace trimmed
/// per line, blank edge lines dropped, and the result capped to
/// `max_bytes` UTF-8 bytes.
fn sanitize_text(raw: &str, max_bytes: usize) -> (String, bool) {
    let mut lines: Vec<String> = Vec::new();
    for line in raw.replace("\r\n", "\n").replace('\r', "\n").lines() {
        let cleaned: String = line
            .chars()
            .map(|ch| match ch {
                '\t' => ' ',
                ch if ch.is_control() => ' ',
                ch => ch,
            })
            .collect();
        lines.push(cleaned.trim().to_string());
    }
    let start = lines
        .iter()
        .position(|line| !line.trim().is_empty())
        .unwrap_or(lines.len());
    let end = lines
        .iter()
        .rposition(|line| !line.trim().is_empty())
        .map_or(start, |index| index + 1);
    let joined = lines[start..end].join("\n");
    if joined.len() <= max_bytes {
        return (joined, false);
    }
    let mut end = max_bytes;
    while end > 0 && !joined.is_char_boundary(end) {
        end -= 1;
    }
    (joined[..end].to_string(), true)
}

struct Candidate {
    path: String,
    content_key: String,
    size: u64,
    inode: Inode,
    secret: bool,
}

fn source_selected(sources: &[String], source: &str) -> bool {
    sources.is_empty() || sources.iter().any(|pattern| path_matches(pattern, source))
}

/// Build or update the extracted-text store from the vault.
///
/// Scans the selected snapshot sources in ascending snapshot sequence
/// and path order, reads each unique content once (bounded by
/// `max_file_bytes` per file and `budget_bytes` in total), extracts
/// PDF text and/or image OCR text, and writes
/// `<vault>/search-index/extracted.json`.
///
/// Incremental by default: content hashes already in the store are
/// reused without reading the payload. `rebuild: true` ignores existing
/// records and rebuilds the whole store from the vault.
///
/// # Errors
///
/// [`VaultError::InvalidSearch`] for invalid options, corrupt/unreadable
/// manifests, a corrupt existing store without `rebuild`, encrypted
/// vaults without an unlocked identity, and store write errors.
#[allow(clippy::too_many_lines)] // one linear scan + per-file extraction loop
pub fn build_extracted_index(vault: &mut Vault, options: &ExtractOptions) -> Result<ExtractReport> {
    validate_options(options)?;
    vault.require_key_for_encrypted("build the extracted-text index")?;
    let (mut records, mut changed) = if options.rebuild {
        (BTreeMap::new(), true)
    } else {
        match load_index_file(vault)? {
            Some(index) => (index.records, false),
            None => (BTreeMap::new(), true),
        }
    };
    let ocr_engine = ocr::engine();
    let ocr_supported = ocr_engine.is_some();
    let ocr_engine_name = ocr_engine.map(|engine| engine.name().to_string());
    let ocr_unavailable = if ocr_supported {
        None
    } else {
        ocr::unavailable_reason()
    };

    let mut candidates: Vec<Candidate> = Vec::new();
    let mut snapshots: Vec<_> = vault
        .snapshots()
        .iter()
        .filter(|entry| source_selected(&options.sources, &entry.source))
        .collect();
    snapshots.sort_by_key(|entry| entry.seq);
    for snapshot in snapshots {
        let manifest = vault.manifest_bytes(snapshot.seq)?;
        let (blob, root_inode) = parse_manifest_at(&manifest, vault.dir())?;
        let paths = query::path_map(&blob, root_inode)?;
        for (path_buf, entry) in &paths {
            if path_buf.as_os_str().is_empty() || query::is_directory(entry.mode) {
                continue;
            }
            let display = path_buf.to_string_lossy().replace('\\', "/");
            let inode = blob.inode_by_number(entry.inode_number).ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "inode {} missing from metadata (content extraction, snapshot #{})",
                    entry.inode_number, snapshot.seq
                ))
            })?;
            if !matches!(
                &inode.content_handle,
                ContentHandle::InlineData(_) | ContentHandle::SliceMap(_)
            ) {
                continue;
            }
            let Some(content_key) = content_identity_for(inode).key() else {
                continue;
            };
            let secret = !options.include_secrets && secret_excluded(&display);
            candidates.push(Candidate {
                path: display,
                content_key,
                size: entry.size,
                inode: inode.clone(),
                secret,
            });
        }
    }

    let mut report = ExtractReport {
        ocr_requested: options.ocr,
        pdf_requested: options.pdf,
        ocr_supported,
        ocr_engine: ocr_engine_name.clone(),
        ocr_unavailable_reason: ocr_unavailable,
        files_seen: 0,
        files_extracted: 0,
        files_cached: 0,
        files_unsupported: 0,
        files_skipped_kind: 0,
        files_redacted: 0,
        files_oversize: 0,
        files_skipped_budget: 0,
        files_ocr_unavailable: 0,
        extraction_failed: 0,
        records_total: 0,
        text_bytes: 0,
        bytes_read: 0,
        budget_bytes: options.budget_bytes,
        rebuilt: options.rebuild,
    };
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut seen_secret: BTreeSet<String> = BTreeSet::new();
    let mut remaining = options.budget_bytes;
    vault.with_slab_source(|source| -> Result<()> {
        for candidate in &candidates {
            if candidate.secret {
                if seen_secret.insert(candidate.content_key.clone()) {
                    report.files_redacted += 1;
                }
                continue;
            }
            if !seen.insert(candidate.content_key.clone()) {
                continue;
            }
            report.files_seen += 1;
            if records.contains_key(&candidate.content_key) {
                report.files_cached += 1;
                continue;
            }
            if candidate.size > options.max_file_bytes {
                report.files_oversize += 1;
                continue;
            }
            if candidate.size > remaining {
                report.files_skipped_budget += 1;
                continue;
            }
            let limit = candidate.size.min(options.max_file_bytes);
            let bytes = crate::search::read_inode_prefix(&candidate.inode, source, limit).map_err(
                |error| match error {
                    VaultError::Corrupt(message) => VaultError::Corrupt(format!(
                        "content extraction at {}: {message}",
                        candidate.path
                    )),
                    other => other,
                },
            )?;
            remaining = remaining.saturating_sub(bytes.len() as u64);
            report.bytes_read += bytes.len() as u64;
            let Some(detected) = detect_kind(&bytes) else {
                report.files_unsupported += 1;
                continue;
            };
            match detected {
                ExtractedKind::Pdf if !options.pdf => {
                    report.files_skipped_kind += 1;
                    continue;
                }
                ExtractedKind::Ocr if !options.ocr => {
                    report.files_skipped_kind += 1;
                    continue;
                }
                ExtractedKind::Ocr if !ocr_supported => {
                    report.files_ocr_unavailable += 1;
                    continue;
                }
                _ => {}
            }
            let max_text = DEFAULT_EXTRACT_MAX_TEXT_BYTES;
            let (raw_text, engine, notice) = match detected {
                ExtractedKind::Pdf => match pdf_extract::extract_text_from_mem(&bytes) {
                    Ok(raw) => (raw, "pdf-extract".to_string(), None),
                    Err(error) => (
                        String::new(),
                        "pdf-extract".to_string(),
                        Some(format!("PDF text extraction failed: {error}")),
                    ),
                },
                ExtractedKind::Ocr => {
                    let engine = ocr_engine
                        .map_or("platform-ocr", OcrEngine::name)
                        .to_string();
                    match ocr::recognize(&bytes) {
                        Ok(raw) => (raw, engine, None),
                        Err(error) => (String::new(), engine, Some(error.to_string())),
                    }
                }
            };
            let (text, truncated) = if notice.is_some() {
                (String::new(), false)
            } else {
                sanitize_text(&raw_text, max_text)
            };
            if notice.is_some() {
                report.extraction_failed += 1;
            } else {
                report.files_extracted += 1;
            }
            let record = ExtractedTextRecord {
                sha256: sha256_hex(&bytes),
                kind: detected,
                engine,
                text,
                truncated,
                notice,
            };
            report.text_bytes += record.text.len() as u64;
            records.insert(candidate.content_key.clone(), record);
            changed = true;
        }
        Ok(())
    })?;

    let rebuilt = ExtractedTextIndex {
        kind: EXTRACTED_INDEX_KIND.to_string(),
        version: EXTRACTED_INDEX_VERSION,
        records,
    };
    report.records_total = rebuilt.records.len();
    report.text_bytes = rebuilt.records.values().map(|r| r.text.len() as u64).sum();
    if changed {
        write_extracted_index(vault, &rebuilt)?;
    }
    Ok(report)
}

fn write_extracted_index(vault: &Vault, index: &ExtractedTextIndex) -> Result<()> {
    let dir = index_dir(vault);
    fs::create_dir_all(&dir)?;
    let bytes = serde_json::to_vec(index)
        .map_err(|error| VaultError::Corrupt(format!("extracted-text index encode: {error}")))?;
    crate::vault::atomic_write(&dir.join(EXTRACTED_INDEX_FILE), &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_kind_recognizes_pdf_and_image_magics() {
        assert_eq!(detect_kind(b"%PDF-1.7\n..."), Some(ExtractedKind::Pdf));
        assert_eq!(
            detect_kind(b"leading bytes %PDF-1.4"),
            Some(ExtractedKind::Pdf)
        );
        assert_eq!(
            detect_kind(b"\x89PNG\r\n\x1a\nrest"),
            Some(ExtractedKind::Ocr)
        );
        assert_eq!(
            detect_kind(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some(ExtractedKind::Ocr)
        );
        assert_eq!(detect_kind(b"GIF89a..."), Some(ExtractedKind::Ocr));
        assert_eq!(detect_kind(b"not a document"), None);
        assert_eq!(detect_kind(b""), None);
    }

    #[test]
    fn sanitize_text_flattens_controls_and_caps_on_char_boundary() {
        let (text, truncated) = sanitize_text("  \r\n a\tb \r\n\n  c\x07 \n\n", 100);
        assert_eq!(text, "a b\n\nc");
        assert!(!truncated);
        let (text, truncated) = sanitize_text("ééé", 5);
        assert_eq!(text, "éé");
        assert!(truncated);
    }
}
