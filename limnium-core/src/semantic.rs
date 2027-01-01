//! Opt-in on-device semantic search index (#212).
//!
//! `limnium index semantic build` embeds the selected file contents
//! with a small static embedding model (see [`crate::embedding`]) and
//! stores the vectors in `<vault>/search-index/semantic.json`, keyed by
//! the same manifest content-identity key the persistent search index
//! uses. `limnium find --semantic "<query>"` embeds the query locally,
//! computes cosine similarity against the indexed vectors for every
//! entry that passes the existing filters (`--source`, `--tag`,
//! `--since`/`--until`, `--path`, `--extension`, `--kind`, size,
//! `--exclude`, `--limit`), and adds semantic matches to the normal
//! filename/path/metadata hits.
//!
//! ## Opt-in and offline
//!
//! Semantic indexing is off by default: no model is downloaded and no
//! vector is computed until the user runs `limnium index semantic fetch`
//! (downloads the pinned default model, SHA-256 verified, once) or
//! `limnium index semantic build --model <dir>` (installs a local model).
//! `limnium find --semantic` never touches the network: it loads the
//! installed model from `<vault>/models/<name>/` and the vector index
//! from `<vault>/search-index/semantic.json`.
//!
//! ## Cost and battery
//!
//! Embedding runs on the local CPU in pure Rust: build cost is one
//! tokenizer pass plus mean pooling over the first `max_tokens` tokens
//! per file (no GPU, no network, no telemetry). The default model is
//! ~8 MB on disk and ~7.5 MB of `f32` weights in memory when a semantic
//! query runs. The document text is capped (`max_doc_bytes`) and total
//! payload reads are bounded (`budget_bytes`); skipped files are
//! counted in the report.
//!
//! ## Source text
//!
//! When an extracted-text record exists for a content hash
//! ([`crate::text_extract`]: OCR of a scanned image or pure-Rust PDF
//! text), its text is embedded; otherwise a UTF-8 text payload prefix
//! is embedded. Binary files without extracted text are skipped. The
//! index is rebuildable from the vault (`rebuild: true`) and the
//! default secret exclusions apply unless `include_secrets` is set.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use limnifs_core::inode::{ContentHandle, Inode};
use limnifs_core::query;
use serde::{Deserialize, Serialize};

use crate::embedding::{
    self, cosine_similarity, sha256_hex, EmbeddingModel, InstalledModel, ModelOrigin,
    DEFAULT_MODEL_MAX_TOKENS, MODELS_DIR, PINNED_MODEL_NAME,
};
use crate::error::{Result, VaultError};
use crate::retention::path_matches;
use crate::search::secret_excluded;
use crate::search_index::{content_identity_for, index_dir, ContentIdentity};
use crate::text_extract::{self, ExtractedTextIndex};
use crate::vault::{parse_manifest_at, Vault};

/// File name of the semantic vector index inside the search-index dir.
pub const SEMANTIC_INDEX_FILE: &str = "semantic.json";
/// Kind marker for the semantic vector index.
pub const SEMANTIC_INDEX_KIND: &str = "limnium-semantic-index";
/// Version of the semantic vector index format.
pub const SEMANTIC_INDEX_VERSION: u32 = 1;
/// Default cosine-similarity threshold for semantic hits.
pub const DEFAULT_SEMANTIC_THRESHOLD: f32 = 0.25;
/// Default per-document text cap embedded during a build (64 KiB).
pub const DEFAULT_SEMANTIC_MAX_DOC_BYTES: u64 = 64 * 1024;
/// Default total payload read budget for one semantic build (512 MiB).
pub const DEFAULT_SEMANTIC_BUILD_BUDGET_BYTES: u64 = 512 * 1024 * 1024;

/// Model identity recorded in the semantic index (must match the
/// installed model at query time).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticModelRef {
    pub name: String,
    pub dim: usize,
    /// SHA-256 of `model.safetensors` for the model that built the index.
    pub weights_sha256: String,
}

/// One embedded content hash.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SemanticVectorRecord {
    /// SHA-256 hex of the payload (or extracted-text source payload).
    pub sha256: String,
    /// L2-normalized (or raw, for `normalize: false` models) embedding.
    pub vector: Vec<f32>,
}

/// Semantic vector index document (`<vault>/search-index/semantic.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SemanticIndexFile {
    pub kind: String,
    pub version: u32,
    pub model: SemanticModelRef,
    /// Token cap used when embedding (must match at query time).
    #[serde(default = "default_max_tokens")]
    pub max_tokens: usize,
    /// Records keyed by manifest content-identity key.
    #[serde(default)]
    pub records: BTreeMap<String, SemanticVectorRecord>,
}

const fn default_max_tokens() -> usize {
    DEFAULT_MODEL_MAX_TOKENS
}

/// State of the semantic index on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticIndexState {
    /// No semantic index exists yet (semantic indexing is opt-in).
    Missing,
    /// Index is readable and compatible.
    Present,
    /// Index cannot be read or parsed.
    Unreadable,
    /// Index carries an unsupported kind or version.
    Incompatible,
}

/// Status report for the semantic index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticStatus {
    pub state: SemanticIndexState,
    pub path: String,
    pub records: usize,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<SemanticModelRef>,
    pub model_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

/// Report returned by clearing the semantic index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticClearReport {
    pub cleared: bool,
    pub path: String,
}

/// Where a semantic build gets its model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SemanticModelSource {
    /// The pinned default model installed by `limnium index semantic fetch`.
    Pinned,
    /// A local model directory installed into `<vault>/models/<name>/`.
    Local { path: String },
}

/// Options for [`build_semantic_index`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SemanticBuildOptions {
    /// Snapshot source path prefixes or globs to index (empty = all sources).
    pub sources: Vec<String>,
    /// Include paths matching [`crate::search::DEFAULT_CONTENT_EXCLUDES`].
    pub include_secrets: bool,
    /// Per-document payload/text bound in bytes.
    pub max_doc_bytes: u64,
    /// Total payload read budget for one build in bytes.
    pub budget_bytes: u64,
    /// Maximum tokens pooled per document and query.
    pub max_tokens: usize,
    /// Ignore existing vectors and rebuild the whole index.
    pub rebuild: bool,
}

impl Default for SemanticBuildOptions {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            include_secrets: false,
            max_doc_bytes: DEFAULT_SEMANTIC_MAX_DOC_BYTES,
            budget_bytes: DEFAULT_SEMANTIC_BUILD_BUDGET_BYTES,
            max_tokens: DEFAULT_MODEL_MAX_TOKENS,
            rebuild: false,
        }
    }
}

/// Report returned by [`build_semantic_index`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticBuildReport {
    pub model: SemanticModelRef,
    pub model_origin: ModelOrigin,
    pub model_dir: String,
    /// Unique non-secret file contents selected for embedding.
    pub files_seen: usize,
    /// Contents embedded in this run.
    pub files_embedded: usize,
    /// Contents reused from the existing index.
    pub files_cached: usize,
    /// Contents skipped because no text (or only unknown tokens) was produced.
    pub files_skipped_empty: usize,
    /// Paths skipped by the default secret exclusions.
    pub files_skipped_secret: usize,
    /// Contents larger than `max_doc_bytes` without an extracted record.
    pub files_skipped_oversize: usize,
    /// Contents skipped because the byte budget was exhausted.
    pub files_skipped_budget: usize,
    /// Contents skipped because they are binary/not UTF-8 text.
    pub files_unsupported: usize,
    /// Records in the index after the run.
    pub records_total: usize,
    pub bytes_read: u64,
    pub budget_bytes: u64,
    pub rebuilt: bool,
}

/// Path of the semantic vector index for `vault`.
#[must_use]
pub fn semantic_index_path(vault: &Vault) -> PathBuf {
    index_dir(vault).join(SEMANTIC_INDEX_FILE)
}

/// Directory of the pinned default model in `vault`.
#[must_use]
pub fn pinned_model_dir(vault: &Vault) -> PathBuf {
    model_dir(vault, PINNED_MODEL_NAME)
}

/// Directory of the named model in `vault`.
#[must_use]
pub fn model_dir(vault: &Vault, name: &str) -> PathBuf {
    embedding::model_dir(vault, name)
}

fn models_root(vault: &Vault) -> PathBuf {
    vault.dir().join(MODELS_DIR)
}

fn validate_build_options(options: &SemanticBuildOptions) -> Result<()> {
    if options.max_doc_bytes == 0 {
        return Err(VaultError::InvalidSearch(
            "semantic max document bytes must be at least 1".to_string(),
        ));
    }
    if options.budget_bytes == 0 {
        return Err(VaultError::InvalidSearch(
            "semantic budget must be at least 1 byte".to_string(),
        ));
    }
    if options.max_tokens == 0 {
        return Err(VaultError::InvalidSearch(
            "semantic max tokens must be at least 1".to_string(),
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

fn load_index_file(vault: &Vault) -> Result<Option<SemanticIndexFile>> {
    let path = semantic_index_path(vault);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(VaultError::Corrupt(format!(
                "semantic index {} is unreadable: {error}",
                path.display()
            )));
        }
    };
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| VaultError::Corrupt(format!("semantic index is malformed: {error}")))?;
    if value.get("kind").and_then(serde_json::Value::as_str) != Some(SEMANTIC_INDEX_KIND)
        || value.get("version").and_then(serde_json::Value::as_u64)
            != Some(u64::from(SEMANTIC_INDEX_VERSION))
    {
        return Err(VaultError::Corrupt(
            "semantic index has an unsupported kind or version (rebuild with `limnium index semantic build --rebuild`)"
                .to_string(),
        ));
    }
    let index: SemanticIndexFile = serde_json::from_value(value)
        .map_err(|error| VaultError::Corrupt(format!("semantic index is malformed: {error}")))?;
    Ok(Some(index))
}

fn write_index_file(vault: &Vault, index: &SemanticIndexFile) -> Result<()> {
    let dir = index_dir(vault);
    fs::create_dir_all(&dir)?;
    let bytes = serde_json::to_vec(index)
        .map_err(|error| VaultError::Corrupt(format!("semantic index encode: {error}")))?;
    crate::vault::atomic_write(&dir.join(SEMANTIC_INDEX_FILE), &bytes)
}

/// Fetch (download once, SHA-256 pinned) the default semantic model into
/// `<vault>/models/potion-base-2M/`. An existing verified install makes
/// this a no-op without network access.
///
/// # Errors
///
/// Network/TLS errors, SHA-256 or byte-length mismatches (the
/// mismatched file is never written), or filesystem errors.
pub fn fetch_pinned_semantic_model(vault: &Vault) -> Result<InstalledModel> {
    let dir = pinned_model_dir(vault);
    embedding::fetch_pinned_model(&dir)
}

/// Install a local semantic model directory into `<vault>/models/<name>/`
/// (validating it and recording SHA-256 digests).
///
/// # Errors
///
/// Missing/malformed model files, an invalid model name, or write
/// errors.
pub fn install_local_semantic_model(
    vault: &Vault,
    source: &Path,
) -> Result<(EmbeddingModel, InstalledModel)> {
    embedding::install_local_model(source, &models_root(vault))
}

fn load_installed_for_ref(
    vault: &Vault,
    model_ref: &SemanticModelRef,
) -> Result<(EmbeddingModel, InstalledModel)> {
    let dir = model_dir(vault, &model_ref.name);
    let (model, installed) = embedding::load_installed_model(&dir).map_err(|error| {
        VaultError::InvalidInput(format!(
            "semantic model `{}` is not installed or failed verification ({error}); run `limnium index semantic fetch` or rebuild with `--model <dir>`",
            model_ref.name
        ))
    })?;
    let weights = installed.weights_sha256().unwrap_or_default();
    if weights != model_ref.weights_sha256 || model.dim != model_ref.dim {
        return Err(VaultError::InvalidInput(format!(
            "semantic model `{}` does not match the built index (rebuild with `limnium index semantic build --rebuild`)",
            model_ref.name
        )));
    }
    Ok((model, installed))
}

fn resolve_build_model(
    vault: &Vault,
    source: &SemanticModelSource,
) -> Result<(EmbeddingModel, InstalledModel)> {
    match source {
        SemanticModelSource::Pinned => {
            let dir = pinned_model_dir(vault);
            embedding::load_installed_model(&dir).map_err(|error| {
                VaultError::InvalidInput(format!(
                    "pinned semantic model `{PINNED_MODEL_NAME}` is not installed ({error}); run `limnium index semantic fetch`"
                ))
            })
        }
        SemanticModelSource::Local { path } => {
            let (model, installed) = install_local_semantic_model(vault, Path::new(path))?;
            Ok((model, installed))
        }
    }
}

/// Inspect the semantic index without modifying anything.
#[must_use]
pub fn semantic_status(vault: &Vault) -> SemanticStatus {
    let path = semantic_index_path(vault);
    let mut status = SemanticStatus {
        state: SemanticIndexState::Missing,
        path: path.to_string_lossy().to_string(),
        records: 0,
        bytes: 0,
        model: None,
        model_installed: false,
        model_dir: None,
        notice: None,
    };
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            status.notice = Some(
                "no semantic index (semantic indexing is opt-in: run `limnium index semantic build`)"
                    .to_string(),
            );
            return status;
        }
        Err(error) => {
            status.state = SemanticIndexState::Unreadable;
            status.notice = Some(format!("cannot read semantic index: {error}"));
            return status;
        }
    };
    status.bytes = bytes.len() as u64;
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        status.state = SemanticIndexState::Unreadable;
        status.notice = Some("semantic index is not valid JSON".to_string());
        return status;
    };
    if value.get("kind").and_then(serde_json::Value::as_str) != Some(SEMANTIC_INDEX_KIND)
        || value.get("version").and_then(serde_json::Value::as_u64)
            != Some(u64::from(SEMANTIC_INDEX_VERSION))
    {
        status.state = SemanticIndexState::Incompatible;
        status.notice = Some("semantic index has an unsupported kind or version".to_string());
        return status;
    }
    match serde_json::from_value::<SemanticIndexFile>(value) {
        Ok(index) => {
            status.state = SemanticIndexState::Present;
            status.records = index.records.len();
            let dir = model_dir(vault, &index.model.name);
            status.model_installed =
                embedding::verify_installed_model(&dir).is_ok_and(|installed| {
                    installed.weights_sha256() == Some(index.model.weights_sha256.as_str())
                });
            status.model_dir = Some(dir.to_string_lossy().to_string());
            status.model = Some(index.model);
        }
        Err(error) => {
            status.state = SemanticIndexState::Unreadable;
            status.notice = Some(format!("semantic index is malformed: {error}"));
        }
    }
    status
}

/// Remove the semantic vector index file; returns `cleared: false` when
/// it does not exist.
///
/// # Errors
///
/// Filesystem errors removing the index file.
pub fn clear_semantic_index(vault: &Vault) -> Result<SemanticClearReport> {
    let path = semantic_index_path(vault);
    let cleared = match fs::remove_file(&path) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    Ok(SemanticClearReport {
        cleared,
        path: path.to_string_lossy().to_string(),
    })
}

struct Candidate {
    content_key: String,
    size: u64,
    inode: Inode,
    secret: bool,
}

fn source_selected(sources: &[String], source: &str) -> bool {
    sources.is_empty() || sources.iter().any(|pattern| path_matches(pattern, source))
}

fn truncate_text(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Build or update the semantic vector index from the vault.
///
/// Scans the selected snapshot sources in ascending snapshot sequence
/// and path order, embeds each unique content once with `source`'s
/// model, and writes `<vault>/search-index/semantic.json`. Extracted
/// OCR/PDF text is used when present; otherwise UTF-8 text payloads are
/// embedded. Incremental by default (content hashes already indexed are
/// reused); `rebuild: true` rebuilds the whole index from the vault.
///
/// # Errors
///
/// [`VaultError::InvalidSearch`] for invalid options, missing/invalid
/// model, a corrupt existing index without `rebuild` (or built with a
/// different model), encrypted vaults without an unlocked identity,
/// manifest errors, and index write errors.
#[allow(clippy::too_many_lines)] // one linear scan + per-file embedding loop
pub fn build_semantic_index(
    vault: &mut Vault,
    options: &SemanticBuildOptions,
    source: &SemanticModelSource,
) -> Result<SemanticBuildReport> {
    validate_build_options(options)?;
    vault.require_key_for_encrypted("build the semantic index")?;
    let (model, installed) = resolve_build_model(vault, source)?;
    let model = model.with_max_tokens(options.max_tokens);
    let weights_sha256 = installed.weights_sha256().unwrap_or_default().to_string();
    let model_ref = SemanticModelRef {
        name: model.name.clone(),
        dim: model.dim,
        weights_sha256,
    };
    let model_dir_display = model_dir(vault, &model_ref.name)
        .to_string_lossy()
        .to_string();

    let (mut records, mut changed) = if options.rebuild {
        (BTreeMap::new(), true)
    } else {
        match load_index_file(vault)? {
            Some(index) => {
                if index.model != model_ref || index.max_tokens != options.max_tokens {
                    return Err(VaultError::InvalidInput(format!(
                        "semantic index was built with model `{}` (dim {}, max_tokens {}), not `{}` (dim {}, max_tokens {}); rebuild with `limnium index semantic build --rebuild`",
                        index.model.name,
                        index.model.dim,
                        index.max_tokens,
                        model_ref.name,
                        model_ref.dim,
                        options.max_tokens
                    )));
                }
                (index.records, false)
            }
            None => (BTreeMap::new(), true),
        }
    };
    let extracted: ExtractedTextIndex = text_extract::load_extracted_index_for_query(vault);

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
                    "inode {} missing from metadata (semantic index build, snapshot #{})",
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
            candidates.push(Candidate {
                content_key,
                size: entry.size,
                inode: inode.clone(),
                secret: !options.include_secrets && secret_excluded(&display),
            });
        }
    }

    let mut report = SemanticBuildReport {
        model: model_ref.clone(),
        model_origin: installed.origin.clone(),
        model_dir: model_dir_display,
        files_seen: 0,
        files_embedded: 0,
        files_cached: 0,
        files_skipped_empty: 0,
        files_skipped_secret: 0,
        files_skipped_oversize: 0,
        files_skipped_budget: 0,
        files_unsupported: 0,
        records_total: 0,
        bytes_read: 0,
        budget_bytes: options.budget_bytes,
        rebuilt: options.rebuild,
    };
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut seen_secret: BTreeSet<String> = BTreeSet::new();
    let mut remaining = options.budget_bytes;
    let max_doc = usize::try_from(options.max_doc_bytes).unwrap_or(usize::MAX);
    vault.with_slab_source(|source| -> Result<()> {
        for candidate in &candidates {
            if candidate.secret {
                if seen_secret.insert(candidate.content_key.clone()) {
                    report.files_skipped_secret += 1;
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
            let (text, sha256) =
                if let Some(record) = extracted.record_for_key(&candidate.content_key) {
                    (record.text.clone(), record.sha256.clone())
                } else {
                    if candidate.size > options.max_doc_bytes {
                        report.files_skipped_oversize += 1;
                        continue;
                    }
                    if candidate.size > remaining {
                        report.files_skipped_budget += 1;
                        continue;
                    }
                    let limit = candidate.size.min(options.max_doc_bytes);
                    let bytes = crate::search::read_inode_prefix(&candidate.inode, source, limit)
                        .map_err(|error| match error {
                        VaultError::Corrupt(message) => {
                            VaultError::Corrupt(format!("semantic index build: {message}"))
                        }
                        other => other,
                    })?;
                    remaining = remaining.saturating_sub(bytes.len() as u64);
                    report.bytes_read += bytes.len() as u64;
                    let Ok(text) = std::str::from_utf8(&bytes) else {
                        report.files_unsupported += 1;
                        continue;
                    };
                    if text.contains('\0') {
                        report.files_unsupported += 1;
                        continue;
                    }
                    (text.to_string(), sha256_hex(&bytes))
                };
            let capped = truncate_text(&text, max_doc);
            let vector = model.embed(capped);
            if vector.iter().all(|value| value.abs() <= f32::EPSILON) {
                report.files_skipped_empty += 1;
                continue;
            }
            records.insert(
                candidate.content_key.clone(),
                SemanticVectorRecord { sha256, vector },
            );
            changed = true;
            report.files_embedded += 1;
        }
        Ok(())
    })?;

    let rebuilt = SemanticIndexFile {
        kind: SEMANTIC_INDEX_KIND.to_string(),
        version: SEMANTIC_INDEX_VERSION,
        model: model_ref,
        max_tokens: options.max_tokens,
        records,
    };
    report.records_total = rebuilt.records.len();
    if changed {
        write_index_file(vault, &rebuilt)?;
    }
    Ok(report)
}

/// A loaded semantic index plus the installed model, ready to score
/// query similarity against content identities.
pub struct SemanticQueryEngine {
    model_name: String,
    query_vector: Vec<f32>,
    index: SemanticIndexFile,
}

impl SemanticQueryEngine {
    /// Load the semantic index and the installed model it was built
    /// with, and embed `query`.
    ///
    /// # Errors
    ///
    /// [`VaultError::InvalidSearch`] when the semantic index is missing
    /// or unreadable, the model is not installed or does not match the
    /// index, or the model is malformed.
    pub fn load(vault: &Vault, query: &str) -> Result<Self> {
        let index = load_index_file(vault)?.ok_or_else(|| {
            VaultError::InvalidSearch(
                "semantic index is missing; run `limnium index semantic build` first".to_string(),
            )
        })?;
        if index.records.is_empty() {
            return Err(VaultError::InvalidSearch(
                "semantic index is empty; run `limnium index semantic build` first".to_string(),
            ));
        }
        let (model, _installed) = load_installed_for_ref(vault, &index.model)
            .map_err(|error| VaultError::InvalidSearch(error.to_string()))?;
        let model = model.with_max_tokens(index.max_tokens);
        if model.dim != index.model.dim {
            return Err(VaultError::InvalidSearch(format!(
                "semantic model dimension {} does not match the index ({})",
                model.dim, index.model.dim
            )));
        }
        let query_vector = model.embed(query);
        Ok(Self {
            model_name: index.model.name.clone(),
            query_vector,
            index,
        })
    }

    /// Name of the model that built the loaded index.
    #[must_use]
    pub fn model_name(&self) -> &str {
        &self.model_name
    }

    /// Cosine similarity between the query embedding and the stored
    /// vector for `identity`, when present.
    #[must_use]
    pub fn similarity(&self, identity: &ContentIdentity) -> Option<f32> {
        let key = identity.key()?;
        let record = self.index.records.get(&key)?;
        if record.vector.len() != self.query_vector.len() {
            return None;
        }
        Some(cosine_similarity(&self.query_vector, &record.vector))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn truncate_text_respects_char_boundaries() {
        assert_eq!(truncate_text("hello", 10), "hello");
        assert_eq!(truncate_text("ééé", 4), "éé");
        assert_eq!(truncate_text("ééé", 0), "");
    }

    #[test]
    fn semantic_status_reports_missing_index() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-semantic-status-{}-missing",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let vault = Vault::open(&dir).expect("open vault");
        let status = semantic_status(&vault);
        assert_eq!(status.state, SemanticIndexState::Missing);
        assert_eq!(status.records, 0);
        assert!(status.notice.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn semantic_status_rejects_incompatible_markers() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-semantic-status-{}-incompat",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let vault = Vault::open(&dir).expect("open vault");
        fs::create_dir_all(index_dir(&vault)).expect("index dir");
        let body = serde_json::to_vec(&json!({"kind": "nope", "version": 99})).expect("json");
        fs::write(semantic_index_path(&vault), body).expect("write");
        let status = semantic_status(&vault);
        assert_eq!(status.state, SemanticIndexState::Incompatible);
        let _ = fs::remove_dir_all(&dir);
    }
}
