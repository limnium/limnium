//! Pure-Rust static-embedding model for opt-in on-device semantic
//! search (#212).
//!
//! Semantic search embeds the query and candidate document text with a
//! small static word-embedding model downloaded once (SHA-256 pinned)
//! into `<vault>/models/<name>/`. Inference is pure Rust and runs on
//! the local CPU: [`BertWordPiece`] tokenizes with the model's
//! `tokenizer.json`, [`EmbeddingModel::embed`] mean-pools the token
//! vectors from `model.safetensors`, and L2-normalizes the result.
//! Nothing is sent off device and no subprocess is spawned.
//!
//! ## Model format
//!
//! Supported models are `Model2Vec`-style static embedding tables:
//!
//! * `config.json` — `hidden_dim`/`dim` and `normalize` (default true);
//! * `tokenizer.json` — a Hugging Face `WordPiece` tokenizer with a
//!   `BertNormalizer` and `BertPreTokenizer`;
//! * `model.safetensors` — one `F32` tensor (`embeddings`, `0`, or
//!   `embedding.weight`) shaped `[vocab, dim]`.
//!
//! The default model is `minishlab/potion-base-2M` (MIT, 64-dim,
//! 29,528-token vocabulary, ~8 MB across the three files). Its
//! contents are pinned by SHA-256 and revision in [`pinned_model`]; a
//! download that does not match a pin is refused.
//!
//! Every installed model directory carries `limnium-model.json`, an
//! integrity record naming the origin and the SHA-256 of each file.
//! Loading an installed model re-hashes the files and fails closed on
//! any mismatch, so a model edited after installation is never used.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::char::is_combining_mark;
use unicode_normalization::UnicodeNormalization;

use crate::error::{Result, VaultError};
use crate::http::HttpClient;

/// Model config file name inside a model directory.
pub const MODEL_CONFIG_FILE: &str = "config.json";
/// Tokenizer file name inside a model directory.
pub const MODEL_TOKENIZER_FILE: &str = "tokenizer.json";
/// Weights file name inside a model directory.
pub const MODEL_WEIGHTS_FILE: &str = "model.safetensors";
/// Integrity record written when a model is installed or fetched.
pub const MODEL_LOCK_FILE: &str = "limnium-model.json";
/// Subdirectory of the vault that holds installed embedding models.
pub const MODELS_DIR: &str = "models";
/// Default token cap applied to one document/query before pooling.
pub const DEFAULT_MODEL_MAX_TOKENS: usize = 512;
/// Upper bound on a model's embedding dimension (guards allocations).
const MAX_EMBEDDING_DIM: usize = 4096;
/// Upper bound on total weight floats decoded from a model.
const MAX_WEIGHT_FLOATS: usize = 64 * 1024 * 1024;
/// Maximum HTTP redirects followed while fetching model files.
const MAX_REDIRECTS: usize = 8;
/// Model download read timeout.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);

/// Kind marker for [`InstalledModel`] integrity records.
pub const MODEL_LOCK_KIND: &str = "limnium-embedding-model";
/// Version of the [`InstalledModel`] integrity record format.
pub const MODEL_LOCK_VERSION: u32 = 1;

/// Name of the pinned default semantic model.
pub const PINNED_MODEL_NAME: &str = "potion-base-2M";
/// Hugging Face revision (commit) the default model files are pinned to.
pub const PINNED_MODEL_REVISION: &str = "389b9f64be5aa4ae7a6bc6fe95ef20ce485ae5da";
/// Embedding dimension of the pinned default model.
pub const PINNED_MODEL_DIM: usize = 64;
/// License of the pinned default model (`minishlab/potion-base-2M`).
pub const PINNED_MODEL_LICENSE: &str = "MIT";

/// One pinned model file: name, absolute URL, byte length, SHA-256 hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedModelFile {
    pub name: String,
    pub url: String,
    pub sha256: String,
    pub bytes: u64,
}

/// The pinned default semantic model descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedModel {
    pub name: String,
    pub dim: usize,
    pub license: String,
    pub revision: String,
    pub normalize: bool,
    pub max_tokens: usize,
    pub files: Vec<PinnedModelFile>,
}

/// Descriptor for the default model (`minishlab/potion-base-2M`).
///
/// The three SHA-256 digests and byte lengths pin the exact files at
/// revision [`PINNED_MODEL_REVISION`]; [`fetch_pinned_model`] rejects
/// any download whose bytes do not match.
#[must_use]
pub fn pinned_model() -> PinnedModel {
    let base = format!(
        "https://huggingface.co/minishlab/{PINNED_MODEL_NAME}/resolve/{PINNED_MODEL_REVISION}"
    );
    PinnedModel {
        name: PINNED_MODEL_NAME.to_string(),
        dim: PINNED_MODEL_DIM,
        license: PINNED_MODEL_LICENSE.to_string(),
        revision: PINNED_MODEL_REVISION.to_string(),
        normalize: true,
        max_tokens: DEFAULT_MODEL_MAX_TOKENS,
        files: vec![
            PinnedModelFile {
                name: MODEL_CONFIG_FILE.to_string(),
                url: format!("{base}/{MODEL_CONFIG_FILE}"),
                sha256: "b2a89173391ca774c2d7323090a993a9a1553faa5b40eb37bb7cec6685fbea47"
                    .to_string(),
                bytes: 200,
            },
            PinnedModelFile {
                name: MODEL_TOKENIZER_FILE.to_string(),
                url: format!("{base}/{MODEL_TOKENIZER_FILE}"),
                sha256: "e67e803f624fb4d67dea1c730d06e1067e1b14d830e2c2202569e3ef0f70bb50"
                    .to_string(),
                bytes: 683_666,
            },
            PinnedModelFile {
                name: MODEL_WEIGHTS_FILE.to_string(),
                url: format!("{base}/{MODEL_WEIGHTS_FILE}"),
                sha256: "f95ffde02ad06f63ae38eb9d400038cd5ccaf8411ec3cb650c6025113f96cbb8"
                    .to_string(),
                bytes: 7_559_256,
            },
        ],
    }
}

/// Origin of an installed model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ModelOrigin {
    /// Downloaded from the pinned upstream revision (SHA-256 verified).
    Pinned { revision: String },
    /// Installed from a user-supplied local model directory.
    Local,
}

/// SHA-256 and byte length of one installed model file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelFileDigest {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

/// Integrity record stored in `<model-dir>/limnium-model.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledModel {
    pub kind: String,
    pub version: u32,
    pub name: String,
    pub dim: usize,
    pub normalize: bool,
    pub max_tokens: usize,
    pub origin: ModelOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    pub files: Vec<ModelFileDigest>,
}

impl InstalledModel {
    /// Digest of `model.safetensors` recorded in this install record.
    #[must_use]
    pub fn weights_sha256(&self) -> Option<&str> {
        self.files
            .iter()
            .find(|file| file.name == MODEL_WEIGHTS_FILE)
            .map(|file| file.sha256.as_str())
    }
}

/// SHA-256 hex digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    crate::vault::hex(&digest)
}

/// Validate a model directory name (single safe path component).
fn validate_model_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if valid {
        Ok(())
    } else {
        Err(VaultError::InvalidInput(format!(
            "invalid embedding model name `{name}`"
        )))
    }
}

/// Directory of `name` under `<vault>/models/`.
#[must_use]
pub fn model_dir(vault: &crate::vault::Vault, name: &str) -> PathBuf {
    vault.dir().join(MODELS_DIR).join(name)
}

/// Parsed model files held in memory.
struct ModelBytes {
    config: Vec<u8>,
    tokenizer: Vec<u8>,
    weights: Vec<u8>,
}

impl ModelBytes {
    fn read(dir: &Path) -> Result<Self> {
        let read = |name: &str| -> Result<Vec<u8>> {
            let path = dir.join(name);
            fs::read(&path).map_err(|error| {
                VaultError::InvalidInput(format!(
                    "embedding model file {} is unreadable: {error}",
                    path.display()
                ))
            })
        };
        Ok(Self {
            config: read(MODEL_CONFIG_FILE)?,
            tokenizer: read(MODEL_TOKENIZER_FILE)?,
            weights: read(MODEL_WEIGHTS_FILE)?,
        })
    }

    fn digests(&self) -> Vec<ModelFileDigest> {
        [
            (MODEL_CONFIG_FILE, self.config.as_slice()),
            (MODEL_TOKENIZER_FILE, self.tokenizer.as_slice()),
            (MODEL_WEIGHTS_FILE, self.weights.as_slice()),
        ]
        .into_iter()
        .map(|(name, bytes)| ModelFileDigest {
            name: name.to_string(),
            sha256: sha256_hex(bytes),
            bytes: bytes.len() as u64,
        })
        .collect()
    }

    fn files(&self) -> [(&'static str, &[u8]); 3] {
        [
            (MODEL_CONFIG_FILE, &self.config),
            (MODEL_TOKENIZER_FILE, &self.tokenizer),
            (MODEL_WEIGHTS_FILE, &self.weights),
        ]
    }
}

#[derive(Deserialize)]
struct ModelConfigFile {
    #[serde(default)]
    hidden_dim: Option<usize>,
    #[serde(default)]
    dim: Option<usize>,
    #[serde(default)]
    normalize: Option<bool>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct TokenizerFile {
    model: WordPieceFile,
    #[serde(default)]
    normalizer: Option<NormalizerFile>,
}

#[derive(Deserialize)]
struct WordPieceFile {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    unk_token: Option<String>,
    #[serde(default)]
    continuing_subword_prefix: Option<String>,
    #[serde(default)]
    max_input_chars_per_word: Option<usize>,
    vocab: BTreeMap<String, u32>,
}

#[derive(Deserialize)]
struct NormalizerFile {
    #[serde(default)]
    clean_text: Option<bool>,
    #[serde(default)]
    handle_chinese_chars: Option<bool>,
    #[serde(default)]
    strip_accents: Option<bool>,
    #[serde(default)]
    lowercase: Option<bool>,
}

#[derive(Deserialize)]
struct TensorInfo {
    dtype: String,
    shape: Vec<usize>,
    data_offsets: [usize; 2],
}

/// `WordPiece` tokenizer with the BERT normalization/pre-tokenization
/// pipeline used by `Model2Vec` static-embedding models.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // four independent BERT normalizer switches
struct BertWordPiece {
    vocab: BTreeMap<String, u32>,
    unk_id: u32,
    continuing_prefix: String,
    max_input_chars_per_word: usize,
    clean_text: bool,
    handle_chinese_chars: bool,
    lowercase: bool,
    strip_accents: bool,
}

impl BertWordPiece {
    fn from_json(bytes: &[u8]) -> Result<Self> {
        let file: TokenizerFile = serde_json::from_slice(bytes).map_err(|error| {
            VaultError::InvalidInput(format!("embedding tokenizer.json is malformed: {error}"))
        })?;
        if file.model.kind != "WordPiece" {
            return Err(VaultError::InvalidInput(format!(
                "unsupported embedding tokenizer model `{}` (expected WordPiece)",
                file.model.kind
            )));
        }
        if file.model.vocab.is_empty() {
            return Err(VaultError::InvalidInput(
                "embedding tokenizer vocabulary is empty".to_string(),
            ));
        }
        let unk_id = match file.model.unk_token.as_deref() {
            Some(token) => *file.model.vocab.get(token).ok_or_else(|| {
                VaultError::InvalidInput(format!(
                    "embedding tokenizer unk_token `{token}` is not in the vocabulary"
                ))
            })?,
            None => 0,
        };
        let normalizer = file.normalizer.as_ref();
        let lowercase = normalizer.and_then(|n| n.lowercase).unwrap_or(false);
        let strip_accents = normalizer
            .and_then(|n| n.strip_accents)
            .unwrap_or(lowercase);
        Ok(Self {
            vocab: file.model.vocab,
            unk_id,
            continuing_prefix: file
                .model
                .continuing_subword_prefix
                .unwrap_or_else(|| "##".to_string()),
            max_input_chars_per_word: file.model.max_input_chars_per_word.unwrap_or(100),
            clean_text: normalizer.and_then(|n| n.clean_text).unwrap_or(true),
            handle_chinese_chars: normalizer
                .and_then(|n| n.handle_chinese_chars)
                .unwrap_or(true),
            lowercase,
            strip_accents,
        })
    }

    /// Normalize and pre-tokenize into words/punctuation/CJK tokens.
    fn pre_tokenize(&self, text: &str) -> Vec<String> {
        let mut cleaned = String::with_capacity(text.len());
        for ch in text.chars() {
            if self.clean_text {
                if ch == '\0' || ch == '\u{FFFD}' || is_control_char(ch) {
                    if ch == '\t' || ch == '\n' || ch == '\r' || ch.is_whitespace() {
                        cleaned.push(' ');
                    }
                    continue;
                }
                if ch.is_whitespace() {
                    cleaned.push(' ');
                    continue;
                }
            }
            if self.handle_chinese_chars && is_chinese_char(ch) {
                cleaned.push(' ');
                cleaned.push(ch);
                cleaned.push(' ');
                continue;
            }
            if self.lowercase {
                for lowered in ch.to_lowercase() {
                    cleaned.push(lowered);
                }
            } else {
                cleaned.push(ch);
            }
        }
        let cleaned: String = if self.strip_accents {
            cleaned.nfd().filter(|ch| !is_combining_mark(*ch)).collect()
        } else {
            cleaned
        };
        let mut tokens: Vec<String> = Vec::new();
        let mut current = String::new();
        for ch in cleaned.chars() {
            if ch.is_whitespace() {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            } else if is_chinese_char(ch) || is_bert_punctuation(ch) {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
                tokens.push(ch.to_string());
            } else {
                current.push(ch);
            }
        }
        if !current.is_empty() {
            tokens.push(current);
        }
        tokens
    }

    /// `WordPiece` token ids for `text` (no special tokens added).
    fn tokenize(&self, text: &str) -> Vec<u32> {
        let mut ids = Vec::new();
        for token in self.pre_tokenize(text) {
            self.wordpiece(&token, &mut ids);
        }
        ids
    }

    fn wordpiece(&self, token: &str, out: &mut Vec<u32>) {
        let chars: Vec<char> = token.chars().collect();
        if chars.len() > self.max_input_chars_per_word {
            out.push(self.unk_id);
            return;
        }
        let mut pieces: Vec<u32> = Vec::new();
        let mut start = 0;
        while start < chars.len() {
            let mut end = chars.len();
            let mut found = None;
            while start < end {
                let mut candidate = String::new();
                if start > 0 {
                    candidate.push_str(&self.continuing_prefix);
                }
                candidate.extend(&chars[start..end]);
                if let Some(&id) = self.vocab.get(&candidate) {
                    found = Some((id, end));
                    break;
                }
                end -= 1;
            }
            let Some((id, next)) = found else {
                out.push(self.unk_id);
                return;
            };
            pieces.push(id);
            start = next;
        }
        out.extend(pieces);
    }
}

fn is_control_char(ch: char) -> bool {
    // Cc controls plus the common Cf zero-width/format characters that
    // BERT's clean_text removes from scraped/scanned text.
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{FEFF}'
        )
}

fn is_chinese_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x4E00..=0x9FFF
            | 0x3400..=0x4DBF
            | 0x20000..=0x2A6DF
            | 0x2A700..=0x2B73F
            | 0x2B740..=0x2B81F
            | 0x2B820..=0x2CEAF
            | 0xF900..=0xFAFF
            | 0x2F800..=0x2FA1F
    )
}

fn is_bert_punctuation(ch: char) -> bool {
    if ch.is_ascii_punctuation() {
        return true;
    }
    matches!(
        ch as u32,
        0x00A1 | 0x00AB | 0x00B7 | 0x00BB | 0x00BF
            | 0x055A..=0x055F
            | 0x0589 | 0x058A
            | 0x05BE | 0x05C0 | 0x05C3 | 0x05C6
            | 0x0609..=0x060D
            | 0x061B | 0x061D..=0x061F
            | 0x2010..=0x2027
            | 0x2030..=0x205E
            | 0x2E00..=0x2E7F
            | 0x3001..=0x303F
            | 0xFE10..=0xFE1F
            | 0xFE30..=0xFE4F
            | 0xFF01..=0xFF0F
            | 0xFF1A..=0xFF20
            | 0xFF3B..=0xFF40
            | 0xFF5B..=0xFF65
    )
}

/// A loaded static embedding model ready for pure-Rust inference.
#[derive(Clone, Debug)]
pub struct EmbeddingModel {
    pub name: String,
    pub dim: usize,
    pub normalize: bool,
    pub max_tokens: usize,
    tokenizer: BertWordPiece,
    weights: Vec<f32>,
    vocab_rows: usize,
}

impl EmbeddingModel {
    fn parse(name: &str, max_tokens: usize, bytes: &ModelBytes) -> Result<Self> {
        let config: ModelConfigFile = serde_json::from_slice(&bytes.config).map_err(|error| {
            VaultError::InvalidInput(format!("embedding config.json is malformed: {error}"))
        })?;
        let tokenizer = BertWordPiece::from_json(&bytes.tokenizer)?;
        let (rows, dim, weights) = parse_safetensors_weights(&bytes.weights)?;
        if dim == 0 || dim > MAX_EMBEDDING_DIM {
            return Err(VaultError::InvalidInput(format!(
                "embedding model dimension {dim} is outside 1..={MAX_EMBEDDING_DIM}"
            )));
        }
        if let Some(declared) = config.hidden_dim.or(config.dim) {
            if declared != dim {
                return Err(VaultError::InvalidInput(format!(
                    "embedding config declares dimension {declared} but weights are {dim}-dimensional"
                )));
            }
        }
        if let Some(max_id) = tokenizer.vocab.values().copied().max() {
            if max_id as usize >= rows {
                return Err(VaultError::InvalidInput(format!(
                    "embedding tokenizer id {max_id} exceeds the {rows}-row weight table"
                )));
            }
        }
        if tokenizer.unk_id as usize >= rows {
            return Err(VaultError::InvalidInput(format!(
                "embedding unk token id {} exceeds the {rows}-row weight table",
                tokenizer.unk_id
            )));
        }
        let name = config
            .name
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map_or_else(|| name.to_string(), str::to_string);
        validate_model_name(&name)?;
        Ok(Self {
            name,
            dim,
            normalize: config.normalize.unwrap_or(true),
            max_tokens,
            tokenizer,
            weights,
            vocab_rows: rows,
        })
    }

    /// Configured model dimension.
    #[must_use]
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// Copy of this model with a different token cap.
    #[must_use]
    pub fn with_max_tokens(mut self, max_tokens: usize) -> Self {
        self.max_tokens = max_tokens;
        self
    }

    /// Token ids for `text` (before padding/special tokens; none added).
    #[must_use]
    pub fn tokenize(&self, text: &str) -> Vec<u32> {
        self.tokenizer.tokenize(text)
    }

    /// Embed `text`: mean-pool the first `min(self.max_tokens, ids)`
    /// non-unknown token vectors and L2-normalize when the model asks.
    /// An empty (or all-unknown) text yields a zero vector.
    #[must_use]
    pub fn embed(&self, text: &str) -> Vec<f32> {
        let ids = self.tokenize(text);
        let mut pooled = vec![0.0_f32; self.dim];
        let mut count = 0usize;
        for id in ids.iter().take(self.max_tokens) {
            let id = *id;
            if id == self.tokenizer.unk_id || id as usize >= self.vocab_rows {
                continue;
            }
            let start = id as usize * self.dim;
            let row = &self.weights[start..start + self.dim];
            for (sum, value) in pooled.iter_mut().zip(row) {
                *sum += *value;
            }
            count += 1;
        }
        if count == 0 {
            return pooled;
        }
        let scale = 1.0 / count as f32;
        for value in &mut pooled {
            *value *= scale;
        }
        if self.normalize {
            let norm = pooled.iter().map(|v| v * v).sum::<f32>().sqrt();
            if norm > f32::EPSILON {
                for value in &mut pooled {
                    *value /= norm;
                }
            }
        }
        pooled
    }
}

/// Cosine similarity of two vectors (zero when either is empty/zero or
/// dimensions differ). Normalized model vectors make this a dot product,
/// but the general form tolerates unnormalized custom models.
#[must_use]
#[allow(clippy::similar_names)]
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0_f32;
    let mut norm_a = 0.0_f32;
    let mut norm_b = 0.0_f32;
    for (x, y) in a.iter().zip(b) {
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom > f32::EPSILON {
        dot / denom
    } else {
        0.0
    }
}

fn parse_safetensors_weights(bytes: &[u8]) -> Result<(usize, usize, Vec<f32>)> {
    if bytes.len() < 8 {
        return Err(VaultError::InvalidInput(
            "model.safetensors is truncated".to_string(),
        ));
    }
    let header_len = u64::from_le_bytes(
        bytes[..8]
            .try_into()
            .map_err(|_| VaultError::InvalidInput("bad safetensors header".to_string()))?,
    );
    let header_len = usize::try_from(header_len)
        .map_err(|_| VaultError::InvalidInput("bad safetensors header".to_string()))?;
    let data_start = header_len
        .checked_add(8)
        .filter(|start| *start <= bytes.len() && header_len <= 64 * 1024 * 1024)
        .ok_or_else(|| {
            VaultError::InvalidInput("model.safetensors header is invalid".to_string())
        })?;
    let mut header: BTreeMap<String, serde_json::Value> =
        serde_json::from_slice(&bytes[8..data_start]).map_err(|error| {
            VaultError::InvalidInput(format!("model.safetensors header is malformed: {error}"))
        })?;
    header.remove("__metadata__");
    let raw_key = ["embeddings", "0", "embedding.weight"]
        .into_iter()
        .find(|key| header.contains_key(*key))
        .ok_or_else(|| {
            VaultError::InvalidInput(
                "model.safetensors has no embeddings/0/embedding.weight tensor".to_string(),
            )
        })?;
    let tensor: TensorInfo = serde_json::from_value(
        header
            .remove(raw_key)
            .ok_or_else(|| VaultError::InvalidInput("missing tensor".to_string()))?,
    )
    .map_err(|error| {
        VaultError::InvalidInput(format!(
            "model.safetensors tensor info is malformed: {error}"
        ))
    })?;
    if tensor.dtype != "F32" {
        return Err(VaultError::InvalidInput(format!(
            "unsupported model tensor dtype `{}` (expected F32)",
            tensor.dtype
        )));
    }
    if tensor.shape.len() != 2 {
        return Err(VaultError::InvalidInput(format!(
            "embedding tensor must be 2-D, got shape {:?}",
            tensor.shape
        )));
    }
    let (rows, dim) = (tensor.shape[0], tensor.shape[1]);
    let floats = rows
        .checked_mul(dim)
        .ok_or_else(|| VaultError::InvalidInput("embedding tensor shape overflows".to_string()))?;
    if floats == 0 || floats > MAX_WEIGHT_FLOATS {
        return Err(VaultError::InvalidInput(format!(
            "embedding tensor has {floats} values (limit {MAX_WEIGHT_FLOATS})"
        )));
    }
    let data = &bytes[data_start..];
    let [start, end] = tensor.data_offsets;
    let expected = floats
        .checked_mul(4)
        .ok_or_else(|| VaultError::InvalidInput("embedding tensor size overflows".to_string()))?;
    if end < start || end - start != expected || end > data.len() {
        return Err(VaultError::InvalidInput(format!(
            "embedding tensor byte range {start}..{end} does not match {floats} f32 values ({} data bytes)",
            data.len()
        )));
    }
    let mut weights = Vec::with_capacity(floats);
    for chunk in data[start..end].as_chunks::<4>().0 {
        weights.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    Ok((rows, dim, weights))
}

/// Read and verify an installed model directory, returning its
/// integrity record and the loaded model.
///
/// # Errors
///
/// Missing/unreadable files, a missing integrity record, a SHA-256
/// mismatch for any model file, or a malformed model.
pub fn load_installed_model(dir: &Path) -> Result<(EmbeddingModel, InstalledModel)> {
    let bytes = ModelBytes::read(dir)?;
    let record = read_and_verify_record(dir, &bytes)?;
    let model = EmbeddingModel::parse(&record.name, record.max_tokens, &bytes)?;
    if model.dim != record.dim {
        return Err(VaultError::InvalidInput(format!(
            "embedding model dimension {} does not match its install record ({})",
            model.dim, record.dim
        )));
    }
    if model.normalize != record.normalize {
        return Err(VaultError::InvalidInput(
            "embedding model normalization flag does not match its install record".to_string(),
        ));
    }
    Ok((model, record))
}

/// Read and verify the integrity record of an installed model directory
/// without parsing the model.
///
/// # Errors
///
/// Missing/unreadable files or record, or any SHA-256/length mismatch.
pub fn verify_installed_model(dir: &Path) -> Result<InstalledModel> {
    let bytes = ModelBytes::read(dir)?;
    read_and_verify_record(dir, &bytes)
}

fn read_and_verify_record(dir: &Path, bytes: &ModelBytes) -> Result<InstalledModel> {
    let lock_path = dir.join(MODEL_LOCK_FILE);
    let lock_bytes = fs::read(&lock_path).map_err(|error| {
        VaultError::InvalidInput(format!(
            "embedding model integrity record {} is unreadable: {error}",
            lock_path.display()
        ))
    })?;
    let record: InstalledModel = serde_json::from_slice(&lock_bytes).map_err(|error| {
        VaultError::InvalidInput(format!(
            "embedding model integrity record is malformed: {error}"
        ))
    })?;
    if record.kind != MODEL_LOCK_KIND || record.version != MODEL_LOCK_VERSION {
        return Err(VaultError::InvalidInput(format!(
            "unsupported embedding model record kind/version {}/{}",
            record.kind, record.version
        )));
    }
    validate_model_name(&record.name)?;
    let actual = bytes.digests();
    if actual != record.files {
        for expected in &record.files {
            let Some(found) = actual.iter().find(|file| file.name == expected.name) else {
                continue;
            };
            if found != expected {
                return Err(VaultError::Corrupt(format!(
                    "embedding model file {} failed SHA-256 verification (expected {}, got {})",
                    expected.name, expected.sha256, found.sha256
                )));
            }
        }
        return Err(VaultError::Corrupt(
            "embedding model integrity record does not match the installed files".to_string(),
        ));
    }
    Ok(record)
}

/// Install a local model directory into `models_root/<model-name>/`,
/// validating the model and recording its SHA-256 digests. Returns the
/// loaded model and its install record.
///
/// # Errors
///
/// Missing/malformed model files, an invalid model name, or write
/// errors.
pub fn install_local_model(
    src: &Path,
    models_root: &Path,
) -> Result<(EmbeddingModel, InstalledModel)> {
    let bytes = ModelBytes::read(src)?;
    let fallback_name = src
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("local-model");
    let model = EmbeddingModel::parse(fallback_name, DEFAULT_MODEL_MAX_TOKENS, &bytes)?;
    let dst = models_root.join(&model.name);
    let record = write_installed_model(&dst, fallback_name, &bytes, ModelOrigin::Local, None)?;
    Ok((model, record))
}

/// Install a local model directory into `dst` (validating and recording
/// SHA-256 digests), returning the integrity record.
///
/// # Errors
///
/// Missing/malformed model files, an invalid model name, or write
/// errors.
pub fn install_model_from_dir(
    src: &Path,
    dst: &Path,
    origin: ModelOrigin,
) -> Result<InstalledModel> {
    let bytes = ModelBytes::read(src)?;
    let fallback_name = src
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("local-model");
    let record = write_installed_model(dst, fallback_name, &bytes, origin, None)?;
    // Verify the installed copy is loadable before declaring success.
    EmbeddingModel::parse(&record.name, record.max_tokens, &bytes)?;
    Ok(record)
}

fn write_installed_model(
    dst: &Path,
    fallback_name: &str,
    bytes: &ModelBytes,
    origin: ModelOrigin,
    license: Option<String>,
) -> Result<InstalledModel> {
    let model = EmbeddingModel::parse(fallback_name, DEFAULT_MODEL_MAX_TOKENS, bytes)?;
    fs::create_dir_all(dst)?;
    for (name, content) in bytes.files() {
        crate::vault::atomic_write(&dst.join(name), content)?;
    }
    let record = InstalledModel {
        kind: MODEL_LOCK_KIND.to_string(),
        version: MODEL_LOCK_VERSION,
        name: model.name.clone(),
        dim: model.dim,
        normalize: model.normalize,
        max_tokens: model.max_tokens,
        origin,
        license,
        files: bytes.digests(),
    };
    let encoded = serde_json::to_vec_pretty(&record)
        .map_err(|error| VaultError::Corrupt(format!("model record encode: {error}")))?;
    crate::vault::atomic_write(&dst.join(MODEL_LOCK_FILE), &encoded)?;
    Ok(record)
}

/// Fetch the pinned default model into `dst`, verifying every file's
/// SHA-256 against [`pinned_model`]. An already-installed copy that
/// still verifies is reused without any network access.
///
/// # Errors
///
/// Network/HTTP failures, a SHA-256 or byte-length mismatch (the bad
/// file is never written), or filesystem errors.
pub fn fetch_pinned_model(dst: &Path) -> Result<InstalledModel> {
    fetch_model_from_spec(dst, &pinned_model())
}

/// Fetch and verify the model described by `spec` into `dst`, reusing an
/// already-installed copy that still verifies.
fn fetch_model_from_spec(dst: &Path, spec: &PinnedModel) -> Result<InstalledModel> {
    if let Ok(existing) = verify_installed_model(dst) {
        let pinned = matches!(&existing.origin, ModelOrigin::Pinned { revision } if *revision == spec.revision)
            && existing.name == spec.name
            && spec.files.iter().all(|pin| {
                existing.files.iter().any(|file| {
                    file.name == pin.name && file.sha256 == pin.sha256 && file.bytes == pin.bytes
                })
            });
        if pinned {
            return Ok(existing);
        }
    }
    let mut downloads: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    for pin in &spec.files {
        let bytes = http_get_following_redirects(&pin.url)?;
        if bytes.len() as u64 != pin.bytes {
            return Err(VaultError::Corrupt(format!(
                "pinned model file {} has {} bytes (expected {}); refusing to install",
                pin.name,
                bytes.len(),
                pin.bytes
            )));
        }
        let digest = sha256_hex(&bytes);
        if digest != pin.sha256 {
            return Err(VaultError::Corrupt(format!(
                "pinned model file {} failed SHA-256 verification (expected {}, got {digest}); refusing to install",
                pin.name, pin.sha256
            )));
        }
        downloads.insert(pin.name.as_str(), bytes);
    }
    let bytes = ModelBytes {
        config: downloads
            .remove(MODEL_CONFIG_FILE)
            .ok_or_else(|| VaultError::Corrupt("missing pinned config.json".to_string()))?,
        tokenizer: downloads
            .remove(MODEL_TOKENIZER_FILE)
            .ok_or_else(|| VaultError::Corrupt("missing pinned tokenizer.json".to_string()))?,
        weights: downloads
            .remove(MODEL_WEIGHTS_FILE)
            .ok_or_else(|| VaultError::Corrupt("missing pinned model.safetensors".to_string()))?,
    };
    let record = write_installed_model(
        dst,
        &spec.name,
        &bytes,
        ModelOrigin::Pinned {
            revision: spec.revision.clone(),
        },
        Some(spec.license.clone()),
    )?;
    if record.name != spec.name || record.dim != spec.dim {
        return Err(VaultError::Corrupt(format!(
            "pinned model metadata mismatch (name {}, dim {}; expected {}, {})",
            record.name, record.dim, spec.name, spec.dim
        )));
    }
    Ok(record)
}

/// GET `url` with a bounded redirect chain (Hugging Face resolves model
/// files through a CDN redirect).
fn http_get_following_redirects(url: &str) -> Result<Vec<u8>> {
    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let client = HttpClient::new(&current, None)?.with_timeout(DOWNLOAD_TIMEOUT);
        let response = client.get("")?;
        if (300..400).contains(&response.status) {
            let location = response.header("location").ok_or_else(|| {
                VaultError::Corrupt(format!(
                    "HTTP {} without Location while fetching {current}",
                    response.status
                ))
            })?;
            current = resolve_redirect(&current, location)?;
            continue;
        }
        response.error_for_status("embedding model download")?;
        return Ok(response.body);
    }
    Err(VaultError::Corrupt(format!(
        "too many redirects while fetching {url}"
    )))
}

fn resolve_redirect(base: &str, location: &str) -> Result<String> {
    let location = location.trim();
    if location.starts_with("https://") || location.starts_with("http://") {
        return Ok(location.to_string());
    }
    let scheme_end = base
        .find("://")
        .ok_or_else(|| VaultError::Corrupt(format!("base URL has no scheme: {base}")))?;
    let after_scheme = scheme_end + 3;
    let authority_end = base[after_scheme..]
        .find('/')
        .map_or(base.len(), |offset| after_scheme + offset);
    let origin = &base[..authority_end];
    if location.starts_with('/') {
        return Ok(format!("{origin}{location}"));
    }
    if location.is_empty() {
        return Err(VaultError::Corrupt("empty redirect location".to_string()));
    }
    let dir_end = base.rfind('/').filter(|pos| *pos >= after_scheme);
    let dir = match dir_end {
        Some(pos) if pos >= authority_end => &base[..=pos],
        _ => &base[..authority_end],
    };
    if dir.ends_with('/') {
        Ok(format!("{dir}{location}"))
    } else {
        Ok(format!("{dir}/{location}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Endpoint;
    use serde_json::json;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    fn tiny_model_files() -> ModelBytes {
        let vocab: BTreeMap<&str, u32> = [
            ("[PAD]", 0u32),
            ("[UNK]", 1),
            ("[CLS]", 2),
            ("[SEP]", 3),
            ("hello", 4),
            ("world", 5),
            ("##s", 6),
        ]
        .into_iter()
        .collect();
        let tokenizer = json!({
            "model": {
                "type": "WordPiece",
                "unk_token": "[UNK]",
                "continuing_subword_prefix": "##",
                "max_input_chars_per_word": 100,
                "vocab": vocab,
            },
            "normalizer": {
                "type": "BertNormalizer",
                "clean_text": true,
                "handle_chinese_chars": true,
                "strip_accents": null,
                "lowercase": true,
            },
        });
        let mut config =
            serde_json::to_vec(&json!({"hidden_dim": 2, "normalize": true})).expect("config json");
        config.push(b'\n');
        let tokenizer = serde_json::to_vec(&tokenizer).expect("tokenizer json");
        // 7 rows x 2 dims: hello=(1,0), world=(0,1), ##s=(1,1), rest zero.
        let mut weights = Vec::new();
        for pair in [
            [0.0_f32, 0.0],
            [0.0, 0.0],
            [0.0, 0.0],
            [0.0, 0.0],
            [1.0, 0.0],
            [0.0, 1.0],
            [1.0, 1.0],
        ] {
            for value in pair {
                weights.extend_from_slice(&value.to_le_bytes());
            }
        }
        let header = json!({
            "embeddings": {"dtype": "F32", "shape": [7, 2], "data_offsets": [0, weights.len()]},
        });
        let header_bytes = serde_json::to_vec(&header).expect("header");
        let mut safetensors = Vec::new();
        safetensors.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
        safetensors.extend_from_slice(&header_bytes);
        safetensors.extend_from_slice(&weights);
        ModelBytes {
            config,
            tokenizer,
            weights: safetensors,
        }
    }

    fn write_tiny_model_dir(dir: &Path, bytes: &ModelBytes) {
        fs::create_dir_all(dir).expect("dir");
        for (name, content) in bytes.files() {
            fs::write(dir.join(name), content).expect("write model file");
        }
    }

    #[test]
    fn pinned_model_pins_three_files_with_sha256() {
        let spec = pinned_model();
        assert_eq!(spec.name, PINNED_MODEL_NAME);
        assert_eq!(spec.dim, PINNED_MODEL_DIM);
        assert_eq!(spec.files.len(), 3);
        for file in &spec.files {
            assert_eq!(file.sha256.len(), 64);
            assert!(file.url.starts_with("https://"));
            assert!(file.url.contains(PINNED_MODEL_REVISION));
        }
    }

    #[test]
    fn wordpiece_tokenizer_normalizes_and_splits() {
        let bytes = tiny_model_files();
        let model = EmbeddingModel::parse("tiny", 512, &bytes).expect("model");
        assert_eq!(model.tokenize("Hello, WORLD!"), vec![4, 1, 5, 1]);
        // Greedy longest-match subword: "worlds" -> world + ##s.
        assert_eq!(model.tokenize("worlds"), vec![5, 6]);
        // Unknown words become the unk token and are skipped in pooling.
        assert_eq!(model.tokenize("zzz"), vec![1]);
        assert_eq!(model.embed("hello"), vec![1.0, 0.0]);
        let world = model.embed("world");
        assert_eq!(world, vec![0.0, 1.0]);
        let mixed = model.embed("hello worlds");
        let expected_norm = 8.0_f32.sqrt();
        assert!((mixed[0] - 2.0 / expected_norm).abs() < 1e-6, "{mixed:?}");
        assert!((mixed[1] - 2.0 / expected_norm).abs() < 1e-6, "{mixed:?}");
        assert_eq!(model.embed("zzz"), vec![0.0, 0.0]);
    }

    #[test]
    fn cosine_similarity_handles_parallel_and_orthogonal_vectors() {
        assert!((cosine_similarity(&[1.0, 0.0], &[1.0, 0.0]) - 1.0).abs() < 1e-6);
        assert!(cosine_similarity(&[1.0, 0.0], &[0.0, 1.0]).abs() < 1e-6);
        assert!(cosine_similarity(&[0.0, 0.0], &[1.0, 0.0]).abs() < 1e-6);
        assert!(cosine_similarity(&[1.0], &[1.0, 0.0]).abs() < 1e-6);
    }

    #[test]
    fn install_and_load_verifies_integrity_record() {
        let dir = std::env::temp_dir().join(format!("limnium-embed-{}-inst", std::process::id()));
        let src = dir.join("src");
        let dst = dir.join("dst");
        let _ = fs::remove_dir_all(&dir);
        let bytes = tiny_model_files();
        write_tiny_model_dir(&src, &bytes);
        let record = install_model_from_dir(&src, &dst, ModelOrigin::Local).expect("install");
        assert_eq!(record.name, "src");
        assert_eq!(record.dim, 2);
        let (model, loaded) = load_installed_model(&dst).expect("load");
        assert_eq!(loaded, record);
        assert_eq!(model.embed("hello"), vec![1.0, 0.0]);

        // Tampering with a model file fails closed.
        let mut tampered = bytes.weights.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        fs::write(dst.join(MODEL_WEIGHTS_FILE), &tampered).expect("tamper");
        let error = load_installed_model(&dst).expect_err("tamper must fail");
        assert!(error.to_string().contains("SHA-256"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_models_are_rejected() {
        let mut bytes = tiny_model_files();
        bytes.weights = b"short".to_vec();
        let error = EmbeddingModel::parse("tiny", 512, &bytes).expect_err("truncated");
        assert!(error.to_string().contains("truncated"), "{error}");

        let bytes = tiny_model_files();
        let bad_config = serde_json::to_vec(&json!({"hidden_dim": 3})).expect("json");
        let mismatched = ModelBytes {
            config: bad_config,
            tokenizer: bytes.tokenizer,
            weights: bytes.weights,
        };
        let error = EmbeddingModel::parse("tiny", 512, &mismatched).expect_err("dim mismatch");
        assert!(error.to_string().contains("dimension"), "{error}");
    }

    #[test]
    fn redirect_resolution_handles_absolute_root_and_relative() {
        assert_eq!(
            resolve_redirect("https://example.com/a/b", "https://cdn.example.net/x").unwrap(),
            "https://cdn.example.net/x"
        );
        assert_eq!(
            resolve_redirect("https://example.com/a/b", "/x/y").unwrap(),
            "https://example.com/x/y"
        );
        assert_eq!(
            resolve_redirect("https://example.com/a/b", "c").unwrap(),
            "https://example.com/a/c"
        );
    }

    #[test]
    fn http_get_follows_one_redirect_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            for request in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut line = String::new();
                reader.read_line(&mut line).expect("read request line");
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).expect("read header") == 0 || header == "\r\n"
                    {
                        break;
                    }
                }
                let response = if request == 0 {
                    "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    let body = b"model-bytes";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    ) + std::str::from_utf8(body).expect("utf8")
                };
                stream.write_all(response.as_bytes()).expect("write");
                stream.flush().expect("flush");
            }
        });
        let bytes =
            http_get_following_redirects(&format!("http://{addr}/start")).expect("download");
        assert_eq!(bytes, b"model-bytes");
        handle.join().expect("server thread");
    }

    #[test]
    fn endpoint_path_join_matches_http_client_contract() {
        // Guard the assumption `http_get_following_redirects` relies on:
        // a URL with a path is fetched by `get("")`.
        let endpoint = Endpoint::parse("https://example.com/a/model.safetensors").expect("url");
        assert_eq!(endpoint.path(""), "/a/model.safetensors");
    }
    fn serve_model(listener: TcpListener, files: BTreeMap<String, Vec<u8>>) {
        std::thread::spawn(move || {
            for _ in 0..files.len() {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut line = String::new();
                reader.read_line(&mut line).expect("request line");
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).expect("header") == 0 || header == "\r\n" {
                        break;
                    }
                }
                let target = line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .trim_start_matches('/');
                let body = files.get(target).cloned().unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).expect("head");
                stream.write_all(&body).expect("body");
                stream.flush().expect("flush");
            }
        });
    }

    fn pinned_files(addr: std::net::SocketAddr, bytes: &ModelBytes) -> Vec<PinnedModelFile> {
        [
            (MODEL_CONFIG_FILE, &bytes.config),
            (MODEL_TOKENIZER_FILE, &bytes.tokenizer),
            (MODEL_WEIGHTS_FILE, &bytes.weights),
        ]
        .into_iter()
        .map(|(name, content)| PinnedModelFile {
            name: name.to_string(),
            url: format!("http://{addr}/{name}"),
            sha256: sha256_hex(content),
            bytes: content.len() as u64,
        })
        .collect()
    }

    #[test]
    fn fetch_model_from_spec_downloads_verifies_and_reuses() {
        let base = std::env::temp_dir().join(format!("limnium-embed-{}-fetch", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // Happy path: three files served over loopback HTTP, SHA-256 pinned.
        let bytes = tiny_model_files();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut files = BTreeMap::new();
        files.insert(MODEL_CONFIG_FILE.to_string(), bytes.config.clone());
        files.insert(MODEL_TOKENIZER_FILE.to_string(), bytes.tokenizer.clone());
        files.insert(MODEL_WEIGHTS_FILE.to_string(), bytes.weights.clone());
        serve_model(listener, files);
        let spec = PinnedModel {
            name: "tiny-fetched".to_string(),
            dim: 2,
            license: "MIT".to_string(),
            revision: "test-rev".to_string(),
            normalize: true,
            max_tokens: DEFAULT_MODEL_MAX_TOKENS,
            files: pinned_files(addr, &bytes),
        };
        let dst = base.join("tiny-fetched");
        let record = fetch_model_from_spec(&dst, &spec).expect("fetch");
        assert_eq!(record.name, "tiny-fetched");
        assert_eq!(record.dim, 2);
        assert_eq!(
            record.origin,
            ModelOrigin::Pinned {
                revision: "test-rev".to_string()
            }
        );
        let (model, loaded) = load_installed_model(&dst).expect("load");
        assert_eq!(loaded, record);
        assert_eq!(model.embed("hello"), vec![1.0, 0.0]);

        // Re-fetch reuses the verified install without any network access
        // (the first server has served its three files and is done).
        let reused = fetch_model_from_spec(&dst, &spec).expect("reuse");
        assert_eq!(reused, record);

        // A wrong SHA-256 pin is refused and the directory stays empty.
        let listener2 = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr2 = listener2.local_addr().expect("addr");
        let bytes2 = tiny_model_files();
        let mut files2 = BTreeMap::new();
        files2.insert(MODEL_CONFIG_FILE.to_string(), bytes2.config.clone());
        files2.insert(MODEL_TOKENIZER_FILE.to_string(), bytes2.tokenizer.clone());
        files2.insert(MODEL_WEIGHTS_FILE.to_string(), bytes2.weights.clone());
        serve_model(listener2, files2);
        let mut bad_spec = spec.clone();
        bad_spec.files = pinned_files(addr2, &bytes2);
        bad_spec.files[0].sha256 = "0".repeat(64);
        let bad_dst = base.join("bad");
        let error = fetch_model_from_spec(&bad_dst, &bad_spec).expect_err("sha mismatch");
        assert!(error.to_string().contains("SHA-256"), "{error}");
        assert!(!bad_dst.join(MODEL_CONFIG_FILE).exists());
        assert!(!bad_dst.join(MODEL_WEIGHTS_FILE).exists());
        let _ = fs::remove_dir_all(&base);
    }
}
