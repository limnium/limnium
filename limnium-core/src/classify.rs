//! On-device DSPM classification engine (#299).
//!
//! This module implements an opt-in, fully local sensitive-data
//! classification layer over vault snapshots, live source directories,
//! and the extracted-text/OCR index:
//!
//! * **Detectors** — rule-based PII/financial/health/credential/key
//!   detectors (email, phone, national IDs, passport, Luhn-validated
//!   payment cards, mod-97 IBANs, prefixed API keys, JWTs, private key
//!   blocks, password assignments, health identifiers), a Shannon
//!   entropy detector for secret-looking tokens, plus optional
//!   user-defined regex and dictionary rules from
//!   `<vault>/classify.json`.
//! * **Deterministic redaction** — every matched span is replaced by a
//!   stable `[REDACTED:<rule>]` marker. Secret values are never stored
//!   in the index, reports, alerts, or CLI output.
//! * **Encrypted index** — the inventory lives in
//!   `<vault>/classification/index.lmc`, a JSON envelope sealed with
//!   XChaCha20-Poly1305 using a device-local 32-byte key stored 0600 at
//!   `<vault>/classification/key`. Nothing in the envelope is
//!   plaintext (no paths, no categories, no values).
//! * **Policy integration** — `policy.json` `classification` controls
//!   redaction/blocking across search, display, exports, share/portal
//!   downloads, agent and MCP reads, and defines unexpected-path alert
//!   patterns.
//!
//! Nothing in this module touches the network: classification is
//! deterministic, local, and never sends telemetry.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use hmac::{Hmac, Mac};
use limnifs_core::aead::AEAD_XCHACHA20_POLY1305;
use limnifs_core::inode::{ContentHandle, Inode};
use limnifs_core::query;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::{Result, VaultError};
use crate::policy::{ClassificationPolicy, DlpAction, Policy};
use crate::retention::path_matches;
use crate::search_index::content_identity_for;
use crate::vault::{parse_manifest, Vault};
use crate::vaultkeys::{atomic_write_private, hex_decode, hex_encode};

/// Directory inside the vault that holds the encrypted classification
/// index and its device-local key.
pub const CLASSIFY_DIR: &str = "classification";
/// File name of the sealed classification index inside [`CLASSIFY_DIR`].
pub const CLASSIFY_INDEX_FILE: &str = "index.lmc";
/// File name of the device-local classification key inside [`CLASSIFY_DIR`].
pub const CLASSIFY_KEY_FILE: &str = "key";
/// Optional user-defined detector configuration (`<vault>/classify.json`).
pub const CLASSIFY_CONFIG_FILE: &str = "classify.json";
/// Format marker of the sealed index envelope.
pub const SEALED_CLASSIFICATION_FORMAT: &str = "limnium-sealed-classification";
/// Sealed classification envelope version.
pub const CLASSIFICATION_ENVELOPE_VERSION: u32 = 1;
/// Classification index document kind marker.
pub const CLASSIFICATION_INDEX_KIND: &str = "limnium-classification-index";
/// Classification index document version.
pub const CLASSIFICATION_INDEX_VERSION: u32 = 1;
/// Classification report schema version.
pub const CLASSIFICATION_REPORT_SCHEMA: u32 = 1;
/// AEAD associated-data domain for the sealed index.
const INDEX_DOMAIN: &[u8] = b"limnium/classification/index/v1";
/// Default per-file payload bound for a classification scan (4 MiB).
pub const DEFAULT_CLASSIFY_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Default total payload read budget for one scan (128 MiB).
pub const DEFAULT_CLASSIFY_BUDGET_BYTES: u64 = 128 * 1024 * 1024;
/// Default age after which a sensitive file is reported stale.
pub const DEFAULT_STALE_AFTER_DAYS: u32 = 180;
/// Maximum history summaries retained in the index.
pub const MAX_SCAN_HISTORY: usize = 200;

/// Rule name for e-mail addresses.
pub const RULE_EMAIL: &str = "email";
/// Rule name for phone numbers.
pub const RULE_PHONE: &str = "phone";
/// Rule name for US Social Security / national ID numbers.
pub const RULE_SSN: &str = "ssn";
/// Rule name for passport numbers.
pub const RULE_PASSPORT: &str = "passport";
/// Rule name for payment card numbers.
pub const RULE_CREDIT_CARD: &str = "credit_card";
/// Rule name for IBAN account numbers.
pub const RULE_IBAN: &str = "iban";
/// Rule name for prefixed/patterned API keys and bearer tokens.
pub const RULE_API_KEY: &str = "api_key";
/// Rule name for JWT tokens.
pub const RULE_JWT: &str = "jwt";
/// Rule name for PEM/PGP private key blocks.
pub const RULE_PRIVATE_KEY: &str = "private_key";
/// Rule name for password assignments and DSN credentials.
pub const RULE_PASSWORD: &str = "password";
/// Rule name for health identifiers and patient/diagnosis records.
pub const RULE_HEALTH_RECORD: &str = "health_record";
/// Rule name for high-entropy secret-looking tokens.
pub const RULE_ENTROPY: &str = "entropy";

/// Built-in detector rules in display order.
pub const BUILTIN_RULES: [&str; 12] = [
    RULE_EMAIL,
    RULE_PHONE,
    RULE_SSN,
    RULE_PASSPORT,
    RULE_CREDIT_CARD,
    RULE_IBAN,
    RULE_API_KEY,
    RULE_JWT,
    RULE_PRIVATE_KEY,
    RULE_PASSWORD,
    RULE_HEALTH_RECORD,
    RULE_ENTROPY,
];

/// Sensitivity category of a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Pii,
    Financial,
    Health,
    Credential,
    SecretKey,
    Custom,
}

impl Category {
    /// Every category in canonical order.
    pub const ALL: [Category; 6] = [
        Category::Pii,
        Category::Financial,
        Category::Health,
        Category::Credential,
        Category::SecretKey,
        Category::Custom,
    ];

    /// Canonical wire name (`pii`, `financial`, `health`, `credential`,
    /// `secret_key`, `custom`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Category::Pii => "pii",
            Category::Financial => "financial",
            Category::Health => "health",
            Category::Credential => "credential",
            Category::SecretKey => "secret_key",
            Category::Custom => "custom",
        }
    }

    /// Parse a category name or friendly alias (case-insensitive).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let normalized = text.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match normalized.as_str() {
            "pii" | "personal" | "personal_data" | "privacy" => Some(Category::Pii),
            "financial" | "finance" | "payment" | "card" => Some(Category::Financial),
            "health" | "medical" | "phi" => Some(Category::Health),
            "credential" | "credentials" | "creds" | "token" | "tokens" | "password" => {
                Some(Category::Credential)
            }
            "secret_key" | "secretkey" | "secret" | "secrets" | "key" | "keys" | "private_key" => {
                Some(Category::SecretKey)
            }
            "custom" => Some(Category::Custom),
            _ => None,
        }
    }

    /// Parse a comma/whitespace separated list of categories or rules.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] naming the first unknown token.
    pub fn parse_list(text: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for token in text.split([',', ' ', '\t', '\n']) {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let normalized = token.to_ascii_lowercase();
            let known = Category::parse(token).is_some()
                || BUILTIN_RULES.contains(&normalized.as_str())
                || normalized.starts_with("custom:");
            if !known {
                return Err(VaultError::InvalidInput(format!(
                    "unknown classification `{token}` (expected a category: {}, or a rule: {})",
                    Category::ALL
                        .iter()
                        .map(|c| c.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    BUILTIN_RULES.join(", ")
                )));
            }
            if !out.contains(&normalized) {
                out.push(normalized);
            }
        }
        out.sort_unstable();
        Ok(out)
    }
}

/// User-defined regex detector rule (`<vault>/classify.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CustomRule {
    /// Stable rule name (letters, digits, `-`, `_`, `.`).
    pub name: String,
    /// Sensitivity category (default `custom`).
    #[serde(default = "default_custom_category")]
    pub category: Category,
    /// Regular expression (case-insensitive; capture group 1 is used
    /// when present, otherwise the whole match).
    pub pattern: String,
    /// Confidence 0.0–1.0 (default 0.85).
    #[serde(default = "default_custom_confidence")]
    pub confidence: f64,
}

/// User-defined dictionary detector (`<vault>/classify.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DictionaryTerm {
    /// Stable rule name / label.
    pub name: String,
    #[serde(default = "default_custom_category")]
    pub category: Category,
    /// Case-insensitive literal words to flag.
    #[serde(default)]
    pub words: Vec<String>,
    #[serde(default = "default_dictionary_confidence")]
    pub confidence: f64,
}

fn default_custom_category() -> Category {
    Category::Custom
}

fn default_custom_confidence() -> f64 {
    0.85
}

fn default_dictionary_confidence() -> f64 {
    0.9
}

fn default_stale_days() -> u32 {
    DEFAULT_STALE_AFTER_DAYS
}

/// Optional user-defined detector configuration (`<vault>/classify.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClassifyConfig {
    pub custom_rules: Vec<CustomRule>,
    pub dictionary: Vec<DictionaryTerm>,
    pub stale_after_days: u32,
}

impl Default for ClassifyConfig {
    fn default() -> Self {
        Self {
            custom_rules: Vec::new(),
            dictionary: Vec::new(),
            stale_after_days: default_stale_days(),
        }
    }
}

impl ClassifyConfig {
    /// Path of `<vault>/classify.json`.
    #[must_use]
    pub fn path(vault_dir: &Path) -> PathBuf {
        vault_dir.join(CLASSIFY_CONFIG_FILE)
    }

    /// Load `<vault>/classify.json`, or default (no custom rules) when absent.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for malformed JSON or invalid rules.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = Self::path(vault_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path)?;
        let config: Self = serde_json::from_str(&text).map_err(|error| {
            VaultError::Corrupt(format!("classify.json: invalid configuration: {error}"))
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Validate custom rule names, regexes, dictionary words, and confidence.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for invalid configuration.
    pub fn validate(&self) -> Result<()> {
        if self.stale_after_days == 0 {
            return Err(VaultError::Corrupt(
                "classify.json: stale_after_days must be > 0".to_string(),
            ));
        }
        let mut seen = BTreeSet::new();
        for (index, rule) in self.custom_rules.iter().enumerate() {
            validate_rule_name("classify.json custom_rules", index, &rule.name, &mut seen)?;
            if !rule.confidence.is_finite() || !(0.0..=1.0).contains(&rule.confidence) {
                return Err(VaultError::Corrupt(format!(
                    "classify.json: custom_rules[{index}] confidence must be within 0.0..=1.0"
                )));
            }
            RegexBuilder::new(&rule.pattern)
                .case_insensitive(true)
                .build()
                .map_err(|error| {
                    VaultError::Corrupt(format!(
                        "classify.json: custom rule `{}` has an invalid regex: {error}",
                        rule.name
                    ))
                })?;
        }
        for (index, term) in self.dictionary.iter().enumerate() {
            validate_rule_name("classify.json dictionary", index, &term.name, &mut seen)?;
            if !term.confidence.is_finite() || !(0.0..=1.0).contains(&term.confidence) {
                return Err(VaultError::Corrupt(format!(
                    "classify.json: dictionary[{index}] confidence must be within 0.0..=1.0"
                )));
            }
            if term.words.is_empty() || term.words.iter().any(|word| word.trim().is_empty()) {
                return Err(VaultError::Corrupt(format!(
                    "classify.json: dictionary[{index}] (`{}`) needs non-empty words",
                    term.name
                )));
            }
        }
        Ok(())
    }

    fn compiled(&self) -> Result<CompiledRules<'_>> {
        self.validate()?;
        let mut custom = Vec::with_capacity(self.custom_rules.len());
        for rule in &self.custom_rules {
            let regex = RegexBuilder::new(&rule.pattern)
                .case_insensitive(true)
                .build()
                .map_err(|error| {
                    VaultError::Corrupt(format!(
                        "classify.json: custom rule `{}`: {error}",
                        rule.name
                    ))
                })?;
            custom.push(CompiledCustomRule {
                rule_name: format!("custom:{}", rule.name),
                category: rule.category,
                confidence: rule.confidence,
                regex,
            });
        }
        Ok(CompiledRules {
            custom,
            dictionary: &self.dictionary,
        })
    }
}

fn validate_rule_name(
    what: &str,
    index: usize,
    name: &str,
    seen: &mut BTreeSet<String>,
) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        return Err(VaultError::Corrupt(format!(
            "{what}[{index}] name must be 1-64 characters of [A-Za-z0-9._-]"
        )));
    }
    if !seen.insert(trimmed.to_ascii_lowercase()) {
        return Err(VaultError::Corrupt(format!(
            "{what}[{index}] duplicate rule name `{trimmed}`"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Detectors
// ---------------------------------------------------------------------------

struct CompiledCustomRule {
    rule_name: String,
    category: Category,
    confidence: f64,
    regex: Regex,
}

struct CompiledRules<'a> {
    custom: Vec<CompiledCustomRule>,
    dictionary: &'a [DictionaryTerm],
}

#[derive(Clone, Debug)]
struct RawMatch {
    start: usize,
    end: usize,
    category: Category,
    rule: String,
    confidence: f64,
    value: String,
}

fn re_email() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)[a-z0-9._%+\-]+@[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)*\.[a-z]{2,}")
            .expect("valid email regex")
    })
}

fn re_ssn() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(\d{3})-(\d{2})-(\d{4})\b").expect("valid ssn regex"))
}

fn re_phone_intl() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\+[0-9](?:[ ().\-]?[0-9]){7,17}").expect("valid international phone regex")
    })
}

fn re_phone_na() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:\([0-9]{3}\)[ .\-]?[0-9]{3}[ .\-][0-9]{4}|\b[0-9]{3}[.\-][0-9]{3}[.\-][0-9]{4}\b)",
        )
        .expect("valid north-american phone regex")
    })
}

fn re_passport() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\bpassport(?:\s*(?:no\.?|number|#))?\s*[:=#]?\s*([A-Z]{1,2}[0-9]{6,8}|[0-9]{9})\b",
        )
        .expect("valid passport regex")
    })
}

fn re_card() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:[0-9][ \-]?){12,18}[0-9]\b").expect("valid card regex"))
}

fn re_iban() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]){10,30}\b").expect("valid iban regex")
    })
}

fn re_api_key() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"\b(?:",
            r"AKIA[0-9A-Z]{16}",
            r"|ASIA[0-9A-Z]{16}",
            r"|gh[pousr]_[A-Za-z0-9]{36,}",
            r"|github_pat_[A-Za-z0-9_]{20,}",
            r"|xox[baprs]-[A-Za-z0-9\-]{10,}",
            r"|sk_(?:live|test)_[A-Za-z0-9]{16,}",
            r"|rk_(?:live|test)_[A-Za-z0-9]{16,}",
            r"|AIza[0-9A-Za-z_\-]{35}",
            r"|sk-ant-[A-Za-z0-9_\-]{20,}",
            r"|sk-[A-Za-z0-9_\-]{20,}",
            r")\b"
        ))
        .expect("valid api key regex")
    })
}

fn re_bearer() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=\-]{20,})").expect("valid bearer regex")
    })
}

fn re_jwt() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
            .expect("valid jwt regex")
    })
}

fn re_private_key_header() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
            .expect("valid private key regex")
    })
}

fn re_password() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:password|passwd|pwd|passphrase|client[_-]?secret|db[_-]?password)\b\s*(?:[:=]|is)\s*["']?([^\s"'&,;]{6,128})"#,
        )
        .expect("valid password regex")
    })
}

fn re_dsn_password() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"://[^/\s:@]+:([^/\s@]{6,128})@").expect("valid dsn password regex")
    })
}

fn re_health_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:mrn|medical\s+record(?:\s+number)?|patient[_\s-]?id|health[_\s-]?record(?:\s+number)?|npi)\b\s*[:#=]?\s*([A-Z0-9][A-Z0-9\-]{3,})\b",
        )
        .expect("valid health id regex")
    })
}

fn re_health_kv() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(patient|diagnosis|diagnoses|prescription|medication|allergies|blood\s+type)\b\s*[:=]\s*([^\r\n]{2,60})",
        )
        .expect("valid health kv regex")
    })
}

fn re_entropy() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/=_-]{20,}").expect("valid entropy regex"))
}

fn luhn_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for ch in digits.chars().rev() {
        let Some(digit) = ch.to_digit(10) else {
            return false;
        };
        let term = if double {
            let doubled = digit * 2;
            if doubled > 9 {
                doubled - 9
            } else {
                doubled
            }
        } else {
            digit
        };
        sum += term;
        double = !double;
    }
    sum % 10 == 0
}

fn iban_valid(raw: &str) -> bool {
    let compact: String = raw
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .map(|ch| ch.to_ascii_uppercase())
        .collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    if !compact.as_bytes()[..4]
        .iter()
        .enumerate()
        .all(|(index, byte)| {
            if index < 2 {
                byte.is_ascii_alphabetic()
            } else {
                byte.is_ascii_digit()
            }
        })
    {
        return false;
    }
    if !compact.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return false;
    }
    let rearranged = format!("{}{}", &compact[4..], &compact[..4]);
    let mut remainder = 0u32;
    for ch in rearranged.chars() {
        if let Some(digit) = ch.to_digit(10) {
            remainder = (remainder * 10 + digit) % 97;
        } else {
            let value = 10 + (ch.to_ascii_uppercase() as u32 - u32::from(b'A'));
            remainder = (remainder * 100 + value) % 97;
        }
    }
    remainder == 1
}

fn shannon_entropy(text: &str) -> f64 {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for byte in bytes {
        counts[usize::from(*byte)] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let p = f64::from(*count) / len;
            -p * p.log2()
        })
        .sum()
}

fn is_hex_token(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_uuid_like(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            *byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}

fn char_classes(text: &str) -> u8 {
    let mut classes = 0u8;
    if text.bytes().any(|byte| byte.is_ascii_lowercase()) {
        classes += 1;
    }
    if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        classes += 1;
    }
    if text.bytes().any(|byte| byte.is_ascii_digit()) {
        classes += 1;
    }
    if text.bytes().any(|byte| !byte.is_ascii_alphanumeric()) {
        classes += 1;
    }
    classes
}

const SECRET_CONTEXT_WORDS: [&str; 10] = [
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "auth",
    "credential",
    "api",
    "bearer",
    "private",
];

fn has_secret_context(text: &str, start: usize) -> bool {
    let line_start = text[..start].rfind('\n').map_or(0, |pos| pos + 1);
    let window_start = text[..start]
        .char_indices()
        .rev()
        .take(40)
        .last()
        .map_or(start, |(index, _)| index)
        .max(line_start);
    let window = text[window_start..start].to_ascii_lowercase();
    SECRET_CONTEXT_WORDS
        .iter()
        .any(|word| window.contains(word))
}

fn is_placeholder_password(value: &str) -> bool {
    let trimmed = value.trim_matches(|ch: char| ch.is_ascii_punctuation());
    if trimmed.len() < 4 {
        return true;
    }
    let lowered = value.to_ascii_lowercase();
    if lowered.starts_with('$')
        || lowered.starts_with('<')
        || lowered.starts_with("env:")
        || lowered.starts_with("file:")
        || lowered.starts_with("keychain:")
        || lowered.contains("${")
    {
        return true;
    }
    matches!(
        lowered.as_str(),
        "required"
            | "none"
            | "null"
            | "nil"
            | "true"
            | "false"
            | "empty"
            | "placeholder"
            | "redacted"
            | "example"
            | "todo"
            | "tbd"
            | "changeme"
            | "password"
            | "passwd"
            | "pwd"
            | "secret"
            | "your_password"
            | "your-password"
    ) || trimmed
        .chars()
        .all(|ch| matches!(ch, '*' | '.' | 'x' | 'X'))
}

fn push_match(
    out: &mut Vec<RawMatch>,
    start: usize,
    end: usize,
    category: Category,
    rule: &str,
    confidence: f64,
    value: &str,
) {
    if end <= start || value.is_empty() {
        return;
    }
    out.push(RawMatch {
        start,
        end,
        category,
        rule: rule.to_string(),
        confidence: (confidence * 100.0).round() / 100.0,
        value: value.to_string(),
    });
}

#[allow(clippy::too_many_lines)] // one pass over the built-in detector family
fn detect_builtin(text: &str, out: &mut Vec<RawMatch>) {
    for found in re_email().find_iter(text) {
        push_match(
            out,
            found.start(),
            found.end(),
            Category::Pii,
            RULE_EMAIL,
            0.9,
            found.as_str(),
        );
    }
    for captures in re_ssn().captures_iter(text) {
        let Some(found) = captures.get(0) else {
            continue;
        };
        let area = captures.get(1).map_or("", |m| m.as_str());
        let group = captures.get(2).map_or("", |m| m.as_str());
        let serial = captures.get(3).map_or("", |m| m.as_str());
        let valid_area = !matches!(area, "000" | "666") && !area.starts_with('9');
        if valid_area && group != "00" && serial != "0000" {
            push_match(
                out,
                found.start(),
                found.end(),
                Category::Pii,
                RULE_SSN,
                0.9,
                found.as_str(),
            );
        }
    }
    for found in re_phone_intl().find_iter(text) {
        let digits = found.as_str().bytes().filter(u8::is_ascii_digit).count();
        if (10..=15).contains(&digits) {
            push_match(
                out,
                found.start(),
                found.end(),
                Category::Pii,
                RULE_PHONE,
                0.75,
                found.as_str(),
            );
        }
    }
    for found in re_phone_na().find_iter(text) {
        let digits = found.as_str().bytes().filter(u8::is_ascii_digit).count();
        if digits == 10 {
            push_match(
                out,
                found.start(),
                found.end(),
                Category::Pii,
                RULE_PHONE,
                0.75,
                found.as_str(),
            );
        }
    }
    for captures in re_passport().captures_iter(text) {
        let Some(found) = captures.get(1) else {
            continue;
        };
        push_match(
            out,
            found.start(),
            found.end(),
            Category::Pii,
            RULE_PASSPORT,
            0.8,
            found.as_str(),
        );
    }
    for found in re_card().find_iter(text) {
        let digits: String = found
            .as_str()
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        if !(13..=19).contains(&digits.len()) {
            continue;
        }
        let first = digits.as_bytes()[0];
        if digits.bytes().all(|byte| byte == first) {
            continue;
        }
        if luhn_valid(&digits) {
            push_match(
                out,
                found.start(),
                found.end(),
                Category::Financial,
                RULE_CREDIT_CARD,
                0.95,
                found.as_str(),
            );
        }
    }
    for found in re_iban().find_iter(text) {
        if iban_valid(found.as_str()) {
            push_match(
                out,
                found.start(),
                found.end(),
                Category::Financial,
                RULE_IBAN,
                0.95,
                found.as_str(),
            );
        }
    }
    for found in re_api_key().find_iter(text) {
        push_match(
            out,
            found.start(),
            found.end(),
            Category::Credential,
            RULE_API_KEY,
            0.95,
            found.as_str(),
        );
    }
    for captures in re_bearer().captures_iter(text) {
        let Some(found) = captures.get(1) else {
            continue;
        };
        let token = found.as_str();
        if is_uuid_like(token)
            || is_hex_token(token) && token.len() < 40 && !has_secret_context(text, found.start())
        {
            continue;
        }
        push_match(
            out,
            found.start(),
            found.end(),
            Category::Credential,
            RULE_API_KEY,
            0.85,
            token,
        );
    }
    for found in re_jwt().find_iter(text) {
        push_match(
            out,
            found.start(),
            found.end(),
            Category::Credential,
            RULE_JWT,
            0.95,
            found.as_str(),
        );
    }
    for header in re_private_key_header().find_iter(text) {
        let rest = &text[header.end()..];
        let end = rest
            .find("-----END ")
            .and_then(|pos| rest[pos..].find("-----").map(|close| pos + close + 5))
            .map_or(text.len(), |len| header.end() + len);
        let value = &text[header.start()..end];
        push_match(
            out,
            header.start(),
            end,
            Category::SecretKey,
            RULE_PRIVATE_KEY,
            0.99,
            value,
        );
    }
    for captures in re_password().captures_iter(text) {
        let Some(found) = captures.get(1) else {
            continue;
        };
        let value = found.as_str();
        if is_placeholder_password(value) {
            continue;
        }
        push_match(
            out,
            found.start(),
            found.end(),
            Category::Credential,
            RULE_PASSWORD,
            0.8,
            value,
        );
    }
    for captures in re_dsn_password().captures_iter(text) {
        let Some(found) = captures.get(1) else {
            continue;
        };
        let value = found.as_str();
        if is_placeholder_password(value) {
            continue;
        }
        push_match(
            out,
            found.start(),
            found.end(),
            Category::Credential,
            RULE_PASSWORD,
            0.85,
            value,
        );
    }
    for captures in re_health_id().captures_iter(text) {
        let Some(found) = captures.get(1) else {
            continue;
        };
        let value = found.as_str();
        if value.bytes().all(|byte| byte.is_ascii_digit()) && value.len() < 4 {
            continue;
        }
        push_match(
            out,
            found.start(),
            found.end(),
            Category::Health,
            RULE_HEALTH_RECORD,
            0.85,
            value,
        );
    }
    for captures in re_health_kv().captures_iter(text) {
        let Some(found) = captures.get(2) else {
            continue;
        };
        let value = found.as_str().trim();
        if value.len() < 2 {
            continue;
        }
        push_match(
            out,
            found.start(),
            found.end(),
            Category::Health,
            RULE_HEALTH_RECORD,
            0.75,
            value,
        );
    }
    for found in re_entropy().find_iter(text) {
        let token = found.as_str();
        if token.starts_with("http") || is_uuid_like(token) {
            continue;
        }
        let prefix = &text[..found.start()];
        if prefix.ends_with("://")
            || prefix.ends_with("sha256:")
            || prefix.ends_with("sha1:")
            || prefix.ends_with("md5:")
        {
            continue;
        }
        let entropy = shannon_entropy(token);
        let classes = char_classes(token);
        let hex = is_hex_token(token);
        let context = has_secret_context(text, found.start());
        let qualifies = if context {
            entropy >= 3.0 && token.len() >= 20 && classes >= 2 && !(hex && token.len() <= 32)
        } else {
            !hex && token.len() >= 32 && entropy >= 4.5 && classes >= 3
        };
        if qualifies {
            push_match(
                out,
                found.start(),
                found.end(),
                Category::SecretKey,
                RULE_ENTROPY,
                0.7,
                token,
            );
        }
    }
}

fn detect_custom(text: &str, compiled: &CompiledRules<'_>, out: &mut Vec<RawMatch>) {
    for custom in &compiled.custom {
        for captures in custom.regex.captures_iter(text) {
            let found = captures.get(1).or_else(|| captures.get(0));
            let Some(found) = found else {
                continue;
            };
            push_match(
                out,
                found.start(),
                found.end(),
                custom.category,
                &custom.rule_name,
                custom.confidence,
                found.as_str(),
            );
        }
    }
    for term in compiled.dictionary {
        let rule_name = format!("custom:{}", term.name);
        for word in &term.words {
            let word = word.trim();
            if word.is_empty() {
                continue;
            }
            let needle = word.to_ascii_lowercase();
            let lowered = text.to_ascii_lowercase();
            let mut offset = 0;
            while let Some(found) = lowered[offset..].find(&needle) {
                let start = offset + found;
                let end = start + word.len();
                // Require a word-ish boundary so "secret" does not match
                // inside "secretion".
                let left_ok = start == 0
                    || !text[..start]
                        .chars()
                        .next_back()
                        .is_some_and(char::is_alphanumeric);
                let right_ok = end >= text.len()
                    || !text[end..]
                        .chars()
                        .next()
                        .is_some_and(char::is_alphanumeric);
                if left_ok && right_ok {
                    push_match(
                        out,
                        start,
                        end,
                        term.category,
                        &rule_name,
                        term.confidence,
                        &text[start..end],
                    );
                }
                offset = start + 1;
                if offset >= lowered.len() {
                    break;
                }
            }
        }
    }
}

fn dedupe_matches(mut matches: Vec<RawMatch>) -> Vec<RawMatch> {
    matches.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| b.confidence.total_cmp(&a.confidence))
            .then_with(|| b.end.cmp(&a.end))
            .then_with(|| a.rule.cmp(&b.rule))
    });
    let mut kept: Vec<RawMatch> = Vec::with_capacity(matches.len());
    for candidate in matches {
        if let Some(last) = kept.last() {
            if candidate.start < last.end {
                // Same span and same rule: duplicate match.
                if candidate.start == last.start
                    && candidate.end == last.end
                    && candidate.rule == last.rule
                {
                    continue;
                }
                // Overlapping span: keep the earlier, higher-confidence match.
                continue;
            }
        }
        kept.push(candidate);
    }
    kept
}

fn all_matches(text: &str, compiled: &CompiledRules<'_>) -> Vec<RawMatch> {
    let mut matches = Vec::new();
    detect_builtin(text, &mut matches);
    detect_custom(text, compiled, &mut matches);
    dedupe_matches(matches)
}

/// One redacted detection summary (never carries the secret value).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    pub category: Category,
    pub rule: String,
    pub confidence: f64,
    pub redacted: String,
}

/// Result of deterministic redaction of a text document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedText {
    /// Text with every matched secret replaced by `[REDACTED:<rule>]`.
    pub text: String,
    /// Number of redacted spans.
    pub redacted: usize,
    /// Counts per rule (`email`, `credit_card`, …).
    pub by_rule: BTreeMap<String, u64>,
}

/// Scan `text` with the built-in plus user-defined detectors. The
/// returned detections carry only redaction markers, never matched bytes.
///
/// # Errors
///
/// Returns an error when the configured custom rules are invalid.
pub fn scan_text(text: &str, config: &ClassifyConfig) -> Result<Vec<Detection>> {
    let compiled = config.compiled()?;
    Ok(all_matches(text, &compiled)
        .into_iter()
        .map(|found| Detection {
            category: found.category,
            rule: found.rule.clone(),
            confidence: found.confidence,
            redacted: format!("[REDACTED:{}]", found.rule),
        })
        .collect())
}

/// Deterministically redact every detected secret in `text`.
///
/// # Errors
///
/// Returns an error when the configured custom rules are invalid.
pub fn redact_text(text: &str, config: &ClassifyConfig) -> Result<RedactedText> {
    let compiled = config.compiled()?;
    let matches = all_matches(text, &compiled);
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut by_rule: BTreeMap<String, u64> = BTreeMap::new();
    for found in &matches {
        out.push_str(&text[cursor..found.start]);
        let _ = write!(out, "[REDACTED:{}]", found.rule);
        cursor = found.end;
        *by_rule.entry(found.rule.clone()).or_insert(0) += 1;
    }
    out.push_str(&text[cursor..]);
    Ok(RedactedText {
        text: out,
        redacted: matches.len(),
        by_rule,
    })
}

fn hmac_fingerprint(key: &[u8; 32], category: Category, rule: &str, values: &[String]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(b"limnium/classification/fingerprint/v1\0");
    mac.update(category.as_str().as_bytes());
    mac.update(b"\0");
    mac.update(rule.as_bytes());
    mac.update(b"\0");
    let mut sorted: Vec<&str> = values.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    for value in sorted {
        mac.update(value.as_bytes());
        mac.update(b"\0");
    }
    hex_encode(&mac.finalize().into_bytes())
}

fn aggregate_findings(matches: &[RawMatch], key: &[u8; 32]) -> Vec<EntryFinding> {
    struct Group {
        count: u64,
        confidence: f64,
        values: Vec<String>,
    }
    let mut groups: BTreeMap<(Category, String), Group> = BTreeMap::new();
    for found in matches {
        let entry = groups
            .entry((found.category, found.rule.clone()))
            .or_insert_with(|| Group {
                count: 0,
                confidence: 0.0,
                values: Vec::new(),
            });
        entry.count += 1;
        entry.confidence = entry.confidence.max(found.confidence);
        entry.values.push(found.value.clone());
    }
    groups
        .into_iter()
        .map(|((category, rule), group)| EntryFinding {
            category,
            rule: rule.clone(),
            count: group.count,
            confidence: group.confidence,
            fingerprint: hmac_fingerprint(key, category, &rule, &group.values),
        })
        .collect()
}

/// One finding aggregated on a classified path. Never stores raw values.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EntryFinding {
    pub category: Category,
    pub rule: String,
    pub count: u64,
    pub confidence: f64,
    /// Keyed HMAC fingerprint of the matched values (never reversible
    /// without the device-local classification key).
    pub fingerprint: String,
}

/// Where a classified path came from.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EntryOrigin {
    Snapshot { seq: u64 },
    Live { root: String },
}

impl EntryOrigin {
    fn sort_key(&self) -> (u8, u64, String) {
        match self {
            EntryOrigin::Snapshot { seq } => (0, *seq, String::new()),
            EntryOrigin::Live { root } => (1, 0, root.clone()),
        }
    }
}

/// One classified path in the encrypted inventory.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassificationEntry {
    pub source: String,
    pub path: String,
    pub origin: EntryOrigin,
    pub size: u64,
    pub mode: u32,
    pub mtime_ns: u64,
    /// Content identity key when known (survives path moves inside a
    /// manifest scan; never a payload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_key: Option<String>,
    /// Findings on this path, sorted by `(category, rule)`.
    pub findings: Vec<EntryFinding>,
}

/// A finding that did not exist on the previous scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureRef {
    pub source: String,
    pub path: String,
    pub category: Category,
    pub rule: String,
    pub fingerprint: String,
    pub count: u64,
}

/// One historical scan summary (for growth-over-time reports).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub generated_ms: u64,
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    pub files_with_findings: u64,
    pub findings: u64,
    pub counts_by_category: BTreeMap<String, u64>,
}

/// The encrypted classification inventory document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassificationIndex {
    pub kind: String,
    pub version: u32,
    pub generated_ms: u64,
    pub scanned_snapshots: Vec<u64>,
    #[serde(default)]
    pub scanned_live_roots: Vec<String>,
    /// Latest scanned snapshot sequence per source (freshness check).
    #[serde(default)]
    pub latest_by_source: BTreeMap<String, u64>,
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    pub skipped_files: u64,
    pub files_with_findings: u64,
    pub findings: u64,
    pub counts_by_category: BTreeMap<String, u64>,
    /// Sorted by `(source, path, origin)`, findings by `(category, rule)`.
    pub entries: Vec<ClassificationEntry>,
    /// Exposures new since the previous scan.
    #[serde(default)]
    pub newly_exposed: Vec<ExposureRef>,
    /// Paths matching the policy's `unexpected_paths` patterns.
    #[serde(default)]
    pub unexpected: Vec<ExposureRef>,
    /// Scan history, oldest first (bounded to [`MAX_SCAN_HISTORY`]).
    #[serde(default)]
    pub history: Vec<ScanSummary>,
    /// Whether this scan replaced the history (`--rebuild`).
    #[serde(default)]
    pub rebuilt: bool,
}

impl ClassificationIndex {
    fn sort(&mut self) {
        self.entries.sort_by(|a, b| {
            a.source
                .cmp(&b.source)
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.origin.sort_key().cmp(&b.origin.sort_key()))
        });
        for entry in &mut self.entries {
            entry.findings.sort_by(|a, b| {
                a.category
                    .cmp(&b.category)
                    .then_with(|| a.rule.cmp(&b.rule))
            });
        }
        self.scanned_snapshots.sort_unstable();
        self.scanned_snapshots.dedup();
        self.scanned_live_roots.sort();
        self.scanned_live_roots.dedup();
        self.newly_exposed
            .sort_by(|a, b| exposure_sort(a).cmp(&exposure_sort(b)));
        self.unexpected
            .sort_by(|a, b| exposure_sort(a).cmp(&exposure_sort(b)));
        self.newly_exposed.dedup();
        self.unexpected.dedup();
        if self.history.len() > MAX_SCAN_HISTORY {
            let excess = self.history.len() - MAX_SCAN_HISTORY;
            self.history.drain(..excess);
        }
    }
}

fn exposure_sort(item: &ExposureRef) -> (&str, &str, &str, &str) {
    (
        item.source.as_str(),
        item.path.as_str(),
        item.category.as_str(),
        item.rule.as_str(),
    )
}

// ---------------------------------------------------------------------------
// Sealed index storage
// ---------------------------------------------------------------------------

/// Directory holding the classification index and key.
#[must_use]
pub fn classify_dir(vault_dir: &Path) -> PathBuf {
    vault_dir.join(CLASSIFY_DIR)
}

/// Path of the sealed classification index.
#[must_use]
pub fn index_path(vault_dir: &Path) -> PathBuf {
    classify_dir(vault_dir).join(CLASSIFY_INDEX_FILE)
}

/// Path of the device-local classification key (0600).
#[must_use]
pub fn key_path(vault_dir: &Path) -> PathBuf {
    classify_dir(vault_dir).join(CLASSIFY_KEY_FILE)
}

fn load_key(vault_dir: &Path) -> Result<Option<[u8; 32]>> {
    let path = key_path(vault_dir);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&path)?;
    let key: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        VaultError::Corrupt(format!(
            "classification key {} must be exactly 32 bytes",
            path.display()
        ))
    })?;
    Ok(Some(key))
}

fn load_or_create_key(vault_dir: &Path) -> Result<[u8; 32]> {
    if let Some(key) = load_key(vault_dir)? {
        return Ok(key);
    }
    let dir = classify_dir(vault_dir);
    fs::create_dir_all(&dir)?;
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key)
        .map_err(|error| VaultError::Corrupt(format!("classify key CSPRNG: {error}")))?;
    atomic_write_private(&key_path(vault_dir), &key)?;
    Ok(key)
}

#[derive(Serialize, Deserialize)]
struct SealedEnvelope {
    format: String,
    version: u32,
    aead: String,
    nonce: String,
    ciphertext: String,
}

fn seal_index(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce)
        .map_err(|error| VaultError::Corrupt(format!("classify nonce CSPRNG: {error}")))?;
    let ciphertext = limnifs_core::crypto::seal(
        AEAD_XCHACHA20_POLY1305,
        key,
        &nonce,
        plaintext,
        INDEX_DOMAIN,
    )
    .map_err(|error| {
        VaultError::Corrupt(format!("classification index encryption failed: {error}"))
    })?;
    let envelope = SealedEnvelope {
        format: SEALED_CLASSIFICATION_FORMAT.to_string(),
        version: CLASSIFICATION_ENVELOPE_VERSION,
        aead: "xchacha20-poly1305".to_string(),
        nonce: hex_encode(&nonce),
        ciphertext: hex_encode(&ciphertext),
    };
    Ok(serde_json::to_vec(&envelope)?)
}

fn open_index(key: &[u8; 32], raw: &[u8]) -> Result<Vec<u8>> {
    let envelope: SealedEnvelope = serde_json::from_slice(raw).map_err(|error| {
        VaultError::Corrupt(format!("classification index: malformed envelope: {error}"))
    })?;
    if envelope.format != SEALED_CLASSIFICATION_FORMAT {
        return Err(VaultError::Corrupt(format!(
            "classification index: unexpected format `{}`",
            envelope.format
        )));
    }
    if envelope.version != CLASSIFICATION_ENVELOPE_VERSION {
        return Err(VaultError::Corrupt(format!(
            "classification index: unsupported version {}",
            envelope.version
        )));
    }
    if envelope.aead != "xchacha20-poly1305" {
        return Err(VaultError::Corrupt(format!(
            "classification index: unsupported AEAD `{}`",
            envelope.aead
        )));
    }
    let nonce = hex_decode(&envelope.nonce)?;
    if nonce.len() != 24 {
        return Err(VaultError::Corrupt(
            "classification index: nonce must be 24 bytes".to_string(),
        ));
    }
    let ciphertext = hex_decode(&envelope.ciphertext)?;
    limnifs_core::crypto::open(
        AEAD_XCHACHA20_POLY1305,
        key,
        &nonce,
        &ciphertext,
        INDEX_DOMAIN,
    )
    .map_err(|_| {
        VaultError::Corrupt(
            "classification index authentication failed: wrong key or tampered envelope"
                .to_string(),
        )
    })
}

/// Load and decrypt the classification index. `Ok(None)` when no index
/// has been written yet.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] for a malformed, tampered, or
/// unreadable index, or a missing key.
pub fn load_index(vault_dir: &Path) -> Result<Option<ClassificationIndex>> {
    let path = index_path(vault_dir);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(&path)?;
    let key = load_key(vault_dir)?.ok_or_else(|| {
        VaultError::Corrupt(format!(
            "classification index exists but its key {} is missing",
            key_path(vault_dir).display()
        ))
    })?;
    let plaintext = open_index(&key, &raw)?;
    let index: ClassificationIndex = serde_json::from_slice(&plaintext).map_err(|error| {
        VaultError::Corrupt(format!("classification index: invalid JSON: {error}"))
    })?;
    if index.kind != CLASSIFICATION_INDEX_KIND {
        return Err(VaultError::Corrupt(format!(
            "classification index: unexpected kind `{}`",
            index.kind
        )));
    }
    if index.version != CLASSIFICATION_INDEX_VERSION {
        return Err(VaultError::Corrupt(format!(
            "classification index: unsupported version {}",
            index.version
        )));
    }
    Ok(Some(index))
}

/// Encrypt and atomically persist the classification index.
///
/// # Errors
///
/// Returns an error on serialization, CSRNG/AEAD failure, or I/O.
pub fn save_index(vault_dir: &Path, index: &ClassificationIndex) -> Result<()> {
    let mut index = index.clone();
    index.sort();
    let key = load_or_create_key(vault_dir)?;
    let plaintext = serde_json::to_vec(&index)?;
    let sealed = seal_index(&key, &plaintext)?;
    fs::create_dir_all(classify_dir(vault_dir))?;
    atomic_write_private(&index_path(vault_dir), &sealed)
}

fn effective_stale_days(policy: &ClassificationPolicy, config: &ClassifyConfig) -> u32 {
    if policy.enabled {
        policy.stale_after_days
    } else {
        config.stale_after_days
    }
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

/// Options for one classification scan.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanOptions {
    /// Snapshot source filters (prefix or glob); empty = every source.
    pub sources: Vec<String>,
    /// Specific snapshot sequence numbers; empty = latest per source.
    pub snapshot_seqs: Vec<u64>,
    /// Live directories to scan in addition to snapshots.
    pub paths: Vec<PathBuf>,
    /// Per-file payload bound (`None` = [`DEFAULT_CLASSIFY_MAX_FILE_BYTES`]).
    pub max_file_bytes: Option<u64>,
    /// Total payload read budget (`None` = [`DEFAULT_CLASSIFY_BUDGET_BYTES`]).
    pub budget_bytes: Option<u64>,
    /// Drop scan history and the previous baseline.
    pub rebuild: bool,
    /// Consult the extracted-text/OCR index for snapshot files (default true).
    pub include_search_index: Option<bool>,
    /// Inject the clock for deterministic scans/tests.
    pub now_ms: Option<u64>,
    /// Override the stale-data age (`policy`/`classify.json` otherwise).
    pub stale_after_days: Option<u32>,
}

/// One inventory row in a scan/report (never carries a secret value).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InventoryRow {
    pub source: String,
    pub path: String,
    pub origin: EntryOrigin,
    pub category: Category,
    pub rule: String,
    pub count: u64,
    pub confidence: f64,
    pub redacted_sample: String,
    pub size: u64,
    pub mode: u32,
    pub mtime_ms: u64,
    pub stale: bool,
    pub over_permissioned: bool,
    pub unexpected: bool,
}

/// Summary of one scan (`limnium classify scan`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema: u32,
    pub generated_ms: u64,
    pub encrypted: bool,
    pub index_encrypted: bool,
    pub index_path: String,
    pub scanned_snapshots: Vec<u64>,
    pub scanned_live_roots: Vec<String>,
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    pub skipped_files: u64,
    pub files_with_findings: u64,
    pub findings: u64,
    pub counts_by_category: BTreeMap<String, u64>,
    pub counts_by_rule: BTreeMap<String, u64>,
    pub newly_exposed: Vec<ExposureRef>,
    pub unexpected: Vec<ExposureRef>,
    pub alerts_raised: u64,
    pub inventory: Vec<InventoryRow>,
}

fn rule_counts(entries: &[ClassificationEntry]) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    for entry in entries {
        for finding in &entry.findings {
            *counts.entry(finding.rule.clone()).or_insert(0) += finding.count;
        }
    }
    counts
}

fn category_counts(entries: &[ClassificationEntry]) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    for entry in entries {
        for finding in &entry.findings {
            *counts
                .entry(finding.category.as_str().to_string())
                .or_insert(0) += finding.count;
        }
    }
    counts
}

fn unexpected_matches(policy: &ClassificationPolicy, path: &str) -> bool {
    policy
        .unexpected_paths
        .iter()
        .any(|pattern| path_matches(pattern, path))
}

fn inventory_rows(
    index: &ClassificationIndex,
    policy: &ClassificationPolicy,
    stale_after_days: u32,
) -> Vec<InventoryRow> {
    let stale_cutoff_ms = index
        .generated_ms
        .saturating_sub(u64::from(stale_after_days).saturating_mul(86_400_000));
    let mut rows = Vec::new();
    for entry in &index.entries {
        let stale = entry.mtime_ns / 1_000_000 < stale_cutoff_ms;
        let over_permissioned = entry.mode & 0o044 != 0;
        let unexpected = unexpected_matches(policy, &entry.path);
        for finding in &entry.findings {
            rows.push(InventoryRow {
                source: entry.source.clone(),
                path: entry.path.clone(),
                origin: entry.origin.clone(),
                category: finding.category,
                rule: finding.rule.clone(),
                count: finding.count,
                confidence: finding.confidence,
                redacted_sample: format!("[REDACTED:{}]", finding.rule),
                size: entry.size,
                mode: entry.mode,
                mtime_ms: entry.mtime_ns / 1_000_000,
                stale,
                over_permissioned,
                unexpected,
            });
        }
    }
    rows.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.count.cmp(&b.count))
    });
    rows
}

/// Scan selected snapshots and live directories, classify every text
/// file, and write the sealed index (`<vault>/classification/index.lmc`).
///
/// # Errors
///
/// Returns an error for an encrypted vault without an unlocked key,
/// invalid scan options/config, corrupt manifests, or I/O failures.
#[allow(clippy::too_many_lines)] // linear scan + aggregation + alerting
pub fn scan_vault(vault: &mut Vault, options: &ScanOptions) -> Result<ScanReport> {
    let vault_dir = vault.dir().to_path_buf();
    let config = ClassifyConfig::load(&vault_dir)?;
    let policy = Policy::load(&vault_dir)?
        .map(|policy| policy.classification)
        .unwrap_or_default();
    let compiled = config.compiled()?;
    vault.require_key_for_encrypted("classify scan")?;
    if vault.is_multi_host() {
        vault.refresh()?;
    }
    let max_file_bytes = options
        .max_file_bytes
        .unwrap_or(DEFAULT_CLASSIFY_MAX_FILE_BYTES);
    if max_file_bytes == 0 {
        return Err(VaultError::InvalidInput(
            "classify scan max_file_bytes must be at least 1".to_string(),
        ));
    }
    let budget = options
        .budget_bytes
        .unwrap_or(DEFAULT_CLASSIFY_BUDGET_BYTES);
    if budget == 0 {
        return Err(VaultError::InvalidInput(
            "classify scan budget must be at least 1 byte".to_string(),
        ));
    }
    let now_ms = options.now_ms.unwrap_or_else(crate::now_ms);
    let include_search_index = options.include_search_index.unwrap_or(true);
    let key = load_or_create_key(&vault_dir)?;
    let previous = if options.rebuild {
        None
    } else {
        load_index(&vault_dir).ok().flatten()
    };

    // Select snapshots: explicit seqs, or the latest snapshot per source.
    let mut snapshots: Vec<crate::vault::SnapshotEntry> = Vec::new();
    if options.snapshot_seqs.is_empty() {
        let mut latest: BTreeMap<String, crate::vault::SnapshotEntry> = BTreeMap::new();
        for entry in vault.snapshots() {
            if options.sources.is_empty()
                || options
                    .sources
                    .iter()
                    .any(|pattern| path_matches(pattern, &entry.source))
            {
                latest
                    .entry(entry.source.clone())
                    .and_modify(|current| {
                        if entry.seq > current.seq {
                            *current = entry.clone();
                        }
                    })
                    .or_insert_with(|| entry.clone());
            }
        }
        snapshots = latest.into_values().collect();
    } else {
        for &seq in &options.snapshot_seqs {
            let entry = vault
                .snapshots()
                .iter()
                .find(|entry| entry.seq == seq)
                .cloned()
                .ok_or(VaultError::SnapshotNotFound(seq))?;
            if options.sources.is_empty()
                || options
                    .sources
                    .iter()
                    .any(|pattern| path_matches(pattern, &entry.source))
            {
                snapshots.push(entry);
            }
        }
    }
    snapshots.sort_by_key(|entry| entry.seq);
    snapshots.dedup_by_key(|entry| entry.seq);

    let extracted = if include_search_index {
        Some(crate::text_extract::load_extracted_index_for_query(vault))
    } else {
        None
    };
    let mut entries: Vec<ClassificationEntry> = Vec::new();
    let mut scanned_files = 0u64;
    let mut scanned_bytes = 0u64;
    let mut skipped_files = 0u64;
    let mut remaining = budget;

    for snapshot in &snapshots {
        let manifest = vault.manifest_bytes(snapshot.seq)?;
        let (blob, root_inode) = parse_manifest(&manifest)?;
        let paths = query::path_map(&blob, root_inode)?;
        let mut tasks: Vec<ScanCandidate<'_>> = Vec::new();
        let mut immediate: Vec<ClassificationEntry> = Vec::new();
        for (path_buf, item) in &paths {
            if path_buf.as_os_str().is_empty() || query::is_directory(item.mode) {
                continue;
            }
            let display = path_buf.to_string_lossy().replace('\\', "/");
            let Some(inode) = blob.inode_by_number(item.inode_number) else {
                continue;
            };
            if !matches!(
                inode.content_handle,
                ContentHandle::InlineData(_) | ContentHandle::SliceMap(_)
            ) {
                continue;
            }
            if item.size > max_file_bytes {
                skipped_files += 1;
                continue;
            }
            let identity = content_identity_for(inode);
            let content_key = identity.key();
            if let Some(index) = extracted.as_ref() {
                if let Some(record) = index.record_for(&identity) {
                    let findings = aggregate_findings(&all_matches(&record.text, &compiled), &key);
                    scanned_files += 1;
                    scanned_bytes = scanned_bytes.saturating_add(record.text.len() as u64);
                    if !findings.is_empty() {
                        immediate.push(ClassificationEntry {
                            source: snapshot.source.clone(),
                            path: display,
                            origin: EntryOrigin::Snapshot { seq: snapshot.seq },
                            size: item.size,
                            mode: item.mode,
                            mtime_ns: item.mtime_ns,
                            content_key,
                            findings,
                        });
                    }
                    continue;
                }
            }
            tasks.push(ScanCandidate {
                path: display,
                size: item.size,
                mode: item.mode,
                mtime_ns: item.mtime_ns,
                content_key,
                inode,
            });
        }
        entries.extend(immediate);
        if tasks.is_empty() {
            continue;
        }
        let reads = vault.with_slab_source(|source| {
            let mut out = Vec::with_capacity(tasks.len());
            for task in &tasks {
                if remaining == 0 {
                    out.push(None);
                    continue;
                }
                let limit = max_file_bytes.min(remaining);
                let bytes = crate::search::read_inode_prefix(task.inode, source, limit)?;
                remaining = remaining.saturating_sub(bytes.len() as u64);
                out.push(Some(bytes));
            }
            Ok::<_, VaultError>(out)
        })?;
        for (task, bytes) in tasks.iter().zip(reads) {
            let Some(bytes) = bytes else {
                skipped_files += 1;
                continue;
            };
            if bytes.contains(&0) {
                skipped_files += 1;
                continue;
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                skipped_files += 1;
                continue;
            };
            scanned_files += 1;
            scanned_bytes = scanned_bytes.saturating_add(bytes.len() as u64);
            let findings = aggregate_findings(&all_matches(text, &compiled), &key);
            if !findings.is_empty() {
                entries.push(ClassificationEntry {
                    source: snapshot.source.clone(),
                    path: task.path.clone(),
                    origin: EntryOrigin::Snapshot { seq: snapshot.seq },
                    size: task.size,
                    mode: task.mode,
                    mtime_ns: task.mtime_ns,
                    content_key: task.content_key.clone(),
                    findings,
                });
            }
        }
    }

    let mut scanned_live_roots: Vec<String> = Vec::new();
    for root in &options.paths {
        let root_text = root.to_string_lossy().replace('\\', "/");
        if scanned_live_roots.contains(&root_text) {
            continue;
        }
        scanned_live_roots.push(root_text.clone());
        let meta = fs::metadata(root).map_err(|error| {
            VaultError::InvalidInput(format!("classify scan path {}: {error}", root.display()))
        })?;
        if !meta.is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "classify scan path {} is not a directory",
                root.display()
            )));
        }
        let mut files = Vec::new();
        walk_live(root, Path::new(""), &mut files)?;
        files.sort_by(|a, b| a.relative.cmp(&b.relative));
        for file in files {
            if file.size > max_file_bytes {
                skipped_files += 1;
                continue;
            }
            if remaining == 0 {
                skipped_files += 1;
                continue;
            }
            let limit = max_file_bytes.min(remaining);
            let mut handle = fs::File::open(&file.absolute)?;
            let mut bytes = Vec::new();
            handle.by_ref().take(limit).read_to_end(&mut bytes)?;
            remaining = remaining.saturating_sub(bytes.len() as u64);
            if bytes.contains(&0) {
                skipped_files += 1;
                continue;
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                skipped_files += 1;
                continue;
            };
            scanned_files += 1;
            scanned_bytes = scanned_bytes.saturating_add(bytes.len() as u64);
            let findings = aggregate_findings(&all_matches(text, &compiled), &key);
            if !findings.is_empty() {
                entries.push(ClassificationEntry {
                    source: root_text.clone(),
                    path: file.relative,
                    origin: EntryOrigin::Live {
                        root: root_text.clone(),
                    },
                    size: file.size,
                    mode: file.mode,
                    mtime_ns: file.mtime_ns,
                    content_key: None,
                    findings,
                });
            }
        }
    }

    // Sort and compute exposure deltas.
    entries.sort_by(|a, b| {
        a.source
            .cmp(&b.source)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.origin.sort_key().cmp(&b.origin.sort_key()))
    });
    for entry in &mut entries {
        entry.findings.sort_by(|a, b| {
            a.category
                .cmp(&b.category)
                .then_with(|| a.rule.cmp(&b.rule))
        });
    }
    let previous_keys: BTreeSet<(String, String, Category, String, String)> = previous
        .as_ref()
        .map(|index| {
            index
                .entries
                .iter()
                .flat_map(|entry| {
                    entry.findings.iter().map(move |finding| {
                        (
                            entry.source.clone(),
                            entry.path.clone(),
                            finding.category,
                            finding.rule.clone(),
                            finding.fingerprint.clone(),
                        )
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let mut newly_exposed = Vec::new();
    let mut unexpected = Vec::new();
    if previous.is_some() {
        for entry in &entries {
            for finding in &entry.findings {
                let key_tuple = (
                    entry.source.clone(),
                    entry.path.clone(),
                    finding.category,
                    finding.rule.clone(),
                    finding.fingerprint.clone(),
                );
                if !previous_keys.contains(&key_tuple) {
                    newly_exposed.push(ExposureRef {
                        source: entry.source.clone(),
                        path: entry.path.clone(),
                        category: finding.category,
                        rule: finding.rule.clone(),
                        fingerprint: finding.fingerprint.clone(),
                        count: finding.count,
                    });
                }
            }
        }
    }
    for entry in &entries {
        if unexpected_matches(&policy, &entry.path) {
            for finding in &entry.findings {
                unexpected.push(ExposureRef {
                    source: entry.source.clone(),
                    path: entry.path.clone(),
                    category: finding.category,
                    rule: finding.rule.clone(),
                    fingerprint: finding.fingerprint.clone(),
                    count: finding.count,
                });
            }
        }
    }
    newly_exposed.sort_by(|a, b| exposure_sort(a).cmp(&exposure_sort(b)));
    newly_exposed.dedup();
    unexpected.sort_by(|a, b| exposure_sort(a).cmp(&exposure_sort(b)));
    unexpected.dedup();

    let files_with_findings = entries.len() as u64;
    let findings_total: u64 = entries
        .iter()
        .flat_map(|entry| entry.findings.iter())
        .map(|finding| finding.count)
        .sum();
    let counts_by_category = category_counts(&entries);
    let summary = ScanSummary {
        generated_ms: now_ms,
        scanned_files,
        scanned_bytes,
        files_with_findings,
        findings: findings_total,
        counts_by_category: counts_by_category.clone(),
    };
    let mut history = if options.rebuild {
        Vec::new()
    } else {
        previous
            .as_ref()
            .map(|index| index.history.clone())
            .unwrap_or_default()
    };
    history.push(summary);
    let latest_by_source: BTreeMap<String, u64> = snapshots
        .iter()
        .map(|entry| (entry.source.clone(), entry.seq))
        .collect();

    let index = ClassificationIndex {
        kind: CLASSIFICATION_INDEX_KIND.to_string(),
        version: CLASSIFICATION_INDEX_VERSION,
        generated_ms: now_ms,
        scanned_snapshots: snapshots.iter().map(|entry| entry.seq).collect(),
        scanned_live_roots: scanned_live_roots.clone(),
        latest_by_source,
        scanned_files,
        scanned_bytes,
        skipped_files,
        files_with_findings,
        findings: findings_total,
        counts_by_category: counts_by_category.clone(),
        entries,
        newly_exposed: newly_exposed.clone(),
        unexpected: unexpected.clone(),
        history,
        rebuilt: options.rebuild,
    };
    save_index(&vault_dir, &index)?;

    // Alerts: sensitive data in unexpected paths.
    let mut alerts_raised = 0u64;
    if policy.enabled && !unexpected.is_empty() {
        let mut details = Vec::new();
        let mut unique_paths = BTreeSet::new();
        for item in &unexpected {
            unique_paths.insert(item.path.clone());
        }
        let sample_paths: Vec<String> = unique_paths.iter().take(5).cloned().collect();
        for (index, path) in sample_paths.iter().enumerate() {
            details.push((
                format!("path_{index}"),
                serde_json::Value::from(path.clone()),
            ));
        }
        details.push((
            "count".to_string(),
            serde_json::Value::from(unexpected.len() as u64),
        ));
        if record_alert(
            &vault_dir,
            crate::notify::AlertKind::SensitiveData,
            &format!(
                "classification found {} sensitive finding(s) in {} unexpected path(s)",
                unexpected.len(),
                unique_paths.len()
            ),
            &details,
            now_ms,
        )
        .is_ok()
        {
            alerts_raised += 1;
        }
    }

    let stale_after = options
        .stale_after_days
        .unwrap_or_else(|| effective_stale_days(&policy, &config));
    let inventory = inventory_rows(&index, &policy, stale_after);
    let counts_by_rule = rule_counts(&index.entries);
    Ok(ScanReport {
        schema: CLASSIFICATION_REPORT_SCHEMA,
        generated_ms: now_ms,
        encrypted: true,
        index_encrypted: true,
        index_path: index_path(&vault_dir).to_string_lossy().to_string(),
        scanned_snapshots: index.scanned_snapshots.clone(),
        scanned_live_roots,
        scanned_files,
        scanned_bytes,
        skipped_files,
        files_with_findings,
        findings: findings_total,
        counts_by_category,
        counts_by_rule,
        newly_exposed,
        unexpected,
        alerts_raised,
        inventory,
    })
}

struct LiveFile {
    relative: String,
    absolute: PathBuf,
    size: u64,
    mode: u32,
    mtime_ns: u64,
}

struct ScanCandidate<'a> {
    path: String,
    size: u64,
    mode: u32,
    mtime_ns: u64,
    content_key: Option<String>,
    inode: &'a Inode,
}

fn walk_live(root: &Path, relative: &Path, out: &mut Vec<LiveFile>) -> Result<()> {
    let dir = if relative.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(relative)
    };
    let mut children: Vec<fs::DirEntry> = fs::read_dir(&dir)?
        .filter_map(std::result::Result::ok)
        .collect();
    children.sort_by_key(std::fs::DirEntry::file_name);
    for child in children {
        let file_type = child.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let child_relative = relative.join(child.file_name());
        if file_type.is_dir() {
            walk_live(root, &child_relative, out)?;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let meta = child.metadata()?;
        let (mode, mtime_ns) = live_mode_mtime(&meta);
        out.push(LiveFile {
            relative: child_relative.to_string_lossy().replace('\\', "/"),
            absolute: child.path(),
            size: meta.len(),
            mode,
            mtime_ns,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn live_mode_mtime(meta: &fs::Metadata) -> (u32, u64) {
    use std::os::unix::fs::MetadataExt as _;
    let mode = meta.mode() & 0o7777;
    let mtime_ns = meta.mtime().max(0) as u64 * 1_000_000_000 + meta.mtime_nsec().max(0) as u64;
    (mode, mtime_ns)
}

#[cfg(not(unix))]
fn live_mode_mtime(meta: &fs::Metadata) -> (u32, u64) {
    let mode = if meta.permissions().readonly() {
        0o444
    } else {
        0o644
    };
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_nanos() as u64);
    (mode, mtime_ns)
}

// ---------------------------------------------------------------------------
// Status and report
// ---------------------------------------------------------------------------

/// State of the classification index relative to the live vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassifyIndexState {
    Fresh,
    Stale,
    Missing,
    Unreadable,
    Incompatible,
}

impl ClassifyIndexState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ClassifyIndexState::Fresh => "fresh",
            ClassifyIndexState::Stale => "stale",
            ClassifyIndexState::Missing => "missing",
            ClassifyIndexState::Unreadable => "unreadable",
            ClassifyIndexState::Incompatible => "incompatible",
        }
    }
}

/// Classification status (`limnium classify status`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassifyStatus {
    pub schema: u32,
    pub state: ClassifyIndexState,
    pub enabled_in_policy: bool,
    pub index_present: bool,
    pub encrypted: bool,
    pub index_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_ms: Option<u64>,
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    pub files_with_findings: u64,
    pub findings: u64,
    #[serde(default)]
    pub counts_by_category: BTreeMap<String, u64>,
    #[serde(default)]
    pub counts_by_rule: BTreeMap<String, u64>,
    pub scans: usize,
    pub custom_rules: usize,
    pub dictionary_terms: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

/// Classification index/status for `vault_dir`.
#[must_use]
pub fn status(vault_dir: &Path) -> ClassifyStatus {
    let config = ClassifyConfig::load(vault_dir).unwrap_or_default();
    let enabled_in_policy = Policy::load(vault_dir)
        .ok()
        .flatten()
        .is_some_and(|policy| policy.classification.enabled);
    let path = index_path(vault_dir);
    let present = path.exists();
    let base = ClassifyStatus {
        schema: CLASSIFICATION_REPORT_SCHEMA,
        state: if present {
            ClassifyIndexState::Fresh
        } else {
            ClassifyIndexState::Missing
        },
        enabled_in_policy,
        index_present: present,
        encrypted: present,
        index_path: path.to_string_lossy().to_string(),
        generated_ms: None,
        scanned_files: 0,
        scanned_bytes: 0,
        files_with_findings: 0,
        findings: 0,
        counts_by_category: BTreeMap::new(),
        counts_by_rule: BTreeMap::new(),
        scans: 0,
        custom_rules: config.custom_rules.len(),
        dictionary_terms: config.dictionary.len(),
        notice: None,
    };
    if !present {
        return base;
    }
    let index = match load_index(vault_dir) {
        Ok(Some(index)) => index,
        Ok(None) => return base,
        Err(error) => {
            let state = if error.to_string().contains("unsupported version")
                || error.to_string().contains("unexpected kind")
            {
                ClassifyIndexState::Incompatible
            } else {
                ClassifyIndexState::Unreadable
            };
            return ClassifyStatus {
                state,
                notice: Some(error.to_string()),
                ..base
            };
        }
    };
    let mut state = ClassifyIndexState::Fresh;
    let mut notice = None;
    if let Ok(head) = crate::catalog_anchor::read_catalog_head(vault_dir) {
        let mut latest: BTreeMap<String, u64> = BTreeMap::new();
        for snapshot in &head.snapshots {
            latest
                .entry(snapshot.source.clone())
                .and_modify(|current| {
                    if snapshot.seq > *current {
                        *current = snapshot.seq;
                    }
                })
                .or_insert(snapshot.seq);
        }
        let is_stale = index.latest_by_source.iter().any(|(source, seq)| {
            latest
                .get(source)
                .is_some_and(|latest_seq| latest_seq > seq)
        });
        if is_stale && !latest.is_empty() {
            state = ClassifyIndexState::Stale;
            notice = Some("new snapshots exist since the last classification scan".to_string());
        }
    }
    ClassifyStatus {
        state,
        generated_ms: Some(index.generated_ms),
        scanned_files: index.scanned_files,
        scanned_bytes: index.scanned_bytes,
        files_with_findings: index.files_with_findings,
        findings: index.findings,
        counts_by_category: index.counts_by_category.clone(),
        counts_by_rule: rule_counts(&index.entries),
        scans: index.history.len(),
        notice,
        ..base
    }
}

/// Growth summary versus the previous scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrowthSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_generated_ms: Option<u64>,
    pub previous_findings: u64,
    pub delta_findings: i64,
    pub delta_by_category: BTreeMap<String, i64>,
}

/// Policy view embedded in the report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyView {
    pub enabled: bool,
    pub categories: Vec<String>,
    pub search: DlpAction,
    pub display: DlpAction,
    pub export: DlpAction,
    pub share: DlpAction,
    pub agent: DlpAction,
    pub mcp: DlpAction,
    pub unexpected_paths: Vec<String>,
    pub stale_after_days: u32,
    pub alert_on_exfiltration: bool,
}

/// Reproducible classification report (`limnium classify report`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassificationReport {
    pub schema: u32,
    /// Index generation time (not report time): identical indexes yield
    /// byte-identical reports.
    pub generated_ms: u64,
    pub index_state: ClassifyIndexState,
    pub encrypted: bool,
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    pub files_with_findings: u64,
    pub findings: u64,
    pub counts_by_category: BTreeMap<String, u64>,
    pub counts_by_rule: BTreeMap<String, u64>,
    pub inventory: Vec<InventoryRow>,
    pub by_path: Vec<PathSummary>,
    pub growth: GrowthSummary,
    pub history: Vec<ScanSummary>,
    pub newly_exposed: Vec<ExposureRef>,
    pub unexpected: Vec<ExposureRef>,
    pub over_permissioned: Vec<InventoryRow>,
    pub stale: Vec<InventoryRow>,
    pub policy: PolicyView,
}

/// Per-path aggregate of findings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathSummary {
    pub source: String,
    pub path: String,
    pub origin: EntryOrigin,
    pub size: u64,
    pub findings: Vec<PathFindingSummary>,
    pub stale: bool,
    pub over_permissioned: bool,
    pub unexpected: bool,
}

/// One category/rule aggregate on a path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathFindingSummary {
    pub category: Category,
    pub rule: String,
    pub count: u64,
}

/// Build the deterministic report from the sealed index.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] when no index exists and
/// [`VaultError::Corrupt`] for an unreadable/tampered index.
type PathSummaryKey = (String, String, (u8, u64, String));

#[allow(clippy::too_many_lines)]
pub fn build_report(vault_dir: &Path) -> Result<ClassificationReport> {
    let index = load_index(vault_dir)?.ok_or_else(|| {
        VaultError::InvalidInput(
            "no classification index yet: run `limnium classify scan` first".to_string(),
        )
    })?;
    let policy = Policy::load(vault_dir)?
        .map(|policy| policy.classification)
        .unwrap_or_default();
    let config = ClassifyConfig::load(vault_dir).unwrap_or_default();
    let stale_after = effective_stale_days(&policy, &config);
    let inventory = inventory_rows(&index, &policy, stale_after);
    let mut by_path_map: BTreeMap<PathSummaryKey, PathSummary> = BTreeMap::new();
    let stale_cutoff_ms = index
        .generated_ms
        .saturating_sub(u64::from(stale_after).saturating_mul(86_400_000));
    for entry in &index.entries {
        let stale = entry.mtime_ns / 1_000_000 < stale_cutoff_ms;
        let over_permissioned = entry.mode & 0o044 != 0;
        let unexpected = unexpected_matches(&policy, &entry.path);
        by_path_map.insert(
            (
                entry.source.clone(),
                entry.path.clone(),
                entry.origin.sort_key(),
            ),
            PathSummary {
                source: entry.source.clone(),
                path: entry.path.clone(),
                origin: entry.origin.clone(),
                size: entry.size,
                findings: entry
                    .findings
                    .iter()
                    .map(|finding| PathFindingSummary {
                        category: finding.category,
                        rule: finding.rule.clone(),
                        count: finding.count,
                    })
                    .collect(),
                stale,
                over_permissioned,
                unexpected,
            },
        );
    }
    let mut by_path: Vec<PathSummary> = by_path_map.into_values().collect();
    by_path.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.origin.sort_key().cmp(&b.origin.sort_key()))
    });
    let (growth, history) = if index.history.len() >= 2 {
        let current = index
            .history
            .last()
            .cloned()
            .unwrap_or_else(|| ScanSummary {
                generated_ms: index.generated_ms,
                scanned_files: index.scanned_files,
                scanned_bytes: index.scanned_bytes,
                files_with_findings: index.files_with_findings,
                findings: index.findings,
                counts_by_category: index.counts_by_category.clone(),
            });
        let previous = &index.history[index.history.len() - 2];
        let mut delta_by_category = BTreeMap::new();
        let mut keys: BTreeSet<String> = current.counts_by_category.keys().cloned().collect();
        keys.extend(previous.counts_by_category.keys().cloned());
        for key in keys {
            let now = current.counts_by_category.get(&key).copied().unwrap_or(0) as i64;
            let before = previous.counts_by_category.get(&key).copied().unwrap_or(0) as i64;
            delta_by_category.insert(key, now - before);
        }
        (
            GrowthSummary {
                previous_generated_ms: Some(previous.generated_ms),
                previous_findings: previous.findings,
                delta_findings: current.findings as i64 - previous.findings as i64,
                delta_by_category,
            },
            index.history.clone(),
        )
    } else {
        (
            GrowthSummary {
                previous_generated_ms: None,
                previous_findings: 0,
                delta_findings: 0,
                delta_by_category: BTreeMap::new(),
            },
            index.history.clone(),
        )
    };
    let over_permissioned: Vec<InventoryRow> = inventory
        .iter()
        .filter(|row| row.over_permissioned)
        .cloned()
        .collect();
    let stale: Vec<InventoryRow> = inventory.iter().filter(|row| row.stale).cloned().collect();
    Ok(ClassificationReport {
        schema: CLASSIFICATION_REPORT_SCHEMA,
        generated_ms: index.generated_ms,
        index_state: status(vault_dir).state,
        encrypted: true,
        scanned_files: index.scanned_files,
        scanned_bytes: index.scanned_bytes,
        files_with_findings: index.files_with_findings,
        findings: index.findings,
        counts_by_category: index.counts_by_category.clone(),
        counts_by_rule: rule_counts(&index.entries),
        inventory,
        by_path,
        growth,
        history,
        newly_exposed: index.newly_exposed.clone(),
        unexpected: index.unexpected.clone(),
        over_permissioned,
        stale,
        policy: PolicyView {
            enabled: policy.enabled,
            categories: policy.categories.clone(),
            search: policy.search,
            display: policy.display,
            export: policy.export,
            share: policy.share,
            agent: policy.agent,
            mcp: policy.mcp,
            unexpected_paths: policy.unexpected_paths.clone(),
            stale_after_days: stale_after,
            alert_on_exfiltration: policy.alert_on_exfiltration,
        },
    })
}

// ---------------------------------------------------------------------------
// Policy integration helpers
// ---------------------------------------------------------------------------

/// Load the classification policy section (`policy.json`), or default.
///
/// # Errors
///
/// Returns an error for an unreadable or invalid `policy.json`.
pub fn load_policy(vault_dir: &Path) -> Result<ClassificationPolicy> {
    Ok(Policy::load(vault_dir)?
        .map(|policy| policy.classification)
        .unwrap_or_default())
}

/// Whether `category`/`rule` is in the policy's configured scope
/// (empty `scope` = every category/rule).
#[must_use]
pub fn in_policy_scope(scope: &[String], category: Category, rule: &str) -> bool {
    if scope.is_empty() {
        return true;
    }
    let rule_lower = rule.to_ascii_lowercase();
    scope.iter().any(|entry| {
        let normalized = entry.trim().to_ascii_lowercase();
        if normalized == rule_lower || normalized == category.as_str() {
            return true;
        }
        if let Some(wanted) = Category::parse(&normalized) {
            return wanted == category;
        }
        // Accept rule aliases (`secret_key` matches `private_key`/`entropy`
        // via category scope, handled above).
        false
    })
}

/// Classification tags (`category`, `rule`) for one entry matching the
/// policy scope, sorted and deduplicated.
fn entry_tags(entry: &ClassificationEntry, scope: &[String]) -> Vec<String> {
    let mut tags = BTreeSet::new();
    for finding in &entry.findings {
        if in_policy_scope(scope, finding.category, &finding.rule) {
            tags.insert(finding.category.as_str().to_string());
            tags.insert(finding.rule.clone());
        }
    }
    tags.into_iter().collect()
}

/// Per-`(source, path)` classification tags from the sealed index.
#[derive(Clone, Debug, Default)]
pub struct ClassificationTags {
    by_source_path: BTreeMap<(String, String), Vec<String>>,
    by_path: BTreeMap<String, Vec<String>>,
}

impl ClassificationTags {
    /// Load tags from the vault's classification index. A missing or
    /// unreadable index yields an empty tag map (never an error): search
    /// keeps working without a scan.
    #[must_use]
    pub fn load(vault_dir: &Path, scope: &[String]) -> Self {
        let Ok(Some(index)) = load_index(vault_dir) else {
            return Self::default();
        };
        let mut by_source_path = BTreeMap::new();
        let mut by_path: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for entry in &index.entries {
            let tags = entry_tags(entry, scope);
            if tags.is_empty() {
                continue;
            }
            by_source_path
                .entry((entry.source.clone(), entry.path.clone()))
                .or_insert_with(|| tags.clone());
            by_path.entry(entry.path.clone()).or_default().extend(tags);
        }
        Self {
            by_source_path,
            by_path: by_path
                .into_iter()
                .map(|(path, tags)| (path, tags.into_iter().collect()))
                .collect(),
        }
    }

    /// Tags for a hit; falls back to a path-only match for moved/merged
    /// sources.
    #[must_use]
    pub fn tags_for(&self, source: &str, path: &str) -> Vec<String> {
        if let Some(tags) = self
            .by_source_path
            .get(&(source.to_string(), path.to_string()))
        {
            return tags.clone();
        }
        self.by_path.get(path).cloned().unwrap_or_default()
    }

    /// Whether any tag matches the requested classification filter
    /// (normalized names).
    #[must_use]
    pub fn matches_filter(&self, source: &str, path: &str, filter: &[String]) -> bool {
        if filter.is_empty() {
            return true;
        }
        let tags = self.tags_for(source, path);
        if tags.is_empty() {
            return false;
        }
        filter.iter().any(|wanted| {
            let normalized = wanted.trim().to_ascii_lowercase();
            tags.iter().any(|tag| {
                tag == &normalized
                    || Category::parse(tag) == Category::parse(&normalized)
                        && Category::parse(&normalized).is_some()
            })
        })
    }
}

/// Classify bytes as UTF-8 text and return whether they contain findings
/// inside the policy scope. Binary (NUL / non-UTF-8) content has no
/// text findings.
///
/// # Errors
///
/// Returns an error when custom rules are invalid.
pub fn classify_bytes(
    bytes: &[u8],
    config: &ClassifyConfig,
    scope: &[String],
) -> Result<Vec<RuleHit>> {
    if bytes.contains(&0) {
        return Ok(Vec::new());
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Ok(Vec::new());
    };
    let compiled = config.compiled()?;
    let matches = all_matches(text, &compiled);
    let mut counts: BTreeMap<(Category, String), u64> = BTreeMap::new();
    for found in &matches {
        if in_policy_scope(scope, found.category, &found.rule) {
            *counts
                .entry((found.category, found.rule.clone()))
                .or_insert(0) += 1;
        }
    }
    Ok(counts
        .into_iter()
        .map(|((category, rule), count)| RuleHit {
            category,
            rule,
            count,
        })
        .collect())
}

/// One category/rule hit summary (never the value).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHit {
    pub category: Category,
    pub rule: String,
    pub count: u64,
}

/// Redact classified spans from bytes (UTF-8 text only). Returns the
/// original bytes unchanged when no match was found.
///
/// # Errors
///
/// Returns an error when custom rules are invalid.
pub fn redact_bytes(
    bytes: &[u8],
    config: &ClassifyConfig,
    scope: &[String],
) -> Result<(Vec<u8>, bool, Vec<RuleHit>)> {
    if bytes.contains(&0) {
        return Ok((bytes.to_vec(), false, Vec::new()));
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Ok((bytes.to_vec(), false, Vec::new()));
    };
    let compiled = config.compiled()?;
    let matches: Vec<RawMatch> = all_matches(text, &compiled)
        .into_iter()
        .filter(|found| in_policy_scope(scope, found.category, &found.rule))
        .collect();
    if matches.is_empty() {
        return Ok((bytes.to_vec(), false, Vec::new()));
    }
    let mut counts: BTreeMap<(Category, String), u64> = BTreeMap::new();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for found in &matches {
        out.push_str(&text[cursor..found.start]);
        let _ = write!(out, "[REDACTED:{}]", found.rule);
        cursor = found.end;
        *counts
            .entry((found.category, found.rule.clone()))
            .or_insert(0) += 1;
    }
    out.push_str(&text[cursor..]);
    let hits = counts
        .into_iter()
        .map(|((category, rule), count)| RuleHit {
            category,
            rule,
            count,
        })
        .collect();
    Ok((out.into_bytes(), true, hits))
}

/// Enforce a classification surface action (`share`, `export`, `mcp`, …)
/// over one file's bytes:
///
/// * `Allow` returns the bytes unchanged.
/// * `Redact` returns redacted text bytes when findings match; binary
///   content with no text findings passes unchanged.
/// * `Block` returns [`VaultError::PolicyRefused`] when findings match.
///
/// Never includes classified values in the error.
///
/// # Errors
///
/// Returns [`VaultError::PolicyRefused`] when the action blocks the
/// payload, or config errors for invalid custom rules.
pub fn enforce_bytes(
    bytes: &[u8],
    action: DlpAction,
    config: &ClassifyConfig,
    scope: &[String],
    surface: &str,
    label: &str,
) -> Result<(Vec<u8>, Vec<RuleHit>)> {
    let hits = classify_bytes(bytes, config, scope)?;
    if hits.is_empty() || action == DlpAction::Allow {
        return Ok((bytes.to_vec(), hits));
    }
    if action == DlpAction::Block {
        return Err(VaultError::PolicyRefused(format!(
            "{surface} blocked by classification policy: {label} matches {} ({} finding(s))",
            summarize_hits(&hits),
            hits.iter().map(|hit| hit.count).sum::<u64>(),
        )));
    }
    let (redacted, _, hits) = redact_bytes(bytes, config, scope)?;
    Ok((redacted, hits))
}

fn summarize_hits(hits: &[RuleHit]) -> String {
    let names: Vec<&str> = hits.iter().map(|hit| hit.rule.as_str()).collect();
    names.join(", ")
}

/// DLP decision for the air-gap vault export: refuse a raw vault copy
/// when the policy blocks exports and the sealed inventory has matching
/// findings. Returns the number of matching findings (0 = allowed).
///
/// # Errors
///
/// Returns [`VaultError::PolicyRefused`] on a block decision or a
/// corrupt index when classification is enabled.
pub fn export_decision(vault_dir: &Path, policy: &Policy) -> Result<u64> {
    let classification = &policy.classification;
    if !classification.enabled || classification.export == DlpAction::Allow {
        return Ok(0);
    }
    let Some(index) = load_index(vault_dir)? else {
        return Ok(0);
    };
    let matching: u64 = index
        .entries
        .iter()
        .flat_map(|entry| entry.findings.iter())
        .filter(|finding| {
            in_policy_scope(&classification.categories, finding.category, &finding.rule)
        })
        .map(|finding| finding.count)
        .sum();
    if matching == 0 {
        return Ok(0);
    }
    let message = format!(
        "export of raw vault data matches {} classified finding(s) by classification policy; \
         the policy action is `{}` (lower it or exempt the data to export)",
        matching,
        classification.export.as_str()
    );
    if classification.alert_on_exfiltration {
        let _ = record_alert(
            vault_dir,
            crate::notify::AlertKind::DataExfiltration,
            &format!("export blocked by classification policy: {matching} finding(s)"),
            &[
                ("surface".to_string(), serde_json::Value::from("export")),
                ("findings".to_string(), serde_json::Value::from(matching)),
            ],
            crate::now_ms(),
        );
    }
    Err(VaultError::PolicyRefused(message))
}

/// Legacy placeholder kept for callers; use [`record_dlp_block`].
pub fn alert_blocked(surface: &str, detail: &str, now_ms: u64) {
    let _ = (surface, detail, now_ms);
}

/// Record a DLP exfiltration block alert in the vault alert center and
/// return whether it was persisted. The message/detail never include
/// classified values or paths beyond the caller-provided label.
#[must_use]
pub fn record_dlp_block(vault_dir: &Path, surface: &str, label: &str, now_ms: u64) -> bool {
    record_alert(
        vault_dir,
        crate::notify::AlertKind::DataExfiltration,
        &format!("{surface} blocked by classification policy: {label}"),
        &[("surface".to_string(), serde_json::Value::from(surface))],
        now_ms,
    )
    .is_ok()
}

/// Append one alert record to the vault alert center (`alerts.json`).
///
/// # Errors
///
/// Returns I/O/JSON errors from saving the alert file.
pub fn record_alert(
    vault_dir: &Path,
    kind: crate::notify::AlertKind,
    message: &str,
    details: &[(String, serde_json::Value)],
    now_ms: u64,
) -> Result<()> {
    let mut event = crate::notify::AlertEvent::new(kind, message);
    for (key, value) in details {
        event = event.with_detail(key, value.clone());
    }
    crate::notify::record_alert_event(vault_dir, &event, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ClassifyConfig {
        ClassifyConfig::default()
    }

    #[test]
    fn categories_and_rules_parse() {
        assert_eq!(Category::parse("PII"), Some(Category::Pii));
        assert_eq!(Category::parse("secret-key"), Some(Category::SecretKey));
        assert_eq!(Category::parse("nope"), None);
        let list = Category::parse_list("pii, credit_card, custom:internal").expect("list");
        assert_eq!(list, vec!["credit_card", "custom:internal", "pii"]);
        assert!(Category::parse_list("nonsense").is_err());
    }

    #[test]
    fn builtin_detectors_find_and_redact() {
        let text = "Email alice@example.com card 4111 1111 1111 1111 iban DE89370400440532013000 ssn 123-45-6789 phone +1 415 555 0100 passport A12345678 key sk-ant-abcdefghijklmnopqrstuvwxyz0123456789 jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c password: SuperSecret123!";
        let found = scan_text(text, &config()).expect("scan");
        let rules: BTreeSet<&str> = found.iter().map(|d| d.rule.as_str()).collect();
        assert!(rules.contains(RULE_EMAIL), "{rules:?}");
        assert!(rules.contains(RULE_CREDIT_CARD), "{rules:?}");
        assert!(rules.contains(RULE_IBAN), "{rules:?}");
        assert!(rules.contains(RULE_SSN), "{rules:?}");
        assert!(rules.contains(RULE_PHONE), "{rules:?}");
        assert!(rules.contains(RULE_PASSPORT), "{rules:?}");
        assert!(rules.contains(RULE_API_KEY), "{rules:?}");
        assert!(rules.contains(RULE_JWT), "{rules:?}");
        assert!(rules.contains(RULE_PASSWORD), "{rules:?}");
        let redacted = redact_text(text, &config()).expect("redact");
        for secret in [
            "alice@example.com",
            "4111 1111 1111 1111",
            "DE89370400440532013000",
            "123-45-6789",
            "A12345678",
            "sk-ant-abcdefghijklmnopqrstuvwxyz0123456789",
            "SuperSecret123!",
        ] {
            assert!(!redacted.text.contains(secret), "leaked {secret}");
        }
        assert!(redacted.text.contains("[REDACTED:email]"));
        assert!(redacted.redacted >= 8);
    }

    #[test]
    fn private_keys_health_and_entropy_detected() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----";
        let found = scan_text(pem, &config()).expect("private key");
        assert!(found
            .iter()
            .any(|d| d.rule == RULE_PRIVATE_KEY && d.category == Category::SecretKey));
        let health = "Patient: Jane Doe\nDiagnosis: hypertension\nMRN: 12345678";
        let found = scan_text(health, &config()).expect("health");
        assert!(found
            .iter()
            .any(|d| d.rule == RULE_HEALTH_RECORD && d.category == Category::Health));
        let token = "api_token: 9fQ2xLm7Vb3Zp8Rt5Yw1Kc6Hn4Sd0Gj2";
        let found = scan_text(token, &config()).expect("entropy");
        assert!(found
            .iter()
            .any(|d| d.rule == RULE_ENTROPY || d.rule == RULE_PASSWORD || d.rule == RULE_API_KEY));
        let redacted = redact_text(token, &config()).expect("redact entropy");
        assert!(!redacted.text.contains("9fQ2xLm7Vb3Zp8Rt5Yw1Kc6Hn4Sd0Gj2"));
    }

    #[test]
    fn false_positive_controls_hold() {
        let negative = "This document describes how backup retention works. \
            Contact support@example with no TLD is not an email. \
            Date 2026-12-31 and order 1234-5678 are not cards. \
            password: required and password = env:PASSWORD are placeholders. \
            UUID 550e8400-e29b-41d4-a716-446655440000 is an identifier. \
            sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let found = scan_text(negative, &config()).expect("negative");
        assert!(found.is_empty(), "unexpected detections: {found:?}");
    }

    #[test]
    fn custom_regex_and_dictionary_rules_apply() {
        let config = ClassifyConfig {
            custom_rules: vec![CustomRule {
                name: "employee_id".to_string(),
                category: Category::Pii,
                pattern: r"\bEMP-[0-9]{5}\b".to_string(),
                confidence: 0.9,
            }],
            dictionary: vec![DictionaryTerm {
                name: "project_codename".to_string(),
                category: Category::Custom,
                words: vec!["bluefin".to_string()],
                confidence: 0.95,
            }],
            ..ClassifyConfig::default()
        };
        let found = scan_text("EMP-12345 and BLUEFIN launch", &config).expect("custom");
        assert!(found.iter().any(|d| d.rule == "custom:employee_id"));
        assert!(found.iter().any(|d| d.rule == "custom:project_codename"));
        let redacted = redact_text("EMP-12345 and BLUEFIN launch", &config).expect("redact");
        assert!(!redacted.text.contains("EMP-12345"));
        assert!(!redacted.text.to_ascii_lowercase().contains("bluefin"));
    }

    #[test]
    fn index_seals_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-classify-unit-{}-{}",
            std::process::id(),
            crate::now_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let index = ClassificationIndex {
            kind: CLASSIFICATION_INDEX_KIND.to_string(),
            version: CLASSIFICATION_INDEX_VERSION,
            generated_ms: 1_700_000_000_000,
            scanned_snapshots: vec![1],
            scanned_live_roots: Vec::new(),
            latest_by_source: BTreeMap::new(),
            scanned_files: 1,
            scanned_bytes: 10,
            skipped_files: 0,
            files_with_findings: 1,
            findings: 1,
            counts_by_category: BTreeMap::from([("pii".to_string(), 1)]),
            entries: vec![ClassificationEntry {
                source: "/src".to_string(),
                path: "secrets/creds.txt".to_string(),
                origin: EntryOrigin::Snapshot { seq: 1 },
                size: 10,
                mode: 0o600,
                mtime_ns: 0,
                content_key: None,
                findings: vec![EntryFinding {
                    category: Category::Pii,
                    rule: RULE_EMAIL.to_string(),
                    count: 1,
                    confidence: 0.9,
                    fingerprint: "f".repeat(64),
                }],
            }],
            newly_exposed: Vec::new(),
            unexpected: Vec::new(),
            history: Vec::new(),
            rebuilt: false,
        };
        save_index(&dir, &index).expect("save");
        let raw = fs::read(index_path(&dir)).expect("read sealed");
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains(SEALED_CLASSIFICATION_FORMAT));
        assert!(!text.contains("secrets/creds.txt"), "path leaked at rest");
        assert!(!text.contains("alice@example.com"));
        let loaded = load_index(&dir).expect("load").expect("present");
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.findings, 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
