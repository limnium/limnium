//! Data residency and sovereignty policy engine (#295).
//!
//! A vault may declare a residency policy (`<vault>/residency.json`):
//! the home region, the regions allowed to store or process vault data,
//! an air-gap/sovereign switch, and per-provider and per-source rules
//! (provider region, read/write switches, allowed source regions, an
//! egress budget). Every remote provider read/write routed through
//! [`crate::provider_route::ProviderRouter`] is evaluated against the
//! policy before any data moves; the decision is appended to the
//! hash-chained egress ledger (`<vault>/egress-ledger.jsonl`) whether it
//! was allowed or refused, so the residency report and compliance packs
//! carry tamper-evident evidence.
//!
//! Without a policy file nothing is enforced (existing vaults are
//! unaffected); `limnium residency apply` verifies and installs one. The
//! policy cannot attest the provider's physical infrastructure location —
//! it enforces the region the operator declared for each provider.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};
use crate::vault::atomic_write;
use crate::vaultkeys::blake3_hex;

/// Residency policy file inside the vault directory.
pub const RESIDENCY_POLICY_FILE: &str = "residency.json";
/// Supported residency policy schema version.
pub const RESIDENCY_POLICY_VERSION: u32 = 1;
/// Append-only hash-chained egress ledger inside the vault directory.
pub const EGRESS_LEDGER_FILE: &str = "egress-ledger.jsonl";
/// Schema version of one egress ledger entry.
pub const EGRESS_LEDGER_VERSION: u32 = 1;
/// Reporting window for `max_egress_bytes_30d`.
pub const EGRESS_WINDOW_MS: u64 = 30 * 86_400_000;
/// Maximum denial entries listed in a residency report.
const MAX_REPORT_DENIALS: usize = 50;

const fn default_true() -> bool {
    true
}

/// Direction of a provider operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Read,
    Write,
}

impl Direction {
    /// Parse `read` or `write`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            _ => None,
        }
    }

    /// Wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

/// Per-provider residency rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderResidency {
    /// Region the provider's storage is declared to be in.
    pub region: String,
    /// Source regions whose data this provider may receive (empty = any
    /// source region allowed by the policy).
    #[serde(default)]
    pub allowed_source_regions: Vec<String>,
    /// Permit writes to this provider (default true).
    #[serde(default = "default_true")]
    pub allow_writes: bool,
    /// Permit reads from this provider (default true).
    #[serde(default = "default_true")]
    pub allow_reads: bool,
    /// Rolling 30-day read egress budget in bytes (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_egress_bytes_30d: Option<u64>,
}

/// Per-source residency rules (source path or identifier).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceResidency {
    /// Region the source data belongs to.
    pub region: String,
    /// Providers allowed to store this source's data (empty = any
    /// provider allowed by the policy).
    #[serde(default)]
    pub allowed_providers: Vec<String>,
}

/// Vault residency policy (`<vault>/residency.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidencyPolicy {
    /// Schema version (must be [`RESIDENCY_POLICY_VERSION`]).
    pub version: u32,
    /// Region of the vault owner; implicitly allowed.
    pub home_region: String,
    /// Additional regions allowed to store or process vault data.
    #[serde(default)]
    pub allowed_regions: Vec<String>,
    /// Refuse operations that violate the policy (default true). When
    /// false the policy is audit-only: decisions are recorded but not
    /// enforced.
    #[serde(default = "default_true")]
    pub enforce: bool,
    /// Air-gap/sovereign mode: refuse every remote provider operation.
    #[serde(default)]
    pub air_gap: bool,
    /// Per-provider rules keyed by provider id (as in `providers.json`).
    #[serde(default)]
    pub providers: BTreeMap<String, ProviderResidency>,
    /// Per-source rules keyed by source path or identifier.
    #[serde(default)]
    pub sources: BTreeMap<String, SourceResidency>,
}

impl ResidencyPolicy {
    /// Parse and validate a policy JSON document.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for malformed JSON or an
    /// unsupported version and [`VaultError::InvalidInput`] for
    /// semantic validation failures.
    pub fn parse(text: &str) -> Result<Self> {
        let policy: Self = serde_json::from_str(text)
            .map_err(|e| VaultError::Corrupt(format!("residency policy: {e}")))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Load `<vault>/residency.json`, or `None` when absent.
    ///
    /// # Errors
    ///
    /// Propagates I/O, parse, and validation errors.
    pub fn load(vault_dir: &Path) -> Result<Option<Self>> {
        let path = vault_dir.join(RESIDENCY_POLICY_FILE);
        if !path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path)?;
        Self::parse(&text).map(Some)
    }

    /// Serialize canonically (pretty JSON, trailing newline).
    ///
    /// # Errors
    ///
    /// Propagates serialization errors.
    pub fn to_json(&self) -> Result<String> {
        let mut text = serde_json::to_string_pretty(self)
            .map_err(|e| VaultError::Corrupt(format!("serialize residency policy: {e}")))?;
        text.push('\n');
        Ok(text)
    }

    /// Validate the policy before it is saved or enforced.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] on unsupported version,
    /// empty regions, duplicate allowed regions, or provider/source
    /// rules that can never be satisfied.
    pub fn validate(&self) -> Result<()> {
        if self.version != RESIDENCY_POLICY_VERSION {
            return Err(VaultError::InvalidInput(format!(
                "unsupported residency policy version {} (expected {RESIDENCY_POLICY_VERSION})",
                self.version
            )));
        }
        if self.home_region.trim().is_empty() {
            return Err(VaultError::InvalidInput(
                "residency policy: home_region must not be empty".to_string(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for region in &self.allowed_regions {
            if region.trim().is_empty() {
                return Err(VaultError::InvalidInput(
                    "residency policy: allowed_regions must not contain empty values".to_string(),
                ));
            }
            if !seen.insert(region) {
                return Err(VaultError::InvalidInput(format!(
                    "residency policy: duplicate allowed region `{region}`"
                )));
            }
        }
        let allowed: std::collections::BTreeSet<&str> = self
            .allowed_regions
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(self.home_region.as_str()))
            .collect();
        for (id, provider) in &self.providers {
            if id.trim().is_empty() || provider.region.trim().is_empty() {
                return Err(VaultError::InvalidInput(
                    "residency policy: provider id and region must not be empty".to_string(),
                ));
            }
            if !allowed.contains(provider.region.as_str()) {
                return Err(VaultError::InvalidInput(format!(
                    "residency policy: provider `{id}` region `{}` is not in allowed_regions",
                    provider.region
                )));
            }
            for source_region in &provider.allowed_source_regions {
                if !allowed.contains(source_region.as_str()) {
                    return Err(VaultError::InvalidInput(format!(
                        "residency policy: provider `{id}` allows source region `{source_region}` \
                         which is not in allowed_regions"
                    )));
                }
            }
            if !provider.allow_reads && !provider.allow_writes {
                return Err(VaultError::InvalidInput(format!(
                    "residency policy: provider `{id}` disables both reads and writes"
                )));
            }
        }
        for (source, rule) in &self.sources {
            if source.trim().is_empty() || rule.region.trim().is_empty() {
                return Err(VaultError::InvalidInput(
                    "residency policy: source id and region must not be empty".to_string(),
                ));
            }
            if !allowed.contains(rule.region.as_str()) {
                return Err(VaultError::InvalidInput(format!(
                    "residency policy: source `{source}` region `{}` is not in allowed_regions",
                    rule.region
                )));
            }
            for provider in &rule.allowed_providers {
                if !self.providers.contains_key(provider) {
                    return Err(VaultError::InvalidInput(format!(
                        "residency policy: source `{source}` names unknown provider `{provider}`"
                    )));
                }
            }
        }
        // An air-gap vault may keep a dormant provider catalogue; the
        // warning is surfaced in reports rather than rejected here.
        Ok(())
    }

    /// Validate and save `<vault>/residency.json` atomically.
    ///
    /// # Errors
    ///
    /// Propagates validation, serialization, and I/O errors.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        self.validate()?;
        let text = self.to_json()?;
        atomic_write(&vault_dir.join(RESIDENCY_POLICY_FILE), text.as_bytes())
    }

    /// BLAKE3 (hex) digest of the canonical serialized policy.
    ///
    /// # Errors
    ///
    /// Propagates serialization errors.
    pub fn digest(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| VaultError::Corrupt(format!("serialize residency policy: {e}")))?;
        Ok(blake3_hex(&bytes))
    }

    /// All regions allowed to hold or process vault data (`allowed_regions`
    /// plus `home_region`), sorted and deduplicated.
    #[must_use]
    pub fn effective_allowed_regions(&self) -> Vec<String> {
        let mut regions: Vec<String> = self.allowed_regions.clone();
        regions.push(self.home_region.clone());
        regions.sort();
        regions.dedup();
        regions
    }

    /// Find the source rule for `source`: exact key first, then the
    /// longest path-prefix key (`src` covers `src/sub/file`).
    #[must_use]
    pub fn source_rule(&self, source: Option<&str>) -> Option<(&str, &SourceResidency)> {
        let source = source?;
        let normalized = source.replace('\\', "/");
        let mut best: Option<(&str, &SourceResidency)> = None;
        for (key, rule) in &self.sources {
            let probe = key.replace('\\', "/");
            let matches = normalized == probe
                || normalized
                    .strip_prefix(&probe)
                    .is_some_and(|rest| rest.starts_with('/'));
            if matches {
                let better = best.is_none_or(|(current, _)| probe.len() > current.len());
                if better {
                    best = Some((key.as_str(), rule));
                }
            }
        }
        best
    }
}

/// One provider operation to evaluate against a residency policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResidencyRequest {
    pub provider: String,
    pub direction: Direction,
    /// Source path/identifier the data originates from (optional).
    pub source: Option<String>,
    pub bytes: u64,
}

impl ResidencyRequest {
    /// Build a request.
    #[must_use]
    pub fn new(
        provider: impl Into<String>,
        direction: Direction,
        source: Option<&str>,
        bytes: u64,
    ) -> Self {
        Self {
            provider: provider.into(),
            direction,
            source: source.map(str::to_string),
            bytes,
        }
    }
}

/// Outcome of evaluating one operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidencyDecision {
    pub provider: String,
    pub region: Option<String>,
    pub direction: Direction,
    pub source: Option<String>,
    pub source_region: Option<String>,
    pub bytes: u64,
    /// Whether the operation is permitted.
    pub allowed: bool,
    /// True when policy violations actually block (enforce or air-gap).
    pub enforced: bool,
    pub air_gap: bool,
    pub reason: String,
}

/// Evaluate `request` against the policy. `recent_egress_bytes` is the
/// provider's allowed read egress in the rolling 30-day window, used for
/// `max_egress_bytes_30d`.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn evaluate_request(
    policy: &ResidencyPolicy,
    request: &ResidencyRequest,
    recent_egress_bytes: u64,
) -> ResidencyDecision {
    let allowed_regions = policy.effective_allowed_regions();
    let provider = policy.providers.get(&request.provider);
    let region = provider.map(|rule| rule.region.clone());
    let source_rule = policy.source_rule(request.source.as_deref());
    let source_region = source_rule.map(|(_, rule)| rule.region.clone());
    let enforced = policy.enforce || policy.air_gap;

    let mut violations: Vec<String> = Vec::new();
    if policy.air_gap {
        violations.push(format!(
            "air-gap policy forbids remote {} on provider `{}`",
            request.direction.as_str(),
            request.provider
        ));
    } else {
        match provider {
            None => {
                if policy.enforce {
                    violations.push(format!(
                        "provider `{}` is not declared in the residency policy",
                        request.provider
                    ));
                }
            }
            Some(rule) => {
                if !allowed_regions.contains(&rule.region) {
                    violations.push(format!(
                        "provider `{}` region `{}` is not allowed (allowed: {})",
                        request.provider,
                        rule.region,
                        allowed_regions.join(", ")
                    ));
                }
                if request.direction == Direction::Write && !rule.allow_writes {
                    violations.push(format!(
                        "provider `{}` denies writes by policy",
                        request.provider
                    ));
                }
                if request.direction == Direction::Read && !rule.allow_reads {
                    violations.push(format!(
                        "provider `{}` denies reads by policy",
                        request.provider
                    ));
                }
                if let Some(source_region) = &source_region {
                    if !rule.allowed_source_regions.is_empty()
                        && !rule.allowed_source_regions.contains(source_region)
                    {
                        violations.push(format!(
                            "provider `{}` may not receive data from region `{source_region}`",
                            request.provider
                        ));
                    }
                }
                if request.direction == Direction::Read {
                    if let Some(limit) = rule.max_egress_bytes_30d {
                        if recent_egress_bytes.saturating_add(request.bytes) > limit {
                            violations.push(format!(
                                "provider `{}` 30-day egress budget exceeded: {} + {} > {} bytes",
                                request.provider, recent_egress_bytes, request.bytes, limit
                            ));
                        }
                    }
                }
            }
        }
        if request.source.is_some() {
            match source_rule {
                None => {
                    if policy.enforce {
                        violations.push(format!(
                            "source `{}` is not declared in the residency policy",
                            request.source.as_deref().unwrap_or("")
                        ));
                    }
                }
                Some((key, rule)) => {
                    if !allowed_regions.contains(&rule.region) {
                        violations.push(format!(
                            "source `{key}` region `{}` is not allowed",
                            rule.region
                        ));
                    }
                    if !rule.allowed_providers.is_empty()
                        && !rule.allowed_providers.contains(&request.provider)
                    {
                        violations.push(format!(
                            "source `{key}` may not use provider `{}` (allowed: {})",
                            request.provider,
                            rule.allowed_providers.join(", ")
                        ));
                    }
                }
            }
        }
    }

    let (allowed, reason) = if violations.is_empty() {
        (
            true,
            match &region {
                Some(region) => format!(
                    "allowed: provider `{}` region `{region}` permitted",
                    request.provider
                ),
                None => format!(
                    "allowed: provider `{}` not restricted (audit-only policy)",
                    request.provider
                ),
            },
        )
    } else if enforced {
        (false, violations.join("; "))
    } else {
        (
            true,
            format!(
                "audit-only (would refuse under enforce): {}",
                violations.join("; ")
            ),
        )
    };
    ResidencyDecision {
        provider: request.provider.clone(),
        region,
        direction: request.direction,
        source: request.source.clone(),
        source_region,
        bytes: request.bytes,
        allowed,
        enforced,
        air_gap: policy.air_gap,
        reason,
    }
}

/// One egress-ledger record (allowed or refused provider decision).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressLedgerEntry {
    pub version: u32,
    pub ts_ms: u64,
    pub provider: String,
    pub region: Option<String>,
    pub direction: Direction,
    pub source: Option<String>,
    pub source_region: Option<String>,
    pub bytes: u64,
    pub allowed: bool,
    pub enforced: bool,
    pub air_gap: bool,
    pub reason: String,
    pub prev_hash: String,
    pub hash: String,
}

impl EgressLedgerEntry {
    /// Build an entry from a decision (hashes are filled by
    /// [`append_egress_entry`]).
    #[must_use]
    pub fn from_decision(ts_ms: u64, decision: &ResidencyDecision, prev_hash: String) -> Self {
        Self {
            version: EGRESS_LEDGER_VERSION,
            ts_ms,
            provider: decision.provider.clone(),
            region: decision.region.clone(),
            direction: decision.direction,
            source: decision.source.clone(),
            source_region: decision.source_region.clone(),
            bytes: decision.bytes,
            allowed: decision.allowed,
            enforced: decision.enforced,
            air_gap: decision.air_gap,
            reason: decision.reason.clone(),
            prev_hash,
            hash: String::new(),
        }
    }

    fn compute_hash(&self) -> Result<String> {
        let mut unsigned = self.clone();
        unsigned.hash.clear();
        let bytes = serde_json::to_vec(&unsigned)
            .map_err(|e| VaultError::Corrupt(format!("serialize egress entry: {e}")))?;
        Ok(blake3_hex(&bytes))
    }
}

/// The genesis `prev_hash` of an empty ledger.
#[must_use]
pub fn genesis_hash() -> String {
    "0".repeat(64)
}

/// Load the egress ledger (empty when the file does not exist).
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when a line is not a valid entry.
pub fn load_egress_ledger(vault_dir: &Path) -> Result<Vec<EgressLedgerEntry>> {
    let path = vault_dir.join(EGRESS_LEDGER_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry: EgressLedgerEntry = serde_json::from_str(line).map_err(|e| {
            VaultError::Corrupt(format!(
                "{EGRESS_LEDGER_FILE}:{}: invalid entry: {e}",
                index + 1
            ))
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Append `entry` to `<vault>/egress-ledger.jsonl` with its hash chain
/// linked to the current tail. The caller is responsible for
/// serializing concurrent appends (the router enforcer holds a mutex).
///
/// # Errors
///
/// Propagates ledger read, serialization, and I/O errors.
pub fn append_egress_entry(
    vault_dir: &Path,
    mut entry: EgressLedgerEntry,
) -> Result<EgressLedgerEntry> {
    let existing = load_egress_ledger(vault_dir)?;
    let prev_hash = existing
        .last()
        .map_or_else(genesis_hash, |last| last.hash.clone());
    entry.version = EGRESS_LEDGER_VERSION;
    entry.prev_hash = prev_hash;
    entry.hash = entry.compute_hash()?;
    let line = serde_json::to_string(&entry)
        .map_err(|e| VaultError::Corrupt(format!("serialize egress entry: {e}")))?;
    let path = vault_dir.join(EGRESS_LEDGER_FILE);
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(file, "{line}")?;
    Ok(entry)
}

/// Result of verifying the egress ledger hash chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressLedgerVerification {
    pub entries: usize,
    pub valid: bool,
    pub errors: Vec<String>,
    pub head_hash: Option<String>,
}

/// Verify the egress ledger hash chain and every entry's hash.
///
/// # Errors
///
/// Returns an error when the ledger cannot be read/parsed; chain
/// mismatches are reported in [`EgressLedgerVerification::errors`].
pub fn verify_egress_ledger(vault_dir: &Path) -> Result<EgressLedgerVerification> {
    let entries = load_egress_ledger(vault_dir)?;
    let mut errors = Vec::new();
    let mut expected_prev = genesis_hash();
    for (index, entry) in entries.iter().enumerate() {
        if entry.version != EGRESS_LEDGER_VERSION {
            errors.push(format!(
                "entry {}: unsupported version {}",
                index + 1,
                entry.version
            ));
        }
        if entry.prev_hash != expected_prev {
            errors.push(format!(
                "entry {}: prev_hash mismatch (expected {}, found {})",
                index + 1,
                expected_prev,
                entry.prev_hash
            ));
        }
        match entry.compute_hash() {
            Ok(hash) if hash == entry.hash => {}
            Ok(hash) => errors.push(format!(
                "entry {}: hash mismatch (expected {}, found {})",
                index + 1,
                hash,
                entry.hash
            )),
            Err(error) => errors.push(format!("entry {}: {error}", index + 1)),
        }
        expected_prev.clone_from(&entry.hash);
    }
    Ok(EgressLedgerVerification {
        entries: entries.len(),
        valid: errors.is_empty(),
        errors,
        head_hash: entries.last().map(|entry| entry.hash.clone()),
    })
}

/// Compute a provider's allowed read egress in the rolling 30-day window.
fn recent_read_egress(entries: &[EgressLedgerEntry], provider: &str, now_ms: u64) -> u64 {
    entries
        .iter()
        .filter(|entry| {
            entry.allowed
                && entry.direction == Direction::Read
                && entry.provider == provider
                && entry.ts_ms.saturating_add(EGRESS_WINDOW_MS) > now_ms
        })
        .fold(0u64, |total, entry| total.saturating_add(entry.bytes))
}

/// Read-only evaluation against `policy` and the existing ledger (no
/// ledger entry is written). Used by `limnium residency check --dry-run`.
///
/// # Errors
///
/// Propagates ledger load errors.
pub fn evaluate_operation(
    vault_dir: &Path,
    policy: &ResidencyPolicy,
    request: &ResidencyRequest,
    now_ms: u64,
) -> Result<ResidencyDecision> {
    let entries = load_egress_ledger(vault_dir)?;
    let recent = recent_read_egress(&entries, &request.provider, now_ms);
    Ok(evaluate_request(policy, request, recent))
}

/// Enforces a residency policy for provider operations and records every
/// decision in the egress ledger. Held by [`crate::provider_route::ProviderRouter`].
#[derive(Debug)]
pub struct ResidencyEnforcer {
    vault_dir: PathBuf,
    policy: ResidencyPolicy,
    lock: Mutex<()>,
}

impl ResidencyEnforcer {
    /// Build an enforcer for `policy` on the vault at `vault_dir`.
    #[must_use]
    pub fn new(vault_dir: &Path, policy: ResidencyPolicy) -> Self {
        Self {
            vault_dir: vault_dir.to_path_buf(),
            policy,
            lock: Mutex::new(()),
        }
    }

    /// The enforced policy.
    #[must_use]
    pub fn policy(&self) -> &ResidencyPolicy {
        &self.policy
    }

    /// Evaluate and record one provider operation. A refused decision is
    /// also recorded (as evidence) before it is returned.
    ///
    /// # Errors
    ///
    /// Propagates ledger load/append errors and lock poisoning.
    pub fn enforce(&self, request: &ResidencyRequest, now_ms: u64) -> Result<ResidencyDecision> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| VaultError::Corrupt("residency ledger lock poisoned".to_string()))?;
        let entries = load_egress_ledger(&self.vault_dir)?;
        let recent = recent_read_egress(&entries, &request.provider, now_ms);
        let decision = evaluate_request(&self.policy, request, recent);
        let prev_hash = entries
            .last()
            .map_or_else(genesis_hash, |last| last.hash.clone());
        let entry = EgressLedgerEntry::from_decision(now_ms, &decision, prev_hash);
        append_egress_entry(&self.vault_dir, entry)?;
        Ok(decision)
    }
}

/// Ledger summary embedded in reports and compliance packs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidencyLedgerSummary {
    pub entries: usize,
    pub allowed: usize,
    pub denied: usize,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub valid: bool,
    pub head_hash: Option<String>,
    pub errors: Vec<String>,
}

/// Per-provider summary in the residency report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderResidencySummary {
    pub id: String,
    pub region: Option<String>,
    pub allow_writes: bool,
    pub allow_reads: bool,
    pub max_egress_bytes_30d: Option<u64>,
    pub ledger_entries: usize,
    pub allowed: usize,
    pub denied: usize,
    pub bytes_read: u64,
    pub bytes_written: u64,
}

/// Residency report (`limnium residency report` / compliance evidence).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidencyReport {
    pub version: u32,
    pub generated_ms: u64,
    pub policy_present: bool,
    pub policy_digest: Option<String>,
    pub policy: Option<ResidencyPolicy>,
    pub ledger: ResidencyLedgerSummary,
    pub providers: Vec<ProviderResidencySummary>,
    pub denials: Vec<EgressLedgerEntry>,
    pub warnings: Vec<String>,
}

impl ResidencyReport {
    /// Render the report as GitHub-flavored Markdown.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# Limnium data residency report\n");
        let _ = writeln!(out, "- Generated: {} ms", self.generated_ms);
        let _ = writeln!(out, "- Policy present: {}", self.policy_present);
        if let Some(digest) = &self.policy_digest {
            let _ = writeln!(out, "- Policy digest: `{digest}`");
        }
        if let Some(policy) = &self.policy {
            let _ = writeln!(
                out,
                "- Home region: `{}`; allowed regions: {}; enforce: {}; air-gap: {}",
                policy.home_region,
                if policy.allowed_regions.is_empty() {
                    "(home only)".to_string()
                } else {
                    policy.allowed_regions.join(", ")
                },
                policy.enforce,
                policy.air_gap
            );
        }
        let _ = writeln!(
            out,
            "- Egress ledger: {} entries ({} allowed, {} denied), {} bytes read, {} bytes written, chain valid: {}\n",
            self.ledger.entries,
            self.ledger.allowed,
            self.ledger.denied,
            self.ledger.bytes_read,
            self.ledger.bytes_written,
            self.ledger.valid
        );
        if !self.providers.is_empty() {
            let _ = writeln!(out, "| Provider | Region | Reads | Writes | Entries | Denied | Bytes read | Bytes written |");
            let _ = writeln!(out, "|---|---|---|---|---|---|---|---|");
            for provider in &self.providers {
                let _ = writeln!(
                    out,
                    "| `{}` | {} | {} | {} | {} | {} | {} | {} |",
                    provider.id,
                    provider.region.as_deref().unwrap_or("-"),
                    provider.allow_reads,
                    provider.allow_writes,
                    provider.ledger_entries,
                    provider.denied,
                    provider.bytes_read,
                    provider.bytes_written
                );
            }
            let _ = writeln!(out);
        }
        if !self.denials.is_empty() {
            let _ = writeln!(out, "## Denied operations\n");
            for entry in &self.denials {
                let _ = writeln!(
                    out,
                    "- {} ms: {} on `{}` ({} bytes): {}",
                    entry.ts_ms,
                    entry.direction.as_str(),
                    entry.provider,
                    entry.bytes,
                    entry.reason
                );
            }
            let _ = writeln!(out);
        }
        if !self.warnings.is_empty() {
            let _ = writeln!(out, "## Warnings\n");
            for warning in &self.warnings {
                let _ = writeln!(out, "- {warning}");
            }
            let _ = writeln!(out);
        }
        out
    }
}

/// Build the residency report from `<vault>/residency.json` and
/// `<vault>/egress-ledger.jsonl`.
///
/// # Errors
///
/// Propagates policy parse/validation and ledger load errors.
#[allow(clippy::too_many_lines)]
pub fn residency_report(vault_dir: &Path, now_ms: u64) -> Result<ResidencyReport> {
    let policy = ResidencyPolicy::load(vault_dir)?;
    let policy_digest = match &policy {
        Some(policy) => Some(policy.digest()?),
        None => None,
    };
    let entries = load_egress_ledger(vault_dir)?;
    let verification = verify_egress_ledger(vault_dir)?;
    let mut allowed = 0usize;
    let mut denied = 0usize;
    let mut bytes_read = 0u64;
    let mut bytes_written = 0u64;
    let mut provider_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Some(policy) = &policy {
        provider_ids.extend(policy.providers.keys().cloned());
    }
    for entry in &entries {
        provider_ids.insert(entry.provider.clone());
        if entry.allowed {
            allowed += 1;
        } else {
            denied += 1;
        }
        match entry.direction {
            Direction::Read => bytes_read = bytes_read.saturating_add(entry.bytes),
            Direction::Write => bytes_written = bytes_written.saturating_add(entry.bytes),
        }
    }
    let mut providers = Vec::new();
    for id in provider_ids {
        let rule = policy.as_ref().and_then(|policy| policy.providers.get(&id));
        let provider_entries: Vec<&EgressLedgerEntry> = entries
            .iter()
            .filter(|entry| entry.provider == id)
            .collect();
        providers.push(ProviderResidencySummary {
            id: id.clone(),
            region: rule.map(|rule| rule.region.clone()),
            allow_writes: rule.is_none_or(|rule| rule.allow_writes),
            allow_reads: rule.is_none_or(|rule| rule.allow_reads),
            max_egress_bytes_30d: rule.and_then(|rule| rule.max_egress_bytes_30d),
            ledger_entries: provider_entries.len(),
            allowed: provider_entries
                .iter()
                .filter(|entry| entry.allowed)
                .count(),
            denied: provider_entries
                .iter()
                .filter(|entry| !entry.allowed)
                .count(),
            bytes_read: provider_entries
                .iter()
                .filter(|entry| entry.direction == Direction::Read)
                .fold(0u64, |total, entry| total.saturating_add(entry.bytes)),
            bytes_written: provider_entries
                .iter()
                .filter(|entry| entry.direction == Direction::Write)
                .fold(0u64, |total, entry| total.saturating_add(entry.bytes)),
        });
    }
    let mut denials: Vec<EgressLedgerEntry> = entries
        .iter()
        .filter(|entry| !entry.allowed)
        .cloned()
        .collect();
    if denials.len() > MAX_REPORT_DENIALS {
        denials = denials.split_off(denials.len() - MAX_REPORT_DENIALS);
    }
    let mut warnings = Vec::new();
    if policy.is_none() {
        warnings.push(
            "no residency policy configured; remote provider operations are unrestricted \
             (`limnium residency apply <policy.json>`)"
                .to_string(),
        );
    }
    if policy.as_ref().is_some_and(|policy| policy.air_gap) {
        warnings.push(
            "air-gap mode is enabled: every remote provider operation is refused (use \
             export/import media for data movement)"
                .to_string(),
        );
    }
    if !verification.valid {
        warnings.push(format!(
            "egress ledger hash chain is invalid: {}",
            verification.errors.join("; ")
        ));
    }
    if denied > 0 {
        warnings.push(format!(
            "{denied} provider operation(s) were denied by the residency policy; review them \
             before allowing new regions or providers"
        ));
    }
    let _ = now_ms;
    Ok(ResidencyReport {
        version: RESIDENCY_POLICY_VERSION,
        generated_ms: now_ms,
        policy_present: policy.is_some(),
        policy_digest,
        policy,
        ledger: ResidencyLedgerSummary {
            entries: entries.len(),
            allowed,
            denied,
            bytes_read,
            bytes_written,
            valid: verification.valid,
            head_hash: verification.head_hash,
            errors: verification.errors,
        },
        providers,
        denials,
        warnings,
    })
}

/// Compact one-line summary used by the compliance pack and CLI text output.
#[must_use]
pub fn report_summary_line(report: &ResidencyReport) -> String {
    format!(
        "policy {} · ledger {} entries ({} denied, valid {})",
        if report.policy_present {
            "configured"
        } else {
            "absent"
        },
        report.ledger.entries,
        report.ledger.denied,
        report.ledger.valid
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> ResidencyPolicy {
        let mut providers = BTreeMap::new();
        providers.insert(
            "eu-store".to_string(),
            ProviderResidency {
                region: "eu".to_string(),
                allowed_source_regions: vec![],
                allow_writes: true,
                allow_reads: true,
                max_egress_bytes_30d: None,
            },
        );
        providers.insert(
            "us-store".to_string(),
            ProviderResidency {
                region: "us".to_string(),
                allowed_source_regions: vec![],
                allow_writes: true,
                allow_reads: true,
                max_egress_bytes_30d: Some(100),
            },
        );
        let mut sources = BTreeMap::new();
        sources.insert(
            "/data/eu".to_string(),
            SourceResidency {
                region: "eu".to_string(),
                allowed_providers: vec!["eu-store".to_string()],
            },
        );
        ResidencyPolicy {
            version: RESIDENCY_POLICY_VERSION,
            home_region: "eu".to_string(),
            allowed_regions: vec!["eu".to_string(), "us".to_string()],
            enforce: true,
            air_gap: false,
            providers,
            sources,
        }
    }

    #[test]
    fn allowed_region_and_source_rules() {
        let mut policy = policy();
        policy.allowed_regions = vec!["eu".to_string()];
        let ok = evaluate_request(
            &policy,
            &ResidencyRequest::new("eu-store", Direction::Write, Some("/data/eu/a"), 10),
            0,
        );
        assert!(ok.allowed, "{ok:?}");
        assert_eq!(ok.region.as_deref(), Some("eu"));
        assert_eq!(ok.source_region.as_deref(), Some("eu"));

        let region = evaluate_request(
            &policy,
            &ResidencyRequest::new("us-store", Direction::Write, None, 10),
            0,
        );
        assert!(!region.allowed, "{region:?}");
        assert!(region.reason.contains("not allowed"), "{region:?}");

        let source = evaluate_request(
            &policy,
            &ResidencyRequest::new("us-store", Direction::Read, Some("/data/eu/a"), 1),
            0,
        );
        assert!(!source.allowed);
        assert!(source.reason.contains("may not use provider"), "{source:?}");

        let unknown = evaluate_request(
            &policy,
            &ResidencyRequest::new("other", Direction::Read, None, 1),
            0,
        );
        assert!(!unknown.allowed);
        assert!(unknown.reason.contains("not declared"), "{unknown:?}");
    }

    #[test]
    fn air_gap_denies_everything_even_audit_only() {
        let mut policy = policy();
        policy.enforce = false;
        policy.air_gap = true;
        let decision = evaluate_request(
            &policy,
            &ResidencyRequest::new("eu-store", Direction::Read, None, 1),
            0,
        );
        assert!(!decision.allowed);
        assert!(decision.enforced);
        assert!(decision.reason.contains("air-gap"), "{decision:?}");
    }

    #[test]
    fn audit_only_logs_would_refuse_without_blocking() {
        let mut policy = policy();
        policy.enforce = false;
        let decision = evaluate_request(
            &policy,
            &ResidencyRequest::new("other", Direction::Write, None, 1),
            0,
        );
        assert!(decision.allowed);
        assert!(!decision.enforced);
        assert!(decision.reason.contains("audit-only"), "{decision:?}");
    }

    #[test]
    fn egress_budget_is_enforced_for_reads() {
        let policy = policy();
        let denied = evaluate_request(
            &policy,
            &ResidencyRequest::new("us-store", Direction::Read, None, 101),
            0,
        );
        assert!(!denied.allowed);
        assert!(denied.reason.contains("budget"), "{denied:?}");
        let ok = evaluate_request(
            &policy,
            &ResidencyRequest::new("us-store", Direction::Read, None, 100),
            0,
        );
        assert!(ok.allowed, "{ok:?}");
    }

    #[test]
    fn validation_rejects_bad_policies() {
        let mut bad = policy();
        bad.version = 99;
        assert!(bad.validate().is_err());
        let mut bad = policy();
        bad.home_region = String::new();
        assert!(bad.validate().is_err());
        let mut bad = policy();
        bad.providers.get_mut("us-store").unwrap().region = "mars".to_string();
        assert!(bad.validate().is_err());
        let mut bad = policy();
        bad.sources.insert(
            "/data/x".to_string(),
            SourceResidency {
                region: "eu".to_string(),
                allowed_providers: vec!["missing".to_string()],
            },
        );
        assert!(bad.validate().is_err());
        let good = policy();
        assert!(good.validate().is_ok());
        let text = good.to_json().unwrap();
        let round_trip = ResidencyPolicy::parse(&text).unwrap();
        assert_eq!(round_trip, good);
    }

    #[test]
    fn enforcer_records_hash_chained_decisions() {
        let dir = tempdir("enforcer");
        let policy = policy();
        policy.save(&dir).expect("save policy");
        let enforcer = ResidencyEnforcer::new(&dir, policy);
        let ok = enforcer
            .enforce(
                &ResidencyRequest::new("eu-store", Direction::Write, Some("/data/eu/a"), 10),
                1_000,
            )
            .unwrap();
        assert!(ok.allowed);
        let denied = enforcer
            .enforce(
                &ResidencyRequest::new("undeclared", Direction::Write, None, 5),
                2_000,
            )
            .unwrap();
        assert!(!denied.allowed);
        let entries = load_egress_ledger(&dir).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].prev_hash, genesis_hash());
        assert_eq!(entries[1].prev_hash, entries[0].hash);
        let verified = verify_egress_ledger(&dir).unwrap();
        assert!(verified.valid, "{verified:?}");
        assert_eq!(verified.entries, 2);

        let report = residency_report(&dir, 3_000).unwrap();
        assert!(report.policy_present);
        assert_eq!(report.ledger.allowed, 1);
        assert_eq!(report.ledger.denied, 1);
        assert_eq!(report.denials.len(), 1);
        assert!(report.ledger.valid);

        // Tamper the second entry: chain verification fails.
        let path = dir.join(EGRESS_LEDGER_FILE);
        let mut tampered = entries.clone();
        tampered[1].reason = "tampered".to_string();
        let text: String = tampered
            .iter()
            .map(|entry| serde_json::to_string(entry).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&path, format!("{text}\n")).unwrap();
        let verified = verify_egress_ledger(&dir).unwrap();
        assert!(!verified.valid);
        assert!(verified.errors.iter().any(|e| e.contains("hash mismatch")));
    }

    #[test]
    fn egress_budget_counts_recent_allowed_reads() {
        let dir = tempdir("budget");
        let policy = policy();
        let enforcer = ResidencyEnforcer::new(&dir, policy);
        let first = enforcer
            .enforce(
                &ResidencyRequest::new("us-store", Direction::Read, None, 60),
                1_000,
            )
            .unwrap();
        assert!(first.allowed);
        let second = enforcer
            .enforce(
                &ResidencyRequest::new("us-store", Direction::Read, None, 60),
                2_000,
            )
            .unwrap();
        assert!(!second.allowed);
        assert!(second.reason.contains("budget"), "{second:?}");
    }

    fn tempdir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-residency-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("tempdir");
        dir
    }
}
