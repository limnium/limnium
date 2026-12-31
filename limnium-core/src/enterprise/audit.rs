//! Append-only, hash-chained administrative audit log
//! (`<vault>/admin/audit.jsonl`).
//!
//! Each record carries the SHA-256 hash of its predecessor (`prev_hash`)
//! and its own hash over the canonical JSON of every other field, so
//! tampering with, reordering, or deleting any record breaks
//! [`verify`]. Every admin mutation and authentication denial writes a
//! record; detail values pass through secret redaction first.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

use super::{admin_dir, redact_details, AUDIT_FILE};

/// Hash of the record before the first one (64 hex zeros).
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One audit log record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// 1-based monotonic sequence number.
    pub seq: u64,
    /// Unix milliseconds.
    pub ts_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Actor: principal id/email, `cli`, or `anonymous`.
    pub actor: String,
    /// Dot-separated action (`auth.login`, `tenant.create`, ...).
    pub action: String,
    /// Resource identifier (`tenant:acme`, `user:u-123`, ...).
    pub resource: String,
    /// `success` | `failure` | `deny` | `allow`.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
    /// Hash of the previous record (or [`GENESIS_HASH`]).
    pub prev_hash: String,
    /// SHA-256 over the canonical JSON of every other field.
    pub hash: String,
}

/// Fields hashed into [`AuditRecord::hash`] (fixed declaration order).
#[derive(Serialize)]
struct AuditHashInput<'a> {
    seq: u64,
    ts_ms: u64,
    tenant: &'a Option<String>,
    actor: &'a str,
    action: &'a str,
    resource: &'a str,
    outcome: &'a str,
    details: &'a BTreeMap<String, String>,
    prev_hash: &'a str,
}

/// A new audit record before sequencing and hashing.
#[derive(Clone, Debug, Default)]
pub struct NewAuditRecord {
    pub ts_ms: u64,
    pub tenant: Option<String>,
    pub actor: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub details: BTreeMap<String, String>,
}

impl NewAuditRecord {
    /// Build a new record with the common fields and no details.
    #[must_use]
    pub fn new(
        ts_ms: u64,
        actor: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        outcome: impl Into<String>,
    ) -> Self {
        Self {
            ts_ms,
            tenant: None,
            actor: actor.into(),
            action: action.into(),
            resource: resource.into(),
            outcome: outcome.into(),
            details: BTreeMap::new(),
        }
    }

    /// Set the tenant.
    #[must_use]
    pub fn with_tenant(mut self, tenant: Option<String>) -> Self {
        self.tenant = tenant;
        self
    }

    /// Add a detail (redacted at append time).
    #[must_use]
    pub fn with_detail(mut self, key: &str, value: impl Into<String>) -> Self {
        self.details.insert(key.to_string(), value.into());
        self
    }
}

fn compute_hash(input: &AuditHashInput<'_>) -> Result<String> {
    let bytes = serde_json::to_vec(input)?;
    Ok(super::sha256_hex(&bytes))
}

impl AuditRecord {
    /// Recompute this record's hash from its content.
    ///
    /// # Errors
    ///
    /// Propagates JSON serialization errors (never expected here).
    pub fn computed_hash(&self) -> Result<String> {
        compute_hash(&AuditHashInput {
            seq: self.seq,
            ts_ms: self.ts_ms,
            tenant: &self.tenant,
            actor: &self.actor,
            action: &self.action,
            resource: &self.resource,
            outcome: &self.outcome,
            details: &self.details,
            prev_hash: &self.prev_hash,
        })
    }

    /// Convert to a SIEM event (details already redacted at write time).
    #[must_use]
    pub fn to_event(&self) -> super::siem::AdminEvent {
        super::siem::AdminEvent {
            id: format!("audit-{}", self.seq),
            ts_ms: self.ts_ms,
            tenant: self.tenant.clone(),
            actor: self.actor.clone(),
            action: self.action.clone(),
            resource: self.resource.clone(),
            outcome: self.outcome.clone(),
            severity: severity_for_outcome(&self.outcome).to_string(),
            details: self.details.clone(),
        }
    }
}

/// Severity label for an audit outcome.
#[must_use]
pub fn severity_for_outcome(outcome: &str) -> &'static str {
    match outcome {
        "deny" | "failure" => "warning",
        "error" => "error",
        _ => "informational",
    }
}

fn lock_path(vault_dir: &Path) -> std::path::PathBuf {
    admin_dir(vault_dir).join(".audit.lock")
}

/// Load every audit record in order.
///
/// # Errors
///
/// Propagates I/O errors and malformed JSON lines.
pub fn load(vault_dir: &Path) -> Result<Vec<AuditRecord>> {
    let path = admin_dir(vault_dir).join(AUDIT_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)?;
    let mut records = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record: AuditRecord = serde_json::from_str(line).map_err(|error| {
            VaultError::Corrupt(format!(
                "audit log {} line {}: {error}",
                path.display(),
                index + 1
            ))
        })?;
        records.push(record);
    }
    Ok(records)
}

/// Append a redacted record to the hash chain and return it.
///
/// # Errors
///
/// Propagates I/O, JSON, and lock errors.
pub fn append(vault_dir: &Path, new: NewAuditRecord) -> Result<AuditRecord> {
    let dir = super::ensure_admin_dir(vault_dir)?;
    let path = dir.join(AUDIT_FILE);
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path(vault_dir))?;
    fs2::FileExt::lock_exclusive(&lock_file)?;
    let result = (|| -> Result<AuditRecord> {
        let existing = load(vault_dir)?;
        let (seq, prev_hash) = match existing.last() {
            Some(last) => (last.seq.saturating_add(1), last.hash.clone()),
            None => (1, GENESIS_HASH.to_string()),
        };
        let mut record = AuditRecord {
            seq,
            ts_ms: new.ts_ms,
            tenant: new.tenant,
            actor: new.actor,
            action: new.action,
            resource: new.resource,
            outcome: new.outcome,
            details: redact_details(&new.details),
            prev_hash,
            hash: String::new(),
        };
        record.hash = record.computed_hash()?;
        let mut line = serde_json::to_string(&record)?;
        line.push('\n');
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        file.write_all(line.as_bytes())?;
        file.sync_all()?;
        super::restrict_private(&path);
        Ok(record)
    })();
    let _ = fs2::FileExt::unlock(&lock_file);
    result
}

/// Append an audit record and forward it to configured SIEM targets
/// (best effort: delivery failures are queued for retry and never fail
/// the audited operation).
///
/// # Errors
///
/// Propagates audit append errors.
pub fn record(vault_dir: &Path, new: NewAuditRecord) -> Result<AuditRecord> {
    let record = append(vault_dir, new)?;
    let _ = super::siem::forward_audit_record(vault_dir, &record, record.ts_ms);
    Ok(record)
}

/// Filters for [`query`].
#[derive(Clone, Debug, Default)]
pub struct AuditQuery {
    pub limit: Option<usize>,
    pub action: Option<String>,
    pub tenant: Option<String>,
    pub actor: Option<String>,
    pub outcome: Option<String>,
    pub since_ms: Option<u64>,
}

impl AuditQuery {
    /// Whether `record` passes every filter.
    #[must_use]
    pub fn matches(&self, record: &AuditRecord) -> bool {
        if let Some(action) = &self.action {
            if &record.action != action {
                return false;
            }
        }
        if let Some(tenant) = &self.tenant {
            if record.tenant.as_deref() != Some(tenant.as_str()) {
                return false;
            }
        }
        if let Some(actor) = &self.actor {
            if &record.actor != actor {
                return false;
            }
        }
        if let Some(outcome) = &self.outcome {
            if &record.outcome != outcome {
                return false;
            }
        }
        if let Some(since) = self.since_ms {
            if record.ts_ms < since {
                return false;
            }
        }
        true
    }
}

/// Filter and tail-limit audit records (chronological order).
///
/// # Errors
///
/// Propagates audit load errors.
pub fn query(vault_dir: &Path, query: &AuditQuery) -> Result<Vec<AuditRecord>> {
    let records = load(vault_dir)?;
    let mut matched: Vec<AuditRecord> = records.into_iter().filter(|r| query.matches(r)).collect();
    if let Some(limit) = query.limit {
        if matched.len() > limit {
            matched = matched.split_off(matched.len() - limit);
        }
    }
    Ok(matched)
}

/// Result of verifying the audit hash chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerification {
    pub valid: bool,
    pub records: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_hash: Option<String>,
    pub errors: Vec<String>,
}

/// Verify sequence continuity, `prev_hash` linkage, and every record's
/// content hash.
///
/// # Errors
///
/// Propagates I/O and JSON parse errors (a malformed line is also
/// reported as a verification error by [`verify_lenient`]).
pub fn verify(vault_dir: &Path) -> Result<AuditVerification> {
    let records = load(vault_dir)?;
    Ok(verify_records(&records))
}

/// Verify the chain, treating malformed log lines as errors instead of
/// failing the whole call.
///
/// # Errors
///
/// Propagates I/O errors only.
pub fn verify_lenient(vault_dir: &Path) -> Result<AuditVerification> {
    let path = admin_dir(vault_dir).join(AUDIT_FILE);
    if !path.exists() {
        return Ok(AuditVerification {
            valid: true,
            records: 0,
            head_hash: None,
            errors: Vec::new(),
        });
    }
    let text = fs::read_to_string(&path)?;
    let mut records = Vec::new();
    let mut errors = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditRecord>(line) {
            Ok(record) => records.push(record),
            Err(error) => errors.push(format!("line {}: malformed JSON ({error})", index + 1)),
        }
    }
    let mut verification = verify_records(&records);
    verification.errors.splice(0..0, errors);
    verification.valid = verification.errors.is_empty();
    Ok(verification)
}

/// Verify an in-memory chain.
#[must_use]
pub fn verify_records(records: &[AuditRecord]) -> AuditVerification {
    let mut errors = Vec::new();
    let mut expected_seq = 1u64;
    let mut prev_hash = GENESIS_HASH.to_string();
    for record in records {
        if record.seq != expected_seq {
            errors.push(format!(
                "seq {}: expected sequence {expected_seq}",
                record.seq
            ));
        }
        if record.prev_hash != prev_hash {
            errors.push(format!(
                "seq {}: prev_hash {} does not match previous hash {prev_hash}",
                record.seq, record.prev_hash
            ));
        }
        match record.computed_hash() {
            Ok(hash) if hash == record.hash => {}
            Ok(hash) => errors.push(format!(
                "seq {}: content hash {} does not match stored hash {}",
                record.seq, hash, record.hash
            )),
            Err(error) => errors.push(format!("seq {}: cannot hash record: {error}", record.seq)),
        }
        expected_seq = record.seq.saturating_add(1);
        prev_hash.clone_from(&record.hash);
    }
    AuditVerification {
        valid: errors.is_empty(),
        records: records.len(),
        head_hash: records.last().map(|record| record.hash.clone()),
        errors,
    }
}
