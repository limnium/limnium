//! Persisted verify health state (`<vault>/health.json`) and the
//! accumulated coverage ledger (`<vault>/coverage.json`), shared by
//! `limniumd` (IPC + periodic sampled audits) and offline
//! `limnium verify` (#6, #54).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use limnium_core::{VerifyFramesReport, VerifyOutcome};
use serde::{Deserialize, Serialize};

const HEALTH_FILE: &str = "health.json";
const COVERAGE_FILE: &str = "coverage.json";

/// Outcome of the most recent BLAKE3 drop verification.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthRecord {
    pub last_verify_ms: u64,
    pub verified: usize,
    pub failed: usize,
    pub sampled: bool,
    pub plaintext_bytes: u64,
    /// Most recent frame-level (LMSK v2) audit (#58), when one has
    /// run. `serde(default)` keeps older `health.json` readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_verify: Option<FrameVerifyHealth>,
    /// Scrub mode of the most recent run (`full` / `sample` / `hashes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub_mode: Option<String>,
}

/// Last frame-level audit outcome persisted in `health.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameVerifyHealth {
    pub last_verify_ms: u64,
    pub drops_audited: usize,
    pub frames_verified: usize,
    pub failed_frames: usize,
    pub plaintext_bytes: u64,
}

/// Accumulated drop-coverage ledger (#54): the set of drop prefixes
/// verified at least once across all runs, plus the most recent
/// honest coverage figure against the live universe.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CoverageLedger {
    pub updated_ms: u64,
    /// Distinct drops ever verified (64-bit drop-id prefixes).
    pub verified: BTreeSet<u64>,
    /// |verified ∩ live universe| / |live universe| at the last run.
    pub coverage: f64,
    /// Live universe size at the last run.
    pub universe: u64,
}

#[must_use]
pub fn path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(HEALTH_FILE)
}

#[must_use]
pub fn coverage_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(COVERAGE_FILE)
}

#[must_use]
pub fn load(vault_dir: &Path) -> Option<HealthRecord> {
    let text = std::fs::read_to_string(path(vault_dir)).ok()?;
    serde_json::from_str(&text).ok()
}

#[must_use]
pub fn load_coverage(vault_dir: &Path) -> Option<CoverageLedger> {
    let text = std::fs::read_to_string(coverage_path(vault_dir)).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn save(vault_dir: &Path, record: &HealthRecord) {
    write_atomic(
        vault_dir,
        HEALTH_FILE,
        serde_json::to_string_pretty(record).ok(),
    );
}

/// Persist a drop-verify outcome, preserving any frame-audit fields
/// from a previous `verify --frames` run.
pub fn save_drop_verify(
    vault_dir: &Path,
    verified: usize,
    failed: usize,
    sampled: bool,
    plaintext_bytes: u64,
) -> HealthRecord {
    let mut record = load(vault_dir).unwrap_or_default();
    record.last_verify_ms = limnium_core::now_ms();
    record.verified = verified;
    record.failed = failed;
    record.sampled = sampled;
    record.plaintext_bytes = plaintext_bytes;
    save(vault_dir, &record);
    record
}

/// Persist a scrub/verify outcome together with its mode, preserving
/// any frame-audit summary from a previous `verify --frames` run.
pub fn save_scrub_verify(
    vault_dir: &Path,
    verified: usize,
    failed: usize,
    sampled: bool,
    plaintext_bytes: u64,
    mode: &str,
) -> HealthRecord {
    let mut record = save_drop_verify(vault_dir, verified, failed, sampled, plaintext_bytes);
    record.scrub_mode = Some(mode.to_string());
    save(vault_dir, &record);
    record
}

/// Fold a frame-level audit into `health.json`, preserving the
/// drop-verify fields.
pub fn record_frame_verify(vault_dir: &Path, report: &VerifyFramesReport) {
    let mut record = load(vault_dir).unwrap_or_default();
    record.frame_verify = Some(FrameVerifyHealth {
        last_verify_ms: limnium_core::now_ms(),
        drops_audited: report.drops_audited,
        frames_verified: report.frames_verified,
        failed_frames: report.failed_frames.len(),
        plaintext_bytes: report.plaintext_bytes,
    });
    save(vault_dir, &record);
}

pub fn save_coverage(vault_dir: &Path, ledger: &CoverageLedger) {
    write_atomic(
        vault_dir,
        COVERAGE_FILE,
        serde_json::to_string_pretty(ledger).ok(),
    );
}

fn write_atomic(vault_dir: &Path, file: &str, json: Option<String>) {
    let target = vault_dir.join(file);
    let tmp = target.with_extension("tmp");
    if let Some(json) = json {
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, &target);
        }
    }
}

/// Attach the vault's audit context to a cost report (same coverage
/// rule as `Request::Status`: the accumulated ledger when one exists,
/// otherwise the last run's success ratio).
pub fn attach_costs_audit(vault_dir: &Path, report: &mut limnium_core::CostsReport) {
    let ledger = load_coverage(vault_dir);
    let health = load(vault_dir);
    report.audit_coverage = ledger.map(|l| l.coverage).or_else(|| {
        health.as_ref().map(|record| {
            let total = record.verified + record.failed;
            if total > 0 {
                record.verified as f64 / total as f64
            } else {
                1.0
            }
        })
    });
    report.last_audit_ms = health.map(|record| record.last_verify_ms);
}

/// Fold one verify run into the ledger and recompute coverage against
/// `universe` (the snapshot's full prefix set). `outcome.drops` is the
/// sample (or full universe) this run verified; drops absent from the
/// live universe (pruned) count toward the ledger but not coverage.
#[must_use]
pub fn record_verify(
    vault_dir: &Path,
    outcome: &VerifyOutcome,
    universe: &BTreeSet<u64>,
) -> CoverageLedger {
    record_verified(vault_dir, &outcome.drops, universe)
}

/// Fold a list of verified drop prefixes into the ledger and recompute
/// coverage against `universe` (shared by legacy `verify` and the
/// cost-aware scrub modes).
#[must_use]
pub fn record_verified(
    vault_dir: &Path,
    drops: &[u64],
    universe: &BTreeSet<u64>,
) -> CoverageLedger {
    let mut ledger = load_coverage(vault_dir).unwrap_or_default();
    for prefix in drops {
        ledger.verified.insert(*prefix);
    }
    let covered = universe
        .iter()
        .filter(|p| ledger.verified.contains(p))
        .count();
    ledger.coverage = if universe.is_empty() {
        1.0
    } else {
        covered as f64 / universe.len() as f64
    };
    ledger.universe = universe.len() as u64;
    ledger.updated_ms = limnium_core::now_ms();
    save_coverage(vault_dir, &ledger);
    ledger
}
