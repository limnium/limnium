//! Signed compliance report (#210).
//!
//! Every piece of evidence a retention / integrity / RPO audit needs
//! already exists in the vault — the signed WORM audit chain, the
//! verify-coverage ledger, legal holds, the retention policy, snapshot
//! cadence, and the catalog anchor — but assembling it for an auditor was
//! manual. [`build_report`] gathers and cross-checks that evidence into
//! one typed, deterministic document; [`sign_report`] signs its canonical
//! payload with the vault's Ed25519 signing identity (the same
//! `.limsig` bundle and pinned-signer list manifest signatures use);
//! [`verify_report`] checks the signature and recomputes the summary from
//! the live vault, listing every value that drifted since the report was
//! generated. [`render_markdown`] and (behind the `pdf` feature)
//! [`render_pdf`] print the same numbers as the JSON.
//!
//! The report reads `catalog.json`, `daemon.json`, `policy.json`,
//! `health.json`, `coverage.json`, `worm-lock.json`, and the catalog
//! anchor without opening (or locking) the vault, so it can be produced
//! while `limniumd` is running.

use std::fmt::Write as _;
use std::path::Path;

use limnium_core::policy::{Policy, PolicyOrigin};
use limnium_core::vaultkeys::{
    blake3_hex, hex_decode, register_signer, sign_manifest, trusted_signers,
    verify_manifest_signature, SigningIdentity,
};
use limnium_core::VaultError;
use limnium_core::{iso8601_utc, read_catalog_head, SnapshotEntry};
use serde::{Deserialize, Serialize};

use crate::health::{self, CoverageLedger, FrameVerifyHealth, HealthRecord};

/// Report schema version.
pub const COMPLIANCE_REPORT_VERSION: u32 = 1;
/// Default output file under the vault directory.
pub const COMPLIANCE_REPORT_FILE: &str = "compliance-report.json";
/// Maximum drift entries listed by [`verify_report`].
const MAX_DRIFT_ENTRIES: usize = 50;
/// Milliseconds per day.
const MS_PER_DAY: u64 = 86_400_000;

/// Outcome of one control check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    /// Wire name used in the JSON document and the printouts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
        }
    }

    /// Upper-case label for the Markdown/PDF renderings.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        }
    }
}

/// One evaluated control check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceCheck {
    /// Stable check id (`retention.configured`, `integrity.anchor`, …).
    pub id: String,
    pub title: String,
    pub status: CheckStatus,
    pub detail: String,
}

/// The GFS/keep-latest/hold settings the report was evaluated against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionSummary {
    pub hourly: Option<u32>,
    pub daily: Option<u32>,
    pub weekly: Option<u32>,
    pub monthly: Option<u32>,
    pub yearly: Option<u32>,
    pub keep_latest: Option<u32>,
    pub path_rules: usize,
}

impl RetentionSummary {
    fn from_policy(retention: &limnium_core::retention::RetentionPolicy) -> Self {
        Self {
            hourly: retention.hourly,
            daily: retention.daily,
            weekly: retention.weekly,
            monthly: retention.monthly,
            yearly: retention.yearly,
            keep_latest: retention.keep_latest,
            path_rules: retention.paths.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.hourly.is_none()
            && self.daily.is_none()
            && self.weekly.is_none()
            && self.monthly.is_none()
            && self.yearly.is_none()
            && self.keep_latest.is_none()
            && self.path_rules == 0
    }
}

/// The policy the evidence was evaluated against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvidence {
    /// Policy name, or `unnamed`.
    pub name: String,
    /// `file` (`policy.json`) or `migrated` (legacy configs, in-memory).
    pub origin: String,
    /// BLAKE3 (hex) of the resolved policy JSON, so an auditor can tie
    /// the report to an exact policy document.
    pub digest: String,
    pub rpo_secs: u64,
    pub retention: RetentionSummary,
    pub worm_mode: String,
    pub worm_retention_days: u32,
    pub providers: usize,
}

/// Snapshot catalog facts inside the reporting period.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEvidence {
    pub total: u64,
    pub in_period: u64,
    pub max_seq: u64,
    pub latest_seq: Option<u64>,
    pub latest_created_ms: Option<u64>,
    pub signed_total: u64,
    pub signed_in_period: u64,
    pub logical_bytes_in_period: u64,
    /// Largest gap between consecutive snapshots taken before the
    /// report time (the first gap is measured from the last snapshot
    /// before the period start).
    pub max_gap_ms: Option<u64>,
    /// Sequence numbers of the newest [`MAX_LISTED_SNAPSHOTS`] in-period
    /// snapshots, oldest first.
    pub listed: Vec<u64>,
}

/// Cap on the per-snapshot sequence list kept in the report.
const MAX_LISTED_SNAPSHOTS: usize = 500;

/// Recovery-point-objective evidence derived from snapshot cadence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpoEvidence {
    pub rpo_secs: u64,
    /// Age of the newest snapshot at report time.
    pub latest_age_ms: Option<u64>,
    pub max_gap_ms: Option<u64>,
    /// Newest snapshot is no older than one RPO.
    pub within_target: Option<bool>,
    /// Newest snapshot older than two RPOs, or a gap wider than two RPOs
    /// (the daemon's `at_risk` threshold).
    pub at_risk: bool,
}

/// Accumulated verify coverage (`coverage.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CoverageSummary {
    pub coverage: f64,
    pub universe: u64,
    pub verified_drops: usize,
    pub updated_ms: u64,
}

/// Last verify/scrub outcome (`health.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthSummary {
    pub last_verify_ms: u64,
    pub verified: usize,
    pub failed: usize,
    pub sampled: bool,
    pub plaintext_bytes: u64,
    pub scrub_mode: Option<String>,
    pub frame_verify: Option<FrameVerifyHealth>,
}

/// WORM / audit-chain evidence (`worm-lock.json`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormSummary {
    pub mode: String,
    pub active: bool,
    pub local_append_only: bool,
    pub retention_days: u32,
    pub eligible_providers: usize,
    pub ledger_objects: usize,
    pub active_locks: usize,
    pub locked_manifests: usize,
    pub locked_slabs: usize,
    pub audit_entries: usize,
    pub audit_signed_entries: usize,
    pub audit_chain_valid: bool,
    pub audit_legacy: bool,
    pub audit_head_hash: Option<String>,
    pub audit_errors: Vec<String>,
    pub warnings: Vec<String>,
    /// Set when the audit itself could not run.
    pub error: Option<String>,
}

/// Catalog anchor evidence (`catalog.anchor.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorSummary {
    pub present: bool,
    pub ok: bool,
    pub status: String,
    pub signature_valid: bool,
    pub signer: Option<String>,
    pub catalog_digest: String,
    pub anchor_created_ms: Option<u64>,
    pub snapshots: u64,
    pub max_seq: u64,
    pub errors: Vec<String>,
}

/// Legal holds and whether each still pins an existing snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldsEvidence {
    pub holds: Vec<u64>,
    pub holds_missing_snapshot: Vec<u64>,
}

/// Integrity evidence: verification, immutability, rollback detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IntegrityEvidence {
    pub coverage: Option<CoverageSummary>,
    pub health: Option<HealthSummary>,
    pub worm: WormSummary,
    pub anchor: AnchorSummary,
    pub trusted_signers: usize,
}

/// Attested restore-drill evidence from `<vault>/drills/trend.json` (#297).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillEvidence {
    pub drills_recorded: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_recorded_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_snapshot: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_passed: Option<bool>,
    #[serde(default)]
    pub sla_breaches: usize,
    #[serde(default)]
    pub signed_runs: usize,
}

/// Sensitive-data classification evidence (#299): sealed inventory
/// state, findings, unexpected-path hits, and DLP block alerts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassificationEvidence {
    pub policy_enabled: bool,
    pub index_present: bool,
    pub state: String,
    #[serde(default)]
    pub generated_ms: Option<u64>,
    pub findings: u64,
    pub files_with_findings: u64,
    pub unexpected_paths: u64,
    pub newly_exposed: u64,
    pub exfiltration_alerts: u64,
}

/// Everything the checks were derived from.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ComplianceEvidence {
    pub policy: PolicyEvidence,
    pub snapshots: SnapshotEvidence,
    pub rpo: RpoEvidence,
    pub holds: HoldsEvidence,
    pub integrity: IntegrityEvidence,
    #[serde(default)]
    pub recovery: DrillEvidence,
    #[serde(default)]
    pub classification: ClassificationEvidence,
}

/// A signed compliance report document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub version: u32,
    pub generated_ms: u64,
    pub period_days: u64,
    pub period_start_ms: u64,
    pub period_end_ms: u64,
    /// BLAKE3 (hex) of the live `catalog.json` at generation time.
    pub catalog_digest: Option<String>,
    pub evidence: ComplianceEvidence,
    pub checks: Vec<ComplianceCheck>,
    pub overall: CheckStatus,
    /// Hex-encoded `.limsig` bundle over the report with this field
    /// removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Inputs for [`build_report`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportOptions {
    /// Reporting period in days (at least 1).
    pub period_days: u64,
    /// Report time; the period ends here and cadence is measured up to
    /// it. Verification passes the report's `generated_ms` so only real
    /// state changes surface as drift.
    pub now_ms: u64,
}

/// Outcome of [`verify_report`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ComplianceVerification {
    /// Signature valid and no drift since the report.
    pub ok: bool,
    pub signature_valid: bool,
    pub signer: Option<String>,
    pub report_generated_ms: u64,
    pub report_overall: CheckStatus,
    pub current_overall: CheckStatus,
    /// `path: report value -> current value` for every evidence value
    /// that changed since the report (capped).
    pub drift: Vec<String>,
    pub errors: Vec<String>,
}

/// Gather the evidence and evaluate the checks.
///
/// # Errors
///
/// Returns an error when the policy cannot be resolved, `catalog.json`
/// is malformed, or the trusted-signer list cannot be read.
pub fn build_report(
    vault_dir: &Path,
    options: &ReportOptions,
) -> Result<ComplianceReport, VaultError> {
    let now_ms = options.now_ms;
    let period_days = options.period_days.max(1);
    let period_start_ms = now_ms.saturating_sub(period_days.saturating_mul(MS_PER_DAY));
    let resolved = limnium_core::policy::resolve_policy(vault_dir)?;
    let policy = &resolved.policy;
    let policy_json = serde_json::to_string(policy)
        .map_err(|e| VaultError::Corrupt(format!("serialize policy: {e}")))?;
    let policy_evidence = PolicyEvidence {
        name: policy.name.clone().unwrap_or_else(|| "unnamed".to_string()),
        origin: policy_origin_name(resolved.source).to_string(),
        digest: blake3_hex(policy_json.as_bytes()),
        rpo_secs: policy.schedule.rpo_secs,
        retention: RetentionSummary::from_policy(&policy.retention),
        worm_mode: policy.worm.mode_str().to_string(),
        worm_retention_days: policy.worm.retention_days,
        providers: policy.placement.providers.len(),
    };

    let head = read_catalog_head(vault_dir)?;
    let snapshots = snapshot_evidence(&head.snapshots, period_start_ms, now_ms);
    let rpo = rpo_evidence(policy.schedule.rpo_secs, &snapshots, now_ms);
    let holds = holds_evidence(vault_dir, &head.snapshots)?;
    let integrity = integrity_evidence(vault_dir, policy, now_ms, &head)?;
    let recovery = drill_evidence(vault_dir);
    let classification = classification_evidence(vault_dir, policy);
    let evidence = ComplianceEvidence {
        policy: policy_evidence,
        snapshots,
        rpo,
        holds,
        integrity,
        recovery,
        classification,
    };
    let checks = evaluate_checks(&evidence, resolved.source);
    let overall = overall_status(&checks);
    Ok(ComplianceReport {
        version: COMPLIANCE_REPORT_VERSION,
        generated_ms: now_ms,
        period_days,
        period_start_ms,
        period_end_ms: now_ms,
        catalog_digest: head.digest,
        evidence,
        checks,
        overall,
        signature: None,
    })
}

fn policy_origin_name(origin: PolicyOrigin) -> &'static str {
    match origin {
        PolicyOrigin::File => "file",
        PolicyOrigin::Migrated => "migrated",
    }
}

fn snapshot_evidence(
    entries: &[SnapshotEntry],
    period_start_ms: u64,
    now_ms: u64,
) -> SnapshotEvidence {
    // The live catalog is compared as a whole, so verifying a report
    // against a vault that gained snapshots lists them as drift.
    let in_period: Vec<&SnapshotEntry> = entries
        .iter()
        .filter(|entry| entry.created_ms >= period_start_ms && entry.created_ms <= now_ms)
        .collect();
    let mut listed: Vec<u64> = in_period.iter().map(|entry| entry.seq).collect();
    if listed.len() > MAX_LISTED_SNAPSHOTS {
        listed.drain(..listed.len() - MAX_LISTED_SNAPSHOTS);
    }
    // Gaps between consecutive snapshots up to now, starting from the
    // last snapshot taken before the period.
    let mut max_gap_ms: Option<u64> = None;
    let mut previous_ms: Option<u64> = None;
    for entry in entries {
        if let Some(previous) = previous_ms {
            if entry.created_ms >= period_start_ms {
                let gap = entry.created_ms.saturating_sub(previous);
                max_gap_ms = Some(max_gap_ms.map_or(gap, |current| current.max(gap)));
            }
        }
        previous_ms = Some(entry.created_ms);
    }
    SnapshotEvidence {
        total: u64::try_from(entries.len()).unwrap_or(u64::MAX),
        in_period: u64::try_from(in_period.len()).unwrap_or(u64::MAX),
        max_seq: entries.iter().map(|entry| entry.seq).max().unwrap_or(0),
        latest_seq: entries.last().map(|entry| entry.seq),
        latest_created_ms: entries.last().map(|entry| entry.created_ms),
        signed_total: u64::try_from(entries.iter().filter(|e| e.signature.is_some()).count())
            .unwrap_or(u64::MAX),
        signed_in_period: u64::try_from(in_period.iter().filter(|e| e.signature.is_some()).count())
            .unwrap_or(u64::MAX),
        logical_bytes_in_period: in_period.iter().map(|entry| entry.logical_bytes).sum(),
        max_gap_ms,
        listed,
    }
}

fn rpo_evidence(rpo_secs: u64, snapshots: &SnapshotEvidence, now_ms: u64) -> RpoEvidence {
    let rpo_ms = rpo_secs.saturating_mul(1_000);
    let latest_age_ms = snapshots
        .latest_created_ms
        .map(|created| now_ms.saturating_sub(created));
    let within_target = latest_age_ms.map(|age| age <= rpo_ms);
    let at_risk = latest_age_ms.is_some_and(|age| age > rpo_ms.saturating_mul(2))
        || snapshots
            .max_gap_ms
            .is_some_and(|gap| gap > rpo_ms.saturating_mul(2));
    RpoEvidence {
        rpo_secs,
        latest_age_ms,
        max_gap_ms: snapshots.max_gap_ms,
        within_target,
        at_risk,
    }
}

fn holds_evidence(
    vault_dir: &Path,
    entries: &[SnapshotEntry],
) -> Result<HoldsEvidence, VaultError> {
    let holds = limnium_core::anomaly::list_holds(vault_dir)?;
    let seqs: Vec<u64> = entries.iter().map(|entry| entry.seq).collect();
    let holds_missing_snapshot = holds
        .iter()
        .copied()
        .filter(|seq| !seqs.contains(seq))
        .collect();
    Ok(HoldsEvidence {
        holds,
        holds_missing_snapshot,
    })
}

fn drill_evidence(vault_dir: &Path) -> DrillEvidence {
    let Ok(trend) = limnium_core::resilience::load_trend(vault_dir) else {
        return DrillEvidence::default();
    };
    let summary = limnium_core::resilience::trend_summary(&trend);
    DrillEvidence {
        drills_recorded: summary.runs,
        latest_recorded_ms: summary.latest_recorded_ms,
        latest_snapshot: summary.latest_snapshot,
        latest_passed: summary.latest_passed,
        sla_breaches: summary.sla_breaches,
        signed_runs: summary.signed_runs,
    }
}

fn integrity_evidence(
    vault_dir: &Path,
    policy: &Policy,
    now_ms: u64,
    head: &limnium_core::CatalogHead,
) -> Result<IntegrityEvidence, VaultError> {
    let coverage = health::load_coverage(vault_dir)
        .as_ref()
        .map(coverage_summary);
    let health_record = health::load(vault_dir).map(health_summary);
    let worm = worm_summary(vault_dir, policy, now_ms);
    let anchor = anchor_summary(vault_dir, head);
    let trusted_signers = trusted_signers(vault_dir)?.len();
    Ok(IntegrityEvidence {
        coverage,
        health: health_record,
        worm,
        anchor,
        trusted_signers,
    })
}

fn coverage_summary(ledger: &CoverageLedger) -> CoverageSummary {
    CoverageSummary {
        coverage: ledger.coverage,
        universe: ledger.universe,
        verified_drops: ledger.verified.len(),
        updated_ms: ledger.updated_ms,
    }
}

fn health_summary(record: HealthRecord) -> HealthSummary {
    HealthSummary {
        last_verify_ms: record.last_verify_ms,
        verified: record.verified,
        failed: record.failed,
        sampled: record.sampled,
        plaintext_bytes: record.plaintext_bytes,
        scrub_mode: record.scrub_mode,
        frame_verify: record.frame_verify,
    }
}

fn worm_summary(vault_dir: &Path, policy: &Policy, now_ms: u64) -> WormSummary {
    let base = WormSummary {
        mode: policy.worm.mode_str().to_string(),
        active: policy.worm.active(),
        local_append_only: policy.worm.local_append_only,
        retention_days: policy.worm.retention_days,
        eligible_providers: 0,
        ledger_objects: 0,
        active_locks: 0,
        locked_manifests: 0,
        locked_slabs: 0,
        audit_entries: 0,
        audit_signed_entries: 0,
        audit_chain_valid: false,
        audit_legacy: false,
        audit_head_hash: None,
        audit_errors: Vec::new(),
        warnings: Vec::new(),
        error: None,
    };
    match limnium_core::worm::audit_vault(
        vault_dir,
        &policy.worm,
        &policy.placement.providers,
        now_ms,
    ) {
        Ok(report) => WormSummary {
            eligible_providers: report.eligible_providers.len(),
            ledger_objects: report.ledger_objects,
            active_locks: report.active_locks,
            locked_manifests: report.locked_manifests,
            locked_slabs: report.locked_slabs,
            audit_entries: report.audit_entries,
            audit_signed_entries: report.audit_signed_entries,
            audit_chain_valid: report.audit_chain_valid,
            audit_legacy: report.audit_legacy,
            audit_head_hash: report.audit_head_hash,
            audit_errors: report.audit_errors,
            warnings: report.warnings,
            ..base
        },
        Err(error) => WormSummary {
            error: Some(redacted(&error.to_string())),
            ..base
        },
    }
}

fn anchor_summary(vault_dir: &Path, head: &limnium_core::CatalogHead) -> AnchorSummary {
    let Some(anchor) = limnium_core::load_catalog_anchor(vault_dir).ok().flatten() else {
        return AnchorSummary {
            present: false,
            ok: false,
            status: "absent".to_string(),
            signature_valid: false,
            signer: None,
            catalog_digest: head.digest.clone().unwrap_or_default(),
            anchor_created_ms: None,
            snapshots: u64::try_from(head.snapshots.len()).unwrap_or(u64::MAX),
            max_seq: head
                .snapshots
                .iter()
                .map(|entry| entry.seq)
                .max()
                .unwrap_or(0),
            errors: Vec::new(),
        };
    };
    match limnium_core::verify_catalog_anchor(vault_dir, &anchor) {
        Ok(verification) => AnchorSummary {
            present: true,
            ok: verification.ok,
            status: serde_json::to_value(verification.status)
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .unwrap_or_else(|| "unknown".to_string()),
            signature_valid: verification.signature_valid,
            signer: verification.signer,
            catalog_digest: verification.catalog_digest,
            anchor_created_ms: Some(verification.anchor_created_ms),
            snapshots: verification.snapshots,
            max_seq: verification.max_seq,
            errors: verification.errors,
        },
        Err(error) => AnchorSummary {
            present: true,
            ok: false,
            status: "error".to_string(),
            signature_valid: false,
            signer: None,
            catalog_digest: anchor.catalog_digest,
            anchor_created_ms: Some(anchor.created_ms),
            snapshots: anchor.snapshots,
            max_seq: anchor.max_seq,
            errors: vec![redacted(&error.to_string())],
        },
    }
}

/// Alert, telemetry, and report text never carry raw paths or secrets.
fn redacted(text: &str) -> String {
    limnium_core::redact_text(text)
}

fn check(id: &str, title: &str, status: CheckStatus, detail: impl Into<String>) -> ComplianceCheck {
    ComplianceCheck {
        id: id.to_string(),
        title: title.to_string(),
        status,
        detail: redacted(&detail.into()),
    }
}

fn classification_evidence(vault_dir: &Path, policy: &Policy) -> ClassificationEvidence {
    let status = limnium_core::classify::status(vault_dir);
    let index = limnium_core::classify::load_index(vault_dir).ok().flatten();
    let exfiltration_alerts = limnium_core::notify::load_alerts(vault_dir)
        .iter()
        .filter(|alert| {
            matches!(
                alert.kind,
                limnium_core::notify::AlertKind::DataExfiltration
                    | limnium_core::notify::AlertKind::SensitiveData
            )
        })
        .count() as u64;
    ClassificationEvidence {
        policy_enabled: policy.classification.enabled,
        index_present: status.index_present,
        state: status.state.as_str().to_string(),
        generated_ms: status.generated_ms,
        findings: status.findings,
        files_with_findings: status.files_with_findings,
        unexpected_paths: index
            .as_ref()
            .map_or(0, |index| index.unexpected.len() as u64),
        newly_exposed: index
            .as_ref()
            .map_or(0, |index| index.newly_exposed.len() as u64),
        exfiltration_alerts,
    }
}

fn evaluate_checks(evidence: &ComplianceEvidence, origin: PolicyOrigin) -> Vec<ComplianceCheck> {
    let mut checks = Vec::new();
    checks.push(match origin {
        PolicyOrigin::File => check(
            "policy.defined",
            "Evaluation policy is pinned in policy.json",
            CheckStatus::Pass,
            format!(
                "policy `{}` ({}), digest {}",
                evidence.policy.name,
                evidence.policy.origin,
                short_digest(&evidence.policy.digest)
            ),
        ),
        PolicyOrigin::Migrated => check(
            "policy.defined",
            "Evaluation policy is pinned in policy.json",
            CheckStatus::Warn,
            "no policy.json: evaluated against the policy migrated in memory from the legacy \
             configs; run `limnium policy apply` to pin it",
        ),
    });

    let retention = &evidence.policy.retention;
    let retention_configured = !retention.is_empty();
    checks.push(if retention_configured {
        check(
            "retention.configured",
            "Retention policy is configured",
            CheckStatus::Pass,
            format!(
                "hourly {:?} · daily {:?} · weekly {:?} · monthly {:?} · yearly {:?} · keep-latest \
                 {:?} · {} path rule(s)",
                retention.hourly,
                retention.daily,
                retention.weekly,
                retention.monthly,
                retention.yearly,
                retention.keep_latest,
                retention.path_rules
            ),
        )
    } else {
        check(
            "retention.configured",
            "Retention policy is configured",
            CheckStatus::Warn,
            "no retention buckets or keep-latest rule: snapshots are kept until pruned manually",
        )
    });

    let holds = &evidence.holds;
    checks.push(if holds.holds.is_empty() {
        check(
            "holds.resolvable",
            "Every legal hold pins an existing snapshot",
            CheckStatus::Pass,
            "no legal holds configured",
        )
    } else if holds.holds_missing_snapshot.is_empty() {
        check(
            "holds.resolvable",
            "Every legal hold pins an existing snapshot",
            CheckStatus::Pass,
            format!("{} hold(s), all resolvable", holds.holds.len()),
        )
    } else {
        check(
            "holds.resolvable",
            "Every legal hold pins an existing snapshot",
            CheckStatus::Fail,
            format!(
                "{} hold(s) reference snapshots no longer in the catalog: {}",
                holds.holds_missing_snapshot.len(),
                seq_list(&holds.holds_missing_snapshot)
            ),
        )
    });

    let integrity = &evidence.integrity;
    checks.push(integrity_verify_check(integrity));
    checks.push(integrity_audit_chain_check(integrity));
    checks.push(integrity_anchor_check(integrity));
    checks.push(integrity_worm_check(integrity));
    checks.push(rpo_check(&evidence.rpo, &evidence.snapshots));
    checks.push(snapshots_signed_check(&evidence.snapshots));
    checks.push(recovery_drill_check(&evidence.recovery));
    checks.push(classification_check(&evidence.classification));
    checks
}

fn recovery_drill_check(recovery: &DrillEvidence) -> ComplianceCheck {
    let title = "An attested restore drill verifies recovery within SLA";
    if recovery.drills_recorded == 0 {
        return check(
            "recovery.drill",
            title,
            CheckStatus::Warn,
            "no attested restore drill recorded; run `limnium drill --attest --signing-key <key.pem>`"
                .to_string(),
        );
    }
    let latest = format!(
        "{} drill(s), latest snapshot {}, latest {}, {} SLA breach(es), {} signed run(s)",
        recovery.drills_recorded,
        recovery
            .latest_snapshot
            .map_or_else(|| "n/a".to_string(), |seq| format!("#{seq}")),
        if recovery.latest_passed == Some(true) {
            "passed"
        } else {
            "FAILED"
        },
        recovery.sla_breaches,
        recovery.signed_runs
    );
    if recovery.latest_passed == Some(true) && recovery.sla_breaches == 0 {
        check("recovery.drill", title, CheckStatus::Pass, latest)
    } else {
        check("recovery.drill", title, CheckStatus::Fail, latest)
    }
}

fn classification_check(evidence: &ClassificationEvidence) -> ComplianceCheck {
    let title = "Sensitive-data classification inventory is current";
    if !evidence.index_present {
        return if evidence.policy_enabled {
            check(
                "classification.inventory",
                title,
                CheckStatus::Warn,
                "classification policy is enabled but no scan has run: run `limnium classify scan`",
            )
        } else {
            check(
                "classification.inventory",
                title,
                CheckStatus::Pass,
                "classification is opt-in and disabled (no scan required)",
            )
        };
    }
    if !evidence.policy_enabled {
        return check(
            "classification.inventory",
            title,
            CheckStatus::Pass,
            format!(
                "inventory present ({} finding(s), {} file(s)); classification policy disabled",
                evidence.findings, evidence.files_with_findings
            ),
        );
    }
    let detail = format!(
        "state {} · {} finding(s) in {} file(s) · {} unexpected path(s) · {} newly exposed · {} DLP alert(s)",
        evidence.state,
        evidence.findings,
        evidence.files_with_findings,
        evidence.unexpected_paths,
        evidence.newly_exposed,
        evidence.exfiltration_alerts
    );
    if evidence.state == "fresh" {
        check("classification.inventory", title, CheckStatus::Pass, detail)
    } else {
        check(
            "classification.inventory",
            title,
            CheckStatus::Warn,
            format!("{detail}; re-run `limnium classify scan`"),
        )
    }
}

fn integrity_verify_check(integrity: &IntegrityEvidence) -> ComplianceCheck {
    let title = "Drop verification coverage is complete and clean";
    if let Some(health) = &integrity.health {
        if health.failed > 0 {
            return check(
                "integrity.verify_coverage",
                title,
                CheckStatus::Fail,
                format!(
                    "the last verify run reported {} failed drop(s) at {}",
                    health.last_verify_ms, health.failed
                ),
            );
        }
    }
    match &integrity.coverage {
        Some(coverage) if coverage.universe == 0 || coverage.coverage >= 1.0 => check(
            "integrity.verify_coverage",
            title,
            CheckStatus::Pass,
            format!(
                "100% of {} live drop(s) verified (ledger updated {})",
                coverage.universe, coverage.updated_ms
            ),
        ),
        Some(coverage) => check(
            "integrity.verify_coverage",
            title,
            CheckStatus::Warn,
            format!(
                "{:.1}% of {} live drop(s) verified (ledger updated {}); run `limnium verify` to \
                 complete coverage",
                coverage.coverage * 100.0,
                coverage.universe,
                coverage.updated_ms
            ),
        ),
        None => check(
            "integrity.verify_coverage",
            title,
            CheckStatus::Warn,
            "no verify run recorded yet; run `limnium verify`",
        ),
    }
}

fn integrity_audit_chain_check(integrity: &IntegrityEvidence) -> ComplianceCheck {
    let title = "WORM audit chain verifies";
    let worm = &integrity.worm;
    if let Some(error) = &worm.error {
        return check(
            "integrity.audit_chain",
            title,
            CheckStatus::Fail,
            error.clone(),
        );
    }
    if !worm.audit_chain_valid {
        return check(
            "integrity.audit_chain",
            title,
            CheckStatus::Fail,
            format!(
                "{} audit entrie(s), chain invalid: {}",
                worm.audit_entries,
                worm.audit_errors.join("; ")
            ),
        );
    }
    if worm.audit_legacy {
        return check(
            "integrity.audit_chain",
            title,
            CheckStatus::Warn,
            "ledger carries pre-audit-chain (legacy v1) records; the next lock mutation starts a \
             tamper-evident chain",
        );
    }
    check(
        "integrity.audit_chain",
        title,
        CheckStatus::Pass,
        format!(
            "{} audit entrie(s), {} signed, head {}",
            worm.audit_entries,
            worm.audit_signed_entries,
            worm.audit_head_hash
                .as_deref()
                .map_or("genesis", short_digest)
        ),
    )
}

fn integrity_anchor_check(integrity: &IntegrityEvidence) -> ComplianceCheck {
    let title = "Catalog anchor is signed and not rolled back";
    let anchor = &integrity.anchor;
    if !anchor.present {
        return check(
            "integrity.anchor",
            title,
            CheckStatus::Warn,
            "no catalog anchor; sign one with `limnium anchor sign` and copy it offsite",
        );
    }
    if !anchor.signature_valid {
        return check(
            "integrity.anchor",
            title,
            CheckStatus::Fail,
            format!(
                "anchor signature invalid or signer not trusted: {}",
                anchor.errors.join("; ")
            ),
        );
    }
    match anchor.status.as_str() {
        "fresh" | "ahead" => check(
            "integrity.anchor",
            title,
            CheckStatus::Pass,
            format!(
                "anchor {} (catalog {}, signed {})",
                anchor.status,
                short_digest(&anchor.catalog_digest),
                anchor.anchor_created_ms.unwrap_or(0)
            ),
        ),
        other => check(
            "integrity.anchor",
            title,
            CheckStatus::Fail,
            format!(
                "catalog is {other} relative to the signed anchor: {}",
                anchor.errors.join("; ")
            ),
        ),
    }
}

fn integrity_worm_check(integrity: &IntegrityEvidence) -> ComplianceCheck {
    let title = "Immutability retention is in force";
    let worm = &integrity.worm;
    if !worm.active {
        return check(
            "integrity.worm",
            title,
            CheckStatus::Warn,
            format!(
                "object-lock retention is off ({}); {}",
                worm.mode,
                if worm.local_append_only {
                    "only the local append-only ledger guard protects locked objects"
                } else {
                    "no immutability guard is configured"
                }
            ),
        );
    }
    let mut detail = format!(
        "{} for {} day(s) · {} active lock(s) on {} ledger object(s) · {} eligible provider(s)",
        worm.mode,
        worm.retention_days,
        worm.active_locks,
        worm.ledger_objects,
        worm.eligible_providers
    );
    if let Some(warning) = worm.warnings.first() {
        detail.push_str("; ");
        detail.push_str(warning);
    }
    check(
        "integrity.worm",
        title,
        if worm.warnings.is_empty() {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        detail,
    )
}

fn rpo_check(rpo: &RpoEvidence, snapshots: &SnapshotEvidence) -> ComplianceCheck {
    let title = "Snapshots meet the recovery point objective";
    if snapshots.total == 0 {
        return check(
            "rpo.target",
            title,
            CheckStatus::Fail,
            "the vault holds no snapshots",
        );
    }
    if rpo.at_risk {
        return check(
            "rpo.target",
            title,
            CheckStatus::Fail,
            format!(
                "RPO {} s exceeded: newest snapshot {} ms old, widest gap {} ms",
                rpo.rpo_secs,
                rpo.latest_age_ms.unwrap_or(0),
                rpo.max_gap_ms.unwrap_or(0)
            ),
        );
    }
    if rpo.within_target == Some(false) {
        return check(
            "rpo.target",
            title,
            CheckStatus::Warn,
            format!(
                "newest snapshot is {} ms old (RPO {} s); the next scheduled snapshot is due",
                rpo.latest_age_ms.unwrap_or(0),
                rpo.rpo_secs
            ),
        );
    }
    check(
        "rpo.target",
        title,
        CheckStatus::Pass,
        format!(
            "RPO {} s · newest snapshot {} ms old · widest gap {} ms · {} snapshot(s) in period",
            rpo.rpo_secs,
            rpo.latest_age_ms.unwrap_or(0),
            rpo.max_gap_ms.unwrap_or(0),
            snapshots.in_period
        ),
    )
}

fn snapshots_signed_check(snapshots: &SnapshotEvidence) -> ComplianceCheck {
    let title = "Snapshots in the period carry manifest signatures";
    if snapshots.in_period == 0 {
        return check(
            "snapshots.signed",
            title,
            CheckStatus::Warn,
            "no snapshots were taken in the reporting period",
        );
    }
    if snapshots.signed_in_period == snapshots.in_period {
        check(
            "snapshots.signed",
            title,
            CheckStatus::Pass,
            format!(
                "{}/{} in-period snapshot(s) signed ({} signed in total)",
                snapshots.signed_in_period, snapshots.in_period, snapshots.signed_total
            ),
        )
    } else if snapshots.signed_in_period == 0 {
        check(
            "snapshots.signed",
            title,
            CheckStatus::Warn,
            format!(
                "0/{} in-period snapshot(s) signed; configure signing_key to sign manifests",
                snapshots.in_period
            ),
        )
    } else {
        check(
            "snapshots.signed",
            title,
            CheckStatus::Warn,
            format!(
                "{}/{} in-period snapshot(s) signed; the rest are unsigned",
                snapshots.signed_in_period, snapshots.in_period
            ),
        )
    }
}

fn overall_status(checks: &[ComplianceCheck]) -> CheckStatus {
    checks
        .iter()
        .map(|check| check.status)
        .max()
        .unwrap_or(CheckStatus::Pass)
}

fn short_digest(digest: &str) -> &str {
    digest.get(..16.min(digest.len())).unwrap_or(digest)
}

fn seq_list(seqs: &[u64]) -> String {
    seqs.iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Canonical bytes the report signature covers: the report with
/// `signature` removed.
/// # Errors
/// Returns an error when the report cannot be serialized.
pub fn report_payload(report: &ComplianceReport) -> Result<Vec<u8>, VaultError> {
    let mut unsigned = report.clone();
    unsigned.signature = None;
    serde_json::to_vec(&unsigned).map_err(|e| VaultError::Corrupt(format!("serialize report: {e}")))
}

/// Sign `report` with `identity` and pin the signer in `keys/signers.json`.
///
/// # Errors
///
/// Returns an error when the engine signing call or the signer
/// registration fails.
pub fn sign_report(
    vault_dir: &Path,
    report: &mut ComplianceReport,
    identity: &SigningIdentity,
) -> Result<(), VaultError> {
    let payload = report_payload(report)?;
    let bundle = sign_manifest(identity, &payload)?;
    register_signer(vault_dir, &identity.signer_key())?;
    report.signature = Some(limnium_core::vaultkeys::hex_encode(&bundle.to_limsig()));
    Ok(())
}

/// Verify a report's signature against the pinned trusted signers and
/// recompute the summary from the live vault to list drift.
///
/// # Errors
///
/// Returns an error when the report is malformed (unsupported version,
/// unsigned, bad signature encoding) or the vault cannot be re-read.
pub fn verify_report(
    vault_dir: &Path,
    report: &ComplianceReport,
) -> Result<ComplianceVerification, VaultError> {
    let mut errors = Vec::new();
    if report.version != COMPLIANCE_REPORT_VERSION {
        errors.push(format!(
            "unsupported report version {} (expected {COMPLIANCE_REPORT_VERSION})",
            report.version
        ));
    }
    let payload = report_payload(report)?;
    let trusted = trusted_signers(vault_dir)?;
    let mut signature_valid = false;
    let mut signer = None;
    match &report.signature {
        None => errors.push("report is unsigned".to_string()),
        Some(hex) => match hex_decode(hex)
            .map_err(|e| VaultError::Corrupt(format!("report signature: {e}")))
            .and_then(|bytes| verify_manifest_signature(&payload, &bytes, &trusted))
        {
            Ok(public_key) => {
                signature_valid = true;
                signer = Some(public_key.public_key_hex());
            }
            Err(error) => errors.push(error.to_string()),
        },
    }
    let current = build_report(
        vault_dir,
        &ReportOptions {
            period_days: report.period_days,
            now_ms: report.generated_ms,
        },
    )?;
    let drift = drift_since(report, &current);
    let ok = errors.is_empty() && signature_valid && drift.is_empty();
    Ok(ComplianceVerification {
        ok,
        signature_valid,
        signer,
        report_generated_ms: report.generated_ms,
        report_overall: report.overall,
        current_overall: current.overall,
        drift,
        errors,
    })
}

/// Evidence values (and check outcomes) that changed since `report`.
#[must_use]
pub fn drift_since(report: &ComplianceReport, current: &ComplianceReport) -> Vec<String> {
    let mut drift = Vec::new();
    if report.catalog_digest != current.catalog_digest {
        drift.push(format!(
            "catalog_digest: {} -> {}",
            report.catalog_digest.as_deref().unwrap_or("none"),
            current.catalog_digest.as_deref().unwrap_or("none")
        ));
    }
    if let (Ok(before), Ok(after)) = (
        serde_json::to_value(&report.evidence),
        serde_json::to_value(&current.evidence),
    ) {
        diff_values("evidence", &before, &after, &mut drift);
    }
    let before_status: Vec<(&str, CheckStatus)> = report
        .checks
        .iter()
        .map(|check| (check.id.as_str(), check.status))
        .collect();
    for check in &current.checks {
        if let Some((_, status)) = before_status
            .iter()
            .find(|(id, _)| *id == check.id.as_str())
        {
            if *status != check.status {
                drift.push(format!(
                    "check {}: {} -> {}",
                    check.id,
                    status.as_str(),
                    check.status.as_str()
                ));
            }
        }
    }
    drift.truncate(MAX_DRIFT_ENTRIES);
    drift
}

pub(crate) fn diff_values(
    prefix: &str,
    before: &serde_json::Value,
    after: &serde_json::Value,
    out: &mut Vec<String>,
) {
    if out.len() >= MAX_DRIFT_ENTRIES {
        return;
    }
    match (before, after) {
        (serde_json::Value::Object(a), serde_json::Value::Object(b)) => {
            for (key, value) in a {
                match b.get(key) {
                    Some(other) => diff_values(&format!("{prefix}.{key}"), value, other, out),
                    None => out.push(format!("{prefix}.{key}: {value} -> (removed)")),
                }
            }
            for key in b.keys().filter(|key| !a.contains_key(*key)) {
                out.push(format!("{prefix}.{key}: (absent) -> added"));
            }
        }
        (serde_json::Value::Array(a), serde_json::Value::Array(b)) => {
            if a != b {
                out.push(format!(
                    "{prefix}: {} item(s) -> {} item(s)",
                    a.len(),
                    b.len()
                ));
            }
        }
        _ => {
            if before != after {
                out.push(format!("{prefix}: {before} -> {after}"));
            }
        }
    }
}

/// Parse a reporting period: days (`90`, `90d`), weeks (`12w`), or
/// years (`2y`); zero is refused.
///
/// # Errors
///
/// Returns a user-facing message for an empty, non-numeric, or zero period.
pub fn parse_period_days(text: &str) -> Result<u64, String> {
    let invalid = || format!("invalid --period `{text}` (use e.g. 90, 90d, 12w, 2y)");
    let trimmed = text.trim().to_ascii_lowercase();
    let (digits, multiplier) = match trimmed.chars().last() {
        Some('d') => (trimmed.trim_end_matches('d'), 1),
        Some('w') => (trimmed.trim_end_matches('w'), 7),
        Some('y') => (trimmed.trim_end_matches('y'), 365),
        Some(candidate) if candidate.is_ascii_digit() => (trimmed.as_str(), 1),
        _ => return Err(invalid()),
    };
    digits
        .parse::<u64>()
        .ok()
        .filter(|days| *days > 0)
        .map(|days| days.saturating_mul(multiplier))
        .ok_or_else(invalid)
}

fn human_duration(ms: u64) -> String {
    let secs = ms / 1_000;
    if secs < 60 {
        format!("{secs} s")
    } else if secs < 3_600 {
        format!("{} m {} s", secs / 60, secs % 60)
    } else if secs < 86_400 {
        format!("{} h {} m", secs / 3_600, (secs % 3_600) / 60)
    } else {
        format!("{} d {} h", secs / 86_400, (secs % 86_400) / 3_600)
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1_024.0 && unit + 1 < UNITS.len() {
        value /= 1_024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// The report as a line-oriented document shared by the Markdown and
/// PDF renderings: `(heading level, text)`.
///
/// Levels: 1-3 headings, 4 a check detail bullet, 0 a body paragraph.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn report_lines(report: &ComplianceReport) -> Vec<(u8, String)> {
    let mut lines: Vec<(u8, String)> = Vec::new();
    lines.push((
        1,
        format!("Limnium compliance report — {}", report.overall.label()),
    ));
    lines.push((
        0,
        format!(
            "Generated {} · Period: last {} day(s) ({} to {}) · Policy `{}` ({}, {}) · Signed: {}",
            iso8601_utc(report.generated_ms),
            report.period_days,
            iso8601_utc(report.period_start_ms),
            iso8601_utc(report.period_end_ms),
            report.evidence.policy.name,
            report.evidence.policy.origin,
            short_digest(&report.evidence.policy.digest),
            if report.signature.is_some() {
                "yes"
            } else {
                "no"
            },
        ),
    ));
    lines.push((2, "Checks".to_string()));
    for check in &report.checks {
        lines.push((
            0,
            format!("{}  {} — {}", check.status.label(), check.id, check.title),
        ));
        lines.push((4, check.detail.clone()));
    }
    lines.push((2, "Evidence".to_string()));
    lines.push((3, "Snapshots".to_string()));
    let s = &report.evidence.snapshots;
    lines.push((
        0,
        format!(
            "{} in catalog · {} in period · highest seq {} · latest seq {} taken {} · {} signed in \
             period ({} in total) · {} logical bytes in period",
            s.total,
            s.in_period,
            s.max_seq,
            s.latest_seq.map_or("none".to_string(), |seq| seq.to_string()),
            s.latest_created_ms
                .map_or_else(|| "never".to_string(), iso8601_utc),
            s.signed_in_period,
            s.signed_total,
            human_bytes(s.logical_bytes_in_period)
        ),
    ));
    lines.push((
        0,
        format!(
            "Widest gap between consecutive snapshots: {} · Catalog digest: {}",
            s.max_gap_ms
                .map_or_else(|| "n/a".to_string(), human_duration),
            report
                .catalog_digest
                .as_deref()
                .map_or("none", short_digest)
        ),
    ));
    lines.push((3, "Recovery point objective".to_string()));
    let rpo = &report.evidence.rpo;
    lines.push((
        0,
        format!(
            "RPO {} s · Newest snapshot {} old · Within target: {} · At risk: {}",
            rpo.rpo_secs,
            rpo.latest_age_ms
                .map_or_else(|| "n/a".to_string(), human_duration),
            bool_text(rpo.within_target),
            yes_no(rpo.at_risk)
        ),
    ));
    lines.push((3, "Retention and legal holds".to_string()));
    let retention = &report.evidence.policy.retention;
    lines.push((
        0,
        format!(
            "hourly {} · daily {} · weekly {} · monthly {} · yearly {} · keep-latest {} · {} path \
             rule(s) · holds: {}",
            optional(retention.hourly),
            optional(retention.daily),
            optional(retention.weekly),
            optional(retention.monthly),
            optional(retention.yearly),
            optional(retention.keep_latest),
            retention.path_rules,
            if report.evidence.holds.holds.is_empty() {
                "none".to_string()
            } else {
                seq_list(&report.evidence.holds.holds)
            }
        ),
    ));
    lines.push((3, "Verification coverage".to_string()));
    match &report.evidence.integrity.coverage {
        Some(coverage) => lines.push((
            0,
            format!(
                "{:.1}% of {} live drop(s) verified ({} drops ever verified, ledger updated {})",
                coverage.coverage * 100.0,
                coverage.universe,
                coverage.verified_drops,
                iso8601_utc(coverage.updated_ms)
            ),
        )),
        None => lines.push((0, "No verify run recorded yet.".to_string())),
    }
    if let Some(health) = &report.evidence.integrity.health {
        lines.push((
            0,
            format!(
                "Last verify run {}: verified {} · failed {} · sampled {} · {} plaintext · mode {}",
                iso8601_utc(health.last_verify_ms),
                health.verified,
                health.failed,
                yes_no(health.sampled),
                human_bytes(health.plaintext_bytes),
                health.scrub_mode.as_deref().unwrap_or("verify")
            ),
        ));
        if let Some(frame) = &health.frame_verify {
            lines.push((
                0,
                format!(
                    "Frame audit {}: {} frame(s) over {} drop(s), {} failed",
                    iso8601_utc(frame.last_verify_ms),
                    frame.frames_verified,
                    frame.drops_audited,
                    frame.failed_frames
                ),
            ));
        }
    }
    lines.push((3, "Immutability (WORM)".to_string()));
    let worm = &report.evidence.integrity.worm;
    lines.push((
        0,
        format!(
            "Mode {} (active: {}) · retention {} day(s) · {} active lock(s) on {} ledger object(s) · \
             {} eligible provider(s) · local append-only: {}",
            worm.mode,
            yes_no(worm.active),
            worm.retention_days,
            worm.active_locks,
            worm.ledger_objects,
            worm.eligible_providers,
            yes_no(worm.local_append_only)
        ),
    ));
    if let Some(error) = &worm.error {
        lines.push((0, format!("Audit error: {error}")));
    } else {
        lines.push((
            0,
            format!(
                "Audit chain: {} entrie(s), {} signed, valid: {}, legacy: {}, head {}",
                worm.audit_entries,
                worm.audit_signed_entries,
                yes_no(worm.audit_chain_valid),
                yes_no(worm.audit_legacy),
                worm.audit_head_hash
                    .as_deref()
                    .map_or("genesis", short_digest)
            ),
        ));
    }
    lines.push((3, "Catalog anchor".to_string()));
    let anchor = &report.evidence.integrity.anchor;
    lines.push((
        0,
        format!(
            "Present: {} · status {} · ok: {} · signature valid: {} · signer {} · signed {} · \
             catalog {} · {} snapshot(s), highest seq {}",
            yes_no(anchor.present),
            anchor.status,
            yes_no(anchor.ok),
            yes_no(anchor.signature_valid),
            anchor.signer.as_deref().map_or("none", short_digest),
            anchor
                .anchor_created_ms
                .map_or_else(|| "never".to_string(), iso8601_utc),
            short_digest(&anchor.catalog_digest),
            anchor.snapshots,
            anchor.max_seq
        ),
    ));
    for error in &anchor.errors {
        lines.push((0, format!("Anchor error: {error}")));
    }
    lines.push((
        0,
        format!(
            "Trusted signers pinned: {}",
            report.evidence.integrity.trusted_signers
        ),
    ));
    lines.push((3, "Recovery drills".to_string()));
    let drill = &report.evidence.recovery;
    if drill.drills_recorded == 0 {
        lines.push((0, "No attested restore drill recorded yet.".to_string()));
    } else {
        lines.push((
            0,
            format!(
                "{} drill(s) · latest snapshot {} · latest {} · {} SLA breach(es) · {} signed run(s)",
                drill.drills_recorded,
                drill
                    .latest_snapshot
                    .map_or_else(|| "n/a".to_string(), |seq| format!("#{seq}")),
                if drill.latest_passed == Some(true) {
                    "passed"
                } else {
                    "FAILED"
                },
                drill.sla_breaches,
                drill.signed_runs
            ),
        ));
    }
    lines.push((2, "What this report does not claim".to_string()));
    for note in [
        "It restates vault evidence at the generation time; it is not an independent audit.",
        "It does not verify restore correctness; run `limnium drill` for that.",
        "It does not attest provider-side state beyond the local ledger and anchor.",
        "An unsigned report carries no authenticity; verify with `limnium compliance verify`.",
    ] {
        lines.push((0, format!("- {note}")));
    }
    lines
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

fn bool_text(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "n/a",
    }
}

fn optional(value: Option<u32>) -> String {
    value.map_or("∞".to_string(), |n| n.to_string())
}

/// Render the report as GitHub-flavored Markdown.
#[must_use]
pub fn render_markdown(report: &ComplianceReport) -> String {
    let mut out = String::new();
    for (level, text) in report_lines(report) {
        match level {
            1 => {
                let _ = writeln!(out, "# {text}\n");
            }
            2 => {
                let _ = writeln!(out, "## {text}\n");
            }
            3 => {
                let _ = writeln!(out, "### {text}\n");
            }
            4 => {
                let _ = writeln!(out, "  - {text}");
            }
            _ => {
                let _ = writeln!(out, "{text}\n");
            }
        }
    }
    out
}

/// Render the report as a multi-page A4 PDF (behind the `pdf` feature).
#[cfg(feature = "pdf")]
#[must_use]
pub fn render_pdf(report: &ComplianceReport) -> Vec<u8> {
    pdf::render(report)
}

/// Render arbitrary `(level, text)` lines as a deterministic A4 PDF
/// (behind the `pdf` feature); used by `limnium compliance pack --pdf`.
///
/// # Errors
///
/// Never fails; returns the PDF bytes.
#[cfg(feature = "pdf")]
#[must_use]
pub fn render_pdf_lines(title: &str, generated_ms: u64, lines: &[(u8, String)]) -> Vec<u8> {
    pdf::render_lines(title, generated_ms, lines)
}

#[cfg(feature = "pdf")]
mod pdf {
    use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str, TextStr};

    use limnium_core::civil_from_ms;

    use super::{report_lines, ComplianceReport};

    const PAGE_W: f32 = 595.0;
    const PAGE_H: f32 = 842.0;
    const MARGIN: f32 = 50.0;
    const BODY_SIZE: f32 = 10.0;
    const LEADING: f32 = 13.0;
    /// Approximate Helvetica average advance at 10 pt.
    const CHAR_W: f32 = 5.2;

    struct Line {
        size: f32,
        baseline: f32,
        text: String,
    }

    fn heading_size(level: u8) -> f32 {
        match level {
            1 => 16.0,
            2 => 13.0,
            3 => 11.0,
            _ => BODY_SIZE,
        }
    }

    /// Break `text` into lines of at most `max_chars` characters without
    /// splitting words.
    fn wrap(text: &str, max_chars: usize) -> Vec<String> {
        let mut out = Vec::new();
        let mut current = String::new();
        for word in text.split(' ') {
            if !current.is_empty() && current.chars().count() + 1 + word.chars().count() > max_chars
            {
                out.push(std::mem::take(&mut current));
            }
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(word);
        }
        if !current.is_empty() {
            out.push(current);
        }
        if out.is_empty() {
            out.push(String::new());
        }
        out
    }

    fn layout(lines: &[(u8, String)]) -> Vec<Vec<Line>> {
        let mut pages: Vec<Vec<Line>> = Vec::new();
        let mut page: Vec<Line> = Vec::new();
        let mut y = PAGE_H - MARGIN;
        for (level, text) in lines {
            let level = *level;
            let text = text.clone();
            let size = heading_size(level);
            let indent = if level == 4 { 10.0 } else { 0.0 };
            let max_chars =
                ((PAGE_W - 2.0 * MARGIN - indent) / (CHAR_W * size / BODY_SIZE)) as usize;
            let max_chars = max_chars.clamp(20, 80);
            if level > 0 && level < 4 {
                y -= 6.0;
            }
            for (index, line) in wrap(&text, max_chars).into_iter().enumerate() {
                let line_size = if index == 0 { size } else { BODY_SIZE };
                let advance = if index == 0 { size + 4.0 } else { LEADING };
                if y - advance < MARGIN {
                    pages.push(std::mem::take(&mut page));
                    y = PAGE_H - MARGIN;
                }
                page.push(Line {
                    size: line_size,
                    baseline: y,
                    text: line,
                });
                y -= advance;
            }
            if (1..=3).contains(&level) {
                y -= 4.0;
            }
        }
        if !page.is_empty() {
            pages.push(page);
        }
        pages
    }

    /// Lay the report out into a plain, deterministic PDF 1.4 document
    /// using the standard Helvetica fonts (no embedded font data).
    pub fn render(report: &ComplianceReport) -> Vec<u8> {
        render_lines(
            "Limnium compliance report",
            report.generated_ms,
            &report_lines(report),
        )
    }

    /// Lay arbitrary `(level, text)` lines out into a deterministic PDF
    /// 1.4 document (shared by the compliance report and evidence packs).
    pub fn render_lines(title: &str, generated_ms: u64, lines: &[(u8, String)]) -> Vec<u8> {
        let pages = layout(lines);
        let page_count = i32::try_from(pages.len()).unwrap_or(1).max(1);
        let mut pdf = Pdf::new();
        let catalog_id = Ref::new(1);
        let page_tree_id = Ref::new(2);
        let regular_id = Ref::new(3);
        let bold_id = Ref::new(4);
        let info_id = Ref::new(5);
        let first_page_id: i32 = 6;
        let page_ids: Vec<Ref> = (0..page_count)
            .map(|i| Ref::new(first_page_id + i))
            .collect();
        pdf.catalog(catalog_id).pages(page_tree_id);
        pdf.pages(page_tree_id)
            .kids(page_ids.iter().copied())
            .count(page_count);
        pdf.type1_font(regular_id).base_font(Name(b"Helvetica"));
        pdf.type1_font(bold_id).base_font(Name(b"Helvetica-Bold"));
        let generated = civil_from_ms(generated_ms);
        pdf.document_info(info_id)
            .title(TextStr(title))
            .creator(TextStr("Limnium"))
            .producer(TextStr("Limnium"))
            .creation_date(
                pdf_writer::Date::new(u16::try_from(generated.year.clamp(0, 9999)).unwrap_or(0))
                    .month(generated.month)
                    .day(generated.day)
                    .hour(generated.hour)
                    .minute(generated.minute)
                    .second(generated.second)
                    .utc_offset_hour(0),
            );

        for (index, lines) in pages.iter().enumerate() {
            let page_id = page_ids[index];
            let content_id =
                Ref::new(first_page_id + page_count + i32::try_from(index).unwrap_or(0));
            let mut page = pdf.page(page_id);
            page.media_box(Rect::new(0.0, 0.0, PAGE_W, PAGE_H));
            page.parent(page_tree_id);
            page.contents(content_id);
            page.resources().fonts().pair(Name(b"F1"), regular_id);
            page.resources().fonts().pair(Name(b"F2"), bold_id);
            page.finish();

            let mut content = Content::new();
            for line in lines {
                let (font, x) = if line.size > BODY_SIZE {
                    (Name(b"F2"), MARGIN)
                } else if line.text.starts_with(' ') {
                    (Name(b"F1"), MARGIN + 10.0)
                } else {
                    (Name(b"F1"), MARGIN)
                };
                content.begin_text();
                content.set_font(font, line.size);
                content.next_line(x, line.baseline);
                // Helvetica's WinAnsi encoding covers the report text;
                // characters outside it are replaced to keep the stream
                // valid (non-ASCII is rare: `∞`, `·`, `→`, `—`).
                let ascii = win_ansi(&line.text);
                content.show(Str(&ascii));
                content.end_text();
            }
            pdf.stream(content_id, &content.finish());
        }
        pdf.finish()
    }

    /// Map the small set of non-ASCII characters the report uses to
    /// `WinAnsi` bytes; anything else becomes `?`.
    fn win_ansi(text: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(text.len());
        for ch in text.chars() {
            match ch {
                '\u{2014}' => out.push(0x97), // em dash
                '\u{2013}' => out.push(0x96), // en dash
                '\u{00b7}' => out.push(0xb7), // middle dot
                '\u{221e}' => out.push(b'8'), // infinity -> 8 (font has no glyph)
                '\u{2192}' => {
                    out.push(b'-');
                    out.push(b'>');
                }
                _ if ch.is_ascii() => out.push(ch as u8),
                _ => out.push(b'?'),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_orders_and_labels() {
        assert!(CheckStatus::Pass < CheckStatus::Warn);
        assert!(CheckStatus::Warn < CheckStatus::Fail);
        assert_eq!(CheckStatus::Fail.label(), "FAIL");
        assert_eq!(CheckStatus::Warn.as_str(), "warn");
        let checks = vec![
            check("a", "A", CheckStatus::Pass, "ok"),
            check("b", "B", CheckStatus::Warn, "hm"),
        ];
        assert_eq!(overall_status(&checks), CheckStatus::Warn);
    }

    #[test]
    fn diff_values_reports_changed_leaves_only() {
        let before = serde_json::json!({"a": 1, "b": {"c": "x", "d": [1, 2]}, "gone": true});
        let after = serde_json::json!({"a": 2, "b": {"c": "x", "d": [1, 3]}, "new": 9});
        let mut out = Vec::new();
        diff_values("evidence", &before, &after, &mut out);
        out.sort();
        assert_eq!(
            out,
            vec![
                "evidence.a: 1 -> 2",
                "evidence.b.d: 2 item(s) -> 2 item(s)",
                "evidence.gone: true -> (removed)",
                "evidence.new: (absent) -> added",
            ]
        );
    }

    #[test]
    fn retention_summary_detects_empty_policy() {
        let empty =
            RetentionSummary::from_policy(&limnium_core::retention::RetentionPolicy::default());
        assert!(empty.is_empty());
        let policy = limnium_core::retention::RetentionPolicy {
            daily: Some(7),
            ..limnium_core::retention::RetentionPolicy::default()
        };
        assert!(!RetentionSummary::from_policy(&policy).is_empty());
    }

    #[test]
    fn snapshot_evidence_measures_period_gaps_and_signatures() {
        let entry = |seq: u64, created_ms: u64, signed: bool| SnapshotEntry {
            seq,
            root: String::new(),
            created_ms,
            tag: "t".to_string(),
            source: "/s".to_string(),
            manifest: format!("{seq}.json"),
            new_slabs: 0,
            new_drops: 0,
            logical_bytes: 100,
            regular_files: 1,
            duration_ms: 1,
            signature: signed.then(|| "sig".to_string()),
            excluded_files: 0,
            excluded_bytes: 0,
            snapshot_session: None,
            device: None,
            recovered: false,
        };
        // day 0 (before the 10-day period), day 5, day 7, day 11 (> now).
        let entries = vec![
            entry(1, 0, false),
            entry(2, 5 * MS_PER_DAY, true),
            entry(3, 7 * MS_PER_DAY, true),
            entry(4, 11 * MS_PER_DAY, true),
        ];
        let now = 10 * MS_PER_DAY;
        // Period starts at day 1: day 0 is the carry-in anchor for the
        // first gap; day 11 is after the period end and outside it.
        let evidence = snapshot_evidence(&entries, now - 9 * MS_PER_DAY, now);
        assert_eq!(evidence.total, 4);
        assert_eq!(evidence.in_period, 2);
        assert_eq!(evidence.max_seq, 4);
        assert_eq!(evidence.latest_seq, Some(4));
        assert_eq!(evidence.latest_created_ms, Some(11 * MS_PER_DAY));
        assert_eq!(evidence.signed_in_period, 2);
        assert_eq!(evidence.signed_total, 3);
        assert_eq!(evidence.logical_bytes_in_period, 200);
        assert_eq!(evidence.listed, vec![2, 3]);
        // Gaps inside the period: day 0 -> day 5 (5 days), day 5 -> day 7
        // (2 days), day 7 -> day 11 (4 days).
        assert_eq!(evidence.max_gap_ms, Some(5 * MS_PER_DAY));
        let rpo = rpo_evidence(60 * 60, &evidence, now);
        // A snapshot newer than the report time reads as zero age...
        assert_eq!(rpo.latest_age_ms, Some(0));
        assert_eq!(rpo.within_target, Some(true));
        // ... while the 5-day gap is wider than two RPOs.
        assert!(rpo.at_risk);
        // Without the carry-in snapshot the first gap starts at day 5.
        let without_carry = snapshot_evidence(&entries[1..], now - 9 * MS_PER_DAY, now);
        assert_eq!(without_carry.max_gap_ms, Some(4 * MS_PER_DAY));
    }
}
