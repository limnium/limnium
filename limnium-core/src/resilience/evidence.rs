//! Attested recovery drills: signed RTO/RPO evidence, trend history, and
//! the drill report JSON schema (#297).
//!
//! [`attest_drill`] wraps a [`crate::drill::DrillReport`] with the
//! verify-coverage ledger summary, catalog/anchor context, the SLA
//! verdict, a BLAKE3 digest of the report, and an Ed25519 `.limsig`
//! signature over the whole unsigned document (the signing key is pinned
//! in `keys/signers.json`, exactly like compliance reports and catalog
//! anchors). [`verify_attestation`] recomputes the digest, checks the
//! mirrored summary fields, and verifies the signature against the
//! pinned trusted signers — any tampered byte fails verification.
//!
//! [`append_trend`] records each drill as a point in
//! `<vault>/drills/trend.json`; [`trend_summary`] computes the dashboard
//! view (pass rate, latest/worst/mean RTO and RPO age, SLA breaches, and
//! whether RTO is improving or degrading). [`drill_report_schema`]
//! returns a JSON Schema (draft 2020-12) describing the attestation
//! document.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::drill::DrillReport;
use crate::error::{Result, VaultError};
use crate::notify::{AlertEvent, AlertKind};
use crate::vaultkeys::{
    self, hex_decode, hex_encode, register_signer, sign_manifest, trusted_signers,
    verify_manifest_signature, SigningIdentity,
};

/// Attestation schema version.
pub const DRILL_ATTESTATION_VERSION: u32 = 1;
/// Drill trend schema version.
pub const DRILL_TREND_VERSION: u32 = 1;
/// Directory under the vault holding drill evidence.
pub const DRILLS_DIR: &str = "drills";
/// Trend file name under [`DRILLS_DIR`].
pub const DRILL_TREND_FILE: &str = "trend.json";
/// JSON Schema id of the attestation document.
pub const DRILL_REPORT_SCHEMA_ID: &str =
    "https://limnium.com/schemas/drill-attestation-v1.schema.json";
/// Maximum trend points retained.
pub const MAX_TREND_POINTS: usize = 500;
/// Default report file prefix.
pub const DRILL_REPORT_PREFIX: &str = "drill-report-";

fn default_attestation_version() -> u32 {
    DRILL_ATTESTATION_VERSION
}

fn default_trend_version() -> u32 {
    DRILL_TREND_VERSION
}

/// Verify-coverage context copied from `coverage.json` / `health.json`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VerifyCoverageEvidence {
    /// Whether a coverage ledger exists.
    pub present: bool,
    /// Accumulated verify coverage ratio (`0.0` when no ledger).
    pub coverage: f64,
    /// Live drop universe at the last verify run.
    pub universe: u64,
    /// Distinct drops ever verified.
    pub verified_drops: usize,
    /// Coverage ledger update time (unix ms).
    pub updated_ms: u64,
    /// Last drop verification time (unix ms).
    pub last_verify_ms: u64,
    /// Drops verified in the last run.
    pub last_verified: usize,
    /// Drops that failed in the last run.
    pub last_failed: usize,
}

/// Catalog / anchor / witness context recorded with the drill.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorEvidence {
    /// BLAKE3 of `catalog.json`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_digest: Option<String>,
    /// BLAKE3 of `catalog.anchor.json`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_digest: Option<String>,
    pub anchor_present: bool,
    /// Number of stored witness receipts (`catalog.anchor.receipts.json`).
    pub witness_receipts: usize,
}

/// Recovery SLA verdict embedded in the attestation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlaEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rto_target_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpo_target_ms: Option<u64>,
    pub rto_ok: bool,
    pub rpo_compliant: bool,
    /// True when either target was configured and missed.
    pub breach: bool,
}

/// Signed (or unsigned) drill attestation: JSON report plus evidence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AttestedDrillReport {
    #[serde(default = "default_attestation_version")]
    pub version: u32,
    /// Attestation time (unix ms).
    pub generated_ms: u64,
    /// BLAKE3 (hex) of `serde_json::to_vec(&report)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_blake3: Option<String>,
    /// The underlying restore drill report.
    pub report: DrillReport,
    /// Mirrored summary fields (checked against `report` on verify).
    pub passed: bool,
    pub rto_ms: u64,
    pub rpo_age_ms: u64,
    pub bytes_restored: u64,
    pub bytes_verified: u64,
    pub files_checked: usize,
    pub restored: bool,
    pub sla_breach: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sla: Option<SlaEvidence>,
    pub verify_coverage: VerifyCoverageEvidence,
    pub anchor: AnchorEvidence,
    /// Hex-encoded `.limsig` bundle over the unsigned document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Public key hex of the signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

/// Result of [`verify_attestation`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationVerification {
    pub ok: bool,
    pub version_ok: bool,
    pub digest_valid: bool,
    pub summary_valid: bool,
    pub signature_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    pub passed: bool,
    pub sla_breach: bool,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// One trend point recorded for a drill run.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillTrendPoint {
    pub recorded_ms: u64,
    pub snapshot: u64,
    pub passed: bool,
    pub rto_ms: u64,
    pub rpo_age_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rto_target_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpo_target_ms: Option<u64>,
    pub rto_ok: bool,
    pub rpo_compliant: bool,
    pub sla_breach: bool,
    pub bytes_restored: u64,
    pub bytes_verified: u64,
    pub files_checked: usize,
    #[serde(default)]
    pub report_blake3: String,
    pub signed: bool,
}

/// Persisted drill trend (`<vault>/drills/trend.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillTrend {
    #[serde(default = "default_trend_version")]
    pub version: u32,
    #[serde(default)]
    pub points: Vec<DrillTrendPoint>,
}

impl Default for DrillTrend {
    fn default() -> Self {
        Self {
            version: DRILL_TREND_VERSION,
            points: Vec::new(),
        }
    }
}

/// Dashboard summary over a [`DrillTrend`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DrillTrendSummary {
    pub runs: usize,
    pub passed: usize,
    pub failed: usize,
    pub signed_runs: usize,
    pub sla_breaches: usize,
    pub pass_rate: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_recorded_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_snapshot: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_passed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_rto_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rto_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_rto_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_rpo_age_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rpo_age_ms: Option<u64>,
    /// `improving`, `degrading`, `stable`, or `insufficient-data`.
    pub rto_trend: String,
    /// `improving`, `degrading`, `stable`, or `insufficient-data`.
    pub rpo_trend: String,
}

fn read_json_file(path: &Path) -> Option<serde_json::Value> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn coverage_evidence(vault_dir: &Path) -> VerifyCoverageEvidence {
    let mut evidence = VerifyCoverageEvidence::default();
    if let Some(value) = read_json_file(&vault_dir.join("coverage.json")) {
        evidence.present = true;
        evidence.coverage = value
            .get("coverage")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0);
        evidence.universe = value
            .get("universe")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        evidence.updated_ms = value
            .get("updated_ms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        evidence.verified_drops = value
            .get("verified")
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len);
    }
    if let Some(value) = read_json_file(&vault_dir.join("health.json")) {
        evidence.last_verify_ms = value
            .get("last_verify_ms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        evidence.last_verified = value
            .get("verified")
            .and_then(serde_json::Value::as_u64)
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX));
        evidence.last_failed = value
            .get("failed")
            .and_then(serde_json::Value::as_u64)
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX));
    }
    evidence
}

fn anchor_evidence(vault_dir: &Path) -> AnchorEvidence {
    let catalog = vault_dir.join("catalog.json");
    let anchor = vault_dir.join("catalog.anchor.json");
    let receipts = vault_dir.join("catalog.anchor.receipts.json");
    let anchor_present = anchor.is_file();
    let catalog_digest = fs::read(&catalog)
        .ok()
        .map(|bytes| vaultkeys::blake3_hex(&bytes));
    let anchor_digest = fs::read(&anchor)
        .ok()
        .map(|bytes| vaultkeys::blake3_hex(&bytes));
    let witness_receipts = read_json_file(&receipts)
        .and_then(|value| {
            value
                .get("receipts")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len)
                .or_else(|| value.as_array().map(Vec::len))
        })
        .unwrap_or(0);
    AnchorEvidence {
        catalog_digest,
        anchor_digest,
        anchor_present,
        witness_receipts,
    }
}

/// Digest of the serialized drill report.
///
/// # Errors
///
/// Returns an error when the report cannot be serialized.
pub fn drill_report_digest(report: &DrillReport) -> Result<String> {
    let bytes = serde_json::to_vec(report)
        .map_err(|error| VaultError::Corrupt(format!("serialize drill report: {error}")))?;
    Ok(vaultkeys::blake3_hex(&bytes))
}

fn sla_evidence(report: &DrillReport) -> SlaEvidence {
    let breach = !report.rto_ok || !report.rpo_compliant;
    SlaEvidence {
        rto_target_ms: report.rto_target_ms,
        rpo_target_ms: report.rpo_target_ms,
        rto_ok: report.rto_ok,
        rpo_compliant: report.rpo_compliant,
        breach,
    }
}

/// Build an attestation around `report` without signing it.
pub fn build_attestation(
    vault_dir: &Path,
    report: DrillReport,
    now_ms: u64,
) -> Result<AttestedDrillReport> {
    let report_blake3 = drill_report_digest(&report)?;
    let sla = sla_evidence(&report);
    Ok(AttestedDrillReport {
        version: DRILL_ATTESTATION_VERSION,
        generated_ms: now_ms,
        report_blake3: Some(report_blake3),
        passed: report.passed,
        rto_ms: report.rto_ms,
        rpo_age_ms: report.rpo_age_ms,
        bytes_restored: report.bytes_restored,
        bytes_verified: report.bytes_verified,
        files_checked: report.files_selected,
        restored: report.files_passed > 0,
        sla_breach: sla.breach,
        sla: Some(sla),
        verify_coverage: coverage_evidence(vault_dir),
        anchor: anchor_evidence(vault_dir),
        report,
        signature: None,
        signer: None,
    })
}

/// Canonical bytes the attestation signature covers: the document with
/// `signature` and `signer` removed.
///
/// # Errors
///
/// Returns an error when the document cannot be serialized.
pub fn attestation_payload(attestation: &AttestedDrillReport) -> Result<Vec<u8>> {
    let mut unsigned = attestation.clone();
    unsigned.signature = None;
    unsigned.signer = None;
    serde_json::to_vec(&unsigned)
        .map_err(|error| VaultError::Corrupt(format!("serialize drill attestation: {error}")))
}

/// Sign `attestation` with `identity` and pin the signer in
/// `keys/signers.json`.
///
/// # Errors
///
/// Returns an error when serialization, signing, or signer registration
/// fails.
pub fn sign_attestation(
    vault_dir: &Path,
    attestation: &mut AttestedDrillReport,
    identity: &SigningIdentity,
) -> Result<()> {
    let payload = attestation_payload(attestation)?;
    let bundle = sign_manifest(identity, &payload)?;
    register_signer(vault_dir, &identity.signer_key())?;
    attestation.signature = Some(hex_encode(&bundle.to_limsig()));
    attestation.signer = Some(identity.signer_key().public_key_hex());
    Ok(())
}

/// Attest a drill report: fill evidence, sign when an identity is given,
/// and return the document.
///
/// # Errors
///
/// Returns an error when the report cannot be serialized or signed.
pub fn attest_drill(
    vault_dir: &Path,
    report: DrillReport,
    identity: Option<&SigningIdentity>,
    now_ms: u64,
) -> Result<AttestedDrillReport> {
    let mut attestation = build_attestation(vault_dir, report, now_ms)?;
    if let Some(identity) = identity {
        sign_attestation(vault_dir, &mut attestation, identity)?;
    }
    Ok(attestation)
}

/// Verify an attestation: schema version, report digest, mirrored
/// summary fields, SLA verdict, and the `.limsig` signature against the
/// vault's pinned trusted signers.
///
/// # Errors
///
/// Returns an error when the report cannot be serialized or the trusted
/// signer list cannot be read.
pub fn verify_attestation(
    vault_dir: &Path,
    attestation: &AttestedDrillReport,
) -> Result<AttestationVerification> {
    let mut errors = Vec::new();
    let version_ok = attestation.version == DRILL_ATTESTATION_VERSION;
    if !version_ok {
        errors.push(format!(
            "unsupported attestation version {} (expected {DRILL_ATTESTATION_VERSION})",
            attestation.version
        ));
    }
    let digest = drill_report_digest(&attestation.report)?;
    let digest_valid = attestation.report_blake3.as_deref() == Some(digest.as_str());
    if !digest_valid {
        errors.push(format!(
            "report digest mismatch: document says {}, report hashes to {digest}",
            attestation.report_blake3.as_deref().unwrap_or("none")
        ));
    }
    let report = &attestation.report;
    let sla = sla_evidence(report);
    let mut summary_valid = true;
    let mismatches = [
        ("passed", attestation.passed != report.passed),
        ("rto_ms", attestation.rto_ms != report.rto_ms),
        ("rpo_age_ms", attestation.rpo_age_ms != report.rpo_age_ms),
        (
            "bytes_restored",
            attestation.bytes_restored != report.bytes_restored,
        ),
        (
            "bytes_verified",
            attestation.bytes_verified != report.bytes_verified,
        ),
        (
            "files_checked",
            attestation.files_checked != report.files_selected,
        ),
        (
            "restored",
            attestation.restored != (report.files_passed > 0),
        ),
        ("sla_breach", attestation.sla_breach != sla.breach),
    ];
    for (field, mismatch) in mismatches {
        if mismatch {
            summary_valid = false;
            errors.push(format!(
                "attestation `{field}` does not match the drill report"
            ));
        }
    }
    let mut signature_valid = false;
    let mut signer = None;
    match &attestation.signature {
        None => errors.push("attestation is unsigned".to_string()),
        Some(hex) => {
            let payload = attestation_payload(attestation)?;
            let trusted = trusted_signers(vault_dir)?;
            match hex_decode(hex)
                .map_err(|error| VaultError::Corrupt(format!("attestation signature: {error}")))
                .and_then(|bytes| verify_manifest_signature(&payload, &bytes, &trusted))
            {
                Ok(key) => {
                    let key_hex = key.public_key_hex();
                    if attestation
                        .signer
                        .as_deref()
                        .is_some_and(|stored| stored != key_hex)
                    {
                        errors.push(format!(
                            "attestation signer field {} does not match signing key {key_hex}",
                            attestation.signer.as_deref().unwrap_or("none")
                        ));
                    } else {
                        signature_valid = true;
                        signer = Some(key_hex);
                    }
                }
                Err(error) => errors.push(format!("attestation signature: {error}")),
            }
        }
    }
    let ok = errors.is_empty() && version_ok && digest_valid && summary_valid && signature_valid;
    Ok(AttestationVerification {
        ok,
        version_ok,
        digest_valid,
        summary_valid,
        signature_valid,
        signer,
        passed: report.passed,
        sla_breach: sla.breach,
        errors,
    })
}

/// Path of the trend file.
#[must_use]
pub fn trend_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(DRILLS_DIR).join(DRILL_TREND_FILE)
}

/// Load `<vault>/drills/trend.json`; a missing file is an empty trend.
///
/// # Errors
///
/// Returns an error when the file exists but is malformed or has an
/// unsupported version.
pub fn load_trend(vault_dir: &Path) -> Result<DrillTrend> {
    let path = trend_path(vault_dir);
    if !path.exists() {
        return Ok(DrillTrend::default());
    }
    let text = fs::read_to_string(&path)?;
    let mut trend: DrillTrend = serde_json::from_str(&text)?;
    if trend.version != DRILL_TREND_VERSION {
        return Err(VaultError::Corrupt(format!(
            "{DRILL_TREND_FILE}: unsupported version {} (supported: {DRILL_TREND_VERSION})",
            trend.version
        )));
    }
    trend.version = DRILL_TREND_VERSION;
    Ok(trend)
}

/// Append an attestation point to the trend history and persist it.
/// Keeps the last [`MAX_TREND_POINTS`] points.
///
/// # Errors
///
/// Returns an error when the trend file cannot be read or written.
pub fn append_trend(vault_dir: &Path, attestation: &AttestedDrillReport) -> Result<DrillTrend> {
    let mut trend = load_trend(vault_dir)?;
    let report = &attestation.report;
    trend.points.push(DrillTrendPoint {
        recorded_ms: attestation.generated_ms,
        snapshot: report.snapshot,
        passed: attestation.passed,
        rto_ms: attestation.rto_ms,
        rpo_age_ms: attestation.rpo_age_ms,
        rto_target_ms: report.rto_target_ms,
        rpo_target_ms: report.rpo_target_ms,
        rto_ok: report.rto_ok,
        rpo_compliant: report.rpo_compliant,
        sla_breach: attestation.sla_breach,
        bytes_restored: attestation.bytes_restored,
        bytes_verified: attestation.bytes_verified,
        files_checked: attestation.files_checked,
        report_blake3: attestation.report_blake3.clone().unwrap_or_default(),
        signed: attestation.signature.is_some(),
    });
    let excess = trend.points.len().saturating_sub(MAX_TREND_POINTS);
    if excess > 0 {
        trend.points.drain(0..excess);
    }
    let dir = vault_dir.join(DRILLS_DIR);
    fs::create_dir_all(&dir)?;
    let text = serde_json::to_string_pretty(&trend)?;
    crate::vault::atomic_write(&trend_path(vault_dir), text.as_bytes())?;
    Ok(trend)
}

fn direction(latest: u64, previous: u64) -> &'static str {
    match latest.cmp(&previous) {
        std::cmp::Ordering::Less => "improving",
        std::cmp::Ordering::Equal => "stable",
        std::cmp::Ordering::Greater => "degrading",
    }
}

/// Compute the trend dashboard summary over `trend`.
#[allow(clippy::cast_precision_loss, clippy::similar_names)]
#[must_use]
pub fn trend_summary(trend: &DrillTrend) -> DrillTrendSummary {
    let runs = trend.points.len();
    let passed = trend.points.iter().filter(|point| point.passed).count();
    let sla_breaches = trend.points.iter().filter(|point| point.sla_breach).count();
    let signed_runs = trend.points.iter().filter(|point| point.signed).count();
    let latest = trend.points.last();
    let previous = if runs >= 2 {
        trend.points.get(runs - 2)
    } else {
        None
    };
    let latest_rto_ms = latest.map(|point| point.rto_ms);
    let max_rto_ms = trend.points.iter().map(|point| point.rto_ms).max();
    let avg_rto_ms = if runs == 0 {
        None
    } else {
        let total: u128 = trend
            .points
            .iter()
            .map(|point| u128::from(point.rto_ms))
            .sum();
        Some(u64::try_from(total / runs as u128).unwrap_or(u64::MAX))
    };
    let latest_rpo_age_ms = latest.map(|point| point.rpo_age_ms);
    let max_rpo_age_ms = trend.points.iter().map(|point| point.rpo_age_ms).max();
    let rto_trend = match (latest, previous) {
        (Some(latest), Some(previous)) => direction(latest.rto_ms, previous.rto_ms),
        _ => "insufficient-data",
    };
    let rpo_trend = match (latest, previous) {
        (Some(latest), Some(previous)) => direction(latest.rpo_age_ms, previous.rpo_age_ms),
        _ => "insufficient-data",
    };
    DrillTrendSummary {
        runs,
        passed,
        failed: runs - passed,
        signed_runs,
        sla_breaches,
        pass_rate: if runs == 0 {
            0.0
        } else {
            passed as f64 / runs as f64
        },
        latest_recorded_ms: latest.map(|point| point.recorded_ms),
        latest_snapshot: latest.map(|point| point.snapshot),
        latest_passed: latest.map(|point| point.passed),
        latest_rto_ms,
        max_rto_ms,
        avg_rto_ms,
        latest_rpo_age_ms,
        max_rpo_age_ms,
        rto_trend: rto_trend.to_string(),
        rpo_trend: rpo_trend.to_string(),
    }
}

/// Build the SLA-breach alert event for an attestation that missed its
/// RTO or RPO target.
#[must_use]
pub fn sla_breach_event(attestation: &AttestedDrillReport) -> Option<AlertEvent> {
    if !attestation.sla_breach {
        return None;
    }
    let report = &attestation.report;
    let mut event = AlertEvent::new(
        AlertKind::SlaBreach,
        format!(
            "restore drill for snapshot #{} breached its recovery SLA (RTO {} ms, RPO age {} ms)",
            report.snapshot, attestation.rto_ms, attestation.rpo_age_ms
        ),
    )
    .with_detail("snapshot", report.snapshot)
    .with_detail("rto_ms", attestation.rto_ms)
    .with_detail("rpo_age_ms", attestation.rpo_age_ms);
    if let Some(target) = report.rto_target_ms {
        event = event.with_detail("rto_target_ms", target);
    }
    if let Some(target) = report.rpo_target_ms {
        event = event.with_detail("rpo_target_ms", target);
    }
    Some(event)
}

/// Render the attestation as deterministic GitHub-flavored Markdown.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn render_markdown(attestation: &AttestedDrillReport) -> String {
    let report = &attestation.report;
    let mut out = String::new();
    let _ = writeln!(out, "# Limnium attested restore drill report\n");
    let _ = writeln!(
        out,
        "- **Result**: {}\n- **Snapshot**: #{}\n- **Source**: `{}`\n- **Generated**: {} (`{}` ms)\n- **Drill duration**: {} ms\n- **RTO**: {} ms{}\n- **RPO age**: {} ms{}\n- **SLA breach**: {}\n",
        if attestation.passed { "PASS" } else { "FAIL" },
        report.snapshot,
        report.snapshot_root,
        crate::civil_time::iso8601_utc(attestation.generated_ms),
        attestation.generated_ms,
        report.duration_ms,
        attestation.rto_ms,
        report
            .rto_target_ms
            .map_or_else(String::new, |target| format!(" (target {target} ms)")),
        attestation.rpo_age_ms,
        report
            .rpo_target_ms
            .map_or_else(String::new, |target| format!(" (target {target} ms)")),
        if attestation.sla_breach { "yes" } else { "no" },
    );
    out.push_str("## Restored and verified data\n\n");
    let _ = writeln!(
        out,
        "- Files checked: {} of {} (passed {}, failed {})\n- Bytes restored: {}\n- Bytes verified: {}\n- Drops verified: {} of {}\n- EROFS export verified: {}\n",
        report.files_selected,
        report.files_total,
        report.files_passed,
        report.files_failed,
        attestation.bytes_restored,
        attestation.bytes_verified,
        report.drops_verified,
        report.drops_total,
        if report.erofs_verified { "yes" } else { "no" },
    );
    out.push_str("## Verify coverage\n\n");
    let coverage = &attestation.verify_coverage;
    if coverage.present {
        let _ = writeln!(
            out,
            "- Coverage: {:.2}% ({} of {} live drops)\n- Last verify: {} ms, {} verified, {} failed\n",
            coverage.coverage * 100.0,
            coverage.verified_drops,
            coverage.universe,
            coverage.last_verify_ms,
            coverage.last_verified,
            coverage.last_failed,
        );
    } else {
        out.push_str("- No verify-coverage ledger present.\n");
    }
    out.push_str("## Anchor and witness context\n\n");
    let _ = writeln!(
        out,
        "- Catalog digest: {}\n- Anchor present: {} ({})\n- Witness receipts: {}\n",
        attestation
            .anchor
            .catalog_digest
            .as_deref()
            .unwrap_or("none"),
        if attestation.anchor.anchor_present {
            "yes"
        } else {
            "no"
        },
        attestation
            .anchor
            .anchor_digest
            .as_deref()
            .unwrap_or("none"),
        attestation.anchor.witness_receipts,
    );
    out.push_str("## Sampled files\n\n| Path | Size | Result |\n|---|---:|---|\n");
    for file in &report.files {
        let _ = writeln!(
            out,
            "| `{}` | {} | {} |",
            file.path,
            file.size,
            if file.passed { "pass" } else { "FAIL" }
        );
    }
    out.push_str("\n## Signature\n\n");
    let _ = writeln!(
        out,
        "- Report digest (BLAKE3): `{}`\n- Signer: {}\n- Signature: {}\n- Attestation version: {}\n",
        attestation.report_blake3.as_deref().unwrap_or("none"),
        attestation.signer.as_deref().unwrap_or("unsigned"),
        attestation.signature.as_deref().unwrap_or("unsigned"),
        attestation.version,
    );
    if !report.files.iter().all(|file| file.passed) {
        out.push_str("\n_Some sampled files failed; see the JSON report for per-file errors._\n");
    }
    out
}

/// Return the JSON Schema (draft 2020-12) of an [`AttestedDrillReport`].
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn drill_report_schema() -> serde_json::Value {
    let mut report_properties = serde_json::Map::new();
    for field in [
        "snapshot",
        "snapshot_root",
        "snapshot_created_ms",
        "started_ms",
        "finished_ms",
        "duration_ms",
        "rto_ms",
        "rpo_age_ms",
        "rpo_target_ms",
        "rpo_compliant",
        "rto_target_ms",
        "rto_ok",
        "seed",
        "requested_sample",
        "files_total",
        "files_selected",
        "files_passed",
        "files_failed",
        "bytes_restored",
        "bytes_verified",
        "drops_total",
        "drops_verified",
        "erofs_verification",
        "erofs_verified",
        "passed",
        "files",
        "scratch_cleaned",
        "scratch_path",
        "error",
    ] {
        report_properties.insert(
            field.to_string(),
            serde_json::json!({"description": format!("DrillReport.{field}")}),
        );
    }
    let mut properties = serde_json::Map::new();
    properties.insert(
        "version".to_string(),
        serde_json::json!({"type": "integer", "const": DRILL_ATTESTATION_VERSION}),
    );
    properties.insert(
        "generated_ms".to_string(),
        serde_json::json!({"type": "integer", "minimum": 0}),
    );
    properties.insert(
        "report_blake3".to_string(),
        serde_json::json!({"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"}),
    );
    properties.insert(
        "report".to_string(),
        serde_json::json!({
            "type": "object",
            "required": ["snapshot", "passed", "rto_ms", "rpo_age_ms", "bytes_restored", "bytes_verified", "files"],
            "properties": report_properties,
        }),
    );
    for (field, kind) in [
        ("passed", "boolean"),
        ("restored", "boolean"),
        ("sla_breach", "boolean"),
        ("rto_ms", "integer"),
        ("rpo_age_ms", "integer"),
        ("bytes_restored", "integer"),
        ("bytes_verified", "integer"),
        ("files_checked", "integer"),
    ] {
        properties.insert(field.to_string(), serde_json::json!({"type": kind}));
    }
    properties.insert(
        "sla".to_string(),
        serde_json::json!({
            "type": ["object", "null"],
            "properties": {
                "rto_target_ms": {"type": ["integer", "null"]},
                "rpo_target_ms": {"type": ["integer", "null"]},
                "rto_ok": {"type": "boolean"},
                "rpo_compliant": {"type": "boolean"},
                "breach": {"type": "boolean"},
            },
        }),
    );
    properties.insert(
        "verify_coverage".to_string(),
        serde_json::json!({
            "type": "object",
            "required": ["present", "coverage", "universe"],
            "properties": {
                "present": {"type": "boolean"},
                "coverage": {"type": "number", "minimum": 0.0, "maximum": 1.0},
                "universe": {"type": "integer"},
                "verified_drops": {"type": "integer"},
                "updated_ms": {"type": "integer"},
                "last_verify_ms": {"type": "integer"},
                "last_verified": {"type": "integer"},
                "last_failed": {"type": "integer"},
            },
        }),
    );
    properties.insert(
        "anchor".to_string(),
        serde_json::json!({
            "type": "object",
            "properties": {
                "catalog_digest": {"type": ["string", "null"]},
                "anchor_digest": {"type": ["string", "null"]},
                "anchor_present": {"type": "boolean"},
                "witness_receipts": {"type": "integer"},
            },
        }),
    );
    properties.insert(
        "signature".to_string(),
        serde_json::json!({"type": ["string", "null"], "description": "hex-encoded .limsig bundle over the unsigned attestation"}),
    );
    properties.insert(
        "signer".to_string(),
        serde_json::json!({"type": ["string", "null"], "description": "public key hex of the signer"}),
    );
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": DRILL_REPORT_SCHEMA_ID,
        "title": "Limnium attested restore drill report",
        "type": "object",
        "required": [
            "version", "generated_ms", "report", "passed", "rto_ms", "rpo_age_ms",
            "bytes_restored", "bytes_verified", "files_checked", "sla_breach",
            "verify_coverage", "anchor"
        ],
        "properties": properties,
    })
}

/// Default JSON + Markdown report paths inside the vault for `generated_ms`.
#[must_use]
pub fn default_report_paths(vault_dir: &Path, generated_ms: u64) -> (PathBuf, PathBuf) {
    let stem = format!(
        "{DRILL_REPORT_PREFIX}{}-{}",
        crate::civil_time::compact_utc(generated_ms),
        generated_ms % 1000
    );
    let dir = vault_dir.join(DRILLS_DIR);
    (
        dir.join(format!("{stem}.json")),
        dir.join(format!("{stem}.md")),
    )
}

/// Write an attestation as JSON and Markdown (creating parent dirs) and
/// return the written paths.
///
/// # Errors
///
/// Returns an error when serialization or writing fails.
pub fn write_attestation(
    json_path: &Path,
    markdown_path: Option<&Path>,
    attestation: &AttestedDrillReport,
) -> Result<()> {
    if let Some(parent) = json_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let text = serde_json::to_string_pretty(attestation)?;
    crate::vault::atomic_write(json_path, text.as_bytes())?;
    if let Some(path) = markdown_path {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        crate::vault::atomic_write(path, render_markdown(attestation).as_bytes())?;
    }
    Ok(())
}

/// Read an attestation JSON file.
///
/// # Errors
///
/// Returns an error when the file cannot be read or parsed.
pub fn load_attestation(path: &Path) -> Result<AttestedDrillReport> {
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|error| {
        VaultError::Corrupt(format!("drill attestation {}: {error}", path.display()))
    })
}

/// Attested drill reports keyed by snapshot (display helper for docs).
#[must_use]
pub fn latest_by_snapshot(trend: &DrillTrend) -> BTreeMap<u64, DrillTrendPoint> {
    let mut latest = BTreeMap::new();
    for point in &trend.points {
        latest.insert(point.snapshot, point.clone());
    }
    latest
}
