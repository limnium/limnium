//! Signed, verifiable compliance evidence packs (#295).
//!
//! [`build_pack`] maps one compliance framework (`iso27001`, `soc2`,
//! `nis2`, `dora`, `gdpr`, `eu-ai-act`) from the embedded control catalog
//! (`compliance/frameworks.json`) onto Limnium's vault evidence: the
//! signed compliance report evidence (policy, snapshots, RPO, legal
//! holds, verify coverage, WORM audit chain, catalog anchor), plus
//! restore-drill status, incident alerts, access/token review, erasure
//! verification, residency policy/egress ledger, and the DSR ledger.
//! Controls that are only organizational carry an explicit attestation;
//! controls Limnium cannot evidence carry an explicit gap. Nothing here
//! claims a certification or an audit opinion.
//!
//! [`sign_pack`] signs the canonical payload with the vault's Ed25519
//! (or ML-DSA) signing identity (the same `.limsig` bundle manifest
//! signatures use) and pins the signer; [`verify_pack`] verifies the
//! bundle digest, the signature, and (offline or against the live vault)
//! recomputes the evidence and flags drift. `bundle_digest` is the
//! BLAKE3 digest of the bundle without its signature/signer/digest
//! fields, so tampering is detected even before signature verification.
//!
//! The CLI captures `--at <ms>` to produce byte-deterministic bundles for
//! the same vault state and signing identity.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use limnium_core::dsr::{self, DsrLedgerSummary};
use limnium_core::erase;
use limnium_core::notify::{self, AlertRecord};
use limnium_core::residency::{self, ResidencyLedgerSummary};
use limnium_core::serve::{ServeConfig, ServeStats, STATS_FILE};
use limnium_core::vaultkeys::{
    blake3_hex, hex_decode, hex_encode, register_signer, sign_manifest, trusted_signers,
    verify_manifest_signature, SignerKey, SigningIdentity,
};
use limnium_core::VaultError;
use serde::{Deserialize, Serialize};

use crate::compliance::{
    self, CheckStatus, ComplianceCheck, ComplianceEvidence, ComplianceReport, ReportOptions,
};
use crate::maintenance::{self, MaintenanceState};

/// Bundle schema version.
pub const COMPLIANCE_PACK_VERSION: u32 = 1;
/// Bundle `kind` marker.
pub const COMPLIANCE_PACK_KIND: &str = "limnium-compliance-pack";
/// Default bundle file prefix (framework is inserted).
pub const COMPLIANCE_PACK_FILE_PREFIX: &str = "compliance-pack-";
/// Embedded control catalog (`compliance/frameworks.json`).
const EMBEDDED_CATALOG: &str = include_str!("../compliance/frameworks.json");
/// Maximum alert records listed in evidence.
const MAX_RECENT_ALERTS: usize = 20;

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

/// One control in a framework catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlDef {
    pub id: String,
    pub title: String,
    pub requirement: String,
    pub capability: String,
    /// Evidence check ids the control maps to (may be empty for
    /// attestation-only controls).
    #[serde(default)]
    pub evidence_checks: Vec<String>,
    /// Human-readable evidence sources (vault files, docs, CI).
    #[serde(default)]
    pub evidence_sources: Vec<String>,
    /// Organizational/owner attestation that remains manual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<String>,
    /// Explicit capability gap (rendered as a gap even when checks pass).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<String>,
}

/// One compliance framework mapping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameworkDef {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub certification_note: String,
    pub controls: Vec<ControlDef>,
}

/// Parse the embedded catalog.
fn load_catalog() -> Result<Vec<FrameworkDef>, VaultError> {
    let doc: serde_json::Value = serde_json::from_str(EMBEDDED_CATALOG)
        .map_err(|e| VaultError::Corrupt(format!("compliance catalog: {e}")))?;
    let version = doc
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    if version != 1 {
        return Err(VaultError::Corrupt(format!(
            "compliance catalog: unsupported version {version}"
        )));
    }
    let frameworks: Vec<FrameworkDef> = serde_json::from_value(
        doc.get("frameworks")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .map_err(|e| VaultError::Corrupt(format!("compliance catalog: {e}")))?;
    if frameworks.is_empty() {
        return Err(VaultError::Corrupt(
            "compliance catalog: no frameworks".to_string(),
        ));
    }
    Ok(frameworks)
}

/// Framework ids in catalog order.
///
/// # Errors
///
/// Propagates catalog parse errors.
pub fn framework_ids() -> Result<Vec<String>, VaultError> {
    Ok(load_catalog()?
        .into_iter()
        .map(|framework| framework.id)
        .collect())
}

fn normalize_framework_id(id: &str) -> String {
    id.trim().to_ascii_lowercase().replace('_', "-")
}

/// Look up one framework by id (`iso27001`, `soc2`, `nis2`, `dora`,
/// `gdpr`, `eu-ai-act`).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] listing the supported ids when
/// the id is unknown.
pub fn framework(id: &str) -> Result<FrameworkDef, VaultError> {
    let frameworks = load_catalog()?;
    let wanted = normalize_framework_id(id);
    let wanted = match wanted.as_str() {
        "iso-27001" | "iso27001" => "iso27001",
        "soc-2" | "soc2" => "soc2",
        "nifs2" | "nis2" => "nis2",
        "dora" => "dora",
        "gdpr" => "gdpr",
        "eu-ai-act" | "aiact" | "ai-act" | "euaiact" => "eu-ai-act",
        other => other,
    };
    frameworks
        .into_iter()
        .find(|framework| framework.id == wanted)
        .ok_or_else(|| {
            VaultError::InvalidInput(format!(
                "unknown compliance framework `{id}` (supported: iso27001, soc2, nis2, dora, \
                 gdpr, eu-ai-act)"
            ))
        })
}

fn framework_digest(framework: &FrameworkDef) -> Result<String, VaultError> {
    let bytes = serde_json::to_vec(framework)
        .map_err(|e| VaultError::Corrupt(format!("serialize framework: {e}")))?;
    Ok(blake3_hex(&bytes))
}

// ---------------------------------------------------------------------------
// Pack document
// ---------------------------------------------------------------------------

/// Assessment status of one mapped control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlStatus {
    Pass,
    Attestation,
    Warn,
    Gap,
    Fail,
}

impl ControlStatus {
    /// Wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Attestation => "attestation",
            Self::Warn => "warn",
            Self::Gap => "gap",
            Self::Fail => "fail",
        }
    }

    /// Uppercase label for Markdown/PDF/CLI output.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Attestation => "ATTESTATION",
            Self::Warn => "WARN",
            Self::Gap => "GAP",
            Self::Fail => "FAIL",
        }
    }

    fn from_check(status: CheckStatus) -> Self {
        match status {
            CheckStatus::Pass => Self::Pass,
            CheckStatus::Warn => Self::Warn,
            CheckStatus::Fail => Self::Fail,
        }
    }

    fn worst(statuses: impl IntoIterator<Item = Self>) -> Self {
        statuses
            .into_iter()
            .max_by_key(|status| match status {
                Self::Pass => 0u8,
                Self::Attestation => 1,
                Self::Warn => 2,
                Self::Gap => 3,
                Self::Fail => 4,
            })
            .unwrap_or(Self::Pass)
    }
}

/// One mapped control with its evaluated status and explicit gaps /
/// attestations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlAssessment {
    pub id: String,
    pub title: String,
    pub requirement: String,
    pub capability: String,
    pub evidence_checks: Vec<String>,
    pub evidence_sources: Vec<String>,
    pub status: ControlStatus,
    pub detail: String,
    pub attestation_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<String>,
}

/// Framework metadata embedded in a bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameworkInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub certification_note: String,
    /// BLAKE3 digest of the catalog entry used to evaluate the bundle.
    pub catalog_digest: String,
}

/// Counts and overall status of a pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackSummary {
    pub total: usize,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub gap: usize,
    pub attestation: usize,
    pub overall: ControlStatus,
}

/// Restore-drill and maintenance evidence from `maintenance.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillEvidence {
    pub recorded: bool,
    pub cycle: u64,
    pub last_run_ms: Option<u64>,
    pub last_drill_ms: Option<u64>,
    pub drill_ok: Option<bool>,
    pub drill_summary: Option<String>,
    pub last_audit_ms: Option<u64>,
    pub audit_ok: Option<bool>,
    pub last_scrub_ms: Option<u64>,
    pub scrub_ok: Option<bool>,
}

/// One recent alert in the evidence bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertSummary {
    pub ts_ms: u64,
    pub kind: String,
    pub title: String,
}

/// Incident/alert evidence from `alerts.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertsEvidence {
    pub total: usize,
    pub in_period: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub last_ts_ms: Option<u64>,
    pub recent: Vec<AlertSummary>,
}

/// Token metadata for the access review (never a secret or hash).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessTokenSummary {
    pub label: String,
    pub write: bool,
    pub snapshots: Vec<u64>,
    pub path_prefix: String,
    pub expires_ms: Option<u64>,
    pub expired: bool,
    pub created_ms: u64,
}

/// Access-governance evidence from `serve.json` and `serve-stats.json`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessEvidence {
    pub serve_configured: bool,
    /// Legacy `hosts` tokens (unrestricted; stored in plaintext).
    pub legacy_hosts: usize,
    /// Scoped hashed tokens (`tokens` map).
    pub scoped_tokens: usize,
    pub expired_tokens: usize,
    /// True only when every configured credential is stored as a hash.
    pub tokens_hashed_only: bool,
    pub tls_configured: bool,
    pub mtls_required: bool,
    pub serve_requests: u64,
    pub serve_bytes_served: u64,
    pub serve_stored_bytes: u64,
    pub last_seen_ms: Option<u64>,
    pub tokens: Vec<AccessTokenSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Cryptographic-erasure audit evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureEvidence {
    pub log_present: bool,
    pub per_drop_key_vault: bool,
    pub clean: bool,
    pub records: usize,
    pub erased_drops: usize,
    pub remaining_key_envelopes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Data-residency policy and egress-ledger evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidencyEvidence {
    pub policy_present: bool,
    pub policy_digest: Option<String>,
    pub enforce: Option<bool>,
    pub air_gap: Option<bool>,
    pub home_region: Option<String>,
    pub allowed_regions: Vec<String>,
    pub ledger: ResidencyLedgerSummary,
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// DSR audit-ledger evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsrEvidence {
    pub ledger: DsrLedgerSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// All evidence gathered for the pack.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PackEvidence {
    pub compliance: ComplianceEvidence,
    pub drills: DrillEvidence,
    pub alerts: AlertsEvidence,
    pub access: AccessEvidence,
    pub erasure: ErasureEvidence,
    pub residency: ResidencyEvidence,
    pub dsr: DsrEvidence,
}

/// A signed, verifiable compliance evidence bundle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CompliancePack {
    pub kind: String,
    pub version: u32,
    pub framework: FrameworkInfo,
    pub generated_ms: u64,
    pub period_days: u64,
    pub period_start_ms: u64,
    pub period_end_ms: u64,
    /// BLAKE3 digest of the live `catalog.json` at generation time.
    pub catalog_digest: Option<String>,
    /// BLAKE3 digest of the vault policy evidence.
    pub policy_digest: String,
    pub checks: Vec<ComplianceCheck>,
    pub controls: Vec<ControlAssessment>,
    pub summary: PackSummary,
    /// Explicit gaps (`"<control id>: <gap text>"`).
    pub gaps: Vec<String>,
    /// Manual/owner attestations (`"<control id>: <attestation text>"`).
    pub attestations: Vec<String>,
    pub evidence: PackEvidence,
    /// BLAKE3 digest of the bundle without `bundle_digest`, `signer`,
    /// and `signature`.
    pub bundle_digest: String,
    /// Signer public key in `keys/signers.json` wire form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Hex-encoded `.limsig` bundle over the payload with `signature`
    /// removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Inputs for [`build_pack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackOptions {
    pub period_days: u64,
    /// Bundle time; the reporting period ends here. Verification passes
    /// the bundle's `generated_ms` so only real state changes drift.
    pub now_ms: u64,
}

fn alert_summary(alert: &AlertRecord) -> AlertSummary {
    AlertSummary {
        ts_ms: alert.ts_ms,
        kind: alert.kind.as_str().to_string(),
        title: alert.title.clone(),
    }
}

#[allow(clippy::too_many_lines)]
fn drill_evidence(vault_dir: &Path) -> DrillEvidence {
    let state = MaintenanceState::load(vault_dir);
    let action = |name: &str| state.actions.get(name);
    let drill = action(maintenance::ACTION_DRILL);
    let audit = action(maintenance::ACTION_AUDIT);
    let scrub = action(maintenance::ACTION_SCRUB);
    DrillEvidence {
        recorded: state.last_run_ms.is_some() || !state.actions.is_empty(),
        cycle: state.cycle,
        last_run_ms: state.last_run_ms,
        last_drill_ms: drill.and_then(|status| status.last_ms),
        drill_ok: drill.map(|status| status.ok),
        drill_summary: drill.map(|status| status.summary.clone()),
        last_audit_ms: audit.and_then(|status| status.last_ms),
        audit_ok: audit.map(|status| status.ok),
        last_scrub_ms: scrub.and_then(|status| status.last_ms),
        scrub_ok: scrub.map(|status| status.ok),
    }
}

fn alerts_evidence(vault_dir: &Path, period_start_ms: u64, now_ms: u64) -> AlertsEvidence {
    let alerts = notify::load_alerts(vault_dir);
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    for alert in &alerts {
        *by_kind.entry(alert.kind.as_str().to_string()).or_default() += 1;
    }
    let in_period = alerts
        .iter()
        .filter(|alert| alert.ts_ms >= period_start_ms && alert.ts_ms <= now_ms)
        .count();
    let recent = alerts
        .iter()
        .rev()
        .take(MAX_RECENT_ALERTS)
        .rev()
        .map(alert_summary)
        .collect();
    AlertsEvidence {
        total: alerts.len(),
        in_period,
        by_kind,
        last_ts_ms: alerts.iter().map(|alert| alert.ts_ms).max(),
        recent,
    }
}

#[allow(clippy::too_many_lines)]
fn access_evidence(vault_dir: &Path, now_ms: u64) -> AccessEvidence {
    let mut error = None;
    let config = match ServeConfig::load(vault_dir) {
        Ok(config) => config,
        Err(err) => {
            error = Some(format!("serve.json: {err}"));
            ServeConfig::default()
        }
    };
    let mut tokens = Vec::new();
    let mut expired_tokens = 0usize;
    for token in config.tokens.values() {
        let expired = token.expires_ms.is_some_and(|expires| expires <= now_ms);
        if expired {
            expired_tokens += 1;
        }
        tokens.push(AccessTokenSummary {
            label: token.label.clone(),
            write: token.scope.write,
            snapshots: token.scope.snapshots.clone(),
            path_prefix: token.scope.path_prefix.clone(),
            expires_ms: token.expires_ms,
            expired,
            created_ms: token.created_ms,
        });
    }
    tokens.sort_by(|a, b| a.label.cmp(&b.label));
    let stats_path = vault_dir.join(STATS_FILE);
    let stats = if stats_path.exists() {
        match std::fs::read_to_string(&stats_path)
            .map_err(|e| e.to_string())
            .and_then(|text| serde_json::from_str::<ServeStats>(&text).map_err(|e| e.to_string()))
        {
            Ok(stats) => stats,
            Err(err) => {
                error = Some(format!("{STATS_FILE}: {err}"));
                ServeStats::default()
            }
        }
    } else {
        ServeStats::default()
    };
    let serve_requests: u64 = stats.hosts.values().map(|host| host.requests).sum();
    let serve_bytes_served: u64 = stats.hosts.values().map(|host| host.bytes_served).sum();
    let serve_stored_bytes: u64 = stats.hosts.values().map(|host| host.stored_bytes).sum();
    let last_seen_ms = stats
        .hosts
        .values()
        .map(|host| host.last_seen_ms)
        .filter(|ms| *ms > 0)
        .max();
    let legacy_hosts = config.hosts.len();
    AccessEvidence {
        serve_configured: legacy_hosts > 0
            || !config.tokens.is_empty()
            || config.tls_cert.is_some()
            || config.tls_key.is_some(),
        legacy_hosts,
        scoped_tokens: config.tokens.len(),
        expired_tokens,
        tokens_hashed_only: legacy_hosts == 0,
        tls_configured: config.tls_cert.is_some() && config.tls_key.is_some(),
        mtls_required: config.tls_client_ca.is_some() || config.require_client_cert,
        serve_requests,
        serve_bytes_served,
        serve_stored_bytes,
        last_seen_ms,
        tokens,
        error,
    }
}

fn erasure_evidence(vault_dir: &Path) -> ErasureEvidence {
    match erase::verify_erasure(vault_dir) {
        Ok(verification) => ErasureEvidence {
            log_present: verification.log_present,
            per_drop_key_vault: verification.per_drop_key_vault,
            clean: verification.clean,
            records: verification.report.records,
            erased_drops: verification.report.erased_drops,
            remaining_key_envelopes: verification.report.remaining_key_envelopes.len(),
            error: None,
        },
        Err(err) => ErasureEvidence {
            log_present: false,
            per_drop_key_vault: false,
            clean: false,
            records: 0,
            erased_drops: 0,
            remaining_key_envelopes: 0,
            error: Some(err.to_string()),
        },
    }
}

fn residency_evidence(vault_dir: &Path, now_ms: u64) -> ResidencyEvidence {
    match residency::residency_report(vault_dir, now_ms) {
        Ok(report) => ResidencyEvidence {
            policy_present: report.policy_present,
            policy_digest: report.policy_digest,
            enforce: report.policy.as_ref().map(|policy| policy.enforce),
            air_gap: report.policy.as_ref().map(|policy| policy.air_gap),
            home_region: report
                .policy
                .as_ref()
                .map(|policy| policy.home_region.clone()),
            allowed_regions: report
                .policy
                .as_ref()
                .map(limnium_core::residency::ResidencyPolicy::effective_allowed_regions)
                .unwrap_or_default(),
            ledger: report.ledger,
            warnings: report.warnings,
            error: None,
        },
        Err(err) => ResidencyEvidence {
            policy_present: false,
            policy_digest: None,
            enforce: None,
            air_gap: None,
            home_region: None,
            allowed_regions: Vec::new(),
            ledger: ResidencyLedgerSummary::default(),
            warnings: Vec::new(),
            error: Some(err.to_string()),
        },
    }
}

fn dsr_evidence(vault_dir: &Path) -> DsrEvidence {
    match dsr::dsr_ledger_summary(vault_dir) {
        Ok(ledger) => DsrEvidence {
            ledger,
            error: None,
        },
        Err(err) => DsrEvidence {
            ledger: DsrLedgerSummary::default(),
            error: Some(err.to_string()),
        },
    }
}

fn compliance_check(
    id: &str,
    title: &str,
    status: CheckStatus,
    detail: impl Into<String>,
) -> ComplianceCheck {
    ComplianceCheck {
        id: id.to_string(),
        title: title.to_string(),
        status,
        detail: detail.into(),
    }
}

#[allow(clippy::too_many_lines)]
fn extra_checks(evidence: &PackEvidence) -> Vec<ComplianceCheck> {
    let mut checks = Vec::new();

    // Restore-drill evidence.
    let drill = &evidence.drills;
    let (status, detail) = if drill.recorded {
        match drill.drill_ok {
            Some(true) => (
                CheckStatus::Pass,
                format!(
                    "last restore drill ok at {}: {}",
                    drill.last_drill_ms.unwrap_or(0),
                    drill.drill_summary.clone().unwrap_or_default()
                ),
            ),
            Some(false) => (
                CheckStatus::Fail,
                format!(
                    "last restore drill failed at {}: {}",
                    drill.last_drill_ms.unwrap_or(0),
                    drill.drill_summary.clone().unwrap_or_default()
                ),
            ),
            None => (
                CheckStatus::Warn,
                "maintenance state recorded but no restore drill has run yet".to_string(),
            ),
        }
    } else {
        (
            CheckStatus::Warn,
            "no scheduled maintenance/drill run recorded (`limnium drill`)".to_string(),
        )
    };
    checks.push(compliance_check(
        "drills.restore_test",
        "Restore drill",
        status,
        detail,
    ));

    // Alert/incident evidence.
    let alerts = &evidence.alerts;
    let (status, detail) = if alerts.total == 0 {
        (CheckStatus::Pass, "no alerts recorded".to_string())
    } else if alerts.in_period == 0 {
        (
            CheckStatus::Pass,
            format!(
                "{} historical alert(s); none in the reporting period",
                alerts.total
            ),
        )
    } else {
        let kinds: Vec<String> = alerts
            .by_kind
            .iter()
            .map(|(kind, count)| format!("{kind}={count}"))
            .collect();
        (
            CheckStatus::Warn,
            format!(
                "{} alert(s) in the reporting period ({}); review them",
                alerts.in_period,
                kinds.join(", ")
            ),
        )
    };
    checks.push(compliance_check(
        "alerts.incidents",
        "Incident alerts",
        status,
        detail,
    ));

    // Access governance: tokens.
    let access = &evidence.access;
    let (status, detail) = if let Some(error) = &access.error {
        (CheckStatus::Fail, error.clone())
    } else if access.legacy_hosts > 0 {
        (
            CheckStatus::Warn,
            format!(
                "{} legacy unrestricted host token(s) stored in plaintext; migrate to scoped \
                 hashed tokens (`limnium serve token add`)",
                access.legacy_hosts
            ),
        )
    } else if access.expired_tokens > 0 {
        (
            CheckStatus::Warn,
            format!(
                "{} expired scoped token(s) still present; revoke them",
                access.expired_tokens
            ),
        )
    } else if access.scoped_tokens == 0 {
        (CheckStatus::Pass, "no serve tokens configured".to_string())
    } else {
        (
            CheckStatus::Pass,
            format!(
                "{} scoped hashed token(s), none expired",
                access.scoped_tokens
            ),
        )
    };
    checks.push(compliance_check(
        "access.tokens",
        "Access tokens",
        status,
        detail,
    ));

    // Access governance: transport.
    let (status, detail) = if let Some(error) = &access.error {
        (CheckStatus::Fail, error.clone())
    } else if !access.serve_configured {
        (CheckStatus::Pass, "serve not configured".to_string())
    } else if access.tls_configured {
        (
            CheckStatus::Pass,
            format!(
                "in-process TLS configured (mTLS required: {})",
                access.mtls_required
            ),
        )
    } else {
        (
            CheckStatus::Warn,
            "serve configured without in-process TLS (plain HTTP default); enable \
             --tls-cert/--tls-key or terminate TLS in a reverse proxy"
                .to_string(),
        )
    };
    checks.push(compliance_check(
        "access.transport",
        "Serve transport",
        status,
        detail,
    ));

    // Residency policy.
    let residency = &evidence.residency;
    let (status, detail) = if let Some(error) = &residency.error {
        (CheckStatus::Fail, error.clone())
    } else if residency.policy_present {
        (
            CheckStatus::Pass,
            format!(
                "policy digest {}; enforce={}; air-gap={}",
                residency.policy_digest.as_deref().unwrap_or("?"),
                residency.enforce.unwrap_or(false),
                residency.air_gap.unwrap_or(false)
            ),
        )
    } else {
        (
            CheckStatus::Warn,
            "no residency policy configured; remote provider operations are unrestricted \
             (`limnium residency apply <policy.json>`)"
                .to_string(),
        )
    };
    checks.push(compliance_check(
        "residency.policy",
        "Data residency policy",
        status,
        detail,
    ));

    // Residency egress ledger.
    let ledger = &residency.ledger;
    let (status, detail) = if let Some(error) = &residency.error {
        (CheckStatus::Fail, error.clone())
    } else if !ledger.valid {
        (
            CheckStatus::Fail,
            format!("egress ledger chain invalid: {}", ledger.errors.join("; ")),
        )
    } else if ledger.denied > 0 {
        (
            CheckStatus::Warn,
            format!(
                "{} egress decision(s) denied by the residency policy (ledger {} entries, chain \
                 valid)",
                ledger.denied, ledger.entries
            ),
        )
    } else {
        (
            CheckStatus::Pass,
            format!("egress ledger has {} entries, chain valid", ledger.entries),
        )
    };
    checks.push(compliance_check(
        "residency.ledger",
        "Egress ledger",
        status,
        detail,
    ));

    // DSR ledger.
    let dsr = &evidence.dsr;
    let ledger = &dsr.ledger;
    let (status, detail) = if let Some(error) = &dsr.error {
        (CheckStatus::Fail, error.clone())
    } else if !ledger.valid {
        (
            CheckStatus::Fail,
            format!("DSR ledger chain invalid: {}", ledger.errors.join("; ")),
        )
    } else {
        (
            CheckStatus::Pass,
            format!(
                "{} DSR ledger entries ({} search, {} export, {} delete, {} refused), chain valid",
                ledger.entries, ledger.searches, ledger.exports, ledger.deletes, ledger.refused
            ),
        )
    };
    checks.push(compliance_check(
        "dsr.ledger",
        "DSR audit ledger",
        status,
        detail,
    ));

    // Cryptographic-erasure log.
    let erasure = &evidence.erasure;
    let (status, detail) = if let Some(error) = &erasure.error {
        (CheckStatus::Fail, error.clone())
    } else if !erasure.clean {
        (
            CheckStatus::Fail,
            format!(
                "erasure audit failed: {} record(s), {} key envelope(s) still present",
                erasure.records, erasure.remaining_key_envelopes
            ),
        )
    } else if erasure.log_present {
        (
            CheckStatus::Pass,
            format!(
                "erasure log clean: {} record(s), {} drop(s) erased",
                erasure.records, erasure.erased_drops
            ),
        )
    } else {
        (
            CheckStatus::Pass,
            "no cryptographic erasures recorded".to_string(),
        )
    };
    checks.push(compliance_check(
        "erasure.log",
        "Erasure audit log",
        status,
        detail,
    ));

    checks
}

#[allow(clippy::too_many_lines)]
fn assess_controls(framework: &FrameworkDef, checks: &[ComplianceCheck]) -> Vec<ControlAssessment> {
    let by_id: BTreeMap<&str, &ComplianceCheck> = checks
        .iter()
        .map(|check| (check.id.as_str(), check))
        .collect();
    framework
        .controls
        .iter()
        .map(|control| {
            let mut details = Vec::new();
            let mut statuses = Vec::new();
            let mut missing = Vec::new();
            for check_id in &control.evidence_checks {
                match by_id.get(check_id.as_str()) {
                    Some(check) => {
                        details.push(format!(
                            "{}: {} ({})",
                            check.id,
                            check.status.as_str(),
                            check.detail
                        ));
                        statuses.push(ControlStatus::from_check(check.status));
                    }
                    None => missing.push(check_id.clone()),
                }
            }
            let evidence_detail = if details.is_empty() && missing.is_empty() {
                None
            } else if missing.is_empty() {
                Some(details.join("; "))
            } else {
                Some(format!(
                    "{}missing evidence check(s): {}",
                    if details.is_empty() { "" } else { "..." },
                    missing.join(", ")
                ))
            };
            let (status, detail) = if let Some(gap) = &control.gap {
                let detail = match evidence_detail {
                    Some(evidence) => format!("{gap} — evidence checks: {evidence}"),
                    None => gap.clone(),
                };
                (ControlStatus::Gap, detail)
            } else if control.evidence_checks.is_empty() {
                let text = control
                    .attestation
                    .clone()
                    .unwrap_or_else(|| "manual evidence/attestation required".to_string());
                (ControlStatus::Attestation, text)
            } else if !missing.is_empty() {
                (
                    ControlStatus::Fail,
                    format!("missing evidence check(s): {}", missing.join(", ")),
                )
            } else {
                let worst = ControlStatus::worst(statuses);
                (
                    worst,
                    evidence_detail.unwrap_or_else(|| "no evidence detail".to_string()),
                )
            };
            ControlAssessment {
                id: control.id.clone(),
                title: control.title.clone(),
                requirement: control.requirement.clone(),
                capability: control.capability.clone(),
                evidence_checks: control.evidence_checks.clone(),
                evidence_sources: control.evidence_sources.clone(),
                status,
                detail,
                attestation_required: control.attestation.is_some(),
                attestation: control.attestation.clone(),
                gap: control.gap.clone(),
            }
        })
        .collect()
}

fn summarize(controls: &[ControlAssessment]) -> PackSummary {
    let count = |wanted: ControlStatus| {
        controls
            .iter()
            .filter(|control| control.status == wanted)
            .count()
    };
    let overall = ControlStatus::worst(controls.iter().map(|control| control.status));
    PackSummary {
        total: controls.len(),
        pass: count(ControlStatus::Pass),
        warn: count(ControlStatus::Warn),
        fail: count(ControlStatus::Fail),
        gap: count(ControlStatus::Gap),
        attestation: count(ControlStatus::Attestation),
        overall,
    }
}

/// Recompute the bundle digest over the bundle without
/// `bundle_digest`, `signer`, and `signature`.
///
/// # Errors
///
/// Propagates serialization errors.
pub fn compute_bundle_digest(pack: &CompliancePack) -> Result<String, VaultError> {
    let mut clone = pack.clone();
    clone.bundle_digest.clear();
    clone.signer = None;
    clone.signature = None;
    let bytes = serde_json::to_vec(&clone)
        .map_err(|e| VaultError::Corrupt(format!("serialize compliance pack: {e}")))?;
    Ok(blake3_hex(&bytes))
}

/// Build an unsigned compliance evidence pack for `framework_id`.
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an unknown framework and
/// propagates policy/catalog/evidence read errors.
#[allow(clippy::too_many_lines)]
pub fn build_pack(
    vault_dir: &Path,
    framework_id: &str,
    options: &PackOptions,
) -> Result<CompliancePack, VaultError> {
    let framework = framework(framework_id)?;
    let catalog_digest = framework_digest(&framework)?;
    let period_days = options.period_days.max(1);
    let report: ComplianceReport = compliance::build_report(
        vault_dir,
        &ReportOptions {
            period_days,
            now_ms: options.now_ms,
        },
    )?;

    let drills = drill_evidence(vault_dir);
    let alerts = alerts_evidence(vault_dir, report.period_start_ms, options.now_ms);
    let access = access_evidence(vault_dir, options.now_ms);
    let erasure = erasure_evidence(vault_dir);
    let residency = residency_evidence(vault_dir, options.now_ms);
    let dsr = dsr_evidence(vault_dir);
    let evidence = PackEvidence {
        compliance: report.evidence.clone(),
        drills,
        alerts,
        access,
        erasure,
        residency,
        dsr,
    };

    let mut checks = report.checks.clone();
    checks.extend(extra_checks(&evidence));
    let controls = assess_controls(&framework, &checks);
    let summary = summarize(&controls);
    let gaps: Vec<String> = controls
        .iter()
        .filter(|control| control.status == ControlStatus::Gap)
        .map(|control| {
            format!(
                "{} {}: {}",
                control.id,
                control.title,
                control
                    .gap
                    .clone()
                    .unwrap_or_else(|| control.detail.clone())
            )
        })
        .collect();
    let attestations: Vec<String> = controls
        .iter()
        .filter_map(|control| {
            control
                .attestation
                .as_ref()
                .map(|attestation| format!("{} {}: {}", control.id, control.title, attestation))
        })
        .collect();

    let mut pack = CompliancePack {
        kind: COMPLIANCE_PACK_KIND.to_string(),
        version: COMPLIANCE_PACK_VERSION,
        framework: FrameworkInfo {
            id: framework.id.clone(),
            name: framework.name.clone(),
            version: framework.version.clone(),
            description: framework.description.clone(),
            certification_note: framework.certification_note.clone(),
            catalog_digest,
        },
        generated_ms: options.now_ms,
        period_days,
        period_start_ms: report.period_start_ms,
        period_end_ms: report.period_end_ms,
        catalog_digest: report.catalog_digest.clone(),
        policy_digest: report.evidence.policy.digest.clone(),
        checks,
        controls,
        summary,
        gaps,
        attestations,
        evidence,
        bundle_digest: String::new(),
        signer: None,
        signature: None,
    };
    pack.bundle_digest = compute_bundle_digest(&pack)?;
    Ok(pack)
}

/// Canonical signed payload: the pack JSON with `signature` removed.
///
/// # Errors
///
/// Propagates serialization errors.
pub fn pack_payload(pack: &CompliancePack) -> Result<Vec<u8>, VaultError> {
    let mut unsigned = pack.clone();
    unsigned.signature = None;
    serde_json::to_vec(&unsigned)
        .map_err(|e| VaultError::Corrupt(format!("serialize compliance pack: {e}")))
}

/// Sign `pack` with `identity`, pin the signer in `keys/signers.json`,
/// and record the signer wire key in the bundle.
///
/// # Errors
///
/// Propagates the engine signing call and signer registration errors.
pub fn sign_pack(
    vault_dir: &Path,
    pack: &mut CompliancePack,
    identity: &SigningIdentity,
) -> Result<(), VaultError> {
    pack.signer = Some(identity.signer_key().to_wire());
    let payload = pack_payload(pack)?;
    let bundle = sign_manifest(identity, &payload)?;
    register_signer(vault_dir, &identity.signer_key())?;
    pack.signature = Some(hex_encode(&bundle.to_limsig()));
    Ok(())
}

/// Outcome of [`verify_pack`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackVerification {
    /// Signature valid, digest valid, no drift, and (when a vault was
    /// supplied) the signer is pinned.
    pub ok: bool,
    /// True when no live vault was available and only the bundle was
    /// checked (no drift recomputation).
    pub offline: bool,
    pub framework: String,
    pub generated_ms: u64,
    pub digest_valid: bool,
    pub bundle_digest: String,
    pub expected_bundle_digest: String,
    pub signature_valid: bool,
    pub signer: Option<String>,
    /// `Some(true)` signer is pinned in `keys/signers.json`;
    /// `Some(false)` it is not; `None` when not checked (offline or no
    /// pinned signers).
    pub signer_pinned: Option<bool>,
    pub report_overall: ControlStatus,
    pub current_overall: Option<ControlStatus>,
    pub drift: Vec<String>,
    pub errors: Vec<String>,
}

/// Verify a compliance pack offline, or against a live vault (signature
/// pinning + evidence drift).
///
/// With `vault_dir == None` (or a directory without `catalog.json`) the
/// check is offline: bundle digest, framework catalog digest, and the
/// cryptographic signature against the embedded signer key. With a live
/// vault, the signer must also be pinned in `keys/signers.json` and the
/// evidence is recomputed at the bundle's `generated_ms` to list drift.
///
/// # Errors
///
/// Propagates vault read or serialization errors while recomputing
/// evidence; verification failures are returned in the result.
#[allow(clippy::too_many_lines)]
pub fn verify_pack(
    vault_dir: Option<&Path>,
    pack: &CompliancePack,
) -> Result<PackVerification, VaultError> {
    let mut errors = Vec::new();
    if pack.kind != COMPLIANCE_PACK_KIND {
        errors.push(format!(
            "unexpected bundle kind {:?} (expected {COMPLIANCE_PACK_KIND})",
            pack.kind
        ));
    }
    if pack.version != COMPLIANCE_PACK_VERSION {
        errors.push(format!(
            "unsupported bundle version {} (expected {COMPLIANCE_PACK_VERSION})",
            pack.version
        ));
    }

    // Framework catalog digest: binds the bundle to a catalog version.
    match framework(&pack.framework.id) {
        Ok(current) => match framework_digest(&current) {
            Ok(digest) if digest == pack.framework.catalog_digest => {}
            Ok(digest) => errors.push(format!(
                "framework catalog digest mismatch: bundle {}, catalog {digest}",
                pack.framework.catalog_digest
            )),
            Err(err) => errors.push(err.to_string()),
        },
        Err(err) => errors.push(err.to_string()),
    }

    let expected_bundle_digest = compute_bundle_digest(pack)?;
    let digest_valid = pack.bundle_digest == expected_bundle_digest;
    if !digest_valid {
        errors.push(format!(
            "bundle digest mismatch (bundle was modified): stored {}, computed {expected_bundle_digest}",
            pack.bundle_digest
        ));
    }

    let payload = pack_payload(pack)?;
    let mut signature_valid = false;
    let mut signer = pack.signer.clone();
    let signer_key: Option<SignerKey> = match pack.signer.as_deref() {
        None => None,
        Some(wire) => match SignerKey::parse_wire(wire) {
            Ok(key) => Some(key),
            Err(err) => {
                errors.push(format!("bundle signer key: {err}"));
                None
            }
        },
    };
    match (&pack.signer, &pack.signature) {
        (_, None) => errors.push("bundle is unsigned".to_string()),
        (None, Some(_)) => errors.push("signed bundle has no signer key".to_string()),
        (Some(_), Some(hex)) => {
            if let Some(key) = &signer_key {
                match hex_decode(hex) {
                    Err(err) => errors.push(format!("bundle signature: {err}")),
                    Ok(bytes) => {
                        match verify_manifest_signature(&payload, &bytes, std::slice::from_ref(key))
                        {
                            Ok(verified) => {
                                signature_valid = true;
                                signer = Some(verified.public_key_hex());
                            }
                            Err(err) => errors.push(format!("signature: {err}")),
                        }
                    }
                }
            }
        }
    }

    let live_vault = vault_dir.filter(|dir| dir.join("catalog.json").is_file());
    let mut signer_pinned = None;
    if let (Some(dir), Some(key)) = (live_vault, &signer_key) {
        let trusted = trusted_signers(dir)?;
        if !trusted.is_empty() {
            let pinned = trusted.contains(key);
            signer_pinned = Some(pinned);
            if !pinned {
                errors.push(format!(
                    "bundle signer {} is not pinned in keys/signers.json",
                    key.public_key_hex()
                ));
            }
        }
    }

    let mut drift = Vec::new();
    let mut current_overall = None;
    if let Some(dir) = live_vault {
        let current = build_pack(
            dir,
            &pack.framework.id,
            &PackOptions {
                period_days: pack.period_days.max(1),
                now_ms: pack.generated_ms,
            },
        )?;
        current_overall = Some(current.summary.overall);
        let mut left = pack.clone();
        left.signature = None;
        left.signer = None;
        left.bundle_digest.clear();
        let mut right = current;
        right.signature = None;
        right.signer = None;
        right.bundle_digest.clear();
        let left_value =
            serde_json::to_value(&left).map_err(|e| VaultError::Corrupt(e.to_string()))?;
        let right_value =
            serde_json::to_value(&right).map_err(|e| VaultError::Corrupt(e.to_string()))?;
        compliance::diff_values("pack", &left_value, &right_value, &mut drift);
        drift.truncate(50);
    }
    let offline = live_vault.is_none();
    let ok = errors.is_empty()
        && digest_valid
        && signature_valid
        && signer_pinned != Some(false)
        && drift.is_empty();
    Ok(PackVerification {
        ok,
        offline,
        framework: pack.framework.id.clone(),
        generated_ms: pack.generated_ms,
        digest_valid,
        bundle_digest: pack.bundle_digest.clone(),
        expected_bundle_digest,
        signature_valid,
        signer,
        signer_pinned,
        report_overall: pack.summary.overall,
        current_overall,
        drift,
        errors,
    })
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn push_line(lines: &mut Vec<(u8, String)>, level: u8, text: impl Into<String>) {
    lines.push((level, text.into()));
}

/// Human/PDF line model for a pack.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn pack_lines(pack: &CompliancePack) -> Vec<(u8, String)> {
    let mut lines: Vec<(u8, String)> = Vec::new();
    push_line(
        &mut lines,
        1,
        format!("Limnium compliance evidence pack — {}", pack.framework.name),
    );
    push_line(
        &mut lines,
        0,
        format!(
            "Framework: {} ({}) · generated {} ms · period {} day(s) · overall {}",
            pack.framework.id,
            pack.framework.version,
            pack.generated_ms,
            pack.period_days,
            pack.summary.overall.label()
        ),
    );
    push_line(
        &mut lines,
        0,
        format!("Catalog digest: {}", pack.framework.catalog_digest),
    );
    push_line(
        &mut lines,
        0,
        format!("Bundle digest: {}", pack.bundle_digest),
    );
    if let Some(signer) = &pack.signer {
        push_line(&mut lines, 0, format!("Signer: {signer}"));
    } else {
        push_line(&mut lines, 0, "Signer: unsigned");
    }
    push_line(&mut lines, 2, "Certification status");
    push_line(&mut lines, 0, pack.framework.certification_note.clone());

    push_line(&mut lines, 2, "Summary");
    push_line(
        &mut lines,
        0,
        format!(
            "Controls: {} total · {} pass · {} warn · {} fail · {} gap · {} attestation",
            pack.summary.total,
            pack.summary.pass,
            pack.summary.warn,
            pack.summary.fail,
            pack.summary.gap,
            pack.summary.attestation
        ),
    );
    push_line(
        &mut lines,
        0,
        format!("Evidence checks: {}", pack.checks.len()),
    );

    push_line(&mut lines, 2, "Control mapping");
    for control in &pack.controls {
        push_line(
            &mut lines,
            3,
            format!(
                "{} — {} [{}]",
                control.id,
                control.title,
                control.status.label()
            ),
        );
        push_line(
            &mut lines,
            0,
            format!("Requirement: {}", control.requirement),
        );
        push_line(
            &mut lines,
            0,
            format!("Limnium capability: {}", control.capability),
        );
        if !control.evidence_checks.is_empty() {
            push_line(
                &mut lines,
                0,
                format!("Evidence checks: {}", control.evidence_checks.join(", ")),
            );
        }
        if !control.evidence_sources.is_empty() {
            push_line(
                &mut lines,
                0,
                format!("Evidence sources: {}", control.evidence_sources.join(", ")),
            );
        }
        push_line(&mut lines, 0, format!("Assessment: {}", control.detail));
        if let Some(attestation) = &control.attestation {
            push_line(
                &mut lines,
                0,
                format!("Attestation required: {attestation}"),
            );
        }
        if let Some(gap) = &control.gap {
            push_line(&mut lines, 0, format!("Gap: {gap}"));
        }
    }

    push_line(&mut lines, 2, "Explicit gaps");
    if pack.gaps.is_empty() {
        push_line(&mut lines, 0, "No gaps recorded for the mapped controls.");
    } else {
        for gap in &pack.gaps {
            push_line(&mut lines, 4, gap.clone());
        }
    }
    push_line(&mut lines, 2, "Manual / owner attestations");
    if pack.attestations.is_empty() {
        push_line(&mut lines, 0, "No manual attestations recorded.");
    } else {
        for attestation in &pack.attestations {
            push_line(&mut lines, 4, attestation.clone());
        }
    }

    push_line(&mut lines, 2, "Evidence checks");
    for check in &pack.checks {
        push_line(
            &mut lines,
            0,
            format!(
                "{} — {} — {}",
                check.id,
                check.status.as_str().to_uppercase(),
                check.detail
            ),
        );
    }

    push_line(&mut lines, 2, "Evidence summary");
    let compliance = &pack.evidence.compliance;
    push_line(
        &mut lines,
        0,
        format!(
            "Policy: {} ({}), digest {}, RPO {} s, WORM {}, providers {}",
            compliance.policy.name,
            compliance.policy.origin,
            compliance.policy.digest,
            compliance.policy.rpo_secs,
            compliance.policy.worm_mode,
            compliance.policy.providers
        ),
    );
    push_line(
        &mut lines,
        0,
        format!(
            "Snapshots: {} total ({} in period), signed {} / {} in period, max seq {}",
            compliance.snapshots.total,
            compliance.snapshots.in_period,
            compliance.snapshots.signed_in_period,
            compliance.snapshots.in_period,
            compliance.snapshots.max_seq
        ),
    );
    push_line(
        &mut lines,
        0,
        format!(
            "RPO: within target {:?}, at risk {}",
            compliance.rpo.within_target, compliance.rpo.at_risk
        ),
    );
    push_line(
        &mut lines,
        0,
        format!("Legal holds: {:?}", compliance.holds.holds),
    );
    push_line(
        &mut lines,
        0,
        format!(
            "WORM audit chain valid {}, entries {} (signed {}), anchor {} ({})",
            compliance.integrity.worm.audit_chain_valid,
            compliance.integrity.worm.audit_entries,
            compliance.integrity.worm.audit_signed_entries,
            compliance.integrity.anchor.status,
            compliance.integrity.anchor.ok
        ),
    );
    push_line(
        &mut lines,
        0,
        format!(
            "Verify coverage: {}",
            compliance
                .integrity
                .coverage
                .as_ref()
                .map_or("none".to_string(), |coverage| format!(
                    "{:.1}% ({} verified drops)",
                    coverage.coverage * 100.0,
                    coverage.verified_drops
                ))
        ),
    );
    push_line(
        &mut lines,
        0,
        format!(
            "Restore drill: recorded {}, last ok {:?} at {:?}",
            pack.evidence.drills.recorded,
            pack.evidence.drills.drill_ok,
            pack.evidence.drills.last_drill_ms
        ),
    );
    push_line(
        &mut lines,
        0,
        format!(
            "Alerts: {} total, {} in period",
            pack.evidence.alerts.total, pack.evidence.alerts.in_period
        ),
    );
    push_line(
        &mut lines,
        0,
        format!(
            "Access: {} scoped token(s), {} legacy host(s), {} expired, TLS {}, mTLS {}",
            pack.evidence.access.scoped_tokens,
            pack.evidence.access.legacy_hosts,
            pack.evidence.access.expired_tokens,
            pack.evidence.access.tls_configured,
            pack.evidence.access.mtls_required
        ),
    );
    push_line(
        &mut lines,
        0,
        format!(
            "Erasure audit: clean {}, {} record(s), {} drop(s) erased",
            pack.evidence.erasure.clean,
            pack.evidence.erasure.records,
            pack.evidence.erasure.erased_drops
        ),
    );
    push_line(
        &mut lines,
        0,
        format!(
            "Residency: policy present {}, ledger {} entries ({} denied, valid {})",
            pack.evidence.residency.policy_present,
            pack.evidence.residency.ledger.entries,
            pack.evidence.residency.ledger.denied,
            pack.evidence.residency.ledger.valid
        ),
    );
    push_line(
        &mut lines,
        0,
        format!(
            "DSR ledger: {} entries ({} search, {} export, {} delete, {} refused, valid {})",
            pack.evidence.dsr.ledger.entries,
            pack.evidence.dsr.ledger.searches,
            pack.evidence.dsr.ledger.exports,
            pack.evidence.dsr.ledger.deletes,
            pack.evidence.dsr.ledger.refused,
            pack.evidence.dsr.ledger.valid
        ),
    );

    push_line(&mut lines, 2, "Verification");
    push_line(
        &mut lines,
        0,
        "Verify offline: limnium compliance verify-pack <bundle.json> (bundle digest + signature).",
    );
    push_line(
        &mut lines,
        0,
        "Verify against the vault: limnium --vault <dir> compliance verify-pack <bundle.json> \
         (adds signer pinning and drift detection).",
    );

    push_line(&mut lines, 2, "What this pack does not claim");
    push_line(
        &mut lines,
        0,
        "This pack is a self-generated evidence mapping, not an independent audit, \
         certification, or legal opinion.",
    );
    push_line(
        &mut lines,
        0,
        "It restates vault evidence available at generation time; controls marked gap or \
         attestation require remediation or manual evidence.",
    );
    push_line(
        &mut lines,
        0,
        "No independent security audit has been completed; see docs/security/audit-readiness.md.",
    );
    lines
}

/// Render a pack as GitHub-flavored Markdown.
#[must_use]
pub fn render_pack_markdown(pack: &CompliancePack) -> String {
    let mut out = String::new();
    for (level, text) in pack_lines(pack) {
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

/// Render a pack as a deterministic A4 PDF (behind the `pdf` feature).
#[cfg(feature = "pdf")]
#[must_use]
pub fn render_pack_pdf(pack: &CompliancePack) -> Vec<u8> {
    compliance::render_pdf_lines(
        &format!("Limnium compliance pack — {}", pack.framework.id),
        pack.generated_ms,
        &pack_lines(pack),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_is_valid_and_covers_all_frameworks() {
        let ids = framework_ids().expect("catalog");
        assert_eq!(
            ids,
            vec!["iso27001", "soc2", "nis2", "dora", "gdpr", "eu-ai-act"]
        );
        let known_checks: Vec<String> = [
            "policy.defined",
            "retention.configured",
            "holds.resolvable",
            "integrity.verify_coverage",
            "integrity.audit_chain",
            "integrity.anchor",
            "integrity.worm",
            "rpo.target",
            "snapshots.signed",
            "drills.restore_test",
            "alerts.incidents",
            "access.tokens",
            "access.transport",
            "residency.policy",
            "residency.ledger",
            "dsr.ledger",
            "erasure.log",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        for id in &ids {
            let fw = framework(id).expect("framework");
            assert!(!fw.certification_note.to_lowercase().contains("certified"));
            assert!(!fw.controls.is_empty(), "{id}");
            assert!(
                fw.controls.iter().any(|control| control.gap.is_some()),
                "{id} should state at least one explicit gap"
            );
            for control in &fw.controls {
                for check in &control.evidence_checks {
                    assert!(
                        known_checks.contains(check),
                        "{id}/{} references unknown check {check}",
                        control.id
                    );
                }
            }
        }
        assert!(framework("ISO_27001").is_ok());
        assert!(framework("eu_ai_act").is_ok());
        assert!(framework("nope").is_err());
    }

    #[test]
    fn control_assessment_reports_gaps_attestations_and_failures() {
        let fw = FrameworkDef {
            id: "test".to_string(),
            name: "Test".to_string(),
            version: "1".to_string(),
            description: "d".to_string(),
            certification_note: "n".to_string(),
            controls: vec![
                ControlDef {
                    id: "C1".to_string(),
                    title: "Pass".to_string(),
                    requirement: "r".to_string(),
                    capability: "c".to_string(),
                    evidence_checks: vec!["a".to_string()],
                    evidence_sources: vec![],
                    attestation: None,
                    gap: None,
                },
                ControlDef {
                    id: "C2".to_string(),
                    title: "Gap".to_string(),
                    requirement: "r".to_string(),
                    capability: "c".to_string(),
                    evidence_checks: vec!["a".to_string()],
                    evidence_sources: vec![],
                    attestation: None,
                    gap: Some("missing capability".to_string()),
                },
                ControlDef {
                    id: "C3".to_string(),
                    title: "Attest".to_string(),
                    requirement: "r".to_string(),
                    capability: "c".to_string(),
                    evidence_checks: vec![],
                    evidence_sources: vec![],
                    attestation: Some("owner signs".to_string()),
                    gap: None,
                },
                ControlDef {
                    id: "C4".to_string(),
                    title: "Missing".to_string(),
                    requirement: "r".to_string(),
                    capability: "c".to_string(),
                    evidence_checks: vec!["missing".to_string()],
                    evidence_sources: vec![],
                    attestation: None,
                    gap: None,
                },
            ],
        };
        let checks = vec![
            compliance_check("a", "A", CheckStatus::Pass, "ok"),
            compliance_check("b", "B", CheckStatus::Warn, "hm"),
        ];
        let controls = assess_controls(&fw, &checks);
        assert_eq!(controls[0].status, ControlStatus::Pass);
        assert_eq!(controls[1].status, ControlStatus::Gap);
        assert!(controls[1].detail.contains("missing capability"));
        assert!(controls[1].detail.contains("a: pass"));
        assert_eq!(controls[2].status, ControlStatus::Attestation);
        assert!(controls[2].attestation_required);
        assert_eq!(controls[3].status, ControlStatus::Fail);
        let summary = summarize(&controls);
        assert_eq!(summary.total, 4);
        assert_eq!(summary.pass, 1);
        assert_eq!(summary.gap, 1);
        assert_eq!(summary.attestation, 1);
        assert_eq!(summary.fail, 1);
        assert_eq!(summary.overall, ControlStatus::Fail);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn bundle_digest_detects_tampering_and_is_independent_of_signer() {
        let mut pack = CompliancePack {
            kind: COMPLIANCE_PACK_KIND.to_string(),
            version: COMPLIANCE_PACK_VERSION,
            framework: FrameworkInfo {
                id: "iso27001".to_string(),
                name: "n".to_string(),
                version: "1".to_string(),
                description: "d".to_string(),
                certification_note: "n".to_string(),
                catalog_digest: "d".to_string(),
            },
            generated_ms: 1,
            period_days: 1,
            period_start_ms: 0,
            period_end_ms: 1,
            catalog_digest: None,
            policy_digest: "p".to_string(),
            checks: vec![],
            controls: vec![],
            summary: PackSummary {
                total: 0,
                pass: 0,
                warn: 0,
                fail: 0,
                gap: 0,
                attestation: 0,
                overall: ControlStatus::Pass,
            },
            gaps: vec![],
            attestations: vec![],
            evidence: PackEvidence {
                compliance: empty_compliance_evidence(),
                drills: DrillEvidence {
                    recorded: false,
                    cycle: 0,
                    last_run_ms: None,
                    last_drill_ms: None,
                    drill_ok: None,
                    drill_summary: None,
                    last_audit_ms: None,
                    audit_ok: None,
                    last_scrub_ms: None,
                    scrub_ok: None,
                },
                alerts: AlertsEvidence {
                    total: 0,
                    in_period: 0,
                    by_kind: BTreeMap::new(),
                    last_ts_ms: None,
                    recent: vec![],
                },
                access: AccessEvidence {
                    serve_configured: false,
                    legacy_hosts: 0,
                    scoped_tokens: 0,
                    expired_tokens: 0,
                    tokens_hashed_only: true,
                    tls_configured: false,
                    mtls_required: false,
                    serve_requests: 0,
                    serve_bytes_served: 0,
                    serve_stored_bytes: 0,
                    last_seen_ms: None,
                    tokens: vec![],
                    error: None,
                },
                erasure: ErasureEvidence {
                    log_present: false,
                    per_drop_key_vault: false,
                    clean: true,
                    records: 0,
                    erased_drops: 0,
                    remaining_key_envelopes: 0,
                    error: None,
                },
                residency: ResidencyEvidence {
                    policy_present: false,
                    policy_digest: None,
                    enforce: None,
                    air_gap: None,
                    home_region: None,
                    allowed_regions: vec![],
                    ledger: ResidencyLedgerSummary::default(),
                    warnings: vec![],
                    error: None,
                },
                dsr: DsrEvidence {
                    ledger: DsrLedgerSummary::default(),
                    error: None,
                },
            },
            bundle_digest: String::new(),
            signer: None,
            signature: None,
        };
        pack.bundle_digest = compute_bundle_digest(&pack).unwrap();
        assert_eq!(
            compute_bundle_digest(&pack).unwrap(),
            pack.bundle_digest,
            "digest must not depend on itself or signer"
        );
        pack.signer = Some("deadbeef".to_string());
        assert_eq!(compute_bundle_digest(&pack).unwrap(), pack.bundle_digest);
        pack.policy_digest = "tampered".to_string();
        assert_ne!(compute_bundle_digest(&pack).unwrap(), pack.bundle_digest);
        // verify_pack reports the digest mismatch and the missing catalog
        // framework before any signature check.
        let verification = verify_pack(None, &pack).unwrap();
        assert!(!verification.ok);
        assert!(!verification.digest_valid);
        assert!(verification
            .errors
            .iter()
            .any(|e| e.contains("digest mismatch")));
        assert!(verification.offline);
    }

    fn empty_compliance_evidence() -> ComplianceEvidence {
        ComplianceEvidence {
            policy: crate::compliance::PolicyEvidence {
                name: "unnamed".to_string(),
                origin: "file".to_string(),
                digest: "d".to_string(),
                rpo_secs: 0,
                retention: crate::compliance::RetentionSummary {
                    hourly: None,
                    daily: None,
                    weekly: None,
                    monthly: None,
                    yearly: None,
                    keep_latest: None,
                    path_rules: 0,
                },
                worm_mode: "none".to_string(),
                worm_retention_days: 0,
                providers: 0,
            },
            snapshots: crate::compliance::SnapshotEvidence {
                total: 0,
                in_period: 0,
                max_seq: 0,
                latest_seq: None,
                latest_created_ms: None,
                signed_total: 0,
                signed_in_period: 0,
                logical_bytes_in_period: 0,
                max_gap_ms: None,
                listed: vec![],
            },
            rpo: crate::compliance::RpoEvidence {
                rpo_secs: 0,
                latest_age_ms: None,
                max_gap_ms: None,
                within_target: None,
                at_risk: false,
            },
            holds: crate::compliance::HoldsEvidence {
                holds: vec![],
                holds_missing_snapshot: vec![],
            },
            integrity: crate::compliance::IntegrityEvidence {
                coverage: None,
                health: None,
                worm: crate::compliance::WormSummary {
                    mode: "none".to_string(),
                    active: false,
                    local_append_only: false,
                    retention_days: 0,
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
                    audit_errors: vec![],
                    warnings: vec![],
                    error: None,
                },
                anchor: crate::compliance::AnchorSummary {
                    present: false,
                    ok: false,
                    status: "absent".to_string(),
                    signature_valid: false,
                    signer: None,
                    catalog_digest: String::new(),
                    anchor_created_ms: None,
                    snapshots: 0,
                    max_seq: 0,
                    errors: vec![],
                },
                trusted_signers: 0,
            },
            recovery: crate::compliance::DrillEvidence::default(),
            classification: crate::compliance::ClassificationEvidence::default(),
        }
    }
}
