//! Immutable and air-gapped recovery copies: 3-2-1-1-0 orchestration,
//! WORM/Object Lock presets, provider compatibility, media verification
//! and rotation, byte-identical round-trips, and the restore-from-airgap
//! runbook (#297).
//!
//! The 3-2-1-1-0 model: at least **3** copies of the data across **2**
//! media classes, **1** offsite copy, **1** offline/air-gapped copy,
//! **1** immutable (Object Lock / WORM) copy, with **0** errors in the
//! integrity and lock audit chains. [`plan_32110`] evaluates the vault's
//! configured providers (`providers.json` / `redundancy.json` /
//! `policy.json`), WORM policy, and air-gap media state into a
//! deterministic report with one check per rule.
//!
//! [`presets`] exposes named WORM/Object Lock retention presets
//! (`immutable-30d`, `immutable-90d`, `immutable-1y`, `immutable-3y`,
//! `immutable-7y`); [`apply_worm_preset`] writes one into `policy.json`
//! after validating it against the configured placement providers.
//! [`roundtrip_airgap`] exports a marked removable volume, verifies the
//! set, restores from the exported vault copy and the live vault, proves
//! the two trees are byte-identical, and (when the WORM policy is active)
//! records local manifest locks in the WORM audit chain.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::airgap::{self, ExportOptions, ExportVerification, ExportVerify};
use crate::drill;
use crate::error::{Result, VaultError};
use crate::policy::Policy;
use crate::provider_route::{ProviderConfig, ProviderTransport};
use crate::redundancy::{self, ObjectLockMode, Provider};
use crate::vault::Vault;
use crate::vaultkeys::blake3_hex;
use crate::worm::{self, WormAuditReport, WormLedger, WormObjectKind, WormPolicy};

/// Resilience policy file under the vault directory.
pub const RESILIENCE_FILE: &str = "resilience.json";
/// Resilience policy schema version.
pub const RESILIENCE_VERSION: u32 = 1;
/// 3-2-1-1-0 report schema version.
pub const IMMUTABLE_PLAN_VERSION: u32 = 1;
/// Air-gap round-trip report schema version.
pub const ROUNDTRIP_VERSION: u32 = 1;
const DAY_MS: u64 = 86_400_000;

fn default_version() -> u32 {
    RESILIENCE_VERSION
}

fn default_airgap_rotate() -> u32 {
    7
}

fn default_airgap_verify() -> String {
    "sample".to_string()
}

/// Vault-level resilience configuration (`<vault>/resilience.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResiliencePolicy {
    #[serde(default = "default_version")]
    pub version: u32,
    /// Marked removable volume used for the offline air-gap copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub airgap_volume: Option<PathBuf>,
    /// Number of air-gap export sets kept on the volume.
    #[serde(default = "default_airgap_rotate")]
    pub airgap_rotate: u32,
    /// Post-export verification mode (`sample`, `full`, `none`).
    #[serde(default = "default_airgap_verify")]
    pub airgap_verify: String,
    /// Operator label for the offline media (e.g. `ironkey-01`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_media: Option<String>,
    /// Provider name or label for the independent copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub independent_copy: Option<String>,
    /// Recovery SLA: RTO target in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sla_rto_ms: Option<u64>,
    /// Recovery SLA: RPO target in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sla_rpo_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_airgap_set: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_airgap_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_airgap_verify_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_roundtrip_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_roundtrip_ms: Option<u64>,
}

impl Default for ResiliencePolicy {
    fn default() -> Self {
        Self {
            version: RESILIENCE_VERSION,
            airgap_volume: None,
            airgap_rotate: default_airgap_rotate(),
            airgap_verify: default_airgap_verify(),
            offline_media: None,
            independent_copy: None,
            sla_rto_ms: None,
            sla_rpo_ms: None,
            last_airgap_set: None,
            last_airgap_ok: None,
            last_airgap_verify_ms: None,
            last_roundtrip_ok: None,
            last_roundtrip_ms: None,
        }
    }
}

impl ResiliencePolicy {
    /// Validate the policy.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for an unsupported version, a
    /// zero rotation count, or an unknown verify mode.
    pub fn validate(&self) -> Result<()> {
        if self.version != RESILIENCE_VERSION {
            return Err(VaultError::Corrupt(format!(
                "resilience: unsupported version {} (supported: {RESILIENCE_VERSION})",
                self.version
            )));
        }
        if self.airgap_rotate == 0 {
            return Err(VaultError::Corrupt(
                "resilience: airgap_rotate must be >= 1".to_string(),
            ));
        }
        if ExportVerify::parse(&self.airgap_verify).is_none() {
            return Err(VaultError::Corrupt(format!(
                "resilience: unknown airgap_verify mode `{}` (sample | full | none)",
                self.airgap_verify
            )));
        }
        Ok(())
    }
}

/// Path of `<vault>/resilience.json`.
#[must_use]
pub fn resilience_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(RESILIENCE_FILE)
}

/// Load the resilience policy; a missing file returns defaults.
///
/// # Errors
///
/// Returns an error when the file exists but is malformed.
pub fn load_resilience_policy(vault_dir: &Path) -> Result<ResiliencePolicy> {
    let path = resilience_path(vault_dir);
    if !path.exists() {
        return Ok(ResiliencePolicy::default());
    }
    let text = fs::read_to_string(&path)?;
    let policy: ResiliencePolicy = serde_json::from_str(&text)?;
    policy.validate()?;
    Ok(policy)
}

/// Persist the resilience policy atomically after validation.
///
/// # Errors
///
/// Returns an error when validation or writing fails.
pub fn save_resilience_policy(vault_dir: &Path, policy: &ResiliencePolicy) -> Result<()> {
    policy.validate()?;
    let text = serde_json::to_string_pretty(policy)?;
    crate::vault::atomic_write(&resilience_path(vault_dir), text.as_bytes())
}

/// A named WORM / Object Lock retention preset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormPreset {
    pub name: String,
    pub description: String,
    pub policy: WormPolicy,
}

/// The built-in retention/immutability presets, in stable order.
#[must_use]
pub fn presets() -> Vec<WormPreset> {
    let entry = |name: &str, description: &str, mode: ObjectLockMode, days: u32| WormPreset {
        name: name.to_string(),
        description: description.to_string(),
        policy: WormPolicy {
            mode,
            retention_days: days,
            lock_manifests: true,
            lock_slabs: true,
            providers: Vec::new(),
            local_append_only: true,
        },
    };
    vec![
        entry(
            "immutable-30d",
            "Governance Object Lock for 30 days (manifests + slabs, local append-only guard)",
            ObjectLockMode::Governance,
            30,
        ),
        entry(
            "immutable-90d",
            "Governance Object Lock for 90 days (manifests + slabs, local append-only guard)",
            ObjectLockMode::Governance,
            90,
        ),
        entry(
            "immutable-1y",
            "Compliance Object Lock for 365 days (no delete until expiry)",
            ObjectLockMode::Compliance,
            365,
        ),
        entry(
            "immutable-3y",
            "Compliance Object Lock for 3 years (1095 days)",
            ObjectLockMode::Compliance,
            1095,
        ),
        entry(
            "immutable-7y",
            "Compliance Object Lock for 7 years (2555 days)",
            ObjectLockMode::Compliance,
            2555,
        ),
    ]
}

/// Look up a preset by name.
#[must_use]
pub fn worm_preset(name: &str) -> Option<WormPreset> {
    let normalized = name.trim().to_ascii_lowercase();
    presets()
        .into_iter()
        .find(|preset| preset.name == normalized)
}

/// Outcome of applying (or previewing) a WORM preset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetReport {
    pub name: String,
    pub description: String,
    pub applied: bool,
    pub mode: String,
    pub retention_days: u32,
    pub lock_manifests: bool,
    pub lock_slabs: bool,
    /// Unix ms until which objects locked now stay protected.
    pub retention_until_ms: u64,
    pub policy_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Apply a named WORM/Object Lock preset to `policy.json` (`apply: false`
/// validates and reports without writing).
///
/// # Errors
///
/// Returns [`VaultError::InvalidInput`] for an unknown preset and
/// propagates validation errors (for example when placement providers
/// exist but none is flagged object-lock capable).
pub fn apply_worm_preset(
    vault_dir: &Path,
    name: &str,
    apply: bool,
    now_ms: u64,
) -> Result<PresetReport> {
    let preset = worm_preset(name).ok_or_else(|| {
        let names: Vec<String> = presets().into_iter().map(|preset| preset.name).collect();
        VaultError::InvalidInput(format!(
            "unknown WORM preset `{name}` (available: {})",
            names.join(", ")
        ))
    })?;
    let mut policy = Policy::load(vault_dir)?.unwrap_or_default();
    let mut warnings = Vec::new();
    if !policy.placement.providers.is_empty()
        && !policy
            .placement
            .providers
            .iter()
            .any(|provider| provider.object_lock)
    {
        warnings.push(
            "placement providers are declared but none is flagged `object_lock`; the preset cannot be applied until an object-lock-capable provider is added"
                .to_string(),
        );
    }
    policy.worm = preset.policy.clone();
    policy.validate()?;
    let policy_path = Policy::path(vault_dir);
    if apply {
        policy.save(vault_dir)?;
    }
    let digest = Some(blake3_hex(policy.to_json()?.as_bytes()));
    Ok(PresetReport {
        name: preset.name.clone(),
        description: preset.description.clone(),
        applied: apply,
        mode: preset.policy.mode_str().to_string(),
        retention_days: preset.policy.retention_days,
        lock_manifests: preset.policy.lock_manifests,
        lock_slabs: preset.policy.lock_slabs,
        retention_until_ms: now_ms
            .saturating_add(u64::from(preset.policy.retention_days).saturating_mul(DAY_MS)),
        policy_path: policy_path.to_string_lossy().to_string(),
        policy_digest: digest,
        warnings,
    })
}

/// Immutability capability of one configured provider transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCompatibility {
    pub id: String,
    pub transport: String,
    /// Server-side Object Lock / retention / immutability API support.
    pub object_lock_capable: bool,
    /// Provider can enforce a retention window server-side.
    pub immutable_retention: bool,
    /// Provider is removable/local media that can be detached (air-gap).
    pub offline_capable: bool,
    pub notes: Vec<String>,
}

fn transport_name(transport: &ProviderTransport) -> &'static str {
    match transport {
        ProviderTransport::LocalDir { .. } => "local-dir",
        ProviderTransport::Http { .. } => "http",
        ProviderTransport::S3(_) => "s3",
        ProviderTransport::WebDav(_) => "webdav",
        ProviderTransport::Dropbox(_) => "dropbox",
        ProviderTransport::GoogleDrive(_) => "google-drive",
        ProviderTransport::OneDrive(_) => "onedrive",
        ProviderTransport::Sftp(_) => "sftp",
        ProviderTransport::Smb(_) => "smb",
        ProviderTransport::Gcs(_) => "gcs",
        ProviderTransport::Azure(_) => "azure",
    }
}

/// Compatibility report for every configured provider endpoint.
#[must_use]
pub fn provider_compatibility(
    providers: &[crate::provider_route::ProviderEndpoint],
) -> Vec<ProviderCompatibility> {
    providers
        .iter()
        .map(|endpoint| {
            let transport = transport_name(&endpoint.transport);
            let (object_lock_capable, notes) = match &endpoint.transport {
                ProviderTransport::S3(_) => (
                    true,
                    vec!["S3-compatible Object Lock (governance/compliance) via PutObjectRetention".to_string()],
                ),
                ProviderTransport::Gcs(_) => (
                    true,
                    vec!["GCS object retention and legal holds".to_string()],
                ),
                ProviderTransport::Azure(_) => (
                    true,
                    vec!["Azure Blob immutability policies and legal holds".to_string()],
                ),
                ProviderTransport::LocalDir { .. } => (
                    false,
                    vec!["local directory: no server-side lock; enforce with the WORM ledger refusal guard and air-gap media".to_string()],
                ),
                _ => (
                    false,
                    vec!["transport has no server-side immutability API; pair with WORM ledger or an air-gap copy".to_string()],
                ),
            };
            ProviderCompatibility {
                id: endpoint.id.clone(),
                transport: transport.to_string(),
                object_lock_capable,
                immutable_retention: object_lock_capable,
                offline_capable: false,
                notes,
            }
        })
        .collect()
}

/// One copy in the 3-2-1-1-0 inventory.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImmutableTarget {
    /// `primary`, `replica`, `immutable`, `independent`, or `offline`.
    pub role: String,
    pub id: String,
    pub transport: String,
    pub media: String,
    pub failure_domain: String,
    pub local: bool,
    pub object_lock: bool,
    pub offline: bool,
    pub independent: bool,
    pub verified: bool,
}

/// One 3-2-1-1-0 rule check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImmutableCheck {
    pub id: String,
    pub ok: bool,
    pub detail: String,
}

/// Air-gap media state folded into the plan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirGapMediaStatus {
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    pub marked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_id: Option<String>,
    pub sets: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_set: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verify_ms: Option<u64>,
}

/// Deterministic 3-2-1-1-0 assessment report.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ImmutablePlanReport {
    pub version: u32,
    pub generated_ms: u64,
    pub policy: ResiliencePolicy,
    pub worm: WormPolicy,
    pub providers: Vec<ProviderCompatibility>,
    pub targets: Vec<ImmutableTarget>,
    pub airgap: AirGapMediaStatus,
    pub checks: Vec<ImmutableCheck>,
    pub copies: usize,
    pub media_classes: usize,
    pub offsite: usize,
    pub offline: usize,
    pub immutable: usize,
    pub independent: usize,
    pub compliant: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_audit: Option<WormAuditReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_error: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

fn heuristic_providers(endpoints: &[crate::provider_route::ProviderEndpoint]) -> Vec<Provider> {
    endpoints
        .iter()
        .map(|endpoint| {
            let local = matches!(endpoint.transport, ProviderTransport::LocalDir { .. });
            let object_lock = matches!(
                endpoint.transport,
                ProviderTransport::S3(_) | ProviderTransport::Gcs(_) | ProviderTransport::Azure(_)
            );
            Provider {
                name: endpoint.id.clone(),
                failure_domain: endpoint.id.clone(),
                media: if local {
                    "local".to_string()
                } else {
                    "object".to_string()
                },
                local,
                object_lock,
            }
        })
        .collect()
}

fn airgap_status(policy: &ResiliencePolicy) -> AirGapMediaStatus {
    let mut status = AirGapMediaStatus {
        configured: policy.airgap_volume.is_some(),
        volume: policy
            .airgap_volume
            .as_ref()
            .map(|volume| volume.to_string_lossy().to_string()),
        verify_ok: policy.last_airgap_ok,
        last_verify_ms: policy.last_airgap_verify_ms,
        latest_set: policy.last_airgap_set.clone(),
        ..AirGapMediaStatus::default()
    };
    let Some(volume) = &policy.airgap_volume else {
        return status;
    };
    if let Ok(Some(media)) = airgap::media(volume) {
        status.marked = true;
        status.media_id = Some(media.id);
        if let Ok(sets) = airgap::list_sets(volume) {
            let complete: Vec<_> = sets.iter().filter(|set| set.complete).collect();
            status.sets = complete.len();
            if let Some(latest) = complete.last() {
                status.latest_set = Some(latest.name.clone());
            }
        }
    }
    status
}

/// Evaluate the 3-2-1-1-0 orchestration state for the vault.
///
/// # Errors
///
/// Returns an error when the vault configuration cannot be read.
#[allow(clippy::too_many_lines)]
pub fn plan_32110(vault_dir: &Path, now_ms: u64) -> Result<ImmutablePlanReport> {
    let policy = load_resilience_policy(vault_dir)?;
    let resolved = crate::policy::resolve_policy(vault_dir)?;
    let worm_policy = resolved.policy.worm.clone();
    let endpoints = ProviderConfig::load(vault_dir)?.providers;
    let compatibility = provider_compatibility(&endpoints);
    let mut warnings = Vec::new();
    let providers: Vec<Provider> = match redundancy::load_config(vault_dir)? {
        Some(config) if !config.providers.is_empty() => config.providers,
        _ if !resolved.policy.placement.providers.is_empty() => {
            resolved.policy.placement.providers.clone()
        }
        _ => heuristic_providers(&endpoints),
    };
    let compat_by_id: BTreeMap<&str, &ProviderCompatibility> = compatibility
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();
    let airgap = airgap_status(&policy);
    let mut targets: Vec<ImmutableTarget> = Vec::new();
    let independent_name = policy
        .independent_copy
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty());
    let mut sorted_providers = providers.clone();
    sorted_providers.sort_by(|a, b| a.name.cmp(&b.name));
    for (index, provider) in sorted_providers.iter().enumerate() {
        let compat = compat_by_id.get(provider.name.as_str());
        let object_lock =
            provider.object_lock || compat.is_some_and(|item| item.object_lock_capable);
        if provider.object_lock && !object_lock {
            warnings.push(format!(
                "provider `{}` is flagged object_lock but has no matching endpoint",
                provider.name
            ));
        }
        let independent = independent_name.is_some_and(|name| name == provider.name);
        let role = if independent {
            "independent"
        } else if object_lock {
            "immutable"
        } else if index == 0 {
            "primary"
        } else {
            "replica"
        };
        targets.push(ImmutableTarget {
            role: role.to_string(),
            id: provider.name.clone(),
            transport: compat.map_or_else(
                || {
                    if provider.is_local() {
                        "local-dir".to_string()
                    } else {
                        "external".to_string()
                    }
                },
                |item| item.transport.clone(),
            ),
            media: provider.media.clone(),
            failure_domain: provider.failure_domain.clone(),
            local: provider.is_local(),
            object_lock,
            offline: false,
            independent,
            verified: true,
        });
    }
    if airgap.configured {
        let verified = airgap.marked && airgap.sets > 0 && airgap.verify_ok != Some(false);
        targets.push(ImmutableTarget {
            role: "offline".to_string(),
            id: format!(
                "airgap:{}",
                airgap.volume.as_deref().unwrap_or("unconfigured")
            ),
            transport: "airgap".to_string(),
            media: "removable".to_string(),
            failure_domain: "offline".to_string(),
            local: false,
            object_lock: false,
            offline: true,
            independent: true,
            verified,
        });
    }
    let copies = targets.len();
    let media_classes: BTreeSet<String> =
        targets.iter().map(|target| target.media.clone()).collect();
    let offsite = targets.iter().filter(|target| !target.local).count();
    let offline = targets.iter().filter(|target| target.offline).count();
    let immutable = targets.iter().filter(|target| target.object_lock).count();
    let independent = targets.iter().filter(|target| target.independent).count();
    let worm_audit = match worm::audit_vault(
        vault_dir,
        &worm_policy,
        &resolved.policy.placement.providers,
        now_ms,
    ) {
        Ok(audit) => Some(audit),
        Err(error) => {
            warnings.push(format!("worm audit: {error}"));
            None
        }
    };
    let worm_error = if worm_audit.is_none() {
        Some(
            "WORM audit failed: check policy.worm against placement.providers and providers.json"
                .to_string(),
        )
    } else {
        None
    };
    let mut checks = Vec::new();
    checks.push(ImmutableCheck {
        id: "3.copies".to_string(),
        ok: copies >= 3,
        detail: format!("{copies} copy/copies configured (providers + air-gap media); 3 required"),
    });
    checks.push(ImmutableCheck {
        id: "2.media".to_string(),
        ok: media_classes.len() >= 2,
        detail: format!(
            "{} media class(es): {}; 2 required",
            media_classes.len(),
            media_classes.iter().cloned().collect::<Vec<_>>().join(", ")
        ),
    });
    checks.push(ImmutableCheck {
        id: "1.offsite".to_string(),
        ok: offsite >= 1,
        detail: format!("{offsite} offsite copy/copies; 1 required"),
    });
    checks.push(ImmutableCheck {
        id: "1.offline".to_string(),
        ok: or_offline_error(
            airgap.configured,
            airgap.marked,
            airgap.sets,
            airgap.verify_ok,
        ),
        detail: format!(
            "air-gap volume configured={}, marked={}, sets={}, last verify ok={}",
            airgap.configured,
            airgap.marked,
            airgap.sets,
            airgap
                .verify_ok
                .map_or_else(|| "unknown".to_string(), |ok| ok.to_string())
        ),
    });
    let immutable_ok = worm_policy.active()
        && worm_policy.retention_days > 0
        && (immutable >= 1 || worm_policy.local_append_only)
        && worm_audit.is_some();
    checks.push(ImmutableCheck {
        id: "1.immutable".to_string(),
        ok: immutable_ok,
        detail: format!(
            "WORM mode `{}` ({} day(s)), {} object-lock-capable provider(s), local ledger guard={}",
            worm_policy.mode_str(),
            worm_policy.retention_days,
            immutable,
            worm_policy.local_append_only
        ),
    });
    checks.push(ImmutableCheck {
        id: "1.independent".to_string(),
        ok: independent >= 1,
        detail: format!(
            "{independent} independent copy/copies (air-gap media or explicit independent_copy)"
        ),
    });
    let chain_ok = worm_audit
        .as_ref()
        .is_none_or(|audit| audit.audit_chain_valid && audit.audit_errors.is_empty());
    let roundtrip_ok = policy.last_roundtrip_ok != Some(false);
    let airgap_ok = airgap.verify_ok != Some(false);
    let zero_errors = chain_ok && roundtrip_ok && airgap_ok && worm_error.is_none();
    checks.push(ImmutableCheck {
        id: "0.errors".to_string(),
        ok: zero_errors,
        detail: format!(
            "WORM audit chain valid={chain_ok}, last air-gap verify ok={}, last round-trip ok={}",
            airgap
                .verify_ok
                .map_or_else(|| "unknown".to_string(), |ok| ok.to_string()),
            policy
                .last_roundtrip_ok
                .map_or_else(|| "unknown".to_string(), |ok| ok.to_string())
        ),
    });
    let compliant = checks.iter().all(|check| check.ok);
    Ok(ImmutablePlanReport {
        version: IMMUTABLE_PLAN_VERSION,
        generated_ms: now_ms,
        policy,
        worm: worm_policy,
        providers: compatibility,
        targets,
        airgap,
        checks,
        copies,
        media_classes: media_classes.len(),
        offsite,
        offline,
        immutable,
        independent,
        compliant,
        worm_audit,
        worm_error,
        warnings,
    })
}

fn or_offline_error(configured: bool, marked: bool, sets: usize, verify_ok: Option<bool>) -> bool {
    configured && marked && sets > 0 && verify_ok != Some(false)
}

/// Outcome of verifying air-gap media (`limnium immutable verify-media`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirGapVerifyReport {
    pub verification: ExportVerification,
    pub policy_updated: bool,
    pub policy_path: String,
}

/// Verify an air-gap export set and record the outcome in
/// `<vault>/resilience.json`.
///
/// # Errors
///
/// Returns an error when the volume is unmarked or the set is missing.
pub fn verify_airgap_media(
    vault_dir: &Path,
    volume: &Path,
    set: Option<&str>,
    verify: ExportVerify,
    seed: u64,
    identity: Option<&Path>,
    now_ms: u64,
) -> Result<AirGapVerifyReport> {
    let verification = airgap::verify_set(volume, set, verify, seed, identity)?;
    let mut policy = load_resilience_policy(vault_dir)?;
    if policy.airgap_volume.is_none() {
        policy.airgap_volume = Some(volume.to_path_buf());
    }
    policy.last_airgap_set = Some(verification.set.clone());
    policy.last_airgap_ok = Some(verification.ok);
    policy.last_airgap_verify_ms = Some(now_ms);
    save_resilience_policy(vault_dir, &policy)?;
    Ok(AirGapVerifyReport {
        verification,
        policy_updated: true,
        policy_path: resilience_path(vault_dir).to_string_lossy().to_string(),
    })
}

/// Rotate air-gap media sets (keep the newest `keep` complete sets).
///
/// # Errors
///
/// Returns an error when the volume is unmarked or `keep` is zero.
pub fn rotate_airgap_media(volume: &Path, keep: u32) -> Result<Vec<String>> {
    airgap::rotate(volume, keep)
}

/// Inputs for [`roundtrip_airgap`].
#[derive(Clone, Debug)]
pub struct RoundTripOptions {
    pub seq: Option<u64>,
    pub rotate: Option<u32>,
    pub verify: ExportVerify,
    pub seed: u64,
    pub identity: Option<PathBuf>,
    /// Record local WORM manifest locks when the WORM policy is active.
    pub apply_locks: bool,
    pub now_ms: u64,
}

impl Default for RoundTripOptions {
    fn default() -> Self {
        Self {
            seq: None,
            rotate: None,
            verify: ExportVerify::Sample,
            seed: 0,
            identity: None,
            apply_locks: true,
            now_ms: 0,
        }
    }
}

/// Deterministic digest of a restored tree (relative paths + sizes +
/// BLAKE3 of each file, sorted).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeDigest {
    pub files: usize,
    pub bytes: u64,
    pub blake3: String,
}

fn collect_tree_files(
    root: &Path,
    base: &Path,
    out: &mut BTreeMap<String, (u64, String)>,
) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(root)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<_>>()?;
    entries.sort();
    for path in entries {
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            collect_tree_files(&path, base, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&path)?;
            out.insert(rel, (bytes.len() as u64, blake3_hex(&bytes)));
        }
    }
    Ok(())
}

/// Compute the [`TreeDigest`] of every regular file under `root`.
///
/// # Errors
///
/// Returns an error when a directory or file cannot be read.
pub fn tree_digest(root: &Path) -> Result<TreeDigest> {
    let mut files = BTreeMap::new();
    collect_tree_files(root, root, &mut files)?;
    let mut manifest = Vec::new();
    for (path, (size, digest)) in &files {
        manifest.extend_from_slice(path.as_bytes());
        manifest.push(b'\0');
        manifest.extend_from_slice(size.to_string().as_bytes());
        manifest.push(b'\0');
        manifest.extend_from_slice(digest.as_bytes());
        manifest.push(b'\n');
    }
    let bytes = files.values().map(|(size, _)| *size).sum();
    Ok(TreeDigest {
        files: files.len(),
        bytes,
        blake3: blake3_hex(&manifest),
    })
}

/// Outcome of an air-gap + immutable round-trip.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundTripReport {
    pub version: u32,
    pub snapshot: u64,
    pub set: String,
    pub verified: bool,
    pub verification: ExportVerification,
    pub restored_files: usize,
    pub restored_bytes: u64,
    pub original: TreeDigest,
    pub exported: TreeDigest,
    pub byte_identical: bool,
    pub scratch_cleaned: bool,
    pub locks_applied: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locks_skipped_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_chain_valid: Option<bool>,
    pub duration_ms: u64,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

fn resolve_seq(vault: &Vault, seq: Option<u64>) -> Result<u64> {
    seq.or_else(|| vault.latest().map(|entry| entry.seq))
        .ok_or(VaultError::SnapshotNotFound(0))
}

/// Export to air-gap media, verify the set, restore from the exported
/// vault copy and the live vault, prove byte-identical trees, and apply
/// WORM manifest locks when the policy is active.
///
/// # Errors
///
/// Returns an error when the volume is unmarked, the export or
/// verification fails, or either restore fails.
#[allow(clippy::too_many_lines)]
pub fn roundtrip_airgap(
    vault: &mut Vault,
    volume: &Path,
    opts: &RoundTripOptions,
) -> Result<RoundTripReport> {
    let wall_start = Instant::now();
    let seq = resolve_seq(vault, opts.seq)?;
    let now_ms = if opts.now_ms == 0 {
        crate::now_ms()
    } else {
        opts.now_ms
    };
    let export = airgap::export(
        vault,
        volume,
        &ExportOptions {
            rotate: opts.rotate,
            verify: opts.verify,
            recovery_kit: false,
            bin_dir: None,
            identity: opts.identity.clone(),
            now_ms,
            seed: opts.seed,
        },
    )?;
    let set_name = export.manifest.set.clone();
    let set_dir = volume.join(&set_name);
    let verification = airgap::verify_set(
        volume,
        Some(&set_name),
        ExportVerify::Sample,
        opts.seed,
        opts.identity.as_deref(),
    )?;
    let scratch = drill::create_scratch(vault.dir(), None, now_ms)?;
    let guard = drill::ScratchGuard::new(scratch.clone());
    let original_dir = scratch.join("original");
    let exported_dir = scratch.join("exported");
    let run = (|| -> Result<(TreeDigest, TreeDigest)> {
        vault.restore(seq, None, &original_dir, true)?;
        let mut exported = Vault::open_shared(&set_dir.join(airgap::EXPORT_VAULT_DIR))?;
        if let Some(identity) = &opts.identity {
            exported.unlock_with_identity_path(identity)?;
        }
        exported.restore(seq, None, &exported_dir, true)?;
        Ok((tree_digest(&original_dir)?, tree_digest(&exported_dir)?))
    })();
    let cleanup_ok = guard.cleanup().is_ok();
    let (original, exported) = run?;
    let byte_identical = original == exported;
    // Apply local WORM manifest locks when the WORM policy is active.
    let mut locks_applied = Vec::new();
    let mut locks_skipped_reason = None;
    let mut worm_chain_valid = None;
    if opts.apply_locks {
        let resolved = crate::policy::resolve_policy(vault.dir())?;
        if resolved.policy.worm.active() {
            let signer = worm::vault_audit_signer(vault.dir());
            let mut ledger = WormLedger::load(vault.dir())?;
            let mut manifests: Vec<String> = Vec::new();
            for entry in vault.snapshots() {
                if entry.seq <= seq && !manifests.contains(&entry.manifest) {
                    manifests.push(entry.manifest.clone());
                }
            }
            manifests.sort();
            for manifest in &manifests {
                ledger.lock_with_signer(
                    &resolved.policy.worm,
                    WormObjectKind::Manifest,
                    manifest,
                    "local",
                    now_ms,
                    signer.as_ref(),
                )?;
                locks_applied.push(manifest.clone());
            }
            ledger.save(vault.dir())?;
            let chain = ledger.verify_chain();
            worm_chain_valid = Some(chain.valid);
        } else {
            locks_skipped_reason = Some(
                "WORM policy is inactive (worm.mode = none); no manifest locks recorded"
                    .to_string(),
            );
        }
    }
    let mut errors = Vec::new();
    if !verification.ok {
        errors.extend(verification.errors.iter().cloned());
    }
    if !byte_identical {
        errors.push(format!(
            "restored trees differ: original {} file(s)/{} bytes ({}) vs exported {} file(s)/{} bytes ({})",
            original.files, original.bytes, original.blake3, exported.files, exported.bytes, exported.blake3
        ));
    }
    if !cleanup_ok {
        errors.push("round-trip scratch cleanup failed".to_string());
    }
    if worm_chain_valid == Some(false) {
        errors.push("WORM audit chain failed verification after locking".to_string());
    }
    let passed = errors.is_empty() && verification.ok && byte_identical;
    let mut policy = load_resilience_policy(vault.dir())?;
    policy.last_roundtrip_ok = Some(passed);
    policy.last_roundtrip_ms = Some(now_ms);
    save_resilience_policy(vault.dir(), &policy)?;
    Ok(RoundTripReport {
        version: ROUNDTRIP_VERSION,
        snapshot: seq,
        set: set_name,
        verified: verification.ok,
        verification,
        restored_files: exported.files,
        restored_bytes: exported.bytes,
        original,
        exported,
        byte_identical,
        scratch_cleaned: cleanup_ok,
        locks_applied,
        locks_skipped_reason,
        worm_chain_valid,
        duration_ms: u64::try_from(wall_start.elapsed().as_millis()).unwrap_or(u64::MAX),
        passed,
        errors,
    })
}

/// Render the restore-from-airgap runbook for the vault's configuration.
#[must_use]
pub fn render_airgap_runbook(policy: &ResiliencePolicy, now_ms: u64) -> String {
    let volume = policy.airgap_volume.as_ref().map_or_else(
        || "<volume>".to_string(),
        |path| path.to_string_lossy().to_string(),
    );
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Limnium restore-from-airgap runbook\n\nGenerated {} from `<vault>/resilience.json`.\n",
        crate::civil_time::iso8601_utc(now_ms)
    );
    out.push_str("Policy: ");
    let _ = writeln!(
        out,
        "offline media `{}`, rotation keeps {} set(s), export verify mode `{}`, independent copy `{}`.\n",
        policy.offline_media.as_deref().unwrap_or("unspecified"),
        policy.airgap_rotate,
        policy.airgap_verify,
        policy.independent_copy.as_deref().unwrap_or("unspecified"),
    );
    let _ = writeln!(
        out,
        "## Steps\n\n\
         1. On the isolated recovery host, attach the marked offline volume (`{volume}`).\n\
         2. Verify the newest export set: `limnium immutable verify-media --to {volume}`.\n\
         3. List export sets: `limnium export list --to {volume}`.\n\
         4. Restore from the air-gap copy in a clean room (no network):\n\
         \n   ```sh\n   limnium cleanroom run --from-airgap {volume}/<set> --network none --attest --signing-key <key.pem> --out drill.json --markdown drill.md\n   ```\n\n\
         5. Encrypted vaults need the recipient identity: add `--identity <identity.pem>`.\n\
         6. Verify the attested report: `limnium drill --verify drill.json`.\n\
         7. Rotate media after a successful round-trip: `limnium immutable rotate-media --to {volume} --keep {}`.\n\
         8. Re-run the full round-trip proof: `limnium immutable roundtrip --to {volume}`.\n",
        policy.airgap_rotate
    );
    out.push_str(
        "\n## Immutable copy\n\n\
         Apply a WORM/Object Lock preset with `limnium immutable preset --name immutable-90d --apply`,\n\
         then lock snapshot manifests with `limnium immutable lock` or `limnium worm sync-manifests`.\n\
         Run `limnium immutable status` to confirm 3-2-1-1-0 compliance.\n",
    );
    if let Some(rto) = policy.sla_rto_ms {
        let _ = writeln!(out, "\nSLA: RTO target {rto} ms.");
    }
    if let Some(rpo) = policy.sla_rpo_ms {
        let _ = writeln!(out, "SLA: RPO target {rpo} ms.");
    }
    out
}

/// Outcome of recording local WORM manifest locks (`limnium immutable lock`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestLockReport {
    pub dry_run: bool,
    pub mode: String,
    pub retention_days: u32,
    /// Manifest file names locked (sorted).
    pub locked: Vec<String>,
    pub ledger_entries: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_valid: Option<bool>,
    pub ledger_path: String,
}

/// Record local WORM manifest locks for every snapshot manifest in the
/// catalog under the active policy (audit-chain entries are appended;
/// with `dry_run` nothing is written).
///
/// # Errors
///
/// Returns [`VaultError::PolicyRefused`] when the WORM policy is
/// inactive, or propagates catalog/ledger errors.
pub fn lock_manifests(vault_dir: &Path, dry_run: bool, now_ms: u64) -> Result<ManifestLockReport> {
    let resolved = crate::policy::resolve_policy(vault_dir)?;
    let policy = &resolved.policy.worm;
    if !policy.active() {
        return Err(VaultError::PolicyRefused(
            "immutable lock requires an active WORM policy: apply a preset with `limnium immutable preset --name immutable-90d --apply`"
                .to_string(),
        ));
    }
    let catalog = crate::multihost::load_catalog(vault_dir)?;
    let mut manifests: Vec<String> = catalog
        .snapshots
        .iter()
        .map(|entry| entry.manifest.clone())
        .collect();
    manifests.sort();
    manifests.dedup();
    let signer = worm::vault_audit_signer(vault_dir);
    let mut ledger = WormLedger::load(vault_dir)?;
    let mut locked = Vec::new();
    for manifest in &manifests {
        ledger.lock_with_signer(
            policy,
            WormObjectKind::Manifest,
            manifest,
            "local",
            now_ms,
            signer.as_ref(),
        )?;
        locked.push(manifest.clone());
    }
    let chain_valid = if dry_run {
        None
    } else {
        ledger.save(vault_dir)?;
        Some(ledger.verify_chain().valid)
    };
    Ok(ManifestLockReport {
        dry_run,
        mode: policy.mode_str().to_string(),
        retention_days: policy.retention_days,
        locked,
        ledger_entries: ledger.audit.len(),
        chain_valid,
        ledger_path: WormLedger::path(vault_dir).to_string_lossy().to_string(),
    })
}
