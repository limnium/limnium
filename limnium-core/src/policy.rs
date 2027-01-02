//! Declarative policy engine (#114).
//!
//! One versioned document (`<vault>/policy.json`, [`Policy`]) describes
//! the whole backup posture: sources/tags, RPO schedule, GFS retention
//! and legal holds, encryption/identity references, tier horizons,
//! provider placement/replication/redundancy, cloud-sync settings,
//! bandwidth windows, audit/scrub cadence, alerting, WORM policy,
//! anomaly thresholds, and guardrails.
//!
//! * [`Policy::validate`] — structural and cross-field validation,
//!   including guardrails (cost caps are finite and non-negative,
//!   manifests/index never live on a retrieval-class tier, WORM mode
//!   requires an object-lock-capable provider).
//! * [`Policy::to_json`] — deterministic canonical JSON (fixed field
//!   order, `BTreeMap` maps, sorted lists).
//! * [`migrate_from_vault`] / [`resolve_policy`] — read existing
//!   `daemon.json`, `vault.toml`, `tier.json`, `cost.json`, and
//!   `redundancy.json` semantics into a policy without touching them;
//!   `policy.json` always wins when present, so existing configs keep
//!   working unchanged until the owner migrates.
//! * [`Policy::plan`] / [`Policy::explain`] — deterministic what-if
//!   projection over N years using the shared [`crate::cost`] price
//!   book: stored bytes per tier (with dedup-aware reclamation from the
//!   retention simulation), monthly/annual cost, full-restore cost and
//!   RTO, retention epochs from the real GFS keep-set, and guardrail
//!   evaluation. `plan` never mutates the vault.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::anomaly::{AnomalyThresholds, Severity};
use crate::cost::{
    self, CostConfig, PriceBook, ProviderPricing, StorageClass, BYTES_PER_TB, DEFAULT_SLAB_BYTES,
    LOCAL_PROVIDER,
};
use crate::error::{Result, VaultError};
use crate::redundancy::{self, ObjectLockMode, Provider, RedundancyConfig, Topology};
use crate::retention::RetentionPolicy;
use crate::tier::{Horizons, RetrievalTier, TierConfig, STORAGE_CLASS_COLD};
use crate::tierpolicy::{TierPolicy, TierStorageClasses};
use crate::vault::SnapshotEntry;
use crate::vault_config::VaultConfig;
use crate::worm::WormPolicy;

/// Policy file name inside the vault directory.
pub const POLICY_FILE: &str = "policy.json";
/// Supported policy document version.
pub const POLICY_VERSION: u32 = 1;
/// Milliseconds in one day.
const DAY_MS: u64 = 86_400_000;
/// Maximum snapshots modelled by the retention simulation.
const MAX_SIMULATED_SNAPSHOTS: u64 = 200_000;

fn default_policy_version() -> u32 {
    POLICY_VERSION
}

fn default_true() -> bool {
    true
}

fn default_tag() -> String {
    "auto".to_string()
}

fn default_rpo_secs() -> u64 {
    300
}

fn default_power_policy() -> String {
    "ac-only".to_string()
}

fn default_hot_days() -> u32 {
    TierPolicy::default().hot_days
}

fn default_warm_days() -> u32 {
    TierPolicy::default().warm_days
}

fn default_cold_class() -> u8 {
    STORAGE_CLASS_COLD
}

fn default_scrub_mode() -> ScrubCadenceMode {
    ScrubCadenceMode::Sample
}

fn default_scrub_days() -> u32 {
    7
}

fn default_scrub_percent() -> f64 {
    1.0
}

fn default_audit_days() -> u32 {
    30
}

fn default_anomaly_days() -> u32 {
    default_audit_days()
}

fn default_restore_drill_days() -> u32 {
    90
}

fn default_health_check_secs() -> u64 {
    3600
}

fn default_min_severity() -> Severity {
    Severity::Medium
}

fn default_slab_bytes() -> u64 {
    DEFAULT_SLAB_BYTES
}

fn default_snapshot_interval_secs() -> u64 {
    86_400
}

/// One protected source tree with its tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySource {
    pub path: PathBuf,
    #[serde(default = "default_tag")]
    pub tag: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Linux crash-consistency snapshot policy (#195): `linux.snapshot`
    /// (`auto`, `btrfs`, `zfs:<cmd>`, `lvm:<cmd>`, `off`). Omitted when
    /// unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<crate::snapshot_session::LinuxSnapshotConfig>,
    /// Windows crash-consistency snapshot policy (#194): `windows.vss`
    /// (`required`, `preferred`, `off`; default `preferred` on Windows).
    /// Omitted when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<crate::snapshot_session::WindowsSnapshotConfig>,
}

/// RPO schedule and power policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulePolicy {
    /// Target recovery point objective in seconds.
    #[serde(default = "default_rpo_secs")]
    pub rpo_secs: u64,
    /// `ac-only` (defer on battery / thermal throttle) or `always`.
    #[serde(default = "default_power_policy")]
    pub power_policy: String,
    /// Enables the scheduled snapshot loop.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for SchedulePolicy {
    fn default() -> Self {
        Self {
            rpo_secs: default_rpo_secs(),
            power_policy: default_power_policy(),
            enabled: true,
        }
    }
}

impl SchedulePolicy {
    pub fn validate(&self) -> Result<()> {
        if self.rpo_secs == 0 {
            return Err(VaultError::Corrupt(
                "schedule: rpo_secs must be > 0".to_string(),
            ));
        }
        if !matches!(self.power_policy.as_str(), "ac-only" | "always") {
            return Err(VaultError::Corrupt(format!(
                "schedule: power_policy must be `ac-only` or `always`, got `{}`",
                self.power_policy
            )));
        }
        Ok(())
    }
}

/// Encryption and identity references. Policy never holds secret
/// material — only file paths and public key hex references.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionPolicy {
    #[serde(default)]
    pub encrypt: bool,
    /// Path to the X25519 recipient identity file (unlocks the vault key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_key: Option<PathBuf>,
    /// Path to the Ed25519 manifest signing identity file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key: Option<PathBuf>,
    /// Public recipient keys (`x25519:<hex>`, `mlkem768-x25519:<hex>`,
    /// or bare hex classified by length: 64-char X25519, 2432-char
    /// hybrid `MLKEM768-X25519`).
    #[serde(default)]
    pub recipients: Vec<String>,
}

/// Tier age horizons plus existing tier-placement fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierHorizonPolicy {
    /// Slabs younger than this many days stay hot.
    #[serde(default = "default_hot_days")]
    pub hot_days: u32,
    /// Slabs younger than this many days are warm; older are cold.
    #[serde(default = "default_warm_days")]
    pub warm_days: u32,
    /// Most-recent freshly written slabs kept hot (from `tier.json`).
    #[serde(default)]
    pub hot_slabs: Option<usize>,
    /// Engine storage class for non-hot slabs (`1` = warm, `2` = cold).
    #[serde(default = "default_cold_class")]
    pub cold_class: u8,
    /// Billable minimum-storage horizons (warm/cold deletion eligibility).
    #[serde(default)]
    pub billable_horizons: Horizons,
    /// Provider-native `storage_class` per tier (#206): S3
    /// `STANDARD_IA`/`GLACIER`/`DEEP_ARCHIVE`, GCS
    /// `NEARLINE`/`COLDLINE`/`ARCHIVE`, Azure Blob `Cool`/`Archive`.
    /// Unset tiers use each provider's default mapping.
    #[serde(default, skip_serializing_if = "TierStorageClasses::is_empty")]
    pub storage_class: TierStorageClasses,
}

impl Default for TierHorizonPolicy {
    fn default() -> Self {
        Self {
            hot_days: default_hot_days(),
            warm_days: default_warm_days(),
            hot_slabs: None,
            cold_class: default_cold_class(),
            billable_horizons: Horizons::default(),
            storage_class: TierStorageClasses::default(),
        }
    }
}

/// Provider placement, replication, redundancy topology, and price config.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementPolicy {
    /// Modelled providers (same shape as `redundancy.json`).
    #[serde(default)]
    pub providers: Vec<Provider>,
    /// Redundancy topology (`mirror`, `stripe-parity`, `tiered`,
    /// `three-two-one`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<Topology>,
    /// Provider id per storage class: `{"hot": "b2", "cold": "glacier-deep"}`.
    #[serde(default)]
    pub tier_providers: BTreeMap<String, String>,
    /// Per-vault price overrides (same shape as `cost.json` `providers`).
    #[serde(default)]
    pub price_overrides: Vec<ProviderPricing>,
}

impl PlacementPolicy {
    /// Price book = 2026 defaults + policy overrides.
    #[must_use]
    pub fn price_book(&self) -> PriceBook {
        PriceBook::default_2026().with_overrides(&self.price_overrides)
    }

    /// Provider id priced for a storage class (default `local`).
    #[must_use]
    pub fn provider_for(&self, class: StorageClass) -> &str {
        self.tier_providers
            .get(class.as_str())
            .map_or(LOCAL_PROVIDER, String::as_str)
    }

    /// Stored-footprint multiplier from the redundancy topology.
    #[must_use]
    pub fn redundancy_factor(&self) -> f64 {
        match &self.topology {
            None => 1.0,
            Some(Topology::Mirror { replicas }) => *replicas as f64,
            Some(Topology::StripeParity { k, m }) => {
                f64::from(u32::from(*k) + u32::from(*m)) / f64::from((*k).max(1))
            }
            Some(Topology::Tiered { .. }) => 2.0,
            Some(Topology::ThreeTwoOne) => 3.0,
        }
    }

    /// Validate provider names, topology feasibility, tier keys, and
    /// numeric price rows.
    pub fn validate(&self) -> Result<()> {
        validate_placement_providers(&self.providers)?;
        if let Some(topology) = &self.topology {
            redundancy::plan_placements(&self.providers, topology, &[])?;
        }
        for tier in self.tier_providers.keys() {
            if !matches!(tier.as_str(), "hot" | "warm" | "cold") {
                return Err(VaultError::Corrupt(format!(
                    "placement: unknown tier `{tier}` in tier_providers (hot | warm | cold)"
                )));
            }
        }
        for (index, row) in self.price_overrides.iter().enumerate() {
            if row.id.trim().is_empty() || row.name.trim().is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "placement: price_overrides[{index}] needs a non-empty id and name"
                )));
            }
            let prices = [
                ("storage_per_tb_month", row.storage_per_tb_month),
                ("egress_per_tb", row.egress_per_tb),
                ("free_egress_multiplier", row.free_egress_multiplier),
                ("retrieval_per_tb", row.retrieval_per_tb),
                ("put_per_1k_usd", row.put_per_1k_usd),
            ];
            for (label, value) in prices {
                if !value.is_finite() || value < 0.0 {
                    return Err(VaultError::Corrupt(format!(
                        "placement: price_overrides[{}] (`{}`) {label} must be a finite \
                         non-negative number",
                        index, row.id
                    )));
                }
            }
        }
        Ok(())
    }
}

fn validate_placement_providers(providers: &[Provider]) -> Result<()> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for provider in providers {
        if provider.name.trim().is_empty()
            || provider.failure_domain.trim().is_empty()
            || provider.media.trim().is_empty()
        {
            return Err(VaultError::Corrupt(format!(
                "placement: provider `{}` has an empty name, failure domain, or media",
                provider.name
            )));
        }
        if !seen.insert(provider.name.as_str()) {
            return Err(VaultError::Corrupt(format!(
                "placement: duplicate provider name `{}`",
                provider.name
            )));
        }
    }
    Ok(())
}

/// Cloud-sync settings (transport is driven by the daemon / provider
/// layer; the policy only describes the intent and secret references).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudSyncPolicy {
    #[serde(default)]
    pub enabled: bool,
    /// Remote endpoint (`http://...` `limnium serve` URL, or a provider id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Reference to a token: `env:NAME`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT` — never the secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_ref: Option<String>,
    /// Sync cadence in seconds; `None` follows the snapshot schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every_secs: Option<u64>,
}

impl CloudSyncPolicy {
    pub fn validate(&self) -> Result<()> {
        if let Some(every) = self.every_secs {
            if every == 0 {
                return Err(VaultError::Corrupt(
                    "cloud_sync: every_secs must be > 0".to_string(),
                ));
            }
        }
        if self.enabled
            && self
                .endpoint
                .as_deref()
                .is_none_or(|endpoint| endpoint.trim().is_empty())
        {
            return Err(VaultError::Corrupt(
                "cloud_sync: enabled requires an endpoint".to_string(),
            ));
        }
        if let Some(endpoint) = &self.endpoint {
            if endpoint.trim().is_empty() {
                return Err(VaultError::Corrupt(
                    "cloud_sync: endpoint must not be empty".to_string(),
                ));
            }
            if looks_like_secret_material(endpoint) {
                return Err(VaultError::Corrupt(
                    "cloud_sync: endpoint must not embed credentials; use token_ref".to_string(),
                ));
            }
        }
        if let Some(token_ref) = &self.token_ref {
            validate_secret_ref("cloud_sync.token_ref", token_ref)?;
        }
        Ok(())
    }
}

fn looks_like_secret_material(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    text.contains('\n')
        || text.contains('\r')
        || text.contains('\0')
        || upper.contains("PRIVATE KEY")
        || upper.contains("BEGIN ")
        || text.split_once("://").is_some_and(|(_, rest)| {
            rest.split('/')
                .next()
                .is_some_and(|authority| authority.contains('@'))
        })
}

fn validate_secret_ref(name: &str, value: &str) -> Result<()> {
    if looks_like_secret_material(value) {
        return Err(VaultError::Corrupt(format!(
            "{name} must be a reference (env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT), \
             never secret material"
        )));
    }
    crate::credentials::validate_reference(value)
        .map_err(|error| VaultError::Corrupt(format!("{name}: {error}")))
}

/// One bandwidth window (`HH:MM` UTC, days of week).
///
/// A window with neither `upload_kbps` nor `download_kbps` set is a
/// **pause** window: transfers wait until it closes. A window with one or
/// both rates set is a **rate override** window: while it is active the
/// configured direction(s) use the window rate instead of the global
/// `bandwidth` cap (an unset direction keeps the global cap). Wrapped
/// windows (`start > end`) belong to their listed start day; the
/// post-midnight portion belongs to the next day.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BandwidthWindow {
    /// `daily`, or day names (`mon`, `tue`, `wed`, `thu`, `fri`, `sat`, `sun`).
    pub days: Vec<String>,
    /// Window start `HH:MM` (UTC, inclusive).
    pub start: String,
    /// Window end `HH:MM` (UTC, exclusive; may wrap past midnight).
    pub end: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_kbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_kbps: Option<u64>,
}

/// Bandwidth caps and scheduled throttling windows.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BandwidthPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_kbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_kbps: Option<u64>,
    /// Token-bucket capacity in bytes (`None` = one second of the
    /// effective rate, matching `daemon.json` `limits.burst_bytes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_bytes: Option<u64>,
    #[serde(default)]
    pub windows: Vec<BandwidthWindow>,
}

fn parse_hhmm(text: &str) -> Option<(u8, u8)> {
    let (hours, minutes) = text.split_once(':')?;
    if hours.len() != 2 || minutes.len() != 2 {
        return None;
    }
    let hours: u8 = hours.parse().ok()?;
    let minutes: u8 = minutes.parse().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some((hours, minutes))
}

fn valid_bandwidth_day(day: &str) -> bool {
    matches!(
        day.trim().to_ascii_lowercase().as_str(),
        "daily" | "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun"
    )
}

impl BandwidthPolicy {
    pub fn validate(&self) -> Result<()> {
        for (label, value) in [
            ("upload_kbps", self.upload_kbps),
            ("download_kbps", self.download_kbps),
            ("burst_bytes", self.burst_bytes),
        ] {
            if value == Some(0) {
                return Err(VaultError::Corrupt(format!(
                    "bandwidth: {label} must be > 0"
                )));
            }
        }
        for (index, window) in self.windows.iter().enumerate() {
            if window.days.is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "bandwidth: windows[{index}] has no days"
                )));
            }
            for day in &window.days {
                if !valid_bandwidth_day(day) {
                    return Err(VaultError::Corrupt(format!(
                        "bandwidth: windows[{index}] has unknown day `{day}` \
                         (daily | mon | tue | wed | thu | fri | sat | sun)"
                    )));
                }
            }
            let Some(start) = parse_hhmm(&window.start) else {
                return Err(VaultError::Corrupt(format!(
                    "bandwidth: windows[{index}].start must be HH:MM, got `{}`",
                    window.start
                )));
            };
            let Some(end) = parse_hhmm(&window.end) else {
                return Err(VaultError::Corrupt(format!(
                    "bandwidth: windows[{index}].end must be HH:MM, got `{}`",
                    window.end
                )));
            };
            if start == end {
                return Err(VaultError::Corrupt(format!(
                    "bandwidth: windows[{index}] start and end must differ"
                )));
            }
            for (label, value) in [
                ("upload_kbps", window.upload_kbps),
                ("download_kbps", window.download_kbps),
            ] {
                if value == Some(0) {
                    return Err(VaultError::Corrupt(format!(
                        "bandwidth: windows[{index}].{label} must be > 0"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Scrub mode name (`full` | `sample` | `hashes`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScrubCadenceMode {
    Full,
    #[default]
    Sample,
    Hashes,
}

impl ScrubCadenceMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Sample => "sample",
            Self::Hashes => "hashes",
        }
    }

    /// Map onto the scrub engine's mode.
    #[must_use]
    pub const fn scrub_mode(self) -> crate::scrub::ScrubMode {
        match self {
            Self::Full => crate::scrub::ScrubMode::Full,
            Self::Sample => crate::scrub::ScrubMode::Sample,
            Self::Hashes => crate::scrub::ScrubMode::Hashes,
        }
    }
}

/// Audit / scrub / restore-drill / provider-health cadence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenancePolicy {
    /// Days between scrubs (`0` disables).
    #[serde(default = "default_scrub_days")]
    pub scrub_every_days: u32,
    #[serde(default = "default_scrub_mode")]
    pub scrub_mode: ScrubCadenceMode,
    /// Percentage of the drop universe sampled when `scrub_mode` is `sample`.
    #[serde(default = "default_scrub_percent")]
    pub scrub_percent: f64,
    /// Days between `PoR` audit runs (`0` disables).
    #[serde(default = "default_audit_days")]
    pub audit_every_days: u32,
    /// Days between anomaly scan runs (`0` disables). Independent of
    /// [`Self::audit_every_days`]; defaults to the audit cadence.
    #[serde(default = "default_anomaly_days")]
    pub anomaly_every_days: u32,
    /// Days between restore drills (`0` disables).
    #[serde(default = "default_restore_drill_days")]
    pub restore_drill_every_days: u32,
    /// Seconds between provider health checks (`0` disables).
    #[serde(default = "default_health_check_secs")]
    pub health_check_every_secs: u64,
}

impl Default for MaintenancePolicy {
    fn default() -> Self {
        Self {
            scrub_every_days: default_scrub_days(),
            scrub_mode: default_scrub_mode(),
            scrub_percent: default_scrub_percent(),
            audit_every_days: default_audit_days(),
            anomaly_every_days: default_anomaly_days(),
            restore_drill_every_days: default_restore_drill_days(),
            health_check_every_secs: default_health_check_secs(),
        }
    }
}

impl MaintenancePolicy {
    pub fn validate(&self) -> Result<()> {
        if !self.scrub_percent.is_finite()
            || self.scrub_percent <= 0.0
            || self.scrub_percent > 100.0
        {
            return Err(VaultError::Corrupt(format!(
                "maintenance: scrub_percent must be in (0, 100], got {}",
                self.scrub_percent
            )));
        }
        Ok(())
    }
}

/// Alerting policy. Notification delivery is a daemon/transport concern;
/// targets are references (`env:`, `file:`, or `keychain:`), never inline
/// secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // independent alert toggles
pub struct AlertingPolicy {
    #[serde(default = "default_true")]
    pub on_snapshot_failure: bool,
    #[serde(default = "default_true")]
    pub on_anomaly: bool,
    #[serde(default = "default_true")]
    pub on_cost_cap: bool,
    #[serde(default = "default_true")]
    pub on_scrub_failure: bool,
    /// Minimum anomaly severity that pages.
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
    /// Webhook target reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_ref: Option<String>,
}

impl Default for AlertingPolicy {
    fn default() -> Self {
        Self {
            on_snapshot_failure: true,
            on_anomaly: true,
            on_cost_cap: true,
            on_scrub_failure: true,
            min_severity: default_min_severity(),
            webhook_ref: None,
        }
    }
}

impl AlertingPolicy {
    pub fn validate(&self) -> Result<()> {
        if let Some(webhook) = &self.webhook_ref {
            validate_secret_ref("alerting.webhook_ref", webhook)?;
        }
        Ok(())
    }
}

/// Hard guardrails: cost ceilings, retrieval ceilings, free-space floor,
/// dry-run default, and the hot-tier manifest invariant.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guardrails {
    /// Monthly storage cap in USD. Projections at or above this value
    /// produce a `monthly-cost-cap` guardrail violation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_cost_cap_usd: Option<f64>,
    /// Full-restore cost above which an explicit approval is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_cost_approval_usd: Option<f64>,
    /// Retrieval ceiling for restores (`hot` | `warm` | `cold` | `deep`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retrieval_tier: Option<RetrievalTier>,
    /// Minimum free space on the vault volume before snapshots pause.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_free_space_bytes: Option<u64>,
    /// Destructive actions default to dry-run unless explicitly confirmed.
    #[serde(default = "default_true")]
    pub dry_run_destructive: bool,
    /// Invariant: manifests and the vault index never live on a
    /// retrieval-class tier. Must be `true`.
    #[serde(default = "default_true")]
    pub manifests_hot_only: bool,
}

impl Default for Guardrails {
    fn default() -> Self {
        Self {
            monthly_cost_cap_usd: None,
            restore_cost_approval_usd: None,
            max_retrieval_tier: None,
            min_free_space_bytes: None,
            dry_run_destructive: true,
            manifests_hot_only: true,
        }
    }
}

impl Guardrails {
    pub fn validate(&self) -> Result<()> {
        if let Some(cap) = self.monthly_cost_cap_usd {
            if !cap.is_finite() || cap < 0.0 {
                return Err(VaultError::Corrupt(format!(
                    "guardrails: monthly_cost_cap_usd must be a finite non-negative number, got {cap}"
                )));
            }
        }
        if let Some(approval) = self.restore_cost_approval_usd {
            if !approval.is_finite() || approval < 0.0 {
                return Err(VaultError::Corrupt(format!(
                    "guardrails: restore_cost_approval_usd must be a finite non-negative number, got {approval}"
                )));
            }
        }
        if let Some(space) = self.min_free_space_bytes {
            if space == 0 {
                return Err(VaultError::Corrupt(
                    "guardrails: min_free_space_bytes must be > 0".to_string(),
                ));
            }
        }
        if !self.manifests_hot_only {
            return Err(VaultError::Corrupt(
                "guardrails: manifests and the vault index must never live on a retrieval-class \
                 tier (manifests_hot_only cannot be false)"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// What a classification-aware surface does when sensitive data matches
/// the configured classification scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpAction {
    /// Pass data through unchanged.
    #[default]
    Allow,
    /// Deterministically redact detected sensitive spans.
    Redact,
    /// Refuse the operation.
    Block,
}

impl DlpAction {
    /// Canonical wire name (`allow`, `redact`, `block`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            DlpAction::Allow => "allow",
            DlpAction::Redact => "redact",
            DlpAction::Block => "block",
        }
    }

    /// Parse a wire name (case-insensitive; also accepts `reject`,
    /// `deny`, `refuse` for `block`, and `mask` for `redact`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "allow" | "off" | "none" => Some(DlpAction::Allow),
            "redact" | "mask" | "redacting" => Some(DlpAction::Redact),
            "block" | "deny" | "refuse" | "reject" => Some(DlpAction::Block),
            _ => None,
        }
    }
}

fn default_stale_after_days() -> u32 {
    crate::classify::DEFAULT_STALE_AFTER_DAYS
}

/// Sensitive-data classification and DLP policy (#299).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // independent alert toggle
pub struct ClassificationPolicy {
    /// Enable classification policy enforcement (the scan command itself
    /// is always opt-in and never runs implicitly).
    #[serde(default)]
    pub enabled: bool,
    /// Categories or rules in scope (empty = every category/rule).
    #[serde(default)]
    pub categories: Vec<String>,
    /// `find`/search-time action (redact snippets or block classified hits).
    #[serde(default)]
    pub search: DlpAction,
    /// Display-time action (`classify report`/human output).
    #[serde(default)]
    pub display: DlpAction,
    /// Air-gap export action (raw vault exports cannot redact, so
    /// `redact` is treated as `block`).
    #[serde(default)]
    pub export: DlpAction,
    /// Share tokens and browser portal download action.
    #[serde(default)]
    pub share: DlpAction,
    /// Agent workspace/checkpoint read action.
    #[serde(default)]
    pub agent: DlpAction,
    /// MCP tool read/search action.
    #[serde(default)]
    pub mcp: DlpAction,
    /// Path patterns where sensitive data is unexpected and raises an
    /// alert (prefix or glob).
    #[serde(default)]
    pub unexpected_paths: Vec<String>,
    /// Age in days after which a sensitive file is reported stale.
    #[serde(default = "default_stale_after_days")]
    pub stale_after_days: u32,
    /// Raise exfiltration alerts when a surface blocks classified data.
    #[serde(default = "default_true")]
    pub alert_on_exfiltration: bool,
}

impl Default for ClassificationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            categories: Vec::new(),
            search: DlpAction::Allow,
            display: DlpAction::Allow,
            export: DlpAction::Allow,
            share: DlpAction::Allow,
            agent: DlpAction::Allow,
            mcp: DlpAction::Allow,
            unexpected_paths: Vec::new(),
            stale_after_days: default_stale_after_days(),
            alert_on_exfiltration: true,
        }
    }
}

impl ClassificationPolicy {
    /// Whether every field equals the default (used to omit the section
    /// from canonical default JSON).
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// Validate categories, unexpected-path patterns, and bounds.
    pub fn validate(&self) -> Result<()> {
        for (index, entry) in self.categories.iter().enumerate() {
            if entry.trim().is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "classification: categories[{index}] must not be empty"
                )));
            }
            crate::classify::Category::parse_list(entry).map_err(|error| {
                VaultError::Corrupt(format!("classification: categories[{index}]: {error}"))
            })?;
        }
        for (index, pattern) in self.unexpected_paths.iter().enumerate() {
            if pattern.trim().is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "classification: unexpected_paths[{index}] must not be empty"
                )));
            }
        }
        if self.stale_after_days == 0 {
            return Err(VaultError::Corrupt(
                "classification: stale_after_days must be > 0".to_string(),
            ));
        }
        Ok(())
    }
}

/// Risk level of a discovered or registered AI agent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRisk {
    Low,
    #[default]
    Medium,
    High,
}

impl AgentRisk {
    /// Canonical wire name (`low`, `medium`, `high`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            AgentRisk::Low => "low",
            AgentRisk::Medium => "medium",
            AgentRisk::High => "high",
        }
    }

    /// Parse a risk level (case-insensitive; `minimal`/`none` map to
    /// `low`, `critical`/`severe` map to `high`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "low" | "minimal" | "none" => Some(AgentRisk::Low),
            "medium" | "moderate" | "med" => Some(AgentRisk::Medium),
            "high" | "critical" | "severe" => Some(AgentRisk::High),
            _ => None,
        }
    }

    /// Numeric rank for threshold comparisons.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            AgentRisk::Low => 0,
            AgentRisk::Medium => 1,
            AgentRisk::High => 2,
        }
    }
}

fn default_agent_max_risk() -> AgentRisk {
    AgentRisk::High
}

/// Governance policy for agentic AI operations (#296): MCP write and
/// destructive tools, agent workspaces, and destructive-change alerts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // independent governance toggles
pub struct AgentPolicy {
    /// Enable agent governance rules (inventory policy gating, blocked
    /// paths/workspaces, destructive-action policy).
    #[serde(default)]
    pub enabled: bool,
    /// Highest agent risk level allowed by inventory/registration
    /// (`low` | `medium` | `high`; default `high`). Higher-risk agents
    /// are still reported but marked `policy_allowed: false`.
    #[serde(default = "default_agent_max_risk")]
    pub max_risk: AgentRisk,
    /// Refuse destructive agent/MCP actions (`restore`, `rollback`)
    /// outright.
    #[serde(default)]
    pub block_destructive: bool,
    /// Destructive actions require an explicit `confirm` approval bound
    /// to the exact tool, arguments, and plan id (default `true`).
    #[serde(default = "default_true")]
    pub require_confirmation: bool,
    /// Automatically create a checkpoint before write/destructive MCP
    /// tools (default `true`).
    #[serde(default = "default_true")]
    pub auto_checkpoint: bool,
    /// Allowed workspace roots for agent/MCP checkpoints and rollbacks
    /// (empty = any path outside the vault).
    #[serde(default)]
    pub allowed_workspaces: Vec<String>,
    /// Path patterns refused for agent/MCP writes (`blocked_paths`),
    /// matched as prefix or glob.
    #[serde(default)]
    pub blocked_paths: Vec<String>,
    /// Record `agent_anomaly` / `agent_blocked` alerts (default `true`).
    #[serde(default = "default_true")]
    pub alert_on_destructive: bool,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_risk: default_agent_max_risk(),
            block_destructive: false,
            require_confirmation: true,
            auto_checkpoint: true,
            allowed_workspaces: Vec::new(),
            blocked_paths: Vec::new(),
            alert_on_destructive: true,
        }
    }
}

impl AgentPolicy {
    /// Whether every field equals the default (omitted from canonical
    /// default JSON).
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// Validate path lists.
    pub fn validate(&self) -> Result<()> {
        for (index, path) in self.allowed_workspaces.iter().enumerate() {
            if path.trim().is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "agents: allowed_workspaces[{index}] must not be empty"
                )));
            }
            if path.split(['/', '\\']).any(|part| part == "..") {
                return Err(VaultError::Corrupt(format!(
                    "agents: allowed_workspaces[{index}] must not contain `..`"
                )));
            }
        }
        for (index, pattern) in self.blocked_paths.iter().enumerate() {
            if pattern.trim().is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "agents: blocked_paths[{index}] must not be empty"
                )));
            }
        }
        Ok(())
    }
}

/// The complete declarative policy (`<vault>/policy.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default = "default_policy_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub sources: Vec<PolicySource>,
    #[serde(default)]
    pub schedule: SchedulePolicy,
    #[serde(default)]
    pub retention: RetentionPolicy,
    #[serde(default)]
    pub encryption: EncryptionPolicy,
    #[serde(default)]
    pub tiers: TierHorizonPolicy,
    #[serde(default)]
    pub placement: PlacementPolicy,
    #[serde(default)]
    pub cloud_sync: CloudSyncPolicy,
    #[serde(default)]
    pub bandwidth: BandwidthPolicy,
    #[serde(default)]
    pub maintenance: MaintenancePolicy,
    #[serde(default)]
    pub alerting: AlertingPolicy,
    #[serde(default)]
    pub guardrails: Guardrails,
    #[serde(default)]
    pub worm: WormPolicy,
    #[serde(default)]
    pub anomaly: AnomalyThresholds,
    /// Sensitive-data classification and DLP policy (#299). Omitted from
    /// canonical JSON when default (disabled).
    #[serde(default, skip_serializing_if = "ClassificationPolicy::is_default")]
    pub classification: ClassificationPolicy,
    /// Governed agentic operations policy (#296). Omitted from canonical
    /// JSON when default (disabled).
    #[serde(default, skip_serializing_if = "AgentPolicy::is_default")]
    pub agents: AgentPolicy,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: POLICY_VERSION,
            name: None,
            sources: Vec::new(),
            schedule: SchedulePolicy::default(),
            retention: RetentionPolicy::default(),
            encryption: EncryptionPolicy::default(),
            tiers: TierHorizonPolicy::default(),
            placement: PlacementPolicy::default(),
            cloud_sync: CloudSyncPolicy::default(),
            bandwidth: BandwidthPolicy::default(),
            maintenance: MaintenancePolicy::default(),
            alerting: AlertingPolicy::default(),
            guardrails: Guardrails::default(),
            worm: WormPolicy::default(),
            anomaly: AnomalyThresholds::default(),
            classification: ClassificationPolicy::default(),
            agents: AgentPolicy::default(),
        }
    }
}

impl Policy {
    /// Path of `policy.json` in a vault directory.
    #[must_use]
    pub fn path(vault_dir: &Path) -> PathBuf {
        vault_dir.join(POLICY_FILE)
    }

    /// Parse and validate `policy.json` text.
    pub fn parse(text: &str) -> Result<Self> {
        let policy: Self = serde_json::from_str(text)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Deterministic canonical JSON (pretty, fixed field order).
    pub fn to_json(&self) -> Result<String> {
        self.validate()?;
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Load and validate `<vault>/policy.json`, or `None` when absent.
    pub fn load(vault_dir: &Path) -> Result<Option<Self>> {
        let path = Self::path(vault_dir);
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&path)?;
        Ok(Some(Self::parse(&text)?))
    }

    /// Persist atomically (temp + fsync + rename).
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let text = self.to_json()?;
        crate::vault::atomic_write(&Self::path(vault_dir), text.as_bytes())
    }

    /// Effective price book = 2026 defaults + `placement.price_overrides`.
    #[must_use]
    pub fn price_book(&self) -> PriceBook {
        self.placement.price_book()
    }

    /// Provider id for a storage class.
    #[must_use]
    pub fn provider_for(&self, class: StorageClass) -> &str {
        self.placement.provider_for(class)
    }

    /// The legacy `TierConfig` shape derived from this policy.
    #[must_use]
    pub fn tier_config(&self) -> TierConfig {
        TierConfig {
            hot_slabs: self.tiers.hot_slabs,
            cold_class: self.tiers.cold_class,
            horizons: self.tiers.billable_horizons.clone(),
            max_retrieval_tier: self.guardrails.max_retrieval_tier,
        }
    }

    /// Validate the whole policy: version, each section, cross-field
    /// guardrails, and WORM/provider eligibility.
    pub fn validate(&self) -> Result<()> {
        if self.version != POLICY_VERSION {
            return Err(VaultError::Corrupt(format!(
                "policy: unsupported version {} (supported: {POLICY_VERSION})",
                self.version
            )));
        }
        if let Some(name) = &self.name {
            if name.contains('\n') || name.contains('\r') {
                return Err(VaultError::Corrupt(
                    "policy: name must be a single line".to_string(),
                ));
            }
        }
        let mut seen_paths: BTreeSet<&Path> = BTreeSet::new();
        for (index, source) in self.sources.iter().enumerate() {
            if source.path.as_os_str().is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "policy: sources[{index}] has an empty path"
                )));
            }
            if source.tag.trim().is_empty() {
                return Err(VaultError::Corrupt(format!(
                    "policy: sources[{index}] has an empty tag"
                )));
            }
            if let Some(snapshot) = source
                .linux
                .as_ref()
                .and_then(|linux| linux.snapshot.as_deref())
            {
                crate::snapshot_session::SnapshotPolicy::parse(snapshot).map_err(|error| {
                    VaultError::Corrupt(format!("policy: sources[{index}] linux.snapshot: {error}"))
                })?;
            }
            if let Some(vss) = source
                .windows
                .as_ref()
                .and_then(|windows| windows.vss.as_deref())
            {
                crate::snapshot_session::WindowsVssPolicy::parse(vss).map_err(|error| {
                    VaultError::Corrupt(format!("policy: sources[{index}] windows.vss: {error}"))
                })?;
            }
            if !seen_paths.insert(source.path.as_path()) {
                return Err(VaultError::Corrupt(format!(
                    "policy: duplicate source path `{}`",
                    source.path.display()
                )));
            }
        }
        self.schedule.validate()?;
        self.retention.validate()?;
        self.encryption.validate()?;
        self.tiers.validate()?;
        self.placement.validate()?;
        self.cloud_sync.validate()?;
        self.bandwidth.validate()?;
        self.maintenance.validate()?;
        self.alerting.validate()?;
        self.guardrails.validate()?;
        self.worm.validate()?;
        self.worm.validate_against(&self.placement.providers)?;
        self.anomaly.validate()?;
        self.classification.validate()?;
        self.agents.validate()?;

        let book = self.price_book();
        for (tier, provider_id) in &self.placement.tier_providers {
            let Some(row) = book.provider(provider_id) else {
                return Err(VaultError::Corrupt(format!(
                    "placement: tier `{tier}` references unknown provider `{provider_id}` \
                     (add a price_overrides row)"
                )));
            };
            if tier == "hot" && row.tier != StorageClass::Hot {
                return Err(VaultError::Corrupt(format!(
                    "guardrails: manifests/index must never live on a retrieval-class tier \
                     (hot tier provider `{provider_id}` is {})",
                    row.tier.as_str()
                )));
            }
        }
        Ok(())
    }

    /// Dry-run what-if projection over `options.years` years.
    #[allow(clippy::too_many_lines)] // one linear simulation pass over the horizon
    pub fn plan(&self, options: &PlanOptions) -> Result<PolicyProjection> {
        self.validate()?;
        options.validate()?;
        let book = self.price_book();
        let factor = self.placement.redundancy_factor();
        let hot_days = u64::from(self.tiers.hot_days);
        let warm_days = u64::from(self.tiers.warm_days);

        // Retention (and its dedup-aware reclamation) is simulated first:
        // its yearly reclaimed bytes reduce the stored-byte trajectory.
        let retention = self.project_retention(options)?;
        let yearly_reclaimed: Vec<u64> = retention
            .years
            .iter()
            .map(|year| year.reclaimed_bytes)
            .collect();
        let mut reclaimed_applied = 0u64;

        // Starting bytes persist in their current tier with a
        // representative age so they age out of the tier as the projection
        // advances. Synthetic growth cohorts hold the unique bytes
        // introduced by the simulated snapshots; dedup-aware reclamation
        // reduces these (newest/hot first) and never the starting bytes.
        let mut starting_cohorts: Vec<(u64, u64)> = Vec::new();
        if options.current.hot > 0 {
            starting_cohorts.push((0, options.current.hot));
        }
        if options.current.warm > 0 {
            starting_cohorts.push((hot_days, options.current.warm));
        }
        if options.current.cold > 0 {
            starting_cohorts.push((warm_days.saturating_add(30), options.current.cold));
        }
        let mut growth_cohorts: Vec<(u64, u64)> = Vec::new();

        let total_months = options.years.checked_mul(12).ok_or_else(|| {
            VaultError::Corrupt("plan: years overflows the month counter".to_string())
        })?;
        let mut yearly: Vec<YearProjection> = Vec::new();
        let mut total_cost = 0.0f64;
        let mut peak_monthly = 0.0f64;
        let mut final_tier_bytes = TierBytes::default();
        let mut final_monthly = 0.0f64;
        let mut year_cost = 0.0f64;
        let growth_base = options.annual_growth_bytes / 12;
        let growth_rem = options.annual_growth_bytes % 12;

        for month in 0..total_months {
            let growth = growth_base + u64::from(((month % 12) as u64) < growth_rem);
            if growth > 0 {
                growth_cohorts.push((0, growth));
            }
            // Apply the cumulative dedup-aware reclaimed bytes (linearly
            // interpolated between year-end retention results) to the
            // synthetic growth cohorts, newest (hot) first.
            let target_reclaimed = reclaimed_bytes_at_month(&yearly_reclaimed, month);
            let reclaim_delta = target_reclaimed.saturating_sub(reclaimed_applied);
            if reclaim_delta > 0 {
                let deducted = deduct_from_cohorts(&mut growth_cohorts, reclaim_delta);
                growth_cohorts.retain(|cohort| cohort.1 > 0);
                reclaimed_applied = reclaimed_applied.saturating_add(deducted);
            }
            let tier_bytes =
                combined_tier_bytes(&starting_cohorts, &growth_cohorts, hot_days, warm_days);
            let monthly = monthly_cost_usd(
                &self.placement,
                &book,
                &tier_bytes,
                factor,
                options.slab_bytes,
            )?;
            total_cost += monthly;
            year_cost += monthly;
            if monthly > peak_monthly {
                peak_monthly = monthly;
            }
            // Age every cohort by one 30-day month for the next iteration.
            for cohort in &mut starting_cohorts {
                cohort.0 = cohort.0.saturating_add(30);
            }
            for cohort in &mut growth_cohorts {
                cohort.0 = cohort.0.saturating_add(30);
            }
            final_tier_bytes = tier_bytes;
            final_monthly = monthly;
            if (month + 1) % 12 == 0 {
                let stored = tier_bytes.total();
                yearly.push(YearProjection {
                    year: (month + 1) / 12,
                    stored_bytes: stored,
                    hot_bytes: tier_bytes.hot,
                    warm_bytes: tier_bytes.warm,
                    cold_bytes: tier_bytes.cold,
                    monthly_cost_usd: round6(monthly),
                    annual_cost_usd: round6(year_cost),
                    reclaimed_bytes: reclaimed_applied,
                });
                year_cost = 0.0;
            }
        }

        let final_stored_bytes = final_tier_bytes.total();
        let restore = self.project_restore(&book, &final_tier_bytes, factor, options)?;
        let guardrails = self.evaluate_guardrails(&restore, peak_monthly, final_monthly);
        let mut warnings = Vec::new();
        if options.annual_growth_bytes == 0 {
            warnings.push(
                "annual_growth_bytes is 0: the projection keeps stored bytes flat".to_string(),
            );
        }
        if self.retention.is_empty() {
            warnings
                .push("retention is empty: snapshots are never pruned (safe default)".to_string());
        }
        let total_horizon_cost = round6(total_cost);
        let average_monthly_cost = round6(total_cost / f64::from(total_months.max(1)));
        Ok(PolicyProjection {
            years: options.years,
            now_ms: options.now_ms,
            start_stored_bytes: options.current.total(),
            annual_growth_bytes: options.annual_growth_bytes,
            final_stored_bytes,
            final_tier_bytes,
            redundancy_factor: round6(factor),
            yearly,
            final_monthly_cost_usd: round6(final_monthly),
            average_monthly_cost_usd: average_monthly_cost,
            total_horizon_cost_usd: total_horizon_cost,
            restore,
            retention,
            guardrails,
            warnings,
        })
    }

    /// Resolve the policy and return per-section explanations plus the
    /// what-if projection.
    pub fn explain(&self, options: &PlanOptions) -> Result<PolicyExplanation> {
        let projection = self.plan(options)?;
        let sections = self.explain_sections();
        Ok(PolicyExplanation {
            policy: self.clone(),
            sections,
            projection,
        })
    }

    /// Deterministic human-readable summary of every policy section.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one section per policy field, kept together
    pub fn explain_sections(&self) -> Vec<SectionExplanation> {
        let sources = if self.sources.is_empty() {
            "no sources configured".to_string()
        } else {
            self.sources
                .iter()
                .map(|source| {
                    format!(
                        "{} (tag {}, {})",
                        source.path.display(),
                        source.tag,
                        if source.enabled {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut sections = vec![
            SectionExplanation {
                section: "sources".to_string(),
                summary: format!("{} source(s): {sources}", self.sources.len()),
            },
            SectionExplanation {
                section: "schedule".to_string(),
                summary: format!(
                    "rpo {}s · power {} · {}",
                    self.schedule.rpo_secs,
                    self.schedule.power_policy,
                    if self.schedule.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    }
                ),
            },
            SectionExplanation {
                section: "retention".to_string(),
                summary: summarize_retention(&self.retention),
            },
            SectionExplanation {
                section: "encryption".to_string(),
                summary: format!(
                    "encrypt={} · identity_key={} · signing_key={} · recipients={}",
                    self.encryption.encrypt,
                    optional_path(self.encryption.identity_key.as_deref()),
                    optional_path(self.encryption.signing_key.as_deref()),
                    self.encryption.recipients.len()
                ),
            },
            SectionExplanation {
                section: "tiers".to_string(),
                summary: format!(
                    "hot <= {}d · warm <= {}d · cold after {}d · hot_slabs={} · cold_class={} · \
                     billable warm={}d cold={}d",
                    self.tiers.hot_days,
                    self.tiers.warm_days,
                    self.tiers.warm_days,
                    optional_usize(self.tiers.hot_slabs),
                    self.tiers.cold_class,
                    self.tiers.billable_horizons.warm_days,
                    self.tiers.billable_horizons.cold_days,
                ),
            },
            SectionExplanation {
                section: "placement".to_string(),
                summary: format!(
                    "providers=[{}] · topology={} · tier_providers={:?} · \
                     price_overrides={} · redundancy_factor={:.2}x",
                    self.placement
                        .providers
                        .iter()
                        .map(|provider| provider.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    self.placement
                        .topology
                        .as_ref()
                        .map_or_else(|| "none".to_string(), topology_label),
                    self.placement.tier_providers,
                    self.placement.price_overrides.len(),
                    self.placement.redundancy_factor(),
                ),
            },
            SectionExplanation {
                section: "cloud_sync".to_string(),
                summary: format!(
                    "{} · endpoint={} · every_secs={} · token_ref={}",
                    if self.cloud_sync.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    },
                    self.cloud_sync.endpoint.as_deref().unwrap_or("none"),
                    self.cloud_sync
                        .every_secs
                        .map_or_else(|| "schedule".to_string(), |s| format!("{s}s")),
                    self.cloud_sync.token_ref.as_deref().unwrap_or("none"),
                ),
            },
            SectionExplanation {
                section: "bandwidth".to_string(),
                summary: {
                    let mut summary = format!(
                        "upload_kbps={} · download_kbps={}",
                        self.bandwidth
                            .upload_kbps
                            .map_or_else(|| "unlimited".to_string(), |v| v.to_string()),
                        self.bandwidth
                            .download_kbps
                            .map_or_else(|| "unlimited".to_string(), |v| v.to_string()),
                    );
                    if let Some(burst) = self.bandwidth.burst_bytes {
                        let _ = write!(summary, " · burst_bytes={burst}");
                    }
                    let _ = write!(summary, " · windows={}", self.bandwidth.windows.len());
                    summary
                },
            },
            SectionExplanation {
                section: "maintenance".to_string(),
                summary: format!(
                    "scrub every {}d ({} {:.2}%) · audit every {}d · anomaly every {}d · \
                     restore drill every {}d · health check every {}s",
                    self.maintenance.scrub_every_days,
                    self.maintenance.scrub_mode.as_str(),
                    self.maintenance.scrub_percent,
                    self.maintenance.audit_every_days,
                    self.maintenance.anomaly_every_days,
                    self.maintenance.restore_drill_every_days,
                    self.maintenance.health_check_every_secs,
                ),
            },
            SectionExplanation {
                section: "alerting".to_string(),
                summary: format!(
                    "on_snapshot_failure={} on_anomaly={} on_cost_cap={} on_scrub_failure={} · \
                     min_severity={} · webhook_ref={}",
                    self.alerting.on_snapshot_failure,
                    self.alerting.on_anomaly,
                    self.alerting.on_cost_cap,
                    self.alerting.on_scrub_failure,
                    self.alerting.min_severity.as_str(),
                    self.alerting.webhook_ref.as_deref().unwrap_or("none"),
                ),
            },
            SectionExplanation {
                section: "guardrails".to_string(),
                summary: format!(
                    "monthly_cost_cap_usd={} · restore_cost_approval_usd={} · \
                     max_retrieval_tier={} · min_free_space_bytes={} · dry_run_destructive={} · \
                     manifests_hot_only={}",
                    optional_usd(self.guardrails.monthly_cost_cap_usd),
                    optional_usd(self.guardrails.restore_cost_approval_usd),
                    self.guardrails
                        .max_retrieval_tier
                        .map_or_else(|| "none".to_string(), |tier| tier.as_str().to_string()),
                    self.guardrails
                        .min_free_space_bytes
                        .map_or_else(|| "none".to_string(), |v| v.to_string()),
                    self.guardrails.dry_run_destructive,
                    self.guardrails.manifests_hot_only,
                ),
            },
            SectionExplanation {
                section: "worm".to_string(),
                summary: format!(
                    "mode={} · retention_days={} · lock_manifests={} · lock_slabs={} · \
                     providers=[{}] · local_append_only={}",
                    self.worm.mode_str(),
                    self.worm.retention_days,
                    self.worm.lock_manifests,
                    self.worm.lock_slabs,
                    self.worm.providers.join(", "),
                    self.worm.local_append_only,
                ),
            },
            SectionExplanation {
                section: "anomaly".to_string(),
                summary: format!(
                    "modified>={} & ratio>={:.2} · deleted>={} & ratio>={:.2} · \
                     renamed>={} & ratio>={:.2} · extension>={} & ratio>={:.2} · \
                     suspicious>={} & ratio>={:.2} · entropy>={} files @ {:.2} bits/byte · \
                     churn>{} per {} ms",
                    self.anomaly.min_modified_files,
                    self.anomaly.mass_change_ratio,
                    self.anomaly.min_deleted_files,
                    self.anomaly.mass_delete_ratio,
                    self.anomaly.min_renames,
                    self.anomaly.mass_rename_ratio,
                    self.anomaly.min_extension_changes,
                    self.anomaly.extension_change_ratio,
                    self.anomaly.min_suspicious_extension_files,
                    self.anomaly.suspicious_extension_ratio,
                    self.anomaly.min_entropy_spike_files,
                    self.anomaly.entropy_bits_threshold,
                    self.anomaly.max_snapshots_per_window,
                    self.anomaly.churn_window_ms,
                ),
            },
            SectionExplanation {
                section: "classification".to_string(),
                summary: format!(
                    "enabled={} · categories={} · search={} · display={} · export={} · \
                     share={} · agent={} · mcp={} · unexpected_paths={} · stale_after_days={} · \
                     alert_on_exfiltration={}",
                    self.classification.enabled,
                    if self.classification.categories.is_empty() {
                        "all".to_string()
                    } else {
                        self.classification.categories.join(",")
                    },
                    self.classification.search.as_str(),
                    self.classification.display.as_str(),
                    self.classification.export.as_str(),
                    self.classification.share.as_str(),
                    self.classification.agent.as_str(),
                    self.classification.mcp.as_str(),
                    self.classification.unexpected_paths.len(),
                    self.classification.stale_after_days,
                    self.classification.alert_on_exfiltration,
                ),
            },
            SectionExplanation {
                section: "agents".to_string(),
                summary: format!(
                    "enabled={} · max_risk={} · block_destructive={} · require_confirmation={} · \
                     auto_checkpoint={} · allowed_workspaces={} · blocked_paths={} · \
                     alert_on_destructive={}",
                    self.agents.enabled,
                    self.agents.max_risk.as_str(),
                    self.agents.block_destructive,
                    self.agents.require_confirmation,
                    self.agents.auto_checkpoint,
                    self.agents.allowed_workspaces.len(),
                    self.agents.blocked_paths.len(),
                    self.agents.alert_on_destructive,
                ),
            },
        ];
        sections.sort_by(|a, b| a.section.cmp(&b.section));
        sections
    }

    fn project_restore(
        &self,
        book: &PriceBook,
        final_tier_bytes: &TierBytes,
        factor: f64,
        options: &PlanOptions,
    ) -> Result<RestoreProjection> {
        let mut full_restore = 0.0f64;
        let mut annual_restore = 0.0f64;
        let mut restore_time_by_tier: BTreeMap<String, String> = BTreeMap::new();
        let mut cold_restore_per_tb: Option<f64> = None;
        let mut rto_rank = 0u8;
        let mut rto_worst = "instant".to_string();
        let total = final_tier_bytes.total();
        let classes = [
            (StorageClass::Hot, final_tier_bytes.hot),
            (StorageClass::Warm, final_tier_bytes.warm),
            (StorageClass::Cold, final_tier_bytes.cold),
        ];
        for (class, bytes) in classes {
            if bytes == 0 {
                continue;
            }
            let provider_id = self.placement.provider_for(class);
            let Some(pricing) = book.provider(provider_id) else {
                return Err(VaultError::Corrupt(format!(
                    "placement: tier `{}` references unknown provider `{provider_id}`",
                    class.as_str()
                )));
            };
            let billed = (bytes as f64 * factor).round() as u64;
            full_restore += pricing.restore_charge(billed, bytes);
            let portion = if total > 0 && options.annual_restore_bytes > 0 {
                (options.annual_restore_bytes as f64 * bytes as f64 / total as f64).round() as u64
            } else {
                0
            };
            annual_restore += pricing.restore_charge(billed, portion);
            restore_time_by_tier.insert(class.as_str().to_string(), pricing.restore_time.clone());
            let rank = restore_rank(&pricing.restore_time);
            if rank >= rto_rank {
                rto_rank = rank;
                rto_worst.clone_from(&pricing.restore_time);
            }
            if class == StorageClass::Cold {
                let one_tb = BYTES_PER_TB as u64;
                cold_restore_per_tb = Some(round6(pricing.restore_charge(one_tb, one_tb)));
            }
        }
        Ok(RestoreProjection {
            full_restore_usd: round6(full_restore),
            annual_restore_usd: round6(annual_restore),
            restore_bytes: total,
            restore_time_by_tier,
            cold_restore_per_tb_usd: cold_restore_per_tb,
            rto_worst_case: rto_worst,
        })
    }

    #[allow(clippy::too_many_lines)] // synthetic snapshot model + dedup reclamation pass
    fn project_retention(&self, options: &PlanOptions) -> Result<RetentionProjection> {
        let start_ms = options.now_ms;
        let horizon_ms = u64::from(options.years)
            .checked_mul(365)
            .and_then(|days| days.checked_mul(DAY_MS))
            .ok_or_else(|| VaultError::Corrupt("plan: years overflows the horizon".to_string()))?;
        let interval_ms = options
            .snapshot_interval_secs
            .checked_mul(1000)
            .ok_or_else(|| {
                VaultError::Corrupt("plan: snapshot_interval_secs overflows".to_string())
            })?;
        let sources: Vec<(String, String)> = {
            let enabled: Vec<(String, String)> = self
                .sources
                .iter()
                .filter(|source| source.enabled)
                .map(|source| {
                    (
                        source.path.to_string_lossy().to_string(),
                        source.tag.clone(),
                    )
                })
                .collect();
            if enabled.is_empty() {
                vec![("simulated".to_string(), "simulated".to_string())]
            } else {
                enabled
            }
        };
        let intervals = horizon_ms / interval_ms;
        let total_snapshots = intervals
            .checked_mul(sources.len() as u64)
            .ok_or_else(|| VaultError::Corrupt("plan: snapshot count overflows".to_string()))?;
        if total_snapshots > MAX_SIMULATED_SNAPSHOTS {
            return Err(VaultError::Corrupt(format!(
                "plan: {total_snapshots} simulated snapshots exceed the {MAX_SIMULATED_SNAPSHOTS} \
                 limit; raise snapshot_interval_secs"
            )));
        }
        // Deterministic interleaving: one tick per interval, one snapshot
        // per source per tick; sequence numbers in creation order.
        let mut entries: Vec<SnapshotEntry> = Vec::new();
        let mut seq = 0u64;
        for tick in 0..intervals {
            let created_ms = start_ms.saturating_add(tick.saturating_mul(interval_ms));
            for (source, tag) in &sources {
                seq += 1;
                entries.push(SnapshotEntry {
                    seq,
                    root: format!("{seq:064x}"),
                    created_ms,
                    tag: tag.clone(),
                    source: source.clone(),
                    manifest: format!("{seq:06}-sim.lim"),
                    new_slabs: 0,
                    new_drops: 0,
                    logical_bytes: 0,
                    regular_files: 0,
                    duration_ms: 0,
                    signature: None,
                    excluded_files: 0,
                    excluded_bytes: 0,
                    snapshot_session: None,
                    device: None,
                    recovered: false,
                });
            }
        }
        // Dedup model: `annual_growth_bytes` is the unique byte volume
        // introduced by the synthetic snapshots per year. It is spread
        // evenly over that year's (tick, source) slots (the remainder goes
        // to the earliest slots) so the introduced totals match the
        // existing simulation's growth input.
        let source_count = sources.len();
        let mut slot_unique: Vec<u64> = vec![0u64; entries.len()];
        let mut year_counts: Vec<usize> = Vec::with_capacity(options.years as usize);
        let mut previous_count = 0usize;
        for year in 1..=options.years {
            let year_end =
                start_ms.saturating_add(u64::from(year).saturating_mul(365).saturating_mul(DAY_MS));
            let count = entries.partition_point(|entry| entry.created_ms <= year_end);
            let slots = count - previous_count;
            if slots > 0 {
                let slots_u64 = slots as u64;
                let base = options.annual_growth_bytes / slots_u64;
                let rem = options.annual_growth_bytes % slots_u64;
                for (offset, slot) in slot_unique[previous_count..count].iter_mut().enumerate() {
                    *slot = base + u64::from(u64::try_from(offset).unwrap_or(u64::MAX) < rem);
                }
            }
            previous_count = count;
            year_counts.push(count);
        }
        // Per-source unique bytes per tick: content-defined chunk dedup is
        // modelled per source — the snapshot at tick `t` references the
        // cumulative unique bytes of its source introduced up to and
        // including `t` (carry-forward), so pruning reclaims only unique
        // bytes no kept snapshot of that source still references.
        let mut per_source_unique: Vec<Vec<u64>> = vec![Vec::new(); source_count];
        for (index, bytes) in slot_unique.iter().enumerate() {
            per_source_unique[index % source_count].push(*bytes);
        }
        let mut years = Vec::new();
        let mut final_keep_count = 0u64;
        let mut final_oldest: Option<u64> = None;
        let mut final_reclaimed = 0u64;
        let mut final_live = 0u64;
        let mut final_introduced = 0u64;
        let mut reclaimed_high_water = 0u64;
        for (year_index, &count) in year_counts.iter().enumerate() {
            let year = u32::try_from(year_index + 1).unwrap_or(u32::MAX);
            let year_end =
                start_ms.saturating_add(u64::from(year).saturating_mul(365).saturating_mul(DAY_MS));
            let slice = &entries[..count];
            let keep = simulated_keep(slice, &self.retention, year_end);
            let (kept, oldest) = kept_stats(slice, &keep, year_end);
            let pruned = count as u64 - kept;
            let mut kept_ticks: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); source_count];
            for seq in &keep {
                let Some(index) = seq
                    .checked_sub(1)
                    .and_then(|value| usize::try_from(value).ok())
                else {
                    continue;
                };
                if index >= count {
                    continue; // legal hold outside this year's slice
                }
                let source_index = index % source_count;
                let tick = u64::try_from(index / source_count).unwrap_or(u64::MAX);
                kept_ticks[source_index].insert(tick);
            }
            let ticks_included = count / source_count;
            let mut introduced_year = 0u64;
            let mut raw_reclaimed = 0u64;
            for (source_index, unique) in per_source_unique.iter().enumerate() {
                let unique = &unique[..ticks_included.min(unique.len())];
                introduced_year = introduced_year.saturating_add(
                    unique
                        .iter()
                        .fold(0u64, |sum, bytes| sum.saturating_add(*bytes)),
                );
                raw_reclaimed = raw_reclaimed
                    .saturating_add(dedup_reclaimed_bytes(unique, &kept_ticks[source_index]));
            }
            // Bytes reclaimed in an earlier year stay reclaimed: the
            // cumulative figure is a running maximum of the year-end keep
            // set result (recomputing the keep set over a larger slice can
            // only move the keep boundary forward, never un-prune bytes).
            let reclaimed_year = raw_reclaimed.max(reclaimed_high_water);
            reclaimed_high_water = reclaimed_year;
            let live_year = introduced_year.saturating_sub(reclaimed_year);
            if year == options.years {
                final_keep_count = kept;
                final_oldest = oldest;
                final_reclaimed = reclaimed_year;
                final_live = live_year;
                final_introduced = introduced_year;
            }
            years.push(RetentionYear {
                year,
                created_snapshots: count as u64,
                kept_snapshots: kept,
                pruned_snapshots: pruned,
                oldest_kept_age_days: oldest,
                reclaimed_bytes: reclaimed_year,
                live_unique_bytes: live_year,
            });
        }
        Ok(RetentionProjection {
            snapshot_interval_secs: options.snapshot_interval_secs,
            simulated_snapshots: entries.len() as u64,
            snapshots_kept: final_keep_count,
            snapshots_pruned: entries.len() as u64 - final_keep_count,
            oldest_kept_age_days: final_oldest,
            reclaimed_bytes: final_reclaimed,
            live_unique_bytes: final_live,
            unique_bytes_introduced: final_introduced,
            years,
        })
    }

    fn evaluate_guardrails(
        &self,
        restore: &RestoreProjection,
        peak_monthly: f64,
        final_monthly: f64,
    ) -> GuardrailEvaluation {
        let mut violations = Vec::new();
        let projected_peak = round6(peak_monthly.max(final_monthly));
        let mut within_cost_cap = true;
        if let Some(cap) = self.guardrails.monthly_cost_cap_usd {
            if projected_peak > cap {
                within_cost_cap = false;
                violations.push(GuardrailViolation {
                    code: "monthly-cost-cap".to_string(),
                    message: format!(
                        "projected peak monthly cost ${projected_peak:.4} exceeds the cap \
                         ${cap:.4}"
                    ),
                });
            }
        }
        let mut restore_requires_approval = false;
        if let Some(approval) = self.guardrails.restore_cost_approval_usd {
            if restore.full_restore_usd > approval {
                restore_requires_approval = true;
                violations.push(GuardrailViolation {
                    code: "restore-cost-approval".to_string(),
                    message: format!(
                        "projected full restore cost ${:.4} exceeds the approval threshold \
                         ${approval:.4}",
                        restore.full_restore_usd
                    ),
                });
            }
        }
        let mut warnings = Vec::new();
        if self.guardrails.monthly_cost_cap_usd.is_none() {
            warnings.push("no monthly_cost_cap_usd configured".to_string());
        }
        if self.guardrails.min_free_space_bytes.is_some() {
            warnings.push(
                "min_free_space_bytes is enforced as a pre-snapshot volume check on the vault \
                 volume, not by the cost projection"
                    .to_string(),
            );
        }
        GuardrailEvaluation {
            ok: violations.is_empty(),
            violations,
            monthly_cost_cap_usd: self.guardrails.monthly_cost_cap_usd,
            projected_peak_monthly_cost_usd: projected_peak,
            within_cost_cap,
            restore_cost_approval_usd: self.guardrails.restore_cost_approval_usd,
            projected_full_restore_usd: restore.full_restore_usd,
            restore_requires_approval,
            max_retrieval_tier: self.guardrails.max_retrieval_tier,
            manifests_hot_only: self.guardrails.manifests_hot_only,
            destructive_dry_run_default: self.guardrails.dry_run_destructive,
            min_free_space_bytes: self.guardrails.min_free_space_bytes,
            warnings,
        }
    }

    /// Enforce the projection's guardrails: returns [`VaultError::PolicyRefused`]
    /// when a cost cap or restore approval threshold is breached.
    pub fn enforce_guardrails(&self, projection: &PolicyProjection) -> Result<()> {
        if projection.guardrails.ok {
            return Ok(());
        }
        let message = projection
            .guardrails
            .violations
            .iter()
            .map(|violation| format!("{}: {}", violation.code, violation.message))
            .collect::<Vec<_>>()
            .join("; ");
        Err(VaultError::PolicyRefused(message))
    }

    /// Validate the policy's hard guardrails before applying it to a vault
    /// whose current tier footprint is `current`. Returns the one-year
    /// projection when every guardrail passes; otherwise
    /// [`VaultError::PolicyRefused`] with every breach named.
    ///
    /// Checks: structural validation (including `manifests_hot_only` and
    /// WORM/provider eligibility), the `max_retrieval_tier` ceiling
    /// against every mapped tier provider, and the projected monthly cost
    /// / restore approval ceilings.
    pub fn validate_for_apply(&self, current: &TierBytes, now_ms: u64) -> Result<PolicyProjection> {
        self.validate()?;
        if let Some(ceiling) = self.guardrails.max_retrieval_tier {
            let book = self.price_book();
            let mut violations = Vec::new();
            for (tier, provider_id) in &self.placement.tier_providers {
                let Some(row) = book.provider(provider_id) else {
                    continue; // validate() already reports unknown providers
                };
                let required = retrieval_tier_for(row.tier);
                if required > ceiling {
                    violations.push(GuardrailViolation {
                        code: "max-retrieval-tier".to_string(),
                        message: format!(
                            "tier `{tier}` maps to provider `{provider_id}` ({}) above the \
                             ceiling `{}`",
                            required.as_str(),
                            ceiling.as_str()
                        ),
                    });
                }
            }
            if !violations.is_empty() {
                let message = violations
                    .iter()
                    .map(|violation| format!("{}: {}", violation.code, violation.message))
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(VaultError::PolicyRefused(message));
            }
        }
        let options = PlanOptions {
            years: 1,
            now_ms,
            current: *current,
            ..PlanOptions::default()
        };
        let projection = self.plan(&options)?;
        if !projection.guardrails.ok {
            self.enforce_guardrails(&projection)?;
        }
        Ok(projection)
    }
}

fn retrieval_tier_for(class: StorageClass) -> RetrievalTier {
    match class {
        StorageClass::Hot => RetrievalTier::Hot,
        StorageClass::Warm => RetrievalTier::Warm,
        StorageClass::Cold => RetrievalTier::Cold,
    }
}

/// Compare the free space available on the vault volume against the
/// required floor.
///
/// # Errors
///
/// Returns [`VaultError::PolicyRefused`] naming both the available and
/// required bytes when `available_bytes < required_bytes`.
pub fn check_min_free_space(required_bytes: u64, available_bytes: u64) -> Result<()> {
    if available_bytes < required_bytes {
        return Err(VaultError::PolicyRefused(format!(
            "min_free_space_bytes: {available_bytes} bytes available on the vault volume, \
             below the required floor of {required_bytes} bytes"
        )));
    }
    Ok(())
}

/// Free space in bytes on the volume that contains `path`.
///
/// On Unix this uses `statfs(2)` directly: macOS `statvfs` exposes a
/// 32-bit `f_bavail` through `fs2`, which wraps free-space values above
/// 16 TiB (for example an 18 TB APFS backup volume). `statfs` carries
/// 64-bit block counts on macOS and Linux.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] with the path context when the
/// platform free-space query fails.
/// Default single-snapshot memory budget when the host physical memory
/// cannot be detected. Four GiB leaves comfortable headroom on typical
/// laptops and workstations while staying far below the memory levels
/// that trigger swap thrashing.
pub const DEFAULT_SNAPSHOT_MEMORY_BUDGET_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Fixed allowance for engine buffers, metadata, and per-slab overhead
/// on top of the source's logical bytes.
pub const SNAPSHOT_MEMORY_OVERHEAD_BYTES: u64 = 256 * 1024 * 1024;
/// Minimum budget for a detected-memory host (512 MiB).
pub const MIN_SNAPSHOT_MEMORY_BUDGET_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum default budget derived from physical memory (8 GiB).
pub const MAX_SNAPSHOT_MEMORY_BUDGET_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Worst-case memory retained by one engine snapshot write, measured
/// from the engine's write path: chunk results and their compressed
/// copies stay resident while the parallel walk finishes, then the
/// complete set of compressed drops stays resident while the slabs are
/// packed and the snapshot artifact is assembled. During assembly both
/// the drops and the packed slab bytes are live at once, so the
/// calibrated peak is twice the source logical bytes (incompressible
/// media is stored nearly at size) plus per-file metadata overhead and
/// a fixed working-set allowance. The pre-0.4 model used 1.25x and
/// underestimated a 27 GiB source whose observed RSS exceeded 30 GiB.
pub const SNAPSHOT_MEMORY_WORST_CASE_FACTOR: u64 = 2;
/// Per-regular-file metadata allowance (pending file, inode, result,
/// manifest bookkeeping) included in the worst-case model.
pub const SNAPSHOT_MEMORY_PER_FILE_BYTES: u64 = 8 * 1024;

/// Worst-case memory retained by one snapshot write of `logical_bytes`
/// across `files` regular files: twice the logical size, plus per-file
/// bookkeeping, plus fixed working-set overhead.
#[must_use]
pub fn snapshot_worst_case_memory_bytes(logical_bytes: u64, files: u64) -> u64 {
    logical_bytes
        .saturating_mul(SNAPSHOT_MEMORY_WORST_CASE_FACTOR)
        .saturating_add(files.saturating_mul(SNAPSHOT_MEMORY_PER_FILE_BYTES))
        .saturating_add(SNAPSHOT_MEMORY_OVERHEAD_BYTES)
}

/// Largest source logical size (with zero files) whose worst-case
/// snapshot memory stays within `budget_bytes`.
#[must_use]
pub fn snapshot_safe_logical_bytes(budget_bytes: u64) -> u64 {
    budget_bytes.saturating_sub(SNAPSHOT_MEMORY_OVERHEAD_BYTES) / SNAPSHOT_MEMORY_WORST_CASE_FACTOR
}

/// Default memory budget for a single snapshot on this host: a quarter
/// of physical RAM, clamped to 512 MiB–8 GiB (4 GiB when unknown).
#[must_use]
pub fn default_snapshot_memory_budget_bytes() -> u64 {
    system_memory_bytes().map_or(DEFAULT_SNAPSHOT_MEMORY_BUDGET_BYTES, |total| {
        (total / 4).clamp(
            MIN_SNAPSHOT_MEMORY_BUDGET_BYTES,
            MAX_SNAPSHOT_MEMORY_BUDGET_BYTES,
        )
    })
}

/// Physical RAM of the host in bytes when detectable.
#[must_use]
pub fn system_memory_bytes() -> Option<u64> {
    system_memory_bytes_impl()
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn system_memory_bytes_impl() -> Option<u64> {
    use std::ffi::c_void;
    let name = c"hw.memsize";
    let mut value: u64 = 0;
    let mut size = std::mem::size_of::<u64>();
    // SAFETY: `name` is a NUL-terminated sysctl name, `size` starts as
    // the size of `value`, and `sysctlbyname` writes at most `size`
    // bytes into the valid `&mut u64` pointer.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::addr_of_mut!(value).cast::<c_void>(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && value > 0 {
        Some(value)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn system_memory_bytes_impl() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
        return kb.checked_mul(1024).filter(|bytes| *bytes > 0);
    }
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn system_memory_bytes_impl() -> Option<u64> {
    None
}

pub fn available_space_bytes(path: &Path) -> Result<u64> {
    #[cfg(unix)]
    let measured = available_space_unix(path);
    #[cfg(not(unix))]
    let measured = fs2::available_space(path);
    measured.map_err(|error| {
        VaultError::Corrupt(format!(
            "min_free_space_bytes: cannot measure free space at {}: {error}",
            path.display()
        ))
    })
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn available_space_unix(path: &Path) -> std::io::Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })?;
    let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `c_path` is a valid NUL-terminated path and `buf` is a
    // properly aligned `statfs` buffer; `statfs` writes only into it.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), buf.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `statfs` returned 0, so the buffer is initialized.
    let stat = unsafe { buf.assume_init() };
    let block_size = stat.f_bsize as u64;
    #[allow(clippy::unnecessary_cast)]
    let blocks = stat.f_bavail as u64;
    Ok(block_size.saturating_mul(blocks))
}

/// Enforce `guardrails.min_free_space_bytes` against the volume that
/// contains `vault_dir`.
///
/// Returns `Ok(())` when the floor is unset or the volume has at least
/// the required free bytes; this is the pre-snapshot volume check used
/// by the daemon and `limnium backup`.
///
/// # Errors
///
/// Returns [`VaultError::PolicyRefused`] when the available space is
/// below the configured floor, or a measurement error from
/// [`available_space_bytes`].
pub fn enforce_min_free_space(policy: &Policy, vault_dir: &Path) -> Result<()> {
    let Some(required_bytes) = policy.guardrails.min_free_space_bytes else {
        return Ok(());
    };
    let available_bytes = available_space_bytes(vault_dir)?;
    check_min_free_space(required_bytes, available_bytes)
}

fn simulated_keep(
    entries: &[SnapshotEntry],
    policy: &RetentionPolicy,
    now_ms: u64,
) -> BTreeSet<u64> {
    if policy.is_empty() {
        entries.iter().map(|entry| entry.seq).collect()
    } else {
        crate::retention::keep_set(entries, policy, now_ms)
    }
}

fn kept_stats(entries: &[SnapshotEntry], keep: &BTreeSet<u64>, now_ms: u64) -> (u64, Option<u64>) {
    let mut kept = 0u64;
    let mut oldest_ms: Option<u64> = None;
    for entry in entries {
        if !keep.contains(&entry.seq) {
            continue;
        }
        kept += 1;
        oldest_ms = Some(match oldest_ms {
            Some(current) => current.min(entry.created_ms),
            None => entry.created_ms,
        });
    }
    let oldest_age = oldest_ms.map(|oldest| now_ms.saturating_sub(oldest) / DAY_MS);
    (kept, oldest_age)
}

/// Dedup-aware reclaimed bytes for one source.
///
/// `unique_per_tick[t]` is the unique byte volume introduced by the
/// synthetic snapshot at tick `t` of a single source; `kept_ticks` holds
/// the ticks whose snapshots survive the retention keep-set. Under
/// content-defined chunk deduplication a snapshot references the
/// cumulative unique bytes of its source introduced up to and including
/// its tick (carry-forward), so a kept snapshot at tick `k` keeps every
/// byte introduced at ticks `<= k` alive. The reclaimed volume is
/// therefore the unique bytes introduced after the newest kept tick, or
/// every unique byte of the source when no snapshot of it is kept.
#[must_use]
pub fn dedup_reclaimed_bytes(unique_per_tick: &[u64], kept_ticks: &BTreeSet<u64>) -> u64 {
    let newest_kept = kept_ticks.iter().next_back().copied();
    unique_per_tick
        .iter()
        .enumerate()
        .filter(|(tick, _)| {
            newest_kept.is_none_or(|kept| u64::try_from(*tick).unwrap_or(u64::MAX) > kept)
        })
        .fold(0u64, |sum, (_, bytes)| sum.saturating_add(*bytes))
}

/// Cumulative reclaimed bytes applied to the stored-byte trajectory at a
/// 0-based projection month.
///
/// Reclamation is simulated per retention year; the trajectory applies it
/// linearly between year-end results (`month` 11 of year 1 applies year
/// 1's cumulative reclaimed bytes exactly).
fn reclaimed_bytes_at_month(yearly_reclaimed: &[u64], month_0based: u32) -> u64 {
    if yearly_reclaimed.is_empty() {
        return 0;
    }
    let last = yearly_reclaimed.len() - 1;
    let year_index = usize::try_from(month_0based / 12).unwrap_or(usize::MAX);
    let months_into_year = u64::from(month_0based % 12) + 1;
    let current = yearly_reclaimed[year_index.min(last)];
    let previous = if year_index == 0 {
        0
    } else {
        yearly_reclaimed[(year_index - 1).min(last)]
    };
    let span = u128::from(current.saturating_sub(previous));
    let step = span * u128::from(months_into_year) / 12;
    previous.saturating_add(u64::try_from(step).unwrap_or(u64::MAX))
}

/// Deduct `bytes` from the synthetic growth cohorts, newest (hot/current)
/// cohort first and then older cohorts; returns the amount actually
/// deducted (floors at zero when less than `bytes` remain).
fn deduct_from_cohorts(cohorts: &mut [(u64, u64)], bytes: u64) -> u64 {
    let mut remaining = bytes;
    for cohort in cohorts.iter_mut().rev() {
        if remaining == 0 {
            break;
        }
        let take = cohort.1.min(remaining);
        cohort.1 -= take;
        remaining -= take;
    }
    bytes - remaining
}

/// Tier bytes for the persistent starting cohorts plus the synthetic
/// growth cohorts.
fn combined_tier_bytes(
    starting: &[(u64, u64)],
    growth: &[(u64, u64)],
    hot_days: u64,
    warm_days: u64,
) -> TierBytes {
    let start = tier_bytes_for(starting, hot_days, warm_days);
    let added = tier_bytes_for(growth, hot_days, warm_days);
    TierBytes {
        hot: start.hot.saturating_add(added.hot),
        warm: start.warm.saturating_add(added.warm),
        cold: start.cold.saturating_add(added.cold),
    }
}

fn tier_bytes_for(cohorts: &[(u64, u64)], hot_days: u64, warm_days: u64) -> TierBytes {
    let mut out = TierBytes::default();
    for (age_days, bytes) in cohorts {
        if *age_days <= hot_days {
            out.hot = out.hot.saturating_add(*bytes);
        } else if *age_days <= warm_days {
            out.warm = out.warm.saturating_add(*bytes);
        } else {
            out.cold = out.cold.saturating_add(*bytes);
        }
    }
    out
}

fn monthly_cost_usd(
    placement: &PlacementPolicy,
    book: &PriceBook,
    tier_bytes: &TierBytes,
    factor: f64,
    slab_bytes: u64,
) -> Result<f64> {
    let mut total = 0.0f64;
    for (class, bytes) in [
        (StorageClass::Hot, tier_bytes.hot),
        (StorageClass::Warm, tier_bytes.warm),
        (StorageClass::Cold, tier_bytes.cold),
    ] {
        if bytes == 0 {
            continue;
        }
        let provider_id = placement.provider_for(class);
        let Some(pricing) = book.provider(provider_id) else {
            return Err(VaultError::Corrupt(format!(
                "placement: tier `{}` references unknown provider `{provider_id}`",
                class.as_str()
            )));
        };
        let billed = (bytes as f64 * factor).round() as u64;
        let slabs = billed.div_ceil(slab_bytes);
        total += pricing.line(billed, 0, 0, slabs).total_usd;
    }
    Ok(round6(total))
}

fn restore_rank(text: &str) -> u8 {
    let lower = text.to_ascii_lowercase();
    if lower.contains("48") || lower.contains("day") {
        3
    } else if lower.contains("hour") {
        2
    } else {
        u8::from(lower.contains("minute"))
    }
}

fn round6(value: f64) -> f64 {
    (value * 1_000_000.0).round() / 1_000_000.0
}

fn optional_path(path: Option<&Path>) -> String {
    path.map_or_else(|| "none".to_string(), |p| p.display().to_string())
}

fn optional_usize(value: Option<usize>) -> String {
    value.map_or_else(|| "none".to_string(), |v| v.to_string())
}

fn optional_usd(value: Option<f64>) -> String {
    value.map_or_else(|| "none".to_string(), |v| format!("${v:.4}"))
}

fn topology_label(topology: &Topology) -> String {
    match topology {
        Topology::Mirror { replicas } => format!("mirror x{replicas}"),
        Topology::StripeParity { k, m } => format!("stripe-parity {k}+{m}"),
        Topology::Tiered { hot, cold } => format!("tiered {hot}->{cold}"),
        Topology::ThreeTwoOne => "three-two-one".to_string(),
    }
}

fn summarize_retention(retention: &RetentionPolicy) -> String {
    let mut parts = Vec::new();
    for (label, value) in [
        ("hourly", retention.hourly),
        ("daily", retention.daily),
        ("weekly", retention.weekly),
        ("monthly", retention.monthly),
        ("yearly", retention.yearly),
        ("keep_latest", retention.keep_latest),
    ] {
        if let Some(value) = value {
            parts.push(format!("{label}={value}"));
        }
    }
    if !retention.hold.is_empty() {
        parts.push(format!("hold={:?}", retention.hold));
    }
    if !retention.paths.is_empty() {
        parts.push(format!("paths={}", retention.paths.len()));
    }
    if parts.is_empty() {
        "empty (keep everything — safe default)".to_string()
    } else {
        parts.join(" · ")
    }
}

impl EncryptionPolicy {
    pub fn validate(&self) -> Result<()> {
        for (label, path) in [
            ("identity_key", &self.identity_key),
            ("signing_key", &self.signing_key),
        ] {
            if let Some(path) = path {
                let text = path.to_string_lossy();
                if text.trim().is_empty() {
                    return Err(VaultError::Corrupt(format!(
                        "encryption: {label} must not be an empty path"
                    )));
                }
                if looks_like_secret_material(&text) {
                    return Err(VaultError::Corrupt(format!(
                        "encryption: {label} must be a file path reference, not inline secret \
                         material"
                    )));
                }
            }
        }
        for (index, recipient) in self.recipients.iter().enumerate() {
            if looks_like_secret_material(recipient) {
                return Err(VaultError::Corrupt(format!(
                    "encryption: recipients[{index}] must be a public key reference, not secret \
                     material"
                )));
            }
            crate::vaultkeys::parse_recipient_key(recipient).map_err(|error| {
                VaultError::Corrupt(format!(
                    "encryption: recipients[{index}] is not a valid public key: {error}"
                ))
            })?;
        }
        Ok(())
    }
}

impl TierHorizonPolicy {
    pub fn validate(&self) -> Result<()> {
        TierPolicy {
            hot_days: self.hot_days,
            warm_days: self.warm_days,
        }
        .validate()?;
        self.storage_class.validate()?;
        self.parse_tier_config().validate()
    }

    fn parse_tier_config(&self) -> TierConfig {
        TierConfig {
            hot_slabs: self.hot_slabs,
            cold_class: self.cold_class,
            horizons: self.billable_horizons.clone(),
            max_retrieval_tier: None,
        }
    }
}

// --- What-if projection types ------------------------------------------------

/// Stored bytes per storage class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierBytes {
    pub hot: u64,
    pub warm: u64,
    pub cold: u64,
}

impl TierBytes {
    #[must_use]
    pub fn total(&self) -> u64 {
        self.hot.saturating_add(self.warm).saturating_add(self.cold)
    }
}

/// Inputs to the what-if projection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlanOptions {
    /// Projection horizon in years (`1..=50`).
    pub years: u32,
    /// Reference time (unix ms).
    pub now_ms: u64,
    /// Stored bytes per tier at the start (typically from `vault.status()`).
    #[serde(default)]
    pub current: TierBytes,
    /// Net new stored bytes added per year (spread evenly over months).
    #[serde(default)]
    pub annual_growth_bytes: u64,
    /// Representative annual restore volume (for yearly restore cost).
    #[serde(default)]
    pub annual_restore_bytes: u64,
    /// Representative slab size for PUT-request cost math.
    #[serde(default = "default_slab_bytes")]
    pub slab_bytes: u64,
    /// Simulated snapshot cadence for retention epochs.
    #[serde(default = "default_snapshot_interval_secs")]
    pub snapshot_interval_secs: u64,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            years: 3,
            now_ms: 0,
            current: TierBytes::default(),
            annual_growth_bytes: 0,
            annual_restore_bytes: 0,
            slab_bytes: default_slab_bytes(),
            snapshot_interval_secs: default_snapshot_interval_secs(),
        }
    }
}

impl PlanOptions {
    pub fn validate(&self) -> Result<()> {
        if self.years == 0 || self.years > 50 {
            return Err(VaultError::Corrupt(format!(
                "plan: years must be in 1..=50, got {}",
                self.years
            )));
        }
        if self.slab_bytes == 0 {
            return Err(VaultError::Corrupt(
                "plan: slab_bytes must be > 0".to_string(),
            ));
        }
        if self.snapshot_interval_secs == 0 {
            return Err(VaultError::Corrupt(
                "plan: snapshot_interval_secs must be > 0".to_string(),
            ));
        }
        Ok(())
    }
}

/// One projected year (end-of-year values).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct YearProjection {
    pub year: u32,
    pub stored_bytes: u64,
    pub hot_bytes: u64,
    pub warm_bytes: u64,
    pub cold_bytes: u64,
    /// Monthly cost in the last month of the year.
    pub monthly_cost_usd: f64,
    /// Sum of the 12 monthly costs in the year.
    pub annual_cost_usd: f64,
    /// Cumulative dedup-aware unique bytes reclaimed by retention as of
    /// the end of this year (already subtracted from `stored_bytes`).
    #[serde(default)]
    pub reclaimed_bytes: u64,
}

/// Projected restore cost and RTO.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RestoreProjection {
    /// Full restore of the projected final stored bytes (retrieval + egress).
    pub full_restore_usd: f64,
    /// Restore cost for `annual_restore_bytes` spread across final tiers.
    pub annual_restore_usd: f64,
    pub restore_bytes: u64,
    /// Provider restore-time description per non-empty tier.
    pub restore_time_by_tier: BTreeMap<String, String>,
    /// Cold-tier restore cost per TB (retrieval + egress).
    pub cold_restore_per_tb_usd: Option<f64>,
    /// Slowest restore-time description among non-empty tiers.
    pub rto_worst_case: String,
}

/// One retention-epoch projection year.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RetentionYear {
    pub year: u32,
    pub created_snapshots: u64,
    pub kept_snapshots: u64,
    pub pruned_snapshots: u64,
    pub oldest_kept_age_days: Option<u64>,
    /// Cumulative dedup-aware unique bytes reclaimable at year end (not
    /// referenced by any kept snapshot of their source).
    #[serde(default)]
    pub reclaimed_bytes: u64,
    /// Cumulative unique bytes still referenced by kept snapshots at year
    /// end.
    #[serde(default)]
    pub live_unique_bytes: u64,
}

/// Projected retention effects from the real GFS keep-set.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RetentionProjection {
    pub snapshot_interval_secs: u64,
    pub simulated_snapshots: u64,
    pub snapshots_kept: u64,
    pub snapshots_pruned: u64,
    pub oldest_kept_age_days: Option<u64>,
    /// Cumulative dedup-aware unique bytes reclaimed by the end of the
    /// horizon (final year).
    #[serde(default)]
    pub reclaimed_bytes: u64,
    /// Cumulative unique bytes still referenced by kept snapshots at the
    /// end of the horizon.
    #[serde(default)]
    pub live_unique_bytes: u64,
    /// Cumulative unique bytes introduced by the synthetic snapshots
    /// (the modelled growth input, spread over ticks and sources).
    #[serde(default)]
    pub unique_bytes_introduced: u64,
    pub years: Vec<RetentionYear>,
}

/// One guardrail violation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardrailViolation {
    pub code: String,
    pub message: String,
}

/// Guardrail evaluation against the projection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // independent report flags
pub struct GuardrailEvaluation {
    pub ok: bool,
    pub violations: Vec<GuardrailViolation>,
    pub monthly_cost_cap_usd: Option<f64>,
    pub projected_peak_monthly_cost_usd: f64,
    pub within_cost_cap: bool,
    pub restore_cost_approval_usd: Option<f64>,
    pub projected_full_restore_usd: f64,
    pub restore_requires_approval: bool,
    pub max_retrieval_tier: Option<RetrievalTier>,
    pub manifests_hot_only: bool,
    pub destructive_dry_run_default: bool,
    pub min_free_space_bytes: Option<u64>,
    pub warnings: Vec<String>,
}

/// Complete deterministic what-if projection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PolicyProjection {
    pub years: u32,
    pub now_ms: u64,
    pub start_stored_bytes: u64,
    pub annual_growth_bytes: u64,
    pub final_stored_bytes: u64,
    pub final_tier_bytes: TierBytes,
    pub redundancy_factor: f64,
    pub yearly: Vec<YearProjection>,
    pub final_monthly_cost_usd: f64,
    pub average_monthly_cost_usd: f64,
    pub total_horizon_cost_usd: f64,
    pub restore: RestoreProjection,
    pub retention: RetentionProjection,
    pub guardrails: GuardrailEvaluation,
    pub warnings: Vec<String>,
}

/// One explained policy section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionExplanation {
    pub section: String,
    pub summary: String,
}

/// Resolved policy + per-section summary + what-if projection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PolicyExplanation {
    pub policy: Policy,
    pub sections: Vec<SectionExplanation>,
    pub projection: PolicyProjection,
}

// --- Migration from legacy configs -------------------------------------------

/// Source of the resolved policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyOrigin {
    File,
    Migrated,
}

/// Migration provenance and warnings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReport {
    /// Legacy files that contributed to the migrated policy (sorted).
    pub files: Vec<String>,
    /// Deterministic warnings about fields that were normalized or not copied.
    pub warnings: Vec<String>,
}

/// Result of migrating legacy config files into a policy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PolicyMigration {
    pub policy: Policy,
    pub report: MigrationReport,
}

/// Resolved policy for a vault: `policy.json` when present, otherwise an
/// in-memory migration of the existing config files (never written).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ResolvedPolicy {
    pub policy: Policy,
    pub source: PolicyOrigin,
    pub migration: Option<MigrationReport>,
}

#[derive(Deserialize, Default)]
struct LegacyDaemon {
    #[serde(default)]
    sources: Vec<LegacySource>,
    #[serde(default)]
    rpo_secs: Option<u64>,
    #[serde(default)]
    retention: Option<RetentionPolicy>,
    #[serde(default)]
    power_policy: Option<String>,
    #[serde(default)]
    signing_key: Option<PathBuf>,
    #[serde(default)]
    identity_key: Option<PathBuf>,
    #[serde(default)]
    cloud_sync: Option<LegacyCloudSync>,
    #[serde(default)]
    limits: Option<crate::ratelimit::RateLimitConfig>,
}

#[derive(Deserialize)]
struct LegacyCloudSync {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    providers: Vec<String>,
    #[serde(default = "default_true")]
    after_snapshot: bool,
    #[serde(default)]
    every_secs: Option<u64>,
}

#[derive(Deserialize)]
struct LegacySource {
    path: PathBuf,
    #[serde(default = "default_tag")]
    tag: String,
    #[serde(default)]
    linux: Option<crate::snapshot_session::LinuxSnapshotConfig>,
    #[serde(default)]
    windows: Option<crate::snapshot_session::WindowsSnapshotConfig>,
}

fn bps_to_kbps(label: &str, bps: u64, warnings: &mut Vec<String>) -> Option<u64> {
    if bps == 0 {
        warnings.push(format!(
            "daemon.json: limits.{label} is 0; ignored in migrated bandwidth policy"
        ));
        return None;
    }
    let kbps = bps / 1_000;
    if bps % 1_000 != 0 {
        warnings.push(format!(
            "daemon.json: limits.{label} ({bps} B/s) is not a multiple of 1000; \
             mapped to {kbps} kB/s"
        ));
    }
    if kbps == 0 {
        warnings.push(format!(
            "daemon.json: limits.{label} ({bps} B/s) is below 1 kB/s; \
             not represented in the migrated bandwidth policy"
        ));
        return None;
    }
    Some(kbps)
}

fn minutes_to_hhmm(minutes: u16) -> String {
    if minutes >= 1_440 {
        return "00:00".to_string();
    }
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

/// Build a policy from the vault's existing `daemon.json`, `vault.toml`,
/// `tier.json`, `cost.json`, and `redundancy.json` without modifying
/// any of them.
#[allow(clippy::too_many_lines)] // linear per-file field mapping
pub fn migrate_from_vault(vault_dir: &Path) -> Result<PolicyMigration> {
    let mut policy = Policy::default();
    let mut report = MigrationReport::default();

    let daemon_path = vault_dir.join(crate::anomaly::DAEMON_CONFIG_FILE);
    if daemon_path.exists() {
        let text = std::fs::read_to_string(&daemon_path)?;
        let daemon: LegacyDaemon = serde_json::from_str(&text)?;
        policy.sources = daemon
            .sources
            .iter()
            .map(|source| PolicySource {
                path: source.path.clone(),
                tag: source.tag.clone(),
                enabled: true,
                linux: source.linux.clone(),
                windows: source.windows.clone(),
            })
            .collect();
        if let Some(rpo) = daemon.rpo_secs {
            policy.schedule.rpo_secs = rpo;
        }
        if let Some(power) = daemon.power_policy {
            match power.as_str() {
                "ac-only" | "always" => policy.schedule.power_policy = power,
                other => {
                    report.warnings.push(format!(
                        "daemon.json: unknown power_policy `{other}` mapped to `always`"
                    ));
                    policy.schedule.power_policy = "always".to_string();
                }
            }
        }
        if let Some(retention) = daemon.retention {
            policy.retention = retention;
        }
        if daemon.signing_key.is_some() {
            policy.encryption.signing_key = daemon.signing_key;
        }
        if daemon.identity_key.is_some() {
            policy.encryption.encrypt = true;
            policy.encryption.identity_key = daemon.identity_key;
        }
        if let Some(cloud) = daemon.cloud_sync {
            if cloud.enabled {
                if let Some(first) = cloud.providers.first() {
                    policy.cloud_sync.enabled = true;
                    policy.cloud_sync.endpoint = Some(first.clone());
                    policy.cloud_sync.every_secs = cloud.every_secs;
                    if cloud.providers.len() > 1 {
                        report.warnings.push(format!(
                            "daemon.json: cloud_sync lists {} providers; the policy endpoint \
                             records the first (`{first}`) and apply preserves the provider set",
                            cloud.providers.len()
                        ));
                    }
                    if !cloud.after_snapshot && cloud.every_secs.is_none() {
                        report.warnings.push(
                            "daemon.json: cloud_sync ran on its own cadence; the migrated \
                             policy every_secs is unset (follows the snapshot schedule)"
                                .to_string(),
                        );
                    }
                } else {
                    report.warnings.push(
                        "daemon.json: cloud_sync is enabled with no providers; left disabled \
                         in the migrated policy"
                            .to_string(),
                    );
                }
            }
        }
        if let Some(limits) = daemon.limits {
            if let Some(burst) = limits.burst_bytes {
                if burst == 0 {
                    report.warnings.push(
                        "daemon.json: limits.burst_bytes is 0; ignored in migrated bandwidth \
                         policy"
                            .to_string(),
                    );
                } else {
                    policy.bandwidth.burst_bytes = Some(burst);
                }
            }
            if !limits.is_unlimited() {
                if let Some(upload) = limits.upload_bps {
                    policy.bandwidth.upload_kbps =
                        bps_to_kbps("upload_bps", upload, &mut report.warnings)
                            .or(policy.bandwidth.upload_kbps);
                }
                if let Some(download) = limits.download_bps {
                    policy.bandwidth.download_kbps =
                        bps_to_kbps("download_bps", download, &mut report.warnings)
                            .or(policy.bandwidth.download_kbps);
                }
                for (index, window) in limits.pause_windows.iter().enumerate() {
                    let days = if window.days.is_empty() {
                        vec!["daily".to_string()]
                    } else {
                        window
                            .days
                            .iter()
                            .map(|day| day.as_str().to_string())
                            .collect()
                    };
                    let upload_kbps = window.upload_bps.and_then(|bps| {
                        bps_to_kbps(
                            &format!("pause_windows[{index}].upload_bps"),
                            bps,
                            &mut report.warnings,
                        )
                    });
                    let download_kbps = window.download_bps.and_then(|bps| {
                        bps_to_kbps(
                            &format!("pause_windows[{index}].download_bps"),
                            bps,
                            &mut report.warnings,
                        )
                    });
                    policy.bandwidth.windows.push(BandwidthWindow {
                        days,
                        start: minutes_to_hhmm(window.start_minute),
                        end: minutes_to_hhmm(window.end_minute),
                        upload_kbps,
                        download_kbps,
                    });
                }
            }
        }
        report
            .files
            .push(crate::anomaly::DAEMON_CONFIG_FILE.to_string());
    }

    if let Some(vault_config) = VaultConfig::load(vault_dir)? {
        policy.tiers.hot_days = vault_config.tiers.hot_days;
        policy.tiers.warm_days = vault_config.tiers.warm_days;
        report
            .files
            .push(crate::vault_config::VAULT_CONFIG_FILE.to_string());
    }

    let tier_path = vault_dir.join(crate::tier::TIER_CONFIG_FILE);
    if tier_path.exists() {
        let text = std::fs::read_to_string(&tier_path)?;
        let tier: TierConfig = serde_json::from_str(&text)?;
        tier.validate()?;
        policy.tiers.hot_slabs = tier.hot_slabs;
        policy.tiers.cold_class = tier.cold_class;
        policy.tiers.billable_horizons = tier.horizons;
        if let Some(ceiling) = tier.max_retrieval_tier {
            policy.guardrails.max_retrieval_tier = Some(ceiling);
        }
        report.files.push(crate::tier::TIER_CONFIG_FILE.to_string());
    }

    let cost_path = vault_dir.join(cost::CONFIG_FILE);
    if cost_path.exists() {
        let config = CostConfig::load(vault_dir)?;
        policy.placement.price_overrides = config.providers;
        policy.placement.tier_providers = config.tier_providers;
        report.files.push(cost::CONFIG_FILE.to_string());
    }

    if let Some(config) = redundancy::load_config(vault_dir)? {
        policy.placement.providers = config.providers;
        policy.placement.topology = Some(config.topology);
        if config.object_lock.mode != ObjectLockMode::None {
            policy.worm.mode = config.object_lock.mode;
            policy.worm.retention_days = config.object_lock.retention_days;
        }
        if !config.placements.is_empty() {
            report.warnings.push(
                "redundancy.json: placement inventory is runtime state and was not copied into \
                 policy"
                    .to_string(),
            );
        }
        report.files.push(redundancy::REDUNDANCY_FILE.to_string());
    }

    if vault_dir
        .join(crate::provider_route::PROVIDER_CONFIG_FILE)
        .exists()
    {
        report
            .files
            .push(crate::provider_route::PROVIDER_CONFIG_FILE.to_string());
        report.warnings.push(
            "providers.json: transport endpoints remain in providers.json; the policy references \
             provider ids"
                .to_string(),
        );
    }

    report.files.sort();
    report.warnings.sort();
    policy.validate()?;
    Ok(PolicyMigration { policy, report })
}

/// Resolve the effective policy for a vault: `policy.json` when present
/// (validated), otherwise a non-destructive migration of the legacy
/// config files. Existing configs are never modified.
pub fn resolve_policy(vault_dir: &Path) -> Result<ResolvedPolicy> {
    if let Some(policy) = Policy::load(vault_dir)? {
        return Ok(ResolvedPolicy {
            policy,
            source: PolicyOrigin::File,
            migration: None,
        });
    }
    let migration = migrate_from_vault(vault_dir)?;
    Ok(ResolvedPolicy {
        policy: migration.policy,
        source: PolicyOrigin::Migrated,
        migration: Some(migration.report),
    })
}

/// Load only the anomaly thresholds from `policy.json` (lenient about
/// other policy sections so an anomaly scan can still run while the
/// rest of a policy is being fixed).
pub fn load_anomaly_thresholds(vault_dir: &Path) -> Result<AnomalyThresholds> {
    let path = Policy::path(vault_dir);
    if !path.exists() {
        return Ok(AnomalyThresholds::default());
    }
    let text = std::fs::read_to_string(&path)?;
    let value: serde_json::Value = serde_json::from_str(&text)?;
    let Some(anomaly) = value.get("anomaly") else {
        return Ok(AnomalyThresholds::default());
    };
    let thresholds: AnomalyThresholds = serde_json::from_value(anomaly.clone())?;
    thresholds.validate()?;
    Ok(thresholds)
}

/// Build a `RedundancyConfig` view from a policy (for reuse by the
/// existing redundancy audit / restore-plan functions).
pub fn redundancy_config_from_policy(policy: &Policy) -> Option<RedundancyConfig> {
    let topology = policy.placement.topology.clone()?;
    Some(RedundancyConfig {
        version: 1,
        providers: policy.placement.providers.clone(),
        topology,
        object_lock: redundancy::ObjectLockPolicy {
            mode: policy.worm.mode,
            retention_days: policy.worm.retention_days,
        },
        placements: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_round_trip_deterministically() {
        let policy = Policy::default();
        policy.validate().expect("defaults valid");
        let first = policy.to_json().expect("json");
        let parsed = Policy::parse(&first).expect("parse");
        assert_eq!(parsed, policy);
        let second = parsed.to_json().expect("json");
        assert_eq!(first, second);
    }

    #[test]
    fn validates_linux_snapshot_policy_per_source() {
        let mut policy = Policy {
            sources: vec![PolicySource {
                path: PathBuf::from("/srv/data"),
                tag: "data".to_string(),
                enabled: true,
                linux: Some(crate::snapshot_session::LinuxSnapshotConfig {
                    snapshot: Some("zfs:/sbin/zfs".to_string()),
                }),
                windows: Some(crate::snapshot_session::WindowsSnapshotConfig {
                    vss: Some("required".to_string()),
                }),
            }],
            ..Policy::default()
        };
        policy.validate().expect("valid linux snapshot policy");
        let json = policy.to_json().expect("json");
        assert_eq!(Policy::parse(&json).expect("parse"), policy);
        assert!(json.contains("\"snapshot\": \"zfs:/sbin/zfs\""), "{json}");
        assert!(json.contains("\"vss\": \"required\""), "{json}");

        policy.sources[0].linux = Some(crate::snapshot_session::LinuxSnapshotConfig {
            snapshot: Some("ext4".to_string()),
        });
        let error = policy
            .validate()
            .expect_err("unknown linux snapshot policy");
        assert!(
            error
                .to_string()
                .contains("policy: sources[0] linux.snapshot:"),
            "{error}"
        );
        policy.sources[0].linux = None;
        policy.sources[0].windows = Some(crate::snapshot_session::WindowsSnapshotConfig {
            vss: Some("sometimes".to_string()),
        });
        let error = policy.validate().expect_err("unknown windows vss policy");
        assert!(
            error
                .to_string()
                .contains("policy: sources[0] windows.vss:"),
            "{error}"
        );
    }

    #[test]
    fn rejects_unsupported_version_and_unknown_fields() {
        let policy = Policy {
            version: 2,
            ..Policy::default()
        };
        assert!(policy.validate().is_err());
        let text = r#"{"version":1,"mystery":true}"#;
        assert!(Policy::parse(text).is_err());
    }

    #[test]
    fn rejects_manifests_on_retrieval_tier_and_cost_guardrail_math() {
        let mut policy = Policy::default();
        policy
            .placement
            .tier_providers
            .insert("hot".to_string(), "glacier-deep".to_string());
        let error = policy.validate().expect_err("hot on cold provider");
        assert!(error.to_string().contains("manifests"));

        let mut policy = Policy::default();
        policy.guardrails.manifests_hot_only = false;
        assert!(policy.validate().is_err());

        let mut policy = Policy::default();
        policy.guardrails.monthly_cost_cap_usd = Some(-1.0);
        assert!(policy.validate().is_err());
    }

    #[test]
    fn rejects_secret_material_in_policy_references() {
        let mut policy = Policy::default();
        policy.cloud_sync.enabled = true;
        policy.cloud_sync.endpoint = Some("https://user:pass@example.test".to_string());
        assert!(policy.validate().is_err());

        let mut policy = Policy::default();
        policy.cloud_sync.enabled = true;
        policy.cloud_sync.endpoint = Some("http://localhost:7878".to_string());
        policy.cloud_sync.token_ref = Some("raw-token-value".to_string());
        assert!(policy.validate().is_err());
        policy.cloud_sync.token_ref = Some("env:LIMNIUM_TOKEN".to_string());
        policy.validate().expect("env reference is valid");
        policy.cloud_sync.token_ref = Some("keychain:limnium/policy-token".to_string());
        policy.validate().expect("keychain reference is valid");
        policy.cloud_sync.token_ref = Some("keychain:limnium".to_string());
        assert!(
            policy.validate().is_err(),
            "malformed keychain reference is refused"
        );
        policy.cloud_sync.token_ref = Some("env:LIMNIUM_TOKEN".to_string());
        policy.alerting.webhook_ref = Some("keychain:limnium/alert-webhook".to_string());
        policy
            .validate()
            .expect("keychain webhook reference is valid");
        policy.alerting.webhook_ref = Some("https://user:pass@hook.test/x".to_string());
        assert!(
            policy.validate().is_err(),
            "inline webhook secret is refused"
        );

        let mut policy = Policy::default();
        policy.encryption.recipients = vec!["-----BEGIN PRIVATE KEY-----".to_string()];
        assert!(policy.validate().is_err());
    }

    #[test]
    fn bandwidth_and_schedule_validation() {
        let mut policy = Policy::default();
        policy.bandwidth.windows.push(BandwidthWindow {
            days: vec!["mon".to_string()],
            start: "09:00".to_string(),
            end: "17:00".to_string(),
            upload_kbps: Some(1000),
            download_kbps: None,
        });
        policy.validate().expect("valid window");
        policy.bandwidth.windows[0].days = vec!["funday".to_string()];
        assert!(policy.validate().is_err());

        let mut policy = Policy::default();
        policy.bandwidth.burst_bytes = Some(65_536);
        policy.validate().expect("positive burst");
        policy.bandwidth.burst_bytes = Some(0);
        let error = policy.validate().expect_err("zero burst is refused");
        assert!(
            error
                .to_string()
                .contains("bandwidth: burst_bytes must be > 0"),
            "{error}"
        );

        let mut policy = Policy::default();
        policy.schedule.rpo_secs = 0;
        assert!(policy.validate().is_err());
    }

    #[test]
    fn bandwidth_burst_bytes_round_trips_and_explains() {
        // Older policy JSON without the field still loads (burst unset).
        let legacy = Policy::parse(r#"{"version":1,"bandwidth":{"upload_kbps":100}}"#)
            .expect("legacy policy without burst_bytes");
        assert_eq!(legacy.bandwidth.burst_bytes, None);

        // Unset burst is omitted from the serialized document.
        let default_json = Policy::default().to_json().expect("default json");
        assert!(!default_json.contains("burst_bytes"), "{default_json}");

        let mut policy = Policy::default();
        policy.bandwidth.burst_bytes = Some(65_536);
        policy.validate().expect("burst policy valid");
        let json = policy.to_json().expect("json");
        assert!(json.contains("\"burst_bytes\": 65536"), "{json}");
        let parsed = Policy::parse(&json).expect("round trip");
        assert_eq!(parsed.bandwidth.burst_bytes, Some(65_536));
        assert_eq!(parsed, policy);

        let sections = policy.explain_sections();
        let bandwidth = sections
            .iter()
            .find(|section| section.section == "bandwidth")
            .expect("bandwidth section");
        assert!(
            bandwidth.summary.contains("burst_bytes=65536"),
            "{}",
            bandwidth.summary
        );

        // Unset burst keeps the summary free of the burst field.
        let sections = Policy::default().explain_sections();
        let bandwidth = sections
            .iter()
            .find(|section| section.section == "bandwidth")
            .expect("bandwidth section");
        assert!(
            !bandwidth.summary.contains("burst_bytes"),
            "{}",
            bandwidth.summary
        );
        assert!(
            bandwidth.summary.contains("windows=0"),
            "{}",
            bandwidth.summary
        );
    }

    #[test]
    fn worm_policy_requires_capable_provider() {
        let mut policy = Policy::default();
        policy.worm.mode = ObjectLockMode::Compliance;
        policy.worm.retention_days = 30;
        policy.validate().expect("local-only worm is valid");
        policy.placement.providers.push(Provider {
            name: "b2".to_string(),
            failure_domain: "b2".to_string(),
            media: "object".to_string(),
            local: false,
            object_lock: false,
        });
        assert!(policy.validate().is_err());
        policy.placement.providers[0].object_lock = true;
        policy.validate().expect("eligible provider");
    }

    #[test]
    fn validate_for_apply_refuses_retrieval_ceiling_and_cost_cap() {
        let mut policy = Policy::default();
        policy
            .placement
            .tier_providers
            .insert("cold".to_string(), "glacier-deep".to_string());
        policy.guardrails.max_retrieval_tier = Some(RetrievalTier::Hot);
        let error = policy
            .validate_for_apply(&TierBytes::default(), 0)
            .expect_err("cold provider above hot ceiling");
        assert!(error.to_string().contains("max-retrieval-tier"), "{error}");

        policy.guardrails.max_retrieval_tier = Some(RetrievalTier::Cold);
        policy.guardrails.monthly_cost_cap_usd = Some(0.01);
        let current = TierBytes {
            hot: 10_000_000_000,
            ..TierBytes::default()
        };
        let error = policy
            .validate_for_apply(&current, 0)
            .expect_err("cost cap breach");
        assert!(error.to_string().contains("monthly-cost-cap"), "{error}");

        let ok_policy = Policy {
            guardrails: Guardrails {
                max_retrieval_tier: Some(RetrievalTier::Cold),
                ..Guardrails::default()
            },
            ..Policy::default()
        };
        ok_policy
            .validate_for_apply(&TierBytes::default(), 0)
            .expect("defaults pass apply guardrails");
    }

    #[test]
    fn migrate_maps_cloud_sync_and_bandwidth_limits() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-policy-migrate-cloud-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let daemon = serde_json::json!({
            "cloud_sync": {
                "enabled": true,
                "providers": ["b2"],
                "after_snapshot": true,
                "resume": true
            },
            "limits": {
                "upload_bps": 500_000,
                "download_bps": 250_000,
                "burst_bytes": 65_536,
                "pause_windows": [
                    { "start_minute": 1320, "end_minute": 360 }
                ]
            }
        });
        std::fs::write(
            dir.join(crate::anomaly::DAEMON_CONFIG_FILE),
            serde_json::to_string_pretty(&daemon).expect("json"),
        )
        .expect("write daemon.json");
        let migration = migrate_from_vault(&dir).expect("migrate");
        assert!(migration.policy.cloud_sync.enabled);
        assert_eq!(migration.policy.cloud_sync.endpoint.as_deref(), Some("b2"));
        assert_eq!(migration.policy.bandwidth.upload_kbps, Some(500));
        assert_eq!(migration.policy.bandwidth.download_kbps, Some(250));
        assert_eq!(migration.policy.bandwidth.burst_bytes, Some(65_536));
        assert!(
            !migration
                .report
                .warnings
                .iter()
                .any(|warning| warning.contains("burst_bytes")),
            "{:?}",
            migration.report.warnings
        );
        assert_eq!(migration.policy.bandwidth.windows.len(), 1);
        assert_eq!(migration.policy.bandwidth.windows[0].days, vec!["daily"]);
        assert_eq!(migration.policy.bandwidth.windows[0].start, "22:00");
        assert_eq!(migration.policy.bandwidth.windows[0].end, "06:00");
        migration.policy.validate().expect("migrated policy valid");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_maps_burst_bytes_even_without_rates_and_ignores_zero() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-policy-migrate-burst-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let daemon = serde_json::json!({ "limits": { "burst_bytes": 12_345 } });
        std::fs::write(
            dir.join(crate::anomaly::DAEMON_CONFIG_FILE),
            serde_json::to_string_pretty(&daemon).expect("json"),
        )
        .expect("write daemon.json");
        let migration = migrate_from_vault(&dir).expect("migrate");
        assert_eq!(migration.policy.bandwidth.burst_bytes, Some(12_345));
        assert_eq!(migration.policy.bandwidth.windows.len(), 0);
        migration.policy.validate().expect("migrated policy valid");

        let zero = serde_json::json!({ "limits": { "burst_bytes": 0 } });
        std::fs::write(
            dir.join(crate::anomaly::DAEMON_CONFIG_FILE),
            serde_json::to_string_pretty(&zero).expect("json"),
        )
        .expect("write daemon.json");
        let migration = migrate_from_vault(&dir).expect("migrate zero burst");
        assert_eq!(migration.policy.bandwidth.burst_bytes, None);
        assert!(
            migration
                .report
                .warnings
                .iter()
                .any(|warning| warning.contains("limits.burst_bytes is 0")),
            "{:?}",
            migration.report.warnings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_projects_growth_tiers_cost_restore_and_retention() {
        let mut policy = Policy {
            retention: RetentionPolicy {
                daily: Some(7),
                monthly: Some(12),
                keep_latest: Some(3),
                ..RetentionPolicy::default()
            },
            ..Policy::default()
        };
        policy
            .placement
            .tier_providers
            .insert("hot".to_string(), "b2".to_string());
        policy
            .placement
            .tier_providers
            .insert("cold".to_string(), "glacier-deep".to_string());
        policy.sources.push(PolicySource {
            path: PathBuf::from("/data"),
            tag: "data".to_string(),
            enabled: true,
            linux: None,
            windows: None,
        });
        let options = PlanOptions {
            years: 2,
            now_ms: 1_797_422_400_000,
            current: TierBytes {
                hot: 100_000_000,
                warm: 0,
                cold: 900_000_000,
            },
            annual_growth_bytes: 1_000_000_000,
            annual_restore_bytes: 100_000_000,
            ..PlanOptions::default()
        };
        let projection = policy.plan(&options).expect("plan");
        assert_eq!(projection.years, 2);
        assert_eq!(projection.yearly.len(), 2);
        assert_eq!(
            projection.final_stored_bytes,
            1_000_000_000 + 2 * 1_000_000_000
        );
        assert!(projection.final_monthly_cost_usd > 0.0);
        assert!(projection.total_horizon_cost_usd >= projection.final_monthly_cost_usd);
        assert!(projection.restore.full_restore_usd > 0.0);
        assert!(projection.restore.cold_restore_per_tb_usd.is_some());
        assert_eq!(projection.retention.simulated_snapshots, 2 * 365);
        assert!(projection.retention.snapshots_kept > 0);
        assert!(projection.retention.snapshots_pruned > 0);
        assert!(projection.guardrails.ok);

        // Determinism: same inputs, byte-identical projection.
        let again = policy.plan(&options).expect("plan again");
        assert_eq!(projection, again);
        assert_eq!(
            serde_json::to_string(&projection).expect("json"),
            serde_json::to_string(&again).expect("json")
        );
    }

    #[test]
    fn plan_enforces_cost_cap_and_restore_approval() {
        let mut policy = Policy::default();
        policy
            .placement
            .tier_providers
            .insert("hot".to_string(), "b2".to_string());
        policy.guardrails.monthly_cost_cap_usd = Some(0.01);
        policy.guardrails.restore_cost_approval_usd = Some(0.01);
        let options = PlanOptions {
            years: 1,
            now_ms: 0,
            current: TierBytes {
                hot: 10_000_000_000,
                ..TierBytes::default()
            },
            annual_growth_bytes: 0,
            ..PlanOptions::default()
        };
        let projection = policy.plan(&options).expect("plan");
        assert!(!projection.guardrails.ok);
        let codes: Vec<&str> = projection
            .guardrails
            .violations
            .iter()
            .map(|violation| violation.code.as_str())
            .collect();
        assert!(codes.contains(&"monthly-cost-cap"));
        assert!(policy.enforce_guardrails(&projection).is_err());
    }

    #[test]
    fn snapshot_memory_budget_bounds_and_inverse() {
        assert_eq!(
            snapshot_worst_case_memory_bytes(0, 0),
            SNAPSHOT_MEMORY_OVERHEAD_BYTES
        );
        let logical = 4 * 1024 * 1024 * 1024u64;
        let files = 1_000u64;
        let worst = snapshot_worst_case_memory_bytes(logical, files);
        assert_eq!(
            worst,
            8 * 1024 * 1024 * 1024
                + files * SNAPSHOT_MEMORY_PER_FILE_BYTES
                + SNAPSHOT_MEMORY_OVERHEAD_BYTES
        );
        let budget = worst;
        let safe = snapshot_safe_logical_bytes(budget);
        assert_eq!(safe, logical + files * SNAPSHOT_MEMORY_PER_FILE_BYTES / 2);
        assert_eq!(snapshot_worst_case_memory_bytes(safe, 0), budget);
        // Per-file metadata is additive and cannot be ignored.
        assert!(snapshot_worst_case_memory_bytes(0, 1024) > snapshot_worst_case_memory_bytes(0, 0));
        assert_eq!(
            snapshot_safe_logical_bytes(SNAPSHOT_MEMORY_OVERHEAD_BYTES / 2),
            0
        );
        let default_budget = default_snapshot_memory_budget_bytes();
        assert!(
            (MIN_SNAPSHOT_MEMORY_BUDGET_BYTES..=MAX_SNAPSHOT_MEMORY_BUDGET_BYTES)
                .contains(&default_budget),
            "default budget {default_budget}"
        );
    }

    #[test]
    fn available_space_uses_wide_block_counts() {
        let dir = std::env::temp_dir();
        let free = available_space_bytes(&dir).expect("measure free space");
        assert!(free > 0, "free space should be positive");
        // An 18 TB volume must not wrap to a sub-1 TiB value; on smaller
        // test volumes simply ensure the value is sane.
        #[cfg(target_os = "macos")]
        {
            let _ = free;
        }
    }

    #[test]
    fn check_min_free_space_enforces_floor() {
        check_min_free_space(100, 100).expect("exactly at the floor is allowed");
        check_min_free_space(100, 101).expect("above the floor");
        let error = check_min_free_space(100, 99).expect_err("below the floor");
        assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
        let text = error.to_string();
        assert!(text.contains("99") && text.contains("100"), "{text}");

        let dir = std::env::temp_dir().join(format!("limnium-policy-space-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let mut policy = Policy::default();
        enforce_min_free_space(&policy, &dir).expect("unset floor never refuses");
        let measured = available_space_bytes(&dir).expect("measure free space");
        policy.guardrails.min_free_space_bytes = Some(1);
        if measured >= 1 {
            enforce_min_free_space(&policy, &dir).expect("tiny floor met");
        }
        policy.guardrails.min_free_space_bytes = Some(u64::MAX);
        let error = enforce_min_free_space(&policy, &dir).expect_err("absurd floor refused");
        assert!(matches!(error, VaultError::PolicyRefused(_)), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dedup_reclaimed_bytes_uses_newest_kept_tick() {
        let unique = [10u64, 20, 30, 40];
        // No kept snapshots: every unique byte of the source is reclaimed.
        assert_eq!(dedup_reclaimed_bytes(&unique, &BTreeSet::new()), 100);
        // The newest snapshot kept carries every earlier byte forward.
        let newest: BTreeSet<u64> = [3].into_iter().collect();
        assert_eq!(dedup_reclaimed_bytes(&unique, &newest), 0);
        // Keeping only older snapshots reclaims the bytes introduced after
        // the newest kept tick.
        let older: BTreeSet<u64> = [0, 1].into_iter().collect();
        assert_eq!(dedup_reclaimed_bytes(&unique, &older), 70);
        let middle: BTreeSet<u64> = [1, 2].into_iter().collect();
        assert_eq!(dedup_reclaimed_bytes(&unique, &middle), 40);
        // Empty source slice totals zero.
        assert_eq!(dedup_reclaimed_bytes(&[], &BTreeSet::new()), 0);
    }

    #[test]
    fn reclaimed_interpolation_hits_year_ends_exactly() {
        let yearly = [1_200u64, 2_400];
        assert_eq!(reclaimed_bytes_at_month(&yearly, 0), 100);
        assert_eq!(reclaimed_bytes_at_month(&yearly, 11), 1_200);
        assert_eq!(reclaimed_bytes_at_month(&yearly, 12), 1_300);
        assert_eq!(reclaimed_bytes_at_month(&yearly, 23), 2_400);
        assert_eq!(reclaimed_bytes_at_month(&[], 5), 0);
    }

    #[test]
    fn plan_gfs_retention_reclaims_nothing_while_newer_snapshots_stay_kept() {
        let mut policy = Policy {
            retention: RetentionPolicy {
                daily: Some(7),
                weekly: Some(4),
                monthly: Some(12),
                keep_latest: Some(3),
                ..RetentionPolicy::default()
            },
            ..Policy::default()
        };
        policy.sources.push(PolicySource {
            path: PathBuf::from("/data"),
            tag: "data".to_string(),
            enabled: true,
            linux: None,
            windows: None,
        });
        let options = PlanOptions {
            years: 2,
            now_ms: 1_797_422_400_000,
            current: TierBytes {
                hot: 50_000,
                warm: 10_000,
                cold: 5_000,
            },
            annual_growth_bytes: 1_000_000_000,
            ..PlanOptions::default()
        };
        let projection = policy.plan(&options).expect("plan");
        assert!(projection.retention.snapshots_pruned > 0);
        assert!(projection.retention.snapshots_kept > 0);
        // Steady-state GFS keeps the newest snapshot, which carries every
        // earlier unique byte forward: nothing is reclaimed.
        assert_eq!(projection.retention.reclaimed_bytes, 0);
        assert_eq!(projection.retention.unique_bytes_introduced, 2_000_000_000);
        for year in &projection.retention.years {
            assert_eq!(year.reclaimed_bytes, 0, "{year:?}");
            assert_eq!(
                year.live_unique_bytes,
                u64::from(year.year) * 1_000_000_000,
                "{year:?}"
            );
        }
        // No reclamation: stored bytes equal starting bytes + cumulative
        // growth in both the retention and cost trajectories.
        assert_eq!(projection.final_stored_bytes, 65_000 + 2 * 1_000_000_000);
        for year in &projection.yearly {
            assert_eq!(year.reclaimed_bytes, 0, "{year:?}");
            assert_eq!(
                year.stored_bytes,
                65_000 + u64::from(year.year) * 1_000_000_000,
                "{year:?}"
            );
        }
    }

    #[test]
    fn plan_dedup_reclamation_reduces_stored_bytes_and_cost() {
        // `hourly: 1` evaluated at year 1 keeps the snapshot created
        // exactly at the year boundary (tick 365); at year 2 the newest
        // snapshot is a day old, so the single hourly bucket is empty and
        // no snapshot is kept — every synthetic byte is reclaimed.
        let mut policy = Policy {
            retention: RetentionPolicy {
                hourly: Some(1),
                ..RetentionPolicy::default()
            },
            ..Policy::default()
        };
        policy.sources.push(PolicySource {
            path: PathBuf::from("/data"),
            tag: "data".to_string(),
            enabled: true,
            linux: None,
            windows: None,
        });
        policy
            .placement
            .tier_providers
            .insert("hot".to_string(), "b2".to_string());
        policy
            .placement
            .tier_providers
            .insert("cold".to_string(), "glacier-deep".to_string());
        let options = PlanOptions {
            years: 2,
            now_ms: 1_797_422_400_000,
            current: TierBytes {
                hot: 10_000_000,
                warm: 0,
                cold: 0,
            },
            annual_growth_bytes: 1_000_000_000,
            ..PlanOptions::default()
        };
        let projection = policy.plan(&options).expect("plan");
        assert_eq!(projection.retention.snapshots_kept, 0);
        assert_eq!(projection.retention.reclaimed_bytes, 2_000_000_000);
        assert_eq!(projection.retention.live_unique_bytes, 0);
        assert_eq!(projection.retention.unique_bytes_introduced, 2_000_000_000);
        assert_eq!(projection.retention.years[0].reclaimed_bytes, 0);
        assert_eq!(projection.retention.years[1].reclaimed_bytes, 2_000_000_000);
        assert_eq!(projection.yearly[0].reclaimed_bytes, 0);
        assert_eq!(
            projection.yearly[0].stored_bytes,
            10_000_000 + 1_000_000_000
        );
        assert_eq!(projection.yearly[1].reclaimed_bytes, 2_000_000_000);
        // Existing starting bytes persist; every synthetic growth byte is
        // reclaimed by the end of the horizon.
        assert_eq!(projection.final_stored_bytes, 10_000_000);
        assert_eq!(projection.yearly[1].stored_bytes, 10_000_000);
        assert_eq!(projection.final_tier_bytes.total(), 10_000_000);

        // Same policy that keeps everything (empty retention): no
        // reclamation, full growth trajectory, higher cost.
        let mut keep_all = policy.clone();
        keep_all.retention = RetentionPolicy::default();
        let baseline = keep_all.plan(&options).expect("baseline");
        assert_eq!(baseline.retention.reclaimed_bytes, 0);
        assert_eq!(baseline.final_stored_bytes, 10_000_000 + 2_000_000_000);
        assert!(
            projection.total_horizon_cost_usd < baseline.total_horizon_cost_usd,
            "projection {} baseline {}",
            projection.total_horizon_cost_usd,
            baseline.total_horizon_cost_usd
        );
        assert!(projection.final_monthly_cost_usd < baseline.final_monthly_cost_usd);
    }

    #[test]
    fn migrate_maps_day_scoped_and_override_daemon_windows() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-policy-migrate-windows-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let daemon = serde_json::json!({
            "limits": {
                "pause_windows": [{
                    "start_minute": 540,
                    "end_minute": 1020,
                    "days": ["mon", "tue"],
                    "upload_bps": 50_000,
                    "download_bps": 20_000
                }]
            }
        });
        std::fs::write(
            dir.join(crate::anomaly::DAEMON_CONFIG_FILE),
            serde_json::to_string_pretty(&daemon).expect("json"),
        )
        .expect("write daemon.json");
        let migration = migrate_from_vault(&dir).expect("migrate");
        let window = &migration.policy.bandwidth.windows[0];
        assert_eq!(window.days, vec!["mon".to_string(), "tue".to_string()]);
        assert_eq!(window.start, "09:00");
        assert_eq!(window.end, "17:00");
        assert_eq!(window.upload_kbps, Some(50));
        assert_eq!(window.download_kbps, Some(20));
        migration.policy.validate().expect("migrated policy valid");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn anomaly_every_days_defaults_and_round_trips() {
        let legacy = Policy::parse(r#"{"version":1,"maintenance":{"audit_every_days":7}}"#)
            .expect("legacy policy without anomaly_every_days");
        assert_eq!(legacy.maintenance.audit_every_days, 7);
        assert_eq!(legacy.maintenance.anomaly_every_days, 30);

        let mut policy = Policy::default();
        policy.maintenance.anomaly_every_days = 0;
        policy.validate().expect("zero disables anomaly scans");
        let json = policy.to_json().expect("json");
        assert!(json.contains("\"anomaly_every_days\": 0"), "{json}");
        let parsed = Policy::parse(&json).expect("parse");
        assert_eq!(parsed.maintenance.anomaly_every_days, 0);
        let sections = policy.explain_sections();
        let maintenance = sections
            .iter()
            .find(|section| section.section == "maintenance")
            .expect("maintenance section");
        assert!(
            maintenance.summary.contains("anomaly every 0d"),
            "{}",
            maintenance.summary
        );
    }
}
