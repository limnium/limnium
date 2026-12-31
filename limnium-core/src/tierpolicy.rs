//! Tier transitions as a retention lever (#18, #2).
//!
//! Aging slabs move hot → warm → cold on a pure, deterministic
//! schedule driven by a [`TierPolicy`] (per-class age horizons). The
//! plan is computed from the vault's slab ages, the per-slab effective
//! storage class, and a [`PriceTable`], and carries a monthly cost
//! projection for every class. Applying a plan records a product-side
//! tier override per slab (the engine 0.3.67 index exposes no mutation
//! API); the plan itself is the transfer plan a future tiered locator
//! (#2) executes. `warm-back` restores the class each slab had before
//! tiering and prints the estimated retrieval cost first.
//!
//! Determinism: every collection iterated in output paths is a
//! `BTreeMap`/sorted slice; the same slab set, state, policy, price
//! table, and `now_ms` always produce byte-identical plans.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use limnifs_format::SlabId;
use serde::{Deserialize, Serialize};

use crate::cost::{CostConfig, PriceBook, PriceTable, StorageClass};
use crate::error::{Result, VaultError};
use crate::provider_route::{ProviderConfig, ProviderEndpoint};
use crate::vault::{atomic_write, hex};

/// Product-side tier state file inside the vault directory. `.json`
/// metadata is excluded from slab-byte accounting.
pub const TIER_STATE_FILE: &str = "tiers.json";
const TIER_STATE_VERSION: u32 = 1;
const DAY_MS: u64 = 86_400_000;

/// Storage tier of a slab (maps onto the engine's advisory
/// `slab_hints` storage-class constants).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TierClass {
    Hot,
    Warm,
    Cold,
}

impl TierClass {
    /// Engine `slab_hints` storage-class byte.
    #[must_use]
    pub const fn storage_class(self) -> u8 {
        match self {
            Self::Hot => limnifs_core::slab_hints::STORAGE_CLASS_HOT,
            Self::Warm => limnifs_core::slab_hints::STORAGE_CLASS_WARM,
            Self::Cold => limnifs_core::slab_hints::STORAGE_CLASS_COLD,
        }
    }

    /// Map an engine storage-class byte onto a tier. Unknown classes
    /// are treated as hot (the engine marks them advisory).
    #[must_use]
    pub const fn from_storage_class(class: u8) -> Self {
        match class {
            limnifs_core::slab_hints::STORAGE_CLASS_WARM => Self::Warm,
            limnifs_core::slab_hints::STORAGE_CLASS_COLD => Self::Cold,
            _ => Self::Hot,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Warm => "warm",
            Self::Cold => "cold",
        }
    }

    /// Indicative restore latency for this class.
    #[must_use]
    pub const fn restore_sla(self) -> &'static str {
        match self {
            Self::Hot => "instant",
            Self::Warm => "minutes",
            Self::Cold => "hours",
        }
    }
}

/// Per-class age horizons for the tier transition schedule. A slab
/// younger than `hot_days` days stays hot; up to `warm_days` days it
/// is warm; older slabs are cold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierPolicy {
    pub hot_days: u32,
    pub warm_days: u32,
}

impl Default for TierPolicy {
    fn default() -> Self {
        Self {
            hot_days: 7,
            warm_days: 30,
        }
    }
}

impl TierPolicy {
    /// Reject horizons that contradict each other.
    pub fn validate(&self) -> Result<()> {
        if self.warm_days < self.hot_days {
            return Err(VaultError::Corrupt(format!(
                "tier policy: warm_days ({}) must be >= hot_days ({})",
                self.warm_days, self.hot_days
            )));
        }
        Ok(())
    }

    /// The tier a slab of `age_ms` belongs to under this schedule.
    #[must_use]
    pub fn class_for_age_ms(&self, age_ms: u64) -> TierClass {
        if age_ms <= u64::from(self.hot_days) * DAY_MS {
            TierClass::Hot
        } else if age_ms <= u64::from(self.warm_days) * DAY_MS {
            TierClass::Warm
        } else {
            TierClass::Cold
        }
    }

    /// Per-class horizons for display / config surfaces.
    #[must_use]
    pub fn horizons(&self) -> Vec<TierHorizon> {
        vec![
            TierHorizon {
                class: TierClass::Hot,
                max_age_days: Some(self.hot_days),
                restore_sla: TierClass::Hot.restore_sla(),
            },
            TierHorizon {
                class: TierClass::Warm,
                max_age_days: Some(self.warm_days),
                restore_sla: TierClass::Warm.restore_sla(),
            },
            TierHorizon {
                class: TierClass::Cold,
                max_age_days: None,
                restore_sla: TierClass::Cold.restore_sla(),
            },
        ]
    }
}

/// One row of the visible tier schedule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TierHorizon {
    pub class: TierClass,
    /// `None` = no upper bound (the coldest tier).
    pub max_age_days: Option<u32>,
    pub restore_sla: &'static str,
}

/// One slab's tiering inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TierSlab {
    /// Canonical slab key (`<ordinal>-<full hash hex>`).
    pub key: String,
    /// Writer locator stem (`slab-<ordinal>-<hash8>`).
    pub label: String,
    pub bytes: u64,
    /// Birth time: the oldest snapshot referencing the slab, unix ms
    /// (or `now_ms` when no snapshot references it — orphans are hot).
    pub born_ms: u64,
    /// Class implied by the engine slab record before overrides.
    pub base_class: TierClass,
}

/// Canonical state key for a slab: ordinal plus the full hash hex.
#[must_use]
pub fn slab_key(id: &SlabId) -> String {
    format!("{}-{}", id.ordinal, hex(&id.hash))
}

/// Writer locator stem for a slab (`slab-<ordinal>-<hash8>`), the
/// friendly name shown in CLI output and accepted by `--slab`.
#[must_use]
pub fn slab_locator_stem(id: &SlabId) -> String {
    format!("slab-{}-{}", id.ordinal, hex(&id.hash[..4]))
}

/// A recorded tier override for one slab.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierOverride {
    pub class: TierClass,
    /// The class the slab had before tiering began — what warm-back
    /// restores.
    pub previous: TierClass,
}

/// Persistent product-side tier state (`<vault>/tiers.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierState {
    pub version: u32,
    #[serde(default)]
    pub overrides: BTreeMap<String, TierOverride>,
}

impl Default for TierState {
    fn default() -> Self {
        Self {
            version: TIER_STATE_VERSION,
            overrides: BTreeMap::new(),
        }
    }
}

impl TierState {
    #[must_use]
    pub fn path(dir: &Path) -> PathBuf {
        dir.join(TIER_STATE_FILE)
    }

    /// Load the tier state, or the empty state when none exists yet.
    pub fn load(dir: &Path) -> Result<Self> {
        let path = Self::path(dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        let state: Self = serde_json::from_str(&text)?;
        if state.version != TIER_STATE_VERSION {
            return Err(VaultError::Corrupt(format!(
                "tiers.json: unsupported version {}",
                state.version
            )));
        }
        Ok(state)
    }

    /// Persist atomically (temp + rename).
    pub fn save(&self, dir: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        atomic_write(&Self::path(dir), text.as_bytes())
    }

    /// Effective class for `key`: the override when present, else the
    /// slab's base class.
    #[must_use]
    pub fn effective_class(&self, key: &str, base: TierClass) -> TierClass {
        self.overrides.get(key).map_or(base, |o| o.class)
    }

    /// Record `transitions` (from a [`TierPlan`]). Idempotent: a
    /// transition whose target class is already recorded is skipped.
    /// Returns how many overrides changed.
    pub fn apply(&mut self, transitions: &[TierTransition]) -> usize {
        let mut applied = 0usize;
        for transition in transitions {
            if self
                .overrides
                .get(&transition.slab)
                .is_some_and(|existing| existing.class == transition.to)
            {
                continue;
            }
            // Preserve the class the slab had before tiering began so
            // warm-back always returns to the pre-tiering class, even
            // after a hot → warm → cold sequence.
            let previous = self
                .overrides
                .get(&transition.slab)
                .map_or(transition.from, |existing| existing.previous);
            self.overrides.insert(
                transition.slab.clone(),
                TierOverride {
                    class: transition.to,
                    previous,
                },
            );
            applied += 1;
        }
        applied
    }
}

/// Which slabs `warm-back` restores.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WarmBackSelect {
    /// Every tiered slab that still exists.
    All,
    /// Slab keys or locator stems (e.g. `slab-2-abcd1234`).
    Slabs(Vec<String>),
}

/// Effective storage class of a configured provider endpoint: the
/// endpoint's explicit `storage_class` override, else its price row's
/// tier in `cost.json` / the default 2026 table. `None` when neither
/// names a class.
#[must_use]
pub fn provider_storage_class(
    endpoint: &ProviderEndpoint,
    book: &PriceBook,
) -> Option<StorageClass> {
    endpoint
        .storage_class
        .or_else(|| book.provider(&endpoint.id).map(|pricing| pricing.tier))
}

/// Per-tier provider-native storage-class overrides (`hot`/`warm`/`cold`)
/// (#206). When a field is set, the tier transition uses that native
/// storage class for the target provider; when unset, the default
/// mapping for the provider family is used ([`native_storage_class`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierStorageClasses {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold: Option<String>,
}

impl TierStorageClasses {
    /// True when no tier override is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hot.is_none() && self.warm.is_none() && self.cold.is_none()
    }

    /// The configured native storage class for `class`, when set.
    #[must_use]
    pub fn for_class(&self, class: TierClass) -> Option<&str> {
        match class {
            TierClass::Hot => self.hot.as_deref(),
            TierClass::Warm => self.warm.as_deref(),
            TierClass::Cold => self.cold.as_deref(),
        }
    }

    /// Validate configured storage-class names (non-empty, no control
    /// characters or whitespace).
    pub fn validate(&self) -> Result<()> {
        for (tier, value) in [
            ("hot", self.hot.as_deref()),
            ("warm", self.warm.as_deref()),
            ("cold", self.cold.as_deref()),
        ] {
            if let Some(value) = value {
                if value.trim().is_empty()
                    || value.trim() != value
                    || value.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(VaultError::Corrupt(format!(
                        "tiers.storage_class.{tier}: invalid storage class `{value}`"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Provider family for native storage-class mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageClassFamily {
    S3,
    Gcs,
    Azure,
}

/// Default provider-native storage class for a logical tier and provider
/// endpoint (#206):
///
/// * S3-compatible — `STANDARD` / `STANDARD_IA` / `GLACIER`
///   (`GLACIER_IR` for instant-retrieval ids, `DEEP_ARCHIVE` for
///   deep-archive ids or an explicit `object_class`);
/// * GCS — `STANDARD` / `NEARLINE` / `COLDLINE` (`ARCHIVE` for archive
///   providers or an explicit `ARCHIVE` storage class);
/// * Azure Blob — `Hot` / `Cool` / `Archive`.
///
/// Local-dir, HTTP, `WebDAV`, and consumer transports have no provider-
/// native storage class (`None`).
#[must_use]
pub fn native_storage_class(endpoint: &ProviderEndpoint, class: TierClass) -> Option<&'static str> {
    let id = endpoint.id.to_ascii_lowercase();
    match &endpoint.transport {
        crate::provider_route::ProviderTransport::S3(s3) => Some(match class {
            TierClass::Hot => "STANDARD",
            TierClass::Warm => "STANDARD_IA",
            TierClass::Cold => {
                let configured = s3
                    .object_class
                    .as_deref()
                    .map(|value| value.trim().to_ascii_uppercase());
                if let Some(configured) = configured.as_deref() {
                    match configured {
                        "DEEP_ARCHIVE" => "DEEP_ARCHIVE",
                        "GLACIER_IR" => "GLACIER_IR",
                        "STANDARD_IA" => "STANDARD_IA",
                        _ => "GLACIER",
                    }
                } else if id.contains("deep") {
                    "DEEP_ARCHIVE"
                } else if id.contains("instant") {
                    "GLACIER_IR"
                } else {
                    "GLACIER"
                }
            }
        }),
        crate::provider_route::ProviderTransport::Gcs(gcs) => Some(match class {
            TierClass::Hot => "STANDARD",
            TierClass::Warm => "NEARLINE",
            TierClass::Cold => {
                let configured = gcs
                    .storage_class
                    .as_deref()
                    .map(|value| value.trim().to_ascii_uppercase());
                match configured.as_deref() {
                    Some("ARCHIVE") => "ARCHIVE",
                    _ if id.contains("archive") => "ARCHIVE",
                    _ => "COLDLINE",
                }
            }
        }),
        crate::provider_route::ProviderTransport::Azure(azure) => Some(match class {
            TierClass::Hot => "Hot",
            TierClass::Warm => "Cool",
            TierClass::Cold => match azure.normalized_storage_class().as_deref() {
                Some("Cold") => "Cold",
                Some("Cool") => "Cool",
                Some("Hot") => "Hot",
                _ => "Archive",
            },
        }),
        _ => None,
    }
}

/// Provider family of an endpoint, for storage-class validation.
#[must_use]
pub fn storage_class_family(endpoint: &ProviderEndpoint) -> Option<StorageClassFamily> {
    match &endpoint.transport {
        crate::provider_route::ProviderTransport::S3(_) => Some(StorageClassFamily::S3),
        crate::provider_route::ProviderTransport::Gcs(_) => Some(StorageClassFamily::Gcs),
        crate::provider_route::ProviderTransport::Azure(_) => Some(StorageClassFamily::Azure),
        _ => None,
    }
}

fn valid_native_storage_class(family: StorageClassFamily, class: &str) -> bool {
    match family {
        StorageClassFamily::S3 => matches!(
            class.to_ascii_uppercase().as_str(),
            "STANDARD" | "STANDARD_IA" | "GLACIER_IR" | "GLACIER" | "DEEP_ARCHIVE"
        ),
        StorageClassFamily::Gcs => matches!(
            class.to_ascii_uppercase().as_str(),
            "STANDARD" | "NEARLINE" | "COLDLINE" | "ARCHIVE"
        ),
        StorageClassFamily::Azure => matches!(
            class.to_ascii_lowercase().as_str(),
            "hot" | "cool" | "cold" | "archive"
        ),
    }
}

/// Resolve the native storage class a tier transition targets for
/// `endpoint`: the configured override when present (validated against
/// the provider family), else [`native_storage_class`].
///
/// # Errors
///
/// Returns a message describing the expected class set when an override
/// does not match the provider family.
pub fn resolve_tier_storage_class(
    endpoint: &ProviderEndpoint,
    class: TierClass,
    overrides: &TierStorageClasses,
) -> std::result::Result<Option<String>, String> {
    if let Some(configured) = overrides.for_class(class) {
        let Some(family) = storage_class_family(endpoint) else {
            return Err(format!(
                "provider `{}` transport has no native storage class; cannot apply \
                 tiers.storage_class.{} = `{configured}`",
                endpoint.id,
                class.as_str()
            ));
        };
        if !valid_native_storage_class(family, configured) {
            let expected = match family {
                StorageClassFamily::S3 => {
                    "STANDARD, STANDARD_IA, GLACIER_IR, GLACIER, DEEP_ARCHIVE"
                }
                StorageClassFamily::Gcs => "STANDARD, NEARLINE, COLDLINE, ARCHIVE",
                StorageClassFamily::Azure => "Hot, Cool, Cold, Archive",
            };
            return Err(format!(
                "tiers.storage_class.{} = `{configured}` is not valid for provider `{}` \
                 (expected one of: {expected})",
                class.as_str(),
                endpoint.id
            ));
        }
        return Ok(Some(configured.to_string()));
    }
    Ok(native_storage_class(endpoint, class).map(str::to_string))
}

/// Deterministically resolve the configured provider for a target tier
/// class from `providers.json` and the price book (`cost.json`).
///
/// Matching providers are those whose effective storage class (the
/// endpoint's `storage_class` override, else its price row tier) equals
/// `target`. A provider named by `cost.json`'s `tier_providers` map is
/// preferred when it matches; otherwise the first matching endpoint in
/// `providers.json` declaration order wins.
#[must_use]
pub fn target_provider(
    target: TierClass,
    providers: &ProviderConfig,
    cost: &CostConfig,
    book: &PriceBook,
) -> Option<String> {
    let want = match target {
        TierClass::Hot => StorageClass::Hot,
        TierClass::Warm => StorageClass::Warm,
        TierClass::Cold => StorageClass::Cold,
    };
    let matching: Vec<&ProviderEndpoint> = providers
        .providers
        .iter()
        .filter(|endpoint| provider_storage_class(endpoint, book) == Some(want))
        .collect();
    let preferred = cost.tier_providers.get(want.as_str()).map(String::as_str);
    if let Some(preferred) = preferred {
        if matching
            .iter()
            .any(|endpoint| endpoint.id.as_str() == preferred)
        {
            return Some(preferred.to_string());
        }
    }
    matching.first().map(|endpoint| endpoint.id.clone())
}

impl TierState {
    /// Record one successful warm-back: drop the override when the slab
    /// is back at its base class, otherwise step it back.
    pub fn record_warm_back(&mut self, slab: &TierSlab, to: TierClass) {
        if to == slab.base_class {
            self.overrides.remove(&slab.key);
        } else {
            self.overrides.insert(
                slab.key.clone(),
                TierOverride {
                    class: to,
                    previous: slab.base_class,
                },
            );
        }
    }
}

/// One slab restored by warm-back.
#[derive(Clone, Debug, Serialize)]
pub struct WarmBackEntry {
    pub slab: String,
    pub label: String,
    pub bytes: u64,
    pub from: TierClass,
    pub to: TierClass,
}

/// One failed warm-back transfer (prior placement left intact).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WarmBackFailure {
    pub slab: String,
    pub label: String,
    pub from: TierClass,
    pub to: TierClass,
    pub error: String,
}

/// Outcome of a warm-back with its cost estimate.
#[derive(Clone, Debug, Serialize)]
pub struct WarmBackReport {
    pub restored: usize,
    pub planned: usize,
    pub dry_run: bool,
    pub complete: bool,
    pub slabs: Vec<WarmBackEntry>,
    pub failures: Vec<WarmBackFailure>,
    pub warnings: Vec<String>,
    /// Estimated retrieval cost (USD) of pulling these slabs back.
    pub estimated_retrieval_cost_usd: f64,
}

/// Pure warm-back selection plan: which slabs would be restored, in
/// deterministic slab-key order, and the estimated retrieval cost.
#[derive(Clone, Debug)]
pub struct WarmBackPlan {
    pub entries: Vec<WarmBackEntry>,
    pub estimated_retrieval_cost_usd: f64,
}

/// Select the slabs `warm-back` restores and price the retrieval.
///
/// A selector that matches no slab, or a slab with no tier override,
/// is an error — warm-back never silently no-ops. The plan is pure:
/// `state` is only read.
pub fn plan_warm_back(
    state: &TierState,
    slabs: &[TierSlab],
    select: &WarmBackSelect,
    prices: &PriceTable,
) -> Result<WarmBackPlan> {
    let keys: Vec<String> = match select {
        WarmBackSelect::All => state
            .overrides
            .keys()
            .filter(|key| slabs.iter().any(|slab| &slab.key == *key))
            .cloned()
            .collect(),
        WarmBackSelect::Slabs(selectors) => {
            let mut keys = Vec::new();
            for selector in selectors {
                let stem = selector.strip_suffix(".bin").unwrap_or(selector);
                let slab = slabs
                    .iter()
                    .find(|slab| slab.key == *selector || slab.label == stem)
                    .ok_or_else(|| {
                        VaultError::Corrupt(format!("warm-back: unknown slab `{selector}`"))
                    })?;
                if !state.overrides.contains_key(&slab.key) {
                    return Err(VaultError::Corrupt(format!(
                        "warm-back: slab `{selector}` has no tier override"
                    )));
                }
                if !keys.contains(&slab.key) {
                    keys.push(slab.key.clone());
                }
            }
            keys
        }
    };

    let mut entries = Vec::with_capacity(keys.len());
    let mut cost = 0.0f64;
    for key in keys {
        let Some(slab) = slabs.iter().find(|slab| slab.key == key) else {
            continue;
        };
        let Some(override_state) = state.overrides.get(&key) else {
            continue;
        };
        let from = override_state.class;
        let to = override_state.previous;
        cost += prices.retrieval_usd(from, slab.bytes, 1);
        entries.push(WarmBackEntry {
            slab: key,
            label: slab.label.clone(),
            bytes: slab.bytes,
            from,
            to,
        });
    }
    entries.sort_by(|a, b| a.slab.cmp(&b.slab));
    Ok(WarmBackPlan {
        entries,
        estimated_retrieval_cost_usd: cost,
    })
}

/// Restore selected tiered slabs to the class they had before tiering.
///
/// When the previous class equals the slab's base class the override
/// is removed entirely; otherwise the override steps back one level.
/// A selector that matches no slab, or a slab with no tier override,
/// is an error — warm-back never silently no-ops.
pub fn warm_back(
    state: &mut TierState,
    slabs: &[TierSlab],
    select: &WarmBackSelect,
    prices: &PriceTable,
) -> Result<WarmBackReport> {
    if matches!(select, WarmBackSelect::All) {
        // Drop overrides for slabs that no longer exist (pruned):
        // their tier state is dead weight.
        state
            .overrides
            .retain(|key, _| slabs.iter().any(|slab| &slab.key == key));
    }
    let WarmBackPlan {
        entries,
        estimated_retrieval_cost_usd,
    } = plan_warm_back(state, slabs, select, prices)?;
    let mut restored = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(slab) = slabs.iter().find(|slab| slab.key == entry.slab) {
            state.record_warm_back(slab, entry.to);
        }
        restored.push(entry);
    }
    Ok(WarmBackReport {
        restored: restored.len(),
        planned: restored.len(),
        dry_run: false,
        complete: true,
        slabs: restored,
        failures: Vec::new(),
        warnings: Vec::new(),
        estimated_retrieval_cost_usd,
    })
}

/// Proposed class change for one slab (the transfer plan).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TierTransition {
    pub slab: String,
    pub label: String,
    pub bytes: u64,
    pub born_ms: u64,
    pub age_days: u64,
    pub from: TierClass,
    pub to: TierClass,
}

/// Byte and slab totals per class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TierTotals {
    pub hot_bytes: u64,
    pub warm_bytes: u64,
    pub cold_bytes: u64,
    pub hot_slabs: u64,
    pub warm_slabs: u64,
    pub cold_slabs: u64,
}

impl TierTotals {
    fn add(&mut self, class: TierClass, bytes: u64) {
        match class {
            TierClass::Hot => {
                self.hot_bytes += bytes;
                self.hot_slabs += 1;
            }
            TierClass::Warm => {
                self.warm_bytes += bytes;
                self.warm_slabs += 1;
            }
            TierClass::Cold => {
                self.cold_bytes += bytes;
                self.cold_slabs += 1;
            }
        }
    }
}

/// Monthly cost projection before and after a plan.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct TierCostProjection {
    pub before_monthly_usd: f64,
    pub after_monthly_usd: f64,
    pub before: TierTotals,
    pub after: TierTotals,
}

/// The deterministic tier transition plan.
#[derive(Clone, Debug, Serialize)]
pub struct TierPlan {
    pub now_ms: u64,
    pub policy: TierPolicy,
    pub horizons: Vec<TierHorizon>,
    pub transitions: Vec<TierTransition>,
    pub projected: TierCostProjection,
}

fn monthly_cost(prices: &PriceTable, totals: &TierTotals) -> f64 {
    prices.monthly_storage_usd(TierClass::Hot, totals.hot_bytes)
        + prices.monthly_storage_usd(TierClass::Warm, totals.warm_bytes)
        + prices.monthly_storage_usd(TierClass::Cold, totals.cold_bytes)
}

/// Compute the tier transition plan. Pure: slabs are evaluated in
/// canonical-key order; transitions only move slabs toward colder
/// classes (an override never warms a slab automatically).
#[must_use]
pub fn plan_tiering(
    slabs: &[TierSlab],
    state: &TierState,
    policy: &TierPolicy,
    prices: &PriceTable,
    now_ms: u64,
) -> TierPlan {
    let mut ordered: Vec<&TierSlab> = slabs.iter().collect();
    ordered.sort_by(|a, b| a.key.cmp(&b.key));
    let mut before = TierTotals::default();
    let mut after = TierTotals::default();
    let mut transitions = Vec::new();
    for slab in ordered {
        let from = state.effective_class(&slab.key, slab.base_class);
        before.add(from, slab.bytes);
        let age_ms = now_ms.saturating_sub(slab.born_ms);
        let target = policy.class_for_age_ms(age_ms);
        let to = if target > from { target } else { from };
        if to != from {
            transitions.push(TierTransition {
                slab: slab.key.clone(),
                label: slab.label.clone(),
                bytes: slab.bytes,
                born_ms: slab.born_ms,
                age_days: age_ms / DAY_MS,
                from,
                to,
            });
        }
        after.add(to, slab.bytes);
    }
    transitions.sort_by(|a, b| a.slab.cmp(&b.slab));
    TierPlan {
        now_ms,
        policy: *policy,
        horizons: policy.horizons(),
        transitions,
        projected: TierCostProjection {
            before_monthly_usd: monthly_cost(prices, &before),
            after_monthly_usd: monthly_cost(prices, &after),
            before,
            after,
        },
    }
}

/// Policy for the source hot copy of an executed tier transition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HotCopyPolicy {
    /// Remove the local hot copy once the target replica is verified
    /// durable (the default: the slab is placed only on the target).
    #[default]
    Remove,
    /// Keep the local hot copy alongside the target replica.
    Retain,
}

impl HotCopyPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Remove => "remove",
            Self::Retain => "retain",
        }
    }
}

/// One planned slab transfer for a tier transition.
#[derive(Clone, Debug, Serialize)]
pub struct TierTransferPlan {
    pub slab: String,
    pub label: String,
    pub bytes: u64,
    pub from: TierClass,
    pub to: TierClass,
    /// Target provider id resolved from `providers.json` + the price
    /// book; `None` when no configured provider matches the target
    /// class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Provider object name for the slab replica.
    pub object: String,
    /// Provider-native storage class the target replica is written with
    /// (`STANDARD_IA`, `GLACIER`, `NEARLINE`, `Archive`, ...); `None`
    /// for transports without native storage classes or when planning
    /// failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    /// Projected first-month storage at the target provider, USD.
    pub storage_usd: f64,
    /// Projected transfer/request cost (PUT-class requests), USD.
    pub transfer_usd: f64,
    /// `storage_usd + transfer_usd`, USD.
    pub total_usd: f64,
    /// Why the transition cannot be transferred, when planning failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One failed executed tier transition (prior placement left intact).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TierTransferFailure {
    pub slab: String,
    pub label: String,
    pub from: TierClass,
    pub to: TierClass,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub error: String,
}

/// Projected cost of applying a tier plan: provider transfer fees,
/// first-month target storage, and class-level monthly storage before
/// and after the plan.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TierTransferCostProjection {
    pub bytes: u64,
    pub objects: u64,
    /// Projected PUT/request fees for the target copies, USD.
    pub transfer_usd: f64,
    /// Projected first-month storage at the target providers, USD.
    pub target_storage_usd: f64,
    /// `transfer_usd + target_storage_usd`, USD.
    pub total_usd: f64,
    /// Class-level monthly storage before the plan (indicative table).
    pub storage_before_monthly_usd: f64,
    /// Class-level monthly storage after the plan (indicative table).
    pub storage_after_monthly_usd: f64,
}

/// Outcome of applying (or dry-run planning) a tier plan.
#[derive(Clone, Debug, Serialize)]
pub struct TierApplyReport {
    /// How many transitions were applied: overrides recorded (metadata
    /// path) or transfers completed (execute path).
    pub applied: usize,
    /// Number of proposed transitions in the plan.
    pub planned: usize,
    /// True when this was a dry-run plan (no vault state mutated).
    pub dry_run: bool,
    pub hot_copy_policy: HotCopyPolicy,
    pub plan: TierPlan,
    /// Per-transition target provider, object name, and projected cost.
    pub transfers: Vec<TierTransferPlan>,
    /// Aggregate projected transfer + storage cost.
    pub projected: TierTransferCostProjection,
    /// Transitions that failed during execution (prior placement intact).
    pub failures: Vec<TierTransferFailure>,
    pub complete: bool,
    pub warnings: Vec<String>,
}

/// Current effective tier summary for `vault status`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TierSummary {
    pub policy: TierPolicy,
    pub horizons: Vec<TierHorizon>,
    pub totals: TierTotals,
    pub projected_monthly_usd: f64,
}

/// Summarize the currently effective classes (no age transitions).
#[must_use]
pub fn summarize(
    slabs: &[TierSlab],
    state: &TierState,
    policy: &TierPolicy,
    prices: &PriceTable,
) -> TierSummary {
    let mut ordered: Vec<&TierSlab> = slabs.iter().collect();
    ordered.sort_by(|a, b| a.key.cmp(&b.key));
    let mut totals = TierTotals::default();
    for slab in ordered {
        let class = state.effective_class(&slab.key, slab.base_class);
        totals.add(class, slab.bytes);
    }
    TierSummary {
        policy: *policy,
        horizons: policy.horizons(),
        totals,
        projected_monthly_usd: monthly_cost(prices, &totals),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cost::PriceTable;
    use limnifs_format::SlabId;

    fn slab(key: &str, bytes: u64, born_ms: u64) -> TierSlab {
        TierSlab {
            key: key.to_string(),
            label: format!("slab-{key}"),
            bytes,
            born_ms,
            base_class: TierClass::Hot,
        }
    }

    const DAY: u64 = 86_400_000;

    #[test]
    fn age_horizons_map_to_classes() {
        let policy = TierPolicy {
            hot_days: 7,
            warm_days: 30,
        };
        assert_eq!(policy.class_for_age_ms(0), TierClass::Hot);
        assert_eq!(policy.class_for_age_ms(7 * DAY), TierClass::Hot);
        assert_eq!(policy.class_for_age_ms(7 * DAY + 1), TierClass::Warm);
        assert_eq!(policy.class_for_age_ms(30 * DAY), TierClass::Warm);
        assert_eq!(policy.class_for_age_ms(30 * DAY + 1), TierClass::Cold);
        // Storage-class constants round-trip.
        for class in [TierClass::Hot, TierClass::Warm, TierClass::Cold] {
            assert_eq!(TierClass::from_storage_class(class.storage_class()), class);
        }
        assert_eq!(TierClass::from_storage_class(0x7F), TierClass::Hot);
    }

    #[test]
    fn invalid_horizons_are_rejected() {
        assert!(TierPolicy {
            hot_days: 10,
            warm_days: 5
        }
        .validate()
        .is_err());
        assert!(TierPolicy::default().validate().is_ok());
    }

    #[test]
    fn plan_transitions_are_deterministic_and_costed() {
        let now = 100 * DAY;
        let slabs = vec![
            slab("b", 2_000_000_000, now - 50 * DAY), // cold
            slab("a", 1_000_000_000, now - 10 * DAY), // warm
            slab("c", 500_000_000, now),              // hot
        ];
        let state = TierState::default();
        let policy = TierPolicy {
            hot_days: 7,
            warm_days: 30,
        };
        let prices = PriceTable::indicative();
        let plan = plan_tiering(&slabs, &state, &policy, &prices, now);
        let moves: Vec<(&str, TierClass, TierClass)> = plan
            .transitions
            .iter()
            .map(|t| (t.slab.as_str(), t.from, t.to))
            .collect();
        assert_eq!(
            moves,
            vec![
                ("a", TierClass::Hot, TierClass::Warm),
                ("b", TierClass::Hot, TierClass::Cold),
            ],
            "only aging slabs transition; sorted by slab key"
        );
        assert_eq!(plan.horizons.len(), 3);
        assert!(
            plan.projected.after_monthly_usd < plan.projected.before_monthly_usd,
            "cold storage projects cheaper"
        );
        assert_eq!(plan.projected.after.hot_slabs, 1);
        assert_eq!(plan.projected.after.warm_slabs, 1);
        assert_eq!(plan.projected.after.cold_slabs, 1);
        // Same inputs → identical plan.
        let again = plan_tiering(&slabs, &state, &policy, &prices, now);
        assert_eq!(
            serde_json::to_string(&plan).expect("plan json"),
            serde_json::to_string(&again).expect("plan json"),
            "plan serialization must be deterministic"
        );
    }

    #[test]
    fn apply_warm_back_round_trips_and_estimates_cost() {
        let now = 100 * DAY;
        let slabs = vec![
            slab("a", 1_000_000_000, now - 50 * DAY),
            slab("b", 500_000_000, now - 10 * DAY),
        ];
        let policy = TierPolicy {
            hot_days: 7,
            warm_days: 30,
        };
        let prices = PriceTable::indicative();
        let mut state = TierState::default();
        let plan = plan_tiering(&slabs, &state, &policy, &prices, now);
        assert_eq!(state.apply(&plan.transitions), 2);
        assert_eq!(state.apply(&plan.transitions), 0, "apply is idempotent");
        assert_eq!(state.effective_class("a", TierClass::Hot), TierClass::Cold);
        assert_eq!(state.effective_class("b", TierClass::Hot), TierClass::Warm);
        // Already-tiered slabs do not transition again.
        let second = plan_tiering(&slabs, &state, &policy, &prices, now);
        assert!(second.transitions.is_empty(), "{:?}", second.transitions);

        let report =
            warm_back(&mut state, &slabs, &WarmBackSelect::All, &prices).expect("warm back");
        assert_eq!(report.restored, 2);
        assert!(
            report.estimated_retrieval_cost_usd > 0.0,
            "cold/warm retrieval has a positive estimate: {}",
            report.estimated_retrieval_cost_usd
        );
        let restored: Vec<(&str, TierClass, TierClass)> = report
            .slabs
            .iter()
            .map(|s| (s.slab.as_str(), s.from, s.to))
            .collect();
        assert_eq!(
            restored,
            vec![
                ("a", TierClass::Cold, TierClass::Hot),
                ("b", TierClass::Warm, TierClass::Hot),
            ]
        );
        assert!(state.overrides.is_empty(), "warm-back restores base class");
        assert_eq!(state.effective_class("a", TierClass::Hot), TierClass::Hot);
    }

    #[test]
    fn warm_back_by_selector_and_unknown_slab_errors() {
        let now = 100 * DAY;
        let slabs = vec![slab("a", 1_000_000_000, now - 50 * DAY)];
        let policy = TierPolicy {
            hot_days: 0,
            warm_days: 0,
        };
        let prices = PriceTable::indicative();
        let mut state = TierState::default();
        let plan = plan_tiering(&slabs, &state, &policy, &prices, now);
        state.apply(&plan.transitions);

        // Locator stem selector (with or without .bin).
        let report = warm_back(
            &mut state,
            &slabs,
            &WarmBackSelect::Slabs(vec!["slab-a.bin".to_string()]),
            &prices,
        )
        .expect("select by stem");
        assert_eq!(report.restored, 1);
        assert!(state.overrides.is_empty(), "warm-back clears overrides");

        // Selecting an un-tiered slab is an error, not a silent no-op.
        let err = warm_back(
            &mut state,
            &slabs,
            &WarmBackSelect::Slabs(vec!["a".to_string()]),
            &prices,
        )
        .expect_err("un-tiered slab must fail");
        assert!(err.to_string().contains("no tier override"), "{err}");
        let unknown = warm_back(
            &mut state,
            &slabs,
            &WarmBackSelect::Slabs(vec!["nope".to_string()]),
            &prices,
        )
        .expect_err("unknown slab must fail");
        assert!(unknown.to_string().contains("unknown slab"), "{unknown}");
    }

    #[test]
    fn warm_to_cold_sequence_restores_pre_tiering_class() {
        let slabs = vec![slab("a", 1_000_000_000, 0)];
        let prices = PriceTable::indicative();
        let mut state = TierState::default();
        // First transition: hot → warm at day 10.
        let warm_policy = TierPolicy {
            hot_days: 7,
            warm_days: 30,
        };
        let plan = plan_tiering(&slabs, &state, &warm_policy, &prices, 10 * DAY);
        state.apply(&plan.transitions);
        assert_eq!(state.overrides["a"].class, TierClass::Warm);
        // Later: warm → cold at day 40.
        let plan = plan_tiering(&slabs, &state, &warm_policy, &prices, 40 * DAY);
        assert_eq!(plan.transitions.len(), 1);
        assert_eq!(plan.transitions[0].from, TierClass::Warm);
        assert_eq!(plan.transitions[0].to, TierClass::Cold);
        state.apply(&plan.transitions);
        assert_eq!(state.overrides["a"].class, TierClass::Cold);
        // Warm-back restores the pre-tiering class, not the intermediate.
        let report =
            warm_back(&mut state, &slabs, &WarmBackSelect::All, &prices).expect("warm back");
        assert_eq!(report.slabs[0].to, TierClass::Hot);
    }

    #[test]
    fn summary_groups_effective_classes() {
        let slabs = vec![slab("a", 1_000_000_000, 0), slab("b", 2_000_000_000, 0)];
        let prices = PriceTable::indicative();
        let mut state = TierState::default();
        state.overrides.insert(
            "a".to_string(),
            TierOverride {
                class: TierClass::Cold,
                previous: TierClass::Hot,
            },
        );
        let summary = summarize(&slabs, &state, &TierPolicy::default(), &prices);
        assert_eq!(summary.totals.hot_bytes, 2_000_000_000);
        assert_eq!(summary.totals.cold_bytes, 1_000_000_000);
        assert_eq!(summary.totals.hot_slabs, 1);
        assert_eq!(summary.totals.cold_slabs, 1);
        assert_eq!(summary.horizons.len(), 3);
        assert!(
            summary.projected_monthly_usd > 0.0,
            "projection is positive"
        );
    }

    #[test]
    fn slab_keys_are_stable_and_labels_match_writer_locator() {
        let mut hash = [0u8; 32];
        hash[0] = 0xAB;
        hash[1] = 0xCD;
        hash[2] = 0x12;
        hash[3] = 0x34;
        let id = SlabId::new(7, hash);
        assert_eq!(slab_locator_stem(&id), "slab-7-abcd1234");
        assert!(slab_key(&id).starts_with("7-abcd1234"));
        assert_eq!(slab_key(&id).len(), 2 + 64);
    }

    #[test]
    fn state_round_trips_through_disk() {
        let dir = std::env::temp_dir().join(format!("limnium-tier-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let mut state = TierState::default();
        state.apply(&[TierTransition {
            slab: "1-abcd".to_string(),
            label: "slab-1-abcd".to_string(),
            bytes: 10,
            born_ms: 0,
            age_days: 40,
            from: TierClass::Hot,
            to: TierClass::Cold,
        }]);
        state.save(&dir).expect("save");
        let back = TierState::load(&dir).expect("load");
        assert_eq!(back, state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn endpoint(transport: crate::provider_route::ProviderTransport, id: &str) -> ProviderEndpoint {
        ProviderEndpoint {
            id: id.to_string(),
            transport,
            latency_ms: 0,
            storage_class: None,
        }
    }

    #[test]
    fn native_storage_class_mapping_per_provider_family() {
        let gcs = endpoint(
            crate::provider_route::ProviderTransport::Gcs(crate::gcs::GcsTransport::new("b")),
            "gcs-coldline",
        );
        assert_eq!(native_storage_class(&gcs, TierClass::Hot), Some("STANDARD"));
        assert_eq!(
            native_storage_class(&gcs, TierClass::Warm),
            Some("NEARLINE")
        );
        assert_eq!(
            native_storage_class(&gcs, TierClass::Cold),
            Some("COLDLINE")
        );
        let gcs_archive = endpoint(
            crate::provider_route::ProviderTransport::Gcs(crate::gcs::GcsTransport::new("b")),
            "gcs-archive",
        );
        assert_eq!(
            native_storage_class(&gcs_archive, TierClass::Cold),
            Some("ARCHIVE")
        );

        let azure = endpoint(
            crate::provider_route::ProviderTransport::Azure(crate::azure::AzureTransport::new(
                "acct",
                "container",
            )),
            "azure-archive",
        );
        assert_eq!(native_storage_class(&azure, TierClass::Hot), Some("Hot"));
        assert_eq!(native_storage_class(&azure, TierClass::Warm), Some("Cool"));
        assert_eq!(
            native_storage_class(&azure, TierClass::Cold),
            Some("Archive")
        );

        let s3 = endpoint(
            crate::provider_route::ProviderTransport::S3(crate::s3::S3Transport {
                endpoint: "http://127.0.0.1:9000".to_string(),
                bucket: "b".to_string(),
                region: crate::s3::DEFAULT_REGION.to_string(),
                prefix: String::new(),
                path_style: true,
                object_class: None,
                credentials: crate::s3::S3CredentialRef::default(),
                max_attempts: 3,
                retry_delay_ms: 0,
                multipart_threshold: crate::s3::DEFAULT_MULTIPART_THRESHOLD,
                part_size: crate::s3::DEFAULT_PART_SIZE,
                restore: None,
            }),
            "glacier-deep",
        );
        assert_eq!(native_storage_class(&s3, TierClass::Hot), Some("STANDARD"));
        assert_eq!(
            native_storage_class(&s3, TierClass::Warm),
            Some("STANDARD_IA")
        );
        assert_eq!(
            native_storage_class(&s3, TierClass::Cold),
            Some("DEEP_ARCHIVE")
        );

        let local = endpoint(
            crate::provider_route::ProviderTransport::LocalDir {
                root: PathBuf::from("/tmp/local"),
            },
            "local",
        );
        assert_eq!(native_storage_class(&local, TierClass::Cold), None);
    }

    #[test]
    fn tier_storage_class_overrides_are_validated_against_the_provider() {
        let gcs = endpoint(
            crate::provider_route::ProviderTransport::Gcs(crate::gcs::GcsTransport::new("b")),
            "gcs-coldline",
        );
        let overrides = TierStorageClasses {
            hot: Some("STANDARD".to_string()),
            warm: Some("NEARLINE".to_string()),
            cold: Some("ARCHIVE".to_string()),
        };
        overrides.validate().expect("valid overrides");
        assert_eq!(
            resolve_tier_storage_class(&gcs, TierClass::Cold, &overrides).expect("resolve"),
            Some("ARCHIVE".to_string())
        );
        let invalid = TierStorageClasses {
            cold: Some("DEEP_ARCHIVE".to_string()),
            ..TierStorageClasses::default()
        };
        let error = resolve_tier_storage_class(&gcs, TierClass::Cold, &invalid)
            .expect_err("S3 class rejected for GCS");
        assert!(error.contains("tiers.storage_class.cold"), "{error}");
        assert!(error.contains("gcs-coldline"), "{error}");

        let local = endpoint(
            crate::provider_route::ProviderTransport::LocalDir {
                root: PathBuf::from("/tmp/local"),
            },
            "local",
        );
        let error = resolve_tier_storage_class(&local, TierClass::Cold, &overrides)
            .expect_err("local transport has no native class");
        assert!(error.contains("no native storage class"), "{error}");
        let blank = TierStorageClasses {
            hot: Some(" ".to_string()),
            ..TierStorageClasses::default()
        };
        assert!(blank.validate().is_err());
    }
}
