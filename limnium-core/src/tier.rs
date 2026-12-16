//! Tier / storage-class model for the vault (#2, #3).
//!
//! The engine's slab-hints section defines three advisory storage
//! classes (`HOT`, `WARM`, `COLD`; `COLD` is the restore-required
//! class — see [`limnifs_core::slab_hints`]). Limnium layers its own
//! placement and accounting policy on top:
//!
//! - [`TierConfig`] — per-vault write placement (`hot_slabs` most
//!   recent slabs stay hot, the rest take `cold_class`), configurable
//!   billable horizons per class, and the optional retrieval ceiling.
//!   Persisted beside the vault as `<vault>/tier.json`.
//! - [`RetrievalTier`] — the access-cost ordering used by the locator
//!   registry and `--max-retrieval-tier` (`Hot < Warm < Cold < Deep`).
//! - [`RetrievalCostModel`] — a small, reusable retrieval price table
//!   (`$/GB` + `$/1k requests`) for projected restore costs. The
//!   cross-cloud `cost` module (#20/#24) can consume the same
//!   [`CostEstimate`] shape.
//!
//! Manifests and the vault index are always hot-tier (`HOT`) — they
//! are kilobytes and must never live on a retrieval-class tier.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

pub use limnifs_core::slab_hints::{STORAGE_CLASS_COLD, STORAGE_CLASS_HOT, STORAGE_CLASS_WARM};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

/// Milliseconds in one day.
pub const DAY_MS: u64 = 86_400_000;

/// Default billable horizon for warm / Glacier Instant-flexible slabs.
pub const DEFAULT_WARM_HORIZON_DAYS: u32 = 90;
/// Default billable horizon for cold / Glacier Deep Archive slabs.
pub const DEFAULT_COLD_HORIZON_DAYS: u32 = 180;

/// Name of the vault's tier config file.
pub const TIER_CONFIG_FILE: &str = "tier.json";

/// True when `class` requires an asynchronous restore before its
/// bytes are readable (the engine's `COLD` class).
#[must_use]
pub const fn class_requires_restore(class: u8) -> bool {
    class == STORAGE_CLASS_COLD
}

/// Normalize a vault-index storage class: `None` (unhinted) and
/// `Some(HOT)` both mean hot/local.
#[must_use]
pub const fn effective_class(storage_class: Option<u8>) -> u8 {
    match storage_class {
        None | Some(STORAGE_CLASS_HOT) => STORAGE_CLASS_HOT,
        Some(other) => other,
    }
}

/// Billable-horizon configuration, in days, keyed by storage class.
///
/// With the engine's three classes the convention is: `HOT` has no
/// horizon (0), `WARM` mirrors Glacier Instant/Flexible (90 days),
/// and `COLD` mirrors Glacier Deep Archive (180 days). Every field
/// is configurable so tests can use short horizons.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Horizons {
    #[serde(default = "default_warm_days")]
    pub warm_days: u32,
    #[serde(default = "default_cold_days")]
    pub cold_days: u32,
}

fn default_warm_days() -> u32 {
    DEFAULT_WARM_HORIZON_DAYS
}

fn default_cold_days() -> u32 {
    DEFAULT_COLD_HORIZON_DAYS
}

impl Default for Horizons {
    fn default() -> Self {
        Self {
            warm_days: DEFAULT_WARM_HORIZON_DAYS,
            cold_days: DEFAULT_COLD_HORIZON_DAYS,
        }
    }
}

impl Horizons {
    /// Billable horizon in days for an engine storage class.
    #[must_use]
    pub const fn days_for_class(&self, class: u8) -> u32 {
        match class {
            STORAGE_CLASS_HOT => 0,
            STORAGE_CLASS_WARM => self.warm_days,
            _ => self.cold_days,
        }
    }

    /// Billable horizon in milliseconds for an engine storage class.
    #[must_use]
    pub const fn ms_for_class(&self, class: u8) -> u64 {
        (self.days_for_class(class) as u64).saturating_mul(DAY_MS)
    }
}

fn default_cold_class() -> u8 {
    STORAGE_CLASS_COLD
}

/// Per-vault tier configuration (`<vault>/tier.json`).
///
/// `hot_slabs: None` keeps every newly written slab hot (the pre-tier
/// default, so existing vaults behave unchanged); `Some(n)` keeps the
/// last `n` slabs of each snapshot write hot and gives the rest
/// `cold_class`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierConfig {
    /// Number of most-recent freshly written slabs kept hot. `None`
    /// disables tiered placement (everything hot).
    #[serde(default)]
    pub hot_slabs: Option<usize>,
    /// Engine storage class for non-hot slabs: `WARM` (1) or `COLD`
    /// (2, restore-required; the default).
    #[serde(default = "default_cold_class")]
    pub cold_class: u8,
    /// Billable horizons per class (deletion-eligibility delays).
    #[serde(default)]
    pub horizons: Horizons,
    /// Optional persisted retrieval ceiling (`--max-retrieval-tier`).
    #[serde(default)]
    pub max_retrieval_tier: Option<RetrievalTier>,
}

impl Default for TierConfig {
    fn default() -> Self {
        Self {
            hot_slabs: None,
            cold_class: default_cold_class(),
            horizons: Horizons::default(),
            max_retrieval_tier: None,
        }
    }
}

impl TierConfig {
    /// Validate and normalize: `cold_class` must be `WARM` or `COLD`.
    pub fn validate(&self) -> Result<()> {
        if !matches!(self.cold_class, STORAGE_CLASS_WARM | STORAGE_CLASS_COLD) {
            return Err(VaultError::Corrupt(format!(
                "cold_class must be warm ({}) or cold ({}), got {}",
                STORAGE_CLASS_WARM, STORAGE_CLASS_COLD, self.cold_class
            )));
        }
        Ok(())
    }

    /// Storage class for the slab at 0-based write position `index`
    /// among `total` freshly written slabs: the last `hot_slabs` are
    /// hot, everything else is `cold_class`.
    #[must_use]
    pub fn placement_class(&self, index: usize, total: usize) -> u8 {
        match self.hot_slabs {
            None => STORAGE_CLASS_HOT,
            Some(hot) => {
                let hot = hot.min(total);
                if index + hot >= total {
                    STORAGE_CLASS_HOT
                } else {
                    self.cold_class
                }
            }
        }
    }

    /// Effective billable horizon for a vault-index storage class
    /// (`None`/`Some(0)` = hot).
    #[must_use]
    pub fn horizon_ms(&self, storage_class: Option<u8>) -> u64 {
        self.horizons.ms_for_class(effective_class(storage_class))
    }

    /// Load `<vault>/tier.json`, or the default (all hot) when absent.
    pub fn load(vault_dir: &std::path::Path) -> Result<Self> {
        let path = vault_dir.join(TIER_CONFIG_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)?;
        let config: Self = serde_json::from_str(&text)?;
        config.validate()?;
        Ok(config)
    }

    /// Persist atomically to `<vault>/tier.json`.
    pub fn save(&self, vault_dir: &std::path::Path) -> Result<()> {
        self.validate()?;
        let path = vault_dir.join(TIER_CONFIG_FILE);
        let text = serde_json::to_string_pretty(self)?;
        crate::vault::atomic_write(&path, text.as_bytes())
    }
}

/// Retrieval tier ordering for access-cost ceilings: `Hot` (local
/// disk) < `Warm` (standard remote) < `Cold` (Glacier Instant /
/// Flexible) < `Deep` (Glacier Deep Archive).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RetrievalTier {
    Hot,
    Warm,
    Cold,
    Deep,
}

impl RetrievalTier {
    /// All tiers in ascending order (deterministic iteration).
    pub const ALL: [Self; 4] = [Self::Hot, Self::Warm, Self::Cold, Self::Deep];

    /// Stable lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Warm => "warm",
            Self::Cold => "cold",
            Self::Deep => "deep",
        }
    }

    /// Index into fixed-size per-tier counter arrays.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Hot => 0,
            Self::Warm => 1,
            Self::Cold => 2,
            Self::Deep => 3,
        }
    }

    /// Map an engine storage class to the nearest retrieval tier.
    #[must_use]
    pub const fn from_storage_class(class: Option<u8>) -> Self {
        match effective_class(class) {
            STORAGE_CLASS_HOT => Self::Hot,
            STORAGE_CLASS_WARM => Self::Warm,
            _ => Self::Deep,
        }
    }
}

impl fmt::Display for RetrievalTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RetrievalTier {
    type Err = VaultError;

    fn from_str(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "hot" | "local" | "0" => Ok(Self::Hot),
            "warm" | "standard" | "1" => Ok(Self::Warm),
            "cold" | "glacier" | "instant" | "flexible" | "2" => Ok(Self::Cold),
            "deep" | "deep-archive" | "deep_archive" | "glacier-deep" | "3" => Ok(Self::Deep),
            other => Err(VaultError::Corrupt(format!(
                "unknown retrieval tier `{other}` (hot | warm | cold | deep)"
            ))),
        }
    }
}

/// Retrieval price for one tier: dollars per GB and per 1,000
/// requests (AWS-style decimal GB).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct RetrievalPrice {
    pub per_gb_usd: f64,
    pub per_1k_requests_usd: f64,
}

/// One tier's line in a projected retrieval cost.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CostLine {
    pub tier: RetrievalTier,
    pub slabs: u64,
    pub bytes: u64,
    pub requests: u64,
    pub usd: f64,
}

/// Projected retrieval cost, reusable by the cross-cloud cost module
/// (#20/#24).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct CostEstimate {
    pub lines: Vec<CostLine>,
    pub bytes: u64,
    pub requests: u64,
    pub total_usd: f64,
}

impl CostEstimate {
    /// One-line human summary (printed before a paid retrieval).
    #[must_use]
    pub fn render(&self) -> String {
        if self.lines.is_empty() {
            return "projected retrieval cost: $0.000000 (0 bytes, 0 requests)".to_string();
        }
        let tiers: Vec<&str> = self.lines.iter().map(|line| line.tier.as_str()).collect();
        format!(
            "projected retrieval cost: ${:.6} ({} byte(s), {} request(s), tier(s): {})",
            self.total_usd,
            self.bytes,
            self.requests,
            tiers.join(", ")
        )
    }
}

/// Deterministic retrieval price table. `Hot` is free (local disk);
/// the remote tiers mirror public cloud list prices closely enough to
/// make projection honest without pretending to be a billing engine.
#[derive(Clone, Debug, PartialEq)]
pub struct RetrievalCostModel {
    prices: BTreeMap<RetrievalTier, RetrievalPrice>,
}

impl Default for RetrievalCostModel {
    fn default() -> Self {
        Self::standard()
    }
}

/// One `(tier, bytes, request_count)` usage row.
pub type TierUsage = (RetrievalTier, u64, u64);

impl RetrievalCostModel {
    /// The default price table:
    /// - `hot`: free (local disk)
    /// - `warm`: S3 Standard style GET ($0.0004 / 1k, no per-GB)
    /// - `cold`: Glacier Instant/Flexible standard ($0.03 / GB,
    ///   $0.01 / 1k requests)
    /// - `deep`: Glacier Deep Archive standard ($0.02 / GB,
    ///   $0.05 / 1k requests)
    #[must_use]
    pub fn standard() -> Self {
        let mut prices = BTreeMap::new();
        prices.insert(
            RetrievalTier::Hot,
            RetrievalPrice {
                per_gb_usd: 0.0,
                per_1k_requests_usd: 0.0,
            },
        );
        prices.insert(
            RetrievalTier::Warm,
            RetrievalPrice {
                per_gb_usd: 0.0,
                per_1k_requests_usd: 0.0004,
            },
        );
        prices.insert(
            RetrievalTier::Cold,
            RetrievalPrice {
                per_gb_usd: 0.03,
                per_1k_requests_usd: 0.01,
            },
        );
        prices.insert(
            RetrievalTier::Deep,
            RetrievalPrice {
                per_gb_usd: 0.02,
                per_1k_requests_usd: 0.05,
            },
        );
        Self { prices }
    }

    /// Price for `tier` (falls back to the `Deep` price for unknown
    /// future tiers so projection never under-reports).
    #[must_use]
    pub fn price(&self, tier: RetrievalTier) -> RetrievalPrice {
        self.prices.get(&tier).copied().unwrap_or(RetrievalPrice {
            per_gb_usd: 0.02,
            per_1k_requests_usd: 0.05,
        })
    }

    /// Dollar cost of retrieving `bytes` with `requests` requests.
    #[must_use]
    pub fn cost(&self, tier: RetrievalTier, bytes: u64, requests: u64) -> f64 {
        let price = self.price(tier);
        let gb = bytes as f64 / 1_000_000_000.0;
        let thousands = requests as f64 / 1_000.0;
        gb * price.per_gb_usd + thousands * price.per_1k_requests_usd
    }

    /// Aggregate a deterministic usage list into a [`CostEstimate`].
    #[must_use]
    pub fn estimate(&self, usage: &[TierUsage]) -> CostEstimate {
        let mut per_tier: BTreeMap<RetrievalTier, (u64, u64, u64)> = BTreeMap::new();
        for &(tier, bytes, requests) in usage {
            let slot = per_tier.entry(tier).or_insert((0, 0, 0));
            slot.0 += 1;
            slot.1 += bytes;
            slot.2 += requests;
        }
        let mut estimate = CostEstimate::default();
        for (tier, (slabs, bytes, requests)) in per_tier {
            let usd = self.cost(tier, bytes, requests);
            estimate.lines.push(CostLine {
                tier,
                slabs,
                bytes,
                requests,
                usd,
            });
            estimate.bytes += bytes;
            estimate.requests += requests;
            estimate.total_usd += usd;
        }
        estimate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_orders_last_n_hot() {
        let mut cfg = TierConfig {
            hot_slabs: Some(2),
            cold_class: STORAGE_CLASS_COLD,
            ..TierConfig::default()
        };
        let classes: Vec<u8> = (0..5).map(|i| cfg.placement_class(i, 5)).collect();
        assert_eq!(
            classes,
            vec![
                STORAGE_CLASS_COLD,
                STORAGE_CLASS_COLD,
                STORAGE_CLASS_COLD,
                STORAGE_CLASS_HOT,
                STORAGE_CLASS_HOT
            ]
        );
        // Fewer slabs than the hot budget: all hot.
        assert_eq!(cfg.placement_class(0, 1), STORAGE_CLASS_HOT);
        // No tiering configured: all hot.
        cfg.hot_slabs = None;
        assert_eq!(cfg.placement_class(0, 5), STORAGE_CLASS_HOT);
        // Explicit all-cold.
        cfg.hot_slabs = Some(0);
        assert_eq!(cfg.placement_class(4, 5), STORAGE_CLASS_COLD);
    }

    #[test]
    fn horizons_default_and_override() {
        let cfg = TierConfig::default();
        assert_eq!(cfg.horizon_ms(None), 0);
        assert_eq!(cfg.horizon_ms(Some(STORAGE_CLASS_WARM)), 90 * DAY_MS);
        assert_eq!(cfg.horizon_ms(Some(STORAGE_CLASS_COLD)), 180 * DAY_MS);
        let custom = TierConfig {
            horizons: Horizons {
                warm_days: 1,
                cold_days: 3,
            },
            ..TierConfig::default()
        };
        assert_eq!(custom.horizon_ms(Some(STORAGE_CLASS_COLD)), 3 * DAY_MS);
    }

    #[test]
    fn cost_model_projects_deep_archive_window() {
        let model = RetrievalCostModel::standard();
        let estimate = model.estimate(&[(RetrievalTier::Deep, 8192, 1)]);
        let expected = 8192.0 / 1_000_000_000.0 * 0.02 + 0.05 / 1000.0;
        assert!((estimate.total_usd - expected).abs() < 1e-12);
        assert_eq!(estimate.bytes, 8192);
        assert_eq!(estimate.requests, 1);
        assert_eq!(estimate.lines.len(), 1);
        assert!(estimate.render().contains("projected retrieval cost: $"));
        // Hot is free.
        assert!(model.cost(RetrievalTier::Hot, 1_000_000_000, 1000) < 1e-12);
    }

    #[test]
    fn retrieval_tier_parses_aliases() {
        assert_eq!(
            "hot".parse::<RetrievalTier>().expect("hot"),
            RetrievalTier::Hot
        );
        assert_eq!(
            "deep-archive".parse::<RetrievalTier>().expect("deep"),
            RetrievalTier::Deep
        );
        assert_eq!(
            "glacier".parse::<RetrievalTier>().expect("cold"),
            RetrievalTier::Cold
        );
        assert!("nope".parse::<RetrievalTier>().is_err());
    }
}
