//! Provider price book, monthly cost model, slab placement and
//! egress-aware read routing (#20, #24, #59).
//!
//! Pure arithmetic over a documented 2026 list-price table: no network,
//! no cloud SDKs, no new dependencies. Every number the CLI, the daemon
//! and the GUI show traces to a [`ProviderPricing`] row here (cost
//! honesty law #11).
//!
//! Sizes are decimal (1 TB = 10^12 bytes), matching provider billing.
//! The price table lives in [`PriceBook::default_2026`] and can be
//! overridden per vault via `<vault>/cost.json` ([`CostConfig`]).
//!
//! Indicative storage and retrieval prices (#18, #2).
//!
//! Tiering decisions trade restore latency for money, so every tier
//! transition and warm-back prints a cost estimate before it runs
//! (cost-honesty law). The table below is an illustrative list price
//! table in USD over decimal GB — no provider SDK is involved. The
//! tiered locator (#2) replaces these values per provider through
//! [`PriceTable`]'s public fields.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

use crate::tierpolicy::TierClass;

/// Decimal GB (cloud billing unit).
pub const BYTES_PER_GB: f64 = 1_000_000_000.0;

/// One storage class's price vector, USD.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassPrice {
    /// Storage cost per decimal GB per month.
    pub storage_usd_per_gb_month: f64,
    /// Retrieval cost per decimal GB moved back to a readable tier.
    pub retrieval_usd_per_gb: f64,
    /// Request cost per 1,000 retrieval requests.
    pub retrieval_usd_per_1k_requests: f64,
}

/// Price table keyed by storage class.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct PriceTable {
    pub hot: ClassPrice,
    pub warm: ClassPrice,
    pub cold: ClassPrice,
}

impl PriceTable {
    /// Illustrative hot / warm / cold list prices (USD, decimal GB).
    ///
    /// Hot is local/NVMe-class storage; warm models an infrequent-access
    /// object tier; cold models an archive tier with a per-GB retrieval
    /// fee. The exact numbers are not a provider quote — they exist so
    /// projections are honest, deterministic, and printed before any
    /// transition.
    #[must_use]
    pub const fn indicative() -> Self {
        Self {
            hot: ClassPrice {
                storage_usd_per_gb_month: 0.023,
                retrieval_usd_per_gb: 0.0,
                retrieval_usd_per_1k_requests: 0.0,
            },
            warm: ClassPrice {
                storage_usd_per_gb_month: 0.004,
                retrieval_usd_per_gb: 0.01,
                retrieval_usd_per_1k_requests: 0.0004,
            },
            cold: ClassPrice {
                storage_usd_per_gb_month: 0.00099,
                retrieval_usd_per_gb: 0.02,
                retrieval_usd_per_1k_requests: 0.0005,
            },
        }
    }

    /// Price vector for `class`.
    #[must_use]
    pub fn price(&self, class: TierClass) -> ClassPrice {
        match class {
            TierClass::Hot => self.hot,
            TierClass::Warm => self.warm,
            TierClass::Cold => self.cold,
        }
    }

    /// Projected monthly storage cost of `bytes` in `class`, USD.
    #[must_use]
    pub fn monthly_storage_usd(&self, class: TierClass, bytes: u64) -> f64 {
        bytes as f64 / BYTES_PER_GB * self.price(class).storage_usd_per_gb_month
    }

    /// Estimated retrieval cost of moving `bytes` out of `class` with
    /// `requests` retrieval requests, USD.
    #[must_use]
    pub fn retrieval_usd(&self, class: TierClass, bytes: u64, requests: u64) -> f64 {
        let price = self.price(class);
        bytes as f64 / BYTES_PER_GB * price.retrieval_usd_per_gb
            + requests as f64 / 1_000.0 * price.retrieval_usd_per_1k_requests
    }
}

/// One TB in provider billing: decimal, 10^12 bytes.
pub const BYTES_PER_TB: f64 = 1e12;

/// Default cloud slab target for request-cost math (#20): 32 MiB.
pub const DEFAULT_SLAB_BYTES: u64 = 32 * 1024 * 1024;

/// Cloud slab targets below this make request fees dominate (#20/#24).
pub const MIN_CLOUD_SLAB_BYTES: u64 = 8 * 1024 * 1024;

/// Provider id of local disk storage — no provider bill.
pub const LOCAL_PROVIDER: &str = "local";

/// Vault-level cost configuration file name (`<vault>/cost.json`).
pub const CONFIG_FILE: &str = "cost.json";

/// Storage class of a slab (mirrors the engine `slab_hints` constants;
/// unhinted slabs are hot).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageClass {
    Hot,
    Warm,
    Cold,
}

impl StorageClass {
    /// All classes in engine code order (hot, warm, cold).
    pub const ALL: [StorageClass; 3] = [Self::Hot, Self::Warm, Self::Cold];

    /// Map an engine `VaultSlabRecord.storage_class` (or manifest
    /// slab hint) to a pricing tier. `None` and unknown values are hot,
    /// matching the engine's "unhinted = hot" default.
    #[must_use]
    pub fn from_engine(class: Option<u8>) -> Self {
        match class {
            Some(1) => Self::Warm,
            Some(2) => Self::Cold,
            _ => Self::Hot,
        }
    }

    /// The engine `slab_hints` storage-class constant.
    #[must_use]
    pub fn to_engine(self) -> u8 {
        match self {
            Self::Hot => 0,
            Self::Warm => 1,
            Self::Cold => 2,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Warm => "warm",
            Self::Cold => "cold",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "hot" => Some(Self::Hot),
            "warm" => Some(Self::Warm),
            "cold" | "archive" => Some(Self::Cold),
            _ => None,
        }
    }
}

impl fmt::Display for StorageClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One provider (or provider tier) price row: 2026 list prices in USD.
///
/// All storage and retrieval prices are per TB-month / per TB;
/// request prices are per 1,000 PUT-class requests (the AWS S3 list
/// convention: $0.005 per 1,000 = $5 per million).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProviderPricing {
    /// Stable id (`b2`, `wasabi`, `r2`, `glacier-deep`, `local`, ...).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Storage tier this row provides.
    pub tier: StorageClass,
    /// $ per TB-month stored.
    pub storage_per_tb_month: f64,
    /// $ per TB egress beyond the free allowance.
    pub egress_per_tb: f64,
    /// Free egress allowance as a multiple of stored bytes per month
    /// (B2 = 3.0); 0 = no allowance.
    #[serde(default)]
    pub free_egress_multiplier: f64,
    /// Minimum billable stored bytes (Wasabi = 1 TB).
    #[serde(default)]
    pub minimum_billable_bytes: u64,
    /// Minimum billable storage duration in days (Wasabi 90, Glacier
    /// 90/90/180).
    #[serde(default)]
    pub minimum_storage_days: u32,
    /// $ per TB retrieved (Glacier classes).
    #[serde(default)]
    pub retrieval_per_tb: f64,
    /// $ per 1,000 PUT-class requests.
    #[serde(default)]
    pub put_per_1k_usd: f64,
    /// Free PUT-class requests per month.
    #[serde(default)]
    pub free_put_per_month: u64,
    /// Restore-time description ("instant", "minutes to hours", ...).
    #[serde(default)]
    pub restore_time: String,
    /// Short pricing note for warnings.
    #[serde(default)]
    pub note: String,
}

impl ProviderPricing {
    /// Monthly cost line for `stored_bytes` stored, `retrieval_bytes`
    /// retrieved, `egress_bytes` egressed, and `objects` PUT-class
    /// requests (one slab object = one PUT).
    #[must_use]
    pub fn line(
        &self,
        stored_bytes: u64,
        retrieval_bytes: u64,
        egress_bytes: u64,
        objects: u64,
    ) -> CostLine {
        let billable_bytes = stored_bytes.max(self.minimum_billable_bytes);
        let storage_usd = usd_per_tb(billable_bytes, self.storage_per_tb_month);
        let retrieval_usd = usd_per_tb(retrieval_bytes, self.retrieval_per_tb);
        let egress_usd = self.egress_charge(stored_bytes, egress_bytes);
        let billable_objects = objects.saturating_sub(self.free_put_per_month);
        let request_usd = billable_objects as f64 / 1_000.0 * self.put_per_1k_usd;
        CostLine {
            storage_usd,
            retrieval_usd,
            egress_usd,
            request_usd,
            total_usd: storage_usd + retrieval_usd + egress_usd + request_usd,
            billable_bytes,
            objects,
        }
    }

    /// Cost to restore `restore_bytes` from a provider holding
    /// `stored_bytes` — retrieval + egress fees only (no storage or
    /// PUT-request fees).
    #[must_use]
    pub fn restore_charge(&self, stored_bytes: u64, restore_bytes: u64) -> f64 {
        usd_per_tb(restore_bytes, self.retrieval_per_tb)
            + self.egress_charge(stored_bytes, restore_bytes)
    }

    fn egress_charge(&self, stored_bytes: u64, egress_bytes: u64) -> f64 {
        let free = self.free_egress_multiplier * stored_bytes as f64;
        let billable = (egress_bytes as f64 - free).max(0.0);
        billable / BYTES_PER_TB * self.egress_per_tb
    }
}

fn usd_per_tb(bytes: u64, price_per_tb: f64) -> f64 {
    bytes as f64 / BYTES_PER_TB * price_per_tb
}

/// One computed monthly cost line.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CostLine {
    pub storage_usd: f64,
    pub retrieval_usd: f64,
    pub egress_usd: f64,
    pub request_usd: f64,
    pub total_usd: f64,
    /// Bytes actually billed (after any minimum floor).
    pub billable_bytes: u64,
    /// PUT-class objects counted (slabs).
    pub objects: u64,
}

/// The 2026 price table. Provider ids are stable; per-vault overrides
/// merge by id ([`PriceBook::with_overrides`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PriceBook {
    pub providers: Vec<ProviderPricing>,
}

impl PriceBook {
    /// The documented 2026 list-price defaults (docs/providers.md).
    #[must_use]
    pub fn default_2026() -> Self {
        Self {
            providers: vec![
                local_provider(),
                b2_provider(),
                wasabi_provider(),
                r2_provider(),
                glacier_instant_provider(),
                glacier_flexible_provider(),
                glacier_deep_provider(),
                gcs_standard_provider(),
                gcs_nearline_provider(),
                gcs_coldline_provider(),
                gcs_archive_provider(),
                azure_hot_provider(),
                azure_cool_provider(),
                azure_archive_provider(),
            ],
        }
    }

    #[must_use]
    pub fn provider(&self, id: &str) -> Option<&ProviderPricing> {
        self.providers.iter().find(|p| p.id == id)
    }

    /// Apply per-vault overrides: rows match on `id` and replace that
    /// row in place; unknown ids append (new providers/tiers).
    #[must_use]
    pub fn with_overrides(&self, overrides: &[ProviderPricing]) -> Self {
        let mut providers = self.providers.clone();
        for row in overrides {
            if let Some(slot) = providers.iter_mut().find(|p| p.id == row.id) {
                *slot = row.clone();
            } else {
                providers.push(row.clone());
            }
        }
        Self { providers }
    }
}

fn local_provider() -> ProviderPricing {
    ProviderPricing {
        id: LOCAL_PROVIDER.to_string(),
        name: "Local disk".to_string(),
        tier: StorageClass::Hot,
        storage_per_tb_month: 0.0,
        egress_per_tb: 0.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 0,
        retrieval_per_tb: 0.0,
        put_per_1k_usd: 0.0,
        free_put_per_month: 0,
        restore_time: "local".to_string(),
        note: "Local attached storage — no provider bill.".to_string(),
    }
}

fn b2_provider() -> ProviderPricing {
    ProviderPricing {
        id: "b2".to_string(),
        name: "Backblaze B2".to_string(),
        tier: StorageClass::Hot,
        storage_per_tb_month: 6.0,
        egress_per_tb: 10.0,
        free_egress_multiplier: 3.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 0,
        retrieval_per_tb: 0.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "instant".to_string(),
        note: "Free egress up to 3x stored/month, then $10/TB; no minimums.".to_string(),
    }
}

fn wasabi_provider() -> ProviderPricing {
    ProviderPricing {
        id: "wasabi".to_string(),
        name: "Wasabi".to_string(),
        tier: StorageClass::Hot,
        storage_per_tb_month: 7.99,
        egress_per_tb: 0.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 1_000_000_000_000,
        minimum_storage_days: 90,
        retrieval_per_tb: 0.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "instant".to_string(),
        note: "1 TB minimum billed, 90-day minimum storage; zero egress fees.".to_string(),
    }
}

fn r2_provider() -> ProviderPricing {
    ProviderPricing {
        id: "r2".to_string(),
        name: "Cloudflare R2".to_string(),
        tier: StorageClass::Hot,
        storage_per_tb_month: 15.0,
        egress_per_tb: 0.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 0,
        retrieval_per_tb: 0.0,
        put_per_1k_usd: 0.0045,
        free_put_per_month: 1_000_000,
        restore_time: "instant".to_string(),
        note: "Zero egress fees; 1M free Class A ops/month; $15/TB-month rises to $18.50 in 2027."
            .to_string(),
    }
}

fn glacier_instant_provider() -> ProviderPricing {
    ProviderPricing {
        id: "glacier-instant".to_string(),
        name: "AWS S3 Glacier Instant Retrieval".to_string(),
        tier: StorageClass::Cold,
        storage_per_tb_month: 4.10,
        egress_per_tb: 92.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 90,
        retrieval_per_tb: 10.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "instant".to_string(),
        note: "90-day minimum; $10/TB retrieval + $92/TB egress.".to_string(),
    }
}

fn glacier_flexible_provider() -> ProviderPricing {
    ProviderPricing {
        id: "glacier-flexible".to_string(),
        name: "AWS S3 Glacier Flexible Retrieval".to_string(),
        tier: StorageClass::Cold,
        storage_per_tb_month: 3.69,
        egress_per_tb: 92.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 90,
        retrieval_per_tb: 10.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "minutes to hours".to_string(),
        note: "90-day minimum; $10/TB retrieval + $92/TB egress.".to_string(),
    }
}

fn glacier_deep_provider() -> ProviderPricing {
    ProviderPricing {
        id: "glacier-deep".to_string(),
        name: "AWS S3 Glacier Deep Archive".to_string(),
        tier: StorageClass::Cold,
        storage_per_tb_month: 1.01,
        egress_per_tb: 92.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 180,
        retrieval_per_tb: 20.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "12-48 h".to_string(),
        note: "180-day minimum; $20/TB retrieval + $92/TB egress; 12-48 h restores.".to_string(),
    }
}

fn gcs_standard_provider() -> ProviderPricing {
    ProviderPricing {
        id: "gcs-standard".to_string(),
        name: "Google Cloud Storage Standard".to_string(),
        tier: StorageClass::Hot,
        storage_per_tb_month: 20.0,
        egress_per_tb: 120.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 0,
        retrieval_per_tb: 0.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "instant".to_string(),
        note: "No minimums; $120/TB egress (JSON API native transport).".to_string(),
    }
}

fn gcs_nearline_provider() -> ProviderPricing {
    ProviderPricing {
        id: "gcs-nearline".to_string(),
        name: "Google Cloud Storage Nearline".to_string(),
        tier: StorageClass::Warm,
        storage_per_tb_month: 10.0,
        egress_per_tb: 120.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 90,
        retrieval_per_tb: 10.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "instant".to_string(),
        note: "90-day minimum; $10/TB retrieval + $120/TB egress.".to_string(),
    }
}

fn gcs_coldline_provider() -> ProviderPricing {
    ProviderPricing {
        id: "gcs-coldline".to_string(),
        name: "Google Cloud Storage Coldline".to_string(),
        tier: StorageClass::Cold,
        storage_per_tb_month: 4.0,
        egress_per_tb: 120.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 90,
        retrieval_per_tb: 10.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "instant".to_string(),
        note: "90-day minimum; $10/TB retrieval + $120/TB egress.".to_string(),
    }
}

fn gcs_archive_provider() -> ProviderPricing {
    ProviderPricing {
        id: "gcs-archive".to_string(),
        name: "Google Cloud Storage Archive".to_string(),
        tier: StorageClass::Cold,
        storage_per_tb_month: 1.21,
        egress_per_tb: 120.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 365,
        retrieval_per_tb: 50.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "instant".to_string(),
        note: "365-day minimum; $50/TB retrieval + $120/TB egress; no restore job, but \
               a full restore costs $170/TB."
            .to_string(),
    }
}

fn azure_hot_provider() -> ProviderPricing {
    ProviderPricing {
        id: "azure-hot".to_string(),
        name: "Azure Blob Storage Hot".to_string(),
        tier: StorageClass::Hot,
        storage_per_tb_month: 18.4,
        egress_per_tb: 87.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 0,
        retrieval_per_tb: 0.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "instant".to_string(),
        note: "No minimums; $87/TB egress (REST API native transport).".to_string(),
    }
}

fn azure_cool_provider() -> ProviderPricing {
    ProviderPricing {
        id: "azure-cool".to_string(),
        name: "Azure Blob Storage Cool".to_string(),
        tier: StorageClass::Warm,
        storage_per_tb_month: 10.0,
        egress_per_tb: 87.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 30,
        retrieval_per_tb: 10.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "instant".to_string(),
        note: "30-day minimum; $10/TB retrieval + $87/TB egress.".to_string(),
    }
}

fn azure_archive_provider() -> ProviderPricing {
    ProviderPricing {
        id: "azure-archive".to_string(),
        name: "Azure Blob Storage Archive".to_string(),
        tier: StorageClass::Cold,
        storage_per_tb_month: 0.99,
        egress_per_tb: 87.0,
        free_egress_multiplier: 0.0,
        minimum_billable_bytes: 0,
        minimum_storage_days: 180,
        retrieval_per_tb: 10.0,
        put_per_1k_usd: 0.005,
        free_put_per_month: 0,
        restore_time: "hours (rehydrate)".to_string(),
        note: "180-day minimum; $10/TB retrieval + $87/TB egress; rehydration (Set Blob Tier) \
               is required before reads and takes hours."
            .to_string(),
    }
}

/// Access profile for sizing estimates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// All hot — frequent restores.
    Active,
    /// All cold — deep archive.
    Archive,
    /// Recent 20% hot, the rest archived.
    Mixed,
}

impl Profile {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "archive" => Some(Self::Archive),
            "mixed" => Some(Self::Mixed),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archive => "archive",
            Self::Mixed => "mixed",
        }
    }

    /// Share of stored bytes that stays on the hot tier.
    #[must_use]
    pub fn hot_fraction(self) -> f64 {
        match self {
            Self::Active => 1.0,
            Self::Archive => 0.0,
            Self::Mixed => 0.2,
        }
    }

    /// Share of stored bytes that goes to the archive tier.
    #[must_use]
    pub fn archive_fraction(self) -> f64 {
        1.0 - self.hot_fraction()
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Redundancy multiplier: no copies, mirror N copies, or erasure
/// coding k data + m parity shards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Redundancy {
    None,
    Mirror { replicas: u32 },
    Ec { data: u32, parity: u32 },
}

impl Redundancy {
    /// Parse `none`, `mirror` (2 replicas), `mirror:N`, `ec` (4+2),
    /// or `ec:K+M`.
    pub fn parse(text: &str) -> std::result::Result<Self, String> {
        let lowered = text.trim().to_ascii_lowercase();
        match lowered.as_str() {
            "none" => Ok(Self::None),
            "mirror" => Ok(Self::Mirror { replicas: 2 }),
            "ec" => Ok(Self::Ec { data: 4, parity: 2 }),
            other => {
                if let Some(rest) = other.strip_prefix("mirror:") {
                    let replicas: u32 = rest
                        .parse()
                        .map_err(|_| format!("invalid redundancy `{text}`"))?;
                    if replicas == 0 {
                        return Err("mirror replicas must be at least 1".to_string());
                    }
                    Ok(Self::Mirror { replicas })
                } else if let Some(rest) = other.strip_prefix("ec:") {
                    let (k, m) = rest
                        .split_once('+')
                        .ok_or_else(|| format!("invalid redundancy `{text}` (expected ec:K+M)"))?;
                    let data: u32 = k
                        .parse()
                        .map_err(|_| format!("invalid redundancy `{text}`"))?;
                    let parity: u32 = m
                        .parse()
                        .map_err(|_| format!("invalid redundancy `{text}`"))?;
                    if data == 0 {
                        return Err("erasure-coding data shards must be at least 1".to_string());
                    }
                    Ok(Self::Ec { data, parity })
                } else {
                    Err(format!(
                        "unknown redundancy `{text}` (none | mirror[:N] | ec[:K+M])"
                    ))
                }
            }
        }
    }

    /// Stored-footprint multiplier relative to the logical stored size.
    #[must_use]
    pub fn factor(self) -> f64 {
        match self {
            Self::None => 1.0,
            Self::Mirror { replicas } => f64::from(replicas),
            Self::Ec { data, parity } => f64::from(data + parity) / f64::from(data.max(1)),
        }
    }

    /// Human label, e.g. `ec 4+2 (1.50x)`.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::None => "none".to_string(),
            Self::Mirror { replicas } => format!("mirror {replicas}x ({:.2}x)", self.factor()),
            Self::Ec { data, parity } => {
                format!("ec {data}+{parity} ({:.2}x)", self.factor())
            }
        }
    }
}

/// Provider estimation request: stored size, profile, redundancy, and
/// optional expected retrieval / egress volumes plus the cloud slab
/// target for request-cost math.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EstimateRequest {
    pub size_bytes: u64,
    pub profile: Profile,
    pub redundancy: Redundancy,
    #[serde(default = "default_slab_bytes")]
    pub slab_bytes: u64,
    #[serde(default)]
    pub retrieval_bytes: u64,
    #[serde(default)]
    pub egress_bytes: u64,
}

fn default_slab_bytes() -> u64 {
    DEFAULT_SLAB_BYTES
}

impl EstimateRequest {
    /// Default request for `size_bytes`: mixed profile, no redundancy,
    /// 32 MiB slabs, no expected retrieval/egress.
    #[must_use]
    pub fn new(size_bytes: u64) -> Self {
        Self {
            size_bytes,
            profile: Profile::Mixed,
            redundancy: Redundancy::None,
            slab_bytes: DEFAULT_SLAB_BYTES,
            retrieval_bytes: 0,
            egress_bytes: 0,
        }
    }
}

/// One provider's share of an estimate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EstimatePart {
    pub provider: String,
    pub name: String,
    pub tier: StorageClass,
    pub bytes: u64,
    pub objects: u64,
    pub line: CostLine,
    /// Cost to restore all of this part's bytes once (retrieval + egress).
    pub restore_usd: f64,
}

/// A complete provider or provider-combo estimate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProviderEstimate {
    /// Combo id: `b2`, `glacier-deep`, or `b2+glacier-deep`.
    pub id: String,
    pub name: String,
    pub bytes: u64,
    pub monthly_usd: f64,
    pub storage_usd: f64,
    pub request_usd: f64,
    /// Cost to restore every stored byte once.
    pub full_restore_usd: f64,
    pub parts: Vec<EstimatePart>,
    pub warnings: Vec<String>,
}

/// Result of `limnium providers`: one row per provider/combo.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProviderReport {
    pub size_bytes: u64,
    pub slab_bytes: u64,
    pub profile: Profile,
    pub redundancy: Redundancy,
    pub redundancy_factor: f64,
    /// `size_bytes × redundancy_factor`.
    pub billable_bytes: u64,
    pub estimates: Vec<ProviderEstimate>,
    pub warnings: Vec<String>,
}

/// Estimate monthly cost for every provider/combo matching the
/// request's profile.
#[must_use]
pub fn estimate_providers(book: &PriceBook, req: &EstimateRequest) -> ProviderReport {
    let factor = req.redundancy.factor();
    let billable_bytes = (req.size_bytes as f64 * factor).round() as u64;
    let mut estimates = Vec::new();
    match req.profile {
        Profile::Active => {
            for pricing in cloud_providers(book, StorageClass::Hot) {
                estimates.push(estimate_single(pricing, req, billable_bytes));
            }
        }
        Profile::Archive => {
            for pricing in cloud_providers(book, StorageClass::Cold) {
                estimates.push(estimate_single(pricing, req, billable_bytes));
            }
        }
        Profile::Mixed => {
            for hot in cloud_providers(book, StorageClass::Hot) {
                estimates.push(estimate_mixed(book, hot, req, billable_bytes));
            }
        }
    }
    ProviderReport {
        size_bytes: req.size_bytes,
        slab_bytes: req.slab_bytes,
        profile: req.profile,
        redundancy: req.redundancy,
        redundancy_factor: factor,
        billable_bytes,
        estimates,
        warnings: report_warnings(req),
    }
}

fn cloud_providers(book: &PriceBook, tier: StorageClass) -> Vec<&ProviderPricing> {
    book.providers
        .iter()
        .filter(|p| p.tier == tier && p.id != LOCAL_PROVIDER)
        .collect()
}

fn report_warnings(req: &EstimateRequest) -> Vec<String> {
    let mut warnings = vec![
        "Never place manifests or the vault index on a retrieval-class tier — a vault must open \
         without a restore job."
            .to_string(),
        "Glacier is a trap for anything restored more than ~yearly: retrieval fees + $92/TB \
         egress exceed a year of B2 storage on a single full restore."
            .to_string(),
        "Lifecycle transitions are billed per 1,000 objects — batch them; cloud vaults target \
         16–64 MB slabs (1 TB at 1 MB objects ≈ $5 per PUT pass, at 64 KB ≈ $80)."
            .to_string(),
        "Sizes are decimal: 1 TB = 10^12 bytes, matching provider billing.".to_string(),
    ];
    if req.profile == Profile::Mixed {
        warnings.push(format!(
            "Mixed profile: {:.0}% hot / {:.0}% archive — recent slabs stay hot, older slabs \
             archive.",
            req.profile.hot_fraction() * 100.0,
            req.profile.archive_fraction() * 100.0
        ));
    }
    if req.slab_bytes < MIN_CLOUD_SLAB_BYTES {
        warnings.push(format!(
            "Slab target {} is below the 8 MB floor — object request fees dominate; cloud slabs \
             should target 16–64 MB.",
            format_size(req.slab_bytes)
        ));
    }
    if !matches!(req.redundancy, Redundancy::None) {
        warnings.push(format!(
            "Redundancy multiplies stored bytes by {:.2}x ({}); parity/replica slabs must live \
             in a different failure domain.",
            req.redundancy.factor(),
            req.redundancy.label()
        ));
    }
    warnings
}

fn objects_for(bytes: u64, slab_bytes: u64) -> u64 {
    if slab_bytes == 0 {
        return 0;
    }
    bytes.div_ceil(slab_bytes)
}

fn estimate_part(
    pricing: &ProviderPricing,
    bytes: u64,
    req: &EstimateRequest,
    retrieval_bytes: u64,
    egress_bytes: u64,
) -> EstimatePart {
    let objects = objects_for(bytes, req.slab_bytes);
    let line = pricing.line(bytes, retrieval_bytes, egress_bytes, objects);
    let restore_usd = pricing.restore_charge(bytes, bytes);
    EstimatePart {
        provider: pricing.id.clone(),
        name: pricing.name.clone(),
        tier: pricing.tier,
        bytes,
        objects,
        line,
        restore_usd,
    }
}

fn estimate_single(
    pricing: &ProviderPricing,
    req: &EstimateRequest,
    bytes: u64,
) -> ProviderEstimate {
    let part = estimate_part(pricing, bytes, req, req.retrieval_bytes, req.egress_bytes);
    let warnings = part_warnings(pricing, &part, req.slab_bytes);
    ProviderEstimate {
        id: pricing.id.clone(),
        name: pricing.name.clone(),
        bytes,
        monthly_usd: part.line.total_usd,
        storage_usd: part.line.storage_usd,
        request_usd: part.line.request_usd,
        full_restore_usd: part.restore_usd,
        parts: vec![part],
        warnings,
    }
}

fn estimate_mixed(
    book: &PriceBook,
    hot: &ProviderPricing,
    req: &EstimateRequest,
    billable_bytes: u64,
) -> ProviderEstimate {
    let hot_bytes = (billable_bytes as f64 * req.profile.hot_fraction()).round() as u64;
    let archive_bytes = billable_bytes.saturating_sub(hot_bytes);
    let hot_part = estimate_part(hot, hot_bytes, req, 0, 0);
    let mut parts = vec![hot_part];
    let mut warnings = part_warnings(hot, &parts[0], req.slab_bytes);
    let archive_id = "glacier-deep";
    if let Some(archive) = book.provider(archive_id).filter(|p| p.id != LOCAL_PROVIDER) {
        let part = estimate_part(
            archive,
            archive_bytes,
            req,
            req.retrieval_bytes,
            req.egress_bytes,
        );
        warnings.extend(part_warnings(archive, &part, req.slab_bytes));
        parts.push(part);
    } else if archive_bytes > 0 {
        // No cold row in a custom table: price the archive share hot.
        let part = estimate_part(
            hot,
            archive_bytes,
            req,
            req.retrieval_bytes,
            req.egress_bytes,
        );
        warnings.extend(part_warnings(hot, &part, req.slab_bytes));
        parts.push(part);
        warnings.push(format!(
            "No `{archive_id}` price row in the price book — archive share priced as {}.",
            hot.name
        ));
    }
    let monthly_usd = parts.iter().map(|p| p.line.total_usd).sum();
    let storage_usd = parts.iter().map(|p| p.line.storage_usd).sum();
    let request_usd = parts.iter().map(|p| p.line.request_usd).sum();
    let full_restore_usd = parts.iter().map(|p| p.restore_usd).sum();
    let name = parts.get(1).map_or_else(
        || hot.name.clone(),
        |archive| format!("{} hot + {}", hot.name, archive.name),
    );
    dedup(&mut warnings);
    ProviderEstimate {
        id: format!("{}+{archive_id}", hot.id),
        name,
        bytes: billable_bytes,
        monthly_usd,
        storage_usd,
        request_usd,
        full_restore_usd,
        parts,
        warnings,
    }
}

fn part_warnings(pricing: &ProviderPricing, part: &EstimatePart, slab_bytes: u64) -> Vec<String> {
    let mut out = Vec::new();
    if pricing.minimum_billable_bytes > part.bytes && part.bytes > 0 {
        out.push(format!(
            "{}: {} minimum billed — {} is priced at the floor of {}.",
            pricing.name,
            format_size(pricing.minimum_billable_bytes),
            format_size(part.bytes),
            format_size(part.line.billable_bytes)
        ));
    }
    if pricing.id == "wasabi" {
        out.push(
            "Wasabi: 1 TB minimum billable storage and 90-day minimum retention — early deletes \
             incur the remaining days."
                .to_string(),
        );
    }
    if pricing.id == "r2" {
        out.push(
            "Cloudflare R2: list price rises from $15 to $18.50/TB-month in 2027.".to_string(),
        );
    }
    if pricing.minimum_storage_days > 0 && pricing.tier == StorageClass::Cold {
        out.push(format!(
            "{}: {}-day minimum storage; early deletes are billed for the remainder.",
            pricing.name, pricing.minimum_storage_days
        ));
    }
    if pricing.tier == StorageClass::Warm && pricing.retrieval_per_tb > 0.0 {
        out.push(format!(
            "{}: ${:.2}/TB retrieval + ${:.2}/TB egress for warm-tier restores{}.",
            pricing.name,
            pricing.retrieval_per_tb,
            pricing.egress_per_tb,
            if pricing.minimum_storage_days > 0 {
                format!("; {}-day minimum storage", pricing.minimum_storage_days)
            } else {
                String::new()
            }
        ));
    }
    if pricing.id.starts_with("gcs-") || pricing.id.starts_with("azure-") {
        out.push(format!("{}: {}", pricing.name, pricing.note));
    }
    if pricing.tier == StorageClass::Cold && part.bytes > 0 {
        out.push(format!(
            "{}: ${:.2}/TB retrieval + ${:.2}/TB egress; full restore of {} ≈ ${:.2}; restore \
             time {}.",
            pricing.name,
            pricing.retrieval_per_tb,
            pricing.egress_per_tb,
            format_size(part.bytes),
            part.restore_usd,
            pricing.restore_time
        ));
    }
    if part.line.request_usd > 0.0 && part.objects > 0 {
        out.push(format!(
            "{}: {} slab PUTs at {} target → ${:.2} request fees per pass (list ${}/1k PUTs).",
            pricing.name,
            part.objects,
            format_size(slab_bytes),
            part.line.request_usd,
            pricing.put_per_1k_usd
        ));
    }
    out
}

fn dedup(items: &mut Vec<String>) {
    let mut seen = std::collections::BTreeSet::new();
    items.retain(|item| seen.insert(item.clone()));
}

/// Parse a human size: `2TB`, `500GB`, `1.5 TB`, `64MiB`, `1024`.
/// Decimal units are 10^3-based (provider billing); `KiB`/`MiB`/...
/// are 1024-based.
pub fn parse_size(text: &str) -> std::result::Result<u64, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("empty size".to_string());
    }
    let split = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '_'))
        .unwrap_or(trimmed.len());
    let (number, suffix) = trimmed.split_at(split);
    let value: f64 = number
        .replace('_', "")
        .parse()
        .map_err(|_| format!("invalid size `{text}`"))?;
    if !value.is_finite() || value < 0.0 {
        return Err(format!("invalid size `{text}`"));
    }
    let multiplier = match suffix.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1e3,
        "m" | "mb" => 1e6,
        "g" | "gb" => 1e9,
        "t" | "tb" => 1e12,
        "p" | "pb" => 1e15,
        "ki" | "kib" => 1024.0,
        "mi" | "mib" => 1024.0 * 1024.0,
        "gi" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "ti" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        other => return Err(format!("unknown size unit `{other}` in `{text}`")),
    };
    let bytes = value * multiplier;
    if bytes >= u64::MAX as f64 {
        return Err(format!("size `{text}` is too large"));
    }
    Ok(bytes.round() as u64)
}

/// Human size in decimal units (matches billing).
#[must_use]
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KB", "MB", "GB", "TB", "PB"];
    if bytes < 1_000 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = "B";
    for candidate in UNITS {
        value /= 1_000.0;
        unit = candidate;
        if value < 1_000.0 {
            break;
        }
    }
    if value >= 100.0 {
        format!("{value:.0} {unit}")
    } else {
        format!("{value:.2} {unit}")
    }
}

/// Slab placement policy: which provider row serves each access class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementPolicy {
    pub hot_provider: String,
    pub warm_provider: String,
    pub cold_provider: String,
}

impl Default for PlacementPolicy {
    fn default() -> Self {
        Self {
            hot_provider: "b2".to_string(),
            warm_provider: "glacier-instant".to_string(),
            cold_provider: "glacier-deep".to_string(),
        }
    }
}

/// One slab's chosen home.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Placement {
    pub provider: String,
    pub provider_name: String,
    pub tier: StorageClass,
    pub access_class: StorageClass,
    pub bytes: u64,
    pub monthly_usd: f64,
}

impl PlacementPolicy {
    /// Choose provider + tier for one slab of `bytes` with the given
    /// access class (hot = frequently restored, warm = occasional,
    /// cold = archive). Returns `None` when the policy names a provider
    /// absent from the price book.
    #[must_use]
    pub fn place(
        &self,
        access_class: StorageClass,
        bytes: u64,
        book: &PriceBook,
    ) -> Option<Placement> {
        let provider_id = match access_class {
            StorageClass::Hot => &self.hot_provider,
            StorageClass::Warm => &self.warm_provider,
            StorageClass::Cold => &self.cold_provider,
        };
        let pricing = book.provider(provider_id)?;
        Some(Placement {
            provider: pricing.id.clone(),
            provider_name: pricing.name.clone(),
            tier: pricing.tier,
            access_class,
            bytes,
            monthly_usd: pricing.line(bytes, 0, 0, 1).total_usd,
        })
    }
}

/// One readable replica of a slab (provider + storage class + latency).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replica {
    pub provider: String,
    pub storage_class: StorageClass,
    pub latency_ms: u32,
}

/// Month-to-date egress accounting per provider, the input to
/// egress-aware read routing (#20).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressLedger {
    /// Bytes stored per provider id (the free-egress allowance base).
    #[serde(default)]
    pub stored_bytes: BTreeMap<String, u64>,
    /// Bytes already egressed this month per provider id.
    #[serde(default)]
    pub egressed_bytes: BTreeMap<String, u64>,
}

impl EgressLedger {
    /// Record an egress of `bytes` from `provider`.
    pub fn charge(&mut self, provider: &str, bytes: u64) {
        *self.egressed_bytes.entry(provider.to_string()).or_insert(0) += bytes;
    }
}

/// Public read-cost of fetching `bytes` from `pricing` under `ledger`
/// (retrieval + billable egress after the provider's free allowance).
#[must_use]
pub fn read_cost_usd(pricing: &ProviderPricing, ledger: &EgressLedger, bytes: u64) -> f64 {
    read_cost(pricing, ledger, bytes)
}

fn read_cost(pricing: &ProviderPricing, ledger: &EgressLedger, bytes: u64) -> f64 {
    let stored = ledger.stored_bytes.get(&pricing.id).copied().unwrap_or(0);
    let used = ledger.egressed_bytes.get(&pricing.id).copied().unwrap_or(0);
    let free = pricing.free_egress_multiplier * stored as f64;
    let remaining_free = (free - used as f64).max(0.0);
    let billable = (bytes as f64 - remaining_free).max(0.0);
    let egress = billable / BYTES_PER_TB * pricing.egress_per_tb;
    let retrieval = usd_per_tb(bytes, pricing.retrieval_per_tb);
    egress + retrieval
}

/// Rank replicas by effective read cost (ascending), filtering
/// unknown providers and — unless `allow_archive` — retrieval-class
/// replicas. Ties (cost within 1e-12) break on latency then provider
/// id, deterministically.
#[must_use]
pub fn rank_replicas<'a>(
    replicas: &'a [Replica],
    book: &PriceBook,
    ledger: &EgressLedger,
    bytes: u64,
    allow_archive: bool,
) -> Vec<&'a Replica> {
    let mut candidates: Vec<(&Replica, f64)> = Vec::new();
    for replica in replicas {
        let Some(pricing) = book.provider(&replica.provider) else {
            continue;
        };
        if replica.storage_class == StorageClass::Cold && !allow_archive {
            continue;
        }
        candidates.push((replica, read_cost(pricing, ledger, bytes)));
    }
    candidates.sort_by(|(left, left_cost), (right, right_cost)| {
        if (left_cost - right_cost).abs() <= 1e-12 {
            (left.latency_ms, left.provider.as_str())
                .cmp(&(right.latency_ms, right.provider.as_str()))
        } else {
            left_cost
                .partial_cmp(right_cost)
                .unwrap_or(std::cmp::Ordering::Equal)
        }
    });
    candidates.into_iter().map(|(replica, _)| replica).collect()
}

/// Pick the replica with the lowest effective read cost for `bytes`:
/// free egress allowance first (B2's 3× stored), then zero-egress
/// providers (R2/Wasabi), then the cheapest paid egress. A
/// retrieval-class replica is never chosen unless `allow_archive`.
/// Ties break on latency, then provider id (deterministic).
#[must_use]
pub fn route_read<'a>(
    replicas: &'a [Replica],
    book: &PriceBook,
    ledger: &EgressLedger,
    bytes: u64,
    allow_archive: bool,
) -> Option<&'a Replica> {
    rank_replicas(replicas, book, ledger, bytes, allow_archive)
        .into_iter()
        .next()
}

/// A flat, content-addressed slab store endpoint. Locators are flat
/// file names (no separators), the same rule the engine applies to
/// local sidecars.
pub trait SlabProvider: Send + Sync {
    fn id(&self) -> &str;
    fn read(&self, locator: &str) -> io::Result<Vec<u8>>;
    fn write(&self, locator: &str, bytes: &[u8]) -> io::Result<()>;
    fn exists(&self, locator: &str) -> bool;

    /// Fetch `[offset, offset + length)`; the default reads the whole
    /// object and slices it.
    fn read_range(&self, locator: &str, offset: u64, length: u64) -> io::Result<Vec<u8>> {
        let bytes = self.read(locator)?;
        let total = bytes.len() as u64;
        if offset >= total || length == 0 {
            return Ok(Vec::new());
        }
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let end = usize::try_from(offset.saturating_add(length).min(total)).unwrap_or(bytes.len());
        Ok(bytes[start..end].to_vec())
    }

    /// Object length in bytes when cheaply known without a data read.
    fn length(&self, locator: &str) -> io::Result<Option<u64>> {
        let _ = locator;
        Ok(None)
    }

    /// Delete the object (idempotent; missing is success).
    fn delete(&self, locator: &str) -> io::Result<()> {
        let _ = locator;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "provider does not support delete",
        ))
    }
}

fn validate_locator(locator: &str) -> io::Result<()> {
    let bad = locator.is_empty()
        || locator == "."
        || locator == ".."
        || locator.contains(['/', '\\', ':', '\0']);
    if bad {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid slab locator `{locator}`"),
        ));
    }
    Ok(())
}

/// Local-directory provider: one directory per provider/replica.
pub struct LocalDirProvider {
    id: String,
    root: PathBuf,
}

impl LocalDirProvider {
    /// Open (creating if needed) a local directory as provider `id`.
    pub fn new(id: impl Into<String>, root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        Ok(Self {
            id: id.into(),
            root,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl SlabProvider for LocalDirProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn read(&self, locator: &str) -> io::Result<Vec<u8>> {
        validate_locator(locator)?;
        std::fs::read(self.root.join(locator))
    }

    fn write(&self, locator: &str, bytes: &[u8]) -> io::Result<()> {
        validate_locator(locator)?;
        let path = self.root.join(locator);
        let mut tmp_name = path
            .file_name()
            .map(std::ffi::OsStr::to_os_string)
            .unwrap_or_default();
        tmp_name.push(".tmp");
        let tmp = path.with_file_name(tmp_name);
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &path)
    }

    fn exists(&self, locator: &str) -> bool {
        validate_locator(locator).is_ok() && self.root.join(locator).is_file()
    }

    fn read_range(&self, locator: &str, offset: u64, length: u64) -> io::Result<Vec<u8>> {
        use std::io::{Read as _, Seek as _, SeekFrom};
        validate_locator(locator)?;
        let mut file = std::fs::File::open(self.root.join(locator))?;
        let total = file.metadata()?.len();
        if offset >= total || length == 0 {
            return Ok(Vec::new());
        }
        let want = length.min(total - offset);
        let want_usize = usize::try_from(want).unwrap_or(usize::MAX);
        let mut out = vec![0u8; want_usize];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut out)?;
        Ok(out)
    }

    fn length(&self, locator: &str) -> io::Result<Option<u64>> {
        validate_locator(locator)?;
        Ok(Some(std::fs::metadata(self.root.join(locator))?.len()))
    }

    fn delete(&self, locator: &str) -> io::Result<()> {
        validate_locator(locator)?;
        match std::fs::remove_file(self.root.join(locator)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// In-memory provider for mocked two-provider routing tests.
pub struct MemoryProvider {
    id: String,
    files: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemoryProvider {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            files: Mutex::new(BTreeMap::new()),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.files.lock().map_or(0, |files| files.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl SlabProvider for MemoryProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn read(&self, locator: &str) -> io::Result<Vec<u8>> {
        validate_locator(locator)?;
        self.files
            .lock()
            .map_err(|_| io::Error::other("provider lock poisoned"))?
            .get(locator)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("missing {locator}")))
    }

    fn write(&self, locator: &str, bytes: &[u8]) -> io::Result<()> {
        validate_locator(locator)?;
        self.files
            .lock()
            .map_err(|_| io::Error::other("provider lock poisoned"))?
            .insert(locator.to_string(), bytes.to_vec());
        Ok(())
    }

    fn exists(&self, locator: &str) -> bool {
        validate_locator(locator).is_ok()
            && self
                .files
                .lock()
                .is_ok_and(|files| files.contains_key(locator))
    }

    fn read_range(&self, locator: &str, offset: u64, length: u64) -> io::Result<Vec<u8>> {
        let bytes = self.read(locator)?;
        let total = bytes.len() as u64;
        if offset >= total || length == 0 {
            return Ok(Vec::new());
        }
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let end = usize::try_from(offset.saturating_add(length).min(total)).unwrap_or(bytes.len());
        Ok(bytes[start..end].to_vec())
    }

    fn length(&self, locator: &str) -> io::Result<Option<u64>> {
        validate_locator(locator)?;
        Ok(self
            .files
            .lock()
            .map_err(|_| io::Error::other("provider lock poisoned"))?
            .get(locator)
            .map(|bytes| bytes.len() as u64))
    }

    fn delete(&self, locator: &str) -> io::Result<()> {
        validate_locator(locator)?;
        self.files
            .lock()
            .map_err(|_| io::Error::other("provider lock poisoned"))?
            .remove(locator);
        Ok(())
    }
}

/// Route a slab read across replicas and fetch it from the chosen
/// provider. Returns `Ok(None)` when no replica is eligible (e.g. only
/// an archive replica exists and `allow_archive` is false).
pub fn read_routed(
    providers: &[&dyn SlabProvider],
    replicas: &[Replica],
    book: &PriceBook,
    ledger: &EgressLedger,
    locator: &str,
    bytes: u64,
    allow_archive: bool,
) -> io::Result<Option<Vec<u8>>> {
    let Some(replica) = route_read(replicas, book, ledger, bytes, allow_archive) else {
        return Ok(None);
    };
    let Some(provider) = providers.iter().find(|p| p.id() == replica.provider) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no provider `{}` registered", replica.provider),
        ));
    };
    provider.read(locator).map(Some)
}

/// Per-vault cost configuration (`<vault>/cost.json`): price-table
/// overrides and the provider mapped to each storage class.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CostConfig {
    /// Price rows matched by provider id (override or append).
    #[serde(default)]
    pub providers: Vec<ProviderPricing>,
    /// Provider id per storage class: `{"hot": "b2", "cold": "glacier-deep"}`.
    /// Unlisted tiers price as `local` ($0/TB-month).
    #[serde(default)]
    pub tier_providers: BTreeMap<String, String>,
}

impl CostConfig {
    /// Load `<vault>/cost.json`, or defaults when the file is absent.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = vault_dir.join(CONFIG_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Persist atomically (temp + rename).
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let path = vault_dir.join(CONFIG_FILE);
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// The default 2026 price book with this vault's overrides applied.
    #[must_use]
    pub fn price_book(&self) -> PriceBook {
        PriceBook::default_2026().with_overrides(&self.providers)
    }

    /// Provider id priced for `class` (default: local disk).
    #[must_use]
    pub fn provider_for(&self, class: StorageClass) -> &str {
        self.tier_providers
            .get(class.as_str())
            .map_or(LOCAL_PROVIDER, String::as_str)
    }
}

/// One storage-class spend row: stored bytes × the configured price.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TierSpend {
    pub tier: StorageClass,
    pub provider: String,
    pub provider_name: String,
    pub bytes: u64,
    pub slabs: u64,
    pub storage_usd: f64,
    pub request_usd: f64,
    pub month_usd: f64,
}

/// Per-tier vault cost report (`Vault::costs()`, `limnium costs`,
/// daemon `Request::Costs`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CostsReport {
    /// The snapshot whose live tree was priced (`None` = empty vault).
    #[serde(default)]
    pub snapshot: Option<u64>,
    #[serde(default)]
    pub stored_bytes: u64,
    /// Stored bytes by codec name (engine codec registry name).
    #[serde(default)]
    pub per_codec_bytes: BTreeMap<String, u64>,
    #[serde(default)]
    pub tiers: Vec<TierSpend>,
    #[serde(default)]
    pub monthly_usd: f64,
    /// Straight-line projection of the current stored bytes across the
    /// elapsed part of the current UTC month.
    #[serde(default)]
    pub month_to_date_usd: f64,
    /// Full-month projection at the current stored bytes.
    #[serde(default)]
    pub projected_month_usd: f64,
    /// Accumulated verify coverage (filled by the daemon/CLI from the
    /// health ledger; `None` when no audit has run).
    #[serde(default)]
    pub audit_coverage: Option<f64>,
    #[serde(default)]
    pub last_audit_ms: Option<u64>,
    /// Configured cold-tier restore price (retrieval + egress, $/TB)
    /// for the GUI restore-cost preview.
    #[serde(default)]
    pub cold_restore_per_tb_usd: f64,
    #[serde(default)]
    pub cold_restore_time: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Relative weight and slab count for one provider within a storage
/// class. Weights are logical stored bytes of the slabs holding a
/// replica on that provider (#20).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderShareRow {
    pub provider: String,
    pub weight_bytes: u64,
    /// Distinct slabs holding a replica here (one PUT per slab).
    pub slabs: u64,
}

/// Per-storage-class provider replica shares. `total_weight_bytes` is
/// the weight of each distinct slab once (the allocation denominator),
/// so mirrored slabs bill their full stored bytes on each replica.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassProviderShares {
    pub class: StorageClass,
    pub total_weight_bytes: u64,
    pub providers: Vec<ProviderShareRow>,
}

/// Assemble a [`CostsReport`] from measured per-tier stored bytes/slab
/// counts and per-codec bytes — pure arithmetic against the price book.
/// Classes without provider replica shares price as a single
/// `tier_providers` row.
pub fn build_costs_report(
    snapshot: Option<u64>,
    stored_bytes: u64,
    per_codec_bytes: BTreeMap<String, u64>,
    tier_bytes: &BTreeMap<StorageClass, u64>,
    tier_slabs: &BTreeMap<StorageClass, u64>,
    config: &CostConfig,
    now_ms: u64,
) -> Result<CostsReport> {
    build_costs_report_with_shares(
        snapshot,
        stored_bytes,
        per_codec_bytes,
        tier_bytes,
        tier_slabs,
        &[],
        config,
        now_ms,
    )
}

/// [`build_costs_report`] with per-provider replica shares: each
/// replicated slab is billed on every provider that holds a replica
/// (storage + one PUT per slab), split proportionally to the slab
/// weights observed in the vault index.
#[allow(clippy::too_many_arguments)]
pub fn build_costs_report_with_shares(
    snapshot: Option<u64>,
    stored_bytes: u64,
    per_codec_bytes: BTreeMap<String, u64>,
    tier_bytes: &BTreeMap<StorageClass, u64>,
    tier_slabs: &BTreeMap<StorageClass, u64>,
    shares: &[ClassProviderShares],
    config: &CostConfig,
    now_ms: u64,
) -> Result<CostsReport> {
    let book = config.price_book();
    let mut tiers = Vec::new();
    let mut warnings = Vec::new();
    let mut monthly_usd = 0.0;
    for class in StorageClass::ALL {
        let bytes = tier_bytes.get(&class).copied().unwrap_or(0);
        if bytes == 0 {
            continue;
        }
        if let Some(class_shares) = shares
            .iter()
            .find(|share| share.class == class && !share.providers.is_empty())
        {
            monthly_usd +=
                append_shared_tiers(&book, class, bytes, class_shares, &mut tiers, &mut warnings)?;
            continue;
        }
        let slabs = tier_slabs.get(&class).copied().unwrap_or(0);
        let row = single_tier_spend(&book, class, bytes, slabs, config, &mut warnings)?;
        monthly_usd += row.month_usd;
        tiers.push(row);
    }
    let cold = book.provider(config.provider_for(StorageClass::Cold));
    let cold_restore_per_tb_usd = cold.map_or(0.0, |pricing| {
        pricing.restore_charge(1_000_000_000_000, 1_000_000_000_000)
    });
    let cold_restore_time = cold.map_or_else(String::new, |p| p.restore_time.clone());
    Ok(CostsReport {
        snapshot,
        stored_bytes,
        per_codec_bytes,
        tiers,
        monthly_usd,
        month_to_date_usd: monthly_usd * month_elapsed_fraction(now_ms),
        projected_month_usd: monthly_usd,
        audit_coverage: None,
        last_audit_ms: None,
        cold_restore_per_tb_usd,
        cold_restore_time,
        warnings,
    })
}

fn push_local_warning(provider_id: &str, class: StorageClass, warnings: &mut Vec<String>) {
    if provider_id != LOCAL_PROVIDER {
        return;
    }
    let warning = format!(
        "`{}` tier is priced as local storage ($0/TB-month); set tier_providers in \
         {CONFIG_FILE} to price an external provider.",
        class.as_str()
    );
    if !warnings.contains(&warning) {
        warnings.push(warning);
    }
}

fn single_tier_spend(
    book: &PriceBook,
    class: StorageClass,
    bytes: u64,
    slabs: u64,
    config: &CostConfig,
    warnings: &mut Vec<String>,
) -> Result<TierSpend> {
    let provider_id = config.provider_for(class);
    let Some(pricing) = book.provider(provider_id) else {
        return Err(VaultError::Corrupt(format!(
            "cost config names unknown provider `{provider_id}` for tier {}",
            class.as_str()
        )));
    };
    let line = pricing.line(bytes, 0, 0, slabs);
    push_local_warning(provider_id, class, warnings);
    Ok(TierSpend {
        tier: class,
        provider: pricing.id.clone(),
        provider_name: pricing.name.clone(),
        bytes,
        slabs,
        storage_usd: line.storage_usd,
        request_usd: line.request_usd,
        month_usd: line.total_usd,
    })
}

fn append_shared_tiers(
    book: &PriceBook,
    class: StorageClass,
    bytes: u64,
    shares: &ClassProviderShares,
    tiers: &mut Vec<TierSpend>,
    warnings: &mut Vec<String>,
) -> Result<f64> {
    let mut rows: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    for row in &shares.providers {
        let entry = rows.entry(row.provider.as_str()).or_insert((0, 0));
        entry.0 += row.weight_bytes;
        entry.1 += row.slabs;
    }
    let total_weight = shares.total_weight_bytes;
    let count = rows.len() as u64;
    let mut total_usd = 0.0;
    for (provider_id, (weight, slabs)) in rows {
        let Some(pricing) = book.provider(provider_id) else {
            return Err(VaultError::Corrupt(format!(
                "vault slabs are placed on unknown provider `{provider_id}` for tier {}; \
                 add a price row to {CONFIG_FILE}",
                class.as_str()
            )));
        };
        let alloc = if total_weight > 0 {
            (bytes as f64 * weight as f64 / total_weight as f64).round() as u64
        } else {
            bytes.checked_div(count).unwrap_or(0)
        };
        let line = pricing.line(alloc, 0, 0, slabs);
        push_local_warning(provider_id, class, warnings);
        total_usd += line.total_usd;
        tiers.push(TierSpend {
            tier: class,
            provider: pricing.id.clone(),
            provider_name: pricing.name.clone(),
            bytes: alloc,
            slabs,
            storage_usd: line.storage_usd,
            request_usd: line.request_usd,
            month_usd: line.total_usd,
        });
    }
    Ok(total_usd)
}

/// Elapsed fraction of the current UTC month in `[0, 1)`.
#[must_use]
pub fn month_elapsed_fraction(now_ms: u64) -> f64 {
    let secs = now_ms / 1_000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let dim = days_in_month(year, month);
    ((day - 1) as f64 + rem as f64 / 86_400.0) / f64::from(dim)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap {
                29
            } else {
                28
            }
        }
    }
}

/// Days since epoch to (year, month, day) — Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monthly_storage_scales_per_gb() {
        let prices = PriceTable::indicative();
        let one_gb = 1_000_000_000u64;
        assert!(
            (prices.monthly_storage_usd(TierClass::Hot, one_gb) - 0.023).abs() < 1e-12,
            "hot 1 GB month"
        );
        assert!(
            (prices.monthly_storage_usd(TierClass::Cold, one_gb) - 0.00099).abs() < 1e-12,
            "cold 1 GB month"
        );
        assert!(
            prices.monthly_storage_usd(TierClass::Hot, 0) < 1e-12,
            "empty vault costs zero"
        );
    }

    #[test]
    fn retrieval_costs_per_gb_and_requests() {
        let prices = PriceTable::indicative();
        let one_gb = 1_000_000_000u64;
        assert!(
            prices.retrieval_usd(TierClass::Hot, one_gb, 1_000) < 1e-12,
            "hot retrieval is free"
        );
        let cold = prices.retrieval_usd(TierClass::Cold, one_gb, 1_000);
        assert!(
            (cold - 0.0205).abs() < 1e-12,
            "cold retrieval = $0.02/GB + $0.0005/1k requests, got {cold}"
        );
        assert!(
            prices.retrieval_usd(TierClass::Cold, 5_000_000, 1) > 0.0,
            "moving cold bytes back has a positive estimate"
        );
    }

    fn close(actual: f64, expected: f64) {
        let tolerance = expected.abs().max(1.0) * 1e-9;
        assert!(
            (actual - expected).abs() <= tolerance,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn parses_and_formats_human_sizes() {
        assert_eq!(parse_size("2TB").unwrap(), 2_000_000_000_000);
        assert_eq!(parse_size("500 GB").unwrap(), 500_000_000_000);
        assert_eq!(parse_size("1.5tb").unwrap(), 1_500_000_000_000);
        assert_eq!(parse_size("64MiB").unwrap(), 64 * 1024 * 1024);
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert!(parse_size("").is_err(), "empty must fail");
        assert!(parse_size("two TB").is_err(), "words must fail");
        assert!(parse_size("2XB").is_err(), "unknown unit must fail");
        assert_eq!(format_size(2_000_000_000_000), "2.00 TB");
        assert_eq!(format_size(500), "500 B");
    }

    #[test]
    fn price_book_has_the_2026_anchors() {
        let book = PriceBook::default_2026();
        close(book.provider("b2").unwrap().storage_per_tb_month, 6.0);
        close(book.provider("wasabi").unwrap().storage_per_tb_month, 7.99);
        close(book.provider("r2").unwrap().storage_per_tb_month, 15.0);
        close(
            book.provider("glacier-instant")
                .unwrap()
                .storage_per_tb_month,
            4.10,
        );
        close(
            book.provider("glacier-flexible")
                .unwrap()
                .storage_per_tb_month,
            3.69,
        );
        close(
            book.provider("glacier-deep").unwrap().storage_per_tb_month,
            1.01,
        );
        assert_eq!(
            book.provider("wasabi").unwrap().minimum_billable_bytes,
            1_000_000_000_000
        );
        assert_eq!(book.provider("wasabi").unwrap().minimum_storage_days, 90);
        assert_eq!(
            book.provider("glacier-deep").unwrap().minimum_storage_days,
            180
        );
        close(book.provider("glacier-deep").unwrap().egress_per_tb, 92.0);
        close(
            book.provider("glacier-deep").unwrap().retrieval_per_tb,
            20.0,
        );
    }

    #[test]
    fn provider_line_matches_hand_computed_bills() {
        let book = PriceBook::default_2026();
        let b2 = book.provider("b2").unwrap();
        let line = b2.line(2_000_000_000_000, 0, 0, 64);
        close(line.storage_usd, 12.0);
        close(line.storage_usd, 12.0);
        close(line.request_usd, 64.0 / 1_000.0 * 0.005);
        close(line.total_usd, line.storage_usd + line.request_usd);
        // B2 egress: 2 TB stored → 6 TB allowance; 6 TB restored is free,
        // 7 TB restored costs $10/TB on the excess TB.
        close(b2.egress_charge(2_000_000_000_000, 6_000_000_000_000), 0.0);
        close(b2.egress_charge(2_000_000_000_000, 7_000_000_000_000), 10.0);

        // Wasabi 500 GB is billed at its 1 TB floor.
        let wasabi = book.provider("wasabi").unwrap();
        let line = wasabi.line(500_000_000_000, 0, 0, 0);
        close(line.storage_usd, 7.99);
        assert_eq!(line.billable_bytes, 1_000_000_000_000);

        // Glacier Deep full restore: $20 retrieval + $92 egress = $112/TB.
        let deep = book.provider("glacier-deep").unwrap();
        close(
            deep.restore_charge(1_000_000_000_000, 1_000_000_000_000),
            112.0,
        );
        close(deep.line(1_000_000_000_000, 0, 0, 0).storage_usd, 1.01);
    }

    #[test]
    fn request_cost_tracks_slab_size() {
        let book = PriceBook::default_2026();
        let b2 = book.provider("b2").unwrap();
        let one_tb = 1_000_000_000_000u64;
        // 1 TB at 1 MB objects = 1M PUTs × $0.005/1k = $5.
        let line = b2.line(one_tb, 0, 0, objects_for(one_tb, 1_000_000));
        close(line.request_usd, 5.0);
        // 1 TB at 64 KB objects ≈ $80 (≈15.3M PUTs).
        let line = b2.line(one_tb, 0, 0, objects_for(one_tb, 64 * 1024));
        assert!(
            (75.0..=80.0).contains(&line.request_usd),
            "got {}",
            line.request_usd
        );
        // 16–64 MB slabs: 1 TB ≤ 65k objects → ≤ $0.33/pass.
        let line = b2.line(one_tb, 0, 0, objects_for(one_tb, 16 * 1024 * 1024));
        assert!(line.request_usd <= 0.33, "got {}", line.request_usd);
    }

    #[test]
    fn profiles_and_redundancy_split_the_footprint() {
        let book = PriceBook::default_2026();
        let mut req = EstimateRequest::new(2_000_000_000_000);
        req.profile = Profile::Active;
        let report = estimate_providers(&book, &req);
        let ids: Vec<&str> = report.estimates.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["b2", "wasabi", "r2", "gcs-standard", "azure-hot"]);
        // 2 TB × $6 = $12 on B2 (request fees are cents).
        let b2 = &report.estimates[0];
        close(b2.storage_usd, 12.0);

        req.profile = Profile::Archive;
        let report = estimate_providers(&book, &req);
        let ids: Vec<&str> = report.estimates.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "glacier-instant",
                "glacier-flexible",
                "glacier-deep",
                "gcs-coldline",
                "gcs-archive",
                "azure-archive"
            ]
        );
        close(report.estimates[2].storage_usd, 2.02);
        let gcs_archive = report
            .estimates
            .iter()
            .find(|e| e.id == "gcs-archive")
            .unwrap();
        close(gcs_archive.full_restore_usd, 340.0);
        let azure_archive = report
            .estimates
            .iter()
            .find(|e| e.id == "azure-archive")
            .unwrap();
        close(azure_archive.full_restore_usd, 194.0);
        assert!(
            azure_archive
                .warnings
                .iter()
                .any(|w| w.contains("rehydrat")),
            "{:?}",
            azure_archive.warnings
        );

        req.profile = Profile::Mixed;
        req.redundancy = Redundancy::Mirror { replicas: 2 };
        let report = estimate_providers(&book, &req);
        close(report.redundancy_factor, 2.0);
        let combo = report
            .estimates
            .iter()
            .find(|e| e.id == "b2+glacier-deep")
            .unwrap();
        // 4 TB billable → 0.8 TB hot on B2 ($4.80) + 3.2 TB deep ($3.232).
        close(combo.storage_usd, 4.8 + 3.232);
        assert_eq!(combo.parts.len(), 2);
    }

    #[test]
    fn redundancy_parsing_and_ec_factor() {
        assert_eq!(Redundancy::parse("none").unwrap(), Redundancy::None);
        assert_eq!(
            Redundancy::parse("mirror").unwrap(),
            Redundancy::Mirror { replicas: 2 }
        );
        assert_eq!(
            Redundancy::parse("mirror:3").unwrap(),
            Redundancy::Mirror { replicas: 3 }
        );
        assert_eq!(
            Redundancy::parse("ec").unwrap(),
            Redundancy::Ec { data: 4, parity: 2 }
        );
        close(Redundancy::parse("ec").unwrap().factor(), 1.5);
        close(Redundancy::parse("ec:10+4").unwrap().factor(), 1.4);
        assert!(Redundancy::parse("mirror:0").is_err(), "zero replicas");
        assert!(Redundancy::parse("ec:0+1").is_err(), "zero data shards");
        assert!(Redundancy::parse("raidz").is_err(), "unknown mode");
    }

    #[test]
    fn warnings_call_out_the_provider_traps() {
        let book = PriceBook::default_2026();
        let mut req = EstimateRequest::new(500_000_000_000);
        req.profile = Profile::Mixed;
        let report = estimate_providers(&book, &req);
        let combo = report
            .estimates
            .iter()
            .find(|e| e.id == "wasabi+glacier-deep")
            .unwrap();
        let joined = combo.warnings.join("\n");
        assert!(joined.contains("1 TB minimum"), "{joined}");
        assert!(joined.contains("90-day"), "{joined}");
        assert!(joined.contains("$92.00/TB"), "{joined}");
        assert!(joined.contains("retrieval"), "{joined}");
        let r2 = report
            .estimates
            .iter()
            .find(|e| e.id == "r2+glacier-deep")
            .unwrap();
        let joined = r2.warnings.join("\n");
        assert!(joined.contains("2027"), "{joined}");
        assert!(report.warnings.iter().any(|w| w.contains("manifest")));
    }

    #[test]
    fn placement_picks_provider_and_tier_per_access_class() {
        let book = PriceBook::default_2026();
        let policy = PlacementPolicy::default();
        let hot = policy.place(StorageClass::Hot, 16_000_000, &book).unwrap();
        assert_eq!(hot.provider, "b2");
        assert_eq!(hot.tier, StorageClass::Hot);
        assert_eq!(hot.access_class, StorageClass::Hot);
        let warm = policy.place(StorageClass::Warm, 16_000_000, &book).unwrap();
        assert_eq!(warm.provider, "glacier-instant");
        assert_eq!(warm.tier, StorageClass::Cold);
        let cold = policy.place(StorageClass::Cold, 16_000_000, &book).unwrap();
        assert_eq!(cold.provider, "glacier-deep");
        assert_eq!(cold.tier, StorageClass::Cold);
        assert!(cold.monthly_usd > 0.0);
        let missing = PlacementPolicy {
            hot_provider: "nope".to_string(),
            ..PlacementPolicy::default()
        };
        assert!(missing.place(StorageClass::Hot, 1, &book).is_none());
    }

    #[test]
    fn route_read_prefers_allowance_then_cheapest_replica() {
        let book = PriceBook::default_2026();
        let replicas = vec![
            Replica {
                provider: "b2".to_string(),
                storage_class: StorageClass::Hot,
                latency_ms: 5,
            },
            Replica {
                provider: "r2".to_string(),
                storage_class: StorageClass::Hot,
                latency_ms: 20,
            },
            Replica {
                provider: "glacier-deep".to_string(),
                storage_class: StorageClass::Cold,
                latency_ms: 1,
            },
        ];
        let mut ledger = EgressLedger::default();
        ledger
            .stored_bytes
            .insert("b2".to_string(), 1_000_000_000_000);
        // 100 GB read: B2 allowance (3 TB) covers it, latency tie-break picks B2.
        let chosen = route_read(&replicas, &book, &ledger, 100_000_000_000, false).unwrap();
        assert_eq!(chosen.provider, "b2");
        // Exhaust B2's 3 TB allowance: its $10/TB egress is now worse than
        // R2's $0 egress, so the read routes to R2.
        ledger.charge("b2", 3_000_000_000_000);
        let chosen = route_read(&replicas, &book, &ledger, 100_000_000_000, false).unwrap();
        assert_eq!(chosen.provider, "r2");
        // Archive replica is never picked unless explicitly allowed; when
        // allowed its retrieval+egress cost is higher than R2's zero.
        let chosen = route_read(&replicas, &book, &ledger, 100_000_000_000, true).unwrap();
        assert_eq!(chosen.provider, "r2");
        // Only an archive replica remains: refused by default, allowed on ask.
        let archive_only = vec![replicas[2].clone()];
        assert!(route_read(&archive_only, &book, &ledger, 100, false).is_none());
        assert_eq!(
            route_read(&archive_only, &book, &ledger, 100, true)
                .unwrap()
                .provider,
            "glacier-deep"
        );
    }

    #[test]
    fn two_provider_routing_fetches_from_the_cheaper_replica() {
        let book = PriceBook::default_2026();
        let b2 = MemoryProvider::new("b2");
        let r2 = MemoryProvider::new("r2");
        b2.write("slab-0.bin", b"replica bytes").expect("write b2");
        r2.write("slab-0.bin", b"replica bytes").expect("write r2");
        let providers: Vec<&dyn SlabProvider> = vec![&b2, &r2];
        let replicas = vec![
            Replica {
                provider: "b2".to_string(),
                storage_class: StorageClass::Hot,
                latency_ms: 2,
            },
            Replica {
                provider: "r2".to_string(),
                storage_class: StorageClass::Hot,
                latency_ms: 8,
            },
        ];
        let mut ledger = EgressLedger::default();
        // 1 MB stored on B2 → 3 MB free egress; the 100 MB read exceeds it.
        ledger.stored_bytes.insert("b2".to_string(), 1_000_000);
        let bytes = 100_000_000u64;
        // B2 billable egress on the excess vs R2's zero egress → R2 wins.
        let first = read_routed(
            &providers,
            &replicas,
            &book,
            &ledger,
            "slab-0.bin",
            bytes,
            false,
        )
        .expect("read")
        .expect("route");
        assert_eq!(first, b"replica bytes");
        let chosen = route_read(&replicas, &book, &ledger, bytes, false).unwrap();
        assert_eq!(chosen.provider, "r2", "cheapest replica must win");

        // With enough stored bytes on B2 (3 TB allowance > 100 MB), B2 is
        // free and lower-latency, so the read routes to B2 instead.
        ledger
            .stored_bytes
            .insert("b2".to_string(), 1_000_000_000_000);
        let chosen = route_read(&replicas, &book, &ledger, bytes, false).unwrap();
        assert_eq!(chosen.provider, "b2", "free allowance + latency wins");
    }

    #[test]
    fn local_dir_provider_roundtrip_and_locator_guard() {
        let dir = std::env::temp_dir().join(format!("limnium-provider-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let provider = LocalDirProvider::new("local", &dir).expect("provider");
        provider.write("slab-0.bin", b"lake").expect("write");
        assert!(provider.exists("slab-0.bin"));
        assert_eq!(provider.read("slab-0.bin").expect("read"), b"lake");
        assert!(
            provider.read("../escape").is_err(),
            "path traversal refused"
        );
        assert!(!provider.exists("nope.bin"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cost_config_roundtrip_and_tier_mapping() {
        let dir = std::env::temp_dir().join(format!("limnium-costcfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let mut cfg = CostConfig::load(&dir).expect("default");
        assert_eq!(cfg.provider_for(StorageClass::Hot), "local");
        cfg.tier_providers
            .insert("hot".to_string(), "b2".to_string());
        cfg.tier_providers
            .insert("cold".to_string(), "glacier-deep".to_string());
        cfg.save(&dir).expect("save");
        let back = CostConfig::load(&dir).expect("load");
        assert_eq!(back.provider_for(StorageClass::Hot), "b2");
        assert_eq!(back.provider_for(StorageClass::Cold), "glacier-deep");
        assert_eq!(back.provider_for(StorageClass::Warm), "local");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn costs_report_traces_every_dollar_to_bytes_times_price() {
        let mut cfg = CostConfig::default();
        cfg.tier_providers
            .insert("hot".to_string(), "b2".to_string());
        cfg.tier_providers
            .insert("cold".to_string(), "glacier-deep".to_string());
        let mut tier_bytes = BTreeMap::new();
        tier_bytes.insert(StorageClass::Hot, 1_000_000_000_000);
        tier_bytes.insert(StorageClass::Cold, 2_000_000_000_000);
        let mut tier_slabs = BTreeMap::new();
        tier_slabs.insert(StorageClass::Hot, 32);
        tier_slabs.insert(StorageClass::Cold, 64);
        // 2026-12-16 12:00 UTC: day 16 of 31, noon → 50% of the month.
        let now = 1_797_422_400_000u64;
        let mut codecs = BTreeMap::new();
        codecs.insert("lz4".to_string(), 3_000_000_000_000);
        let report = build_costs_report(
            Some(7),
            3_000_000_000_000,
            codecs,
            &tier_bytes,
            &tier_slabs,
            &cfg,
            now,
        )
        .expect("report");
        assert_eq!(report.snapshot, Some(7));
        assert_eq!(report.tiers.len(), 2);
        close(report.tiers[0].storage_usd, 6.0);
        close(report.tiers[1].storage_usd, 2.02);
        close(
            report.monthly_usd,
            6.0 + 2.02 + report.tiers.iter().map(|t| t.request_usd).sum::<f64>(),
        );
        close(report.month_to_date_usd, report.monthly_usd * 0.5);
        close(report.projected_month_usd, report.monthly_usd);
        close(report.cold_restore_per_tb_usd, 112.0);
        assert_eq!(report.cold_restore_time, "12-48 h");
        // Unknown provider in config is a loud error, not a silent $0.
        let mut bad = CostConfig::default();
        bad.tier_providers
            .insert("hot".to_string(), "nope".to_string());
        assert!(build_costs_report(
            None,
            1,
            BTreeMap::new(),
            &tier_bytes,
            &tier_slabs,
            &bad,
            now
        )
        .is_err());
    }

    #[test]
    fn month_fraction_is_utc_and_handles_leap_years() {
        // 2026-12-16 12:00 UTC = day 15 + 0.5 of 31 → 0.5.
        close(month_elapsed_fraction(1_797_422_400_000), 0.5);
        // 2026-02-01 00:00 UTC: 0 elapsed.
        // 2026-12-13 00:00 UTC = 1_797_120_000_000 (from fmtutil tests).
        let dec13 = 1_797_120_000_000u64;
        let day = 86_400_000u64;
        let dec31_end = dec13 + 19 * day - 1;
        assert!(month_elapsed_fraction(dec31_end) > 0.99);
        assert!(month_elapsed_fraction(dec13) < 0.5);
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2026, 2), 28);
    }
}
