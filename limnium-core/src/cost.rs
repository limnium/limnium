//! Indicative storage and retrieval prices (#18, #2).
//!
//! Tiering decisions trade restore latency for money, so every tier
//! transition and warm-back prints a cost estimate before it runs
//! (cost-honesty law). The table below is an illustrative list price
//! table in USD over decimal GB — no provider SDK is involved. The
//! tiered locator (#2) replaces these values per provider through
//! [`PriceTable`]'s public fields.

use serde::{Deserialize, Serialize};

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
}
