//! Compression profiles exposed by Limnium (#273).
//!
//! `limnifs-write` 0.4.13 ships a named profile set selected through
//! [`WriteConfig::from_profile`](limnifs_write::WriteConfig::from_profile)
//! (engine `config::profile::select`). This module is the product's
//! single source of truth for it: the CLI's `--profile` help and
//! validation, the DOCS, and the tier-default mapping all read
//! [`PROFILES`]. A unit test pins the catalog against the engine so a
//! profile added to or removed from the engine is caught here.
//!
//! ## Tier defaults
//!
//! A snapshot with no explicit `--profile` picks a profile from its
//! storage tier: the active (hot) tier stays on [`ACTIVE_PROFILE`]
//! (`balanced`), while an archive-tier (cold) snapshot defaults to
//! [`ARCHIVE_PROFILE`] (`archive` — the engine's ratio-tier preset
//! with bounded 4 MiB decode frames). An explicit `--profile` always
//! wins.

use crate::tier::{TierConfig, STORAGE_CLASS_COLD};

/// Default compression profile for active-tier (hot) snapshots.
pub const ACTIVE_PROFILE: &str = "balanced";

/// Default compression profile for archive-tier (cold) snapshots:
/// ratio-tier output with bounded random-read frames.
pub const ARCHIVE_PROFILE: &str = "archive";

/// One engine compression profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileInfo {
    /// Engine profile name (`--profile NAME`).
    pub name: &'static str,
    /// One-line trade-off summary.
    pub summary: &'static str,
    /// True for the ratio-tier family (smallest output / archive).
    pub ratio_tier: bool,
    /// True for read-write image profiles (`*-rw`).
    pub read_write: bool,
}

/// Every profile engine `limnifs-write` 0.4.13 defines, in help order
/// (general-purpose tiers first, then the read/write image presets).
pub const PROFILES: &[ProfileInfo] = &[
    ProfileInfo {
        name: "max-speed",
        summary: "fastest create (LZ4, no tournament)",
        ratio_tier: false,
        read_write: false,
    },
    ProfileInfo {
        name: "balanced",
        summary: "active-tier default: ZSTD q6 over 8 MiB solid groups + LZ4, fast create",
        ratio_tier: false,
        read_write: false,
    },
    ProfileInfo {
        name: "competitive",
        summary: "fast create with ratio competitive against SquashFS and DwarFS",
        ratio_tier: false,
        read_write: false,
    },
    ProfileInfo {
        name: "web",
        summary: "static-site serving: balanced policy with 32 KiB chunks and 64 KiB frames",
        ratio_tier: false,
        read_write: false,
    },
    ProfileInfo {
        name: "embedded",
        summary: "constrained readers: 16 KiB chunks, bounded decode, no categorizers",
        ratio_tier: false,
        read_write: false,
    },
    ProfileInfo {
        name: "max-ratio-fast",
        summary: "mid ratio tier: ZSTD-19 over 8 MiB solid-window groups",
        ratio_tier: true,
        read_write: false,
    },
    ProfileInfo {
        name: "balanced-solid",
        summary: "max-ratio-fast with max-ratio metadata encoding and 8 MiB solid groups",
        ratio_tier: true,
        read_write: false,
    },
    ProfileInfo {
        name: "max-ratio-seekable",
        summary: "ratio tier with 4 MiB LMSK frames for bounded random reads",
        ratio_tier: true,
        read_write: false,
    },
    ProfileInfo {
        name: "archive",
        summary: "archive-tier default: max-ratio ratio with 4 MiB LMSK frames",
        ratio_tier: true,
        read_write: false,
    },
    ProfileInfo {
        name: "max-ratio-blocks",
        summary: "block-indexed archive: max-ratio with 32 MiB LMSK frames",
        ratio_tier: true,
        read_write: false,
    },
    ProfileInfo {
        name: "max-ratio",
        summary: "smallest output: xz-5 + zstd-19 tournament, 64 MiB solid groups, transforms",
        ratio_tier: true,
        read_write: false,
    },
    ProfileInfo {
        name: "max-ratio-ultra",
        summary: "maximum ratio: max-ratio with xz -9e-class encoder effort",
        ratio_tier: true,
        read_write: false,
    },
    ProfileInfo {
        name: "max-read",
        summary: "read-optimized read-only image (ZSTD L19 / fast decode)",
        ratio_tier: false,
        read_write: false,
    },
    ProfileInfo {
        name: "max-write",
        summary: "write-optimized read-only image (LZ4, no categorizers)",
        ratio_tier: false,
        read_write: false,
    },
    ProfileInfo {
        name: "max-write-rw",
        summary: "write-optimized read-write image (LZ4 writes, ZSTD turnover)",
        ratio_tier: false,
        read_write: true,
    },
    ProfileInfo {
        name: "max-read-rw",
        summary: "read-optimized read-write image (ZSTD L6 writes, ZSTD L19 turnover)",
        ratio_tier: false,
        read_write: true,
    },
    ProfileInfo {
        name: "balanced-rw",
        summary: "balanced read-write image (ZSTD L1 writes, Brotli q5 turnover)",
        ratio_tier: false,
        read_write: true,
    },
];

/// Look up a profile's metadata by engine name.
#[must_use]
pub fn find(name: &str) -> Option<&'static ProfileInfo> {
    PROFILES.iter().find(|profile| profile.name == name)
}

/// True when `name` is a profile engine 0.4.13 defines.
#[must_use]
pub fn is_known(name: &str) -> bool {
    find(name).is_some()
}

/// Every profile name, in [`PROFILES`] order.
pub fn names() -> impl Iterator<Item = &'static str> {
    PROFILES.iter().map(|profile| profile.name)
}

/// Comma-separated profile list for validation error messages.
#[must_use]
pub fn supported_list() -> String {
    names().collect::<Vec<_>>().join(", ")
}

/// Validate a `--profile` value against the engine profile set.
pub fn validate(name: &str) -> crate::error::Result<&'static ProfileInfo> {
    find(name).ok_or_else(|| {
        crate::error::VaultError::InvalidInput(format!(
            "unknown profile `{name}` (supported: {})",
            supported_list()
        ))
    })
}

/// True when a snapshot writes archive-tier (cold) slabs: an explicit
/// cold storage class on the snapshot, or a vault tier policy that
/// places every freshly written slab in the cold class.
#[must_use]
pub fn is_archive_tier(storage_class: Option<u8>, tier: &TierConfig) -> bool {
    match storage_class {
        Some(class) => class == STORAGE_CLASS_COLD,
        None => tier.hot_slabs == Some(0) && tier.cold_class == STORAGE_CLASS_COLD,
    }
}

/// Default profile for a snapshot with no explicit `--profile`:
/// archive-tier snapshots take [`ARCHIVE_PROFILE`], everything else
/// stays on the active tier's [`ACTIVE_PROFILE`].
#[must_use]
pub fn default_for_snapshot(storage_class: Option<u8>, tier: &TierConfig) -> &'static str {
    if is_archive_tier(storage_class, tier) {
        ARCHIVE_PROFILE
    } else {
        ACTIVE_PROFILE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnifs_write::config::profile as engine;
    use limnifs_write::WriteConfig;

    /// Every engine 0.4.13 `profile::select` name, verbatim.
    const ENGINE_NAMES: &[&str] = &[
        engine::MAX_RATIO,
        engine::MAX_RATIO_FAST,
        engine::MAX_RATIO_SEEKABLE,
        engine::MAX_RATIO_ULTRA,
        engine::BALANCED_SOLID,
        engine::MAX_RATIO_BLOCKS,
        engine::MAX_SPEED,
        engine::BALANCED,
        engine::COMPETITIVE,
        engine::MAX_READ,
        engine::MAX_WRITE,
        engine::MAX_WRITE_RW,
        engine::MAX_READ_RW,
        engine::BALANCED_RW,
        engine::WEB,
        engine::ARCHIVE,
        engine::EMBEDDED,
    ];

    #[test]
    fn catalog_matches_engine_profile_set() {
        let mut listed: Vec<&str> = PROFILES.iter().map(|p| p.name).collect();
        listed.sort_unstable();
        let mut engine_names = ENGINE_NAMES.to_vec();
        engine_names.sort_unstable();
        assert_eq!(listed, engine_names, "profile catalog drifted from engine");
        for name in &engine_names {
            assert!(
                WriteConfig::from_profile(name).is_some(),
                "engine rejects profile `{name}`"
            );
        }
        // The engine accepts these names and only these in 0.4.13.
        assert!(WriteConfig::from_profile("not-a-profile").is_none());
    }

    #[test]
    fn catalog_entries_are_unique_and_consistent() {
        let mut names: Vec<&str> = names().collect();
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "duplicate profile name");
        assert_eq!(total, PROFILES.len());
        for profile in PROFILES {
            assert!(
                !profile.summary.is_empty(),
                "{} has no summary",
                profile.name
            );
            assert!(
                is_known(profile.name),
                "{} missing from catalog",
                profile.name
            );
        }
        assert!(!is_known("bogus"));
    }

    #[test]
    fn tier_defaults_keep_active_on_balanced_and_archive_on_archive() {
        let default_tier = TierConfig::default();
        assert_eq!(default_for_snapshot(None, &default_tier), "balanced");
        assert_eq!(
            default_for_snapshot(Some(crate::tier::STORAGE_CLASS_HOT), &default_tier),
            "balanced"
        );
        assert_eq!(
            default_for_snapshot(Some(crate::tier::STORAGE_CLASS_WARM), &default_tier),
            "balanced"
        );
        assert_eq!(
            default_for_snapshot(Some(STORAGE_CLASS_COLD), &default_tier),
            "archive"
        );
        let all_cold = TierConfig {
            hot_slabs: Some(0),
            cold_class: STORAGE_CLASS_COLD,
            ..TierConfig::default()
        };
        assert_eq!(default_for_snapshot(None, &all_cold), "archive");
        let all_warm = TierConfig {
            hot_slabs: Some(0),
            cold_class: crate::tier::STORAGE_CLASS_WARM,
            ..TierConfig::default()
        };
        assert_eq!(default_for_snapshot(None, &all_warm), "balanced");
        // Mixed placement keeps the snapshot on the active tier.
        let mixed = TierConfig {
            hot_slabs: Some(2),
            cold_class: STORAGE_CLASS_COLD,
            ..TierConfig::default()
        };
        assert_eq!(default_for_snapshot(None, &mixed), "balanced");
        // An explicit cold storage class wins over a hot tier policy.
        assert_eq!(
            default_for_snapshot(Some(STORAGE_CLASS_COLD), &mixed),
            "archive"
        );
    }

    #[test]
    fn validate_lists_supported_profiles_on_unknown() {
        let info = validate("archive").expect("known profile");
        assert_eq!(info.name, "archive");
        assert!(info.ratio_tier);
        let error = validate("not-a-profile").expect_err("unknown profile");
        let message = error.to_string();
        assert!(
            message.contains("unknown profile `not-a-profile`"),
            "{message}"
        );
        for name in names() {
            assert!(message.contains(name), "{message} misses `{name}`");
        }
    }
}
