//! Limnium core — the vault logic crate: snapshot, restore, prune,
//! verify over the `limnifs-*` engine's flat vault model (#16, #17).
//!
//! IPC-first law: every operation here is a pure vault operation, so
//! the CLI and the daemon (`limniumd`) expose the same functions; the
//! GUI consumes the daemon's IPC, never this crate directly.

pub mod consolidate;
pub mod cost;
pub mod error;
mod journal;
mod lock;
pub mod parity;
pub mod restore;
pub mod retention;
pub mod sparse;
pub mod tierpolicy;
pub mod vault;
pub mod vault_config;

pub use consolidate::{
    analyze, merge, reconstruct, AnalyzeReport, ClusterDecision, ExactGroup, FileMember,
    MergePolicy, MergeReport, NearCluster, Provenance, ReconstructEntry, ReconstructPlan,
};
pub use cost::{ClassPrice, PriceTable};
pub use error::{Result, VaultError};
pub use journal::ChangeJournal;
pub use parity::{ParityCreateReport, RepairReport};
pub use retention::{keep_set, path_matches, PathRule, RetentionPolicy};
pub use sparse::{ExportSlab, SparsebundleReport};
pub use tierpolicy::{
    plan_tiering, summarize, warm_back, TierApplyReport, TierClass, TierCostProjection,
    TierHorizon, TierOverride, TierPlan, TierPolicy, TierSlab, TierState, TierSummary, TierTotals,
    TierTransition, WarmBackEntry, WarmBackReport, WarmBackSelect,
};
pub use vault::{
    drop_prefix, now_ms, parse_manifest, FileNode, FileVersion, ListingRow, NodeKind, PrunePreview,
    PruneReport, RestoreListingReport, SnapshotEntry, SnapshotOptions, SnapshotProgress, Vault,
    VaultStatusReport, VerifyFramesReport, VerifyOutcome,
};
pub use vault_config::{
    EncryptionProfile, LocatorClass, VaultConfig, DEFAULT_BAND_TARGET_BYTES, VAULT_CONFIG_FILE,
};
