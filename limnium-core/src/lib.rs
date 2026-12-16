//! Limnium core — the vault logic crate: snapshot, restore, prune,
//! verify over the `limnifs-*` engine's flat vault model (#16, #17).
//!
//! IPC-first law: every operation here is a pure vault operation, so
//! the CLI and the daemon (`limniumd`) expose the same functions; the
//! GUI consumes the daemon's IPC, never this crate directly.

pub mod consolidate;
pub mod error;
mod journal;
mod lock;
pub mod parity;
pub mod restore;
pub mod retention;
pub mod vault;

pub use consolidate::{
    analyze, merge, reconstruct, AnalyzeReport, ClusterDecision, ExactGroup, FileMember,
    MergePolicy, MergeReport, NearCluster, Provenance, ReconstructEntry, ReconstructPlan,
};
pub use error::{Result, VaultError};
pub use journal::ChangeJournal;
pub use parity::{ParityCreateReport, RepairReport};
pub use retention::{keep_set, RetentionPolicy};
pub use vault::{
    drop_prefix, now_ms, parse_manifest, FileNode, FileVersion, ListingRow, NodeKind, PrunePreview,
    PruneReport, RestoreListingReport, SnapshotEntry, SnapshotOptions, Vault, VaultStatusReport,
    VerifyFramesReport, VerifyOutcome,
};
