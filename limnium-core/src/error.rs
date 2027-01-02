//! Vault errors.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, VaultError>;

#[derive(Debug, Error)]
pub enum VaultError {
    /// Another process holds the vault's advisory lock.
    #[error("vault is locked by another process — is limniumd running?")]
    Locked,
    /// A shared-vault critical section stayed contended past its
    /// bounded wait (multi-host catalog lock, #7).
    #[error("vault contention: {0}")]
    Contention(String),
    #[error("snapshot {0} not found")]
    SnapshotNotFound(u64),
    #[error("path not found in snapshot: {0}")]
    PathNotFound(String),
    #[error("not a regular file in snapshot: {0}")]
    NotARegularFile(String),
    #[error("fidelity strict: restore would be lossy: {0}")]
    FidelityStrict(String),
    #[error("sync destination must be a directory: {0}")]
    NotADirectory(String),
    #[error("not a Limnium vault (run `limnium init` first): {0}")]
    NotAVault(String),
    /// A caller-supplied argument, path, or plan is invalid or unsafe
    /// (e.g. a cleanup candidate outside its source root).
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("snapshot carry-forward base is unreadable: seq {0}")]
    BaseUnreadable(u64),
    #[error("vault data is corrupt: {0}")]
    Corrupt(String),
    /// Invalid search or path-history arguments (#113): empty query,
    /// inverted range, zero limit, malformed bound, and so on.
    #[error("invalid search: {0}")]
    InvalidSearch(String),
    /// A slab lives on a retrieval tier above the configured ceiling
    /// (`--max-retrieval-tier`): never silently pull a paid deep tier.
    #[error(
        "retrieval tier ceiling exceeded: {uri} requires {required} retrieval but the ceiling is {ceiling}"
    )]
    TierCeiling {
        uri: String,
        required: crate::tier::RetrievalTier,
        ceiling: crate::tier::RetrievalTier,
    },
    /// A policy guardrail or WORM / Object Lock refusal stopped the
    /// operation (#114, #115).
    #[error("policy refused: {0}")]
    PolicyRefused(String),
    /// A locator backend failed to fetch or store bytes.
    #[error("locator error: {0}")]
    Locator(String),
    #[error("{0}")]
    Core(#[from] limnifs_core::error::CoreError),
    #[error("{0}")]
    Write(limnifs_write::WriteError),
    /// A snapshot was refused because its worst-case in-memory
    /// working set exceeds the host's safe single-snapshot memory
    /// budget. The current engine write path retains compressed slabs
    /// in memory until the artifact is assembled; split the source
    /// into smaller batches or raise `--memory-budget` deliberately.
    #[error(
        "snapshot memory budget exceeded: {source_path} worst-case working set ~{worst_case_bytes} bytes exceeds safe single-snapshot budget {budget_bytes} bytes; split the source into smaller batches or pass --memory-budget SIZE to override"
    )]
    MemoryBudgetExceeded {
        source_path: String,
        worst_case_bytes: u64,
        budget_bytes: u64,
    },
    /// A consolidation run was refused because its estimated working
    /// set exceeds the memory budget. Narrow the scope with path
    /// prefixes or raise the budget deliberately.
    #[error(
        "consolidation memory budget exceeded: estimated working set ~{estimated_bytes} bytes exceeds memory budget {budget_bytes} bytes; narrow the scope with --path PREFIX (repeatable) or raise --memory-budget SIZE"
    )]
    ConsolidateMemoryBudgetExceeded {
        estimated_bytes: u64,
        budget_bytes: u64,
    },
    /// A snapshot was cancelled by its progress callback (#57). The
    /// engine leaves the vault untouched: prior snapshots stay
    /// restorable and the vault remains usable.
    #[error("snapshot cancelled")]
    Cancelled,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// The operation needs something this context does not have
    /// (e.g. the resident daemon for an in-flight cancel).
    #[error("{0}")]
    Unavailable(String),
}

impl From<limnifs_write::WriteError> for VaultError {
    fn from(error: limnifs_write::WriteError) -> Self {
        match error {
            limnifs_write::WriteError::Cancelled => Self::Cancelled,
            other => Self::Write(other),
        }
    }
}
