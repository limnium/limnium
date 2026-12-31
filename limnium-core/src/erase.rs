//! Cryptographic erasure over per-drop key envelopes (#201,
//! `limnifs_core::erasure`).
//!
//! A vault sealed with per-drop key envelopes (`limnium init --recipient
//! ... --per-drop-keys` or `limnium key per-drop`) gives every drop its
//! own random key, wrapped to the vault recipients in
//! `<vault>/drop-keys/<xx>/<id>.lkey`. Destroying one `.lkey` file makes
//! that drop's ciphertext permanently unreadable while every other drop
//! stays readable. The engine owns the destruction and the hash-chained
//! `<vault>/erasure.log` (`erase_drops`, `verify_erasure_log`); this
//! module adds the product's safe workflow:
//!
//! - **Plan first, confirm with the exact plan id** (the same
//!   `--dry-run` / `--confirm <plan_id>` pattern as `recovery media`):
//!   `plan_erase` is read-only and deterministic, and
//!   `erase_confirmed` refuses to destroy anything unless the supplied
//!   confirmation matches the freshly recomputed plan.
//! - **Legal holds and WORM**: drops referenced by a snapshot under
//!   legal hold, or by a WORM-locked manifest or slab, block the plan.
//! - **Cost honesty**: key destruction touches only local `.lkey` files
//!   — zero slab bytes are freed or rewritten, no provider request is
//!   made, and the report states so. Remote copies, backups and replicas
//!   are outside this vault's scope and carry their own envelopes.

use std::collections::BTreeSet;

use limnifs_core::erasure::{self, EraseDropsReport, ErasureAuditReport, ERASURE_LOG_FILE};
use limnifs_core::vault_crypto::{self, DROP_KEYS_DIR};
use limnifs_format::DropId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::anomaly;
use crate::error::{Result, VaultError};
use crate::por::hex;
use crate::tierpolicy::slab_key;
use crate::vault::Vault;
use crate::worm::{WormLedger, WormObjectKind};

/// Erase plan schema version.
pub const ERASE_PLAN_VERSION: u32 = 1;
/// Verify-erasure report schema version.
pub const ERASURE_VERIFY_VERSION: u32 = 1;

/// Read-only, deterministic erase plan for a set of explicit drops.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ErasePlan {
    pub version: u32,
    /// SHA-256 hex over the canonical plan inputs; required verbatim as
    /// `--confirm <plan_id>` to execute.
    pub plan_id: String,
    /// Target drop ids, deduplicated and sorted (64 lowercase hex).
    pub drops: Vec<String>,
    /// True when `<vault>/drop-keys/` exists (the engine's per-drop-key
    /// eligibility check).
    pub eligible: bool,
    pub per_drop_key_vault: bool,
    /// `.lkey` envelopes present on disk.
    pub envelopes_present: usize,
    /// Target drops with no `.lkey` envelope (already erased or never
    /// sealed with a per-drop key).
    pub envelopes_missing: usize,
    /// Target ids not registered in this vault's index (counted as
    /// already erased, never an error — engine semantics).
    pub unknown_drops: Vec<String>,
    /// Snapshots under legal hold that reference a target drop.
    pub held_snapshots: Vec<u64>,
    /// Target drops referenced by a held snapshot.
    pub held_drops: Vec<String>,
    /// Every snapshot that references a target drop.
    pub referencing_snapshots: Vec<u64>,
    /// Active WORM / Object Lock refusals (manifest or slab).
    pub worm_refusals: Vec<String>,
    /// Non-empty when execution must be refused.
    pub blocked_reasons: Vec<String>,
    /// Slab bytes freed by key destruction: always 0 (ciphertext stays).
    pub slab_bytes_freed: u64,
    /// Provider requests issued by key destruction: always 0 (local only).
    pub provider_operations: u64,
    /// Projected provider/retrieval cost: always 0.0.
    pub projected_cost_usd: f64,
    /// Key destruction is local to this vault directory.
    pub local_only: bool,
    /// Threat-model / operational warnings.
    pub warnings: Vec<String>,
}

/// Outcome of a confirmed `erase` (engine `EraseDropsReport` plus cost
/// and audit context).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EraseReport {
    pub version: u32,
    pub plan_id: String,
    /// Engine report: the appended `ErasureRecord`, erased ids, and ids
    /// already without an envelope (hex ids in JSON).
    pub result: EraseDropsReport,
    /// Number of records in `<vault>/erasure.log` after this call.
    pub audit_records: usize,
    pub slab_bytes_freed: u64,
    pub provider_operations: u64,
    pub projected_cost_usd: f64,
    pub local_only: bool,
    pub warnings: Vec<String>,
}

/// Result of `verify-erasure`: the engine audit report plus context.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ErasureVerification {
    pub version: u32,
    /// True when the hash chain is valid and every recorded drop's key
    /// envelope is absent.
    pub clean: bool,
    pub report: ErasureAuditReport,
    /// Whether `<vault>/erasure.log` exists.
    pub log_present: bool,
    /// Whether `<vault>/drop-keys/` exists (per-drop-key vault).
    pub per_drop_key_vault: bool,
}

/// Canonical digest input: no timestamps or paths so identical vault
/// state and drop ids produce the same `plan_id`.
#[derive(Serialize)]
struct ErasePlanDigest<'a> {
    version: u32,
    drops: &'a [String],
    per_drop_key_vault: bool,
    envelopes_present: usize,
    envelopes_missing: usize,
    unknown_drops: &'a [String],
    held_snapshots: &'a [u64],
    held_drops: &'a [String],
    worm_refusals: &'a [String],
}

fn normalized_drops(drops: &[DropId]) -> Result<Vec<DropId>> {
    if drops.is_empty() {
        return Err(VaultError::InvalidInput(
            "erase requires at least one --drops id".to_string(),
        ));
    }
    let mut ids = drops.to_vec();
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Build the read-only, deterministic erase plan for `drops`.
///
/// Checks legal holds and WORM locks, counts the key envelopes present,
/// and refuses non-per-drop-key vaults. Nothing is written.
///
/// # Errors
///
/// [`VaultError::InvalidInput`] for an empty drop set, and manifest /
/// hold / WORM load errors.
#[allow(clippy::too_many_lines)]
pub fn plan_erase(vault: &Vault, drops: &[DropId], now_ms: u64) -> Result<ErasePlan> {
    let ids = normalized_drops(drops)?;
    let drop_hex: Vec<String> = ids.iter().map(|id| hex(id.as_bytes())).collect();
    let target: BTreeSet<DropId> = ids.iter().copied().collect();
    let per_drop_key_vault = vault.dir().join(DROP_KEYS_DIR).is_dir();
    let mut envelopes_present = 0usize;
    let mut unknown_drops = Vec::new();
    for id in &ids {
        if vault_crypto::drop_key_path(vault.dir(), id.as_bytes()).is_file() {
            envelopes_present += 1;
        }
        if !vault.has_drop(id) {
            unknown_drops.push(hex(id.as_bytes()));
        }
    }
    unknown_drops.sort();
    let envelopes_missing = ids.len().saturating_sub(envelopes_present);

    let holds: BTreeSet<u64> = anomaly::list_holds(vault.dir())?.into_iter().collect();
    let ledger = WormLedger::load(vault.dir())?;
    let mut referencing_snapshots = Vec::new();
    let mut held_snapshots = Vec::new();
    let mut held_drops: BTreeSet<String> = BTreeSet::new();
    let mut worm_refusals = Vec::new();
    for entry in vault.snapshots() {
        let snapshot_drops = vault.snapshot_drop_ids(Some(entry.seq))?;
        let shared: Vec<DropId> = snapshot_drops
            .into_iter()
            .filter(|drop| target.contains(drop))
            .collect();
        if shared.is_empty() {
            continue;
        }
        referencing_snapshots.push(entry.seq);
        if holds.contains(&entry.seq) {
            held_snapshots.push(entry.seq);
            held_drops.extend(shared.iter().map(|drop| hex(drop.as_bytes())));
        }
        if let Err(error) = ledger.check_delete(WormObjectKind::Manifest, &entry.manifest, now_ms) {
            worm_refusals.push(format!("snapshot #{} manifest: {error}", entry.seq));
        }
    }
    referencing_snapshots.sort_unstable();
    referencing_snapshots.dedup();
    held_snapshots.sort_unstable();
    held_snapshots.dedup();
    let held_drops: Vec<String> = held_drops.into_iter().collect();
    for id in &ids {
        if let Some(slab) = vault.slab_for_drop(id) {
            let key = slab_key(&slab);
            if let Err(error) = ledger.check_delete(WormObjectKind::Slab, &key, now_ms) {
                worm_refusals.push(format!("slab {key}: {error}"));
            }
        }
    }
    worm_refusals.sort();
    worm_refusals.dedup();

    let mut blocked_reasons = Vec::new();
    if !per_drop_key_vault {
        blocked_reasons.push(
            "vault is not sealed with per-drop key envelopes (no drop-keys/ directory); \
             initialize with `limnium init --recipient <pub> --per-drop-keys` or enable \
             `limnium key per-drop`"
                .to_string(),
        );
    }
    if !held_snapshots.is_empty() {
        blocked_reasons.push(format!(
            "target drop(s) are referenced by snapshot(s) under legal hold: {}",
            held_snapshots
                .iter()
                .map(|seq| format!("#{seq}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !worm_refusals.is_empty() {
        blocked_reasons.push(format!(
            "WORM / Object Lock refuses deletion: {}",
            worm_refusals.join("; ")
        ));
    }

    let mut warnings = vec![
        "cryptographic erasure destroys only this vault's key envelopes; backups, replicas, \
         remote provider copies, and snapshots of the vault directory can still decrypt"
            .to_string(),
        "slab bytes are not rewritten or freed: the ciphertext stays in place and no storage \
         is reclaimed"
            .to_string(),
        "drops are content-addressed and shared: erasing a drop removes its key for every \
         file and snapshot that references it"
            .to_string(),
        "paths, sizes, drop ids, and metadata remain readable".to_string(),
        "if a key envelope may have been copied or exposed, rotate/re-encrypt instead of \
         relying on erasure"
            .to_string(),
    ];
    if !unknown_drops.is_empty() {
        warnings.push(format!(
            "{} drop id(s) are not registered in this vault; they are recorded as already \
             erased",
            unknown_drops.len()
        ));
    }

    let digest = ErasePlanDigest {
        version: ERASE_PLAN_VERSION,
        drops: &drop_hex,
        per_drop_key_vault,
        envelopes_present,
        envelopes_missing,
        unknown_drops: &unknown_drops,
        held_snapshots: &held_snapshots,
        held_drops: &held_drops,
        worm_refusals: &worm_refusals,
    };
    let canonical = serde_json::to_vec(&digest)?;
    let plan_id = sha256_hex(&canonical);
    Ok(ErasePlan {
        version: ERASE_PLAN_VERSION,
        plan_id,
        drops: drop_hex,
        eligible: per_drop_key_vault,
        per_drop_key_vault,
        envelopes_present,
        envelopes_missing,
        unknown_drops,
        held_snapshots,
        held_drops,
        referencing_snapshots,
        worm_refusals,
        blocked_reasons,
        slab_bytes_freed: 0,
        provider_operations: 0,
        projected_cost_usd: 0.0,
        local_only: true,
        warnings,
    })
}

/// Execute a confirmed erase: recompute the plan, require the exact
/// `confirm` plan id, refuse blocked plans (legal holds / WORM /
/// non-per-drop vault), then delegate key destruction and the audit
/// record to `limnifs_core::erasure::erase_drops`.
///
/// # Errors
///
/// [`VaultError::InvalidInput`] when the confirmation token does not
/// match, [`VaultError::PolicyRefused`] for a blocked plan, and engine
/// erasure errors.
pub fn erase_confirmed(
    vault: &Vault,
    drops: &[DropId],
    confirm: &str,
    now_ms: u64,
) -> Result<EraseReport> {
    let plan = plan_erase(vault, drops, now_ms)?;
    if confirm != plan.plan_id {
        return Err(VaultError::InvalidInput(format!(
            "refusing to erase without the exact plan id: expected --confirm {}",
            plan.plan_id
        )));
    }
    if !plan.blocked_reasons.is_empty() {
        return Err(VaultError::PolicyRefused(plan.blocked_reasons.join("; ")));
    }
    let ids = normalized_drops(drops)?;
    let raw: Vec<[u8; 32]> = ids.iter().map(|id| *id.as_bytes()).collect();
    let result = erasure::erase_drops(vault.dir(), &raw, now_ms / 1_000)?;
    let audit_records = erasure::read_erasure_log(vault.dir())?.len();
    Ok(EraseReport {
        version: ERASE_PLAN_VERSION,
        plan_id: plan.plan_id,
        result,
        audit_records,
        slab_bytes_freed: 0,
        provider_operations: 0,
        projected_cost_usd: 0.0,
        local_only: true,
        warnings: plan.warnings,
    })
}

/// Verify `<vault>/erasure.log`: hash-chain integrity and that every
/// recorded erased drop no longer has a key envelope.
///
/// # Errors
///
/// Propagates engine log I/O, chain corruption, and version errors.
pub fn verify_erasure(vault_dir: &std::path::Path) -> Result<ErasureVerification> {
    let report = erasure::verify_erasure_log(vault_dir)?;
    let log_present = vault_dir.join(ERASURE_LOG_FILE).is_file();
    let per_drop_key_vault = vault_dir.join(DROP_KEYS_DIR).is_dir();
    Ok(ErasureVerification {
        version: ERASURE_VERIFY_VERSION,
        clean: report.is_clean(),
        report,
        log_present,
        per_drop_key_vault,
    })
}

#[cfg(test)]
mod tests {
    use super::sha256_hex;

    #[test]
    fn sha256_hex_is_lowercase_64() {
        let digest = sha256_hex(b"limnium");
        assert_eq!(digest.len(), 64);
        assert!(digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }
}
