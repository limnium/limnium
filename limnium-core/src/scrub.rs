//! Cost-aware scrub/verify primitives (#6): tier-aware modes, a
//! persisted per-slab/per-drop verified-at journal, deterministic
//! least-recently-verified sampling, retrieval-bill projection through
//! the shared [`crate::cost::PriceTable`], and the hot-manifest
//! Merkle-chain check used by `--scrub hashes`.
//!
//! All state here is local: no slab bytes are read by [`select_sample`],
//! [`check_manifest_chain`], or the journal helpers, so planning and
//! `--scrub hashes` perform zero slab GETs even on an all-cold vault.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::vault::VaultIndex;
use limnifs_core::verify::{self, sample_plan};
use limnifs_core::{
    hash_section, parse_feature_flags_section, parse_manifest_header, parse_metadata_reference,
    parse_slab_index, CoreError, ManifestCursor, MetadataReference, SlabIndex,
};
use limnifs_format::{DropId, SlabId};
use serde::{Deserialize, Serialize};

use crate::cost::PriceTable;
use crate::tierpolicy::TierClass;
use crate::{Result, VaultError};

/// File under the vault directory holding per-drop/per-slab
/// last-verified timestamps (backward compatible: a missing file is
/// an empty journal).
pub const JOURNAL_FILE: &str = "verified.json";
const JOURNAL_VERSION: u32 = 1;

/// Scrub/verify mode (#6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrubMode {
    /// Verify every drop in the snapshot (reads every slab it holds).
    Full,
    /// Verify a deterministic seeded sample (count or percent); the
    /// sampler prefers never-verified, then least-recently-verified
    /// drops so successive runs sweep the whole universe.
    Sample,
    /// Verify the manifest Merkle chain only — zero slab reads. Catches
    /// manifest/index corruption, not bit rot in cold slab bytes.
    Hashes,
}

impl ScrubMode {
    /// Parse `full` / `sample` / `hashes`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "full" => Some(Self::Full),
            "sample" => Some(Self::Sample),
            "hashes" => Some(Self::Hashes),
            _ => None,
        }
    }

    /// Stable wire name for reports and IPC.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Sample => "sample",
            Self::Hashes => "hashes",
        }
    }
}

/// Knobs for one scrub run.
#[derive(Clone, Debug)]
pub struct ScrubOptions {
    /// Snapshot sequence number (`None` = latest).
    pub seq: Option<u64>,
    /// Seed for deterministic sampling in [`ScrubMode::Sample`].
    pub seed: u64,
    pub mode: ScrubMode,
    /// Explicit sample size (wins over `percent`).
    pub sample_count: Option<usize>,
    /// Sample percentage of the snapshot's drop universe (default 1%).
    pub percent: Option<f64>,
    /// Hard cap on the distinct slab bytes the run may retrieve, in GB.
    pub max_retrieval_gb: Option<f64>,
    /// Price table for the projected retrieval bill (`None` =
    /// [`PriceTable::indicative`], whose hot/local retrieval is free).
    pub pricing: Option<PriceTable>,
    /// Project the bill only: no slab reads, no journal/health writes.
    pub dry_run: bool,
    /// Repair failing slabs from their `.ec` parity sidecars.
    pub repair: bool,
}

impl Default for ScrubOptions {
    fn default() -> Self {
        Self {
            seq: None,
            seed: 42,
            mode: ScrubMode::Full,
            sample_count: None,
            percent: None,
            max_retrieval_gb: None,
            pricing: None,
            dry_run: false,
            repair: false,
        }
    }
}

/// Outcome of one scrub/verify run.
#[derive(Clone, Debug, Serialize)]
pub struct ScrubReport {
    pub snapshot: u64,
    /// `full`, `sample`, or `hashes`.
    pub mode: String,
    /// Drops whose plaintext BLAKE3 matched (0 for hashes/dry-run).
    pub verified: usize,
    pub failed: Vec<String>,
    pub plaintext_bytes: u64,
    /// 64-bit prefixes of the drops selected this run (the planned
    /// drops for dry-run) — coverage-ledger input.
    pub drops: Vec<u64>,
    /// Size of the snapshot's full drop universe.
    pub universe: usize,
    pub sampled: bool,
    pub dry_run: bool,
    /// Distinct slab bytes the plan retrieves (whole-slab fetch).
    pub retrieval_bytes: u64,
    pub retrieval_gb: f64,
    pub max_retrieval_gb: Option<f64>,
    /// Planned drops deferred because the retrieval cap would be exceeded.
    pub deferred_budget: usize,
    /// Projected retrieval bill in USD (0.0 for local-only vaults).
    pub projected_cost_usd: f64,
    /// True when every touched slab is local/hot (no paid provider).
    pub local_only: bool,
    /// Distinct slabs actually opened during verification (0 for
    /// hashes mode and dry-run).
    pub slabs_read: usize,
    /// Drops whose verified-at timestamp was written to the journal.
    pub journal_updated: usize,
    /// Repair outcome when `--repair` ran after sampled failures.
    pub repaired: Option<crate::parity::RepairReport>,
    /// Manifests checked in hashes mode.
    pub manifests_checked: usize,
    /// Recomputed manifest root (hashes mode).
    pub manifest_root: Option<String>,
}

/// Retrieval volume planned by a scrub, broken down by storage class
/// (#6, #18): bytes and distinct-slab request counts. Prices through
/// the shared [`PriceTable`]; local/hot slabs price at zero under the
/// indicative table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetrievalVolume {
    pub hot_bytes: u64,
    pub hot_requests: u64,
    pub warm_bytes: u64,
    pub warm_requests: u64,
    pub cold_bytes: u64,
    pub cold_requests: u64,
}

impl RetrievalVolume {
    /// Projected retrieval bill in USD for this volume.
    #[must_use]
    pub fn cost_usd(&self, pricing: &PriceTable) -> f64 {
        pricing.retrieval_usd(TierClass::Hot, self.hot_bytes, self.hot_requests)
            + pricing.retrieval_usd(TierClass::Warm, self.warm_bytes, self.warm_requests)
            + pricing.retrieval_usd(TierClass::Cold, self.cold_bytes, self.cold_requests)
    }

    /// True when every touched slab is local/hot (no paid tier).
    #[must_use]
    pub fn local_only(&self) -> bool {
        self.warm_bytes == 0
            && self.warm_requests == 0
            && self.cold_bytes == 0
            && self.cold_requests == 0
    }
}

/// Per-drop / per-slab last-verified timestamps (`<vault>/verified.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedJournal {
    #[serde(default = "journal_version")]
    pub version: u32,
    #[serde(default)]
    pub updated_ms: u64,
    /// 64-bit drop-id prefix -> unix ms of the last successful verify.
    #[serde(default)]
    pub drops: BTreeMap<u64, u64>,
    /// Slab id text -> unix ms of the last successful verify.
    #[serde(default)]
    pub slabs: BTreeMap<String, u64>,
}

const fn journal_version() -> u32 {
    JOURNAL_VERSION
}

impl Default for VerifiedJournal {
    fn default() -> Self {
        Self {
            version: JOURNAL_VERSION,
            updated_ms: 0,
            drops: BTreeMap::new(),
            slabs: BTreeMap::new(),
        }
    }
}

#[must_use]
pub fn journal_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(JOURNAL_FILE)
}

/// Load the verified-at journal; a missing or unreadable journal is
/// treated as empty (backward compatible with older vaults).
#[must_use]
pub fn load_journal(vault_dir: &Path) -> VerifiedJournal {
    fs::read_to_string(journal_path(vault_dir))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Persist the journal atomically (best-effort: a journal write must
/// never fail a completed scrub).
pub fn save_journal(vault_dir: &Path, journal: &VerifiedJournal) {
    let Ok(json) = serde_json::to_string_pretty(journal) else {
        return;
    };
    let target = journal_path(vault_dir);
    let tmp = target.with_extension("tmp");
    if fs::write(&tmp, json).is_ok() {
        let _ = fs::rename(&tmp, &target);
    }
}

fn slab_key(id: SlabId) -> String {
    format!("{:016x}:{}", id.ordinal, hex(&id.hash))
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Fold one run's successful drops into the verified-at journal.
/// Drops that failed are not stamped; a slab is stamped only when none
/// of its drops failed this run. Returns how many drops were stamped.
pub(crate) fn record_journal(
    vault_dir: &Path,
    index: &VaultIndex,
    verified: &[DropId],
    failed: &[DropId],
    at_ms: u64,
) -> usize {
    if verified.is_empty() && failed.is_empty() {
        return 0;
    }
    let mut journal = load_journal(vault_dir);
    let failed_slabs: BTreeSet<SlabId> = failed
        .iter()
        .filter_map(|id| index.slab_of(id.as_bytes()))
        .collect();
    for id in verified {
        journal.drops.insert(crate::vault::drop_prefix(id), at_ms);
        if let Some(slab) = index.slab_of(id.as_bytes()) {
            if !failed_slabs.contains(&slab) {
                journal.slabs.insert(slab_key(slab), at_ms);
            }
        }
    }
    journal.updated_ms = at_ms;
    save_journal(vault_dir, &journal);
    verified.len()
}

/// Drops in preference order: never-verified first, then least
/// recently verified, ties broken by drop id.
#[must_use]
pub fn preference_order(ids: &[DropId], journal: &VerifiedJournal) -> Vec<DropId> {
    let mut ordered: Vec<(u8, u64, DropId)> = ids
        .iter()
        .map(
            |id| match journal.drops.get(&crate::vault::drop_prefix(id)) {
                Some(ts) => (1, *ts, *id),
                None => (0, 0, *id),
            },
        )
        .collect();
    ordered.sort_unstable_by_key(|a| (a.0, a.1, a.2));
    ordered.into_iter().map(|(_, _, id)| id).collect()
}

/// Deterministic seeded sample of `count` drops from `ids`, preferring
/// never-verified drops first and then least-recently-verified ones.
///
/// With no journal history this is exactly `sample_plan(seed, ..)` over
/// the universe, so seeds stay reproducible; as runs accumulate the
/// sampler moves to the weakest tail, sweeping coverage quickly.
#[must_use]
pub fn select_sample(
    ids: &[DropId],
    count: usize,
    seed: u64,
    journal: &VerifiedJournal,
) -> Vec<DropId> {
    if ids.is_empty() || count == 0 {
        return Vec::new();
    }
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    let count = count.min(sorted.len());
    let unverified: Vec<DropId> = sorted
        .iter()
        .filter(|id| !journal.drops.contains_key(&crate::vault::drop_prefix(id)))
        .copied()
        .collect();
    if count <= unverified.len() {
        let plan = sample_plan(seed, unverified.len(), count);
        let mut chosen: Vec<DropId> = plan.into_iter().map(|i| unverified[i]).collect();
        chosen.sort_unstable();
        return chosen;
    }
    // Take every never-verified drop, then fill from the oldest
    // verified timestamp groups (seeded within a straddling group).
    let mut chosen: Vec<DropId> = unverified;
    let mut need = count - chosen.len();
    let mut verified: Vec<(u64, DropId)> = sorted
        .iter()
        .filter_map(|id| {
            journal
                .drops
                .get(&crate::vault::drop_prefix(id))
                .map(|ts| (*ts, *id))
        })
        .collect();
    verified.sort_unstable_by_key(|a| (a.0, a.1));
    let mut idx = 0;
    while need > 0 && idx < verified.len() {
        let ts = verified[idx].0;
        let mut end = idx + 1;
        while end < verified.len() && verified[end].0 == ts {
            end += 1;
        }
        let group_len = end - idx;
        if group_len <= need {
            chosen.extend(verified[idx..end].iter().map(|(_, id)| *id));
            need -= group_len;
        } else {
            let plan = sample_plan(seed, group_len, need);
            chosen.extend(plan.into_iter().map(|i| verified[idx + i].1));
            need = 0;
        }
        idx = end;
    }
    chosen.sort_unstable();
    chosen
}

/// Resolve the sample size for [`ScrubMode::Sample`]: an explicit count
/// wins; otherwise `percent` of `universe` rounded up (at least 1),
/// defaulting to 1%.
#[allow(clippy::result_large_err)]
pub fn resolve_sample_count(
    universe: usize,
    sample_count: Option<usize>,
    percent: Option<f64>,
) -> Result<usize> {
    if universe == 0 {
        return Ok(0);
    }
    if let Some(count) = sample_count {
        return Ok(count.min(universe));
    }
    let pct = percent.unwrap_or(1.0);
    if !pct.is_finite() || pct <= 0.0 || pct > 100.0 {
        return Err(VaultError::Corrupt(format!(
            "sample percent must be in (0, 100], got {pct}"
        )));
    }
    let count = ((universe as f64) * pct / 100.0).ceil() as usize;
    Ok(count.clamp(1, universe))
}

/// Result of the hot-manifest Merkle-chain check used by
/// [`ScrubMode::Hashes`].
#[derive(Clone, Debug, Default)]
pub struct ManifestChainCheck {
    pub failed: Vec<String>,
    pub universe: Vec<DropId>,
    pub manifest_root: Option<String>,
}

type ChainSections = std::result::Result<(MetadataReference, SlabIndex), CoreError>;

fn parse_chain_sections(manifest: &[u8]) -> ChainSections {
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor)?;
    parse_feature_flags_section(&mut cursor)?;
    let meta = parse_metadata_reference(&mut cursor)?;
    let slab_index = parse_slab_index(&mut cursor)?;
    Ok((meta, slab_index))
}

fn check_manifest_root(
    manifest: &[u8],
    expected_root: &str,
    seq: u64,
    failed: &mut Vec<String>,
) -> Option<String> {
    match verify::manifest_root(manifest) {
        Ok(report) => {
            let computed = hex(report.root.as_bytes());
            if report.extra_bytes_remaining != 0 {
                failed.push(format!(
                    "manifest #{seq}: {} unexpected trailing byte(s)",
                    report.extra_bytes_remaining
                ));
            }
            if !computed.eq_ignore_ascii_case(expected_root) {
                failed.push(format!(
                    "manifest #{seq}: root mismatch (catalog {expected_root}, computed {computed})"
                ));
            }
            Some(computed)
        }
        Err(e) => {
            failed.push(format!("manifest #{seq}: manifest root: {e}"));
            None
        }
    }
}

fn check_metadata_hash(meta_ref: &MetadataReference, seq: u64, failed: &mut Vec<String>) {
    match &meta_ref.inline_metadata {
        Some(inline) => {
            if hash_section(inline) != meta_ref.metadata_hash {
                failed.push(format!(
                    "manifest #{seq}: metadata hash mismatch (inline bytes do not match metadata_hash)"
                ));
            }
        }
        None => failed.push(format!(
            "manifest #{seq}: metadata is not inlined (vault manifests must inline it)"
        )),
    }
}

fn check_slab_index(
    slab_index: &SlabIndex,
    seq: u64,
    index: &VaultIndex,
    failed: &mut Vec<String>,
) {
    for entry in &slab_index.entries {
        match index.slab_record(&entry.slab_id) {
            Some(record) => {
                let mut manifest_locs: Vec<&str> =
                    entry.locators.iter().map(|l| l.uri.as_str()).collect();
                let mut index_locs: Vec<&str> =
                    record.locators.iter().map(String::as_str).collect();
                manifest_locs.sort_unstable();
                index_locs.sort_unstable();
                if manifest_locs != index_locs {
                    failed.push(format!(
                        "manifest #{seq}: slab {} locators differ from the vault index",
                        slab_key(entry.slab_id)
                    ));
                }
            }
            None => failed.push(format!(
                "manifest #{seq}: slab {} is missing from the vault index",
                slab_key(entry.slab_id)
            )),
        }
    }
}

fn check_drop_index(universe: &[DropId], index: &VaultIndex, failed: &mut Vec<String>) {
    for id in universe {
        match index.slab_of(id.as_bytes()) {
            None => failed.push(format!(
                "drop {} is missing from the vault index",
                id.to_text()
            )),
            Some(slab) if index.slab_record(&slab).is_none() => failed.push(format!(
                "drop {} maps to slab {} missing from the vault index",
                id.to_text(),
                slab_key(slab)
            )),
            Some(_) => {}
        }
    }
}

/// Verify a snapshot's Merkle chain from the hot manifest only: root
/// recomputation vs the catalog root, metadata hash vs inline bytes,
/// and manifest slab index vs the in-memory vault index. Reads no slab
/// bytes.
#[must_use]
pub fn check_manifest_chain(
    manifest: &[u8],
    expected_root: &str,
    seq: u64,
    index: &VaultIndex,
) -> ManifestChainCheck {
    let (meta_ref, slab_index) = match parse_chain_sections(manifest) {
        Ok(parsed) => parsed,
        Err(e) => {
            return ManifestChainCheck {
                failed: vec![format!("manifest #{seq}: {e}")],
                ..ManifestChainCheck::default()
            };
        }
    };
    let mut failed = Vec::new();
    let manifest_root = check_manifest_root(manifest, expected_root, seq, &mut failed);
    check_metadata_hash(&meta_ref, seq, &mut failed);
    check_slab_index(&slab_index, seq, index, &mut failed);
    let universe = match crate::vault::parse_manifest(manifest) {
        Ok((blob, root_inode)) => {
            crate::restore::drop_universe(&blob, root_inode).unwrap_or_default()
        }
        Err(e) => {
            failed.push(format!("manifest #{seq}: metadata parse: {e}"));
            Vec::new()
        }
    };
    check_drop_index(&universe, index, &mut failed);
    ManifestChainCheck {
        failed,
        universe,
        manifest_root,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> DropId {
        let mut bytes = [0u8; 32];
        bytes[0] = n;
        bytes[31] = n.wrapping_mul(7);
        DropId::from_bytes(bytes)
    }

    #[test]
    fn select_sample_is_deterministic_and_seed_varied() {
        let ids: Vec<DropId> = (0..20u8).map(id).collect();
        let journal = VerifiedJournal::default();
        let a = select_sample(&ids, 4, 7, &journal);
        let b = select_sample(&ids, 4, 7, &journal);
        assert_eq!(a.len(), 4);
        assert_eq!(a, b, "same seed and journal must reproduce the sample");
        let c = select_sample(&ids, 4, 8, &journal);
        assert_ne!(a, c, "different seeds should vary the fresh sample");
    }

    #[test]
    fn select_sample_prefers_unverified_then_least_recent() {
        let ids: Vec<DropId> = (0..6u8).map(id).collect();
        let mut journal = VerifiedJournal::default();
        // Mark two drops verified; the unverified remainder must come first.
        journal
            .drops
            .insert(crate::vault::drop_prefix(&ids[0]), 100);
        journal
            .drops
            .insert(crate::vault::drop_prefix(&ids[1]), 200);
        for seed in 0..8u64 {
            let picked = select_sample(&ids, 2, seed, &journal);
            let prefixes: BTreeSet<u64> = picked.iter().map(crate::vault::drop_prefix).collect();
            assert!(
                !prefixes.contains(&crate::vault::drop_prefix(&ids[0])),
                "unverified drops must be sampled before verified ones: {picked:?}"
            );
            assert!(
                !prefixes.contains(&crate::vault::drop_prefix(&ids[1])),
                "unverified drops must be sampled before verified ones: {picked:?}"
            );
        }
        // Once everything is verified, the oldest timestamps come first.
        let all = VerifiedJournal {
            drops: ids
                .iter()
                .enumerate()
                .map(|(i, d)| (crate::vault::drop_prefix(d), 1_000 + i as u64))
                .collect(),
            ..VerifiedJournal::default()
        };
        let picked = select_sample(&ids, 2, 1, &all);
        let expected = BTreeSet::from([
            crate::vault::drop_prefix(&ids[0]),
            crate::vault::drop_prefix(&ids[1]),
        ]);
        let got: BTreeSet<u64> = picked.iter().map(crate::vault::drop_prefix).collect();
        assert_eq!(got, expected, "least-recently-verified first: {picked:?}");
    }

    #[test]
    fn sample_count_resolves_percent_and_count() {
        assert_eq!(resolve_sample_count(0, None, None).expect("zero"), 0);
        assert_eq!(resolve_sample_count(200, None, None).expect("default"), 2);
        assert_eq!(resolve_sample_count(200, None, Some(1.0)).expect("1%"), 2);
        assert_eq!(resolve_sample_count(3, None, Some(1.0)).expect("min 1"), 1);
        assert_eq!(
            resolve_sample_count(200, Some(7), Some(50.0)).expect("count wins"),
            7
        );
        assert!(
            resolve_sample_count(200, None, Some(0.0)).is_err(),
            "0% must be rejected"
        );
        assert!(
            resolve_sample_count(200, None, Some(101.0)).is_err(),
            ">100% must be rejected"
        );
    }

    #[test]
    fn preference_order_puts_unverified_first() {
        let ids: Vec<DropId> = (0..4u8).map(id).collect();
        let mut journal = VerifiedJournal::default();
        journal.drops.insert(crate::vault::drop_prefix(&ids[3]), 5);
        journal.drops.insert(crate::vault::drop_prefix(&ids[1]), 9);
        let ordered = preference_order(&ids, &journal);
        assert_eq!(ordered.len(), 4);
        assert_eq!(
            crate::vault::drop_prefix(&ordered[2]),
            crate::vault::drop_prefix(&ids[3]),
            "verified timestamps follow the unverified tail: {ordered:?}"
        );
        assert_eq!(
            crate::vault::drop_prefix(&ordered[3]),
            crate::vault::drop_prefix(&ids[1]),
            "oldest verified is last: {ordered:?}"
        );
    }
    #[test]
    fn retrieval_volume_prices_with_the_shared_price_table() {
        let prices = PriceTable::indicative();
        let hot = RetrievalVolume {
            hot_bytes: 1_000_000_000,
            hot_requests: 1_000,
            ..RetrievalVolume::default()
        };
        assert!(
            hot.cost_usd(&prices).abs() < 1e-12,
            "hot/local retrieval is free under the indicative table"
        );
        assert!(hot.local_only(), "hot-only volume is local");
        let cold = RetrievalVolume {
            cold_bytes: 1_000_000_000,
            cold_requests: 1_000,
            ..RetrievalVolume::default()
        };
        assert!(
            (cold.cost_usd(&prices) - 0.0205).abs() < 1e-12,
            "cold retrieval uses PriceTable (per-GB + per-1k requests)"
        );
        assert!(!cold.local_only(), "cold volume is not local-only");
    }
}
