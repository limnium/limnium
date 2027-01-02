//! Consolidation analysis (#28): exact-duplicate grouping,
//! drop-overlap and fragment-aware near-duplicate clustering,
//! provenance-labeled path reconstruction with embedded document
//! timelines, and reconstruction-aware merging across tagged snapshots.
//!
//! `analyze` and `reconstruct` are pure vault reads — they parse
//! manifests (and, when enabled, bounded metadata prefixes for embedded
//! dates), never mutate the vault, and materialize nothing outside it.
//! `merge` is the only phase that writes, and only into its destination
//! staging tree.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Component, Path};

use limnifs_core::inode::{ContentHandle, Inode};
use limnifs_core::query::{drop_overlap, file_drops, path_map};
use limnifs_format::DropId;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::embedded_meta::{
    self, EmbeddedDates, EMBEDDED_META_MAX_FILES, EMBEDDED_META_MAX_FILE_BYTES,
};
use crate::error::{Result, VaultError};
use crate::fidelity::{FidelityLossEntry, FidelityReport};
use crate::restore::{FidelityMode, RestoreOptions};
use crate::vault::{parse_manifest_at, SnapshotEntry, Vault};

/// Default Jaccard drop-overlap threshold for near-duplicate matches.
pub const DEFAULT_MIN_JACCARD: f64 = 0.25;
/// Default containment threshold that surfaces fragments of a larger file
/// even when their Jaccard overlap is below `DEFAULT_MIN_JACCARD`.
pub const DEFAULT_MIN_CONTAINMENT: f64 = 0.80;
/// Estimated per-file bookkeeping overhead for consolidation runs.
pub const DEFAULT_CONSOLIDATION_FILE_OVERHEAD_BYTES: u64 = 1024;
/// Estimated per-drop bookkeeping overhead for consolidation runs.
pub const DEFAULT_CONSOLIDATION_DROP_OVERHEAD_BYTES: u64 = 128;

const MERGE_REPORT_FILE: &str = ".limnium-merge-report.json";
const MERGE_STAGING_DIR: &str = ".limnium-staging-tmp";
const MAX_METADATA_WARNINGS: usize = 32;

/// One file occurrence inside a snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMember {
    pub seq: u64,
    pub tag: String,
    pub path: String,
    pub size: u64,
    pub mtime_ns: u64,
    pub drops: usize,
    /// True when the snapshot was marked as recovery output whose names
    /// and mtimes are untrusted (#335).
    #[serde(default)]
    pub recovered: bool,
}

/// Files with identical content across one or more snapshots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactGroup {
    pub size: u64,
    pub members: Vec<FileMember>,
}

/// Relationship between two non-identical files that share chunks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimilarityRelation {
    /// Edited variant (or overlap without an ordered fragment relation).
    #[default]
    Variant,
    /// The shorter file's chunk sequence is a prefix of the longer file's.
    PrefixFragment,
    /// The shorter file's chunk sequence is a suffix of the longer file's.
    SuffixFragment,
    /// The shorter file's chunk sequence is a contiguous slice of the
    /// longer file's (not at either end).
    SliceFragment,
}

/// Files that share content-defined chunks (`min_jaccard <= jaccard < 1.0`
/// or containment above threshold) without being byte-identical.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NearCluster {
    pub min_jaccard: f64,
    pub max_jaccard: f64,
    pub shared_drops: usize,
    /// Highest containment (`shared / min(drops_a, drops_b)`) in the
    /// cluster (#336).
    #[serde(default)]
    pub max_containment: f64,
    /// Strongest ordered fragment relation observed in the cluster (#336).
    #[serde(default)]
    pub relation: SimilarityRelation,
    /// Number of cluster edges with an ordered fragment relation (#336).
    #[serde(default)]
    pub fragment_pairs: usize,
    pub members: Vec<FileMember>,
}

/// Result of `analyze`: exact duplicates + near-duplicate clusters.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AnalyzeReport {
    pub snapshots_scanned: usize,
    pub files_scanned: usize,
    pub exact_groups: Vec<ExactGroup>,
    pub near_clusters: Vec<NearCluster>,
    pub reclaimable_exact_bytes: u64,
    /// Normalized path scope filters applied to this run (empty = all).
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    /// Sum of logical file sizes scanned.
    #[serde(default)]
    pub logical_bytes_scanned: u64,
    /// Sum of content-defined drops across scanned files.
    #[serde(default)]
    pub drops_scanned: u64,
    /// Planning estimate for memory used by in-memory drop/path indexes.
    #[serde(default)]
    pub estimated_memory_bytes: u64,
}

/// Thresholds and scope for consolidation similarity analysis (#336, #343).
#[derive(Clone, Debug, PartialEq)]
pub struct AnalyzeOptions {
    pub min_jaccard: f64,
    pub min_containment: f64,
    /// Manifest-relative path prefixes to include (empty = all files).
    pub path_prefixes: Vec<String>,
    /// Override the consolidation memory budget in bytes; `None` uses the
    /// host-derived safe default.
    pub memory_budget_bytes: Option<u64>,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            min_jaccard: DEFAULT_MIN_JACCARD,
            min_containment: DEFAULT_MIN_CONTAINMENT,
            path_prefixes: Vec::new(),
            memory_budget_bytes: None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ExactKey {
    Drops(Vec<[u8; 32]>),
    Inline(Vec<u8>),
}

struct ScannedFile {
    member: FileMember,
    drops: Vec<DropId>,
    key: ExactKey,
    /// Inode handle captured only for bounded embedded-date extraction.
    metadata_inode: Option<Inode>,
}

fn validate_thresholds(min_jaccard: f64, min_containment: f64) -> Result<()> {
    if !(0.0..=1.0).contains(&min_jaccard) {
        return Err(VaultError::InvalidInput(format!(
            "min-jaccard must be between 0.0 and 1.0, got {min_jaccard}"
        )));
    }
    if !(0.0..=1.0).contains(&min_containment) {
        return Err(VaultError::InvalidInput(format!(
            "min-containment must be between 0.0 and 1.0, got {min_containment}"
        )));
    }
    Ok(())
}

/// Estimate memory for consolidation bookkeeping from scanned file and
/// drop counts. This is a deterministic planning estimate (not a hard
/// allocation counter), used to refuse obviously oversized runs early.
#[must_use]
pub fn estimate_consolidation_memory_bytes(files: u64, drops: u64) -> u64 {
    files
        .saturating_mul(DEFAULT_CONSOLIDATION_FILE_OVERHEAD_BYTES)
        .saturating_add(drops.saturating_mul(DEFAULT_CONSOLIDATION_DROP_OVERHEAD_BYTES))
}

fn validate_path_prefixes(paths: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in paths {
        let trimmed = raw.trim();
        let without_slashes = trimmed.trim_matches('/');
        if without_slashes.is_empty() {
            return Err(VaultError::InvalidInput(
                "path filter must not be empty or `/`; pass a source-relative prefix such as `Documents`".to_string(),
            ));
        }
        let normalized = without_slashes.replace('\\', "/");
        if normalized
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(VaultError::InvalidInput(format!(
                "path filter `{raw}` must be a clean source-relative prefix"
            )));
        }
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn path_in_scope(path: &str, prefixes: &[String]) -> bool {
    if prefixes.is_empty() {
        return true;
    }
    let path = path.trim_matches('/');
    prefixes.iter().any(|prefix| {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn scanned_stats(items: &[ScannedFile]) -> (u64, u64) {
    let mut logical = 0u64;
    let mut drops = 0u64;
    for item in items {
        logical = logical.saturating_add(item.member.size);
        drops = drops.saturating_add(u64::try_from(item.drops.len()).unwrap_or(u64::MAX));
    }
    (logical, drops)
}

fn check_consolidation_memory_budget(
    files: u64,
    drops: u64,
    budget_bytes: Option<u64>,
) -> Result<u64> {
    let estimated = estimate_consolidation_memory_bytes(files, drops);
    let budget = budget_bytes.unwrap_or_else(crate::policy::default_snapshot_memory_budget_bytes);
    if estimated > budget {
        return Err(VaultError::ConsolidateMemoryBudgetExceeded {
            estimated_bytes: estimated,
            budget_bytes: budget,
        });
    }
    Ok(estimated)
}

fn select_snapshots(vault: &Vault, seqs: &[u64]) -> Vec<SnapshotEntry> {
    if seqs.is_empty() {
        vault.snapshots().to_vec()
    } else {
        let want: BTreeSet<u64> = seqs.iter().copied().collect();
        vault
            .snapshots()
            .iter()
            .filter(|e| want.contains(&e.seq))
            .cloned()
            .collect()
    }
}

/// Analyze exact duplicates and near-duplicate clusters across the given
/// snapshots (or all snapshots in the vault when `seqs` is empty).
pub fn analyze(vault: &Vault, seqs: &[u64], min_jaccard: f64) -> Result<AnalyzeReport> {
    analyze_with_options(
        vault,
        seqs,
        &AnalyzeOptions {
            min_jaccard,
            ..AnalyzeOptions::default()
        },
    )
}

/// Fragment-aware analysis (#336): a pair qualifies when its drop-set
/// Jaccard overlap meets `min_jaccard` or its containment
/// (`shared / min(drops_a, drops_b)`) meets `min_containment`.
pub fn analyze_with_options(
    vault: &Vault,
    seqs: &[u64],
    options: &AnalyzeOptions,
) -> Result<AnalyzeReport> {
    validate_thresholds(options.min_jaccard, options.min_containment)?;
    let path_prefixes = validate_path_prefixes(&options.path_prefixes)?;
    let selected = select_snapshots(vault, seqs);
    let mut scanned = Vec::new();
    let mut logical_bytes_scanned = 0u64;
    let mut drops_scanned = 0u64;
    for entry in &selected {
        let files = scan_snapshot_entry_scoped(vault, entry, false, &path_prefixes)?;
        let (logical, drops) = scanned_stats(&files);
        logical_bytes_scanned = logical_bytes_scanned.saturating_add(logical);
        drops_scanned = drops_scanned.saturating_add(drops);
        scanned.extend(files);
    }
    let files_scanned = scanned.len();
    let estimated_memory_bytes = check_consolidation_memory_budget(
        u64::try_from(files_scanned).unwrap_or(u64::MAX),
        drops_scanned,
        options.memory_budget_bytes,
    )?;
    let (exact_groups, reclaimable_exact_bytes, reps) = group_exact(scanned);
    let near_clusters = cluster_near(&reps, options.min_jaccard, options.min_containment);

    Ok(AnalyzeReport {
        snapshots_scanned: selected.len(),
        files_scanned,
        exact_groups,
        near_clusters,
        reclaimable_exact_bytes,
        path_prefixes,
        logical_bytes_scanned,
        drops_scanned,
        estimated_memory_bytes,
    })
}

struct ExactRep {
    drops: Vec<DropId>,
    members: Vec<FileMember>,
}

fn group_exact(scanned: Vec<ScannedFile>) -> (Vec<ExactGroup>, u64, Vec<ExactRep>) {
    let mut by_key: BTreeMap<ExactKey, (Vec<DropId>, Vec<FileMember>)> = BTreeMap::new();
    for item in scanned {
        let entry = by_key
            .entry(item.key)
            .or_insert_with(|| (item.drops, Vec::new()));
        entry.1.push(item.member);
    }

    let mut exact_groups = Vec::new();
    let mut reclaimable_exact_bytes: u64 = 0;
    let mut reps = Vec::new();

    for (_key, (drops, mut members)) in by_key {
        members.sort_by(|a, b| (a.seq, &a.path).cmp(&(b.seq, &b.path)));
        if members.len() >= 2 {
            let size = members[0].size;
            reclaimable_exact_bytes = reclaimable_exact_bytes
                .saturating_add(size.saturating_mul((members.len() - 1) as u64));
            exact_groups.push(ExactGroup {
                size,
                members: members.clone(),
            });
        }
        if !drops.is_empty() {
            reps.push(ExactRep { drops, members });
        }
    }

    exact_groups.sort_by(|a, b| {
        b.size
            .cmp(&a.size)
            .then_with(|| a.members[0].path.cmp(&b.members[0].path))
    });

    (exact_groups, reclaimable_exact_bytes, reps)
}

struct NearEdge {
    a: usize,
    jaccard: f64,
    shared: usize,
    containment: f64,
    relation: SimilarityRelation,
}

struct ClusterStats {
    min_jaccard: f64,
    max_jaccard: f64,
    shared_drops: usize,
    max_containment: f64,
    relation: SimilarityRelation,
    fragment_containment: Option<f64>,
    fragment_pairs: usize,
}

impl ClusterStats {
    fn from_edge(edge: &NearEdge) -> Self {
        let mut stats = Self {
            min_jaccard: edge.jaccard,
            max_jaccard: edge.jaccard,
            shared_drops: edge.shared,
            max_containment: edge.containment,
            relation: SimilarityRelation::Variant,
            fragment_containment: None,
            fragment_pairs: 0,
        };
        stats.add(edge);
        stats
    }

    fn add(&mut self, edge: &NearEdge) {
        if edge.jaccard < self.min_jaccard {
            self.min_jaccard = edge.jaccard;
        }
        if edge.jaccard > self.max_jaccard {
            self.max_jaccard = edge.jaccard;
        }
        if edge.shared > self.shared_drops {
            self.shared_drops = edge.shared;
        }
        if edge.containment > self.max_containment {
            self.max_containment = edge.containment;
        }
        if edge.relation != SimilarityRelation::Variant {
            self.fragment_pairs += 1;
            let better = match self.fragment_containment {
                None => true,
                Some(current) => match edge.containment.total_cmp(&current) {
                    Ordering::Greater => true,
                    Ordering::Equal => edge.relation < self.relation,
                    Ordering::Less => false,
                },
            };
            if better {
                self.relation = edge.relation;
                self.fragment_containment = Some(edge.containment);
            }
        }
    }
}

fn containment(shared: usize, a: usize, b: usize) -> f64 {
    let min = a.min(b);
    if min == 0 {
        0.0
    } else {
        shared as f64 / min as f64
    }
}

fn contiguous_positions(positions: &[usize]) -> bool {
    positions
        .windows(2)
        .all(|window| window[1] == window[0] + 1)
}

/// Detect an ordered fragment relation between two deduplicated chunk
/// sequences once containment meets the caller's threshold.
///
/// Shared chunk ids must appear in the same relative order and form a
/// contiguous run in both sequences. Boundary chunks of a byte-range
/// fragment often differ from the longer file's chunks (a prefix
/// fragment ends inside a chunk, a suffix or middle fragment starts
/// inside one), so only the shared run is required to be contiguous:
/// a run at the start of both sequences is a prefix fragment, at the
/// end of both a suffix fragment, and otherwise a slice fragment.
fn fragment_relation(a: &[DropId], b: &[DropId], min_containment: f64) -> SimilarityRelation {
    if a.len() == b.len() || a.is_empty() || b.is_empty() {
        return SimilarityRelation::Variant;
    }
    let a_set: HashSet<&DropId> = a.iter().collect();
    let b_set: HashSet<&DropId> = b.iter().collect();
    let mut a_shared = Vec::new();
    let mut a_positions = Vec::new();
    for (idx, drop) in a.iter().enumerate() {
        if b_set.contains(drop) {
            a_shared.push(drop);
            a_positions.push(idx);
        }
    }
    let mut b_shared = Vec::new();
    let mut b_positions = Vec::new();
    for (idx, drop) in b.iter().enumerate() {
        if a_set.contains(drop) {
            b_shared.push(drop);
            b_positions.push(idx);
        }
    }
    if a_shared.is_empty() || a_shared != b_shared {
        return SimilarityRelation::Variant;
    }
    let min_len = a.len().min(b.len());
    if (a_shared.len() as f64 / min_len as f64) < min_containment {
        return SimilarityRelation::Variant;
    }
    if !contiguous_positions(&a_positions) || !contiguous_positions(&b_positions) {
        return SimilarityRelation::Variant;
    }
    let a_prefix = a_positions[0] == 0;
    let b_prefix = b_positions[0] == 0;
    let a_suffix = a_positions[a_positions.len() - 1] + 1 == a.len();
    let b_suffix = b_positions[b_positions.len() - 1] + 1 == b.len();
    if a_prefix && b_prefix {
        SimilarityRelation::PrefixFragment
    } else if a_suffix && b_suffix {
        SimilarityRelation::SuffixFragment
    } else {
        SimilarityRelation::SliceFragment
    }
}

fn cluster_near(reps: &[ExactRep], min_jaccard: f64, min_containment: f64) -> Vec<NearCluster> {
    // Inverted index: drop_id -> representative indices sharing it.
    let mut drop_to_reps: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
    for (idx, rep) in reps.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for d in &rep.drops {
            if seen.insert(*d.as_bytes()) {
                drop_to_reps.entry(*d.as_bytes()).or_default().push(idx);
            }
        }
    }

    // Candidate pairs that share at least one drop.
    let mut pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    for indices in drop_to_reps.values() {
        if indices.len() < 2 {
            continue;
        }
        for i in 0..indices.len() {
            for j in (i + 1)..indices.len() {
                pairs.insert((indices[i], indices[j]));
            }
        }
    }

    let mut parent: Vec<usize> = (0..reps.len()).collect();
    let mut edges: Vec<NearEdge> = Vec::new();
    for (a, b) in pairs {
        let (shared, jaccard) = drop_overlap(&reps[a].drops, &reps[b].drops);
        if shared == 0 {
            continue;
        }
        let containment = containment(shared, reps[a].drops.len(), reps[b].drops.len());
        if jaccard < min_jaccard && containment < min_containment {
            continue;
        }
        union(&mut parent, a, b);
        edges.push(NearEdge {
            a,
            jaccard,
            shared,
            containment,
            relation: fragment_relation(&reps[a].drops, &reps[b].drops, min_containment),
        });
    }

    // Group reps and edges by connected component root.
    let mut comp_reps: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..reps.len() {
        let root = find(&mut parent, idx);
        comp_reps.entry(root).or_default().push(idx);
    }

    let mut comp_stats: BTreeMap<usize, ClusterStats> = BTreeMap::new();
    for edge in &edges {
        let root = find(&mut parent, edge.a);
        comp_stats
            .entry(root)
            .and_modify(|stats| stats.add(edge))
            .or_insert_with(|| ClusterStats::from_edge(edge));
    }

    let mut clusters = Vec::new();
    for (root, indices) in comp_reps {
        if indices.len() < 2 {
            continue;
        }
        let Some(stats) = comp_stats.get(&root) else {
            continue;
        };
        let mut members: Vec<FileMember> = indices
            .into_iter()
            .flat_map(|i| reps[i].members.iter().cloned())
            .collect();
        members.sort_by(|a, b| (a.seq, &a.path).cmp(&(b.seq, &b.path)));
        clusters.push(NearCluster {
            min_jaccard: stats.min_jaccard,
            max_jaccard: stats.max_jaccard,
            shared_drops: stats.shared_drops,
            max_containment: stats.max_containment,
            relation: stats.relation,
            fragment_pairs: stats.fragment_pairs,
            members,
        });
    }

    clusters.sort_by(|a, b| {
        b.max_jaccard
            .total_cmp(&a.max_jaccard)
            .then_with(|| a.members[0].path.cmp(&b.members[0].path))
    });
    clusters
}

fn find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn union(parent: &mut [usize], a: usize, b: usize) {
    let ra = find(parent, a);
    let rb = find(parent, b);
    if ra != rb {
        parent[rb] = ra;
    }
}

/// Confidence level for a reconstructed path and timeline (#28).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provenance {
    /// Exact content match against an oracle snapshot.
    Known,
    /// Near-duplicate match against an oracle snapshot (drop overlap or
    /// fragment containment).
    Inferred,
    /// No oracle match — recovery filename/mtime kept and marked untrusted.
    Untrusted,
}

/// Kind of evidence contributing a timestamp to a file timeline (#337).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TimelineKind {
    EmbeddedCreated,
    EmbeddedModified,
    OracleMtime,
    RecoveredMtime,
    SnapshotImport,
}

/// One provenance-labeled timestamp candidate for a file (#337).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineStamp {
    pub kind: TimelineKind,
    pub ms: u64,
    pub source: String,
    pub confidence: Provenance,
}

/// One recovered file's reconstructed path and provenance.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReconstructEntry {
    pub recovered_path: String,
    pub target_path: String,
    pub size: u64,
    pub provenance: Provenance,
    pub oracle_seq: Option<u64>,
    pub oracle_tag: Option<String>,
    pub timeline_ms: Option<u64>,
    pub jaccard: Option<f64>,
    #[serde(default)]
    pub oracle_size: Option<u64>,
    #[serde(default)]
    pub relation: Option<SimilarityRelation>,
    #[serde(default)]
    pub containment: Option<f64>,
    #[serde(default)]
    pub timeline_stamps: Vec<TimelineStamp>,
}

/// Pure-read reconstruction plan for a recovered snapshot against
/// one or more oracle snapshots (ordered by preference).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ReconstructPlan {
    pub recovered_seq: u64,
    pub oracle_seqs: Vec<u64>,
    pub matched_exact: usize,
    pub matched_near: usize,
    pub unmatched: usize,
    pub entries: Vec<ReconstructEntry>,
    /// Candidate metadata files read for embedded dates (#337).
    #[serde(default)]
    pub embedded_metadata_scanned: usize,
    /// Candidate files that yielded at least one embedded date (#337).
    #[serde(default)]
    pub embedded_metadata_hits: usize,
    /// Candidate files skipped by the file budget or read errors (#337).
    #[serde(default)]
    pub embedded_metadata_skipped: usize,
    /// Non-fatal extraction warnings (bounded, #337).
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Normalized path scope filters applied to this run (empty = all).
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    /// Sum of logical file sizes scanned for this recovery.
    #[serde(default)]
    pub logical_bytes_scanned: u64,
    /// Sum of content-defined drops across scanned files.
    #[serde(default)]
    pub drops_scanned: u64,
    /// Planning estimate for memory used by in-memory drop/path indexes.
    #[serde(default)]
    pub estimated_memory_bytes: u64,
}

/// Options for `reconstruct_with_options` / `reconstruct_many_with_options` (#336, #337, #343).
#[derive(Clone, Debug, PartialEq)]
pub struct ReconstructOptions {
    pub min_jaccard: f64,
    pub min_containment: f64,
    /// Extract embedded document/media dates (bounded; default true).
    pub embedded_dates: bool,
    /// Maximum distinct candidate files read for embedded dates.
    pub max_embedded_files: usize,
    /// Manifest-relative path prefixes to include (empty = all files).
    pub path_prefixes: Vec<String>,
    /// Override the consolidation memory budget in bytes.
    pub memory_budget_bytes: Option<u64>,
}

impl Default for ReconstructOptions {
    fn default() -> Self {
        Self {
            min_jaccard: DEFAULT_MIN_JACCARD,
            min_containment: DEFAULT_MIN_CONTAINMENT,
            embedded_dates: true,
            max_embedded_files: EMBEDDED_META_MAX_FILES,
            path_prefixes: Vec::new(),
            memory_budget_bytes: None,
        }
    }
}

/// Batch reconstruction result for one or more recovered snapshots.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ReconstructBatchPlan {
    /// Deduplicated recovered snapshot sequences in ascending order.
    pub recovered_seqs: Vec<u64>,
    pub oracle_seqs: Vec<u64>,
    pub plans: Vec<ReconstructPlan>,
}

fn snapshot_entry(vault: &Vault, seq: u64) -> Result<SnapshotEntry> {
    vault
        .snapshots()
        .iter()
        .find(|e| e.seq == seq)
        .cloned()
        .ok_or(VaultError::SnapshotNotFound(seq))
}

fn scan_snapshot_scoped(
    vault: &Vault,
    seq: u64,
    capture_metadata: bool,
    path_prefixes: &[String],
) -> Result<Vec<ScannedFile>> {
    let entry = snapshot_entry(vault, seq)?;
    scan_snapshot_entry_scoped(vault, &entry, capture_metadata, path_prefixes)
}

fn scan_snapshot_entry_scoped(
    vault: &Vault,
    entry: &SnapshotEntry,
    capture_metadata: bool,
    path_prefixes: &[String],
) -> Result<Vec<ScannedFile>> {
    let bytes = vault.manifest_bytes(entry.seq)?;
    let (meta, root_inode) = parse_manifest_at(&bytes, vault.dir())?;
    let pmap = path_map(&meta, root_inode)?;
    let mut out = Vec::new();
    for (path, info) in pmap {
        if info.size == 0 {
            continue;
        }
        let path_string = path.to_string_lossy().replace('\\', "/");
        if !path_in_scope(&path_string, path_prefixes) {
            continue;
        }
        let Some(inode) = meta.inodes.iter().find(|i| i.number == info.inode_number) else {
            continue;
        };
        let drops = file_drops(inode);
        let key = match &inode.content_handle {
            ContentHandle::InlineData(data) => ExactKey::Inline(data.clone()),
            _ if !drops.is_empty() => {
                ExactKey::Drops(drops.iter().map(|d| *d.as_bytes()).collect())
            }
            _ => continue,
        };
        let metadata_inode = if capture_metadata
            && embedded_meta::metadata_candidate(
                &path_string,
                info.size,
                EMBEDDED_META_MAX_FILE_BYTES,
            ) {
            Some(inode.clone())
        } else {
            None
        };
        out.push(ScannedFile {
            member: FileMember {
                seq: entry.seq,
                tag: entry.tag.clone(),
                path: path_string,
                size: info.size,
                mtime_ns: inode.mtime_ns,
                drops: drops.len(),
                recovered: entry.recovered,
            },
            drops,
            key,
            metadata_inode,
        });
    }
    Ok(out)
}

struct ReconstructInputs {
    recovered_entry: SnapshotEntry,
    recovered: Vec<ScannedFile>,
    oracle_entries: BTreeMap<u64, SnapshotEntry>,
    oracles: Vec<ScannedFile>,
}

#[derive(Clone, Copy)]
struct ReconstructInputRefs<'a> {
    recovered_entry: &'a SnapshotEntry,
    recovered: &'a [ScannedFile],
    oracle_entries: &'a BTreeMap<u64, SnapshotEntry>,
    oracles: &'a [ScannedFile],
}

fn load_reconstruct_inputs(
    vault: &Vault,
    recovered_seq: u64,
    oracle_seqs: &[u64],
    capture_metadata: bool,
    path_prefixes: &[String],
) -> Result<ReconstructInputs> {
    let recovered_entry = snapshot_entry(vault, recovered_seq)?;
    let recovered =
        scan_snapshot_entry_scoped(vault, &recovered_entry, capture_metadata, path_prefixes)?;
    let mut oracle_entries = BTreeMap::new();
    let mut oracles = Vec::new();
    for &seq in oracle_seqs {
        let entry = snapshot_entry(vault, seq)?;
        oracles.extend(scan_snapshot_entry_scoped(
            vault,
            &entry,
            capture_metadata,
            path_prefixes,
        )?);
        oracle_entries.insert(seq, entry);
    }
    Ok(ReconstructInputs {
        recovered_entry,
        recovered,
        oracle_entries,
        oracles,
    })
}

/// Reconstruct original paths and provenance-labeled timelines for a
/// recovered snapshot using one or more oracle snapshots (priority order).
///
/// Manifest-only compatibility entry point: it applies the default
/// fragment containment threshold but performs no content reads, so
/// embedded document dates are not extracted. Use
/// [`reconstruct_with_options`] for bounded embedded metadata extraction.
pub fn reconstruct(
    vault: &Vault,
    recovered_seq: u64,
    oracle_seqs: &[u64],
    min_jaccard: f64,
) -> Result<ReconstructPlan> {
    let options = ReconstructOptions {
        min_jaccard,
        min_containment: DEFAULT_MIN_CONTAINMENT,
        embedded_dates: false,
        max_embedded_files: 0,
        ..ReconstructOptions::default()
    };
    validate_thresholds(options.min_jaccard, options.min_containment)?;
    let inputs = load_reconstruct_inputs(vault, recovered_seq, oracle_seqs, false, &[])?;
    let (logical, drops) = {
        let (recovered_logical, recovered_drops) = scanned_stats(&inputs.recovered);
        let (oracle_logical, oracle_drops) = scanned_stats(&inputs.oracles);
        (
            recovered_logical.saturating_add(oracle_logical),
            recovered_drops.saturating_add(oracle_drops),
        )
    };
    let files = u64::try_from(inputs.recovered.len().saturating_add(inputs.oracles.len()))
        .unwrap_or(u64::MAX);
    let estimated = check_consolidation_memory_budget(files, drops, options.memory_budget_bytes)?;
    let refs = ReconstructInputRefs {
        recovered_entry: &inputs.recovered_entry,
        recovered: &inputs.recovered,
        oracle_entries: &inputs.oracle_entries,
        oracles: &inputs.oracles,
    };
    let mut no_metadata = |_: &ScannedFile| None;
    let mut plan = reconstruct_plan(refs, oracle_seqs, &options, &mut no_metadata);
    plan.logical_bytes_scanned = logical;
    plan.drops_scanned = drops;
    plan.estimated_memory_bytes = estimated;
    Ok(plan)
}

/// Reconstruct original paths with fragment-aware matching and bounded
/// embedded-date timelines (#336, #337, #343).
pub fn reconstruct_with_options(
    vault: &mut Vault,
    recovered_seq: u64,
    oracle_seqs: &[u64],
    options: &ReconstructOptions,
) -> Result<ReconstructPlan> {
    let batch = reconstruct_many_with_options(vault, &[recovered_seq], oracle_seqs, options)?;
    batch
        .plans
        .into_iter()
        .next()
        .ok_or_else(|| VaultError::InvalidInput("no reconstruction plan produced".to_string()))
}

/// Reconstruct one or more recovered snapshots against shared oracle
/// snapshots in a single pass (#343). Oracle manifests and drop indexes
/// are loaded once; each recovered snapshot then gets its own
/// deterministic plan. Oracle entries are scanned with the same path
/// scope as the recovered entries, and the memory budget applies to
/// each per-recovery plan.
pub fn reconstruct_many_with_options(
    vault: &mut Vault,
    recovered_seqs: &[u64],
    oracle_seqs: &[u64],
    options: &ReconstructOptions,
) -> Result<ReconstructBatchPlan> {
    validate_thresholds(options.min_jaccard, options.min_containment)?;
    let path_prefixes = validate_path_prefixes(&options.path_prefixes)?;
    if recovered_seqs.is_empty() {
        return Err(VaultError::InvalidInput(
            "at least one recovered snapshot sequence is required".to_string(),
        ));
    }
    let recovered_order: Vec<u64> = {
        let mut set = BTreeSet::new();
        for &seq in recovered_seqs {
            set.insert(seq);
        }
        set.into_iter().collect()
    };
    let oracle_set: BTreeSet<u64> = oracle_seqs.iter().copied().collect();
    for &seq in &recovered_order {
        snapshot_entry(vault, seq)?;
        if oracle_set.contains(&seq) {
            return Err(VaultError::InvalidInput(format!(
                "recovered snapshot #{seq} cannot also be an oracle"
            )));
        }
    }
    let mut oracle_entries = BTreeMap::new();
    let mut oracles = Vec::new();
    for &seq in oracle_seqs {
        let entry = snapshot_entry(vault, seq)?;
        oracles.extend(scan_snapshot_entry_scoped(
            vault,
            &entry,
            options.embedded_dates,
            &path_prefixes,
        )?);
        oracle_entries.insert(seq, entry);
    }
    let (oracle_logical, oracle_drops) = scanned_stats(&oracles);
    let oracle_files = u64::try_from(oracles.len()).unwrap_or(u64::MAX);
    let mut plans = Vec::with_capacity(recovered_order.len());
    for &recovered_seq in &recovered_order {
        let recovered_entry = snapshot_entry(vault, recovered_seq)?;
        let recovered = scan_snapshot_entry_scoped(
            vault,
            &recovered_entry,
            options.embedded_dates,
            &path_prefixes,
        )?;
        let (recovered_logical, recovered_drops) = scanned_stats(&recovered);
        let logical = oracle_logical.saturating_add(recovered_logical);
        let drops = oracle_drops.saturating_add(recovered_drops);
        let files = oracle_files.saturating_add(u64::try_from(recovered.len()).unwrap_or(u64::MAX));
        let estimated =
            check_consolidation_memory_budget(files, drops, options.memory_budget_bytes)?;
        let mut extractor = MetadataExtractor::new(options);
        let refs = ReconstructInputRefs {
            recovered_entry: &recovered_entry,
            recovered: &recovered,
            oracle_entries: &oracle_entries,
            oracles: &oracles,
        };
        let mut plan = {
            let mut extract = |item: &ScannedFile| extractor.dates_for(vault, item);
            reconstruct_plan(refs, oracle_seqs, options, &mut extract)
        };
        plan.embedded_metadata_scanned = extractor.scanned;
        plan.embedded_metadata_hits = extractor.hits;
        plan.embedded_metadata_skipped = extractor.skipped;
        plan.warnings = extractor.warnings;
        plan.path_prefixes.clone_from(&path_prefixes);
        plan.logical_bytes_scanned = logical;
        plan.drops_scanned = drops;
        plan.estimated_memory_bytes = estimated;
        plans.push(plan);
    }
    Ok(ReconstructBatchPlan {
        recovered_seqs: recovered_order,
        oracle_seqs: oracle_seqs.to_vec(),
        plans,
    })
}

struct MetadataExtractor {
    enabled: bool,
    max_files: usize,
    used: usize,
    scanned: usize,
    hits: usize,
    skipped: usize,
    cache: BTreeMap<(u64, String), Option<EmbeddedDates>>,
    warnings: Vec<String>,
}

impl MetadataExtractor {
    fn new(options: &ReconstructOptions) -> Self {
        Self {
            enabled: options.embedded_dates,
            max_files: options.max_embedded_files,
            used: 0,
            scanned: 0,
            hits: 0,
            skipped: 0,
            cache: BTreeMap::new(),
            warnings: Vec::new(),
        }
    }

    fn dates_for(&mut self, vault: &mut Vault, item: &ScannedFile) -> Option<EmbeddedDates> {
        if !self.enabled {
            return None;
        }
        let inode = item.metadata_inode.as_ref()?;
        let key = (item.member.seq, item.member.path.clone());
        if let Some(cached) = self.cache.get(&key) {
            return cached.clone();
        }
        if self.used >= self.max_files {
            self.skipped += 1;
            self.cache.insert(key, None);
            return None;
        }
        self.used += 1;
        let read = vault.with_slab_source(|source| {
            crate::search::read_inode_prefix(inode, source, EMBEDDED_META_MAX_FILE_BYTES)
        });
        match read {
            Ok(bytes) => {
                let dates = embedded_meta::extract_embedded_dates(&bytes);
                self.scanned += 1;
                if dates.created_ms.is_some() || dates.modified_ms.is_some() {
                    self.hits += 1;
                }
                let value = Some(dates);
                self.cache.insert(key, value.clone());
                value
            }
            Err(error) => {
                self.skipped += 1;
                if self.warnings.len() < MAX_METADATA_WARNINGS {
                    self.warnings.push(format!(
                        "metadata read failed for snapshot #{} path {}: {error}",
                        item.member.seq, item.member.path
                    ));
                }
                self.cache.insert(key, None);
                None
            }
        }
    }
}

#[derive(Clone, Copy)]
struct NearCandidate {
    o_idx: usize,
    jaccard: f64,
    containment: f64,
    relation: SimilarityRelation,
    tier: u8,
}

fn candidate_is_better(candidate: &NearCandidate, current: &NearCandidate) -> bool {
    if candidate.tier != current.tier {
        return candidate.tier < current.tier;
    }
    let candidate_score = if candidate.tier == 0 {
        candidate.jaccard
    } else {
        candidate.containment
    };
    let current_score = if current.tier == 0 {
        current.jaccard
    } else {
        current.containment
    };
    match candidate_score.total_cmp(&current_score) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => candidate.o_idx < current.o_idx,
    }
}

fn push_embedded_stamps(stamps: &mut Vec<TimelineStamp>, dates: &EmbeddedDates, prefix: &str) {
    if let Some(ms) = dates.created_ms {
        stamps.push(TimelineStamp {
            kind: TimelineKind::EmbeddedCreated,
            ms,
            source: format!(
                "{prefix}:{}",
                dates.created_source.as_deref().unwrap_or("embedded")
            ),
            confidence: Provenance::Known,
        });
    }
    if let Some(ms) = dates.modified_ms {
        stamps.push(TimelineStamp {
            kind: TimelineKind::EmbeddedModified,
            ms,
            source: format!(
                "{prefix}:{}",
                dates.modified_source.as_deref().unwrap_or("embedded")
            ),
            confidence: Provenance::Known,
        });
    }
}

fn build_timeline_stamps(
    recovered_entry: &SnapshotEntry,
    recovered_member: &FileMember,
    recovered_dates: Option<&EmbeddedDates>,
    oracle: Option<(&FileMember, &SnapshotEntry)>,
    oracle_dates: Option<&EmbeddedDates>,
) -> Vec<TimelineStamp> {
    let mut stamps = Vec::new();
    if let Some(dates) = recovered_dates {
        push_embedded_stamps(&mut stamps, dates, "recovered");
    }
    if let (Some(dates), Some((_, _oracle_entry))) = (oracle_dates, oracle) {
        push_embedded_stamps(&mut stamps, dates, "oracle");
    }
    if let Some((oracle_member, oracle_entry)) = oracle {
        stamps.push(TimelineStamp {
            kind: TimelineKind::SnapshotImport,
            ms: oracle_entry.created_ms,
            source: format!("snapshot-{}", oracle_entry.seq),
            confidence: Provenance::Known,
        });
        stamps.push(TimelineStamp {
            kind: TimelineKind::OracleMtime,
            ms: oracle_member.mtime_ns / 1_000_000,
            source: format!("snapshot-{}:{}", oracle_member.seq, oracle_member.path),
            confidence: if oracle_entry.recovered {
                Provenance::Untrusted
            } else {
                Provenance::Known
            },
        });
    }
    stamps.push(TimelineStamp {
        kind: TimelineKind::RecoveredMtime,
        ms: recovered_member.mtime_ns / 1_000_000,
        source: format!(
            "snapshot-{}:{}",
            recovered_member.seq, recovered_member.path
        ),
        confidence: if recovered_entry.recovered {
            Provenance::Untrusted
        } else {
            Provenance::Known
        },
    });
    stamps.push(TimelineStamp {
        kind: TimelineKind::SnapshotImport,
        ms: recovered_entry.created_ms,
        source: format!("snapshot-{}", recovered_entry.seq),
        confidence: Provenance::Known,
    });
    stamps
}

fn pick_timeline_ms(stamps: &[TimelineStamp]) -> Option<u64> {
    for kind in [
        TimelineKind::EmbeddedCreated,
        TimelineKind::EmbeddedModified,
        TimelineKind::OracleMtime,
    ] {
        if let Some(stamp) = stamps.iter().find(|stamp| stamp.kind == kind) {
            return Some(stamp.ms);
        }
    }
    None
}

#[allow(clippy::too_many_lines)]
fn reconstruct_plan(
    inputs: ReconstructInputRefs<'_>,
    oracle_seqs: &[u64],
    options: &ReconstructOptions,
    extract: &mut dyn FnMut(&ScannedFile) -> Option<EmbeddedDates>,
) -> ReconstructPlan {
    let ReconstructInputRefs {
        recovered_entry,
        recovered,
        oracle_entries,
        oracles,
    } = inputs;

    // Exact lookup: first oracle wins (priority order).
    let mut exact_index: BTreeMap<ExactKey, usize> = BTreeMap::new();
    let mut drop_index: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
    for (idx, item) in oracles.iter().enumerate() {
        exact_index.entry(item.key.clone()).or_insert(idx);
        let mut seen = BTreeSet::new();
        for d in &item.drops {
            if seen.insert(*d.as_bytes()) {
                drop_index.entry(*d.as_bytes()).or_default().push(idx);
            }
        }
    }

    let mut matched_exact = 0;
    let mut matched_near = 0;
    let mut unmatched = 0;
    let mut entries = Vec::with_capacity(recovered.len());

    for item in recovered {
        let recovered_dates = extract(item);
        if let Some(&o_idx) = exact_index.get(&item.key) {
            let oracle = &oracles[o_idx].member;
            let oracle_entry = oracle_entries.get(&oracle.seq).unwrap_or(recovered_entry);
            let oracle_dates = extract(&oracles[o_idx]);
            let stamps = build_timeline_stamps(
                recovered_entry,
                &item.member,
                recovered_dates.as_ref(),
                Some((oracle, oracle_entry)),
                oracle_dates.as_ref(),
            );
            matched_exact += 1;
            entries.push(ReconstructEntry {
                recovered_path: item.member.path.clone(),
                target_path: oracle.path.clone(),
                size: item.member.size,
                provenance: Provenance::Known,
                oracle_seq: Some(oracle.seq),
                oracle_tag: Some(oracle.tag.clone()),
                timeline_ms: pick_timeline_ms(&stamps),
                jaccard: Some(1.0),
                oracle_size: Some(oracle.size),
                relation: Some(SimilarityRelation::Variant),
                containment: Some(1.0),
                timeline_stamps: stamps,
            });
            continue;
        }

        // Near-dup fallback via drop overlap or fragment containment.
        let mut candidates = BTreeSet::new();
        for d in &item.drops {
            if let Some(list) = drop_index.get(d.as_bytes()) {
                candidates.extend(list.iter().copied());
            }
        }
        let mut best: Option<NearCandidate> = None;
        for o_idx in candidates {
            let oracle = &oracles[o_idx];
            let (shared, jaccard) = drop_overlap(&item.drops, &oracle.drops);
            if shared == 0 {
                continue;
            }
            let contain = containment(shared, item.drops.len(), oracle.drops.len());
            let jaccard_ok = jaccard >= options.min_jaccard;
            let containment_ok = contain >= options.min_containment;
            if !jaccard_ok && !containment_ok {
                continue;
            }
            let candidate = NearCandidate {
                o_idx,
                jaccard,
                containment: contain,
                relation: fragment_relation(&item.drops, &oracle.drops, options.min_containment),
                tier: u8::from(!jaccard_ok),
            };
            let replace = match best {
                None => true,
                Some(ref current) => candidate_is_better(&candidate, current),
            };
            if replace {
                best = Some(candidate);
            }
        }

        if let Some(candidate) = best {
            let oracle_scanned = &oracles[candidate.o_idx];
            let oracle = &oracle_scanned.member;
            let oracle_entry = oracle_entries.get(&oracle.seq).unwrap_or(recovered_entry);
            let oracle_dates = extract(oracle_scanned);
            let stamps = build_timeline_stamps(
                recovered_entry,
                &item.member,
                recovered_dates.as_ref(),
                Some((oracle, oracle_entry)),
                oracle_dates.as_ref(),
            );
            matched_near += 1;
            entries.push(ReconstructEntry {
                recovered_path: item.member.path.clone(),
                target_path: oracle.path.clone(),
                size: item.member.size,
                provenance: Provenance::Inferred,
                oracle_seq: Some(oracle.seq),
                oracle_tag: Some(oracle.tag.clone()),
                timeline_ms: pick_timeline_ms(&stamps),
                jaccard: Some(candidate.jaccard),
                oracle_size: Some(oracle.size),
                relation: Some(candidate.relation),
                containment: Some(candidate.containment),
                timeline_stamps: stamps,
            });
        } else {
            let stamps = build_timeline_stamps(
                recovered_entry,
                &item.member,
                recovered_dates.as_ref(),
                None,
                None,
            );
            unmatched += 1;
            entries.push(ReconstructEntry {
                recovered_path: item.member.path.clone(),
                target_path: format!("_unmatched/{}", item.member.path),
                size: item.member.size,
                provenance: Provenance::Untrusted,
                oracle_seq: None,
                oracle_tag: None,
                timeline_ms: pick_timeline_ms(&stamps),
                jaccard: None,
                oracle_size: None,
                relation: None,
                containment: None,
                timeline_stamps: stamps,
            });
        }
    }

    entries.sort_by(|a, b| {
        a.target_path
            .cmp(&b.target_path)
            .then_with(|| a.recovered_path.cmp(&b.recovered_path))
    });
    ReconstructPlan {
        recovered_seq: recovered_entry.seq,
        oracle_seqs: oracle_seqs.to_vec(),
        matched_exact,
        matched_near,
        unmatched,
        entries,
        embedded_metadata_scanned: 0,
        embedded_metadata_hits: 0,
        embedded_metadata_skipped: 0,
        warnings: Vec::new(),
        path_prefixes: Vec::new(),
        logical_bytes_scanned: 0,
        drops_scanned: 0,
        estimated_memory_bytes: 0,
    }
}

/// Resolution policy for near-duplicate clusters during `merge` (#28).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MergePolicy {
    NewestWins,
    LargestWins,
    KeepAll,
}

/// Decision recorded for one duplicate/near-duplicate group.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClusterDecision {
    pub kind: String,
    pub winners: Vec<FileMember>,
    pub losers: Vec<FileMember>,
    /// Strongest ordered fragment relation for near clusters (#338).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation: Option<SimilarityRelation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_containment: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_jaccard: Option<f64>,
}

/// One materialized file recorded in the merge audit trail (#338).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaterializedEntry {
    pub seq: u64,
    pub source_path: String,
    pub target_path: String,
    pub size: u64,
    pub recovered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation: Option<SimilarityRelation>,
}

/// Source-tree entries present in merged snapshots that `merge` does
/// not materialize: it writes regular content files only (directories
/// are created as parents as needed).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeOmissions {
    pub zero_byte_files: u64,
    pub symlinks: u64,
    /// Non-root directory entries across the merged snapshots; parent
    /// directories of materialized files are created, empty ones are not.
    pub directories: u64,
    pub special_files: u64,
}

/// Full decision report produced by `merge` (written to
/// `<dest>/.limnium-merge-report.json` as well as returned).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MergeReport {
    pub policy: MergePolicy,
    pub dest: String,
    pub materialized_files: usize,
    /// Per-file materialization audit: source vault path and final
    /// destination-relative target path.
    #[serde(default)]
    pub materialized: Vec<MaterializedEntry>,
    /// Reconstruction plan used for recovered-winner target paths (#338).
    /// Set when exactly one recovered snapshot was reconstructed; use
    /// `reconstructions` when multiple recovered sequences were given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconstruction: Option<ReconstructPlan>,
    /// Per-recovered-sequence reconstruction plans when multiple
    /// recovered snapshots were reconstructed (#343).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reconstructions: Vec<ReconstructPlan>,
    /// Aggregated metadata-fidelity preservation report for every
    /// materialized file (#341). Loss paths are rewritten to final
    /// destination-relative target paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_fidelity: Option<FidelityReport>,
    /// Source-tree entry kinds not represented in the staging tree
    /// (use `limnium restore` for a full-tree restore) (#341).
    #[serde(default)]
    pub tree_omissions: MergeOmissions,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Normalized path scope filters applied to this merge (empty = all).
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    /// Sum of logical file sizes scanned across the merged snapshots.
    #[serde(default)]
    pub logical_bytes_scanned: u64,
    /// Sum of content-defined drops across the merged snapshots.
    #[serde(default)]
    pub drops_scanned: u64,
    /// Planning estimate for memory used by the merge analysis.
    #[serde(default)]
    pub estimated_memory_bytes: u64,
    pub decisions: Vec<ClusterDecision>,
}

/// Options for `merge_with_options` (#335, #336, #338, #343).
#[derive(Clone, Debug, PartialEq)]
pub struct MergeOptions {
    pub policy: MergePolicy,
    pub min_jaccard: f64,
    pub min_containment: f64,
    /// Mark a selected snapshot as the recovered source whose winners
    /// materialize at reconstructed target paths (#338). Legacy single
    /// recovered sequence; combined with `reconstruct_seqs`.
    pub reconstruct: Option<u64>,
    /// Additional recovered snapshot sequences (#343); combined with
    /// `reconstruct` and deduplicated in ascending order.
    pub reconstruct_seqs: Vec<u64>,
    /// Oracle snapshots in priority order. Empty with recovered
    /// sequences set uses every other selected snapshot. Ignored without
    /// recovered sequences.
    pub oracles: Vec<u64>,
    /// Extract embedded document dates during reconstruction.
    pub embedded_dates: bool,
    /// Manifest-relative path prefixes to include (empty = all files).
    pub path_prefixes: Vec<String>,
    /// Override the consolidation memory budget in bytes.
    pub memory_budget_bytes: Option<u64>,
    /// Allow a non-empty destination (materialized targets may be
    /// overwritten; unrelated files are never deleted).
    pub force: bool,
}

impl Default for MergeOptions {
    fn default() -> Self {
        Self {
            policy: MergePolicy::NewestWins,
            min_jaccard: DEFAULT_MIN_JACCARD,
            min_containment: DEFAULT_MIN_CONTAINMENT,
            reconstruct: None,
            reconstruct_seqs: Vec::new(),
            oracles: Vec::new(),
            embedded_dates: true,
            path_prefixes: Vec::new(),
            memory_budget_bytes: None,
            force: false,
        }
    }
}

fn effective_reconstruct_seqs(options: &MergeOptions) -> Vec<u64> {
    let mut seqs = BTreeSet::new();
    if let Some(seq) = options.reconstruct {
        seqs.insert(seq);
    }
    for &seq in &options.reconstruct_seqs {
        seqs.insert(seq);
    }
    seqs.into_iter().collect()
}

/// Merge selected snapshots into a clean staging directory `dest` under
/// `policy`, emitting a full decision report. Losers remain untouched in
/// the vault (never deleted).
pub fn merge(
    vault: &mut Vault,
    seqs: &[u64],
    policy: MergePolicy,
    dest: &Path,
    min_jaccard: f64,
) -> Result<MergeReport> {
    let options = MergeOptions {
        policy,
        min_jaccard,
        ..MergeOptions::default()
    };
    merge_with_options(vault, seqs, dest, &options)
}

fn merge_selected_seqs(vault: &Vault, seqs: &[u64]) -> Vec<u64> {
    if seqs.is_empty() {
        return vault.snapshots().iter().map(|e| e.seq).collect();
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(seqs.len());
    for &seq in seqs {
        if seen.insert(seq) {
            out.push(seq);
        }
    }
    out
}

/// Merge with fragment-aware analysis and optional recovered-path
/// reconstruction (#338). Refuses a non-empty destination unless
/// `options.force`; never deletes unrelated files and never writes
/// outside `dest`.
#[allow(clippy::too_many_lines)]
pub fn merge_with_options(
    vault: &mut Vault,
    seqs: &[u64],
    dest: &Path,
    options: &MergeOptions,
) -> Result<MergeReport> {
    validate_thresholds(options.min_jaccard, options.min_containment)?;
    validate_merge_dest(dest, options.force)?;

    let selected_seqs = merge_selected_seqs(vault, seqs);
    let known: BTreeSet<u64> = vault.snapshots().iter().map(|e| e.seq).collect();
    for &seq in &selected_seqs {
        if !known.contains(&seq) {
            return Err(VaultError::SnapshotNotFound(seq));
        }
    }

    let analyze_options = AnalyzeOptions {
        min_jaccard: options.min_jaccard,
        min_containment: options.min_containment,
        path_prefixes: options.path_prefixes.clone(),
        memory_budget_bytes: options.memory_budget_bytes,
    };
    let report = analyze_with_options(vault, &selected_seqs, &analyze_options)?;
    let path_prefixes = report.path_prefixes.clone();

    let recovered_seqs = effective_reconstruct_seqs(options);
    let recovered_set: BTreeSet<u64> = recovered_seqs.iter().copied().collect();
    let reconstruction_plans: Vec<ReconstructPlan> = if recovered_seqs.is_empty() {
        Vec::new()
    } else {
        for &recovered_seq in &recovered_seqs {
            if !selected_seqs.contains(&recovered_seq) {
                return Err(VaultError::InvalidInput(format!(
                    "recovered snapshot #{recovered_seq} must be one of the merged snapshots"
                )));
            }
        }
        let oracle_seqs: Vec<u64> = if options.oracles.is_empty() {
            selected_seqs
                .iter()
                .copied()
                .filter(|seq| !recovered_set.contains(seq))
                .collect()
        } else {
            for &seq in &options.oracles {
                if recovered_set.contains(&seq) {
                    return Err(VaultError::InvalidInput(format!(
                        "recovered snapshot #{seq} cannot also be an oracle"
                    )));
                }
            }
            options.oracles.clone()
        };
        let reconstruct_options = ReconstructOptions {
            min_jaccard: options.min_jaccard,
            min_containment: options.min_containment,
            embedded_dates: options.embedded_dates,
            max_embedded_files: EMBEDDED_META_MAX_FILES,
            path_prefixes: path_prefixes.clone(),
            memory_budget_bytes: options.memory_budget_bytes,
        };
        reconstruct_many_with_options(vault, &recovered_seqs, &oracle_seqs, &reconstruct_options)?
            .plans
    };

    let recon_map: BTreeMap<(u64, String), ReconstructEntry> = reconstruction_plans
        .iter()
        .flat_map(|plan| {
            plan.entries.iter().map(|entry| {
                (
                    (plan.recovered_seq, entry.recovered_path.clone()),
                    entry.clone(),
                )
            })
        })
        .collect();
    let (reconstruction, reconstructions) = if reconstruction_plans.len() == 1 {
        (reconstruction_plans.into_iter().next(), Vec::new())
    } else {
        (None, reconstruction_plans)
    };

    let (winners, decisions, covered) = decide_clusters(&report, options.policy);
    let mut planned: Vec<PlannedItem> = winners
        .into_iter()
        .map(|member| plan_item(member, &recon_map, &recovered_set))
        .collect();
    for &seq in &selected_seqs {
        for item in scan_snapshot_scoped(vault, seq, false, &path_prefixes)? {
            if !covered.contains(&(item.member.seq, item.member.path.clone())) {
                planned.push(plan_item(item.member, &recon_map, &recovered_set));
            }
        }
    }
    planned.sort_by(|a, b| {
        a.target_path
            .cmp(&b.target_path)
            .then_with(|| a.member.seq.cmp(&b.member.seq))
            .then_with(|| a.member.path.cmp(&b.member.path))
    });

    let tree_omissions = collect_tree_omissions(vault, &selected_seqs, &path_prefixes)?;
    let (materialized, metadata_fidelity) = materialize_items(vault, &planned, dest)?;
    let warnings = omission_warnings(&tree_omissions);
    let merge_report = MergeReport {
        policy: options.policy,
        dest: dest.display().to_string(),
        materialized_files: materialized.len(),
        materialized,
        reconstruction,
        reconstructions,
        metadata_fidelity,
        tree_omissions,
        warnings,
        path_prefixes,
        logical_bytes_scanned: report.logical_bytes_scanned,
        drops_scanned: report.drops_scanned,
        estimated_memory_bytes: report.estimated_memory_bytes,
        decisions,
    };
    let report_path = dest.join(MERGE_REPORT_FILE);
    std::fs::write(&report_path, serde_json::to_string_pretty(&merge_report)?)?;
    Ok(merge_report)
}
struct PlannedItem {
    member: FileMember,
    target_path: String,
    provenance: Option<Provenance>,
    relation: Option<SimilarityRelation>,
}

fn plan_item(
    member: FileMember,
    recon_map: &BTreeMap<(u64, String), ReconstructEntry>,
    recovered_set: &BTreeSet<u64>,
) -> PlannedItem {
    let entry = if recovered_set.contains(&member.seq) {
        recon_map.get(&(member.seq, member.path.clone()))
    } else {
        None
    };
    match entry {
        Some(entry) => PlannedItem {
            target_path: entry.target_path.clone(),
            provenance: Some(entry.provenance),
            relation: entry.relation,
            member,
        },
        None => PlannedItem {
            target_path: member.path.clone(),
            provenance: None,
            relation: None,
            member,
        },
    }
}

/// Compare two members for newest-wins selection. Trusted (non-recovered)
/// snapshots always outrank recovery snapshots, and recovered mtimes are
/// never trusted to break a tie (#335).
fn compare_newest(a: &FileMember, b: &FileMember) -> Ordering {
    a.recovered
        .cmp(&b.recovered)
        .then_with(|| {
            if a.recovered {
                b.seq.cmp(&a.seq)
            } else {
                b.mtime_ns.cmp(&a.mtime_ns)
            }
        })
        .then_with(|| b.size.cmp(&a.size))
        .then_with(|| a.seq.cmp(&b.seq))
        .then_with(|| a.path.cmp(&b.path))
}

/// Compare two members for largest-wins selection, preferring trusted
/// snapshots on equal size and never trusting recovered mtimes (#335).
fn compare_largest(a: &FileMember, b: &FileMember) -> Ordering {
    b.size
        .cmp(&a.size)
        .then_with(|| a.recovered.cmp(&b.recovered))
        .then_with(|| {
            if a.recovered || b.recovered {
                b.seq.cmp(&a.seq)
            } else {
                b.mtime_ns.cmp(&a.mtime_ns)
            }
        })
        .then_with(|| a.seq.cmp(&b.seq))
        .then_with(|| a.path.cmp(&b.path))
}

fn near_decision(
    kind: &str,
    winners: Vec<FileMember>,
    losers: Vec<FileMember>,
    cluster: &NearCluster,
) -> ClusterDecision {
    ClusterDecision {
        kind: kind.to_string(),
        winners,
        losers,
        relation: Some(cluster.relation),
        max_containment: Some(cluster.max_containment),
        max_jaccard: Some(cluster.max_jaccard),
    }
}

fn decide_clusters(
    report: &AnalyzeReport,
    policy: MergePolicy,
) -> (
    Vec<FileMember>,
    Vec<ClusterDecision>,
    BTreeSet<(u64, String)>,
) {
    let mut covered: BTreeSet<(u64, String)> = BTreeSet::new();
    let mut decisions: Vec<ClusterDecision> = Vec::new();
    let mut winners: Vec<FileMember> = Vec::new();

    for group in &report.exact_groups {
        let mut sorted = group.members.clone();
        sorted.sort_by(compare_newest);
        for m in &sorted {
            covered.insert((m.seq, m.path.clone()));
        }
        let winner = sorted.remove(0);
        winners.push(winner.clone());
        decisions.push(ClusterDecision {
            kind: "exact".to_string(),
            winners: vec![winner],
            losers: sorted,
            relation: None,
            max_containment: None,
            max_jaccard: None,
        });
    }

    for cluster in &report.near_clusters {
        let mut members: Vec<FileMember> = cluster
            .members
            .iter()
            .filter(|m| !covered.contains(&(m.seq, m.path.clone())))
            .cloned()
            .collect();
        if members.is_empty() {
            continue;
        }
        for m in &members {
            covered.insert((m.seq, m.path.clone()));
        }
        match policy {
            MergePolicy::NewestWins => {
                members.sort_by(compare_newest);
                let winner = members.remove(0);
                winners.push(winner.clone());
                decisions.push(near_decision("near", vec![winner], members, cluster));
            }
            MergePolicy::LargestWins => {
                members.sort_by(compare_largest);
                let winner = members.remove(0);
                winners.push(winner.clone());
                decisions.push(near_decision("near", vec![winner], members, cluster));
            }
            MergePolicy::KeepAll => {
                winners.extend(members.clone());
                decisions.push(near_decision("near", members, Vec::new(), cluster));
            }
        }
    }

    (winners, decisions, covered)
}

fn validate_merge_dest(dest: &Path, force: bool) -> Result<()> {
    match std::fs::metadata(dest) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(VaultError::InvalidInput(format!(
                    "merge destination is not a directory: {}",
                    dest.display()
                )));
            }
            if !force {
                let mut entries = std::fs::read_dir(dest)?;
                if entries.next().is_some() {
                    return Err(VaultError::InvalidInput(format!(
                        "merge destination is not empty: {} (pass --force to overwrite materialized targets)",
                        dest.display()
                    )));
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Normalize and validate a destination-relative target path. Rejects
/// absolute paths, parent-directory traversal, prefixes, and empty paths.
fn validate_target_path(target: &str) -> Result<String> {
    let path = Path::new(target);
    if path.is_absolute() {
        return Err(VaultError::InvalidInput(format!(
            "unsafe merge target path: {target}"
        )));
    }
    let mut segments = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => segments.push(part.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VaultError::InvalidInput(format!(
                    "unsafe merge target path: {target}"
                )));
            }
        }
    }
    if segments.is_empty() {
        return Err(VaultError::InvalidInput(format!(
            "unsafe merge target path: {target}"
        )));
    }
    Ok(segments.join("/"))
}

fn disambiguate_path(path: &str, seq: u64, attempt: u64) -> String {
    let suffix = if attempt <= 1 {
        format!("__s{seq}")
    } else {
        format!("__s{seq}-{attempt}")
    };
    let parsed = Path::new(path);
    let parent = parsed
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let file_name = parsed
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (stem, extension) = match file_name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => {
            (stem.to_string(), Some(extension.to_string()))
        }
        _ => (file_name, None),
    };
    let renamed = match extension {
        Some(extension) => format!("{stem}{suffix}.{extension}"),
        None => format!("{stem}{suffix}"),
    };
    match parent {
        Some(parent) => format!(
            "{}/{}",
            parent.to_string_lossy().replace('\\', "/"),
            renamed
        ),
        None => renamed,
    }
}

/// Fold a destination-relative path for collision detection: NFKC
/// normalization + lowercase approximates default macOS APFS's
/// case-insensitive, normalization-insensitive lookups.
fn collision_key(path: &str) -> String {
    path.nfkc().flat_map(char::to_lowercase).collect()
}

fn reserve_target_path(path: &str, used: &mut BTreeMap<String, String>) {
    used.insert(collision_key(path), path.to_string());
}

fn resolve_target_path(desired: &str, seq: u64, used: &mut BTreeMap<String, String>) -> String {
    if let std::collections::btree_map::Entry::Vacant(slot) = used.entry(collision_key(desired)) {
        slot.insert(desired.to_string());
        return desired.to_string();
    }
    let mut attempt = 1u64;
    loop {
        let candidate = disambiguate_path(desired, seq, attempt);
        if let std::collections::btree_map::Entry::Vacant(slot) =
            used.entry(collision_key(&candidate))
        {
            slot.insert(candidate.clone());
            return candidate;
        }
        attempt = attempt.saturating_add(1);
    }
}

fn collect_tree_omissions(
    vault: &Vault,
    seqs: &[u64],
    path_prefixes: &[String],
) -> Result<MergeOmissions> {
    let mut omissions = MergeOmissions::default();
    for &seq in seqs {
        let bytes = vault.manifest_bytes(seq)?;
        let (meta, root_inode) = parse_manifest_at(&bytes, vault.dir())?;
        let pmap = path_map(&meta, root_inode)?;
        for (path, info) in &pmap {
            if path.as_os_str().is_empty() {
                continue;
            }
            let path_string = path.to_string_lossy().replace('\\', "/");
            if !path_in_scope(&path_string, path_prefixes) {
                continue;
            }
            let Some(inode) = meta.inodes.iter().find(|i| i.number == info.inode_number) else {
                continue;
            };
            match &inode.content_handle {
                ContentHandle::Directory(_) => {
                    omissions.directories = omissions.directories.saturating_add(1);
                }
                ContentHandle::Symlink(_) => {
                    omissions.symlinks = omissions.symlinks.saturating_add(1);
                }
                ContentHandle::Device(_) | ContentHandle::Pipe(_) => {
                    omissions.special_files = omissions.special_files.saturating_add(1);
                }
                ContentHandle::InlineData(_)
                | ContentHandle::SharedInline(_)
                | ContentHandle::SliceMap(_) => {
                    if info.size == 0 {
                        omissions.zero_byte_files = omissions.zero_byte_files.saturating_add(1);
                    }
                }
            }
        }
    }
    Ok(omissions)
}

fn omission_warnings(omissions: &MergeOmissions) -> Vec<String> {
    let total = omissions
        .zero_byte_files
        .saturating_add(omissions.symlinks)
        .saturating_add(omissions.directories)
        .saturating_add(omissions.special_files);
    if total == 0 {
        return Vec::new();
    }
    vec![format!(
        "merge materializes regular content files only; selected snapshots also contain {} directory entries, {} zero-byte file(s), {} symlink(s) and {} special entry(ies) not represented in the staging tree — use `limnium restore <seq>` for a full-tree restore",
        omissions.directories,
        omissions.zero_byte_files,
        omissions.symlinks,
        omissions.special_files,
    )]
}

fn rewrite_fidelity_loss_path(path: &str, source_path: &str, target_path: &str) -> String {
    if path.is_empty() || path == source_path {
        return target_path.to_string();
    }
    if let Some(rest) = path
        .strip_prefix(source_path)
        .and_then(|rest| rest.strip_prefix('/'))
    {
        return format!("{target_path}/{rest}");
    }
    format!("{target_path}:{path}")
}

fn merge_fidelity_report(
    total: &mut Option<FidelityReport>,
    incoming: Option<FidelityReport>,
    source_path: &str,
    target_path: &str,
) {
    let Some(incoming) = incoming else {
        return;
    };
    let mut rewritten: Vec<FidelityLossEntry> = incoming
        .losses
        .into_iter()
        .map(|mut loss| {
            loss.path = rewrite_fidelity_loss_path(&loss.path, source_path, target_path);
            loss
        })
        .collect();
    match total {
        None => {
            let mut report = FidelityReport {
                target: incoming.target,
                entries: incoming.entries,
                lossless_entries: incoming.lossless_entries,
                preserved: incoming.preserved,
                unsupported: incoming.unsupported,
                losses: rewritten,
                lossless: false,
            };
            report.lossless = report.losses.is_empty();
            *total = Some(report);
        }
        Some(report) => {
            report.entries = report.entries.saturating_add(incoming.entries);
            report.lossless_entries = report
                .lossless_entries
                .saturating_add(incoming.lossless_entries);
            for (field, count) in incoming.preserved {
                *report.preserved.entry(field).or_insert(0) += count;
            }
            for (field, count) in incoming.unsupported {
                *report.unsupported.entry(field).or_insert(0) += count;
            }
            report.losses.append(&mut rewritten);
            report
                .losses
                .sort_by(|a, b| (&a.path, &a.attribute).cmp(&(&b.path, &b.attribute)));
            report.lossless = report.losses.is_empty();
        }
    }
}

fn remove_staging(staging: &Path) -> Result<()> {
    match std::fs::symlink_metadata(staging) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(staging)?,
        Ok(_) => std::fs::remove_file(staging)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Refuse to write through symlinked directories inside the merge
/// destination. Missing trailing directories are created fresh.
fn ensure_safe_target_parent(dest: &Path, target_rel: &str) -> Result<()> {
    let relative = Path::new(target_rel);
    let Some(parent) = relative.parent() else {
        return Ok(());
    };
    let mut current = dest.to_path_buf();
    for component in parent.components() {
        let Component::Normal(segment) = component else {
            continue;
        };
        current.push(segment);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(VaultError::InvalidInput(format!(
                        "refusing to write through symlink inside merge destination: {}",
                        current.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(VaultError::InvalidInput(format!(
                        "merge target parent is not a directory: {}",
                        current.display()
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn materialize_items(
    vault: &mut Vault,
    items: &[PlannedItem],
    dest: &Path,
) -> Result<(Vec<MaterializedEntry>, Option<FidelityReport>)> {
    std::fs::create_dir_all(dest)?;
    let mut used_paths: BTreeMap<String, String> = BTreeMap::new();
    reserve_target_path(MERGE_REPORT_FILE, &mut used_paths);
    reserve_target_path(MERGE_STAGING_DIR, &mut used_paths);
    let staging = dest.join(MERGE_STAGING_DIR);
    let mut audit = Vec::with_capacity(items.len());
    let mut metadata_fidelity: Option<FidelityReport> = None;

    for item in items {
        let normalized = validate_target_path(&item.target_path)?;
        let target = resolve_target_path(&normalized, item.member.seq, &mut used_paths);
        ensure_safe_target_parent(dest, &target)?;
        let dst_file = dest.join(Path::new(&target));

        remove_staging(&staging)?;
        let restore_report = vault.restore_with(
            item.member.seq,
            Some(&item.member.path),
            &staging,
            &RestoreOptions {
                overwrite: true,
                fidelity: FidelityMode::Report,
            },
        )?;
        merge_fidelity_report(
            &mut metadata_fidelity,
            restore_report.fidelity,
            &item.member.path,
            &target,
        );
        let fname = Path::new(&item.member.path)
            .file_name()
            .ok_or_else(|| VaultError::Corrupt(format!("empty path: {}", item.member.path)))?;
        let src_file = staging.join(fname);
        if let Some(parent) = dst_file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::symlink_metadata(&dst_file) {
            Ok(meta) if meta.is_dir() => {
                return Err(VaultError::InvalidInput(format!(
                    "merge target is a directory: {}",
                    dst_file.display()
                )));
            }
            Ok(_) => std::fs::remove_file(&dst_file)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        std::fs::rename(&src_file, &dst_file)?;
        audit.push(MaterializedEntry {
            seq: item.member.seq,
            source_path: item.member.path.clone(),
            target_path: target,
            size: item.member.size,
            recovered: item.member.recovered,
            provenance: item.provenance,
            relation: item.relation,
        });
    }
    remove_staging(&staging)?;
    Ok((audit, metadata_fidelity))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_paths_reject_traversal_and_preserve_dotted_dirs() {
        assert_eq!(
            validate_target_path("Documents/a.b/report.pdf").expect("safe"),
            "Documents/a.b/report.pdf"
        );
        assert_eq!(
            validate_target_path("./Documents//report.pdf").expect("normalized"),
            "Documents/report.pdf"
        );
        assert!(validate_target_path("../escape").is_err());
        assert!(validate_target_path("/absolute").is_err());
        assert!(validate_target_path("").is_err());
        assert_eq!(
            disambiguate_path("Documents/a.b/report.tar.gz", 2, 1),
            "Documents/a.b/report.tar__s2.gz"
        );
        assert_eq!(
            disambiguate_path("Documents/a.b/report.tar.gz", 2, 2),
            "Documents/a.b/report.tar__s2-2.gz"
        );
        assert_eq!(disambiguate_path(".bashrc", 3, 1), ".bashrc__s3");
    }

    fn drops(n: usize) -> Vec<DropId> {
        (0..n)
            .map(|idx| {
                let mut bytes = [0u8; 32];
                bytes[0] = idx as u8;
                DropId::from_bytes(bytes)
            })
            .collect()
    }

    #[test]
    fn fragment_relations_cover_prefix_suffix_slice_and_variant() {
        let base = drops(20);
        // Prefix fragment with an unmatched trailing boundary chunk.
        let mut prefix = base[..8].to_vec();
        prefix.push(DropId::from_bytes([0xAA; 32]));
        assert_eq!(
            fragment_relation(&prefix, &base, 0.80),
            SimilarityRelation::PrefixFragment
        );
        // Suffix fragment with an unmatched leading boundary chunk.
        let mut suffix = vec![DropId::from_bytes([0xBB; 32])];
        suffix.extend_from_slice(&base[12..]);
        assert_eq!(
            fragment_relation(&suffix, &base, 0.80),
            SimilarityRelation::SuffixFragment
        );
        // Middle slice with unmatched boundary chunks on both ends.
        let mut slice = vec![DropId::from_bytes([0xCC; 32])];
        slice.extend_from_slice(&base[5..15]);
        slice.push(DropId::from_bytes([0xDD; 32]));
        assert_eq!(
            fragment_relation(&slice, &base, 0.80),
            SimilarityRelation::SliceFragment
        );
        // Edited variant: shared chunks are interrupted by an edit.
        let mut variant = base[..5].to_vec();
        variant.push(DropId::from_bytes([0xEE; 32]));
        variant.extend_from_slice(&base[6..10]);
        assert_eq!(
            fragment_relation(&variant, &base, 0.80),
            SimilarityRelation::Variant
        );
        // Reordered chunks are not an ordered fragment.
        let mut reordered = base[..8].to_vec();
        reordered.reverse();
        assert_eq!(
            fragment_relation(&reordered, &base, 0.80),
            SimilarityRelation::Variant
        );
    }

    #[test]
    fn target_collisions_disambiguate_per_sequence() {
        let mut used = BTreeMap::new();
        assert_eq!(resolve_target_path("a.bin", 2, &mut used), "a.bin");
        assert_eq!(resolve_target_path("a.bin", 2, &mut used), "a__s2.bin");
        assert_eq!(resolve_target_path("a.bin", 2, &mut used), "a__s2-2.bin");
        assert_eq!(resolve_target_path("a.bin", 3, &mut used), "a__s3.bin");
    }

    #[test]
    fn fidelity_loss_paths_rewrite_to_final_target_paths() {
        assert_eq!(
            rewrite_fidelity_loss_path(
                "docs/report.pdf",
                "docs/report.pdf",
                "Documents/report__s2.pdf"
            ),
            "Documents/report__s2.pdf"
        );
        assert_eq!(
            rewrite_fidelity_loss_path(
                "Users/me/Documents/report.pdf",
                "Users/me/Documents/report.pdf",
                "_unmatched/f123.pdf"
            ),
            "_unmatched/f123.pdf"
        );
        assert_eq!(
            rewrite_fidelity_loss_path("Users/me/Documents", "Users/me/Documents", "_unmatched/x"),
            "_unmatched/x"
        );
        assert_eq!(rewrite_fidelity_loss_path("", "a.txt", "b.txt"), "b.txt");
        assert_eq!(
            rewrite_fidelity_loss_path("other", "a.txt", "b.txt"),
            "b.txt:other"
        );
    }

    #[test]
    fn target_collisions_fold_case_and_unicode_normalization() {
        let mut used = BTreeMap::new();
        assert_eq!(
            resolve_target_path("Docs/Report.pdf", 1, &mut used),
            "Docs/Report.pdf"
        );
        assert_eq!(
            resolve_target_path("docs/report.PDF", 2, &mut used),
            "docs/report__s2.PDF"
        );
        let nfc = "Docs/Caf\u{e9}.txt";
        let nfd = "Docs/Cafe\u{301}.txt";
        assert_eq!(resolve_target_path(nfc, 1, &mut used), nfc);
        let disambiguated = resolve_target_path(nfd, 3, &mut used);
        assert_ne!(disambiguated, nfd);
        assert_ne!(collision_key(&disambiguated), collision_key(nfc));
    }
}
