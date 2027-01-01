//! Consolidation analysis (#28): exact-duplicate grouping and
//! drop-overlap near-duplicate clustering across tagged snapshots.
//!
//! Pure vault read — parses manifests only, never reads slabs, never
//! mutates the vault.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use limnifs_core::inode::ContentHandle;
use limnifs_core::query::{drop_overlap, file_drops, path_map};
use limnifs_format::DropId;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::vault::{parse_manifest_at, Vault};

/// One file occurrence inside a snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMember {
    pub seq: u64,
    pub tag: String,
    pub path: String,
    pub size: u64,
    pub mtime_ns: u64,
    pub drops: usize,
}

/// Files with identical content across one or more snapshots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactGroup {
    pub size: u64,
    pub members: Vec<FileMember>,
}

/// Files that share content-defined chunks (`min_jaccard <= jaccard < 1.0`)
/// without being byte-identical.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NearCluster {
    pub min_jaccard: f64,
    pub max_jaccard: f64,
    pub shared_drops: usize,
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
}

/// Analyze exact duplicates and near-duplicate clusters across the given
/// snapshots (or all snapshots in the vault when `seqs` is empty).
pub fn analyze(vault: &Vault, seqs: &[u64], min_jaccard: f64) -> Result<AnalyzeReport> {
    let selected: Vec<_> = if seqs.is_empty() {
        vault.snapshots().to_vec()
    } else {
        let want: BTreeSet<u64> = seqs.iter().copied().collect();
        vault
            .snapshots()
            .iter()
            .filter(|e| want.contains(&e.seq))
            .cloned()
            .collect()
    };

    let mut scanned = Vec::new();
    for entry in &selected {
        let bytes = vault.manifest_bytes(entry.seq)?;
        let (meta, root_inode) = parse_manifest_at(&bytes, vault.dir())?;
        let pmap = path_map(&meta, root_inode)?;
        for (path, info) in pmap {
            if info.size == 0 {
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
            scanned.push(ScannedFile {
                member: FileMember {
                    seq: entry.seq,
                    tag: entry.tag.clone(),
                    path: path.to_string_lossy().replace('\\', "/"),
                    size: info.size,
                    mtime_ns: inode.mtime_ns,
                    drops: drops.len(),
                },
                drops,
                key,
            });
        }
    }

    let files_scanned = scanned.len();
    let (exact_groups, reclaimable_exact_bytes, reps) = group_exact(scanned);
    let near_clusters = cluster_near(&reps, min_jaccard);

    Ok(AnalyzeReport {
        snapshots_scanned: selected.len(),
        files_scanned,
        exact_groups,
        near_clusters,
        reclaimable_exact_bytes,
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

fn cluster_near(reps: &[ExactRep], min_jaccard: f64) -> Vec<NearCluster> {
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
    let mut edges: Vec<(usize, usize, f64, usize)> = Vec::new();
    for (a, b) in pairs {
        let (shared, jaccard) = drop_overlap(&reps[a].drops, &reps[b].drops);
        if shared > 0 && jaccard >= min_jaccard {
            union(&mut parent, a, b);
            edges.push((a, b, jaccard, shared));
        }
    }

    // Group reps and edges by connected component root.
    let mut comp_reps: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..reps.len() {
        let root = find(&mut parent, idx);
        comp_reps.entry(root).or_default().push(idx);
    }

    let mut comp_stats: BTreeMap<usize, (f64, f64, usize)> = BTreeMap::new();
    for (a, _b, jaccard, shared) in edges {
        let root = find(&mut parent, a);
        comp_stats
            .entry(root)
            .and_modify(|(min_j, max_j, max_s)| {
                if jaccard < *min_j {
                    *min_j = jaccard;
                }
                if jaccard > *max_j {
                    *max_j = jaccard;
                }
                if shared > *max_s {
                    *max_s = shared;
                }
            })
            .or_insert((jaccard, jaccard, shared));
    }

    let mut clusters = Vec::new();
    for (root, indices) in comp_reps {
        if indices.len() < 2 {
            continue;
        }
        let Some(&(min_jaccard, max_jaccard, shared_drops)) = comp_stats.get(&root) else {
            continue;
        };
        let mut members: Vec<FileMember> = indices
            .into_iter()
            .flat_map(|i| reps[i].members.iter().cloned())
            .collect();
        members.sort_by(|a, b| (a.seq, &a.path).cmp(&(b.seq, &b.path)));
        clusters.push(NearCluster {
            min_jaccard,
            max_jaccard,
            shared_drops,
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
    /// Near-duplicate match against an oracle snapshot (drop overlap).
    Inferred,
    /// No oracle match — recovery filename/mtime kept and marked untrusted.
    Untrusted,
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
}

fn scan_snapshot(vault: &Vault, seq: u64) -> Result<Vec<ScannedFile>> {
    let entry = vault
        .snapshots()
        .iter()
        .find(|e| e.seq == seq)
        .ok_or(crate::error::VaultError::SnapshotNotFound(seq))?;
    let bytes = vault.manifest_bytes(seq)?;
    let (meta, root_inode) = parse_manifest_at(&bytes, vault.dir())?;
    let pmap = path_map(&meta, root_inode)?;
    let mut out = Vec::new();
    for (path, info) in pmap {
        if info.size == 0 {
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
        out.push(ScannedFile {
            member: FileMember {
                seq: entry.seq,
                tag: entry.tag.clone(),
                path: path.to_string_lossy().replace('\\', "/"),
                size: info.size,
                mtime_ns: inode.mtime_ns,
                drops: drops.len(),
            },
            drops,
            key,
        });
    }
    Ok(out)
}

/// Reconstruct original paths and provenance-labeled timelines for a
/// recovered snapshot using one or more oracle snapshots (priority order).
pub fn reconstruct(
    vault: &Vault,
    recovered_seq: u64,
    oracle_seqs: &[u64],
    min_jaccard: f64,
) -> Result<ReconstructPlan> {
    let recovered = scan_snapshot(vault, recovered_seq)?;
    let mut oracles: Vec<ScannedFile> = Vec::new();
    for &seq in oracle_seqs {
        oracles.extend(scan_snapshot(vault, seq)?);
    }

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
        if let Some(&o_idx) = exact_index.get(&item.key) {
            let oracle = &oracles[o_idx].member;
            matched_exact += 1;
            entries.push(ReconstructEntry {
                recovered_path: item.member.path,
                target_path: oracle.path.clone(),
                size: item.member.size,
                provenance: Provenance::Known,
                oracle_seq: Some(oracle.seq),
                oracle_tag: Some(oracle.tag.clone()),
                timeline_ms: Some(oracle.mtime_ns / 1_000_000),
                jaccard: Some(1.0),
            });
            continue;
        }

        // Near-dup fallback via drop overlap.
        let mut candidates = BTreeSet::new();
        for d in &item.drops {
            if let Some(list) = drop_index.get(d.as_bytes()) {
                candidates.extend(list.iter().copied());
            }
        }
        let mut best: Option<(usize, f64)> = None;
        for o_idx in candidates {
            let (shared, jaccard) = drop_overlap(&item.drops, &oracles[o_idx].drops);
            if shared > 0 && jaccard >= min_jaccard {
                match best {
                    Some((_, b)) if b >= jaccard => {}
                    _ => best = Some((o_idx, jaccard)),
                }
            }
        }

        if let Some((o_idx, jaccard)) = best {
            let oracle = &oracles[o_idx].member;
            matched_near += 1;
            entries.push(ReconstructEntry {
                recovered_path: item.member.path,
                target_path: oracle.path.clone(),
                size: item.member.size,
                provenance: Provenance::Inferred,
                oracle_seq: Some(oracle.seq),
                oracle_tag: Some(oracle.tag.clone()),
                timeline_ms: Some(oracle.mtime_ns / 1_000_000),
                jaccard: Some(jaccard),
            });
        } else {
            unmatched += 1;
            entries.push(ReconstructEntry {
                recovered_path: item.member.path.clone(),
                target_path: format!("_unmatched/{}", item.member.path),
                size: item.member.size,
                provenance: Provenance::Untrusted,
                oracle_seq: None,
                oracle_tag: None,
                timeline_ms: None,
                jaccard: None,
            });
        }
    }

    entries.sort_by(|a, b| a.target_path.cmp(&b.target_path));
    Ok(ReconstructPlan {
        recovered_seq,
        oracle_seqs: oracle_seqs.to_vec(),
        matched_exact,
        matched_near,
        unmatched,
        entries,
    })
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterDecision {
    pub kind: String,
    pub winners: Vec<FileMember>,
    pub losers: Vec<FileMember>,
}

/// Full decision report produced by `merge` (written to
/// `<dest>/.limnium-merge-report.json` as well as returned).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeReport {
    pub policy: MergePolicy,
    pub dest: String,
    pub materialized_files: usize,
    pub decisions: Vec<ClusterDecision>,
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
    let report = analyze(vault, seqs, min_jaccard)?;
    let selected_seqs: Vec<u64> = if seqs.is_empty() {
        vault.snapshots().iter().map(|e| e.seq).collect()
    } else {
        seqs.to_vec()
    };

    let (mut to_materialize, decisions, covered) = decide_clusters(&report, policy);
    for seq in selected_seqs {
        for item in scan_snapshot(vault, seq)? {
            if !covered.contains(&(item.member.seq, item.member.path.clone())) {
                to_materialize.push(item.member);
            }
        }
    }

    materialize_winners(vault, &to_materialize, dest)?;

    let merge_report = MergeReport {
        policy,
        dest: dest.display().to_string(),
        materialized_files: to_materialize.len(),
        decisions,
    };
    let report_path = dest.join(".limnium-merge-report.json");
    std::fs::write(&report_path, serde_json::to_string_pretty(&merge_report)?)?;
    Ok(merge_report)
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
        sorted.sort_by(|a, b| {
            b.mtime_ns
                .cmp(&a.mtime_ns)
                .then_with(|| a.seq.cmp(&b.seq))
                .then_with(|| a.path.cmp(&b.path))
        });
        for m in &sorted {
            covered.insert((m.seq, m.path.clone()));
        }
        let winner = sorted.remove(0);
        winners.push(winner.clone());
        decisions.push(ClusterDecision {
            kind: "exact".to_string(),
            winners: vec![winner],
            losers: sorted,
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
                members.sort_by(|a, b| {
                    b.mtime_ns
                        .cmp(&a.mtime_ns)
                        .then_with(|| b.size.cmp(&a.size))
                        .then_with(|| a.seq.cmp(&b.seq))
                });
                let winner = members.remove(0);
                winners.push(winner.clone());
                decisions.push(ClusterDecision {
                    kind: "near".to_string(),
                    winners: vec![winner],
                    losers: members,
                });
            }
            MergePolicy::LargestWins => {
                members.sort_by(|a, b| {
                    b.size
                        .cmp(&a.size)
                        .then_with(|| b.mtime_ns.cmp(&a.mtime_ns))
                        .then_with(|| a.seq.cmp(&b.seq))
                });
                let winner = members.remove(0);
                winners.push(winner.clone());
                decisions.push(ClusterDecision {
                    kind: "near".to_string(),
                    winners: vec![winner],
                    losers: members,
                });
            }
            MergePolicy::KeepAll => {
                winners.extend(members.clone());
                decisions.push(ClusterDecision {
                    kind: "near".to_string(),
                    winners: members,
                    losers: Vec::new(),
                });
            }
        }
    }

    (winners, decisions, covered)
}

fn materialize_winners(vault: &mut Vault, winners: &[FileMember], dest: &Path) -> Result<()> {
    std::fs::create_dir_all(dest)?;
    let mut used_paths: BTreeSet<String> = BTreeSet::new();
    let staging = dest.join(".limnium-staging-tmp");
    for m in winners {
        let target = if used_paths.insert(m.path.clone()) {
            m.path.clone()
        } else {
            let disambig = disambiguate_path(&m.path, m.seq);
            used_paths.insert(disambig.clone());
            disambig
        };
        let _ = std::fs::remove_dir_all(&staging);
        vault.restore(m.seq, Some(&m.path), &staging, true)?;
        let fname = Path::new(&m.path)
            .file_name()
            .ok_or_else(|| crate::error::VaultError::Corrupt(format!("empty path: {}", m.path)))?;
        let src_file = staging.join(fname);
        let dst_file = dest.join(&target);
        if let Some(parent) = dst_file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::rename(&src_file, &dst_file)?;
    }
    let _ = std::fs::remove_dir_all(&staging);
    Ok(())
}

fn disambiguate_path(path: &str, seq: u64) -> String {
    match path.rsplit_once('.') {
        Some((stem, ext)) => format!("{stem}__s{seq}.{ext}"),
        None => format!("{path}__s{seq}"),
    }
}
