//! Consolidation analysis (#28): exact-duplicate grouping and
//! drop-overlap near-duplicate clustering across tagged snapshots.
//!
//! Pure vault read — parses manifests only, never reads slabs, never
//! mutates the vault.

use std::collections::{BTreeMap, BTreeSet};

use limnifs_core::inode::ContentHandle;
use limnifs_core::query::{drop_overlap, file_drops, path_map};
use limnifs_format::DropId;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::vault::{parse_manifest, Vault};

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
        let (meta, root_inode) = parse_manifest(&bytes)?;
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
