//! View-model types and the client seam.
//!
//! IPC-first law: the GUI never implements vault logic. Every screen
//! consumes a [`VaultClient`]. [`MockClient`] serves deterministic
//! fixture data until the daemon IPC client (#25) lands — same trait,
//! no screen redesign expected.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Overview,
    Timeline,
    Explorer,
    Restore,
    Review,
    Costs,
    Settings,
}

impl Screen {
    pub fn label(self) -> &'static str {
        match self {
            Screen::Overview => "Overview",
            Screen::Timeline => "Timeline",
            Screen::Explorer => "Explore",
            Screen::Restore => "Restore",
            Screen::Review => "Review",
            Screen::Costs => "Costs",
            Screen::Settings => "Settings",
        }
    }

    pub const ALL: [Screen; 7] = [
        Screen::Overview,
        Screen::Timeline,
        Screen::Explorer,
        Screen::Restore,
        Screen::Review,
        Screen::Costs,
        Screen::Settings,
    ];
}

use std::path::Path;

pub use limnium_core::{FileNode as TreeNode, FileVersion as VersionPoint, NodeKind};

pub type Bytes = u64;

pub fn dir(label: &str, size_mb: u64, carried: bool, children: Vec<TreeNode>) -> TreeNode {
    TreeNode {
        label: label.into(),
        size: size_mb * 1_000_000,
        kind: NodeKind::Dir,
        carried_ratio: if carried { 1.0 } else { 0.0 },
        children,
    }
}

pub fn file(label: &str, size: Bytes, carried: bool) -> TreeNode {
    TreeNode {
        label: label.into(),
        size,
        kind: NodeKind::File,
        carried_ratio: if carried { 1.0 } else { 0.0 },
        children: Vec::new(),
    }
}

pub use limnium_core::SnapshotEntry as SnapshotInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Good,
    Warn,
    Bad,
}

#[derive(Debug, Clone)]
pub struct VaultStatus {
    pub name: String,
    pub protected: bool,
    pub rpo_secs: u64,
    pub last_snapshot_secs_ago: u64,
    pub next_snapshot_secs: u64,
    pub logical_bytes: Bytes,
    pub stored_bytes: Bytes,
    pub scrub_coverage: f64,
    pub audit_hours_ago: u64,
    pub redundancy_ok: bool,
    /// A snapshot is running right now (daemon `in_progress`, #25).
    pub backup_in_progress: bool,
    /// Live progress of the in-flight snapshot (`in_progress.progress`, #57).
    pub backup_progress: Option<limnium_core::SnapshotProgress>,
}

impl VaultStatus {
    /// Status-chip sentence while a snapshot runs (#57): the live
    /// `Backing up · 4,213 / 18,002 files` form when progress is known.
    pub fn backup_sentence(&self) -> String {
        match self.backup_progress {
            Some(progress) if progress.files_total > 0 => format!(
                "Backing up · {} / {} files",
                crate::geometry::fmt_count(progress.files_done),
                crate::geometry::fmt_count(progress.files_total)
            ),
            _ => "Backing up now · snapshot running".to_string(),
        }
    }
    pub fn health(&self) -> Health {
        if self.last_snapshot_secs_ago > self.rpo_secs * 24 {
            Health::Bad
        } else if self.last_snapshot_secs_ago > self.rpo_secs * 2 {
            Health::Warn
        } else {
            Health::Good
        }
    }
}

/// One revision of a file for the timeline's per-file mode.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    Known,
    Inferred,
    Untrusted,
}

impl Provenance {
    pub fn label(self) -> &'static str {
        match self {
            Provenance::Known => "known",
            Provenance::Inferred => "inferred",
            Provenance::Untrusted => "untrusted",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Variant {
    pub source: String,
    pub path: String,
    pub size: Bytes,
    pub modified: String,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    NewestWins,
    LargestWins,
    KeepAll,
    DecideLater,
}

impl Policy {
    pub fn label(self) -> &'static str {
        match self {
            Policy::NewestWins => "newest-wins",
            Policy::LargestWins => "largest-wins",
            Policy::KeepAll => "keep-all",
            Policy::DecideLater => "decide later",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Evidence {
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ReviewCluster {
    pub id: u64,
    pub variants: Vec<Variant>,
    pub shared_chunk_ratio: f64,
    pub suggested: Policy,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone)]
pub struct ReviewSummary {
    /// Exact duplicates — auto-resolved under the Trust law.
    pub exact_groups: u64,
    pub exact_bytes: Bytes,
    /// Similars — need human review.
    pub similar_clusters: u64,
    pub similar_bytes: Bytes,
    pub unique_bytes: Bytes,
    pub recovered_files_with_path: u64,
}

#[derive(Debug, Clone)]
pub struct SpendRow {
    pub provider: String,
    pub tier: String,
    pub bytes: Bytes,
    pub month_cost_usd: f64,
}

#[derive(Debug, Clone)]
pub struct Costs {
    pub month_to_date_usd: f64,
    pub projected_month_usd: f64,
    pub rows: Vec<SpendRow>,
    pub audit_coverage: f64,
    pub last_audit_hours_ago: u64,
    /// Whether an audit has actually been recorded (`false` = show
    /// "no audit yet" instead of a fabricated coverage figure).
    pub has_audit: bool,
    /// Configured cold-tier restore price ($/TB, retrieval + egress)
    /// for the restore cost preview.
    pub cold_restore_per_tb_usd: f64,
    /// Cold-tier restore-time description from the price table.
    pub cold_restore_time: String,
}

#[derive(Debug, Clone)]
pub struct RestoreRow {
    pub name: String,
    pub kind: NodeKind,
    pub size: Bytes,
    pub versions: u64,
    pub last_change: String,
    pub cold_bytes: Bytes,
}

#[derive(Debug, Clone)]
pub struct RestoreListing {
    pub snapshot_id: u64,
    pub rows: Vec<RestoreRow>,
}

/// The seam the daemon IPC client (#25) will implement.
pub trait VaultClient {
    fn status(&self) -> VaultStatus;
    fn snapshots(&self) -> Vec<SnapshotInfo>;
    fn file_versions(&self, path: &str) -> Vec<VersionPoint>;
    fn snapshot_tree(&self) -> TreeNode;
    fn review_summary(&self) -> ReviewSummary;
    fn review_clusters(&self) -> Vec<ReviewCluster>;
    fn costs(&self) -> Costs;
    fn restore_listing(&self, snapshot_id: u64) -> RestoreListing;
    /// Trigger a restore through the daemon; `None` when this client
    /// cannot restore (mock-only backends).
    fn restore(&self, seq: u64, path: Option<&str>, to: &Path, overwrite: bool) -> Option<String> {
        let _ = (seq, path, to, overwrite);
        None
    }
    /// Apply Review decisions: merge into `to` under `policy` with a
    /// decision report; `None` when this client cannot apply.
    fn apply_merge(&self, policy: Policy, to: &Path) -> Option<String> {
        let _ = (policy, to);
        None
    }
    /// Cancel the daemon's in-flight snapshot (#57); `None` when this
    /// client cannot cancel (mock-only backends).
    fn cancel_backup(&self) -> Option<String> {
        None
    }
    /// True when this client serves sample data (daemon unreachable).
    fn offline(&self) -> bool {
        false
    }
}

/// Deterministic fixtures; every number is stable across runs so UI
/// work and tests are reproducible. Replaced wholesale by the IPC
/// client — the trait is the contract.
pub struct MockClient;

impl VaultClient for MockClient {
    fn status(&self) -> VaultStatus {
        VaultStatus {
            name: "Macintosh lake".into(),
            protected: true,
            rpo_secs: 300,
            last_snapshot_secs_ago: 240,
            next_snapshot_secs: 60,
            logical_bytes: 5_200_000_000_000,
            stored_bytes: 1_800_000_000_000,
            scrub_coverage: 1.0,
            audit_hours_ago: 6,
            redundancy_ok: true,
            backup_in_progress: false,
            backup_progress: None,
        }
    }

    fn snapshots(&self) -> Vec<SnapshotInfo> {
        // Hourly-ish cadence over three days, plausible deltas.
        let base: u64 = 1_765_500_000_000; // fixed epoch ms for determinism
        let hour = 3_600_000u64;
        [
            (0u64, 12u64, 812u64, 41u64),
            (3, 96, 9, 9),
            (7, 1_402, 88, 88),
            (11, 22, 4, 4),
            (15, 210, 12, 12),
            (20, 3_901, 190, 190),
            (26, 41, 6, 6),
            (31, 733, 25, 25),
            (38, 88, 8, 8),
            (44, 11_203, 640, 640),
            (52, 30, 5, 5),
            (58, 244, 14, 14),
        ]
        .iter()
        .map(|(h, drops, files, dur)| SnapshotInfo {
            seq: 1 + *h,
            root: format!("mock{h:04}"),
            created_ms: base - h * hour,
            tag: "sample".to_string(),
            source: "~/Documents".to_string(),
            manifest: format!("{:08}-mock{h:04}.lim", 1 + h),
            new_slabs: drops / 8,
            new_drops: *drops,
            logical_bytes: 5_200_000_000_000 - h * 300_000_000,
            regular_files: *files,
            duration_ms: *dur * 1_000,
            signature: None,
        })
        .collect()
    }

    fn file_versions(&self, path: &str) -> Vec<VersionPoint> {
        let base: u64 = 1_765_500_000_000;
        let hour = 3_600_000u64;
        let _ = path;
        [
            (4_100_000_000u64, 0i64),
            (4_200_000_000, 100_000_000),
            (4_200_000_000, 0),
            (4_650_000_000, 450_000_000),
            (4_650_000_000, 0),
            (5_100_000_000, 450_000_000),
            (6_050_000_000, 950_000_000),
            (6_060_000_000, 10_000_000),
        ]
        .iter()
        .enumerate()
        .map(|(i, (size, delta))| VersionPoint {
            seq: 1 + i as u64,
            at_ms: base - (8 - i as u64) * hour * 6,
            size: *size,
            delta_bytes: *delta,
        })
        .collect()
    }

    fn snapshot_tree(&self) -> TreeNode {
        dir(
            "Macintosh HD",
            642_200,
            false,
            vec![
                dir(
                    "Documents",
                    412_000,
                    false,
                    vec![
                        dir(
                            "Work",
                            389_000,
                            false,
                            vec![
                                file("thesis.ch", 4_200_000_000, false),
                                file("spec.lim", 920_000_000, false),
                                file("review-notes.md", 12_000_000, true),
                            ],
                        ),
                        dir(
                            "Tax",
                            21_000,
                            true,
                            vec![
                                file("2022.pdf", 1_100_000, true),
                                file("2023.pdf", 1_400_000, true),
                            ],
                        ),
                        file("budget.numbers", 2_000_000, false),
                    ],
                ),
                dir(
                    "Photos",
                    188_000,
                    true,
                    vec![
                        file("img_0001.jpg", 3_400_000, true),
                        file("img_0002.jpg", 3_100_000, false),
                        dir(
                            "2026-03 Reykjavik",
                            184_000,
                            true,
                            vec![
                                file("dsc_0101.jpg", 5_200_000, true),
                                file("dsc_0102.jpg", 4_900_000, true),
                            ],
                        ),
                    ],
                ),
                dir(
                    "Music",
                    42_000,
                    true,
                    vec![file("space_oddity.flac", 41_000_000, true)],
                ),
            ],
        )
    }

    fn review_summary(&self) -> ReviewSummary {
        ReviewSummary {
            exact_groups: 412,
            exact_bytes: 18_400_000_000,
            similar_clusters: 38,
            similar_bytes: 6_100_000_000,
            unique_bytes: 912_000_000_000,
            recovered_files_with_path: 1_204,
        }
    }

    fn review_clusters(&self) -> Vec<ReviewCluster> {
        let tax = ReviewCluster {
            id: 1,
            variants: vec![
                var(
                    "macA",
                    "Documents/Tax/2022.pdf",
                    1_104_004,
                    "2022-11-04 09:12",
                    Provenance::Known,
                ),
                var(
                    "macB-recovered",
                    "recovered/f012345.pdf",
                    1_104_004,
                    "2023-01-07 (untrusted)",
                    Provenance::Untrusted,
                ),
            ],
            shared_chunk_ratio: 0.98,
            suggested: Policy::NewestWins,
            evidence: vec![
                ev("chunks", "98% shared"),
                ev("date", "embedded 2022-11-04 vs 2023-01-07 (untrusted)"),
                ev("path", "matched via tm-macA oracle"),
            ],
        };
        let budget = ReviewCluster {
            id: 2,
            variants: vec![
                var(
                    "macA",
                    "Documents/budget.numbers",
                    2_010_000,
                    "2026-12-01 18:40",
                    Provenance::Known,
                ),
                var(
                    "icloud-now",
                    "budget (1).numbers",
                    1_998_000,
                    "2026-12-01 18:44",
                    Provenance::Known,
                ),
                var(
                    "macB-recovered",
                    "recovered/f092112.numbers",
                    1_845_000,
                    "2025-06-02 (inferred)",
                    Provenance::Inferred,
                ),
            ],
            shared_chunk_ratio: 0.87,
            suggested: Policy::LargestWins,
            evidence: vec![
                ev("chunks", "87% shared"),
                ev("delta", "Δ 165 KB largest vs smallest"),
            ],
        };
        let flac = ReviewCluster {
            id: 3,
            variants: vec![
                var(
                    "tm-macA",
                    "2026-11-28-1304/Music/space_oddity.flac",
                    41_200_000,
                    "2026-11-28",
                    Provenance::Known,
                ),
                var(
                    "macB-recovered",
                    "recovered/f000914.flac",
                    39_900_000,
                    "2026-02-14 (untrusted)",
                    Provenance::Untrusted,
                ),
            ],
            shared_chunk_ratio: 0.93,
            suggested: Policy::KeepAll,
            evidence: vec![
                ev("chunks", "93% shared"),
                ev("tag", "ID3 tag differs (year 1972 vs 1972 remaster)"),
            ],
        };
        vec![tax, budget, flac]
    }

    fn costs(&self) -> Costs {
        Costs {
            month_to_date_usd: 4.12,
            projected_month_usd: 5.30,
            audit_coverage: 0.94,
            last_audit_hours_ago: 6,
            has_audit: true,
            cold_restore_per_tb_usd: 112.0,
            cold_restore_time: "12-48 h".into(),
            rows: vec![
                SpendRow {
                    provider: "Backblaze B2".into(),
                    tier: "hot".into(),
                    bytes: 640_000_000_000,
                    month_cost_usd: 2.10,
                },
                SpendRow {
                    provider: "AWS S3 Glacier Deep".into(),
                    tier: "archive".into(),
                    bytes: 1_160_000_000_000,
                    month_cost_usd: 1.45,
                },
                SpendRow {
                    provider: "Cloudflare R2".into(),
                    tier: "warm".into(),
                    bytes: 96_000_000_000,
                    month_cost_usd: 0.57,
                },
            ],
        }
    }

    fn restore_listing(&self, snapshot_id: u64) -> RestoreListing {
        let _ = snapshot_id;
        RestoreListing {
            snapshot_id,
            rows: vec![
                RestoreRow {
                    name: "Documents".into(),
                    kind: NodeKind::Dir,
                    size: 412_000_000_000,
                    versions: 312,
                    last_change: "2 m ago".into(),
                    cold_bytes: 12_000_000_000,
                },
                RestoreRow {
                    name: "Photos".into(),
                    kind: NodeKind::Dir,
                    size: 188_000_000_000,
                    versions: 201,
                    last_change: "1 h ago".into(),
                    cold_bytes: 0,
                },
                RestoreRow {
                    name: "thesis.ch".into(),
                    kind: NodeKind::File,
                    size: 4_200_000_000,
                    versions: 37,
                    last_change: "2 h ago".into(),
                    cold_bytes: 0,
                },
                RestoreRow {
                    name: "space_oddity.flac".into(),
                    kind: NodeKind::File,
                    size: 41_000_000,
                    versions: 2,
                    last_change: "3 d ago".into(),
                    cold_bytes: 41_000_000,
                },
            ],
        }
    }
}

/// Convenience: ordered map type for decided clusters in UI state.
pub type Decisions = BTreeMap<u64, Policy>;

fn var(source: &str, path: &str, size: Bytes, modified: &str, provenance: Provenance) -> Variant {
    Variant {
        source: source.into(),
        path: path.into(),
        size,
        modified: modified.into(),
        provenance,
    }
}

fn ev(kind: &str, detail: &str) -> Evidence {
    Evidence {
        kind: kind.into(),
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_sentence_uses_live_progress() {
        let mut status = MockClient.status();
        assert_eq!(
            status.backup_sentence(),
            "Backing up now · snapshot running"
        );
        status.backup_in_progress = true;
        status.backup_progress = Some(limnium_core::SnapshotProgress {
            files_done: 4_213,
            files_total: 18_002,
            bytes_done: 10,
            bytes_total: 100,
        });
        assert_eq!(
            status.backup_sentence(),
            "Backing up · 4,213 / 18,002 files"
        );
        status.backup_progress = Some(limnium_core::SnapshotProgress::default());
        assert_eq!(
            status.backup_sentence(),
            "Backing up now · snapshot running"
        );
    }
}
