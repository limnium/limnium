//! Client selection: the real daemon over its local IPC (Unix-domain
//! socket on macOS/Linux, named pipe on Windows), with the sample-data
//! client as the offline fallback.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use limnium_cli::config::DaemonConfig;
use limnium_cli::fmtutil::fmt_time;
use limnium_cli::ipc::{self, Request};
use limnium_core::{AnalyzeReport, FileNode, FileVersion, SnapshotEntry};

use crate::model::{
    policy_info_from_value, providers_view_from_value, schedule_info, AiAskRequest,
    AiAskStreamEvent, AiConfigSetRequest, AiConfigView, AiDuplicatesRequest,
    AiOrganizeApplyRequest, AiOrganizePlanRequest, CleanupUndoReport, CloudSyncScheduleUpdate,
    Costs, DrillRequest, DuplicatesCleanupOutcome, DuplicatesCleanupPlanRequest,
    DuplicatesScanRequest, Evidence, JunkOutcome, JunkScanRequest, MockClient, NotificationView,
    Outcome, Policy, PolicyInfo, Provenance, ProvidersView, ReclaimRequest,
    RecoveryMediaPlanRequest, RecoveryMediaWriteRequest, RestoreListing, ReviewCluster,
    ReviewSummary, ScheduleInfo, Settings, SpaceCleanupExecuteRequest, SpaceCleanupPlanRequest,
    SpaceCleanupUndoRequest, SpaceScanRequest, SpendRow, Variant, VaultClient, VaultStatus,
};

/// Client backed by a running `limniumd`. Every screen is served over
/// daemon IPC; failures degrade to empty/offline states, never to
/// fabricated fixtures (sample data is served only by [`MockClient`]).
pub struct DaemonClient {
    vault: PathBuf,
}

impl DaemonClient {
    /// Connect to the daemon for `vault`, if one is running.
    #[must_use]
    pub fn connect(vault: &Path) -> Option<Self> {
        if ipc::call(vault, &Request::Ping).is_ok() {
            return Some(Self {
                vault: vault.to_path_buf(),
            });
        }
        None
    }

    fn call(&self, request: &Request) -> Option<serde_json::Value> {
        ipc::call(&self.vault, request)
            .ok()
            .filter(|r| r.ok)
            .and_then(|r| r.result)
    }

    /// Live consolidation analysis (#28); `None` when the daemon is
    /// unreachable.
    fn analyze(&self) -> Option<AnalyzeReport> {
        let value = self.call(&Request::Analyze {
            seqs: Vec::new(),
            min_jaccard: limnium_core::DEFAULT_MIN_JACCARD,
            min_containment: limnium_core::DEFAULT_MIN_CONTAINMENT,
        })?;
        serde_json::from_value(value).ok()
    }

    /// Fetch a notification-config reply, distinguishing a transport
    /// failure (`None`) from a daemon error (`Some(Err)`).
    fn notifications_request(
        &self,
        request: &Request,
    ) -> Option<Result<serde_json::Value, String>> {
        let reply = ipc::call(&self.vault, request).ok()?;
        if !reply.ok {
            return Some(Err(reply
                .error
                .unwrap_or_else(|| "unknown daemon error".to_string())));
        }
        Some(Ok(reply.result.unwrap_or_default()))
    }

    /// Fetch and decode the daemon schedule config, distinguishing a
    /// transport failure (`None`) from a daemon error (`Some(Err)`).
    fn schedule_request(&self, request: &Request) -> Option<Result<DaemonConfig, String>> {
        let reply = ipc::call(&self.vault, request).ok()?;
        if !reply.ok {
            return Some(Err(reply
                .error
                .unwrap_or_else(|| "unknown daemon error".to_string())));
        }
        match reply.result {
            Some(value) => Some(
                serde_json::from_value::<DaemonConfig>(value)
                    .map_err(|e| format!("malformed schedule reply: {e}")),
            ),
            None => Some(Err("daemon reply carried no schedule".to_string())),
        }
    }

    /// Recovered-file count for the Review summary: when a snapshot is
    /// tagged `*recover*`, reconstruct it against the rest and count
    /// files that regained a trusted path (`Known` + `Inferred`).
    fn recovered_files_with_path(&self) -> u64 {
        let snapshots = self.snapshots();
        let Some(recovered) = snapshots
            .iter()
            .rev()
            .find(|s| s.tag.contains("recover"))
            .map(|s| s.seq)
        else {
            return 0;
        };
        let oracles: Vec<u64> = snapshots
            .iter()
            .filter(|s| s.seq != recovered)
            .map(|s| s.seq)
            .collect();
        if oracles.is_empty() {
            return 0;
        }
        let Some(value) = self.call(&Request::Reconstruct {
            recovered,
            oracles,
            min_jaccard: limnium_core::DEFAULT_MIN_JACCARD,
            min_containment: limnium_core::DEFAULT_MIN_CONTAINMENT,
            embedded_dates: true,
        }) else {
            return 0;
        };
        let Ok(plan) = serde_json::from_value::<limnium_core::ReconstructPlan>(value) else {
            return 0;
        };
        plan.entries
            .iter()
            .filter(|e| e.provenance != limnium_core::Provenance::Untrusted)
            .count() as u64
    }

    /// Send one request and return the daemon's result value, keeping a
    /// transport failure (`None`) distinct from a daemon error
    /// (`Some(Err)`) (#113, #112).
    fn request_value(&self, request: &Request) -> Option<Result<serde_json::Value, String>> {
        let reply = ipc::call(&self.vault, request).ok()?;
        if !reply.ok {
            return Some(Err(reply
                .error
                .unwrap_or_else(|| "unknown daemon error".to_string())));
        }
        Some(Ok(reply.result.unwrap_or_default()))
    }

    /// Build the `ai-ask` IPC request shared by the synchronous and
    /// streaming Q&A paths.
    fn ai_ask_request(request: &AiAskRequest) -> Request {
        Request::AiAsk {
            question: request.question.clone(),
            include_vault: request.include_vault,
            path: request.path.clone(),
            dry_run: request.dry_run,
            history: request.history.clone(),
            tools: request.tools,
            stream: request.stream,
        }
    }
}

impl VaultClient for DaemonClient {
    fn status(&self) -> VaultStatus {
        if let Some(value) = self.call(&Request::Status) {
            let dir = value["dir"].as_str().unwrap_or("").to_string();
            let latest = &value["latest"];
            let created_ms = latest["created_ms"].as_u64().unwrap_or(0);
            let rpo_secs = value["rpo_secs"].as_u64().unwrap_or(300);
            let now_ms = limnium_core::now_ms();
            let elapsed = now_ms.saturating_sub(created_ms) / 1_000;
            let health = &value["health"];
            let ledger_coverage = value["coverage"].as_f64();
            let (scrub_coverage, audit_hours_ago, redundancy_ok) = if health.is_object() {
                let verified = health["verified"].as_u64().unwrap_or(0);
                let failed = health["failed"].as_u64().unwrap_or(0);
                let last_ms = health["last_verify_ms"].as_u64().unwrap_or(0);
                let hours = now_ms.saturating_sub(last_ms) / 3_600_000;
                // Accumulated vault coverage (#54) when a ledger exists;
                // otherwise the last run's success ratio.
                let cov = ledger_coverage.unwrap_or_else(|| {
                    if verified + failed > 0 {
                        verified as f64 / (verified + failed) as f64
                    } else {
                        1.0
                    }
                });
                (cov, hours, failed == 0)
            } else {
                (ledger_coverage.unwrap_or(0.0), 0, true)
            };
            let in_progress = &value["in_progress"];
            let backup_in_progress = in_progress.is_object();
            let backup_progress = if backup_in_progress {
                serde_json::from_value::<limnium_core::SnapshotProgress>(
                    in_progress["progress"].clone(),
                )
                .ok()
            } else {
                None
            };
            let schedule_paused = value["schedule_paused"].as_bool().unwrap_or(false);
            return VaultStatus {
                name: std::path::Path::new(&dir)
                    .file_name()
                    .map_or_else(|| dir.clone(), |n| n.to_string_lossy().to_string()),
                connection: crate::model::Connection::Live,
                protected: true,
                rpo_secs,
                last_snapshot_secs_ago: elapsed,
                next_snapshot_secs: rpo_secs.saturating_sub(elapsed),
                logical_bytes: latest["logical_bytes"].as_u64().unwrap_or(0),
                stored_bytes: value["slab_bytes"].as_u64().unwrap_or(0),
                scrub_coverage,
                audit_hours_ago,
                redundancy_ok,
                backup_in_progress,
                backup_progress,
                schedule_paused,
            };
        }
        VaultStatus::offline()
    }

    fn snapshots(&self) -> Vec<SnapshotEntry> {
        if let Some(value) = self.call(&Request::Snapshots) {
            if let Ok(list) = serde_json::from_value(value) {
                return list;
            }
        }
        Vec::new()
    }

    fn file_versions(&self, path: &str) -> Vec<FileVersion> {
        if let Some(value) = self.call(&Request::FileVersions {
            path: path.to_string(),
        }) {
            if let Ok(versions) = serde_json::from_value(value) {
                return versions;
            }
        }
        Vec::new()
    }

    fn snapshot_tree(&self) -> FileNode {
        {
            let latest = self.snapshots().last().map_or(0, |s| s.seq);
            if let Some(value) = self.call(&Request::Tree { seq: latest }) {
                if let Ok(tree) = serde_json::from_value(value) {
                    return tree;
                }
            }
        }
        FileNode {
            label: "(no snapshots)".to_string(),
            size: 0,
            kind: limnium_core::NodeKind::Dir,
            carried_ratio: 0.0,
            children: Vec::new(),
        }
    }

    fn review_summary(&self) -> ReviewSummary {
        if let Some(report) = self.analyze() {
            let similar_bytes = report
                .near_clusters
                .iter()
                .map(|c| {
                    let total: u64 = c.members.iter().map(|m| m.size).sum();
                    let largest = c.members.iter().map(|m| m.size).max().unwrap_or(0);
                    total.saturating_sub(largest)
                })
                .sum();
            return ReviewSummary {
                exact_groups: report.exact_groups.len() as u64,
                exact_bytes: report.reclaimable_exact_bytes,
                similar_clusters: report.near_clusters.len() as u64,
                similar_bytes,
                unique_bytes: self.status().logical_bytes,
                recovered_files_with_path: self.recovered_files_with_path(),
            };
        }
        ReviewSummary::default()
    }

    fn review_clusters(&self) -> Vec<ReviewCluster> {
        if let Some(report) = self.analyze() {
            return report
                .near_clusters
                .iter()
                .enumerate()
                .map(|(i, cluster)| {
                    let mut variants: Vec<Variant> = cluster
                        .members
                        .iter()
                        .map(|m| Variant {
                            source: m.tag.clone(),
                            path: m.path.clone(),
                            size: m.size,
                            modified: fmt_time(m.mtime_ns / 1_000_000),
                            provenance: if m.tag.contains("recover") {
                                Provenance::Untrusted
                            } else {
                                Provenance::Known
                            },
                        })
                        .collect();
                    variants.sort_by_key(|a| std::cmp::Reverse(a.size));
                    let same_size = variants.iter().all(|v| v.size == variants[0].size);
                    ReviewCluster {
                        id: (i + 1) as u64,
                        variants,
                        shared_chunk_ratio: cluster.max_jaccard,
                        suggested: if same_size {
                            Policy::NewestWins
                        } else {
                            Policy::LargestWins
                        },
                        evidence: vec![Evidence {
                            kind: "chunks".to_string(),
                            detail: format!(
                                "{} shared chunks · similarity {:.0}%",
                                cluster.shared_drops,
                                cluster.max_jaccard * 100.0,
                            ),
                        }],
                    }
                })
                .collect();
        }
        Vec::new()
    }

    fn costs(&self) -> Costs {
        if let Some(value) = self.call(&Request::Costs) {
            if let Ok(report) = serde_json::from_value::<limnium_core::CostsReport>(value) {
                return costs_from_report(&report);
            }
        }
        Costs::default()
    }

    fn restore_listing(&self, snapshot_id: u64) -> RestoreListing {
        if let Some(value) = self.call(&Request::RestoreListing { seq: snapshot_id }) {
            if let Ok(report) = serde_json::from_value::<limnium_core::RestoreListingReport>(value)
            {
                return RestoreListing {
                    snapshot_id: report.seq,
                    rows: report
                        .rows
                        .iter()
                        .map(|row| crate::model::RestoreRow {
                            name: row.path.clone(),
                            kind: row.kind,
                            size: row.size,
                            versions: row.versions,
                            last_change: relative_ago(row.last_change_ms),
                            cold_bytes: row.cold_bytes,
                        })
                        .collect(),
                };
            }
        }
        RestoreListing {
            snapshot_id,
            rows: Vec::new(),
        }
    }

    fn restore(&self, seq: u64, path: Option<&str>, to: &Path, overwrite: bool) -> Option<String> {
        {
            let request = Request::Restore {
                seq,
                path: path.map(std::string::ToString::to_string),
                to: to.to_string_lossy().to_string(),
                overwrite,
                fidelity: None,
            };
            let reply = ipc::call(&self.vault, &request).ok()?;
            if reply.ok {
                let files = reply
                    .result
                    .as_ref()
                    .and_then(|v| v["files"].as_u64())
                    .unwrap_or(0);
                Some(format!("restored {files} files to {}", to.display()))
            } else {
                Some(format!(
                    "restore failed: {}",
                    reply.error.unwrap_or_else(|| "unknown".to_string())
                ))
            }
        }
    }

    fn apply_merge(&self, policy: Policy, to: &Path) -> Option<String> {
        {
            let policy = match policy {
                Policy::NewestWins => "newest-wins",
                Policy::LargestWins => "largest-wins",
                Policy::KeepAll => "keep-all",
                Policy::DecideLater => {
                    return Some("decide-later clusters are skipped".to_string())
                }
            };
            let reply = ipc::call(
                &self.vault,
                &Request::ConsolidateMerge {
                    seqs: Vec::new(),
                    policy: policy.to_string(),
                    to: to.to_string_lossy().to_string(),
                    min_jaccard: limnium_core::DEFAULT_MIN_JACCARD,
                    min_containment: limnium_core::DEFAULT_MIN_CONTAINMENT,
                    reconstruct: None,
                    oracles: Vec::new(),
                    embedded_dates: true,
                    force: false,
                },
            )
            .ok()?;
            if reply.ok {
                let value = reply.result?;
                let files = value["materialized_files"].as_u64().unwrap_or(0);
                let decisions = value["decisions"].as_array().map_or(0, Vec::len);
                Some(format!(
                    "merged {files} files into {} · {decisions} decision(s) · report written",
                    to.display()
                ))
            } else {
                Some(format!(
                    "merge failed: {}",
                    reply.error.unwrap_or_else(|| "unknown".to_string())
                ))
            }
        }
    }

    fn settings(&self) -> Settings {
        if let Some(status) = self.call(&Request::Status) {
            let vault_path = status["dir"].as_str().unwrap_or("").to_string();
            let encryption_profile = status["vault_config"]["encryption_profile"]
                .as_str()
                .unwrap_or("unknown")
                .to_string();
            let locator_class = status["vault_config"]["locator_class"]
                .as_str()
                .unwrap_or("unknown")
                .to_string();
            let schedule = self
                .call(&Request::Schedule)
                .and_then(|value| serde_json::from_value::<DaemonConfig>(value).ok())
                .map_or_else(
                    || ScheduleInfo {
                        rpo_secs: status["rpo_secs"].as_u64().unwrap_or(300),
                        ..ScheduleInfo::default()
                    },
                    |cfg| schedule_info(&cfg),
                );
            let costs = self.costs();
            return Settings {
                vault_path,
                schedule,
                encryption_profile,
                locator_class,
                providers: costs.rows,
                projected_month_usd: costs.projected_month_usd,
                cold_restore_per_tb_usd: costs.cold_restore_per_tb_usd,
            };
        }
        Settings::default()
    }

    fn trigger_backup(&self) -> Option<Outcome> {
        {
            let reply = ipc::call(&self.vault, &Request::Backup { exclusions: None }).ok()?;
            Some(if reply.ok {
                Outcome::done("Backup requested — limniumd is starting a snapshot")
            } else {
                Outcome::failed(format!(
                    "backup failed: {}",
                    reply.error.unwrap_or_else(|| "unknown".to_string())
                ))
            })
        }
    }

    fn set_schedule_paused(&self, paused: bool) -> Option<Outcome> {
        {
            let reply = ipc::call(
                &self.vault,
                &Request::PauseSchedule {
                    paused,
                    until_ms: None,
                },
            )
            .ok()?;
            Some(if reply.ok {
                let mut outcome = Outcome::done(if paused {
                    "Scheduled backups paused — manual Back Up Now still works"
                } else {
                    "Scheduled backups resumed"
                });
                if let Some(value) = reply.result {
                    if let Some(mode) = value["paused"].as_bool() {
                        outcome = Outcome::done(if mode {
                            "Scheduled backups paused — manual Back Up Now still works"
                        } else {
                            "Scheduled backups resumed"
                        });
                    }
                }
                outcome
            } else {
                Outcome::failed(format!(
                    "pause schedule failed: {}",
                    reply.error.unwrap_or_else(|| "unknown".to_string())
                ))
            })
        }
    }

    fn set_schedule_paused_until(&self, until_ms: u64) -> Option<Outcome> {
        let reply = ipc::call(
            &self.vault,
            &Request::PauseSchedule {
                paused: true,
                until_ms: Some(until_ms),
            },
        )
        .ok()?;
        Some(if reply.ok {
            Outcome::done("Scheduled backups paused — they resume automatically at the deadline")
        } else {
            Outcome::failed(format!(
                "pause schedule failed: {}",
                reply.error.unwrap_or_else(|| "unknown".to_string())
            ))
        })
    }

    fn set_rpo(&self, rpo_secs: u64) -> Option<Outcome> {
        {
            let request = Request::ScheduleSet {
                rpo_secs: Some(rpo_secs),
                add_source: None,
                remove_source: None,
                limits: None,
                continuous: None,
                duplicates_monitor: None,
                exclusions: None,
                hooks: None,
                export: None,
            };
            match self.schedule_request(&request)? {
                Ok(cfg) => Some(Outcome::done(format!(
                    "RPO set to {} ({} s) — daemon schedule updated",
                    crate::model::rpo_literal(cfg.rpo_secs),
                    cfg.rpo_secs
                ))),
                Err(error) => Some(Outcome::failed(format!("set RPO failed: {error}"))),
            }
        }
    }

    fn add_source(&self, path: &str) -> Option<Outcome> {
        {
            let expanded = crate::model::expand_home(path, crate::model::home_dir().as_deref());
            let request = Request::ScheduleSet {
                rpo_secs: None,
                add_source: Some(expanded.clone()),
                remove_source: None,
                limits: None,
                continuous: None,
                duplicates_monitor: None,
                exclusions: None,
                hooks: None,
                export: None,
            };
            match self.schedule_request(&request)? {
                Ok(cfg) => {
                    let wanted = std::fs::canonicalize(&expanded)
                        .unwrap_or_else(|_| PathBuf::from(&expanded));
                    let label = cfg
                        .sources
                        .iter()
                        .find(|s| s.path == wanted)
                        .map_or(expanded.clone(), |s| {
                            format!("{} (tag {})", s.path.display(), s.tag)
                        });
                    Some(Outcome::done(format!(
                        "Source added: {label} — {} source(s)",
                        cfg.sources.len()
                    )))
                }
                Err(error) => Some(Outcome::failed(format!("add source failed: {error}"))),
            }
        }
    }

    fn remove_source(&self, path: &str) -> Option<Outcome> {
        {
            let expanded = crate::model::expand_home(path, crate::model::home_dir().as_deref());
            let request = Request::ScheduleSet {
                rpo_secs: None,
                add_source: None,
                remove_source: Some(expanded.clone()),
                limits: None,
                continuous: None,
                duplicates_monitor: None,
                exclusions: None,
                hooks: None,
                export: None,
            };
            match self.schedule_request(&request)? {
                Ok(cfg) => Some(Outcome::done(format!(
                    "Source removed: {expanded} — {} source(s)",
                    cfg.sources.len()
                ))),
                Err(error) => Some(Outcome::failed(format!("remove source failed: {error}"))),
            }
        }
    }

    fn set_exclusions(
        &self,
        source: Option<&str>,
        rules: &limnium_core::exclusions::ExclusionRules,
    ) -> Option<Outcome> {
        let request = Request::ScheduleSet {
            rpo_secs: None,
            add_source: None,
            remove_source: None,
            limits: None,
            continuous: None,
            duplicates_monitor: None,
            exclusions: Some(limnium_cli::ipc::ExclusionUpdate {
                source: source.map(str::to_string),
                exclusions: rules.clone(),
            }),
            hooks: None,
            export: None,
        };
        match self.schedule_request(&request)? {
            Ok(cfg) => {
                let scope = source.unwrap_or("all sources");
                let applied = source
                    .and_then(|path| {
                        cfg.sources
                            .iter()
                            .find(|entry| entry.path.to_string_lossy() == path)
                            .map(|entry| &entry.exclusions)
                    })
                    .unwrap_or(&cfg.exclusions);
                Some(Outcome::done(format!(
                    "Exclusions updated for {scope} ({})",
                    crate::exclusions_ui::summary(applied)
                )))
            }
            Err(error) => Some(Outcome::failed(format!("set exclusions failed: {error}"))),
        }
    }

    fn search(
        &self,
        query: &limnium_core::search::SearchQuery,
    ) -> Option<Result<limnium_core::search::SearchReport, String>> {
        {
            let value = self.request_value(&Request::Search {
                query: Box::new(query.clone()),
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::search::SearchReport>(value)
                    .map_err(|error| format!("malformed search reply: {error}"))
            }))
        }
    }

    fn path_history(
        &self,
        path: &str,
        source: Option<&str>,
        tag: Option<&str>,
    ) -> Option<Result<limnium_core::search::PathHistoryReport, String>> {
        {
            let value = self.request_value(&Request::PathHistory {
                path: path.to_string(),
                source: source.map(str::to_string),
                tag: tag.map(str::to_string),
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::search::PathHistoryReport>(value)
                    .map_err(|error| format!("malformed path history reply: {error}"))
            }))
        }
    }

    fn diff(
        &self,
        from: u64,
        to: u64,
        path: Option<&str>,
    ) -> Option<Result<limnium_core::DiffReport, String>> {
        {
            let value = self.request_value(&Request::Diff {
                from,
                to,
                path: path.map(str::to_string),
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::DiffReport>(value)
                    .map_err(|error| format!("malformed diff reply: {error}"))
            }))
        }
    }

    fn restore_version(
        &self,
        seq: u64,
        path: &str,
        to: &Path,
        overwrite: bool,
    ) -> Option<Result<String, String>> {
        {
            let request = Request::Restore {
                seq,
                path: Some(path.to_string()),
                to: to.to_string_lossy().to_string(),
                overwrite,
                fidelity: None,
            };
            let value = self.request_value(&request)?;
            Some(match value {
                Ok(value) => {
                    let files = value["files"].as_u64().unwrap_or(0);
                    Ok(format!("restored {files} files to {}", to.display()))
                }
                Err(error) => Err(format!("restore failed: {error}")),
            })
        }
    }

    fn run_drill(
        &self,
        request: &DrillRequest,
    ) -> Option<Result<limnium_core::DrillReport, String>> {
        {
            let value = self.request_value(&Request::Drill {
                seq: request.seq,
                seed: request.seed,
                sample: request.sample,
                rpo_target_ms: request.rpo_target_ms,
                rto_target_ms: request.rto_target_ms,
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::DrillReport>(value)
                    .map_err(|error| format!("malformed drill reply: {error}"))
            }))
        }
    }

    fn space_scan(
        &self,
        request: &SpaceScanRequest,
    ) -> Option<Result<limnium_core::space::SpaceScanReport, String>> {
        {
            let value = self.request_value(&Request::SpaceScan {
                path: request.path.clone(),
                summary_depth: request.summary_depth,
                top: request.top,
                max_depth: request.max_depth,
                max_entries: request.max_entries,
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::space::SpaceScanReport>(value)
                    .map_err(|error| format!("malformed space scan reply: {error}"))
            }))
        }
    }

    fn space_history(
        &self,
        source: Option<&str>,
        limit: Option<usize>,
    ) -> Option<Result<limnium_core::space::HistoryReport, String>> {
        {
            let value = self.request_value(&Request::SpaceHistory {
                source: source.map(str::to_string),
                limit,
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::space::HistoryReport>(value)
                    .map_err(|error| format!("malformed space history reply: {error}"))
            }))
        }
    }

    fn space_diff(
        &self,
        from: u64,
        to: u64,
        path: Option<&str>,
        top: usize,
    ) -> Option<Result<limnium_core::space::TimeTravelReport, String>> {
        {
            let value = self.request_value(&Request::SpaceDiff {
                from,
                to,
                path: path.map(str::to_string),
                top,
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::space::TimeTravelReport>(value)
                    .map_err(|error| format!("malformed space diff reply: {error}"))
            }))
        }
    }

    fn space_snapshot(
        &self,
        seq: Option<u64>,
        summary_depth: Option<usize>,
        top: usize,
    ) -> Option<Result<limnium_core::space::SpaceScanReport, String>> {
        {
            let value = self.request_value(&Request::SpaceSnapshot {
                seq,
                summary_depth,
                top,
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::space::SpaceScanReport>(value)
                    .map_err(|error| format!("malformed space snapshot reply: {error}"))
            }))
        }
    }

    fn space_junk(&self, request: &JunkScanRequest) -> Option<Result<JunkOutcome, String>> {
        let value = self.request_value(&Request::SpaceJunk {
            paths: vec![request.path.clone()],
            min_age_days: request.min_age_days,
            large_file_bytes: request.large_file_bytes,
            max_entries: request.max_entries,
            max_depth: request.max_depth,
            categories: request.categories.clone(),
            include_hidden: request.include_hidden,
            now_ms: None,
            plan: true,
            backup: request.backup,
            tag: request.tag.clone(),
        })?;
        Some(value.and_then(|value| {
            serde_json::from_value::<JunkOutcome>(value)
                .map_err(|error| format!("malformed junk scan reply: {error}"))
        }))
    }

    fn space_reclaim(
        &self,
        request: &ReclaimRequest,
    ) -> Option<Result<limnium_core::space::ReclaimReport, String>> {
        {
            let value = self.request_value(&Request::SpaceReclaim {
                retention: request.retention.clone(),
                source: request.source.clone(),
                candidates: request.candidates.clone(),
                tier_policy: request.tier_policy,
                free_bytes: request.free_bytes,
                capacity_bytes: request.capacity_bytes,
                growth_window: request.growth_window,
                now_ms: None,
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::space::ReclaimReport>(value)
                    .map_err(|error| format!("malformed reclaim simulation reply: {error}"))
            }))
        }
    }

    fn space_cleanup_plan(
        &self,
        request: &SpaceCleanupPlanRequest,
    ) -> Option<Result<limnium_core::space::CleanupPlan, String>> {
        {
            let value = self.request_value(&Request::SpaceCleanupPlan {
                source: request.source.clone(),
                candidates: request.candidates.clone(),
                reason: request.reason.clone(),
                selector: request.selector.clone(),
                backup: request.backup,
                tag: request.tag.clone(),
                dry_run: request.dry_run,
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::space::CleanupPlan>(value)
                    .map_err(|error| format!("malformed cleanup plan reply: {error}"))
            }))
        }
    }

    fn duplicates_cleanup_plan(
        &self,
        request: &DuplicatesCleanupPlanRequest,
    ) -> Option<Result<DuplicatesCleanupOutcome, String>> {
        {
            let scan = &request.scan;
            let value = self.request_value(&Request::DuplicatesCleanupPlan {
                paths: scan.paths.clone(),
                policy: Some(request.policy.as_str().to_string()),
                min_jaccard: scan.min_jaccard,
                chunk_kb: scan.chunk_kb,
                min_file_size: scan.min_file_size,
                max_file_size: scan.max_file_size,
                extensions: scan.extensions.clone(),
                perceptual: scan.perceptual,
                perceptual_max_distance: scan.perceptual_max_distance,
                max_files: scan.max_files,
                backup: request.backup,
                tag: request.tag.clone(),
                dry_run: request.dry_run,
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<DuplicatesCleanupOutcome>(value)
                    .map_err(|error| format!("malformed duplicates cleanup plan reply: {error}"))
            }))
        }
    }

    fn space_cleanup_execute(
        &self,
        request: &SpaceCleanupExecuteRequest,
    ) -> Option<Result<limnium_core::space::CleanupExecuteReport, String>> {
        {
            let value = self.request_value(&Request::SpaceCleanupExecute {
                plan: request.plan.clone(),
                confirm: request.confirm.clone(),
                trash_dir: request.trash_dir.clone(),
                dry_run: request.dry_run,
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::space::CleanupExecuteReport>(value)
                    .map_err(|error| format!("malformed cleanup execute reply: {error}"))
            }))
        }
    }

    fn space_cleanup_undo(
        &self,
        request: &SpaceCleanupUndoRequest,
    ) -> Option<Result<CleanupUndoReport, String>> {
        {
            let value = self.request_value(&Request::SpaceCleanupUndo {
                plan: request.plan.clone(),
                to: request.to.clone(),
                path: request.path.clone(),
                overwrite: request.overwrite,
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<CleanupUndoReport>(value)
                    .map_err(|error| format!("malformed cleanup undo reply: {error}"))
            }))
        }
    }

    fn duplicates_scan(
        &self,
        request: &DuplicatesScanRequest,
    ) -> Option<Result<limnium_core::duplicates::DuplicateReport, String>> {
        {
            let value = self.request_value(&Request::DuplicatesScan {
                paths: request.paths.clone(),
                from_snapshots: request.from_snapshots,
                include_snapshots: request.include_snapshots,
                seqs: request.seqs.clone(),
                min_jaccard: request.min_jaccard,
                chunk_kb: request.chunk_kb,
                min_file_size: request.min_file_size,
                max_file_size: request.max_file_size,
                extensions: request.extensions.clone(),
                perceptual: request.perceptual,
                perceptual_max_distance: request.perceptual_max_distance,
                max_files: request.max_files,
                only_exact: request.only_exact,
                top_clusters: request.top_clusters,
            })?;
            Some(value.and_then(|value| {
                serde_json::from_value::<limnium_core::duplicates::DuplicateReport>(value)
                    .map_err(|error| format!("malformed duplicates scan reply: {error}"))
            }))
        }
    }

    fn offline(&self) -> bool {
        false
    }

    fn notifications(&self) -> NotificationView {
        if let Some(value) = self.call(&Request::Notifications) {
            return crate::model::notification_view_from_value(&value);
        }
        NotificationView::default()
    }

    fn add_webhook(&self, url: &str) -> Option<Outcome> {
        {
            let request = Request::NotificationsSet {
                add_webhook: Some(limnium_core::notify::WebhookConfig::new(
                    url.trim(),
                    Vec::new(),
                )),
                remove_webhook: None,
                clear_webhooks: None,
            };
            match self.notifications_request(&request) {
                Some(Ok(value)) => {
                    let count = value
                        .pointer("/config/webhooks")
                        .and_then(serde_json::Value::as_array)
                        .map_or(0, Vec::len);
                    Some(Outcome::done(format!(
                        "Webhook added — {count} webhook(s) configured"
                    )))
                }
                Some(Err(error)) => Some(Outcome::failed(format!("add webhook failed: {error}"))),
                None => None,
            }
        }
    }

    fn remove_webhook(&self, url: &str) -> Option<Outcome> {
        {
            let request = Request::NotificationsSet {
                add_webhook: None,
                remove_webhook: Some(url.trim().to_string()),
                clear_webhooks: None,
            };
            match self.notifications_request(&request) {
                Some(Ok(value)) => {
                    let count = value
                        .pointer("/config/webhooks")
                        .and_then(serde_json::Value::as_array)
                        .map_or(0, Vec::len);
                    Some(Outcome::done(format!(
                        "Webhook removed — {count} webhook(s) configured"
                    )))
                }
                Some(Err(error)) => {
                    Some(Outcome::failed(format!("remove webhook failed: {error}")))
                }
                None => None,
            }
        }
    }

    fn test_notification(&self) -> Option<Outcome> {
        {
            let request = Request::NotifyTest { kind: None };
            match self.notifications_request(&request) {
                Some(Ok(value)) => {
                    let matched = value["matched"].as_u64().unwrap_or(0);
                    let delivered = value["delivered"].as_u64().unwrap_or(0);
                    let failed = value["failed"].as_u64().unwrap_or(0);
                    if matched == 0 {
                        Some(Outcome::failed(
                            "No webhooks configured — add one to receive alerts".to_string(),
                        ))
                    } else if failed == 0 {
                        Some(Outcome::done(format!(
                            "Test alert sent: {delivered} delivered, 0 failed"
                        )))
                    } else {
                        Some(Outcome::failed(format!(
                            "Test alert: {delivered} delivered, {failed} failed"
                        )))
                    }
                }
                Some(Err(error)) => Some(Outcome::failed(format!("test alert failed: {error}"))),
                None => None,
            }
        }
    }

    fn cancel_backup(&self) -> Option<String> {
        {
            let reply = ipc::call(&self.vault, &Request::CancelBackup).ok()?;
            if !reply.ok {
                return Some(format!(
                    "cancel failed: {}",
                    reply.error.unwrap_or_else(|| "unknown".to_string())
                ));
            }
            let value = reply.result.unwrap_or_default();
            if value["cancelled"].as_bool().unwrap_or(false) {
                Some(format!(
                    "Cancel requested for snapshot of {}",
                    value["source"].as_str().unwrap_or("?")
                ))
            } else {
                Some("Nothing in flight — no snapshot to cancel".to_string())
            }
        }
    }

    fn policy(&self) -> PolicyInfo {
        if let Some(value) = self.call(&Request::Policy {
            years: 3,
            growth_bytes: 0,
            restore_bytes: 0,
        }) {
            return policy_info_from_value(&value);
        }
        PolicyInfo::default()
    }

    fn apply_policy(&self) -> Option<Outcome> {
        {
            let reply = ipc::call(
                &self.vault,
                &Request::PolicyApply {
                    policy: None,
                    dry_run: false,
                },
            )
            .ok()?;
            Some(if reply.ok {
                let value = reply.result.unwrap_or_default();
                let files = value["written_files"].as_array().map_or(0, Vec::len);
                let warnings = value["warnings"].as_array().map_or(0, Vec::len);
                let suffix = if warnings == 0 {
                    String::new()
                } else {
                    format!(" · {warnings} warning(s)")
                };
                Outcome::done(format!(
                    "Policy applied — {files} config file(s) updated{suffix}"
                ))
            } else {
                Outcome::failed(format!(
                    "policy apply failed: {}",
                    reply.error.unwrap_or_else(|| "unknown".to_string())
                ))
            })
        }
    }

    fn reload_policy(&self) -> Option<Outcome> {
        {
            let reply = ipc::call(&self.vault, &Request::PolicyReload).ok()?;
            Some(if reply.ok {
                let value = reply.result.unwrap_or_default();
                Outcome::done(format!(
                    "Policy reloaded (source: {})",
                    value["source"].as_str().unwrap_or("?")
                ))
            } else {
                Outcome::failed(format!(
                    "policy reload failed: {}",
                    reply.error.unwrap_or_else(|| "unknown".to_string())
                ))
            })
        }
    }

    fn holds(&self) -> Option<crate::holds_ui::HoldsView> {
        let holds_reply = self.call(&Request::Holds)?;
        let status_reply = self
            .call(&Request::Status)
            .unwrap_or(serde_json::Value::Null);
        Some(crate::holds_ui::holds_view_from_replies(
            &holds_reply,
            &status_reply,
        ))
    }

    fn holds_set(&self, add: &[u64], remove: &[u64], dry_run: bool) -> Option<Outcome> {
        let request = Request::HoldsSet {
            add: add.to_vec(),
            remove: remove.to_vec(),
            dry_run,
        };
        match self.request_value(&request)? {
            Ok(value) => Some(match crate::holds_ui::hold_set_outcome(&value) {
                Ok(message) => Outcome::done(message),
                Err(error) => Outcome::failed(error),
            }),
            Err(error) => Some(Outcome::failed(format!(
                "legal hold update failed: {error}"
            ))),
        }
    }

    fn providers_view(&self) -> ProvidersView {
        if let Some(value) = self.call(&Request::ProviderList) {
            return providers_view_from_value(&value);
        }
        ProvidersView::default()
    }

    fn save_provider(
        &self,
        endpoint: &limnium_core::provider_route::ProviderEndpoint,
        allow_archive: bool,
    ) -> Option<Outcome> {
        {
            let request = Request::ProviderSet {
                endpoint: Box::new(endpoint.clone()),
                allow_archive,
            };
            match self.request_value(&request)? {
                Ok(value) => {
                    let count = value
                        .get("providers")
                        .and_then(serde_json::Value::as_array)
                        .map_or(0, Vec::len);
                    Some(Outcome::done(format!(
                        "Provider `{}` saved — {count} configured. Run Test to validate connectivity",
                        endpoint.id
                    )))
                }
                Err(error) => Some(Outcome::failed(format!("save provider failed: {error}"))),
            }
        }
    }

    fn remove_provider(&self, id: &str) -> Option<Outcome> {
        {
            let request = Request::ProviderRemove { id: id.to_string() };
            match self.request_value(&request)? {
                Ok(value) => {
                    let count = value
                        .get("providers")
                        .and_then(serde_json::Value::as_array)
                        .map_or(0, Vec::len);
                    Some(Outcome::done(format!(
                        "Provider `{id}` removed — {count} configured"
                    )))
                }
                Err(error) => Some(Outcome::failed(format!("remove provider failed: {error}"))),
            }
        }
    }

    fn test_provider(&self, id: &str, write_probe: bool) -> Option<Outcome> {
        {
            let request = Request::ProviderTest {
                id: id.to_string(),
                write_probe,
            };
            match self.request_value(&request)? {
                Ok(value) => {
                    let ok = value["ok"].as_bool().unwrap_or(false);
                    let transport = value["transport"].as_str().unwrap_or("?");
                    let seen = value["objects_seen"].as_u64().unwrap_or(0);
                    let latency = value["latency_ms"].as_u64().unwrap_or(0);
                    let warnings: Vec<String> = value["warnings"]
                        .as_array()
                        .map(|list| {
                            list.iter()
                                .filter_map(|item| item.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut message = format!(
                        "Provider `{id}` {} via {transport} · {seen} object(s) seen · {latency} ms",
                        if ok { "reachable" } else { "unreachable" }
                    );
                    if !warnings.is_empty() {
                        let _ = write!(message, " · {}", warnings.join("; "));
                    }
                    Some(if ok {
                        Outcome::done(message)
                    } else {
                        Outcome::failed(message)
                    })
                }
                Err(error) => Some(Outcome::failed(format!("provider test failed: {error}"))),
            }
        }
    }

    fn bootstrap_provider(&self, id: &str, create_bucket: bool) -> Option<Outcome> {
        {
            let request = Request::ProviderBootstrap {
                id: id.to_string(),
                create_bucket,
            };
            match self.request_value(&request)? {
                Ok(value) => {
                    let transport = value["transport"].as_str().unwrap_or("?");
                    let bucket = value["bucket"].as_str().unwrap_or("?");
                    let created = value["bucket_created"].as_bool().unwrap_or(false);
                    let existed = value["bucket_existed"].as_bool().unwrap_or(false);
                    let existing_objects = value["existing_objects"].as_u64().unwrap_or(0);
                    let warnings: Vec<String> = value["warnings"]
                        .as_array()
                        .map(|list| {
                            list.iter()
                                .filter_map(|item| item.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut message = format!(
                        "Bootstrap ok for `{id}` ({transport} {bucket}) — {} · {existing_objects} existing object(s)",
                        if created {
                            "created"
                        } else if existed {
                            "exists"
                        } else {
                            "present"
                        }
                    );
                    if !warnings.is_empty() {
                        let _ = write!(message, " · {}", warnings.join("; "));
                    }
                    Some(Outcome::done(message))
                }
                Err(error) => Some(Outcome::failed(format!(
                    "provider bootstrap failed: {error}"
                ))),
            }
        }
    }

    fn cloud_sync(
        &self,
        dry_run: bool,
        providers: &[String],
        resume: bool,
        allow_archive: bool,
        max_objects: Option<usize>,
    ) -> Option<Outcome> {
        {
            let request = Request::CloudSync {
                providers: providers.to_vec(),
                dry_run,
                resume: Some(resume),
                allow_archive,
                max_objects,
            };
            match self.request_value(&request)? {
                Ok(value) => {
                    let planned = value["replicas_planned"].as_u64().unwrap_or(0);
                    let written = value["replicas_written"].as_u64().unwrap_or(0);
                    let skipped = value["replicas_skipped"].as_u64().unwrap_or(0);
                    let deferred = value["replicas_deferred"].as_u64().unwrap_or(0);
                    let bytes = value["bytes_written"].as_u64().unwrap_or(0);
                    let planned_bytes = value["bytes_planned"].as_u64().unwrap_or(0);
                    let cost = value["cost_preview_total_usd"].as_f64().unwrap_or(0.0);
                    let failures = value["failures"].as_array().map_or(0, Vec::len);
                    let complete = value["complete"].as_bool().unwrap_or(false);
                    if dry_run {
                        Some(Outcome::done(format!(
                            "Dry run: {planned} slab upload(s) planned · {} · projected ${cost:.4} — nothing uploaded",
                            crate::geometry::fmt_bytes(planned_bytes)
                        )))
                    } else if complete {
                        Some(Outcome::done(format!(
                            "Cloud sync complete: {written} uploaded, {skipped} skipped, {deferred} deferred · {} · projected ${cost:.4}",
                            crate::geometry::fmt_bytes(bytes)
                        )))
                    } else {
                        let first_failure = value["failures"]
                            .as_array()
                            .and_then(|list| list.first())
                            .map(|failure| {
                                format!(
                                    "{} on {}: {}",
                                    failure["slab"].as_str().unwrap_or("?"),
                                    failure["provider"].as_str().unwrap_or("?"),
                                    failure["error"].as_str().unwrap_or("?")
                                )
                            })
                            .unwrap_or_default();
                        let detail = if first_failure.is_empty() {
                            String::new()
                        } else {
                            format!(" · first failure: {first_failure}")
                        };
                        Some(Outcome::failed(format!(
                            "Cloud sync incomplete: {failures} failure(s), {written} uploaded, {deferred} deferred{detail}"
                        )))
                    }
                }
                Err(error) => Some(Outcome::failed(format!("cloud sync failed: {error}"))),
            }
        }
    }

    fn set_cloud_sync_schedule(&self, update: &CloudSyncScheduleUpdate) -> Option<Outcome> {
        {
            let request = Request::CloudSyncSchedule {
                enabled: update.enabled,
                providers: update.providers.clone(),
                max_objects_per_run: update.max_objects_per_run,
                bytes_per_second: update.bytes_per_second,
                resume: Some(update.resume),
                allow_archive: Some(update.allow_archive),
            };
            match self.schedule_request(&request)? {
                Ok(cfg) => Some(Outcome::done(match &cfg.cloud_sync {
                    Some(schedule) if schedule.enabled => {
                        if schedule.providers.is_empty() {
                            "Cloud sync schedule disabled".to_string()
                        } else {
                            format!(
                                "Cloud sync scheduled after snapshots: provider(s) {}",
                                schedule.providers.join(", ")
                            )
                        }
                    }
                    _ => "Cloud sync schedule disabled".to_string(),
                })),
                Err(error) => Some(Outcome::failed(format!(
                    "update cloud sync schedule failed: {error}"
                ))),
            }
        }
    }

    fn ai_config(&self) -> Option<Result<AiConfigView, String>> {
        let value = self.request_value(&Request::AiConfigGet)?;
        Some(value.and_then(|value| {
            serde_json::from_value::<AiConfigView>(value)
                .map_err(|error| format!("malformed AI config reply: {error}"))
        }))
    }

    fn save_ai_config(&self, request: &AiConfigSetRequest) -> Option<Result<AiConfigView, String>> {
        let value = self.request_value(&Request::AiConfigSet {
            endpoint: request.endpoint.clone(),
            model: request.model.clone(),
            api_key_ref: request.api_key_ref.clone(),
            clear_api_key_ref: request.clear_api_key_ref,
            max_output_tokens: request.max_output_tokens,
            timeout_secs: request.timeout_secs,
            input_cost_per_million_usd: request.input_cost_per_million_usd,
            output_cost_per_million_usd: request.output_cost_per_million_usd,
            allow_insecure_http: request.allow_insecure_http,
            json_mode: request.json_mode,
            max_requests_per_call: request.max_requests_per_call,
            temperature: request.temperature,
        })?;
        Some(value.and_then(|value| {
            serde_json::from_value::<AiConfigView>(value)
                .map_err(|error| format!("malformed AI config reply: {error}"))
        }))
    }

    fn test_ai(&self, dry_run: bool) -> Option<Result<limnium_core::ai::AiTestReport, String>> {
        let value = self.request_value(&Request::AiTest { dry_run })?;
        Some(value.and_then(|value| {
            serde_json::from_value::<limnium_core::ai::AiTestReport>(value)
                .map_err(|error| format!("malformed AI test reply: {error}"))
        }))
    }

    fn ai_ask(
        &self,
        request: &AiAskRequest,
    ) -> Option<Result<limnium_core::ai::AiAskReport, String>> {
        let ipc_request = Self::ai_ask_request(request);
        let reply = if request.stream {
            ipc::call_streaming(&self.vault, &ipc_request, &mut |_| {}).ok()?
        } else {
            ipc::call(&self.vault, &ipc_request).ok()?
        };
        if !reply.ok {
            return Some(Err(reply
                .error
                .unwrap_or_else(|| "unknown daemon error".to_string())));
        }
        Some(
            serde_json::from_value::<limnium_core::ai::AiAskReport>(
                reply.result.unwrap_or_default(),
            )
            .map_err(|error| format!("malformed AI ask reply: {error}")),
        )
    }

    fn ai_ask_streaming(
        &self,
        request: &AiAskRequest,
    ) -> Option<std::sync::mpsc::Receiver<AiAskStreamEvent>> {
        let vault = self.vault.clone();
        let ipc_request = Self::ai_ask_request(request);
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut on_delta = |delta: &str| {
                let _ = sender.send(AiAskStreamEvent::Delta(delta.to_string()));
            };
            let outcome = match ipc::call_streaming(&vault, &ipc_request, &mut on_delta) {
                Ok(reply) if reply.ok => serde_json::from_value::<limnium_core::ai::AiAskReport>(
                    reply.result.unwrap_or_default(),
                )
                .map_err(|error| format!("malformed AI ask reply: {error}")),
                Ok(reply) => Err(reply
                    .error
                    .unwrap_or_else(|| "unknown daemon error".to_string())),
                Err(error) => Err(error.to_string()),
            };
            let _ = sender.send(AiAskStreamEvent::Done(outcome));
        });
        Some(receiver)
    }

    fn ai_review_duplicates(
        &self,
        request: &AiDuplicatesRequest,
    ) -> Option<Result<limnium_core::ai::AiDuplicateReviewReport, String>> {
        let value = self.request_value(&Request::AiDuplicates {
            paths: request.paths.clone(),
            from_snapshots: request.from_snapshots,
            include_snapshots: request.include_snapshots,
            seqs: request.seqs.clone(),
            min_jaccard: request.min_jaccard,
            chunk_kb: request.chunk_kb,
            min_file_size: request.min_file_size,
            max_file_size: request.max_file_size,
            extensions: request.extensions.clone(),
            perceptual: request.perceptual,
            perceptual_max_distance: request.perceptual_max_distance,
            max_files: request.max_files,
            max_clusters: request.max_clusters,
            max_members_per_cluster: request.max_members_per_cluster,
            max_prompt_bytes: request.max_prompt_bytes,
            dry_run: request.dry_run,
        })?;
        Some(value.and_then(|value| {
            serde_json::from_value::<limnium_core::ai::AiDuplicateReviewReport>(value)
                .map_err(|error| format!("malformed AI duplicate review reply: {error}"))
        }))
    }

    fn ai_organize_plan(
        &self,
        request: &AiOrganizePlanRequest,
    ) -> Option<Result<limnium_core::organize::OrganizePlanReport, String>> {
        let value = self.request_value(&Request::AiOrganizePlan {
            root: request.root.clone(),
            max_files: request.max_files,
            dry_run: request.dry_run,
        })?;
        Some(value.and_then(|value| {
            serde_json::from_value::<limnium_core::organize::OrganizePlanReport>(value)
                .map_err(|error| format!("malformed AI organize plan reply: {error}"))
        }))
    }

    fn ai_organize_apply(
        &self,
        request: &AiOrganizeApplyRequest,
    ) -> Option<Result<limnium_core::organize::OrganizeApplyReport, String>> {
        let value = self.request_value(&Request::AiOrganizeApply {
            plan: request.plan.clone(),
            confirm: request.confirm.clone(),
            no_backup: request.no_backup,
            tag: request.tag.clone(),
            plan_file: request.plan_file.clone(),
        })?;
        Some(value.and_then(|value| {
            serde_json::from_value::<limnium_core::organize::OrganizeApplyReport>(value)
                .map_err(|error| format!("malformed AI organize apply reply: {error}"))
        }))
    }

    fn ai_organize_undo(
        &self,
        plan: &limnium_core::organize::OrganizePlan,
    ) -> Option<Result<limnium_core::organize::OrganizeUndoReport, String>> {
        let value = self.request_value(&Request::AiOrganizeUndo { plan: plan.clone() })?;
        Some(value.and_then(|value| {
            serde_json::from_value::<limnium_core::organize::OrganizeUndoReport>(value)
                .map_err(|error| format!("malformed AI organize undo reply: {error}"))
        }))
    }

    fn recovery_media_plan(
        &self,
        request: &RecoveryMediaPlanRequest,
    ) -> Option<Result<limnium_core::recovery_media::RecoveryMediaPlan, String>> {
        let value = self.request_value(&Request::RecoveryMediaPlan {
            image: request.image.clone(),
            device: request.device.clone(),
            kit_to: request.kit_to.clone(),
        })?;
        Some(value.and_then(|value| {
            serde_json::from_value::<limnium_core::recovery_media::RecoveryMediaPlan>(value)
                .map_err(|error| format!("malformed recovery media plan reply: {error}"))
        }))
    }

    fn recovery_media_write(
        &self,
        request: &RecoveryMediaWriteRequest,
    ) -> Option<Result<limnium_core::recovery_media::RecoveryMediaReport, String>> {
        let value = self.request_value(&Request::RecoveryMediaWrite {
            image: request.image.clone(),
            device: request.device.clone(),
            kit_to: request.kit_to.clone(),
            confirm: request.confirm.clone(),
            verify: request.verify,
            bin_dir: request.bin_dir.clone(),
        })?;
        Some(value.and_then(|value| {
            serde_json::from_value::<limnium_core::recovery_media::RecoveryMediaReport>(value)
                .map_err(|error| format!("malformed recovery media write reply: {error}"))
        }))
    }
}

/// The default vault directory: `$LIMNIUM_VAULT` or `~/.limnium/vault`.
#[must_use]
pub fn default_vault_dir() -> PathBuf {
    std::env::var_os("LIMNIUM_VAULT")
        .map(PathBuf::from)
        .or_else(|| crate::model::home_dir().map(|home| home.join(".limnium").join("vault")))
        .unwrap_or_else(|| PathBuf::from("limnium.vault"))
}

/// Prefer the daemon for `vault`; fall back to the labelled sample
/// client when unreachable.
#[must_use]
pub fn connect_vault(vault: &Path) -> Box<dyn VaultClient> {
    if let Some(client) = DaemonClient::connect(vault) {
        return Box::new(client);
    }
    Box::new(MockClient)
}

/// Prefer the daemon; fall back to sample data when it is unreachable.
#[must_use]
pub fn pick() -> (Box<dyn VaultClient>, bool) {
    let vault = default_vault_dir();
    if let Some(client) = DaemonClient::connect(&vault) {
        return (Box::new(client), false);
    }
    (Box::new(MockClient), true)
}

/// Resolve the active vault directory: `$LIMNIUM_VAULT` wins (env
/// override for tests/scripts), then the persisted app preference,
/// then the default vault dir.
#[must_use]
pub fn resolve_vault_dir(prefs_vault: Option<&str>) -> PathBuf {
    if let Some(env_vault) = std::env::var_os("LIMNIUM_VAULT") {
        return PathBuf::from(env_vault);
    }
    prefs_vault
        .filter(|path| !path.trim().is_empty())
        .map_or_else(default_vault_dir, PathBuf::from)
}

/// Map the daemon's cost report onto the Costs screen view-model:
/// every row is (stored bytes × config price) from the vault — no
/// fabricated constants.
fn costs_from_report(report: &limnium_core::CostsReport) -> Costs {
    let now_ms = limnium_core::now_ms();
    let last_audit_hours_ago = report
        .last_audit_ms
        .map_or(0, |ms| now_ms.saturating_sub(ms) / 3_600_000);
    Costs {
        month_to_date_usd: report.month_to_date_usd,
        projected_month_usd: report.projected_month_usd,
        audit_coverage: report.audit_coverage.unwrap_or(0.0),
        last_audit_hours_ago,
        has_audit: report.audit_coverage.is_some() || report.last_audit_ms.is_some(),
        cold_restore_per_tb_usd: report.cold_restore_per_tb_usd,
        cold_restore_time: report.cold_restore_time.clone(),
        rows: report
            .tiers
            .iter()
            .map(|tier| SpendRow {
                provider: tier.provider_name.clone(),
                tier: tier.tier.as_str().to_string(),
                bytes: tier.bytes,
                month_cost_usd: tier.month_usd,
            })
            .collect(),
    }
}

/// Human "time ago" for listing rows; deterministic, no locale.
fn relative_ago(unix_ms: u64) -> String {
    let secs = limnium_core::now_ms().saturating_sub(unix_ms) / 1_000;
    match secs {
        0 => "just now".to_string(),
        s if s < 60 => format!("{s} s ago"),
        m if m < 3_600 => format!("{} m ago", m / 60),
        h if h < 86_400 => format!("{} h ago", h / 3_600),
        d => format!("{} d ago", d / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-app-client-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn connect_returns_none_without_daemon_and_connect_vault_falls_back_offline() {
        let dir = temp_dir("connect");
        assert!(
            DaemonClient::connect(&dir).is_none(),
            "no daemon => no live client"
        );
        assert!(
            connect_vault(&dir).offline(),
            "offline sample client is labelled offline"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_sample_client_reports_ai_unavailable() {
        let client = MockClient;
        assert!(client.ai_config().is_none(), "sample data has no AI config");
        assert!(
            client
                .save_ai_config(&AiConfigSetRequest::default())
                .is_none(),
            "sample data cannot save AI config"
        );
        assert!(client.test_ai(true).is_none(), "sample data cannot test AI");
        assert!(
            client.ai_ask(&AiAskRequest::default()).is_none(),
            "sample data cannot ask AI"
        );
        assert!(
            client.ai_ask_streaming(&AiAskRequest::default()).is_none(),
            "sample data cannot stream AI asks"
        );
        assert!(
            client
                .ai_review_duplicates(&AiDuplicatesRequest::default())
                .is_none(),
            "sample data cannot run AI review"
        );
        assert!(
            client
                .ai_organize_plan(&AiOrganizePlanRequest::default())
                .is_none(),
            "sample data cannot plan organize"
        );
        let plan = limnium_core::organize::OrganizePlan {
            schema: limnium_core::organize::ORGANIZE_PLAN_SCHEMA,
            plan_id: "0123456789abcdef".to_string(),
            root: "/tmp/root".to_string(),
            moves: Vec::new(),
            total_files: 0,
            notes: Vec::new(),
        };
        assert!(
            client
                .ai_organize_apply(&AiOrganizeApplyRequest {
                    plan: plan.clone(),
                    confirm: Some(plan.plan_id.clone()),
                    no_backup: false,
                    tag: None,
                    plan_file: None,
                })
                .is_none(),
            "sample data cannot apply organize"
        );
        assert!(
            client.ai_organize_undo(&plan).is_none(),
            "sample data cannot undo organize"
        );
    }

    #[test]
    fn offline_sample_client_reports_holds_unavailable() {
        let client = MockClient;
        assert!(
            client.holds().is_none(),
            "sample data never fabricates legal holds"
        );
        assert!(
            client.holds_set(&[1], &[], true).is_none(),
            "sample data cannot preview legal holds"
        );
        assert!(
            client.holds_set(&[1], &[], false).is_none(),
            "sample data cannot pin legal holds"
        );
        assert!(
            client.holds_set(&[], &[1], false).is_none(),
            "sample data cannot release legal holds"
        );
    }
}
