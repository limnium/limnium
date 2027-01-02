//! Local IPC between clients (`limnium`, the GUI) and `limniumd`:
//! JSON lines over a Unix domain socket (macOS/Linux) or a named
//! pipe (Windows) beside the vault (#25, #55). The `Request`/`Reply`
//! wire format is identical on every platform.

#[cfg(any(unix, windows))]
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Socket file name inside the vault directory (Unix).
pub const SOCKET_FILE: &str = "limniumd.sock";

/// Exclusion rules update (#157): `source: None` replaces the global
/// rules applied to every source; `source: Some(path)` replaces the
/// per-source rules for that configured source. The rules are replaced
/// as a whole — an empty rule set clears them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(flatten)]
    pub exclusions: limnium_core::exclusions::ExclusionRules,
}

/// Per-source command-hook replacement (#196): replaces the hooks of the
/// configured source named by path or tag. Hooks are replaced as a
/// whole — an empty `SourceHooks` clears them. Hooks execute with the
/// daemon user's privileges; the IPC socket is user-only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HooksUpdate {
    /// Configured source path (canonicalized) or tag.
    pub source: String,
    pub hooks: crate::hooks::SourceHooks,
}

/// Partial update of the scheduled air-gap export (#209): `clear`
/// removes the schedule; otherwise the given fields replace the
/// configured ones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSchedulePatch {
    #[serde(default)]
    pub clear: bool,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub rotate: Option<u32>,
    /// `sample` / `full` / `none`.
    #[serde(default)]
    pub verify: Option<String>,
    #[serde(default)]
    pub every_secs: Option<u64>,
}

/// One client request. Versioned by shape: unknown commands fail
/// loudly as `unknown command`, never silently.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum Request {
    Ping,
    Status,
    /// Request a manual snapshot pass now. Optional one-shot `exclusions`
    /// (#157) apply to this pass only; omitted uses the daemon's
    /// configured global + per-source rules.
    Backup {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exclusions: Option<limnium_core::exclusions::ExclusionRules>,
    },
    /// Cancel the daemon's in-flight snapshot, if any (#57).
    CancelBackup,
    /// The daemon's schedule config (`<vault>/daemon.json`): sources,
    /// RPO, retention, power policy, signing key (#26 GUI Settings).
    Schedule,
    /// Update the daemon's schedule config. Omitted fields stay
    /// unchanged; the reply is the full updated config. Every field
    /// is serde-defaulted so minimal requests stay forward/backward
    /// compatible (#26 GUI Settings, CLI `limnium schedule --daemon`).
    ScheduleSet {
        #[serde(default)]
        rpo_secs: Option<u64>,
        #[serde(default)]
        add_source: Option<String>,
        #[serde(default)]
        remove_source: Option<String>,
        /// Transfer bandwidth limits + pause windows (#97); omitted
        /// leaves the daemon's current limits untouched.
        #[serde(default)]
        limits: Option<limnium_core::RateLimitConfig>,
        /// Continuous sync config (#94); omitted leaves it untouched.
        #[serde(default)]
        continuous: Option<limnium_core::continuous::ContinuousSyncConfig>,
        /// Partial duplicates monitor update (#96, #111); omitted leaves
        /// it untouched. Serde-defaulted for backward compatibility.
        #[serde(default)]
        duplicates_monitor: Option<limnium_core::duplicates_monitor::DuplicatesMonitorPatch>,
        /// Exclusion rules replacement (#157): global rules when
        /// `source` is `None`, per-source rules otherwise. Omitted
        /// leaves the configured rules untouched.
        #[serde(default)]
        exclusions: Option<ExclusionUpdate>,
        /// Per-source command hooks replacement (#196): omitted leaves
        /// the configured hooks untouched.
        #[serde(default)]
        hooks: Option<Box<HooksUpdate>>,
        /// Scheduled air-gap export update (#209); omitted leaves it
        /// untouched.
        #[serde(default)]
        export: Option<ExportSchedulePatch>,
    },
    /// Run an air-gap export onto the marked volume now (#209): the
    /// schedule's settings apply unless overridden.
    ExportRun {
        #[serde(default)]
        to: Option<String>,
        #[serde(default)]
        rotate: Option<u32>,
        #[serde(default)]
        verify: Option<String>,
    },
    /// Pause or resume the daemon's scheduled snapshot cycles
    /// (`limnium schedule --pause` / `--resume`, menu-bar Pause/Resume).
    /// Persisted in `<vault>/daemon.json`; manual `Backup` requests and
    /// `--once` runs still execute while paused. The reply is the full
    /// updated config. Separate from `ScheduleSet` so older peers that
    /// do not know the command fail loudly instead of silently ignoring
    /// a field.
    PauseSchedule {
        paused: bool,
        /// Optional timed-pause deadline (unix ms). With `paused: true`
        /// the schedule pauses until this instant and then resumes
        /// automatically; `None` keeps the indefinite pause. Ignored
        /// (resume) when `paused` is false or the deadline has passed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until_ms: Option<u64>,
    },
    /// Enable/disable the opt-in macOS APFS local-snapshot hook (#93)
    /// in `<vault>/daemon.json` and the running daemon.
    SetApfsSnapshot {
        enabled: bool,
    },
    Snapshots,
    /// The nested file tree of a snapshot (GUI explorer).
    Tree {
        seq: u64,
    },
    /// Every recorded revision of one path across snapshots.
    FileVersions {
        path: String,
    },
    /// Snapshot-wide search (#113): filenames, paths, metadata, and
    /// opt-in file content across snapshots. The query struct is
    /// serde-defaulted, so minimal requests stay forward-compatible.
    Search {
        query: Box<limnium_core::search::SearchQuery>,
    },
    /// Content-aware version history of one path (#113): consecutive
    /// unchanged snapshots grouped into version runs.
    PathHistory {
        path: String,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        tag: Option<String>,
    },
    /// Persistent search index state (#255).
    IndexStatus,
    /// Build or rebuild the persistent search index (#255).
    IndexBuild,
    /// Remove the persistent search index directory (#255).
    IndexClear,
    /// Build/update the opt-in OCR/PDF extracted-text index (#212).
    IndexExtract {
        options: limnium_core::text_extract::ExtractOptions,
    },
    /// Fetch the pinned semantic embedding model, SHA-256 verified (#212).
    SemanticFetch,
    /// Build/update the opt-in semantic vector index (#212).
    SemanticBuild {
        options: limnium_core::semantic::SemanticBuildOptions,
        model: limnium_core::semantic::SemanticModelSource,
    },
    /// Semantic index state, model, and record counts (#212).
    SemanticStatus,
    /// Remove the vault-local semantic vector index (#212).
    SemanticClear,
    /// Run an on-device sensitive-data classification scan and write the
    /// sealed inventory index (#299).
    ClassifyScan {
        options: Box<limnium_core::classify::ScanOptions>,
    },
    /// Classification index state and counts (#299).
    ClassifyStatus,
    /// Reproducible sensitivity inventory report (#299).
    ClassifyReport,
    /// Restore a snapshot (or `--path` subtree) into `to`.
    Restore {
        seq: u64,
        path: Option<String>,
        to: String,
        overwrite: bool,
        /// `report` or `strict` fidelity mode (#19, #23).
        #[serde(default)]
        fidelity: Option<String>,
    },
    /// Read-only projected retrieval cost for restoring `seq` (or its
    /// `path` subtree) (#203): backs the MCP `restore_plan` tool and
    /// never restores or fetches bytes.
    RestoreEstimate {
        seq: u64,
        #[serde(default)]
        path: Option<String>,
    },
    /// One level of a snapshot's tree (point-in-time `ls`, #19).
    Ls {
        seq: u64,
        #[serde(default)]
        path: Option<String>,
    },
    /// Byte-exact single-file read (`limnium cat`); bytes ride base64 in
    /// the JSON line reply (#19).
    Cat {
        seq: u64,
        path: String,
    },
    /// Manifest-only tree diff between two snapshots (#19).
    Diff {
        from: u64,
        to: u64,
        #[serde(default)]
        path: Option<String>,
    },
    /// Delta restore: overlay `to` onto a tree restored from `from` (#19).
    Sync {
        from: u64,
        to: u64,
        dest: String,
        #[serde(default)]
        delete: bool,
    },
    /// Exact-duplicate and near-duplicate clustering across snapshots
    /// (GUI Review screen; pure vault read).
    Analyze {
        #[serde(default)]
        seqs: Vec<u64>,
        #[serde(default = "default_min_jaccard")]
        min_jaccard: f64,
        #[serde(default = "default_min_containment")]
        min_containment: f64,
        #[serde(default)]
        paths: Vec<String>,
        #[serde(default)]
        memory_budget_bytes: Option<u64>,
    },
    /// Recover original paths for a recovered snapshot from oracle
    /// snapshots (GUI Review summary; pure vault read plus bounded
    /// embedded-date extraction).
    Reconstruct {
        recovered: u64,
        /// Additional recovered sequences for batch reconstruction (#343).
        /// When non-empty, `recovered_seqs` supersedes `recovered`.
        #[serde(default)]
        recovered_seqs: Vec<u64>,
        #[serde(default)]
        oracles: Vec<u64>,
        #[serde(default = "default_min_jaccard")]
        min_jaccard: f64,
        #[serde(default = "default_min_containment")]
        min_containment: f64,
        #[serde(default = "default_true")]
        embedded_dates: bool,
        #[serde(default)]
        paths: Vec<String>,
        #[serde(default)]
        memory_budget_bytes: Option<u64>,
    },
    /// Flat listing of a snapshot for the GUI restore browser.
    RestoreListing {
        seq: u64,
    },
    /// Per-tier stored bytes × the vault's price config → monthly cost
    /// projection (#59), with audit health context.
    Costs,
    /// Merge snapshots into a staging tree under `policy`, writing the
    /// decision report beside it. Losers stay in the vault.
    ConsolidateMerge {
        #[serde(default)]
        seqs: Vec<u64>,
        policy: String,
        to: String,
        #[serde(default = "default_min_jaccard")]
        min_jaccard: f64,
        #[serde(default = "default_min_containment")]
        min_containment: f64,
        #[serde(default)]
        reconstruct: Option<u64>,
        #[serde(default)]
        reconstruct_seqs: Vec<u64>,
        #[serde(default)]
        oracles: Vec<u64>,
        #[serde(default = "default_true")]
        embedded_dates: bool,
        #[serde(default)]
        paths: Vec<String>,
        #[serde(default)]
        memory_budget_bytes: Option<u64>,
        #[serde(default)]
        force: bool,
    },
    /// Cross-vault snapshot copy (#245): copy selected snapshots from
    /// `from_vault` into the target vault (`to`). When the target is
    /// the daemon's own vault the resident handle is used; otherwise
    /// the target is opened exclusively for the duration of the copy.
    Copy {
        from_vault: String,
        to: String,
        #[serde(default)]
        snapshots: Vec<String>,
        #[serde(default)]
        dry_run: bool,
        /// Optional Ed25519 signing identity path overriding the target
        /// vault's configured signing key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signing_key: Option<String>,
    },
    /// Run a resumable slab sync to configured cloud providers now
    /// (#90): dry-run previews cost without uploading; failures are
    /// reported per slab.
    CloudSync {
        /// Provider ids (empty = every configured provider).
        #[serde(default)]
        providers: Vec<String>,
        #[serde(default)]
        dry_run: bool,
        /// List remote objects and skip bytes already present (default
        /// true; set false to force uploads).
        #[serde(default)]
        resume: Option<bool>,
        /// Allow syncing slabs to a retrieval-class (cold) provider.
        #[serde(default)]
        allow_archive: bool,
        /// Cap uploads for this run.
        #[serde(default)]
        max_objects: Option<usize>,
    },
    /// Configure scheduled cloud sync (after snapshot/prune) in
    /// `<vault>/daemon.json`.
    CloudSyncSchedule {
        enabled: bool,
        #[serde(default)]
        providers: Vec<String>,
        #[serde(default)]
        max_objects_per_run: Option<usize>,
        #[serde(default)]
        bytes_per_second: Option<u64>,
        #[serde(default)]
        resume: Option<bool>,
        #[serde(default)]
        allow_archive: Option<bool>,
    },
    /// Configured providers, counters, egress ledger, and the daemon's
    /// cloud-sync schedule (#90 GUI Settings).
    ProviderList,
    /// Add or replace a provider endpoint in `<vault>/providers.json`
    /// (#90 GUI Settings). Only endpoint config and credential
    /// references travel over IPC — never secret values.
    ProviderSet {
        endpoint: Box<limnium_core::provider_route::ProviderEndpoint>,
        /// Allow cold/archive replicas in routed reads.
        #[serde(default)]
        allow_archive: bool,
    },
    /// Remove a provider endpoint from `<vault>/providers.json`.
    ProviderRemove {
        id: String,
    },
    /// Test connectivity and credentials for a configured provider (#90).
    ProviderTest {
        id: String,
        /// Round-trip a tiny probe object (PUT + HEAD + DELETE).
        #[serde(default)]
        write_probe: bool,
    },
    /// Validate the bucket/collection layout, optionally creating the
    /// bucket/collection (#90).
    ProviderBootstrap {
        id: String,
        /// Create the bucket/collection when it does not exist.
        #[serde(default)]
        create_bucket: bool,
    },
    /// Run a BLAKE3 drop verification (all drops or a deterministic sample)
    /// and persist the result in `<vault>/health.json` (#6, #26).
    /// With `frames: true`, run the frame-level LMSK v2 audit instead (#58).
    /// The scrub fields are optional and serde-defaulted for backward
    /// compatibility (#6): `scrub` is `full` / `sample` / `hashes`.
    Verify {
        sample: Option<usize>,
        seed: u64,
        #[serde(default)]
        frames: bool,
        #[serde(default)]
        scrub: Option<String>,
        #[serde(default)]
        percent: Option<f64>,
        #[serde(default)]
        max_retrieval_gb: Option<f64>,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        repair: bool,
    },
    /// Read-only catalog anchor verification status (#203): whether an
    /// anchor exists and whether it verifies against the live catalog.
    /// Never signs, records, or raises alerts.
    AnchorStatus,
    /// Automated restore fire drill (#112): restore sampled files into
    /// an isolated scratch directory, verify BLAKE3 content and metadata
    /// against the snapshot manifest, and return the pass/fail report
    /// with RPO/RTO timing. Never mutates the vault.
    Drill {
        #[serde(default)]
        seq: Option<u64>,
        #[serde(default = "default_drill_seed")]
        seed: u64,
        #[serde(default = "default_drill_sample")]
        sample: usize,
        #[serde(default)]
        rpo_target_ms: Option<u64>,
        #[serde(default)]
        rto_target_ms: Option<u64>,
    },
    /// Live-directory space scan (`limnium space scan`; #95, #110).
    SpaceScan {
        path: String,
        #[serde(default)]
        summary_depth: Option<usize>,
        #[serde(default = "default_space_top")]
        top: usize,
        #[serde(default)]
        max_depth: Option<usize>,
        #[serde(default)]
        max_entries: Option<usize>,
    },
    /// Snapshot history view (`limnium space history`).
    SpaceHistory {
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        limit: Option<usize>,
    },
    /// Time-travel diff between two snapshots (`limnium space diff`).
    SpaceDiff {
        from: u64,
        to: u64,
        #[serde(default)]
        path: Option<String>,
        #[serde(default = "default_space_top")]
        top: usize,
    },
    /// Snapshot tree scan (`limnium space snapshot`).
    SpaceSnapshot {
        #[serde(default)]
        seq: Option<u64>,
        #[serde(default)]
        summary_depth: Option<usize>,
        #[serde(default = "default_space_top")]
        top: usize,
    },
    /// Well-known local media library discovery (`limnium space
    /// libraries`; #95, #110). Probes `home` (or the daemon's home when
    /// omitted) for existing Photos/Music library directories.
    SpaceLibraries {
        #[serde(default)]
        home: Option<String>,
    },
    /// Smart junk / old / large-file discovery (`limnium space junk`;
    /// #132). Read-only; with `plan`, the daemon also builds a safe
    /// cleanup plan for the discovered candidate files (never moves
    /// anything) and returns it under `plan` alongside the report.
    SpaceJunk {
        #[serde(default)]
        paths: Vec<String>,
        #[serde(default = "default_junk_min_age_days")]
        min_age_days: u64,
        #[serde(default = "default_junk_large_file_bytes")]
        large_file_bytes: u64,
        #[serde(default)]
        max_entries: Option<usize>,
        #[serde(default)]
        max_depth: Option<usize>,
        #[serde(default)]
        categories: Vec<limnium_core::junk::JunkCategory>,
        #[serde(default = "default_true")]
        include_hidden: bool,
        #[serde(default)]
        now_ms: Option<u64>,
        #[serde(default)]
        plan: bool,
        #[serde(default)]
        backup: bool,
        #[serde(default)]
        tag: Option<String>,
    },
    /// Read-only reclaim simulation (`limnium reclaim simulate`; #110).
    /// Never prunes, moves, tiers, or writes anything. All fields are
    /// serde-defaulted so a minimal request simulates an empty policy.
    SpaceReclaim {
        #[serde(default)]
        retention: limnium_core::RetentionPolicy,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        candidates: Vec<limnium_core::space::CleanupCandidate>,
        #[serde(default)]
        tier_policy: Option<limnium_core::TierPolicy>,
        #[serde(default)]
        free_bytes: Option<u64>,
        #[serde(default)]
        capacity_bytes: Option<u64>,
        #[serde(default)]
        growth_window: Option<usize>,
        #[serde(default)]
        now_ms: Option<u64>,
    },
    /// Safe cleanup plan over the daemon (`limnium reclaim cleanup`; #95,
    /// #110). Never moves files. With `backup`, the daemon snapshots
    /// `source` into the vault before fingerprinting candidates so the
    /// plan stays restorable.
    SpaceCleanupPlan {
        source: String,
        #[serde(default)]
        candidates: Vec<limnium_core::space::CleanupCandidate>,
        /// Default reason for candidates that carry none (mirrors
        /// `limnium reclaim cleanup --reason`).
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        selector: Option<String>,
        #[serde(default)]
        backup: bool,
        #[serde(default)]
        tag: Option<String>,
        #[serde(default)]
        dry_run: bool,
    },
    /// Execute a reviewed safe cleanup plan (`limnium reclaim execute`).
    /// `confirm` must equal `plan.plan_id` unless `dry_run`; the daemon
    /// revalidates the plan digest and every file before moving anything
    /// to Trash.
    SpaceCleanupExecute {
        plan: limnium_core::space::CleanupPlan,
        #[serde(default)]
        confirm: Option<String>,
        #[serde(default)]
        trash_dir: Option<String>,
        #[serde(default)]
        dry_run: bool,
    },
    /// Restore a cleanup plan's pre-cleanup vault backup snapshot
    /// (`limnium reclaim undo`).
    SpaceCleanupUndo {
        plan: limnium_core::space::CleanupPlan,
        to: String,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        overwrite: bool,
    },
    /// Exact-duplicate-only cleanup plan (`limnium duplicates cleanup`;
    /// #96, #111). Live paths only; near/perceptual clusters and snapshot
    /// copies are never selected (Trust law).
    DuplicatesCleanupPlan {
        #[serde(default)]
        paths: Vec<String>,
        #[serde(default)]
        policy: Option<String>,
        #[serde(default = "default_min_jaccard")]
        min_jaccard: f64,
        #[serde(default)]
        chunk_kb: Option<u32>,
        #[serde(default)]
        min_file_size: u64,
        #[serde(default)]
        max_file_size: Option<u64>,
        #[serde(default)]
        extensions: Vec<String>,
        #[serde(default = "default_perceptual_enabled")]
        perceptual: bool,
        #[serde(default = "default_perceptual_distance")]
        perceptual_max_distance: u32,
        #[serde(default)]
        max_files: Option<usize>,
        #[serde(default)]
        backup: bool,
        #[serde(default)]
        tag: Option<String>,
        #[serde(default)]
        dry_run: bool,
    },
    /// Duplicate/similarity scan over live paths and/or vault snapshots
    /// (`limnium duplicates scan`; #96, #111).
    DuplicatesScan {
        #[serde(default)]
        paths: Vec<String>,
        #[serde(default)]
        from_snapshots: bool,
        #[serde(default)]
        include_snapshots: bool,
        #[serde(default)]
        seqs: Vec<u64>,
        #[serde(default = "default_min_jaccard")]
        min_jaccard: f64,
        #[serde(default)]
        chunk_kb: Option<u32>,
        #[serde(default)]
        min_file_size: u64,
        #[serde(default)]
        max_file_size: Option<u64>,
        #[serde(default)]
        extensions: Vec<String>,
        #[serde(default = "default_perceptual_enabled")]
        perceptual: bool,
        #[serde(default = "default_perceptual_distance")]
        perceptual_max_distance: u32,
        #[serde(default)]
        max_files: Option<usize>,
        #[serde(default)]
        only_exact: bool,
        #[serde(default)]
        top_clusters: Option<usize>,
    },
    /// Run one recurring duplicates monitor tick from `daemon.json`
    /// (`limnium duplicates monitor`; #96, #111). `now_ms` injects a
    /// clock; `force` ignores the configured interval. The reply is the
    /// deterministic monitor report.
    DuplicatesMonitorRun {
        #[serde(default)]
        force: bool,
        #[serde(default)]
        now_ms: Option<u64>,
    },
    /// Notification / alerting config plus the recent alert-center
    /// records (#91).
    Notifications,
    /// Update the notification config. Omitted fields stay unchanged;
    /// the reply mirrors [`Request::Notifications`].
    NotificationsSet {
        #[serde(default)]
        add_webhook: Option<limnium_core::notify::WebhookConfig>,
        #[serde(default)]
        remove_webhook: Option<String>,
        #[serde(default)]
        clear_webhooks: Option<bool>,
    },
    /// Send a test alert through the configured webhooks (#91). `kind`
    /// defaults to `test`; the reply carries per-webhook outcomes.
    NotifyTest {
        #[serde(default)]
        kind: Option<String>,
    },
    /// List scoped share token metadata (#250); never secrets or hashes.
    ServeTokens,
    /// Create (`add`) or revoke (`revoke`) a scoped share token (#250).
    ServeTokenUpdate {
        /// `add` or `revoke`.
        action: String,
        label: String,
        #[serde(default)]
        write: bool,
        #[serde(default)]
        snapshots: Vec<u64>,
        #[serde(default)]
        path_prefix: Option<String>,
        #[serde(default)]
        expires_ms: Option<u64>,
    },
    /// Resolved declarative policy view (#114): source, sections,
    /// what-if projection, guardrail status, and maintenance state. All
    /// fields are serde-defaulted for forward/backward compatibility.
    Policy {
        #[serde(default = "default_policy_years")]
        years: u32,
        #[serde(default)]
        growth_bytes: u64,
        #[serde(default)]
        restore_bytes: u64,
    },
    /// Validate the resolved policy and report its guardrail status (#114).
    PolicyValidate,
    /// Explain the resolved policy and project its effects (#114).
    PolicyExplain {
        #[serde(default = "default_policy_years")]
        years: u32,
        #[serde(default)]
        growth_bytes: u64,
        #[serde(default)]
        restore_bytes: u64,
    },
    /// Dry-run what-if plan (#114); `enforce` refuses on guardrail breach.
    PolicyPlan {
        #[serde(default = "default_policy_years")]
        years: u32,
        #[serde(default)]
        growth_bytes: u64,
        #[serde(default)]
        restore_bytes: u64,
        #[serde(default)]
        enforce: bool,
    },
    /// Apply a policy document (or the resolved policy when omitted) to
    /// the vault configs after guardrail validation (#114). `dry_run`
    /// returns the plan without writing any file.
    PolicyApply {
        #[serde(default)]
        policy: Option<Box<limnium_core::policy::Policy>>,
        #[serde(default)]
        dry_run: bool,
    },
    /// Reload `<vault>/policy.json` from disk into the daemon (#114).
    PolicyReload,
    /// Run due policy maintenance actions now (#114). `now_ms` injects a
    /// clock for tests/forecasts; `force` ignores cadence;
    /// `confirm_destructive` overrides `guardrails.dry_run_destructive`.
    PolicyRun {
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        confirm_destructive: bool,
        #[serde(default)]
        now_ms: Option<u64>,
    },
    /// Migrate legacy configs into `<vault>/policy.json` (#114).
    PolicyMigrate {
        #[serde(default)]
        write: bool,
    },
    /// List legal holds on snapshots (`daemon.json` `retention.hold`).
    Holds,
    /// Add/remove legal holds on snapshots (#115). Dry-run reports the
    /// change without writing.
    HoldsSet {
        #[serde(default)]
        add: Vec<u64>,
        #[serde(default)]
        remove: Vec<u64>,
        #[serde(default)]
        dry_run: bool,
    },
    /// Current AI provider config (`<vault>/ai.json`) with the endpoint
    /// redacted and credential references shown as refs only (never
    /// secret values).
    AiConfigGet,
    /// Partial AI provider config update. Omitted fields stay unchanged;
    /// `api_key_ref` accepts only `env:NAME` or `file:PATH` references
    /// (raw secrets are refused) and `clear_api_key_ref` drops the
    /// reference. Validation uses the core `AiConfig` rules.
    AiConfigSet {
        #[serde(default)]
        endpoint: Option<String>,
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        api_key_ref: Option<String>,
        #[serde(default)]
        clear_api_key_ref: bool,
        #[serde(default)]
        max_output_tokens: Option<u32>,
        #[serde(default)]
        timeout_secs: Option<u64>,
        #[serde(default)]
        input_cost_per_million_usd: Option<f64>,
        #[serde(default)]
        output_cost_per_million_usd: Option<f64>,
        #[serde(default)]
        allow_insecure_http: Option<bool>,
        #[serde(default)]
        json_mode: Option<bool>,
        #[serde(default)]
        max_requests_per_call: Option<u32>,
        #[serde(default)]
        temperature: Option<f64>,
    },
    /// Tiny deterministic connectivity check against the configured model
    /// endpoint (`limnium ai test`). `dry_run` previews the request
    /// without sending anything or resolving the credential.
    AiTest {
        #[serde(default)]
        dry_run: bool,
    },
    /// Read-only Q&A over deterministic vault/space metadata context
    /// (`limnium ai ask`). Never sends file contents. Optional bounded
    /// conversation `history`, the read-only metadata `tools` toggle,
    /// and `stream` are serde-defaulted so older requests without them
    /// still parse. With `stream: true` the daemon replies with
    /// newline-delimited JSON frames on the same connection: zero or
    /// more `{"ok":true,"delta":"<text>"}` frames followed by one final
    /// `{"ok":true,"result":<AiAskReport>}` (or `{"ok":false,"error":...}`)
    /// frame; the connection then continues normally.
    AiAsk {
        #[serde(default)]
        question: String,
        #[serde(default)]
        include_vault: bool,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        history: Vec<limnium_core::ai::AskHistoryTurn>,
        #[serde(default)]
        tools: bool,
        #[serde(default)]
        stream: bool,
    },
    /// Advisory duplicate-cluster review over a live and/or vault
    /// snapshot scan (`limnium ai duplicates`). Read-only: never deletes
    /// or moves files. Snapshot flags mirror `duplicates scan`:
    /// `from_snapshots` scans snapshots instead of live paths,
    /// `include_snapshots` adds snapshot files to live paths, and
    /// `seqs` narrows the snapshot set (empty = all).
    AiDuplicates {
        #[serde(default)]
        paths: Vec<String>,
        #[serde(default)]
        from_snapshots: bool,
        #[serde(default)]
        include_snapshots: bool,
        #[serde(default)]
        seqs: Vec<u64>,
        #[serde(default = "default_min_jaccard")]
        min_jaccard: f64,
        #[serde(default)]
        chunk_kb: Option<u32>,
        #[serde(default)]
        min_file_size: u64,
        #[serde(default)]
        max_file_size: Option<u64>,
        #[serde(default)]
        extensions: Vec<String>,
        #[serde(default = "default_perceptual_enabled")]
        perceptual: bool,
        #[serde(default = "default_perceptual_distance")]
        perceptual_max_distance: u32,
        #[serde(default)]
        max_files: Option<usize>,
        #[serde(default = "default_ai_review_clusters")]
        max_clusters: usize,
        #[serde(default = "default_ai_review_members")]
        max_members_per_cluster: usize,
        #[serde(default = "default_ai_review_prompt_bytes")]
        max_prompt_bytes: usize,
        #[serde(default)]
        dry_run: bool,
    },
    /// Inventory a folder (metadata only) and ask the configured model
    /// for a validated organize plan (`limnium ai organize plan`). Never
    /// touches files.
    AiOrganizePlan {
        #[serde(default)]
        root: String,
        #[serde(default)]
        max_files: Option<usize>,
        #[serde(default)]
        dry_run: bool,
    },
    /// Apply a reviewed organize plan over IPC. `confirm` must equal
    /// `plan.plan_id` exactly; the core revalidates the digest and every
    /// file, takes a pre-organize vault snapshot by default, and records
    /// a journal for undo.
    AiOrganizeApply {
        plan: limnium_core::organize::OrganizePlan,
        #[serde(default)]
        confirm: Option<String>,
        #[serde(default)]
        no_backup: bool,
        #[serde(default)]
        tag: Option<String>,
        /// Display path of the originating plan file (used only in the
        /// undo instruction).
        #[serde(default)]
        plan_file: Option<String>,
    },
    /// Reverse the journaled moves for an organize plan
    /// (`limnium ai organize undo`).
    AiOrganizeUndo {
        plan: limnium_core::organize::OrganizePlan,
    },
    /// Read-only recovery-media plan (`limnium recovery media` without
    /// `--confirm`): hashes the installer image, classifies the target
    /// device/file, checks capacity and the optional kit directory, and
    /// derives the deterministic `plan_id`. Never writes anything.
    RecoveryMediaPlan {
        image: String,
        device: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kit_to: Option<String>,
    },
    /// Confirmed recovery-media write (`limnium recovery media --confirm
    /// <plan_id>`): recomputes the plan, requires `confirm` to equal
    /// `plan_id`, writes the image to the target, reads it back to
    /// verify (unless `verify` is false), and optionally writes the
    /// recovery kit under `<kit_to>/limnium-recovery`.
    RecoveryMediaWrite {
        image: String,
        device: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kit_to: Option<String>,
        confirm: String,
        #[serde(default = "default_true")]
        verify: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bin_dir: Option<String>,
    },
    Shutdown,
}

fn default_ai_review_clusters() -> usize {
    limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_CLUSTERS
}

fn default_ai_review_members() -> usize {
    limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_MEMBERS
}

fn default_ai_review_prompt_bytes() -> usize {
    limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES
}

fn default_policy_years() -> u32 {
    3
}

fn default_drill_seed() -> u64 {
    42
}

fn default_drill_sample() -> usize {
    8
}

fn default_space_top() -> usize {
    limnium_core::space::DEFAULT_TOP
}

fn default_junk_min_age_days() -> u64 {
    limnium_core::junk::DEFAULT_MIN_AGE_DAYS
}

fn default_junk_large_file_bytes() -> u64 {
    limnium_core::junk::DEFAULT_LARGE_FILE_BYTES
}

fn default_true() -> bool {
    true
}

fn default_min_jaccard() -> f64 {
    limnium_core::duplicates::DEFAULT_MIN_JACCARD
}

fn default_min_containment() -> f64 {
    limnium_core::DEFAULT_MIN_CONTAINMENT
}

fn default_perceptual_enabled() -> bool {
    true
}

fn default_perceptual_distance() -> u32 {
    limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE
}

/// One daemon reply.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Reply {
    pub fn ok(value: Value) -> Self {
        Self {
            ok: true,
            result: Some(value),
            error: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(message.into()),
        }
    }
}

#[must_use]
pub fn socket_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(SOCKET_FILE)
}

/// Standard base64 (RFC 4648, padded) — the transport encoding for
/// `Cat` replies over the JSON-line IPC. Not a security boundary.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(b2 & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Decode canonical padded base64 (`None` on malformed input).
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let last_chunk = bytes.len() / 4;
    let mut out = Vec::with_capacity(last_chunk * 3);
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let is_last = index + 1 == last_chunk;
        let a = value(chunk[0])?;
        let b = value(chunk[1])?;
        let c = if chunk[2] == b'=' {
            None
        } else {
            Some(value(chunk[2])?)
        };
        let d = if chunk[3] == b'=' {
            None
        } else {
            Some(value(chunk[3])?)
        };
        match (c, d) {
            (None, None) => {
                if !is_last {
                    return None;
                }
                out.push((a << 2) | (b >> 4));
            }
            (Some(c), None) => {
                if !is_last {
                    return None;
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (Some(c), Some(d)) => {
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
            (None, Some(_)) => return None,
        }
    }
    Some(out)
}

/// FNV-1a 64-bit — the vault identity in the Windows pipe name. Not
/// cryptographic by design: it only has to be deterministic and short,
/// so no crypto dependency is pulled in (#55). Its vectors are tested
/// on every platform (determinism law), hence the targeted allow on
/// the Unix builds that never derive a pipe name.
#[cfg_attr(not(windows), allow(dead_code))]
#[must_use]
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Named pipe for `vault_dir`: `\\.\pipe\limnium-<hash>` where `<hash>`
/// is FNV-1a 64 of the canonicalized lowercased vault path. Daemon and
/// clients derive the same name independently — no pipe file exists on
/// disk, and different vaults never collide (#55).
#[cfg(windows)]
#[must_use]
pub fn pipe_name(vault_dir: &Path) -> String {
    let canonical = std::fs::canonicalize(vault_dir).unwrap_or_else(|_| vault_dir.to_path_buf());
    let lowered = canonical.to_string_lossy().to_lowercase();
    format!(r"\\.\pipe\limnium-{:016x}", fnv1a64(lowered.as_bytes()))
}

/// Serialize one request as a JSON line (newline-terminated).
fn request_line(request: &Request) -> std::io::Result<String> {
    let mut line = serde_json::to_string(request)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    line.push('\n');
    Ok(line)
}

/// Parse one reply line; an empty reply means the daemon hung up.
fn parse_reply(response: &str) -> std::io::Result<Reply> {
    if response.trim().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "daemon closed the connection without a reply",
        ));
    }
    serde_json::from_str(response)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

/// Client side: send one request, read one reply (Unix socket).
#[cfg(unix)]
pub fn call(vault_dir: &Path, request: &Request) -> std::io::Result<Reply> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(socket_path(vault_dir))?;
    stream.set_read_timeout(Some(Duration::from_secs(600)))?;
    let line = request_line(request)?;
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    reader.read_line(&mut response)?;
    parse_reply(&response)
}

/// Client side: send one request, read one reply (named pipe, #55).
#[cfg(windows)]
pub fn call(vault_dir: &Path, request: &Request) -> std::io::Result<Reply> {
    let mut stream = crate::pipe::connect(&pipe_name(vault_dir))?;
    let line = request_line(request)?;
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    reader.read_line(&mut response)?;
    parse_reply(&response)
}

#[cfg(not(any(unix, windows)))]
pub fn call(vault_dir: &Path, _request: &Request) -> std::io::Result<Reply> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "daemon IPC is not available on this platform (socket would be {})",
            socket_path(vault_dir).display()
        ),
    ))
}

/// Read newline-delimited streaming reply frames: each
/// `{"ok":true,"delta":"<text>"}` frame is forwarded to `on_delta` as it
/// arrives; the first frame without a string `delta` is parsed as the
/// final [`Reply`] (`{"ok":true,"result":...}` or `{"ok":false,"error":...}`).
#[cfg(any(unix, windows))]
fn read_streaming_reply(
    reader: &mut impl BufRead,
    on_delta: &mut dyn FnMut(&str),
) -> std::io::Result<Reply> {
    loop {
        let mut response = String::new();
        if reader.read_line(&mut response)? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "daemon closed the connection without a reply",
            ));
        }
        if response.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(&response)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        if let Some(delta) = value.get("delta").and_then(Value::as_str) {
            on_delta(delta);
            continue;
        }
        return serde_json::from_value::<Reply>(value)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()));
    }
}

/// Client side: send one request and read newline-delimited reply frames
/// (Unix socket). `{"ok":true,"delta":"<text>"}` frames are forwarded to
/// `on_delta` as they arrive; the final frame is returned as a [`Reply`].
/// Used for `Request::AiAsk { stream: true, .. }`.
#[cfg(unix)]
pub fn call_streaming(
    vault_dir: &Path,
    request: &Request,
    on_delta: &mut dyn FnMut(&str),
) -> std::io::Result<Reply> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(socket_path(vault_dir))?;
    stream.set_read_timeout(Some(Duration::from_secs(600)))?;
    let line = request_line(request)?;
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    read_streaming_reply(&mut reader, on_delta)
}

/// Client side: send one request and read newline-delimited reply frames
/// (named pipe, #55). See the Unix variant for the frame protocol.
#[cfg(windows)]
pub fn call_streaming(
    vault_dir: &Path,
    request: &Request,
    on_delta: &mut dyn FnMut(&str),
) -> std::io::Result<Reply> {
    let mut stream = crate::pipe::connect(&pipe_name(vault_dir))?;
    let line = request_line(request)?;
    stream.write_all(line.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    read_streaming_reply(&mut reader, on_delta)
}

#[cfg(not(any(unix, windows)))]
pub fn call_streaming(
    vault_dir: &Path,
    _request: &Request,
    _on_delta: &mut dyn FnMut(&str),
) -> std::io::Result<Reply> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "daemon IPC is not available on this platform (socket would be {})",
            socket_path(vault_dir).display()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a64_is_stable_and_spreads() {
        // FNV-1a 64 reference vectors.
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn base64_roundtrips_padded_and_binary_payloads() {
        for payload in [
            &b""[..],
            &b"f"[..],
            &b"fo"[..],
            &b"foo"[..],
            &b"\x00\xff\x10\x80binary"[..],
        ] {
            let encoded = base64_encode(payload);
            assert_eq!(base64_decode(&encoded).as_deref(), Some(payload));
        }
        assert_eq!(base64_encode(b"foobar\n"), "Zm9vYmFyCg==");
        assert_eq!(base64_decode("Zm9="), Some(b"fo".to_vec()));
        assert!(base64_decode("not base64!").is_none());
        assert!(base64_decode("====").is_none());
        assert!(base64_decode("Zm9!").is_none());
        assert!(
            base64_decode("Zm9=AAAA").is_none(),
            "padding in a non-final chunk is invalid"
        );
    }

    #[test]
    fn legacy_verify_request_json_defaults_scrub_fields() {
        let request: Request =
            serde_json::from_str(r#"{"cmd":"verify","sample":8,"seed":42,"frames":false}"#)
                .expect("legacy verify request must deserialize");
        match request {
            Request::Verify {
                sample,
                seed,
                frames,
                scrub,
                percent,
                max_retrieval_gb,
                dry_run,
                repair,
            } => {
                assert_eq!(sample, Some(8));
                assert_eq!(seed, 42);
                assert!(!frames, "frames defaults to false");
                assert!(scrub.is_none(), "scrub defaults to None");
                assert!(percent.is_none(), "percent defaults to None");
                assert!(max_retrieval_gb.is_none(), "cap defaults to None");
                assert!(!dry_run, "dry_run defaults to false");
                assert!(!repair, "repair defaults to false");
            }
            other => panic!("expected Verify, got {other:?}"),
        }
    }

    #[test]
    fn copy_request_serializes_kebab_case_with_defaults() {
        let request: Request =
            serde_json::from_str(r#"{"cmd":"copy","from_vault":"/a","to":"/b"}"#)
                .expect("minimal copy request");
        match request {
            Request::Copy {
                from_vault,
                to,
                snapshots,
                dry_run,
                signing_key,
            } => {
                assert_eq!(from_vault, "/a");
                assert_eq!(to, "/b");
                assert_eq!(snapshots.len(), 0);
                assert!(!dry_run);
                assert!(signing_key.is_none());
            }
            other => panic!("expected Copy, got {other:?}"),
        }
        let full = Request::Copy {
            from_vault: "/a".to_string(),
            to: "/b".to_string(),
            snapshots: vec!["latest".to_string()],
            dry_run: true,
            signing_key: Some("/keys/sign.pem".to_string()),
        };
        let text = serde_json::to_string(&full).expect("serialize copy");
        assert!(text.contains(r#""cmd":"copy""#), "{text}");
        assert!(text.contains(r#""dry_run":true"#), "{text}");
        let again: Request = serde_json::from_str(&text).expect("roundtrip copy");
        match again {
            Request::Copy {
                snapshots,
                dry_run,
                signing_key,
                ..
            } => {
                assert_eq!(snapshots, vec!["latest".to_string()]);
                assert!(dry_run);
                assert_eq!(signing_key.as_deref(), Some("/keys/sign.pem"));
            }
            other => panic!("expected Copy, got {other:?}"),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn schedule_requests_serialize_kebab_case_and_default_fields() {
        let request: Request = serde_json::from_str(r#"{"cmd":"schedule"}"#).expect("schedule get");
        assert!(matches!(request, Request::Schedule));
        let set: Request = serde_json::from_str(r#"{"cmd":"schedule-set","rpo_secs":900}"#)
            .expect("minimal schedule-set");
        match set {
            Request::ScheduleSet {
                rpo_secs,
                add_source,
                remove_source,
                limits,
                continuous,
                duplicates_monitor,
                exclusions,
                hooks,
                export: None,
            } => {
                assert_eq!(rpo_secs, Some(900));
                assert!(add_source.is_none(), "add_source defaults to None");
                assert!(remove_source.is_none(), "remove_source defaults to None");
                assert!(limits.is_none(), "limits defaults to None");
                assert!(continuous.is_none(), "continuous defaults to None");
                assert!(
                    duplicates_monitor.is_none(),
                    "duplicates_monitor defaults to None"
                );
                assert!(exclusions.is_none(), "exclusions defaults to None");
                assert!(hooks.is_none(), "hooks defaults to None");
            }
            other => panic!("expected ScheduleSet, got {other:?}"),
        }
        let continuous = limnium_core::continuous::ContinuousSyncConfig::from_secs(45);
        let monitor_patch = limnium_core::duplicates_monitor::DuplicatesMonitorPatch {
            enabled: Some(true),
            interval_secs: Some(600),
            paths: Some(vec!["/data/pictures".into()]),
            min_file_size: Some(1024),
            include_perceptual: Some(false),
            max_files: Some(100),
        };
        let full = Request::ScheduleSet {
            rpo_secs: None,
            add_source: Some("/data".to_string()),
            remove_source: Some("/old".to_string()),
            limits: Some(limnium_core::RateLimitConfig {
                upload_bps: Some(4096),
                download_bps: None,
                burst_bytes: Some(1024),
                pause_windows: vec![limnium_core::parse_pause_window("22:00-06:00").unwrap()],
            }),
            continuous: Some(continuous.clone()),
            duplicates_monitor: Some(monitor_patch.clone()),
            hooks: None,
            exclusions: Some(ExclusionUpdate {
                source: Some("/data".to_string()),
                exclusions: limnium_core::exclusions::ExclusionRules {
                    patterns: vec!["*.iso".to_string(), "node_modules/".to_string()],
                    min_size: Some(1024),
                    max_size: Some(2_000_000),
                },
            }),
            export: None,
        };
        let line = serde_json::to_string(&full).expect("serialize");
        assert!(line.contains(r#""cmd":"schedule-set""#), "{line}");
        assert!(line.contains(r#""add_source":"/data""#), "{line}");
        assert!(line.contains(r#""upload_bps":4096"#), "{line}");
        assert!(line.contains(r#""debounce_secs":45"#), "{line}");
        assert!(line.contains(r#""duplicates_monitor""#), "{line}");
        assert!(
            line.contains(r#""patterns":["*.iso","node_modules/"]"#),
            "{line}"
        );
        assert!(line.contains(r#""source":"/data""#), "{line}");
        let back: Request = serde_json::from_str(&line).expect("roundtrip");
        match back {
            Request::ScheduleSet {
                limits: Some(l),
                continuous: Some(c),
                duplicates_monitor: Some(m),
                exclusions: Some(e),
                ..
            } => {
                assert_eq!(l.upload_bps, Some(4096));
                assert_eq!(l.pause_windows.len(), 1);
                assert_eq!(c, continuous);
                assert_eq!(m, monitor_patch);
                assert_eq!(e.source.as_deref(), Some("/data"));
                assert_eq!(e.exclusions.patterns, vec!["*.iso", "node_modules/"]);
                assert_eq!(e.exclusions.min_size, Some(1024));
                assert_eq!(e.exclusions.max_size, Some(2_000_000));
            }
            other => panic!("expected ScheduleSet with limits, got {other:?}"),
        }
        // Exclusion updates with no source target the global rules.
        let global: Request = serde_json::from_str(
            r#"{"cmd":"schedule-set","exclusions":{"patterns":["*.tmp"],"max_size":99}}"#,
        )
        .expect("global exclusion update");
        match global {
            Request::ScheduleSet {
                exclusions: Some(update),
                ..
            } => {
                assert!(
                    update.source.is_none(),
                    "no source targets the global rules"
                );
                assert_eq!(update.exclusions.patterns, vec!["*.tmp"]);
                assert_eq!(update.exclusions.max_size, Some(99));
            }
            other => panic!("expected ScheduleSet exclusions, got {other:?}"),
        }
        // Backup carries optional one-shot exclusions; legacy requests
        // without the field still deserialize.
        let backup: Request =
            serde_json::from_str(r#"{"cmd":"backup"}"#).expect("legacy backup request");
        match backup {
            Request::Backup { exclusions } => assert!(exclusions.is_none()),
            other => panic!("expected Backup, got {other:?}"),
        }
        let backup_with = serde_json::to_string(&Request::Backup {
            exclusions: Some(limnium_core::exclusions::ExclusionRules::from_patterns([
                "*.iso",
            ])),
        })
        .expect("serialize backup with exclusions");
        let back: Request = serde_json::from_str(&backup_with).expect("roundtrip backup");
        match back {
            Request::Backup {
                exclusions: Some(rules),
            } => assert_eq!(rules.patterns, vec!["*.iso"]),
            other => panic!("expected Backup with exclusions, got {other:?}"),
        }
        let monitor_run: Request =
            serde_json::from_str(r#"{"cmd":"duplicates-monitor-run","force":true}"#)
                .expect("monitor run");
        match monitor_run {
            Request::DuplicatesMonitorRun { force, now_ms } => {
                assert!(force);
                assert!(now_ms.is_none());
            }
            other => panic!("expected DuplicatesMonitorRun, got {other:?}"),
        }
        let monitor_run_line = serde_json::to_string(&Request::DuplicatesMonitorRun {
            force: false,
            now_ms: Some(42),
        })
        .expect("serialize monitor run");
        assert!(
            monitor_run_line.contains(r#""cmd":"duplicates-monitor-run""#),
            "{monitor_run_line}"
        );
        assert!(
            monitor_run_line.contains(r#""now_ms":42"#),
            "{monitor_run_line}"
        );
        let apfs: Request = serde_json::from_str(r#"{"cmd":"set-apfs-snapshot","enabled":true}"#)
            .expect("apfs toggle");
        match apfs {
            Request::SetApfsSnapshot { enabled } => assert!(enabled),
            other => panic!("expected SetApfsSnapshot, got {other:?}"),
        }
        let apfs_line = serde_json::to_string(&Request::SetApfsSnapshot { enabled: false })
            .expect("serialize apfs");
        assert!(
            apfs_line.contains(r#""cmd":"set-apfs-snapshot""#),
            "{apfs_line}"
        );
        let pause: Request = serde_json::from_str(r#"{"cmd":"pause-schedule","paused":true}"#)
            .expect("pause schedule");
        match pause {
            Request::PauseSchedule { paused, until_ms } => {
                assert!(paused);
                assert_eq!(until_ms, None);
            }
            other => panic!("expected PauseSchedule, got {other:?}"),
        }
        let timed_line = serde_json::to_string(&Request::PauseSchedule {
            paused: true,
            until_ms: Some(1234),
        })
        .expect("serialize timed pause");
        assert!(timed_line.contains(r#""until_ms":1234"#), "{timed_line}");
        match serde_json::from_str::<Request>(&timed_line).expect("parse timed") {
            Request::PauseSchedule { paused, until_ms } => {
                assert!(paused);
                assert_eq!(until_ms, Some(1234));
            }
            other => panic!("expected PauseSchedule, got {other:?}"),
        }
        let resume_line = serde_json::to_string(&Request::PauseSchedule {
            paused: false,
            until_ms: None,
        })
        .expect("serialize resume");
        assert!(
            resume_line.contains(r#""cmd":"pause-schedule""#)
                && resume_line.contains(r#""paused":false"#),
            "{resume_line}"
        );
    }

    #[test]
    fn provider_requests_roundtrip() {
        let list = Request::ProviderList;
        let line = serde_json::to_string(&list).expect("serialize");
        assert!(line.contains(r#""cmd":"provider-list""#), "{line}");
        assert!(matches!(
            serde_json::from_str::<Request>(&line).expect("parse"),
            Request::ProviderList
        ));

        let set = Request::ProviderSet {
            endpoint: Box::new(limnium_core::provider_route::ProviderEndpoint {
                id: "b2".to_string(),
                transport: limnium_core::provider_route::ProviderTransport::WebDav(
                    limnium_core::webdav_client::WebDavTransport::new("http://127.0.0.1:8080/dav"),
                ),
                latency_ms: 5,
                storage_class: None,
            }),
            allow_archive: true,
        };
        let line = serde_json::to_string(&set).expect("serialize set");
        assert!(line.contains(r#""webdav""#), "{line}");
        match serde_json::from_str::<Request>(&line).expect("parse set") {
            Request::ProviderSet { endpoint, .. } => {
                assert_eq!(endpoint.id, "b2");
                assert_eq!(endpoint.latency_ms, 5);
                assert!(matches!(
                    endpoint.transport,
                    limnium_core::provider_route::ProviderTransport::WebDav(_)
                ));
            }
            other => panic!("expected ProviderSet, got {other:?}"),
        }

        let test = Request::ProviderTest {
            id: "b2".to_string(),
            write_probe: true,
        };
        let line = serde_json::to_string(&test).expect("serialize test");
        match serde_json::from_str::<Request>(&line).expect("parse test") {
            Request::ProviderTest { id, write_probe } => {
                assert_eq!(id, "b2");
                assert!(write_probe);
            }
            other => panic!("expected ProviderTest, got {other:?}"),
        }

        let bootstrap = Request::ProviderBootstrap {
            id: "b2".to_string(),
            create_bucket: true,
        };
        let line = serde_json::to_string(&bootstrap).expect("serialize bootstrap");
        match serde_json::from_str::<Request>(&line).expect("parse bootstrap") {
            Request::ProviderBootstrap { id, create_bucket } => {
                assert_eq!(id, "b2");
                assert!(create_bucket);
            }
            other => panic!("expected ProviderBootstrap, got {other:?}"),
        }

        // Defaulted fields keep minimal requests forward compatible.
        let minimal: Request =
            serde_json::from_str(r#"{"cmd":"provider-test","id":"b2"}"#).expect("parse minimal");
        match minimal {
            Request::ProviderTest { write_probe, .. } => assert!(!write_probe),
            other => panic!("expected ProviderTest, got {other:?}"),
        }
        let remove: Request =
            serde_json::from_str(r#"{"cmd":"provider-remove","id":"b2"}"#).expect("parse remove");
        assert!(matches!(remove, Request::ProviderRemove { id } if id == "b2"));
    }

    #[test]
    fn cloud_sync_requests_roundtrip_and_default_fields() {
        let run: Request =
            serde_json::from_str(r#"{"cmd":"cloud-sync"}"#).expect("minimal cloud-sync");
        match run {
            Request::CloudSync {
                providers,
                dry_run,
                resume,
                allow_archive,
                max_objects,
            } => {
                assert!(providers.is_empty(), "expected empty");
                assert!(!dry_run);
                assert!(resume.is_none());
                assert!(!allow_archive);
                assert!(max_objects.is_none());
            }
            other => panic!("expected CloudSync, got {other:?}"),
        }
        let schedule = Request::CloudSyncSchedule {
            enabled: true,
            providers: vec!["b2".to_string()],
            max_objects_per_run: Some(4),
            bytes_per_second: Some(1_000),
            resume: Some(true),
            allow_archive: Some(false),
        };
        let line = serde_json::to_string(&schedule).expect("serialize");
        assert!(line.contains(r#""cmd":"cloud-sync-schedule""#), "{line}");
        assert!(line.contains(r#""providers":["b2"]"#), "{line}");
        let back: Request = serde_json::from_str(&line).expect("roundtrip");
        match back {
            Request::CloudSyncSchedule {
                enabled,
                providers,
                max_objects_per_run,
                bytes_per_second,
                resume,
                allow_archive,
            } => {
                assert!(enabled);
                assert_eq!(providers, vec!["b2".to_string()]);
                assert_eq!(max_objects_per_run, Some(4));
                assert_eq!(bytes_per_second, Some(1_000));
                assert_eq!(resume, Some(true));
                assert_eq!(allow_archive, Some(false));
            }
            other => panic!("expected CloudSyncSchedule, got {other:?}"),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn space_and_duplicates_requests_roundtrip_with_defaults() {
        let scan: Request = serde_json::from_str(r#"{"cmd":"space-scan","path":"/tmp/x"}"#)
            .expect("minimal space-scan");
        match scan {
            Request::SpaceScan {
                path,
                summary_depth,
                top,
                max_depth,
                max_entries,
            } => {
                assert_eq!(path, "/tmp/x");
                assert_eq!(summary_depth, None);
                assert_eq!(top, limnium_core::space::DEFAULT_TOP);
                assert_eq!(max_depth, None);
                assert_eq!(max_entries, None);
            }
            other => panic!("expected SpaceScan, got {other:?}"),
        }
        let diff: Request = serde_json::from_str(r#"{"cmd":"space-diff","from":1,"to":2}"#)
            .expect("space-diff defaults");
        match diff {
            Request::SpaceDiff {
                from,
                to,
                path,
                top,
            } => {
                assert_eq!((from, to), (1, 2));
                assert!(path.is_none());
                assert_eq!(top, limnium_core::space::DEFAULT_TOP);
            }
            other => panic!("expected SpaceDiff, got {other:?}"),
        }
        let dups: Request = serde_json::from_str(r#"{"cmd":"duplicates-scan","paths":["/tmp/x"]}"#)
            .expect("duplicates-scan defaults");
        match dups {
            Request::DuplicatesScan {
                paths,
                perceptual,
                min_jaccard,
                perceptual_max_distance,
                only_exact,
                ..
            } => {
                assert_eq!(paths, vec!["/tmp/x".to_string()]);
                assert!(perceptual, "perceptual defaults to enabled");
                assert!((min_jaccard - 0.25).abs() < 1e-12);
                assert_eq!(perceptual_max_distance, 24);
                assert!(!only_exact);
            }
            other => panic!("expected DuplicatesScan, got {other:?}"),
        }
        let encoded = serde_json::to_string(&Request::SpaceHistory {
            source: Some("/x".to_string()),
            limit: Some(3),
        })
        .expect("serialize space-history");
        assert!(encoded.contains(r#""cmd":"space-history""#), "{encoded}");
        let snapshot: Request =
            serde_json::from_str(r#"{"cmd":"space-snapshot"}"#).expect("space-snapshot defaults");
        assert!(matches!(snapshot, Request::SpaceSnapshot { seq: None, .. }));
        let libraries: Request =
            serde_json::from_str(r#"{"cmd":"space-libraries"}"#).expect("space-libraries defaults");
        match libraries {
            Request::SpaceLibraries { home } => {
                assert!(home.is_none(), "expected no home: {home:?}");
            }
            other => panic!("expected SpaceLibraries, got {other:?}"),
        }
        let libraries_home = serde_json::to_value(Request::SpaceLibraries {
            home: Some("/tmp/home".to_string()),
        })
        .expect("encode space-libraries");
        assert_eq!(libraries_home["cmd"], "space-libraries");
        assert_eq!(libraries_home["home"], "/tmp/home");

        let junk: Request =
            serde_json::from_str(r#"{"cmd":"space-junk"}"#).expect("space-junk defaults");
        match junk {
            Request::SpaceJunk {
                paths,
                min_age_days,
                large_file_bytes,
                max_entries,
                max_depth,
                categories,
                include_hidden,
                now_ms,
                plan,
                backup,
                tag,
            } => {
                assert!(paths.is_empty(), "expected no paths: {paths:?}");
                assert_eq!(min_age_days, limnium_core::junk::DEFAULT_MIN_AGE_DAYS);
                assert_eq!(
                    large_file_bytes,
                    limnium_core::junk::DEFAULT_LARGE_FILE_BYTES
                );
                assert_eq!(max_entries, None);
                assert_eq!(max_depth, None);
                assert!(
                    categories.is_empty(),
                    "expected no categories: {categories:?}"
                );
                assert!(include_hidden, "hidden entries included by default");
                assert_eq!(now_ms, None);
                assert!(!plan);
                assert!(!backup);
                assert_eq!(tag, None);
            }
            other => panic!("expected SpaceJunk, got {other:?}"),
        }
        let junk_full = serde_json::to_value(Request::SpaceJunk {
            paths: vec!["/tmp/root".to_string()],
            min_age_days: 7,
            large_file_bytes: 4096,
            max_entries: Some(100),
            max_depth: Some(3),
            categories: vec![
                limnium_core::junk::JunkCategory::Logs,
                limnium_core::junk::JunkCategory::OldLarge,
            ],
            include_hidden: false,
            now_ms: Some(1_700_000_000_000),
            plan: true,
            backup: true,
            tag: Some("pre-junk-cleanup".to_string()),
        })
        .expect("encode space-junk");
        assert_eq!(junk_full["cmd"], "space-junk");
        assert_eq!(junk_full["paths"][0], "/tmp/root");
        assert_eq!(junk_full["min_age_days"], 7);
        assert_eq!(junk_full["large_file_bytes"], 4096);
        assert_eq!(junk_full["max_entries"], 100);
        assert_eq!(junk_full["max_depth"], 3);
        assert_eq!(junk_full["categories"][0], "logs");
        assert_eq!(junk_full["categories"][1], "old_large");
        assert_eq!(junk_full["include_hidden"], false);
        assert_eq!(junk_full["now_ms"], 1_700_000_000_000_u64);
        assert_eq!(junk_full["plan"], true);
        assert_eq!(junk_full["backup"], true);
        assert_eq!(junk_full["tag"], "pre-junk-cleanup");
        let roundtrip: Request = serde_json::from_value(junk_full).expect("space-junk roundtrip");
        match roundtrip {
            Request::SpaceJunk {
                paths,
                categories,
                include_hidden,
                plan,
                backup,
                tag,
                ..
            } => {
                assert_eq!(paths, vec!["/tmp/root".to_string()]);
                assert_eq!(
                    categories,
                    vec![
                        limnium_core::junk::JunkCategory::Logs,
                        limnium_core::junk::JunkCategory::OldLarge,
                    ]
                );
                assert!(!include_hidden);
                assert!(plan);
                assert!(backup);
                assert_eq!(tag.as_deref(), Some("pre-junk-cleanup"));
            }
            other => panic!("expected SpaceJunk, got {other:?}"),
        }
    }

    #[test]
    fn space_reclaim_request_roundtrips_with_defaults() {
        let reclaim: Request =
            serde_json::from_str(r#"{"cmd":"space-reclaim"}"#).expect("space-reclaim defaults");
        match reclaim {
            Request::SpaceReclaim {
                retention,
                source,
                candidates,
                tier_policy,
                free_bytes,
                capacity_bytes,
                growth_window,
                now_ms,
            } => {
                assert!(retention.is_empty(), "retention defaults to empty policy");
                assert!(source.is_none());
                assert!(candidates.is_empty(), "no candidates");
                assert!(tier_policy.is_none());
                assert_eq!(free_bytes, None);
                assert_eq!(capacity_bytes, None);
                assert_eq!(growth_window, None);
                assert_eq!(now_ms, None);
            }
            other => panic!("expected SpaceReclaim, got {other:?}"),
        }
        let full_reclaim = Request::SpaceReclaim {
            retention: limnium_core::RetentionPolicy {
                keep_latest: Some(2),
                ..limnium_core::RetentionPolicy::default()
            },
            source: Some("/tmp/src".to_string()),
            candidates: vec![limnium_core::space::CleanupCandidate::new(
                "big.log", "scratch",
            )],
            tier_policy: Some(limnium_core::TierPolicy {
                hot_days: 7,
                warm_days: 30,
            }),
            free_bytes: Some(50_000),
            capacity_bytes: Some(100_000),
            growth_window: Some(3),
            now_ms: Some(42),
        };
        let encoded = serde_json::to_string(&full_reclaim).expect("serialize space-reclaim");
        assert!(encoded.contains(r#""cmd":"space-reclaim""#), "{encoded}");
        assert!(encoded.contains(r#""keep_latest":2"#), "{encoded}");
        assert!(encoded.contains(r#""path":"big.log""#), "{encoded}");
        assert!(encoded.contains(r#""hot_days":7"#), "{encoded}");
        let back: Request = serde_json::from_str(&encoded).expect("roundtrip space-reclaim");
        match back {
            Request::SpaceReclaim {
                retention,
                source,
                candidates,
                tier_policy,
                free_bytes,
                capacity_bytes,
                growth_window,
                now_ms,
            } => {
                assert_eq!(retention.keep_latest, Some(2));
                assert_eq!(source.as_deref(), Some("/tmp/src"));
                assert_eq!(candidates.len(), 1);
                assert_eq!(candidates[0].path, "big.log");
                assert_eq!(candidates[0].reason, "scratch");
                assert_eq!(tier_policy.unwrap().warm_days, 30);
                assert_eq!(free_bytes, Some(50_000));
                assert_eq!(capacity_bytes, Some(100_000));
                assert_eq!(growth_window, Some(3));
                assert_eq!(now_ms, Some(42));
            }
            other => panic!("expected SpaceReclaim, got {other:?}"),
        }
    }

    fn sample_cleanup_plan() -> limnium_core::space::CleanupPlan {
        limnium_core::space::CleanupPlan {
            plan_id: "plan-abc123".to_string(),
            source: "/tmp/src".to_string(),
            selector: "manual".to_string(),
            backup_seq: Some(2),
            backup_tag: Some("pre-cleanup".to_string()),
            files: vec![limnium_core::space::CleanupPlanFile {
                path: "big.log".to_string(),
                size: 12,
                mtime_ms: 34,
                fingerprint: "f".to_string(),
                reason: "scratch".to_string(),
            }],
            total_bytes: 12,
            notes: vec!["review first".to_string()],
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn safe_cleanup_requests_roundtrip_with_defaults() {
        let plan_request: Request =
            serde_json::from_str(r#"{"cmd":"space-cleanup-plan","source":"/tmp/src"}"#)
                .expect("minimal space-cleanup-plan");
        match plan_request {
            Request::SpaceCleanupPlan {
                source,
                candidates,
                reason,
                selector,
                backup,
                tag,
                dry_run,
            } => {
                assert_eq!(source, "/tmp/src");
                assert!(candidates.is_empty(), "no candidates by default");
                assert!(reason.is_none());
                assert!(selector.is_none());
                assert!(!backup);
                assert!(tag.is_none());
                assert!(!dry_run);
            }
            other => panic!("expected SpaceCleanupPlan, got {other:?}"),
        }
        let min_dups: Request =
            serde_json::from_str(r#"{"cmd":"duplicates-cleanup-plan","paths":["/tmp/x"]}"#)
                .expect("minimal duplicates-cleanup-plan");
        match min_dups {
            Request::DuplicatesCleanupPlan {
                paths,
                policy,
                min_jaccard,
                perceptual,
                perceptual_max_distance,
                backup,
                dry_run,
                ..
            } => {
                assert_eq!(paths, vec!["/tmp/x".to_string()]);
                assert!(policy.is_none());
                assert!((min_jaccard - 0.25).abs() < 1e-12);
                assert!(perceptual, "perceptual defaults to enabled");
                assert_eq!(perceptual_max_distance, 24);
                assert!(!backup);
                assert!(!dry_run);
            }
            other => panic!("expected DuplicatesCleanupPlan, got {other:?}"),
        }

        let plan = sample_cleanup_plan();
        let execute = Request::SpaceCleanupExecute {
            plan: plan.clone(),
            confirm: Some(plan.plan_id.clone()),
            trash_dir: Some("/tmp/trash".to_string()),
            dry_run: false,
        };
        let encoded = serde_json::to_string(&execute).expect("serialize space-cleanup-execute");
        assert!(
            encoded.contains(r#""cmd":"space-cleanup-execute""#),
            "{encoded}"
        );
        assert!(encoded.contains(r#""confirm":"plan-abc123""#), "{encoded}");
        match serde_json::from_str::<Request>(&encoded).expect("roundtrip execute") {
            Request::SpaceCleanupExecute {
                plan: back,
                confirm,
                trash_dir,
                dry_run,
            } => {
                assert_eq!(back, plan);
                assert_eq!(confirm.as_deref(), Some("plan-abc123"));
                assert_eq!(trash_dir.as_deref(), Some("/tmp/trash"));
                assert!(!dry_run);
            }
            other => panic!("expected SpaceCleanupExecute, got {other:?}"),
        }
        let minimal_execute: Request = serde_json::from_str(&format!(
            r#"{{"cmd":"space-cleanup-execute","plan":{}}}"#,
            serde_json::to_string(&plan).expect("plan json")
        ))
        .expect("execute with serde defaults");
        match minimal_execute {
            Request::SpaceCleanupExecute {
                confirm,
                trash_dir,
                dry_run,
                ..
            } => {
                assert!(confirm.is_none());
                assert!(trash_dir.is_none());
                assert!(!dry_run);
            }
            other => panic!("expected SpaceCleanupExecute, got {other:?}"),
        }

        let undo = Request::SpaceCleanupUndo {
            plan: plan.clone(),
            to: "/tmp/restored".to_string(),
            path: None,
            overwrite: false,
        };
        let encoded = serde_json::to_string(&undo).expect("serialize space-cleanup-undo");
        assert!(
            encoded.contains(r#""cmd":"space-cleanup-undo""#),
            "{encoded}"
        );
        match serde_json::from_str::<Request>(&encoded).expect("roundtrip undo") {
            Request::SpaceCleanupUndo {
                plan: back,
                to,
                path,
                overwrite,
            } => {
                assert_eq!(back, plan);
                assert_eq!(to, "/tmp/restored");
                assert!(path.is_none());
                assert!(!overwrite);
            }
            other => panic!("expected SpaceCleanupUndo, got {other:?}"),
        }
        let minimal_undo: Request = serde_json::from_str(&format!(
            r#"{{"cmd":"space-cleanup-undo","plan":{},"to":"/tmp/restored"}}"#,
            serde_json::to_string(&plan).expect("plan json")
        ))
        .expect("undo with serde defaults");
        match minimal_undo {
            Request::SpaceCleanupUndo {
                path, overwrite, ..
            } => {
                assert!(path.is_none());
                assert!(!overwrite);
            }
            other => panic!("expected SpaceCleanupUndo, got {other:?}"),
        }
    }

    #[test]
    fn notification_requests_serialize_kebab_case_and_default_fields() {
        let get: Request =
            serde_json::from_str(r#"{"cmd":"notifications"}"#).expect("notifications get");
        assert!(matches!(get, Request::Notifications));
        let set: Request = serde_json::from_str(
            r#"{"cmd":"notifications-set","add_webhook":{"url":"http://127.0.0.1:9/hook","events":["snapshot_failure"]}}"#,
        )
        .expect("minimal notifications-set");
        match set {
            Request::NotificationsSet {
                add_webhook,
                remove_webhook,
                clear_webhooks,
            } => {
                let webhook = add_webhook.expect("add_webhook");
                assert_eq!(webhook.url, "http://127.0.0.1:9/hook");
                assert_eq!(
                    webhook.events,
                    vec![limnium_core::notify::AlertKind::SnapshotFailure]
                );
                assert!(webhook.enabled, "enabled defaults to true");
                assert!(remove_webhook.is_none());
                assert!(clear_webhooks.is_none());
            }
            other => panic!("expected NotificationsSet, got {other:?}"),
        }
        let clear: Request = serde_json::from_str(
            r#"{"cmd":"notifications-set","remove_webhook":"http://h/x","clear_webhooks":true}"#,
        )
        .expect("remove + clear");
        match clear {
            Request::NotificationsSet {
                add_webhook,
                remove_webhook,
                clear_webhooks,
            } => {
                assert!(add_webhook.is_none());
                assert_eq!(remove_webhook.as_deref(), Some("http://h/x"));
                assert_eq!(clear_webhooks, Some(true));
            }
            other => panic!("expected NotificationsSet, got {other:?}"),
        }
        let test: Request =
            serde_json::from_str(r#"{"cmd":"notify-test"}"#).expect("notify test defaults");
        match test {
            Request::NotifyTest { kind } => assert!(kind.is_none()),
            other => panic!("expected NotifyTest, got {other:?}"),
        }
        let test_kind: Request =
            serde_json::from_str(r#"{"cmd":"notify-test","kind":"snapshot_failure"}"#)
                .expect("notify test kind");
        match test_kind {
            Request::NotifyTest { kind } => {
                assert_eq!(kind.as_deref(), Some("snapshot_failure"));
            }
            other => panic!("expected NotifyTest, got {other:?}"),
        }
    }

    #[test]
    fn policy_requests_serialize_kebab_case_and_default_fields() {
        let get: Request = serde_json::from_str(r#"{"cmd":"policy"}"#).expect("minimal policy get");
        match get {
            Request::Policy {
                years,
                growth_bytes,
                restore_bytes,
            } => {
                assert_eq!(years, 3);
                assert_eq!(growth_bytes, 0);
                assert_eq!(restore_bytes, 0);
            }
            other => panic!("expected Policy, got {other:?}"),
        }
        let validate: Request =
            serde_json::from_str(r#"{"cmd":"policy-validate"}"#).expect("policy validate");
        assert!(matches!(validate, Request::PolicyValidate));
        let explain: Request =
            serde_json::from_str(r#"{"cmd":"policy-explain","years":2,"growth_bytes":1000}"#)
                .expect("policy explain defaults");
        match explain {
            Request::PolicyExplain {
                years,
                growth_bytes,
                restore_bytes,
            } => {
                assert_eq!(years, 2);
                assert_eq!(growth_bytes, 1_000);
                assert_eq!(restore_bytes, 0);
            }
            other => panic!("expected PolicyExplain, got {other:?}"),
        }
        let plan: Request =
            serde_json::from_str(r#"{"cmd":"policy-plan"}"#).expect("policy plan defaults");
        match plan {
            Request::PolicyPlan { years, enforce, .. } => {
                assert_eq!(years, 3);
                assert!(!enforce);
            }
            other => panic!("expected PolicyPlan, got {other:?}"),
        }
        let apply: Request = serde_json::from_str(r#"{"cmd":"policy-apply","dry_run":true}"#)
            .expect("policy apply defaults");
        match apply {
            Request::PolicyApply { policy, dry_run } => {
                assert!(policy.is_none());
                assert!(dry_run);
            }
            other => panic!("expected PolicyApply, got {other:?}"),
        }
        let reload: Request =
            serde_json::from_str(r#"{"cmd":"policy-reload"}"#).expect("policy reload");
        assert!(matches!(reload, Request::PolicyReload));
        let run: Request =
            serde_json::from_str(r#"{"cmd":"policy-run","force":true}"#).expect("policy run");
        match run {
            Request::PolicyRun {
                dry_run,
                force,
                confirm_destructive,
                now_ms,
            } => {
                assert!(!dry_run);
                assert!(force);
                assert!(!confirm_destructive);
                assert!(now_ms.is_none());
            }
            other => panic!("expected PolicyRun, got {other:?}"),
        }
        let migrate: Request = serde_json::from_str(r#"{"cmd":"policy-migrate","write":true}"#)
            .expect("policy migrate");
        match migrate {
            Request::PolicyMigrate { write } => assert!(write),
            other => panic!("expected PolicyMigrate, got {other:?}"),
        }
        let encoded = serde_json::to_string(&Request::PolicyRun {
            dry_run: true,
            force: false,
            confirm_destructive: true,
            now_ms: Some(42),
        })
        .expect("serialize policy-run");
        assert!(encoded.contains(r#""cmd":"policy-run""#), "{encoded}");
        assert!(
            encoded.contains(r#""confirm_destructive":true"#),
            "{encoded}"
        );
        assert!(encoded.contains(r#""now_ms":42"#), "{encoded}");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ai_requests_default_fields_and_roundtrip() {
        let get: Request =
            serde_json::from_str(r#"{"cmd":"ai-config-get"}"#).expect("ai config get");
        assert!(matches!(get, Request::AiConfigGet));
        let set: Request = serde_json::from_str(
            r#"{"cmd":"ai-config-set","endpoint":"http://127.0.0.1:1/v1","model":"m","api_key_ref":"env:KEY"}"#,
        )
        .expect("ai config set defaults");
        match set {
            Request::AiConfigSet {
                endpoint,
                model,
                api_key_ref,
                clear_api_key_ref,
                max_output_tokens,
                json_mode,
                ..
            } => {
                assert_eq!(endpoint.as_deref(), Some("http://127.0.0.1:1/v1"));
                assert_eq!(model.as_deref(), Some("m"));
                assert_eq!(api_key_ref.as_deref(), Some("env:KEY"));
                assert!(!clear_api_key_ref);
                assert!(max_output_tokens.is_none());
                assert!(json_mode.is_none());
            }
            other => panic!("expected AiConfigSet, got {other:?}"),
        }
        let test: Request = serde_json::from_str(r#"{"cmd":"ai-test"}"#).expect("ai test defaults");
        match test {
            Request::AiTest { dry_run } => assert!(!dry_run, "dry_run defaults to false"),
            other => panic!("expected AiTest, got {other:?}"),
        }
        let ask: Request =
            serde_json::from_str(r#"{"cmd":"ai-ask","question":"hi"}"#).expect("ai ask defaults");
        match ask {
            Request::AiAsk {
                question,
                include_vault,
                path,
                dry_run,
                history,
                tools,
                stream,
            } => {
                assert_eq!(question, "hi");
                assert!(!include_vault);
                assert!(path.is_none());
                assert!(!dry_run);
                assert!(history.is_empty(), "old JSON has empty history");
                assert!(!tools, "old JSON defaults tools to false");
                assert!(!stream, "old JSON defaults stream to false");
            }
            other => panic!("expected AiAsk, got {other:?}"),
        }
        let ask_new: Request = serde_json::from_str(
            r#"{"cmd":"ai-ask","question":"follow up","include_vault":true,"path":"/tmp","dry_run":false,"history":[{"question":"first","answer":"answer one"}],"tools":true,"stream":true}"#,
        )
        .expect("new ai ask fields");
        match &ask_new {
            Request::AiAsk {
                question,
                include_vault,
                path,
                history,
                tools,
                stream,
                ..
            } => {
                assert_eq!(question, "follow up");
                assert!(*include_vault);
                assert_eq!(path.as_deref(), Some("/tmp"));
                assert_eq!(
                    history,
                    &vec![limnium_core::ai::AskHistoryTurn {
                        question: "first".to_string(),
                        answer: "answer one".to_string(),
                    }]
                );
                assert!(*tools);
                assert!(*stream);
            }
            other => panic!("expected AiAsk, got {other:?}"),
        }
        let roundtrip_value = serde_json::to_value(&ask_new).expect("serialize ai ask");
        assert_eq!(roundtrip_value["cmd"], "ai-ask");
        assert_eq!(roundtrip_value["history"][0]["question"], "first");
        assert_eq!(roundtrip_value["tools"], true);
        assert_eq!(roundtrip_value["stream"], true);
        let roundtrip: Request =
            serde_json::from_value(roundtrip_value).expect("round-trip ai ask");
        match roundtrip {
            Request::AiAsk {
                question,
                history,
                tools,
                stream,
                ..
            } => {
                assert_eq!(question, "follow up");
                assert_eq!(history.len(), 1);
                assert_eq!(history[0].answer, "answer one");
                assert!(tools);
                assert!(stream);
            }
            other => panic!("expected AiAsk, got {other:?}"),
        }
        let duplicates: Request = serde_json::from_str(
            r#"{"cmd":"ai-duplicates","paths":["/tmp/live"],"max_clusters":3}"#,
        )
        .expect("ai duplicates defaults");
        match duplicates {
            Request::AiDuplicates {
                paths,
                from_snapshots,
                include_snapshots,
                seqs,
                min_jaccard,
                chunk_kb,
                perceptual,
                max_clusters,
                max_members_per_cluster,
                max_prompt_bytes,
                dry_run,
                ..
            } => {
                assert_eq!(paths, vec!["/tmp/live".to_string()]);
                assert!(!from_snapshots, "from_snapshots defaults to false");
                assert!(!include_snapshots, "include_snapshots defaults to false");
                assert!(seqs.is_empty(), "seqs defaults to empty");
                assert!(
                    (min_jaccard - limnium_core::duplicates::DEFAULT_MIN_JACCARD).abs()
                        < f64::EPSILON,
                    "min_jaccard defaults to the core threshold"
                );
                assert!(chunk_kb.is_none());
                assert!(perceptual);
                assert_eq!(max_clusters, 3);
                assert_eq!(
                    max_members_per_cluster,
                    limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_MEMBERS
                );
                assert_eq!(
                    max_prompt_bytes,
                    limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES
                );
                assert!(!dry_run);
            }
            other => panic!("expected AiDuplicates, got {other:?}"),
        }
        let plan: Request =
            serde_json::from_str(r#"{"cmd":"ai-organize-plan","root":"/tmp/root"}"#)
                .expect("ai organize plan defaults");
        match plan {
            Request::AiOrganizePlan {
                root,
                max_files,
                dry_run,
            } => {
                assert_eq!(root, "/tmp/root");
                assert!(max_files.is_none());
                assert!(!dry_run);
            }
            other => panic!("expected AiOrganizePlan, got {other:?}"),
        }
        let organize_plan = limnium_core::organize::OrganizePlan {
            schema: limnium_core::organize::ORGANIZE_PLAN_SCHEMA,
            plan_id: "0123456789abcdef".to_string(),
            root: "/tmp/root".to_string(),
            moves: Vec::new(),
            total_files: 0,
            notes: Vec::new(),
        };
        let apply = serde_json::to_string(&Request::AiOrganizeApply {
            plan: organize_plan.clone(),
            confirm: Some(organize_plan.plan_id.clone()),
            no_backup: false,
            tag: None,
            plan_file: Some("/tmp/plan.json".to_string()),
        })
        .expect("serialize ai-organize-apply");
        assert!(apply.contains(r#""cmd":"ai-organize-apply""#), "{apply}");
        assert!(apply.contains(r#""confirm":"0123456789abcdef""#), "{apply}");
        let decoded: Request = serde_json::from_str(&apply).expect("decode ai-organize-apply");
        match decoded {
            Request::AiOrganizeApply {
                confirm, no_backup, ..
            } => {
                assert_eq!(confirm.as_deref(), Some("0123456789abcdef"));
                assert!(!no_backup);
            }
            other => panic!("expected AiOrganizeApply, got {other:?}"),
        }
        let undo: Request = serde_json::from_str(&format!(
            r#"{{"cmd":"ai-organize-undo","plan":{}}}"#,
            serde_json::to_string(&organize_plan).expect("plan json")
        ))
        .expect("ai organize undo");
        match undo {
            Request::AiOrganizeUndo { plan } => assert_eq!(plan.plan_id, organize_plan.plan_id),
            other => panic!("expected AiOrganizeUndo, got {other:?}"),
        }
    }

    #[test]
    fn recovery_media_requests_roundtrip_kebab_case() {
        let plan = Request::RecoveryMediaPlan {
            image: "/tmp/installer.img".to_string(),
            device: "/tmp/target.img".to_string(),
            kit_to: Some("/tmp/kit".to_string()),
        };
        let encoded = serde_json::to_string(&plan).expect("serialize plan");
        assert!(
            encoded.contains(r#""cmd":"recovery-media-plan""#),
            "{encoded}"
        );
        let decoded: Request = serde_json::from_str(&encoded).expect("decode plan");
        match decoded {
            Request::RecoveryMediaPlan {
                image,
                device,
                kit_to,
            } => {
                assert_eq!(image, "/tmp/installer.img");
                assert_eq!(device, "/tmp/target.img");
                assert_eq!(kit_to.as_deref(), Some("/tmp/kit"));
            }
            other => panic!("expected RecoveryMediaPlan, got {other:?}"),
        }
        // Minimal plan JSON (no kit_to) defaults to None.
        let minimal: Request =
            serde_json::from_str(r#"{"cmd":"recovery-media-plan","image":"/a","device":"/b"}"#)
                .expect("minimal plan");
        assert!(matches!(
            minimal,
            Request::RecoveryMediaPlan { kit_to: None, .. }
        ));

        let write = Request::RecoveryMediaWrite {
            image: "/tmp/installer.img".to_string(),
            device: "/tmp/target.img".to_string(),
            kit_to: None,
            confirm: "abc123".to_string(),
            verify: false,
            bin_dir: Some("/tmp/bin".to_string()),
        };
        let encoded = serde_json::to_string(&write).expect("serialize write");
        assert!(
            encoded.contains(r#""cmd":"recovery-media-write""#),
            "{encoded}"
        );
        assert!(encoded.contains(r#""confirm":"abc123""#), "{encoded}");
        let decoded: Request = serde_json::from_str(&encoded).expect("decode write");
        match decoded {
            Request::RecoveryMediaWrite {
                image,
                device,
                kit_to,
                confirm,
                verify,
                bin_dir,
            } => {
                assert_eq!(image, "/tmp/installer.img");
                assert_eq!(device, "/tmp/target.img");
                assert!(kit_to.is_none());
                assert_eq!(confirm, "abc123");
                assert!(!verify);
                assert_eq!(bin_dir.as_deref(), Some("/tmp/bin"));
            }
            other => panic!("expected RecoveryMediaWrite, got {other:?}"),
        }
        // Minimal write JSON defaults verify to true and options to None.
        let minimal: Request = serde_json::from_str(
            r#"{"cmd":"recovery-media-write","image":"/a","device":"/b","confirm":"id"}"#,
        )
        .expect("minimal write");
        match minimal {
            Request::RecoveryMediaWrite {
                kit_to,
                verify,
                bin_dir,
                confirm,
                ..
            } => {
                assert!(kit_to.is_none());
                assert!(verify, "verify defaults to true");
                assert!(bin_dir.is_none());
                assert_eq!(confirm, "id");
            }
            other => panic!("expected RecoveryMediaWrite, got {other:?}"),
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn read_streaming_reply_forwards_deltas_and_returns_final_reply() {
        let frames = concat!(
            "{\"ok\":true,\"delta\":\"Hel\"}\n",
            "{\"ok\":true,\"delta\":\"lo\"}\n",
            "{\"ok\":true,\"result\":{\"answer\":\"Hello\"}}\n"
        );
        let mut reader = std::io::Cursor::new(frames.as_bytes().to_vec());
        let mut deltas: Vec<String> = Vec::new();
        let reply = read_streaming_reply(&mut reader, &mut |delta| deltas.push(delta.to_string()))
            .expect("streaming reply");
        assert_eq!(deltas, vec!["Hel".to_string(), "lo".to_string()]);
        assert!(reply.ok);
        assert_eq!(reply.result.expect("result")["answer"], "Hello");

        // Error frames come back as `Reply::err` with no deltas.
        let mut reader =
            std::io::Cursor::new(b"{\"ok\":false,\"error\":\"model failed\"}\n".to_vec());
        let mut deltas: Vec<String> = Vec::new();
        let reply = read_streaming_reply(&mut reader, &mut |delta| deltas.push(delta.to_string()))
            .expect("error frame parses as Reply");
        assert!(!reply.ok);
        assert_eq!(reply.error.as_deref(), Some("model failed"));
        assert!(
            deltas.is_empty(),
            "error frames carry no deltas: {deltas:?}"
        );

        // Closing after deltas without a final frame is an EOF error.
        let mut reader = std::io::Cursor::new(b"{\"ok\":true,\"delta\":\"partial\"}\n".to_vec());
        let mut deltas: Vec<String> = Vec::new();
        let err = read_streaming_reply(&mut reader, &mut |delta| deltas.push(delta.to_string()))
            .expect_err("missing final frame");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(deltas, vec!["partial".to_string()]);

        // Non-JSON frames fail with InvalidData.
        let mut reader = std::io::Cursor::new(b"not json\n".to_vec());
        let err = read_streaming_reply(&mut reader, &mut |_| {}).expect_err("bad frame");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[cfg(unix)]
    #[test]
    fn call_streaming_reads_frames_from_a_unix_socket_listener() {
        use std::os::unix::net::UnixListener;
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = PathBuf::from("/tmp").join(format!("limni-ipc-s-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let socket = socket_path(&dir);
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut line = String::new();
            BufReader::new(stream.try_clone().expect("clone"))
                .read_line(&mut line)
                .expect("read request");
            let request: Value = serde_json::from_str(line.trim()).expect("request json");
            assert_eq!(request["cmd"], "ai-ask");
            assert_eq!(request["stream"], true);
            stream
                .write_all(
                    b"{\"ok\":true,\"delta\":\"one\"}\n\
                      {\"ok\":true,\"delta\":\"two\"}\n\
                      {\"ok\":true,\"result\":{\"answer\":\"onetwo\"}}\n",
                )
                .expect("write frames");
            stream.flush().expect("flush");
        });
        let request = Request::AiAsk {
            question: "q".to_string(),
            include_vault: false,
            path: None,
            dry_run: false,
            history: Vec::new(),
            tools: false,
            stream: true,
        };
        let mut deltas: Vec<String> = Vec::new();
        let reply = call_streaming(&dir, &request, &mut |delta| deltas.push(delta.to_string()))
            .expect("call_streaming");
        server.join().expect("server thread");
        assert_eq!(deltas, vec!["one".to_string(), "two".to_string()]);
        assert!(reply.ok);
        assert_eq!(reply.result.expect("result")["answer"], "onetwo");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn pipe_name_is_deterministic_per_canonical_vault() {
        let dir = std::env::temp_dir().join(format!("limnium-ipc-name-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let a = pipe_name(&dir);
        let b = pipe_name(&dir);
        assert_eq!(a, b, "same vault must always map to the same pipe");
        assert!(a.starts_with(r"\\.\pipe\limnium-"));
        // Case-insensitive filesystems: casing of the input must not
        // change the name (canonicalization settles it first).
        let Some(name) = dir.file_name() else {
            return; // unnamed dir: nothing to vary casing on
        };
        let mixed = dir.with_file_name(name.to_string_lossy().to_uppercase());
        let _ = std::fs::create_dir_all(&mixed);
        assert_eq!(pipe_name(&mixed), a, "casing must not change the pipe name");
        let other =
            std::env::temp_dir().join(format!("limnium-ipc-name-other-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&other);
        assert_ne!(pipe_name(&other), a, "different vaults must differ");
        let _ = std::fs::remove_dir_all(&other);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
