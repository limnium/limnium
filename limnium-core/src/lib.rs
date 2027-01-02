//! Limnium core — the vault logic crate: snapshot, restore, prune,
//! verify over the `limnifs-*` engine's flat vault model (#16, #17).
//!
//! IPC-first law: every operation here is a pure vault operation, so
//! the CLI and the daemon (`limniumd`) expose the same functions; the
//! GUI consumes the daemon's IPC, never this crate directly.

pub mod agent;
pub mod agentgov;
pub mod ai;
pub mod airgap;
pub mod allocator;
pub mod anomaly;
pub mod apfs;
pub mod attachments;
pub mod azure;
pub mod bagit;
pub mod batching;
pub mod borg;
pub mod catalog_anchor;
pub mod civil_time;
pub mod classify;
pub mod cloud;
pub mod cnsa2;
pub mod coldbudget;
pub mod compact;
pub mod companion;
pub mod config_backup;
pub mod connect_scripts;
pub mod consolidate;
pub mod continuous;
pub mod cost;
pub mod credentials;
pub mod crypto_agility;
pub mod custody;
pub mod db;
pub mod device;
pub mod diagnostics;
pub mod disclosure;
pub mod docker_volume;
pub mod drill;
pub mod dropbox;
pub mod dsr;
pub mod duplicates;
pub mod duplicates_monitor;
pub mod embedded_meta;
pub mod embedding;
pub mod enterprise;
pub mod erase;
pub mod error;
pub mod exclusions;
pub mod externalkeys;
pub mod fidelity;
pub mod gcs;
pub mod gdrive;
pub mod http;
pub mod hydrate;
pub mod identity;
pub mod ingest;
mod journal;
pub mod junk;
pub mod k8s_pvc;
pub mod keycustody;
pub mod legacy;
pub mod libraries;
pub mod locator;
mod lock;
mod matroska;
pub mod mobile_backup;
mod multihost;
pub mod nbd;
pub mod notify;
pub mod oauth;
pub mod oci_image;
pub mod ocr;
pub mod onedrive;
pub mod organize;
pub mod parity;
mod perceptual_audio;
pub mod photos;
pub mod pit;
mod plist;
pub mod plugin;
pub mod policy;
pub mod por;
pub mod por_protocol;
pub mod portable;
pub mod preflight;
pub mod profile;
pub mod provider_route;
pub mod ratelimit;
pub mod recovery;
pub mod recovery_media;
pub mod redundancy;
pub mod remote;
pub mod remote_read;
pub mod replicate;
pub mod residency;
pub mod resilience;
pub mod restic;
pub mod restore;
pub mod retention;
pub mod s3;
pub mod saas;
pub mod scrub;
pub mod sealmeta;
pub mod search;
pub mod search_index;
pub mod semantic;
pub mod serve;
pub mod serve_ui;
pub mod sftp;
pub mod sigv4;
pub mod smb;
pub mod snapshot_fs;
pub mod snapshot_session;
pub mod snapshot_verify;
pub mod space;
pub mod sparse;
pub mod ssh;
mod ssh_agent;
pub mod ssh_config;
pub mod takeout;
pub mod tar;
pub mod target;
pub mod text_extract;
pub mod tier;
pub mod tierpolicy;
pub mod time_machine;
mod tls;
pub mod tls_pq;
pub mod tombstone;
pub mod trash;
pub mod untrusted;
pub mod vault;
pub mod vault_config;
pub mod vaultkeys;
pub mod vm_export;
pub mod webdav;
pub mod webdav_client;
mod wire;
pub mod witness;
pub mod workloads;
pub mod worm;

pub use agent::{
    push_vault_to_serve, push_vault_to_serve_with_identity, push_vault_to_serve_with_tls,
    run_agent, AgentOptions, AgentReport,
};
pub use agentgov::{
    alert_destructive_change, append_audit, args_digest, check_agent_action_policy,
    create_checkpoint, diff_checkpoint, discover_agents, list_checkpoints, live_tree_digest,
    load_audit, load_checkpoint, load_registry, record_governance_alert, register_inventory,
    rewind, verify_audit, AgentEntry, AgentInventoryReport, AgentPermission, AgentRegistry,
    ApprovalError, ApprovalRecord, ApprovalStore, AuditEntry, AuditVerification, CheckpointFile,
    CheckpointKind, CheckpointManifest, CheckpointSummary, FileKind, McpPrincipal, McpTokenListing,
    McpTokenRecord, McpTokenScope, McpTokenStore, RewindOutcome, RewindPlan, RewindReport,
    TokenAuthError, WorkspaceDiff, WorkspaceEntry, AGENTS_DIR, APPROVALS_FILE, APPROVAL_PREFIX,
    AUDIT_FILE, AUDIT_GENESIS_HASH, CHECKPOINTS_DIR, DEFAULT_APPROVAL_TTL_MS, REGISTRY_FILE,
    TOKENS_FILE, TOKEN_PREFIX,
};
pub use ai::{
    answer_question, ask_space_context, ask_vault_context, build_ask_prompt,
    build_duplicate_review_prompt, complete_json, preview_request, prompt_digest, redact_endpoint,
    review_duplicates, test_connection, validate_ai_endpoint, validate_duplicate_review_response,
    AiAskReport, AiClient, AiCompletion, AiConfig, AiDuplicateReviewOptions,
    AiDuplicateReviewReport, AiDuplicateSuggestion, AiRequestPreview, AiTestReport, AiUsage,
    AskContext, AskPrompt, AskSpaceContext, AskVaultContext, DuplicateReviewPrompt, SentCluster,
    SentMember, AI_CONFIG_FILE, AI_REPORT_SCHEMA,
};
pub use allocator::MmapLargeAllocator;
pub use anomaly::{
    analyze_vault as analyze_anomalies, AnomalyKind, AnomalyReport, AnomalyThresholds,
    DeltaAssessment, Evidence as AnomalyEvidence, Severity as AnomalySeverity,
};
pub use azure::{
    AzureAuth, AzureBlobInfo, AzureBlobProperties, AzureClient, AzureCredentialRef, AzureError,
    AzureImmutabilityPolicy, AzurePutOptions, AzureTransport,
};
pub use batching::{
    batch_manifest_path, execute_batch_backup, find_resumable_batch_manifest, plan_batch_backup,
    run_backup_with_bounds, save_batch_manifest, BatchBackupManifest, BatchBackupOptions,
    BatchManifestEntry, BatchProgressEvent, BatchRunStatus, BatchStatus, BoundedBackupOutcome,
    BATCH_MANIFEST_DIR, BATCH_MANIFEST_VERSION, STAGING_DIR_PREFIX,
};
pub use catalog_anchor::{
    load_catalog_anchor, parse_catalog_anchor, read_catalog_head, read_catalog_head_with_key,
    sign_catalog_anchor, sign_catalog_anchor_with_key, verify_catalog_anchor,
    verify_catalog_anchor_with_key, CatalogAnchor, CatalogAnchorStatus, CatalogAnchorVerification,
    CatalogHead, CATALOG_ANCHOR_FILE, CATALOG_ANCHOR_VERSION,
};
pub use civil_time::{civil_from_ms, compact_utc, iso8601_utc, CivilTime};
pub use classify::{
    build_report as build_classification_report, classify_bytes, enforce_bytes,
    export_decision as classification_export_decision, load_index as load_classification_index,
    redact_bytes, redact_text as redact_classified_text, save_index as save_classification_index,
    scan_text as classify_scan_text, scan_vault as classify_scan_vault, status as classify_status,
    Category as ClassificationCategory, ClassificationEntry, ClassificationIndex,
    ClassificationReport, ClassificationTags, ClassifyConfig, ClassifyIndexState, ClassifyStatus,
    Detection as ClassificationDetection, EntryFinding, EntryOrigin, ExposureRef, InventoryRow,
    PathSummary, PolicyView as ClassificationPolicyView, RedactedText, RuleHit,
    ScanOptions as ClassifyScanOptions, ScanReport as ClassifyScanReport,
    ScanSummary as ClassificationScanSummary, CLASSIFICATION_INDEX_KIND,
    CLASSIFICATION_INDEX_VERSION, CLASSIFICATION_REPORT_SCHEMA, CLASSIFY_CONFIG_FILE, CLASSIFY_DIR,
    CLASSIFY_INDEX_FILE,
};
pub use coldbudget::ColdRestoreBudgetRow;
pub use compact::{
    CompactJournal, CompactJournalEntry, CompactReport, CompactSkip, CompactSlab,
    COMPACT_JOURNAL_FILE,
};
pub use consolidate::{
    analyze, analyze_with_options, merge, merge_with_options, reconstruct,
    reconstruct_with_options, AnalyzeOptions, AnalyzeReport, ClusterDecision, ExactGroup,
    FileMember, MaterializedEntry, MergeOmissions, MergeOptions, MergePolicy, MergeReport,
    NearCluster, Provenance, ReconstructEntry, ReconstructOptions, ReconstructPlan,
    SimilarityRelation, TimelineKind, TimelineStamp, DEFAULT_MIN_CONTAINMENT, DEFAULT_MIN_JACCARD,
};
pub use continuous::{
    decide_continuous_snapshot, ContinuousDecision, ContinuousInput, ContinuousSyncConfig,
    ContinuousTriggerReason, DEFAULT_CONTINUOUS_DEBOUNCE_SECS, DEFAULT_CONTINUOUS_MAX_DELAY_SECS,
    DEFAULT_CONTINUOUS_MIN_INTERVAL_SECS,
};
pub use cost::{
    build_costs_report, estimate_providers, parse_size, rank_replicas, read_cost_usd, route_read,
    ClassPrice, ClassProviderShares, CostConfig, CostsReport, EstimateRequest, PriceBook,
    PriceTable, ProviderEstimate, ProviderPricing, ProviderReport, ProviderShareRow, TierSpend,
};
pub use credentials::{
    CredentialError, CredentialRef, KeychainBackend, MemoryKeychain, SecretString, SystemKeychain,
};
pub use device::{
    BlockSource, ChangedBitmap, DeviceBackupOptions, DeviceBackupReport, DeviceExportFormat,
    DeviceExportOptions, DeviceExportReport, DeviceImageFormat, DeviceMetadata,
    DeviceRestoreOptions, DeviceRestoreReport, Qcow2Source, RawSource, TargetKind,
};
pub use diagnostics::{
    build_diagnostics, bundle_json, redact_path, redact_text, write_bundle, ConfigInfo, CostInfo,
    CostTierInfo, CoverageInfo, DaemonInfo, DiagnosticsBundle, DiagnosticsContext, JournalInfo,
    ScheduleInfo, VaultFacts, VaultInfo, VerifyHealthInfo, VersionInfo, DIAGNOSTICS_SCHEMA,
};
pub use drill::{
    run_drill, select_files, DrillFileReport, DrillOptions, DrillReport, DEFAULT_DRILL_SAMPLE,
    DEFAULT_DRILL_SEED,
};
pub use dropbox::{DropboxClient, DropboxError, DropboxObjectInfo, DropboxTransport};
pub use duplicates_monitor::{
    cluster_key, run_duplicates_monitor, run_duplicates_monitor_forced, DuplicatesMonitorConfig,
    DuplicatesMonitorOutcome, DuplicatesMonitorPatch, DuplicatesMonitorReport,
    DuplicatesMonitorState, DuplicatesMonitorSummary, DEFAULT_MONITOR_INTERVAL_SECS,
    DEFAULT_MONITOR_MAX_FILES, DUPLICATES_MONITOR_FILE, DUPLICATES_MONITOR_STATE_VERSION,
    MIN_MONITOR_INTERVAL_SECS,
};
pub use erase::{
    erase_confirmed, plan_erase, verify_erasure, ErasePlan, EraseReport, ErasureVerification,
    ERASE_PLAN_VERSION, ERASURE_VERIFY_VERSION,
};
pub use error::{Result, VaultError};
pub use exclusions::{ExcludedCounts, ExclusionRules, StagedTree};
pub use fidelity::{FidelityLossEntry, FidelityReport};
pub use gcs::{
    GcsBucketInfo, GcsClient, GcsCredentialKind, GcsCredentialRef, GcsError, GcsExternalAccount,
    GcsObjectInfo, GcsObjectMetadata, GcsPutOptions, GcsResolvedCredential, GcsServiceAccount,
    GcsTransport,
};
pub use gdrive::{
    GoogleDriveClient, GoogleDriveError, GoogleDriveObjectInfo, GoogleDriveTransport,
};
pub use http::ClientTlsOptions;
pub use hydrate::{HydrationCache, HydrationEntry, HydrationStats};
pub use journal::ChangeJournal;
pub use junk::{
    junk_cleanup_candidates, plan_junk_cleanup, scan_junk, JunkCategory, JunkCategorySummary,
    JunkEntry, JunkIssue, JunkIssueKind, JunkOptions, JunkReport, DEFAULT_LARGE_FILE_BYTES,
    DEFAULT_MIN_AGE_DAYS, JUNK_PLAN_SELECTOR,
};
pub use libraries::{
    discover_media_libraries, discover_media_libraries_report, MediaLibrary, MediaLibraryKind,
    MediaLibraryReport,
};
pub use locator::{
    HttpRangeLocator, LocalFileLocator, LocateError, LocatorRegistry, LocatorSlabSource,
    LocatorStatsSnapshot, MockDeepArchiveLocator, MockDeepArchiveStats, RestoreJobState,
    RestoreJournal, RestoreJournalEntry, TieredLocator,
};
pub use mobile_backup::{
    import_ios_backup, inspect_ios_backup, IosBackupInfo, IosImportOptions, IosImportReport,
    DEFAULT_IOS_BACKUP_TAG,
};
pub use nbd::{
    NbdInfo, NbdListen, NbdOptions, NbdServer, NBD_DEFAULT_EXPORT_NAME, NBD_MAX_READ_BYTES,
};
pub use notify::{
    deliver_record, is_low_space_error, load_alerts, push_alert, record_alert_event,
    redact_webhook_url, save_alerts, summarize_webhooks, validate_webhook_url, webhook_body,
    webhook_payload, AlertEvent, AlertKind, AlertRecord, DeliveryOutcome, HttpWebhookTransport,
    NotificationConfig, WebhookConfig, WebhookSummary, WebhookTransport, ALERTS_FILE,
    ALERTS_SCHEMA, MAX_ALERT_HISTORY, WEBHOOK_SCHEMA,
};
pub use oauth::{
    AuthorizedHttp, DeviceAuthorization, LoopbackOptions, OAuthEndpoints, OAuthError,
    OAuthProviderKind, OAuthRefreshConfig, OAuthToken, TokenManager, TokenStore,
};
pub use onedrive::{OneDriveClient, OneDriveError, OneDriveObjectInfo, OneDriveTransport};
pub use organize::{
    apply_organize_plan, build_organize_plan, build_organize_prompt, file_sha256,
    inventory_directory, organize_journal_path, organize_plan_digest, plan_organize,
    undo_organize_plan, validate_move_set, validate_organize_filesystem, validate_relative_path,
    verify_organize_plan, DirectoryInventory, InventoryFile, OrganizeAppliedMove,
    OrganizeApplyOptions, OrganizeApplyReport, OrganizeApplyStatus, OrganizeJournal, OrganizeMove,
    OrganizePlan, OrganizePlanReport, OrganizePrompt, OrganizeUndoReport, OrganizeUndoStatus,
};
pub use parity::{ParityCreateReport, RepairReport};
pub use photos::{
    backup_photos_library, export_photos, export_photos_with, inspect_photos_library,
    PhotosBackupOptions, PhotosBackupReport, PhotosExportOptions, PhotosExportReport,
    PhotosLibraryInfo, DEFAULT_PHOTOS_TAG, NO_EXTENSION,
};
pub use pit::{DiffChange, DiffEntry, DiffReport, LsReport, SyncReport};
pub use policy::{
    available_space_bytes, check_min_free_space, dedup_reclaimed_bytes,
    default_snapshot_memory_budget_bytes, enforce_min_free_space, migrate_from_vault,
    resolve_policy, snapshot_safe_logical_bytes, snapshot_worst_case_memory_bytes,
    system_memory_bytes, AgentPolicy, AgentRisk, ClassificationPolicy, DlpAction,
    GuardrailEvaluation, PlanOptions, Policy, PolicyExplanation, PolicyOrigin, PolicyProjection,
    ResolvedPolicy, TierBytes, DEFAULT_SNAPSHOT_MEMORY_BUDGET_BYTES,
    MAX_SNAPSHOT_MEMORY_BUDGET_BYTES, MIN_SNAPSHOT_MEMORY_BUDGET_BYTES,
    SNAPSHOT_MEMORY_OVERHEAD_BYTES, SNAPSHOT_MEMORY_PER_FILE_BYTES,
    SNAPSHOT_MEMORY_WORST_CASE_FACTOR,
};
pub use por::{audit, AuditHistory, AuditParams, AuditReport, CommitmentManifest, RangedLocator};
pub use por_protocol::{
    challenge as por_challenge, parse_drop_id, parse_seed, random_seed as random_por_seed,
    respond as por_respond, sampled as por_sampled, verify as por_verify, PorChallengeOutcome,
    PorDropResponse, PorResponseSet, PorSampledOutcome, PorVerifyDrop, PorVerifyReport,
    DEFAULT_FRAMES_PER_DROP, POR_RESPONSE_VERSION,
};
pub use preflight::{
    backup_preflight, ensure_vault_outside_source, BackupPreflightReport, PreflightBatch,
    PreflightOptions, DEFAULT_PREFLIGHT_MAX_ENTRIES, DEFAULT_PREFLIGHT_TARGET_BATCH_BYTES,
};
pub use provider_route::{
    parse_provider_locator, provider_locator, ProviderConfig, ProviderEndpoint, ProviderFetch,
    ProviderObject, ProviderPlacementReport, ProviderRouter, ProviderTransport, ProviderUsage,
};
pub use ratelimit::{
    parse_pause_window, LimitDay, PauseWindow, RateLimitConfig, RateLimiter, TokenBucket,
    TransferDirection,
};
pub use redundancy::{
    audit as redundancy_audit, plan_placements, restore_plan, RedundancyAuditReport,
    RedundancyConfig, RestorePlan, Topology,
};
pub use remote::{restore_remote, restore_remote_with_tls, RemoteRestoreReport};
pub use remote_read::{
    provider_multi_locator, remote_multi_locator, remote_read_alert, snapshot_remote_manifest,
    ProviderLocator, RemoteLocatorAttempt, RemoteReadConfig, RemoteReadReport, RemoteReader,
    S3LocatorStatus, DEFAULT_MAX_ATTEMPTS_PER_LOCATOR, DEFAULT_MAX_FETCH_BYTES,
    DEFAULT_MAX_TOTAL_BYTES, DEFAULT_REMOTE_CACHE_DIR, DEFAULT_REMOTE_CACHE_MAX_BYTES,
    DEFAULT_REMOTE_PREFETCH_FRAMES,
};
pub use replicate::{
    copy_snapshots, copy_snapshots_into_vault, target_signing_identity, CopyAction, CopyConflict,
    CopyOptions, CopyReport, CopySnapshotReport, COPY_STAGING_DIR,
};
pub use restore::{FidelityMode, RestoreOptions, RestoreReport};
pub use retention::{keep_set, path_matches, PathRule, RetentionPolicy};
pub use s3::{
    RestoreProgress, S3Client, S3CredentialRef, S3Credentials, S3Error, S3ObjectInfo,
    S3ObjectLockConfiguration, S3ObjectRetention, S3RestoreConfig, S3Transport,
};
pub use saas::{
    add_source_endpoint, estimate_source_cost, export_source, load_source_config,
    remove_source_endpoint, save_source_config, scheduled_source_ids, source_cost_estimate,
    source_dir, source_mirror_dir, source_status, sync_all_sources, sync_all_sources_with,
    sync_source, sync_source_with, verify_source, GmailAttachmentMetadata, GmailMessageMetadata,
    IcsAttendee, IcsEvent, IcsEventTime, OutlookMetadata, SourceConfig, SourceConflict,
    SourceCostEstimate, SourceEndpoint, SourceError, SourceExportFormat, SourceExportOptions,
    SourceExportReport, SourceExportedFile, SourceItemState, SourceKind, SourceSizeMismatch,
    SourceState, SourceStatus, SourceSyncOptions, SourceSyncReport, SourceTombstone,
    SourceTombstoneManifest, SourceVerifyReport, DEFAULT_ADMIN_BASE, DEFAULT_ATLASSIAN_TOKEN_URL,
    DEFAULT_BOX_TOKEN_URL, DEFAULT_CALENDAR_BASE, DEFAULT_CHAT_BASE, DEFAULT_CHUNK_BYTES,
    DEFAULT_DRIVE_BASE, DEFAULT_DROPBOX_TOKEN_URL, DEFAULT_GMAIL_BASE, DEFAULT_GOOGLE_TOKEN_URL,
    DEFAULT_GRAPH_BASE, DEFAULT_MAX_RETRY_AFTER_MS, DEFAULT_MICROSOFT_TOKEN_URL,
    DEFAULT_PEOPLE_BASE, DEFAULT_SALESFORCE_TOKEN_URL, DEFAULT_SLACK_TOKEN_URL,
    GOOGLE_WORKSPACE_SCOPE, MICROSOFT_365_SCOPE, SOURCES_CONFIG_FILE, SOURCES_DIR,
    SOURCE_MIRROR_DIR, SOURCE_STATE_FILE, SOURCE_STATE_VERSION, SOURCE_TAG_PREFIX,
    SOURCE_TOMBSTONE_FILE, SOURCE_TOMBSTONE_VERSION,
};
pub use scrub::{
    select_sample, DeepRepairReport, RetrievalVolume, ScrubMode, ScrubOptions, ScrubReport,
    VerifiedJournal,
};
pub use sealmeta::MetadataKey;
pub use search::{
    path_history, path_history_streaming, path_history_with_usage, search_vault,
    search_vault_streaming, search_vault_with_usage, HistoryOptions, MatchField, PathHistoryReport,
    PathVersion, SearchChange, SearchHit, SearchKind, SearchQuery, SearchReport,
};
pub use search_index::{
    build_index, clear_index, index_dir, index_file_path, index_status, update_index_after_change,
    ContentIdentity, IndexEntry, IndexRoot, IndexSnapshotRef, SearchIndexClearReport,
    SearchIndexFile, SearchIndexQueryState, SearchIndexState, SearchIndexStatus, SearchIndexUsage,
    SEARCH_INDEX_DIR, SEARCH_INDEX_FILE, SEARCH_INDEX_KIND, SEARCH_INDEX_VERSION,
};
pub use semantic::{
    build_semantic_index, clear_semantic_index, fetch_pinned_semantic_model,
    install_local_semantic_model, semantic_index_path, semantic_status, SemanticBuildOptions,
    SemanticBuildReport, SemanticClearReport, SemanticIndexFile, SemanticIndexState,
    SemanticModelRef, SemanticModelSource, SemanticQueryEngine, SemanticStatus,
    SemanticVectorRecord, DEFAULT_SEMANTIC_THRESHOLD, SEMANTIC_INDEX_FILE,
};
pub use serve::{HostConfig, ServeConfig, Server, TlsInfo};
pub use sftp::{SftpAttrs, SftpClient, SftpError, SftpObjectInfo, SftpStatus, SftpTransport};
pub use smb::{SmbClient, SmbError, SmbObjectInfo, SmbTransport};
pub use snapshot_fs::{
    build_slab_source as build_snapshot_slab_source, load_drop_keyring, load_master_key,
    load_mount_source, parse_snapshot_manifest_seq, resolve_snapshot, validate_mountpoint, FsAttr,
    FsDirEntry, FsError, FsKind, FsStats, SnapshotChoice, SnapshotFs, SnapshotMountSource,
    SnapshotSelector, FUSE_ROOT_INO, MAX_READ_BYTES,
};
pub use snapshot_verify::{
    verify_restored_tree, verify_snapshot_from_source, RestoreVerification, VerifyMode,
    DEFAULT_VERIFY_SAMPLE,
};
pub use sparse::{ExportSlab, SparsebundleReport};
pub use ssh::{SshError, SshTarget};
pub use text_extract::{
    build_extracted_index, detect_kind, extracted_index_path, extracted_status, ExtractOptions,
    ExtractReport, ExtractedIndexState, ExtractedKind, ExtractedStatus, ExtractedTextIndex,
    ExtractedTextRecord, DEFAULT_EXTRACT_BUDGET_BYTES, DEFAULT_EXTRACT_MAX_FILE_BYTES,
    EXTRACTED_INDEX_FILE, EXTRACTED_INDEX_KIND, EXTRACTED_INDEX_VERSION,
};
pub use tier::{
    CostEstimate, CostLine, Horizons, RetrievalCostModel, RetrievalPrice, RetrievalTier,
    TierConfig, DAY_MS,
};
pub use tierpolicy::{
    native_storage_class, plan_tiering, plan_warm_back, provider_storage_class,
    resolve_tier_storage_class, storage_class_family, summarize, target_provider, warm_back,
    HotCopyPolicy, StorageClassFamily, TierApplyReport, TierClass, TierCostProjection, TierHorizon,
    TierOverride, TierPlan, TierPolicy, TierSlab, TierState, TierStorageClasses, TierSummary,
    TierTotals, TierTransferCostProjection, TierTransferFailure, TierTransferPlan, TierTransition,
    WarmBackEntry, WarmBackFailure, WarmBackPlan, WarmBackReport, WarmBackSelect,
};
pub use tombstone::{decode_slab_id, encode_slab_id, Tombstone, TombstoneManifest};
pub use vault::{
    drop_prefix, now_ms, parse_manifest, FileNode, FileVersion, GcPreview, GcReport, ListingRow,
    NodeKind, OrphanSweepReport, PrunePreview, PruneReport, RestoreCostPlan, RestoreListingReport,
    SlabWindowReport, SnapshotEntry, SnapshotOptions, SnapshotProgress, Vault, VaultStatusReport,
    VerifyFramesReport, VerifyOutcome,
};
pub use vault_config::{
    EncryptionProfile, LocatorClass, SigningConfig, VaultConfig, DEFAULT_BAND_TARGET_BYTES,
    VAULT_CONFIG_FILE,
};
pub use webdav::WebDavBridge;
pub use webdav_client::{
    WebDavClient, WebDavCredentialRef, WebDavCredentials, WebDavError, WebDavObjectInfo,
    WebDavTransport,
};
pub use workloads::{
    add_workload_endpoint, backup_workload, backup_workload_with, export_workload,
    inventory_workload, inventory_workload_with, load_workload_config, preview_workload_cost,
    preview_workload_cost_with, remove_workload_endpoint, restore_workload, restore_workload_with,
    save_workload_config, verify_workload, verify_workload_in, workload_dir, workload_status,
    HookOutcome, K8sApplyReport, PreFailurePolicy, QuiescePolicy, WorkloadBackupOptions,
    WorkloadBackupReport, WorkloadConfig, WorkloadCostPreview, WorkloadEndpoint, WorkloadError,
    WorkloadImageFormat, WorkloadInventory, WorkloadItem, WorkloadItemSnapshot, WorkloadKind,
    WorkloadRestoreOptions, WorkloadRestoreReport, WorkloadRestoredItem, WorkloadState,
    WorkloadStatus, WorkloadVerifyReport, WORKLOADS_CONFIG_FILE, WORKLOADS_DIR,
    WORKLOAD_STATE_FILE, WORKLOAD_STATE_VERSION, WORKLOAD_TAG_PREFIX,
};
pub use worm::{
    audit_vault as worm_audit, sync_manifests, sync_provider_holds, verify_vault_chain,
    ChainVerification, ChainVerifyOptions, LockedObject, ManifestSyncCostPreview,
    ManifestSyncFailure, ManifestSyncOptions, ManifestSyncReport, MockWormStore,
    ProviderHoldFailure, ProviderHoldObject, ProviderHoldRecord, ProviderHoldSyncOptions,
    ProviderHoldSyncReport, ProviderHoldsState, S3WormStore, WormAuditEntry, WormAuditReport,
    WormLedger, WormObjectKind, WormPolicy, WormStore, WormUploadContext, PROVIDER_HOLDS_FILE,
    WORM_LEDGER_FILE,
};
