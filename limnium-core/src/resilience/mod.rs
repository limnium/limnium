//! SOTA resilience orchestration (#297): isolated clean-room recovery,
//! ransomware canaries and quarantine, immutable 3-2-1-1-0 copies, and
//! attested RTO/RPO drill evidence.
//!
//! The building blocks live in [`crate::drill`] (restore fire drills),
//! [`crate::anomaly`] (snapshot-delta detection), [`crate::airgap`]
//! (removable-media exports), and [`crate::worm`] (Object Lock policy and
//! audit chain). This module composes them:
//!
//! * [`canary`] — honeytoken/canary planting, snapshot and restored-tree
//!   detection, verdicts (`clean`, `anomaly`, `ransomware_suspected`),
//!   policy-driven alerts, quarantine of compromised snapshots, and
//!   clean recovery-point pinning;
//! * [`cleanroom`] — one-command isolated recovery: stand up an
//!   owner-only clean-room sandbox (or prepare a network-disabled QEMU
//!   or container launch plan), restore a snapshot, verify drift and
//!   suspicious artifacts, optionally run a drill, tear down, and report;
//! * [`immutable`] — 3-2-1-1-0 assessment (offline media, immutable
//!   object lock, independent copy, zero errors), WORM/Object Lock
//!   presets, provider compatibility, air-gap media verify/rotate and
//!   byte-identical round-trip, and the restore-from-airgap runbook;
//! * [`evidence`] — signed JSON + Markdown drill attestations with
//!   RTO/RPO evidence, verify-coverage and anchor context, trend
//!   evidence, SLA-breach alerts, and the JSON schema.

pub mod canary;
pub mod cleanroom;
pub mod evidence;
pub mod immutable;

pub use canary::{
    alert_event as canary_alert_event, apply_quarantine, detect_restored, detect_snapshot,
    list_quarantine, load_canary_manifest, plant_canaries, release_quarantine,
    render_detection_markdown, save_canary_manifest, scan_restored_directory, CanaryFile,
    CanaryManifest, CanaryScan, DetectOptions, DetectionIndicator, DetectionReport,
    QuarantineRecord, QuarantineReport, QuarantineState, Verdict,
};
pub use cleanroom::{
    render_markdown as render_cleanroom_markdown, run_cleanroom, CleanRoomIsolation,
    CleanRoomOptions, CleanRoomProfile, CleanRoomReport, CleanRoomStep, CleanRoomTarget,
    DriftReport, LaunchPlan, RestoreSummary,
};
pub use evidence::{
    append_trend, attest_drill, attestation_payload, build_attestation, default_report_paths,
    drill_report_digest, drill_report_schema, latest_by_snapshot, load_attestation, load_trend,
    render_markdown, sign_attestation, sla_breach_event, trend_path, trend_summary,
    verify_attestation, write_attestation, AnchorEvidence, AttestationVerification,
    AttestedDrillReport, DrillTrend, DrillTrendPoint, DrillTrendSummary, SlaEvidence,
    VerifyCoverageEvidence, DRILL_ATTESTATION_VERSION, DRILL_REPORT_SCHEMA_ID, DRILL_TREND_VERSION,
};
pub use immutable::{
    apply_worm_preset, load_resilience_policy, lock_manifests, plan_32110, presets,
    provider_compatibility, render_airgap_runbook, rotate_airgap_media, roundtrip_airgap,
    save_resilience_policy, tree_digest, verify_airgap_media, worm_preset, AirGapMediaStatus,
    AirGapVerifyReport, ImmutableCheck, ImmutablePlanReport, ImmutableTarget, ManifestLockReport,
    PresetReport, ProviderCompatibility, ResiliencePolicy, RoundTripOptions, RoundTripReport,
    TreeDigest, WormPreset,
};
