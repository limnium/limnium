//! Deterministic synthetic tests for the recurring duplicates monitor
//! (#96, #111). Every test builds its own unique temp directory and
//! cleans only that directory. No real user directories are read.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use limnium_core::duplicates::scan_live_duplicates;
use limnium_core::duplicates_monitor::{
    cluster_key, run_duplicates_monitor, run_duplicates_monitor_forced, DuplicatesMonitorConfig,
    DuplicatesMonitorState, MIN_MONITOR_INTERVAL_SECS,
};
use limnium_core::notify::AlertKind;
#[cfg(unix)]
use limnium_core::space::ScanIssue;
use limnium_core::DUPLICATES_MONITOR_FILE;

fn workdir(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-monitor-test-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn doc_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, bytes).expect("write");
}

fn monitor_config(root: &Path) -> DuplicatesMonitorConfig {
    DuplicatesMonitorConfig {
        enabled: true,
        interval_secs: MIN_MONITOR_INTERVAL_SECS,
        paths: vec![root.to_path_buf()],
        include_perceptual: false,
        max_files: Some(1_000),
        ..DuplicatesMonitorConfig::default()
    }
}

fn state_dir(work: &Path) -> PathBuf {
    let vault = work.join("vault");
    fs::create_dir_all(&vault).expect("vault dir");
    vault
}

#[test]
#[allow(clippy::too_many_lines)]
fn monitor_due_idle_baseline_and_new_cluster_detection() {
    let work = workdir("due-baseline-new");
    let vault = state_dir(&work);
    let root = work.join("live");
    let first = doc_bytes(1, 120_000);
    write(&root.join("a.bin"), &first);
    write(&root.join("sub/b.bin"), &first);
    write(&root.join("unique.bin"), &doc_bytes(2, 50_000));
    let config = monitor_config(&root);
    config.validate().expect("valid config");

    let t0 = 1_000_000_u64;
    let interval_ms = config.interval_secs * 1_000;

    // First run: baseline, no alert even though a cluster exists.
    let first_run = run_duplicates_monitor(&vault, &config, t0).expect("first tick");
    let report = &first_run.report;
    assert!(report.enabled, "enabled report");
    assert!(report.due, "first run due");
    assert!(report.ran, "first run ran");
    assert!(report.first_run, "baseline run");
    assert_eq!(report.scanned_files, 3);
    assert_eq!(report.clusters, 1);
    assert_eq!(report.exact_clusters, 1);
    assert_eq!(report.new_clusters, 0, "baseline never alerts");
    assert!(
        report.new_cluster_keys.is_empty(),
        "expected no new keys on baseline"
    );
    assert_eq!(report.bytes_reclaimable, 120_000);
    assert!(report.errors.is_empty(), "expected no errors");
    assert_eq!(report.next_run_ms, Some(t0 + interval_ms));
    assert!(first_run.alert.is_none(), "baseline raises no alert");

    // State persisted atomically with version, baseline keys, summary.
    let state_file = vault.join(DUPLICATES_MONITOR_FILE);
    assert!(state_file.exists(), "state file written");
    let state = DuplicatesMonitorState::load(&vault);
    assert_eq!(state.version, 1);
    assert_eq!(state.last_run_ms, Some(t0));
    assert_eq!(state.known_clusters.len(), 1);
    let summary = state.last_summary.expect("last summary");
    assert_eq!(summary.clusters, 1);
    assert_eq!(summary.bytes_reclaimable, 120_000);

    // Before the interval elapses the tick is idle: no scan, no state
    // change, no alert.
    let idle = run_duplicates_monitor(&vault, &config, t0 + interval_ms - 1).expect("idle tick");
    assert!(idle.report.enabled, "enabled report");
    assert!(!idle.report.due, "not due before the interval");
    assert!(!idle.report.ran, "idle tick must not scan");
    assert_eq!(idle.report.scanned_files, 0);
    assert_eq!(idle.report.new_clusters, 0);
    assert!(
        idle.report.next_run_ms == Some(t0 + interval_ms),
        "next run stays anchored at last_run + interval"
    );
    assert!(idle.alert.is_none(), "idle tick raises no alert");
    assert_eq!(
        DuplicatesMonitorState::load(&vault).last_run_ms,
        Some(t0),
        "idle tick must not move last_run_ms"
    );

    // Exactly at the interval: due again, no new clusters.
    let again = run_duplicates_monitor(&vault, &config, t0 + interval_ms).expect("due tick");
    assert!(again.report.due && again.report.ran, "due at interval");
    assert!(!again.report.first_run, "baseline established");
    assert_eq!(again.report.new_clusters, 0);
    assert!(again.alert.is_none(), "no new clusters means no alert");

    // A brand-new duplicate pair appears: the next due tick is the first
    // one that detects and alerts on a new cluster.
    let second = doc_bytes(3, 150_000);
    write(&root.join("new_a.bin"), &second);
    write(&root.join("new_b.bin"), &second);
    let found = run_duplicates_monitor(&vault, &config, t0 + 2 * interval_ms).expect("new tick");
    let report = &found.report;
    assert!(report.ran && !report.first_run, "established baseline");
    assert_eq!(report.clusters, 2);
    assert_eq!(report.new_clusters, 1);
    assert_eq!(report.new_cluster_keys.len(), 1);
    assert_eq!(report.bytes_reclaimable, 270_000);
    let alert = found.alert.expect("new cluster alert");
    assert_eq!(alert.kind, AlertKind::DuplicatesFound);
    assert_eq!(alert.details["new_clusters"], 1);
    assert_eq!(alert.details["new_exact_clusters"], 1);
    assert_eq!(alert.details["new_near_clusters"], 0);
    assert_eq!(alert.details["clusters"], 2);
    assert_eq!(alert.details["scanned_files"], 5);
    assert_eq!(alert.details["bytes_reclaimable"], 270_000);
    assert!(
        alert.message.contains("1 new duplicate cluster"),
        "{}",
        alert.message
    );
    assert!(
        !alert.message.contains(&root.display().to_string()),
        "paths must not leak into the alert message: {}",
        alert.message
    );

    // State now carries both cluster keys, sorted and unique.
    let state = DuplicatesMonitorState::load(&vault);
    assert_eq!(state.known_clusters.len(), 2);
    assert!(
        state.known_clusters.windows(2).all(|w| w[0] <= w[1]),
        "known keys sorted: {:?}",
        state.known_clusters
    );
    assert_eq!(state.last_run_ms, Some(t0 + 2 * interval_ms));
    assert_eq!(state.last_summary.expect("summary").new_clusters, 1);

    // Same clusters, no changes: new_clusters 0, no alert.
    let steady: limnium_core::DuplicatesMonitorOutcome =
        run_duplicates_monitor(&vault, &config, t0 + 3 * interval_ms).expect("steady tick");
    assert_eq!(steady.report.new_clusters, 0);
    assert!(steady.alert.is_none(), "no repeat alert for known clusters");

    // No deletion, ever: every file is still present with its bytes.
    assert_eq!(fs::read(root.join("a.bin")).expect("a"), first);
    assert_eq!(fs::read(root.join("sub/b.bin")).expect("b"), first);
    assert_eq!(fs::read(root.join("new_a.bin")).expect("new a"), second);
    assert_eq!(fs::read(root.join("new_b.bin")).expect("new b"), second);

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn monitor_cluster_keys_are_deterministic_and_ordered() {
    let work = workdir("keys");
    let vault = state_dir(&work);
    let root = work.join("live");
    let one = doc_bytes(11, 90_000);
    let two = doc_bytes(12, 130_000);
    write(&root.join("one_a.bin"), &one);
    write(&root.join("one_b.bin"), &one);
    write(&root.join("two_a.bin"), &two);
    write(&root.join("two_b.bin"), &two);
    let config = monitor_config(&root);

    let report =
        scan_live_duplicates(std::slice::from_ref(&root), &config.to_options()).expect("scan");
    let mut expected: Vec<String> = report.exact_clusters.iter().map(cluster_key).collect();
    expected.sort();
    assert_eq!(expected.len(), 2);
    // Repeated computation is deterministic and format-prefixed.
    let again: Vec<String> = report.exact_clusters.iter().map(cluster_key).collect();
    assert_eq!(
        expected
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        again.into_iter().collect::<std::collections::BTreeSet<_>>()
    );
    for key in &expected {
        assert!(key.starts_with("exact-"), "kind prefix: {key}");
        assert_eq!(key.len(), "exact-".len() + 16, "digest width: {key}");
    }

    // First tick baseline records the same sorted keys.
    let outcome = run_duplicates_monitor(&vault, &config, 5_000).expect("baseline");
    assert_eq!(outcome.report.clusters, 2);
    let state = DuplicatesMonitorState::load(&vault);
    assert_eq!(state.known_clusters, expected);

    // Two new clusters appear together: the report's new keys are the
    // sorted difference, deterministically ordered.
    let three = doc_bytes(13, 70_000);
    let four = doc_bytes(14, 80_000);
    write(&root.join("three_a.bin"), &three);
    write(&root.join("three_b.bin"), &three);
    write(&root.join("four_a.bin"), &four);
    write(&root.join("four_b.bin"), &four);
    let outcome = run_duplicates_monitor(&vault, &config, 5_000 + config.interval_secs * 1_000)
        .expect("second scan");
    assert_eq!(outcome.report.new_clusters, 2);
    assert_eq!(outcome.report.new_cluster_keys.len(), 2);
    assert!(
        outcome
            .report
            .new_cluster_keys
            .windows(2)
            .all(|w| w[0] <= w[1]),
        "new keys sorted: {:?}",
        outcome.report.new_cluster_keys
    );
    let alert = outcome.alert.expect("alert");
    assert_eq!(alert.details["new_clusters"], 2);
    assert_eq!(alert.details["new_exact_clusters"], 2);
    let keys = alert.details["new_cluster_keys"]
        .as_array()
        .expect("alert keys");
    assert_eq!(keys.len(), 2);
    assert_eq!(
        keys[0].as_str().expect("key 0"),
        outcome.report.new_cluster_keys[0]
    );
    assert_eq!(
        keys[1].as_str().expect("key 1"),
        outcome.report.new_cluster_keys[1]
    );

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn monitor_state_survives_restart_and_corrupt_state_rebaselines() {
    let work = workdir("state");
    let vault = state_dir(&work);
    let root = work.join("live");
    let bytes = doc_bytes(21, 100_000);
    write(&root.join("a.bin"), &bytes);
    write(&root.join("b.bin"), &bytes);
    let config = monitor_config(&root);

    // Baseline; a fresh call with no in-memory state (simulated restart)
    // still knows the cluster and does not alert.
    run_duplicates_monitor(&vault, &config, 10_000).expect("baseline");
    let restart = run_duplicates_monitor(&vault, &config, 10_000 + 60_000).expect("restart tick");
    assert_eq!(restart.report.new_clusters, 0);
    assert!(restart.alert.is_none(), "known key survives restart");
    assert_eq!(
        DuplicatesMonitorState::load(&vault).last_run_ms,
        Some(70_000)
    );

    // A corrupt state file degrades to defaults: the next scan is a
    // silent baseline again (no alert flood from unknown keys).
    fs::write(vault.join(DUPLICATES_MONITOR_FILE), "not json").expect("corrupt");
    let extra = doc_bytes(22, 60_000);
    write(&root.join("c.bin"), &extra);
    write(&root.join("d.bin"), &extra);
    let rebaseline =
        run_duplicates_monitor(&vault, &config, 70_000 + 60_000).expect("rebaseline tick");
    assert!(rebaseline.report.first_run, "corrupt state rebaselines");
    assert_eq!(rebaseline.report.new_clusters, 0);
    assert!(rebaseline.alert.is_none(), "rebaseline is silent");
    assert_eq!(rebaseline.report.clusters, 2);
    let state = DuplicatesMonitorState::load(&vault);
    assert_eq!(state.known_clusters.len(), 2);
    assert_eq!(state.last_run_ms, Some(130_000));

    let _ = fs::remove_dir_all(&work);
}

#[cfg(unix)]
#[test]
fn monitor_skips_missing_and_symlink_paths_with_issues() {
    let work = workdir("missing-paths");
    let vault = state_dir(&work);
    let root = work.join("live");
    let bytes = doc_bytes(31, 110_000);
    write(&root.join("a.bin"), &bytes);
    write(&root.join("b.bin"), &bytes);
    let missing = work.join("missing-dir");
    let link = work.join("link-root");
    std::os::unix::fs::symlink(&root, &link).expect("symlink");
    let mut config = monitor_config(&root);
    config.paths = vec![missing.clone(), link.clone(), root.clone()];

    let outcome = run_duplicates_monitor(&vault, &config, 20_000).expect("tick");
    assert!(outcome.report.ran, "valid path still scanned");
    assert_eq!(outcome.report.clusters, 1);
    let issues: &Vec<ScanIssue> = &outcome.report.errors;
    assert_eq!(issues.len(), 2, "{issues:?}");
    assert!(
        issues
            .iter()
            .any(|issue| issue.path == missing.display().to_string()
                && issue.error.contains("cannot read")),
        "missing path issue: {issues:?}"
    );
    assert!(
        issues.iter().any(
            |issue| issue.path == link.display().to_string() && issue.error.contains("symlink")
        ),
        "symlink path issue: {issues:?}"
    );
    assert!(
        issues
            .iter()
            .all(|issue| issue.path != root.display().to_string()),
        "valid root has no issue"
    );

    // All paths missing/unreadable: the tick still advances last_run_ms
    // (no retry storm) but does not establish a baseline.
    let vault2 = work.join("vault-empty");
    fs::create_dir_all(&vault2).expect("vault2");
    let mut empty = monitor_config(&missing);
    empty.paths = vec![missing.clone()];
    let attempted = run_duplicates_monitor(&vault2, &empty, 30_000).expect("attempted tick");
    assert!(attempted.report.due && attempted.report.ran);
    assert!(attempted.report.first_run);
    assert_eq!(attempted.report.scanned_files, 0);
    assert_eq!(attempted.report.clusters, 0);
    assert_eq!(attempted.report.errors.len(), 1);
    assert!(attempted.alert.is_none(), "failed scan raises no alert");
    let state = DuplicatesMonitorState::load(&vault2);
    assert_eq!(state.last_run_ms, Some(30_000));
    assert!(
        state.last_summary.is_none(),
        "failed scan must not establish the baseline"
    );
    // Before the interval: idle (no repeated error spam).
    let idle = run_duplicates_monitor(&vault2, &empty, 30_000 + 59_000).expect("idle tick");
    assert!(!idle.report.due && !idle.report.ran);
    assert!(idle.report.errors.is_empty(), "expected no errors");

    // The path appears later: the first successful scan is still the
    // silent baseline even though clusters already exist.
    write(&root.join("later_a.bin"), &bytes);
    let mut recovered = empty.clone();
    recovered.paths = vec![root.clone()];
    let baseline =
        run_duplicates_monitor(&vault2, &recovered, 30_000 + 60_000).expect("recovered tick");
    assert!(baseline.report.first_run, "baseline after recovery");
    assert_eq!(baseline.report.clusters, 1);
    assert_eq!(baseline.report.new_clusters, 0);
    assert!(baseline.alert.is_none(), "recovered baseline is silent");

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn monitor_validates_config_reports_disabled_and_respects_filters_and_bounds() {
    let work = workdir("validation");
    let vault = state_dir(&work);
    let root = work.join("live");
    let small = b"tiny-tiny".to_vec();
    write(&root.join("s1.bin"), &small);
    write(&root.join("s2.bin"), &small);
    let big = doc_bytes(41, 100_000);
    write(&root.join("b1.bin"), &big);
    write(&root.join("b2.bin"), &big);

    // Disabled: no scan, no state file, no alert.
    let disabled = DuplicatesMonitorConfig::default();
    let outcome = run_duplicates_monitor(&vault, &disabled, 1_000).expect("disabled tick");
    assert!(!outcome.report.enabled && !outcome.report.due && !outcome.report.ran);
    assert!(outcome.alert.is_none(), "disabled raises no alert");
    assert!(
        !vault.join(DUPLICATES_MONITOR_FILE).exists(),
        "disabled tick must not write state"
    );

    // Malformed configs are errors, not silent no-ops.
    let mut config = monitor_config(&root);
    config.interval_secs = 5;
    let err = run_duplicates_monitor(&vault, &config, 1_000).expect_err("interval too small");
    assert!(err.to_string().contains("at least"), "{err}");
    config.interval_secs = MIN_MONITOR_INTERVAL_SECS;
    config.paths.clear();
    let err = run_duplicates_monitor(&vault, &config, 1_000).expect_err("empty paths");
    assert!(err.to_string().contains("at least one path"), "{err}");
    config.paths = vec![root.clone()];
    config.max_files = Some(0);
    let err = run_duplicates_monitor(&vault, &config, 1_000).expect_err("zero max files");
    assert!(err.to_string().contains("greater than zero"), "{err}");
    // A JSON config that enables the monitor without paths fails too.
    let empty_json: DuplicatesMonitorConfig =
        serde_json::from_str(r#"{"enabled":true}"#).expect("parse");
    assert!(empty_json.validate().is_err());

    // min_file_size filters out tiny duplicates.
    let mut filtered = monitor_config(&root);
    filtered.min_file_size = 1_024;
    let outcome = run_duplicates_monitor(&vault, &filtered, 2_000).expect("filtered tick");
    assert_eq!(outcome.report.scanned_files, 2, "tiny files filtered");
    assert_eq!(outcome.report.clusters, 1);
    assert_eq!(outcome.report.bytes_reclaimable, 100_000);

    // max_files bounds the scan (one file cannot form a cluster).
    let vault_bounded = work.join("vault-bounded");
    fs::create_dir_all(&vault_bounded).expect("bounded vault");
    let mut bounded = monitor_config(&root);
    bounded.max_files = Some(1);
    let outcome = run_duplicates_monitor(&vault_bounded, &bounded, 3_000).expect("bounded tick");
    assert_eq!(outcome.report.scanned_files, 1);
    assert_eq!(outcome.report.clusters, 0);
    assert_eq!(outcome.report.new_clusters, 0);

    // Forced runs bypass the interval but still baseline once.
    let vault_forced = work.join("vault-forced");
    fs::create_dir_all(&vault_forced).expect("forced vault");
    let mut forced_config = monitor_config(&root);
    forced_config.interval_secs = 3_600;
    let baseline = run_duplicates_monitor(&vault_forced, &forced_config, 10_000).expect("base");
    assert!(baseline.report.first_run);
    let extra = doc_bytes(42, 80_000);
    write(&root.join("c1.bin"), &extra);
    write(&root.join("c2.bin"), &extra);
    let forced =
        run_duplicates_monitor_forced(&vault_forced, &forced_config, 10_001).expect("forced");
    assert!(forced.report.due && forced.report.ran);
    assert_eq!(forced.report.new_clusters, 1);
    assert!(forced.alert.is_some(), "forced run alerts on new cluster");

    let _ = fs::remove_dir_all(&work);
}
