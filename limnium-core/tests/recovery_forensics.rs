#![allow(clippy::too_many_lines)]

//! Recovery-forensics wave (#335–#338): recovered-source provenance,
//! fragment-aware similarity and reconstruction, embedded document
//! timelines, and reconstruction-aware merge safety.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use limnium_core::replicate::{copy_snapshots, CopyOptions};
use limnium_core::{
    analyze, analyze_with_options, merge_with_options, reconstruct, reconstruct_with_options,
    AnalyzeOptions, MergeOptions, MergePolicy, Provenance, ReconstructOptions, SimilarityRelation,
    TimelineKind, Vault, VaultError,
};

const MTIME_TRUSTED: u64 = 1_650_000_000;
const MTIME_RECOVERED_FUTURE: u64 = 2_000_000_000;

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-recovery-forensics-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

/// Deterministic non-repetitive bytes (`SplitMix64` byte stream).
fn doc_bytes(seed: u64, len: usize) -> Vec<u8> {
    fn mix(mut z: u64) -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    let mut state = mix(seed ^ 0xD1B5_4A32_D192_ED03);
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_B1C5);
        out.extend_from_slice(&mix(state).to_le_bytes());
    }
    out.truncate(len);
    out
}

fn write_with_mtime(path: &Path, bytes: &[u8], mtime: u64) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, bytes).expect("write");
    let file = File::options().write(true).open(path).expect("open mtime");
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(mtime);
    file.set_times(fs::FileTimes::new().set_modified(time))
        .expect("set mtime");
}

fn pdf_with_dates(created: &str, modified: &str) -> Vec<u8> {
    format!(
        "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /CreationDate ({created}) /ModDate ({modified}) >>\nendobj\n%%EOF\n"
    )
    .into_bytes()
}

fn chunk_opts() -> limnium_core::SnapshotOptions {
    limnium_core::SnapshotOptions {
        avg_chunk_size: Some(16 * 1024),
        ..limnium_core::SnapshotOptions::default()
    }
}

fn recovered_chunk_opts() -> limnium_core::SnapshotOptions {
    limnium_core::SnapshotOptions {
        recovered: true,
        ..chunk_opts()
    }
}

#[test]
fn recovered_flag_marks_members_and_trusted_copy_beats_recovered_mtime() {
    let work = workdir("recovered-flag");
    let trusted = work.join("trusted");
    let recovered = work.join("recovered");
    let contents = doc_bytes(7_001, 160_000);
    write_with_mtime(
        &trusted.join("Documents/report.bin"),
        &contents,
        MTIME_TRUSTED,
    );
    write_with_mtime(
        &recovered.join("f000001.bin"),
        &contents,
        MTIME_RECOVERED_FUTURE,
    );

    let vault_dir = work.join("vault");
    let mut vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .snapshot(&trusted, "macA", &chunk_opts())
        .expect("trusted snapshot");
    vault
        .snapshot(&recovered, "macB-recovered", &recovered_chunk_opts())
        .expect("recovered snapshot");
    assert!(!vault.snapshots()[0].recovered);
    assert!(vault.snapshots()[1].recovered);

    let report = analyze(&vault, &[], 0.25).expect("analyze");
    assert_eq!(report.exact_groups.len(), 1);
    let members = &report.exact_groups[0].members;
    let trusted_member = members
        .iter()
        .find(|m| m.path == "Documents/report.bin")
        .expect("trusted member");
    let recovered_member = members
        .iter()
        .find(|m| m.path == "f000001.bin")
        .expect("recovered member");
    assert!(!trusted_member.recovered);
    assert!(recovered_member.recovered);

    let dest = work.join("merged");
    let options = MergeOptions {
        policy: MergePolicy::NewestWins,
        ..MergeOptions::default()
    };
    let merged =
        merge_with_options(&mut vault, &[], &dest, &options).expect("reconstruction-free merge");
    let decision = merged
        .decisions
        .iter()
        .find(|decision| decision.kind == "exact")
        .expect("exact decision");
    assert_eq!(decision.winners.len(), 1);
    assert_eq!(decision.winners[0].seq, 1, "trusted copy must win");
    assert_eq!(
        decision.winners[0].path, "Documents/report.bin",
        "recovered future mtime must never outrank a trusted snapshot"
    );
    assert_eq!(
        fs::read(dest.join("Documents/report.bin")).expect("merged bytes"),
        contents
    );

    vault.checkpoint().expect("checkpoint");
    drop(vault);

    let target_dir = work.join("copy-target");
    drop(Vault::open(&target_dir).expect("init copy target"));
    copy_snapshots(&vault_dir, &target_dir, &CopyOptions::default()).expect("replicate");
    let target = Vault::open(&target_dir).expect("open copy target");
    assert_eq!(target.snapshots().len(), 2);
    assert!(!target.snapshots()[0].recovered);
    assert!(
        target.snapshots()[1].recovered,
        "recovered provenance must survive cross-vault replication"
    );
}

#[test]
fn prefix_fragment_matches_by_containment_below_jaccard_threshold() {
    let work = workdir("fragment");
    let oracle_dir = work.join("oracle");
    let recovered_dir = work.join("recovered");
    let base = doc_bytes(8_001, 900_000);
    let prefix = base[..150_000].to_vec();
    write_with_mtime(
        &oracle_dir.join("Documents/report.pdf"),
        &base,
        MTIME_TRUSTED,
    );
    write_with_mtime(
        &recovered_dir.join("f000123.pdf"),
        &prefix,
        MTIME_RECOVERED_FUTURE,
    );

    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    vault
        .snapshot(&oracle_dir, "macA", &chunk_opts())
        .expect("oracle snapshot");
    vault
        .snapshot(&recovered_dir, "macB-recovered", &recovered_chunk_opts())
        .expect("recovered snapshot");

    let report = analyze_with_options(
        &vault,
        &[],
        &AnalyzeOptions {
            min_jaccard: 0.25,
            min_containment: 0.80,
        },
    )
    .expect("analyze");
    assert_eq!(report.near_clusters.len(), 1, "one fragment cluster");
    let cluster = &report.near_clusters[0];
    let paths: Vec<&str> = cluster.members.iter().map(|m| m.path.as_str()).collect();
    assert!(paths.contains(&"Documents/report.pdf"));
    assert!(paths.contains(&"f000123.pdf"));
    assert_eq!(cluster.relation, SimilarityRelation::PrefixFragment);
    assert!(cluster.max_containment >= 0.80);
    assert!(
        cluster.max_jaccard < 0.25,
        "fragment must qualify via containment, not Jaccard: {}",
        cluster.max_jaccard
    );
    assert!(cluster.fragment_pairs >= 1);

    // The legacy manifest-only entry point also matches the fragment.
    let legacy = reconstruct(&vault, 2, &[1], 0.25).expect("legacy reconstruct");
    assert_eq!(legacy.matched_near, 1);
    assert_eq!(
        legacy.entries[0].relation,
        Some(SimilarityRelation::PrefixFragment)
    );

    let options = ReconstructOptions {
        embedded_dates: false,
        ..ReconstructOptions::default()
    };
    let plan = reconstruct_with_options(&mut vault, 2, &[1], &options).expect("reconstruct");
    assert_eq!(plan.matched_exact, 0);
    assert_eq!(plan.matched_near, 1);
    assert_eq!(plan.unmatched, 0);
    assert_eq!(plan.embedded_metadata_scanned, 0);
    let entry = &plan.entries[0];
    assert_eq!(entry.recovered_path, "f000123.pdf");
    assert_eq!(entry.target_path, "Documents/report.pdf");
    assert_eq!(entry.provenance, Provenance::Inferred);
    assert_eq!(entry.relation, Some(SimilarityRelation::PrefixFragment));
    assert!(entry.containment.is_some_and(|value| value >= 0.80));
    assert!(entry.jaccard.is_some_and(|value| value < 0.25));
    assert_eq!(entry.oracle_size, Some(base.len() as u64));
}

#[test]
fn embedded_dates_drive_timeline_and_unmatched_files_stay_honest() {
    let work = workdir("timeline");
    let oracle_dir = work.join("oracle");
    let recovered_dir = work.join("recovered");
    let dated_pdf = pdf_with_dates("D:20200102123456Z", "D:20200103123456Z");
    let orphan_pdf = pdf_with_dates("D:20180506070809Z", "D:20180506070809Z");
    write_with_mtime(
        &oracle_dir.join("Documents/2020-plan.pdf"),
        &dated_pdf,
        MTIME_TRUSTED,
    );
    write_with_mtime(
        &recovered_dir.join("f000001.pdf"),
        &dated_pdf,
        MTIME_RECOVERED_FUTURE,
    );
    write_with_mtime(
        &recovered_dir.join("f999999.pdf"),
        &orphan_pdf,
        MTIME_RECOVERED_FUTURE,
    );
    write_with_mtime(
        &recovered_dir.join("notes.txt"),
        b"plain recovered notes without embedded dates\n",
        MTIME_RECOVERED_FUTURE,
    );

    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    vault
        .snapshot(&oracle_dir, "macA", &chunk_opts())
        .expect("oracle snapshot");
    vault
        .snapshot(&recovered_dir, "macB-recovered", &recovered_chunk_opts())
        .expect("recovered snapshot");

    let options = ReconstructOptions::default();
    let plan = reconstruct_with_options(&mut vault, 2, &[1], &options).expect("reconstruct");
    assert_eq!(plan.matched_exact, 1);
    assert_eq!(plan.matched_near, 0);
    assert_eq!(plan.unmatched, 2);
    assert!(plan.warnings.is_empty(), "warnings: {:?}", plan.warnings);
    assert!(plan.embedded_metadata_scanned >= 2);
    assert!(plan.embedded_metadata_hits >= 2);

    let exact = plan
        .entries
        .iter()
        .find(|entry| entry.recovered_path == "f000001.pdf")
        .expect("exact entry");
    assert_eq!(exact.target_path, "Documents/2020-plan.pdf");
    assert_eq!(exact.provenance, Provenance::Known);
    assert_eq!(exact.timeline_ms, Some(1_577_968_496_000));
    let created = exact
        .timeline_stamps
        .iter()
        .find(|stamp| stamp.kind == TimelineKind::EmbeddedCreated)
        .expect("embedded created stamp");
    assert_eq!(created.ms, 1_577_968_496_000);
    assert_eq!(created.confidence, Provenance::Known);
    assert!(created
        .source
        .starts_with("recovered:pdf:Info/CreationDate"));
    let modified = exact
        .timeline_stamps
        .iter()
        .find(|stamp| stamp.kind == TimelineKind::EmbeddedModified)
        .expect("embedded modified stamp");
    assert_eq!(modified.ms, 1_578_054_896_000);
    assert!(exact.timeline_stamps.iter().any(|stamp| {
        stamp.kind == TimelineKind::RecoveredMtime
            && stamp.confidence == Provenance::Untrusted
            && stamp.ms == MTIME_RECOVERED_FUTURE * 1_000
    }));
    assert!(exact.timeline_stamps.iter().any(|stamp| {
        stamp.kind == TimelineKind::OracleMtime && stamp.confidence == Provenance::Known
    }));
    assert!(exact
        .timeline_stamps
        .iter()
        .any(|stamp| stamp.kind == TimelineKind::SnapshotImport));

    let orphan = plan
        .entries
        .iter()
        .find(|entry| entry.recovered_path == "f999999.pdf")
        .expect("orphan entry");
    assert_eq!(orphan.provenance, Provenance::Untrusted);
    assert_eq!(orphan.target_path, "_unmatched/f999999.pdf");
    assert_eq!(
        orphan.timeline_ms,
        Some(1_525_590_489_000),
        "unmatched files may still carry known embedded dates"
    );
    assert!(orphan
        .timeline_stamps
        .iter()
        .any(|stamp| stamp.kind == TimelineKind::EmbeddedCreated
            && stamp.confidence == Provenance::Known));

    let undated = plan
        .entries
        .iter()
        .find(|entry| entry.recovered_path == "notes.txt")
        .expect("undated entry");
    assert_eq!(undated.provenance, Provenance::Untrusted);
    assert_eq!(undated.timeline_ms, None, "never invent a timeline date");
    assert!(undated
        .timeline_stamps
        .iter()
        .any(|stamp| stamp.kind == TimelineKind::RecoveredMtime
            && stamp.confidence == Provenance::Untrusted));

    // Disabling extraction falls back to oracle mtimes and no embedded stamps.
    let disabled = ReconstructOptions {
        embedded_dates: false,
        ..ReconstructOptions::default()
    };
    let fallback_plan =
        reconstruct_with_options(&mut vault, 2, &[1], &disabled).expect("reconstruct disabled");
    let fallback = fallback_plan
        .entries
        .iter()
        .find(|entry| entry.recovered_path == "f000001.pdf")
        .expect("fallback exact");
    assert_eq!(fallback.timeline_ms, Some(MTIME_TRUSTED * 1_000));
    assert!(!fallback
        .timeline_stamps
        .iter()
        .any(|stamp| stamp.kind == TimelineKind::EmbeddedCreated));
    assert!(fallback_plan
        .entries
        .iter()
        .find(|entry| entry.recovered_path == "f999999.pdf")
        .is_some_and(|entry| entry.timeline_ms.is_none()));
    assert_eq!(fallback_plan.embedded_metadata_scanned, 0);

    // The per-run file budget bounds metadata reads and reports skips.
    let budgeted = ReconstructOptions {
        max_embedded_files: 1,
        ..ReconstructOptions::default()
    };
    let bounded =
        reconstruct_with_options(&mut vault, 2, &[1], &budgeted).expect("bounded reconstruct");
    assert!(bounded.embedded_metadata_scanned <= 1);
    assert!(bounded.embedded_metadata_skipped >= 1);
}

#[test]
fn reconstruction_aware_merge_restores_paths_and_respects_trust_and_safety() {
    let work = workdir("merge-reconstruct");
    let oracle_dir = work.join("oracle");
    let recovered_dir = work.join("recovered");
    let base = doc_bytes(9_001, 600_000);
    let mut larger = base.clone();
    larger.extend_from_slice(&doc_bytes(9_002, 120_000));
    let tax = doc_bytes(9_003, 140_000);
    let shared = doc_bytes(9_004, 100_000);
    let orphan = doc_bytes(9_005, 90_000);

    write_with_mtime(
        &oracle_dir.join("Documents/report.bin"),
        &base,
        MTIME_TRUSTED,
    );
    write_with_mtime(&oracle_dir.join("Documents/tax.pdf"), &tax, MTIME_TRUSTED);
    write_with_mtime(
        &oracle_dir.join("Documents/shared.bin"),
        &shared,
        MTIME_TRUSTED,
    );
    write_with_mtime(
        &oracle_dir.join("Documents/oracle-only.txt"),
        b"only on the trusted machine\n",
        MTIME_TRUSTED,
    );
    write_with_mtime(
        &recovered_dir.join("f000001.bin"),
        &larger,
        MTIME_RECOVERED_FUTURE,
    );
    write_with_mtime(
        &recovered_dir.join("f000002.pdf"),
        &tax,
        MTIME_RECOVERED_FUTURE,
    );
    write_with_mtime(
        &recovered_dir.join("f000003.bin"),
        &shared,
        MTIME_RECOVERED_FUTURE,
    );
    write_with_mtime(
        &recovered_dir.join("f999999.bin"),
        &orphan,
        MTIME_RECOVERED_FUTURE + 5,
    );

    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    vault
        .snapshot(&oracle_dir, "macA", &chunk_opts())
        .expect("oracle snapshot");
    vault
        .snapshot(&recovered_dir, "macB-recovered", &recovered_chunk_opts())
        .expect("recovered snapshot");

    let dest = work.join("clean-tree");
    let options = MergeOptions {
        policy: MergePolicy::LargestWins,
        reconstruct: Some(2),
        oracles: vec![1],
        embedded_dates: false,
        force: false,
        ..MergeOptions::default()
    };
    let report = merge_with_options(&mut vault, &[], &dest, &options).expect("merge");

    assert_eq!(report.materialized_files, 5);
    assert_eq!(report.materialized.len(), 5);
    assert_eq!(
        fs::read(dest.join("Documents/report.bin")).expect("reconstructed report"),
        larger,
        "largest near-duplicate winner materializes at its reconstructed path"
    );
    assert_eq!(
        fs::read(dest.join("Documents/tax.pdf")).expect("exact tax"),
        tax,
        "exact duplicate winner is the trusted copy"
    );
    assert_eq!(
        fs::read(dest.join("Documents/shared.bin")).expect("exact shared"),
        shared
    );
    assert_eq!(
        fs::read(dest.join("Documents/oracle-only.txt")).expect("oracle unique"),
        b"only on the trusted machine\n"
    );
    assert_eq!(
        fs::read(dest.join("_unmatched/f999999.bin")).expect("unmatched file"),
        orphan
    );
    assert!(!dest.join("f000001.bin").exists());
    assert!(!dest.join("f000002.pdf").exists());
    assert!(!dest.join("f999999.bin").exists());

    let report_entry = report
        .materialized
        .iter()
        .find(|entry| entry.source_path == "f000001.bin")
        .expect("recovered winner audit");
    assert_eq!(report_entry.target_path, "Documents/report.bin");
    assert_eq!(report_entry.seq, 2);
    assert!(report_entry.recovered);
    assert_eq!(report_entry.provenance, Some(Provenance::Inferred));
    assert_eq!(
        report_entry.relation,
        Some(SimilarityRelation::PrefixFragment)
    );

    let unmatched_entry = report
        .materialized
        .iter()
        .find(|entry| entry.source_path == "f999999.bin")
        .expect("unmatched audit");
    assert_eq!(unmatched_entry.target_path, "_unmatched/f999999.bin");
    assert_eq!(unmatched_entry.provenance, Some(Provenance::Untrusted));

    let tax_decision = report
        .decisions
        .iter()
        .find(|decision| {
            decision.kind == "exact"
                && decision
                    .winners
                    .iter()
                    .chain(decision.losers.iter())
                    .any(|member| member.path == "Documents/tax.pdf")
        })
        .expect("tax decision");
    assert_eq!(tax_decision.winners[0].seq, 1);
    assert_eq!(tax_decision.winners[0].path, "Documents/tax.pdf");

    let near_decision = report
        .decisions
        .iter()
        .find(|decision| decision.kind == "near")
        .expect("near decision");
    assert_eq!(near_decision.winners.len(), 1);
    assert_eq!(near_decision.winners[0].seq, 2);
    assert_eq!(near_decision.winners[0].path, "f000001.bin");
    assert_eq!(
        near_decision.relation,
        Some(SimilarityRelation::PrefixFragment)
    );
    assert!(near_decision
        .max_containment
        .is_some_and(|value| value > 0.0));
    assert!(near_decision.max_jaccard.is_some());

    let reconstruction = report.reconstruction.as_ref().expect("reconstruction plan");
    assert_eq!(reconstruction.recovered_seq, 2);
    assert_eq!(reconstruction.matched_exact, 2);
    assert_eq!(reconstruction.matched_near, 1);
    assert_eq!(reconstruction.unmatched, 1);
    let written: limnium_core::MergeReport = serde_json::from_str(
        &fs::read_to_string(dest.join(".limnium-merge-report.json")).expect("report file"),
    )
    .expect("report JSON");
    assert_eq!(written, report);

    // Safety: refuse a non-empty destination without --force, never
    // delete unrelated files, and overwrite only materialized targets with force.
    let dest2 = work.join("non-empty");
    fs::create_dir_all(dest2.join("Documents")).expect("mkdir");
    fs::write(dest2.join("unrelated.txt"), b"user data").expect("unrelated");
    fs::write(dest2.join("Documents/report.bin"), b"stale target").expect("stale");
    let refused = merge_with_options(&mut vault, &[], &dest2, &options).expect_err("must refuse");
    assert!(matches!(refused, VaultError::InvalidInput(_)));
    assert!(refused.to_string().contains("not empty"));
    assert_eq!(
        fs::read(dest2.join("unrelated.txt")).expect("kept"),
        b"user data"
    );
    assert_eq!(
        fs::read(dest2.join("Documents/report.bin")).expect("untouched stale"),
        b"stale target"
    );

    let forced = MergeOptions {
        force: true,
        ..options.clone()
    };
    merge_with_options(&mut vault, &[], &dest2, &forced).expect("forced merge");
    assert_eq!(
        fs::read(dest2.join("unrelated.txt")).expect("kept"),
        b"user data"
    );
    assert_eq!(
        fs::read(dest2.join("Documents/report.bin")).expect("overwritten"),
        larger
    );
}

#[test]
fn keep_all_disambiguates_same_sequence_reconstruction_collisions() {
    let work = workdir("collisions");
    let oracle_dir = work.join("oracle");
    let recovered_dir = work.join("recovered");
    let base = doc_bytes(10_001, 900_000);
    let prefix_short = base[..150_000].to_vec();
    let prefix_long = base[..220_000].to_vec();
    write_with_mtime(
        &oracle_dir.join("Documents/report.bin"),
        &base,
        MTIME_TRUSTED,
    );
    write_with_mtime(
        &recovered_dir.join("f000001.bin"),
        &prefix_short,
        MTIME_RECOVERED_FUTURE,
    );
    write_with_mtime(
        &recovered_dir.join("f000002.bin"),
        &prefix_long,
        MTIME_RECOVERED_FUTURE,
    );

    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    vault
        .snapshot(&oracle_dir, "macA", &chunk_opts())
        .expect("oracle snapshot");
    vault
        .snapshot(&recovered_dir, "macB-recovered", &recovered_chunk_opts())
        .expect("recovered snapshot");

    let dest = work.join("keep-all");
    let options = MergeOptions {
        policy: MergePolicy::KeepAll,
        reconstruct: Some(2),
        embedded_dates: false,
        ..MergeOptions::default()
    };
    let report = merge_with_options(&mut vault, &[], &dest, &options).expect("merge keep-all");
    assert_eq!(report.materialized_files, 3);
    let targets: Vec<&str> = report
        .materialized
        .iter()
        .map(|entry| entry.target_path.as_str())
        .collect();
    assert_eq!(
        targets,
        vec![
            "Documents/report.bin",
            "Documents/report__s2.bin",
            "Documents/report__s2-2.bin",
        ]
    );
    assert_eq!(
        fs::read(dest.join("Documents/report.bin")).expect("base"),
        base
    );
    assert_eq!(
        fs::read(dest.join("Documents/report__s2.bin")).expect("short prefix"),
        prefix_short
    );
    assert_eq!(
        fs::read(dest.join("Documents/report__s2-2.bin")).expect("long prefix"),
        prefix_long
    );
    let reconstruction = report.reconstruction.as_ref().expect("plan");
    assert_eq!(reconstruction.matched_near, 2);
    for entry in &reconstruction.entries {
        assert_eq!(entry.target_path, "Documents/report.bin");
        assert_eq!(entry.relation, Some(SimilarityRelation::PrefixFragment));
    }
}

#[test]
fn merge_folds_case_unicode_collisions_and_reports_fidelity_and_omissions() {
    let work = workdir("merge-safety");
    let snapshot_a = work.join("a");
    let snapshot_b = work.join("b");
    let content_a = doc_bytes(11_001, 80_000);
    let content_b = doc_bytes(11_002, 80_000);
    let composed_name = "Docs/Caf\u{e9}.txt";
    let decomposed_name = "Docs/Cafe\u{301}.txt";

    write_with_mtime(
        &snapshot_a.join("Docs/Report.txt"),
        &content_a,
        MTIME_TRUSTED,
    );
    write_with_mtime(&snapshot_a.join("Docs/empty.txt"), b"", MTIME_TRUSTED);
    write_with_mtime(
        &snapshot_a.join(composed_name),
        b"nfc contents",
        MTIME_TRUSTED,
    );
    fs::create_dir_all(snapshot_a.join("EmptyDir")).expect("empty dir");
    write_with_mtime(
        &snapshot_b.join("docs/report.txt"),
        &content_b,
        MTIME_TRUSTED + 1,
    );
    write_with_mtime(
        &snapshot_b.join(decomposed_name),
        b"nfd contents",
        MTIME_TRUSTED + 1,
    );
    #[cfg(unix)]
    std::os::unix::fs::symlink("Report.txt", snapshot_a.join("Docs/link.txt")).expect("symlink");

    let mut vault = Vault::open(&work.join("vault")).expect("open vault");
    vault
        .snapshot(&snapshot_a, "trusted-a", &chunk_opts())
        .expect("snapshot a");
    vault
        .snapshot(&snapshot_b, "trusted-b", &chunk_opts())
        .expect("snapshot b");

    let dest = work.join("merged");
    let options = MergeOptions {
        policy: MergePolicy::KeepAll,
        embedded_dates: false,
        ..MergeOptions::default()
    };
    let report =
        merge_with_options(&mut vault, &[], &dest, &options).expect("merge with safety report");
    assert_eq!(report.materialized_files, 4);
    assert_eq!(report.materialized.len(), 4);

    let report_entry = report
        .materialized
        .iter()
        .find(|entry| entry.source_path == "Docs/Report.txt")
        .expect("Report entry");
    assert_eq!(report_entry.target_path, "Docs/Report.txt");
    let lower_entry = report
        .materialized
        .iter()
        .find(|entry| entry.source_path == "docs/report.txt")
        .expect("lowercase report entry");
    assert_ne!(
        lower_entry.target_path, report_entry.target_path,
        "case-colliding paths must disambiguate"
    );
    assert_eq!(
        fs::read(dest.join(&report_entry.target_path)).expect("upper content"),
        content_a
    );
    assert_eq!(
        fs::read(dest.join(&lower_entry.target_path)).expect("lower content"),
        content_b
    );

    let cafe_entries: Vec<_> = report
        .materialized
        .iter()
        .filter(|entry| entry.source_path.contains("Caf"))
        .collect();
    assert_eq!(cafe_entries.len(), 2, "both café entries materialize");
    assert_ne!(
        cafe_entries[0].target_path, cafe_entries[1].target_path,
        "NFC/NFD-colliding paths must disambiguate: {cafe_entries:?}"
    );
    let mut cafe_contents: Vec<Vec<u8>> = cafe_entries
        .iter()
        .map(|entry| fs::read(dest.join(&entry.target_path)).expect("café content"))
        .collect();
    cafe_contents.sort();
    assert_eq!(
        cafe_contents,
        vec![b"nfc contents".to_vec(), b"nfd contents".to_vec()]
    );

    assert!(report.tree_omissions.zero_byte_files >= 1);
    assert!(report.tree_omissions.directories >= 1);
    #[cfg(unix)]
    assert!(report.tree_omissions.symlinks >= 1);
    assert!(report
        .warnings
        .iter()
        .any(|warning| warning.contains("full-tree restore")));

    let fidelity = report.metadata_fidelity.as_ref().expect("fidelity report");
    assert_eq!(fidelity.entries, report.materialized_files as u64);
    let targets: Vec<&str> = report
        .materialized
        .iter()
        .map(|entry| entry.target_path.as_str())
        .collect();
    for loss in &fidelity.losses {
        assert!(
            targets.iter().any(|target| {
                loss.path == *target
                    || loss.path.starts_with(&format!("{target}/"))
                    || loss.path.starts_with(&format!("{target}:"))
            }),
            "loss path {} must map to a final target path",
            loss.path
        );
    }

    let written: limnium_core::MergeReport = serde_json::from_str(
        &fs::read_to_string(dest.join(".limnium-merge-report.json")).expect("report file"),
    )
    .expect("report JSON");
    assert_eq!(written, report);
}
